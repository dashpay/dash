// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_FUZZ_UTIL_DASH_H
#define BITCOIN_TEST_FUZZ_UTIL_DASH_H

#include <bls/bls.h>
#include <crypto/common.h>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <evo/types.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <span.h>
#include <tinyformat.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <stddef.h>
#include <stdexcept>
#include <string>
#include <vector>

inline uint256 HashFromTag(uint64_t tag)
{
    uint256 hash;
    std::array<uint8_t, 8> seed{};
    WriteLE64(seed.data(), tag);
    for (size_t i = 0; i < hash.size(); ++i) {
        hash.begin()[i] = static_cast<uint8_t>(seed[i % seed.size()] + static_cast<uint8_t>(i * 13));
    }
    if (hash.IsNull()) {
        hash.begin()[0] = 1;
    }
    return hash;
}

inline uint160 Uint160FromTag(uint64_t tag)
{
    uint160 value;
    std::array<uint8_t, 8> seed{};
    WriteLE64(seed.data(), tag);
    for (size_t i = 0; i < value.size(); ++i) {
        value.begin()[i] = static_cast<uint8_t>(seed[i % seed.size()] + static_cast<uint8_t>(i * 7 + 1));
    }
    if (value.IsNull()) {
        value.begin()[0] = 1;
    }
    return value;
}

inline std::string AddressFromTag(uint64_t tag)
{
    const uint32_t a = 1 + (tag % 223);
    const uint32_t b = 1 + ((tag / 223) % 254);
    const uint32_t c = 1 + ((tag / (223 * 254)) % 254);
    const uint32_t d = 1 + ((tag / (223 * 254 * 254)) % 254);
    const uint32_t port = 1000 + (tag % 50000);
    return strprintf("%u.%u.%u.%u:%u", a, b, c, d, port);
}

//! Deterministically derive a valid BLS secret key from a 64-bit tag.
inline CBLSSecretKey MakeDeterministicBLSSecretKey(uint64_t tag)
{
    std::array<uint8_t, CBLSSecretKey::SerSize> bytes{};
    // Keep top byte zero so the 32-byte big-endian scalar is always strictly below the curve order.
    for (size_t i = 1; i < bytes.size(); ++i) {
        bytes[i] = static_cast<uint8_t>(((tag >> ((i % 8) * 8)) & 0xff) ^ (i * 37 + 11));
    }
    if (std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; })) {
        bytes.back() = 1;
    }
    CBLSSecretKey sk{bytes};
    if (!sk.IsValid()) {
        bytes.fill(0);
        bytes.back() = static_cast<uint8_t>((tag % 254) + 1);
        sk.SetBytes(bytes);
    }
    return sk;
}

//! Deterministically derive a valid secp256k1 CKey from a 64-bit tag.
inline CKey MakeDeterministicECDSAKey(uint64_t tag)
{
    std::array<uint8_t, 32> bytes{};
    for (size_t i = 1; i < bytes.size(); ++i) {
        bytes[i] = static_cast<uint8_t>(((tag >> ((i % 8) * 8)) & 0xff) ^ (i * 29 + 5));
    }
    if (std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; })) {
        bytes.back() = 1;
    }
    CKey key;
    key.Set(bytes.begin(), bytes.end(), /*fCompressedIn=*/true);
    return key;
}

inline CDeterministicMNCPtr MakeMasternode(const uint64_t internal_id, const uint64_t unique_tag, const int height,
                                           const MnType mn_type = MnType::Regular)
{
    auto state = std::make_shared<CDeterministicMNState>();
    state->nVersion = mn_type == MnType::Evo ? ProTxVersion::BasicBLS : ProTxVersion::LegacyBLS;
    state->nRegisteredHeight = height;
    state->nLastPaidHeight = height > 0 ? height - 1 : 0;
    state->nConsecutivePayments = static_cast<int>(unique_tag % 4);
    state->nPoSePenalty = static_cast<int>(unique_tag % 8);
    state->nPoSeRevivedHeight = -1;
    state->nRevocationReason = CProUpRevTx::REASON_NOT_SPECIFIED;
    state->confirmedHash = HashFromTag(unique_tag ^ 0x01010101ULL);
    state->confirmedHashWithProRegTxHash = HashFromTag(unique_tag ^ 0x02020202ULL);
    state->keyIDOwner = CKeyID(Uint160FromTag(unique_tag ^ 0x03030303ULL));
    state->keyIDVoting = CKeyID(Uint160FromTag(unique_tag ^ 0x04040404ULL));
    const CBLSSecretKey op_sk = MakeDeterministicBLSSecretKey(unique_tag ^ 0x05050505ULL);
    state->pubKeyOperator.Set(op_sk.GetPublicKey());
    state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
    if (!state->netInfo ||
        state->netInfo->AddEntry(NetInfoPurpose::CORE_P2P, AddressFromTag(unique_tag)) != NetInfoStatus::Success) {
        throw std::runtime_error("failed to create deterministic masternode netInfo");
    }

    if (mn_type == MnType::Evo) {
        state->platformNodeID = Uint160FromTag(unique_tag ^ 0xABABABABULL);
        state->platformP2PPort = static_cast<uint16_t>(10000 + (unique_tag % 50000));
        state->platformHTTPPort = static_cast<uint16_t>(11000 + (unique_tag % 50000));
    }

    auto dmn = std::make_shared<CDeterministicMN>(internal_id, mn_type);
    dmn->proTxHash = HashFromTag(unique_tag ^ 0x11111111ULL);
    dmn->collateralOutpoint = COutPoint(Txid::FromUint256(HashFromTag(unique_tag ^ 0x22222222ULL)), static_cast<uint32_t>(unique_tag % 8));
    dmn->nOperatorReward = static_cast<uint16_t>(unique_tag % 10000);
    dmn->pdmnState = state;
    return dmn;
}

inline std::vector<uint256> GetProTxHashes(const CDeterministicMNList& mn_list)
{
    std::vector<uint256> hashes;
    mn_list.ForEachMN(/*onlyValid=*/false, [&](const CDeterministicMN& dmn) { hashes.push_back(dmn.proTxHash); });
    return hashes;
}

#endif // BITCOIN_TEST_FUZZ_UTIL_DASH_H
