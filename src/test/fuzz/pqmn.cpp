// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/validation.h>
#include <evo/dmnstate.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <pqmn/keys.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>

#include <cassert>
#include <ios>
#include <vector>

namespace {
template <typename T>
std::optional<T> Decode(Span<const uint8_t> bytes)
{
    try {
        DataStream ds{bytes};
        T obj;
        ds >> obj;
        return obj;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

template <typename T>
std::vector<uint8_t> Encode(const T& obj)
{
    DataStream ds{};
    ds << obj;
    return {UCharCast(ds.data()), UCharCast(ds.data()) + ds.size()};
}

//! What was read is written as it was read, and read again is the same
template <typename T>
void RoundTrip(Span<const uint8_t> bytes)
{
    const auto obj{Decode<T>(bytes)};
    if (!obj) return;
    const auto encoded{Encode(*obj)};
    const auto again{Decode<T>(encoded)};
    assert(again);
    assert(Encode(*again) == encoded);
}
} // namespace

FUZZ_TARGET(pqmn_key_entry_and_auth)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const uint256 chain_id{ConsumeUInt256(provider)};
    const uint256 anchor{ConsumeUInt256(provider)};
    const auto bytes{provider.ConsumeRemainingBytes<uint8_t>()};
    if (const auto entry{Decode<pqmn::CKeyEntry>(bytes)}) {
        if (entry->IsWellFormed()) {
            (void)entry->GetKeyId();
            (void)entry->VerifyPop(chain_id, pqmn::Anchor::PROTX, anchor);
            (void)entry->VerifyPop(chain_id, pqmn::Anchor::REGISTRATION, anchor);
        }
        assert(pqmn::AreKeyEntriesWellFormed({*entry}) == entry->IsWellFormed());
    }
    if (const auto auth{Decode<pqmn::CAuth>(bytes)}) {
        for (const pqmn::Role role : {pqmn::Role::OWNER, pqmn::Role::VOTING, pqmn::Role::OPERATOR}) {
            (void)auth->Verify(role, *pqmn::KeyId(role, auth->pubKey), anchor);
            (void)pqmn::Verify(role, auth->pubKey, anchor, auth->sig);
        }
    }
    RoundTrip<pqmn::CKeyEntry>(bytes);
    RoundTrip<pqmn::CAuth>(bytes);
    RoundTrip<pqmn::CMnState>(bytes);
}

FUZZ_TARGET(pqmn_verify)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const auto role{provider.PickValueInArray({pqmn::Role::OWNER, pqmn::Role::VOTING, pqmn::Role::OPERATOR})};
    const uint256 message{ConsumeUInt256(provider)};
    if (provider.ConsumeBool()) {
        // A key and a signature of the right sizes that nobody made: the verifier reads them and
        // refuses at its first check
        std::vector<uint8_t> pubkey{provider.ConsumeBytes<uint8_t>(*pqmn::RolePubKeySize(role))};
        pubkey.resize(*pqmn::RolePubKeySize(role));
        std::vector<uint8_t> sig{provider.ConsumeRemainingBytes<uint8_t>()};
        sig.resize(*pqmn::RoleSigSize(role));
        (void)pqmn::Verify(role, pubkey, message, sig);
        return;
    }
    // A signature that is valid, and then changed in a few places: this is what reaches the
    // verifier's later checks (the hint, the norm of the response, the challenge)
    std::vector<uint8_t> seed{provider.ConsumeBytes<uint8_t>(32)};
    seed.resize(32);
    const auto key{pqmn::CSecretKey::FromSeed(role, seed)};
    assert(key.has_value());
    std::vector<uint8_t> pubkey{key->PubKey()};
    std::vector<uint8_t> sig;
    assert(key->Sign(message, sig));
    assert(pqmn::Verify(role, pubkey, message, sig));

    const std::vector<uint8_t> valid_sig{sig};
    const std::vector<uint8_t> valid_pubkey{pubkey};
    uint256 changed_message{message};
    LIMITED_WHILE(provider.remaining_bytes() > 0, 16)
    {
        const uint8_t mask{provider.ConsumeIntegral<uint8_t>()};
        switch (provider.ConsumeIntegralInRange<int>(0, 2)) {
        case 0:
            sig[provider.ConsumeIntegralInRange<size_t>(0, sig.size() - 1)] ^= mask;
            break;
        case 1:
            pubkey[provider.ConsumeIntegralInRange<size_t>(0, pubkey.size() - 1)] ^= mask;
            break;
        case 2:
            changed_message.data()[provider.ConsumeIntegralInRange<size_t>(0, uint256::size() - 1)] ^= mask;
            break;
        }
    }
    const bool verified{pqmn::Verify(role, pubkey, changed_message, sig)};
    // One signature is valid for a key and a message, and no other encoding of it is
    if (verified) assert(sig == valid_sig && pubkey == valid_pubkey && changed_message == message);
    if (sig == valid_sig && pubkey == valid_pubkey && changed_message == message) assert(verified);
}

FUZZ_TARGET(pqmn_provider_payloads)
{
    const Span<const uint8_t> bytes{buffer};
    if (const auto ptx{Decode<CProUpPqTx>(bytes)}) {
        TxValidationState state;
        (void)ptx->IsTriviallyValid(state);
        (void)ptx->ToString();
        (void)::SerializeSigHash(*ptx);
    }
    RoundTrip<CProUpPqTx>(bytes);
    // The payloads that can end in a lattice section
    RoundTrip<CProRegTx>(bytes);
    RoundTrip<CProUpServTx>(bytes);
    RoundTrip<CProUpRegTx>(bytes);
    RoundTrip<CProUpRevTx>(bytes);
    RoundTrip<CDeterministicMNState>(bytes);
    // As a transaction's payload, which is how every node meets them
    CMutableTransaction mtx;
    mtx.nVersion = 3;
    mtx.nType = TRANSACTION_PROVIDER_UPDATE_PQ;
    mtx.vExtraPayload.assign(bytes.begin(), bytes.end());
    (void)GetTxPayload<CProUpPqTx>(CTransaction{mtx});
    mtx.nType = TRANSACTION_PROVIDER_REGISTER;
    (void)GetTxPayload<CProRegTx>(CTransaction{mtx});
}
