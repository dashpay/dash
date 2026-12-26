// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/validation.h>
#include <evo/dmnstate.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <hash.h>
#include <pqmn/keys.h>
#include <pqmn/signing.h>
#include <primitives/transaction.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>

#include <cassert>
#include <initializer_list>
#include <ios>
#include <optional>
#include <stdint.h>
#include <string>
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
            (void)pqmn::VerifyPop(*entry, chain_id, pqmn::Anchor::PROTX, anchor);
            (void)pqmn::VerifyPop(*entry, chain_id, pqmn::Anchor::REGISTRATION, anchor);
        }
        assert(pqmn::AreKeyEntriesWellFormed({*entry}) == entry->IsWellFormed());
    }
    if (const auto auth{Decode<pqmn::CAuth>(bytes)}) {
        for (const pqmn::Role role : {pqmn::Role::OWNER, pqmn::Role::VOTING, pqmn::Role::OPERATOR}) {
            (void)pqmn::VerifyAuth(*auth, role, *pqmn::KeyId(role, auth->pubKey), anchor);
            (void)pqmn::Verify(role, auth->pubKey, anchor, auth->sig);
        }
    }
    RoundTrip<pqmn::CKeyEntry>(bytes);
    RoundTrip<pqmn::CAuth>(bytes);
    RoundTrip<pqmn::CMnState>(bytes);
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
