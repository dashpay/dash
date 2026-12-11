// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/fuzz.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <ios>
#include <optional>
#include <vector>

namespace {
//! The transaction at the start of the bytes, if there is one. `read` is cut down to the bytes it was read from.
std::optional<CMutableTransaction> ReadTransaction(Span<const uint8_t>& read, const TransactionSerParams& params)
{
    DataStream stream{read};
    CMutableTransaction tx;
    try {
        stream >> params(tx);
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
    read = read.first(read.size() - stream.size());
    return tx;
}

bool Equal(Span<const uint8_t> a, Span<const uint8_t> b) { return std::equal(a.begin(), a.end(), b.begin(), b.end()); }

template <typename T>
std::vector<uint8_t> Bytes(const T& obj)
{
    DataStream stream{};
    stream << obj;
    return {UCharCast(stream.data()), UCharCast(stream.data()) + stream.size()};
}
} // namespace

FUZZ_TARGET(witness_transaction)
{
    // The form without witnesses reads no witness, whatever the bytes, and is written as it was read
    Span<const uint8_t> read_base{buffer};
    if (const auto tx{ReadTransaction(read_base, TX_NO_WITNESS)}) {
        assert(!tx->HasWitness());
        assert(!CTransaction{*tx}.HasWitness());
        assert(Equal(Bytes(TX_NO_WITNESS(*tx)), read_base));
    }

    Span<const uint8_t> read{buffer};
    const auto mtx{ReadTransaction(read, TX_WITH_WITNESS)};
    if (!mtx) return;
    const CTransaction tx{*mtx};
    const std::vector<uint8_t> whole{Bytes(TX_WITH_WITNESS(tx))};
    const std::vector<uint8_t> base{Bytes(TX_NO_WITNESS(tx))};
    // No byte that was read is lost or changed when the transaction is written again
    assert(Equal(whole, read));
    assert(Bytes(tx) == base);
    assert(tx.GetTotalSize() == whole.size());
    assert(tx.HasWitness() == (whole != base));
    assert(GetTransactionWeight(tx) == static_cast<int64_t>((WITNESS_SCALE_FACTOR - 1) * base.size() + whole.size()));

    Span<const uint8_t> read_again{whole};
    const auto again{ReadTransaction(read_again, TX_WITH_WITNESS)};
    assert(again && read_again.size() == whole.size() && Bytes(TX_WITH_WITNESS(*again)) == whole);

    // A reader that bounds the witness bytes it takes reads exactly the transactions whose witnesses fit
    // (the count of an input without a witness is a byte of them)
    uint64_t witness_size{0};
    for (const CTxIn& txin : tx.vin) {
        witness_size += ::GetSerializeSize(txin.scriptWitness.stack);
    }
    if (tx.HasWitness()) {
        uint64_t budget{witness_size};
        Span<const uint8_t> read_bounded{whole};
        const auto bounded{ReadTransaction(read_bounded, {.allow_witness = true, .witness_budget = &budget})};
        assert(bounded && budget == 0 && Bytes(TX_WITH_WITNESS(*bounded)) == whole);
        budget = witness_size - 1;
        const auto over_bound{ReadTransaction(read_bounded, {.allow_witness = true, .witness_budget = &budget})};
        assert(!over_bound);
    }

    // A copy without its witnesses has the id of the transaction
    CMutableTransaction stripped{*mtx};
    for (CTxIn& txin : stripped.vin)
        txin.scriptWitness.SetNull();
    assert(stripped.GetHash() == tx.GetHash());
    assert(Bytes(TX_NO_WITNESS(stripped)) == base);

    const bool may_have_witness{!tx.IsCoinBase() && TxMayHaveWitness(tx.nType)};
    const bool commits{may_have_witness && std::any_of(tx.vin.begin(), tx.vin.end(), [](const CTxIn& txin) {
                           return txin.scriptSig.IsWitnessCommitment();
                       })};
    assert((GetWitnessForm(CTransaction{stripped}) == WitnessForm::COMPLETE) == !commits);
    if (GetWitnessForm(tx) == WitnessForm::COMPLETE && may_have_witness) {
        for (const CTxIn& txin : tx.vin) {
            assert(txin.scriptSig.IsWitnessCommitment() == !txin.scriptWitness.IsNull());
            if (!txin.scriptWitness.IsNull()) assert(txin.scriptSig == WitnessCommitmentScript(txin.scriptWitness));
        }
    }
}
