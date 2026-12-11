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

    // The form of a copy follows from its inputs: a commitment to a witness without items is said
    // of the transaction, then a witness that is not the one an input commits to, then one left out
    const bool may_have_witness{!tx.IsCoinBase() && TxMayHaveWitness(tx.nType)};
    const CScript empty_commitment{WitnessCommitmentScript(CScriptWitness{})};
    const auto expected_form{[&](const CMutableTransaction& copy) {
        bool empty{false}, other{false}, left_out{false};
        for (const CTxIn& txin : copy.vin) {
            const bool has_witness{!txin.scriptWitness.IsNull()};
            empty |= txin.scriptSig == empty_commitment;
            other |= has_witness && txin.scriptSig != WitnessCommitmentScript(txin.scriptWitness);
            left_out |= !has_witness && txin.scriptSig.IsWitnessCommitment();
        }
        if (!may_have_witness) return copy.HasWitness() ? WitnessForm::MALFORMED : WitnessForm::COMPLETE;
        if (empty) return WitnessForm::EMPTY_COMMITMENT;
        if (other) return WitnessForm::MALFORMED;
        return left_out ? WitnessForm::STRIPPED : WitnessForm::COMPLETE;
    }};
    const WitnessForm expected{expected_form(*mtx)};
    const WitnessForm expected_stripped{expected_form(stripped)};
    assert(GetWitnessForm(tx) == expected);
    assert(GetWitnessForm(CTransaction{stripped}) == expected_stripped);

    // Before witnesses are active a transaction is refused for a witness and for nothing else
    TxValidationState inactive;
    assert(CheckTransactionWitness(tx, inactive, /*witness_active=*/false) == !tx.HasWitness());
    // Once they are, only a complete copy passes, and a copy that is not complete is never held against the id
    TxValidationState active;
    const bool passes{CheckTransactionWitness(tx, active, /*witness_active=*/true)};
    switch (GetWitnessForm(tx)) {
    case WitnessForm::COMPLETE:
        assert(passes || active.GetResult() == TxValidationResult::TX_CONSENSUS);
        break;
    case WitnessForm::STRIPPED:
        assert(!passes && active.GetResult() == TxValidationResult::TX_WITNESS_STRIPPED);
        break;
    case WitnessForm::MALFORMED:
        assert(!passes && active.GetResult() == TxValidationResult::TX_WITNESS_MUTATED);
        break;
    case WitnessForm::EMPTY_COMMITMENT:
        assert(!passes && active.GetResult() == TxValidationResult::TX_CONSENSUS);
        assert(active.GetRejectReason() == "bad-txns-witness-commitment-empty");
        break;
    }
    if (passes) assert(GetTransactionWeight(tx) <= MAX_TX_WEIGHT);
    for (const CTxIn& txin : tx.vin) {
        const unsigned int checks{CountWitnessLeafSigChecks(txin.scriptWitness)};
        assert(GetWitnessSigOpCount(txin.scriptWitness) ==
               checks + ::GetSerializeSize(txin.scriptWitness.stack) / WITNESS_BYTES_PER_SIGOP);
        if (txin.scriptWitness.stack.size() < 2) assert(checks == 0);
    }
}
