// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/fuzz.h>
#include <uint256.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <ios>
#include <optional>
#include <string>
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

    // A copy without its witnesses has the txid of the transaction, and the hash of its base form as wtxid
    CMutableTransaction stripped{*mtx};
    for (CTxIn& txin : stripped.vin)
        txin.scriptWitness.SetNull();
    const CTransaction stripped_tx{stripped};
    assert(stripped_tx.GetHash() == tx.GetHash());
    assert(stripped_tx.GetWitnessHash().ToUint256() == Hash(base));
    assert(Bytes(TX_NO_WITNESS(stripped)) == base);

    // The wtxid is the hash of the transaction as serialized with its witnesses
    assert(tx.GetWitnessHash().ToUint256() == Hash(whole));

    // The limits of witnesses and weight, judged from what was read
    bool within_witness_limits{true};
    for (const CTxIn& txin : tx.vin) {
        const auto& stack{txin.scriptWitness.stack};
        within_witness_limits &= ::GetSerializeSize(stack) <= MAX_WITNESS_SIZE &&
                                 std::all_of(stack.begin(), stack.end(), [](const auto& item) { return item.size() <= MAX_WITNESS_ITEM_SIZE; });
    }
    TxValidationState state;
    const bool passes{CheckTransactionWitness(tx, state)};
    if (!within_witness_limits) {
        assert(!passes && state.GetRejectReason() == "bad-witness-size");
    } else {
        assert(passes == (GetTransactionWeight(tx) <= MAX_TX_WEIGHT));
        assert(passes || state.GetRejectReason() == "bad-txns-overweight");
    }
    assert(passes || state.GetResult() == TxValidationResult::TX_CONSENSUS);

    for (const CTxIn& txin : tx.vin) {
        const auto& stack{txin.scriptWitness.stack};
        const unsigned int checks{CountWitnessLeafSigChecks(txin.scriptWitness)};
        assert(GetWitnessSigOpCount(txin.scriptWitness) == checks + ::GetSerializeSize(stack) / WITNESS_BYTES_PER_SIGOP);
        if (stack.size() < 2) {
            assert(checks == 0);
            continue;
        }
        // No more checks than bytes of a signature check in the leaf, and as many where no byte pushes data
        const auto& leaf{stack[stack.size() - 2]};
        const auto is_check{[](uint8_t op) { return op == OP_CHECKSIG || op == OP_CHECKSIGVERIFY || (op >= 0xbc && op <= 0xbf); }};
        const auto check_bytes{static_cast<unsigned int>(std::count_if(leaf.begin(), leaf.end(), is_check))};
        assert(checks <= check_bytes);
        if (std::none_of(leaf.begin(), leaf.end(), [](uint8_t op) { return op >= 0x01 && op <= OP_PUSHDATA4; })) {
            assert(checks == check_bytes);
        }
    }
}

FUZZ_TARGET(witness_entry)
{
    // An entry of a block's witnesses is written as it was read, is never a count of empty witnesses,
    // and a reader that bounds witness bytes is charged exactly what the entry serializes to
    DataStream stream{buffer};
    TxWitnessEntry entry;
    try {
        stream >> entry;
    } catch (const std::ios_base::failure&) {
        return;
    }
    const Span<const uint8_t> read{Span{buffer}.first(buffer.size() - stream.size())};
    assert(Equal(Bytes(entry), read));
    assert(entry.witnesses.empty() ||
           std::any_of(entry.witnesses.begin(), entry.witnesses.end(), [](const CScriptWitness& w) { return !w.IsNull(); }));
    assert(std::all_of(entry.witnesses.begin(), entry.witnesses.end(),
                       [](const CScriptWitness& w) { return w.stack.size() <= MAX_WITNESS_ITEMS; }));

    const uint64_t entry_size{::GetSerializeSize(entry)};
    const auto read_bounded{[&read](uint64_t& budget) {
        DataStream again{read};
        const TransactionSerParams params{.allow_witness = true, .witness_budget = &budget};
        ParamsStream bounded{again, params};
        try {
            TxWitnessEntry out;
            bounded >> out;
        } catch (const std::ios_base::failure&) {
            return false;
        }
        return true;
    }};
    uint64_t budget{entry_size};
    assert(read_bounded(budget) && budget == 0);
    budget = entry_size - 1;
    assert(!read_bounded(budget));
}
