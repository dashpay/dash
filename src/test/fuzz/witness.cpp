// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <algorithm>
#include <cassert>
#include <ios>
#include <optional>
#include <vector>

namespace {

void initialize_witness()
{
    SetTxWitnessKnown(true);
}

std::optional<CMutableTransaction> ReadTransaction(Span<const uint8_t> bytes, const TransactionSerParams& params)
{
    DataStream stream{bytes};
    CMutableTransaction tx;
    try {
        stream >> params(tx);
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
    return tx;
}

template <typename T>
std::vector<uint8_t> Bytes(const T& obj)
{
    DataStream stream{};
    stream << obj;
    return {UCharCast(stream.data()), UCharCast(stream.data()) + stream.size()};
}

void CheckWitnessTransaction(const CMutableTransaction& mtx)
{
    const CTransaction tx{mtx};
    const std::vector<uint8_t> whole{Bytes(TX_WITH_WITNESS(tx))};
    const std::vector<uint8_t> base{Bytes(TX_NO_WITNESS(tx))};
    assert(tx.GetTotalSize() == whole.size());
    assert(tx.GetBaseSize() == base.size());
    assert(tx.HasWitness() == (whole != base));
    assert(GetTransactionWeight(tx) == static_cast<int64_t>(3 * base.size() + whole.size()));
    assert(GetVirtualTransactionSize(tx) * WITNESS_SCALE_FACTOR >= GetTransactionWeight(tx));

    // What was written is read back as the same transaction
    const auto again{ReadTransaction(whole, TX_WITH_WITNESS)};
    assert(again && Bytes(TX_WITH_WITNESS(*again)) == whole);

    // A copy without its witnesses is the same transaction to everything that names it
    CMutableTransaction stripped{mtx};
    for (CTxIn& txin : stripped.vin) txin.scriptWitness.SetNull();
    assert(stripped.GetHash() == tx.GetHash());
    assert(Bytes(TX_NO_WITNESS(stripped)) == base);
    const auto from_base{ReadTransaction(base, TX_WITH_WITNESS)};
    if (from_base) assert(from_base->GetHash() == tx.GetHash());

    const WitnessForm form{GetWitnessForm(tx)};
    const bool commits{!tx.IsCoinBase() && std::any_of(tx.vin.begin(), tx.vin.end(), [](const CTxIn& txin) { return txin.scriptSig.IsWitnessCommitment(); })};
    assert(GetWitnessForm(CTransaction{stripped}) == (commits ? WitnessForm::STRIPPED : WitnessForm::COMPLETE));
    if (form == WitnessForm::COMPLETE && !tx.IsCoinBase()) {
        assert(tx.HasWitness() == commits);
        for (const CTxIn& txin : tx.vin) {
            assert(txin.scriptSig.IsWitnessCommitment() == !txin.scriptWitness.IsNull());
            if (!txin.scriptWitness.IsNull()) assert(txin.scriptSig == WitnessCommitmentScript(txin.scriptWitness));
        }
    }
    if (!commits) assert(form != WitnessForm::STRIPPED);
}

} // namespace

FUZZ_TARGET(witness_transaction, .init = initialize_witness)
{
    if (const auto tx{ReadTransaction(buffer, TX_WITH_WITNESS)}) CheckWitnessTransaction(*tx);
    // The form without witnesses reads no witness, whatever the bytes
    if (const auto tx{ReadTransaction(buffer, TX_NO_WITNESS)}) {
        for (const CTxIn& txin : tx->vin) assert(txin.scriptWitness.IsNull());
        assert(!CTransaction{*tx}.HasWitness());
    }
}

FUZZ_TARGET(witness_transaction_unknown_chain)
{
    // A chain that has no schedule for witnesses reads every transaction as it always did
    SetTxWitnessKnown(false);
    const auto with{ReadTransaction(buffer, TX_WITH_WITNESS)};
    const auto without{ReadTransaction(buffer, TX_NO_WITNESS)};
    assert(with.has_value() == without.has_value());
    if (with) {
        assert(!CTransaction{*with}.HasWitness());
        assert(Bytes(TX_WITH_WITNESS(*with)) == Bytes(TX_NO_WITNESS(*without)));
    }
    SetTxWitnessKnown(true);
}

FUZZ_TARGET(witness_block, .init = initialize_witness)
{
    DataStream stream{buffer};
    CBlock block;
    try {
        stream >> TX_WITH_WITNESS(block);
    } catch (const std::ios_base::failure&) {
        return;
    }
    const size_t base_size{::GetSerializeSize(TX_NO_WITNESS(block))};
    const size_t total_size{::GetSerializeSize(TX_WITH_WITNESS(block))};
    assert(total_size >= base_size);
    assert(GetBlockWeight(block) == static_cast<int64_t>(3 * base_size + total_size));
    assert(GetBlockWitnessSize(block) == static_cast<int64_t>(total_size - base_size));
}
