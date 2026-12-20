// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <dbwrapper.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <instantsend/db.h>
#include <instantsend/lock.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util_dash.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/fs.h>

#include <cassert>
#include <cstdint>
#include <functional>
#include <ios>
#include <memory>
#include <optional>
#include <stddef.h>
#include <utility>
#include <vector>

namespace {

void initialize_instantsend_dash() { SelectParams(ChainType::REGTEST); }

std::pair<instantsend::InstantSendLockPtr, CTransactionRef> MakeStructuredLock(FuzzedDataProvider& fuzzed_data_provider,
                                                                               const std::vector<uint256>& txid_pool)
{
    auto lock = std::make_shared<instantsend::InstantSendLock>();
    lock->nVersion = fuzzed_data_provider.ConsumeBool() ? instantsend::InstantSendLock::CURRENT_VERSION
                                                        : fuzzed_data_provider.ConsumeIntegral<uint8_t>();
    CMutableTransaction mtx;
    const size_t num_inputs = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 4);
    for (size_t i = 0; i < num_inputs; ++i) {
        const uint256 prev_txid = (!txid_pool.empty() && fuzzed_data_provider.ConsumeBool())
                                      ? txid_pool[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, txid_pool.size() - 1)]
                                      : HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 16));
        const uint32_t vout = fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, 3);
        const COutPoint op(Txid::FromUint256(prev_txid), vout);
        lock->inputs.push_back(op);
        mtx.vin.emplace_back(op);
    }
    const uint64_t salt = fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 32);
    mtx.vout.emplace_back(static_cast<CAmount>(salt) * (COIN / 10), CScript() << OP_TRUE);
    const CTransactionRef tx = MakeTransactionRef(std::move(mtx));
    lock->txid = tx->GetHash();
    lock->cycleHash = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 8));
    return {std::move(lock), tx};
}

} // namespace

FUZZ_TARGET(instantsend_lock_and_db, .init = initialize_instantsend_dash)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    // 1. Raw InstantSendLock deserialization + TriviallyValid / GetRequestId
    {
        const auto raw = ConsumeRandomLengthByteVector(fuzzed_data_provider, 2048);
        DataStream ds{raw};
        instantsend::InstantSendLock islock;
        try {
            ds >> islock;
            const bool valid = islock.TriviallyValid();
            (void)islock.GetRequestId();
            if (valid) {
                assert(!islock.txid.IsNull());
                assert(!islock.inputs.empty());
                assert(islock.inputs.size() <= instantsend::InstantSendLock::MAX_INPUTS);
            }
        } catch (const std::ios_base::failure&) {
        }
    }

    // 2. GetLockInputs / HasLockInputs on fuzzed transactions
    {
        const CMutableTransaction mtx = ConsumeTransaction(fuzzed_data_provider, std::nullopt, 4, 4);
        const CTransaction tx(mtx);
        const bool has = instantsend::HasLockInputs(tx);
        const auto inputs = instantsend::GetLockInputs(tx);
        if (!tx.IsCoinBase()) {
            assert(has == !inputs.empty());
        }
    }

    // 3. Stateful in-memory CInstantSendDb lifecycle (insert, mine, confirm, archive, chain-remove, cache coherence)
    instantsend::CInstantSendDb isdb(util::DbWrapperParams{.path = {}, .memory = true, .wipe = true});
    std::vector<uint256> lock_hashes;
    std::vector<uint256> txids;
    std::vector<instantsend::InstantSendLockPtr> locks;
    std::vector<CTransactionRef> locked_txs;

    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 32)
    {
        switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 6)) {
        case 0: {
            // Write a new trivially-valid lock
            auto [lock, locked_tx] = MakeStructuredLock(fuzzed_data_provider, txids);
            if (!lock->TriviallyValid()) break;
            const uint256 hash = ::SerializeHash(*lock);
            if (isdb.KnownInstantSendLock(hash)) break;
            // Avoid writing conflicting txid/outpoint directly without removing old one first
            if (isdb.GetInstantSendLockByTxid(lock->txid)) break;
            bool outpoint_busy{false};
            for (const auto& op : lock->inputs) {
                if (isdb.GetInstantSendLockByInput(op)) {
                    outpoint_busy = true;
                    break;
                }
            }
            if (outpoint_busy) break;

            isdb.WriteNewInstantSendLock(hash, lock, /*nHeight=*/0);
            assert(isdb.KnownInstantSendLock(hash));
            const auto by_hash = isdb.GetInstantSendLockByHash(hash, /*use_cache=*/true);
            const auto by_hash_nocache = isdb.GetInstantSendLockByHash(hash, /*use_cache=*/false);
            assert(by_hash && by_hash_nocache && by_hash->txid == lock->txid && by_hash_nocache->txid == lock->txid);
            const auto by_txid = isdb.GetInstantSendLockByTxid(lock->txid);
            assert(by_txid && by_txid->txid == lock->txid);
            for (const auto& op : lock->inputs) {
                const auto by_in = isdb.GetInstantSendLockByInput(op);
                assert(by_in && by_in->txid == lock->txid);
            }
            lock_hashes.push_back(hash);
            txids.push_back(lock->txid);
            locks.push_back(std::move(lock));
            locked_txs.push_back(std::move(locked_tx));
            break;
        }
        case 1: {
            // Mark an existing lock mined at some height
            if (lock_hashes.empty()) break;
            const size_t idx = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, lock_hashes.size() - 1);
            const int height = fuzzed_data_provider.ConsumeIntegralInRange<int>(1, 50);
            isdb.WriteInstantSendLockMined(lock_hashes[idx], height);
            break;
        }
        case 2: {
            // Remove confirmed locks up to a height
            const int height = fuzzed_data_provider.ConsumeIntegralInRange<int>(1, 50);
            (void)isdb.RemoveConfirmedInstantSendLocks(height);
            break;
        }
        case 3: {
            // Remove archived locks
            const int height = fuzzed_data_provider.ConsumeIntegralInRange<int>(1, 60);
            isdb.RemoveArchivedInstantSendLocks(height);
            break;
        }
        case 4: {
            // Remove chained locks descending from an existing lock
            if (lock_hashes.empty()) break;
            const size_t idx = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, lock_hashes.size() - 1);
            const int height = fuzzed_data_provider.ConsumeIntegralInRange<int>(1, 50);
            (void)isdb.RemoveChainedInstantSendLocks(lock_hashes[idx], *locks[idx], height);
            break;
        }
        case 5: {
            // Negative & positive lookup queries (exercises negative-cache separation)
            const uint256 query_txid = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 40));
            (void)isdb.GetInstantSendLockHashByTxid(query_txid);
            (void)isdb.GetInstantSendLockByTxid(query_txid);
            const COutPoint query_op(Txid::FromUint256(query_txid), fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, 3));
            (void)isdb.GetInstantSendLockByInput(query_op);
            (void)isdb.GetInstantSendLockCount();
            break;
        }
        case 6: {
            // Connect / disconnect a synthetic block containing a subset of locked txs
            auto block = std::make_shared<CBlock>();
            CMutableTransaction coinbase;
            coinbase.vin.resize(1);
            coinbase.vout.emplace_back(500 * COIN, CScript() << OP_TRUE);
            block->vtx.push_back(MakeTransactionRef(std::move(coinbase)));
            if (!locked_txs.empty()) {
                const size_t idx = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, locked_txs.size() - 1);
                block->vtx.push_back(locked_txs[idx]);
            }
            CBlockIndex bidx;
            bidx.nHeight = fuzzed_data_provider.ConsumeIntegralInRange<int>(1, 50);
            if (fuzzed_data_provider.ConsumeBool()) {
                isdb.WriteBlockInstantSendLocks(block, &bidx);
            } else {
                isdb.RemoveBlockInstantSendLocks(block, &bidx);
            }
            break;
        }
        }
    }
}
