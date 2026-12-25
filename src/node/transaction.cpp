// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/validation.h>
#include <index/txindex.h>
#include <net.h>
#include <net_processing.h>
#include <node/blockstorage.h>
#include <txmempool.h>
#include <validation.h>
#include <validationinterface.h>
#include <node/context.h>
#include <node/transaction.h>
#include <util/translation.h>

#include <future>

namespace node {
static TransactionError HandleATMPError(const TxValidationState& state, std::string& err_string_out) {
    err_string_out = state.ToString();
    if (state.IsInvalid()) {
        if (state.GetResult() == TxValidationResult::TX_MISSING_INPUTS) {
            return TransactionError::MISSING_INPUTS;
        }
        return TransactionError::MEMPOOL_REJECTED;
    } else {
        return TransactionError::MEMPOOL_ERROR;
    }
}

TransactionError BroadcastTransaction(NodeContext& node, const CTransactionRef tx, bilingual_str& err_string, const CAmount& max_tx_fee, bool relay, bool wait_callback, bool bypass_limits)
{
    // BroadcastTransaction can be called by RPC or by the wallet.
    // chainman, mempool and peerman are initialized before the RPC server and wallet are started
    // and reset after the RPC sever and wallet are stopped.
    assert(node.chainman);
    assert(node.mempool);
    assert(node.peerman);

    std::promise<void> promise;
    Txid txid = tx->GetHash();
    bool callback_set = false;

    {
        LOCK(cs_main);

            // If the transaction is already confirmed in the chain, don't do anything
        // and return early.
        CCoinsViewCache &view = node.chainman->ActiveChainstate().CoinsTip();
        for (size_t o = 0; o < tx->vout.size(); o++) {
            const Coin& existingCoin = view.AccessCoin(COutPoint(txid, o));
            // IsSpent does not mean the coin is spent, it means the output does not exist.
            // So if the output does exist, then this transaction exists in the chain.
            if (!existingCoin.IsSpent()) return TransactionError::ALREADY_IN_CHAIN;
        }
        const auto mempool_tx = node.mempool->get(txid);
        // A version 2 asset unlock sharing a mempool entry's txid but carrying different quorum
        // signing info is a re-signed instance of that withdrawal and must reach the mempool,
        // which accepts it as an in-place refresh.
        const bool is_unlock_refresh{mempool_tx && IsAssetUnlockWithStableTxid(*tx) &&
                                     mempool_tx->GetWitnessHash() != tx->GetWitnessHash()};
        if (mempool_tx && !is_unlock_refresh) {
            // There's already a transaction in the mempool with this txid. Don't
            // try to submit this transaction to the mempool (since it'll be
            // rejected as a TX_CONFLICT), but do attempt to reannounce the mempool
            // transaction if relay=true.
            //
        } else {
            // Transaction is not already in the mempool.
            if (max_tx_fee > 0) {
                // First, call ATMP with test_accept and check the fee. If ATMP
                // fails here, return error immediately.
                const MempoolAcceptResult result = node.chainman->ProcessTransaction(tx, /*test_accept=*/true, bypass_limits);
            if (result.m_result_type != MempoolAcceptResult::ResultType::VALID) {
                return HandleATMPError(result.m_state, err_string.original);
            } else if (result.m_base_fees.value() > max_tx_fee) {
                return TransactionError::MAX_FEE_EXCEEDED;
            }
        }
        // Try to submit the transaction to the mempool.
        const MempoolAcceptResult result = node.chainman->ProcessTransaction(tx, /*test_accept=*/false, bypass_limits);
            if (result.m_result_type != MempoolAcceptResult::ResultType::VALID) {
                return HandleATMPError(result.m_state, err_string.original);
            }

            // Transaction was accepted to the mempool.

            if (relay) {
                // the mempool tracks locally submitted transactions to make a
                // best-effort of initial broadcast
                node.mempool->AddUnbroadcastTx(txid);
            }

            if (wait_callback && node.validation_signals) {
                // For transactions broadcast from outside the wallet, make sure
                // that the wallet has been notified of the transaction before
                // continuing.
                //
                // This prevents a race where a user might call sendrawtransaction
                // with a transaction to/from their wallet, immediately call some
                // wallet RPC, and get a stale result because callbacks have not
                // yet been processed.
                node.validation_signals->CallFunctionInValidationInterfaceQueue([&promise] {
                    promise.set_value();
                });
                callback_set = true;
            }
        }
    } // cs_main

    if (callback_set) {
        // Wait until Validation Interface clients have been notified of the
        // transaction entering the mempool.
        promise.get_future().wait();
    }

    if (relay) {
        node.peerman->RelayTransaction(txid);
    }

    return TransactionError::OK;
}

CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool, const uint256& hash, uint256& hashBlock, const BlockManager& blockman)
{
    return GetTransaction(block_index, mempool, hash, hashBlock, blockman, /*with_witnesses=*/false);
}

//! Whether a transaction may have a witness in a valid block: by its type, and where an input has no scriptSig
static bool MayHaveWitness(const CTransaction& tx)
{
    return TxMayHaveWitness(tx.nType) && std::ranges::any_of(tx.vin, [](const CTxIn& in) { return in.scriptSig.empty(); });
}

//! The transaction at `position` in the block of `index`, with the witness that the node stored for it
static CTransactionRef WithStoredWitness(const BlockManager& blockman, const CBlockIndex& index, size_t position, const CTransactionRef& tx)
{
    const auto pos{WITH_LOCK(::cs_main, return index.nStatus & BLOCK_HAVE_WITNESSES ? std::optional{index.GetWitnessPos()} : std::nullopt)};
    const auto entries{pos ? blockman.ReadWitnesses(*pos, index.GetBlockHash(), position, 1) : std::nullopt};
    if (!entries || entries->size() != 1 || entries->front().witnesses.size() != tx->vin.size()) return tx;
    CMutableTransaction mtx{*tx};
    for (size_t i{0}; i < mtx.vin.size(); ++i) mtx.vin[i].scriptWitness = entries->front().witnesses[i];
    return MakeTransactionRef(std::move(mtx));
}

CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool, const uint256& hash, uint256& hashBlock, const BlockManager& blockman, bool with_witnesses)
{
    if (mempool && !block_index) {
        CTransactionRef ptx = mempool->get(hash);
        if (ptx) return ptx;
    }
    const CBlockIndex* in_block{block_index};
    CTransactionRef indexed;
    if (g_txindex) {
        CTransactionRef tx;
        uint256 block_hash;
        if (g_txindex->FindTx(hash, block_hash, tx)) {
            if (!block_index || block_index->GetBlockHash() == block_hash) {
                // Don't return the transaction if the provided block hash doesn't match.
                // The case where a transaction appears in multiple blocks (e.g. reorgs or
                // BIP30) is handled by the block lookup below.
                hashBlock = block_hash;
                // The index holds the base form, of connected blocks: a transaction that may have a witness there is
                // read with the one stored for it
                if (!with_witnesses || !MayHaveWitness(*tx)) return tx;
                in_block = WITH_LOCK(::cs_main, const CBlockIndex* index{blockman.LookupBlockIndex(block_hash)};
                                     return index && (index->nStatus & BLOCK_HAVE_WITNESSES) ? index : nullptr);
                if (!in_block) return tx;
                indexed = tx;
            }
        }
    }
    if (in_block) {
        CBlock block;
        if (blockman.ReadBlockFromDisk(block, *in_block)) {
            for (size_t i{0}; i < block.vtx.size(); ++i) {
                if (block.vtx[i]->GetHash() == hash) {
                    hashBlock = in_block->GetBlockHash();
                    return with_witnesses ? WithStoredWitness(blockman, *in_block, i, block.vtx[i]) : block.vtx[i];
                }
            }
        }
    }
    return indexed;
}
} // namespace node
