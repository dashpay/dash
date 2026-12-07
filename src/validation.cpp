// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <validation.h>

#include <arith_uint256.h>
#include <bls/bls.h>
#include <bls/bls24_enabled.h>
#include <chain.h>
#include <chainparams.h>
#include <checkqueue.h>
#include <clientversion.h>
#include <common/args.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <crypto/common.h>
#include <cuckoocache.h>
#include <flatfile.h>
#include <hash.h>
#include <kernel/chain.h>
#include <kernel/chainparams.h>
#include <kernel/coinstats.h>
#include <kernel/disconnected_transactions.h>
#include <kernel/mempool_entry.h>
#include <kernel/messagestartchars.h>
#include <kernel/notifications_interface.h>
#include <logging.h>
#include <logging/timer.h>
#include <node/blockstorage.h>
#include <node/utxo_snapshot.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <pow.h>
#include <pqmn/keys.h>
#include <pqsig/pqscript.h>
#include <pqsig/rules.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/sigcache.h>
#include <script/solver.h>
#include <tinyformat.h>
#include <txdb.h>
#include <txmempool.h>
#include <uint256.h>
#include <undo.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/hasher.h>
#include <util/result.h>
#include <util/signalinterrupt.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <util/trace.h>
#include <util/translation.h>
#include <util/zstd.h>
#include <validationinterface.h>
#include <warnings.h>

#include <chainlock/chainlock.h>
#include <evo/assetlocktx.h>
#include <evo/cbtx.h>
#include <evo/creditpool.h>
#include <evo/deterministicmns.h>
#include <evo/evochainstate.h>
#include <evo/evodb.h>
#include <evo/mnhftx.h>
#include <evo/snapshot.h>
#include <evo/snapshot_types.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <key_io.h>
#include <masternode/payments.h>
#include <masternode/sync.h>
#include <stats/client.h>
#include <util/std23.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <cmath>
#include <deque>
#include <exception>
#include <numeric>
#include <optional>
#include <ranges>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>

using kernel::CCoinsStats;
using kernel::CoinStatsHashType;
using kernel::ComputeUTXOStats;
using kernel::Notifications;

using fsbridge::FopenFn;
using node::BLOCK_RECORD_COMPRESSED;
using node::BLOCK_RECORD_SIZE_MASK;
using node::BlockManager;
using node::BlockMap;
using node::CBlockIndexHeightOnlyComparator;
using node::CBlockIndexWorkComparator;
using node::fReindex;
using node::SnapshotMetadata;

/** Time to wait between writing blocks/block index to disk. */
static constexpr std::chrono::hours DATABASE_WRITE_INTERVAL{1};
/** Time to wait between flushing chainstate to disk. */
static constexpr std::chrono::hours DATABASE_FLUSH_INTERVAL{24};
/** Maximum age of our tip for us to be considered current for fee estimation */
static constexpr std::chrono::hours MAX_FEE_ESTIMATION_TIP_AGE{3};
const std::vector<std::string> CHECKLEVEL_DOC {
    "level 0 reads the blocks from disk",
    "level 1 verifies block validity",
    "level 2 verifies undo data",
    "level 3 checks disconnection of tip blocks",
    "level 4 tries to reconnect the blocks",
    "each level includes the checks of the previous levels",
};
/** The number of blocks to keep below the deepest prune lock.
 *  There is nothing special about this number. It is higher than what we
 *  expect to see in regular mainnet reorgs, but not so high that it would
 *  noticeably interfere with the pruning mechanism.
 * */
static constexpr int PRUNE_LOCK_BUFFER{10};

GlobalMutex g_best_block_mutex;
std::condition_variable g_best_block_cv;
uint256 g_best_block;

const CBlockIndex* Chainstate::FindForkInGlobalIndex(const CBlockLocator& locator) const
{
    AssertLockHeld(cs_main);

    // Find the latest block common to locator and chain - we expect that
    // locator.vHave is sorted descending by height.
    for (const uint256& hash : locator.vHave) {
        const CBlockIndex* pindex{m_blockman.LookupBlockIndex(hash)};
        if (pindex) {
            if (m_chain.Contains(pindex)) {
                return pindex;
            }
        }
    }
    return m_chain.Genesis();
}

bool CheckInputScripts(const CTransaction& tx, TxValidationState& state,
                       const CCoinsViewCache& inputs, unsigned int flags, bool cacheSigStore,
                       bool cacheFullScriptStore, PrecomputedTransactionData& txdata,
                       std::vector<CScriptCheck>* pvChecks = nullptr, const EcdsaFreeze* freeze = nullptr,
                       std::vector<COutPoint>* ecdsa_only_large_inputs = nullptr)
                       EXCLUSIVE_LOCKS_REQUIRED(cs_main);

bool CheckFinalTxAtTip(const CBlockIndex& active_chain_tip, const CTransaction& tx)
{
    AssertLockHeld(cs_main);

    // CheckFinalTxAtTip() uses active_chain_tip.Height()+1 to evaluate
    // nLockTime because when IsFinalTx() is called within
    // AcceptBlock(), the height of the block *being*
    // evaluated is what is used. Thus if we want to know if a
    // transaction can be part of the *next* block, we need to call
    // IsFinalTx() with one more than active_chain_tip.Height().
    const int nBlockHeight = active_chain_tip.nHeight + 1;

    // BIP113 requires that time-locked transactions have nLockTime set to
    // less than the median time of the previous block they're contained in.
    // When the next block is created its previous block will be the current
    // chain tip, so we use that to calculate the median time passed to
    // IsFinalTx().
    const int64_t nBlockTime{active_chain_tip.GetMedianTimePast()};

    return IsFinalTx(tx, nBlockHeight, nBlockTime);
}

namespace {
/**
 * A helper which calculates heights of inputs of a given transaction.
 *
 * @param[in] tip    The current chain tip. If an input belongs to a mempool
 *                   transaction, we assume it will be confirmed in the next block.
 * @param[in] coins  Any CCoinsView that provides access to the relevant coins.
 * @param[in] tx     The transaction being evaluated.
 *
 * @returns A vector of input heights or nullopt, in case of an error.
 */
std::optional<std::vector<int>> CalculatePrevHeights(
    const CBlockIndex& tip,
    const CCoinsView& coins,
    const CTransaction& tx)
{
    std::vector<int> prev_heights;
    prev_heights.resize(tx.vin.size());
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const CTxIn& txin = tx.vin[i];
        Coin coin;
        if (!coins.GetCoin(txin.prevout, coin)) {
            LogPrintf("ERROR: %s: Missing input %d in transaction \'%s\'\n", __func__, i, tx.GetHash().GetHex());
            return std::nullopt;
        }
        if (coin.nHeight == MEMPOOL_HEIGHT) {
            // Assume all mempool transaction confirm in the next block.
            prev_heights[i] = tip.nHeight + 1;
        } else {
            prev_heights[i] = coin.nHeight;
        }
    }
    return prev_heights;
}
} // namespace

std::optional<LockPoints> CalculateLockPointsAtTip(
    CBlockIndex* tip,
    const CCoinsView& coins_view,
    const CTransaction& tx)
{
    assert(tip);

    auto prev_heights{CalculatePrevHeights(*tip, coins_view, tx)};
    if (!prev_heights.has_value()) return std::nullopt;

    CBlockIndex next_tip;
    next_tip.pprev = tip;
    // When SequenceLocks() is called within ConnectBlock(), the height
    // of the block *being* evaluated is what is used.
    // Thus if we want to know if a transaction can be part of the
    // *next* block, we need to use one more than active_chainstate.m_chain.Height()
    next_tip.nHeight = tip->nHeight + 1;
    const auto [min_height, min_time] = CalculateSequenceLocks(tx, STANDARD_LOCKTIME_VERIFY_FLAGS, prev_heights.value(), next_tip);

    // Also store the hash of the block with the highest height of
    // all the blocks which have sequence locked prevouts.
    // This hash needs to still be on the chain
    // for these LockPoint calculations to be valid
    // Note: It is impossible to correctly calculate a maxInputBlock
    // if any of the sequence locked inputs depend on unconfirmed txs,
    // except in the special case where the relative lock time/height
    // is 0, which is equivalent to no sequence lock. Since we assume
    // input height of tip+1 for mempool txs and test the resulting
    // min_height and min_time from CalculateSequenceLocks against tip+1.
    int max_input_height{0};
    for (const int height : prev_heights.value()) {
        // Can ignore mempool inputs since we'll fail if they had non-zero locks
        if (height != next_tip.nHeight) {
            max_input_height = std::max(max_input_height, height);
        }
    }

    // tip->GetAncestor(max_input_height) should never return a nullptr
    // because max_input_height is always less than the tip height.
    // It would, however, be a bad bug to continue execution, since a
    // LockPoints object with the maxInputBlock member set to nullptr
    // signifies no relative lock time.
    return LockPoints{min_height, min_time, Assert(tip->GetAncestor(max_input_height))};
}

bool CheckSequenceLocksAtTip(CBlockIndex* tip,
                             const LockPoints& lock_points)
{
    assert(tip != nullptr);

    CBlockIndex index;
    index.pprev = tip;
    // CheckSequenceLocksAtTip() uses active_chainstate.m_chain.Height()+1 to evaluate
    // height based locks because when SequenceLocks() is called within
    // ConnectBlock(), the height of the block *being*
    // evaluated is what is used.
    // Thus if we want to know if a transaction can be part of the
    // *next* block, we need to use one more than active_chainstate.m_chain.Height()
    index.nHeight = tip->nHeight + 1;

    return EvaluateSequenceLocks(index, {lock_points.height, lock_points.time});
}

bool GetUTXOCoin(Chainstate& active_chainstate, const COutPoint& outpoint, Coin& coin)
{
    LOCK(cs_main);
    if (!active_chainstate.CoinsTip().GetCoin(outpoint, coin))
        return false;
    if (coin.IsSpent())
        return false;
    return true;
}

int GetUTXOHeight(Chainstate& active_chainstate, const COutPoint& outpoint)
{
    // -1 means UTXO is yet unknown or already spent
    Coin coin;
    return GetUTXOCoin(active_chainstate, outpoint, coin) ? coin.nHeight : -1;
}

int GetUTXOConfirmations(Chainstate& active_chainstate, const COutPoint& outpoint)
{
    // -1 means UTXO is yet unknown or already spent
    LOCK(cs_main);
    int nPrevoutHeight = GetUTXOHeight(active_chainstate, outpoint);
    return (nPrevoutHeight > -1 && active_chainstate.m_chain.Tip()) ? active_chainstate.m_chain.Height() - nPrevoutHeight + 1 : -1;
}

/** `pqmn_active`: whether DEPLOYMENT_PQAI is active for the block after pindexPrev. Until it is,
 *  special transaction type 19 is an unknown type and no payload is larger than it ever was. */
static bool ContextualCheckTransaction(const CTransaction& tx, TxValidationState& state, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev, bool pqmn_active)
{
    bool fDIP0001Active_context = DeploymentActiveAfter(pindexPrev, consensusParams, Consensus::DEPLOYMENT_DIP0001);
    bool fDIP0003Active_context = DeploymentActiveAfter(pindexPrev, consensusParams, Consensus::DEPLOYMENT_DIP0003);

    // CheckBlock() is told whether the deployment is active for the block. The limit is here
    // as well for the callers that have no block (the mempool)
    if (!pqmn_active && tx.vExtraPayload.size() > MAX_TX_EXTRA_PAYLOAD) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-payload-oversize");
    }

    if (fDIP0003Active_context) {
        // check version 3 transaction types
        if (tx.IsSpecialTxVersion()) {
            if (tx.nType != TRANSACTION_NORMAL &&
                tx.nType != TRANSACTION_PROVIDER_REGISTER &&
                tx.nType != TRANSACTION_PROVIDER_UPDATE_SERVICE &&
                tx.nType != TRANSACTION_PROVIDER_UPDATE_REGISTRAR &&
                tx.nType != TRANSACTION_PROVIDER_UPDATE_REVOKE &&
                tx.nType != TRANSACTION_COINBASE &&
                tx.nType != TRANSACTION_QUORUM_COMMITMENT &&
                tx.nType != TRANSACTION_MNHF_SIGNAL &&
                tx.nType != TRANSACTION_ASSET_LOCK &&
                tx.nType != TRANSACTION_ASSET_UNLOCK &&
                tx.nType != TRANSACTION_PROVIDER_DISSOLVE &&
                tx.nType != TRANSACTION_PROVIDER_UPDATE_SHARE &&
                tx.nType != TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR &&
                !(pqmn_active && tx.nType == TRANSACTION_PROVIDER_UPDATE_PQ)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-type");
            }
            if (tx.IsCoinBase() && tx.nType != TRANSACTION_COINBASE)
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-cb-type");
        } else if (tx.nType != TRANSACTION_NORMAL) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-type");
        }
        // Releases that sign-extended nVersion over nType re-serialized a negative nVersion with nType 0xffff,
        // so a block carrying one was accepted only by the peers that received the miner's own bytes
        if (tx.nVersion < 0) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-version");
        }
    }

    // Size limits
    if (fDIP0001Active_context && ::GetSerializeSize(TX_NO_WITNESS(tx)) > MAX_TX_BASE_SIZE)
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-oversize");

    return true;
}

/**
 * The rules about the witnesses of a transaction that need to know whether witnesses are
 * active for the block it would be in, and nothing of the coins it spends. A transaction
 * that fails for its witnesses alone may be valid under the same txid with other bytes
 * around it: the result says so, and the caller must not remember the txid as invalid.
 */
static bool CheckTransactionWitness(const CTransaction& tx, TxValidationState& state, bool witness_active)
{
    if (!witness_active) {
        if (tx.HasWitness()) return state.Invalid(TxValidationResult::TX_WITNESS_MUTATED, "bad-witness-premature", "witness before witnesses are active");
        return true;
    }
    switch (GetWitnessForm(tx)) {
    case WitnessForm::COMPLETE:
        break;
    case WitnessForm::STRIPPED:
        return state.Invalid(TxValidationResult::TX_WITNESS_STRIPPED, "bad-witness-missing", "an input commits to a witness that is not there");
    case WitnessForm::MALFORMED:
        return state.Invalid(TxValidationResult::TX_WITNESS_MUTATED, "bad-witness-commitment", "a witness does not match the commitment of its input");
    }
    if (GetTransactionWeight(tx) > static_cast<int32_t>(MAX_TX_WEIGHT)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-overweight");
    }
    return true;
}

bool HasAllWitnesses(const CBlock& block)
{
    return std::all_of(block.vtx.begin(), block.vtx.end(), [](const CTransactionRef& tx) { return GetWitnessForm(*tx) == WitnessForm::COMPLETE; });
}

static uint64_t BlockSizeLimitOnArrival(const CBlockIndex* pindexPrev, const ChainstateManager& chainman, bool dip0001_active)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

BlockCostLimits GetBlockCostLimits(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    AssertLockHeld(::cs_main);
    const bool dip0001_active{DeploymentActiveAfter(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_DIP0001)};
    return BlockCostLimitsForSize(BlockSizeLimitOnArrival(pindexPrev, chainman, dip0001_active));
}

// Returns the script flags which should be checked for a given block
static unsigned int GetBlockScriptFlags(const CBlockIndex* pindex, const ChainstateManager& chainman) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/** What of the post-quantum rules applies to the block built on pindexPrev, as one value to compare. */
static std::tuple<unsigned int, bool, bool> PQRulesAfter(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

pqsig::PQState GetPQState(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    AssertLockHeld(::cs_main);
    if (pindexPrev == nullptr) return {};
    return pqsig::GetPQState(pindexPrev, chainman.GetConsensus(), chainman.VersionBitsCacheFor(pindexPrev));
}

std::optional<EcdsaFreeze> EcdsaFreezeAfter(const CBlockIndex* pindexPrev, const ChainstateManager& chainman,
                                            const CSpecialTxProcessor& special_tx)
{
    AssertLockHeld(::cs_main);
    if (pindexPrev == nullptr || !GetPQState(pindexPrev, chainman).freeze_active) return std::nullopt;
    return EcdsaFreeze{special_tx.EcdsaFreezeExemptFilter(gsl::not_null{pindexPrev})};
}

WitnessRule GetWitnessRule(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    switch (GetPQOutputsState(pindexPrev, chainman)) {
    case PQOutputsState::INACTIVE: return WitnessRule::INACTIVE;
    case PQOutputsState::ACTIVE: return WitnessRule::ACTIVE;
    case PQOutputsState::UNKNOWN: return WitnessRule::UNKNOWN;
    }
    return WitnessRule::UNKNOWN;
}

static unsigned int GetNextBlockScriptFlags(const CBlockIndex* tip, const ChainstateManager& chainman) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

static void LimitMempoolSize(CTxMemPool& pool, CCoinsViewCache& coins_cache)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main, pool.cs)
{
    AssertLockHeld(::cs_main);
    AssertLockHeld(pool.cs);
    int expired = pool.Expire(GetTime<std::chrono::seconds>() - pool.m_expiry);
    if (expired != 0) {
        LogPrint(BCLog::MEMPOOL, "Expired %i transactions from the memory pool\n", expired);
    }

    std::vector<COutPoint> vNoSpendsRemaining;
    pool.TrimToSize(pool.m_max_size_bytes, &vNoSpendsRemaining);
    for (const COutPoint& removed : vNoSpendsRemaining)
        coins_cache.Uncache(removed);
}

static bool IsCurrentForFeeEstimation(Chainstate& active_chainstate) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    if (active_chainstate.m_chainman.IsInitialBlockDownload()) {
        return false;
    }
    if (active_chainstate.m_chain.Tip()->GetBlockTime() < count_seconds(GetTime<std::chrono::seconds>() - MAX_FEE_ESTIMATION_TIP_AGE))
        return false;
    if (active_chainstate.m_chain.Height() < active_chainstate.m_chainman.m_best_header->nHeight - 1) {
        return false;
    }
    return true;
}

void Chainstate::RemoveStaleBls24Txs(const CBlockIndex& tip, bool operator_txs)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_mempool->cs);
    static const std::set<uint16_t> SIGNED_BY_QUORUMS{TRANSACTION_MNHF_SIGNAL, TRANSACTION_ASSET_UNLOCK};
    static const std::set<uint16_t> ALL{TRANSACTION_MNHF_SIGNAL,
                                        TRANSACTION_ASSET_UNLOCK,
                                        TRANSACTION_PROVIDER_UPDATE_SERVICE,
                                        TRANSACTION_PROVIDER_UPDATE_REGISTRAR,
                                        TRANSACTION_PROVIDER_UPDATE_REVOKE,
                                        TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR,
                                        TRANSACTION_PROVIDER_UPDATE_PQ};
    const auto& consensus{m_chainman.GetConsensus()};
    const SpecialTxRules rules{GetSpecialTxRules(&tip, m_chainman)};
    const auto& func{__func__};
    m_mempool->removeStaleSpecialTxs(operator_txs ? ALL : SIGNED_BY_QUORUMS, [&](const CTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        TxValidationState state;
        // A signal or an unlock is of the curve of the quorums that sign for its role. Whatever
        // else may keep one waiting is not a matter of this deployment.
        if (tx.nType == TRANSACTION_MNHF_SIGNAL) {
            const auto payload{GetTxPayload<MNHFTxPayload>(tx)};
            if (!payload || (payload->GetBLSScheme() == BLSScheme::Bls24) == consensus.MnhfOnBls24(rules.bls24_signing)) {
                return false;
            }
            state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-mnhf-version");
        } else if (tx.nType == TRANSACTION_ASSET_UNLOCK) {
            const auto payload{GetTxPayload<CAssetUnlockPayload>(tx)};
            if (!payload || payload->IsBls24() == consensus.PlatformOnBls24(rules.bls24_signing)) return false;
            state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-assetunlock-scheme");
        } else {
            // Without signatures: the rules changed and no key did. A change of a key takes the
            // transactions it concerns with it when it is mined (CTxMemPool::removeProTxConflicts)
            try {
                if (m_special_tx.CheckSpecialTx(tx, &tip, rules, CoinsTip(), /*check_sigs=*/false, state)) return false;
            } catch (const evo::LocalStateError& e) {
                // What this node cannot judge stays where it is
                LogPrintf("%s: %s\n", func, e.what());
                return false;
            }
        }
        LogPrint(BCLog::MEMPOOL, "removing %s from the mempool: no longer valid after block %d (%s)\n",
                 tx.GetHash().ToString(), tip.nHeight, state.ToString());
        return true;
    });
}

void Chainstate::MaybeUpdateMempoolForReorg(
    DisconnectedBlockTransactions& disconnectpool,
    bool fAddToMempool)
{
    if (!m_mempool) return;

    AssertLockHeld(cs_main);
    AssertLockHeld(m_mempool->cs);
    // The mempool checks provider transactions against the masternode list at the tip, which the
    // block tip notifications move only after this. Move it now, so a transaction re-added below is
    // not checked against the list of a disconnected block.
    if (fAddToMempool && m_chain.Tip()) {
        m_special_tx.UpdatedMNListTip(m_chain.Tip());
    }
    std::vector<uint256> vHashUpdate;
    {
        // disconnectpool is ordered so that the front is the most recently-confirmed
        // transaction (the last tx of the block at the tip) in the disconnected chain.
        // Iterate disconnectpool in reverse, so that we add transactions
        // back to the mempool starting with the earliest transaction that had
        // been previously seen in a block.
        const auto queuedTx = disconnectpool.take();
        auto it = queuedTx.rbegin();
        while (it != queuedTx.rend()) {
            // ignore validation errors in resurrected transactions
            if (!fAddToMempool || (*it)->IsCoinBase() ||
                AcceptToMemoryPool(*this, *it, GetTime(),
                    /*bypass_limits=*/true, /*test_accept=*/false).m_result_type !=
                        MempoolAcceptResult::ResultType::VALID) {
                // If the transaction doesn't make it in to the mempool, remove any
                // transactions that depend on it (which would now be orphans).
                m_mempool->removeRecursive(**it, MemPoolRemovalReason::REORG);
            } else if (m_mempool->exists((*it)->GetHash())) {
                vHashUpdate.push_back((*it)->GetHash());
            }
            ++it;
        }
    }

    // AcceptToMemoryPool/addUnchecked all assume that new mempool entries have
    // no in-mempool children, which is generally not true when adding
    // previously-confirmed transactions back to the mempool.
    // UpdateTransactionsFromBlock finds descendants of any transactions in
    // the disconnectpool that were added back and cleans up the mempool state.
    m_mempool->UpdateTransactionsFromBlock(vHashUpdate);

    // Predicate to use for filtering transactions in removeForReorg.
    // Checks whether the transaction is still final and, if it spends a coinbase output, mature.
    // A provider transaction must also still pass CheckSpecialTx() at the tip, as the reorg may have
    // changed the masternode list under it.
    // Also updates valid entries' cached LockPoints if needed.
    // If false, the tx is still valid and its lockpoints are updated.
    // If true, the tx would be invalid in the next block; remove this entry and all of its descendants.
    // The list whose collateral locks a transaction of the next block answers to, if any can be
    std::optional<CDeterministicMNList> lock_list;
    if (m_chain.Tip() != nullptr && IsPqmnActiveAfter(m_chain.Tip(), m_chainman)) {
        lock_list = m_special_tx.DeterministicMNManager().GetListForBlock(m_chain.Tip());
    }
        // Which inputs the ECDSA freeze exempts depends on the tip: a reorganisation can take an
    // exemption away. (Where the rules changed, UpdateMempoolForPQRules() takes what they refuse.)
    const std::optional<EcdsaFreeze> freeze{m_pq_rules_changed ? std::nullopt : EcdsaFreezeAfter(m_chain.Tip(), m_chainman, m_special_tx)};
    const auto filter_final_and_mature = [this, &lock_list, &freeze](CTxMemPool::txiter it)
        EXCLUSIVE_LOCKS_REQUIRED(m_mempool->cs, ::cs_main) {
        AssertLockHeld(m_mempool->cs);
        AssertLockHeld(::cs_main);
        const CTransaction& tx = it->GetTx();

        // The transaction must be final.
        if (!CheckFinalTxAtTip(*Assert(m_chain.Tip()), tx)) return true;

        // A spend of a collateral must still go where the new tip's list has it locked to
        if (lock_list.has_value()) {
            if (TxValidationState state; !CheckCollateralLockSpends(tx, *lock_list, state)) return true;
        }

        if (freeze && it->GetPQFacts().FrozenUnless(freeze->exempt)) return true;

        if (IsProviderTx(tx)) {
            const CBlockIndex* tip{m_chain.Tip()};
            TxValidationState state;
            // (the proofs of possession depend on the transaction alone: they were checked)
            if (!m_special_tx.CheckSpecialTx(tx, tip, GetSpecialTxRules(tip, m_chainman), CoinsTip(),
                                             /*check_sigs=*/true, state, /*check_pops=*/false)) {
                return true;
            }
        }

        const LockPoints& lp = it->GetLockPoints();
        // CheckSequenceLocksAtTip checks if the transaction will be final in the next block to be
        // created on top of the new chain.
        if (TestLockPointValidity(m_chain, lp)) {
            if (!CheckSequenceLocksAtTip(m_chain.Tip(), lp)) {
                return true;
            }
        } else {
            const CCoinsViewMemPool view_mempool{&CoinsTip(), *m_mempool};
            const std::optional<LockPoints> new_lock_points{CalculateLockPointsAtTip(m_chain.Tip(), view_mempool, tx)};
            if (new_lock_points.has_value() && CheckSequenceLocksAtTip(m_chain.Tip(), *new_lock_points)) {
                // Now update the mempool entry lockpoints as well.
                it->UpdateLockPoints(*new_lock_points);
            } else {
                return true;
            }
        }

        // If the transaction spends any coinbase outputs, it must be mature.
        if (it->GetSpendsCoinbase()) {
            for (const CTxIn& txin : tx.vin) {
                if (m_mempool->exists(txin.prevout.hash)) continue;
                const Coin& coin{CoinsTip().AccessCoin(txin.prevout)};
                assert(!coin.IsSpent());
                const auto mempool_spend_height{m_chain.Tip()->nHeight + 1};
                if (coin.IsCoinBase() && mempool_spend_height - coin.nHeight < COINBASE_MATURITY) {
                    return true;
                }
            }
        }
        // Transaction is still valid and cached LockPoints are updated.
        return false;
    };

    // We also need to remove any now-immature transactions
    m_mempool->removeForReorg(m_chain, filter_final_and_mature);
    // The filter above has checked the provider transactions, with their signatures
    if (bls24::Enabled() && m_chain.Tip()) {
        RemoveStaleBls24Txs(*m_chain.Tip(), /*operator_txs=*/false);
    }
    // The transactions of the disconnected blocks are back in the mempool or gone, so every
    // input of a mempool transaction can be found again.
    if (m_pq_rules_changed) UpdateMempoolForPQRules();
    // A lock that bound nothing at the old tip may bind the next block again (instantsend/lockrules.h):
    // what spends one of its inputs otherwise leaves, as on a lock's arrival
    if (m_isman && m_isman->Rules().CanApply()) {
        const auto binds_nothing{m_isman->Rules().BindsNothingAfter(m_chain.Tip())};
        std::vector<CTransactionRef> conflicting;
        for (const CTxMemPoolEntry& entry : m_mempool->mapTx) {
            if (m_isman->ConflictingISLockIfAny(entry.GetTx(), binds_nothing)) conflicting.push_back(entry.GetSharedTx());
        }
        for (const CTransactionRef& tx : conflicting) {
            m_mempool->removeRecursive(*tx, MemPoolRemovalReason::CONFLICT);
        }
    }
    // Re-limit mempool size, in case we added any transactions
    LimitMempoolSize(*m_mempool, this->CoinsTip());
}

/**
* Checks to avoid mempool polluting consensus critical paths since cached
* signature and script validity results will be reused if we validate this
* transaction again during block validation.
* */
static bool CheckInputsFromMempoolAndCache(const CTransaction& tx, TxValidationState& state,
                const CCoinsViewCache& view, const CTxMemPool& pool,
                unsigned int flags, PrecomputedTransactionData& txdata, CCoinsViewCache& coins_tip,
                const EcdsaFreeze* freeze)
                EXCLUSIVE_LOCKS_REQUIRED(cs_main, pool.cs)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pool.cs);

    assert(!tx.IsCoinBase());
    for (const CTxIn& txin : tx.vin) {
        const Coin& coin = view.AccessCoin(txin.prevout);

        // This coin was checked in PreChecks and MemPoolAccept
        // has been holding cs_main since then.
        Assume(!coin.IsSpent());
        if (coin.IsSpent()) return false;

        // If the Coin is available, there are 2 possibilities:
        // it is available in our current ChainstateActive UTXO set,
        // or it's a UTXO provided by a transaction in our mempool.
        // Ensure the scriptPubKeys in Coins from CoinsView are correct.
        const CTransactionRef& txFrom = pool.get(txin.prevout.hash);
        if (txFrom) {
            assert(txFrom->GetHash() == txin.prevout.hash);
            assert(txFrom->vout.size() > txin.prevout.n);
            assert(txFrom->vout[txin.prevout.n] == coin.out);
        } else {
            const Coin& coinFromUTXOSet = coins_tip.AccessCoin(txin.prevout);
            assert(!coinFromUTXOSet.IsSpent());
            assert(coinFromUTXOSet.out == coin.out);
        }
    }

    // Call CheckInputScripts() to cache signature and script validity against current tip consensus rules.
    return CheckInputScripts(tx, state, view, flags, /* cacheSigStore = */ true, /* cacheFullScriptStore = */ true, txdata,
                             /*pvChecks=*/nullptr, freeze);
}

namespace {

class MemPoolAccept
{
public:
    explicit MemPoolAccept(CTxMemPool& mempool, Chainstate& active_chainstate) :
        m_pool(mempool),
        m_view(&m_dummy),
        m_viewmempool(&active_chainstate.CoinsTip(), m_pool),
        m_active_chainstate(active_chainstate),
        m_special_tx(active_chainstate.m_special_tx),
        m_isman(active_chainstate.m_isman)
    {
    }

    // We put the arguments we're handed into a struct, so we can pass them
    // around easier.
    struct ATMPArgs {
        const CChainParams& m_chainparams;
        const int64_t m_accept_time;
        const bool m_bypass_limits;
        /*
         * Return any outpoints which were not previously present in the coins
         * cache, but were added as a result of validating the tx for mempool
         * acceptance. This allows the caller to optionally remove the cache
         * additions if the associated transaction ends up being rejected by
         * the mempool.
         */
        std::vector<COutPoint>& m_coins_to_uncache;
        const bool m_test_accept;
        /** When true, the mempool will not be trimmed when individual transactions are submitted in
         * Finalize(). Instead, limits should be enforced at the end to ensure the package is not
         * partially submitted.
         */
        const bool m_package_submission;
        /** When true, use package feerates instead of individual transaction feerates for fee-based
         * policies such as mempool min fee and min relay fee.
         */
        const bool m_package_feerates;
        /** Whether a provider transaction may take the place of waiting ones of its masternode
         * (CTxMemPool::GetPqmnConflicts). Only for a transaction that is judged alone: inside
         * a package nothing gives way, so that no member is judged on inputs or on a mempool
         * that another member takes away.
         */
        const bool m_allow_provider_replacement;

        /** Parameters for single transaction mempool validation. */
        static ATMPArgs SingleAccept(const CChainParams& chainparams, int64_t accept_time,
                                     bool bypass_limits, std::vector<COutPoint>& coins_to_uncache,
                                     bool test_accept) {
            return ATMPArgs{/* m_chainparams */ chainparams,
                            /* m_accept_time */ accept_time,
                            /* m_bypass_limits */ bypass_limits,
                            /* m_coins_to_uncache */ coins_to_uncache,
                            /* m_test_accept */ test_accept,
                            /* m_package_submission */ false,
                            /* m_package_feerates */ false,
                            /* m_allow_provider_replacement */ true,
            };
        }

        /** Parameters for test package mempool validation through testmempoolaccept. */
        static ATMPArgs PackageTestAccept(const CChainParams& chainparams, int64_t accept_time,
                                          std::vector<COutPoint>& coins_to_uncache) {
            return ATMPArgs{/* m_chainparams */ chainparams,
                            /* m_accept_time */ accept_time,
                            /* m_bypass_limits */ false,
                            /* m_coins_to_uncache */ coins_to_uncache,
                            /* m_test_accept */ true,
                            /* m_package_submission */ false, // not submitting to mempool
                            /* m_package_feerates */ false,
                            /* m_allow_provider_replacement */ false,
            };
        }

        /** Parameters for child-with-unconfirmed-parents package validation. */
        static ATMPArgs PackageChildWithParents(const CChainParams& chainparams, int64_t accept_time,
                                                std::vector<COutPoint>& coins_to_uncache) {
            return ATMPArgs{/* m_chainparams */ chainparams,
                            /* m_accept_time */ accept_time,
                            /* m_bypass_limits */ false,
                            /* m_coins_to_uncache */ coins_to_uncache,
                            /* m_test_accept */ false,
                            /* m_package_submission */ true,
                            /* m_package_feerates */ true,
                            /* m_allow_provider_replacement */ false,
            };
        }

        /** Parameters for a single transaction within a package. */
        static ATMPArgs SingleInPackageAccept(const ATMPArgs& package_args) {
            return ATMPArgs{/* m_chainparams */ package_args.m_chainparams,
                            /* m_accept_time */ package_args.m_accept_time,
                            /* m_bypass_limits */ false,
                            /* m_coins_to_uncache */ package_args.m_coins_to_uncache,
                            /* m_test_accept */ package_args.m_test_accept,
                            /* m_package_submission */ false,
                            /* m_package_feerates */ false, // only 1 transaction
                            /* m_allow_provider_replacement */ false,
            };
        }

    private:
        // Private ctor to avoid exposing details to clients and allowing the possibility of
        // mixing up the order of the arguments. Use static functions above instead.
        ATMPArgs(const CChainParams& chainparams,
                 int64_t accept_time,
                 bool bypass_limits,
                 std::vector<COutPoint>& coins_to_uncache,
                 bool test_accept,
                 bool package_submission,
                 bool package_feerates,
                 bool allow_provider_replacement)
            : m_chainparams{chainparams},
              m_accept_time{accept_time},
              m_bypass_limits{bypass_limits},
              m_coins_to_uncache{coins_to_uncache},
              m_test_accept{test_accept},
              m_package_submission{package_submission},
              m_package_feerates{package_feerates},
              m_allow_provider_replacement{allow_provider_replacement}
        {
        }
    };

    // Single transaction acceptance
    MempoolAcceptResult AcceptSingleTransaction(const CTransactionRef& ptx, ATMPArgs& args) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
    * Multiple transaction acceptance. Transactions may or may not be interdependent, but must not
    * conflict with each other, and the transactions cannot already be in the mempool. Parents must
    * come before children if any dependencies exist.
    */
    PackageMempoolAcceptResult AcceptMultipleTransactions(const std::vector<CTransactionRef>& txns, ATMPArgs& args) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Package (more specific than just multiple transactions) acceptance. Package must be a child
     * with all of its unconfirmed parents, and topologically sorted.
     */
    PackageMempoolAcceptResult AcceptPackage(const Package& package, ATMPArgs& args) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

private:
    // All the intermediate state that gets passed between the various levels
    // of checking a given transaction.
    struct Workspace {
        explicit Workspace(const CTransactionRef& ptx) : m_ptx(ptx), m_hash(ptx->GetHash()) {}
        /** All mempool ancestors of this transaction. */
        CTxMemPool::setEntries m_ancestors;
        /** Mempool entry constructed for this transaction. Constructed in PreChecks() but not
         * inserted into the mempool until Finalize(). */
        std::unique_ptr<CTxMemPoolEntry> m_entry;

        /** Size of the transaction as used by the mempool, calculated using serialized size
         * of the transaction and sigops. */
        int64_t m_vsize;
        /** Fees paid by this transaction: total input amounts subtracted by total output amounts. */
        CAmount m_base_fees;
        /** Base fees + any fee delta set by the user with prioritisetransaction. */
        CAmount m_modified_fees;

        /** If we're doing package validation (i.e. m_package_feerates=true), the "effective"
         * package feerate of this transaction is the total fees divided by the total size of
         * transactions (which may include its ancestors and/or descendants). */
        CFeeRate m_package_feerate{0};

        const CTransactionRef& m_ptx;
        /** Txid. */
        const Txid& m_hash;
        /** Pending provider transactions of the same masternode that give way to this one
         * (CTxMemPool::GetPqmnConflicts). */
        std::vector<CTransactionRef> m_pqmn_replaced;
        TxValidationState m_state;
        /** A temporary cache containing serialized transaction data for signature verification.
         * Reused across PolicyScriptChecks and ConsensusScriptChecks. */
        PrecomputedTransactionData m_precomputed_txdata;
    };

    // Run the policy checks on a given transaction, excluding any script checks.
    // Looks up inputs, calculates feerate, considers replacement, evaluates
    // package limits, etc. As this function can be invoked for "free" by a peer,
    // only tests that are fast should be done here (to avoid CPU DoS).
    bool PreChecks(ATMPArgs& args, Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // If ptx is a version 2 asset unlock whose txid is already in the mempool, handle it as a
    // re-signed instance of that withdrawal: validate it and, when fresher, swap it into the
    // existing entry in place. Returns std::nullopt when the normal acceptance path should run.
    std::optional<MempoolAcceptResult> TryAssetUnlockRefresh(const CTransactionRef& ptx, const ATMPArgs& args)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Validate a transaction's special payload for admission. A version 2 asset unlock past its
    // height window is kept in the mempool awaiting a re-signed instance rather than expiry-evicted,
    // so it is validated against its window instead of the tip: nodes that did not hold it (after a
    // restart, or a new peer) admit it and its descendants too. It stays unminable and is not
    // InstantSend-locked until refreshed, as the miner and the lock signer validate against the tip.
    bool CheckSpecialTxForMempool(const CTransaction& tx, SpecialTxRules rules, TxValidationState& state)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    // Enforce package mempool ancestor/descendant limits (distinct from individual
    // ancestor/descendant limits done in PreChecks).
    bool PackageMempoolChecks(const std::vector<CTransactionRef>& txns,
                              int64_t total_vsize,
                              PackageValidationState& package_state) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Admitting an asset unlock evicts every other mempool claimant of its withdrawal index along
    // with their descendants. Reject a package that spends any of them: its scripts are checked
    // against the mempool before that eviction happens.
    bool CheckPackageAssetUnlockEvictions(const std::vector<CTransactionRef>& txns,
                                          PackageValidationState& package_state) EXCLUSIVE_LOCKS_REQUIRED(m_pool.cs);

    // Run the script checks using our policy flags. As this can be slow, we should
    // only invoke this on transactions that have otherwise passed policy checks.
    bool PolicyScriptChecks(const ATMPArgs& args, Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Re-run the script checks, using consensus flags, and try to cache the
    // result in the scriptcache. This should be done after
    // PolicyScriptChecks(). This requires that all inputs either be in our
    // utxo set or in the mempool.
    bool ConsensusScriptChecks(const ATMPArgs& args, Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Try to add the transaction to the mempool, removing any conflicts first.
    // Returns true if the transaction is in the mempool after any size
    // limiting is performed, false otherwise.
    bool Finalize(const ATMPArgs& args, Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Submit all transactions to the mempool and call ConsensusScriptChecks to add to the script
    // cache - should only be called after successful validation of all transactions in the package.
    // The package may end up partially-submitted after size limiting; returns true if all
    // transactions are successfully added to the mempool, false otherwise.
    bool SubmitPackage(const ATMPArgs& args, std::vector<Workspace>& workspaces, PackageValidationState& package_state,
                       std::map<const uint256, const MempoolAcceptResult>& results)
         EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Compare a package's feerate against minimum allowed.
    bool CheckFeeRate(size_t package_size, CAmount package_fee, TxValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_pool.cs)
    {
        AssertLockHeld(::cs_main);
        AssertLockHeld(m_pool.cs);
        CAmount mempoolRejectFee = m_pool.GetMinFee().GetFee(package_size);
        if (mempoolRejectFee > 0 && package_fee < mempoolRejectFee) {
            return state.Invalid(TxValidationResult::TX_RECONSIDERABLE, "mempool min fee not met", strprintf("%d < %d", package_fee, mempoolRejectFee));
        }

        // Every transaction has already been checked against its own minimum, see MinRelayFee()
        if (package_fee < m_pool.CoinAgeRelayFeeRate().GetFee(package_size)) {
            return state.Invalid(TxValidationResult::TX_RECONSIDERABLE, "min relay fee not met",
                                 strprintf("%d < %d", package_fee, m_pool.CoinAgeRelayFeeRate().GetFee(package_size)));
        }
        return true;
    }

    bool HasInstantSendEvidence(const CTransaction& tx) const
    {
        const auto& evidence{m_active_chainstate.m_chainman.m_options.instantsend_evidence};
        return evidence && evidence(tx);
    }

    // Lowest fee the transaction is relayed for. Needs the inputs of tx in m_view.
    CAmount MinRelayFee(const CTransaction& tx, const Workspace& ws) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_pool.cs)
    {
        // Asset unlocks have no inputs to earn coin age with and pay the fee Platform has fixed for them.
        // Collaterals pay the fee the mixing protocol has fixed, which masternodes must be able to claim.
        if (tx.IsPlatformTransfer() || IsCoinJoinCollateral(tx, m_view)) {
            return m_pool.CoinAgeRelayFeeRate().GetFee(ws.m_vsize);
        }
        return GetMinRelayFee(m_pool.MinRelayFeeRate(), m_pool.CoinAgeRelayFeeRate(), ws.m_vsize, tx.vout,
                              GetCoinAgeCredit(tx.vin, m_view, m_active_chainstate.m_chain.Height()));
    }

private:
    CTxMemPool& m_pool;
    CCoinsViewCache m_view;
    CCoinsViewMemPool m_viewmempool;
    CCoinsView m_dummy;
    Chainstate& m_active_chainstate;
    CSpecialTxProcessor& m_special_tx;
    llmq::CInstantSendManager* const m_isman;

};

bool MemPoolAccept::CheckSpecialTxForMempool(const CTransaction& tx, SpecialTxRules rules, TxValidationState& state)
{
    const CChain& chain{m_active_chainstate.m_chain};
    const auto check_at = [&](const CBlockIndex* pindex,
                              TxValidationState& check_state) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return m_special_tx.CheckSpecialTx(tx, pindex, rules, m_active_chainstate.CoinsTip(),
                                                         /*check_sigs=*/true, check_state, /*check_pops=*/false);
    };
    const auto payload{IsAssetUnlockWithStableTxid(tx) ? GetTxPayload<CAssetUnlockPayload>(tx) : std::nullopt};
    if (!payload) return check_at(chain.Tip(), state);

    const int64_t tip_height{chain.Height()};
    const int64_t first_height{payload->getRequestedHeight()};
    const int64_t last_height{first_height + CAssetUnlockPayload::HEIGHT_DIFF_EXPIRING - 1};
    const int64_t oldest_height{tip_height -
                                m_pool.m_expiry / m_active_chainstate.m_chainman.GetConsensus().PowTargetSpacing()};
    if (last_height >= tip_height || first_height < oldest_height) return check_at(chain.Tip(), state);

    // Expired: admit it if it was minable at some height of its window. A quorum signing it is
    // active at the window's first height, or was mined after it and is active at the last one.
    if (check_at(chain[first_height], state)) return true;
    if (state.GetRejectReason() != "bad-assetunlock-too-old-quorum") return false;
    state = TxValidationState{};
    return check_at(chain[last_height], state);
}

bool MemPoolAccept::PreChecks(ATMPArgs& args, Workspace& ws)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransactionRef& ptx = ws.m_ptx;
    const CTransaction& tx = *ws.m_ptx;
    const uint256& hash = ws.m_hash;

    // Copy/alias what we need out of args
    const CChainParams& chainparams = args.m_chainparams;
    const int64_t nAcceptTime = args.m_accept_time;
    const bool bypass_limits = args.m_bypass_limits;
    std::vector<COutPoint>& coins_to_uncache = args.m_coins_to_uncache;

    // Alias what we need out of ws
    TxValidationState& state = ws.m_state;
    std::unique_ptr<CTxMemPoolEntry>& entry = ws.m_entry;

    // Whether the rules of DEPLOYMENT_PQAI hold for the next block. Until they do, what exists
    // only with them is refused where and how a node without the deployment refuses it.
    const bool pqmn_active{IsPqmnActiveAfter(m_active_chainstate.m_chain.Tip(), m_active_chainstate.m_chainman)};
    if (!CheckTransaction(tx, state, pqmn_active)) {
        return false; // state filled in by CheckTransaction
    }

    if (!ContextualCheckTransaction(tx, state, chainparams.GetConsensus(), m_active_chainstate.m_chain.Tip(), pqmn_active)) {
        LogError("%s: ContextualCheckTransaction: %s, %s\n", __func__, hash.ToString(), state.ToString());
        return false;
    }

    // Before anything is looked up or remembered under the txid: a copy without its
    // witnesses, or with other ones, has the txid of the transaction it is a copy of.
    const bool pq_active{GetPQState(m_active_chainstate.m_chain.Tip(), m_active_chainstate.m_chainman).pq_active};
    if (!pq_active && tx.HasWitness()) {
        // A peer whose tip is a block ahead may send it. It is looked at again when the tip moves.
        return state.Invalid(TxValidationResult::TX_RECENT_CONSENSUS_CHANGE, "bad-witness-premature", "witness before witnesses are active");
    }
    if (!CheckTransactionWitness(tx, state, /*witness_active=*/pq_active)) {
        return false;
    }

    if (tx.IsSpecialTxVersion() && tx.nType == TRANSACTION_QUORUM_COMMITMENT) {
        // quorum commitment is not allowed outside of blocks
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "qc-not-allowed");
    }

    // Coinbase is only valid in a block, not as a loose transaction
    if (tx.IsCoinBase())
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "coinbase");

    // Rather not work on nonstandard transactions (unless -testnet/-regtest)
    std::string reason;
    if (m_pool.m_require_standard && !IsStandardTx(tx, m_pool.m_max_datacarrier_bytes, m_pool.m_permit_bare_multisig, m_pool.m_dust_relay_feerate, reason, pq_active)) {
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, reason);
    }

    if (m_pool.m_require_standard && !IsStandardSpecialTx(tx, reason)) {
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, reason);
    }

    // Transactions smaller than 65 bytes are not relayed to mitigate CVE-2017-12842.
    if (::GetSerializeSize(TX_NO_WITNESS(tx)) < MIN_STANDARD_TX_SIZE)
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "tx-size-small");

    // Only accept nLockTime-using transactions that can be mined in the next
    // block; we don't want our mempool filled up with transactions that can't
    // be mined yet.
    if (!CheckFinalTxAtTip(*Assert(m_active_chainstate.m_chain.Tip()), tx)) {
        return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND, "non-final");
    }

    // is it already in the memory pool?
    if (m_pool.exists(hash)) {
        ::g_stats_client->inc("transactions.duplicate", 1.0f);
        return state.Invalid(TxValidationResult::TX_CONFLICT, "txn-already-in-mempool");
    }

    // A lock that binds nothing in the next block is passed over (instantsend/lockrules.h)
    const auto disregard_lock{m_isman ? m_isman->Rules().BindsNothingAfter(m_active_chainstate.m_chain.Tip()) : nullptr};
    if (auto conflictLockOpt = m_isman ? m_isman->ConflictingISLockIfAny(tx, disregard_lock) : std::nullopt; conflictLockOpt.has_value()) {
        auto& [_, conflict_txid] = conflictLockOpt.value();

        GetMainSignals().NotifyInstantSendDoubleSpendAttempt(ptx, m_pool.get(conflict_txid), conflict_txid);
        LogPrintf("ERROR: AcceptToMemoryPool : Transaction %s conflicts with locked TX %s\n", hash.ToString(), conflict_txid.ToString());
        return state.Invalid(TxValidationResult::TX_CONFLICT_LOCK, "tx-txlock-conflict");
    }

    if (m_isman && m_isman->IsWaitingForTx(hash, disregard_lock)) {
        m_pool.removeConflicts(tx);
        m_pool.removeProTxConflicts(tx, m_active_chainstate.m_chain.Tip());
        m_pool.removeAssetUnlockConflicts(tx);
    } else {
        // Check for conflicts with in-memory transactions
        for (const CTxIn &txin : tx.vin)
        {
            const CTransaction* ptxConflicting = m_pool.GetConflictTx(txin.prevout);
            if (ptxConflicting)
            {
                // Transaction conflicts with mempool and RBF doesn't exist in Dash
                return state.Invalid(TxValidationResult::TX_CONFLICT, "txn-mempool-conflict");
            }
        }
    }
    m_view.SetBackend(m_viewmempool);

    const CCoinsViewCache& coins_cache = m_active_chainstate.CoinsTip();

    // Asset unlocks have no inputs, so the missing-inputs check below cannot detect that this
    // withdrawal was already mined - and a coin check is not reliable either, since the outputs
    // may have been spent in the very block that mined it. The credit pool's mined-index set is
    // authoritative. Version 2 unlocks are never expiry-evicted, so an already-mined instance
    // admitted here would linger indefinitely. GetCreditPool reads from an LRU cache; the first
    // call after startup may reconstruct the pool from the nearest disk snapshot.
    if (const auto opt_unlock = tx.IsPlatformTransfer() ? GetTxPayload<CAssetUnlockPayload>(tx) : std::nullopt) {
        try {
            if (m_special_tx.m_cpoolman->GetCreditPool(m_active_chainstate.m_chain.Tip())
                    .indexes.Contains(opt_unlock->getIndex())) {
                return state.Invalid(TxValidationResult::TX_CONFLICT, "txn-already-known");
            }
        } catch (const EvoDbInconsistencyError& e) {
            // Local EvoDB inconsistency (missing or mismatched state): not a statement about the tx
            return state.Error(e.what());
        } catch (const std::exception& e) {
            // Reconstruction failed locally (block read, inconsistent pool); the tx is not at
            // fault and the peer is not punished
            LogPrintf("%s -- GetCreditPool failed: %s\n", __func__, e.what());
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "failed-getcreditpool");
        }

        // At most one instance of a withdrawal index is held. A second claimant under a
        // different txid is Platform re-signing a withdrawal across versions (a version 1
        // instance signed before v24 activation, re-signed as version 2 after it) or a Platform
        // fault; either way the fresher instance supersedes the held one (Finalize evicts it)
        // and a staler one is rejected, mirroring the in-place refresh of a stable-txid instance.
        // Two claimants would otherwise inflate the pending withdrawal total and keep InstantSend
        // from locking either. Checked before the quorum signature so a stale instance costs no
        // signature verification.
        for (const uint256& other_txid : m_pool.GetAssetUnlockTxidsByIndex(opt_unlock->getIndex())) {
            const CTransactionRef other = m_pool.get(other_txid);
            const auto other_payload = other ? GetTxPayload<CAssetUnlockPayload>(*other) : std::nullopt;
            if (!Assume(other_payload) || opt_unlock->getRequestedHeight() <= other_payload->getRequestedHeight()) {
                return state.Invalid(TxValidationResult::TX_CONFLICT, "assetunlock-stale-instance");
            }
        }
    }

    // do all inputs exist?
    for (const CTxIn& txin : tx.vin) {
        if (!coins_cache.HaveCoinInCache(txin.prevout)) {
            coins_to_uncache.push_back(txin.prevout);
        }

        // Note: this call may add txin.prevout to the coins cache
        // (coins_cache.cacheCoins) by way of FetchCoin(). It should be removed
        // later (via coins_to_uncache) if this tx turns out to be invalid.
        if (!m_view.HaveCoin(txin.prevout)) {
            // Are inputs missing because we already have the tx?
            for (size_t out = 0; out < tx.vout.size(); out++) {
                // Optimistically just do efficient check of cache for outputs
                if (coins_cache.HaveCoinInCache(COutPoint(hash, out))) {
                    return state.Invalid(TxValidationResult::TX_CONFLICT, "txn-already-known");
                }
            }
            // Otherwise assume this might be an orphan tx for which we just haven't seen parents yet
            return state.Invalid(TxValidationResult::TX_MISSING_INPUTS, "bad-txns-inputs-missingorspent");
        }
    }

    // This is const, but calls into the back end CoinsViews. The CCoinsViewDB at the bottom of the
    // hierarchy brings the best block into scope. See CCoinsViewDB::GetBestBlock().
    m_view.GetBestBlock();

    // we have all inputs cached now, so switch back to dummy (to protect
    // against bugs where we pull more inputs from disk that miss being added
    // to coins_to_uncache)
    m_view.SetBackend(m_dummy);

    assert(m_active_chainstate.m_blockman.LookupBlockIndex(m_view.GetBestBlock()) == m_active_chainstate.m_chain.Tip());

    // Only accept BIP68 sequence locked transactions that can be mined in the next
    // block; we don't want our mempool filled up with transactions that can't
    // be mined yet.
    // Pass in m_view which has all of the relevant inputs cached. Note that, since m_view's
    // backend was removed, it no longer pulls coins from the mempool.
    const std::optional<LockPoints> lock_points{CalculateLockPointsAtTip(m_active_chainstate.m_chain.Tip(), m_view, tx)};
    if (!lock_points.has_value() || !CheckSequenceLocksAtTip(m_active_chainstate.m_chain.Tip(), *lock_points)) {
        return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND, "non-BIP68-final");
    }

    // The mempool holds txs for the next block, so pass height+1 to CheckTxInputs
    if (!Consensus::CheckTxInputs(tx, state, m_view, m_active_chainstate.m_chain.Height() + 1, ws.m_base_fees)) {
        return false; // state filled in by CheckTxInputs
    }

    // Shared-collateral covenant rules apply to every transaction, including normal transactions
    // that never reach CheckSpecialTx below
    if (DeploymentActiveAfter(m_active_chainstate.m_chain.Tip(), m_active_chainstate.m_chainman,
                              Consensus::DEPLOYMENT_V24)) {
        if (!CheckSharedCollateralSpends(tx, m_view, state)) {
            return false; // state filled in by CheckSharedCollateralSpends
        }
        if (!CheckSharedCollateralTemplateOutputs(tx, state)) {
            return false; // state filled in by CheckSharedCollateralTemplateOutputs
        }
    }

    // So does the collateral lock: a collateral whose withdrawal address is in force at the next
    // block goes to that address, whatever kind of transaction spends it
    if (pqmn_active) {
        TxValidationState lock_state;
        if (!m_special_tx.CheckCollateralLockSpends(tx, gsl::not_null{m_active_chainstate.m_chain.Tip()}, lock_state)) {
            // Whether a collateral has an address depends on the tip: a peer that is one block
            // behind relays such a spend in good faith and is not to be punished for it
            return state.Invalid(TxValidationResult::TX_CONFLICT, lock_state.GetRejectReason());
        }
    }

    if (m_pool.m_require_standard && !AreInputsStandard(tx, m_view, pq_active)) {
        return state.Invalid(TxValidationResult::TX_INPUTS_NOT_STANDARD, "bad-txns-nonstandard-inputs");
    }

    unsigned int nSigOps = GetTransactionSigOpCount(tx, m_view, STANDARD_SCRIPT_VERIFY_FLAGS | (pq_active ? SCRIPT_VERIFY_PQ : SCRIPT_VERIFY_NONE));

    // ws.m_modified_fees includes any fee deltas from PrioritiseTransaction
    ws.m_modified_fees = ws.m_base_fees;
    m_pool.ApplyDelta(hash, ws.m_modified_fees);

    // Keep track of transactions that spend a coinbase, which we re-scan
    // during reorgs to ensure COINBASE_MATURITY is still met.
    bool fSpendsCoinbase = false;
    for (const CTxIn &txin : tx.vin) {
        const Coin &coin = m_view.AccessCoin(txin.prevout);
        if (coin.IsCoinBase()) {
            fSpendsCoinbase = true;
            break;
        }
    }

    // Set entry_sequence to 0 when bypass_limits is used; this allows txs from a block
    // reorg to be marked earlier than any child txs that were already in the mempool.
    const uint64_t entry_sequence = bypass_limits ? 0 : m_pool.GetSequence();
    entry.reset(new CTxMemPoolEntry(ptx, ws.m_base_fees, nAcceptTime, m_active_chainstate.m_chain.Height(), entry_sequence,
            fSpendsCoinbase, nSigOps, lock_points.value()));
    ws.m_vsize = entry->GetTxSize();

    if (nSigOps > MAX_STANDARD_TX_SIGOPS)
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "bad-txns-too-many-sigops",
                strprintf("%d", nSigOps));

    // No individual transactions are allowed below the min relay feerate except from disconnected blocks.
    // This requirement, unlike CheckFeeRate, cannot be bypassed using m_package_feerates because,
    // while a tx could be package CPFP'd when entering the mempool, we do not have a DoS-resistant
    // method of ensuring the tx remains bumped. For example, the fee-bumping child could disappear
    // due to a replacement.
    // Checking of fee for MNHF_SIGNAL should be skipped: mnhf does not have
    // inputs, outputs, or fee
    if (!tx.IsSpecialTxVersion() || tx.nType != TRANSACTION_MNHF_SIGNAL) {
        if (!bypass_limits) {
            if (const CAmount min_relay_fee{MinRelayFee(tx, ws)}; ws.m_modified_fees < min_relay_fee) {
                // Even though this is a fee-related failure, this result is TX_MEMPOOL_POLICY, not
                // TX_RECONSIDERABLE, because it cannot be bypassed using package validation.
                return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "min relay fee not met",
                                     strprintf("%d < %d", ws.m_modified_fees, min_relay_fee));
            }
        }
        // No individual transactions are allowed below the mempool min feerate except from disconnected
        // blocks and transactions in a package. Package transactions will be checked using package
        // feerate later.
        // Neither does the mempool min feerate apply to a transaction an InstantSend quorum has
        // committed to: the mempool keeps it however full it is.
        TxValidationState fee_state;
        if (!bypass_limits && !args.m_package_feerates && !CheckFeeRate(ws.m_vsize, ws.m_modified_fees, fee_state) &&
            !HasInstantSendEvidence(tx)) {
            state = std::move(fee_state);
            return false;
        }
    }

    // Calculate in-mempool ancestors, up to a limit.
    auto ancestors{m_pool.CalculateMemPoolAncestors(*entry, m_pool.m_limits)};
    if (!ancestors) {
        // If CalculateMemPoolAncestors fails second time, we want the original error string.
        std::string dummy_err_string;
        // If the new transaction is relatively small (up to 40k weight)
        // and has at most one ancestor (ie ancestor limit of 2, including
        // the new transaction), allow it if its parent has exactly the
        // descendant limit descendants.
        //
        // This allows protocols which rely on distrusting counterparties
        // being able to broadcast descendants of an unconfirmed transaction
        // to be secure by simply only having two immediately-spendable
        // outputs - one for each counterparty. For more info on the uses for
        // this, see https://lists.linuxfoundation.org/pipermail/bitcoin-dev/2018-November/016518.html
        CTxMemPool::Limits cpfp_carve_out_limits{
            .ancestor_count = 2,
            .ancestor_size_vbytes = m_pool.m_limits.ancestor_size_vbytes,
            .descendant_count = m_pool.m_limits.descendant_count + 1,
            .descendant_size_vbytes = m_pool.m_limits.descendant_size_vbytes + EXTRA_DESCENDANT_TX_SIZE_LIMIT,
        };
        const auto error_message{util::ErrorString(ancestors).original};
        if (ws.m_vsize > EXTRA_DESCENDANT_TX_SIZE_LIMIT) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "too-long-mempool-chain", error_message);
        }
        ancestors = m_pool.CalculateMemPoolAncestors(*entry, cpfp_carve_out_limits);
        if (!ancestors) return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "too-long-mempool-chain", error_message);
    }


    // check special TXs after all the other checks. If we'd do this before the other checks, we might end up
    // DoS scoring a node for non-critical errors, e.g. duplicate keys because a TX is received that was already
    // mined
    // NOTE: we use UTXO here and do NOT allow mempool txes as masternode collaterals
    const CBlockIndex* tip{m_active_chainstate.m_chain.Tip()};
    if (!CheckSpecialTxForMempool(tx, GetSpecialTxRules(tip, m_active_chainstate.m_chainman), state)) return false;

    if (const auto pq_conflicts{m_pool.GetPqmnConflicts(tx)}; pq_conflicts.conflict) {
        // tx is valid and signed by a key of the masternode's owner; what it would follow in a
        // block was signed by the operator
        if (!pq_conflicts.evictable || std::ranges::any_of(*ancestors, [&](const auto& ancestor) {
                return pq_conflicts.entries.count(ancestor) > 0;
            })) {
            return state.Invalid(TxValidationResult::TX_CONFLICT, "protx-dup");
        }
        if (!args.m_allow_provider_replacement) {
            // (not a matter of fees: a package that pays more does not change it)
            return state.Invalid(TxValidationResult::TX_CONFLICT, "protx-replacement-in-package");
        }
        // It pays for what it sends away and for itself, so that nothing is relayed for free
        if (const CAmount required{pq_conflicts.fees + MinRelayFee(tx, ws)};
            ws.m_modified_fees < required) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "protx-replacement-fee",
                                 strprintf("%d < %d duffs: it must pay for the masternode's waiting transactions that it "
                                           "replaces; raise the fee rate (settxfee), and -maxtxfee if that caps the fee",
                                           ws.m_modified_fees, required));
        }
        for (const auto& it : pq_conflicts.entries)
            ws.m_pqmn_replaced.push_back(it->GetSharedTx());
    }
    // One operator lattice key is one masternode's: two waiting transactions that give it to two
    // masternodes could not be in one block, so the second does not wait with the first
    if (m_pool.existsProviderTxConflict(tx) || m_pool.IsUnorderableServiceUpdate(tx, *ancestors) ||
        m_pool.HasPqOperatorKeyConflict(tx, ws.m_pqmn_replaced)) {
        return state.Invalid(TxValidationResult::TX_CONFLICT, "protx-dup");
    }

    ws.m_ancestors = *ancestors;


    // The check above compares operator keys per BLS encoding, so it cannot see a second in-flight
    // transaction claiming the same key under the other one. Keeping such a pair out of the mempool
    // matters because block assembly does not revalidate special transactions cumulatively: it checks
    // each candidate against the tip, where neither key is yet present, so both would be selected and
    // the whole block then rejected -- leaving an honest miner unable to produce one at all.
    //
    // Deliberately NOT gated on the deployment that makes such a pair a consensus error. A pair
    // admitted before activation is never evicted by it, so a gated check would leave exactly that
    // stall reachable across the boundary. This is mempool policy, which is allowed to be stricter
    // than consensus: a node that rejects the second transaction still accepts a block containing it,
    // so no chain can split over this.
    if (m_pool.existsProviderTxCrossSchemeConflict(tx)) {
        return state.Invalid(TxValidationResult::TX_CONFLICT, "protx-dup");
    }

    return true;
}

bool MemPoolAccept::PackageMempoolChecks(const std::vector<CTransactionRef>& txns,
                                         const int64_t total_vsize,
                                         PackageValidationState& package_state)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);

    // CheckPackageLimits expects the package transactions to not already be in the mempool.
    assert(std::all_of(txns.cbegin(), txns.cend(), [this](const auto& tx)
                       { return !m_pool.exists(tx->GetHash());}));

    auto result = m_pool.CheckPackageLimits(txns, total_vsize);
    if (!result) {
        // This is a package-wide error, separate from an individual transaction error.
        return package_state.Invalid(PackageValidationResult::PCKG_POLICY, "package-mempool-limits", util::ErrorString(result).original);
    }
   return true;
}

bool MemPoolAccept::CheckPackageAssetUnlockEvictions(const std::vector<CTransactionRef>& txns,
                                                     PackageValidationState& package_state)
{
    AssertLockHeld(m_pool.cs);
    CTxMemPool::setEntries evicted;
    for (const auto& tx : txns) {
        if (!tx->IsPlatformTransfer()) continue;
        const auto payload = GetTxPayload<CAssetUnlockPayload>(*tx);
        if (!payload) continue;
        for (const auto& txid : m_pool.GetAssetUnlockTxidsByIndex(payload->getIndex())) {
            if (txid == tx->GetHash()) continue;
            if (const auto entry = m_pool.GetIter(txid)) m_pool.CalculateDescendants(*entry, evicted);
        }
    }
    std::unordered_set<uint256, SaltedTxidHasher> evicted_txids;
    for (const auto& entry : evicted)
        evicted_txids.emplace(entry->GetTx().GetHash());
    for (const auto& tx : txns) {
        if (evicted_txids.contains(tx->GetHash()) || std::any_of(tx->vin.begin(), tx->vin.end(), [&](const CTxIn& input) {
                return evicted_txids.contains(input.prevout.hash);
            })) {
            return package_state.Invalid(PackageValidationResult::PCKG_POLICY, "assetunlock-conflicting-package");
        }
    }
    return true;
}

bool MemPoolAccept::PolicyScriptChecks(const ATMPArgs& args, Workspace& ws)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransaction& tx = *ws.m_ptx;
    TxValidationState& state = ws.m_state;

    // The post-quantum flags are not soft forks of the standard flags, so they are only added
    // once the next block enforces them.
    const CBlockIndex* const tip{m_active_chainstate.m_chain.Tip()};
    const unsigned int pq_flags{pqsig::ScriptFlagsFor(GetPQState(tip, m_active_chainstate.m_chainman))};
    unsigned int scriptVerifyFlags{STANDARD_SCRIPT_VERIFY_FLAGS | pq_flags};
    if (pq_flags & SCRIPT_VERIFY_PQ) scriptVerifyFlags |= SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ | SCRIPT_VERIFY_DISCOURAGE_DENSE_PQ_CHECKS;
    const std::optional<EcdsaFreeze> freeze{EcdsaFreezeAfter(tip, m_active_chainstate.m_chainman, m_special_tx)};

    // Check input scripts and signatures.
    // This is done last to help prevent CPU exhaustion denial-of-service attacks.
    PQFacts facts;
    if (!CheckInputScripts(tx, state, m_view, scriptVerifyFlags, true, false, ws.m_precomputed_txdata, nullptr,
                           freeze ? &*freeze : nullptr, &facts.ecdsa_only_large_inputs)) {
        return false; // state filled in by CheckInputScripts
    }
    facts.spends_pq = std::any_of(tx.vin.begin(), tx.vin.end(), [this](const CTxIn& txin) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_pool.cs) {
        return m_view.AccessCoin(txin.prevout).out.scriptPubKey.IsPayToMerkleRoot();
    });
    facts.creates_pq = std::any_of(tx.vout.begin(), tx.vout.end(), [](const CTxOut& txout) { return txout.scriptPubKey.IsPayToMerkleRoot(); });
    ws.m_entry->SetPQFacts(facts);

    // The proofs of possession of lattice and BLS24-509 keys cost more than all of the above:
    // they come after it, so that only a sender of signed inputs makes a node check them
    // (PreChecks() left them out of CheckSpecialTx())
    if (m_active_chainstate.m_chainman.GetConsensus().PqmnCanActivate() &&
        !CheckPqProofs(tx, m_active_chainstate.m_chainman.GetConsensus(), state)) {
        return false;
    }

    return true;
}

bool MemPoolAccept::ConsensusScriptChecks(const ATMPArgs& args, Workspace& ws)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransaction& tx = *ws.m_ptx;
    const uint256& hash = ws.m_hash;
    TxValidationState& state = ws.m_state;

    // Check again against the current block tip's script verification
    // flags to cache our script execution flags. This is, of course,
    // useless if the next block has different script flags from the
    // previous one, but because the cache tracks script flags for us it
    // will auto-invalidate and we'll just have a few blocks of extra
    // misses on soft-fork activation.
    //
    // This is also useful in case of bugs in the standard flags that cause
    // transactions to pass as valid when they're actually invalid. For
    // instance the STRICTENC flag was incorrectly allowing certain
    // CHECKSIG NOT scripts to pass, even though they were invalid.
    //
    // There is a similar check in CreateNewBlock() to prevent creating
    // invalid blocks (using TestBlockValidity), however allowing such
    // transactions into the mempool can be exploited as a DoS attack.
    unsigned int currentBlockScriptVerifyFlags{GetNextBlockScriptFlags(m_active_chainstate.m_chain.Tip(), m_active_chainstate.m_chainman)};
    const std::optional<EcdsaFreeze> freeze{EcdsaFreezeAfter(m_active_chainstate.m_chain.Tip(), m_active_chainstate.m_chainman, m_special_tx)};
    if (!CheckInputsFromMempoolAndCache(tx, state, m_view, m_pool, currentBlockScriptVerifyFlags,
                                        ws.m_precomputed_txdata, m_active_chainstate.CoinsTip(), freeze ? &*freeze : nullptr)) {
        LogPrintf("BUG! PLEASE REPORT THIS! CheckInputScripts failed against latest-block but not STANDARD flags %s, %s\n", hash.ToString(), state.ToString());
        return Assume(false);
    }

    return true;
}

bool MemPoolAccept::Finalize(const ATMPArgs& args, Workspace& ws)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransaction& tx = *ws.m_ptx;
    const uint256& hash = ws.m_hash;
    TxValidationState& state = ws.m_state;
    const bool bypass_limits = args.m_bypass_limits;

    std::unique_ptr<CTxMemPoolEntry>& entry = ws.m_entry;

    // This transaction should only count for fee estimation if:
    // - it's not being re-added during a reorg which bypasses typical mempool fee limits
    // - the node is not behind
    // - the transaction is not dependent on any other transactions in the mempool
    // - it's not part of a package. Since package relay is not currently supported, this
    // transaction has not necessarily been accepted to miners' mempools.
    // - the transaction is not a zero fee transaction
    bool validForFeeEstimation = (ws.m_modified_fees != 0) &&
                                 !bypass_limits && !args.m_package_submission && IsCurrentForFeeEstimation(m_active_chainstate) && m_pool.HasNoInputsOf(tx);

    // PreChecks admits an asset unlock alongside another claimant of its withdrawal index only
    // when this one is fresher; the held claimant and its descendants give way now.
    m_pool.removeAssetUnlockConflicts(tx);
    // ... and so do the operator's pending transactions of a masternode to what its owner sends
    for (const auto& replaced : ws.m_pqmn_replaced) {
        LogPrint(BCLog::MEMPOOL, "replacing provider tx %s with %s of the same masternode\n",
                 replaced->GetHash().ToString(), hash.ToString());
        m_pool.removeRecursive(*replaced, MemPoolRemovalReason::CONFLICT);
    }

    // Store transaction in memory
    m_pool.addUnchecked(*entry, ws.m_ancestors, validForFeeEstimation);
    if (::g_stats_client->active()) {
        const CAmount nValueOut = tx.GetValueOut();
        ::g_stats_client->count("transactions.sizeBytes", entry->GetTxSize(), 1.0f);
        ::g_stats_client->count("transactions.fees", ws.m_modified_fees, 1.0f);
        ::g_stats_client->count("transactions.inputValue", nValueOut + ws.m_base_fees, 1.0f);
        ::g_stats_client->count("transactions.outputValue", nValueOut, 1.0f);
        ::g_stats_client->count("transactions.sigOps", entry->GetSigOpCount(), 1.0f);
    }

    const PQIndexHeight pq_height{m_pool.m_address_index_enabled || m_pool.m_spent_index_enabled ?
                                      PQOutputsActiveSince(m_active_chainstate.m_chain.Tip(), m_active_chainstate.m_chainman) :
                                      std::nullopt};

    // Add memory address index
    m_pool.addAddressIndex(*entry, m_view, pq_height);

    // Add memory spent index
    m_pool.addSpentIndex(*entry, m_view, pq_height);

    // trim mempool and check if tx was trimmed
    // If we are validating a package, don't trim here because we could evict a previous transaction
    // in the package. LimitMempoolSize() should be called at the very end to make sure the mempool
    // is still within limits and package submission happens atomically.
    if (!args.m_package_submission && !bypass_limits) {
        LimitMempoolSize(m_pool, m_active_chainstate.CoinsTip());
        if (!m_pool.exists(hash))
            // The tx no longer meets our (new) mempool minimum feerate but could be reconsidered in a package.
            return state.Invalid(TxValidationResult::TX_RECONSIDERABLE, "mempool full");
    }
    return true;
}

bool MemPoolAccept::SubmitPackage(const ATMPArgs& args, std::vector<Workspace>& workspaces,
                                  PackageValidationState& package_state,
                                  std::map<const uint256, const MempoolAcceptResult>& results)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    // Sanity check: none of the transactions should be in the mempool.
    assert(std::all_of(workspaces.cbegin(), workspaces.cend(), [this](const auto& ws){
        return !m_pool.exists(ws.m_ptx->GetHash()); }));

    bool all_submitted = true;
    // ConsensusScriptChecks adds to the script cache and is therefore consensus-critical;
    // CheckInputsFromMempoolAndCache asserts that transactions only spend coins available from the
    // mempool or UTXO set. Submit each transaction to the mempool immediately after calling
    // ConsensusScriptChecks to make the outputs available for subsequent transactions.
    for (Workspace& ws : workspaces) {
        if (!ConsensusScriptChecks(args, ws)) {
            results.emplace(ws.m_ptx->GetHash(), MempoolAcceptResult::Failure(ws.m_state));
            // Since PolicyScriptChecks() passed, this should never fail.
            Assume(false);
            all_submitted = false;
            package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR,
                                  strprintf("BUG! PolicyScriptChecks succeeded but ConsensusScriptChecks failed: %s",
                                            ws.m_ptx->GetHash().ToString()));
        }

        // Re-calculate mempool ancestors to call addUnchecked(). They may have changed since the
        // last calculation done in PreChecks, since package ancestors have already been submitted.
        {
            auto ancestors{m_pool.CalculateMemPoolAncestors(*ws.m_entry, m_pool.m_limits)};
            if(!ancestors) {
                results.emplace(ws.m_ptx->GetHash(), MempoolAcceptResult::Failure(ws.m_state));
                // Since PreChecks() and PackageMempoolChecks() both enforce limits, this should never fail.
                Assume(false);
                all_submitted = false;
                package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR,
                                    strprintf("BUG! Mempool ancestors or descendants were underestimated: %s",
                                                ws.m_ptx->GetHash().ToString()));
            }
            ws.m_ancestors = std::move(ancestors).value_or(ws.m_ancestors);
        }
        // If we call LimitMempoolSize() for each individual Finalize(), the mempool will not take
        // the transaction's descendant feerate into account because it hasn't seen them yet. Also,
        // we risk evicting a transaction that a subsequent package transaction depends on. Instead,
        // allow the mempool to temporarily bypass limits, the maximum package size) while
        // submitting transactions individually and then trim at the very end.
        if (!Finalize(args, ws)) {
            results.emplace(ws.m_ptx->GetHash(), MempoolAcceptResult::Failure(ws.m_state));
            // Since LimitMempoolSize() won't be called, this should never fail.
            Assume(false);
            all_submitted = false;
            package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR,
                                  strprintf("BUG! Adding to mempool failed: %s", ws.m_ptx->GetHash().ToString()));
        }
    }

    // It may or may not be the case that all the transactions made it into the mempool. Regardless,
    // make sure we haven't exceeded max mempool size.
    LimitMempoolSize(m_pool, m_active_chainstate.CoinsTip());

    std::vector<Txid> all_package_txids;
    all_package_txids.reserve(workspaces.size());
    std::transform(workspaces.cbegin(), workspaces.cend(), std::back_inserter(all_package_txids),
                   [](const auto& ws) { return ws.m_ptx->GetHash(); });
    // Find the wtxids of the transactions that made it into the mempool. Allow partial submission,
    // but don't report success unless they all made it into the mempool.
    for (Workspace& ws : workspaces) {
        const auto effective_feerate = args.m_package_feerates ? ws.m_package_feerate :
            CFeeRate{ws.m_modified_fees, static_cast<uint32_t>(ws.m_vsize)};
        const auto effective_feerate_txids = args.m_package_feerates ? all_package_txids :
            std::vector<Txid>{ws.m_ptx->GetHash()};
        if (m_pool.exists(ws.m_ptx->GetHash())) {
            results.emplace(ws.m_ptx->GetHash(),
                MempoolAcceptResult::Success(ws.m_vsize, ws.m_base_fees, effective_feerate, effective_feerate_txids));
            GetMainSignals().TransactionAddedToMempool(ws.m_ptx, args.m_accept_time, m_pool.GetAndIncrementSequence());
        } else {
            all_submitted = false;
            ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "mempool full");
            package_state.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
            results.emplace(ws.m_ptx->GetHash(), MempoolAcceptResult::Failure(ws.m_state));
        }
    }
    return all_submitted;
}

std::optional<MempoolAcceptResult> MemPoolAccept::TryAssetUnlockRefresh(const CTransactionRef& ptx, const ATMPArgs& args)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);

    if (!IsAssetUnlockWithStableTxid(*ptx)) return std::nullopt;
    const auto held_it = m_pool.GetIter(ptx->GetHash());
    if (!held_it) return std::nullopt;
    const CTransactionRef held = (*held_it)->GetSharedTx();

    TxValidationState state;
    if (held->GetInstanceHash() == ptx->GetInstanceHash()) {
        state.Invalid(TxValidationResult::TX_CONFLICT, "txn-already-in-mempool");
        return MempoolAcceptResult::Failure(state);
    }

    const auto held_payload = GetTxPayload<CAssetUnlockPayload>(*held);
    const auto new_payload = GetTxPayload<CAssetUnlockPayload>(*ptx);
    // Reject cheaply, before any signature work, unless this is a plausibly minable fresher
    // instance: its requestedHeight must strictly exceed the held instance's and place the tip
    // inside the withdrawal's validity window. This bounds how much quorum-signature verification
    // a peer can force by resubmitting instances that share the mempool entry's txid.
    const int tip_height = m_active_chainstate.m_chain.Height();
    if (!Assume(held_payload) || !new_payload ||
        new_payload->getRequestedHeight() <= held_payload->getRequestedHeight() ||
        static_cast<int64_t>(new_payload->getRequestedHeight()) > tip_height ||
        new_payload->getHeightToExpiry() <= tip_height) {
        state.Invalid(TxValidationResult::TX_CONFLICT, "assetunlock-stale-instance");
        return MempoolAcceptResult::Failure(state);
    }

    // Full consensus validation of the fresh instance: payload, quorum recency, height window
    // and quorum signature. Everything the txid covers is identical to the held instance and
    // was validated when it was admitted.
    const CBlockIndex* tip{m_active_chainstate.m_chain.Tip()};
    if (!m_special_tx.CheckSpecialTx(*ptx, tip, GetSpecialTxRules(tip, m_active_chainstate.m_chainman),
                                                   m_active_chainstate.CoinsTip(),
                                                   /*check_sigs=*/true, state)) {
        return MempoolAcceptResult::Failure(state);
    }

    const int64_t vsize = (*held_it)->GetTxSize();
    const CAmount fee = (*held_it)->GetFee();
    const CFeeRate effective_feerate{(*held_it)->GetModifiedFee(), static_cast<uint32_t>(vsize)};
    const std::vector<Txid> single_txid{ptx->GetHash()};
    if (!args.m_test_accept) {
        m_pool.ReplaceAssetUnlockInstance(ptx);
        GetMainSignals().TransactionAddedToMempool(ptx, args.m_accept_time, m_pool.GetAndIncrementSequence());
    }
    return MempoolAcceptResult::Success(vsize, fee, effective_feerate, single_txid);
}

MempoolAcceptResult MemPoolAccept::AcceptSingleTransaction(const CTransactionRef& ptx, ATMPArgs& args)
{
    auto start = Now<SteadyMilliseconds>();
    AssertLockHeld(cs_main);
    LOCK(m_pool.cs); // mempool "read lock" (held through GetMainSignals().TransactionAddedToMempool())

    if (auto refresh_result = TryAssetUnlockRefresh(ptx, args)) return *refresh_result;

    Workspace ws(ptx);
    const std::vector<Txid> single_txid{ws.m_ptx->GetHash()};

    if (!PreChecks(args, ws)) {
        if (ws.m_state.GetResult() == TxValidationResult::TX_RECONSIDERABLE) {
            // Failed for fee reasons. Provide the effective feerate and which tx was included.
            return MempoolAcceptResult::FeeFailure(ws.m_state, CFeeRate(ws.m_modified_fees, ws.m_vsize), single_txid);
        }
        return MempoolAcceptResult::Failure(ws.m_state);
    }

    // Perform the inexpensive checks first and avoid hashing and signature verification unless
    // those checks pass, to mitigate CPU exhaustion denial-of-service attacks.
    if (!PolicyScriptChecks(args, ws)) return MempoolAcceptResult::Failure(ws.m_state);

    if (!ConsensusScriptChecks(args, ws)) return MempoolAcceptResult::Failure(ws.m_state);

    const CFeeRate effective_feerate{ws.m_modified_fees, static_cast<uint32_t>(ws.m_vsize)};
    // Tx was accepted, but not added
    if (args.m_test_accept) {
        return MempoolAcceptResult::Success(ws.m_vsize, ws.m_base_fees, effective_feerate, single_txid);
    }

    if (!Finalize(args, ws)) {
        // The only possible failure reason is fee-related (mempool full).
        // Failed for fee reasons. Provide the effective feerate and which txns were included.
        Assume(ws.m_state.GetResult() == TxValidationResult::TX_RECONSIDERABLE);
        return MempoolAcceptResult::FeeFailure(ws.m_state, CFeeRate(ws.m_modified_fees, ws.m_vsize), {ws.m_ptx->GetHash()});
    }

    GetMainSignals().TransactionAddedToMempool(ptx, args.m_accept_time, m_pool.GetAndIncrementSequence());

    const CTransaction& tx = *ptx;
    auto finish = Now<SteadyMilliseconds>();
    auto diff = finish - start;
    ::g_stats_client->timing("AcceptToMemoryPool_ms", count_milliseconds(diff), 1.0f);
    ::g_stats_client->inc("transactions.accepted", 1.0f);
    ::g_stats_client->count("transactions.inputs", tx.vin.size(), 1.0f);
    ::g_stats_client->count("transactions.outputs", tx.vout.size(), 1.0f);

    return MempoolAcceptResult::Success(ws.m_vsize, ws.m_base_fees, effective_feerate, single_txid);
}

static bool CheckPackageWithAssetUnlocks(const Package& package, PackageValidationState& state)
{
    if (!CheckPackage(package, state)) return false;
    std::unordered_set<uint64_t> withdrawal_indexes;
    for (const auto& tx : package) {
        if (!tx->IsPlatformTransfer()) continue;
        const auto payload = GetTxPayload<CAssetUnlockPayload>(*tx);
        if (payload && !withdrawal_indexes.emplace(payload->getIndex()).second) {
            return state.Invalid(PackageValidationResult::PCKG_POLICY, "assetunlock-conflicting-package");
        }
    }
    return true;
}

PackageMempoolAcceptResult MemPoolAccept::AcceptMultipleTransactions(const std::vector<CTransactionRef>& txns, ATMPArgs& args)
{
    AssertLockHeld(cs_main);

    // These context-free package limits can be done before taking the mempool lock.
    PackageValidationState package_state;
    if (!CheckPackageWithAssetUnlocks(txns, package_state)) return PackageMempoolAcceptResult(package_state, {});

    std::vector<Workspace> workspaces{};
    workspaces.reserve(txns.size());
    std::transform(txns.cbegin(), txns.cend(), std::back_inserter(workspaces),
                   [](const auto& tx) { return Workspace(tx); });
    std::map<const uint256, const MempoolAcceptResult> results;

    LOCK(m_pool.cs);

    if (!CheckPackageAssetUnlockEvictions(txns, package_state)) return PackageMempoolAcceptResult(package_state, {});

    // Do all PreChecks first and fail fast to avoid running expensive script checks when unnecessary.
    for (Workspace& ws : workspaces) {
        if (!PreChecks(args, ws)) {
            package_state.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
            // Exit early to avoid doing pointless work. Update the failed tx result; the rest are unfinished.
            results.emplace(ws.m_ptx->GetHash(), MempoolAcceptResult::Failure(ws.m_state));
            return PackageMempoolAcceptResult(package_state, std::move(results));
        }
        m_viewmempool.PackageAddTransaction(ws.m_ptx);
    }

    // The lattice key rules hold the provider transactions of one masternode, and those that
    // give away one operator lattice key, apart by what waits in the mempool. The members of a
    // package do not wait there yet when they are checked, so two of them could claim one
    // masternode or one key. A transaction under those rules shares a package with no other
    // provider transaction. (Asked after the members passed alone: where the rules are not
    // active none of them did.)
    if (std::ranges::any_of(txns, [](const auto& tx) { return CTxMemPool::IsLatticeProviderTx(*tx); }) &&
        std::ranges::count_if(txns, [](const auto& tx) { return IsProviderTx(*tx); }) > 1) {
        package_state.Invalid(PackageValidationResult::PCKG_POLICY, "package-protx-pq-not-alone");
        return PackageMempoolAcceptResult(package_state, {});
    }

    // Transactions must meet two minimum feerates: the mempool minimum fee and min relay fee.
    // For transactions consisting of exactly one child and its parents, it suffices to use the
    // package feerate (total modified fees / total size) to check this requirement.
    // Note that this is an aggregate feerate; this function has not checked that there are transactions
    // too low feerate to pay for themselves, or that the child transactions are higher feerate than
    // their parents. Using aggregate feerate may allow "parents pay for child" behavior and permit
    // a child that is below mempool minimum feerate. To avoid these behaviors, callers of
    // AcceptMultipleTransactions need to restrict txns topology (e.g. to ancestor sets) and check
    // the feerates of individuals and subsets.
    const auto m_total_vsize = std::accumulate(workspaces.cbegin(), workspaces.cend(), int64_t{0},
        [](int64_t sum, auto& ws) { return sum + ws.m_vsize; });
    const auto m_total_modified_fees = std::accumulate(workspaces.cbegin(), workspaces.cend(), CAmount{0},
        [](CAmount sum, auto& ws) { return sum + ws.m_modified_fees; });
    const CFeeRate package_feerate(m_total_modified_fees, m_total_vsize);
    std::vector<Txid> all_package_txids;
    all_package_txids.reserve(workspaces.size());
    std::transform(workspaces.cbegin(), workspaces.cend(), std::back_inserter(all_package_txids),
                   [](const auto& ws) { return ws.m_ptx->GetHash(); });
    TxValidationState placeholder_state;
    if (args.m_package_feerates &&
        !CheckFeeRate(m_total_vsize, m_total_modified_fees, placeholder_state)) {
        // Transactions an InstantSend quorum has committed to are exempt, the others have to pay on their own
        int64_t unexempt_vsize{0};
        CAmount unexempt_fees{0};
        for (const Workspace& ws : workspaces) {
            if (HasInstantSendEvidence(*ws.m_ptx)) continue;
            unexempt_vsize += ws.m_vsize;
            unexempt_fees += ws.m_modified_fees;
        }
        TxValidationState unexempt_state;
        if (unexempt_vsize > 0 && !CheckFeeRate(unexempt_vsize, unexempt_fees, unexempt_state)) {
            package_state.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
            return PackageMempoolAcceptResult(package_state, {{workspaces.back().m_ptx->GetHash(),
                MempoolAcceptResult::FeeFailure(placeholder_state, CFeeRate(m_total_modified_fees, m_total_vsize), all_package_txids)}});
        }
    }

    // Apply package mempool ancestor/descendant limits. Skip if there is only one transaction,
    // because it's unnecessary. Also, CPFP carve out can increase the limit for individual
    // transactions, but this exemption is not extended to packages in CheckPackageLimits().
    std::string err_string;
    if (txns.size() > 1 && !PackageMempoolChecks(txns, m_total_vsize, package_state)) {
        return PackageMempoolAcceptResult(package_state, std::move(results));
    }

    for (Workspace& ws : workspaces) {
        ws.m_package_feerate = package_feerate;
        if (!PolicyScriptChecks(args, ws)) {
            // Exit early to avoid doing pointless work. Update the failed tx result; the rest are unfinished.
            package_state.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
            results.emplace(ws.m_ptx -> GetHash(), MempoolAcceptResult::Failure(ws.m_state));
            return PackageMempoolAcceptResult(package_state, std::move(results));
        }
        if (args.m_test_accept) {
            const auto effective_feerate = args.m_package_feerates ? ws.m_package_feerate :
                CFeeRate{ws.m_modified_fees, static_cast<uint32_t>(ws.m_vsize)};
            const auto effective_feerate_txids = args.m_package_feerates ? all_package_txids :
                std::vector<Txid>{ws.m_ptx->GetHash()};
            results.emplace(ws.m_ptx->GetHash(),
                            MempoolAcceptResult::Success(ws.m_vsize, ws.m_base_fees, effective_feerate, effective_feerate_txids));
        }
    }

    if (args.m_test_accept) return PackageMempoolAcceptResult(package_state, std::move(results));

    if (!SubmitPackage(args, workspaces, package_state, results)) {
        // PackageValidationState filled in by SubmitPackage().
        return PackageMempoolAcceptResult(package_state, std::move(results));
    }

    return PackageMempoolAcceptResult(package_state, std::move(results));
}

PackageMempoolAcceptResult MemPoolAccept::AcceptPackage(const Package& package, ATMPArgs& args)
{
    AssertLockHeld(cs_main);
    // Used if returning a PackageMempoolAcceptResult directly from this function.
    PackageValidationState package_state_quit_early;

    // Check that the package is well-formed. If it isn't, we won't try to validate any of the
    // transactions and thus won't return any MempoolAcceptResults, just a package-wide error.

    // Context-free package checks.
    if (!CheckPackageWithAssetUnlocks(package, package_state_quit_early)) return PackageMempoolAcceptResult(package_state_quit_early, {});

    // All transactions in the package must be a parent of the last transaction. This is just an
    // opportunity for us to fail fast on a context-free check without taking the mempool lock.
    if (!IsChildWithParents(package)) {
        package_state_quit_early.Invalid(PackageValidationResult::PCKG_POLICY, "package-not-child-with-parents");
        return PackageMempoolAcceptResult(package_state_quit_early, {});
    }

    // IsChildWithParents() guarantees the package is > 1 transactions.
    assert(package.size() > 1);
    // The package must be 1 child with all of its unconfirmed parents. The package is expected to
    // be sorted, so the last transaction is the child.
    const auto& child = package.back();
    std::unordered_set<uint256, SaltedTxidHasher> unconfirmed_parent_txids;
    std::transform(package.cbegin(), package.cend() - 1,
                   std::inserter(unconfirmed_parent_txids, unconfirmed_parent_txids.end()),
                   [](const auto& tx) { return tx->GetHash(); });

    // All child inputs must refer to a preceding package transaction or a confirmed UTXO. The only
    // way to verify this is to look up the child's inputs in our current coins view (not including
    // mempool), and enforce that all parents not present in the package be available at chain tip.
    // Since this check can bring new coins into the coins cache, keep track of these coins and
    // uncache them if we don't end up submitting this package to the mempool.
    const CCoinsViewCache& coins_tip_cache = m_active_chainstate.CoinsTip();
    for (const auto& input : child->vin) {
        if (!coins_tip_cache.HaveCoinInCache(input.prevout)) {
            args.m_coins_to_uncache.push_back(input.prevout);
        }
    }
    // Using the MemPoolAccept m_view cache allows us to look up these same coins faster later.
    // This should be connecting directly to CoinsTip, not to m_viewmempool, because we specifically
    // require inputs to be confirmed if they aren't in the package.
    m_view.SetBackend(m_active_chainstate.CoinsTip());
    const auto package_or_confirmed = [this, &unconfirmed_parent_txids](const auto& input) {
         return unconfirmed_parent_txids.count(input.prevout.hash) > 0 || m_view.HaveCoin(input.prevout);
    };
    if (!std::all_of(child->vin.cbegin(), child->vin.cend(), package_or_confirmed)) {
        package_state_quit_early.Invalid(PackageValidationResult::PCKG_POLICY, "package-not-child-with-unconfirmed-parents");
        return PackageMempoolAcceptResult(package_state_quit_early, {});
    }
    // Protect against bugs where we pull more inputs from disk that miss being added to
    // coins_to_uncache. The backend will be connected again when needed in PreChecks.
    m_view.SetBackend(m_dummy);

    LOCK(m_pool.cs);
    // Checked on the whole package before any parent is submitted on its own below: a single
    // submission of a fresher claimant would already carry out the eviction.
    if (!CheckPackageAssetUnlockEvictions(package, package_state_quit_early)) return PackageMempoolAcceptResult(package_state_quit_early, {});
    // Stores final results that won't change
    std::map<const uint256, const MempoolAcceptResult> results_final;
    // Node operators are free to set their mempool policies however they please, nodes may receive
    // transactions in different orders, and malicious counterparties may try to take advantage of
    // policy differences to pin or delay propagation of transactions. As such, it's possible for
    // some package transaction(s) to already be in the mempool, and we don't want to reject the
    // entire package in that case (as that could be a censorship vector). De-duplicate the
    // transactions that are already in the mempool, and only call AcceptMultipleTransactions() with
    // the new transactions. This ensures we don't double-count transaction counts and sizes when
    // checking ancestor/descendant limits, or double-count transaction fees for fee-related policy.
    ATMPArgs single_args = ATMPArgs::SingleInPackageAccept(args);
    // Results from individual validation. "Nonfinal" because if a transaction fails by itself but
    // succeeds later (i.e. when evaluated with a fee-bumping child), the result changes (though not
    // reflected in this map). If a transaction fails more than once, we want to return the first
    // result, when it was considered on its own. So changes will only be from invalid -> valid.
    std::map<uint256, MempoolAcceptResult> individual_results_nonfinal;
    bool quit_early{false};
    std::vector<CTransactionRef> txns_package_eval;
    for (const auto& tx : package) {
        const auto& txid = tx->GetHash();
        // There are 2 possibilities: already in mempool or not in mempool. An already confirmed tx
        // is treated as one not in mempool, because all we know is that the inputs aren't available.
        if (m_pool.exists(txid)) {
            // A version 2 asset unlock may be a fresher instance of the transaction already held
            // in the mempool. Give it the same in-place refresh handling as single-tx admission.
            if (IsAssetUnlockWithStableTxid(*tx)) {
                const auto iter = m_pool.GetIter(txid);
                assert(iter != std::nullopt);
                if ((*iter)->GetTx().GetInstanceHash() != tx->GetInstanceHash()) {
                    if (auto refresh_result = TryAssetUnlockRefresh(tx, single_args)) {
                        // The outcome is settled here: a refreshed instance is in the mempool, and a
                        // rejected one is never re-evaluated as part of the package.
                        if (refresh_result->m_result_type == MempoolAcceptResult::ResultType::VALID) {
                            results_final.emplace(txid, *refresh_result);
                        } else {
                            quit_early = true;
                            package_state_quit_early.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
                            individual_results_nonfinal.emplace(txid, *refresh_result);
                        }
                        continue;
                    }
                }
            }
            // Exact transaction already exists in the mempool.
            const auto& entry{*Assert(m_pool.GetEntry(txid))};
            results_final.emplace(txid, MempoolAcceptResult::MempoolTx(entry.GetTxSize(), entry.GetFee()));
        } else {
            // Transaction does not already exist in the mempool.
            // Try submitting the transaction on its own.
            const auto single_res = AcceptSingleTransaction(tx, single_args);
            if (single_res.m_result_type == MempoolAcceptResult::ResultType::VALID) {
                // The transaction succeeded on its own and is now in the mempool. Don't include it
                // in package validation, because its fees should only be "used" once.
                assert(m_pool.exists(txid));
                results_final.emplace(txid, single_res);
            } else if (single_res.m_state.GetResult() != TxValidationResult::TX_RECONSIDERABLE &&
                       single_res.m_state.GetResult() != TxValidationResult::TX_MISSING_INPUTS) {
                // Package validation policy only differs from individual policy in its evaluation
                // of feerate. For example, if a transaction fails here due to violation of a
                // consensus rule, the result will not change when it is submitted as part of a
                // package. To minimize the amount of repeated work, unless the transaction fails
                // due to feerate or missing inputs (its parent is a previous transaction in the
                // package that failed due to feerate), don't run package validation. Note that this
                // decision might not make sense if different types of packages are allowed in the
                // future.  Continue individually validating the rest of the transactions, because
                // some of them may still be valid.
                quit_early = true;
                package_state_quit_early.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
                individual_results_nonfinal.emplace(txid, single_res);
            } else {
                individual_results_nonfinal.emplace(txid, single_res);
                txns_package_eval.push_back(tx);
            }
        }
    }

    // Quit early because package validation won't change the result or the entire package has
    // already been submitted.
    if (quit_early || txns_package_eval.empty()) {
        for (const auto& [txid, mempoolaccept_res] : individual_results_nonfinal) {
            Assume(results_final.emplace(txid, mempoolaccept_res).second);
            Assume(mempoolaccept_res.m_result_type == MempoolAcceptResult::ResultType::INVALID);
        }
        return PackageMempoolAcceptResult(package_state_quit_early, std::move(results_final));
    }
    // Validate the (deduplicated) transactions as a package. Note that submission_result has its
    // own PackageValidationState; package_state_quit_early is unused past this point.
    auto submission_result = AcceptMultipleTransactions(txns_package_eval, args);
    // Include already-in-mempool transaction results in the final result.
    for (const auto& [txid, mempoolaccept_res] : results_final) {
        Assume(submission_result.m_tx_results.emplace(txid, mempoolaccept_res).second);
        Assume(mempoolaccept_res.m_result_type != MempoolAcceptResult::ResultType::INVALID);
    }
    if (submission_result.m_state.GetResult() == PackageValidationResult::PCKG_TX) {
        // Package validation failed because one or more transactions failed. Provide a result for
        // each transaction; if AcceptMultipleTransactions() didn't return a result for a tx,
        // include the previous individual failure reason.
        submission_result.m_tx_results.insert(individual_results_nonfinal.cbegin(),
                                              individual_results_nonfinal.cend());
        Assume(submission_result.m_tx_results.size() == package.size());
    }
    return submission_result;
}

} // anon namespace

PQOutputsState GetPQOutputsState(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    AssertLockHeld(::cs_main);
    if (!ArePQOutputsKnown() || pindexPrev == nullptr) return PQOutputsState::INACTIVE;
    const Consensus::Params& params{chainman.GetConsensus()};
    const Consensus::BIP9Deployment& deployment{params.vDeployments[Consensus::DEPLOYMENT_PQAI2]};
    const auto known_state_after = [&](const CBlockIndex* prev) -> std::optional<ThresholdState> {
        try {
            return chainman.VersionBitsCacheFor(prev).State(prev, params, Consensus::DEPLOYMENT_PQAI2);
        } catch (const BlockDataUnavailableError&) {
            // (what a snapshot chain state lacks: no std::exception; a block that cannot be read
            // from disk is no reason to guess)
        } catch (const EvoDbMissingStateError&) {
        }
        return std::nullopt;
    };
    const auto answer = [](ThresholdState state) { return state == ThresholdState::ACTIVE ? PQOutputsState::ACTIVE : PQOutputsState::INACTIVE; };
    if (const auto state{known_state_after(pindexPrev)}) return answer(*state);

    // What headers show: no deployment starts before its start time, or is active below the
    // height it may be active from
    if (pindexPrev->GetMedianTimePast() < deployment.nStartTime || pindexPrev->nHeight + 1 < deployment.min_activation_height) {
        return PQOutputsState::INACTIVE;
    }
    // and what follows from the state after a block the node has connected, below this one: the
    // state changes at the end of a window and by one step (started, locked in, active)
    const CBlockIndex* const connected{chainman.ActiveChain().FindFork(pindexPrev)};
    const auto connected_state{connected ? known_state_after(connected) : std::nullopt};
    if (!connected_state) return PQOutputsState::UNKNOWN;
    const int period{deployment.nWindowSize ? static_cast<int>(deployment.nWindowSize) : static_cast<int>(params.nMinerConfirmationWindow)};
    const auto window_end = [period](const CBlockIndex* prev) { return prev->nHeight - ((prev->nHeight + 1) % period); };
    const int steps{(window_end(pindexPrev) - window_end(connected)) / period};
    switch (*connected_state) {
    case ThresholdState::ACTIVE:
        return PQOutputsState::ACTIVE;
    case ThresholdState::FAILED:
        return PQOutputsState::INACTIVE;
    case ThresholdState::LOCKED_IN:
        // From here on headers decide: active from the first window that ends at the height it may be active from
        return steps >= 1 && window_end(pindexPrev) + 1 >= deployment.min_activation_height ? PQOutputsState::ACTIVE : PQOutputsState::INACTIVE;
    case ThresholdState::STARTED:
        return steps < 2 ? PQOutputsState::INACTIVE : PQOutputsState::UNKNOWN;
    case ThresholdState::DEFINED:
        return steps < 3 ? PQOutputsState::INACTIVE : PQOutputsState::UNKNOWN;
    }
    return PQOutputsState::UNKNOWN;
}


MempoolAcceptResult AcceptToMemoryPool(Chainstate& active_chainstate, const CTransactionRef& tx,
                                       int64_t accept_time, bool bypass_limits, bool test_accept)
{
    AssertLockHeld(::cs_main);
    const CChainParams& chainparams{active_chainstate.m_chainman.GetParams()};
    assert(active_chainstate.GetMempool() != nullptr);
    CTxMemPool& pool{*active_chainstate.GetMempool()};

    std::vector<COutPoint> coins_to_uncache;
    auto args = MemPoolAccept::ATMPArgs::SingleAccept(chainparams, accept_time, bypass_limits, coins_to_uncache, test_accept);
    MempoolAcceptResult result = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        try {
            return MemPoolAccept(pool, active_chainstate).AcceptSingleTransaction(tx, args);
        } catch (const evo::LocalStateError& e) {
            // This node's Evo state cannot judge the transaction: an error, not
            // invalidity, and the coins it loaded are dropped like any failure's.
            TxValidationState state;
            state.Error(strprintf("evo-local-unavailable: %s", e.what()));
            return MempoolAcceptResult::Failure(state);
        }
    }();
    if (result.m_result_type != MempoolAcceptResult::ResultType::VALID || test_accept) {
        if (result.m_result_type != MempoolAcceptResult::ResultType::VALID) {
            LogPrint(BCLog::MEMPOOL, "%s: %s %s (%s)\n", __func__, tx->GetHash().ToString(), result.m_state.GetRejectReason(), result.m_state.GetDebugMessage());
        }

        // Remove coins that were not present in the coins cache before calling;
        // AcceptSingleTransaction(); this is to prevent memory DoS in case we receive a large
        // number of invalid transactions that attempt to overrun the in-memory coins cache
        // (`CCoinsViewCache::cacheCoins`).

        for (const COutPoint& hashTx : coins_to_uncache)
            active_chainstate.CoinsTip().Uncache(hashTx);
        TRACE2(mempool, rejected,
                tx->GetHash().data(),
                result.m_state.GetRejectReason().c_str()
        );
    }
    // After we've (potentially) uncached entries, ensure our coins cache is still within its size limits
    BlockValidationState state_dummy;
    active_chainstate.FlushStateToDisk(state_dummy, FlushStateMode::PERIODIC);
    return result;
}

PackageMempoolAcceptResult ProcessNewPackage(Chainstate& active_chainstate, CTxMemPool& pool,
                                             const Package& package, bool test_accept)
{
    AssertLockHeld(cs_main);
    assert(!package.empty());
    assert(std::all_of(package.cbegin(), package.cend(), [](const auto& tx){return tx != nullptr;}));

    std::vector<COutPoint> coins_to_uncache;
    const CChainParams& chainparams = active_chainstate.m_chainman.GetParams();
    auto result = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        AssertLockHeld(cs_main);
        try {
            if (test_accept) {
                auto args = MemPoolAccept::ATMPArgs::PackageTestAccept(chainparams, GetTime(), coins_to_uncache);
                return MemPoolAccept(pool, active_chainstate).AcceptMultipleTransactions(package, args);
            } else {
                auto args = MemPoolAccept::ATMPArgs::PackageChildWithParents(chainparams, GetTime(), coins_to_uncache);
                return MemPoolAccept(pool, active_chainstate).AcceptPackage(package, args);
            }
        } catch (const evo::LocalStateError& e) {
            // This node's Evo state cannot judge the package: an error of this
            // mempool, not invalidity.
            PackageValidationState state;
            state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR, "evo-local-unavailable", e.what());
            return PackageMempoolAcceptResult(state, {});
        }
    }();

    // Uncache coins pertaining to transactions that were not submitted to the mempool.
    if (test_accept || result.m_state.IsInvalid()) {
        for (const COutPoint& hashTx : coins_to_uncache) {
            active_chainstate.CoinsTip().Uncache(hashTx);
        }
    }
    // Ensure the coins cache is still within limits.
    BlockValidationState state_dummy;
    active_chainstate.FlushStateToDisk(state_dummy, FlushStateMode::PERIODIC);
    return result;
}

double ConvertBitsToDouble(unsigned int nBits)
{
    int nShift = (nBits >> 24) & 0xff;

    double dDiff = (double)0x0000ffff / (double)(nBits & 0x00ffffff);

    while (nShift < 29)
    {
        dDiff *= 256.0;
        nShift++;
    }
    while (nShift > 29)
    {
        dDiff /= 256.0;
        nShift--;
    }

    return dDiff;
}

/*
NOTE:   unlike bitcoin we are using PREVIOUS block height here,
        might be a good idea to change this to use prev bits
        but current height to avoid confusion.
*/
static std::pair<CAmount, CAmount> GetBlockSubsidyHelper(int nPrevBits, int nPrevHeight, const Consensus::Params& consensusParams, bool fV20Active)
{
    double dDiff;
    CAmount nSubsidyBase;

    if (nPrevHeight <= 4500 && Params().GetChainType() == ChainType::MAIN) {
        /* a bug which caused diff to not be correctly calculated */
        dDiff = (double)0x0000ffff / (double)(nPrevBits & 0x00ffffff);
    } else {
        dDiff = ConvertBitsToDouble(nPrevBits);
    }

    const bool isDevnet = Params().GetChainType() == ChainType::DEVNET;
    const bool force_fixed_base_subsidy = fV20Active || (isDevnet && nPrevHeight >= consensusParams.nHighSubsidyBlocks);
    if (force_fixed_base_subsidy) {
        // Originally, nSubsidyBase calculations relied on difficulty. Once Platform is live,
        // it must be able to calculate platformReward. However, we don't want it to constantly
        // get blocks difficulty from the payment chain, so we set the nSubsidyBase to a fixed
        // value starting from V20 activation. Note, that it doesn't affect mainnet really
        // because blocks difficulty there is very high already.
        // Devnets get fixed nSubsidyBase starting from nHighSubsidyBlocks to better mimic mainnet.
        nSubsidyBase = 5;
    } else if (nPrevHeight < 5465) {
        // Early ages...
        // 1111/((x+1)^2)
        nSubsidyBase = (1111.0 / (pow((dDiff+1.0),2.0)));
        if(nSubsidyBase > 500) nSubsidyBase = 500;
        else if(nSubsidyBase < 1) nSubsidyBase = 1;
    } else if (nPrevHeight < 17000 || (dDiff <= 75 && nPrevHeight < 24000)) {
        // CPU mining era
        // 11111/(((x+51)/6)^2)
        nSubsidyBase = (11111.0 / (pow((dDiff+51.0)/6.0,2.0)));
        if(nSubsidyBase > 500) nSubsidyBase = 500;
        else if(nSubsidyBase < 25) nSubsidyBase = 25;
    } else {
        // GPU/ASIC mining era
        // 2222222/(((x+2600)/9)^2)
        nSubsidyBase = (2222222.0 / (pow((dDiff+2600.0)/9.0,2.0)));
        if(nSubsidyBase > 25) nSubsidyBase = 25;
        else if(nSubsidyBase < 5) nSubsidyBase = 5;
    }

    CAmount nSubsidy = nSubsidyBase * COIN;

    // yearly decline of production by ~7.1% per year, projected ~18M coins max by year 2050+.
    for (int i = consensusParams.nSubsidyHalvingInterval; i <= nPrevHeight; i += consensusParams.nSubsidyHalvingInterval) {
        nSubsidy -= nSubsidy/14;
    }

    if (nPrevHeight < consensusParams.nHighSubsidyBlocks) {
        assert(isDevnet);
        nSubsidy *= consensusParams.nHighSubsidyFactor;
    }

    CAmount nSuperblockPart{};
    // Hard fork to reduce the block reward by 10 extra percent (allowing budget/superblocks)
    if (nPrevHeight > consensusParams.nBudgetPaymentsStartBlock) {
        // Once v20 is active, the treasury is 20% instead of 10%
        nSuperblockPart = nSubsidy / (fV20Active ? 5 : 10);
    }
    return {nSubsidy - nSuperblockPart, nSuperblockPart};
}

CAmount GetSuperblockSubsidyInner(int nPrevBits, int nPrevHeight, const Consensus::Params& consensusParams, bool fV20Active)
{
    const auto [nSubsidy, nSuperblock] = GetBlockSubsidyHelper(nPrevBits, nPrevHeight, consensusParams, fV20Active);
    return nSuperblock;
}

CAmount GetBlockSubsidyInner(int nPrevBits, int nPrevHeight, const Consensus::Params& consensusParams, bool fV20Active)
{
    const auto [nSubsidy, nSuperblock] = GetBlockSubsidyHelper(nPrevBits, nPrevHeight, consensusParams, fV20Active);
    return nSubsidy;
}

CAmount GetBlockSubsidy(const CBlockIndex* const pindex, const Consensus::Params& consensusParams)
{
    if (pindex->pprev == nullptr) return Params().GenesisBlock().vtx[0]->GetValueOut();
    const bool isV20Active{DeploymentActiveAt(*pindex, consensusParams, Consensus::DEPLOYMENT_V20)};
    return GetBlockSubsidyInner(pindex->pprev->nBits, pindex->pprev->nHeight, consensusParams, isV20Active);
}

CAmount GetSuperblockPaymentsLimit(int nBlockHeight, const Consensus::Params& consensusParams)
{
    if (!IsSuperblockHeight(nBlockHeight, consensusParams)) {
        return 0;
    }

    const bool fV20Active{nBlockHeight >= consensusParams.V20Height};

    // min subsidy for high diff networks and vice versa
    int nBits = consensusParams.fPowAllowMinDifficultyBlocks ? UintToArith256(consensusParams.powLimit).GetCompact() : 1;
    // some part of all blocks issued during the cycle goes to superblock, see GetBlockSubsidy
    CAmount nSuperblockPartOfSubsidy = GetSuperblockSubsidyInner(nBits, nBlockHeight - 1, consensusParams, fV20Active);
    CAmount nPaymentsLimit = nSuperblockPartOfSubsidy * consensusParams.nSuperblockCycle;
    LogPrint(BCLog::GOBJECT, "%s -- Valid superblock height %d, payments max %lld\n", __func__, nBlockHeight, nPaymentsLimit);

    return nPaymentsLimit;
}

CoinsViews::CoinsViews(DBParams db_params, CoinsViewOptions options)
    : m_dbview{std::move(db_params), std::move(options)},
      m_catcherview(&m_dbview) {}

void CoinsViews::InitCache()
{
    AssertLockHeld(::cs_main);
    m_cacheview = std::make_unique<CCoinsViewCache>(&m_catcherview);
}

Chainstate::Chainstate(CTxMemPool* mempool,
                         BlockManager& blockman,
                         ChainstateManager& chainman,
                         std::unique_ptr<EvoChainState> evo,
                         const chainlock::Chainlocks& chainlocks,
                         llmq::CInstantSendManager* isman,
                         std::optional<uint256> from_snapshot_blockhash)
    : m_mempool(mempool),
      m_evoDb{*Assert(evo)->evodb},
      m_evo{std::move(evo)},
      m_blockman(blockman),
      m_chainman(chainman),
      m_from_snapshot_blockhash(from_snapshot_blockhash),
      m_special_tx{*m_evo->special_tx},
      m_chainlocks{chainlocks},
      m_isman{isman}
{
    m_evo->SetChain(m_chain);
    if (m_mempool) m_mempool->SetDeterministicMNManager(m_evo->dmnman.get());
}

Chainstate::~Chainstate() = default;

std::string Chainstate::EvoDbInconsistencyMessage()
{
    return "Found EvoDB inconsistency, you must reindex to continue";
}

const CBlockIndex* Chainstate::SnapshotBase()
{
    if (!m_from_snapshot_blockhash) return nullptr;
    // Unlike upstream, a missing base block is not Assert()ed away: synthetic
    // unit fixtures activate a snapshot chainstate before inserting its base
    // into the block index, and ChainstateManager::LoadBlockIndex() reports a
    // missing on-disk base as a startup error rather than an abort. Callers
    // that require existence Assert at the call site.
    if (!m_cached_snapshot_base) {
        m_cached_snapshot_base = m_chainman.m_blockman.LookupBlockIndex(*m_from_snapshot_blockhash);
        if (m_cached_snapshot_base) m_evo->origin.SetSnapshotBaseIndex(m_cached_snapshot_base, m_cached_snapshot_base->nHeight);
    }
    return m_cached_snapshot_base;
}

void Chainstate::InitCoinsDB(
    size_t cache_size_bytes,
    bool in_memory,
    bool should_wipe,
    fs::path leveldb_name)
{
    if (m_from_snapshot_blockhash) {
        leveldb_name += node::SNAPSHOT_CHAINSTATE_SUFFIX;
    }

    m_coins_views = std::make_unique<CoinsViews>(
        DBParams{
            .path = m_chainman.m_options.datadir / leveldb_name,
            .cache_bytes = cache_size_bytes,
            .memory_only = in_memory,
            .wipe_data = should_wipe,
            .obfuscate = true,
            .options = m_chainman.m_options.coins_db},
        m_chainman.m_options.coins_view);
}

void Chainstate::InitCoinsCache(size_t cache_size_bytes)
{
    AssertLockHeld(::cs_main);
    assert(m_coins_views != nullptr);
    m_coinstip_cache_size_bytes = cache_size_bytes;
    m_coins_views->InitCache();
}

// Note that though this is marked const, we may end up modifying `m_cached_finished_ibd`, which
// is a performance-related implementation detail. This function must be marked
// `const` so that `CValidationInterface` clients (which are given a `const Chainstate*`)
// can call it.
//
bool ChainstateManager::IsInitialBlockDownload() const
{
    // Optimization: pre-test latch before taking the lock.
    if (m_cached_finished_ibd.load(std::memory_order_relaxed))
        return false;

    LOCK(cs_main);
    if (m_cached_finished_ibd.load(std::memory_order_relaxed))
        return false;
    if (m_blockman.LoadingBlocks()) {
        return true;
    }
    CChain& chain{ActiveChain()};
    if (chain.Tip() == nullptr) {
        return true;
    }
    if (chain.Tip()->nChainWork < MinimumChainWork()) {
        return true;
    }
    if (chain.Tip()->Time() < Now<NodeSeconds>() - m_options.max_tip_age) {
        return true;
    }
    LogPrintf("Leaving InitialBlockDownload (latching to false)\n");
    m_cached_finished_ibd.store(true, std::memory_order_relaxed);
    return false;
}

void Chainstate::CheckForkWarningConditions()
{
    AssertLockHeld(cs_main);

    // Before we get past initial download, we cannot reliably alert about forks
    // (we assume we don't get stuck on a fork before finishing our initial sync)
    // Also not applicable to the background chainstate
    if (m_chainman.IsInitialBlockDownload() || this->GetRole() == ChainstateRole::BACKGROUND) {
        return;
    }

    if (m_chainman.m_best_invalid && m_chainman.m_best_invalid->nChainWork > m_chain.Tip()->nChainWork + (GetBlockProof(*m_chain.Tip()) * 6)) {
        LogPrintf("%s: Warning: Found invalid chain which has higher work (at least ~6 blocks worth of work) than our best chain.\nChain state database corruption likely.\n", __func__);
        SetfLargeWorkInvalidChainFound(true);
    } else {
        SetfLargeWorkInvalidChainFound(false);
    }
}

// Called both upon regular invalid block discovery *and* InvalidateBlock
void Chainstate::InvalidChainFound(CBlockIndex* pindexNew)
{
    AssertLockHeld(cs_main);

    ::g_stats_client->inc("warnings.InvalidChainFound", 1.0f);

    if (!m_chainman.m_best_invalid || pindexNew->nChainWork > m_chainman.m_best_invalid->nChainWork) {
        m_chainman.m_best_invalid = pindexNew;
    }
    SetBlockFailureFlags(pindexNew);
    if (m_chainman.m_best_header != nullptr && m_chainman.m_best_header->GetAncestor(pindexNew->nHeight) == pindexNew) {
        m_chainman.RecalculateBestHeader();
    }

    LogPrintf("%s: invalid block=%s  height=%d  log2_work=%f  date=%s\n", __func__,
      pindexNew->GetBlockHash().ToString(), pindexNew->nHeight,
      log(pindexNew->nChainWork.getdouble())/log(2.0), FormatISO8601DateTime(pindexNew->GetBlockTime()));
    CBlockIndex *tip = m_chain.Tip();
    assert (tip);
    LogPrintf("%s:  current best=%s  height=%d  log2_work=%f  date=%s\n", __func__,
      tip->GetBlockHash().ToString(), m_chain.Height(), log(tip->nChainWork.getdouble())/log(2.0),
      FormatISO8601DateTime(tip->GetBlockTime()));
    CheckForkWarningConditions();
}

void Chainstate::ConflictingChainFound(CBlockIndex* pindexNew)
{
    AssertLockHeld(cs_main);

    ::g_stats_client->inc("warnings.ConflictingChainFound", 1.0f);

    LogPrintf("%s: conflicting block=%s  height=%d  log2_work=%f  date=%s\n", __func__,
      pindexNew->GetBlockHash().ToString(), pindexNew->nHeight,
      log(pindexNew->nChainWork.getdouble())/log(2.0), FormatISO8601DateTime(pindexNew->GetBlockTime()));
    CBlockIndex *tip = m_chain.Tip();
    assert (tip);
    LogPrintf("%s:  current best=%s  height=%d  log2_work=%f  date=%s\n", __func__,
      tip->GetBlockHash().ToString(), m_chain.Height(), log(tip->nChainWork.getdouble())/log(2.0),
      FormatISO8601DateTime(tip->GetBlockTime()));
    CheckForkWarningConditions();
}

// Same as InvalidChainFound, above, except not called directly from InvalidateBlock,
// which does its own setBlockIndexCandidates manageent.
void Chainstate::InvalidBlockFound(CBlockIndex *pindex, const BlockValidationState &state)
{
    AssertLockHeld(cs_main);

    ::g_stats_client->inc("warnings.InvalidBlockFound", 1.0f);
    if (state.GetResult() != BlockValidationResult::BLOCK_MUTATED) {
        pindex->nStatus |= BLOCK_FAILED_VALID;
        m_chainman.m_failed_blocks.insert(pindex);
        m_blockman.m_dirty_blockindex.insert(pindex);
        setBlockIndexCandidates.erase(pindex);
        InvalidChainFound(pindex);
    }
}

void UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, CTxUndo &txundo, int nHeight)
{
    // mark inputs spent
    if (!tx.IsCoinBase()) {
        txundo.vprevout.reserve(tx.vin.size());
        for (const CTxIn &txin : tx.vin) {
            txundo.vprevout.emplace_back();
            bool is_spent = inputs.SpendCoin(txin.prevout, &txundo.vprevout.back());
            assert(is_spent);
        }
    }
    // add outputs
    AddCoins(inputs, tx, nHeight);
}

bool CScriptCheck::operator()() {
    const CScript &scriptSig = ptxTo->vin[nIn].scriptSig;
    const CScriptWitness *witness = &ptxTo->vin[nIn].scriptWitness;
    return VerifyScript(scriptSig, m_tx_out.scriptPubKey, witness, nFlags, CachingTransactionSignatureChecker(ptxTo, nIn, m_tx_out.nValue, *txdata, cacheStore), &error, &m_rests_on_ecdsa_alone);
}

static CuckooCache::cache<uint256, SignatureCacheHasher> g_scriptExecutionCache;
static CSHA256 g_scriptExecutionCacheHasher;

bool InitScriptExecutionCache(size_t max_size_bytes)
{
    // Setup the salted hasher
    uint256 nonce = GetRandHash();
    // We want the nonce to be 64 bytes long to force the hasher to process
    // this chunk, which makes later hash computations more efficient. We
    // just write our 32-byte entropy twice to fill the 64 bytes.
    g_scriptExecutionCacheHasher.Write(nonce.begin(), 32);
    g_scriptExecutionCacheHasher.Write(nonce.begin(), 32);

    auto setup_results = g_scriptExecutionCache.setup_bytes(max_size_bytes);
    if (!setup_results) return false;

    const auto [num_elems, approx_size_bytes] = *setup_results;
    LogPrintf("Using %zu MiB out of %zu MiB requested for script execution cache, able to store %zu elements\n",
              approx_size_bytes >> 20, max_size_bytes >> 20, num_elems);
    return true;
}

/**
 * Check whether all of this transaction's input scripts succeed.
 *
 * This involves ECDSA signature checks so can be computationally intensive. This function should
 * only be called after the cheap sanity checks in CheckTxInputs passed.
 *
 * If pvChecks is not nullptr, script checks are pushed onto it instead of being performed inline. Any
 * script checks which are not necessary (eg due to script execution cache hits) are, obviously,
 * not pushed onto pvChecks/run.
 *
 * Setting cacheSigStore/cacheFullScriptStore to false will remove elements from the corresponding cache
 * which are matched. This is useful for checking blocks where we will likely never need the cache
 * entry again.
 *
 * Note that we may set state.reason to NOT_STANDARD for extra soft-fork flags in flags, block-checking
 * callers should probably reset it to CONSENSUS in such cases.
 *
 * Non-static (and re-declared) in src/test/txvalidationcache_tests.cpp
 */
bool CheckInputScripts(const CTransaction& tx, TxValidationState& state,
                       const CCoinsViewCache& inputs, unsigned int flags, bool cacheSigStore,
                       bool cacheFullScriptStore, PrecomputedTransactionData& txdata,
                       std::vector<CScriptCheck>* pvChecks, const EcdsaFreeze* freeze,
                       std::vector<COutPoint>* ecdsa_only_large_inputs)
{
    auto start = Now<SteadyMilliseconds>();
    if (tx.IsCoinBase()) return true;

    // The inputs the ECDSA freeze applies to: those worth more than 100 DASH that it does not
    // exempt. They are checked with SCRIPT_VERIFY_ECDSA_FROZEN, and the cache entry says which.
    std::vector<uint32_t> frozen;
    if (freeze) {
        for (uint32_t i = 0; i < tx.vin.size(); ++i) {
            const COutPoint& prevout{tx.vin[i].prevout};
            if (!pqsig::IsFreezeAmount(inputs.AccessCoin(prevout).out.nValue)) continue;
            if (freeze->exempt && freeze->exempt(prevout)) continue;
            frozen.push_back(i);
        }
    }

    if (pvChecks) {
        pvChecks->reserve(tx.vin.size());
    }

    // First check if script executions have been cached with the same
    // flags. Note that this assumes that the inputs provided are
    // correct (ie that the transaction hash which is in tx's prevouts
    // properly commits to the scriptPubKey in the inputs view of that
    // transaction).
    uint256 hashCacheEntry;
    CSHA256 hasher = g_scriptExecutionCacheHasher;
    hasher.Write(UCharCast(tx.GetHash().begin()), 32).Write((unsigned char*)&flags, sizeof(flags));
    for (const uint32_t i : frozen) {
        unsigned char ser_index[4];
        WriteLE32(ser_index, i);
        hasher.Write(ser_index, sizeof(ser_index));
    }
    hasher.Finalize(hashCacheEntry.begin());
    AssertLockHeld(cs_main); //TODO: Remove this requirement by making CuckooCache not require external locks
    // A caller that wants to know how the inputs are authorised needs the scripts run.
    if (!Assume(!ecdsa_only_large_inputs || !pvChecks)) return false;
    if (ecdsa_only_large_inputs) ecdsa_only_large_inputs->clear();
    if (!ecdsa_only_large_inputs && g_scriptExecutionCache.contains(hashCacheEntry, !cacheFullScriptStore)) {
        return true;
    }

    const bool pq_enforced{(flags & SCRIPT_VERIFY_PQ) != 0};
    if (!txdata.m_ready || (pq_enforced && txdata.m_spent_outputs.size() != tx.vin.size())) {
        // The post-quantum signature hash commits to every output the transaction spends
        std::vector<CTxOut> spent_outputs;
        if (pq_enforced) {
            spent_outputs.reserve(tx.vin.size());
            for (const CTxIn& txin : tx.vin) {
                const Coin& coin = inputs.AccessCoin(txin.prevout);
                assert(!coin.IsSpent());
                spent_outputs.emplace_back(coin.out);
            }
        }
        txdata = PrecomputedTransactionData{};
        txdata.Init(tx, std::move(spent_outputs));
    }

    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        const COutPoint &prevout = tx.vin[i].prevout;
        const Coin& coin = inputs.AccessCoin(prevout);
        assert(!coin.IsSpent());

        // We very carefully only pass in things to CScriptCheck which
        // are clearly committed to by tx' witness hash. This provides
        // a sanity check that our caching is not introducing consensus
        // failures through additional data in, eg, the coins being
        // spent being checked as a part of CScriptCheck.

        // Verify signature
        const unsigned int input_flags{std::binary_search(frozen.begin(), frozen.end(), i) ? flags | SCRIPT_VERIFY_ECDSA_FROZEN : flags};
        CScriptCheck check(coin.out, tx, i, input_flags, cacheSigStore, &txdata);
        if (pvChecks) {
            pvChecks->emplace_back(std::move(check));
        } else if (!check()) {
            const bool hasNonMandatoryFlags = (flags & STANDARD_NOT_MANDATORY_VERIFY_FLAGS) != 0;

            // (the error of the mandatory flags alone, where the non-mandatory ones failed first)
            ScriptError mandatory_error{check.GetScriptError()};
            if (hasNonMandatoryFlags) {
                // Check whether the failure was caused by a
                // non-mandatory script verification check, such as
                // non-standard DER encodings or non-null dummy
                // arguments; if so, ensure we return NOT_STANDARD
                // instead of CONSENSUS to avoid downstream users
                // splitting the network between upgraded and
                // non-upgraded nodes by banning CONSENSUS-failing
                // data providers.
                CScriptCheck check2(coin.out, tx, i,
                        (input_flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS), cacheSigStore, &txdata);
                if (check2())
                    return state.Invalid(TxValidationResult::TX_NOT_STANDARD, strprintf("non-mandatory-script-verify-flag (%s)", ScriptErrorString(check.GetScriptError())));
                mandatory_error = check2.GetScriptError();
            }
            // MANDATORY flag failures correspond to
            // TxValidationResult::TX_CONSENSUS. Because CONSENSUS
            // failures are the most serious case of validation
            // failures, we may need to consider using
            // RECENT_CONSENSUS_CHANGE for any script failure that
            // could be due to non-upgraded nodes which we may want to
            // support, to avoid splitting the network (but this
            // depends on the details of how net_processing handles
            // such errors).
            // A frozen spend was valid one block ago for a peer that is one block behind at the
            // activation of the freeze, so it is not a reason to punish the peer.
            const TxValidationResult result{mandatory_error == SCRIPT_ERR_ECDSA_FROZEN ? TxValidationResult::TX_RECENT_CONSENSUS_CHANGE
                                                                                                : TxValidationResult::TX_CONSENSUS};
            return state.Invalid(result, strprintf("mandatory-script-verify-flag-failed (%s)", ScriptErrorString(check.GetScriptError())));
        } else if (ecdsa_only_large_inputs && check.RestsOnEcdsaAlone() && pqsig::IsFreezeAmount(coin.out.nValue)) {
            ecdsa_only_large_inputs->push_back(prevout);
        }
    }

    if (cacheFullScriptStore && !pvChecks) {
        // We executed all of the provided scripts, and were told to
        // cache the result. Do so now.
        g_scriptExecutionCache.insert(hashCacheEntry);
    }

    auto finish = Now<SteadyMilliseconds>();
    auto diff = finish - start;
    ::g_stats_client->timing("CheckInputScripts_ms", count_milliseconds(diff), 1.0f);
    return true;
}

bool FatalError(Notifications& notifications, BlockValidationState& state, const std::string& strMessage, const bilingual_str& userMessage)
{
    notifications.fatalError(strMessage, userMessage);
    return state.Error(strMessage);
}

/**
 * Restore the UTXO in a Coin at a given COutPoint
 * @param undo The Coin to be restored.
 * @param view The coins view to which to apply the changes.
 * @param out The out point that corresponds to the tx input.
 * @return A DisconnectResult as an int
 */
int ApplyTxInUndo(Coin&& undo, CCoinsViewCache& view, const COutPoint& out)
{
    bool fClean = true;

    if (view.HaveCoin(out)) fClean = false; // overwriting transaction output

    if (undo.nHeight == 0) {
        // Missing undo metadata (height and coinbase). Older versions included this
        // information only in undo records for the last spend of a transactions'
        // outputs. This implies that it must be present for some other output of the same tx.
        const Coin& alternate = AccessByTxid(view, out.hash);
        if (!alternate.IsSpent()) {
            undo.nHeight = alternate.nHeight;
            undo.fCoinBase = alternate.fCoinBase;
        } else {
            return DISCONNECT_FAILED; // adding output for transaction without known metadata
        }
    }
    // If the coin already exists as an unspent coin in the cache, then the
    // possible_overwrite parameter to AddCoin must be set to true. We have
    // already checked whether an unspent coin exists above using HaveCoin, so
    // we don't need to guess. When fClean is false, an unspent coin already
    // existed and it is an overwrite.
    view.AddCoin(out, std::move(undo), !fClean);

    return fClean ? DISCONNECT_OK : DISCONNECT_UNCLEAN;
}

/** Undo the effects of this block (with given index) on the UTXO set represented by coins.
 *  When FAILED is returned, view is left in an indeterminate state. */
DisconnectResult Chainstate::DisconnectBlock(const CBlock& block, const CBlockIndex* pindex, CCoinsViewCache& view)
{
    AssertLockHeld(cs_main);
    bool fDIP0003Active = DeploymentActiveAt(*pindex, m_chainman.GetConsensus(), Consensus::DEPLOYMENT_DIP0003);
    if (fDIP0003Active && !m_evoDb.VerifyBestBlock(pindex->GetBlockHash())) {
        // Nodes that upgraded after DIP3 activation will have to reindex to ensure evodb consistency
        m_chainman.GetNotifications().fatalError(EvoDbInconsistencyMessage());
        return DISCONNECT_FAILED;
    }

    auto start = Now<SteadyMilliseconds>();

    bool fClean = true;

    CBlockUndo blockUndo;
    if (!m_blockman.UndoReadFromDisk(blockUndo, *pindex)) {
        LogError("DisconnectBlock(): failure reading undo data\n");
        return DISCONNECT_FAILED;
    }

    if (blockUndo.vtxundo.size() + 1 != block.vtx.size()) {
        LogError("DisconnectBlock(): block and undo data inconsistent\n");
        return DISCONNECT_FAILED;
    }

    MNListUpdates mnlist_updates;
    if (!m_special_tx.UndoSpecialTxsInBlock(*this, block, pindex, mnlist_updates)) {
        LogError("DisconnectBlock(): UndoSpecialTxsInBlock failed\n");
        return DISCONNECT_FAILED;
    }

    // Ignore blocks that contain transactions which are 'overwritten' by later transactions,
    // unless those are already completely spent.
    // See https://github.com/bitcoin/bitcoin/issues/22596 for additional information.
    // Note: the blocks specified here are different than the ones used in ConnectBlock because DisconnectBlock
    // unwinds the blocks in reverse. As a result, the inconsistency is not discovered until the earlier
    // blocks with the duplicate coinbase transactions are disconnected.
    // NOTE: dash blockchain doesn't have any violations
    bool fEnforceBIP30 = true;

    // undo transactions in reverse order
    for (int i = block.vtx.size() - 1; i >= 0; i--) {
        const CTransaction &tx = *(block.vtx[i]);
        uint256 hash = tx.GetHash();
        bool is_coinbase = tx.IsCoinBase();
        bool is_bip30_exception = (is_coinbase && !fEnforceBIP30);

        // Check that all outputs are available and match the outputs in the block itself
        // exactly.
        for (size_t o = 0; o < tx.vout.size(); o++) {
            if (!tx.vout[o].scriptPubKey.IsUnspendable()) {
                COutPoint out(hash, o);
                Coin coin;
                bool is_spent = view.SpendCoin(out, &coin);
                if (!is_spent || tx.vout[o] != coin.out || pindex->nHeight != coin.nHeight || is_coinbase != coin.fCoinBase) {
                    if (!is_bip30_exception) {
                        fClean = false; // transaction output mismatch
                    }
                }
            }
        }

        // restore inputs
        if (i > 0) { // not coinbases
            CTxUndo &txundo = blockUndo.vtxundo[i-1];
            if (txundo.vprevout.size() != tx.vin.size()) {
                LogError("DisconnectBlock(): transaction and undo data inconsistent\n");
                return DISCONNECT_FAILED;
            }
            for (unsigned int j = tx.vin.size(); j > 0;) {
                --j;
                const COutPoint& out = tx.vin[j].prevout;
                int res = ApplyTxInUndo(std::move(txundo.vprevout[j]), view, out);
                if (res == DISCONNECT_FAILED) return DISCONNECT_FAILED;
                fClean = fClean && res != DISCONNECT_UNCLEAN;
            }
            // At this point, all of txundo.vprevout should have been moved out.
        }
    }

    // move best block pointer to prevout block
    view.SetBestBlock(pindex->pprev->GetBlockHash());
    m_evoDb.WriteBestBlock(pindex->pprev->GetBlockHash());

    if (this == &m_chainman.ActiveChainstate() && mnlist_updates.diff.HasChanges()) {
        GetMainSignals().NotifyMasternodeListChanged(true, mnlist_updates.old_list, mnlist_updates.diff);
        m_chainman.GetNotifications().masternodeListChanged(mnlist_updates.new_list, pindex->pprev);
    }

    auto finish = Now<SteadyMilliseconds>();
    auto diff = finish - start;
    ::g_stats_client->timing("DisconnectBlock_ms", count_milliseconds(diff), 1.0f);

    return fClean ? DISCONNECT_OK : DISCONNECT_UNCLEAN;
}

/**
 * Threshold condition checker that triggers when unknown versionbits are seen on the network.
 */
class WarningBitsConditionChecker : public AbstractThresholdConditionChecker
{
private:
    const ChainstateManager& m_chainman;
    int m_bit;

public:
    explicit WarningBitsConditionChecker(const ChainstateManager& chainman, int bit) : m_chainman{chainman}, m_bit(bit) {}

    int64_t BeginTime(const Consensus::Params& params) const override { return 0; }
    int64_t EndTime(const Consensus::Params& params) const override { return std::numeric_limits<int64_t>::max(); }
    int SignalHeight(const CBlockIndex* const pindex, const Consensus::Params& params) const override { return 0; }
    int Period(const Consensus::Params& params) const override { return params.nMinerConfirmationWindow; }
    int Threshold(const Consensus::Params& params, int nAttempt) const override { return params.nRuleChangeActivationThreshold; }

    bool Condition(const CBlockIndex* pindex, const Consensus::Params& params) const override
    {
        return pindex->nHeight >= params.MinBIP9WarningHeight &&
               ((pindex->nVersion & VERSIONBITS_TOP_MASK) == VERSIONBITS_TOP_BITS) &&
               ((pindex->nVersion >> m_bit) & 1) != 0 &&
               ((m_chainman.m_versionbitscache.ComputeBlockVersion(pindex->pprev, params) >> m_bit) & 1) == 0;
    }
};

static unsigned int GetBlockScriptFlags(const CBlockIndex* pindex, const ChainstateManager& chainman)
{
    unsigned int flags = SCRIPT_VERIFY_NONE;

    // Start enforcing P2SH (BIP16)
    // It always active on Dash chains
    flags |= SCRIPT_VERIFY_P2SH;

    // Enforce the DERSIG (BIP66) rule
    if (DeploymentActiveAt(*pindex, chainman.GetConsensus(), Consensus::DEPLOYMENT_DERSIG)) {
        flags |= SCRIPT_VERIFY_DERSIG;
    }

    // Enforce CHECKLOCKTIMEVERIFY (BIP65)
    if (DeploymentActiveAt(*pindex, chainman.GetConsensus(), Consensus::DEPLOYMENT_CLTV)) {
        flags |= SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    }

    // Enforce CHECKSEQUENCEVERIFY (BIP112)
    if (DeploymentActiveAt(*pindex, chainman.GetConsensus(), Consensus::DEPLOYMENT_CSV)) {
        flags |= SCRIPT_VERIFY_CHECKSEQUENCEVERIFY;
    }

    // Enforce BIP147 NULLDUMMY
    if (DeploymentActiveAt(*pindex, chainman.GetConsensus(), Consensus::DEPLOYMENT_BIP147)) {
        flags |= SCRIPT_VERIFY_NULLDUMMY;
    }

    // Post-quantum outputs (the ECDSA freeze is per input: CheckInputScripts)
    flags |= pqsig::ScriptFlagsFor(GetPQState(pindex->pprev, chainman));

    return flags;
}

/** What of the post-quantum rules applies to the block built on pindexPrev: its script flags,
 *  whether masternode scripts may be post-quantum outputs, and whether the ECDSA freeze applies. */
static std::tuple<unsigned int, bool, bool> PQRulesAfter(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    AssertLockHeld(::cs_main);
    if (pindexPrev == nullptr) return {SCRIPT_VERIFY_NONE, false, false};
    const pqsig::PQState state{GetPQState(pindexPrev, chainman)};
    return {pqsig::ScriptFlagsFor(state), GetSpecialTxRules(pindexPrev, chainman).pq_mn_payouts, state.freeze_active};
}

static unsigned int GetNextBlockScriptFlags(const CBlockIndex* tip, const ChainstateManager& chainman)
{
    return (GetBlockScriptFlags(tip, chainman) & ~pqsig::PQScriptFlagsMask()) | pqsig::ScriptFlagsFor(GetPQState(tip, chainman));
}


bool Chainstate::IsSuperblockValidationRequired(const CBlockIndex* const pindex) const
{
    if (m_chainlocks.GetBestChainLockHeight() >= pindex->nHeight) {
        LogPrint(BCLog::MNPAYMENTS, "%s -- validation of chainlocked block=%s is skipped\n", __func__, pindex->GetBlockHash().ToString());
        return false;
    }
    if (!m_chainman.m_options.mn_sync || !m_chainman.m_options.mn_sync->IsSynced()) {
        LogPrint(BCLog::MNPAYMENTS, "%s -- WARNING! Node is not fully synced, checked superblock for block=%s max bounds only\n", __func__, pindex->GetBlockHash().ToString());
        return false;
    }
    return true;
}

[[nodiscard]] static bool IsOldBudgetBlockValueValid(const CBlock& block, const int nBlockHeight, const CAmount blockReward, std::string& strErrorRet, const bool enforce,
                                                     const Consensus::Params& consensus_params)
{
    bool isBlockRewardValueMet = (block.vtx[0]->GetValueOut() <= blockReward);

    if (nBlockHeight < consensus_params.nBudgetPaymentsStartBlock) {
        strErrorRet = strprintf("Incorrect block %d, old budgets are not activated yet", nBlockHeight);
        return false;
    }

    if (nBlockHeight >= consensus_params.nSuperblockStartBlock) {
        strErrorRet = strprintf("Incorrect block %d, old budgets are no longer active", nBlockHeight);
        return false;
    }

    // we are still using budgets, but we have no data about them anymore,
    // all we know is predefined budget cycle and window

    int nOffset = nBlockHeight % consensus_params.nBudgetPaymentsCycleBlocks;
    if (nOffset < consensus_params.nBudgetPaymentsWindowBlocks) {
        // NOTE: old budget system is disabled since 12.1
        if (!enforce) {
            // historical mainnet blocks in this window do pay old budgets and we have no
            // data to validate them with, so rely on online nodes (all networks)
            LogPrint(BCLog::GOBJECT, "%s -- WARNING! Skipping old budget block value checks, accepting block\n", __func__);
            return true;
        }
        // no old budget blocks should be accepted here on mainnet,
        // testnet/devnet/regtest should produce regular blocks only
        if(!isBlockRewardValueMet) {
            strErrorRet = strprintf("coinbase pays too much at height %d (actual=%d vs limit=%d), exceeded block reward, old budgets are disabled",
                                    nBlockHeight, block.vtx[0]->GetValueOut(), blockReward);
        }
        return isBlockRewardValueMet;
    }
    if(!isBlockRewardValueMet) {
        strErrorRet = strprintf("coinbase pays too much at height %d (actual=%d vs limit=%d), exceeded block reward, block is not in old budget cycle window",
                                nBlockHeight, block.vtx[0]->GetValueOut(), blockReward);
    }
    return isBlockRewardValueMet;
}

/**
* IsBlockValueValid
*
*   Determine if coinbase outgoing created money is the correct value
*
*   Why is this needed?
*   - In Dash some blocks are superblocks, which output much higher amounts of coins
*   - Other blocks are 10% lower in outgoing value, so in total, no extra coins are created
*   - When non-superblocks are detected, the normal schedule should be maintained
*/
bool Chainstate::IsBlockValueValid(const CBlock& block, const CBlockIndex* pindex, const CDeterministicMNList& mn_list, const CAmount blockReward, std::string& strErrorRet) const
{
    const Consensus::Params& consensus_params{m_chainman.GetConsensus()};
    const int nBlockHeight{pindex->nHeight};
    bool isBlockRewardValueMet = (block.vtx[0]->GetValueOut() <= blockReward);

    strErrorRet = "";

    if (nBlockHeight < consensus_params.nBudgetPaymentsStartBlock) {
        // old budget system is not activated yet, just make sure we do not exceed the regular block reward
        if(!isBlockRewardValueMet) {
            strErrorRet = strprintf("coinbase pays too much at height %d (actual=%d vs limit=%d), exceeded block reward, old budgets are not activated yet",
                                    nBlockHeight, block.vtx[0]->GetValueOut(), blockReward);
        }
        return isBlockRewardValueMet;
    } else if (nBlockHeight < consensus_params.nSuperblockStartBlock) {
        // superblocks are not enabled yet, check if we can pass old budget rules
        return IsOldBudgetBlockValueValid(block, nBlockHeight, blockReward, strErrorRet, IsSuperblockValidationRequired(pindex), consensus_params);
    }

    LogPrint(BCLog::MNPAYMENTS, "block.vtx[0]->GetValueOut() %lld <= blockReward %lld\n", block.vtx[0]->GetValueOut(), blockReward);

    const CAmount nSuperblockPaymentsLimit{GetSuperblockPaymentsLimit(nBlockHeight, consensus_params)};
    CAmount nSuperblockMaxValue =  blockReward + nSuperblockPaymentsLimit;
    bool isSuperblockMaxValueMet = (block.vtx[0]->GetValueOut() <= nSuperblockMaxValue);

    LogPrint(BCLog::GOBJECT, "block.vtx[0]->GetValueOut() %lld <= nSuperblockMaxValue %lld\n", block.vtx[0]->GetValueOut(), nSuperblockMaxValue);

    if (!IsSuperblockHeight(nBlockHeight, consensus_params)) {
        // can't possibly be a superblock, so lets just check for block reward limits
        if (!isBlockRewardValueMet) {
            strErrorRet = strprintf("coinbase pays too much at height %d (actual=%d vs limit=%d), exceeded block reward, only regular blocks are allowed at this height",
                                    nBlockHeight, block.vtx[0]->GetValueOut(), blockReward);
        }
        return isBlockRewardValueMet;
    }

    // bail out in case superblock limits were exceeded
    if (!isSuperblockMaxValueMet) {
        strErrorRet = strprintf("coinbase pays too much at height %d (actual=%d vs limit=%d), exceeded superblock max value",
                                nBlockHeight, block.vtx[0]->GetValueOut(), nSuperblockMaxValue);
        return false;
    }

    if (!IsSuperblockValidationRequired(pindex)) return true;

    SuperblockStatus superblock;
    if (m_chainman.m_options.superblock_status) {
        superblock = m_chainman.m_options.superblock_status(mn_list, nBlockHeight);
    }
    if (superblock.state == SuperblockStatus::State::ValidationDisabled) {
        LogPrint(BCLog::MNPAYMENTS, "%s -- WARNING! Not enough data, checked superblock max bounds only\n", __func__);
        // not enough data for full checks but at least we know that the superblock limits were honored.
        // We rely on the network to have followed the correct chain in this case
        return true;
    }

    // we are synced and possibly on a superblock now

    if (superblock.state == SuperblockStatus::State::NotTriggered) {
        // we are on a valid superblock height but a superblock was not triggered
        // revert to block reward limits in this case
        if(!isBlockRewardValueMet) {
            strErrorRet = strprintf("coinbase pays too much at height %d (actual=%d vs limit=%d), exceeded block reward, no triggered superblock detected",
                                    nBlockHeight, block.vtx[0]->GetValueOut(), blockReward);
        }
        return isBlockRewardValueMet;
    }

    // this actually also checks for correct payees and not only amount
    const bool is_v24{DeploymentActiveAfter(pindex->pprev, m_chainman, Consensus::DEPLOYMENT_V24)};
    if (!IsSuperblockValid(superblock, *block.vtx[0], blockReward, is_v24, nSuperblockPaymentsLimit)) {
        // triggered but invalid? that's weird
        LogPrintf("%s -- ERROR! Invalid superblock detected at height %d: %s", __func__, nBlockHeight, block.vtx[0]->ToString()); // NOLINT(bitcoin-unterminated-logprintf)
        // should NOT allow invalid superblocks, when superblocks are enabled
        strErrorRet = strprintf("invalid superblock detected at height %d", nBlockHeight);
        return false;
    }

    // we got a valid superblock
    return true;
}

bool Chainstate::IsBlockPayeeValid(const CBlock& block, const CBlockIndex* pindex, const CDeterministicMNList& mn_list, const CDeterministicMNCPtr& payee, const CAmount blockSubsidy, const CAmount feeReward) const
{
    const Consensus::Params& consensus_params{m_chainman.GetConsensus()};
    const CTransaction& txNew{*block.vtx[0]};
    const int nBlockHeight{pindex->nHeight};
    if (!DeploymentDIP0003Enforced(nBlockHeight, consensus_params)) {
        // can't verify historical blocks here
        return true;
    }

    std::vector<CTxOut> voutMasternodePayments;
    const MnRewardEra era{GetMnRewardEraAfter(pindex->pprev, m_chainman)};
    if (!GetMasternodePayments(mn_list, pindex->pprev, payee, blockSubsidy, feeReward, era, consensus_params, voutMasternodePayments)) {
        LogPrintf("%s -- ERROR! Failed to get payees for block at height %s\n", __func__, nBlockHeight);
        return true;
    }

    // With strict multiplicity (v24 active) each expected payment must be matched by a
    // distinct coinbase output: duplicate expected outputs require duplicate coinbase
    // outputs. Pre-v24 retains the legacy existence-only check to avoid tightening
    // historical validation.
    const bool strict_multiplicity{DeploymentActiveAfter(pindex->pprev, m_chainman, Consensus::DEPLOYMENT_V24)};
    const int unmatched_idx = FindUnmatchedMasternodePayment(voutMasternodePayments, txNew.vout, strict_multiplicity);
    if (unmatched_idx >= 0) {
        const auto& txout = voutMasternodePayments[unmatched_idx];
        std::string str_payout;
        if (CTxDestination dest; ExtractDestination(txout.scriptPubKey, dest)) {
            str_payout = "address=" + EncodeDestination(dest);
        } else {
            str_payout = "scriptPubKey=" + HexStr(txout.scriptPubKey);
        }
        LogPrintf("%s -- ERROR! Failed to find expected payee %s amount=%lld height=%d\n",
                  __func__, str_payout, txout.nValue, nBlockHeight);
        LogPrintf("%s -- ERROR! Invalid masternode payment detected at height %d: %s", __func__, nBlockHeight, txNew.ToString()); // NOLINT(bitcoin-unterminated-logprintf)
        return false;
    }
    LogPrint(BCLog::MNPAYMENTS, "%s -- Valid masternode payment at height %d: %s", __func__, nBlockHeight, txNew.ToString()); // NOLINT(bitcoin-unterminated-logprintf)
    return true;
}

/** Apply the effects of this block (with given index) on the UTXO set represented by coins.
 *  Validity checks that depend on the UTXO set are also done; ConnectBlock()
 *  can fail if those validity checks fail (among other reasons). */
bool Chainstate::ConnectBlock(const CBlock& block, BlockValidationState& state, CBlockIndex* pindex,
                               CCoinsViewCache& view, bool fJustCheck)
{
    const auto time_start{SteadyClock::now()};
    const CChainParams& params{m_chainman.GetParams()};

    AssertLockHeld(cs_main);
    assert(pindex);

    uint256 block_hash{block.GetHash()};
    assert(*pindex->phashBlock == block_hash);
    const bool parallel_script_checks{m_chainman.GetCheckQueue().HasThreads()};

    // Check it again in case a previous version let a bad block in
    // NOTE: We don't currently (re-)invoke ContextualCheckBlock() or
    // ContextualCheckBlockHeader() here. This means that if we add a new
    // consensus rule that is enforced in one of those two functions, then we
    // may have let in a block that violates the rule prior to updating the
    // software, and we would NOT be enforcing the rule here. Fully solving
    // upgrade from one software version to the next after a consensus rule
    // change is potentially tricky and issue-specific (see NeedsRedownload()
    // for one approach that was used for BIP 141 deployment).
    // Also, currently the rule against blocks more than 2 hours in the future
    // is enforced in ContextualCheckBlockHeader(); we wouldn't want to
    // re-enforce that rule here.
    const bool pqmn_active{IsPqmnActiveAfter(pindex->pprev, m_chainman)};
    if (!CheckBlock(block, state, params.GetConsensus(), !fJustCheck, !fJustCheck, nullptr, pqmn_active)) {
        if (state.GetResult() == BlockValidationResult::BLOCK_MUTATED) {
            // We don't write down blocks to disk if they may have been
            // corrupted, so this should be impossible unless we're having hardware
            // problems.
            return FatalError(m_chainman.GetNotifications(), state, "Corrupt block found indicating potential hardware failure; shutting down");
        }
        LogError("%s: Consensus::CheckBlock: %s\n", __func__, state.ToString());
        return false;
    }
    // CheckBlock() and ContextualCheckBlock() remember a pass, which may have been made before the
    // parent was connected, with pqai's payload limits and transaction type (PqmnMayBeActiveAfter())
    if (!pqmn_active && params.GetConsensus().PqmnCanActivate()) {
        for (const auto& tx : block.vtx) {
            if (tx->vExtraPayload.size() > MAX_TX_EXTRA_PAYLOAD) {
                LogError("%s: a payload is larger than pqai's absence allows\n", __func__);
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-payload-oversize");
            }
            if (tx->IsSpecialTxVersion() && tx->nType == TRANSACTION_PROVIDER_UPDATE_PQ) {
                LogError("%s: a transaction of a type pqai's absence does not know\n", __func__);
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-type");
            }
        }
    }

    if (pindex->pprev && pindex->phashBlock && m_chainlocks.HasConflictingChainLock(pindex->nHeight, pindex->GetBlockHash())) {
        LogPrintf("ERROR: %s: conflicting with chainlock\n", __func__);
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK, "bad-chainlock");
    }

    // verify that the view's current state corresponds to the previous block
    uint256 hashPrevBlock = pindex->pprev == nullptr ? uint256() : pindex->pprev->GetBlockHash();
    assert(hashPrevBlock == view.GetBestBlock());

    if (pindex->pprev) {
        bool fDIP0003Active = DeploymentActiveAt(*pindex, m_chainman.GetConsensus(), Consensus::DEPLOYMENT_DIP0003);
        if (fDIP0003Active && !m_evoDb.VerifyBestBlock(pindex->pprev->GetBlockHash())) {
            // Nodes that upgraded after DIP3 activation will have to reindex to ensure evodb consistency
            return FatalError(m_chainman.GetNotifications(), state, EvoDbInconsistencyMessage());
        }
    }
    m_chainman.num_blocks_total++;

    // Special case for the genesis block, skipping connection of its transactions
    // (its coinbase is unspendable)
    if (block_hash == params.GetConsensus().hashGenesisBlock) {
        if (!fJustCheck)
            view.SetBestBlock(pindex->GetBlockHash());
        return true;
    }

    bool fScriptChecks = true;
    if (!m_chainman.AssumedValidBlock().IsNull()) {
        // We've been configured with the hash of a block which has been externally verified to have a valid history.
        // A suitable default value is included with the software and updated from time to time.  Because validity
        //  relative to a piece of software is an objective fact these defaults can be easily reviewed.
        // This setting doesn't force the selection of any particular chain but makes validating some faster by
        //  effectively caching the result of part of the verification.
        BlockMap::const_iterator it{m_blockman.m_block_index.find(m_chainman.AssumedValidBlock())};
        if (it != m_blockman.m_block_index.end()) {
            if (it->second.GetAncestor(pindex->nHeight) == pindex &&
                m_chainman.m_best_header->GetAncestor(pindex->nHeight) == pindex &&
                m_chainman.m_best_header->nChainWork >= m_chainman.MinimumChainWork()) {
                // This block is a member of the assumed verified chain and an ancestor of the best header.
                // Script verification is skipped when connecting blocks under the
                // assumevalid block. Assuming the assumevalid block is valid this
                // is safe because block merkle hashes are still computed and checked,
                // Of course, if an assumed valid block is invalid due to false scriptSigs
                // this optimization would allow an invalid chain to be accepted.
                // The equivalent time check discourages hash power from extorting the network via DOS attack
                //  into accepting an invalid block through telling users they must manually set assumevalid.
                //  Requiring a software change or burying the invalid block, regardless of the setting, makes
                //  it hard to hide the implication of the demand.  This also avoids having release candidates
                //  that are hardly doing any signature verification at all in testing without having to
                //  artificially set the default assumed verified block further back.
                // The test against the minimum chain work prevents the skipping when denied access to any chain at
                //  least as good as the expected chain.
                fScriptChecks = (GetBlockProofEquivalentTime(*m_chainman.m_best_header, *pindex, *m_chainman.m_best_header, params.GetConsensus()) <= 60 * 60 * 24 * 7 * 2);
            }
        }
    }

    const auto time_1{SteadyClock::now()};
    m_chainman.time_check += time_1 - time_start;
    LogPrint(BCLog::BENCHMARK, "    - Sanity checks: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_1 - time_start),
             Ticks<SecondsDouble>(m_chainman.time_check),
             Ticks<MillisecondsDouble>(m_chainman.time_check) / m_chainman.num_blocks_total);

    // Do not allow blocks that contain transactions which 'overwrite' older transactions,
    // unless those are already completely spent.
    // If such overwrites are allowed, coinbases and transactions depending upon those
    // can be duplicated to remove the ability to spend the first instance -- even after
    // being sent to another address.
    // See BIP30, CVE-2012-1909, and http://r6.ca/blog/20120206T005236Z.html for more information.
    // This rule was originally applied to all blocks with a timestamp after March 15, 2012, 0:00 UTC.
    // Now that the whole chain is irreversibly beyond that time it is applied to all blocks except the
    // two in the chain that violate it. This prevents exploiting the issue against nodes during their
    // initial block download.
    bool fEnforceBIP30 = !IsBIP30Repeat(*pindex);

    // Once BIP34 activated it was not possible to create new duplicate coinbases and thus other than starting
    // with the 2 existing duplicate coinbase pairs, not possible to create overwriting txs.  But by the
    // time BIP34 activated, in each of the existing pairs the duplicate coinbase had overwritten the first
    // before the first had been spent.  Since those coinbases are sufficiently buried it's no longer possible to create further
    // duplicate transactions descending from the known pairs either.
    // If we're on the known chain at height greater than where BIP34 activated, we can save the db accesses needed for the BIP30 check.
    assert(pindex->pprev);
    CBlockIndex* pindexBIP34height = pindex->pprev->GetAncestor(params.GetConsensus().BIP34Height);
    //Only continue to enforce if we're below BIP34 activation height or the block hash at that height doesn't correspond.
    fEnforceBIP30 = fEnforceBIP30 && (!pindexBIP34height || !(pindexBIP34height->GetBlockHash() == params.GetConsensus().BIP34Hash));

    if (fEnforceBIP30) {
        for (const auto& tx : block.vtx) {
            for (size_t o = 0; o < tx->vout.size(); o++) {
                if (view.HaveCoin(COutPoint(tx->GetHash(), o))) {
                    LogPrintf("ERROR: ConnectBlock(): tried to overwrite transaction\n");
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-BIP30");
                }
            }
        }
    }

    /// DASH: Check superblock start

    // make sure old budget is the real one
    if (pindex->nHeight == params.GetConsensus().nSuperblockStartBlock &&
        params.GetConsensus().nSuperblockStartHash != uint256() &&
        block_hash != params.GetConsensus().nSuperblockStartHash) {
            LogPrintf("ERROR: ConnectBlock(): invalid superblock start\n");
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-sb-start");
    }
    /// END DASH

    // Enforce BIP68 (sequence locks)
    int nLockTimeFlags = 0;
    if (DeploymentActiveAt(*pindex, params.GetConsensus(), Consensus::DEPLOYMENT_CSV)) {
        nLockTimeFlags |= LOCKTIME_VERIFY_SEQUENCE;
    }

    // Get the script flags for this block
    unsigned int flags{GetBlockScriptFlags(pindex, m_chainman)};

    const auto time_2{SteadyClock::now()};
    m_chainman.time_forks += time_2 - time_1;
    LogPrint(BCLog::BENCHMARK, "    - Fork checks: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_2 - time_1),
             Ticks<SecondsDouble>(m_chainman.time_forks),
             Ticks<MillisecondsDouble>(m_chainman.time_forks) / m_chainman.num_blocks_total);

    CBlockUndo blockundo;

    // Precomputed transaction data pointers must not be invalidated
    // until after `control` has run the script checks (potentially
    // in multiple threads). Preallocate the vector size so a new allocation
    // doesn't invalidate pointers into the vector, and keep txsdata in scope
    // for as long as `control`.
    std::vector<PrecomputedTransactionData> txsdata(block.vtx.size());
    CCheckQueueControl<CScriptCheck> control(fScriptChecks && parallel_script_checks ? &m_chainman.GetCheckQueue() : nullptr);

    std::vector<int> prevheights;
    CAmount nFees = 0;
    int nInputs = 0;
    unsigned int nSigOps = 0;
    blockundo.vtxundo.reserve(block.vtx.size() - 1);
    bool fDIP0001Active_context = DeploymentActiveAt(*pindex, params.GetConsensus(), Consensus::DEPLOYMENT_DIP0001);

    const CAmount blockSubsidy = GetBlockSubsidy(pindex, params.GetConsensus());
    const SpecialTxRules special_tx_rules{GetSpecialTxRules(pindex->pprev, m_chainman)};

    uint64_t max_block_sigops{MaxBlockSigOps(fDIP0001Active_context)};
    // The block's own size limit where ContextualCheckBlock may have held it to the largest limit
    // any block can have (its parent was not connected): the limit bounds the virtual size, and
    // so the weight, and the witnesses' limit follows from it
    std::optional<uint64_t> own_size_limit;
    if (special_tx_rules.adaptive_blocksize) {
        const auto size_limit{m_special_tx.CheckBlockSize(block, pindex, special_tx_rules, fJustCheck, state)};
        if (!size_limit) {
            LogError("ConnectBlock(DASH): CheckBlockSize for block %s failed with %s\n",
                     pindex->GetBlockHash().ToString(), state.ToString());
            return false;
        }
        max_block_sigops = Consensus::BlockSigOpsLimit(*size_limit);
        own_size_limit = *size_limit;
    } else if (params.GetConsensus().AdaptiveBlockSizeCanActivate()) {
        own_size_limit = MaxBlockSize(fDIP0001Active_context);
        if (static_cast<uint64_t>(GetBlockVirtualSize(block)) > *own_size_limit) {
            LogError("ConnectBlock(DASH): block %s is larger than the limit\n", pindex->GetBlockHash().ToString());
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-length", "size limits failed");
        }
    }
    if (own_size_limit && GetWitnessRule(pindex->pprev, m_chainman) == WitnessRule::ACTIVE &&
        GetBlockWitnessSize(block) > BlockCostLimitsForSize(*own_size_limit).max_witness_size) {
        LogError("ConnectBlock(DASH): the witnesses of block %s are larger than the limit\n", pindex->GetBlockHash().ToString());
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-witness-length", "witness size limit failed");
    }

    // MUST process special txes before updating UTXO to ensure consistency between mempool and block processing
    MNListUpdates mnlist_updates;
    if (!m_special_tx.ProcessSpecialTxsInBlock(*this, m_chain, block, pindex, special_tx_rules, view,
                                                              blockSubsidy, fJustCheck, fScriptChecks, state,
                                                              mnlist_updates)) {
        LogError("ConnectBlock(DASH): ProcessSpecialTxsInBlock for block %s failed with %s\n",
                     pindex->GetBlockHash().ToString(), state.ToString());
        return false;
    }

    const auto time_2_1{SteadyClock::now()};
    m_chainman.time_process_special += time_2_1 - time_2;
    LogPrint(BCLog::BENCHMARK, "      - ProcessSpecialTxsInBlock: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_2_1 - time_2),
             Ticks<SecondsDouble>(m_chainman.time_process_special),
             Ticks<MillisecondsDouble>(m_chainman.time_process_special) / m_chainman.num_blocks_total);

    const bool fV24Active_context{DeploymentActiveAt(*pindex, m_chainman, Consensus::DEPLOYMENT_V24)};
    const bool pq_active{(flags & SCRIPT_VERIFY_PQ) != 0};
    if (!pq_active) {
        // A block that was taken in with witnesses before the node knew whether they were
        // active for it, or that a start whose schedule has no witnesses read from disk with
        // them. Here they are not: what was stored is not the block, as for a node that is given
        // these bytes when it knows.
        for (const auto& tx : block.vtx) {
            if (tx->HasWitness()) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-witness-premature",
                                     strprintf("%s has a witness before witnesses are active", tx->GetHash().ToString()));
            }
        }
    }
    if (pq_active && fScriptChecks) {
        // The scripts cannot be run on a block without its witnesses, and they must not be
        // taken from the cache of scripts that ran: its entries are found by txid, which is the
        // same without the witnesses. The block is not invalid; its data is.
        for (const auto& tx : block.vtx) {
            if (GetWitnessForm(*tx) != WitnessForm::COMPLETE) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-witness-missing",
                                     strprintf("witnesses of %s are needed to connect the block and are not there", tx->GetHash().ToString()));
            }
        }
    }
    const std::optional<EcdsaFreeze> freeze{EcdsaFreezeAfter(pindex->pprev, m_chainman, m_special_tx)};
    for (unsigned int i = 0; i < block.vtx.size(); i++)
    {
        const CTransaction &tx = *(block.vtx[i]);

        nInputs += tx.vin.size();

        if (!tx.IsCoinBase())
        {
            CAmount txfee = 0;
            TxValidationState tx_state;
            if (!Consensus::CheckTxInputs(tx, tx_state, view, pindex->nHeight, txfee)) {
                // Any transaction validation failure in ConnectBlock is a block consensus failure
                LogError("%s: Consensus::CheckTxInputs: %s, %s\n", __func__, tx.GetHash().ToString(), tx_state.ToString());
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                            tx_state.GetRejectReason(), tx_state.GetDebugMessage());
            }
            // The spend side of the shared-collateral covenant runs here (not in
            // ProcessSpecialTxsInBlock) because this view already contains outputs created by
            // earlier transactions in this block. The creation side runs in
            // ProcessSpecialTxsInBlock, which also covers the coinbase.
            if (fV24Active_context) {
                TxValidationState shared_state;
                if (!CheckSharedCollateralSpends(tx, view, shared_state)) {
                    LogPrintf("ERROR: %s: CheckSharedCollateralSpends: %s, %s\n", __func__, tx.GetHash().ToString(),
                              shared_state.ToString());
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, shared_state.GetRejectReason(),
                                         shared_state.GetDebugMessage());
                }
            }
            nFees += txfee;
            if (!MoneyRange(nFees)) {
                LogPrintf("ERROR: %s: accumulated fee in the block out of range.\n", __func__);
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-accumulated-fee-outofrange");
            }

            // Check that transaction is BIP68 final
            // BIP68 lock checks (as opposed to nLockTime checks) must
            // be in ConnectBlock because they require the UTXO set
            prevheights.resize(tx.vin.size());
            for (size_t j = 0; j < tx.vin.size(); j++) {
                prevheights[j] = view.AccessCoin(tx.vin[j].prevout).nHeight;
            }

            if (!SequenceLocks(tx, nLockTimeFlags, prevheights, *pindex)) {
                LogPrintf("ERROR: %s: contains a non-BIP68-final transaction\n", __func__);
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-nonfinal");
            }
        }

        // GetTransactionSigOpCount counts 3 types of sigops:
        // * legacy (always)
        // * p2sh (when P2SH enabled in flags and excludes coinbase)
        // * the witnesses of post-quantum spends (when post-quantum outputs are active)
        nSigOps += GetTransactionSigOpCount(tx, view, flags);
        if (nSigOps > max_block_sigops) {
            LogPrintf("ERROR: ConnectBlock(): too many sigops\n");
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-sigops");
        }

        if (!tx.IsCoinBase())
        {

            std::vector<CScriptCheck> vChecks;
            bool fCacheResults = fJustCheck; /* Don't cache results if we're actually connecting blocks (still consult the cache, though) */
            TxValidationState tx_state;
            if (fScriptChecks && !CheckInputScripts(tx, tx_state, view, flags, fCacheResults, fCacheResults, txsdata[i], parallel_script_checks ? &vChecks : nullptr,
                                                    freeze ? &*freeze : nullptr)) {
                // Any transaction validation failure in ConnectBlock is a block consensus failure
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                              tx_state.GetRejectReason(), tx_state.GetDebugMessage());
                LogError("ConnectBlock(): CheckInputScripts on %s failed with %s\n",
                    tx.GetHash().ToString(), state.ToString());
                return false;
            }
            control.Add(std::move(vChecks));
        }

        CTxUndo undoDummy;
        if (i > 0) {
            blockundo.vtxundo.emplace_back();
        }
        UpdateCoins(tx, view, i == 0 ? undoDummy : blockundo.vtxundo.back(), pindex->nHeight);
    }

    const auto time_3{SteadyClock::now()};
    m_chainman.time_connect += time_3 - time_2;
    LogPrint(BCLog::BENCHMARK, "      - Connect %u transactions: %.2fms (%.3fms/tx, %.3fms/txin) [%.2fs (%.2fms/blk)]\n", (unsigned)block.vtx.size(),
             Ticks<MillisecondsDouble>(time_3 - time_2), Ticks<MillisecondsDouble>(time_3 - time_2) / block.vtx.size(),
             nInputs <= 1 ? 0 : Ticks<MillisecondsDouble>(time_3 - time_2) / (nInputs - 1),
             Ticks<SecondsDouble>(m_chainman.time_connect),
             Ticks<MillisecondsDouble>(m_chainman.time_connect) / m_chainman.num_blocks_total);

    if (!control.Wait()) {
        LogPrintf("ERROR: %s: CheckQueue failed\n", __func__);
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "block-validation-failed");
    }
    const auto time_4{SteadyClock::now()};
    m_chainman.time_verify += time_4 - time_2;
    LogPrint(BCLog::BENCHMARK, "    - Verify %u txins: %.2fms (%.3fms/txin) [%.2fs (%.2fms/blk)]\n", nInputs - 1,
             Ticks<MillisecondsDouble>(time_4 - time_2),
             nInputs <= 1 ? 0 : Ticks<MillisecondsDouble>(time_4 - time_2) / (nInputs - 1),
             Ticks<SecondsDouble>(m_chainman.time_verify),
             Ticks<MillisecondsDouble>(m_chainman.time_verify) / m_chainman.num_blocks_total);


    // DASH

    // It's possible that we simply don't have enough data and this could fail
    // (i.e. block itself could be a correct one and we need to store it),
    // that's why this is in ConnectBlock. Could be the other way around however -
    // the peer who sent us this block is missing some data and wasn't able
    // to recognize that block is actually invalid.

    // DASH : CHECK TRANSACTIONS FOR INSTANTSEND

    if (m_isman != nullptr && !m_chainman.IsInitialBlockDownload()) {
        // Require other nodes to comply, send them some data in case they are missing it.
        const bool has_chainlock = m_chainlocks.HasChainLock(pindex->nHeight, pindex->GetBlockHash());
        // A lock that binds nothing in this block is passed over (instantsend/lockrules.h)
        const auto disregard_lock{m_isman->Rules().BindsNothingAfter(pindex->pprev)};
        for (const auto& tx : block.vtx) {
            if (!instantsend::HasLockInputs(*tx)) continue;
            if (auto conflictLockOpt = m_isman->ConflictingISLockIfAny(*tx, disregard_lock)) {
                auto [conflict_islock_hash, conflict_txid] = conflictLockOpt.value();
                if (has_chainlock) {
                    LogPrint(BCLog::ALL, "ConnectBlock(DASH): chain-locked transaction %s overrides islock %s\n", tx->GetHash().ToString(), conflict_islock_hash.ToString());
                    m_isman->RemoveConflictingISLocksByTx(*tx);
                } else {
                    // The node which relayed this should switch to correct chain.
                    // TODO: relay instantsend data/proof.
                    LogPrintf("ERROR: ConnectBlock(DASH): transaction %s conflicts with transaction lock %s\n", tx->GetHash().ToString(), conflict_txid.ToString());
                    return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK, "conflict-tx-lock");
                }
            }
        }
    }

    const auto time_5_1{SteadyClock::now()};
    m_chainman.time_is_filter += time_5_1 - time_4;
    LogPrint(BCLog::BENCHMARK, "      - IS filter: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_5_1 - time_4),
             Ticks<SecondsDouble>(m_chainman.time_is_filter),
             Ticks<MillisecondsDouble>(m_chainman.time_is_filter) / m_chainman.num_blocks_total);

    // DASH : MODIFIED TO CHECK MASTERNODE PAYMENTS AND SUPERBLOCKS

    // TODO: resync data (both ways?) and try to reprocess this block later.
    CAmount feeReward = nFees;
    std::string strError;

    const auto time_5_2{SteadyClock::now()};
    m_chainman.time_subsidy += time_5_2 - time_5_1;
    LogPrint(BCLog::BENCHMARK, "      - GetBlockSubsidy: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_5_2 - time_5_1),
             Ticks<SecondsDouble>(m_chainman.time_subsidy),
             Ticks<MillisecondsDouble>(m_chainman.time_subsidy) / m_chainman.num_blocks_total);

    if (!IsBlockValueValid(block, pindex, mnlist_updates.old_list, blockSubsidy + feeReward, strError)) {
        // NOTE: Do not punish, the node might be missing governance data
        LogPrintf("ERROR: ConnectBlock(DASH): %s\n", strError);
        return state.Invalid(BlockValidationResult::BLOCK_RESULT_UNSET, "bad-cb-amount");
    }

    const auto time_5_3{SteadyClock::now()};
    m_chainman.time_value_valid += time_5_3 - time_5_2;
    LogPrint(BCLog::BENCHMARK, "      - IsBlockValueValid: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_5_3 - time_5_2),
             Ticks<SecondsDouble>(m_chainman.time_value_valid),
             Ticks<MillisecondsDouble>(m_chainman.time_value_valid) / m_chainman.num_blocks_total);

    if (!IsBlockPayeeValid(block, pindex, mnlist_updates.old_list, mnlist_updates.payee, blockSubsidy, feeReward)) {
        // NOTE: Do not punish, the node might be missing governance data
        LogPrintf("ERROR: ConnectBlock(DASH): couldn't find masternode or superblock payments\n");
        return state.Invalid(BlockValidationResult::BLOCK_RESULT_UNSET, "bad-cb-payee");
    }

    const auto time_5_4{SteadyClock::now()};
    m_chainman.time_payee_valid += time_5_4 - time_5_3;
    LogPrint(BCLog::BENCHMARK, "      - IsBlockPayeeValid: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_5_4 - time_5_3),
             Ticks<SecondsDouble>(m_chainman.time_payee_valid),
             Ticks<MillisecondsDouble>(m_chainman.time_payee_valid) / m_chainman.num_blocks_total);

    const auto time_5{SteadyClock::now()};
    m_chainman.time_dash_specific += time_5 - time_4;
    LogPrint(BCLog::BENCHMARK, "    - Dash specific: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_5 - time_4),
             Ticks<SecondsDouble>(m_chainman.time_dash_specific),
             Ticks<MillisecondsDouble>(m_chainman.time_dash_specific) / m_chainman.num_blocks_total);

    // END DASH

    if (fJustCheck)
        return true;

    const auto time_6{SteadyClock::now()};

    if (!m_blockman.WriteUndoDataForBlock(blockundo, state, *pindex)) {
        return false;
    }

    const auto time_7{SteadyClock::now()};
    m_chainman.time_undo += time_7 - time_6;
    LogPrint(BCLog::BENCHMARK, "    - Write undo data: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_7 - time_6),
             Ticks<SecondsDouble>(m_chainman.time_undo),
             Ticks<MillisecondsDouble>(m_chainman.time_undo) / m_chainman.num_blocks_total);

    if (!pindex->IsValid(BLOCK_VALID_SCRIPTS)) {
        pindex->RaiseValidity(BLOCK_VALID_SCRIPTS);
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    // The block is recorded as connected under these post-quantum rules each time it is
    // connected as the new tip. A block of the active chain that lacks that record is connected
    // again when this version next starts. A block that is only checked against a copy of the
    // coins (the check of the loaded chain state) is not recorded: its ancestors may be such
    // blocks. Nothing is recorded of a block for which the outputs are not active, so where they
    // are not scheduled the block index is what a version without this code writes.
    if (pq_active && pqsig::TracksPQRules() && pindex->pprev == m_chain.Tip()) {
        m_blockman.SetPQChecked(*pindex);
    }

    const auto time_8{SteadyClock::now()};
    m_chainman.time_index += time_8 - time_7;
    LogPrint(BCLog::BENCHMARK, "      - Index writing: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_8 - time_7),
             Ticks<SecondsDouble>(m_chainman.time_index),
             Ticks<MillisecondsDouble>(m_chainman.time_index) / m_chainman.num_blocks_total);

    // add this block to the view's block chain
    view.SetBestBlock(pindex->GetBlockHash());
    m_evoDb.WriteBestBlock(pindex->GetBlockHash());

    m_special_tx.RemoveMineableCommitmentsForBlock(block, pindex);

    if (this == &m_chainman.ActiveChainstate() && mnlist_updates.diff.HasChanges()) {
        GetMainSignals().NotifyMasternodeListChanged(false, mnlist_updates.old_list, mnlist_updates.diff);
        m_chainman.GetNotifications().masternodeListChanged(mnlist_updates.new_list, pindex);
    }

    ::g_stats_client->timing("ConnectBlock_ms", Ticks<std::chrono::milliseconds>(time_8 - time_start), 1.0f);

    TRACE6(validation, block_connected,
        block_hash.data(),
        pindex->nHeight,
        block.vtx.size(),
        nInputs,
        nSigOps,
        time_8 - time_start // in microseconds (µs)
    );

    return true;
}

CoinsCacheSizeState Chainstate::GetCoinsCacheSizeState()
{
    AssertLockHeld(::cs_main);
    return this->GetCoinsCacheSizeState(
        m_coinstip_cache_size_bytes,
        m_mempool ? m_mempool->m_max_size_bytes : 0);
}

CoinsCacheSizeState Chainstate::GetCoinsCacheSizeState(
    size_t max_coins_cache_size_bytes,
    size_t max_mempool_size_bytes)
{
    AssertLockHeld(::cs_main);
    const int64_t nMempoolUsage = m_mempool ? m_mempool->DynamicMemoryUsage() : 0;
    int64_t cacheSize = CoinsTip().DynamicMemoryUsage();
    int64_t nTotalSpace =
        max_coins_cache_size_bytes + std::max<int64_t>(int64_t(max_mempool_size_bytes) - nMempoolUsage, 0);

    //! No need to periodic flush if at least this much space still available.
    static constexpr int64_t MAX_BLOCK_COINSDB_USAGE_BYTES = 10 * 1024 * 1024;  // 10MB
    int64_t large_threshold =
        std::max((9 * nTotalSpace) / 10, nTotalSpace - MAX_BLOCK_COINSDB_USAGE_BYTES);

    if (cacheSize > nTotalSpace) {
        LogPrintf("Cache size (%s) exceeds total space (%s)\n", cacheSize, nTotalSpace);
        return CoinsCacheSizeState::CRITICAL;
    } else if (cacheSize > large_threshold) {
        return CoinsCacheSizeState::LARGE;
    }
    return CoinsCacheSizeState::OK;
}

bool Chainstate::FlushStateToDisk(
    BlockValidationState &state,
    FlushStateMode mode,
    int nManualPruneHeight)
{
    LOCK(cs_main);
    assert(this->CanFlushToDisk());
    std::set<int> setFilesToPrune;
    bool full_flush_completed = false;

    const size_t coins_count = CoinsTip().GetCacheSize();
    const size_t coins_mem_usage = CoinsTip().DynamicMemoryUsage();

    try {
    {
        bool fFlushForPrune = false;
        bool fDoFullFlush = false;

        CoinsCacheSizeState cache_state = GetCoinsCacheSizeState();
        LOCK(m_blockman.cs_LastBlockFile);
        if (m_blockman.IsPruneMode() && (m_blockman.m_check_for_pruning || nManualPruneHeight > 0) && !fReindex) {
            // make sure we don't prune above any of the prune locks bestblocks
            // pruning is height-based
            int last_prune{m_chain.Height()}; // last height we can prune
            std::optional<std::string> limiting_lock; // prune lock that actually was the limiting factor, only used for logging

            for (const auto& prune_lock : m_blockman.m_prune_locks) {
                if (prune_lock.second.height_first == std::numeric_limits<int>::max()) continue;
                // Remove the buffer and one additional block here to get actual height that is outside of the buffer
                const int lock_height{prune_lock.second.height_first - PRUNE_LOCK_BUFFER - 1};
                last_prune = std::max(1, std::min(last_prune, lock_height));
                if (last_prune == lock_height) {
                    limiting_lock = prune_lock.first;
                }
            }

            if (limiting_lock) {
                LogPrint(BCLog::PRUNE, "%s limited pruning to height %d\n", limiting_lock.value(), last_prune);
            }

            if (nManualPruneHeight > 0) {
                LOG_TIME_MILLIS_WITH_CATEGORY("find files to prune (manual)", BCLog::BENCHMARK);

                m_blockman.FindFilesToPruneManual(
                    setFilesToPrune,
                    std::min(last_prune, nManualPruneHeight),
                    *this, m_chainman);
            } else {
                LOG_TIME_MILLIS_WITH_CATEGORY("find files to prune", BCLog::BENCHMARK);

                m_blockman.FindFilesToPrune(setFilesToPrune, last_prune, *this, m_chainman);
                m_blockman.m_check_for_pruning = false;
            }
            if (!setFilesToPrune.empty()) {
                fFlushForPrune = true;
                if (!m_blockman.m_have_pruned) {
                    m_blockman.m_block_tree_db->WriteFlag("prunedblockfiles", true);
                    m_blockman.m_have_pruned = true;
                }
            }
        }
        const auto nNow{SteadyClock::now()};
        // Avoid writing/flushing immediately after startup.
        if (m_last_write == decltype(m_last_write){}) {
            m_last_write = nNow;
        }
        if (m_last_flush == decltype(m_last_flush){}) {
            m_last_flush = nNow;
        }
        // The cache is large and we're within 10% and 10 MiB of the limit, but we have time now (not in the middle of a block processing).
        bool fCacheLarge = mode == FlushStateMode::PERIODIC && cache_state >= CoinsCacheSizeState::LARGE;
        // The cache is over the limit, we have to write now.
        bool fCacheCritical = mode == FlushStateMode::IF_NEEDED && cache_state >= CoinsCacheSizeState::CRITICAL;
        // The evodb cache is too large
        bool fEvoDbCacheCritical = mode == FlushStateMode::IF_NEEDED && m_evoDb.GetMemoryUsage() >= (64 << 20);
        // It's been a while since we wrote the block index to disk. Do this frequently, so we don't need to redownload after a crash.
        bool fPeriodicWrite = mode == FlushStateMode::PERIODIC && nNow > m_last_write + DATABASE_WRITE_INTERVAL;
        // It's been very long since we flushed the cache. Do this infrequently, to optimize cache usage.
        bool fPeriodicFlush = mode == FlushStateMode::PERIODIC && nNow > m_last_flush + DATABASE_FLUSH_INTERVAL;
        // Combine all conditions that result in a full cache flush.
        fDoFullFlush = (mode == FlushStateMode::ALWAYS) || fCacheLarge || fCacheCritical || fEvoDbCacheCritical || fPeriodicFlush || fFlushForPrune;
        // Write blocks and block index to disk.
        if (fDoFullFlush || fPeriodicWrite) {
            // Ensure we can write block index
            if (!CheckDiskSpace(m_blockman.m_opts.blocks_dir)) {
                return FatalError(m_chainman.GetNotifications(), state, "Disk space is too low!", _("Disk space is too low!"));
            }
            // First make sure all block and undo data is flushed to disk.
            {
                LOG_TIME_MILLIS_WITH_CATEGORY("write block and undo data to disk", BCLog::BENCHMARK);

                // First make sure all block and undo data is flushed to disk.
                // TODO: Handle return error, or add detailed comment why it is
                // safe to not return an error upon failure.
                if (!m_blockman.FlushChainstateBlockFile(m_chain.Height())) {
                    LogPrintLevel(BCLog::VALIDATION, BCLog::Level::Warning, "%s: Failed to flush block file.\n", __func__);
                }
            }

            // Then update all block file information (which may refer to block and undo files).
            {
                LOG_TIME_MILLIS_WITH_CATEGORY("write block index to disk", BCLog::BENCHMARK);

                if (!m_blockman.WriteBlockIndexDB()) {
                    return FatalError(m_chainman.GetNotifications(), state, "Failed to write to block index database");
                }
            }
            // Finally remove any pruned files
            if (fFlushForPrune) {
                LOG_TIME_MILLIS_WITH_CATEGORY("unlink pruned files", BCLog::BENCHMARK);

                m_blockman.UnlinkPrunedFiles(setFilesToPrune);
            }
            m_last_write = nNow;
        }
        // Flush best chain related state. This can only be done if the blocks / block index write was also done.
        if (fDoFullFlush && !CoinsTip().GetBestBlock().IsNull()) {
            {
                LOG_TIME_MILLIS_WITH_CATEGORY(strprintf("write coins cache to disk (%d coins, %.2fkB)",
                    coins_count, coins_mem_usage / 1000), BCLog::BENCHMARK);

                // Typical Coin structures on disk are around 48 bytes in size.
                // Pushing a new one to the database can cause it to be written
                // twice (once in the log, and once in the tables). This is already
                // an overestimation, as most will delete an existing entry or
                // overwrite one. Still, use a conservative safety factor of 2.
                if (!CheckDiskSpace(m_chainman.m_options.datadir, 48 * 2 * 2 * CoinsTip().GetCacheSize())) {
                    return FatalError(m_chainman.GetNotifications(), state, "Disk space is too low!", _("Disk space is too low!"));
                }
                // Flush the chainstate (which may refer to block index entries).
                const auto empty_cache{(mode == FlushStateMode::ALWAYS) || fCacheLarge || fCacheCritical};
                if (empty_cache ? !CoinsTip().Flush() : !CoinsTip().Sync()) {
                    return FatalError(m_chainman.GetNotifications(), state, "Failed to write to coin database");
                }
                m_last_flushed_block = m_blockman.LookupBlockIndex(CoinsTip().GetBestBlock());
            }
            {
                LOG_TIME_SECONDS("write evodb cache to disk");
                if (!m_evoDb.CommitRootTransaction()) {
                    return FatalError(m_chainman.GetNotifications(), state, "Failed to commit EvoDB");
                }
            }
            m_last_flush = nNow;
            full_flush_completed = true;
            TRACE5(utxocache, flush,
                   int64_t{Ticks<std::chrono::microseconds>(SteadyClock::now() - nNow)},
                   (uint32_t)mode,
                   (uint64_t)coins_count,
                   (uint64_t)coins_mem_usage,
                   (bool)fFlushForPrune);
        }
    }
    if (full_flush_completed) {
        GetMainSignals().ChainStateFlushed(this->GetRole(), GetLocator(m_last_flushed_block));
    }
    } catch (const std::runtime_error& e) {
        return FatalError(m_chainman.GetNotifications(), state, std::string("System error while flushing: ") + e.what());
    }
    return true;
}

void Chainstate::ForceFlushStateToDisk()
{
    BlockValidationState state;
    if (!this->FlushStateToDisk(state, FlushStateMode::ALWAYS)) {
        LogPrintf("%s: failed to flush state (%s)\n", __func__, state.ToString());
    }
}

void Chainstate::PruneAndFlush()
{
    BlockValidationState state;
    m_blockman.m_check_for_pruning = true;
    if (!this->FlushStateToDisk(state, FlushStateMode::NONE)) {
        LogPrintf("%s: failed to flush state (%s)\n", __func__, state.ToString());
    }
}

/** Private helper function that concatenates warning messages. */
static void AppendWarning(bilingual_str& res, const bilingual_str& warn)
{
    if (!res.empty()) res += Untranslated(", ");
    res += warn;
}

static void UpdateTipLog(
    const CCoinsViewCache& coins_tip,
    const CBlockIndex* tip,
    const CChainParams& params,
    const CEvoDB& evo_db,
    const std::string& func_name,
    const std::string& prefix,
    const std::string& warning_messages) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{

    AssertLockHeld(::cs_main);
    LogPrintf("%s%s: new best=%s height=%d version=0x%08x log2_work=%f tx=%lu date='%s' progress=%f cache=%.1fMiB(%utxo) evodb_cache=%.1fMiB%s\n",
        prefix, func_name,
        tip->GetBlockHash().ToString(), tip->nHeight, tip->nVersion,
        log(tip->nChainWork.getdouble()) / log(2.0), (unsigned long)tip->nChainTx,
        FormatISO8601DateTime(tip->GetBlockTime()),
        GuessVerificationProgress(params.TxData(), tip),
        coins_tip.DynamicMemoryUsage() * (1.0 / (1 << 20)),
        coins_tip.GetCacheSize(),
        evo_db.GetMemoryUsage() * (1.0 / (1 << 20)),
        !warning_messages.empty() ? strprintf(" warning='%s'", warning_messages) : "");
}

void Chainstate::UpdateRelayFeeSignalled()
{
    AssertLockHeld(::cs_main);
    if (!m_mempool || !m_chain.Tip()) return;
    const auto signals{AbstractEHFManager::getInstance()->GetSignalsStage(m_chain.Tip())};
    const auto bit{m_chainman.GetConsensus().vDeployments[Consensus::DEPLOYMENT_RELAY_FEE].bit};
    m_mempool->SetRelayFeeSignalled(signals.count(bit) > 0);
}

void Chainstate::UpdateTip(const CBlockIndex* pindexNew)
{
    AssertLockHeld(::cs_main);
    const auto& coins_tip = this->CoinsTip();

    const CChainParams& params{m_chainman.GetParams()};

    // The remainder of the function isn't relevant if we are not acting on
    // the active chainstate, so return if need be.
    if (this != &m_chainman.ActiveChainstate()) {
        // Only log every so often so that we don't bury log messages at the tip.
        constexpr int BACKGROUND_LOG_INTERVAL = 2000;
        if (pindexNew->nHeight % BACKGROUND_LOG_INTERVAL == 0) {
            UpdateTipLog(coins_tip, pindexNew, params, m_evoDb, __func__, "[background validation] ", "");
        }
        return;
    }
    pqmn::SetShowsLatticePayloads(IsPqmnActiveAfter(pindexNew, m_chainman));

    if (params.GetConsensus().AdaptiveBlockSizeCanActivate()) {
        try {
            m_chainman.m_next_block_size_limit = std::max<uint64_t>(GetBlockSizeLimit(pindexNew, *this), MAX_DIP0001_BLOCK_SIZE);
        } catch (const evo::LocalStateError& e) {
            LogPrintf("%s: block size limit after %s not updated: %s\n", __func__, pindexNew->GetBlockHash().ToString(), e.what());
        }
    }

    // New best block
    if (m_mempool) {
        m_mempool->AddTransactionsUpdated(1);
    }
    m_chainman.NoteBls24SigningAtTip(pindexNew);
    pqsig::SetStateAtTip(GetPQState(pindexNew, m_chainman));
    UpdateRelayFeeSignalled();

    {
        LOCK(g_best_block_mutex);
        g_best_block = pindexNew->GetBlockHash();
        g_best_block_cv.notify_all();
    }

    bilingual_str warning_messages;
    if (!m_chainman.IsInitialBlockDownload()) {
        const CBlockIndex* pindex = pindexNew;
        for (int bit = 0; bit < VERSIONBITS_NUM_BITS; bit++) {
            WarningBitsConditionChecker checker(m_chainman, bit);
            ThresholdState state = checker.GetStateFor(pindex, params.GetConsensus(), m_chainman.m_warningcache.at(bit));
            if (state == ThresholdState::ACTIVE || state == ThresholdState::LOCKED_IN) {
                const bilingual_str warning = strprintf(_("Unknown new rules activated (versionbit %i)"), bit);
                if (state == ThresholdState::ACTIVE) {
                    m_chainman.GetNotifications().warning(warning);
                } else {
                    AppendWarning(warning_messages, warning);
                }
            }
        }
    }
    UpdateTipLog(coins_tip, pindexNew, params, m_evoDb, __func__, "", warning_messages.original);
}

/** Classify an error about this node's own Evo state at a chainstate boundary.
 *  A block body it has but cannot read shuts the node down, as a block
 *  ConnectTip cannot read does; anything else is an error result
 *  (IsLocalEvoStateError). None of them marks the block invalid or blames a
 *  peer. */
static bool LocalEvoStateError(ChainstateManager& chainman, const evo::LocalStateError& e, BlockValidationState& state)
{
    LogPrintf("ERROR: local Evo state error: %s\n", e.what());
    if (dynamic_cast<const BlockDataReadError*>(&e)) {
        return FatalError(chainman.GetNotifications(), state, strprintf("Failed to read block: %s", e.what()));
    }
    return state.LocalEvoStateError(LocalEvoStateResult::UNAVAILABLE, "evo-local-unavailable");
}

const Chainstate::EvoStall* Chainstate::FindEvoStall(const CBlockIndex* pindex) const
{
    AssertLockHeld(::cs_main);
    // A block found invalid, or conflicting with a ChainLock, since is out of
    // reach whatever the state it waited for.
    if (pindex->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) return nullptr;
    const auto it{m_evo_stalls.find(pindex)};
    return it != m_evo_stalls.end() ? &it->second : nullptr;
}

void Chainstate::ForgetObsoleteEvoStalls()
{
    AssertLockHeld(::cs_main);
    std::erase_if(m_evo_stalls,
                  [&](const auto& entry) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return !FindEvoStall(entry.first); });
}

bool Chainstate::RefuseStalledBlock(const CBlockIndex* pindex, BlockValidationState& state) const
{
    AssertLockHeld(::cs_main);
    const EvoStall* stall{FindEvoStall(pindex)};
    if (!stall) return false;
    state.LocalEvoStateError(stall->result, stall->reject_reason);
    return true;
}

void Chainstate::RecordEvoStall(const CBlockIndex* pindex, const BlockValidationState& state)
{
    AssertLockHeld(::cs_main);
    if (!IsLocalEvoStateError(state)) return;
    ++m_evo_stalls_recorded;
    ForgetObsoleteEvoStalls();
    m_evo_stalls.insert_or_assign(pindex, EvoStall{state.GetLocalEvoStateResult(), state.GetRejectReason()});
    if (m_evo_stalls.size() > MANY_EVO_STALLS && !std::exchange(m_many_evo_stalls_warned, true)) {
        LogPrintf("WARNING: %s has stalled on more than %d blocks\n", ToString(), MANY_EVO_STALLS);
    }
    // Without a snapshot, only pruning removes the block data Evo state is
    // derived from.
    const bool pruned{m_blockman.m_have_pruned && !m_chainman.IsSnapshotActive() &&
                      state.GetLocalEvoStateResult() == LocalEvoStateResult::UNAVAILABLE};
    LogPrintf("ERROR: %s stalled at block %s (height %d), %s; it will not retry this block before restart%s\n",
              ToString(), pindex->GetBlockHash().ToString(), pindex->nHeight, state.GetRejectReason(),
              pruned ? " (block data was pruned; restart with -reindex)" : "");
}

/** Disconnect m_chain's tip.
  * After calling, the mempool will be in an inconsistent state, with
  * transactions from disconnected blocks being added to disconnectpool.  You
  * should make the mempool consistent again by calling MaybeUpdateMempoolForReorg.
  * with cs_main held.
  *
  * If disconnectpool is nullptr, then no disconnected transactions are added to
  * disconnectpool (note that the caller is responsible for mempool consistency
  * in any case).
  */
bool Chainstate::DisconnectTip(BlockValidationState& state, DisconnectedBlockTransactions* disconnectpool)
{
    AssertLockHeld(cs_main);
    if (m_mempool) AssertLockHeld(m_mempool->cs);

    const auto nTime1{SteadyClock::now()};

    CBlockIndex *pindexDelete = m_chain.Tip();
    assert(pindexDelete);
    assert(pindexDelete->pprev);
    if (RefuseStalledBlock(pindexDelete, state)) return false;
    // Read block from disk.
    std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
    CBlock& block = *pblock;
    if (!m_blockman.ReadBlockFromDisk(block, *pindexDelete)) {
        LogError("DisconnectTip(): Failed to read block\n");
        return false;
    }
    // Apply the block atomically to the chain state.
    const auto time_start{SteadyClock::now()};
    try {
        auto dbTx = m_evoDb.BeginTransaction();

        CCoinsViewCache view(&CoinsTip());
        assert(view.GetBestBlock() == pindexDelete->GetBlockHash());
        if (DisconnectBlock(block, pindexDelete, view) != DISCONNECT_OK) {
            LogError("DisconnectTip(): DisconnectBlock %s failed\n", pindexDelete->GetBlockHash().ToString());
            return false;
        }
        bool flushed = view.Flush();
        assert(flushed);
        dbTx->Commit();
    } catch (const evo::LocalStateError& e) {
        LocalEvoStateError(m_chainman, e, state);
        RecordEvoStall(pindexDelete, state);
        return false;
    }
    LogPrint(BCLog::BENCHMARK, "- Disconnect block: %.2fms\n",
             Ticks<MillisecondsDouble>(SteadyClock::now() - time_start));

    {
        // Prune locks that began at or after the tip should be moved backward so they get a chance to reorg
        const int max_height_first{pindexDelete->nHeight - 1};
        for (auto& prune_lock : m_blockman.m_prune_locks) {
            if (prune_lock.second.height_first <= max_height_first) continue;

            prune_lock.second.height_first = max_height_first;
            LogPrint(BCLog::PRUNE, "%s prune lock moved back to %d\n", prune_lock.first, max_height_first);
        }
    }

    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(state, FlushStateMode::IF_NEEDED)) {
        return false;
    }

    if (disconnectpool && m_mempool) {
        // Save transactions to re-add to mempool at end of reorg. If any entries are evicted for
        // exceeding memory limits, remove them and their descendants from the mempool.
        for (auto&& evicted_tx : disconnectpool->AddTransactionsFromBlock(block.vtx)) {
            m_mempool->removeRecursive(*evicted_tx, MemPoolRemovalReason::REORG);
        }
    }

    m_chain.SetTip(*pindexDelete->pprev);

    UpdateTip(pindexDelete->pprev);
    if (PQRulesAfter(pindexDelete, m_chainman) != PQRulesAfter(pindexDelete->pprev, m_chainman)) m_pq_rules_changed = true;
    // Let wallets know transactions went from 1-confirmed to
    // 0-confirmed or conflicted:
    if (this == &m_chainman.ActiveChainstate()) {
        GetMainSignals().BlockDisconnected(pblock, pindexDelete);
    }

    const auto nTime2{SteadyClock::now()};

    unsigned int nSigOps = 0;
    for (const auto& tx : block.vtx) {
        nSigOps += GetLegacySigOpCount(*tx);
    }
    ::g_stats_client->timing("DisconnectTip_ms", Ticks<std::chrono::milliseconds>(nTime2 - nTime1), 1.0f);
    ::g_stats_client->gauge("blocks.tip.SizeBytes", ::GetSerializeSize(block), 1.0f);
    ::g_stats_client->gauge("blocks.tip.Height", m_chain.Height(), 1.0f);
    ::g_stats_client->gauge("blocks.tip.Version", block.nVersion, 1.0f);
    ::g_stats_client->gauge("blocks.tip.NumTransactions", block.vtx.size(), 1.0f);
    ::g_stats_client->gauge("blocks.tip.SigOps", nSigOps, 1.0f);
    return true;
}

struct PerBlockConnectTrace {
    CBlockIndex* pindex = nullptr;
    std::shared_ptr<const CBlock> pblock;
    PerBlockConnectTrace() = default;
};
/**
 * Used to track blocks whose transactions were applied to the UTXO state as a
 * part of a single ActivateBestChainStep call.
 *
 * This class is single-use, once you call GetBlocksConnected() you have to throw
 * it away and make a new one.
 */
class ConnectTrace {
private:
    std::vector<PerBlockConnectTrace> blocksConnected;

public:
    explicit ConnectTrace() : blocksConnected(1) {}

    void BlockConnected(CBlockIndex* pindex, std::shared_ptr<const CBlock> pblock) {
        assert(!blocksConnected.back().pindex);
        assert(pindex);
        assert(pblock);
        blocksConnected.back().pindex = pindex;
        blocksConnected.back().pblock = std::move(pblock);
        blocksConnected.emplace_back();
    }

    std::vector<PerBlockConnectTrace>& GetBlocksConnected() {
        // We always keep one extra block at the end of our list because
        // blocks are added after all the conflicted transactions have
        // been filled in. Thus, the last entry should always be an empty
        // one waiting for the transactions from the next block. We pop
        // the last entry here to make sure the list we return is sane.
        assert(!blocksConnected.back().pindex);
        blocksConnected.pop_back();
        return blocksConnected;
    }
};

std::optional<int> PQOutputsActiveSince(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    if (!ArePQOutputsKnown() || !DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_PQAI2)) return std::nullopt;
    return chainman.VersionBitsCacheFor(pindexPrev).StateSinceHeight(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_PQAI2);
}

uint256 PQOutputsSchedule(const ChainstateManager& chainman)
{
    const Consensus::BIP9Deployment& deployment{chainman.GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQAI2]};
    return (HashWriter{} << deployment.bit << deployment.nStartTime << deployment.nTimeout
                         << deployment.min_activation_height << deployment.nWindowSize << deployment.nThresholdStart
                         << deployment.nThresholdMin << deployment.nFalloffCoeff << deployment.useEHF)
        .GetSHA256();
}

bool ChainstateManager::DropStalePQChecks(bilingual_str& error)
{
    AssertLockHeld(::cs_main);
    if (!pqsig::TracksPQRules()) return true;

    // That this version connected a block was recorded under the rules and parameters of that
    // moment. Under other ones it still says so of the blocks those judge alike, and nothing of
    // the others. (Earlier drafts of these rules kept a hash of the parameters under other keys,
    // which says nothing of where they differ: everything is connected again, and the keys go.)
    static const std::string DB_PQ_RULES_PARAMS{"pqrules"};
    static const std::array<std::string, 2> DB_PQ_RULES_PARAMS_DRAFTS{"pqrulesparams", "pqtripwiremarkparams"};
    const Consensus::Params& consensus{GetConsensus()};
    const pqsig::PQRulesParams rules_params{pqsig::PQRulesParamsOf(consensus)};
    const bool scheduled{consensus.vDeployments[Consensus::DEPLOYMENT_PQAI2].nStartTime != Consensus::BIP9Deployment::NEVER_ACTIVE};
    kernel::BlockTreeDB& block_tree{*m_blockman.m_block_tree_db};
    const bool drafts{std::ranges::any_of(DB_PQ_RULES_PARAMS_DRAFTS, [&](const std::string& key) { return block_tree.Exists(key); })};
    pqsig::PQRulesParams stored;
    const bool have_stored{m_blockman.m_block_tree_db->Read(DB_PQ_RULES_PARAMS, stored)};
    if (!drafts && (have_stored ? stored == rules_params : !scheduled)) {
        // Nothing changed; or nothing was ever recorded here, and nothing will be, so the block
        // index stays as a version without this code keeps it
        return true;
    }
    int from_height{0};
    if (have_stored && !drafts && pqsig::CanTellWhereJudgedOtherwise(stored, rules_params)) {
        Consensus::Params recorded_under{consensus};
        pqsig::ApplyPQRulesParams(recorded_under, stored);
        try {
            from_height = pqsig::FirstHeightJudgedOtherwise(ActiveChain(), recorded_under, consensus, stored.revision != rules_params.revision);
        } catch (const BlockDataUnavailableError&) {
            // (a state that cannot be read tells nothing: every block is connected again)
        } catch (const EvoDbMissingStateError&) {
        }
    }
    m_blockman.ClearPQChecks(ActiveChain(), from_height);
    if (!m_blockman.WriteBlockIndexDB() ||
        !std::ranges::all_of(DB_PQ_RULES_PARAMS_DRAFTS, [&](const std::string& key) { return block_tree.Erase(key); }) ||
        !(scheduled ? m_blockman.m_block_tree_db->Write(DB_PQ_RULES_PARAMS, rules_params) : m_blockman.m_block_tree_db->Erase(DB_PQ_RULES_PARAMS))) {
        error = _("Failed to write to the block index database");
        return false;
    }
    return true;
}

bool ChainstateManager::DisconnectPQUntrackedBlocks(bilingual_str& error)
{
    AssertLockHeld(::cs_main);
    if (!pqsig::TracksPQRules()) return true;

    // The entry of a block records that it was connected under these post-quantum rules only if
    // a version with them connected the block under the parameters in force. A block of an
    // active chain for which that is not so was connected by another version, which follows the
    // same chain without knowing these rules, or before the parameters changed. What this
    // version would have checked in it and in the blocks after it was not checked. Such blocks
    // are disconnected here and connected again by this version like any block that arrives. That every block of an active chain from the
    // activation on was connected by this code is thereby a fact about each block, recorded
    // with it, which no order of versions, parameters, reorganisations or crashes can undo
    // without it showing here.
    const Consensus::Params& consensus{GetConsensus()};
    for (Chainstate* chainstate : GetAll()) {
        const CBlockIndex* const tip{chainstate->m_chain.Tip()};
        if (tip == nullptr || !DeploymentActiveAfter(tip, *this, Consensus::DEPLOYMENT_PQAI2)) continue;
        const int pq_height{VersionBitsCacheFor(tip).StateSinceHeight(tip, consensus, Consensus::DEPLOYMENT_PQAI2)};
        int first{std::max(pq_height, 1)};
        while (first <= tip->nHeight && (chainstate->m_chain[first]->nStatus & BLOCK_PQ_CHECKED)) ++first;
        if (first > tip->nHeight) continue;

        for (int height = first; height <= tip->nHeight; ++height) {
            const CBlockIndex* const pindex{chainstate->m_chain[height]};
            if ((pindex->nStatus & BLOCK_HAVE_DATA) && (pindex->nStatus & BLOCK_HAVE_UNDO)) continue;
            error = strprintf(_("Post-quantum outputs are active on this chain, and block %s at height %d was connected by a version without these post-quantum rules, or under other parameters for them. It has to be connected again, and it is no longer on disk. Restart with %s."),
                              pindex->GetBlockHash().ToString(), height,
                              m_blockman.IsPruneMode() ? "-reindex (-reindex-chainstate cannot be used on a pruned node)" : "-reindex-chainstate");
            return false;
        }

        LogPrintf("%s: the %d blocks from height %d on were connected by a version without these post-quantum rules, or under other parameters for them. They are connected again.\n",
                  __func__, tip->nHeight - first + 1, first);
        LOCK(chainstate->MempoolMutex());
        while (chainstate->m_chain.Height() >= first) {
            BlockValidationState state;
            if (!chainstate->DisconnectTip(state, /*disconnectpool=*/nullptr)) {
                error = strprintf(_("Failed to disconnect block %s: %s"), chainstate->m_chain.Tip()->GetBlockHash().ToString(), state.ToString());
                return false;
            }
            // What is left is done the next time the node starts
            if (m_interrupt) break;
        }
        // The blocks that were disconnected, and whatever else has no less work than the new
        // tip, compete for the chain again
        for (auto& [hash, block_index] : m_blockman.m_block_index) {
            if (block_index.IsValid(BLOCK_VALID_TRANSACTIONS) && block_index.HaveNumChainTxs()) {
                chainstate->TryAddBlockIndexCandidate(&block_index);
            }
        }
        if (m_interrupt) return true;
    }
    return true;
}

bool PQRulesRefuse(const CTransaction& tx, const PQFacts& facts, const pqsig::PQState& state, const EcdsaFreeze* freeze)
{
    if (freeze && facts.FrozenUnless(freeze->exempt)) return true;
    return !state.pq_active && (facts.spends_pq || facts.creates_pq);
}

void Chainstate::UpdateMempoolForPQRules()
{
    AssertLockHeld(::cs_main);
    AssertLockHeld(m_mempool->cs);

    // The post-quantum rules of the next block differ from those the mempool was filled under:
    // post-quantum outputs activate, the ECDSA freeze applies, masternode scripts may become
    // post-quantum, or a reorganisation undoes one of these. What each transaction has to do
    // with those rules was recorded when it was accepted, so no script runs here.
    //
    //  - Where the freeze applies, an input worth more than 100 DASH that rests on ECDSA alone
    //    is invalid unless the freeze exempts it.
    //  - Without post-quantum outputs, spending one follows other rules and creating one is
    //    not standard. The other direction needs nothing: no transaction that spends such an
    //    output is accepted before the activation, as it cannot leave a clean stack.
    //  - Provider transactions are judged by rules that name these states.
    //
    // This runs once the mempool is consistent with the tip again.
    m_pq_rules_changed = false;
    const CBlockIndex* tip{m_chain.Tip()};
    const pqsig::PQState pq_state{GetPQState(tip, m_chainman)};
    const std::optional<EcdsaFreeze> freeze{EcdsaFreezeAfter(tip, m_chainman, m_special_tx)};
    const SpecialTxRules special_tx_rules{GetSpecialTxRules(tip, m_chainman)};

    std::vector<CTransactionRef> rejected;
    for (const CTxMemPoolEntry& entry : m_mempool->mapTx) {
        const CTransaction& tx{entry.GetTx()};
        bool reject{PQRulesRefuse(tx, entry.GetPQFacts(), pq_state, freeze ? &*freeze : nullptr)};
        if (!reject && IsProviderTx(tx)) {
            // The signatures were checked when the transaction was accepted, and a reorganisation
            // has checked them again by now. Only the rules are new. The coins are those of the
            // chain, as they are when a provider transaction is accepted: a collateral that is
            // still in the mempool does not count there either.
            TxValidationState tx_state;
            reject = !m_special_tx.CheckSpecialTx(tx, tip, special_tx_rules, CoinsTip(), /*check_sigs=*/false, tx_state);
        }
        if (reject) rejected.push_back(entry.GetSharedTx());
    }
    for (const CTransactionRef& tx : rejected) {
        m_mempool->removeRecursive(*tx, MemPoolRemovalReason::PQ_RULES);
    }
    if (!rejected.empty()) {
        LogPrintf("Removed %u transactions from the mempool that the post-quantum rules of height %d do not allow\n",
                  rejected.size(), m_chain.Height() + 1);
    }
}

/**
 * Connect a new block to m_chain. pblock is either nullptr or a pointer to a CBlock
 * corresponding to pindexNew, to bypass loading it again from disk.
 *
 * The block is added to connectTrace if connection succeeds.
 */
bool Chainstate::ConnectTip(BlockValidationState& state, CBlockIndex* pindexNew, const std::shared_ptr<const CBlock>& pblock, ConnectTrace& connectTrace, DisconnectedBlockTransactions& disconnectpool)
{
    AssertLockHeld(cs_main);
    if (m_mempool) AssertLockHeld(m_mempool->cs);

    assert(pindexNew->pprev == m_chain.Tip());
    if (RefuseStalledBlock(pindexNew, state)) return false;
    // Read block from disk.
    const auto time_1{SteadyClock::now()};
    std::shared_ptr<const CBlock> pthisBlock;
    if (!pblock) {
        std::shared_ptr<CBlock> pblockNew = std::make_shared<CBlock>();
        if (!m_blockman.ReadBlockFromDisk(*pblockNew, *pindexNew)) {
            return FatalError(m_chainman.GetNotifications(), state, "Failed to read block");
        }
        pthisBlock = pblockNew;
    } else {
        LogPrint(BCLog::BENCHMARK, "  - Using cached block\n");
        pthisBlock = pblock;
    }
    const CBlock& blockConnecting = *pthisBlock;
    // Apply the block atomically to the chain state.
    const auto time_2{SteadyClock::now()};
    SteadyClock::time_point time_3;
    // When adding aggregate statistics in the future, keep in mind that
    // num_blocks_total may be zero until the ConnectBlock() call below.
    LogPrint(BCLog::BENCHMARK, "  - Load block from disk: %.2fms\n",
             Ticks<MillisecondsDouble>(time_2 - time_1));
    {
        auto dbTx = m_evoDb.BeginTransaction();

        CCoinsViewCache view(&CoinsTip());
        bool rv{false};
        try {
            rv = ConnectBlock(blockConnecting, state, pindexNew, view);
        } catch (const evo::LocalStateError& e) {
            rv = LocalEvoStateError(m_chainman, e, state);
        }
        GetMainSignals().BlockChecked(blockConnecting, state);
        if (!rv) {
            // Other threads read the open transaction, so roll it back before evicting the
            // candidate or a concurrent lookup could cache it again.
            dbTx->Rollback();
            m_special_tx.DiscardDeterministicMNBlock(pindexNew->GetBlockHash());
            if (state.IsInvalid())
                InvalidBlockFound(pindexNew, state);
            if (state.IsInvalid() && state.GetResult() == BlockValidationResult::BLOCK_MUTATED) {
                // What is stored is not the block (bad-witness-premature or -missing). Have it fetched again.
                m_blockman.ForgetBlockData(*pindexNew);
            }
            RecordEvoStall(pindexNew, state);
            LogError("%s: ConnectBlock %s failed, %s\n", __func__, pindexNew->GetBlockHash().ToString(), state.ToString());
            return false;
        }
        time_3 = SteadyClock::now();
        m_chainman.time_connect_total += time_3 - time_2;
        assert(m_chainman.num_blocks_total > 0);
        LogPrint(BCLog::BENCHMARK, "  - Connect total: %.2fms [%.2fs (%.2fms/blk)]\n",
                 Ticks<MillisecondsDouble>(time_3 - time_2),
                 Ticks<SecondsDouble>(m_chainman.time_connect_total),
                 Ticks<MillisecondsDouble>(m_chainman.time_connect_total) / m_chainman.num_blocks_total);
        // Before anything of the block is committed: a node that cannot keep the record of the
        // switch stops here, with the block not connected
        if (!m_chainman.RecordBls24Decision(*pindexNew, blockConnecting)) {
            dbTx->Rollback();
            m_special_tx.DiscardDeterministicMNBlock(pindexNew->GetBlockHash());
            return FatalError(m_chainman.GetNotifications(), state,
                              "Failed to write the record of the switch to BLS24-509 to the block index database",
                              _("Failed to write the record of the switch to BLS24-509. Check the disk and its free space."));
        }
        bool flushed = view.Flush();
        assert(flushed);
        dbTx->Commit();
    }
    const auto time_4{SteadyClock::now()};
    m_chainman.time_flush += time_4 - time_3;
    LogPrint(BCLog::BENCHMARK, "  - Flush: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_4 - time_3),
             Ticks<SecondsDouble>(m_chainman.time_flush),
             Ticks<MillisecondsDouble>(m_chainman.time_flush) / m_chainman.num_blocks_total);
    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(state, FlushStateMode::IF_NEEDED)) {
        return false;
    }
    const auto time_5{SteadyClock::now()};
    m_chainman.time_chainstate += time_5 - time_4;
    LogPrint(BCLog::BENCHMARK, "  - Writing chainstate: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_5 - time_4),
             Ticks<SecondsDouble>(m_chainman.time_chainstate),
             Ticks<MillisecondsDouble>(m_chainman.time_chainstate) / m_chainman.num_blocks_total);
    // Remove conflicting transactions from the mempool.;
    if (m_mempool) {
        m_mempool->removeForBlock(blockConnecting.vtx, pindexNew->nHeight, pindexNew->pprev);
        m_mempool->removeExpiredAssetUnlock(pindexNew->nHeight);
        // A block at which a withdrawal address comes into force (or is replaced once in force)
        // leaves a pending spend of that collateral that no block can include any more
        if (IsPqmnActiveAfter(pindexNew, m_chainman)) {
            m_mempool->removeLockedCollateralSpends(m_special_tx.DeterministicMNManager().GetListForBlock(pindexNew));
        }
        disconnectpool.removeForBlock(blockConnecting.vtx);
        // The quorums on BLS24-509 sign from the next block: what its rules refuse does not wait for it.
        // Once they sign, a masternode's key also binds its operator, and a change of the operator
        // that waited while it had none is refused from then on
        if (const int switch_height{bls24::Enabled() ? m_chainman.Bls24SwitchHeight(pindexNew) : 0};
            switch_height == pindexNew->nHeight + 1 ||
            (switch_height != 0 && switch_height <= pindexNew->nHeight &&
             std::ranges::any_of(blockConnecting.vtx, [](const CTransactionRef& tx) {
                 // What may give a masternode its key on BLS24-509 (role 4)
                 return tx->IsSpecialTxVersion() &&
                        (tx->nType == TRANSACTION_PROVIDER_UPDATE_PQ || tx->nType == TRANSACTION_PROVIDER_REGISTER);
             }))) {
            RemoveStaleBls24Txs(*pindexNew, /*operator_txs=*/true);
        }
    }
    // Update m_chain & related variables.
    m_chain.SetTip(*pindexNew);
    UpdateTip(pindexNew);
    if (PQRulesAfter(pindexNew->pprev, m_chainman) != PQRulesAfter(pindexNew, m_chainman)) m_pq_rules_changed = true;
    if (this == &m_chainman.ActiveChainstate()) {
        m_special_tx.ResetPlatformBans(blockConnecting, *pindexNew);
    }

    const auto time_6{SteadyClock::now()};
    m_chainman.time_post_connect += time_6 - time_5;
    m_chainman.time_total += time_6 - time_1;
    LogPrint(BCLog::BENCHMARK, "  - Connect postprocess: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_6 - time_5),
             Ticks<SecondsDouble>(m_chainman.time_post_connect),
             Ticks<MillisecondsDouble>(m_chainman.time_post_connect) / m_chainman.num_blocks_total);
    LogPrint(BCLog::BENCHMARK, "- Connect block: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_6 - time_1),
             Ticks<SecondsDouble>(m_chainman.time_total),
             Ticks<MillisecondsDouble>(m_chainman.time_total) / m_chainman.num_blocks_total);

    if (::g_stats_client->active()) {
        unsigned int nSigOps = 0;
        for (const auto& tx : blockConnecting.vtx) {
            nSigOps += GetLegacySigOpCount(*tx);
        }
        ::g_stats_client->timing("ConnectTip_ms", Ticks<std::chrono::milliseconds>(time_6 - time_1), 1.0f);
        ::g_stats_client->gauge("blocks.tip.SizeBytes", ::GetSerializeSize(blockConnecting), 1.0f);
        ::g_stats_client->gauge("blocks.tip.Height", m_chain.Height(), 1.0f);
        ::g_stats_client->gauge("blocks.tip.Version", blockConnecting.nVersion, 1.0f);
        ::g_stats_client->gauge("blocks.tip.NumTransactions", blockConnecting.vtx.size(), 1.0f);
        ::g_stats_client->gauge("blocks.tip.SigOps", nSigOps, 1.0f);
    }

    // If we are the background validation chainstate, check to see if we are done
    // validating the snapshot (i.e. our tip has reached the snapshot's base block).
    if (this != &m_chainman.ActiveChainstate()) {
        // This call may set `m_disabled`, which is referenced immediately afterwards in
        // ActivateBestChain, so that we stop connecting blocks past the snapshot base.
        m_chainman.MaybeCompleteSnapshotValidation();
    }

    connectTrace.BlockConnected(pindexNew, std::move(pthisBlock));
    return true;
}

/**
 * Return the tip of the chain with the most work in it, that isn't
 * known to be invalid (it's however far from certain to be valid).
 */
Chainstate::MostWorkChain Chainstate::FindMostWorkChain()
{
    AssertLockHeld(::cs_main);
    MostWorkChain result;
    ForgetObsoleteEvoStalls();
    // A stalled block in the chain could not be disconnected; one outside it
    // could not be connected.
    std::vector<const CBlockIndex*> chain_stalls;
    std::unordered_map<const CBlockIndex*, const CBlockIndex*> stalled_ancestor;
    for (const auto& [block, _] : m_evo_stalls) {
        if (m_chain.Contains(block)) {
            chain_stalls.push_back(block);
        } else {
            stalled_ancestor.emplace(block, block);
        }
    }
    const auto stall_obstructing{[&](const CBlockIndex* candidate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        for (const CBlockIndex* stall : chain_stalls) {
            if (candidate->GetAncestor(stall->nHeight) != stall) return stall;
        }
        const CBlockIndex* obstruction{nullptr};
        if (stalled_ancestor.empty()) return obstruction;
        std::vector<const CBlockIndex*> path;
        for (const CBlockIndex* block{candidate}; block && !m_chain.Contains(block); block = block->pprev) {
            if (const auto it{stalled_ancestor.find(block)}; it != stalled_ancestor.end()) {
                obstruction = it->second;
                break;
            }
            path.push_back(block);
        }
        for (const CBlockIndex* block : path) stalled_ancestor.emplace(block, obstruction);
        return obstruction;
    }};
    std::unordered_set<const CBlockIndex*> reach_usable_blocks;
    const auto reaches_unusable_block{[&](const CBlockIndex* candidate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        std::vector<const CBlockIndex*> path;
        for (const CBlockIndex* block{candidate}; block && !m_chain.Contains(block) && !reach_usable_blocks.contains(block);
             block = block->pprev) {
            if (block->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK) || !(block->nStatus & BLOCK_HAVE_DATA)) {
                return true;
            }
            path.push_back(block);
        }
        reach_usable_blocks.insert(path.begin(), path.end());
        return false;
    }};
    // Until a restart promotes it, a snapshot chainstate lacks the Evo state
    // below its base to follow a chain that forks there, so such chains stay
    // candidates for after the promotion.
    const CBlockIndex* snapshot_base{SnapshotBase()};
    const bool keep_snapshot_base{snapshot_base && m_chain.Contains(snapshot_base)};
    do {
        CBlockIndex *pindexNew = nullptr;

        // Find the best candidate header. Candidates a local Evo stall keeps
        // out of reach stay candidates for when the stall ends, unless their
        // chain is unusable anyway: the walk below removes those.
        for (auto it{setBlockIndexCandidates.rbegin()}; it != setBlockIndexCandidates.rend(); ++it) {
            if (keep_snapshot_base && (*it)->GetAncestor(snapshot_base->nHeight) != snapshot_base) continue;
            const CBlockIndex* obstruction{stall_obstructing(*it)};
            if (obstruction == nullptr || reaches_unusable_block(*it)) {
                pindexNew = *it;
                break;
            }
            if (result.stall_obstruction == nullptr) result.stall_obstruction = obstruction;
        }
        if (pindexNew == nullptr) return result;

        // Check whether all blocks on the path between the currently active chain and the candidate are valid.
        // Just going until the active chain is an optimization, as we know all blocks in it are valid already.
        CBlockIndex *pindexTest = pindexNew;
        bool fInvalidAncestor = false;
        while (pindexTest && !m_chain.Contains(pindexTest)) {
            assert(pindexTest->HaveNumChainTxs() || pindexTest->nHeight == 0);

            // Pruned nodes may have entries in setBlockIndexCandidates for
            // which block files have been deleted.  Remove those as candidates
            // for the most work chain if we come across them; we can't switch
            // to a chain unless we have all the non-active-chain parent blocks.
            bool fFailedChain = pindexTest->nStatus & BLOCK_FAILED_MASK;
            bool fConflictingChain = pindexTest->nStatus & BLOCK_CONFLICT_CHAINLOCK;
            bool fMissingData = !(pindexTest->nStatus & BLOCK_HAVE_DATA);
            if (fFailedChain || fMissingData || fConflictingChain) {
                // Candidate chain is not usable (either invalid or conflicting or missing data)
                if (fFailedChain && (m_chainman.m_best_invalid == nullptr || pindexNew->nChainWork > m_chainman.m_best_invalid->nChainWork)) {
                    m_chainman.m_best_invalid = pindexNew;
                }
                CBlockIndex *pindexFailed = pindexNew;
                // Remove the entire chain from the set.
                while (pindexTest != pindexFailed) {
                    if (fFailedChain) {
                        pindexFailed->nStatus |= BLOCK_FAILED_CHILD;
                        m_blockman.m_dirty_blockindex.insert(pindexFailed);
                    } else if (fConflictingChain) {
                        // We don't need data for conflciting blocks
                        pindexFailed->nStatus |= BLOCK_CONFLICT_CHAINLOCK;
                        m_blockman.m_dirty_blockindex.insert(pindexFailed);
                    } else if (fMissingData) {
                        // If we're missing data, then add back to m_blocks_unlinked,
                        // so that if the block arrives in the future we can try adding
                        // to setBlockIndexCandidates again.
                        const auto [first, last]{m_blockman.m_blocks_unlinked.equal_range(pindexFailed->pprev)};
                        if (std::none_of(first, last, [&](const auto& entry) { return entry.second == pindexFailed; })) {
                            m_blockman.m_blocks_unlinked.insert(
                                std::make_pair(pindexFailed->pprev, pindexFailed));
                        }
                    }
                    setBlockIndexCandidates.erase(pindexFailed);
                    pindexFailed = pindexFailed->pprev;
                }
                setBlockIndexCandidates.erase(pindexTest);
                fInvalidAncestor = true;
                break;
            }
            pindexTest = pindexTest->pprev;
        }
        if (!fInvalidAncestor) {
            result.candidate = pindexNew;
            return result;
        }
    } while(true);
}

/** Delete all entries in setBlockIndexCandidates that are worse than the current tip. */
void Chainstate::PruneBlockIndexCandidates() {
    // Note that we can't delete the current block itself, as we may need to return to it later in case a
    // reorganization to a better block fails.
    std::set<CBlockIndex*, CBlockIndexWorkComparator>::iterator it = setBlockIndexCandidates.begin();
    while (it != setBlockIndexCandidates.end() && setBlockIndexCandidates.value_comp()(*it, m_chain.Tip())) {
        setBlockIndexCandidates.erase(it++);
    }
    // Either the current tip or a successor of it we're working towards is left in setBlockIndexCandidates.
    assert(!setBlockIndexCandidates.empty());
}

/**
 * Try to make some progress towards making pindexMostWork the active block.
 * pblock is either nullptr or a pointer to a CBlock corresponding to pindexMostWork.
 *
 * @returns true unless a system error occurred
 */
bool Chainstate::ActivateBestChainStep(BlockValidationState& state, CBlockIndex* pindexMostWork, const std::shared_ptr<const CBlock>& pblock, bool& fInvalidFound, ConnectTrace& connectTrace)
{
    AssertLockHeld(cs_main);
    if (m_mempool) AssertLockHeld(m_mempool->cs);

    const CBlockIndex* pindexOldTip = m_chain.Tip();
    const CBlockIndex* pindexFork = m_chain.FindFork(pindexMostWork);

    // Disconnect active blocks which are no longer in the best chain.
    bool fBlocksDisconnected = false;
    DisconnectedBlockTransactions disconnectpool{MAX_DISCONNECTED_TX_POOL_BYTES};
    while (m_chain.Tip() && m_chain.Tip() != pindexFork) {
        if (!DisconnectTip(state, &disconnectpool)) {
            // A local Evo state stall leaves this chainstate running where it
            // is, so the disconnected transactions go back to the mempool.
            // Anything else is likely a fatal error, but keep the mempool
            // consistent, just in case: only remove from it then.
            MaybeUpdateMempoolForReorg(disconnectpool, IsLocalEvoStateError(state));

            // Unless the chainstate stalled, we're unable to disconnect a block
            // during normal operation, which is a failure of our local system
            // -- we should abort rather than stay on a less work chain. A stall,
            // or a block that could not be read, has set its own error.
            if (!state.IsError()) {
                FatalError(m_chainman.GetNotifications(), state, "Failed to disconnect block; see debug.log for details");
            }
            return false;
        }
        fBlocksDisconnected = true;
    }

    // Build list of new blocks to connect (in descending height order).
    std::vector<CBlockIndex*> vpindexToConnect;
    bool fContinue = true;
    int nHeight = pindexFork ? pindexFork->nHeight : -1;
    while (fContinue && nHeight != pindexMostWork->nHeight) {
        // Don't iterate the entire list of potential improvements toward the best tip, as we likely only need
        // a few blocks along the way.
        int nTargetHeight = std::min(nHeight + 32, pindexMostWork->nHeight);
        vpindexToConnect.clear();
        vpindexToConnect.reserve(nTargetHeight - nHeight);
        CBlockIndex* pindexIter = pindexMostWork->GetAncestor(nTargetHeight);
        while (pindexIter && pindexIter->nHeight != nHeight) {
            vpindexToConnect.push_back(pindexIter);
            pindexIter = pindexIter->pprev;
        }
        nHeight = nTargetHeight;

        // Connect new blocks.
        for (CBlockIndex* pindexConnect : vpindexToConnect | std::views::reverse) {
            if (!ConnectTip(state, pindexConnect, pindexConnect == pindexMostWork ? pblock : std::shared_ptr<const CBlock>(), connectTrace, disconnectpool)) {
                if (state.IsInvalid()) {
                    // The block violates a consensus rule.
                    if (state.GetResult() != BlockValidationResult::BLOCK_MUTATED) {
                        InvalidChainFound(vpindexToConnect.front());
                    }
                    state = BlockValidationState();
                    fInvalidFound = true;
                    fContinue = false;
                    break;
                } else {
                    // A system error occurred (disk space, database error, ...),
                    // or this chainstate stalled on its own Evo state.
                    // Make the mempool consistent with the current tip, just in case
                    // any observers try to use it before shutdown. A stalled
                    // chainstate keeps running, so it takes the disconnected
                    // transactions back.
                    MaybeUpdateMempoolForReorg(disconnectpool, IsLocalEvoStateError(state));
                    return false;
                }
            } else {
                PruneBlockIndexCandidates();
                if (!pindexOldTip || m_chain.Tip()->nChainWork > pindexOldTip->nChainWork) {
                    // We're in a better position than we were. Return temporarily to release the lock.
                    fContinue = false;
                    break;
                }
            }
        }
    }

    if (fBlocksDisconnected) {
        // If any blocks were disconnected, disconnectpool may be non empty.  Add
        // any disconnected transactions back to the mempool.
        MaybeUpdateMempoolForReorg(disconnectpool, true);
    } else if (m_mempool && m_pq_rules_changed) {
        UpdateMempoolForPQRules();
    }
    const CBlockIndex* tip{m_chain.Tip()};
    if (m_mempool && tip != pindexOldTip && DeploymentActiveAfter(tip, m_chainman, Consensus::DEPLOYMENT_PQAI)) {
        // A signal whose quorum stopped being recent would make every template that picks it invalid
        const SpecialTxRules rules{GetSpecialTxRules(tip, m_chainman)};
        m_mempool->removeInvalidMNHFSignals([&](const CTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
            try {
                TxValidationState tx_state;
                return !m_special_tx.CheckSpecialTx(tx, tip, rules, CoinsTip(), /*check_sigs=*/false, tx_state);
            } catch (const evo::LocalStateError&) {
                return false;
            }
        });
    }
    if (m_mempool) m_mempool->check(this->CoinsTip(), this->m_chain.Height() + 1);

    CheckForkWarningConditions();

    return true;
}

static SynchronizationState GetSynchronizationState(bool init)
{
    if (!init) return SynchronizationState::POST_INIT;
    if (::fReindex) return SynchronizationState::INIT_REINDEX;
    return SynchronizationState::INIT_DOWNLOAD;
}

static bool NotifyHeaderTip(ChainstateManager& chainman) LOCKS_EXCLUDED(cs_main)
{
    bool fNotify = false;
    bool fInitialBlockDownload = false;
    CBlockIndex* pindexHeader = nullptr;
    {
        LOCK(cs_main);
        pindexHeader = chainman.m_best_header;

        if (pindexHeader != chainman.m_last_notified_header) {
            fNotify = true;
            fInitialBlockDownload = chainman.IsInitialBlockDownload();
            chainman.m_last_notified_header = pindexHeader;
        }
    }
    // Send block tip changed notifications without cs_main
    if (fNotify) {
        chainman.GetNotifications().headerTip(GetSynchronizationState(fInitialBlockDownload), pindexHeader->nHeight, pindexHeader->nTime, false);
        GetMainSignals().NotifyHeaderTip(pindexHeader, fInitialBlockDownload);
    }
    return fNotify;
}

static void LimitValidationInterfaceQueue() LOCKS_EXCLUDED(cs_main) {
    AssertLockNotHeld(cs_main);

    if (GetMainSignals().CallbacksPending() > 10) {
        SyncWithValidationInterfaceQueue();
    }
}

bool Chainstate::ActivateBestChain(BlockValidationState& state, std::shared_ptr<const CBlock> pblock)
{
    AssertLockNotHeld(m_chainstate_mutex);

    // Note that while we're often called here from ProcessNewBlock, this is
    // far from a guarantee. Things in the P2P/RPC will often end up calling
    // us in the middle of ProcessNewBlock - do not assume pblock is set
    // sanely for performance or correctness!
    AssertLockNotHeld(::cs_main);

    // ABC maintains a fair degree of expensive-to-calculate internal state
    // because this function periodically releases cs_main so that it does not lock up other threads for too long
    // during large connects - and to allow for e.g. the callback queue to drain
    // we use m_chainstate_mutex to enforce mutual exclusion so that only one caller may execute this function at a time
    LOCK(m_chainstate_mutex);

    auto start = Now<SteadyMilliseconds>();

    // Belt-and-suspenders check that we aren't attempting to advance the background
    // chainstate past the snapshot base block.
    if (WITH_LOCK(::cs_main, return m_disabled)) {
        LogPrintf("m_disabled is set - this chainstate should not be in operation. "
            "Please report this as a bug. %s\n", PACKAGE_BUGREPORT);
        return false;
    }

    CBlockIndex *pindexMostWork = nullptr;
    CBlockIndex *pindexNewTip = nullptr;
    bool exited_ibd{false};
    bool stalled{false};
    do {
        // Block until the validation queue drains. This should largely
        // never happen in normal operation, however may happen during
        // reindex, causing memory blowup if we run too far ahead.
        // Note that if a validationinterface callback ends up calling
        // ActivateBestChain this may lead to a deadlock! We should
        // probably have a DEBUG_LOCKORDER test for this in the future.
        LimitValidationInterfaceQueue();

        {
            LOCK(cs_main);
            // Lock transaction pool for at least as long as it takes for connectTrace to be consumed
            LOCK(MempoolMutex());
            const bool was_in_ibd = m_chainman.IsInitialBlockDownload();
            CBlockIndex* starting_tip = m_chain.Tip();
            bool blocks_connected = false;
            const uint64_t stalls_recorded_at_start{m_evo_stalls_recorded};
            do {
                // We absolutely may not unlock cs_main until we've made forward progress
                // (with the exception of shutdown due to hardware issues, low disk space, etc).
                ConnectTrace connectTrace; // Destructed before cs_main is unlocked

                const CBlockIndex* stall_obstruction{nullptr};
                if (pindexMostWork == nullptr) {
                    const MostWorkChain most_work{FindMostWorkChain()};
                    pindexMostWork = most_work.candidate;
                    stall_obstruction = most_work.stall_obstruction;
                }

                // Whether we have anything to do at all.
                if (pindexMostWork == nullptr || pindexMostWork == m_chain.Tip()) {
                    // Only a local Evo stall keeps a better candidate out of reach.
                    stalled = stall_obstruction && RefuseStalledBlock(stall_obstruction, state);
                    break;
                }

                bool fInvalidFound = false;
                std::shared_ptr<const CBlock> nullBlockPtr;
                const uint64_t stalls_recorded_before{m_evo_stalls_recorded};
                // BlockConnected signals must be sent for the original role;
                // in case snapshot validation is completed during ActivateBestChainStep, the
                // result of GetRole() changes from BACKGROUND to NORMAL.
               const ChainstateRole chainstate_role{this->GetRole()};
                if (!ActivateBestChainStep(state, pindexMostWork, pblock && pblock->GetHash() == pindexMostWork->GetBlockHash() ? pblock : nullBlockPtr, fInvalidFound, connectTrace)) {
                    // A system error occurred, or this chainstate stalled on
                    // its own Evo state. A stall still announces the blocks
                    // this step connected before it stops.
                    if (!IsLocalEvoStateError(state)) return false;
                    // A stall can leave the chain rewound below the candidates
                    // it passed, which the block index must then list again.
                    if (starting_tip && CBlockIndexWorkComparator()(m_chain.Tip(), starting_tip)) {
                        RestoreBlockIndexCandidates();
                    }
                    // A newly recorded stall is passed over when selecting
                    // again: connect the best chain still in reach, normally
                    // the one this started on, before cs_main is released.
                    stalled = m_evo_stalls_recorded == stalls_recorded_before;
                    if (!stalled) {
                        state = BlockValidationState();
                        pindexMostWork = nullptr;
                    }
                }
                blocks_connected = true;

                if (fInvalidFound) {
                    // Wipe cache, we may need another branch now.
                    pindexMostWork = nullptr;
                }
                pindexNewTip = m_chain.Tip();

                for (const PerBlockConnectTrace& trace : connectTrace.GetBlocksConnected()) {
                    assert(trace.pblock && trace.pindex);
                    GetMainSignals().BlockConnected(chainstate_role, trace.pblock, trace.pindex);
                }

                // This will have been toggled in
                // ActivateBestChainStep -> ConnectTip -> MaybeCompleteSnapshotValidation,
                // if at all, so we should catch it here.
                //
                // Break this do-while to ensure we don't advance past the base snapshot.
                if (m_disabled || stalled) {
                    break;
                }
            } while (!m_chain.Tip() || (starting_tip && CBlockIndexWorkComparator()(m_chain.Tip(), starting_tip)));
            if (m_evo_stalls_recorded != stalls_recorded_at_start) {
                // A stall that rewound the chain moved the masternode list tip
                // back along with the mempool. A chain that returns to where it
                // started sends no tip notification to move it forward again.
                if (m_mempool && m_chain.Tip()) m_special_tx.UpdatedMNListTip(m_chain.Tip());
                // Whether a stall still keeps a better candidate out of reach
                // is for the next selection to tell.
                pindexMostWork = nullptr;
            }
            if (!blocks_connected) return !stalled;

            const CBlockIndex* pindexFork = m_chain.FindFork(starting_tip);
            // A stall can leave the chain only rewound. Announce that the way
            // InvalidateBlock does.
            if (pindexFork == pindexNewTip && pindexNewTip != starting_tip) pindexFork = nullptr;
            bool still_in_ibd = m_chainman.IsInitialBlockDownload();

            if (was_in_ibd && !still_in_ibd) {
                // Active chainstate has exited IBD.
                exited_ibd = true;
            }

            // Notify external listeners about the new tip.
            // Enqueue while holding cs_main to ensure that UpdatedBlockTip is called in the order in which blocks are connected
            if (this == &m_chainman.ActiveChainstate() && pindexFork != pindexNewTip) {
                // Notify ValidationInterface subscribers
                GetMainSignals().SynchronousUpdatedBlockTip(pindexNewTip, pindexFork, still_in_ibd);
                GetMainSignals().UpdatedBlockTip(pindexNewTip, pindexFork, still_in_ibd);

                // Always notify the UI if a new block tip was connected
                if (kernel::IsInterrupted(m_chainman.GetNotifications().blockTip(GetSynchronizationState(still_in_ibd), *pindexNewTip))) {
                    // Just breaking and returning success for now. This could
                    // be changed to bubble up the kernel::Interrupted value to
                    // the caller so the caller could distinguish between
                    // completed and interrupted operations.
                    if (stalled) return false;
                    break;
                }
            }
        }
        if (stalled) return false;
        // When we reach this point, we switched to a new tip (stored in pindexNewTip).

        if (exited_ibd) {
            // If a background chainstate is in use, we may need to rebalance our
            // allocation of caches once a chainstate exits initial block download.
            LOCK(::cs_main);
            m_chainman.MaybeRebalanceCaches();
        }

        if (WITH_LOCK(::cs_main, return m_disabled)) {
            // Background chainstate has reached the snapshot base block, so exit.

            // Restart indexes to resume indexing for all blocks unique to the snapshot
            // chain. This resumes indexing "in order" from where the indexing on the
            // background validation chain left off.
            //
            // This cannot be done while holding cs_main (within
            // MaybeCompleteSnapshotValidation) or a cs_main deadlock will occur.
            if (m_chainman.snapshot_download_completed) {
                m_chainman.snapshot_download_completed();
            }
            break;
        }

        // We check interrupt only after giving ActivateBestChainStep a chance to run once so that we
        // never interrupt before connecting the genesis block during LoadChainTip(). Previously this
        // caused an assert() failure during interrupt in such cases as the UTXO DB flushing checks
        // that the best block hash is non-null.
        if (m_chainman.m_interrupt) break;
    } while (pindexNewTip != pindexMostWork);

    m_chainman.CheckBlockIndex();

    auto finish = Now<SteadyMilliseconds>();
    auto diff = finish - start;
    ::g_stats_client->timing("ActivateBestChain_ms", count_milliseconds(diff), 1.0f);

    // Write changes periodically to disk, after relay.
    if (!FlushStateToDisk(state, FlushStateMode::PERIODIC)) {
        return false;
    }

    return true;
}

bool Chainstate::PreciousBlock(BlockValidationState& state, CBlockIndex* pindex)
{
    AssertLockNotHeld(m_chainstate_mutex);
    AssertLockNotHeld(::cs_main);
    {
        LOCK(cs_main);
        if (pindex->nChainWork < m_chain.Tip()->nChainWork) {
            // Nothing to do, this block is not at the tip.
            return true;
        }
        if (m_chain.Tip()->nChainWork > m_chainman.nLastPreciousChainwork) {
            // The chain has been extended since the last call, reset the counter.
            m_chainman.nBlockReverseSequenceId = -1;
        }
        m_chainman.nLastPreciousChainwork = m_chain.Tip()->nChainWork;
        setBlockIndexCandidates.erase(pindex);
        pindex->nSequenceId = m_chainman.nBlockReverseSequenceId;
        if (m_chainman.nBlockReverseSequenceId > std::numeric_limits<int32_t>::min()) {
            // We can't keep reducing the counter if somebody really wants to
            // call preciousblock 2**31-1 times on the same set of tips...
            m_chainman.nBlockReverseSequenceId--;
        }
        if (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) && !(pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) && pindex->HaveNumChainTxs()) {
            setBlockIndexCandidates.insert(pindex);
            PruneBlockIndexCandidates();
        }
    }

    return ActivateBestChain(state, std::shared_ptr<const CBlock>());
}

bool Chainstate::InvalidateBlock(BlockValidationState& state, CBlockIndex* pindex)
{
    AssertLockNotHeld(m_chainstate_mutex);
    AssertLockNotHeld(::cs_main);

    // Genesis block can't be invalidated
    assert(pindex);
    if (pindex->nHeight == 0) return false;

    CBlockIndex* to_mark_failed = pindex;
    bool pindex_was_in_chain = false;
    bool stalled{false};
    bool displaced_best_header{false};
    int disconnected = 0;

    // We do not allow ActivateBestChain() to run while InvalidateBlock() is
    // running, as that could cause the tip to change while we disconnect
    // blocks.
    LOCK(m_chainstate_mutex);

    // We'll be acquiring and releasing cs_main below, to allow the validation
    // callbacks to run. However, we should keep the block index in a
    // consistent state as we disconnect blocks -- in particular we need to
    // add equal-work blocks to setBlockIndexCandidates as we disconnect.
    // To avoid walking the block index repeatedly in search of candidates,
    // build a map once so that we can look up candidate blocks by chain
    // work as we go.
    std::multimap<const arith_uint256, CBlockIndex *> candidate_blocks_by_work;

    {
        LOCK(cs_main);
        // A block this chainstate already failed to disconnect is still in the
        // way. Refuse before disconnecting the blocks above it once more.
        for (const auto& [stalled_block, _] : m_evo_stalls) {
            if (m_chain.Contains(stalled_block) && stalled_block->GetAncestor(pindex->nHeight) == pindex &&
                RefuseStalledBlock(stalled_block, state)) {
                return false;
            }
        }
        for (auto& entry : m_blockman.m_block_index) {
            CBlockIndex* candidate = &entry.second;
            // We don't need to put anything in our active chain into the
            // multimap, because those candidates will be found and considered
            // as we disconnect.
            // Instead, consider only non-active-chain blocks that have at
            // least as much work as where we expect the new tip to end up.
            if (!m_chain.Contains(candidate) &&
                    !CBlockIndexWorkComparator()(candidate, pindex->pprev) &&
                    candidate->IsValid(BLOCK_VALID_TRANSACTIONS) &&
                    !(candidate->nStatus & BLOCK_CONFLICT_CHAINLOCK) &&
                    candidate->HaveNumChainTxs()) {
                candidate_blocks_by_work.insert(std::make_pair(candidate->nChainWork, candidate));
            }
        }
    }

    // Disconnect (descendants of) pindex, and mark them invalid.
    while (true) {
        if (m_chainman.m_interrupt) break;

        // Make sure the queue of validation callbacks doesn't grow unboundedly.
        LimitValidationInterfaceQueue();

        LOCK(cs_main);
        // Lock for as long as disconnectpool is in scope to make sure MaybeUpdateMempoolForReorg is
        // called after DisconnectTip without unlocking in between
        LOCK(MempoolMutex());
        if (!m_chain.Contains(pindex)) break;
        pindex_was_in_chain = true;
        CBlockIndex *invalid_walk_tip = m_chain.Tip();
        const CBlockIndex* pindexOldTip = m_chain.Tip();
        CBlockIndex* const best_header{m_chainman.m_best_header};
        CBlockIndex* const best_invalid{m_chainman.m_best_invalid};

        if (pindex == m_chainman.m_best_header) {
            m_chainman.m_best_invalid = m_chainman.m_best_header;
            m_chainman.m_best_header = m_chainman.m_best_header->pprev;
            displaced_best_header = true;
        }

        // ActivateBestChain considers blocks already in m_chain
        // unconditionally valid already, so force disconnect away from it.
        DisconnectedBlockTransactions disconnectpool{MAX_DISCONNECTED_TX_POOL_BYTES};
        bool ret = DisconnectTip(state, &disconnectpool);
        // DisconnectTip will add transactions to disconnectpool.
        // Adjust the mempool to be consistent with the new tip, adding
        // transactions back to the mempool if disconnecting was successful,
        // and we're not doing a very deep invalidation (in which case
        // keeping the mempool up to date is probably futile anyway).
        MaybeUpdateMempoolForReorg(disconnectpool, /* fAddToMempool = */ (++disconnected <= 10) && ret);
        if (!ret) {
            if (!IsLocalEvoStateError(state)) return false;
            // A stalled chainstate stays where it got to: pindex is still in
            // the chain, and the blocks already disconnected are finished and
            // announced below.
            m_chainman.m_best_header = best_header;
            m_chainman.m_best_invalid = best_invalid;
            stalled = true;
            break;
        }
        assert(invalid_walk_tip->pprev == m_chain.Tip());

        if (pindexOldTip == m_chainman.m_best_header) {
            m_chainman.m_best_invalid = m_chainman.m_best_header;
            m_chainman.m_best_header = m_chainman.m_best_header->pprev;
            displaced_best_header = true;
        }

        // We immediately mark the disconnected blocks as invalid.
        // This prevents a case where pruned nodes may fail to invalidateblock
        // and be left unable to start as they have no tip candidates (as there
        // are no blocks that meet the "have data and are not invalid per
        // nStatus" criteria for inclusion in setBlockIndexCandidates).
        invalid_walk_tip->nStatus |= BLOCK_FAILED_VALID;
        m_blockman.m_dirty_blockindex.insert(invalid_walk_tip);
        setBlockIndexCandidates.erase(invalid_walk_tip);
        setBlockIndexCandidates.insert(invalid_walk_tip->pprev);
        if (invalid_walk_tip == to_mark_failed->pprev && (to_mark_failed->nStatus & BLOCK_FAILED_VALID)) {
            // We only want to mark the last disconnected block as BLOCK_FAILED_VALID; its children
            // need to be BLOCK_FAILED_CHILD instead.
            to_mark_failed->nStatus = (to_mark_failed->nStatus ^ BLOCK_FAILED_VALID) | BLOCK_FAILED_CHILD;
            m_blockman.m_dirty_blockindex.insert(to_mark_failed);
        }

        // Add any equal or more work headers to setBlockIndexCandidates
        auto candidate_it = candidate_blocks_by_work.lower_bound(invalid_walk_tip->pprev->nChainWork);
        while (candidate_it != candidate_blocks_by_work.end()) {
            if (!CBlockIndexWorkComparator()(candidate_it->second, invalid_walk_tip->pprev)) {
                setBlockIndexCandidates.insert(candidate_it->second);
                candidate_it = candidate_blocks_by_work.erase(candidate_it);
            } else {
                ++candidate_it;
            }
        }

        // Track the last disconnected block, so we can correct its BLOCK_FAILED_CHILD status in future
        // iterations, or, if it's the last one, call InvalidChainFound on it.
        to_mark_failed = invalid_walk_tip;
    }

    m_chainman.CheckBlockIndex();

    {
        LOCK(cs_main);
        if (m_chain.Contains(to_mark_failed)) {
            // If the to-be-marked invalid block is in the active chain, something is interfering and we can't proceed.
            return false;
        }

        // Mark pindex as invalid if it never was in the main chain
        if (!pindex_was_in_chain && !(pindex->nStatus & BLOCK_FAILED_MASK)) {
            pindex->nStatus |= BLOCK_FAILED_VALID;
            m_blockman.m_dirty_blockindex.insert(pindex);
            setBlockIndexCandidates.erase(pindex);
        }
        if (to_mark_failed->nStatus & BLOCK_FAILED_VALID) m_chainman.m_failed_blocks.insert(to_mark_failed);

        // If any new blocks somehow arrived while we were disconnecting
        // (above), then the pre-calculation of what should go into
        // setBlockIndexCandidates may have missed entries. This would
        // technically be an inconsistency in the block index, but if we clean
        // it up here, this should be an essentially unobservable error.
        // Loop back over all block index entries and add any missing entries
        // to setBlockIndexCandidates.
        for (auto& [_, block_index] : m_blockman.m_block_index) {
            if (block_index.IsValid(BLOCK_VALID_TRANSACTIONS) && !(block_index.nStatus & BLOCK_CONFLICT_CHAINLOCK) && block_index.HaveNumChainTxs() && !setBlockIndexCandidates.value_comp()(&block_index, m_chain.Tip())) {
                setBlockIndexCandidates.insert(&block_index);
            }
        }

        InvalidChainFound(to_mark_failed);
        // Stepping the best header back while disconnecting leaves it on the
        // parent of the invalidated block, which InvalidChainFound() does not
        // treat as displaced: the best valid header may be on another branch.
        if (displaced_best_header) m_chainman.RecalculateBestHeader();
        if (this == &m_chainman.ActiveChainstate()) {
            GetMainSignals().SynchronousUpdatedBlockTip(m_chain.Tip(), nullptr, m_chainman.IsInitialBlockDownload());
            GetMainSignals().UpdatedBlockTip(m_chain.Tip(), nullptr, m_chainman.IsInitialBlockDownload());
        }
    }

    // Only notify about a new block tip if the active chain was modified.
    if (pindex_was_in_chain) {
        // Ignoring return value for now, this could be changed to bubble up
        // kernel::Interrupted value to the caller so the caller could
        // distinguish between completed and interrupted operations. It might
        // also make sense for the blockTip notification to have an enum
        // parameter indicating the source of the tip change so hooks can
        // distinguish user-initiated invalidateblock changes from other
        // changes.
        (void)m_chainman.GetNotifications().blockTip(GetSynchronizationState(m_chainman.IsInitialBlockDownload()), *to_mark_failed->pprev);
    }
    return !stalled;
}

void Chainstate::EnforceBlock(BlockValidationState& state, const CBlockIndex *pindex)
{
    AssertLockNotHeld(m_chainstate_mutex);
    AssertLockNotHeld(::cs_main);

    LOCK2(m_chainstate_mutex, ::cs_main);

    const CBlockIndex* pindex_walk = pindex;

    while (pindex_walk && !m_chain.Contains(pindex_walk)) {
        // Mark all blocks that have the same prevBlockHash but are not equal to blockHash as conflicting
        auto itp = m_blockman.m_prev_block_index.equal_range(pindex_walk->pprev->GetBlockHash());
        for (auto jt = itp.first; jt != itp.second; ++jt) {
            if (jt->second == pindex_walk) {
                continue;
            }
            if (!MarkConflictingBlock(state, jt->second)) {
                LogPrintf("Chainstate::%s -- MarkConflictingBlock failed: %s\n", __func__, state.ToString());
                // A stall leaves the chainstate where it is; the next ChainLock
                // enforcement tries again. A node that could not read a block
                // is shutting down.
                if (IsLocalEvoStateError(state) || m_chainman.m_interrupt) return;
                // This should not have happened and we are in a state were it's not safe to continue anymore
                assert(false);
            }
            LogPrintf("Chainstate::%s -- marked block %s as conflicting\n",
                      __func__, jt->second->GetBlockHash().ToString());
        }
        pindex_walk = pindex_walk->pprev;
    }
    // In case blocks from the enforced chain are invalid at the moment, reconsider them.
    if (!pindex->IsValid()) {
        ResetBlockFailureFlags(m_blockman.LookupBlockIndex(pindex->GetBlockHash()));
    }
}

bool Chainstate::MarkConflictingBlock(BlockValidationState& state, CBlockIndex *pindex)
{
    AssertLockHeld(cs_main);

    // We first disconnect backwards and then mark the blocks as conflicting.

    bool pindex_was_in_chain = false;
    bool stalled{false};
    CBlockIndex *conflicting_walk_tip = m_chain.Tip();
    CBlockIndex* const best_header{m_chainman.m_best_header};

    if (pindex == m_chainman.m_best_header) {
        m_chainman.m_best_header = m_chainman.m_best_header->pprev;
    }

    {
    LOCK(MempoolMutex()); // Lock for as long as disconnectpool is in scope to make sure UpdateMempoolForReorg is called after DisconnectTip without unlocking in between
    DisconnectedBlockTransactions disconnectpool{MAX_DISCONNECTED_TX_POOL_BYTES};
    while (m_chain.Contains(pindex)) {
        const CBlockIndex* pindexOldTip = m_chain.Tip();
        pindex_was_in_chain = true;
        // ActivateBestChain considers blocks already in m_chain
        // unconditionally valid already, so force disconnect away from it.
        if (!DisconnectTip(state, &disconnectpool)) {
            // A stalled chainstate stays where it got to: the blocks already
            // disconnected are marked and announced below.
            if (IsLocalEvoStateError(state)) {
                if (pindexOldTip != conflicting_walk_tip) {
                    stalled = true;
                    break;
                }
                // Nothing moved: pindex is still the tip.
                m_chainman.m_best_header = best_header;
            }
            // It's probably hopeless to try to make the mempool consistent
            // here if DisconnectTip failed, but we can try.
            MaybeUpdateMempoolForReorg(disconnectpool, false);
            return false;
        }
        if (pindexOldTip == m_chainman.m_best_header) {
            m_chainman.m_best_header = m_chainman.m_best_header->pprev;
        }
    }

    // Now mark the blocks we just disconnected as descendants conflicting
    // (note this may not be all descendants).
    while (pindex_was_in_chain && conflicting_walk_tip != pindex && conflicting_walk_tip != m_chain.Tip()) {
        conflicting_walk_tip->nStatus |= BLOCK_CONFLICT_CHAINLOCK;
        setBlockIndexCandidates.erase(conflicting_walk_tip);
        conflicting_walk_tip = conflicting_walk_tip->pprev;
    }

    if (!stalled) {
        // Mark the block itself as conflicting.
        pindex->nStatus |= BLOCK_CONFLICT_CHAINLOCK;
        setBlockIndexCandidates.erase(pindex);
    }

    // DisconnectTip will add transactions to disconnectpool; try to add these
    // back to the mempool.
        MaybeUpdateMempoolForReorg(disconnectpool, true);
    } // m_mempool.cs

    // The resulting new best tip may not be in setBlockIndexCandidates anymore, so
    // add it again.
    BlockMap::iterator it = m_blockman.m_block_index.begin();
    while (it != m_blockman.m_block_index.end()) {
        if (it->second.IsValid(BLOCK_VALID_TRANSACTIONS) && !(it->second.nStatus & BLOCK_CONFLICT_CHAINLOCK) && it->second.HaveNumChainTxs() && !setBlockIndexCandidates.value_comp()(&it->second, m_chain.Tip())) {
            setBlockIndexCandidates.insert(&it->second);
        }
        it++;
    }

    if (!stalled) ConflictingChainFound(pindex);
    if (this == &m_chainman.ActiveChainstate()) {
        GetMainSignals().SynchronousUpdatedBlockTip(m_chain.Tip(), nullptr, m_chainman.IsInitialBlockDownload());
        GetMainSignals().UpdatedBlockTip(m_chain.Tip(), nullptr, m_chainman.IsInitialBlockDownload());
    }

    // Only notify about a new block tip if the active chain was modified.
    if (pindex_was_in_chain) {
        (void)m_chainman.GetNotifications().blockTip(GetSynchronizationState(m_chainman.IsInitialBlockDownload()), *m_chain.Tip());
    }
    return !stalled;
}

void Chainstate::SetBlockFailureFlags(CBlockIndex* invalid_block)
{
    AssertLockHeld(cs_main);

    for (auto& [_, block_index] : m_blockman.m_block_index) {
        if (invalid_block != &block_index && block_index.GetAncestor(invalid_block->nHeight) == invalid_block) {
            block_index.nStatus = (block_index.nStatus & ~BLOCK_FAILED_VALID) | BLOCK_FAILED_CHILD;
            m_blockman.m_dirty_blockindex.insert(&block_index);
            m_chainman.m_failed_blocks.erase(&block_index);
        }
    }
}

void Chainstate::ResetBlockFailureFlags(CBlockIndex *pindex, bool ignore_chainlocks) {
    AssertLockHeld(cs_main);

    if (!pindex) {
        if (m_chainman.m_best_invalid && m_chainman.m_best_invalid->GetAncestor(m_chain.Height()) == m_chain.Tip()) {
            LogPrintf("%s: the best known invalid block (%s) is ahead of our tip, reconsidering\n",
                    __func__, m_chainman.m_best_invalid->GetBlockHash().ToString());
            pindex = m_chainman.m_best_invalid;
        } else {
            return;
        }
    }

    int nHeight = pindex->nHeight;
    // Candidate admission is deferred to a second pass over every usable
    // chainstate (upstream reinserts inline into the invoking chainstate
    // only). The failure flags cleared below are ChainstateManager-wide, and
    // in Dash this function also runs during dual-chainstate operation via
    // ChainLock enforcement, so an inline insert would leave the other
    // chainstate -- possibly the active one -- blind to a now-valid most-work
    // block. Routing through TryAddBlockIndexCandidate also applies the
    // ChainLock-conflict and ancestor-of-base filters that the multi-chainstate
    // CheckBlockIndex invariants require.
    std::vector<CBlockIndex*> reconsidered_blocks;

    // Remove the invalidity flag from this block and all its descendants.
    for (auto& [_, block_index] : m_blockman.m_block_index) {
        if (!block_index.IsValid() && block_index.GetAncestor(nHeight) == pindex) {
            block_index.nStatus &= ~BLOCK_FAILED_MASK;
            if (ignore_chainlocks) {
                block_index.nStatus &= ~BLOCK_CONFLICT_CHAINLOCK;
            }
            m_blockman.m_dirty_blockindex.insert(&block_index);
            reconsidered_blocks.push_back(&block_index);
            if (&block_index == m_chainman.m_best_invalid) {
                // Reset invalid block marker if it was pointing to one of those.
                m_chainman.m_best_invalid = nullptr;
            }
            m_chainman.m_failed_blocks.erase(&block_index);
        }
    }

    // Remove the invalidity flag from all ancestors too.
    while (pindex != nullptr) {
        if (pindex->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) {
            pindex->nStatus &= ~BLOCK_FAILED_MASK;
            if (ignore_chainlocks) {
                pindex->nStatus &= ~BLOCK_CONFLICT_CHAINLOCK;
            }
            m_blockman.m_dirty_blockindex.insert(pindex);
            reconsidered_blocks.push_back(pindex);
            if (pindex == m_chainman.m_best_invalid) {
                // Reset invalid block marker if it was pointing to one of those.
                m_chainman.m_best_invalid = nullptr;
            }
            m_chainman.m_failed_blocks.erase(pindex);
            // Mark all nearest BLOCK_FAILED_CHILD descendants (if any) as BLOCK_FAILED_VALID
            auto itp = m_blockman.m_prev_block_index.equal_range(pindex->GetBlockHash());
            for (auto jt = itp.first; jt != itp.second; ++jt) {
                if (jt->second->nStatus & BLOCK_FAILED_CHILD) {
                    jt->second->nStatus |= BLOCK_FAILED_VALID;
                    m_chainman.m_failed_blocks.insert(jt->second);
                    m_blockman.m_dirty_blockindex.insert(jt->second);
                    setBlockIndexCandidates.erase(jt->second);
                }
            }
        }
        pindex = pindex->pprev;
    }

    // Failure flags and m_best_invalid are shared by all chainstates, so
    // candidate admission must be recomputed for all of them as well.
    const auto chainstates{m_chainman.GetAll()};
    for (CBlockIndex* reconsidered : reconsidered_blocks) {
        if (!reconsidered->IsValid(BLOCK_VALID_TRANSACTIONS) || !reconsidered->HaveNumChainTxs()) continue;
        for (Chainstate* chainstate : chainstates) {
            chainstate->TryAddBlockIndexCandidate(reconsidered);
        }
    }

    // Dash: here and not in the reconsiderblock RPC, as InstantSend and
    // ChainLock enforcement clear failure flags through this function too.
    m_chainman.RecalculateBestHeader();
}

void Chainstate::RestoreBlockIndexCandidates()
{
    AssertLockHeld(::cs_main);
    for (auto& [_, block_index] : m_blockman.m_block_index) {
        if (block_index.IsValid(BLOCK_VALID_TRANSACTIONS) && block_index.HaveNumChainTxs()) {
            TryAddBlockIndexCandidate(&block_index);
        }
    }
}

void Chainstate::TryAddBlockIndexCandidate(CBlockIndex* pindex)
{
    AssertLockHeld(cs_main);
    // ChainLock-conflicting blocks are never eligible for activation, even
    // though CBlockIndex::IsValid() only considers BLOCK_FAILED_MASK. This
    // check is Dash-only: it preserves the exclusion that the inline insert in
    // ReceivedBlockTransactions applied before upstream routed admission
    // through this helper.
    if (pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) {
        return;
    }
    // The block only is a candidate for the most-work-chain if it has the same
    // or more work than our current tip.
    if (m_chain.Tip() != nullptr && setBlockIndexCandidates.value_comp()(pindex, m_chain.Tip())) {
        return;
    }

    bool is_active_chainstate = this == &m_chainman.ActiveChainstate();
    if (is_active_chainstate) {
        // The active chainstate should always add entries that have more
        // work than the tip.
        setBlockIndexCandidates.insert(pindex);
    } else if (!m_disabled) {
        // For the background chainstate, we only consider connecting blocks
        // towards the snapshot base (which can't be nullptr or else we'll
        // never make progress).
        const CBlockIndex* snapshot_base{Assert(m_chainman.GetSnapshotBaseBlock())};
        if (snapshot_base->GetAncestor(pindex->nHeight) == pindex) {
            setBlockIndexCandidates.insert(pindex);
        }
    }
}

/** Mark a block as having its data received and checked (up to BLOCK_VALID_TRANSACTIONS). */
void ChainstateManager::ReceivedBlockTransactions(const CBlock& block, CBlockIndex* pindexNew, const FlatFilePos& pos)
{
    AssertLockHeld(cs_main);
    pindexNew->nTx = block.vtx.size();
    // Typically nChainTx will be 0 at this point, but it can be nonzero if this
    // is a pruned block which is being downloaded again, or if this is an
    // assumeutxo snapshot block which has a hardcoded nChainTx value from the
    // snapshot metadata. If the pindex is not the snapshot block and the
    // nChainTx value is not zero, assert that value is actually correct.
    auto prev_tx_sum = [](CBlockIndex& block) { return block.nTx + (block.pprev ? block.pprev->nChainTx : 0); };
    if (!Assume(pindexNew->nChainTx == 0 || pindexNew->nChainTx == prev_tx_sum(*pindexNew) ||
                pindexNew == GetSnapshotBaseBlock())) {
        LogWarning("Internal bug detected: block %d has unexpected nChainTx %i that should be %i (%s %s). Please report this issue here: %s\n",
            pindexNew->nHeight, pindexNew->nChainTx, prev_tx_sum(*pindexNew), PACKAGE_NAME, FormatFullVersion(), PACKAGE_BUGREPORT);
        pindexNew->nChainTx = 0;
    }
    pindexNew->nFile = pos.nFile;
    pindexNew->nDataPos = pos.nPos;
    pindexNew->nUndoPos = 0;
    pindexNew->nStatus |= BLOCK_HAVE_DATA;
    pindexNew->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
    m_blockman.m_dirty_blockindex.insert(pindexNew);

    if (pindexNew->pprev == nullptr || pindexNew->pprev->HaveNumChainTxs()) {
        // If pindexNew is the genesis block or all parents are BLOCK_VALID_TRANSACTIONS.
        std::deque<CBlockIndex*> queue;
        queue.push_back(pindexNew);

        // Recursively process any descendant blocks that now may be eligible to be connected.
        while (!queue.empty()) {
            CBlockIndex *pindex = queue.front();
            queue.pop_front();
            // Before setting nChainTx, assert that it is 0 or already set to
            // the correct value. This assert will fail after receiving the
            // assumeutxo snapshot block if assumeutxo snapshot metadata has an
            // incorrect hardcoded AssumeutxoData::nChainTx value.
            if (!Assume(pindex->nChainTx == 0 || pindex->nChainTx == prev_tx_sum(*pindex))) {
                LogWarning("Internal bug detected: block %d has unexpected nChainTx %i that should be %i (%s %s). Please report this issue here: %s\n",
                   pindex->nHeight, pindex->nChainTx, prev_tx_sum(*pindex), PACKAGE_NAME, FormatFullVersion(), PACKAGE_BUGREPORT);
            }
            pindex->nChainTx = prev_tx_sum(*pindex);
            pindex->nSequenceId = nBlockSequenceId++;
            for (Chainstate *c : GetAll()) {
                c->TryAddBlockIndexCandidate(pindex);
            }
            std::pair<std::multimap<CBlockIndex*, CBlockIndex*>::iterator, std::multimap<CBlockIndex*, CBlockIndex*>::iterator> range = m_blockman.m_blocks_unlinked.equal_range(pindex);
            while (range.first != range.second) {
                std::multimap<CBlockIndex*, CBlockIndex*>::iterator it = range.first;
                queue.push_back(it->second);
                range.first++;
                m_blockman.m_blocks_unlinked.erase(it);
            }
        }
    } else {
        if (pindexNew->pprev && pindexNew->pprev->IsValid(BLOCK_VALID_TREE)) {
            m_blockman.m_blocks_unlinked.insert(std::make_pair(pindexNew->pprev, pindexNew));
        }
    }
}

static bool CheckBlockHeader(const CBlockHeader& block, const uint256& hash, BlockValidationState& state, const Consensus::Params& consensusParams, bool fCheckPOW = true)
{
    // Check proof of work matches claimed amount
    if (fCheckPOW && !CheckProofOfWork(hash, block.nBits, consensusParams))
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "high-hash", "proof of work failed");

    // Check DevNet
    if (!consensusParams.hashDevnetGenesisBlock.IsNull() &&
            block.hashPrevBlock == consensusParams.hashGenesisBlock &&
            hash != consensusParams.hashDevnetGenesisBlock) {
        LogPrintf("ERROR: CheckBlockHeader(): wrong devnet genesis\n");
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "devnet-genesis");
    }

    return true;
}

static bool CheckMerkleRoot(const CBlock& block, BlockValidationState& state)
{
    if (block.m_checked_merkle_root) return true;

    bool mutated;
    uint256 merkle_root = BlockMerkleRoot(block, &mutated);
    if (block.hashMerkleRoot != merkle_root) {
        return state.Invalid(
            /*result=*/BlockValidationResult::BLOCK_MUTATED,
            /*reject_reason=*/"bad-txnmrklroot",
            /*debug_message=*/"hashMerkleRoot mismatch");
    }

    // Check for merkle tree malleability (CVE-2012-2459): repeating sequences
    // of transactions in a block without affecting the merkle root of a block,
    // while still invalidating it.
    if (mutated) {
        return state.Invalid(
            /*result=*/BlockValidationResult::BLOCK_MUTATED,
            /*reject_reason=*/"bad-txns-duplicate",
            /*debug_message=*/"duplicate transaction");
    }

    // Version 2 asset unlock txids exclude the quorum signing info, so the merkle root above does
    // not commit to it; the coinbase commits to their instance hashes instead. A mismatch is a
    // mutation, not block invalidity: a middleman can alter signing-info bytes without breaking
    // the merkle root, and treating that as invalid would let it poison an honest block's hash.
    if (!block.vtx.empty() && block.vtx[0]->nType == TRANSACTION_COINBASE) {
        if (const auto opt_cbTx = GetTxPayload<CCbTx>(*block.vtx[0], /*assert_type=*/false);
            opt_cbTx && opt_cbTx->nVersion >= CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS &&
            opt_cbTx->merkleRootAssetUnlocks != CalcCbTxMerkleRootAssetUnlocks(block)) {
            return state.Invalid(
                /*result=*/BlockValidationResult::BLOCK_MUTATED,
                /*reject_reason=*/"bad-cbtx-assetunlockmerkleroot",
                /*debug_message=*/"asset unlock instance merkle root mismatch");
        }
    }

    block.m_checked_merkle_root = true;
    return true;
}

bool CheckBlock(const CBlock& block, BlockValidationState& state, const Consensus::Params& consensusParams,
                bool fCheckPOW, bool fCheckMerkleRoot, const uint256* known_hash, bool pqmn_payload)
{
    // These are checks that are independent of context.

    auto start = Now<SteadyMicroseconds>();

    ASSERT_IF_DEBUG(!known_hash || *known_hash == block.GetHash());

    if (block.fChecked)
        return true;

    // Check that the header is valid (particularly PoW).  This is mostly
    // redundant with the call in AcceptBlockHeader.
    const uint256 hash{known_hash ? *known_hash : block.GetHash()};
    if (!CheckBlockHeader(block, hash, state, consensusParams, fCheckPOW))
        return false;

    // Check the merkle root.
    if (fCheckMerkleRoot && !CheckMerkleRoot(block, state)) {
        return false;
    }

    // All potential-corruption validation must be done before we do any
    // transaction validation, as otherwise we may mark the header as invalid
    // because we receive the wrong transactions for it.

    // Size limits (relaxed)
    const uint64_t max_block_size{consensusParams.MaxBlockSizeCeiling()};
    if (block.vtx.empty() || block.vtx.size() > max_block_size || ::GetSerializeSize(TX_NO_WITNESS(block)) > max_block_size)
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-length", "size limits failed");

    // First transaction must be coinbase, the rest must not be
    if (block.vtx.empty() || !block.vtx[0]->IsCoinBase())
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-missing", "first tx is not coinbase");
    for (unsigned int i = 1; i < block.vtx.size(); i++)
        if (block.vtx[i]->IsCoinBase())
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-multiple", "more than one coinbase");

    // Check transactions
    // Must check for duplicate inputs (see CVE-2018-17144)
    // The caller says whether DEPLOYMENT_PQAI is active for this block. Where it is not, no
    // payload is larger than it ever was, and a block that is invalid for two reasons is
    // refused for the one it always was refused for.
    for (const auto& tx : block.vtx) {
        TxValidationState tx_state;
        if (!CheckTransaction(*tx, tx_state, pqmn_payload)) {
            // CheckBlock() does context-free validation checks. The only
            // possible failures are consensus failures.
            assert(tx_state.GetResult() == TxValidationResult::TX_CONSENSUS);
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, tx_state.GetRejectReason(),
                                 strprintf("Transaction check failed (tx hash %s) %s", tx->GetHash().ToString(), tx_state.GetDebugMessage()));
        }
    }
    unsigned int nSigOps = 0;
    for (const auto& tx : block.vtx)
    {
        nSigOps += GetLegacySigOpCount(*tx);
    }
    // sigops limits (relaxed)
    if (nSigOps > Consensus::BlockSigOpsLimit(max_block_size))
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-sigops", "out-of-bounds SigOpCount");

    if (fCheckPOW && fCheckMerkleRoot)
        block.fChecked = true;

    auto finish = Now<SteadyMicroseconds>();
    auto diff = finish - start;
    ::g_stats_client->timing("CheckBlock_us", count_microseconds(diff), 1.0f);

    return true;
}

static bool IsBlockMutated(const CBlock& block, bool check_witnesses)
{
    BlockValidationState state;
    if (!CheckMerkleRoot(block, state)) {
        LogPrint(BCLog::VALIDATION, "Block mutated: %s\n", state.ToString());
        return true;
    }

    if (block.vtx.empty() || !block.vtx[0]->IsCoinBase()) {
        // Consider the block mutated if any transaction is 64 bytes in size (see 3.1
        // in "Weaknesses in Bitcoin's Merkle Root Construction":
        // https://lists.linuxfoundation.org/pipermail/bitcoin-dev/attachments/20190225/a27d8837/attachment-0001.pdf).
        //
        // Note: This is not a consensus change as this only applies to blocks that
        // don't have a coinbase transaction and would therefore already be invalid.
        return std::any_of(block.vtx.begin(), block.vtx.end(),
                           [](auto& tx) { return ::GetSerializeSize(TX_NO_WITNESS(*tx)) == 64; });
    } else {
        // Theoretically it is still possible for a block with a 64 byte
        // coinbase transaction to be mutated but we neglect that possibility
        // here as it requires at least 224 bits of work.
    }

    // The Merkle root commits to the witnesses through the inputs that have one. A block that
    // came without them, or with others, is not what the header is of. This needs no context:
    // no input of a transaction in a block has the scriptSig that says "witness" for any
    // other reason, because that scriptSig fails when it is executed.
    if (check_witnesses && IsTxWitnessKnown() && !HasAllWitnesses(block)) {
        LogPrint(BCLog::VALIDATION, "Block mutated: witnesses missing or not the block's\n");
        return true;
    }

    return false;
}

bool IsBlockMutated(const CBlock& block)
{
    return IsBlockMutated(block, /*check_witnesses=*/true);
}

bool IsBlockMutatedBesidesWitnesses(const CBlock& block)
{
    return IsBlockMutated(block, /*check_witnesses=*/false);
}

/** Context-dependent validity checks.
 *  By "context", we mean only the previous block headers, but not the UTXO
 *  set; UTXO-related validity checks are done in ConnectBlock().
 *  NOTE: This function is not currently invoked by ConnectBlock(), so we
 *  should consider upgrade issues if we change which consensus rules are
 *  enforced in this function (eg by adding a new consensus rule). See comment
 *  in ConnectBlock().
 *  Note that -reindex-chainstate skips the validation that happens here!
 */
static bool ContextualCheckBlockHeader(const CBlockHeader& block, BlockValidationState& state, BlockManager& blockman, const ChainstateManager& chainman, const CBlockIndex* pindexPrev) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);
    assert(pindexPrev != nullptr);
    const int nHeight = pindexPrev->nHeight + 1;

    // Check proof of work
    if (chainman.GetParams().GetChainType() == ChainType::MAIN && nHeight <= 68589){
        // architecture issues with DGW v1 and v2)
        unsigned int nBitsNext = GetNextWorkRequired(pindexPrev, &block, chainman.GetConsensus());
        double n1 = ConvertBitsToDouble(block.nBits);
        double n2 = ConvertBitsToDouble(nBitsNext);

        if (std::abs(n1-n2) > n1*0.5) {
            LogPrintf("ERROR: %s : incorrect proof of work (DGW pre-fork) - %f %f %f at %d\n", __func__, std::abs(n1-n2), n1, n2, nHeight);
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-diffbits");
        }
    } else {
        if (block.nBits != GetNextWorkRequired(pindexPrev, &block, chainman.GetConsensus())) {
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-diffbits", strprintf("incorrect proof of work at %d", nHeight));
        }
    }

    // Check against checkpoints
    if (chainman.m_options.checkpoints_enabled) {
        // Don't accept any forks from the main chain prior to last checkpoint.
        // GetLastCheckpoint finds the last checkpoint in MapCheckpoints that's in our
        // BlockIndex().
        const CBlockIndex* pcheckpoint = blockman.GetLastCheckpoint(chainman.GetParams().Checkpoints());
        if (pcheckpoint && nHeight < pcheckpoint->nHeight) {
            LogPrintf("ERROR: %s: forked chain older than last checkpoint (height %d)\n", __func__, nHeight);
            return state.Invalid(BlockValidationResult::BLOCK_CHECKPOINT, "bad-fork-prior-to-checkpoint");
        }
    }

    // Check timestamp against prev
    if (block.GetBlockTime() <= pindexPrev->GetMedianTimePast())
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "time-too-old", strprintf("block's timestamp is too early %d %d", block.GetBlockTime(), pindexPrev->GetMedianTimePast()));

    // Check timestamp
    if (block.Time() > NodeClock::now() + std::chrono::seconds{MAX_FUTURE_BLOCK_TIME}) {
        return state.Invalid(BlockValidationResult::BLOCK_TIME_FUTURE, "time-too-new", strprintf("block timestamp too far in the future %d %d", block.GetBlockTime(), TicksSinceEpoch<std::chrono::seconds>(NodeClock::now()) + MAX_FUTURE_BLOCK_TIME));
    }

    // Reject blocks with outdated version
    if ((block.nVersion < 2 && DeploymentActiveAfter(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_HEIGHTINCB)) ||
        (block.nVersion < 3 && DeploymentActiveAfter(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_DERSIG)) ||
        (block.nVersion < 4 && DeploymentActiveAfter(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_CLTV))) {
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, strprintf("bad-version(0x%08x)", block.nVersion),
                                 strprintf("rejected nVersion=0x%08x block", block.nVersion));
    }

    return true;
}

/**
 * The size limit a block on pindexPrev is held to before it is connected. ConnectBlock enforces the
 * block's own limit whatever this returns, so this decides only what is refused early: before it
 * is stored and before it is announced.
 *
 * - Where the adaptive rules cannot come into force, or are known not to be in force for the
 *   block, the limit of today.
 * - Where they are in force and the parent was connected or is the active tip, the block's own
 *   limit: whether they are in force and the state both follow from blocks up to the parent, which
 *   this node has then checked or, for the base of a snapshot, taken with the snapshot. A block on
 *   the active tip is the only kind announced before it is connected.
 * - Otherwise the largest limit any block can have. Which of the last two applies depends on the
 *   order in which a block and its ancestors arrived, and so does whether a block over its limit
 *   is stored; whether it is valid, and whether it is relayed, do not.
 */
static uint64_t BlockSizeLimitOnArrival(const CBlockIndex* pindexPrev, const ChainstateManager& chainman, bool dip0001_active)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);
    const Consensus::Params& consensus{chainman.GetConsensus()};
    const uint64_t limit_of_today{MaxBlockSize(dip0001_active)};
    if (!consensus.AdaptiveBlockSizeCanActivate()) return limit_of_today;

    // Neither the genesis block nor the base of a snapshot is marked as connected
    if (pindexPrev != nullptr && (pindexPrev->IsValid(BLOCK_VALID_SCRIPTS) || pindexPrev == chainman.ActiveChain().Tip())) {
        if (!AdaptiveBlockSizeInForce(pindexPrev, chainman)) return limit_of_today;
        try {
            return GetBlockSizeLimit(pindexPrev, chainman.ActiveChainstate());
        } catch (const evo::LocalStateError&) {
            // The parent's coinbase is not here to read: ConnectBlock will say so if it matters
        }
    }
    return consensus.MaxBlockSizeCeiling();
}

/** Whether pqai's rules may apply to the block after `pindexPrev`, for the checks made before the
 *  block is connected. A parent that was never connected has no signal record to tell; the
 *  block is then checked as if pqai were active, and ConnectBlock() checks the payload limits
 *  and the special transactions with the exact state. */
static bool PqmnMayBeActiveAfter(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    if (pindexPrev == nullptr) return false;
    try {
        return IsPqmnActiveAfter(pindexPrev, chainman);
    } catch (const EvoDbMissingStateError&) {
        return true;
    } catch (const BlockDataUnavailableError&) {
        return true;
    }
}

/** NOTE: This function is not currently invoked by ConnectBlock(), so we
 *  should consider upgrade issues if we change which consensus rules are
 *  enforced in this function (eg by adding a new consensus rule). See comment
 *  in ConnectBlock().
 *  Note that -reindex-chainstate skips the validation that happens here!
 */
static bool ContextualCheckBlock(const CBlock& block, BlockValidationState& state, const ChainstateManager& chainman, const CBlockIndex* pindexPrev) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    // TODO: validate - why do we need this cs_main ?
    AssertLockHeld(::cs_main);
    const int nHeight = pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1;

    // Enforce BIP113 (Median Time Past).
    bool enforce_locktime_median_time_past{false};
    if (DeploymentActiveAfter(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_CSV)) {
        assert(pindexPrev != nullptr);
        enforce_locktime_median_time_past = true;
    }

    const int64_t nLockTimeCutoff{enforce_locktime_median_time_past ?
                                      pindexPrev->GetMedianTimePast() :
                                      block.GetBlockTime()};

    bool fDIP0001Active_context = DeploymentActiveAfter(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_DIP0001);
    bool fDIP0003Active_context = DeploymentActiveAfter(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_DIP0003);

    // Where it is not known yet whether witnesses are active for the block, the block is held
    // to the rules of a block with witnesses. A block that keeps the rules without them keeps
    // these: it has no witness, and its weight is four times its size. A block that keeps only
    // these has a witness. If witnesses turn out not to be active for it, ConnectBlock turns
    // it away as these bytes are turned away here when the answer is known (no such block is
    // valid in any form: an input with a witness has a scriptSig that fails without them).
    // What fails here in that state is not held against the block: the node looks at the
    // block again when it knows.
    const WitnessRule witness_rule{GetWitnessRule(pindexPrev, chainman)};
    const bool witness_active{witness_rule != WitnessRule::INACTIVE};
    const BlockValidationResult consensus_if_known{witness_rule == WitnessRule::UNKNOWN ? BlockValidationResult::BLOCK_MUTATED : BlockValidationResult::BLOCK_CONSENSUS};
    if (witness_rule == WitnessRule::UNKNOWN) {
        LogPrint(BCLog::VALIDATION, "%s: it is not known yet whether witnesses are active for block %s at height %d: its parent is not connected\n",
                 __func__, block.GetHash().ToString(), nHeight);
    }

    // The witnesses first: whether they are the block's is a question about the bytes that
    // came, not about the block, and a block that fails here is not marked invalid.
    for (const auto& tx : block.vtx) {
        TxValidationState tx_state;
        if (!CheckTransactionWitness(*tx, tx_state, witness_active)) {
            const bool mutated{tx_state.GetResult() == TxValidationResult::TX_WITNESS_MUTATED || tx_state.GetResult() == TxValidationResult::TX_WITNESS_STRIPPED};
            return state.Invalid(mutated ? BlockValidationResult::BLOCK_MUTATED : consensus_if_known, tx_state.GetRejectReason(),
                                 strprintf("Witness check failed (tx hash %s) %s", tx->GetHash().ToString(), tx_state.GetDebugMessage()));
        }
    }

    // Size limits
    const uint64_t nMaxBlockSize{BlockSizeLimitOnArrival(pindexPrev, chainman, fDIP0001Active_context)};
    if (witness_active) {
        const BlockCostLimits limits{GetBlockCostLimits(pindexPrev, chainman)};
        if (block.vtx.empty() || block.vtx.size() > nMaxBlockSize || GetBlockWeight(block) > limits.max_weight)
            return state.Invalid(consensus_if_known, "bad-blk-weight", "weight limit failed");
        if (GetBlockWitnessSize(block) > limits.max_witness_size)
            return state.Invalid(consensus_if_known, "bad-blk-witness-length", "witness size limit failed");
    } else if (block.vtx.empty() || block.vtx.size() > nMaxBlockSize || ::GetSerializeSize(block) > nMaxBlockSize) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-length", "size limits failed");
    }

    // Check that all transactions are finalized and not over-sized
    // Also count sigops
    unsigned int nSigOps = 0;
    const bool pqmn_active{PqmnMayBeActiveAfter(pindexPrev, chainman)};
    for (const auto& tx : block.vtx) {
        if (!IsFinalTx(*tx, nHeight, nLockTimeCutoff)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-nonfinal", "non-final transaction");
        }
        TxValidationState tx_state;
        if (!ContextualCheckTransaction(*tx, tx_state, chainman.GetConsensus(), pindexPrev, pqmn_active)) {
            // ContextCheckTransaction() does validation checks than only should
            // fails as consensus failures.
            assert(tx_state.GetResult() == TxValidationResult::TX_CONSENSUS);
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, tx_state.GetRejectReason(),
                                 strprintf("Transaction check failed (tx hash %s) %s", tx->GetHash().ToString(), tx_state.GetDebugMessage()));
        }
        nSigOps += GetLegacySigOpCount(*tx);
    }

    // Check sigops
    if (nSigOps > Consensus::BlockSigOpsLimit(nMaxBlockSize))
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-sigops", "out-of-bounds SigOpCount");

    // Enforce rule that the coinbase starts with serialized block height
    // After DIP3/DIP4 activation, we don't enforce the height in the input script anymore.
    // The CbTx special transaction payload will then contain the height, which is checked in CheckCbTx
    if (DeploymentActiveAfter(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_HEIGHTINCB) && !fDIP0003Active_context)
    {
        CScript expect = CScript() << nHeight;
        if (block.vtx[0]->vin[0].scriptSig.size() < expect.size() ||
            !std::equal(expect.begin(), expect.end(), block.vtx[0]->vin[0].scriptSig.begin())) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-height", "block height mismatch in coinbase");
        }
    }

    if (fDIP0003Active_context) {
        if (block.vtx[0]->nType != TRANSACTION_COINBASE) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-type", "coinbase is not a CbTx");
        }
    }

    return true;
}

bool ChainstateManager::AcceptBlockHeader(const CBlockHeader& block, BlockValidationState& state, CBlockIndex** ppindex, const uint256& hash)
{
    AssertLockHeld(cs_main);

    ASSERT_IF_DEBUG(hash == block.GetHash());

    // TODO : ENABLE BLOCK CACHE IN SPECIFIC CASES
    BlockMap::iterator miSelf{m_blockman.m_block_index.find(hash)};
    if (hash != GetConsensus().hashGenesisBlock) {
        if (miSelf != m_blockman.m_block_index.end()) {
            // Block header is already known.
            CBlockIndex* pindex = &(miSelf->second);
            if (ppindex)
                *ppindex = pindex;
            if (pindex->nStatus & BLOCK_FAILED_MASK) {
                LogPrint(BCLog::VALIDATION, "%s: block %s is marked invalid\n", __func__, hash.ToString());
                return state.Invalid(BlockValidationResult::BLOCK_CACHED_INVALID, "duplicate");
            }
            if (pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) {
                LogPrintf("ERROR: %s: block %s is marked conflicting\n", __func__, hash.ToString());
                return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK, "duplicate");
            }
            return true;
        }

        if (!CheckBlockHeader(block, hash, state, GetConsensus())) {
            LogPrint(BCLog::VALIDATION, "%s: Consensus::CheckBlockHeader: %s, %s\n", __func__, hash.ToString(), state.ToString());
            return false;
        }

        // Get prev block index
        CBlockIndex* pindexPrev = nullptr;
        BlockMap::iterator mi{m_blockman.m_block_index.find(block.hashPrevBlock)};
        if (mi == m_blockman.m_block_index.end()) {
            LogPrint(BCLog::VALIDATION, "header %s has prev block not found: %s\n", hash.ToString(), block.hashPrevBlock.ToString());
            return state.Invalid(BlockValidationResult::BLOCK_MISSING_PREV, "prev-blk-not-found");
        }
        pindexPrev = &((*mi).second);
        assert(pindexPrev);

        if (pindexPrev->nStatus & BLOCK_FAILED_MASK) {
            LogPrint(BCLog::VALIDATION, "header %s has prev block invalid: %s\n", hash.ToString(), block.hashPrevBlock.ToString());
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_PREV, "bad-prevblk");
        }

        if (pindexPrev->nStatus & BLOCK_CONFLICT_CHAINLOCK) {
            // it's ok-ish, the other node is probably missing the latest chainlock
            LogPrint(BCLog::VALIDATION, "%s: prev block %s conflicts with chainlock\n", __func__, block.hashPrevBlock.ToString());
            return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK, "bad-prevblk-chainlock");
        }

        if (!ContextualCheckBlockHeader(block, state, m_blockman, *this, pindexPrev)) {
            LogPrint(BCLog::VALIDATION, "%s: Consensus::ContextualCheckBlockHeader: %s, %s\n", __func__, hash.ToString(), state.ToString());
            return false;
        }

        /* Determine if this block descends from any block which has been found
         * invalid (m_failed_blocks), then mark pindexPrev and any blocks between
         * them as failed. For example:
         *
         *                D3
         *              /
         *      B2 - C2
         *    /         \
         *  A             D2 - E2 - F2
         *    \
         *      B1 - C1 - D1 - E1
         *
         * In the case that we attempted to reorg from E1 to F2, only to find
         * C2 to be invalid, we would mark D2, E2, and F2 as BLOCK_FAILED_CHILD
         * but NOT D3 (it was not in any of our candidate sets at the time).
         *
         * In any case D3 will also be marked as BLOCK_FAILED_CHILD at restart
         * in LoadBlockIndex.
         */
        if (!pindexPrev->IsValid(BLOCK_VALID_SCRIPTS)) {
            // The above does not mean "invalid": it checks if the previous block
            // hasn't been validated up to BLOCK_VALID_SCRIPTS. This is a performance
            // optimization, in the common case of adding a new block to the tip,
            // we don't need to iterate over the failed blocks list.
            for (const CBlockIndex* failedit : m_failed_blocks) {
                if (pindexPrev->GetAncestor(failedit->nHeight) == failedit) {
                    assert(failedit->nStatus & BLOCK_FAILED_VALID);
                    CBlockIndex* invalid_walk = pindexPrev;
                    while (invalid_walk != failedit) {
                        invalid_walk->nStatus |= BLOCK_FAILED_CHILD;
                        m_blockman.m_dirty_blockindex.insert(invalid_walk);
                        invalid_walk = invalid_walk->pprev;
                    }
                    LogPrint(BCLog::VALIDATION, "header %s has prev block invalid: %s\n", hash.ToString(), block.hashPrevBlock.ToString());
                    return state.Invalid(BlockValidationResult::BLOCK_INVALID_PREV, "bad-prevblk");
                }
            }
        }

        if (ActiveChainstate().m_chainlocks.HasConflictingChainLock(pindexPrev->nHeight + 1, hash)) {
            if (miSelf == m_blockman.m_block_index.end()) {
                m_blockman.AddToBlockIndex(block, hash, m_best_header, BLOCK_CONFLICT_CHAINLOCK);
            }
            LogPrintf("ERROR: %s: header %s conflicts with chainlock\n", __func__, hash.ToString());
            return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK, "bad-chainlock");
        }
    }
    CBlockIndex* pindex{m_blockman.AddToBlockIndex(block, hash, m_best_header)};

    if (ppindex)
        *ppindex = pindex;

    // Since this is the earliest point at which we have determined that a
    // header is both new and valid, log here.
    //
    // These messages are valuable for detecting potential selfish mining behavior;
    // if multiple displacing headers are seen near simultaneously across many
    // nodes in the network, this might be an indication of selfish mining. Having
    // this log by default when not in IBD ensures broad availability of this data
    // in case investigation is merited.
    const auto msg = strprintf(
        "Saw new header hash=%s height=%d", hash.ToString(), pindex->nHeight);

    if (IsInitialBlockDownload()) {
        LogPrintLevel(BCLog::VALIDATION, BCLog::Level::Debug, "%s\n", msg);
    } else {
        LogPrintf("%s\n", msg);
    }

    // Notify external listeners about accepted block header
    GetMainSignals().AcceptedBlockHeader(pindex);
    return true;
}

// Exposed wrapper for AcceptBlockHeader
bool ChainstateManager::ProcessNewBlockHeaders(const std::vector<CBlockHeader>& headers, BlockValidationState& state, const CBlockIndex** ppindex)
{
    AssertLockNotHeld(cs_main);
    {
        LOCK(cs_main);
        for (const CBlockHeader& header : headers) {
            CBlockIndex *pindex = nullptr; // Use a temp pindex instead of ppindex to avoid a const_cast
            bool accepted{AcceptBlockHeader(header, state, &pindex, header.GetHash())};
            CheckBlockIndex();

            if (!accepted) {
                return false;
            }
            if (ppindex) {
                *ppindex = pindex;
            }
        }
    }
    if (NotifyHeaderTip(*this)) {
        if (IsInitialBlockDownload() && ppindex && *ppindex) {
            const CBlockIndex& last_accepted{**ppindex};
            int64_t blocks_left{(NodeClock::now() - last_accepted.Time()) / GetConsensus().PowTargetSpacing()};
            blocks_left = std::max<int64_t>(0, blocks_left);
            const double progress{100.0 * last_accepted.nHeight / (last_accepted.nHeight + blocks_left)};
            LogInfo("Synchronizing blockheaders, height: %d (~%.2f%%)\n", last_accepted.nHeight, progress);
        }
    }
    return true;
}

/** Store block on disk. If dbp is non-nullptr, the file is known to already reside on disk */
bool ChainstateManager::AcceptBlock(const std::shared_ptr<const CBlock>& pblock, BlockValidationState& state, CBlockIndex** ppindex, bool fRequested, const FlatFilePos* dbp, bool* fNewBlock, const uint256* known_hash)
{
    auto start = Now<SteadyMicroseconds>();

    const CBlock& block = *pblock;

    if (fNewBlock) *fNewBlock = false;
    AssertLockHeld(cs_main);

    CBlockIndex *pindexDummy = nullptr;
    CBlockIndex *&pindex = ppindex ? *ppindex : pindexDummy;

    // If the caller supplies a pre-computed hash, verify it in debug builds.
    // In release builds a wrong hash is still caught: AcceptBlockHeader calls
    // CheckBlockHeader which runs CheckProofOfWork against the header's nBits.
    ASSERT_IF_DEBUG(!known_hash || *known_hash == block.GetHash());

    const uint256 hash{known_hash ? *known_hash : block.GetHash()};
    bool accepted_header{AcceptBlockHeader(block, state, &pindex, hash)};
    CheckBlockIndex();

    if (!accepted_header)
        return false;

    // Check all requested blocks that we do not already have for validity and
    // save them to disk. Skip processing of unrequested blocks as an anti-DoS
    // measure, unless the blocks have more work than the active chain tip, and
    // aren't too far ahead of it, so are likely to be attached soon.
    bool fAlreadyHave = pindex->nStatus & BLOCK_HAVE_DATA;
    bool fHasMoreOrSameWork = (ActiveTip() ? pindex->nChainWork >= ActiveTip()->nChainWork : true);
    // Blocks that are too out-of-order needlessly limit the effectiveness of
    // pruning, because pruning will not delete block files that contain any
    // blocks which are too close in height to the tip.  Apply this test
    // regardless of whether pruning is enabled; it should generally be safe to
    // not process unrequested blocks.
    bool fTooFarAhead{pindex->nHeight > ActiveHeight() + int(BLOCKS_NEAR_TIP)};

    // TODO: Decouple this function from the block download logic by removing fRequested
    // This requires some new chain data structure to efficiently look up if a
    // block is in a chain leading to a candidate for best tip, despite not
    // being such a candidate itself.
    // Note that this would break the getblockfrompeer RPC

    // TODO: deal better with return value and error conditions for duplicate
    // and unrequested blocks.
    if (fAlreadyHave) return true;
    if (!fRequested) {  // If we didn't ask for it:
        if (pindex->nTx != 0) return true;    // This is a previously-processed block that was pruned
        if (!fHasMoreOrSameWork) return true; // Don't process less-work chains
        if (fTooFarAhead) return true;        // Block height is too high

        // Protect against DoS attacks from low-work chains.
        // If our tip is behind, a peer could try to send us
        // low-work blocks on a fake chain that we would never
        // request; don't process these.
        if (pindex->nChainWork < MinimumChainWork()) return true;
    }

    const CChainParams& params{GetParams()};

    if (!CheckBlock(block, state, params.GetConsensus(), true, true, &hash, PqmnMayBeActiveAfter(pindex->pprev, *this)) ||
        !ContextualCheckBlock(block, state, *this, pindex->pprev)) {
        if (state.IsInvalid() && state.GetResult() != BlockValidationResult::BLOCK_MUTATED) {
            pindex->nStatus |= BLOCK_FAILED_VALID;
            m_blockman.m_dirty_blockindex.insert(pindex);
        }
        LogError("%s: %s\n", __func__, state.ToString());
        return false;
    }

    // Header is valid/has work, merkle tree is good...RELAY NOW
    // (but if it does not build on our best tip, let the SendMessages loop relay it)
    if (!IsInitialBlockDownload() && ActiveTip() == pindex->pprev)
        GetMainSignals().NewPoWValidBlock(pindex, pblock);

    // Write block to history file
    if (fNewBlock) *fNewBlock = true;
    try {
        FlatFilePos blockPos{};
        if (dbp) {
            blockPos = *dbp;
            m_blockman.UpdateBlockInfo(block, pindex->nHeight, blockPos);
        } else {
            blockPos = m_blockman.SaveBlockToDisk(block, pindex->nHeight);
            if (blockPos.IsNull()) {
                state.Error(strprintf("%s: Failed to find position to write new block to disk", __func__));
                return false;
            }
        }
        ReceivedBlockTransactions(block, pindex, blockPos);
    } catch (const std::runtime_error& e) {
        return FatalError(GetNotifications(), state, std::string("System error: ") + e.what());
    }

    // TODO: FlushStateToDisk() handles flushing of both block and chainstate
    // data, so we should move this to ChainstateManager so that we can be more
    // intelligent about how we flush.
    // For now, since FlushStateMode::NONE is used, all that can happen is that
    // the block files may be pruned, so we can just call this on one
    // chainstate (particularly if we haven't implemented pruning with
    // background validation yet).
    if (ActiveChainstate().CanFlushToDisk()) {
        ActiveChainstate().FlushStateToDisk(state, FlushStateMode::NONE);
    }

    CheckBlockIndex();

    auto finish = Now<SteadyMicroseconds>();
    auto diff = finish - start;
    ::g_stats_client->timing("AcceptBlock_us", count_microseconds(diff), 1.0f);

    return true;
}

bool ChainstateManager::ProcessNewBlock(const std::shared_ptr<const CBlock>& block, bool force_processing, bool* new_block)
{
    AssertLockNotHeld(cs_main);

    {
        CBlockIndex *pindex = nullptr;
        if (new_block) *new_block = false;
        BlockValidationState state;

        // CheckBlock() does not support multi-threaded block validation because CBlock::fChecked can cause data race.
        // Therefore, the following critical section must include the CheckBlock() call as well.
        LOCK(cs_main);

        // Skipping AcceptBlock() for CheckBlock() failures means that we will never mark a block as invalid if
        // CheckBlock() fails.  This is protective against consensus failure if there are any unknown forms of block
        // malleability that cause CheckBlock() to fail; see e.g. CVE-2012-2459 and
        // https://lists.linuxfoundation.org/pipermail/bitcoin-dev/2019-February/016697.html.  Because CheckBlock() is
        // not very expensive, the anti-DoS benefits of caching failure (of a definitely-invalid block) are not substantial.
        const CBlockIndex* prev_index{m_blockman.LookupBlockIndex(block->hashPrevBlock)};
        // A block whose parent is not known is refused for that further on, without a score
        bool ret = CheckBlock(*block, state, GetConsensus(), true, true, nullptr,
                              prev_index != nullptr ? PqmnMayBeActiveAfter(prev_index, *this)
                                                    : !block->hashPrevBlock.IsNull() && GetConsensus().PqmnCanActivate());
        if (ret) {
            // Store to disk
            ret = AcceptBlock(block, state, &pindex, force_processing, nullptr, new_block);
        }
        if (!ret) {
            GetMainSignals().BlockChecked(*block, state);
            LogError("%s: AcceptBlock FAILED (%s)\n", __func__, state.ToString());
            return false;
        }
    }

    NotifyHeaderTip(*this);

    BlockValidationState state; // Only used to report errors, not invalidity - ignore it
    bool activation_failure{false};
    if (!ActiveChainstate().ActivateBestChain(state, block)) {
        LogError("%s: ActivateBestChain failed (%s)\n", __func__, state.ToString());
        // A stalled active chainstate must not stop the background chainstate.
        if (!IsLocalEvoStateError(state)) return false;
        activation_failure = true;
    }

    Chainstate* bg_chain{WITH_LOCK(cs_main, return BackgroundSyncInProgress() ? m_ibd_chainstate.get() : nullptr)};
    BlockValidationState bg_state;
    if (bg_chain && !bg_chain->ActivateBestChain(bg_state, block)) {
        LogError("%s: [background] ActivateBestChain failed (%s)\n", __func__, bg_state.ToString());
        return false;
    }
    if (activation_failure) return false;

    LogPrintf("%s : ACCEPTED\n", __func__);
    return true;
}

MempoolAcceptResult ChainstateManager::ProcessTransaction(const CTransactionRef& tx, bool test_accept, bool bypass_limits)
{
    AssertLockHeld(cs_main);
    Chainstate& active_chainstate = ActiveChainstate();
    if (!active_chainstate.GetMempool()) {
        TxValidationState state;
        state.Invalid(TxValidationResult::TX_NO_MEMPOOL, "no-mempool");
        return MempoolAcceptResult::Failure(state);
    }
    auto result = AcceptToMemoryPool(active_chainstate, tx, GetTime(), bypass_limits, test_accept);
    active_chainstate.GetMempool()->check(active_chainstate.CoinsTip(), active_chainstate.m_chain.Height() + 1);
    return result;
}

bool TestBlockValidity(BlockValidationState& state,
                       const chainlock::Chainlocks& chainlocks,
                       CEvoDB& evoDb,
                       const CChainParams& chainparams,
                       Chainstate& chainstate,
                       const CBlock& block,
                       CBlockIndex* pindexPrev,
                       bool fCheckPOW,
                       bool fCheckMerkleRoot)
try {
    AssertLockHeld(cs_main);
    assert(pindexPrev && pindexPrev == chainstate.m_chain.Tip());

    uint256 hash = block.GetHash();
    if (chainlocks.HasConflictingChainLock(pindexPrev->nHeight + 1, hash)) {
        LogPrintf("ERROR: %s: conflicting with chainlock\n", __func__);
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_PREV, "bad-chainlock");
    }

    CCoinsViewCache viewNew(&chainstate.CoinsTip());
    uint256 block_hash(block.GetHash());
    CBlockIndex indexDummy(block);
    indexDummy.pprev = pindexPrev;
    indexDummy.nHeight = pindexPrev->nHeight + 1;
    indexDummy.phashBlock = &block_hash;

    // begin tx and let it rollback
    auto dbTx = evoDb.BeginTransaction();

    // NOTE: CheckBlockHeader is called by CheckBlock
    if (!ContextualCheckBlockHeader(block, state, chainstate.m_blockman, chainstate.m_chainman, pindexPrev))
    {
        LogError("%s: Consensus::ContextualCheckBlockHeader: %s\n", __func__, state.ToString());
        return false;
    }
    if (!CheckBlock(block, state, chainparams.GetConsensus(), fCheckPOW, fCheckMerkleRoot, nullptr,
                    IsPqmnActiveAfter(pindexPrev, chainstate.m_chainman))) {
        LogError("%s: Consensus::CheckBlock: %s\n", __func__, state.ToString());
        return false;
    }
    if (!ContextualCheckBlock(block, state, chainstate.m_chainman, pindexPrev))
    {
        LogError("%s: Consensus::ContextualCheckBlock: %s\n", __func__, state.ToString());
        return false;
    }
    if (!chainstate.ConnectBlock(block, state, &indexDummy, viewNew, true))
        return false;

    assert(state.IsValid());

    return true;
} catch (const evo::LocalStateError& e) {
    return LocalEvoStateError(chainstate.m_chainman, e, state);
}

/* This function is called from the RPC code for pruneblockchain */
void PruneBlockFilesManual(Chainstate& active_chainstate, int nManualPruneHeight)
{
    BlockValidationState state;
    if (!active_chainstate.FlushStateToDisk(state, FlushStateMode::NONE, nManualPruneHeight)) {
        LogPrintf("%s: failed to flush state (%s)\n", __func__, state.ToString());
    }
}

bool Chainstate::LoadChainTip()
{
    AssertLockHeld(cs_main);
    const CCoinsViewCache& coins_cache = CoinsTip();
    assert(!coins_cache.GetBestBlock().IsNull()); // Never called when the coins view is empty
    const CBlockIndex* tip = m_chain.Tip();

    if (tip && tip->GetBlockHash() == coins_cache.GetBestBlock()) {
        return true;
    }

    // Load pointer to end of best chain
    CBlockIndex* pindex = m_blockman.LookupBlockIndex(coins_cache.GetBestBlock());
    if (!pindex) {
        return false;
    }
    m_chain.SetTip(*pindex);
    m_last_flushed_block = pindex;
    PruneBlockIndexCandidates();

    tip = m_chain.Tip();
    if (this == &m_chainman.ActiveChainstate()) pqmn::SetShowsLatticePayloads(IsPqmnActiveAfter(tip, m_chainman));
    LogPrintf("Loaded best chain: hashBestChain=%s height=%d date=%s progress=%f\n",
              tip->GetBlockHash().ToString(),
              m_chain.Height(),
              FormatISO8601DateTime(tip->GetBlockTime()),
              GuessVerificationProgress(m_chainman.GetParams().TxData(), tip));
    return true;
}

CVerifyDB::CVerifyDB(Notifications& notifications)
    : m_notifications{notifications}
{
    m_notifications.progress(_("Verifying blocks…"), 0, false);
}

CVerifyDB::~CVerifyDB()
{
    m_notifications.progress(bilingual_str{}, 100, false);
}

VerifyDBResult CVerifyDB::VerifyDB(
    Chainstate& chainstate,
    const Consensus::Params& consensus_params,
    CCoinsView& coinsview,
    CEvoDB& evoDb,
    int nCheckLevel, int nCheckDepth)
{
    AssertLockHeld(cs_main);

    if (chainstate.m_chain.Tip() == nullptr || chainstate.m_chain.Tip()->pprev == nullptr) {
        return VerifyDBResult::SUCCESS;
    }

    // begin tx and let it rollback
    auto dbTx = evoDb.BeginTransaction();

    // Verify blocks in the best chain
    if (nCheckDepth <= 0 || nCheckDepth > chainstate.m_chain.Height()) {
        nCheckDepth = chainstate.m_chain.Height();
    }
    nCheckLevel = std::max(0, std::min(4, nCheckLevel));
    LogPrintf("Verifying last %i blocks at level %i\n", nCheckDepth, nCheckLevel);
    CCoinsViewCache coins(&coinsview);
    CBlockIndex* pindex;
    CBlockIndex* pindexFailure = nullptr;
    int nGoodTransactions = 0;
    BlockValidationState state;
    int reportDone = 0;
    bool skipped_no_block_data{false};
    bool skipped_l3_checks{false};
    LogPrintf("Verification progress: 0%%\n");

    const bool is_snapshot_cs{chainstate.m_from_snapshot_blockhash};

    for (pindex = chainstate.m_chain.Tip(); pindex && pindex->pprev; pindex = pindex->pprev) {
        const int percentageDone = std::max(1, std::min(99, (int)(((double)(chainstate.m_chain.Height() - pindex->nHeight)) / (double)nCheckDepth * (nCheckLevel >= 4 ? 50 : 100))));
        if (reportDone < percentageDone / 10) {
            // report every 10% step
            LogPrintf("Verification progress: %d%%\n", percentageDone);
            reportDone = percentageDone / 10;
        }
        m_notifications.progress(_("Verifying blocks…"), percentageDone, false);
        if (pindex->nHeight <= chainstate.m_chain.Height() - nCheckDepth) {
            break;
        }
        if ((chainstate.m_blockman.IsPruneMode() || is_snapshot_cs) && !(pindex->nStatus & BLOCK_HAVE_DATA)) {
            // If pruning or running under an assumeutxo snapshot, only go
            // back as far as we have data.
            LogPrintf("VerifyDB(): block verification stopping at height %d (no data). This could be due to pruning or use of an assumeutxo snapshot.\n", pindex->nHeight);
            skipped_no_block_data = true;
            break;
        }
        CBlock block;
        // check level 0: read from disk
        if (!chainstate.m_blockman.ReadBlockFromDisk(block, *pindex)) {
            LogError("Verification error: ReadBlockFromDisk failed at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
            return VerifyDBResult::CORRUPTED_BLOCK_DB;
        }
        // check level 1: verify block validity
        if (nCheckLevel >= 1 && !CheckBlock(block, state, consensus_params, true, true, nullptr,
                                            PqmnMayBeActiveAfter(pindex->pprev, chainstate.m_chainman))) {
            LogError("Verification error: found bad block at %d, hash=%s (%s)\n",
                      pindex->nHeight, pindex->GetBlockHash().ToString(), state.ToString());
            return VerifyDBResult::CORRUPTED_BLOCK_DB;
        }
        // check level 2: verify undo validity
        if (nCheckLevel >= 2 && pindex) {
            CBlockUndo undo;
            if (!pindex->GetUndoPos().IsNull()) {
                if (!chainstate.m_blockman.UndoReadFromDisk(undo, *pindex)) {
                    LogError("Verification error: found bad undo data at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
                    return VerifyDBResult::CORRUPTED_BLOCK_DB;
                }
            }
        }
        // check level 3: check for inconsistencies during memory-only disconnect of tip blocks
        size_t curr_coins_usage = coins.DynamicMemoryUsage() + chainstate.CoinsTip().DynamicMemoryUsage();

        if (nCheckLevel >= 3) {
            if (curr_coins_usage <= chainstate.m_coinstip_cache_size_bytes) {
                assert(coins.GetBestBlock() == pindex->GetBlockHash());
                DisconnectResult res = chainstate.DisconnectBlock(block, pindex, coins);
                if (res == DISCONNECT_FAILED) {
                    LogError("Verification error: irrecoverable inconsistency in block data at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
                    return VerifyDBResult::CORRUPTED_BLOCK_DB;
                }
                if (res == DISCONNECT_UNCLEAN) {
                    nGoodTransactions = 0;
                    pindexFailure = pindex;
                } else {
                    nGoodTransactions += block.vtx.size();
                }
            } else {
                skipped_l3_checks = true;
            }
        }
        if (chainstate.m_chainman.m_interrupt) return VerifyDBResult::INTERRUPTED;
    }
    if (pindexFailure) {
        LogError("Verification error: coin database inconsistencies found (last %i blocks, %i good transactions before that)\n", chainstate.m_chain.Height() - pindexFailure->nHeight + 1, nGoodTransactions);
        return VerifyDBResult::CORRUPTED_BLOCK_DB;
    }
    if (skipped_l3_checks) {
        LogPrintf("Skipped verification of level >=3 (insufficient database cache size). Consider increasing -dbcache.\n");
    }

    // store block count as we move pindex at check level >= 4
    int block_count = chainstate.m_chain.Height() - pindex->nHeight;

    // check level 4: try reconnecting blocks
    if (nCheckLevel >= 4 && !skipped_l3_checks) {
        while (pindex != chainstate.m_chain.Tip()) {
            const int percentageDone = std::max(1, std::min(99, 100 - (int)(((double)(chainstate.m_chain.Height() - pindex->nHeight)) / (double)nCheckDepth * 50)));
            if (reportDone < percentageDone / 10) {
                // report every 10% step
                LogPrintf("Verification progress: %d%%\n", percentageDone);
                reportDone = percentageDone / 10;
            }
            m_notifications.progress(_("Verifying blocks…"), percentageDone, false);
            pindex = chainstate.m_chain.Next(pindex);
            CBlock block;
            if (!chainstate.m_blockman.ReadBlockFromDisk(block, *pindex)) {
                LogError("Verification error: ReadBlockFromDisk failed at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
                return VerifyDBResult::CORRUPTED_BLOCK_DB;
            }
            if (!chainstate.ConnectBlock(block, state, pindex, coins)) {
                LogError("Verification error: found unconnectable block at %d, hash=%s (%s)\n", pindex->nHeight, pindex->GetBlockHash().ToString(), state.ToString());
                return VerifyDBResult::CORRUPTED_BLOCK_DB;
            }
            if (chainstate.m_chainman.m_interrupt) return VerifyDBResult::INTERRUPTED;
        }
    }

    LogPrintf("Verification: No coin database inconsistencies in last %i blocks (%i transactions)\n", block_count, nGoodTransactions);

    if (skipped_l3_checks) {
        return VerifyDBResult::SKIPPED_L3_CHECKS;
    }
    if (skipped_no_block_data) {
        return VerifyDBResult::SKIPPED_MISSING_BLOCKS;
    }
    return VerifyDBResult::SUCCESS;
}

/** Apply the effects of a block on the utxo cache, ignoring that it may already have been applied. */
bool Chainstate::RollforwardBlock(const CBlockIndex* pindex, CCoinsViewCache& inputs)
{
    AssertLockHeld(cs_main);

    // TODO: merge with ConnectBlock
    CBlock block;
    if (!m_blockman.ReadBlockFromDisk(block, *pindex)) {
        LogError("RollforwardBlock(): ReadBlockFromDisk failed at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
        return false;
    }

    // MUST process special txes before updating UTXO to ensure consistency between mempool and block processing
    BlockValidationState state;
    const CAmount blockSubsidy = GetBlockSubsidy(pindex, m_chainman.GetConsensus());
    MNListUpdates mnlist_updates;
    if (!m_special_tx.ProcessSpecialTxsInBlock(*this, m_chain, block, pindex,
                                                              GetSpecialTxRules(pindex->pprev, m_chainman), inputs,
                                                              blockSubsidy, /*fJustCheck=*/false,
                                                              /*fCheckCbTxMerkleRoots=*/false, state, mnlist_updates)) {
        LogError("RollforwardBlock(DASH): ProcessSpecialTxsInBlock for block %s failed with %s\n",
            pindex->GetBlockHash().ToString(), state.ToString());
        return false;
    }
    m_special_tx.RemoveMineableCommitmentsForBlock(block, pindex);

    for (size_t i = 0; i < block.vtx.size(); i++) {
        const CTransactionRef& tx = block.vtx[i];

        if (!tx->IsCoinBase()) {
            for (const CTxIn &txin : tx->vin) {
                inputs.SpendCoin(txin.prevout);
            }
        }
        // Pass check = true as every addition may be an overwrite.
        AddCoins(inputs, *tx, pindex->nHeight, true);
    }

    return true;
}

bool Chainstate::ReplayBlocks()
{
    LOCK(cs_main);

    CCoinsView& db = this->CoinsDB();
    CCoinsViewCache cache(&db);

    std::vector<uint256> hashHeads = db.GetHeadBlocks();
    if (hashHeads.empty()) return true; // We're already in a consistent state.
    if (hashHeads.size() != 2) {
        LogError("ReplayBlocks(): unknown inconsistent state\n");
        return false;
    }

    m_chainman.GetNotifications().progress(_("Replaying blocks…"), 0, false);
    LogPrintf("Replaying blocks\n");

    const CBlockIndex* pindexOld = nullptr;  // Old tip during the interrupted flush.
    const CBlockIndex* pindexNew;            // New tip during the interrupted flush.
    const CBlockIndex* pindexFork = nullptr; // Latest block common to both the old and the new tip.

    if (m_blockman.m_block_index.count(hashHeads[0]) == 0) {
        LogError("ReplayBlocks(): reorganization to unknown block requested\n");
        return false;
    }
    pindexNew = &(m_blockman.m_block_index[hashHeads[0]]);

    if (!hashHeads[1].IsNull()) { // The old tip is allowed to be 0, indicating it's the first flush.
        if (m_blockman.m_block_index.count(hashHeads[1]) == 0) {
            LogError("ReplayBlocks(): reorganization from unknown block requested\n");
            return false;
        }
        pindexOld = &(m_blockman.m_block_index[hashHeads[1]]);
        pindexFork = LastCommonAncestor(pindexOld, pindexNew);
        assert(pindexFork != nullptr);
        const bool fDIP0003Active = DeploymentActiveAt(*pindexOld, m_chainman.GetConsensus(), Consensus::DEPLOYMENT_DIP0003);
        if (fDIP0003Active && !m_evoDb.VerifyBestBlock(pindexOld->GetBlockHash())) {
            LogError("ReplayBlocks(DASH): %s\n", EvoDbInconsistencyMessage());
            return false;
        }
    }

    auto dbTx = m_evoDb.BeginTransaction();

    if (pindexOld) {
        // A datadir last run before v22 has no current-format MNHF signal state yet, and
        // ForceSignalDBUpdate() only migrates it once the replay is done.
        m_special_tx.RebuildMNHFSignals(pindexOld);
    }

    // Rollback along the old branch.
    while (pindexOld != pindexFork) {
        if (pindexOld->nHeight > 0) { // Never disconnect the genesis block.
            CBlock block;
            if (!m_blockman.ReadBlockFromDisk(block, *pindexOld)) {
                LogError("ReplayBlocks(): ReadBlockFromDisk() failed at %d, hash=%s\n", pindexOld->nHeight, pindexOld->GetBlockHash().ToString());
                return false;
            }
            LogPrintf("Rolling back %s (%i)\n", pindexOld->GetBlockHash().ToString(), pindexOld->nHeight);
            DisconnectResult res = DisconnectBlock(block, pindexOld, cache);
            if (res == DISCONNECT_FAILED) {
                LogError("ReplayBlocks(): DisconnectBlock failed at %d, hash=%s\n", pindexOld->nHeight, pindexOld->GetBlockHash().ToString());
                return false;
            }
            // If DISCONNECT_UNCLEAN is returned, it means a non-existing UTXO was deleted, or an existing UTXO was
            // overwritten. It corresponds to cases where the block-to-be-disconnect never had all its operations
            // applied to the UTXO set. However, as both writing a UTXO and deleting a UTXO are idempotent operations,
            // the result is still a version of the UTXO set with the effects of that block undone.
        }
        pindexOld = pindexOld->pprev;
    }

    // Roll forward from the forking point to the new tip.
    int nForkHeight = pindexFork ? pindexFork->nHeight : 0;
    for (int nHeight = nForkHeight + 1; nHeight <= pindexNew->nHeight; ++nHeight) {
        const CBlockIndex& pindex{*Assert(pindexNew->GetAncestor(nHeight))};

        LogPrintf("Rolling forward %s (%i)\n", pindex.GetBlockHash().ToString(), nHeight);
        m_chainman.GetNotifications().progress(_("Replaying blocks…"), (int)((nHeight - nForkHeight) * 100.0 / (pindexNew->nHeight - nForkHeight)), false);
        // Special transaction and quorum commitment checks read the chain, which
        // LoadChainTip() has not set yet; give them the view ConnectBlock had.
        // Stopping at the parent also keeps LoadChainTip() from skipping its
        // candidate pruning.
        m_chain.SetTip(*Assert(pindex.pprev));
        if (!RollforwardBlock(&pindex, cache)) return false;
    }

    cache.SetBestBlock(pindexNew->GetBlockHash());
    m_evoDb.WriteBestBlock(pindexNew->GetBlockHash());
    bool flushed = cache.Flush();
    assert(flushed);
    dbTx->Commit();
    m_chainman.GetNotifications().progress(bilingual_str{}, 100, false);
    return true;
}

void Chainstate::ClearBlockIndexCandidates()
{
    AssertLockHeld(::cs_main);
    setBlockIndexCandidates.clear();
}

bool ChainstateManager::LoadBlockIndex()
{
    AssertLockHeld(cs_main);
    // Load block index from databases
    bool needs_init = fReindex;
    if (!fReindex) {
        bool ret{m_blockman.LoadBlockIndexDB(SnapshotBlockhash())};
        if (!ret) return false;

        m_blockman.ScanAndUnlinkAlreadyPrunedFiles();
        if (!LoadBls24Decisions()) return false;

        // Candidate admission below Asserts the snapshot base for the
        // background chainstate, so a base missing from the on-disk block
        // index must be reported here, as a recoverable startup error, before
        // any admission runs. -reindex discards the snapshot chainstate and
        // its Evo state, so the standard rebuild advice recovers.
        if (const auto base_hash{SnapshotBlockhash()}) {
            if (!m_blockman.LookupBlockIndex(*base_hash)) {
                LogError("[snapshot] base block %s of the active snapshot chainstate is missing from the block index\n",
                         base_hash->ToString());
                return false;
            }
            // Resolves the base of the snapshot chainstate's Evo state.
            Assert(m_snapshot_chainstate)->SnapshotBase();
            RouteEHFSignals(m_ibd_chainstate.get(), m_snapshot_chainstate.get());
        }

        std::vector<CBlockIndex*> vSortedByHeight{m_blockman.GetAllBlockIndices()};
        std::sort(vSortedByHeight.begin(), vSortedByHeight.end(),
                  CBlockIndexHeightOnlyComparator());

        for (CBlockIndex* pindex : vSortedByHeight) {
            if (m_interrupt) return false;
            // If we have an assumeutxo-based chainstate, then the snapshot
            // block will be a candidate for the tip, but it may not be
            // VALID_TRANSACTIONS (eg if we haven't yet downloaded the block),
            // so we special-case the snapshot block as a potential candidate
            // here.
            if (pindex == GetSnapshotBaseBlock() ||
                    (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) &&
                     (pindex->HaveNumChainTxs() || pindex->pprev == nullptr))) {

                for (Chainstate* chainstate : GetAll()) {
                    chainstate->TryAddBlockIndexCandidate(pindex);
                }
            }
            if (pindex->nStatus & BLOCK_FAILED_MASK && (!m_best_invalid || pindex->nChainWork > m_best_invalid->nChainWork)) {
                m_best_invalid = pindex;
            }
            if (pindex->IsValid(BLOCK_VALID_TREE) && (m_best_header == nullptr || CBlockIndexWorkComparator()(m_best_header, pindex)))
                m_best_header = pindex;
        }

        needs_init = m_blockman.m_block_index.empty();
    }

    if (needs_init) {
        // Everything here is for *new* reindex/DBs. Thus, though
        // LoadBlockIndexDB may have set fReindex if we shut down
        // mid-reindex previously, we don't check fReindex and
        // instead only check it prior to LoadBlockIndexDB to set
        // needs_init.

        LogPrintf("Initializing databases...\n");
    }
    return true;
}

bool Chainstate::AddGenesisBlock(const CBlock& block, BlockValidationState& state)
{
    FlatFilePos blockPos{m_blockman.SaveBlockToDisk(block, 0)};
    if (blockPos.IsNull()) {
        LogError("AddGenesisBlock: writing genesis block to disk failed (%s)\n", state.ToString());
        return false;
    }
    CBlockIndex* pindex = m_blockman.AddToBlockIndex(block, block.GetHash(), m_chainman.m_best_header);
    m_chainman.ReceivedBlockTransactions(block, pindex, blockPos);
    return true;
}

bool Chainstate::LoadGenesisBlock()
{
    LOCK(cs_main);

    const CChainParams& params{m_chainman.GetParams()};

    // Check whether we're already initialized by checking for genesis in
    // m_blockman.m_block_index. Note that we can't use m_chain here, since it is
    // set based on the coins db, not the block index db, which is the only
    // thing loaded at this point.
    if (m_blockman.m_block_index.count(params.GenesisBlock().GetHash()))
        return true;

    try {
        BlockValidationState state;

        if (!AddGenesisBlock(params.GenesisBlock(), state))
            return false;

        if (params.GetChainType() == ChainType::DEVNET) {
            // We can't continue if devnet genesis block is invalid
            std::shared_ptr<const CBlock> shared_pblock = std::make_shared<const CBlock>(
                    params.DevNetGenesisBlock());
            bool fCheckBlock = CheckBlock(*shared_pblock, state, params.GetConsensus());
            assert(fCheckBlock);
            if (!m_chainman.AcceptBlock(shared_pblock, state, nullptr, true, nullptr, nullptr))
                return false;
        }
    } catch (const std::runtime_error &e) {
        LogError("%s: failed to initialize block database: %s\n", __func__, e.what());
        return false;
    }

    return true;
}

void ChainstateManager::LoadExternalBlockFile(
    AutoFile& file_in,
    FlatFilePos* dbp,
    std::multimap<uint256, FlatFilePos>* blocks_with_unknown_parent)
{
    // Either both should be specified (-reindex), or neither (-loadblock).
    assert(!dbp == !blocks_with_unknown_parent);

    const auto start{SteadyClock::now()};
    const CChainParams& params{GetParams()};

    int nLoaded = 0;
    int skipped_compressed{0};
    try {
        const unsigned int nMaxBlockSize = node::MaxBlockRecordSize(params.GetConsensus().MaxBlockSizeCeiling());
        BufferedFile blkdat{file_in, 2 * nMaxBlockSize, nMaxBlockSize + 8};
        // nRewind indicates where to resume scanning in case something goes wrong,
        // such as a block fails to deserialize.
        uint64_t nRewind = blkdat.GetPos();
        while (!blkdat.eof()) {
            if (m_interrupt) return;

            blkdat.SetPos(nRewind);
            nRewind++; // start one byte further next time, in case of failure
            blkdat.SetLimit(); // remove former limit
            unsigned int nSize = 0;
            bool compressed{false};
            try {
                // locate a header
                MessageStartChars buf;
                blkdat.FindByte(std::byte(params.MessageStart()[0]));
                nRewind = blkdat.GetPos() + 1;
                blkdat >> buf;
                if (buf != params.MessageStart()) {
                    continue;
                }
                // read size
                uint32_t size_field{0};
                blkdat >> size_field;
                compressed = (size_field & BLOCK_RECORD_COMPRESSED) != 0;
                nSize = size_field & BLOCK_RECORD_SIZE_MASK;
                if ((!compressed && nSize < 80) || nSize > nMaxBlockSize)
                    continue;
            } catch (const std::exception&) {
                // no valid block header found; don't complain
                // (this happens at the end of every blk.dat file)
                break;
            }
            try {
                // read block record
                const uint64_t nBlockPos{blkdat.GetPos()};
                if (dbp)
                    dbp->nPos = nBlockPos;
                blkdat.SetLimit(nBlockPos + nSize);
                std::vector<std::byte> block_data(nSize);
                blkdat.read(block_data);
                // Position to the marker before the next block, but it's still possible to rewind to the start of the
                // current block (without a disk read).
                nRewind = nBlockPos + nSize;
                if (compressed) {
                    auto decompressed{util::ZstdDecompress(block_data, nMaxBlockSize)};
                    if (!decompressed) {
                        if (util::ZstdAvailable()) {
                            LogPrint(BCLog::REINDEX, "%s: Could not decompress block at file offset 0x%x\n", __func__, nBlockPos);
                        } else {
                            LogPrint(BCLog::REINDEX, "%s: Skipping zstd-compressed block at file offset 0x%x, this build has no zstd support\n", __func__, nBlockPos);
                            ++skipped_compressed;
                        }
                        continue;
                    }
                    block_data = std::move(*decompressed);
                }
                CBlockHeader header;
                SpanReader{MakeUCharSpan(block_data)} >> header;
                const uint256 hash{header.GetHash()};

                std::shared_ptr<CBlock> pblock{}; // needs to remain available after the cs_main lock is released to avoid duplicate reads from disk

                {
                    LOCK(cs_main);
                    // detect out of order blocks, and store them for later
                    if (hash != params.GetConsensus().hashGenesisBlock && !m_blockman.LookupBlockIndex(header.hashPrevBlock)) {
                        LogPrint(BCLog::REINDEX, "%s: Out of order block %s, parent %s not known\n", __func__, hash.ToString(),
                                 header.hashPrevBlock.ToString());
                        if (dbp && blocks_with_unknown_parent) {
                            blocks_with_unknown_parent->emplace(header.hashPrevBlock, *dbp);
                        }
                        continue;
                    }

                    // process in case the block isn't known yet
                    const CBlockIndex* pindex = m_blockman.LookupBlockIndex(hash);
                    if (!pindex || (pindex->nStatus & BLOCK_HAVE_DATA) == 0) {
                        // This block can be processed immediately; deserialize it.
                        pblock = std::make_shared<CBlock>();
                        SpanReader{MakeUCharSpan(block_data)} >> TX_WITH_WITNESS_STORED(*pblock);

                        BlockValidationState state;
                        if (AcceptBlock(pblock, state, nullptr, true, dbp, nullptr, &hash)) {
                            nLoaded++;
                        }
                        if (state.IsError()) {
                            break;
                        }
                    } else if (hash != params.GetConsensus().hashGenesisBlock && pindex->nHeight % 1000 == 0) {
                        LogPrint(BCLog::REINDEX, "Block Import: already had block %s at height %d\n", hash.ToString(), pindex->nHeight);
                    }
                }

                // Activate the genesis block so normal node progress can continue
                if (hash == params.GetConsensus().hashGenesisBlock) {
                    bool genesis_activation_failure = false;
                    for (auto c : GetAll()) {
                        BlockValidationState state;
                        if (!c->ActivateBestChain(state, nullptr) && !IsLocalEvoStateError(state)) {
                            genesis_activation_failure = true;
                            break;
                        }
                    }
                    if (genesis_activation_failure) {
                        break;
                    }
                }

                if (m_blockman.IsPruneMode() && !fReindex && pblock) {
                    // must update the tip for pruning to work while importing with -loadblock.
                    // this is a tradeoff to conserve disk space at the expense of time
                    // spent updating the tip to be able to prune.
                    // otherwise, ActivateBestChain won't be called by the import process
                    // until after all of the block files are loaded. ActivateBestChain can be
                    // called by concurrent network message processing. but, that is not
                    // reliable for the purpose of pruning while importing.
                    bool activation_failure = false;
                    for (auto c : GetAll()) {
                        BlockValidationState state;
                        if (!c->ActivateBestChain(state, pblock)) {
                            LogPrint(BCLog::REINDEX, "failed to activate chain (%s)\n", state.ToString());
                            // A stalled chainstate must not stop the import for the others.
                            if (IsLocalEvoStateError(state)) continue;
                            activation_failure = true;
                            break;
                        }
                    }
                    if (activation_failure) {
                        break;
                    }
                }

                NotifyHeaderTip(*this);

                if (!blocks_with_unknown_parent) continue;

                // Recursively process earlier encountered successors of this block
                std::deque<uint256> queue;
                queue.push_back(hash);
                while (!queue.empty()) {
                    uint256 head = queue.front();
                    queue.pop_front();
                    auto range = blocks_with_unknown_parent->equal_range(head);
                    while (range.first != range.second) {
                        std::multimap<uint256, FlatFilePos>::iterator it = range.first;
                        std::shared_ptr<CBlock> pblockrecursive = std::make_shared<CBlock>();
                        if (auto opt_hash{m_blockman.ReadBlockFromDisk(*pblockrecursive, it->second)}) {
                            const uint256& blockhash = *opt_hash;
                            LogPrint(BCLog::REINDEX, "%s: Processing out of order child %s of %s\n", __func__, blockhash.ToString(),
                                    head.ToString());
                            LOCK(cs_main);
                            BlockValidationState dummy;
                            if (AcceptBlock(pblockrecursive, dummy, nullptr, true, &it->second, nullptr, &blockhash)) {
                                nLoaded++;
                                queue.push_back(blockhash);
                            }
                        }
                        range.first++;
                        blocks_with_unknown_parent->erase(it);
                        NotifyHeaderTip(*this);
                    }
                }
            } catch (const std::exception& e) {
                // historical bugs added extra data to the block files that does not deserialize cleanly.
                // commonly this data is between readable blocks, but it does not really matter. such data is not fatal to the import process.
                // the code that reads the block files deals with invalid data by simply ignoring it.
                // it continues to search for the next {4 byte magic message start bytes + 4 byte length + block} that does deserialize cleanly
                // and passes all of the other block validation checks dealing with POW and the merkle root, etc...
                // we merely note with this informational log message when unexpected data is encountered.
                // we could also be experiencing a storage system read error, or a read of a previous bad write. these are possible, but
                // less likely scenarios. we don't have enough information to tell a difference here.
                // the reindex process is not the place to attempt to clean and/or compact the block files. if so desired, a studious node operator
                // may use knowledge of the fact that the block files are not entirely pristine in order to prepare a set of pristine, and
                // perhaps ordered, block files for later reindexing.
                LogPrint(BCLog::REINDEX, "%s: unexpected data at file offset 0x%x - %s. continuing\n", __func__, (nRewind - 1), e.what());
            }
        }
    } catch (const std::runtime_error& e) {
        GetNotifications().fatalError(std::string("System error: ") + e.what());
    }
    LogPrintf("Loaded %i blocks from external file in %dms\n", nLoaded, Ticks<std::chrono::milliseconds>(SteadyClock::now() - start));
    if (skipped_compressed > 0) {
        LogWarning("Skipped %i zstd-compressed blocks from external file, this build has no zstd support\n", skipped_compressed);
    }
}

bool ChainstateManager::ShouldCheckBlockIndex() const
{
    // Assert to verify Flatten() has been called.
    if (!*Assert(m_options.check_block_index)) return false;
    if (GetRand(*m_options.check_block_index) >= 1) return false;
    return true;
}

void ChainstateManager::CheckBlockIndex()
{
    if (!ShouldCheckBlockIndex()) {
        return;
    }

    LOCK(cs_main);

    // During a reindex, we read the genesis block and call CheckBlockIndex before ActivateBestChain,
    // so we have the genesis block in m_blockman.m_block_index but no active chain. (A few of the
    // tests when iterating the block tree require that m_chain has been initialized.)
    if (ActiveChain().Height() < 0) {
        assert(m_blockman.m_block_index.size() <= 1);
        return;
    }

    // Build forward-pointing data structure for the entire block tree.
    // For performance reasons, indexes of the best header chain are stored in a vector (within CChain).
    // All remaining blocks are stored in a multimap.
    // The best header chain can differ from the active chain: E.g. its entries may belong to blocks that
    // are not yet validated.
    CChain best_hdr_chain;
    assert(m_best_header);
    best_hdr_chain.SetTip(*m_best_header);

    std::multimap<CBlockIndex*,CBlockIndex*> forward;
    for (auto& [_, block_index] : m_blockman.m_block_index) {
        // Only save indexes in forward that are not part of the best header chain.
        if (!best_hdr_chain.Contains(&block_index)) {
            // Only genesis, which must be part of the best header chain, can have a nullptr parent.
            assert(block_index.pprev);
            forward.emplace(block_index.pprev, &block_index);
        }
    }
    assert(forward.size() + best_hdr_chain.Height() + 1 == m_blockman.m_block_index.size());

    CBlockIndex* pindex = best_hdr_chain[0];
    assert(pindex);
    // Iterate over the entire block tree, using depth-first search.
    // Along the way, remember whether there are blocks on the path from genesis
    // block being explored which are the first to have certain properties.
    size_t nNodes = 0;
    int nHeight = 0;
    CBlockIndex* pindexFirstInvalid = nullptr; // Oldest ancestor of pindex which is invalid.
    CBlockIndex* pindexFirstConflicing = nullptr; // Oldest ancestor of pindex which has BLOCK_CONFLICT_CHAINLOCK.
    CBlockIndex* pindexFirstMissing = nullptr; // Oldest ancestor of pindex which does not have BLOCK_HAVE_DATA, since assumeutxo snapshot if used.
    CBlockIndex* pindexFirstNeverProcessed = nullptr; // Oldest ancestor of pindex for which nTx == 0, since assumeutxo snapshot if used.
    CBlockIndex* pindexFirstNotTreeValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_TREE (regardless of being valid or not).
    CBlockIndex* pindexFirstNotTransactionsValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_TRANSACTIONS (regardless of being valid or not), since assumeutxo snapshot if used.
    CBlockIndex* pindexFirstNotChainValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_CHAIN (regardless of being valid or not), since assumeutxo snapshot if used.
    CBlockIndex* pindexFirstNotScriptsValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_SCRIPTS (regardless of being valid or not), since assumeutxo snapshot if used.

    // After checking an assumeutxo snapshot block, reset pindexFirst pointers
    // to earlier blocks that have not been downloaded or validated yet, so
    // checks for later blocks can assume the earlier blocks were validated and
    // be stricter, testing for more requirements.
    const CBlockIndex* snap_base{GetSnapshotBaseBlock()};
    CBlockIndex *snap_first_missing{}, *snap_first_notx{}, *snap_first_notv{}, *snap_first_nocv{}, *snap_first_nosv{};
    auto snap_update_firsts = [&] {
        if (pindex == snap_base) {
            std::swap(snap_first_missing, pindexFirstMissing);
            std::swap(snap_first_notx, pindexFirstNeverProcessed);
            std::swap(snap_first_notv, pindexFirstNotTransactionsValid);
            std::swap(snap_first_nocv, pindexFirstNotChainValid);
            std::swap(snap_first_nosv, pindexFirstNotScriptsValid);
        }
    };

    while (pindex != nullptr) {
        nNodes++;
        if (pindexFirstInvalid == nullptr && pindex->nStatus & BLOCK_FAILED_VALID) pindexFirstInvalid = pindex;
        if (pindexFirstConflicing == nullptr && pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) pindexFirstConflicing = pindex;
        if (pindexFirstMissing == nullptr && !(pindex->nStatus & BLOCK_HAVE_DATA)) {
            pindexFirstMissing = pindex;
        }
        if (pindexFirstNeverProcessed == nullptr && pindex->nTx == 0) pindexFirstNeverProcessed = pindex;
        if (pindex->pprev != nullptr && pindexFirstNotTreeValid == nullptr && (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TREE) pindexFirstNotTreeValid = pindex;

        if (pindex->pprev != nullptr) {
            if (pindexFirstNotTransactionsValid == nullptr &&
                    (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TRANSACTIONS) {
                pindexFirstNotTransactionsValid = pindex;
            }

            if (pindexFirstNotChainValid == nullptr &&
                    (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_CHAIN) {
                pindexFirstNotChainValid = pindex;
            }

            if (pindexFirstNotScriptsValid == nullptr &&
                    (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_SCRIPTS) {
                pindexFirstNotScriptsValid = pindex;
            }
        }

        // Begin: actual consistency checks.
        if (pindex->pprev == nullptr) {
            // Genesis block checks.
            assert(pindex->GetBlockHash() == GetConsensus().hashGenesisBlock); // Genesis block's hash must match.
            for (auto c : GetAll()) {
                if (c->m_chain.Genesis() != nullptr) {
                    assert(pindex == c->m_chain.Genesis()); // The chain's genesis block must be this block.
                }
            }
        }
        if (!pindex->HaveNumChainTxs()) assert(pindex->nSequenceId <= 0); // nSequenceId can't be set positive for blocks that aren't linked (negative is used for preciousblock)
        // VALID_TRANSACTIONS is equivalent to nTx > 0 for all nodes (whether or not pruning has occurred).
        // HAVE_DATA is only equivalent to nTx > 0 (or VALID_TRANSACTIONS) if no pruning has occurred.
        if (!m_blockman.MayLackReceivedBlockData()) {
            // If we've never pruned, then HAVE_DATA should be equivalent to nTx > 0
            assert(!(pindex->nStatus & BLOCK_HAVE_DATA) == (pindex->nTx == 0));
            assert(pindexFirstMissing == pindexFirstNeverProcessed);
        } else {
            // If we have pruned, then we can only say that HAVE_DATA implies nTx > 0
            if (pindex->nStatus & BLOCK_HAVE_DATA) assert(pindex->nTx > 0);
        }
        if (pindex->nStatus & BLOCK_HAVE_UNDO) assert(pindex->nStatus & BLOCK_HAVE_DATA);
        if (snap_base && snap_base->GetAncestor(pindex->nHeight) == pindex) {
            // Assumed-valid blocks should connect to the main chain.
            assert((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TREE);
        }
        // There should only be an nTx value if we have
        // actually seen a block's transactions.
        assert(((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TRANSACTIONS) == (pindex->nTx > 0)); // This is pruning-independent.
        // All parents having had data (at some point) is equivalent to all parents being VALID_TRANSACTIONS, which is equivalent to HaveNumChainTxs().
        // HaveNumChainTxs will also be set in the assumeutxo snapshot block from snapshot metadata.
        assert((pindexFirstNeverProcessed == nullptr || pindex == snap_base) == pindex->HaveNumChainTxs());
        assert((pindexFirstNotTransactionsValid == nullptr || pindex == snap_base) == pindex->HaveNumChainTxs());
        assert(pindex->nHeight == nHeight); // nHeight must be consistent.
        assert(pindex->pprev == nullptr || pindex->nChainWork >= pindex->pprev->nChainWork); // For every block except the genesis block, the chainwork must be larger than the parent's.
        assert(nHeight < 2 || (pindex->pskip && (pindex->pskip->nHeight < nHeight))); // The pskip pointer must point back for all but the first 2 blocks.
        assert(pindexFirstNotTreeValid == nullptr); // All m_blockman.m_block_index entries must at least be TREE valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TREE) assert(pindexFirstNotTreeValid == nullptr); // TREE valid implies all parents are TREE valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_CHAIN) assert(pindexFirstNotChainValid == nullptr); // CHAIN valid implies all parents are CHAIN valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_SCRIPTS) assert(pindexFirstNotScriptsValid == nullptr); // SCRIPTS valid implies all parents are SCRIPTS valid
        if (pindexFirstInvalid == nullptr) {
            // Checks for not-invalid blocks.
            assert((pindex->nStatus & BLOCK_FAILED_MASK) == 0); // The failed mask cannot be set for blocks without invalid parents.
        }
        if (pindexFirstConflicing == nullptr) {
            // Checks for non-conflicting blocks.
            assert((pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) == 0); // The conflicting mask cannot be set for blocks without conflicting parents.
        }
        // Make sure nChainTx sum is correctly computed.
        if (!pindex->pprev) {
            // If no previous block, nTx and nChainTx must be the same.
            assert(pindex->nChainTx == pindex->nTx);
        } else if (pindex->pprev->nChainTx > 0 && pindex->nTx > 0) {
            // If previous nChainTx is set and number of transactions in block is known, sum must be set.
            assert(pindex->nChainTx == pindex->nTx + pindex->pprev->nChainTx);
        } else {
            // Otherwise nChainTx should only be set if this is a snapshot
            // block, and must be set if it is.
            assert((pindex->nChainTx != 0) == (pindex == snap_base));
        }

        // Chainstate-specific checks on setBlockIndexCandidates
        for (auto c : GetAll()) {
            if (c->m_chain.Tip() == nullptr) continue;
            // Two main factors determine whether pindex is a candidate in
            // setBlockIndexCandidates:
            //
            // - If pindex has less work than the chain tip, it should not be a
            //   candidate, and this will be asserted below. Otherwise it is a
            //   potential candidate.
            //
            // - If pindex or one of its parent blocks back to the genesis block
            //   or an assumeutxo snapshot never downloaded transactions
            //   (pindexFirstNeverProcessed is non-null), it should not be a
            //   candidate, and this will be asserted below. The only exception
            //   is if pindex itself is an assumeutxo snapshot block. Then it is
            //   also a potential candidate.
            if (!CBlockIndexWorkComparator()(pindex, c->m_chain.Tip()) && (pindexFirstNeverProcessed == nullptr || pindex == snap_base)) {
                // If pindex was detected as invalid (pindexFirstInvalid is
                // non-null), or conflicts with a ChainLock
                // (pindexFirstConflicing is non-null), it is not required to be
                // in setBlockIndexCandidates.
                if (pindexFirstInvalid == nullptr && pindexFirstConflicing == nullptr) {
                    // If pindex and all its parents back to the genesis block
                    // or an assumeutxo snapshot block downloaded transactions,
                    // and the transactions were not pruned (pindexFirstMissing
                    // is null), it is a potential candidate. The check
                    // excludes pruned blocks, because if any blocks were
                    // pruned between pindex and the current chain tip, pindex will
                    // only temporarily be added to setBlockIndexCandidates,
                    // before being moved to m_blocks_unlinked. This check
                    // could be improved to verify that if all blocks between
                    // the chain tip and pindex have data, pindex must be a
                    // candidate.
                    //
                    // If pindex is the chain tip, it also is a potential
                    // candidate.
                    //
                    // If the chainstate was loaded from a snapshot and pindex
                    // is the base of the snapshot, pindex is also a potential
                    // candidate.
                    if (pindexFirstMissing == nullptr || pindex == c->m_chain.Tip() || pindex == c->SnapshotBase()) {
                        // If this chainstate is the active chainstate, pindex
                        // must be in setBlockIndexCandidates. Otherwise, this
                        // chainstate is a background validation chainstate, and
                        // pindex only needs to be added if it is an ancestor of
                        // the snapshot that is being validated.
                        if (c == &ActiveChainstate() || Assert(snap_base)->GetAncestor(pindex->nHeight) == pindex) {
                            assert(c->setBlockIndexCandidates.count(pindex));
                        }
                    }
                    // If some parent is missing, then it could be that this block was in
                    // setBlockIndexCandidates but had to be removed because of the missing data.
                    // In this case it must be in m_blocks_unlinked -- see test below.
                }
            } else { // If this block sorts worse than the current tip or some ancestor's block has never been seen, it cannot be in setBlockIndexCandidates.
                assert(c->setBlockIndexCandidates.count(pindex) == 0);
            }
        }
        // Check whether this block is in m_blocks_unlinked.
        std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangeUnlinked = m_blockman.m_blocks_unlinked.equal_range(pindex->pprev);
        bool foundInUnlinked = false;
        while (rangeUnlinked.first != rangeUnlinked.second) {
            assert(rangeUnlinked.first->first == pindex->pprev);
            if (rangeUnlinked.first->second == pindex) {
                foundInUnlinked = true;
                break;
            }
            rangeUnlinked.first++;
        }
        if (pindex->pprev && (pindex->nStatus & BLOCK_HAVE_DATA) && pindexFirstNeverProcessed != nullptr && pindexFirstInvalid == nullptr) {
            // If this block has block data available, some parent was never received, and has no invalid parents, it must be in m_blocks_unlinked.
            assert(foundInUnlinked);
        }
        if (!(pindex->nStatus & BLOCK_HAVE_DATA)) assert(!foundInUnlinked); // Can't be in m_blocks_unlinked if we don't HAVE_DATA
        if (pindexFirstMissing == nullptr) assert(!foundInUnlinked); // We aren't missing data for any parent -- cannot be in m_blocks_unlinked.
        if (pindex->pprev && (pindex->nStatus & BLOCK_HAVE_DATA) && pindexFirstNeverProcessed == nullptr && pindexFirstMissing != nullptr) {
            // We HAVE_DATA for this block, have received data for all parents at some point, but we're currently missing data for some parent.
            assert(m_blockman.MayLackReceivedBlockData());
            // This block may have entered m_blocks_unlinked if:
            //  - it has a descendant that at some point had more work than the
            //    tip, and
            //  - we tried switching to that descendant but were missing
            //    data for some intermediate block between m_chain and the
            //    tip.
            // So if this block is itself better than any m_chain.Tip() and it wasn't in
            // setBlockIndexCandidates, then it must be in m_blocks_unlinked.
            for (auto c : GetAll()) {
                const bool is_active = c == &ActiveChainstate();
                if (!CBlockIndexWorkComparator()(pindex, c->m_chain.Tip()) && c->setBlockIndexCandidates.count(pindex) == 0) {
                    if (pindexFirstInvalid == nullptr && pindexFirstConflicing == nullptr) {
                        if (is_active || Assert(snap_base)->GetAncestor(pindex->nHeight) == pindex) {
                            assert(foundInUnlinked);
                        }
                    }
                }
            }
        }
        // assert(pindex->GetBlockHash() == pindex->GetBlockHeader().GetHash()); // Perhaps too slow
        // End: actual consistency checks.


        // Try descending into the first subnode. Always process forks first and the best header chain after.
        snap_update_firsts();
        std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> range = forward.equal_range(pindex);
        if (range.first != range.second) {
            // A subnode not part of the best header chain was found.
            pindex = range.first->second;
            nHeight++;
            continue;
        } else if (best_hdr_chain.Contains(pindex)) {
            // Descend further into best header chain.
            nHeight++;
            pindex = best_hdr_chain[nHeight];
            if (!pindex) break; // we are finished, since the best header chain is always processed last
            continue;
        }
        // This is a leaf node.
        // Move upwards until we reach a node of which we have not yet visited the last child.
        while (pindex) {
            // We are going to either move to a parent or a sibling of pindex.
            snap_update_firsts();
            // If pindex was the first with a certain property, unset the corresponding variable.
            if (pindex == pindexFirstInvalid) pindexFirstInvalid = nullptr;
            if (pindex == pindexFirstConflicing) pindexFirstConflicing = nullptr;
            if (pindex == pindexFirstMissing) pindexFirstMissing = nullptr;
            if (pindex == pindexFirstNeverProcessed) pindexFirstNeverProcessed = nullptr;
            if (pindex == pindexFirstNotTreeValid) pindexFirstNotTreeValid = nullptr;
            if (pindex == pindexFirstNotTransactionsValid) pindexFirstNotTransactionsValid = nullptr;
            if (pindex == pindexFirstNotChainValid) pindexFirstNotChainValid = nullptr;
            if (pindex == pindexFirstNotScriptsValid) pindexFirstNotScriptsValid = nullptr;
            // Find our parent.
            CBlockIndex* pindexPar = pindex->pprev;
            // Find which child we just visited.
            std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangePar = forward.equal_range(pindexPar);
            while (rangePar.first->second != pindex) {
                assert(rangePar.first != rangePar.second); // Our parent must have at least the node we're coming from as child.
                rangePar.first++;
            }
            // Proceed to the next one.
            rangePar.first++;
            if (rangePar.first != rangePar.second) {
                // Move to a sibling not part of the best header chain.
                pindex = rangePar.first->second;
                break;
            } else if (pindexPar == best_hdr_chain[nHeight - 1]) {
                // Move to pindex's sibling on the best-chain, if it has one.
                pindex = best_hdr_chain[nHeight];
                // There will not be a next block if (and only if) parent block is the best header.
                assert((pindex == nullptr) == (pindexPar == best_hdr_chain.Tip()));
                break;
            } else {
                // Move up further.
                pindex = pindexPar;
                nHeight--;
                continue;
            }
        }
    }

    // Check that we actually traversed the entire block index.
    assert(nNodes == forward.size() + best_hdr_chain.Height() + 1);
}

std::string Chainstate::ToString()
{
    AssertLockHeld(::cs_main);
    CBlockIndex* tip = m_chain.Tip();
    return strprintf("Chainstate [%s] @ height %d (%s)",
                     m_from_snapshot_blockhash ? "snapshot" : "ibd",
                     tip ? tip->nHeight : -1, tip ? tip->GetBlockHash().ToString() : "null");
}

bool Chainstate::ResizeCoinsCaches(size_t coinstip_size, size_t coinsdb_size)
{
    AssertLockHeld(::cs_main);
    if (coinstip_size == m_coinstip_cache_size_bytes &&
            coinsdb_size == m_coinsdb_cache_size_bytes) {
        // Cache sizes are unchanged, no need to continue.
        return true;
    }
    size_t old_coinstip_size = m_coinstip_cache_size_bytes;
    m_coinstip_cache_size_bytes = coinstip_size;
    m_coinsdb_cache_size_bytes = coinsdb_size;
    CoinsDB().ResizeCache(coinsdb_size);

    LogPrintf("[%s] resized coinsdb cache to %.1f MiB\n",
        this->ToString(), coinsdb_size * (1.0 / 1024 / 1024));
    LogPrintf("[%s] resized coinstip cache to %.1f MiB\n",
        this->ToString(), coinstip_size * (1.0 / 1024 / 1024));

    BlockValidationState state;
    bool ret;

    if (coinstip_size > old_coinstip_size) {
        // Likely no need to flush if cache sizes have grown.
        ret = FlushStateToDisk(state, FlushStateMode::IF_NEEDED);
    } else {
        // Otherwise, flush state to disk and deallocate the in-memory coins map.
        ret = FlushStateToDisk(state, FlushStateMode::ALWAYS);
    }
    return ret;
}

MnRewardEra GetMnRewardEraAfter(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    const Consensus::Params& params{chainman.GetConsensus()};
    if (!DeploymentActiveAfter(pindexPrev, params, Consensus::DEPLOYMENT_V20)) return MnRewardEra::Classic;
    if (!DeploymentActiveAfter(pindexPrev, params, Consensus::DEPLOYMENT_MN_RR)) return MnRewardEra::CreditPool;
    return MnRewardEra::EvoReward;
}

//! Guess how far we are in the verification process at the given block index
//! require cs_main if pindex has not been validated yet (because nChainTx might be unset)
double GuessVerificationProgress(const ChainTxData& data, const CBlockIndex *pindex) {
    if (pindex == nullptr)
        return 0.0;

    if (pindex->nChainTx == 0) {
        LogDebug(BCLog::VALIDATION, "Block %d has unset nChainTx. Unable to estimate verification progress.\n", pindex->nHeight);
        return 0.0;
    }

    int64_t nNow = time(nullptr);

    double fTxTotal;

    if (pindex->nChainTx <= data.nTxCount) {
        fTxTotal = data.nTxCount + (nNow - data.nTime) * data.dTxRate;
    } else {
        fTxTotal = pindex->nChainTx + (nNow - pindex->GetBlockTime()) * data.dTxRate;
    }

    return std::min<double>(pindex->nChainTx / fTxTotal, 1.0);
}

std::optional<uint256> ChainstateManager::SnapshotBlockhash() const {
    LOCK(::cs_main);  // for m_active_chainstate access
    if (m_active_chainstate && m_active_chainstate->m_from_snapshot_blockhash) {
        // If a snapshot chainstate exists, it will always be our active.
        return m_active_chainstate->m_from_snapshot_blockhash;
    }
    return std::nullopt;
}

std::vector<Chainstate*> ChainstateManager::GetAll()
{
    LOCK(::cs_main);
    std::vector<Chainstate*> out;

    for (Chainstate* cs : {m_ibd_chainstate.get(), m_snapshot_chainstate.get()}) {
        if (this->IsUsable(cs)) out.push_back(cs);
    }

    return out;
}

Chainstate& ChainstateManager::InitializeChainstate(CTxMemPool* mempool,
                                                     const chainlock::Chainlocks& chainlocks,
                                                     llmq::CInstantSendManager* isman,
                                                     bool wipe_evo)
{
    AssertLockHeld(::cs_main);
    assert(!m_ibd_chainstate);
    assert(!m_active_chainstate);

    m_ibd_chainstate = std::make_unique<Chainstate>(
        mempool, m_blockman, *this,
        m_make_evo_chainstate(m_options.datadir, /*snapshot_base=*/std::nullopt, wipe_evo),
        chainlocks, isman);
    SetActiveChainstate(m_ibd_chainstate.get());
    return *m_active_chainstate;
}

void ChainstateManager::SetActiveChainstate(Chainstate* chainstate)
{
    AssertLockHeld(::cs_main);
    m_active_chainstate = chainstate;
    m_active_evo = chainstate ? &chainstate->Evo() : nullptr;
    if (chainstate) RouteEHFSignals(m_ibd_chainstate.get(), m_snapshot_chainstate.get());
    NoteBls24SigningAtTip(chainstate ? chainstate->m_chain.Tip() : nullptr);
}

void ChainstateManager::RouteEHFSignals(Chainstate* background, Chainstate* snapshot)
{
    AssertLockHeld(::cs_main);
    m_ehf_router.m_background = background ? background->m_special_tx.m_mnhfman.get() : nullptr;
    m_ehf_router.m_snapshot = snapshot ? snapshot->m_special_tx.m_mnhfman.get() : nullptr;
    m_ehf_router.m_snapshot_base = snapshot ? snapshot->SnapshotBase() : nullptr;
}

AbstractEHFManager::Signals ChainstateManager::EHFSignalRouter::GetSignalsStage(const CBlockIndex* const pindexPrev)
{
    CMNHFManager* const background{m_background.load()};
    CMNHFManager* const snapshot{m_snapshot.load()};
    const CBlockIndex* const base{m_snapshot_base.load()};
    if (snapshot != nullptr && base != nullptr && pindexPrev != nullptr) {
        // Above its base only the snapshot chainstate connects the base's
        // chain. At or below it the background chainstate holds what it
        // connected, and the snapshot chainstate derives the rest from the
        // record it carries.
        if (pindexPrev->nHeight > base->nHeight) {
            if (pindexPrev->GetAncestor(base->nHeight) == base) return snapshot->GetSignalsStage(pindexPrev);
        } else if (base->GetAncestor(pindexPrev->nHeight) == pindexPrev &&
                   (background == nullptr || !background->HasSignals(pindexPrev))) {
            return snapshot->GetSignalsStage(pindexPrev);
        }
    }
    return Assert(background != nullptr ? background : snapshot)->GetSignalsStage(pindexPrev);
}

bool ChainstateManager::EHFSignalRouter::BackgroundHolds(const CBlockIndex* pindex) const
{
    CMNHFManager* const background{m_background.load()};
    const CBlockIndex* const base{m_snapshot_base.load()};
    return background != nullptr && m_snapshot.load() != nullptr && base != nullptr && pindex != nullptr &&
           base->GetAncestor(pindex->nHeight) == pindex && background->HasSignals(pindex);
}

[[nodiscard]] static bool DeleteCoinsDBFromDisk(const fs::path db_path, bool is_snapshot)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);

    if (is_snapshot) {
        fs::path base_blockhash_path = db_path / node::SNAPSHOT_BLOCKHASH_FILENAME;

        try {
            bool existed = fs::remove(base_blockhash_path);
            if (!existed) {
                LogPrintf("[snapshot] snapshot chainstate dir being removed lacks %s file\n",
                          fs::PathToString(node::SNAPSHOT_BLOCKHASH_FILENAME));
            }
        } catch (const fs::filesystem_error& e) {
            LogPrintf("[snapshot] failed to remove file %s: %s\n",
                    fs::PathToString(base_blockhash_path), fsbridge::get_filesystem_error_message(e));
        }
    }

    std::string path_str = fs::PathToString(db_path);
    LogPrintf("Removing leveldb dir at %s\n", path_str);

    // We have to destruct before this call leveldb::DB in order to release the db
    // lock, otherwise `DestroyDB` will fail. See `leveldb::~DBImpl()`.
    const bool destroyed = DestroyDB(path_str);

    if (!destroyed) {
        LogPrintf("error: leveldb DestroyDB call failed on %s\n", path_str);
    }

    // Datadir should be removed from filesystem; otherwise initialization may detect
    // it on subsequent statups and get confused.
    //
    // If the base_blockhash_path removal above fails in the case of snapshot
    // chainstates, this will return false since leveldb won't remove a non-empty
    // directory.
    return destroyed && !fs::exists(db_path);
}

bool DeleteSnapshotEvoFromDisk(const fs::path& data_dir)
{
    const fs::path evo_dir{node::SnapshotEvoDir(data_dir)};
    try {
        if (fs::remove_all(evo_dir) > 0) {
            LogPrintf("[snapshot] removed snapshot Evo state dir %s\n", fs::PathToString(evo_dir));
        }
    } catch (const fs::filesystem_error& e) {
        LogPrintf("[snapshot] failed to remove %s: %s\n", fs::PathToString(evo_dir),
                  fsbridge::get_filesystem_error_message(e));
        return false;
    }
    return true;
}

bool DeleteSnapshotChainstateFromDisk(const fs::path& data_dir)
{
    AssertLockHeld(::cs_main);

    if (!DeleteSnapshotEvoFromDisk(data_dir)) return false;
    auto snapshot_datadir = node::FindSnapshotChainstateDir(data_dir);
    if (!snapshot_datadir) {
        return true;
    }
    LogPrintf("[snapshot] discarding persisted snapshot chainstate at %s\n",
              fs::PathToString(*snapshot_datadir));
    return DeleteCoinsDBFromDisk(*snapshot_datadir, /*is_snapshot=*/true);
}

util::Result<CBlockIndex*> ChainstateManager::ActivateSnapshot(
        AutoFile& coins_file,
        const SnapshotMetadata& metadata,
        bool in_memory)
{
    uint256 base_blockhash = metadata.m_base_blockhash;

    if (this->SnapshotBlockhash()) {
        LogPrintf("[snapshot] can't activate a snapshot-based chainstate more than once\n");
        return util::Error{Untranslated("Can't activate a snapshot-based chainstate more than once")};
    }

    CBlockIndex* snapshot_start_block{};

    {
        LOCK(::cs_main);

        if (!GetParams().AssumeutxoForBlockhash(base_blockhash).has_value()) {
            auto available_heights = GetParams().GetAvailableSnapshotHeights();
            std::string heights_formatted = Join(available_heights, ", ", [&](const auto& i) { return ToString(i); });
            return util::Error{strprintf(Untranslated("assumeutxo block hash in snapshot metadata not recognized (hash: %s). The following snapshot heights are available: %s"),
                base_blockhash.ToString(),
                heights_formatted)};
        }

        snapshot_start_block = m_blockman.LookupBlockIndex(base_blockhash);
        if (!snapshot_start_block) {
            return util::Error{strprintf(Untranslated("The base block header (%s) must appear in the headers chain. Make sure all headers are syncing, and call loadtxoutset again"),
                          base_blockhash.ToString())};
        }

        auto mempool{m_active_chainstate->GetMempool()};
        if (mempool && mempool->size() > 0) {
            LogPrintf("[snapshot] can't activate a snapshot when mempool not empty\n");
            return util::Error{Untranslated("Can't activate a snapshot when mempool not empty")};
        }
        if (const auto refusal{SnapshotActivationRefusal(snapshot_start_block)}) {
            LogPrintf("[snapshot] refusing to activate snapshot %s: %s\n", base_blockhash.ToString(), *refusal);
            return util::Error{Untranslated(*refusal)};
        }

        if (!m_best_header || m_best_header->GetAncestor(snapshot_start_block->nHeight) != snapshot_start_block) {
            return util::Error{Untranslated("A forked headers-chain with more work than the chain with the snapshot base block header exists. Please proceed to sync without AssumeUtxo.")};
        }
    }

    // A rejection moves the snapshot chainstate to chainstate_snapshot_INVALID
    // and tells the user it is kept, so a second one would have nowhere to go.
    fs::path rejected_dir{m_options.datadir / "chainstate"};
    rejected_dir += node::SNAPSHOT_CHAINSTATE_SUFFIX;
    rejected_dir += node::SNAPSHOT_INVALID_SUFFIX;
    if (fs::exists(rejected_dir)) {
        LogPrintf("[snapshot] refusing to activate snapshot %s: an earlier rejected snapshot "
                  "chainstate is still at %s; remove it (after reporting) before loading another snapshot\n",
                  base_blockhash.ToString(), fs::PathToString(rejected_dir));
        return util::Error{strprintf(Untranslated("An earlier rejected snapshot chainstate is still at %s; remove it (after reporting) before loading another snapshot"),
                                     fs::PathToString(rejected_dir))};
    }

    int64_t current_coinsdb_cache_size{0};
    int64_t current_coinstip_cache_size{0};

    // Cache percentages to allocate to each chainstate.
    //
    // These particular percentages don't matter so much since they will only be
    // relevant during snapshot activation; caches are rebalanced at the conclusion of
    // this function. We want to give (essentially) all available cache capacity to the
    // snapshot to aid the bulk load later in this function.
    static constexpr double IBD_CACHE_PERC = 0.01;
    static constexpr double SNAPSHOT_CACHE_PERC = 0.99;

    {
        LOCK(::cs_main);
        // Resize the coins caches to ensure we're not exceeding memory limits.
        //
        // Allocate the majority of the cache to the incoming snapshot chainstate, since
        // (optimistically) getting to its tip will be the top priority. We'll need to call
        // `MaybeRebalanceCaches()` once we're done with this function to ensure
        // the right allocation (including the possibility that no snapshot was activated
        // and that we should restore the active chainstate caches to their original size).
        //
        current_coinsdb_cache_size = this->ActiveChainstate().m_coinsdb_cache_size_bytes;
        current_coinstip_cache_size = this->ActiveChainstate().m_coinstip_cache_size_bytes;

        // Temporarily resize the active coins cache to make room for the newly-created
        // snapshot chain.
        this->ActiveChainstate().ResizeCoinsCaches(
            static_cast<size_t>(current_coinstip_cache_size * IBD_CACHE_PERC),
            static_cast<size_t>(current_coinsdb_cache_size * IBD_CACHE_PERC));
    }

    auto snapshot_chainstate = WITH_LOCK(::cs_main, return std::make_unique<Chainstate>(
            /*mempool=*/ nullptr, m_blockman, *this,
            m_make_evo_chainstate(node::SnapshotEvoDir(m_options.datadir), base_blockhash, /*wipe=*/true),
            this->ActiveChainstate().m_chainlocks,
            this->ActiveChainstate().m_isman,
            base_blockhash
        )
    );

    {
        LOCK(::cs_main);
        snapshot_chainstate->InitCoinsDB(
            static_cast<size_t>(current_coinsdb_cache_size * SNAPSHOT_CACHE_PERC),
            in_memory, false, "chainstate");
        snapshot_chainstate->InitCoinsCache(
            static_cast<size_t>(current_coinstip_cache_size * SNAPSHOT_CACHE_PERC));
    }

    std::exception_ptr load_exception;
    auto cleanup_bad_snapshot = [&](bilingual_str reason) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        LogPrintf("[snapshot] activation failed - %s\n", reason.original);
        RouteEHFSignals(m_ibd_chainstate.get(), nullptr);
        // Deployment states may have been derived from the rejected section.
        m_versionbitscache.Clear();
        std::exception_ptr rebalance_exception;
        try {
            this->MaybeRebalanceCaches();
        } catch (...) {
            rebalance_exception = std::current_exception();
        }

        // We have to destruct leveldb::DB in order to release the db lock, otherwise
        // DestroyDB() (in DeleteCoinsDBFromDisk()) will fail. See `leveldb::~DBImpl()`.
        // Destructing the chainstate (and so resetting the coinsviews object and
        // its Evo state) does this.
        snapshot_chainstate.reset();
        if (!DeleteSnapshotEvoFromDisk(m_options.datadir)) {
            GetNotifications().fatalError(strprintf("Failed to remove snapshot Evo state dir (%s). "
                "Manually remove it before restarting.\n", fs::PathToString(node::SnapshotEvoDir(m_options.datadir))));
        }

        // PopulateAndValidateSnapshot can return (in error) before the leveldb datadir
        // has been created, so only attempt removal if we got that far.
        if (auto snapshot_datadir = node::FindSnapshotChainstateDir(m_options.datadir)) {
            bool removed = DeleteCoinsDBFromDisk(*snapshot_datadir, /*is_snapshot=*/true);
            if (!removed) {
                GetNotifications().fatalError(strprintf("Failed to remove snapshot chainstate dir (%s). "
                    "Manually remove it before restarting.\n", fs::PathToString(*snapshot_datadir)));
            }
        }
        if (load_exception) std::rethrow_exception(load_exception);
        if (rebalance_exception) std::rethrow_exception(rebalance_exception);
        return util::Error{std::move(reason)};
    };

    bilingual_str population_failure;
    bool populated{false};
    try {
        {
            LOCK(::cs_main);
            // Resolves the base of the new Evo state, whose carried signals
            // answer the deployment checks at or below it that the background
            // chainstate cannot.
            snapshot_chainstate->SnapshotBase();
            RouteEHFSignals(m_ibd_chainstate.get(), snapshot_chainstate.get());
        }
        if (auto res{this->PopulateAndValidateSnapshot(*snapshot_chainstate, coins_file, metadata)}; res) {
            populated = true;
        } else {
            population_failure = strprintf(Untranslated("Population failed: %s"), util::ErrorString(res));
        }
    } catch (const evo::LocalStateError& e) {
        // Evo state this node lacks, cannot read, or finds disagreeing with
        // the section refuses the snapshot, as bad input does.
        LogPrintf("[snapshot] refusing to load on a local Evo state error: %s\n", e.what());
        population_failure = strprintf(Untranslated("Population failed: local Evo state error: %s"), e.what());
    } catch (...) {
        // An exception leaves the same state behind as a refusal.
        load_exception = std::current_exception();
    }
    if (!populated) {
        LOCK(::cs_main);
        return cleanup_bad_snapshot(population_failure);
    }

    LOCK(::cs_main);  // cs_main required for rest of snapshot activation.

    // Do a final check to ensure that the snapshot chainstate is actually a more
    // work chain than the active chainstate; a user could have loaded a snapshot
    // very late in the IBD process, and we wouldn't want to load a useless chainstate.
    if (!SnapshotHasMoreWork(*Assert(ActiveTip()), *Assert(snapshot_chainstate->m_chain.Tip()))) {
        return cleanup_bad_snapshot(Untranslated("work does not exceed active chainstate"));
    }
    // The active chainstate kept running while the snapshot was prepared.
    if (const auto refusal{SnapshotActivationRefusal(snapshot_chainstate->m_chain.Tip())}) {
        return cleanup_bad_snapshot(Untranslated(*refusal));
    }
    // If not in-memory, persist the base blockhash for use during subsequent
    // initialization.
    if (!in_memory) {
        bool written{false};
        try {
            written = node::WriteSnapshotBaseBlockhash(*snapshot_chainstate);
        } catch (...) {
            load_exception = std::current_exception();
        }
        if (!written) {
            return cleanup_bad_snapshot(Untranslated("could not write base blockhash"));
        }
    }

    assert(!m_snapshot_chainstate);
    m_snapshot_chainstate.swap(snapshot_chainstate);
    const bool chaintip_loaded = m_snapshot_chainstate->LoadChainTip();
    assert(chaintip_loaded);

    // The snapshot chainstate's Evo state has not been told its tip yet.
    // Seed it before the switch publishes that state, so readers of the
    // tip MN list never find an empty one.
    const CBlockIndex* snapshot_tip{Assert(m_snapshot_chainstate->m_chain.Tip())};
    m_snapshot_chainstate->m_special_tx.UpdatedMNListTip(snapshot_tip);
    if (m_snapshot_chainstate->m_isman) m_snapshot_chainstate->m_isman->CacheTipHeight(snapshot_tip);
    SetActiveChainstate(m_snapshot_chainstate.get());
    m_blockman.m_snapshot_height = this->GetSnapshotBaseHeight();
    {
        // No UpdatedBlockTip: the base may lack block data, which ZMQ and
        // block relay would try to read. Skipped once a later block moved
        // the tip. Re-seeding the InstantSend tip height undoes a
        // BlockConnected of the previous chainstate that was still queued
        // at the switch.
        CallFunctionInValidationInterfaceQueue([this, snapshot_tip] {
            {
                LOCK(::cs_main);
                Chainstate& active{ActiveChainstate()};
                if (active.m_chain.Tip() != snapshot_tip) return;
                if (active.m_isman) active.m_isman->CacheTipHeight(snapshot_tip);
            }
            GetMainSignals().InitializeSnapshotTip(snapshot_tip, IsInitialBlockDownload());
        });
    }

    // Move the mempool to the snapshot chainstate: only the active
    // chainstate keeps one, so background block connects cannot touch
    // mempool state built on the snapshot tip. The mempool is empty at
    // this point because snapshot activation happens during IBD.
    Assume(!m_snapshot_chainstate->m_mempool);
    if (m_ibd_chainstate->m_mempool) {
        Assume(m_ibd_chainstate->m_mempool->size() == 0);
        m_snapshot_chainstate->m_mempool = m_ibd_chainstate->m_mempool;
        m_ibd_chainstate->m_mempool = nullptr;
        m_snapshot_chainstate->m_mempool->SetDeterministicMNManager(m_snapshot_chainstate->Evo().dmnman.get());
        m_snapshot_chainstate->UpdateRelayFeeSignalled();
    }

    LogPrintf("[snapshot] successfully activated snapshot %s\n", base_blockhash.ToString());
    LogPrintf("[snapshot] (%.2f MB)\n",
        m_snapshot_chainstate->CoinsTip().DynamicMemoryUsage() / (1000 * 1000));

    this->MaybeRebalanceCaches();
    return snapshot_start_block;
}

bool ChainstateManager::SnapshotHasMoreWork(const CBlockIndex& active_tip, const CBlockIndex& base)
{
    // Not CBlockIndexWorkComparator: it breaks work ties by nSequenceId, which is
    // assigned only when a block's data is received. A headers-only base keeps
    // its initial value and so ranks ahead of any equal-work block received in
    // this run, such as a sibling the active chain connected. A snapshot at an
    // equal-work sibling of the active tip, or at the tip itself, must be
    // refused: at the next startup the background chainstate would load that
    // tip and reject the snapshot at its base before any reorg.
    return active_tip.nChainWork < base.nChainWork;
}

std::optional<std::string> ChainstateManager::SnapshotActivationRefusal(const CBlockIndex* base) const
{
    AssertLockHeld(::cs_main);
    // Promoting a validated snapshot at the next startup checks its Evo section
    // against the validated chainstate, which reads the base block. A pruned
    // node can have deleted it by then, and the snapshot is never promoted.
    if (m_blockman.IsPruneMode()) return "pruning is enabled";
    // A masternode's duties, and a node watching quorums, run on the masternode
    // list and quorums of the active chainstate, which an unvalidated snapshot
    // chainstate takes from the snapshot instead of deriving them.
    if (m_options.masternode) return "the node is a masternode or watches quorums";
    // A snapshot chainstate rejected in this run stays until the next restart.
    if (m_snapshot_chainstate) return "a snapshot chainstate already exists";
    const Chainstate& active{*Assert(m_active_chainstate)};
    if (active.m_mempool && active.m_mempool->size() > 0) return "the mempool is not empty";
    if (!base) return std::nullopt;
    // Invalid and ChainLock-conflicting marks need not reach every descendant.
    for (const CBlockIndex* index{base}; index; index = index->pprev) {
        if (index->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) {
            return strprintf("block %s in the snapshot base's chain is invalid or conflicts with a ChainLock",
                             index->GetBlockHash().ToString());
        }
    }
    if (active.m_chainlocks.HasConflictingChainLock(base->nHeight, base->GetBlockHash())) {
        return "the snapshot base conflicts with a ChainLock";
    }
    return std::nullopt;
}

static void FlushSnapshotToDisk(CCoinsViewCache& coins_cache, bool snapshot_loaded)
{
    LOG_TIME_MILLIS_WITH_CATEGORY_MSG_ONCE(
        strprintf("%s (%.2f MB)",
                  snapshot_loaded ? "saving snapshot chainstate" : "flushing coins cache",
                  coins_cache.DynamicMemoryUsage() / (1000 * 1000)),
        BCLog::LogFlags::ALL);

    coins_cache.Flush();
}

struct StopHashingException : public std::exception
{
    const char* what() const noexcept override
    {
        return "ComputeUTXOStats interrupted.";
    }
};

static void SnapshotUTXOHashBreakpoint(const util::SignalInterrupt& interrupt)
{
    if (interrupt) throw StopHashingException();
}

util::Result<void> ChainstateManager::PopulateAndValidateSnapshot(
    Chainstate& snapshot_chainstate,
    AutoFile& coins_file,
    const SnapshotMetadata& metadata)
{
    // It's okay to release cs_main before we're done using `coins_cache` because we know
    // that nothing else will be referencing the newly created snapshot_chainstate yet.
    CCoinsViewCache& coins_cache = WITH_LOCK(::cs_main, return snapshot_chainstate.CoinsTip());

    uint256 base_blockhash = metadata.m_base_blockhash;

    CBlockIndex* snapshot_start_block = WITH_LOCK(::cs_main, return m_blockman.LookupBlockIndex(base_blockhash));

    if (!snapshot_start_block) {
        // Needed for ComputeUTXOStats to determine the
        // height and to avoid a crash when base_blockhash.IsNull()
        return util::Error{strprintf(Untranslated("Did not find snapshot start blockheader %s"),
                  base_blockhash.ToString())};
    }

    int base_height = snapshot_start_block->nHeight;
    const auto& maybe_au_data = GetParams().AssumeutxoForHeight(base_height);

    if (!maybe_au_data) {
        return util::Error{strprintf(Untranslated("Assumeutxo height in snapshot metadata not recognized "
                  "(%d) - refusing to load snapshot"), base_height)};
    }

    const AssumeutxoData& au_data = *maybe_au_data;
    if (au_data.blockhash != base_blockhash) {
        return util::Error{strprintf(Untranslated("Assumeutxo data at height %d is for block %s, not %s - refusing to load snapshot"),
                  base_height, au_data.blockhash.ToString(), base_blockhash.ToString())};
    }

    // This work comparison is a duplicate check with the one performed later in
    // ActivateSnapshot(), but is done so that we avoid doing the long work of staging
    // a snapshot that isn't actually usable.
    if (WITH_LOCK(::cs_main, return !SnapshotHasMoreWork(*Assert(ActiveTip()), *snapshot_start_block))) {
        return util::Error{Untranslated("Work does not exceed active chainstate")};
    }

    const uint64_t coins_count = metadata.m_coins_count;
    uint64_t coins_left = metadata.m_coins_count;

    LogPrintf("[snapshot] loading %d coins from snapshot %s\n", coins_left, base_blockhash.ToString());
    int64_t coins_processed{0};

    while (coins_left > 0) {
        try {
            uint256 txid;
            coins_file >> txid;
            size_t coins_per_txid{0};
            coins_per_txid = ReadCompactSize(coins_file);

            if (coins_per_txid > coins_left) {
                return util::Error{Untranslated("Mismatch in coins count in snapshot metadata and actual snapshot data")};
            }

            for (size_t i = 0; i < coins_per_txid; i++) {
                COutPoint outpoint;
                Coin coin;
                outpoint.n = static_cast<uint32_t>(ReadCompactSize(coins_file));
                outpoint.hash = txid;
                coins_file >> coin;
                if (coin.nHeight > base_height ||
                    outpoint.n >= std::numeric_limits<decltype(outpoint.n)>::max() // Avoid integer wrap-around in coinstats.cpp:ApplyHash
                ) {
                    return util::Error{strprintf(Untranslated("Bad snapshot data after deserializing %d coins"),
                              coins_count - coins_left)};
                }
                if (!MoneyRange(coin.out.nValue)) {
                    return util::Error{strprintf(Untranslated("Bad snapshot data after deserializing %d coins - bad tx out value"),
                              coins_count - coins_left)};
                }
                coins_cache.EmplaceCoinInternalDANGER(std::move(outpoint), std::move(coin));

                --coins_left;
                ++coins_processed;

                if (coins_processed % 1000000 == 0) {
                    LogPrintf("[snapshot] %d coins loaded (%.2f%%, %.2f MB)\n",
                        coins_processed,
                        static_cast<float>(coins_processed) * 100 / static_cast<float>(coins_count),
                        coins_cache.DynamicMemoryUsage() / (1000 * 1000));
                }

                // Batch write and flush (if we need to) every so often.
                //
                // If our average Coin size is roughly 41 bytes, checking every 120,000 coins
                // means <5MB of memory imprecision.
                if (coins_processed % 120000 == 0) {
                    if (m_interrupt) {
                        return util::Error{Untranslated("Aborting after an interrupt was requested")};
                    }

                    const auto snapshot_cache_state = WITH_LOCK(::cs_main,
                        return snapshot_chainstate.GetCoinsCacheSizeState());

                    if (snapshot_cache_state >= CoinsCacheSizeState::CRITICAL) {
                        // This is a hack - we don't know what the actual best block is, but that
                        // doesn't matter for the purposes of flushing the cache here. We'll set this
                        // to its correct value (`base_blockhash`) below after the coins are loaded.
                        coins_cache.SetBestBlock(GetRandHash());

                        // No need to acquire cs_main since this chainstate isn't being used yet.
                        FlushSnapshotToDisk(coins_cache, /*snapshot_loaded=*/false);
                    }
                }
            }
        } catch (const std::ios_base::failure&) {
            return util::Error{strprintf(Untranslated("Bad snapshot format or truncated snapshot after deserializing %d coins"),
                      coins_processed)};
        }
    }

    // Important that we set this. This and the coins_cache accesses above are
    // sort of a layer violation, but either we reach into the innards of
    // CCoinsViewCache here or we have to invert some of the Chainstate to
    // embed them in a snapshot-activation-specific CCoinsViewCache bulk load
    // method.
    coins_cache.SetBestBlock(base_blockhash);

    // The coins are followed by nothing (a UTXO-only file) or by the evo
    // section: [marker][EvoSnapshot], with nothing after it.
    std::optional<evo::EvoSnapshot> evo_snapshot;
    try {
        evo::EvoSnapshotFileReader evo_file{coins_file};
        if (evo_file.size() > 0) {
            uint64_t evo_marker{0};
            evo_file >> evo_marker;
            if (evo_marker != evo::EVO_SNAPSHOT_MARKER) throw std::ios_base::failure("no evo section marker");
            evo_file >> evo_snapshot.emplace();
            if (evo_file.size() > 0) {
                return util::Error{Untranslated("Bad snapshot - data left over after the evo section")};
            }
        }
    } catch (const std::ios_base::failure& e) {
        return util::Error{strprintf(Untranslated("Bad snapshot - coins left over after deserializing %d coins, or a bad evo section: %s"),
                  coins_count, e.what())};
    }
    // Once DIP3 is active the snapshot chainstate needs the carried Evo state,
    // and only a reviewed, non-null pin may authorize it. The pin never comes
    // from the file.
    const bool dip3_base{DeploymentActiveAt(*snapshot_start_block, GetConsensus(), Consensus::DEPLOYMENT_DIP0003)};
    if (dip3_base && (!evo_snapshot || au_data.evo_hash == EvoSnapshotHash{uint256::ZERO})) {
        return util::Error{Untranslated("A DIP3-active base needs an evo section and a pinned evo hash")};
    }
    if (!evo_snapshot && au_data.evo_hash != EvoSnapshotHash{uint256::ZERO}) {
        return util::Error{Untranslated("The pinned evo section is missing")};
    }
    if (evo_snapshot && (dip3_base || au_data.evo_hash != EvoSnapshotHash{uint256::ZERO})) {
        if (const EvoSnapshotHash evo_hash{evo::GetEvoSnapshotHash(*evo_snapshot)}; evo_hash != au_data.evo_hash) {
            return util::Error{strprintf(Untranslated("Bad evo section hash: expected %s, got %s"), au_data.evo_hash.ToString(),
                      evo_hash.ToString())};
        }
    }

    LogPrintf("[snapshot] loaded %d (%.2f MB) coins from snapshot %s\n",
        coins_count,
        coins_cache.DynamicMemoryUsage() / (1000 * 1000),
        base_blockhash.ToString());

    // No need to acquire cs_main since this chainstate isn't being used yet.
    FlushSnapshotToDisk(coins_cache, /*snapshot_loaded=*/true);

    assert(coins_cache.GetBestBlock() == base_blockhash);

    // As above, okay to immediately release cs_main here since no other context knows
    // about the snapshot_chainstate.
    CCoinsViewDB* snapshot_coinsdb = WITH_LOCK(::cs_main, return &snapshot_chainstate.CoinsDB());

    std::optional<CCoinsStats> maybe_stats;

    try {
        maybe_stats = ComputeUTXOStats(
            CoinStatsHashType::HASH_SERIALIZED, snapshot_coinsdb, m_blockman, [&interrupt = m_interrupt] { SnapshotUTXOHashBreakpoint(interrupt); });
    } catch (StopHashingException const&) {
        return util::Error{Untranslated("Aborting after an interrupt was requested")};
    }
    if (!maybe_stats.has_value()) {
        return util::Error{Untranslated("Failed to generate coins stats")};
    }

    // Assert that the deserialized chainstate contents match the expected assumeutxo value.
    if (AssumeutxoHash{maybe_stats->hashSerialized} != au_data.hash_serialized) {
        return util::Error{strprintf(Untranslated("Bad snapshot content hash: expected %s, got %s"),
            au_data.hash_serialized.ToString(), maybe_stats->hashSerialized.ToString())};
    }

    snapshot_chainstate.m_chain.SetTip(*snapshot_start_block);

    // The remainder of this function requires modifying data protected by cs_main.
    LOCK(::cs_main);

    // Everything that can still refuse the snapshot runs before the shared
    // block index is changed below.
    //
    // Only a pinned section is used; an unpinned one before DIP3 carries
    // nothing the snapshot chainstate needs.
    if (evo_snapshot && !dip3_base && au_data.evo_hash == EvoSnapshotHash{uint256::ZERO}) evo_snapshot.reset();
    if (evo_snapshot &&
        (evo_snapshot->base_block_hash != base_blockhash || evo_snapshot->mn_list.GetBlockHash() != base_blockhash ||
         evo_snapshot->mn_list.GetHeightForSnapshotCodec() != base_height)) {
        return util::Error{Untranslated("Bad snapshot - the evo section is not for the snapshot base")};
    }

    // The snapshot chainstate's Evo state starts at the base block with what
    // the section carries. It lives in the chainstate's own EvoDB, which a
    // rejected snapshot takes with it.
    {
        auto db_tx = snapshot_chainstate.m_evoDb.BeginTransaction();
        if (evo_snapshot) {
            std::string evo_error;
            if (!evo::SeedEvoSnapshotState(*evo_snapshot, snapshot_chainstate.m_special_tx, m_blockman,
                                           snapshot_start_block, evo_error)) {
                return util::Error{strprintf(Untranslated("Failed to seed the evo section: %s"), evo_error)};
            }
        }
        snapshot_chainstate.m_evoDb.WriteBestBlock(base_blockhash);
        db_tx->Commit();
    }
    if (!snapshot_chainstate.m_evoDb.CommitRootTransaction(/*sync=*/true)) {
        return util::Error{Untranslated("Failed to commit the snapshot EvoDB")};
    }
    // Check the section against the chain as export did, but reading the
    // seeded state: deployment state at or below the base needs the carried
    // signal record, not history this node may lack.
    if (evo_snapshot) {
        std::string evo_error;
        try {
            if (!evo::PreflightEvoSnapshot(*evo_snapshot, *this, snapshot_start_block, evo_error)) {
                return util::Error{strprintf(Untranslated("Bad evo section for the chain: %s"), evo_error)};
            }
        } catch (const evo::LocalStateError& e) {
            return util::Error{strprintf(Untranslated("The evo section cannot be checked against the chain: %s"), e.what())};
        }
    }
    // A snapshot carries neither the marks of the post-quantum tripwire, which are made when blocks are connected,
    // nor the decision of the switch to BLS24-509 and what the blocks around it are judged by: none is loaded
    // whose base is under pqai2, or where that cannot be read. pqai2 is an EHF deployment: its state at the base is
    // read from the signal record the section seeded.
    AssertLockHeld(::cs_main);
    WitnessRule pqai2_at_base{WitnessRule::UNKNOWN};
    try {
        pqai2_at_base = GetWitnessRule(snapshot_start_block, *this);
    } catch (const evo::LocalStateError& e) {
        LogPrintf("[snapshot] the state of pqai2 at the base cannot be read: %s\n", e.what());
    }
    switch (pqai2_at_base) {
    case WitnessRule::INACTIVE:
        break;
    case WitnessRule::ACTIVE:
        return util::Error{strprintf(Untranslated("pqai2 is active at the base of the snapshot (%d): post-quantum outputs are "
                                                  "active, and the snapshot carries neither the state of the post-quantum "
                                                  "tripwire nor the switch to BLS24-509 - refusing to load snapshot"),
                                     base_height)};
    case WitnessRule::UNKNOWN:
        return util::Error{Untranslated("Refusing a snapshot: whether post-quantum outputs are active at its base cannot be "
                                        "read (pqai2), and if they are it carries neither the state of the post-quantum "
                                        "tripwire nor the switch to BLS24-509")};
    }
    // Before activation, compute from the seeded state alone every quorum the
    // snapshot chainstate may need at or right after the base.
    if (evo_snapshot && dip3_base) {
        std::string evo_error;
        if (!evo::DryRunEvoSnapshot(*evo_snapshot, *this, snapshot_chainstate.m_special_tx, snapshot_start_block,
                                    evo_error)) {
            return util::Error{Untranslated(evo_error.empty() ? "Evo snapshot dry run failed" : evo_error)};
        }
    }

    {
        // Every block of an active chain from the activation of post-quantum outputs on is
        // recorded as connected under the post-quantum rules (DisconnectPQUntrackedBlocks). A
        // snapshot carries no such record for the blocks below its base. (Asked once the
        // deployment state at the base can be read from the seeded section.) Where that state
        // cannot be read, the outputs may be active: refused as well.
        AssertLockHeld(::cs_main);
        switch (GetPQOutputsState(snapshot_start_block, *this)) {
        case PQOutputsState::INACTIVE:
            break;
        case PQOutputsState::ACTIVE:
            return util::Error{Untranslated("Refusing a snapshot of a chain on which post-quantum outputs are active: its "
                                            "blocks were not connected under the post-quantum rules here")};
        case PQOutputsState::UNKNOWN:
            return util::Error{Untranslated("Refusing a snapshot: whether post-quantum outputs are active at its base cannot "
                                            "be read, and if they are its blocks were not connected under the post-quantum "
                                            "rules here")};
        }
    }

    // Fake various pieces of CBlockIndex state:
    CBlockIndex* index = nullptr;

    // Don't make any modifications to the genesis block since it shouldn't be
    // neccessary, and since the genesis block doesn't have normal flags like
    // BLOCK_VALID_SCRIPTS set.
    constexpr int AFTER_GENESIS_START{1};

    for (int i = AFTER_GENESIS_START; i <= snapshot_chainstate.m_chain.Height(); ++i) {
        index = snapshot_chainstate.m_chain[i];

        m_blockman.m_dirty_blockindex.insert(index);
        // Changes to the block index will be flushed to disk after this call
        // returns in `ActivateSnapshot()`, when `MaybeRebalanceCaches()` is
        // called, since we've added a snapshot chainstate and therefore will
        // have to downsize the IBD chainstate, which will result in a call to
        // `FlushStateToDisk(ALWAYS)`.
    }

    assert(index);
    assert(index == snapshot_start_block);
    index->nChainTx = au_data.nChainTx;
    snapshot_chainstate.setBlockIndexCandidates.insert(snapshot_start_block);

    LogPrintf("[snapshot] validated snapshot (%.2f MB)\n",
        coins_cache.DynamicMemoryUsage() / (1000 * 1000));
    return {};
}

// Currently, this function holds cs_main for its duration, which could be for
// multiple minutes due to the ComputeUTXOStats call. This hold is necessary
// because we need to avoid advancing the background validation chainstate
// farther than the snapshot base block - and this function is also invoked
// from within ConnectTip, i.e. from within ActivateBestChain, so cs_main is
// held anyway.
//
// Eventually (TODO), we could somehow separate this function's runtime from
// maintenance of the active chain, but that will either require
//
//  (i) setting `m_disabled` immediately and ensuring all chainstate accesses go
//      through IsUsable() checks, or
//
//  (ii) giving each chainstate its own lock instead of using cs_main for everything.
bilingual_str SnapshotCompletionStopMessage(SnapshotCompletionResult result, const std::string& reason)
{
    if (result == SnapshotCompletionResult::EVO_LOCAL_FAILURE) {
        return strprintf(_("Validating the -assumeutxo snapshot failed on this node's own data, which is unreadable or "
                           "inconsistent (%s). The snapshot was not rejected. Restarting with -reindex-chainstate "
                           "discards it and rebuilds the chainstate from blocks; restart with -reindex instead if "
                           "block data is damaged."),
                         reason);
    }
    Assume(result == SnapshotCompletionResult::EVO_INTERNAL_ERROR);
    return strprintf(_("Validating the -assumeutxo snapshot failed with an internal error (%s). The snapshot was not "
                       "rejected. Please report this to %s. Restart with -reindex-chainstate to stop using the "
                       "snapshot."),
                     reason, PACKAGE_BUGREPORT);
}

// Currently, this function holds cs_main for its duration, which could be for
// multiple minutes due to the ComputeUTXOStats call. This hold is necessary
// because we need to avoid advancing the background validation chainstate
// farther than the snapshot base block - and this function is also invoked
// from within ConnectTip, i.e. from within ActivateBestChain, so cs_main is
// held anyway.
//
// Eventually (TODO), we could somehow separate this function's runtime from
// maintenance of the active chain, but that will either require
//
//  (i) setting `m_disabled` immediately and ensuring all chainstate accesses go
//      through IsUsable() checks, or
//
//  (ii) giving each chainstate its own lock instead of using cs_main for everything.
SnapshotCompletionResult ChainstateManager::MaybeCompleteSnapshotValidation()
{
    AssertLockHeld(cs_main);
    if (m_ibd_chainstate.get() == &this->ActiveChainstate() ||
            !this->IsUsable(m_snapshot_chainstate.get()) ||
            !this->IsUsable(m_ibd_chainstate.get()) ||
            !m_ibd_chainstate->m_chain.Tip()) {
       // Nothing to do - this function only applies to the background
       // validation chainstate.
       return SnapshotCompletionResult::SKIPPED;
    }
    const auto snapshot_base_height_opt = this->GetSnapshotBaseHeight();
    if (!snapshot_base_height_opt) {
        if (!m_snapshot_chainstate->CoinsDB().StoragePath()) {
            // Some Dash unit fixtures construct a synthetic in-memory snapshot
            // chainstate before inserting its base block into the block index.
            return SnapshotCompletionResult::SKIPPED;
        }
        LogPrintf("[snapshot] on-disk snapshot base block is missing from the block index\n");
        return SnapshotCompletionResult::BASE_BLOCKHASH_MISMATCH;
    }
    const int snapshot_tip_height = this->ActiveHeight();
    const int snapshot_base_height = *snapshot_base_height_opt;
    const CBlockIndex& index_new = *Assert(m_ibd_chainstate->m_chain.Tip());

    if (index_new.nHeight < snapshot_base_height) {
        // Background IBD not complete yet.
        return SnapshotCompletionResult::SKIPPED;
    }

    assert(SnapshotBlockhash());
    uint256 snapshot_blockhash = *Assert(SnapshotBlockhash());

    auto handle_invalid_snapshot = [&]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        bilingual_str user_error = strprintf(_(
            "%s failed to validate the -assumeutxo snapshot state. "
            "This indicates a hardware problem, or a bug in the software, or a "
            "bad software modification that allowed an invalid snapshot to be "
            "loaded. As a result of this, the node will shut down and stop using any "
            "state that was built on the snapshot, resetting the chain height "
            "from %d to %d. On the next "
            "restart, the node will resume syncing from %d "
            "without using any snapshot data. "
            "Please report this incident to %s, including how you obtained the snapshot. "
            "The invalid snapshot chainstate will be left on disk in case it is "
            "helpful in diagnosing the issue that caused this error."),
            PACKAGE_NAME, snapshot_tip_height, snapshot_base_height, snapshot_base_height, PACKAGE_BUGREPORT
        );

        LogPrintf("[snapshot] !!! %s\n", user_error.original);
        LogPrintf("[snapshot] deleting snapshot, reverting to validated chain, and stopping node\n");

        SetActiveChainstate(m_ibd_chainstate.get());
        // The mempool's transactions were accepted against the snapshot tip:
        // detach it from both chainstates for the rest of this run. Nothing
        // is removed, so the next startup re-validates what it saves.
        m_snapshot_chainstate->m_mempool = nullptr;
        m_snapshot_chainstate->m_disabled = true;
        assert(!this->IsUsable(m_snapshot_chainstate.get()));
        assert(this->IsUsable(m_ibd_chainstate.get()));
        // Deployment states above the base came from the snapshot's signals.
        RouteEHFSignals(m_ibd_chainstate.get(), nullptr);
        m_versionbitscache.Clear();
        // Its candidates held only the base and its ancestors.
        m_ibd_chainstate->RestoreBlockIndexCandidates();

        // The snapshot chainstate keeps its Evo state open until shutdown; the
        // next startup removes it, as it has no coins directory to go with.
        auto rename_result = m_snapshot_chainstate->InvalidateCoinsDBOnDisk();
        if (!rename_result) {
            user_error += Untranslated("\n") + util::ErrorString(rename_result);
        }

        GetNotifications().fatalError(user_error.original, user_error);
    };
    // Only a disagreement with validated state rejects the snapshot. Data this
    // node lacks is retried at the next startup. When its own data or code
    // fails, the snapshot is kept and the node stops instead of retrying at
    // every restart.
    const auto completion_failure = [&](evo::EvoSectionFailure failure, const std::string& reason)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        switch (failure) {
        case evo::EvoSectionFailure::DISAGREEMENT:
            LogPrintf("[snapshot] the evo section differs from the validated state: %s\n", reason);
            handle_invalid_snapshot();
            return SnapshotCompletionResult::EVO_STATE_MISMATCH;
        case evo::EvoSectionFailure::MISSING_INPUT:
            LogPrintf("[snapshot] cannot rebuild the evo section from validated state yet: %s\n", reason);
            return SnapshotCompletionResult::EVO_DATA_UNAVAILABLE;
        case evo::EvoSectionFailure::LOCAL_CORRUPTION:
        case evo::EvoSectionFailure::INTERNAL_ERROR: {
            LogPrintf("[snapshot] cannot validate the snapshot (%s): %s\n", evo::EvoSectionFailureName(failure), reason);
            const auto result{failure == evo::EvoSectionFailure::LOCAL_CORRUPTION
                                  ? SnapshotCompletionResult::EVO_LOCAL_FAILURE
                                  : SnapshotCompletionResult::EVO_INTERNAL_ERROR};
            const bilingual_str stop_message{SnapshotCompletionStopMessage(result, reason)};
            GetNotifications().fatalError(stop_message.original, stop_message);
            return result;
        }
        } // no default case, so the compiler can warn about missing cases
        assert(false);
    };

    if (index_new.GetBlockHash() != snapshot_blockhash) {
        LogPrintf("[snapshot] supposed base block %s does not match the "
          "snapshot base block %s (height %d). Snapshot is not valid.\n",
          index_new.ToString(), snapshot_blockhash.ToString(), snapshot_base_height);
        handle_invalid_snapshot();
        return SnapshotCompletionResult::BASE_BLOCKHASH_MISMATCH;
    }

    assert(index_new.nHeight == snapshot_base_height);

    int curr_height = m_ibd_chainstate->m_chain.Height();

    assert(snapshot_base_height == curr_height);
    assert(this->IsUsable(m_snapshot_chainstate.get()));
    assert(this->GetAll().size() == 2);

    // A cleanup interrupted after merging the Evo state runs again: the
    // snapshot was validated before the merge, so it can no longer be rejected
    // with its records already in the background EvoDB.
    if (m_ibd_chainstate->m_evoDb.ReadPendingPromotion() == m_snapshot_chainstate->CoinsTip().GetBestBlock()) {
        LogPrintf("[snapshot] resuming the promotion of the validated snapshot beginning at %s\n",
                  snapshot_blockhash.ToString());
        m_ibd_chainstate->m_disabled = true;
        return SnapshotCompletionResult::SUCCESS;
    }

    CCoinsViewDB& ibd_coins_db = m_ibd_chainstate->CoinsDB();
    m_ibd_chainstate->ForceFlushStateToDisk();

    const auto& maybe_au_data = m_options.chainparams.AssumeutxoForHeight(curr_height);
    if (!maybe_au_data) {
        LogPrintf("[snapshot] assumeutxo data not found for height "
            "(%d) - refusing to validate snapshot\n", curr_height);
        handle_invalid_snapshot();
        return SnapshotCompletionResult::MISSING_CHAINPARAMS;
    }

    const AssumeutxoData& au_data = *maybe_au_data;
    std::optional<CCoinsStats> maybe_ibd_stats;
    LogPrintf("[snapshot] computing UTXO stats for background chainstate to validate "
        "snapshot - this could take a few minutes\n");
    try {
        maybe_ibd_stats = ComputeUTXOStats(
            CoinStatsHashType::HASH_SERIALIZED,
            &ibd_coins_db,
            m_blockman,
            [&interrupt = m_interrupt] { SnapshotUTXOHashBreakpoint(interrupt); });
    } catch (StopHashingException const&) {
        return SnapshotCompletionResult::STATS_FAILED;
    }

    // XXX note that this function is slow and will hold cs_main for potentially minutes.
    if (!maybe_ibd_stats) {
        LogPrintf("[snapshot] failed to generate stats for validation coins db\n");
        // While this isn't a problem with the snapshot per se, this condition
        // prevents us from validating the snapshot, so we should shut down and let the
        // user handle the issue manually.
        handle_invalid_snapshot();
        return SnapshotCompletionResult::STATS_FAILED;
    }
    const auto& ibd_stats = *maybe_ibd_stats;

    // Compare the background validation chainstate's UTXO set hash against the hard-coded
    // assumeutxo hash we expect.
    //
    // TODO: For belt-and-suspenders, we could cache the UTXO set
    // hash for the snapshot when it's loaded in its chainstate's leveldb. We could then
    // reference that here for an additional check.
    if (AssumeutxoHash{ibd_stats.hashSerialized} != au_data.hash_serialized) {
        LogPrintf("[snapshot] hash mismatch: actual=%s, expected=%s\n",
            ibd_stats.hashSerialized.ToString(),
            au_data.hash_serialized.ToString());
        handle_invalid_snapshot();
        return SnapshotCompletionResult::HASH_MISMATCH;
    }

    // Each chainstate's Evo best block follows its own coins tip; a difference
    // is this node's inconsistency, not the snapshot's. Evo state read from
    // such an inconsistency must not reject the snapshot.
    const uint256 snapshot_tip = m_snapshot_chainstate->CoinsTip().GetBestBlock();
    bool markers_match{false};
    try {
        markers_match = m_ibd_chainstate->m_evoDb.VerifyBestBlock(snapshot_blockhash) &&
                        m_snapshot_chainstate->m_evoDb.VerifyBestBlock(snapshot_tip);
    } catch (const std::exception& e) {
        return completion_failure(evo::EvoSectionFailure::LOCAL_CORRUPTION,
                                  strprintf("EvoDB best-block markers cannot be read: %s", e.what()));
    }
    if (!markers_match) {
        return completion_failure(evo::EvoSectionFailure::LOCAL_CORRUPTION,
                                  "EvoDB best-block markers do not match their chainstate tips");
    }

    // Rebuild the whole evo section from the state background validation
    // derived: it must be the pinned one, which the snapshot chainstate was
    // seeded from. Promotion relies on this check for every seeded record.
    const bool dip3_base{DeploymentActiveAt(index_new, GetConsensus(), Consensus::DEPLOYMENT_DIP0003)};
    const bool pinned{dip3_base || au_data.evo_hash != EvoSnapshotHash{uint256::ZERO}};
    if (pinned) {
        evo::EvoSnapshot rebuilt;
        std::string evo_error;
        evo::EvoSectionFailure failure{evo::EvoSectionFailure::INTERNAL_ERROR};
        bool built{false};
        auto& special_tx{m_ibd_chainstate->m_special_tx};
        try {
            built = evo::BuildEvoSnapshot(GetParams(), *this, special_tx.DeterministicMNManager(),
                                          special_tx.QuorumBlockProcessor(), special_tx.QuorumSnapshotManager(),
                                          *special_tx.m_cpoolman, *special_tx.m_mnhfman, &index_new, rebuilt, evo_error,
                                          &failure);
        } catch (const evo::LocalStateError& e) {
            evo_error = e.what();
            failure = evo::ClassifyEvoSectionError(e);
        } catch (const std::exception& e) {
            evo_error = e.what();
            failure = evo::ClassifyEvoSectionError(e);
        }
        if (!built) return completion_failure(failure, evo_error);
        if (EvoSnapshotHash{evo::GetEvoSnapshotHash(rebuilt)} != au_data.evo_hash) {
            return completion_failure(evo::EvoSectionFailure::DISAGREEMENT, "the rebuilt section's hash differs");
        }
    }

    LogPrintf("[snapshot] snapshot beginning at %s has been fully validated\n",
        snapshot_blockhash.ToString());

    m_ibd_chainstate->m_disabled = true;
    // What background validation derived reaches the snapshot chainstate only
    // when the next startup promotes it: until then a block the snapshot
    // chainstate stalled on stays out of reach.
    if (std::ranges::any_of(m_snapshot_chainstate->m_evo_stalls, [&](const auto& stall) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
            return m_snapshot_chainstate->FindEvoStall(stall.first) != nullptr;
        })) {
        LogPrintf("WARNING: snapshot validation completed; restart to resume from the validated chain\n");
    }
    this->MaybeRebalanceCaches();

    return SnapshotCompletionResult::SUCCESS;
}

Chainstate& ChainstateManager::ActiveChainstate() const
{
    LOCK(::cs_main);
    assert(m_active_chainstate);
    return *m_active_chainstate;
}

bool ChainstateManager::IsSnapshotActive() const
{
    LOCK(::cs_main);
    return m_snapshot_chainstate && m_active_chainstate == m_snapshot_chainstate.get();
}

bool ChainstateManager::IsSnapshotActiveAndUnvalidated() const
{
    LOCK(::cs_main);
    return m_snapshot_chainstate && m_active_chainstate == m_snapshot_chainstate.get() && !IsSnapshotValidated();
}

bool ChainstateManager::IsQuorumTypeEnabled(const Consensus::LLMQType llmqType,
                                            const CBlockIndex* pindexPrev,
                                            std::optional<bool> optDIP0024IsActive,
                                            std::optional<bool> optHaveDIP0024Quorums) const
{
    // A parentless block index (i.e. genesis) has no prior height at which any LLMQ type could
    // have activated, so nothing is enabled. This matches the behaviour before pindexPrev was
    // hardened to gsl::not_null, when DeploymentActiveAfter(nullptr, ...) simply returned false.
    if (pindexPrev == nullptr) {
        return false;
    }

    constexpr int TESTNET_LLMQ_25_67_ACTIVATION_HEIGHT = 847000;

    const bool fDIP0024IsActive{optDIP0024IsActive.value_or(
        DeploymentActiveAfter(pindexPrev, GetConsensus(), Consensus::DEPLOYMENT_DIP0024))};
    const bool fHaveDIP0024Quorums{
        optHaveDIP0024Quorums.value_or(pindexPrev->nHeight >= GetConsensus().DIP0024QuorumsHeight)};

    if (Consensus::IsBls24LLMQ(llmqType)) {
        // The quorums on BLS24-509 that take over a role run their DKGs from the activation of the
        // deployment on, a rotating type under the condition of the rotating types of BLS12-381.
        // A type without a role runs none: its DKG would cost what one of the curve costs and
        // serve nothing. pqai2 is an EHF deployment, whose state is read only for these types.
        if (!GetConsensus().HasBls24Role(llmqType) || !DeploymentEnabled(GetConsensus(), Consensus::DEPLOYMENT_PQAI2) ||
            !DeploymentActiveAfter(pindexPrev, *this, Consensus::DEPLOYMENT_PQAI2)) {
            return false;
        }
        const auto params{GetParams().GetLLMQ(llmqType)};
        return params && (!params->useRotation || fDIP0024IsActive);
    }
    // A type whose roles have all passed to quorums on BLS24-509 runs no further DKG. A decided switch implies
    // pqai2, so nothing of the deployment is read for a type of BLS12-381.
    if (GetConsensus().IsRetiredByBls24(llmqType) && IsBls24SigningActive(pindexPrev)) return false;

    switch (llmqType) {
    case Consensus::LLMQType::LLMQ_DEVNET:
        return true;
    case Consensus::LLMQType::LLMQ_50_60:
        return !fDIP0024IsActive || !fHaveDIP0024Quorums || GetParams().GetChainType() == ChainType::TESTNET ||
               GetParams().GetChainType() == ChainType::DEVNET;
    case Consensus::LLMQType::LLMQ_TEST_INSTANTSEND:
        return !fDIP0024IsActive || !fHaveDIP0024Quorums ||
               GetConsensus().llmqTypeDIP0024InstantSend == Consensus::LLMQType::LLMQ_TEST_INSTANTSEND;
    case Consensus::LLMQType::LLMQ_TEST:
    case Consensus::LLMQType::LLMQ_TEST_PLATFORM:
    case Consensus::LLMQType::LLMQ_400_60:
    case Consensus::LLMQType::LLMQ_400_85:
    case Consensus::LLMQType::LLMQ_DEVNET_PLATFORM:
        return true;

    case Consensus::LLMQType::LLMQ_TEST_V17: {
        return DeploymentActiveAfter(pindexPrev, /*chainman=*/*this, Consensus::DEPLOYMENT_TESTDUMMY);
    }
    case Consensus::LLMQType::LLMQ_100_67:
        return DeploymentActiveAfter(pindexPrev, GetConsensus(), Consensus::DEPLOYMENT_DIP0020);

    case Consensus::LLMQType::LLMQ_60_75:
    case Consensus::LLMQType::LLMQ_DEVNET_DIP0024:
    case Consensus::LLMQType::LLMQ_TEST_DIP0024: {
        return fDIP0024IsActive;
    }
    // TODO: remove it in case of testnet reset
    case Consensus::LLMQType::LLMQ_25_67:
        return pindexPrev->nHeight >= TESTNET_LLMQ_25_67_ACTIVATION_HEIGHT;

    default:
        throw std::runtime_error(strprintf("%s: Unknown LLMQ type %d", __func__, std23::to_underlying(llmqType)));
    }

    // Something wrong with conditions above, they are not consistent
    assert(false);
}

void ChainstateManager::NoteBls24SigningAtTip(const CBlockIndex* tip) const
{
    m_bls24_signing_at_tip = IsBls24SigningActive(tip);
    bool active{false};
    try {
        active = tip != nullptr && DeploymentEnabled(GetConsensus(), Consensus::DEPLOYMENT_PQAI2) &&
                 DeploymentActiveAfter(tip, *this, Consensus::DEPLOYMENT_PQAI2);
    } catch (const evo::LocalStateError&) {
        // The signal record of a snapshot's tip that is not read yet: until it is, the operators sign as before pqai2
    } catch (const std::runtime_error&) {
    }
    m_bls24_active_at_tip = active || m_bls24_signing_at_tip;
}

bool ChainstateManager::IsBls24SigningActive(const CBlockIndex* pindexPrev) const
{
    return pindexPrev != nullptr && IsBls24SigningActiveAtHeight(pindexPrev, pindexPrev->nHeight + 1);
}

bool ChainstateManager::IsBls24SigningActiveAtHeight(const CBlockIndex* known, int height) const
{
    if (known == nullptr || height <= 0) return false;
    const int switch_height{Bls24SwitchHeight(known)};
    return switch_height != 0 && height >= switch_height;
}

int ChainstateManager::Bls24SwitchHeight(const CBlockIndex* known) const
{
    if (known == nullptr || !DeploymentEnabled(GetConsensus(), Consensus::DEPLOYMENT_PQAI2)) return 0;
    return m_bls24_decisions.SwitchHeight(*known);
}

int ChainstateManager::InstantSendSwitchHeight(const CBlockIndex* known) const
{
    if (GetConsensus().llmqTypeDIP0024InstantSendBls24 == Consensus::LLMQType::LLMQ_NONE) return 0;
    return Bls24SwitchHeight(known);
}

static const std::string DB_BLS24_DECISION{"bls24_decision"};

bool ChainstateManager::RecordBls24Decision(const CBlockIndex& index, int switch_height) const
{
    const int decided_at{switch_height - GetConsensus().nBls24SwitchWindow};
    if (switch_height <= 0 || decided_at <= 0 || index.nHeight < decided_at) return true;
    const CBlockIndex* decision{index.GetAncestor(decided_at)};
    if (decision == nullptr || m_bls24_decisions.Has(decision)) return true;
    {
        // On disk before it is an answer in memory: what cannot be kept is not acted on
        LOCK(::cs_main);
        if (m_blockman.m_block_tree_db != nullptr) {
            bool written{false};
            try {
                written = m_options.bls24_test_fault != "write" &&
                          m_blockman.m_block_tree_db->Write(std::make_pair(DB_BLS24_DECISION, decision->GetBlockHash()),
                                                            switch_height, /*fSync=*/true);
            } catch (const dbwrapper_error& e) {
                LogError("%s: %s\n", __func__, e.what());
            }
            if (!written) return false;
        }
    }
    if (m_bls24_decisions.Add(decision, switch_height)) {
        LogPrintf("Block %s at height %d decided the switch to the quorums on BLS24-509 at height %d\n",
                  decision->GetBlockHash().ToString(), decision->nHeight, switch_height);
    }
    return true;
}

bool ChainstateManager::RecordBls24Decision(const CBlockIndex& index, const CBlock& block) const
{
    const auto& consensus{GetConsensus()};
    // Only the block that decides is looked at: it is at a decision height
    if (!DeploymentEnabled(consensus, Consensus::DEPLOYMENT_PQAI2) || index.nHeight % consensus.nBls24SwitchWindow != 0 ||
        block.vtx.empty() || block.vtx[0]->nType != TRANSACTION_COINBASE) {
        return true;
    }
    const auto cbtx{GetTxPayload<CCbTx>(*block.vtx[0])};
    if (!cbtx || cbtx->nVersion < CCbTx::Version::CLSIG_SCHEME) return true;
    if (cbtx->bls24SwitchHeight == static_cast<uint32_t>(index.nHeight + consensus.nBls24SwitchWindow)) {
        return RecordBls24Decision(index, static_cast<int>(cbtx->bls24SwitchHeight));
    }
    return true;
}

bool ChainstateManager::LoadBls24Decisions()
{
    AssertLockHeld(::cs_main);
    if (!DeploymentEnabled(GetConsensus(), Consensus::DEPLOYMENT_PQAI2) || m_blockman.m_block_tree_db == nullptr) return true;
    const std::unique_ptr<CDBIterator> it{m_blockman.m_block_tree_db->NewIterator()};
    for (it->Seek(std::make_pair(DB_BLS24_DECISION, uint256{})); it->Valid(); it->Next()) {
        std::pair<std::string, uint256> key;
        int switch_height{0};
        if (!it->GetKey(key) || key.first != DB_BLS24_DECISION) break;
        if (m_options.bls24_test_fault == "lost") continue;
        // A block that is not in the index is on no chain this node follows
        const CBlockIndex* decision{m_blockman.LookupBlockIndex(key.second)};
        if (decision == nullptr) continue;
        if (m_options.bls24_test_fault == "unreadable" || !it->GetValue(switch_height) ||
            switch_height != decision->nHeight + GetConsensus().nBls24SwitchWindow) {
            LogError("The record of the switch to BLS24-509 that block %s decided cannot be read\n", key.second.ToString());
            return false;
        }
        m_bls24_decisions.Add(decision, switch_height);
    }
    return true;
}

bool ChainstateManager::CheckBls24Decisions(const Chainstate& chainstate, bilingual_str& error) const
{
    AssertLockHeld(::cs_main);
    const CBlockIndex* tip{chainstate.m_chain.Tip()};
    if (!DeploymentEnabled(GetConsensus(), Consensus::DEPLOYMENT_PQAI2) || tip == nullptr) return true;
    CBlock block;
    // Without the block of the tip there is nothing to compare with
    if (!(tip->nStatus & BLOCK_HAVE_DATA) || !m_blockman.ReadBlockFromDisk(block, *tip) || block.vtx.empty()) return true;
    // A coinbase from before DIP3 has no payload, and names no switch
    const auto cbtx{GetTxPayload<CCbTx>(*block.vtx[0], /*assert_type=*/false)};
    const int named{cbtx && cbtx->nVersion >= CCbTx::Version::CLSIG_SCHEME ? static_cast<int>(cbtx->bls24SwitchHeight) : 0};
    const int recorded{Bls24SwitchHeight(tip)};
    if (named == recorded) return true;
    LogError("The coinbase of the tip %s at height %d names the switch to BLS24-509 at height %d, the records of this node %d\n",
             tip->GetBlockHash().ToString(), tip->nHeight, named, recorded);
    error = _("The record of the switch to BLS24-509 does not match the block chain. You need to rebuild the database using -reindex.");
    return false;
}

void ChainstateManager::MaybeRebalanceCaches()
{
    AssertLockHeld(::cs_main);
    bool ibd_usable = this->IsUsable(m_ibd_chainstate.get());
    bool snapshot_usable = this->IsUsable(m_snapshot_chainstate.get());
    assert(ibd_usable || snapshot_usable);

    if (ibd_usable && !snapshot_usable) {
        LogPrintf("[snapshot] allocating all cache to the IBD chainstate\n");
        // Allocate everything to the IBD chainstate.
        m_ibd_chainstate->ResizeCoinsCaches(m_total_coinstip_cache, m_total_coinsdb_cache);
    }
    else if (snapshot_usable && !ibd_usable) {
        // If background validation has completed and snapshot is our active chain...
        LogPrintf("[snapshot] allocating all cache to the snapshot chainstate\n");
        // Allocate everything to the snapshot chainstate.
        m_snapshot_chainstate->ResizeCoinsCaches(m_total_coinstip_cache, m_total_coinsdb_cache);
    }
    else if (ibd_usable && snapshot_usable) {
        // If both chainstates exist, determine who needs more cache based on IBD status.
        //
        // Note: shrink caches first so that we don't inadvertently overwhelm available memory.
        if (IsInitialBlockDownload()) {
            m_ibd_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.05, m_total_coinsdb_cache * 0.05);
            m_snapshot_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.95, m_total_coinsdb_cache * 0.95);
        } else {
            m_snapshot_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.05, m_total_coinsdb_cache * 0.05);
            m_ibd_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.95, m_total_coinsdb_cache * 0.95);
        }
    }
}

void ChainstateManager::ResetChainstates()
{
    SetActiveChainstate(nullptr);
    RouteEHFSignals(nullptr, nullptr);
    m_ibd_chainstate.reset();
    m_snapshot_chainstate.reset();
}

void ChainstateManager::CloseEvoState()
{
    AssertLockHeld(::cs_main);
    m_active_evo = nullptr;
    RouteEHFSignals(nullptr, nullptr);
    // A disabled chainstate, which GetAll() skips, still runs its Evo threads.
    for (Chainstate* chainstate : {m_ibd_chainstate.get(), m_snapshot_chainstate.get()}) {
        if (chainstate) chainstate->m_evo.reset();
    }
}

/**
 * Apply default chain params to nullopt members.
 * This helps to avoid coding errors around the accidental use of the compare
 * operators that accept nullopt, thus ignoring the intended default value.
 */
static ChainstateManager::Options&& Flatten(ChainstateManager::Options&& opts)
{
    if (!opts.check_block_index.has_value()) opts.check_block_index = opts.chainparams.DefaultConsistencyChecks();
    if (!opts.minimum_chain_work.has_value()) opts.minimum_chain_work = UintToArith256(opts.chainparams.GetConsensus().nMinimumChainWork);
    if (!opts.assumed_valid_block.has_value()) opts.assumed_valid_block = opts.chainparams.GetConsensus().defaultAssumeValid;
    return std::move(opts);
}

ChainstateManager::ChainstateManager(const util::SignalInterrupt& interrupt, Options options, node::BlockManager::Options blockman_options)
    : m_script_check_queue{/*batch_size=*/128, options.worker_threads_num},
      m_interrupt{interrupt},
      m_options{Flatten(std::move(options))},
      m_blockman{interrupt, std::move(blockman_options)}
{
    AbstractEHFManager::SetInstance(&m_ehf_router);
    // The chain this process validates decides how what it reads is read, whoever made its parameters
    bls24::SetEnabled(GetConsensus().HasBls24Quorums());
}

ChainstateManager::~ChainstateManager()
{
    LOCK(::cs_main);

    // The Evo state's threads read the block index, which m_blockman destroys
    // before the chainstates.
    CloseEvoState();
    m_versionbitscache.Clear();
    AbstractEHFManager::ClearInstance(&m_ehf_router);
}

bool IsBIP30Repeat(const CBlockIndex& block_index)
{
    // Dash blockchain does not have any BIP30 violations
    return false;
}

bool IsBIP30Unspendable(const CBlockIndex& block_index)
{
    // Dash blockchain does not have any BIP30 violations
    return false;
}

bool AdaptiveBlockSizeInForce(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    const Consensus::Params& consensus{chainman.GetConsensus()};
    if (!consensus.AdaptiveBlockSizeCanActivate()) return false;
    // The state travels in the fields after those of coinbase payload version 4
    return DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_PQAI) &&
           DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_V20) &&
           DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_V24);
}

bool IsPqmnActiveAfter(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    // Where pqai cannot activate no version bit state is computed for it, so that a chain
    // without it does what it always did
    return chainman.GetConsensus().PqmnCanActivate() && DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_PQAI);
}

std::optional<Consensus::PqmnSchedule> PqmnScheduleAfter(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    if (!IsPqmnActiveAfter(pindexPrev, chainman)) return std::nullopt;
    const Consensus::Params& params{chainman.GetConsensus()};
    return params.PqmnScheduleFrom(
        chainman.VersionBitsCacheFor(pindexPrev).StateSinceHeight(pindexPrev, params, Consensus::DEPLOYMENT_PQAI));
}

SpecialTxRules GetSpecialTxRules(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    const bool bls24_enabled{DeploymentEnabled(chainman.GetConsensus(), Consensus::DEPLOYMENT_PQAI2) &&
                             DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_PQAI2)};
    const int height{pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1};
    const auto schedule{PqmnScheduleAfter(pindexPrev, chainman)};
    const pqsig::PQState pq_state{WITH_LOCK(::cs_main, return GetPQState(pindexPrev, chainman))};
    return SpecialTxRules{
        .v24 = DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_V24),
        .evo_shares = DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_EVO_SHARES),
        .ipv4_optional = DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_IPV4_OPTIONAL),
        .ehf_recent_quorum = DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_PQAI),
        .adaptive_blocksize = AdaptiveBlockSizeInForce(pindexPrev, chainman),
        .bls_scheme = BLSSchemeAfter(pindexPrev, chainman.GetConsensus()),
        .pq_mn_payouts = pqsig::MasternodePayoutsAllowed(pq_state, height, chainman.GetConsensus()),
        .ecdsa_frozen = pq_state.freeze_active,
        .bls24 = bls24_enabled,
        .bls24_signing = bls24_enabled && chainman.IsBls24SigningActive(pindexPrev),
        .pqmn = schedule.has_value(),
        .pqmn_keys_required = schedule && schedule->KeysRequiredAt(height),
    };
}

std::optional<Consensus::BlockSizeState> GetBlockSizeState(const CBlockIndex* pindexPrev, const Chainstate& chainstate)
{
    return chainstate.m_special_tx.GetBlockSizeState(pindexPrev, GetSpecialTxRules(pindexPrev, chainstate.m_chainman));
}

uint64_t GetBlockSizeLimit(const CBlockIndex* pindexPrev, const Chainstate& chainstate)
{
    if (const auto state{GetBlockSizeState(pindexPrev, chainstate)}) return Consensus::BlockSizeLimit(*state);
    return MaxBlockSize(DeploymentActiveAfter(pindexPrev, chainstate.m_chainman, Consensus::DEPLOYMENT_DIP0001));
}

[[nodiscard]] uint16_t DeploymentToProtxVersion(gsl::not_null<const CBlockIndex*> pindexPrev,
                                                const ChainstateManager& chainman, std::optional<bool> is_basic_override)
{
    return ProTxVersion::GetMax(
        is_basic_override ? *is_basic_override
                          : DeploymentActiveAfter(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_V19),
        DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_V24));
}

bool ChainstateManager::DetectSnapshotChainstate(bilingual_str& error)
{
    assert(!m_snapshot_chainstate);
    std::optional<fs::path> path = node::FindSnapshotChainstateDir(m_options.datadir);
    if (!path) {
        return true;
    }
    std::optional<uint256> base_blockhash = node::ReadSnapshotBaseBlockhash(*path);
    if (!base_blockhash) {
        return true;
    }
    LogPrintf("[snapshot] detected active snapshot chainstate (%s) - loading\n",
        fs::PathToString(*path));

    if (!fs::exists(node::SnapshotEvoDir(m_options.datadir))) {
        LogPrintf("[snapshot] snapshot Evo state is missing for base block %s\n", base_blockhash->ToString());
        error = _("Snapshot chainstate Evo state is missing. Reindex is required.");
        return false;
    }
    this->ActivateExistingSnapshot(*base_blockhash);
    return true;
}

Chainstate& ChainstateManager::ActivateExistingSnapshot(uint256 base_blockhash)
{
    assert(!m_snapshot_chainstate);
    m_snapshot_chainstate = std::make_unique<Chainstate>(
        nullptr, m_blockman, *this,
        m_make_evo_chainstate(node::SnapshotEvoDir(m_options.datadir), base_blockhash, /*wipe=*/false),
        this->ActiveChainstate().m_chainlocks,
        this->ActiveChainstate().m_isman,
        base_blockhash);
    LogPrintf("[snapshot] switching active chainstate to %s\n", m_snapshot_chainstate->ToString());

    // Only the active chainstate keeps the mempool: the background chainstate
    // connects historical blocks and must not touch mempool state built on the
    // snapshot tip (e.g. removeExpiredAssetUnlock with a lower height).
    // Mempool is empty at this point because we're still in IBD.
    if (m_active_chainstate->m_mempool) {
        Assert(m_active_chainstate->m_mempool->size() == 0);
    }
    Assert(!m_snapshot_chainstate->m_mempool);
    m_snapshot_chainstate->m_mempool = m_active_chainstate->m_mempool;
    m_active_chainstate->m_mempool = nullptr;
    if (m_snapshot_chainstate->m_mempool) {
        m_snapshot_chainstate->m_mempool->SetDeterministicMNManager(m_snapshot_chainstate->Evo().dmnman.get());
    }
    SetActiveChainstate(m_snapshot_chainstate.get());
    return *m_snapshot_chainstate;
}

static fs::path GetSnapshotCoinsDBPath(Chainstate& cs) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);
    // Should never be called on a non-snapshot chainstate.
    assert(cs.m_from_snapshot_blockhash);
    auto storage_path_maybe = cs.CoinsDB().StoragePath();
    // Should never be called with a non-existent storage path.
    assert(storage_path_maybe);
    return *storage_path_maybe;
}

util::Result<void> Chainstate::InvalidateCoinsDBOnDisk()
{
    fs::path snapshot_datadir = GetSnapshotCoinsDBPath(*this);

    // Coins views no longer usable.
    m_coins_views.reset();

    fs::path invalid_path{snapshot_datadir};
    invalid_path += node::SNAPSHOT_INVALID_SUFFIX;
    std::string dbpath = fs::PathToString(snapshot_datadir);
    std::string target = fs::PathToString(invalid_path);
    LogPrintf("[snapshot] renaming snapshot datadir %s to %s\n", dbpath, target);

    // The invalid snapshot datadir is simply moved and not deleted because we may
    // want to do forensics later during issue investigation. The user is instructed
    // accordingly in MaybeCompleteSnapshotValidation().
    try {
        RenameDurably(snapshot_datadir, invalid_path);
    } catch (const fs::filesystem_error& e) {
        auto src_str = fs::PathToString(snapshot_datadir);
        auto dest_str = fs::PathToString(invalid_path);

        LogPrintf("%s: error renaming file '%s' -> '%s': %s\n",
                __func__, src_str, dest_str, e.what());
        return util::Error{strprintf(_(
            "Rename of '%s' -> '%s' failed. "
            "You should resolve this by manually moving or deleting the invalid "
            "snapshot directory %s, otherwise you will encounter the same error again "
            "on the next startup."),
            src_str, dest_str, src_str)};
    }
    return {};
}

ChainstateRole Chainstate::GetRole() const
{
    if (m_chainman.GetAll().size() <= 1) {
        return ChainstateRole::NORMAL;
    }
    return (this != &m_chainman.ActiveChainstate()) ?
               ChainstateRole::BACKGROUND :
               ChainstateRole::ASSUMEDVALID;
}

const CBlockIndex* ChainstateManager::GetSnapshotBaseBlock() const
{
    return m_active_chainstate ? m_active_chainstate->SnapshotBase() : nullptr;
}

std::optional<int> ChainstateManager::GetSnapshotBaseHeight() const
{
    const CBlockIndex* base = this->GetSnapshotBaseBlock();
    return base ? std::make_optional(base->nHeight) : std::nullopt;
}

void ChainstateManager::RecalculateBestHeader()
{
    AssertLockHeld(cs_main);
    m_best_header = ActiveChain().Tip();
    // Dash: a ChainLock conflict is marked on the blocks that were connected,
    // not on every header building on them, so a candidate's ancestors are
    // checked as well.
    constexpr auto excluded_flags{BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK};
    const auto usable = [&](const CBlockIndex* block) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        for (; block && !ActiveChain().Contains(block); block = block->pprev) {
            if (block->nStatus & excluded_flags) return false;
        }
        return true;
    };
    for (auto& entry : m_blockman.m_block_index) {
        if (m_best_header->nChainWork < entry.second.nChainWork && usable(&entry.second)) {
            m_best_header = &entry.second;
        }
    }
}

bool ChainstateManager::ValidatedSnapshotCleanup()
{
    AssertLockHeld(::cs_main);
    auto get_storage_path = [](auto& chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) -> std::optional<fs::path> {
        if (!(chainstate && chainstate->HasCoinsViews())) {
            return {};
        }
        return chainstate->CoinsDB().StoragePath();
    };
    std::optional<fs::path> ibd_chainstate_path_maybe = get_storage_path(m_ibd_chainstate);
    std::optional<fs::path> snapshot_chainstate_path_maybe = get_storage_path(m_snapshot_chainstate);

    if (!this->IsSnapshotValidated()) {
        // No need to clean up.
        return false;
    }
    // If either path doesn't exist, that means at least one of the chainstates
    // is in-memory, in which case we can't do on-disk cleanup. You'd better be
    // in a unittest!
    if (!ibd_chainstate_path_maybe || !snapshot_chainstate_path_maybe) {
        LogPrintf("[snapshot] snapshot chainstate cleanup cannot happen with "
                  "in-memory chainstates. You are testing, right?\n");
        return false;
    }

    const auto& snapshot_chainstate_path = *snapshot_chainstate_path_maybe;
    const auto& ibd_chainstate_path = *ibd_chainstate_path_maybe;

    // The snapshot chainstate's Evo records join the background chainstate's
    // EvoDB, which the snapshot chainstate keeps using once its coins
    // directory has replaced the background one. The promotion stays pending
    // until LoadChainstate() finds the renames done.
    const uint256 snapshot_tip = m_snapshot_chainstate->CoinsTip().GetBestBlock();
    // The snapshot chainstate numbered its masternodes as the snapshot did.
    const CBlockIndex* base{Assert(m_snapshot_chainstate->SnapshotBase())};
    bool merged{false};
    try {
        merged = m_snapshot_chainstate->Evo().dmnman->AdoptNumbering(m_blockman, m_ibd_chainstate->Evo().dmnman->GetListForBlock(base)) &&
                 m_ibd_chainstate->m_evoDb.MergeSnapshot(m_snapshot_chainstate->m_evoDb, snapshot_tip);
    } catch (const std::exception& e) {
        LogPrintf("[snapshot] cannot read the masternode list at the snapshot base: %s\n", e.what());
    }
    if (!merged) {
        LogPrintf("[snapshot] failed to merge the snapshot chainstate's Evo state\n");
        return false;
    }

    // Since we're going to be moving around the underlying leveldb filesystem content
    // for each chainstate, make sure that the chainstates (and their constituent
    // CoinsViews members) have been destructed first.
    //
    // The caller of this method will be responsible for reinitializing chainstates
    // if they want to continue operation.
    this->ResetChainstates();

    // No chainstates should be considered usable.
    assert(this->GetAll().size() == 0);

    LogPrintf("[snapshot] deleting background chainstate directory (now unnecessary) (%s)\n",
              fs::PathToString(ibd_chainstate_path));

    fs::path tmp_old{ibd_chainstate_path};
    tmp_old += node::SNAPSHOT_TODELETE_SUFFIX;

    auto rename_failed_abort = [this](
                                   fs::path p_old,
                                   fs::path p_new,
                                   const fs::filesystem_error& err) {
        LogPrintf("Error renaming path (%s) -> (%s): %s\n",
                  fs::PathToString(p_old), fs::PathToString(p_new), err.what());
        GetNotifications().fatalError(strprintf(
            "Rename of '%s' -> '%s' failed. "
            "Cannot clean up the background chainstate leveldb directory.",
            fs::PathToString(p_old), fs::PathToString(p_new)));
    };

    try {
        RenameDurably(ibd_chainstate_path, tmp_old);
    } catch (const fs::filesystem_error& e) {
        rename_failed_abort(ibd_chainstate_path, tmp_old, e);
        throw;
    }

    LogPrintf("[snapshot] moving snapshot chainstate (%s) to "
              "default chainstate directory (%s)\n",
              fs::PathToString(snapshot_chainstate_path), fs::PathToString(ibd_chainstate_path));

    try {
        RenameDurably(snapshot_chainstate_path, ibd_chainstate_path);
    } catch (const fs::filesystem_error& e) {
        rename_failed_abort(snapshot_chainstate_path, ibd_chainstate_path, e);
        throw;
    }

    if (!DeleteCoinsDBFromDisk(tmp_old, /*is_snapshot=*/false)) {
        // No need to FatalError because once the unneeded bg chainstate data is
        // moved, it will not interfere with subsequent initialization.
        LogPrintf("Deletion of %s failed. Please remove it manually, as the "
                  "directory is now unnecessary.\n",
                  fs::PathToString(tmp_old));
    } else {
        LogPrintf("[snapshot] deleted background chainstate directory (%s)\n",
                  fs::PathToString(ibd_chainstate_path));
    }
    return true;
}

Chainstate& ChainstateManager::GetChainstateForIndexing()
{
    // We can't always return `m_ibd_chainstate` because after background validation
    // has completed, `m_snapshot_chainstate == m_active_chainstate`, but it can be
    // indexed.
    return (this->GetAll().size() > 1) ? *m_ibd_chainstate : *m_active_chainstate;
}

std::pair<int, int> ChainstateManager::GetPruneRange(const Chainstate& chainstate, int last_height_can_prune)
{
    if (chainstate.m_chain.Height() <= 0) {
        return {0, 0};
    }
    int prune_start{0};

    if (this->GetAll().size() > 1 && m_snapshot_chainstate.get() == &chainstate) {
        // Leave the blocks in the background IBD chain alone if we're pruning
        // the snapshot chain.
        prune_start = *Assert(GetSnapshotBaseHeight()) + 1;
    }

    int max_prune = std::max<int>(
        0, chainstate.m_chain.Height() - GetParams().MinBlocksToKeep());

    // last block to prune is the lesser of (caller-specified height, MinBlocksToKeep() from the tip)
    //
    // While you might be tempted to prune the background chainstate more
    // aggressively (i.e. fewer MinBlocksToKeep()), this won't work with index
    // building - specifically blockfilterindex requires undo data, and if
    // we don't maintain this trailing window, we hit indexing failures.
    int prune_end = std::min(last_height_can_prune, max_prune);

    return {prune_start, prune_end};
}
