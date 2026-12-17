// Copyright (c) 2023-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/creditpool.h>

#include <evo/assetlocktx.h>
#include <evo/cbtx.h>
#include <evo/evodb.h>
#include <evo/snapshot_types.h>
#include <evo/specialtx.h>

#include <chain.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <gsl/pointers.h>
#include <kernel/notifications_interface.h>
#include <logging.h>
#include <masternode/payments.h>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <saltedhasher.h>
#include <script/script.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <unordered_lru_cache.h>
#include <util/check.h>
#include <util/overflow.h>
#include <util/ranges_set.h>
#include <util/result.h>
#include <util/translation.h>
#include <validation.h>

#include <algorithm>
#include <exception>
#include <memory>
#include <stack>
#include <stdexcept>
#include <utility>

static const std::string DB_CREDITPOOL_SNAPSHOT = "cpm_S";
// Window entries carried by an assumeutxo snapshot, for blocks at or below its
// base. Written only into a snapshot chainstate's EvoDB.
static const std::string DB_CREDITPOOL_HISTORY = "cpm_H";

static bool GetDataFromUnlockTx(const CTransaction& tx, CAmount& toUnlock, uint64_t& index, TxValidationState& state)
{
    const auto opt_assetUnlockTx = GetTxPayload<CAssetUnlockPayload>(tx);
    if (!opt_assetUnlockTx.has_value()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "failed-creditpool-unlock-payload");
    }

    index = opt_assetUnlockTx->getIndex();
    toUnlock = opt_assetUnlockTx->getFee();
    for (const CTxOut& txout : tx.vout) {
        if (!MoneyRange(txout.nValue)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "failed-creditpool-unlock-txout-outofrange");
        }
        const auto total = CheckedAdd(toUnlock, txout.nValue);
        if (!total) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "failed-creditpool-unlock-overflow");
        }
        toUnlock = *total;
    }
    return true;
}

namespace {
struct CreditPoolDataPerBlock {
    CAmount credit_pool{0};
    CAmount unlocked{0};
    std::unordered_set<uint64_t> indexes;
};
} // anonymous namespace

static GlobalMutex cache_mutex;
static Uint256LruHashMap<CreditPoolDataPerBlock>& BlockDataCache() EXCLUSIVE_LOCKS_REQUIRED(cache_mutex)
{
    static Uint256LruHashMap<CreditPoolDataPerBlock> cache{static_cast<size_t>(Params().CreditPoolPeriodBlocks()) * 2};
    return cache;
}

// it throws exception if anything went wrong
static std::optional<CreditPoolDataPerBlock> ReadCreditData(const CBlock& block, int height)
{
    CreditPoolDataPerBlock blockData;

    if (block.vtx.empty() || block.vtx[0]->vExtraPayload.empty() || !block.vtx[0]->IsSpecialTxVersion()) {
        LogPrintf("%s: ERROR: empty CbTx for CreditPool at height=%d\n", __func__, height);
        return std::nullopt;
    }


    if (const auto opt_cbTx = GetTxPayload<CCbTx>(block.vtx[0]->vExtraPayload); opt_cbTx) {
        blockData.credit_pool = opt_cbTx->creditPoolBalance;
    } else {
        LogPrintf("%s: WARNING: No valid CbTx at height=%d\n", __func__, height);
        return std::nullopt;
    }
    for (const CTransactionRef& tx : block.vtx) {
        if (!tx->IsSpecialTxVersion() || tx->nType != TRANSACTION_ASSET_UNLOCK) continue;

        CAmount unlocked{0};
        TxValidationState tx_state;
        uint64_t index{0};
        if (!GetDataFromUnlockTx(*tx, unlocked, index, tx_state)) {
            throw std::runtime_error(strprintf("%s: GetDataFromUnlockTx failed: %s", __func__, tx_state.ToString()));
        }
        blockData.unlocked += unlocked;
        blockData.indexes.insert(index);
    }

    return blockData;
}

// it throws exception if anything went wrong
static std::optional<CreditPoolDataPerBlock> GetCreditDataFromBlock(const gsl::not_null<const CBlockIndex*> block_index,
                                                                    const node::BlockManager& blockman,
                                                                    const Consensus::Params& consensusParams)
{
    // There's no CbTx before DIP0003 activation
    if (!DeploymentActiveAt(*block_index, consensusParams, Consensus::DEPLOYMENT_DIP0003)) {
        return std::nullopt;
    }

    CreditPoolDataPerBlock blockData;
    if (LOCK(cache_mutex); BlockDataCache().get(block_index->GetBlockHash(), blockData)) {
        return blockData;
    }

    // A body this node does not have (pruned, or below an unvalidated snapshot
    // base), or has but cannot read, is a local state error, never the block's
    // fault.
    const auto [have_data, block_pos]{WITH_LOCK(::cs_main, return std::make_pair(
        (block_index->nStatus & BLOCK_HAVE_DATA) != 0, block_index->GetBlockPos()))};
    if (!have_data) {
        throw BlockDataUnavailableError("failed-getcbforblock-read");
    }
    CBlock block;
    if (blockman.ReadBlockFromDisk(block, block_pos) != block_index->GetBlockHash()) {
        throw BlockDataReadError("failed-getcbforblock-read");
    }

    const std::optional<CreditPoolDataPerBlock> opt_block_data{ReadCreditData(block, block_index->nHeight)};
    if (opt_block_data) {
        LOCK(cache_mutex);
        BlockDataCache().insert(block_index->GetBlockHash(), *opt_block_data);
    }
    return opt_block_data;
}

void CCreditPoolManager::CacheBlockData(const CBlock& block, const gsl::not_null<const CBlockIndex*> block_index)
{
    if (!DeploymentActiveAt(*block_index, m_chainman.GetConsensus(), Consensus::DEPLOYMENT_DIP0003)) {
        return;
    }
    if (const std::optional<CreditPoolDataPerBlock> opt_block_data{ReadCreditData(block, block_index->nHeight)}) {
        LOCK(::cache_mutex);
        BlockDataCache().insert(block_index->GetBlockHash(), *opt_block_data);
    }
}

std::string CCreditPool::ToString() const
{
    return strprintf("CCreditPool(locked=%lld, currentLimit=%lld)",
            locked, currentLimit);
}

std::optional<CCreditPool> CCreditPoolManager::GetFromCache(const CBlockIndex& block_index)
{
    if (!DeploymentActiveAt(block_index, m_chainman.GetConsensus(), Consensus::DEPLOYMENT_V20)) return CCreditPool{};

    const uint256 block_hash = block_index.GetBlockHash();
    CCreditPool pool;
    if (WITH_LOCK(cache_mutex, return creditPoolCache.get(block_hash, pool))) {
        // The pool may have been constructed, and cached, outside a block-scoped transaction
        // (mempool acceptance, template creation, RPC), where its snapshot cannot be written.
        // Persist it from the first transaction-scoped lookup instead, or the snapshot would be
        // lost for good: block connection only sees the cache hit and never constructs it again.
        MaybeWriteSnapshot(block_hash, block_index.nHeight, pool);
        return pool;
    }
    // A snapshot base carries its full pool at whatever height the base has.
    if (block_index.nHeight % DISK_SNAPSHOT_PERIOD == 0 || block_index.nHeight == m_origin.SnapshotBaseHeight()) {
        if (evoDb.Read(std::make_pair(DB_CREDITPOOL_SNAPSHOT, block_hash), pool)) {
            LOCK(cache_mutex);
            creditPoolCache.insert(block_hash, pool);
            return pool;
        }
    }
    return std::nullopt;
}

void CCreditPoolManager::MaybeWriteSnapshot(const uint256& block_hash, int height, const CCreditPool& pool)
{
    // The disk snapshot is an optimization; skip it outside a block-scoped EvoDB transaction
    // (e.g. a pool constructed on a cold cache during mempool acceptance or template creation),
    // where the write would never be committed and would trip the clean-transaction assertion
    // at the next root commit. GetFromCache() writes it once a transaction-scoped lookup hits
    // the cached pool.
    if (height % DISK_SNAPSHOT_PERIOD != 0 || !evoDb.HasActiveTransaction()) return;
    if (!evoDb.WriteDerived(std::make_pair(DB_CREDITPOOL_SNAPSHOT, block_hash), pool)) {
        // A mismatch is local EvoDB corruption, not a statement about the
        // block. Abort here: some callers (miner, RPC) never pass through a
        // validation-state catch, and the block-connect catches must not
        // translate this into a consensus rejection.
        const std::string msg = strprintf("CCreditPoolManager::%s -- EvoDB credit pool mismatch for block %s", __func__,
                                          block_hash.ToString());
        m_chainman.GetNotifications().fatalError(Untranslated(msg));
        throw EvoDbInconsistencyError(msg);
    }
}

void CCreditPoolManager::AddToCache(const uint256& block_hash, int height, const CCreditPool& pool)
{
    MaybeWriteSnapshot(block_hash, height, pool);
    LOCK(cache_mutex);
    creditPoolCache.insert(block_hash, pool);
}

CCreditPool CCreditPoolManager::ConstructCreditPool(const gsl::not_null<const CBlockIndex*> block_index, CCreditPool prev)
{
    std::optional<CreditPoolDataPerBlock> opt_block_data = GetCreditDataFromBlock(block_index, m_chainman.m_blockman, m_chainman.GetConsensus());
    if (!opt_block_data) {
        // If reading of previous block is not successfully, but
        // prev contains credit pool related data, something strange happened
        if (prev.locked != 0) {
            throw std::runtime_error(strprintf("Failed to create CreditPool but previous block has value"));
        }
        if (!prev.indexes.IsEmpty()) {
            throw std::runtime_error(
                strprintf("Failed to create CreditPool but asset unlock transactions already mined"));
        }
        CCreditPool emptyPool;
        AddToCache(block_index->GetBlockHash(), block_index->nHeight, emptyPool);
        return emptyPool;
    }
    const CreditPoolDataPerBlock& blockData{*opt_block_data};

    // We use here sliding window with Params().CreditPoolPeriodBlocks to determine
    // current limits for asset unlock transactions.
    // Indexes should not be duplicated since genesis block, but the Unlock Amount
    // of withdrawal transaction is limited only by this window
    CRangesSet indexes{std::move(prev.indexes)};
    if (std::any_of(blockData.indexes.begin(), blockData.indexes.end(), [&](const uint64_t index) { return !indexes.Add(index); })) {
        throw std::runtime_error(strprintf("%s: failed-getcreditpool-index-duplicated", __func__));
    }

    const CBlockIndex* distant_block_index{
        block_index->GetAncestor(block_index->nHeight - m_chainman.GetParams().CreditPoolPeriodBlocks())};
    CAmount distantUnlocked{0};
    CAmount distantBalance{0};
    if (distant_block_index) {
        if (const auto distant{GetDistantEntry(distant_block_index)}) {
            distantUnlocked = distant->unlocked;
            distantBalance = distant->credit_pool;
        }
    }

    CAmount currentLimit = blockData.credit_pool;
    const CAmount latelyUnlocked = prev.latelyUnlocked + blockData.unlocked - distantUnlocked;
    // Blocks below the buried v24 height are final: their unlocks are only held to unique
    // indexes and a pool that stays non-negative, not to the limits that applied back then.
    if (DeploymentActiveAt(*block_index, m_chainman, Consensus::DEPLOYMENT_V24)) {
        currentLimit = UnlockLimitV24(blockData.credit_pool, distantBalance);
    }

    if (currentLimit != 0 || latelyUnlocked > 0 || blockData.credit_pool > 0) {
        LogPrint(BCLog::CREDITPOOL,
                 "CCreditPoolManager: asset unlock limits on height: %d locked: %d.%08d limit: %d.%08d "
                 "unlocked-in-window: %d.%08d locked-at-window-start: %d.%08d\n",
                 block_index->nHeight, blockData.credit_pool / COIN, blockData.credit_pool % COIN, currentLimit / COIN,
                 currentLimit % COIN, latelyUnlocked / COIN, latelyUnlocked % COIN, distantBalance / COIN,
                 distantBalance % COIN);
    }

    if (currentLimit < 0) {
        throw std::runtime_error(
            strprintf("Negative limit for CreditPool: %d.%08d\n", currentLimit / COIN, currentLimit % COIN));
    }

    CCreditPool pool{blockData.credit_pool, currentLimit, latelyUnlocked, indexes};
    AddToCache(block_index->GetBlockHash(), block_index->nHeight, pool);
    return pool;

}

CAmount CCreditPoolManager::GetBalanceAt(const gsl::not_null<const CBlockIndex*> block_index,
                                         const node::BlockManager& blockman, const Consensus::Params& consensusParams)
{
    const std::optional<CreditPoolDataPerBlock> block_data{GetCreditDataFromBlock(block_index, blockman, consensusParams)};
    return block_data ? block_data->credit_pool : CAmount{0};
}

CCreditPool CCreditPoolManager::GetCreditPool(const CBlockIndex* block_index)
{
    std::stack<gsl::not_null<const CBlockIndex*>> to_calculate;

    std::optional<CCreditPool> poolTmp;
    while (block_index != nullptr && !(poolTmp = GetFromCache(*block_index)).has_value()) {
        // Not emplace: gsl::not_null captures the caller's source_location as a
        // default argument, so constructing it inside the container would
        // report an Expects() failure against a standard library header
        // instead of this loop, and embed that header's path in the binary.
        to_calculate.push(block_index); // NOLINT(modernize-use-emplace)
        block_index = block_index->pprev;
    }
    if (block_index == nullptr) poolTmp = CCreditPool{};
    while (!to_calculate.empty()) {
        poolTmp = ConstructCreditPool(to_calculate.top(), *poolTmp);
        to_calculate.pop();
    }
    return *poolTmp;
}

CCreditPoolManager::CCreditPoolManager(CEvoDB& _evoDb, const ChainstateManager& chainman, const evo::StateOrigin& origin) :
    evoDb{_evoDb},
    m_chainman{chainman},
    m_origin{origin}
{
}

bool CCreditPoolManager::SeedSnapshot(const CBlockIndex* block, const CCreditPool& pool)
{
    if (!Assume(block != nullptr) || !Assume(evoDb.HasActiveTransaction())) return false;
    evoDb.Write(std::make_pair(DB_CREDITPOOL_SNAPSHOT, block->GetBlockHash()), pool);
    LOCK(cache_mutex);
    creditPoolCache.erase(block->GetBlockHash());
    return true;
}

bool CCreditPoolManager::SeedHistory(const CBlockIndex* base, const std::vector<CreditHistoryEntry>& entries)
{
    if (!Assume(base != nullptr) || !Assume(evoDb.HasActiveTransaction())) return false;
    // Seeding may precede the chain checks, which refuse such a window.
    if (entries.size() > static_cast<size_t>(base->nHeight) + 1) return false;
    const int first_height{base->nHeight - static_cast<int>(entries.size()) + 1};
    for (size_t i{0}; i < entries.size(); ++i) {
        const CBlockIndex* index{base->GetAncestor(first_height + static_cast<int>(i))};
        evoDb.Write(std::make_pair(DB_CREDITPOOL_HISTORY, index->GetBlockHash()), entries[i]);
    }
    return true;
}

util::Result<CreditHistoryEntry> CCreditPoolManager::ReadHistoryEntry(gsl::not_null<const CBlockIndex*> block_index,
                                                                      const node::BlockManager& blockman,
                                                                      const Consensus::Params& consensus_params)
{
    if (!DeploymentActiveAt(*block_index, consensus_params, Consensus::DEPLOYMENT_DIP0003)) return CreditHistoryEntry{};
    CBlock block;
    if (!blockman.ReadBlockFromDisk(block, *block_index)) {
        return util::Error{Untranslated(
            strprintf("credit-pool window block %s is unreadable", block_index->GetBlockHash().ToString()))};
    }
    try {
        if (const auto data{ReadCreditData(block, block_index->nHeight)}) {
            return CreditHistoryEntry{data->credit_pool, data->unlocked};
        }
    } catch (const std::exception& e) {
        return util::Error{Untranslated(e.what())};
    }
    return util::Error{Untranslated(
        strprintf("credit-pool window block %s has no valid CbTx", block_index->GetBlockHash().ToString()))};
}

std::optional<CreditHistoryEntry> CCreditPoolManager::GetDistantEntry(gsl::not_null<const CBlockIndex*> block_index)
{
    const auto& consensus{m_chainman.GetConsensus()};
    if (!m_origin.IsCarried(block_index->nHeight)) {
        const auto data{GetCreditDataFromBlock(block_index, m_chainman.m_blockman, consensus)};
        if (!data) return std::nullopt;
        return CreditHistoryEntry{data->credit_pool, data->unlocked};
    }
    // At or below its base a snapshot chainstate has the window entries the
    // snapshot carried.
    if (!DeploymentActiveAt(*block_index, consensus, Consensus::DEPLOYMENT_DIP0003)) return std::nullopt;
    CreditHistoryEntry carried;
    if (!evoDb.Read(std::make_pair(DB_CREDITPOOL_HISTORY, block_index->GetBlockHash()), carried)) {
        throw BlockDataUnavailableError(
            strprintf("credit-pool window entry for block %s is not carried", block_index->GetBlockHash().ToString()));
    }
    return carried;
}

CCreditPoolManager::~CCreditPoolManager() = default;

CCreditPoolDiff::CCreditPoolDiff(CCreditPool starter, const CBlockIndex* pindexPrev,
                                 const Consensus::Params& consensusParams, const CAmount blockSubsidy) :
    pool(std::move(starter))
{
    assert(pindexPrev);

    if (DeploymentActiveAfter(pindexPrev, consensusParams, Consensus::DEPLOYMENT_MN_RR)) {
        // If credit pool exists, it means v20 is activated
        platformReward = PlatformShare(GetMasternodePayment(pindexPrev->nHeight + 1, blockSubsidy, consensusParams, MnRewardEra::EvoReward));
    }
}

CAmount CCreditPoolDiff::GetTotalLocked() const
{
    // Subtract withdrawals first to preserve a representable net balance.
    auto total = CheckedAdd(pool.locked, -sessionUnlocked);
    if (total) total = CheckedAdd(*total, sessionLocked);
    if (total) total = CheckedAdd(*total, platformReward);
    if (!total) throw std::overflow_error("credit-pool balance overflow");
    return *total;
}

bool CCreditPoolDiff::Lock(const CTransaction& tx, TxValidationState& state)
{
    if (const auto opt_assetLockTx = GetTxPayload<CAssetLockPayload>(tx); !opt_assetLockTx) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "failed-creditpool-lock-payload");
    }

    for (const CTxOut& txout : tx.vout) {
        if (const CScript& script = txout.scriptPubKey; script.empty() || script[0] != OP_RETURN) continue;

        const auto total = CheckedAdd(sessionLocked, txout.nValue);
        if (!total) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "failed-creditpool-lock-overflow");
        }
        sessionLocked = *total;
        return true;
    }

    return state.Invalid(TxValidationResult::TX_CONSENSUS, "failed-creditpool-lock-invalid");
}

bool CCreditPoolDiff::Unlock(const CTransaction& tx, TxValidationState& state, std::optional<uint64_t>* inserted_index)
{
    uint64_t index{0};
    CAmount toUnlock{0};
    if (!GetDataFromUnlockTx(tx, toUnlock, index, state)) {
        // state is set up inside GetDataFromUnlockTx
        return false;
    }

    const auto total = CheckedAdd(sessionUnlocked, toUnlock);
    if (!total || *total > pool.currentLimit) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "failed-creditpool-unlock-too-much");
    }

    if (pool.indexes.Contains(index) || newIndexes.count(index)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "failed-creditpool-unlock-duplicated-index");
    }

    newIndexes.insert(index);
    if (inserted_index) *inserted_index = index;
    sessionUnlocked = *total;
    return true;
}

bool CCreditPoolDiff::ProcessLockUnlockTransaction(const CTransaction& tx, TxValidationState& state,
                                                   std::optional<uint64_t>* inserted_index)
{
    if (!tx.IsSpecialTxVersion()) return true;

    try {
        switch (tx.nType) {
        case TRANSACTION_ASSET_LOCK:
            return Lock(tx, state);
        case TRANSACTION_ASSET_UNLOCK:
            return Unlock(tx, state, inserted_index);
        default:
            return true;
        }
    } catch (const std::exception& e) {
        LogPrintf("%s -- failed: %s\n", __func__, e.what());
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "failed-procassetlocksinblock");
    }
}

bool CCreditPoolDiff::ProcessLockUnlockTransactions(const std::vector<CTransactionRef>& txs, TxValidationState& state)
{
    const auto initialLocked = sessionLocked;
    const auto initialUnlocked = sessionUnlocked;
    std::vector<uint64_t> insertedIndexes;

    for (const auto& tx : txs) {
        std::optional<uint64_t> inserted_index;
        if (ProcessLockUnlockTransaction(*tx, state, &inserted_index)) {
            if (inserted_index) insertedIndexes.push_back(*inserted_index);
            continue;
        }

        // Roll back exactly what this invocation changed: amounts are scalar
        // snapshots, and only the indexes inserted above are erased so that
        // state committed by earlier packages is left untouched.
        for (const uint64_t index : insertedIndexes) {
            newIndexes.erase(index);
        }
        sessionLocked = initialLocked;
        sessionUnlocked = initialUnlocked;
        return false;
    }
    return true;
}

std::optional<CCreditPoolDiff> GetCreditPoolDiffForBlock(CCreditPoolManager& cpoolman,
                                                         const CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams,
                                                         const CAmount blockSubsidy, BlockValidationState& state)
{
    try {
        const CCreditPool creditPool = cpoolman.GetCreditPool(pindexPrev);
        LogPrint(BCLog::CREDITPOOL, "%s: CCreditPool is %s\n", __func__, creditPool.ToString());
        CCreditPoolDiff creditPoolDiff(creditPool, pindexPrev, consensusParams, blockSubsidy);
        for (size_t i = 1; i < block.vtx.size(); ++i) {
            const auto& tx = *block.vtx[i];
            TxValidationState tx_state;
            if (!creditPoolDiff.ProcessLockUnlockTransaction(tx, tx_state)) {
                assert(tx_state.GetResult() == TxValidationResult::TX_CONSENSUS);
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, tx_state.GetRejectReason(),
                                 strprintf("Process Lock/Unlock Transaction failed at Credit Pool (tx hash %s) %s", tx.GetHash().ToString(), tx_state.GetDebugMessage()));
                return std::nullopt;
            }
        }
        return creditPoolDiff;
    } catch (const EvoDbInconsistencyError& e) {
        // Local EvoDB inconsistency (missing or mismatched state): fail with
        // M_ERROR so the block is not marked invalid.
        state.Error(e.what());
        return std::nullopt;
    } catch (const std::exception& e) {
        LogPrintf("%s -- failed: %s\n", __func__, e.what());
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "failed-getcreditpooldiff");
        return std::nullopt;
    }
}
