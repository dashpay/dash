// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/signing.h>

#include <bls/bls.h>
#include <bls/scheme.h>
#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <evo/assetlocktx.h>
#include <evo/creditpool.h>
#include <evo/snapshot_types.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <index/txindex.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <llmq/commitment.h>
#include <llmq/params.h>
#include <llmq/quorums.h>
#include <llmq/quorumsman.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <llmq/types.h>
#include <llmq/utils.h>
#include <logging.h>
#include <masternode/sync.h>
#include <node/blockstorage.h>
#include <policy/feerate.h>
#include <pqmn/deployment.h>
#include <primitives/transaction.h>
#include <saltedhasher.h>
#include <spork.h>
#include <sync.h>
#include <tinyformat.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/check.h>
#include <util/helpers.h>
#include <util/strencodings.h>
#include <validation.h>

#include <algorithm>
#include <exception>
#include <functional>
#include <iterator>
#include <memory>
#include <ranges>
#include <stddef.h>
#include <stdint.h>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <variant>

// Forward declaration to break dependency over node/transaction.h
namespace node {
CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool,
                               const uint256& hash, uint256& hashBlock, const BlockManager& blockman);
} // namespace node

using node::GetTransaction;

namespace instantsend {
bool HasInstantSendEvidence(const llmq::CInstantSendManager& isman, const llmq::CSigningManager& sigman,
                            const Consensus::Params& params, const CTransaction& tx)
{
    if (!isman.IsInstantSendEnabled()) return false;
    const uint256& txid{tx.GetHash()};
    if (isman.IsLocked(txid) || isman.IsWaitingForTx(txid)) return true;
    const auto llmq_type{params.llmqTypeDIP0024InstantSend};
    if (llmq_type == Consensus::LLMQType::LLMQ_NONE || !HasLockInputs(tx)) return false;
    return std::ranges::any_of(GetLockInputs(tx), [&](const COutPoint& outpoint) {
        return sigman.HasRecoveredSig(llmq_type, GenInputLockRequestId(outpoint), txid);
    });
}

std::optional<std::vector<const CBlockIndex*>> WithdrawalAddressBlocks(const ChainstateManager& chainman,
                                                                       const llmq::CInstantSendManager& isman,
                                                                       const uint256& txid,
                                                                       const std::vector<COutPoint>& inputs,
                                                                       const uint256& mined_in)
{
    std::vector<const CBlockIndex*> blocks;
    const auto active_at{[&](const CBlockIndex* pindex) {
        return pindex != nullptr && IsPqmnActiveAfter(pindex->pprev, chainman);
    }};
    if (!WITH_LOCK(::cs_main, return active_at(chainman.ActiveChain().Tip()))) {
        return blocks;
    }
    auto spent_in{isman.GetMinedSpendBlocks(txid, inputs)};
    LOCK(::cs_main);
    const CChain& chain{chainman.ActiveChain()};
    const CBlockIndex* tip{chain.Tip()};
    if (!active_at(tip)) return blocks;
    if (!mined_in.IsNull()) spent_in.push_back(chainman.m_blockman.LookupBlockIndex(mined_in));
    // A spend takes the collateral out of the lists after its block
    std::vector<const CBlockIndex*> views{tip};
    for (const CBlockIndex* pindex : spent_in) {
        if (pindex != nullptr && chain.Contains(pindex) && active_at(pindex->pprev)) views.push_back(pindex->pprev);
    }
    std::ranges::sort(views);
    views.erase(std::unique(views.begin(), views.end()), views.end());
    try {
        auto& dmnman{chainman.ActiveChainstate().m_special_tx.DeterministicMNManager()};
        for (const CBlockIndex* view : views) {
            const auto mn_list{dmnman.GetListForBlock(gsl::not_null{view})};
            for (const auto& in : inputs) {
                const auto dmn{mn_list.GetMNByCollateral(in)};
                if (dmn != nullptr && dmn->pdmnState->pq.IsLocked()) {
                    blocks.push_back(chain[dmn->pdmnState->pq.lockSetHeight]);
                }
            }
        }
    } catch (const evo::LocalStateError& e) {
        LogPrintf("%s -- txid=%s: %s\n", __func__, txid.ToString(), e.what());
        return std::nullopt;
    }
    return blocks;
}

InstantSendSigner::InstantSendSigner(const ChainstateManager& chainman, const chainlock::Chainlocks& chainlocks,
                                     llmq::CInstantSendManager& isman, llmq::CSigningManager& sigman,
                                     llmq::CSigSharesManager& shareman, llmq::CQuorumManager& qman,
                                     CSporkManager& sporkman, CTxMemPool& mempool, const CMasternodeSync& mn_sync) :
    m_chainman{chainman},
    m_chainlocks{chainlocks},
    m_isman{isman},
    m_sigman{sigman},
    m_shareman{shareman},
    m_qman{qman},
    m_sporkman{sporkman},
    m_mempool{mempool},
    m_mn_sync{mn_sync}
{
}

InstantSendSigner::~InstantSendSigner() = default;

void InstantSendSigner::RegisterRecoveryInterface()
{
    m_sigman.RegisterRecoveredSigsListener(this);
}

void InstantSendSigner::UnregisterRecoveryInterface()
{
    m_sigman.UnregisterRecoveredSigsListener(this);
}

void InstantSendSigner::ClearInputsFromQueue(const Uint256HashSet& ids)
{
    LOCK(cs_input_requests);
    for (const auto& id : ids) {
        inputRequestIds.erase(id);
    }
}

void InstantSendSigner::ClearLockFromQueue(const InstantSendLockPtr& islock)
{
    LOCK(cs_creating);
    creatingInstantSendLocks.erase(islock->GetRequestId());
    txToCreatingInstantSendLocks.erase(islock->txid);
}

llmq::RecoveredSigResult InstantSendSigner::HandleNewRecoveredSig(const llmq::CRecoveredSig& recoveredSig)
{
    // A quorum on BLS24-509 signs for no role yet
    if (Consensus::LLMQCurve(recoveredSig.getLlmqType()) == BLSCurve::Bls24_509) {
        return std::monostate{};
    }
    if (!m_isman.IsInstantSendEnabled()) {
        return std::monostate{};
    }

    if (Params().GetConsensus().llmqTypeDIP0024InstantSend == Consensus::LLMQType::LLMQ_NONE) {
        return std::monostate{};
    }

    uint256 txid;
    if (LOCK(cs_input_requests); inputRequestIds.count(recoveredSig.getId())) {
        txid = recoveredSig.getMsgHash();
    }
    if (!txid.IsNull()) {
        HandleNewInputLockRecoveredSig(recoveredSig, txid);
    } else if (/*isInstantSendLock=*/WITH_LOCK(cs_creating, return creatingInstantSendLocks.count(recoveredSig.getId()))) {
        HandleNewInstantSendLockRecoveredSig(recoveredSig);
    }
    return std::monostate{};
}

bool InstantSendSigner::IsInstantSendMempoolSigningEnabled() const
{
    return !m_chainman.m_blockman.LoadingBlocks() && m_sporkman.GetSporkValue(SPORK_2_INSTANTSEND_ENABLED) == 0;
}

void InstantSendSigner::HandleNewInputLockRecoveredSig(const llmq::CRecoveredSig& recoveredSig, const uint256& txid)
{
    if (g_txindex) {
        g_txindex->BlockUntilSyncedToCurrentChain();
    }

    uint256 hashBlock{};
    const auto tx = GetTransaction(nullptr, &m_mempool, txid, hashBlock, m_chainman.m_blockman);
    if (!tx) {
        return;
    }

    if (LogAcceptDebug(BCLog::INSTANTSEND)) {
        for (const auto& outpoint : GetLockInputs(*tx)) {
            if (GenInputLockRequestId(outpoint) == recoveredSig.getId()) {
                LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: got recovered sig for input %s\n", __func__,
                         txid.ToString(), outpoint.ToStringShort());
                break;
            }
        }
    }

    TrySignInstantSendLock(*tx, hashBlock);
}

void InstantSendSigner::ProcessPendingRetryLockTxs(const std::vector<CTransactionRef>& retryTxs)
{
    if (!m_isman.IsInstantSendEnabled()) {
        return;
    }

    int retryCount = 0;
    for (const auto& tx : retryTxs) {
        {
            if (LOCK(cs_creating); txToCreatingInstantSendLocks.count(tx->GetHash())) {
                // we're already in the middle of locking this one
                continue;
            }
            if (m_isman.IsLocked(tx->GetHash())) {
                continue;
            }
            if (m_isman.GetConflictingLock(*tx) != nullptr) {
                // should not really happen as we have already filtered these out
                continue;
            }
        }

        // CheckCanLock is already called by ProcessTx, so we should avoid calling it twice. But we also shouldn't spam
        // the logs when retrying TXs that are not ready yet.
        if (LogAcceptDebug(BCLog::INSTANTSEND)) {
            if (!CheckCanLock(*tx, false, Params().GetConsensus())) {
                continue;
            }
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: retrying to lock\n", __func__, tx->GetHash().ToString());
        }

        ProcessTx(*tx, false, Params().GetConsensus());
        retryCount++;
    }

    if (retryCount != 0) {
        LogPrint(BCLog::INSTANTSEND, "%s -- retried %d TXs.\n", __func__, retryCount);
    }
}

bool InstantSendSigner::CheckCanLock(const CTransaction& tx, bool printDebug, const Consensus::Params& params,
                                     const uint256& mined_in) const
{
    if (tx.IsPlatformTransfer()) {
        return CheckCanLockAssetUnlock(tx, printDebug);
    }
    if (IsProviderTx(tx)) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: provider txs are not locked\n", __func__,
                     tx.GetHash().ToString());
        }
        return false;
    }
    if (tx.vin.empty()) {
        // can't lock TXs without inputs (e.g. quorum commitments)
        return false;
    }
    if (SpendsCollateralWithAddress(tx, mined_in)) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: spends a collateral that has a withdrawal address\n", __func__,
                     tx.GetHash().ToString());
        }
        return false;
    }

    return std::ranges::all_of(tx.vin, [&](const auto& in) {
        return CheckCanLock(in.prevout, printDebug, tx.GetHash(), params);
    });
}

bool InstantSendSigner::SpendsCollateralWithAddress(const CTransaction& tx, const uint256& mined_in) const
{
    const auto blocks{WithdrawalAddressBlocks(m_chainman, m_isman, tx.GetHash(), GetLockInputs(tx), mined_in)};
    return !blocks || !blocks->empty();
}

bool InstantSendSigner::CheckCanLockAssetUnlock(const CTransaction& tx, bool printDebug) const
{
    const auto log_refusal = [&](std::string_view reason) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "CheckCanLockAssetUnlock -- txid=%s: asset unlock not lockable: %s\n",
                     tx.GetHash().ToString(), reason);
        }
        return false;
    };
    // Version 1 instances change txid when Platform re-signs them, so a lock on one would not
    // survive a re-sign; only stable-txid instances are locked
    if (!IsAssetUnlockWithStableTxid(tx)) return log_refusal("version 1");
    const auto opt_payload = GetTxPayload<CAssetUnlockPayload>(tx);
    if (!opt_payload) return log_refusal("bad payload");

    LOCK2(::cs_main, m_mempool.cs);
    if (!m_mempool.exists(tx.GetHash())) return log_refusal("not in mempool");
    // A withdrawal signed as version 1 may be re-signed as version 2; both instances then claim
    // the index under different txids. Locking the version 2
    // instance while the version 1 one is minable risks the lock losing to a ChainLock.
    if (m_mempool.GetAssetUnlockTxidsByIndex(opt_payload->getIndex()).size() != 1) {
        return log_refusal("another instance of this withdrawal index is in the mempool");
    }

    Chainstate& chainstate = m_chainman.ActiveChainstate();
    const CBlockIndex* tip = chainstate.m_chain.Tip();
    // Minable in the next block: inside its height window and signed by a recent quorum
    try {
        TxValidationState state;
        if (!chainstate.m_special_tx.CheckSpecialTx(tx, tip, GetSpecialTxRules(tip, m_chainman),
                                                    chainstate.CoinsTip(), /*check_sigs=*/true, state)) {
            return log_refusal(state.ToString());
        }
    } catch (const evo::LocalStateError& e) {
        return log_refusal(e.what());
    }
    // Fits the withdrawal limit alongside every other pending withdrawal: the limit is enforced
    // only when a block is connected, so an over-limit unlock is otherwise indistinguishable from
    // a minable one in the mempool. Platform pools withdrawals under the same daily limit, so
    // the pending total exceeding it means something is wrong and nothing is locked until the
    // window clears rather than guessing which withdrawals miners will pick.
    // The pool is reconstructed from disk on a cold cache; a local failure there (block read,
    // inconsistent pool, EvoDB) refuses this lock rather than escaping into the worker thread.
    CAmount limit{0};
    try {
        limit = chainstate.m_special_tx.m_cpoolman->GetCreditPool(tip).currentLimit;
    } catch (const std::exception& e) {
        LogPrintf("%s -- txid=%s: GetCreditPool failed: %s\n", __func__, tx.GetHash().ToString(), e.what());
        return false;
    } catch (const evo::LocalStateError& e) {
        LogPrintf("%s -- txid=%s: GetCreditPool failed: %s\n", __func__, tx.GetHash().ToString(), e.what());
        return false;
    }
    if (const CAmount pending{m_mempool.GetPendingAssetUnlockAmount()}; pending > limit) {
        return log_refusal(strprintf("pending withdrawals %d exceed the credit pool limit %d", pending, limit));
    }
    return true;
}

bool InstantSendSigner::CheckCanLock(const COutPoint& outpoint, bool printDebug, const uint256& txHash,
                                     const Consensus::Params& params) const
{
    int nInstantSendConfirmationsRequired = params.nInstantSendConfirmationsRequired;

    if (m_isman.IsLocked(outpoint.hash)) {
        // if prevout was ix locked, allow locking of descendants (no matter if prevout is in mempool or already mined)
        return true;
    }

    auto mempoolTx = m_mempool.get(outpoint.hash);
    if (mempoolTx) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: parent mempool TX %s is not locked\n", __func__,
                     txHash.ToString(), outpoint.hash.ToString());
        }
        return false;
    }

    uint256 hashBlock{};
    const auto tx = GetTransaction(nullptr, &m_mempool, outpoint.hash, hashBlock, m_chainman.m_blockman);
    // this relies on enabled txindex and won't work if we ever try to remove the requirement for txindex for masternodes
    if (!tx || hashBlock.IsNull()) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: failed to find parent TX %s in mined block\n", __func__, txHash.ToString(),
                     outpoint.hash.ToString());
        }
        return false;
    }

    int blockHeight{0};
    if (auto ret = m_isman.GetCachedHeight(hashBlock)) {
        blockHeight = *ret;
    } else {
        const CBlockIndex* pindex = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(hashBlock));
        if (pindex == nullptr) {
            if (printDebug) {
                LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: failed to determine mined height for parent TX %s\n",
                         __func__, txHash.ToString(), outpoint.hash.ToString());
            }
            return false;
        }
        m_isman.CacheBlockHeight(pindex);
        blockHeight = pindex->nHeight;
    }

    const int tipHeight = m_isman.GetTipHeight();

    if (tipHeight < blockHeight) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: cached tip height %d is below block height %d for parent TX %s\n",
                     __func__, txHash.ToString(), tipHeight, blockHeight, outpoint.hash.ToString());
        }
        return false;
    }

    const int nTxAge = tipHeight - blockHeight + 1;

    if (nTxAge < nInstantSendConfirmationsRequired && !m_chainlocks.HasChainLock(blockHeight, hashBlock)) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: outpoint %s too new and not ChainLocked. nTxAge=%d, nInstantSendConfirmationsRequired=%d\n", __func__,
                     txHash.ToString(), outpoint.ToStringShort(), nTxAge, nInstantSendConfirmationsRequired);
        }
        return false;
    }

    return true;
}

void InstantSendSigner::HandleNewInstantSendLockRecoveredSig(const llmq::CRecoveredSig& recoveredSig)
{
    InstantSendLockPtr islock;

    {
        LOCK(cs_creating);
        auto it = creatingInstantSendLocks.find(recoveredSig.getId());
        if (it == creatingInstantSendLocks.end()) {
            return;
        }

        islock = std::make_shared<InstantSendLock>(std::move(it->second));
        creatingInstantSendLocks.erase(it);
        txToCreatingInstantSendLocks.erase(islock->txid);
    }

    if (islock->txid != recoveredSig.getMsgHash()) {
        LogPrintf("%s -- txid=%s: islock conflicts with %s, dropping own version\n", __func__, islock->txid.ToString(),
                  recoveredSig.getMsgHash().ToString());
        return;
    }

    const auto& llmq_params = Params().GetLLMQ(recoveredSig.getLlmqType());
    const uint256& quorum_hash = recoveredSig.getQuorumHash();
    const CBlockIndex* quorum_base = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(quorum_hash));
    if (!Assume(llmq_params && quorum_base)) {
        return;
    }
    // Near a rotation the quorum that signed can be of another cycle than the one selected at this node's tip.
    islock->cycleHash = GetCycleHash(*quorum_base, llmq_params->dkgInterval);
    islock->sig = recoveredSig.sig;
    m_isman.TryEmplacePendingLock(/*hash=*/::SerializeHash(*islock), /*id=*/-1, islock);
}

std::optional<CFeeRate> InstantSendSigner::GetLockFeeFloor() const
{
    // A locked transaction is never evicted from the mempool, so no more are locked there once
    // they take up half of it. The rest are locked when they are mined. A mempool larger than
    // the default does not raise the limit: the other nodes have to hold these transactions too.
    const uint64_t max_pinned_usage{
        static_cast<uint64_t>(std::min<int64_t>(m_mempool.m_max_size_bytes, DEFAULT_MAX_MEMPOOL_SIZE_MB * 1'000'000)) / 2};
    LOCK(m_mempool.cs);
    if (m_mempool.GetPinnedUsage() > max_pinned_usage) return std::nullopt;
    return m_mempool.GetInstantSendMinFee();
}

static bool MeetsLockFee(const TxMempoolInfo& info, const CFeeRate& lock_fee)
{
    // The fee of an asset unlock is set by Platform, and the credit pool limit bounds how many there are
    if (info.tx->IsPlatformTransfer()) return true;
    return CFeeRate{info.fee + info.nFeeDelta, static_cast<uint32_t>(info.vsize)} >= lock_fee;
}

bool InstantSendSigner::PaysLockFee(const CTransaction& tx, const CFeeRate& lock_fee) const
{
    const TxMempoolInfo info{m_mempool.info(tx.GetHash())};
    // A mined transaction takes up none of the mempool. One that already left it unmined, e.g.
    // evicted before we got to it, must not be locked back into it.
    if (!info.tx) return m_isman.IsMinedNonLocked(tx.GetHash());
    return MeetsLockFee(info, lock_fee);
}

void InstantSendSigner::RecordSkippedLockFee(CAmount lock_fee)
{
    CAmount skipped{m_skipped_lock_fee.load()};
    while (skipped < lock_fee && !m_skipped_lock_fee.compare_exchange_weak(skipped, lock_fee)) {
    }
}

bool InstantSendSigner::LockFeeFloorFell()
{
    const CAmount lock_fee{GetLockFeeFloor().value_or(CFeeRate{MAX_MONEY}).GetFeePerK()};
    const CAmount skipped{m_skipped_lock_fee.exchange(0)};
    if (lock_fee < skipped) return true;
    RecordSkippedLockFee(skipped);
    return false;
}

void InstantSendSigner::RetryTxsPayingLockFee(const std::vector<CTransactionRef>& txs)
{
    const auto lock_fee{GetLockFeeFloor()};
    if (!lock_fee) {
        RecordSkippedLockFee(MAX_MONEY);
        return;
    }
    std::vector<CTransactionRef> paying;
    bool left_out{false};
    {
        LOCK(m_mempool.cs);
        for (const auto& tx : txs) {
            const TxMempoolInfo info{m_mempool.info(tx->GetHash())};
            if (info.tx && MeetsLockFee(info, *lock_fee)) {
                paying.push_back(tx);
            } else {
                left_out = true;
            }
        }
    }
    // Those still left out are offered again when the feerate falls further
    if (left_out) RecordSkippedLockFee(lock_fee->GetFeePerK());
    for (const auto& tx : paying) {
        ProcessTx(*tx, false, Params().GetConsensus());
    }
}

void InstantSendSigner::ProcessTx(const CTransaction& tx, bool fRetroactive, const Consensus::Params& params,
                                  const uint256& mined_in)
{
    if (!m_isman.IsInstantSendEnabled() || !m_mn_sync.IsBlockchainSynced()) {
        return;
    }

    if (params.llmqTypeDIP0024InstantSend == Consensus::LLMQType::LLMQ_NONE) {
        return;
    }

    if (!CheckCanLock(tx, true, params, mined_in)) {
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: CheckCanLock returned false\n", __func__, tx.GetHash().ToString());
        return;
    }

    auto conflictingLock = m_isman.GetConflictingLock(tx);
    if (conflictingLock != nullptr) {
        auto conflictingLockHash = ::SerializeHash(*conflictingLock);
        LogPrintf("%s -- txid=%s: conflicts with islock %s, txid=%s\n", __func__, tx.GetHash().ToString(),
                  conflictingLockHash.ToString(), conflictingLock->txid.ToString());
        return;
    }

    // Only sign for inlocks or islocks if mempool IS signing is enabled.
    // However, if we are processing a tx because it was included in a block we should
    // sign even if mempool IS signing is disabled. This allows a ChainLock to happen on this
    // block after we retroactively locked all transactions.
    if (!IsInstantSendMempoolSigningEnabled() && !fRetroactive) return;

    // A mined transaction takes up none of the mempool and is always locked. One whose lock had
    // to wait for its parent's is retried without fRetroactive.
    const bool mined{!m_mempool.exists(tx.GetHash()) && m_isman.IsMinedNonLocked(tx.GetHash())};
    if (!fRetroactive && !mined) {
        const auto lock_fee{GetLockFeeFloor()};
        // A transaction left out here is offered again once the feerate asked falls (see
        // LockFeeFloorFell), so it need not be retried until then
        if (!lock_fee) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: not signing, locked transactions take up half of the mempool\n",
                     __func__, tx.GetHash().ToString());
            RecordSkippedLockFee(MAX_MONEY);
            m_isman.RemovePendingRetry(tx.GetHash());
            return;
        }
        if (!PaysLockFee(tx, *lock_fee)) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: not signing, pays less than %s\n", __func__,
                     tx.GetHash().ToString(), lock_fee->ToString());
            RecordSkippedLockFee(lock_fee->GetFeePerK());
            m_isman.RemovePendingRetry(tx.GetHash());
            return;
        }
    }

    if (!TrySignInputLocks(tx, fRetroactive, params.llmqTypeDIP0024InstantSend, params)) {
        return;
    }

    // We might have received all input locks before we got the corresponding TX. In this case, we have to sign the
    // islock now instead of waiting for the input locks.
    TrySignInstantSendLock(tx, mined_in);
}

bool InstantSendSigner::TrySignInputLocks(const CTransaction& tx, bool fRetroactive, Consensus::LLMQType llmqType,
                                          const Consensus::Params& params)
{
    const std::vector<COutPoint> inputs{GetLockInputs(tx)};
    std::vector<uint256> ids;
    ids.reserve(inputs.size());

    size_t alreadyVotedCount = 0;
    for (const auto& outpoint : inputs) {
        auto id = GenInputLockRequestId(outpoint);
        ids.emplace_back(id);

        uint256 otherTxHash;
        if (m_sigman.GetVoteForId(params.llmqTypeDIP0024InstantSend, id, otherTxHash)) {
            if (otherTxHash != tx.GetHash()) {
                LogPrintf("%s -- txid=%s: input %s is conflicting with previous vote for tx %s\n", __func__,
                          tx.GetHash().ToString(), outpoint.ToStringShort(), otherTxHash.ToString());
                return false;
            }
            alreadyVotedCount++;
        }

        // don't even try the actual signing if any input is conflicting
        if (m_sigman.IsConflicting(params.llmqTypeDIP0024InstantSend, id, tx.GetHash())) {
            LogPrintf("%s -- txid=%s: m_sigman.IsConflicting returned true. id=%s\n", __func__, tx.GetHash().ToString(),
                      id.ToString());
            return false;
        }
    }
    if (!fRetroactive && alreadyVotedCount == ids.size()) {
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: already voted on all inputs, bailing out\n", __func__,
                 tx.GetHash().ToString());
        return true;
    }

    LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: trying to vote on %d inputs\n", __func__, tx.GetHash().ToString(),
             inputs.size());

    for (const auto i : util::irange(inputs.size())) {
        const auto& outpoint = inputs[i];
        auto& id = ids[i];
        WITH_LOCK(cs_input_requests, inputRequestIds.emplace(id));
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: trying to vote on input %s with id %s. fRetroactive=%d\n",
                 __func__, tx.GetHash().ToString(), outpoint.ToStringShort(), id.ToString(), fRetroactive);
        if (m_shareman.AsyncSignIfMember(llmqType, id, tx.GetHash(), {}, fRetroactive)) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: voted on input %s with id %s\n", __func__,
                     tx.GetHash().ToString(), outpoint.ToStringShort(), id.ToString());
        }
    }

    return true;
}

void InstantSendSigner::TrySignInstantSendLock(const CTransaction& tx, const uint256& mined_in)
{
    if (IsProviderTx(tx)) return;
    if (SpendsCollateralWithAddress(tx, mined_in)) {
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: spends a collateral that has a withdrawal address\n", __func__,
                 tx.GetHash().ToString());
        return;
    }

    const auto llmqType = Params().GetConsensus().llmqTypeDIP0024InstantSend;

    InstantSendLock islock;
    islock.txid = tx.GetHash();
    islock.inputs = GetLockInputs(tx);

    for (const auto& outpoint : islock.inputs) {
        auto id = GenInputLockRequestId(outpoint);
        if (!m_sigman.HasRecoveredSig(llmqType, id, tx.GetHash())) {
            return;
        }
    }

    LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: got all recovered sigs, creating InstantSendLock\n", __func__,
             tx.GetHash().ToString());

    auto id = islock.GetRequestId();

    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    assert(llmq_params_opt);
    const CChain& active_chain = *WITH_LOCK(::cs_main, return &m_chainman.ActiveChain());
    const auto quorum = llmq::SelectQuorumForSigning(llmq_params_opt.value(), active_chain, m_qman, id);

    if (!quorum) {
        LogPrint(BCLog::INSTANTSEND, "%s -- failed to select quorum. islock id=%s, txid=%s\n", __func__, id.ToString(),
                 tx.GetHash().ToString());
        return;
    }

    {
        LOCK(cs_creating);
        auto e = creatingInstantSendLocks.emplace(id, std::move(islock));
        if (!e.second) {
            return;
        }
        txToCreatingInstantSendLocks.emplace(tx.GetHash(), &e.first->second);
    }

    if (llmq::CRecoveredSig recovered_sig; m_sigman.GetRecoveredSigForId(llmqType, id, recovered_sig)) {
        HandleNewInstantSendLockRecoveredSig(recovered_sig);
        return;
    }

    m_shareman.AsyncSignIfMember(llmqType, id, tx.GetHash(), quorum->m_quorum_base_block_index->GetBlockHash());
}

void InstantSendSigner::ResignLocks(gsl::not_null<const CBlockIndex*> tip)
{
    if (!m_isman.IsInstantSendEnabled() || !m_mn_sync.IsBlockchainSynced() || !IsInstantSendMempoolSigningEnabled()) {
        return;
    }
    const auto llmq_type{m_chainman.GetConsensus().llmqTypeDIP0024InstantSend};
    const auto llmq_params{m_chainman.GetParams().GetLLMQ(llmq_type)};
    const CBlockIndex* start{tip->GetAncestor(tip->nHeight - llmq::SIGN_HEIGHT_OFFSET)};
    if (!llmq_params || start == nullptr) return;
    const auto cycle_of = [&](const CBlockIndex& block) { return block.nHeight - block.nHeight % llmq_params->dkgInterval; };

    const auto quorums{m_qman.ScanQuorums(llmq_type, start, llmq_params->signingActiveQuorumCount)};
    int newest_cycle{-1};
    for (const auto& quorum : quorums) {
        newest_cycle = std::max(newest_cycle, cycle_of(*quorum->m_quorum_base_block_index));
    }
    if (newest_cycle < 0) return;
    const uint256 newest_hash{start->GetAncestor(newest_cycle)->GetBlockHash()};
    const bool rotation{llmq::IsQuorumRotationEnabled(m_chainman.GetConsensus(), *llmq_params, start)};

    struct Resign {
        int cycle_height{0};
        uint256 id;
        InstantSendLock islock;
        llmq::CQuorumCPtr quorum;
    };
    const auto order = [](const Resign& resign) { return std::tie(resign.cycle_height, resign.id); };
    // For each quorum, a max-heap of the locks it signs again first
    Uint256HashMap<std::vector<Resign>> by_quorum;
    Uint256HashMap<int> cycle_heights;
    m_isman.ForEachInstantSendLock([&](InstantSendLock&& islock) {
        if (islock.cycleHash == newest_hash) return;
        const auto [it, inserted] = cycle_heights.try_emplace(islock.cycleHash, newest_cycle);
        if (inserted) {
            LOCK(::cs_main);
            if (const auto* cycle = m_chainman.m_blockman.LookupBlockIndex(islock.cycleHash)) {
                it->second = cycle->nHeight;
            }
        }
        const int cycle_height{it->second};
        if (cycle_height >= newest_cycle) return;
        const uint256 id{islock.GetRequestId()};
        auto quorum{llmq::SelectQuorumForSigning(*llmq_params, rotation, id, quorums)};
        if (!quorum || cycle_of(*quorum->m_quorum_base_block_index) <= cycle_height) return;
        auto& heap{by_quorum[quorum->qc->quorumHash]};
        const bool full{heap.size() >= MAX_LOCKS_RESIGNED_PER_QUORUM};
        if (full && std::tie(cycle_height, id) >= order(heap.front())) return;
        if (!m_mempool.exists(islock.txid)) return;
        if (full) {
            std::ranges::pop_heap(heap, {}, order);
            heap.pop_back();
        }
        heap.push_back({cycle_height, id, std::move(islock), std::move(quorum)});
        std::ranges::push_heap(heap, {}, order);
    });

    std::vector<Resign> resigns;
    for (auto& [_, heap] : by_quorum) {
        std::ranges::move(heap, std::back_inserter(resigns));
    }
    std::ranges::sort(resigns, {}, order);
    for (const auto& [cycle_height, id, islock, quorum] : resigns) {
        if (const auto blocks{WithdrawalAddressBlocks(m_chainman, m_isman, islock.txid, islock.inputs, /*mined_in=*/{})};
            !blocks || !blocks->empty()) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: spends a collateral that has a withdrawal address\n", __func__,
                     islock.txid.ToString());
            continue;
        }
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: re-signing the lock of cycle height %d with quorum %s\n", __func__,
                 islock.txid.ToString(), cycle_height, quorum->qc->quorumHash.ToString());
        {
            LOCK(cs_creating);
            const auto it{creatingInstantSendLocks.insert_or_assign(id, islock).first};
            txToCreatingInstantSendLocks.insert_or_assign(islock.txid, &it->second);
        }
        // Without this, the recovered signature of the held lock would make the new session count as recovered
        m_sigman.TruncateRecoveredSig(llmq_type, id);
        m_shareman.AsyncSignIfMember(llmq_type, id, islock.txid, quorum->qc->quorumHash, /*allowReSign=*/true);
    }
}
} // namespace instantsend
