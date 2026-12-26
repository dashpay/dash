// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainlock/signing.h>

#include <bls/bls.h>
#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainlock/clsig.h>
#include <chainlock/handler.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <hash.h>
#include <instantsend/instantsend.h>
#include <kernel/chain.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <logging.h>
#include <masternode/sync.h>
#include <msg_result.h>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <saltedhasher.h>
#include <scheduler.h>
#include <sync.h>
#include <uint256.h>
#include <util/thread.h>
#include <util/time.h>
#include <validation.h>

#include <chrono>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace llmq {
class CQuorumManager;
} // namespace llmq

namespace chainlock {
//! Time between a failed signing attempt and its retry, so that many InstantSend locks do not cause many attempts
static constexpr auto SIGN_RETRY_INTERVAL{100ms};

ChainLockSigner::ChainLockSigner(const ChainstateManager& chainman, const chainlock::Chainlocks& chainlocks,
                                 ChainlockHandler& clhandler, const llmq::CInstantSendManager& isman,
                                 const llmq::CQuorumManager& qman, llmq::CSigningManager& sigman,
                                 llmq::CSigSharesManager& shareman, const CMasternodeSync& mn_sync) :
    m_chainman{chainman},
    m_chainlocks{chainlocks},
    m_clhandler{clhandler},
    m_isman{isman},
    m_qman{qman},
    m_sigman{sigman},
    m_shareman{shareman},
    m_mn_sync{mn_sync},
    m_scheduler{std::make_unique<CScheduler>()},
    m_scheduler_thread{
        std::make_unique<std::thread>(std::thread(util::TraceThread, "cls-schdlr", [&] { m_scheduler->serviceQueue(); }))}
{
}

ChainLockSigner::~ChainLockSigner() { Stop(); }

void ChainLockSigner::Start()
{
    m_scheduler->scheduleEvery(
        [&]() {
            if (!m_chainlocks.IsSigningEnabled()) return;
            // regularly retry signing the current chaintip as it might have failed before due to missing islocks
            TrySignChainTip();
            Cleanup();
        },
        std::chrono::seconds{5});
}

void ChainLockSigner::Stop()
{
    m_scheduler->stop();
    if (m_scheduler_thread->joinable()) m_scheduler_thread->join();
}

void ChainLockSigner::RegisterRecoveryInterface()
{
    m_sigman.RegisterRecoveredSigsListener(this);
}

void ChainLockSigner::UnregisterRecoveryInterface()
{
    m_sigman.UnregisterRecoveredSigsListener(this);
}

void ChainLockSigner::UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
{
    TrySignChainTip();
}

void ChainLockSigner::NotifyTransactionLock(const CTransactionRef& tx,
                                            const std::shared_ptr<const instantsend::InstantSendLock>& islock)
{
    std::chrono::steady_clock::time_point retry_time;
    {
        LOCK(cs_signer);
        if (m_blocking_txid != tx->GetHash()) return;
        m_blocking_txid.SetNull();
        retry_time = m_blocked_time + SIGN_RETRY_INTERVAL;
    }
    m_scheduler->schedule([this] { TrySignChainTip(); }, retry_time);
}

void ChainLockSigner::TrySignChainTip()
{
    TRY_LOCK(cs_try_sign, locked);
    if (!locked) {
        // The running attempt may have read an older tip
        m_scheduler->scheduleFromNow([this] { TrySignChainTip(); }, SIGN_RETRY_INTERVAL);
        return;
    }

    if (!m_mn_sync.IsBlockchainSynced()) {
        return;
    }

    if (!m_chainlocks.IsEnabled() || !m_chainlocks.IsSigningEnabled()) {
        return;
    }

    const CBlockIndex* pindex = WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip());

    if (!pindex || !pindex->pprev) {
        return;
    }

    // DIP8 defines a process called "Signing attempts" which should run before the CLSIG is finalized
    // To simplify the initial implementation, we skip this process and directly try to create a CLSIG
    // This will fail when multiple blocks compete, but we accept this for the initial implementation.
    // Later, we'll add the multiple attempts process.

    {
        LOCK(cs_signer);

        if (pindex->nHeight == lastSignedHeight) {
            // already signed this one
            return;
        }
    }

    if (m_chainlocks.GetBestChainLockHeight() >= pindex->nHeight) {
        // already got the same CLSIG or a better one
        return;
    }

    if (m_chainlocks.HasConflictingChainLock(pindex->nHeight, pindex->GetBlockHash())) {
        // don't sign if another conflicting CLSIG is already present. EnforceBestChainLock will later enforce
        // the correct chain.
        return;
    }

    LogPrint(BCLog::CHAINLOCKS, "%s -- trying to sign %s, height=%d\n", __func__, pindex->GetBlockHash().ToString(),
             pindex->nHeight);

    // When the new IX system is activated, we only try to ChainLock blocks which include safe transactions. A TX is
    // considered safe when it is islocked or at least known since 10 minutes (from mempool or block). These checks are
    // performed for the tip (which we try to sign) and the previous 5 blocks. If a ChainLocked block is found on the
    // way down, we consider all TXs to be safe.
    if (m_isman.IsInstantSendEnabled()) {
        const auto* pindexWalk = pindex;
        while (pindexWalk != nullptr) {
            if (pindex->nHeight - pindexWalk->nHeight > TX_CONFIRM_THRESHOLD) {
                // no need to check further down, safe to assume that TXs below this height won't be
                // islocked anymore if they aren't already
                LogPrint(BCLog::CHAINLOCKS, "%s -- tip and previous %d blocks all safe\n", __func__, TX_CONFIRM_THRESHOLD);
                break;
            }
            if (m_chainlocks.HasChainLock(pindexWalk->nHeight, pindexWalk->GetBlockHash())) {
                // we don't care about islocks for TXs that are ChainLocked already
                LogPrint(BCLog::CHAINLOCKS, "%s -- chainlock at height %d\n", __func__, pindexWalk->nHeight);
                break;
            }

            auto txids = GetBlockTxs(pindexWalk->GetBlockHash());
            if (!txids) {
                pindexWalk = pindexWalk->pprev;
                continue;
            }

            for (const auto& txid : *txids) {
                if (!m_clhandler.IsTxSafeForMining(txid) && !m_isman.IsLocked(txid)) {
                    {
                        LOCK(cs_signer);
                        m_blocking_txid = txid;
                        m_blocked_time = std::chrono::steady_clock::now();
                    }
                    // The lock may have arrived before NotifyTransactionLock could match the txid
                    if (m_isman.IsLocked(txid)) continue;
                    LogPrint(BCLog::CHAINLOCKS,
                             "%s -- not signing block %s due to TX %s not being islocked and not old enough.\n",
                             __func__, pindexWalk->GetBlockHash().ToString(), txid.ToString());
                    return;
                }
            }

            pindexWalk = pindexWalk->pprev;
        }
    }

    uint256 requestId = GenSigRequestId(pindex->nHeight);
    uint256 msgHash = pindex->GetBlockHash();

    if (m_chainlocks.GetBestChainLockHeight() >= pindex->nHeight) {
        // might have happened while we didn't hold cs
        return;
    }
    {
        LOCK(cs_signer);
        lastSignedHeight = pindex->nHeight;
        lastSignedRequestId = requestId;
        lastSignedMsgHash = msgHash;
    }

    m_shareman.AsyncSignIfMember(Params().GetConsensus().llmqTypeChainLocks, requestId, msgHash);
}

void ChainLockSigner::BlockDisconnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex)
{
    AssertLockNotHeld(cs_signer);
    LOCK(cs_signer);
    blockTxs.erase(pindex->GetBlockHash());
}


void ChainLockSigner::BlockConnected(ChainstateRole role, const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex)
{
    // Only the active chainstate's blocks concern this subscriber.
    if (role == ChainstateRole::BACKGROUND) {
        return;
    }
    if (!m_mn_sync.IsBlockchainSynced()) {
        return;
    }

    // We need this information later when we try to sign a new tip, so that we can determine if all included TXs are safe.
    const uint256& hash = pindex->GetBlockHash();

    AssertLockNotHeld(cs_signer);
    LOCK(cs_signer);
    auto it = blockTxs.find(hash);
    if (it == blockTxs.end()) {
        // We must create this entry even if there are no lockable transactions in the block, so that TrySignChainTip
        // later knows about this block
        it = blockTxs.emplace(hash, std::make_shared<Uint256HashSet>()).first;
    }
    auto& txids = *it->second;
    for (const auto& tx : block->vtx) {
        if (!tx->IsCoinBase() && !tx->vin.empty()) {
            txids.emplace(tx->GetHash());
        }
    }
}
ChainLockSigner::BlockTxs::mapped_type ChainLockSigner::GetBlockTxs(const uint256& blockHash)
{
    AssertLockNotHeld(cs_signer);
    AssertLockNotHeld(::cs_main);

    ChainLockSigner::BlockTxs::mapped_type ret;

    {
        LOCK(cs_signer);
        auto it = blockTxs.find(blockHash);
        if (it != blockTxs.end()) {
            ret = it->second;
        }
    }
    if (!ret) {
        // This should only happen when freshly started.
        // If running for some time, SyncTransaction should have been called before which fills blockTxs.
        LogPrint(BCLog::CHAINLOCKS, "%s -- blockTxs for %s not found. Trying ReadBlockFromDisk\n", __func__,
                 blockHash.ToString());

        uint32_t blockTime;
        {
            LOCK(::cs_main);
            const auto* pindex = m_chainman.m_blockman.LookupBlockIndex(blockHash);
            if (!pindex) {
                return nullptr;
            }
            CBlock block;
            if (!m_chainman.m_blockman.ReadBlockFromDisk(block, *pindex)) {
                return nullptr;
            }

            ret = std::make_shared<Uint256HashSet>();
            for (const auto& tx : block.vtx) {
                if (tx->IsCoinBase() || tx->vin.empty()) {
                    continue;
                }
                ret->emplace(tx->GetHash());
            }

            blockTime = block.nTime;
        }
        {
            LOCK(cs_signer);
            blockTxs.emplace(blockHash, ret);
        }
        m_clhandler.UpdateTxFirstSeenMap(*ret, blockTime);
    }
    return ret;
}

llmq::RecoveredSigResult ChainLockSigner::HandleNewRecoveredSig(const llmq::CRecoveredSig& recoveredSig)
{
    if (!m_chainlocks.IsEnabled()) {
        return std::monostate{};
    }

    ChainLockSig clsig;
    {
        LOCK(cs_signer);

        if (recoveredSig.getId() != lastSignedRequestId || recoveredSig.getMsgHash() != lastSignedMsgHash) {
            // this is not what we signed, so lets not create a CLSIG for it
            return std::monostate{};
        }
        if (m_chainlocks.GetBestChainLockHeight() >= lastSignedHeight) {
            // already got the same or a better CLSIG through the CLSIG message
            return std::monostate{};
        }

        clsig = ChainLockSig(lastSignedHeight, lastSignedMsgHash, recoveredSig.sig.Get());
    }
    // TODO: split ProcessNewChainLock into network and non-network variants; when no peer
    // is specified (node == -1), only m_inventory is ever populated
    auto clresult = m_clhandler.ProcessNewChainLock(-1, clsig, m_qman, ::SerializeHash(clsig));
    if (!clresult.m_inventory.empty()) {
        return clresult.m_inventory.front();
    }
    return std::monostate{};
}

void ChainLockSigner::Cleanup()
{
    constexpr auto CLEANUP_INTERVAL{30s};
    if (!m_mn_sync.IsBlockchainSynced()) {
        return;
    }

    if (!m_cleanup_throttler.TryCleanup(CLEANUP_INTERVAL)) {
        return;
    }

    AssertLockNotHeld(cs_signer);
    std::vector<std::shared_ptr<Uint256HashSet>> removed;
    LOCK2(::cs_main, cs_signer);
    for (auto it = blockTxs.begin(); it != blockTxs.end();) {
        const auto* pindex = m_chainman.m_blockman.LookupBlockIndex(it->first);
        if (!pindex) {
            it = blockTxs.erase(it);
        } else if (m_chainlocks.HasChainLock(pindex->nHeight, pindex->GetBlockHash())) {
            removed.push_back(it->second);
            it = blockTxs.erase(it);
        } else if (m_chainlocks.HasConflictingChainLock(pindex->nHeight, pindex->GetBlockHash())) {
            it = blockTxs.erase(it);
        } else {
            ++it;
        }
    }
    m_clhandler.CleanupFromSigner(removed);
}
} // namespace chainlock
