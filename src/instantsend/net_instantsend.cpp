// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/net_instantsend.h>

#include <bls/bls_batchverifier.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <cxxtimer.hpp>
#include <evo/cbtx.h>
#include <evo/deterministicmns.h>
#include <evo/evochainstate.h>
#include <evo/snapshot_types.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <instantsend/signing.h>
#include <llmq/commitment.h>
#include <llmq/quorumsman.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <llmq/utils.h>
#include <masternode/sync.h>
#include <node/interface_ui.h>
#include <pqsig/retirement.h>
#include <txmempool.h>
#include <util/signalinterrupt.h>
#include <util/thread.h>
#include <validation.h>

#include <chrono>
#include <set>

// Forward declaration to break dependency over node/transaction.h
namespace node {
class BlockManager;
CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool,
                               const uint256& hash, uint256& hashBlock, const BlockManager& blockman);
} // namespace node

using node::GetTransaction;
namespace {
Consensus::LLMQType InstantSendTypeOf(const instantsend::InstantSendLock& islock)
{
    return Params().GetConsensus().InstantSendType(islock.nVersion == instantsend::InstantSendLock::BLS24_VERSION);
}

constexpr int BATCH_VERIFIER_SOURCE_THRESHOLD{8};
constexpr int INVALID_ISLOCK_MISBEHAVIOR_SCORE{100};
constexpr int UNKNOWN_CYCLE_HASH_MISBEHAVIOR_SCORE{1};
constexpr int OLD_ACTIVE_SET_FAILURE_MISBEHAVIOR_SCORE{20};
constexpr auto WORK_THREAD_SLEEP_INTERVAL{std::chrono::milliseconds{100}};
} // namespace

static std::optional<int> GetBlockHeight(llmq::CInstantSendManager& is_manager, const Chainstate& chainstate,
                                         const uint256& hash)
{
    if (hash.IsNull()) {
        return std::nullopt;
    }
    auto ret = is_manager.GetCachedHeight(hash);
    if (ret) return ret;

    const CBlockIndex* pindex = WITH_LOCK(::cs_main, return chainstate.m_blockman.LookupBlockIndex(hash));
    if (pindex == nullptr) {
        return std::nullopt;
    }
    is_manager.CacheBlockHeight(pindex);
    return pindex->nHeight;
}

struct NetInstantSend::BatchVerificationData {
    CBLSBatchVerifier<NodeId, uint256> batchVerifier{false, true, BATCH_VERIFIER_SOURCE_THRESHOLD};
    Uint256HashMap<llmq::CRecoveredSig> recSigs;
    //! Locks whose own signature was checked, by the batch verifier or against a stored recovered signature.
    //! Any other lock of the batch is dropped.
    Uint256HashSet checked;
    //! Locks of BLS24-509 whose signature is no point of the group
    Uint256HashSet undecodable;
    size_t verifyCount{0};
    size_t alreadyVerified{0};
};

bool NetInstantSend::ValidateIncomingISLock(const instantsend::InstantSendLock& islock, NodeId node_id)
{
    if (!islock.TriviallyValid()) {
        m_peer_manager->PeerMisbehaving(node_id, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
        return false;
    }

    return true;
}

std::optional<int> NetInstantSend::ResolveCycleHeight(const uint256& cycle_hash)
{
    auto cycle_height = GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), cycle_hash);
    if (cycle_height) {
        return cycle_height;
    }

    const auto block_index = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(cycle_hash));
    if (block_index == nullptr) {
        return std::nullopt;
    }

    m_is_manager.CacheBlockHeight(block_index);
    return block_index->nHeight;
}

bool NetInstantSend::ValidateDeterministicCycleHeight(
    int cycle_height,
    const Consensus::LLMQParams& llmq_params,
    NodeId node_id)
{
    // Deterministic islocks MUST use rotation based llmq
    if (cycle_height % llmq_params.dkgInterval == 0) {
        return true;
    }

    m_peer_manager->PeerMisbehaving(node_id, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
    return false;
}

const CBlockIndex* NetInstantSend::ChainLockedFloor()
{
    // At start-up the best ChainLock is not known yet, but the tip's coinbase certifies one.
    const CBlockIndex* seed_tip{WITH_LOCK(::cs_main, return m_chainman.ActiveTip())};
    if (WITH_LOCK(m_cl_floor_mutex, return m_cl_floor != nullptr || m_cl_seed_tried == seed_tip)) seed_tip = nullptr;
    const auto seed_cl{seed_tip != nullptr ? GetNonNullCoinbaseChainlock(m_chainman.m_blockman, seed_tip) : std::nullopt};
    const CBlockIndex* best_locked{m_chainlocks.GetBestChainlockWithPindex().second};

    LOCK2(::cs_main, m_cl_floor_mutex);
    const CChain& chain = m_chainman.ActiveChain();
    // Only a reorganisation below a ChainLock (invalidateblock) takes the floor off the active chain.
    if (m_cl_floor != nullptr && !chain.Contains(m_cl_floor)) m_cl_floor = chain.FindFork(m_cl_floor);
    const auto raise = [&](const CBlockIndex* locked) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_cl_floor_mutex) {
        // Whatever a ChainLocked block shares with the active chain is final, even before that block is connected.
        const CBlockIndex* candidate{chain.FindFork(locked)};
        if (candidate != nullptr && (m_cl_floor == nullptr || candidate->nHeight > m_cl_floor->nHeight)) {
            m_cl_floor = candidate;
        }
    };
    if (seed_tip != nullptr) {
        m_cl_seed_tried = seed_tip;
        if (seed_cl) raise(seed_tip->GetAncestor(seed_tip->nHeight - static_cast<int>(seed_cl->second) - 1));
    }
    if (best_locked != nullptr) raise(best_locked);
    return m_cl_floor;
}

std::vector<llmq::QuorumPosition> NetInstantSend::QuorumsAtChainLockedFloor(const Consensus::LLMQParams& llmq_params)
{
    const CBlockIndex* chainlocked{ChainLockedFloor()};
    if (chainlocked == nullptr) return {};
    std::vector<llmq::CQuorumCPtr> newest;
    try {
        newest = m_chainman.ActiveEvo().qman->ScanQuorums(llmq_params.type, chainlocked, llmq_params.keepOldConnections);
    } catch (const evo::LocalStateError&) {
        // This is an extra filter: when the node cannot tell, it takes the lock as before.
        return {};
    }
    std::vector<llmq::QuorumPosition> positions;
    positions.reserve(newest.size());
    for (const auto& quorum : newest) {
        positions.push_back({quorum->qc->quorumIndex, quorum->m_quorum_base_block_index->nHeight});
    }
    return positions;
}

std::unique_ptr<NetInstantSend::BatchVerificationData> NetInstantSend::BuildVerificationBatch(
    const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    auto data = std::make_unique<BatchVerificationData>();

    // The start block and the quorum manager come from one chainstate, also if a
    // snapshot activation switches the active one while the batch is built.
    const Chainstate& chainstate{*WITH_LOCK(::cs_main, return &m_chainman.ActiveChainstate())};
    const CChain& active_chain{chainstate.m_chain};
    // The banning pass only decides whether to score the peer, so retirement does not apply to it.
    const auto final_quorums{ban ? std::vector<llmq::QuorumPosition>{} : QuorumsAtChainLockedFloor(llmq_params)};

    for (const auto& pending : pend) {
        const auto& hash = pending.islock_hash;
        auto nodeId = pending.node_id;
        const auto& islock = pending.islock;

        CBLSSignature sig = islock->sig.Get();
        if (!sig.IsValid()) {
            data->batchVerifier.badSources.emplace(nodeId);
            if (llmq_params.bls24 && !ban && nodeId != -1) {
                // No quorum made a signature that is no point of the curve, and no honest peer relays one: it is
                // scored as a lock that is malformed in any other way. Here, where the lock's turn has come, and not
                // where it was received: decoding a point of this curve is not work for the thread that serves
                // peers. It says of its source what a signature that is refused says (ApplyVerificationResults):
                // the source's other locks are not decoded for it.
                m_peer_manager->PeerMisbehaving(nodeId, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
                data->undecodable.emplace(hash);
            }
            continue;
        }

        auto id = islock->GetRequestId();

        auto cycleHeightOpt = GetBlockHeight(m_is_manager, chainstate, islock->cycleHash);
        if (!cycleHeightOpt) {
            data->batchVerifier.badSources.emplace(nodeId);
            continue;
        }

        const auto dkgInterval = llmq_params.dkgInterval;
        const CBlockIndex* pindex_start{nullptr};
        {
            // The cutoff and the start block must come from one view of the chain: with a tip height that trails
            // the chain, a lock of the previous cycle would be checked against the quorums that replaced its own.
            LOCK(::cs_main);
            const int next_cycle_height = *cycleHeightOpt + dkgInterval;
            const int sign_height = next_cycle_height < active_chain.Height() ? next_cycle_height - 1 : -1;
            pindex_start = llmq::SelectQuorumForSigningStartBlock(active_chain, sign_height, signOffset);
        }
        // For RegTest non-rotating quorum cycleHash has directly quorum hash
        const llmq::CQuorumManager& qman{*chainstate.Evo().qman};
        llmq::CQuorumCPtr quorum;
        try {
            quorum = llmq_params.useRotation ? llmq::SelectQuorumForSigning(llmq_params, qman, id, pindex_start)
                                             : qman.GetQuorum(llmq_params.type, islock->cycleHash);
        } catch (const evo::LocalStateError& e) {
            // A snapshot chainstate lacks the quorums of a cycle far below its base: that says nothing about
            // the lock or the peer, so the lock is dropped without a score.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: cannot select a quorum: %s\n",
                     __func__, islock->txid.ToString(), hash.ToString(), e.what());
            continue;
        }

        if (!quorum) {
            // Different cycle hashes can select different quorums within the same batch.
            data->batchVerifier.badMessages.emplace(hash);
            continue;
        }
        // The banning pass selects from the previous active set, which never belongs to the lock's cycle.
        if (llmq_params.useRotation && !ban &&
            instantsend::GetCycleHash(*quorum->m_quorum_base_block_index, dkgInterval) != islock->cycleHash) {
            // Left unchecked, so it is dropped without a score or a retry: peers that predate this check accept
            // and relay such locks.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: noncanonical cycleHash, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            continue;
        }
        // A lock that was taken while it waited for its transaction keeps binding.
        if (!pending.verified &&
            llmq::IsQuorumReplaced(llmq_params, {quorum->qc->quorumIndex, quorum->m_quorum_base_block_index->nHeight},
                                   final_quorums)) {
            // Not scored: peers that predate this check accept and relay such locks.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: quorum retired, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            continue;
        }
        llmq::CRecoveredSig recovered_sig;
        if (m_sigman.GetRecoveredSig(llmq_params.type, id, islock->txid, recovered_sig) &&
            recovered_sig.getQuorumHash() == quorum->qc->quorumHash && recovered_sig.sig.Get() == sig) {
            data->alreadyVerified++;
            data->checked.emplace(hash);
            continue;
        }

        uint256 signHash = llmq::SignHash{llmq_params.type, quorum->qc->quorumHash, id, islock->txid}.Get();
        data->batchVerifier.PushMessage(nodeId, hash, signHash, sig, quorum->qc->quorumPublicKey);
        data->verifyCount++;
        data->checked.emplace(hash);

        // We can reconstruct the CRecoveredSig objects from the islock and pass it to the signing manager, which
        // avoids unnecessary double-verification of the signature. We however only do this when verification here
        // turns out to be good (which is checked further down)
        const bool scoring_only{ban && llmq_params.useRotation};
        if (!scoring_only && !m_sigman.HasRecoveredSigForId(llmq_params.type, id)) {
            data->recSigs.try_emplace(hash, llmq::CRecoveredSig(llmq_params.type, quorum->qc->quorumHash, id, islock->txid,
                                                                islock->sig));
        }
    }

    return data;
}

Uint256HashSet NetInstantSend::ApplyVerificationResults(
    const Consensus::LLMQParams& llmq_params,
    bool ban,
    BatchVerificationData& data,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    Uint256HashSet badISLocks;
    std::set<NodeId> penalized;
    //! Refused on its own signature against the quorum of its own cycle
    std::vector<const instantsend::PendingISLockEntry*> refused;

    for (const auto& pending : pend) {
        const auto& hash = pending.islock_hash;
        auto nodeId = pending.node_id;
        const auto& islock = pending.islock;

        const bool source_bad = data.batchVerifier.badSources.count(nodeId);
        const bool message_bad = data.batchVerifier.badMessages.count(hash);

        // A lock whose own signature was checked keeps its result when another lock from the same peer fails
        if (message_bad || !data.checked.count(hash)) {
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: verification failed, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            if (data.undecodable.count(hash) != 0) {
                refused.push_back(&pending);
                continue;
            }
            if (!ban && llmq_params.bls24 && llmq_params.useRotation && message_bad && data.checked.count(hash) &&
                nodeId != -1) {
                // The quorum of the lock's own cycle was found and the signature is not that quorum's. The
                // quorums of the cycle before, which the second pass asks, are of another cycle: nothing is
                // left to learn there, and a verification on this curve is fifteen of the other.
                refused.push_back(&pending);
                if (penalized.emplace(nodeId).second) {
                    m_peer_manager->PeerMisbehaving(nodeId, OLD_ACTIVE_SET_FAILURE_MISBEHAVIOR_SCORE);
                }
                continue;
            }
            if (ban && source_bad && penalized.emplace(nodeId).second) {
                // Let's not be too harsh, as the peer might simply be unlucky and might have sent us
                // an old lock which does not validate anymore due to changed quorums
                m_peer_manager->PeerMisbehaving(nodeId, OLD_ACTIVE_SET_FAILURE_MISBEHAVIOR_SCORE);
            }
            if (message_bad) {
                badISLocks.emplace(hash);
            }
            continue;
        }
        if (ban && llmq_params.useRotation) {
            // A signature of the previous active set does not make the lock valid; it only spares the peer.
            continue;
        }

        const bool stored{ProcessInstantSendLock(nodeId, hash, islock)};

        // Pass a reconstructed recovered sig to the signing manager to avoid double-verification of the sig.
        // Where locks have epochs, only that of a lock this node took: a dropped one's would stand in
        // the way of signing another transaction on its request id.
        auto it = data.recSigs.find(hash);
        if (it != data.recSigs.end() && (stored || !m_is_manager.Rules().EpochsPossible())) {
            auto recSig = std::make_shared<llmq::CRecoveredSig>(std::move(it->second));
            if (!m_sigman.HasRecoveredSigForId(llmq_params.type, recSig->getId())) {
                LogPrint(BCLog::INSTANTSEND,
                         "NetInstantSend::%s -- txid=%s, islock=%s: "
                         "passing reconstructed recSig to signing mgr, peer=%d\n",
                         __func__, islock->txid.ToString(), hash.ToString(), nodeId);
                m_sigman.PushReconstructedRecoveredSig(recSig);
            }
        }
    }

    for (const auto* pending : refused) {
        // No honest peer relays a lock that the quorum of its cycle did not sign: that says something about
        // the source, where a lock that this node has no quorum for says something about this node
        m_is_manager.DiscreditSource(*pending);
    }

    return badISLocks;
}

namespace {
Uint256HashSet GetIdsFromLockable(const std::vector<COutPoint>& outpoints, uint32_t epoch)
{
    Uint256HashSet ret{};
    ret.reserve(outpoints.size());
    for (const auto& outpoint : outpoints) {
        ret.emplace(instantsend::GenInputLockRequestId(outpoint, epoch));
    }
    return ret;
}
} // anonymous namespace

void NetInstantSend::ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv)
{
    if (msg_type != NetMsgType::ISDLOCK) {
        return;
    }

    if (!m_is_manager.IsInstantSendEnabled()) return;

    auto islock = std::make_shared<instantsend::InstantSendLock>();
    // (read as develop reads it where no rule gives locks epochs; where one does, a version 2 lock
    // that cannot be read is dropped, as a lock of an unknown version is: not scored)
    const bool epochs{m_is_manager.Rules().EpochsPossible()};
    if (!instantsend::UnserializeNetworkLock(vRecv, *islock, epochs)) return;

    const NodeId from = pfrom.GetId();

    // Reject oversized locks before any O(n) work (hashing, dedup). A consensus-valid
    // transaction -- and therefore a valid islock -- can never exceed MAX_INPUTS inputs,
    // so this cannot drop a legitimate lock.
    if (islock->inputs.size() > instantsend::InstantSendLock::MAX_INPUTS) {
        m_peer_manager->PeerMisbehaving(from, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
        return;
    }

    uint256 hash = ::SerializeHash(*islock);

    WITH_LOCK(::cs_main, m_peer_manager->PeerEraseObjectRequest(from, CInv{MSG_ISDLOCK, hash}));

    // On a network with BLS24-509 the version of a lock names the curve of the quorum that signed
    // it. A version this network has no quorums for is dropped here, without a score, as a version
    // that is not known is: peers that predate this check accept and relay such locks.
    const auto& consensus{Params().GetConsensus()};
    const CBlockIndex* tip{bls24::Enabled() ? WITH_LOCK(::cs_main, return m_chainman.ActiveTip()) : nullptr};
    // Until the deployment is active a lock of version 3 is the unknown version it is without the deployment
    const bool bls24_lock{islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION && tip != nullptr &&
                          llmq::GetBls24State(m_chainman, tip).enabled};
    // A lock of an epoch only where a rule can give that epoch (instantsend/epochs.h)
    if (!islock->HasKnownVersion() || (islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION && !bls24_lock) ||
        !m_is_manager.Rules().Admits(islock->epoch)) {
        if (m_is_manager.Rules().EpochsPossible() && islock->GetBLSScheme() == BLSScheme::Bls24 &&
            vRecv.size() < BLS_CURVE_SIG_SIZE - (sizeof(islock->epoch) + BLS24_SIG_SIZE)) {
            // Read with its epoch and the signature of BLS24-509 (UnserializeNetworkLock reads with the curve's
            // encoding only where locks can have epochs) where a node without the curve reads a signature of
            // BLS12-381 and finds the message too short: it ends here as it ends there
            throw std::ios_base::failure("DataStream::read(): end of data");
        }
        return;
    }
    if (bls24::Enabled() && !llmq::TakesInstantSendLock(m_chainman, tip, bls24_lock)) {
        // Not scored: a lock of BLS12-381 signed before the pause reaches a node that is at the switch only if it
        // took longer than the pause, and one of BLS24-509 reaches one whose chain has not yet decided only if
        // the node trails
        return;
    }
    // Members and masternodes relay over connections that proved the key of a valid masternode; of any other
    // peer few locks of BLS24-509 are verified together (CInstantSendManager::MAX_BLS24_LOCKS_OF_OUTSIDER_IN_BATCH).
    // A masternode that is banned is such a peer: its key costs nothing to keep.
    uint256 masternode;
    if (bls24_lock && !pfrom.GetVerifiedProRegTxHash().IsNull() &&
        m_chainman.ActiveEvo().dmnman->GetListAtChainTip().GetValidMN(pfrom.GetVerifiedProRegTxHash()) != nullptr) {
        masternode = pfrom.GetVerifiedProRegTxHash();
    }
    const bool limited{bls24_lock && masternode.IsNull()};
    const Consensus::LLMQType llmqType{bls24::Enabled() ? consensus.InstantSendType(bls24_lock)
                                                        : consensus.llmqTypeDIP0024InstantSend};
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    assert(llmq_params_opt);
    if (bls24::Enabled() && bls24_lock != llmq_params_opt->bls24) {
        return;
    }
    if (m_is_manager.Rules().Forgotten(*islock)) {
        // It binds nothing on any chain this node can still take: not worth a signature check
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend -- ISDLOCK txid=%s, islock=%s: forgotten, dropped, peer=%d\n",
                 islock->txid.ToString(), hash.ToString(), from);
        return;
    }

    if (!ValidateIncomingISLock(*islock, from)) {
        return;
    }

    auto cycle_height = ResolveCycleHeight(islock->cycleHash);
    if (!cycle_height) {
        // Maybe we don't have the block yet or maybe some peer spams invalid values for cycleHash
        m_peer_manager->PeerMisbehaving(from, UNKNOWN_CYCLE_HASH_MISBEHAVIOR_SCORE);
        return;
    }

    if (!ValidateDeterministicCycleHeight(*cycle_height, *llmq_params_opt, from)) {
        return;
    }

    if (bls24_lock && m_is_manager.IsDiscredited(from, masternode)) {
        // A lock of this source was just refused on its own signature: nothing of it is verified for a while
        return;
    }

    if (!m_is_manager.AlreadyHave(CInv{MSG_ISDLOCK, hash})) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend -- ISDLOCK txid=%s, islock=%s: received islock, peer=%d\n",
                 islock->txid.ToString(), hash.ToString(), from);

        if (m_is_manager.EnqueueInstantSendLock(from, hash, std::move(islock), limited, masternode)) {
            // Enqueued locks count as AlreadyHave, no need to request them from anyone anymore.
            WITH_LOCK(::cs_main, m_peer_manager->PeerForgetObjectRequest(CInv{MSG_ISDLOCK, hash}));
        }
        // If the queue is full, or this source's share of it, the lock is not known: the peers that announce
        // it are still asked for it
    }
}

void NetInstantSend::Start()
{
    // can't start new thread if we have one running already
    if (workThread.joinable()) {
        assert(false);
    }

    // What the rules forget is a function of the chain and the best ChainLock: decided anew at start
    if (m_is_manager.Rules().EpochsPossible()) {
        WITH_LOCK(::cs_main, RefreshEpochViews());
        AfterEpochViews();
    }

    workThread = std::thread(&util::TraceThread, "isman", [this] { WorkThreadMain(); });
}

void NetInstantSend::Stop()
{
    // make sure to call Interrupt() first
    if (!workInterrupt) {
        assert(false);
    }

    if (workThread.joinable()) {
        workThread.join();
    }
}

Uint256HashSet NetInstantSend::ProcessPendingInstantSendLocks(
    const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    auto batch = BuildVerificationBatch(llmq_params, signOffset, ban, pend);
    if (!batch) return {};

    cxxtimer::Timer verifyTimer(true);
    batch->batchVerifier.Verify();
    verifyTimer.stop();

    LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- verified locks. count=%d, alreadyVerified=%d, vt=%d, nodes=%d\n",
             __func__, batch->verifyCount, batch->alreadyVerified,
             verifyTimer.count(), batch->batchVerifier.GetUniqueSourceCount());

    return ApplyVerificationResults(llmq_params, ban, *batch, pend);
}

void NetInstantSend::ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
{
    // Around the switch to BLS24-509 locks of both versions can be pending. Each is checked against
    // the quorum type of its version. One of BLS12-381 that waited until the node's next block is the
    // switch is not taken (ProcessInstantSendLock), so it is not verified either.
    const auto& consensus{Params().GetConsensus()};
    if (consensus.llmqTypeDIP0024InstantSendBls24 != Consensus::LLMQType::LLMQ_NONE) {
        if (const CBlockIndex* tip{WITH_LOCK(::cs_main, return m_chainman.ActiveTip())};
            !llmq::TakesInstantSendLock(m_chainman, tip, /*bls24_lock=*/false)) {
            std::erase_if(locks_to_process, [](const instantsend::PendingISLockEntry& pending) {
                return pending.islock->nVersion != instantsend::InstantSendLock::BLS24_VERSION;
            });
        }
        std::vector<instantsend::PendingISLockEntry> bls24_locks;
        std::erase_if(locks_to_process, [&](instantsend::PendingISLockEntry& pending) {
            if (pending.islock->nVersion != instantsend::InstantSendLock::BLS24_VERSION) return false;
            bls24_locks.emplace_back(std::move(pending));
            return true;
        });
        if (!bls24_locks.empty()) {
            ProcessPendingISLocks(consensus.llmqTypeDIP0024InstantSendBls24, std::move(bls24_locks));
        }
        if (locks_to_process.empty()) return;
    }
    ProcessPendingISLocks(consensus.llmqTypeDIP0024InstantSend, std::move(locks_to_process));
}

void NetInstantSend::ProcessPendingISLocks(Consensus::LLMQType llmqType,
                                           std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
{
    // TODO Investigate if leaving this is ok
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    assert(llmq_params_opt);
    const auto& llmq_params = llmq_params_opt.value();
    auto dkgInterval = llmq_params.dkgInterval;

    // First check against the current active set and don't ban
    auto bad_is_locks = ProcessPendingInstantSendLocks(llmq_params, /*signOffset=*/0, /*ban=*/false, locks_to_process);
    if (!bad_is_locks.empty()) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- doing verification on old active set\n", __func__);

        // filter out valid IS locks from "pend" - keep only bad ones
        std::vector<instantsend::PendingISLockEntry> still_pending;
        still_pending.reserve(bad_is_locks.size());
        for (auto& pending : locks_to_process) {
            if (bad_is_locks.contains(pending.islock_hash)) {
                still_pending.emplace_back(std::move(pending));
            }
        }
        // Now check against the previous active set, only to decide whether to ban: a lock that fails
        // here too has a forged signature, while one that passes is an altered copy of an older lock.
        // Without rotation there is no previous set: the same quorum is looked up again and may accept the lock
        ProcessPendingInstantSendLocks(llmq_params, dkgInterval, /*ban=*/true, still_pending);
    }
    uiInterface.NotifyInstantSendChanged();
}

bool NetInstantSend::ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock)
{
    LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: processing islock, peer=%d\n", __func__,
             islock->txid.ToString(), hash.ToString(), from);

    if (m_signer) {
        m_signer->ClearLockFromQueue(islock);
    }
    // Where every lock is written, whenever it arrived and whoever completed it
    if (bls24::Enabled() &&
        !llmq::TakesInstantSendLock(m_chainman, WITH_LOCK(::cs_main, return m_chainman.ActiveTip()),
                                    islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION)) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: not taken at this height\n", __func__,
                 islock->txid.ToString(), hash.ToString());
        return false;
    }
    if (m_is_manager.Rules().Forgotten(*islock)) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: forgotten, dropped, peer=%d\n", __func__,
                 islock->txid.ToString(), hash.ToString(), from);
        return false;
    }
    if (!m_is_manager.PreVerifyIsLock(hash, islock, from)) return false;

    uint256 hashBlock{};
    auto tx = GetTransaction(nullptr, &m_mempool, islock->txid, hashBlock, m_chainman.m_blockman);
    const bool found_transaction{tx != nullptr};
    if (found_transaction && islock->inputs != instantsend::GetLockInputs(*tx)) {
        // A lock must pin exactly the transaction's lock inputs. For an asset unlock that is
        // the withdrawal's synthetic outpoint; anything else would poison conflict tracking of
        // unrelated coins. (Ordinary transactions can only fail this with a lock whose txid
        // does not match its inputs, which the signing quorum never produces.) A lock for a
        // transaction we do not have yet is parked and comes back through here once the
        // transaction arrives; until then its inputs are trusted like any quorum-signed lock's.
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: lock inputs do not match the transaction, peer=%d\n",
                  __func__, islock->txid.ToString(), hash.ToString(), from);
        return false;
    }
    // we ignore failure here as we must be able to propagate the lock even if we don't have the TX locally
    const auto minedHeight = GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), hashBlock);
    bool left_mempool{false};
    bool stored{found_transaction};
    // Where locks have epochs, a lock that does not bind the next block takes nothing out of the
    // mempool, and one of a transaction that counted as locked already tells nobody
    const bool epochs{m_is_manager.Rules().EpochsPossible()};
    // (held beside a stored lock of another transaction, whose transaction may be in a block, locked)
    const bool held_beside{epochs && m_is_manager.ConflictsWithStoredLock(*islock)};
    const bool counted_before{epochs && m_is_manager.CountsAsLocked(islock->txid)};
    if (found_transaction) {
        // Let's see if the TX that was locked by this islock is already mined in a ChainLocked block. If yes,
        // we can simply ignore the islock, as the ChainLock implies locking of all TXs in that chain
        if (minedHeight.has_value() && m_chainlocks.HasChainLock(*minedHeight, hashBlock)) {
            LogPrint(BCLog::INSTANTSEND,
                     "NetInstantSend::%s -- txlock=%s, islock=%s: dropping islock as it already got a "
                     "ChainLock in block %s, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), hashBlock.ToString(), from);
            return false;
        }
        LOCK(m_mempool.cs);
        m_mempool.PinInstantSendLocked(islock->txid);
        m_is_manager.WriteNewISLock(hash, islock, minedHeight);
        left_mempool = hashBlock.IsNull() && !m_mempool.exists(islock->txid);
    } else if (held_beside) {
        // Its transaction may never reach this node's mempool, which holds the other: the lock is
        // held beside the other all the same, as it is by a node that got them the other way round
        m_is_manager.HoldWithoutTx(hash, islock);
        stored = true;
    } else {
        // (where locks have epochs, a lock that could not be parked is not taken: its recovered
        // signature would stand in the way of signing another transaction on its request id)
        if (!m_is_manager.AddPendingISLock(hash, islock, from) && epochs) return false;
        // The transaction may have arrived since it was looked up, too early to find this lock.
        // The lock then comes back through here, this time with its transaction.
        if (const auto arrived{m_mempool.get(islock->txid)}; arrived && m_is_manager.AttachISLockToTx(arrived)) return true;
    }

    // This will also add children TXs to pendingRetryTxs
    m_is_manager.RemoveNonLockedTx(islock->txid, true);
    // We don't need the recovered sigs for the inputs anymore. This prevents unnecessary propagation of these sigs.
    // We only need the ISLOCK from now on to detect conflicts
    TruncateRecoveredSigsForInputs(*islock);
    if (!ResolveBlockConflicts(hash, *islock, held_beside)) return false;
    // (forgotten under views made since it was checked, it would otherwise stay until what is
    // forgotten changes again)
    const bool removed{epochs && stored && m_is_manager.RemoveIfForgotten(hash, *islock)};
    if (epochs && stored && !removed) {
        // A lock that waits for its transaction and conflicts with this one is held beside it
        for (const auto& [waiting_hash, waiting] : m_is_manager.StoreWaitingConflictsOf(*islock)) {
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: held beside islock=%s\n", __func__,
                     waiting->txid.ToString(), waiting_hash.ToString(), hash.ToString());
            if (!ResolveBlockConflicts(waiting_hash, *waiting, /*held_beside=*/true)) continue;
            if (const auto arrived{m_mempool.get(waiting->txid)}) TakeHeldLock(arrived, waiting_hash, waiting);
        }
    }
    if (held_beside && !found_transaction && !removed) {
        // (its transaction may have arrived while the lock was stored)
        if (const auto arrived{m_mempool.get(islock->txid)}) TakeHeldLock(arrived, hash, islock);
    }

    if (found_transaction && (!epochs || m_is_manager.Rules().BindsNext(*islock))) {
        RemoveMempoolConflictsForLock(hash, *islock);
    }
    if (found_transaction && (!epochs || (!counted_before && m_is_manager.CountsAsLocked(islock->txid)))) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- notify about lock %s for tx %s\n", __func__,
                 hash.ToString(), tx->GetHash().ToString());
        GetMainSignals().NotifyTransactionLock(tx, islock);
        // bump m_mempool counter to make sure newly locked txes are picked up by getblocktemplate
        m_mempool.AddTransactionsUpdated(1);
    }

    CInv inv(MSG_ISDLOCK, hash);
    if (found_transaction) {
        m_peer_manager->PeerRelayInvFiltered(inv, *tx);
    } else {
        m_peer_manager->PeerRelayInvFiltered(inv, islock->txid);
    }
    if (!found_transaction || left_mempool) m_peer_manager->PeerAskPeersForTransaction(islock->txid);
    return true;
}

void NetInstantSend::WorkThreadMain()
{
    while (!workInterrupt) {
        bool fMoreWork = [&]() -> bool {
            if (!m_is_manager.IsInstantSendEnabled()) return false;

            auto [more_work, locks] = m_is_manager.FetchPendingLocks();
            if (!locks.empty()) {
                ProcessPendingISLocks(std::move(locks));
            }
            if (m_signer) {
                m_signer->ProcessPendingRetryLockTxs(m_is_manager.PrepareTxToRetry());
            }
            return more_work;
        }();

        if (!fMoreWork && !workInterrupt.sleep_for(WORK_THREAD_SLEEP_INTERVAL)) {
            return;
        }
    }
}

void NetInstantSend::TransactionAddedToMempool(const CTransactionRef& tx, int64_t, uint64_t mempool_sequence)
{
    if (!m_is_manager.IsInstantSendEnabled() || !m_mn_sync.IsBlockchainSynced() || !instantsend::HasLockInputs(*tx)) {
        return;
    }

    instantsend::InstantSendLockPtr islock = m_is_manager.AttachISLockToTx(tx);
    const bool epochs{m_is_manager.Rules().EpochsPossible()};
    if (epochs && (islock == nullptr || !m_is_manager.Rules().BindsNext(*islock))) {
        // A lock held while its transaction was unknown (ProcessInstantSendLock) does not come back
        // through there, nor is it what was attached, which binds nothing here
        if (auto stored{m_is_manager.GetInstantSendLockByTxid(tx->GetHash())}; stored && m_is_manager.Rules().BindsNext(*stored)) {
            TakeHeldLock(tx, ::SerializeHash(*stored), stored);
            return;
        }
    }
    if (islock == nullptr || (epochs && !m_is_manager.Rules().BindsNext(*islock))) {
        if (m_signer) {
            m_signer->ProcessTx(*tx, false, Params().GetConsensus());
        }
        // TX is not locked, so make sure it is tracked
        m_is_manager.AddNonLockedTx(tx, nullptr);
    } else {
        RemoveMempoolConflictsForLock(::SerializeHash(*islock), *islock);
    }
}

void NetInstantSend::TakeHeldLock(const CTransactionRef& tx, const uint256& hash, const instantsend::InstantSendLockPtr& islock)
{
    WITH_LOCK(m_mempool.cs, m_mempool.PinInstantSendLocked(tx->GetHash()));
    m_is_manager.RemoveNonLockedTx(tx->GetHash(), true);
    if (m_is_manager.Rules().BindsNext(*islock)) RemoveMempoolConflictsForLock(hash, *islock);
    // (a lock stored with its transaction was told of then)
    if (m_is_manager.TakeHeldWithoutTx(hash) && m_is_manager.CountsAsLocked(tx->GetHash())) {
        GetMainSignals().NotifyTransactionLock(tx, islock);
        m_mempool.AddTransactionsUpdated(1);
    }
}

void NetInstantSend::ClearConflicting(const Uint256HashMap<CTransactionRef>& to_delete)
{
    for (const auto& [_, tx] : to_delete) {
        m_is_manager.RemoveNonLockedTx(tx->GetHash(), false);
        if (m_signer) {
            m_signer->ClearInputsOfTx(*tx);
        }
    }
}

void NetInstantSend::RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock)
{
    Uint256HashMap<CTransactionRef> toDelete;

    {
        LOCK(m_mempool.cs);

        for (const auto& in : islock.inputs) {
            auto it = m_mempool.mapNextTx.find(in);
            if (it == m_mempool.mapNextTx.end()) {
                continue;
            }
            if (it->second->GetHash() != islock.txid) {
                toDelete.emplace(it->second->GetHash(), m_mempool.get(it->second->GetHash()));

                LogPrintf("%s -- txid=%s, mempool TX %s with input %s conflicts with islock=%s\n", __func__,
                          islock.txid.ToString(), it->second->GetHash().ToString(), in.ToStringShort(), hash.ToString());
            }
        }

        for (const auto& p : toDelete) {
            m_mempool.removeRecursive(*p.second, MemPoolRemovalReason::CONFLICT);
        }
        // Asset unlocks have no inputs, so mapNextTx cannot reveal another instance of the
        // locked withdrawal; the mempool tracks them by index instead.
        if (const auto locked_tx = m_mempool.get(islock.txid)) {
            m_mempool.removeAssetUnlockConflicts(*locked_tx);
        }
    }
    ClearConflicting(toDelete);
}

void NetInstantSend::SynchronousUpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork,
                                                bool fInitialDownload)
{
    m_is_manager.CacheTipHeight(pindexNew);
    // At every tip change and reorganisation (its callers hold cs_main already)
    if (m_is_manager.Rules().EpochsPossible()) WITH_LOCK(::cs_main, RefreshEpochViews());
}

void NetInstantSend::InitializeCurrentBlockTip(const CBlockIndex* tip, bool ibd)
{
    if (!m_is_manager.Rules().EpochsPossible()) return;
    // (an import connects its blocks before this; a view made while blocks were connected in
    // initial block download may be empty, and a lock may come before the next block)
    WITH_LOCK(::cs_main, RefreshEpochViews());
    AfterEpochViews();
}

void NetInstantSend::RefreshEpochViews()
{
    AssertLockHeld(::cs_main);
    const CBlockIndex* best_chainlocked{m_chainlocks.GetBestChainlockWithPindex().second};
    const CChain& chain{m_chainman.ActiveChain()};
    if (best_chainlocked != nullptr && !chain.Contains(best_chainlocked)) best_chainlocked = nullptr;
    if (m_is_manager.Rules().Refresh(chain.Tip(), best_chainlocked)) m_retry_signing = true;
}

void NetInstantSend::AfterEpochViews()
{
    if (!m_is_manager.Rules().EpochsPossible()) return;
    bool forgot{false};
    for (const auto& islock : m_is_manager.RemoveForgottenLocks(m_is_manager.GetTipHeight())) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: forgotten\n", __func__,
                 islock->txid.ToString(), ::SerializeHash(*islock).ToString());
        TruncateRecoveredSigsForInputs(*islock);
        forgot = true;
    }
    if (!m_signer || !(m_retry_signing.exchange(false) || forgot)) return;
    // What a masternode may sign may have changed: every transaction in the mempool that has no
    // lock that binds the next block is signed again, as is every one in a block that is not
    // ChainLocked yet
    std::vector<CTransactionRef> in_mempool;
    {
        LOCK(m_mempool.cs);
        in_mempool.reserve(m_mempool.mapTx.size());
        for (const auto& entry : m_mempool.mapTx) {
            if (instantsend::HasLockInputs(entry.GetTx())) in_mempool.push_back(entry.GetSharedTx());
        }
    }
    for (const auto& tx : in_mempool) {
        if (!m_is_manager.CountsAsLocked(tx->GetHash())) m_is_manager.AddNonLockedTx(tx, nullptr);
    }
    m_signer->ProcessPendingRetryLockTxs(m_is_manager.GetUnminedNonLockedTxs());
    m_signer->ProcessPendingRetryLockTxs(m_is_manager.GetMinedNonLockedTxs(), /*retroactive=*/true);
}

void NetInstantSend::UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
{
    AfterEpochViews();
    // A masternode's own votes on inputs go when its votes do
    if (m_signer && m_is_manager.Rules().EpochsPossible()) {
        m_is_manager.CleanupOwnInputVotes(GetTime<std::chrono::seconds>().count() - m_sigman.MaxRecoveredSigsAge());
    }

    bool fDIP0008Active = pindexNew->pprev && pindexNew->pprev->nHeight >= Params().GetConsensus().DIP0008Height;

    if (m_chainlocks.IsEnabled() && fDIP0008Active) {
        // Nothing to do here. We should keep all islocks and let chainlocks handle them.
        return;
    }

    int nConfirmedHeight = pindexNew->nHeight - Params().GetConsensus().nInstantSendKeepLock;
    const CBlockIndex* pindex = pindexNew->GetAncestor(nConfirmedHeight);

    if (pindex) {
        HandleFullyConfirmedBlock(pindex);
    }
}

void NetInstantSend::TransactionRemovedFromMempool(const CTransactionRef& tx, MemPoolRemovalReason reason,
                                                   uint64_t mempool_sequence)
{
    m_is_manager.TransactionIsRemoved(tx);
}

void NetInstantSend::BlockConnected(ChainstateRole role, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    // Only the active chainstate's blocks concern this subscriber.
    if (role == ChainstateRole::BACKGROUND) {
        return;
    }
    if (!m_is_manager.IsInstantSendEnabled()) {
        return;
    }

    m_is_manager.CacheTipHeight(pindex);

    if (m_mn_sync.IsBlockchainSynced()) {
        const bool has_chainlock = m_chainlocks.HasChainLock(pindex->nHeight, pindex->GetBlockHash());
        for (const auto& tx : pblock->vtx) {
            if (!instantsend::HasLockInputs(*tx)) {
                continue;
            }

            if (!m_is_manager.CountsAsLocked(tx->GetHash()) && !has_chainlock) {
                // A mined asset unlock is not locked retroactively: its lock exists to make
                // pending withdrawals spendable, and ChainLocks do not wait for it. It is still
                // tracked so a lock binding its withdrawal index to another txid is detected.
                if (m_signer && !tx->vin.empty()) {
                    m_signer->ProcessTx(*tx, true, Params().GetConsensus());
                }
                // TX is not locked, so make sure it is tracked
                m_is_manager.AddNonLockedTx(tx, pindex);
            } else {
                // TX is locked, so make sure we don't track it anymore
                m_is_manager.RemoveNonLockedTx(tx->GetHash(), true);
            }
        }
        // The new tip may have moved a pending withdrawal into its height window or freed
        // enough of the credit pool limit for every pending withdrawal to fit
        m_is_manager.RetryUnminedAssetUnlocks();
        // Locked transactions it mined leave the mempool, so the feerate asked for a lock may fall. At the block
        // below the switch to BLS24-509 what waited through the pause is offered to the quorums of that curve.
        const int switch_height{m_chainman.InstantSendSwitchHeight(pindex)};
        const bool fee_fell{m_signer && m_signer->LockFeeFloorFell()};
        if (m_signer && (fee_fell || (switch_height != 0 && pindex->nHeight + 1 == switch_height))) {
            m_signer->RetryTxsPayingLockFee(m_is_manager.GetUnminedNonLockedTxs());
        }
    }
    m_is_manager.WriteBlockISLocks(pblock, pindex);
}

void NetInstantSend::BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected)
{
    m_is_manager.CacheDisconnectBlock(pindexDisconnected);
    m_is_manager.CacheTipHeight(pindexDisconnected->pprev);
    m_is_manager.RemoveBlockISLocks(pblock, pindexDisconnected);
}

void NetInstantSend::NotifyChainLock(const CBlockIndex* pindex, const std::shared_ptr<const chainlock::ChainLockSig>& clsig)
{
    HandleFullyConfirmedBlock(pindex);
    if (!m_is_manager.Rules().EpochsPossible()) return;
    WITH_LOCK(::cs_main, RefreshEpochViews());
    AfterEpochViews();
}

bool NetInstantSend::ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock, bool held_beside)
{
    auto conflicts = m_is_manager.RetrieveISConflicts(islockHash, islock);
    if (held_beside) {
        // A transaction of the lock it is held beside may be in a block already, locked: no less a
        // conflict, as ConnectBlock decides, than one that is not
        for (auto& [pindex, txs] : MinedConflictsAboveChainLock(islock)) conflicts[pindex].merge(txs);
    }
    if (m_is_manager.Rules().EpochsPossible()) {
        // A block the lock does not bind is no conflict of it, as ConnectBlock decides
        LOCK(::cs_main);
        std::erase_if(conflicts, [&](const auto& p) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return !m_is_manager.Rules().Binds(islock, p.first->pprev); });
    }
    if (conflicts.empty()) return true;

    // Until a snapshot chainstate is validated in the background, it does not
    // move away from blocks it cannot fully check: the chain wins and the lock
    // is discarded, stored or still waiting for its transaction, so it is
    // neither applied, announced nor relayed. A peer that asked for it since
    // it was stored may still have been sent it. This holds for a ChainLocked
    // conflict too.
    if (m_chainman.IsSnapshotActiveAndUnvalidated()) {
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: conflicting blocks are kept before snapshot "
                  "validation completes, discarding the lock\n",
                  __func__, islock.txid.ToString(), islockHash.ToString());
        m_is_manager.RemoveConflictingLock(islockHash, islock);
        m_is_manager.RemovePendingNoTxLock(islockHash);
        return false;
    }

    // Lets see if any of the conflicts was already mined into a ChainLocked block
    bool hasChainLockedConflict = false;
    for (const auto& p : conflicts) {
        const auto* pindex = p.first;
        if (m_chainlocks.HasChainLock(pindex->nHeight, pindex->GetBlockHash())) {
            hasChainLockedConflict = true;
            break;
        }
    }

    // If a conflict was mined into a ChainLocked block, then we have no other choice and must prune the ISLOCK and all
    // chained ISLOCKs that build on top of this one. The probability of this is practically zero and can only happen
    // when large parts of the masternode network are controlled by an attacker. In this case we must still find
    // consensus and its better to sacrifice individual ISLOCKs then to sacrifice whole ChainLocks.
    if (hasChainLockedConflict) {
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: at least one conflicted TX already got a ChainLock\n",
                  __func__, islock.txid.ToString(), islockHash.ToString());
        m_is_manager.RemoveConflictingLock(islockHash, islock);
        return true;
    }

    // A pruned node that cannot undo a block because block data it needs was
    // pruned stalls instead of moving away from it: the lock stays, and its
    // conflicts are given up on. A node that cannot read a block is shutting
    // down.
    const auto give_up{[&](const BlockValidationState& state) {
        if (IsLocalEvoStateError(state)) return true;
        if (m_chainman.m_interrupt) return false;
        // This should not have happened and we are in a state were it's not safe to continue anymore
        assert(false);
        return false;
    }};

    bool hasTxForLock = m_is_manager.HasTxForLock(islockHash);

    bool activateBestChain = false;
    for (const auto& p : conflicts) {
        const auto* pindex = p.first;
        ClearConflicting(p.second);

        LogPrintf("NetInstantSend::%s -- invalidating block %s\n", __func__, pindex->GetBlockHash().ToString());

        BlockValidationState state;
        // need non-const pointer
        auto pindex2 = WITH_LOCK(::cs_main, return m_chainman.ActiveChainstate().m_blockman.LookupBlockIndex(pindex->GetBlockHash()));
        const bool invalidated{m_chainman.ActiveChainstate().InvalidateBlock(state, pindex2)};
        if (!hasTxForLock) {
            // Without the locked transaction the invalidation is only temporary,
            // also when it stopped partway.
            LogPrintf("NetInstantSend::%s -- resetting block %s\n", __func__, pindex2->GetBlockHash().ToString());
            LOCK(::cs_main);
            m_chainman.ActiveChainstate().ResetBlockFailureFlags(pindex2);
        }
        if (!invalidated) {
            LogPrintf("NetInstantSend::%s -- InvalidateBlock failed: %s\n", __func__, state.ToString());
            return give_up(state);
        }
        if (hasTxForLock) activateBestChain = true;
    }

    if (activateBestChain) {
        BlockValidationState state;
        if (!m_chainman.ActiveChainstate().ActivateBestChain(state)) {
            LogPrintf("NetInstantSend::%s -- ActivateBestChain failed: %s\n", __func__, state.ToString());
            return give_up(state);
        }
    }
    return true;
}

std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> NetInstantSend::MinedConflictsAboveChainLock(
    const instantsend::InstantSendLock& islock) const
{
    // (blocks a ChainLock covers are not reconsidered, nor, without one, blocks more than 24 deep:
    // a node that held both locks before such a block came refused it, one that learns of the
    // conflict later keeps it, as with a lock that comes after its conflict is ChainLocked)
    constexpr int MAX_BLOCKS{24};
    std::vector<const CBlockIndex*> blocks;
    {
        LOCK(::cs_main);
        for (const CBlockIndex* pindex{m_chainman.ActiveChain().Tip()};
             pindex != nullptr && blocks.size() < MAX_BLOCKS && !m_chainlocks.HasChainLock(pindex->nHeight, pindex->GetBlockHash());
             pindex = pindex->pprev) {
            blocks.push_back(pindex);
        }
    }
    const std::set<COutPoint> inputs(islock.inputs.begin(), islock.inputs.end());
    std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> conflicts;
    for (const CBlockIndex* pindex : blocks) {
        CBlock block;
        if (!m_chainman.m_blockman.ReadBlockFromDisk(block, *pindex)) continue;
        for (const auto& tx : block.vtx) {
            if (tx->GetHash() == islock.txid) continue;
            if (std::ranges::any_of(tx->vin, [&](const CTxIn& in) { return inputs.contains(in.prevout); })) {
                conflicts[pindex].emplace(tx->GetHash(), tx);
            }
        }
    }
    return conflicts;
}

void NetInstantSend::TruncateRecoveredSigsForInputs(const instantsend::InstantSendLock& islock)
{
    auto ids = GetIdsFromLockable(islock.inputs, islock.epoch);
    if (m_signer) {
        m_signer->ClearInputsFromQueue(ids);
    }
    for (const auto& id : ids) {
        // The votes on the inputs of a lock are of the quorum type that signed the lock
        m_sigman.TruncateRecoveredSig(InstantSendTypeOf(islock), id);
    }
}

void NetInstantSend::HandleFullyConfirmedBlock(const CBlockIndex* pindex)
{
    if (!m_is_manager.IsInstantSendEnabled()) {
        return;
    }

    auto removeISLocks = m_is_manager.RemoveConfirmedInstantSendLocks(pindex);
    for (const auto& [islockHash, islock] : removeISLocks) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: removed islock as it got fully confirmed\n",
                 __func__, islock->txid.ToString(), islockHash.ToString());

        // And we don't need the recovered sig for the ISLOCK anymore, as the block in which it got mined is considered
        // fully confirmed now
        m_sigman.TruncateRecoveredSig(InstantSendTypeOf(*islock), islock->GetRequestId());

        // No need to keep recovered sigs for fully confirmed IS locks, as there is no chance for conflicts
        // from now on. All inputs are spent now and can't be spend in any other TX.
        TruncateRecoveredSigsForInputs(*islock);
    }
}
