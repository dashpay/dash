// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/net_signing.h>

#include <bls/bls_batchverifier.h>
#include <bls/scheme.h>
#include <consensus/params.h>
#include <llmq/quorums.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <spork.h>

#include <logging.h>
#include <streams.h>
#include <util/std23.h>
#include <util/thread.h>
#include <validation.h>
#include <validationinterface.h>

#include <bls/bls.h>
#include <ctpl_stl.h>
#include <cxxtimer.hpp>
#include <llmq/params.h>
#include <llmq/types.h>
#include <net.h>
#include <net_processing.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>
#include <util/threadinterrupt.h>
#include <util/time.h>

#include <algorithm>
#include <assert.h>
#include <compare>
#include <functional>
#include <ios>
#include <list>
#include <optional>
#include <set>
#include <stddef.h>
#include <stdint.h>
#include <type_traits>
#include <unordered_map>
#include <variant>

namespace llmq {
std::vector<CBatchedSigShares> UnserializeBatchedSigShares(DataStream& vRecv, const BLSCurve curve)
{
    std::vector<CBatchedSigShares> msgs;
    const uint64_t msgs_size{ReadCompactSize(vRecv, /*range_check=*/false)};
    if (msgs_size > MAX_MSGS_TOTAL_BATCHED_SIGS) {
        throw std::ios_base::failure("QBSIGSHARES batch count too large");
    }
    msgs.reserve(msgs_size);
    size_t total_sigs_count{0};
    while (msgs.size() < msgs_size) {
        msgs.emplace_back().curve = curve;
        vRecv >> msgs.back();
        total_sigs_count += msgs.back().sigShares.size();
        if (total_sigs_count > MAX_MSGS_TOTAL_BATCHED_SIGS) {
            throw std::ios_base::failure("QBSIGSHARES sig share count too large");
        }
    }
    return msgs;
}

void NetSigning::ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv)
{
    if (msg_type == NetMsgType::QSIGREC) {
        auto recoveredSig = std::make_shared<CRecoveredSig>();
        vRecv >> *recoveredSig;

        WITH_LOCK(cs_main, m_peer_manager->PeerEraseObjectRequest(pfrom.GetId(), CInv{MSG_QUORUM_RECOVERED_SIG,
                                                                                      recoveredSig->GetHash()}));

        const auto llmq{m_chainman.GetLLMQAtTip(recoveredSig->getLlmqType())};
        if (llmq.inactive) {
            LogPrint(BCLog::LLMQ_SIGS, "NetSigning::%s -- recovered sig of llmqType[%d] not enabled at the tip, peer=%d\n",
                     __func__, std23::to_underlying(recoveredSig->getLlmqType()), pfrom.GetId());
            return;
        }
        if (!llmq.params.has_value()) {
            BanNode(pfrom.GetId(), /*mark_shares_banned=*/false);
            return;
        }

        m_sig_manager.VerifyAndProcessRecoveredSig(pfrom.GetId(), std::move(recoveredSig));
    }

    if (m_shares_manager == nullptr) return;

    if (m_sporkman.IsSporkActive(SPORK_21_QUORUM_ALL_CONNECTED) && msg_type == NetMsgType::QSIGSHARE) {
        std::vector<CSigShare> receivedSigShares;
        try {
            if (!UnserializeVectorWithMaxSize(vRecv, receivedSigShares, CSigSharesManager::MAX_MSGS_SIG_SHARES)) {
                throw std::ios_base::failure("QSIGSHARE vector size too large");
            }
        } catch (const std::ios_base::failure& e) {
            LogPrint(BCLog::LLMQ_SIGS, "NetSigning::%s -- rejected %s from peer=%d: %s\n",
                     __func__, msg_type, pfrom.GetId(), e.what());
            BanNode(pfrom.GetId());
            throw;
        }

        for (const auto& sigShare : receivedSigShares) {
            // The LLMQ type comes straight off the wire as an unvalidated uint8_t. Reject types
            // this chain doesn't register before touching ProcessMessageSigShare(): the quorum
            // caches are keyed by LLMQ type and only pre-seeded for Params().GetConsensus().llmqs,
            // so an unknown type would default-construct a zero-capacity cache and abort the node.
            // The sibling handlers (QSIGREC, QSIGSESANN, QFCOMMITMENT, QGETDATA) gate the same way.
            const auto llmq{m_chainman.GetLLMQAtTip(sigShare.getLlmqType())};
            if (llmq.inactive) {
                LogPrint(BCLog::LLMQ_SIGS, "NetSigning::%s -- sig share of llmqType[%d] not enabled at the tip, peer=%d\n",
                         __func__, std23::to_underlying(sigShare.getLlmqType()), pfrom.GetId());
                continue;
            }
            if (!llmq.params.has_value()) {
                LogPrint(BCLog::LLMQ_SIGS, "NetSigning::%s -- invalid llmqType[%d] from peer=%d\n", __func__,
                         std23::to_underlying(sigShare.getLlmqType()), pfrom.GetId());
                BanNode(pfrom.GetId());
                return;
            }
            if (!m_shares_manager->ProcessMessageSigShare(pfrom, sigShare)) {
                BanNode(pfrom.GetId());
            }
        }
    }

    if (msg_type == NetMsgType::QSIGSESANN) {
        std::vector<CSigSesAnn> msgs;
        try {
            if (!UnserializeVectorWithMaxSize(vRecv, msgs, CSigSharesManager::MAX_MSGS_CNT_QSIGSESANN)) {
                throw std::ios_base::failure("QSIGSESANN vector size too large");
            }
        } catch (const std::ios_base::failure& e) {
            LogPrint(BCLog::LLMQ_SIGS, "NetSigning::%s -- rejected %s from peer=%d: %s\n",
                     __func__, msg_type, pfrom.GetId(), e.what());
            BanNode(pfrom.GetId());
            throw;
        }
        if (!std::ranges::all_of(msgs, [this, &pfrom](const auto& ann) {
                return m_shares_manager->ProcessMessageSigSesAnn(pfrom, ann);
            })) {
            BanNode(pfrom.GetId());
            return;
        }
    } else if (msg_type == NetMsgType::QSIGSHARESINV || msg_type == NetMsgType::QGETSIGSHARES) {
        std::vector<CSigSharesInv> msgs;
        try {
            if (!UnserializeVectorWithMaxSize(vRecv, msgs, CSigSharesManager::MAX_MSGS_CNT_QSIGSHARES)) {
                throw std::ios_base::failure("QSIGSHARESINV vector size too large");
            }
        } catch (const std::ios_base::failure& e) {
            LogPrint(BCLog::LLMQ_SIGS, "NetSigning::%s -- rejected %s from peer=%d: %s\n",
                     __func__, msg_type, pfrom.GetId(), e.what());
            BanNode(pfrom.GetId());
            throw;
        }
        if (!std::ranges::all_of(msgs, [this, &pfrom, &msg_type](const auto& inv) {
                return m_shares_manager->ProcessMessageSigShares(pfrom, inv, msg_type);
            })) {
            BanNode(pfrom.GetId());
            return;
        }
    } else if (msg_type == NetMsgType::QBSIGSHARES || msg_type == NetMsgType::QBSIGSHARES24) {
        const BLSCurve curve{msg_type == NetMsgType::QBSIGSHARES24 ? BLSCurve::Bls24_509 : BLSCurve::Bls12_381};
        if (curve == BLSCurve::Bls24_509 && !HasSigningTypeOfCurve(curve)) {
            // A message of a curve the chain has no quorum type of is one the node does not know
            return;
        }
        std::vector<CBatchedSigShares> msgs;
        try {
            msgs = UnserializeBatchedSigShares(vRecv, curve);
        } catch (const std::ios_base::failure& e) {
            LogPrint(BCLog::LLMQ_SIGS, "NetSigning::%s -- rejected %s from peer=%d: %s\n",
                     __func__, msg_type, pfrom.GetId(), e.what());
            BanNode(pfrom.GetId());
            throw;
        }
        if (!std::ranges::all_of(msgs, [this, &pfrom](const auto& bs) {
                return m_shares_manager->ProcessMessageBatchedSigShares(pfrom, bs);
            })) {
            BanNode(pfrom.GetId());
            return;
        }
    }
}

bool NetSigning::HasSigningTypeOfCurve(const BLSCurve curve) const
{
    return std::ranges::any_of(m_chainman.GetConsensus().llmqs, [&](const Consensus::LLMQParams& params) {
        return Consensus::LLMQCurve(params.type) == curve && m_chainman.GetLLMQAtTip(params.type).params.has_value();
    });
}

void NetSigning::Start()
{
    // can't start new thread if we have one running already
    assert(!signing_thread.joinable());
    assert(!shares_cleaning_thread.joinable());
    assert(!shares_dispatcher_thread.joinable());

    signing_thread = std::thread(&util::TraceThread, "recsigs", [this] { WorkThreadSigning(); });

    if (m_shares_manager) {
        m_shares_manager->DispatchWakeup().ResetInterrupt();
        m_shares_manager->SendWakeup().ResetInterrupt();
        // Initialize worker pool
        int worker_count = std::clamp(static_cast<int>(std::thread::hardware_concurrency() / 2), 1, 4);
        worker_pool.resize(worker_count);
        RenameThreadPool(worker_pool, "sigsh-work");

        shares_cleaning_thread = std::thread(&util::TraceThread, "sigsh-maint", [this] { WorkThreadCleaning(); });
        shares_dispatcher_thread = std::thread(&util::TraceThread, "sigsh-dispat", [this] { WorkThreadDispatcher(); });
    }
}

void NetSigning::Interrupt()
{
    workInterrupt();
    if (m_shares_manager) {
        m_shares_manager->DispatchWakeup().Interrupt();
        m_shares_manager->SendWakeup().Interrupt();
    }
}

void NetSigning::Stop()
{
    // make sure to call InterruptWorkerThread() first
    if (!workInterrupt) {
        assert(false);
    }

    if (signing_thread.joinable()) {
        signing_thread.join();
    }

    if (m_shares_manager) {
        // Join threads FIRST to stop any pending push() calls
        if (shares_cleaning_thread.joinable()) {
            shares_cleaning_thread.join();
        }
        if (shares_dispatcher_thread.joinable()) {
            shares_dispatcher_thread.join();
        }

        // Then stop worker pool (now safe, no more push() calls)
        worker_pool.clear_queue();
        worker_pool.stop(true);
    }
}

void NetSigning::ProcessRecoveredSig(std::shared_ptr<const CRecoveredSig> recovered_sig, bool consider_proactive_relay)
{
    if (recovered_sig == nullptr) return;
    if (!m_sig_manager.ProcessRecoveredSig(recovered_sig)) return;

    auto listeners = m_sig_manager.GetListeners();
    for (auto& l : listeners) {
        auto result = l->HandleNewRecoveredSig(*recovered_sig);
        if (const auto* inv = std::get_if<CInv>(&result)) {
            m_peer_manager->PeerRelayInv(*inv);
        } else if (const auto* tx_ref = std::get_if<CTransactionRef>(&result)) {
            m_peer_manager->PeerRelayTransaction((*tx_ref)->GetHash());
        }
    }

    // TODO refactor to use a better abstraction analogous to IsAllMembersConnectedEnabled
    auto proactive_relay = consider_proactive_relay && recovered_sig->getLlmqType() != Consensus::LLMQType::LLMQ_100_67 &&
                           recovered_sig->getLlmqType() != Consensus::LLMQType::LLMQ_400_60 &&
                           recovered_sig->getLlmqType() != Consensus::LLMQType::LLMQ_400_85;
    if (m_signals) {
        m_signals->NotifyRecoveredSig(recovered_sig, recovered_sig->GetHash().ToString(), proactive_relay);
    }
}

bool NetSigning::ProcessPendingRecoveredSigs()
{
    Uint256HashMap<std::shared_ptr<const CRecoveredSig>> pending{m_sig_manager.FetchPendingReconstructed()};

    for (const auto& p : pending) {
        ProcessRecoveredSig(p.second, true);
    }

    std::unordered_map<NodeId, std::list<std::shared_ptr<const CRecoveredSig>>> recSigsByNode;
    std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CBLSPublicKey, StaticSaltedHasher> pubkeys;

    constexpr size_t MAX_UNIQUE_SESSIONS{64};
    bool more_work = m_sig_manager.CollectPendingRecoveredSigsToVerify(MAX_UNIQUE_SESSIONS, recSigsByNode, pubkeys);
    if (recSigsByNode.empty()) {
        return false;
    }

    // It's ok to perform insecure batched verification here as we verify against the quorum public keys, which are not
    // craftable by individual entities, making the rogue public key attack impossible
    CBLSBatchVerifier<NodeId, uint256> batchVerifier(false, false);

    size_t verifyCount = 0;
    for (const auto& [nodeId, v] : recSigsByNode) {
        for (const auto& recSig : v) {
            // we didn't verify the lazy signature until now
            if (!recSig->sig.Get().IsValid()) {
                batchVerifier.badSources.emplace(nodeId);
                break;
            }

            const auto& pubkey = pubkeys.at(std::make_pair(recSig->getLlmqType(), recSig->getQuorumHash()));
            batchVerifier.PushMessage(nodeId, recSig->GetHash(), recSig->buildSignHash().Get(), recSig->sig.Get(), pubkey);
            verifyCount++;
        }
    }

    cxxtimer::Timer verifyTimer(true);
    batchVerifier.Verify();
    verifyTimer.stop();

    LogPrint(BCLog::LLMQ, "NetSigning::%s -- verified recovered sig(s). count=%d, vt=%d, nodes=%d\n", __func__,
             verifyCount, verifyTimer.count(), recSigsByNode.size());

    Uint256HashSet processed;
    for (const auto& [nodeId, v] : recSigsByNode) {
        if (batchVerifier.badSources.count(nodeId)) {
            LogPrint(BCLog::LLMQ, "NetSigning::%s -- invalid recSig from other node, banning peer=%d\n", __func__, nodeId);
            BanNode(nodeId, /*mark_shares_banned=*/false);
            continue;
        }

        for (const auto& recSig : v) {
            if (!processed.emplace(recSig->GetHash()).second) {
                continue;
            }

            ProcessRecoveredSig(recSig, nodeId == -1);
        }
    }

    return more_work;
}

void NetSigning::WorkThreadSigning()
{
    while (!workInterrupt) {
        bool fMoreWork = ProcessPendingRecoveredSigs();

        constexpr auto CLEANUP_INTERVAL{5s};
        if (cleanupThrottler.TryCleanup(CLEANUP_INTERVAL)) {
            m_sig_manager.Cleanup();
        }

        // TODO Wakeup when pending signing is needed?
        if (!fMoreWork && !workInterrupt.sleep_for(std::chrono::milliseconds(100))) {
            return;
        }
    }
}

void NetSigning::RemoveDiscouragedNodeStates()
{
    assert(m_shares_manager != nullptr);
    m_shares_manager->RemoveNodesIf([this](NodeId node_id) { return m_peer_manager->PeerShouldBeDiscouraged(node_id); });
}

void NetSigning::BanNode(NodeId nodeId, bool mark_shares_banned)
{
    if (nodeId == -1) return;

    m_peer_manager->PeerMisbehaving(nodeId, 100);
    // Drop any not-yet-verified recovered sigs still queued for this peer so a flood's backlog
    // does not keep burning the single recsig worker after we have already decided to ban. A
    // QSIGREC processed concurrently with a ban issued from a worker thread can still re-queue
    // entries; FinalizeNode() purges those once the peer is gone for good.
    m_sig_manager.RemoveNode(nodeId);
    if (mark_shares_banned && m_shares_manager) {
        m_shares_manager->MarkAsBanned(nodeId);
    }
}

void NetSigning::WorkThreadCleaning()
{
    assert(m_shares_manager);

    auto next_pass{SteadyClock::now()};
    while (!workInterrupt) {
        m_shares_manager->SendWakeup().Clear();

        if (SteadyClock::now() < next_pass) {
            // Woken for our own shares. Everything else keeps the batches the interval gives it.
            m_shares_manager->SendMessages(/*own_shares_only=*/true);
        } else {
            RemoveDiscouragedNodeStates();

            m_shares_manager->SendMessages();
            m_shares_manager->Cleanup();

            next_pass = SteadyClock::now() + 100ms;
        }

        if (!m_shares_manager->SendWakeup().WaitUntil(next_pass)) {
            return;
        }
    }
}

void NetSigning::WorkThreadDispatcher()
{
    assert(m_shares_manager);

    auto next_collect{SteadyClock::now()};
    while (!workInterrupt) {
        m_shares_manager->DispatchWakeup().Clear();

        // Dispatch all pending signs (individual tasks)
        {
            auto signs = m_shares_manager->DispatchPendingSigns();
            // Dispatch all signs to worker pool
            for (auto& work : signs) {
                if (workInterrupt) break;

                worker_pool.push([this, work = std::move(work)](int) mutable {
                    auto rs = m_shares_manager->SignAndProcessSingleShare(std::move(work));
                    ProcessRecoveredSig(rs, true);
                });
            }
        }

        for (auto& work : m_shares_manager->DispatchOptimisticRecoveries()) {
            if (workInterrupt) break;

            worker_pool.push([this, work = std::move(work)](int) {
                ProcessRecoveredSig(m_shares_manager->RecoverOptimistically(work), true);
            });
        }

        // Collect pending sig shares synchronously and dispatch each batch to a worker for parallel BLS verification.
        // Batches awaiting verification are bounded so that under flood shares back up in the capped
        // pending maps instead of migrating into the unbounded worker pool task queue.
        //
        // Each batch is bounded by actual share count (not unique-session count), so at most
        // MAX_UNVERIFIED_BATCHES * MAX_SHARES_PER_BATCH shares can be sitting in / on the worker pool at once.
        static constexpr int MAX_UNVERIFIED_BATCHES{4};
        static constexpr size_t MAX_SHARES_PER_BATCH{32};
        // Being woken for a sign request leaves incoming sig shares on their interval, and so in the same batches.
        const bool collect{SteadyClock::now() >= next_collect};
        while (collect && !workInterrupt && unverified_batches < MAX_UNVERIFIED_BATCHES) {
            std::unordered_map<NodeId, std::vector<CSigShare>> sigSharesByNodes;
            std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CQuorumCPtr, StaticSaltedHasher> quorums;

            bool more_work = m_shares_manager->CollectPendingSigSharesToVerify(MAX_SHARES_PER_BATCH, sigSharesByNodes, quorums);

            if (sigSharesByNodes.empty()) {
                break;
            }

            ++unverified_batches;
            worker_pool.push([this, sigSharesByNodes = std::move(sigSharesByNodes), quorums = std::move(quorums)](int) mutable {
                // Ensures unverified_batches is decremented on every exit path, including exceptions.
                struct UnverifiedBatchGuard {
                    std::atomic<int>& count;
                    ~UnverifiedBatchGuard() { --count; }
                } guard{unverified_batches};
                ProcessPendingSigShares(std::move(sigSharesByNodes), std::move(quorums));
            });

            if (!more_work) {
                break;
            }
        }

        if (collect) next_collect = SteadyClock::now() + 10ms;

        if (!m_shares_manager->DispatchWakeup().WaitUntil(next_collect)) {
            return;
        }
    }
}

void NetSigning::NotifyRecoveredSig(const std::shared_ptr<const CRecoveredSig>& sig, bool proactive_relay)
{
    m_peer_manager->PeerRelayRecoveredSig(*sig, proactive_relay);
}

void NetSigning::ProcessPendingSigShares(
    std::unordered_map<NodeId, std::vector<CSigShare>>&& sigSharesByNodes,
    std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CQuorumCPtr, StaticSaltedHasher>&& quorums)
{
    // It's ok to perform insecure batched verification here as we verify against the quorum public key shares,
    // which are not craftable by individual entities, making the rogue public key attack impossible
    SigShareBatchVerifier batchVerifier(false, true);

    cxxtimer::Timer prepareTimer(true);
    size_t verifyCount = 0;
    for (const auto& [nodeId, v] : sigSharesByNodes) {
        for (const auto& sigShare : v) {
            if (m_sig_manager.HasRecoveredSigForSigning(sigShare.getLlmqType(), sigShare.getId(), sigShare.getMsgHash())) {
                continue;
            }

            // Materialize the signature once. Get() internally validates, so if it returns an invalid signature,
            // we know it's malformed. This avoids calling Get() twice (once for IsValid(), once for PushMessage).
            CBLSSignature sig = sigShare.sigShare.Get();
            // we didn't check this earlier because we use a lazy BLS signature and tried to avoid doing the expensive
            // deserialization in the message thread
            if (!sig.IsValid()) {
                batchVerifier.badSources.emplace(nodeId);
                // don't process any additional shares from this node
                break;
            }

            auto quorum = quorums.at(std::make_pair(sigShare.getLlmqType(), sigShare.getQuorumHash()));
            auto pubKeyShare = quorum->GetPubKeyShare(sigShare.getQuorumMember());

            if (!pubKeyShare.IsValid()) {
                // this should really not happen (we already ensured we have the quorum vvec,
                // so we should also be able to create all pubkey shares)
                LogPrintf("NetSigning::%s -- pubKeyShare is invalid, which should not be possible here\n", __func__);
                assert(false);
            }

            PushSigShareToBatchVerifier(batchVerifier, nodeId, sigShare, sig, pubKeyShare);
            verifyCount++;
        }
    }
    prepareTimer.stop();

    cxxtimer::Timer verifyTimer(true);
    batchVerifier.Verify();
    verifyTimer.stop();

    LogPrint(BCLog::LLMQ_SIGS, "NetSigning::%s -- verified sig shares. count=%d, pt=%d, vt=%d, nodes=%d\n", __func__,
             verifyCount, prepareTimer.count(), verifyTimer.count(), sigSharesByNodes.size());

    for (const auto& [nodeId, v] : sigSharesByNodes) {
        if (batchVerifier.badSources.count(nodeId) != 0) {
            LogPrint(BCLog::LLMQ_SIGS, "NetSigning::%s -- invalid sig shares from other node, banning peer=%d\n",
                     __func__, nodeId);
            // this will also cause re-requesting of the shares that were sent by this node
            BanNode(nodeId);
            continue;
        }

        auto rec_sigs = m_shares_manager->ProcessPendingSigShares(v, quorums);
        for (const auto& rs : rec_sigs) {
            ProcessRecoveredSig(rs, true);
        }
    }
}

} // namespace llmq
