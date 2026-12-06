// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/net_signing.h>

#include <bls/bls_batchverifier.h>
#include <llmq/quorums.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <llmq/utils.h>
#include <spork.h>

#include <logging.h>
#include <streams.h>
#include <util/std23.h>
#include <util/thread.h>
#include <validationinterface.h>

#include <cxxtimer.hpp>

#include <algorithm>
#include <ranges>
#include <unordered_map>

namespace llmq {
std::vector<CBatchedSigShares> UnserializeBatchedSigShares(DataStream& vRecv, const BLSScheme scheme)
{
    std::vector<CBatchedSigShares> msgs;
    const uint64_t msgs_size{ReadCompactSize(vRecv, /*range_check=*/false)};
    if (msgs_size > MAX_MSGS_TOTAL_BATCHED_SIGS) {
        throw std::ios_base::failure("QBSIGSHARES batch count too large");
    }
    msgs.reserve(msgs_size);
    size_t total_sigs_count{0};
    while (msgs.size() < msgs_size) {
        msgs.emplace_back();
        msgs.back().scheme = scheme;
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

        const bool bls24_sig{Consensus::IsBls24LLMQ(recoveredSig->getLlmqType())};
        const CInv recsig_inv{MSG_QUORUM_RECOVERED_SIG, recoveredSig->GetHash()};
        // For a quorum type on BLS24-509, whether this node asked the peer for it is asked below
        const bool requested{
            bls24_sig ? WITH_LOCK(cs_main, return m_peer_manager->PeerConsumeGetDataResponse(pfrom.GetId(), recsig_inv)) !=
                            GetDataResponse::UNREQUESTED
                      : true};
        if (!bls24_sig) WITH_LOCK(cs_main, m_peer_manager->PeerEraseObjectRequest(pfrom.GetId(), recsig_inv));

        if (!Params().GetLLMQ(recoveredSig->getLlmqType()).has_value()) {
            BanNode(pfrom.GetId(), /*mark_shares_banned=*/false);
            return;
        }
        if (Consensus::IsBls24LLMQ(recoveredSig->getLlmqType()) && !m_sig_manager.IsBls24Active()) {
            // Until the deployment is active a quorum type of BLS24-509 is the unknown type it is
            // without the curve, where its message is read with a signature of BLS12-381: too
            // short a message ends there, any other names a type that does not exist
            if (vRecv.size() < BLS_CURVE_SIG_SIZE - BLS24_SIG_SIZE) {
                throw std::ios_base::failure("DataStream::read(): end of data");
            }
            BanNode(pfrom.GetId(), /*mark_shares_banned=*/false);
            return;
        }

        // A recovered signature on BLS24-509 costs fifteen times one on BLS12-381 to refuse, and a
        // batch of them is refused together. Members send theirs unasked, over connections that
        // proved a masternode key. From a peer that proved none it is taken only if this node
        // asked the peer for it, and a batch takes two of that peer: its others wait, none is dropped.
        // A masternode that is banned is such a peer too, and so is one of which a recovered signature on this
        // curve was just refused, on whatever connection it has come back.
        const uint256 masternode{bls24_sig ? m_sig_manager.Bls24MasternodeOf(pfrom.GetVerifiedProRegTxHash()) : uint256{}};
        const bool outsider{bls24_sig && masternode.IsNull()};
        if (outsider && !requested) {
            LogPrint(BCLog::LLMQ,
                     "NetSigning::%s -- recovered signature on BLS24-509 that was not asked for, from a peer without "
                     "MNAUTH, peer=%d\n",
                     __func__, pfrom.GetId());
            return;
        }
        m_sig_manager.VerifyAndProcessRecoveredSig(pfrom.GetId(), std::move(recoveredSig), /*limited=*/outsider,
                                                   masternode);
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
            if (!Params().GetLLMQ(sigShare.getLlmqType()).has_value()) {
                LogPrint(BCLog::LLMQ_SIGS, "NetSigning::%s -- invalid llmqType[%d] from peer=%d\n", __func__,
                         std23::to_underlying(sigShare.getLlmqType()), pfrom.GetId());
                BanNode(pfrom.GetId());
                return;
            }
            if (!m_shares_manager->ProcessMessageSigShare(pfrom.GetId(), sigShare)) {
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
    } else if (msg_type == NetMsgType::QBSIGSHARES || msg_type == NetMsgType::QBSIGSHARESBLS24) {
        std::vector<CBatchedSigShares> msgs;
        try {
            // The message says which curve the shares are on. A batch for a session of the other
            // curve is refused when the session is looked up.
            msgs = UnserializeBatchedSigShares(vRecv, msg_type == NetMsgType::QBSIGSHARESBLS24 ? BLSScheme::Bls24
                                                                                                : BLSScheme::Basic);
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

void NetSigning::Start()
{
    // can't start new thread if we have one running already
    assert(!signing_thread.joinable());
    assert(!shares_cleaning_thread.joinable());
    assert(!shares_dispatcher_thread.joinable());

    signing_thread = std::thread(&util::TraceThread, "recsigs", [this] { WorkThreadSigning(); });

    if (m_shares_manager) {
        // Initialize worker pool
        int worker_count = std::clamp(static_cast<int>(std::thread::hardware_concurrency() / 2), 1, 4);
        worker_pool.resize(worker_count);
        RenameThreadPool(worker_pool, "sigsh-work");

        shares_cleaning_thread = std::thread(&util::TraceThread, "sigsh-maint", [this] { WorkThreadCleaning(); });
        shares_dispatcher_thread = std::thread(&util::TraceThread, "sigsh-dispat", [this] { WorkThreadDispatcher(); });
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
    auto proactive_relay = consider_proactive_relay && !Consensus::IsMainnetSizedLLMQ(recovered_sig->getLlmqType());
    GetMainSignals().NotifyRecoveredSig(recovered_sig, recovered_sig->GetHash().ToString(), proactive_relay);
}

bool NetSigning::ProcessPendingRecoveredSigs()
{
    Uint256HashMap<std::shared_ptr<const CRecoveredSig>> pending{m_sig_manager.FetchPendingReconstructed()};

    for (const auto& p : pending) {
        ProcessRecoveredSig(p.second, true);
    }

    std::unordered_map<NodeId, std::list<std::shared_ptr<const CRecoveredSig>>> recSigsByNode;
    std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CBLSPublicKey, StaticSaltedHasher> pubkeys;

    const size_t nMaxBatchSize{32};
    bool more_work = m_sig_manager.CollectPendingRecoveredSigsToVerify(nMaxBatchSize, recSigsByNode, pubkeys);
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
    m_sig_manager.DiscreditSourceOf(nodeId);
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

    while (!workInterrupt) {
        RemoveDiscouragedNodeStates();

        m_shares_manager->SendMessages();
        m_shares_manager->Cleanup();

        workInterrupt.sleep_for(std::chrono::milliseconds(100));
    }
}

void NetSigning::WorkThreadDispatcher()
{
    assert(m_shares_manager);

    while (!workInterrupt) {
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

        // Collect pending sig shares synchronously and dispatch each batch to a worker for parallel BLS verification.
        // Batches awaiting verification are bounded so that under flood shares back up in the capped
        // pending maps instead of migrating into the unbounded worker pool task queue.
        //
        // Each batch is bounded by actual share count (not unique-session count), so at most
        // MAX_UNVERIFIED_BATCHES * MAX_SHARES_PER_BATCH shares can be sitting in / on the worker pool at once.
        static constexpr int MAX_UNVERIFIED_BATCHES{4};
        static constexpr size_t MAX_SHARES_PER_BATCH{32};
        while (!workInterrupt && unverified_batches < MAX_UNVERIFIED_BATCHES) {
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

        // Always sleep briefly between checks
        workInterrupt.sleep_for(std::chrono::milliseconds(10));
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
