// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_NET_SIGNING_H
#define BITCOIN_LLMQ_NET_SIGNING_H

#include <ctpl_stl.h>
#include <llmq/signing_shares.h>
#include <llmq/types.h>
#include <net.h>
#include <net_processing.h>
#include <util/threadinterrupt.h>
#include <util/time.h>
#include <validationinterface.h>

#include <thread>

#include <atomic>
#include <memory>
#include <stdint.h>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

enum class BLSCurve : uint8_t;
class DataStream;
class uint256;
namespace Consensus {
enum class LLMQType : uint8_t;
} // namespace Consensus
namespace llmq {
class CRecoveredSig;
} // namespace llmq
struct StaticSaltedHasher;

class ChainstateManager;
class CSporkManager;

namespace llmq {
class CSigningManager;

//! Decode a QBSIGSHARES or QBSIGSHARES24 payload, whose shares are on @p curve, into its vector of CBatchedSigShares.
//!
//! The inner sigShares vector of each batch is bounded by CBatchedSigShares's
//! SERIALIZE_METHODS via LIMITED_VECTOR, but many individually-valid batches
//! could still exceed the total sig-share cap, so this bounds the outer batch
//! count and checks the running total of inner sig shares as it decodes,
//! stopping before an attacker forces us through the full cross product of the
//! per-vector limits. A wire count above the cap (outer batch count or running
//! inner total) throws std::ios_base::failure once detected, leaving the caller
//! to log, ban, and rethrow uniformly.
std::vector<CBatchedSigShares> UnserializeBatchedSigShares(DataStream& vRecv, BLSCurve curve);

class NetSigning final : public NetHandler, public CValidationInterface
{
public:
    NetSigning(PeerManagerInternal* peer_manager, ValidationSignals* signals, const ChainstateManager& chainman,
               CSigningManager& sig_manager, CSigSharesManager* shares_manager, const CSporkManager& sporkman) :
        NetHandler(peer_manager),
        m_signals{signals},
        m_chainman{chainman},
        m_sig_manager{sig_manager},
        m_shares_manager{shares_manager},
        m_sporkman{sporkman}
    {
        workInterrupt.reset();
    }
    void ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv) override;
    bool AlreadyHave(const CInv& inv) override;

    [[nodiscard]] bool ProcessPendingRecoveredSigs();
    void ProcessRecoveredSig(std::shared_ptr<const CRecoveredSig> recoveredSig, bool consider_proactive_relay);

protected:
    // CValidationInterface
    void NotifyRecoveredSig(const std::shared_ptr<const CRecoveredSig>& sig, bool proactive_relay) override;

    // NetSigning
    void Start() override;
    void Stop() override;
    void Interrupt() override;

private:
    void WorkThreadSigning();
    void WorkThreadCleaning();
    void WorkThreadDispatcher();

    void ProcessPendingSigShares(
        std::unordered_map<NodeId, std::vector<CSigShare>>&& sigSharesByNodes,
        std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CQuorumCPtr, StaticSaltedHasher>&& quorums);

    //! Whether the node has, at its tip, a quorum type of the curve
    [[nodiscard]] bool HasSigningTypeOfCurve(BLSCurve curve) const;

    void RemoveDiscouragedNodeStates();
    //! Score the peer with 100 misbehavior points and drop its not-yet-verified pending recovered
    //! sigs. mark_shares_banned additionally suppresses the peer's sig-share channel and must stay
    //! false for recovered-sig-only failures: NoBan/manual peers survive the misbehavior score, and
    //! the sticky sig-share ban would otherwise mute a still-connected peer's shares for good.
    void BanNode(NodeId nodeid, bool mark_shares_banned = true);

private:
    ValidationSignals* const m_signals;
    const ChainstateManager& m_chainman;
    CSigningManager& m_sig_manager;
    CSigSharesManager* m_shares_manager;
    const CSporkManager& m_sporkman;

    CleanupThrottler<NodeClock> cleanupThrottler;

    std::thread signing_thread;
    std::thread shares_cleaning_thread;
    std::thread shares_dispatcher_thread;
    mutable ctpl::thread_pool worker_pool;
    std::atomic<int> unverified_batches{0};

    CThreadInterrupt workInterrupt;
};

} // namespace llmq

#endif // BITCOIN_LLMQ_NET_SIGNING_H
