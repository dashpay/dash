// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_SIGNING_SHARES_H
#define BITCOIN_LLMQ_SIGNING_SHARES_H

#include <bls/bls.h>
#include <bls/bls_batchverifier.h>
#include <bls/scheme.h>
#include <evo/types.h>
#include <llmq/params.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>

#include <llmq/types.h>
#include <net_types.h>
#include <random.h>
#include <saltedhasher.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>
#include <util/threadinterrupt.h>
#include <util/time.h>

#include <assert.h>
#include <atomic>
#include <functional>
#include <ios>
#include <limits>
#include <memory>
#include <optional>
#include <ranges>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace llmq {
class CQuorum;
} // namespace llmq
namespace llmq {
class CQuorumManager;
} // namespace llmq

class CActiveMasternodeManager;
class ChainstateManager;
class CNode;
class CConnman;
class CSporkManager;

namespace llmq
{

// <signHash, quorumMember>
using SigShareKey = std::pair<uint256, uint16_t>;

constexpr uint32_t UNINITIALIZED_SESSION_ID{std::numeric_limits<uint32_t>::max()};

// The maximum quorum size is also the maximum number of sigs we need to support
constexpr size_t MAX_MSGS_TOTAL_BATCHED_SIGS{Consensus::MAX_LLMQ_SIZE};

class CSigShare : virtual public CSigBase
{
protected:
    uint16_t quorumMember{std::numeric_limits<uint16_t>::max()};
public:
    CBLSLazySignature sigShare;

    SigShareKey key;

    [[nodiscard]] auto getQuorumMember() const {
        return quorumMember;
    }

    CSigShare(Consensus::LLMQType _llmqType, const uint256& _quorumHash, const uint256& _id, const uint256& _msgHash,
              uint16_t _quorumMember, const CBLSLazySignature& _sigShare) :
                    CSigBase(_llmqType, _quorumHash, _id, _msgHash),
                    quorumMember(_quorumMember),
                    sigShare(_sigShare) {};

    // This should only be used for serialization
    CSigShare() = default;


public:
    void UpdateKey();
    const SigShareKey& GetKey() const
    {
        return key;
    }
    const uint256& GetSignHash() const
    {
        assert(!key.first.IsNull());
        return key.first;
    }

    SERIALIZE_METHODS(CSigShare, obj)
    {
        READWRITE(obj.llmqType, obj.quorumHash, obj.quorumMember, obj.id, obj.msgHash);
        // In a statement of its own: the scheme is that of the type read above
        READWRITE(BLSEncoded(const_cast<CBLSLazySignature&>(obj.sigShare), Consensus::LLMQScheme(obj.llmqType)));
        SER_READ(obj, obj.UpdateKey());
    }
};

// Batch entries are keyed by sender as well as SigShareKey. QSIGSHARE is accepted from any peer, so two peers can
// push the same key; with a sender-less key the second push would alias the first entry, letting one peer's share be
// judged in place of the other's (banning an honest sender, or never checking a forged share).
using SigShareBatchVerifier = CBLSBatchVerifier<NodeId, std::pair<NodeId, SigShareKey>>;

void PushSigShareToBatchVerifier(SigShareBatchVerifier& batchVerifier, NodeId from, const CSigShare& sigShare,
                                 const CBLSSignature& sig, const CBLSPublicKey& pubKeyShare);

// Nodes will first announce a signing session with a sessionId to be used in all future P2P messages related to that
// session. We locally keep track of the mapping for each node. We also assign new sessionIds for outgoing sessions
// and send QSIGSESANN messages appropriately. All values except the max value for uint32_t are valid as sessionId
class CSigSesAnn : virtual public CSigBase
{
private:
    uint32_t sessionId{UNINITIALIZED_SESSION_ID};

public:
    CSigSesAnn(uint32_t _sessionId, Consensus::LLMQType _llmqType, const uint256& _quorumHash, const uint256& _id,
               const uint256& _msgHash) : CSigBase(_llmqType, _quorumHash, _id, _msgHash), sessionId(_sessionId) {};
    // ONLY FOR SERIALIZATION
    CSigSesAnn() = default;



    [[nodiscard]] auto getSessionId() const {
        return sessionId;
    }

    SERIALIZE_METHODS(CSigSesAnn, obj)
    {
        READWRITE(VARINT(obj.sessionId), obj.llmqType, obj.quorumHash, obj.id, obj.msgHash);
    }

    [[nodiscard]] std::string ToString() const;
};

class CSigSharesInv
{
public:
    uint32_t sessionId{UNINITIALIZED_SESSION_ID};
    std::vector<bool> inv;

public:
    SERIALIZE_METHODS(CSigSharesInv, obj)
    {
        uint64_t invSize = obj.inv.size();
        READWRITE(VARINT(obj.sessionId), COMPACTSIZE(invSize));
        if (invSize > MAX_MSGS_TOTAL_BATCHED_SIGS) {
            throw std::ios_base::failure("CSigSharesInv::inv size too large");
        }
        autobitset_t bitset = std::make_pair(obj.inv, static_cast<size_t>(invSize));
        READWRITE(AUTOBITSET(bitset));
        SER_READ(obj, obj.inv = bitset.first);
    }

    void Init(size_t size);
    void Set(uint16_t quorumMember, bool v);
    void SetAll(bool v);
    void Merge(const CSigSharesInv& inv2);

    [[nodiscard]] size_t CountSet() const;
    [[nodiscard]] std::string ToString() const;
};

//! A member's share in a batch, its signature under the scheme of the batch's curve
template <BLSScheme scheme>
struct BatchedSigShareFormatter {
    template <typename Stream>
    static void Ser(Stream& s, const std::pair<uint16_t, CBLSLazySignature>& share)
    {
        s << share.first;
        share.second.Serialize(s, scheme);
    }

    template <typename Stream>
    static void Unser(Stream& s, std::pair<uint16_t, CBLSLazySignature>& share)
    {
        s >> share.first;
        share.second.Unserialize(s, scheme);
    }
};

// sent as a vector of multiple batches through the message of its curve: QBSIGSHARES for BLS12-381, QBSIGSHARES24 for
// BLS24-509. A batch names its session, not the quorum type, so the message says the size of the shares.
class CBatchedSigShares
{
public:
    uint32_t sessionId{UNINITIALIZED_SESSION_ID};
    std::vector<std::pair<uint16_t, CBLSLazySignature>> sigShares;
    //! The curve of the session's quorum type, set by the reader before it reads
    BLSCurve curve{BLSCurve::Bls12_381};

public:
    SERIALIZE_METHODS(CBatchedSigShares, obj)
    {
        READWRITE(VARINT(obj.sessionId));
        if (obj.curve == BLSCurve::Bls24_509) {
            READWRITE(Using<LimitedVectorFormatter<MAX_MSGS_TOTAL_BATCHED_SIGS, BatchedSigShareFormatter<BLSScheme::Bls24>>>(
                obj.sigShares));
        } else {
            READWRITE(Using<LimitedVectorFormatter<MAX_MSGS_TOTAL_BATCHED_SIGS, BatchedSigShareFormatter<BLSScheme::Basic>>>(
                obj.sigShares));
        }
    }

    [[nodiscard]] std::string ToInvString() const;
};

/**
 * Two-level (signHash -> quorumMember) map with a running entry count, so Size() is O(1)
 * instead of a fold over all sign hash buckets. All structural mutations go through the
 * counted methods; Buckets() is for lookups and in-place value updates only.
 */
template<typename T>
class CountedBucketMap
{
public:
    using BucketMap = Uint256HashMap<std::unordered_map<uint16_t, T>>;

private:
    BucketMap m_data;
    size_t m_num_entries{0};

public:
    BucketMap& Buckets() { return m_data; }
    const BucketMap& Buckets() const { return m_data; }
    [[nodiscard]] size_t Size() const { return m_num_entries; }

    bool Emplace(const SigShareKey& k, const T& v)
    {
        if (!m_data[k.first].emplace(k.second, v).second) {
            return false;
        }
        ++m_num_entries;
        return true;
    }

    void Erase(const SigShareKey& k)
    {
        auto it = m_data.find(k.first);
        if (it == m_data.end()) {
            return;
        }
        m_num_entries -= it->second.erase(k.second);
        if (it->second.empty()) {
            m_data.erase(it);
        }
    }

    void EraseBucket(const uint256& signHash)
    {
        auto it = m_data.find(signHash);
        if (it == m_data.end()) {
            return;
        }
        m_num_entries -= it->second.size();
        m_data.erase(it);
    }

    template<typename F>
    void EraseIf(F&& f)
    {
        for (auto it = m_data.begin(); it != m_data.end(); ) {
            SigShareKey k;
            k.first = it->first;
            for (auto jt = it->second.begin(); jt != it->second.end(); ) {
                k.second = jt->first;
                if (f(k, jt->second)) {
                    jt = it->second.erase(jt);
                    --m_num_entries;
                } else {
                    ++jt;
                }
            }
            if (it->second.empty()) {
                it = m_data.erase(it);
            } else {
                ++it;
            }
        }
    }

    void Clear()
    {
        m_data.clear();
        m_num_entries = 0;
    }
};

template<typename T>
class SigShareMap
{
private:
    CountedBucketMap<T> internalMap;

public:
    bool Add(const SigShareKey& k, const T& v)
    {
        return internalMap.Emplace(k, v);
    }

    void Erase(const SigShareKey& k)
    {
        internalMap.Erase(k);
    }

    void Clear()
    {
        internalMap.Clear();
    }

    [[nodiscard]] bool Has(const SigShareKey& k) const
    {
        auto& m = internalMap.Buckets();
        auto it = m.find(k.first);
        if (it == m.end()) {
            return false;
        }
        return it->second.count(k.second) != 0;
    }

    T* Get(const SigShareKey& k)
    {
        auto& m = internalMap.Buckets();
        auto it = m.find(k.first);
        if (it == m.end()) {
            return nullptr;
        }

        auto jt = it->second.find(k.second);
        if (jt == it->second.end()) {
            return nullptr;
        }

        return &jt->second;
    }

    T& GetOrAdd(const SigShareKey& k)
    {
        T* v = Get(k);
        if (!v) {
            Add(k, T());
            v = Get(k);
        }
        return *v;
    }

    const T* GetFirst() const
    {
        auto& m = internalMap.Buckets();
        if (m.empty()) {
            return nullptr;
        }
        return &m.begin()->second.begin()->second;
    }

    [[nodiscard]] size_t Size() const
    {
        return internalMap.Size();
    }

    [[nodiscard]] size_t CountForSignHash(const uint256& signHash) const
    {
        auto& m = internalMap.Buckets();
        auto it = m.find(signHash);
        if (it == m.end()) {
            return 0;
        }
        return it->second.size();
    }

    [[nodiscard]] bool Empty() const
    {
        return internalMap.Buckets().empty();
    }

    const std::unordered_map<uint16_t, T>* GetAllForSignHash(const uint256& signHash) const
    {
        auto& m = internalMap.Buckets();
        auto it = m.find(signHash);
        if (it == m.end()) {
            return nullptr;
        }
        return &it->second;
    }

    //! All entries by sign hash and quorum member. Unlike with ForEach, a loop over them keeps the lock analysis working.
    const auto& Buckets() const { return internalMap.Buckets(); }

    void EraseAllForSignHash(const uint256& signHash)
    {
        internalMap.EraseBucket(signHash);
    }

    template<typename F>
    void EraseIf(F&& f)
    {
        internalMap.EraseIf(f);
    }

    template<typename F>
    void ForEach(F&& f)
    {
        for (auto& p : internalMap.Buckets()) {
            SigShareKey k;
            k.first = p.first;
            for (auto& p2 : p.second) {
                k.second = p2.first;
                f(k, p2.second);
            }
        }
    }
};

class CSigSharesNodeState
{
public:
    // Used to avoid holding locks too long
    struct SessionInfo
    {
        Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
        uint256 quorumHash;
        uint256 id;
        uint256 msgHash;
        llmq::SignHash signHash;

        CQuorumCPtr quorum;
    };

    struct Session {
        uint32_t recvSessionId{UNINITIALIZED_SESSION_ID};
        uint32_t sendSessionId{UNINITIALIZED_SESSION_ID};

        Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
        uint256 quorumHash;
        uint256 id;
        uint256 msgHash;
        llmq::SignHash signHash;

        CQuorumCPtr quorum;

        CSigSharesInv announced;
        CSigSharesInv requested;
        CSigSharesInv knows;

        bool receivedAnnouncement{false};
    };
    Uint256HashMap<Session> sessions;

    std::unordered_map<uint32_t, Session*> sessionByRecvId;

    SigShareMap<CSigShare> pendingIncomingSigShares;
    //! The peer's own shares that wait unverified for their session to reach the threshold, and since when
    SigShareMap<std::pair<CSigShare, SteadyClock::time_point>> deferredSigShares;
    SigShareMap<int64_t> requestedSigShares;

    bool banned{false};

    Session& GetOrCreateSessionFromShare(const CSigShare& sigShare);
    Session& GetOrCreateSessionFromAnn(const CSigSesAnn& ann);
    [[nodiscard]] bool CanCreateSessionFromAnn(const CSigSesAnn& ann, size_t maxSessions) const;
    [[nodiscard]] size_t GetSessionCount() const;
    [[nodiscard]] size_t GetSessionCount(Consensus::LLMQType llmqType) const;
    [[nodiscard]] size_t GetAnnouncementSessionCount(Consensus::LLMQType llmqType) const;
    Session* GetSessionBySignHash(const uint256& signHash);
    Session* GetSessionByRecvId(uint32_t sessionId);
    bool GetSessionInfoByRecvId(uint32_t sessionId, SessionInfo& retInfo);

    void RemoveSession(const uint256& signHash);
};

class CSignedSession
{
public:
    CSigShare sigShare;
    CQuorumCPtr quorum;

    int64_t nextAttemptTime{0};
    int attempt{0};
    int sendCount{0};
};

/**
 * Live signing sessions, when each last had activity (its first announcement or a new share), and our own share to
 * push for each.
 */
class SigningSessionTable
{
public:
    /** Starts tracking a session; an announcement never extends one that is already tracked. */
    void OnAnnounced(const uint256& signHash, int64_t now) { m_last_activity.try_emplace(signHash, now); }
    /** Starts tracking a session, or extends it. */
    void OnShareAdded(const uint256& signHash, int64_t now) { m_last_activity.insert_or_assign(signHash, now); }
    /** Extends a tracked session we sign again, since the re-created share duplicates ours and adds nothing. */
    void OnReSigned(const uint256& signHash, int64_t now)
    {
        if (auto it = m_last_activity.find(signHash); it != m_last_activity.end()) it->second = now;
    }
    /**
     * Stores (or restarts) the push state of our own share for a tracked session. Refuses an untracked one, since
     * nothing would ever reap it. Returns whether it was stored.
     */
    [[nodiscard]] bool SetOwnShare(const uint256& signHash, CSignedSession ownShare)
    {
        if (!m_last_activity.contains(signHash)) return false;
        m_own_shares.insert_or_assign(signHash, std::move(ownShare));
        return true;
    }
    /**
     * Records the one optimistic recovery a session gets, tracking the session so that the record is reaped with
     * it. Returns false if the session already had one.
     */
    [[nodiscard]] bool StartOptimisticRecovery(const uint256& signHash, int64_t now)
    {
        m_last_activity.try_emplace(signHash, now);
        return m_optimistic_recovery_started.insert(signHash).second;
    }
    [[nodiscard]] bool StartedOptimisticRecovery(const uint256& signHash) const
    {
        return m_optimistic_recovery_started.contains(signHash);
    }
    /** Stops tracking a session, dropping our own share for it too. */
    void Erase(const uint256& signHash)
    {
        m_last_activity.erase(signHash);
        m_own_shares.erase(signHash);
        m_optimistic_recovery_started.erase(signHash);
    }
    /** Sessions with no activity for at least `timeout` seconds. */
    [[nodiscard]] std::vector<uint256> CollectTimedOut(int64_t now, int64_t timeout) const
    {
        std::vector<uint256> ret;
        for (const auto& [signHash, lastActivity] : m_last_activity) {
            if (now - lastActivity >= timeout) {
                ret.emplace_back(signHash);
            }
        }
        return ret;
    }
    [[nodiscard]] auto SignHashes() const { return std::views::keys(m_last_activity); }
    /** Values only, so an own share can't be added around SetOwnShare. */
    [[nodiscard]] auto OwnShares() { return std::views::values(m_own_shares); }

private:
    Uint256HashMap<int64_t> m_last_activity;
    Uint256HashMap<CSignedSession> m_own_shares;
    Uint256HashSet m_optimistic_recovery_started;
};

struct PendingSignatureData {
    const CQuorumCPtr quorum;
    const uint256 id;
    const uint256 msgHash;

    PendingSignatureData(CQuorumCPtr quorum, const uint256& id, const uint256& msgHash) :
        quorum(std::move(quorum)),
        id(id),
        msgHash(msgHash)
    {
    }
};

/**
 * The shares of a session that reached the threshold while some of them were still unverified. The signature
 * recovered from them is verified instead of each share.
 */
struct OptimisticRecovery {
    CQuorumCPtr quorum;
    std::vector<CSigShare> verified;
    std::vector<std::pair<NodeId, CSigShare>> unverified;
};

class CSigSharesManager : public llmq::CRecoveredSigsListener
{
private:
    static constexpr int64_t SESSION_NEW_SHARES_TIMEOUT{60};
    static constexpr int64_t SIG_SHARE_REQUEST_TIMEOUT{5};

public:
    // we try to keep total message size below 10k
    static constexpr size_t MAX_MSGS_CNT_QSIGSESANN{100};
    static constexpr size_t MAX_MSGS_CNT_QSIGSHARES{200};
    static constexpr size_t MAX_MSGS_SIG_SHARES{32};

private:
    static constexpr int64_t EXP_SEND_FOR_RECOVERY_TIMEOUT{2000};
    static constexpr int64_t MAX_SEND_FOR_RECOVERY_TIMEOUT{10000};

    mutable Mutex cs;

    SigShareMap<CSigShare> sigShares GUARDED_BY(cs);
    SigningSessionTable m_session_table GUARDED_BY(cs);

    std::unordered_map<NodeId, CSigSharesNodeState> nodeStates GUARDED_BY(cs);
    SigShareMap<std::pair<NodeId, int64_t>> sigSharesRequested GUARDED_BY(cs);
    SigShareMap<bool> sigSharesQueuedToAnnounce GUARDED_BY(cs);

    Mutex cs_pendingSigns;
    std::vector<PendingSignatureData> pendingSigns GUARDED_BY(cs_pendingSigns);

    FastRandomContext rnd GUARDED_BY(cs);

    CConnman& m_connman;
    const ChainstateManager& m_chainman;
    CSigningManager& sigman;
    const CActiveMasternodeManager& m_mn_activeman;
    const CQuorumManager& qman;
    const CSporkManager& m_sporkman;

    CleanupThrottler<NodeClock> cleanupThrottler;
    std::atomic<uint32_t> recoveredSigsCounter{0};

    std::vector<OptimisticRecovery> m_optimistic_recoveries GUARDED_BY(cs);
    //! Lets the dispatcher skip the lock on the passes that have nothing to take
    std::atomic<bool> m_optimistic_recoveries_queued{false};
    size_t m_optimistic_recoveries_in_flight GUARDED_BY(cs){0};
    //! False only if no peer has a deferred sig share, so that the periodic check for overdue ones costs nothing then
    bool m_maybe_deferred_sig_shares GUARDED_BY(cs){false};

    WorkWakeup m_dispatch_wakeup;
    WorkWakeup m_send_wakeup;
    //! Sign requests that are queued or being signed
    std::atomic<int> m_signs_unfinished{0};
    //! Our own share for a recovery member was queued and no send pass has collected it yet
    std::atomic<bool> m_own_share_unsent{false};

public:
    CSigSharesManager() = delete;
    CSigSharesManager(const CSigSharesManager&) = delete;
    CSigSharesManager& operator=(const CSigSharesManager&) = delete;
    explicit CSigSharesManager(CConnman& connman, const ChainstateManager& chainman, CSigningManager& _sigman,
                               const CActiveMasternodeManager& mn_activeman, const CQuorumManager& _qman,
                               const CSporkManager& sporkman);
    ~CSigSharesManager() override;

    void RegisterRecoveryInterface() EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void UnregisterRecoveryInterface() EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void AsyncSign(CQuorumCPtr quorum, const uint256& id, const uint256& msgHash)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingSigns, !cs);
    std::optional<CSigShare> CreateSigShare(const CQuorum& quorum, const uint256& id, const uint256& msgHash) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void ForceReAnnouncement(const CQuorum& quorum, Consensus::LLMQType llmqType, const uint256& id,
                             const uint256& msgHash) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] RecoveredSigResult HandleNewRecoveredSig(const CRecoveredSig& recoveredSig) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    static CDeterministicMNCPtr SelectMemberForRecovery(const CQuorum& quorum, const uint256& id, int attempt);
    static std::vector<CDeterministicMNCPtr> GetRecoveryMemberOrder(const CQuorum& quorum, const uint256& id);

    bool AsyncSignIfMember(Consensus::LLMQType llmqType, const uint256& id,
                           const uint256& msgHash, const uint256& quorumHash = uint256(), bool allowReSign = false,
                           bool allowDiffMsgHashSigning = false) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingSigns, !cs);
private:
    std::optional<CSigShare> CreateSigShareForSingleMember(const CQuorum& quorum, const uint256& id, const uint256& msgHash) const;

public:
    // all of these return false when the currently processed message should be aborted (as each message actually contains multiple messages) and ban node
    bool ProcessMessageSigSesAnn(const CNode& pfrom, const CSigSesAnn& ann) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    bool ProcessMessageSigShares(const CNode& pfrom, const CSigSharesInv& inv, const std::string& msg_type)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    bool ProcessMessageBatchedSigShares(const CNode& pfrom, const CBatchedSigShares& batchedSigShares)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    // if ProcessMessageSigShare returns false the node should be banned
    bool ProcessMessageSigShare(const CNode& pfrom, const CSigShare& sigShare) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    // CollectPendingSigSharesToVerify returns true if there's more work to do.
    // The returned batch contains at most maxShares actual sig shares, drawn one
    // at a time in randomized round-robin order across peers so that no single
    // peer can dominate a batch. Bounding by shares (not by unique sessions)
    // caps the amount of BLS work that can be in-flight in the worker pool.
    bool CollectPendingSigSharesToVerify(
        size_t maxShares, std::unordered_map<NodeId, std::vector<CSigShare>>& retSigShares,
        std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CQuorumCPtr, StaticSaltedHasher>& retQuorums)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    std::vector<std::shared_ptr<CRecoveredSig>> ProcessPendingSigShares(
        const std::vector<CSigShare>& sigSharesToProcess,
        const std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CQuorumCPtr, StaticSaltedHasher>& quorums)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

private:
    [[nodiscard]] std::shared_ptr<CRecoveredSig> ProcessSigShare(const CSigShare& sigShare, const CQuorumCPtr& quorum)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    [[nodiscard]] std::shared_ptr<CRecoveredSig> TryRecoverSig(const CQuorum& quorum, const uint256& id,
                                                               const uint256& msgHash) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    bool GetSessionInfoByRecvId(NodeId nodeId, uint32_t sessionId, CSigSharesNodeState::SessionInfo& retInfo)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    static CSigShare RebuildSigShare(const CSigSharesNodeState::SessionInfo& session, const std::pair<uint16_t, CBLSLazySignature>& in);
    bool HasRoomForIncomingSigShare(NodeId nodeId, const CSigSharesNodeState& nodeState) const EXCLUSIVE_LOCKS_REQUIRED(cs);
    bool TryAddPendingIncomingSigShare(NodeId nodeId, CSigSharesNodeState& nodeState, const CSigShare& sigShare)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    void VerifyOverdueDeferredSigShares() EXCLUSIVE_LOCKS_REQUIRED(cs);
    void MaybeStartOptimisticRecovery(const CQuorumCPtr& quorum, const uint256& signHash) EXCLUSIVE_LOCKS_REQUIRED(cs);

    void RemoveSigSharesForSession(const uint256& signHash) EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! Forget what was requested from this node, so that it's requested from another one
    void ReleaseRequestedSigShares(const CSigSharesNodeState& nodeState) EXCLUSIVE_LOCKS_REQUIRED(cs);

public:
    void RemoveNodesIf(std::function<bool(NodeId)> predicate) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void MarkAsBanned(NodeId nodeId) EXCLUSIVE_LOCKS_REQUIRED(!cs);

private:
    void CollectSigSharesToRequest(std::unordered_map<NodeId, Uint256HashMap<CSigSharesInv>>& sigSharesToRequest)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    void CollectSigSharesToSend(std::unordered_map<NodeId, Uint256HashMap<CBatchedSigShares>>& sigSharesToSend)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    void CollectSigSharesToSendConcentrated(std::unordered_map<NodeId, std::vector<CSigShare>>& sigSharesToSend, const std::vector<CNode*>& vNodes) EXCLUSIVE_LOCKS_REQUIRED(cs);
    void CollectSigSharesToAnnounce(std::unordered_map<NodeId, Uint256HashMap<CSigSharesInv>>& sigSharesToAnnounce)
        EXCLUSIVE_LOCKS_REQUIRED(cs);

public:
    void Cleanup() EXCLUSIVE_LOCKS_REQUIRED(!cs);
    bool SendMessages(bool own_shares_only = false) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    WorkWakeup& DispatchWakeup() { return m_dispatch_wakeup; }
    WorkWakeup& SendWakeup() { return m_send_wakeup; }

    // Dispatcher functions
    std::vector<PendingSignatureData> DispatchPendingSigns() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingSigns);
    std::vector<OptimisticRecovery> DispatchOptimisticRecoveries() EXCLUSIVE_LOCKS_REQUIRED(!cs);
    // Worker pool task functions
    [[nodiscard]] std::shared_ptr<CRecoveredSig> SignAndProcessSingleShare(PendingSignatureData work)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingSigns, !cs);
    //! Null if the recovered signature is invalid; the unverified shares then go through verification
    [[nodiscard]] std::shared_ptr<CRecoveredSig> RecoverOptimistically(const OptimisticRecovery& work)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
};
} // namespace llmq

#endif // BITCOIN_LLMQ_SIGNING_SHARES_H
