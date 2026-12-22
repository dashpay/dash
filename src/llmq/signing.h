// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_SIGNING_H
#define BITCOIN_LLMQ_SIGNING_H

#include <bls/bls.h>
#include <dbwrapper.h>
#include <hash.h>
#include <llmq/params.h>
#include <net_types.h>
#include <random.h>
#include <saltedhasher.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>
#include <unordered_lru_cache.h>

#include <assert.h>
#include <list>
#include <memory>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

class ChainstateManager;
class CInv;
class CTransaction;
struct RPCResult;

class UniValue;
using CTransactionRef = std::shared_ptr<const CTransaction>;

namespace llmq {

using RecoveredSigResult = std::variant<std::monostate, CInv, CTransactionRef>;

class CQuorumManager;
class SignHash;

class CSigBase
{
protected:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 id;
    uint256 msgHash;

    CSigBase(Consensus::LLMQType llmqType, const uint256& quorumHash, const uint256& id, const uint256& msgHash)
            : llmqType(llmqType), quorumHash(quorumHash), id(id), msgHash(msgHash) {};
    CSigBase() = default;

public:
    [[nodiscard]] constexpr Consensus::LLMQType getLlmqType() const { return llmqType; }

    [[nodiscard]] constexpr auto getQuorumHash() const -> const uint256& {
        return quorumHash;
    }

    [[nodiscard]] constexpr auto getId() const -> const uint256& {
        return id;
    }

    [[nodiscard]] constexpr auto getMsgHash() const -> const uint256& {
        return msgHash;
    }

    [[nodiscard]] SignHash buildSignHash() const;
};

class CRecoveredSig : virtual public CSigBase
{
public:
    const CBLSLazySignature sig;

    CRecoveredSig() = default;

    CRecoveredSig(Consensus::LLMQType _llmqType, const uint256& _quorumHash, const uint256& _id, const uint256& _msgHash, const CBLSLazySignature& _sig) :
                  CSigBase(_llmqType, _quorumHash, _id, _msgHash), sig(_sig) {UpdateHash();};
    CRecoveredSig(Consensus::LLMQType _llmqType, const uint256& _quorumHash, const uint256& _id,
                  const uint256& _msgHash, const CBLSSignature& _sig) :
        CSigBase(_llmqType, _quorumHash, _id, _msgHash)
    {
        const_cast<CBLSLazySignature&>(sig).Set(_sig);
        UpdateHash();
    };

private:
    // only in-memory
    uint256 hash;

    void UpdateHash()
    {
        hash = ::SerializeHash(*this);
    }

public:
    SERIALIZE_METHODS(CRecoveredSig, obj)
    {
        READWRITE(const_cast<Consensus::LLMQType&>(obj.llmqType), const_cast<uint256&>(obj.quorumHash), const_cast<uint256&>(obj.id),
                  const_cast<uint256&>(obj.msgHash), const_cast<CBLSLazySignature&>(obj.sig));
        SER_READ(obj, obj.UpdateHash());
    }

    const uint256& GetHash() const
    {
        assert(!hash.IsNull());
        return hash;
    }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;
};

class CRecoveredSigsDb
{
private:
    const Consensus::LLMQType m_llmq_type_platform;
    std::unique_ptr<CDBWrapper> db{nullptr};

    // Serializes writers and cleanup. Held across disk I/O and whole cleanup passes, so lookups must never take it.
    Mutex cs_write;
    // Lookups under cs_main wait on this, so never hold it across disk I/O. Taken after cs_write.
    mutable Mutex cs_cache;
    mutable unordered_lru_cache<std::pair<Consensus::LLMQType, uint256>, bool, StaticSaltedHasher, 30000> hasSigForIdCache GUARDED_BY(cs_cache);
    mutable Uint256LruHashMap<bool, 30000> hasSigForSessionCache GUARDED_BY(cs_cache);
    mutable Uint256LruHashMap<bool, 30000> hasSigForHashCache GUARDED_BY(cs_cache);
    // A lookup may cache what it read from disk only if no write overlapped that read, see CanCache().
    bool m_write_in_progress GUARDED_BY(cs_cache){false};
    uint64_t m_writes_done GUARDED_BY(cs_cache){0};
    // Older releases write markers without a timestamp. All of them are like that after an upgrade, and more can only
    // appear after a downgrade, which needs a restart, so one scan per process, spread over many cleanup passes, adopts
    // them all. A prefix is dropped once scanned through.
    std::unordered_map<std::string, uint256> m_legacy_scan_resume GUARDED_BY(cs_write){{"rs_h", {}}, {"rs_s", {}}};

public:
    CRecoveredSigsDb(Consensus::LLMQType llmq_type_platform, const util::DbWrapperParams& db_params);
    ~CRecoveredSigsDb();

    bool HasRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool HasRecoveredSigForId(Consensus::LLMQType llmqType, const uint256& id) const EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool HasRecoveredSigForSession(const uint256& signHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool HasRecoveredSigForHash(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool GetRecoveredSigByHash(const uint256& hash, CRecoveredSig& ret) const;
    bool GetRecoveredSigById(Consensus::LLMQType llmqType, const uint256& id, CRecoveredSig& ret) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool GetRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash, CRecoveredSig& ret) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    void WriteRecoveredSig(const CRecoveredSig& recSig) EXCLUSIVE_LOCKS_REQUIRED(!cs_write, !cs_cache);
    void TruncateRecoveredSig(Consensus::LLMQType llmqType, const uint256& id)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_write, !cs_cache);

    void CleanupOldRecoveredSigs(int64_t maxAge) EXCLUSIVE_LOCKS_REQUIRED(!cs_write, !cs_cache);

    // votes are removed when the recovered sig is written to the db
    bool HasVotedOnId(Consensus::LLMQType llmqType, const uint256& id) const;
    bool GetVoteForId(Consensus::LLMQType llmqType, const uint256& id, uint256& msgHashRet) const;
    void WriteVoteForId(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash);

    void CleanupOldVotes(int64_t maxAge);

private:
    void MigrateLegacyMarkers(const std::string& prefix) EXCLUSIVE_LOCKS_REQUIRED(cs_write);
    void CleanupOldMarkers(int64_t maxAge) EXCLUSIVE_LOCKS_REQUIRED(cs_write, !cs_cache);
    void CleanupOldPlatformSigs(int64_t maxAge) EXCLUSIVE_LOCKS_REQUIRED(cs_write);
    bool ReadRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, CRecoveredSig& ret) const;
    // Writes a batch that changes cached state. drop_cached runs under cs_cache before the write and must erase every
    // affected key, so that lookups of them read the database until their new state is known.
    template <typename DropCached>
    void CommitBatch(CDBBatch& batch, DropCached&& drop_cached) EXCLUSIVE_LOCKS_REQUIRED(cs_write, !cs_cache);
    bool CanCache(uint64_t writes_done_before_read) const EXCLUSIVE_LOCKS_REQUIRED(cs_cache)
    {
        return !m_write_in_progress && m_writes_done == writes_done_before_read;
    }
};

class CRecoveredSigsListener
{
public:
    virtual ~CRecoveredSigsListener() = default;

    [[nodiscard]] virtual RecoveredSigResult HandleNewRecoveredSig(const CRecoveredSig& recoveredSig) = 0;
};

// Backpressure bounds for the pending (not-yet-verified) recovered sig queue. Verification of an
// incoming recovered sig is deferred to a single worker thread doing batched BLS verification,
// while ingestion happens on the network threads without any crypto cost. Without a bound, a peer
// (or several) can enqueue faster than the queue drains, growing memory without limit. These caps
// bound the queue; over-cap messages are dropped silently (no misbehaviour) since an honest peer
// can legitimately relay recovered sigs faster than we drain them during a burst.
static constexpr size_t MAX_PENDING_RECSIGS_PER_NODE{1000};
static constexpr size_t MAX_PENDING_RECSIGS_TOTAL{10000};

class CSigningManager
{
private:
    CRecoveredSigsDb db;
    const ChainstateManager& m_chainman;
    const int64_t m_max_recsigs_age;

    // Makes ProcessRecoveredSig's check for an existing recovered sig and its write a single step.
    Mutex cs_process;
    mutable Mutex cs_pending;
    // Incoming and not verified yet
    std::unordered_map<NodeId, std::list<std::shared_ptr<const CRecoveredSig>>> pendingRecoveredSigs GUARDED_BY(cs_pending);
    // Running total of entries across all of pendingRecoveredSigs, kept in sync with it so the
    // MAX_PENDING_RECSIGS_TOTAL check doesn't need to rescan the map on every incoming message.
    size_t pendingRecoveredSigsCount GUARDED_BY(cs_pending){0};
    Uint256HashMap<std::shared_ptr<const CRecoveredSig>> pendingReconstructedRecoveredSigs GUARDED_BY(cs_pending);

    FastRandomContext rnd GUARDED_BY(cs_pending);

    mutable Mutex cs_listeners;
    std::vector<CRecoveredSigsListener*> recoveredSigsListeners GUARDED_BY(cs_listeners);

public:
    CSigningManager() = delete;
    CSigningManager(const CSigningManager&) = delete;
    CSigningManager& operator=(const CSigningManager&) = delete;
    explicit CSigningManager(const ChainstateManager& chainman, const util::DbWrapperParams& db_params,
                             int64_t max_recsigs_age);
    ~CSigningManager();

    bool AlreadyHave(const CInv& inv) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);
    bool GetRecoveredSigForGetData(const uint256& hash, CRecoveredSig& ret) const;

    void VerifyAndProcessRecoveredSig(NodeId from, std::shared_ptr<CRecoveredSig> recovered_sig)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);

    // This is called when a recovered signature was was reconstructed from another P2P message and is known to be valid
    // This is the case for example when a signature appears as part of InstantSend or ChainLocks
    void PushReconstructedRecoveredSig(const std::shared_ptr<const CRecoveredSig>& recoveredSig)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);

    // This is called when a recovered signature can be safely removed from the DB. This is only safe when some other
    // mechanism prevents possible conflicts. As an example, ChainLocks prevent conflicts in confirmed TXs InstantSend votes
    // This won't completely remove all traces of the recovered sig but instead leave the hash and signHash entries in the
    // DB. This allows AlreadyHave/late-share filtering to keep returning true. Cleanup will later remove the remains
    void TruncateRecoveredSig(Consensus::LLMQType llmqType, const uint256& id);

    // Used by NetSigning:
    [[nodiscard]] Uint256HashMap<std::shared_ptr<const CRecoveredSig>> FetchPendingReconstructed()
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);
    [[nodiscard]] bool CollectPendingRecoveredSigsToVerify(
        size_t maxUniqueSessions, std::unordered_map<NodeId, std::list<std::shared_ptr<const CRecoveredSig>>>& retSigShares,
        std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CBLSPublicKey, StaticSaltedHasher>& ret_pubkeys)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);
    // Drop pending (not-yet-verified) recovered sigs queued by this peer (called eagerly by
    // NetSigning::BanNode and finally by PeerManagerImpl::FinalizeNode once a discouraged peer
    // is gone). Does not touch pendingReconstructedRecoveredSigs (local, node id -1).
    void RemoveNode(NodeId node_id) EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);
    [[nodiscard]] std::vector<CRecoveredSigsListener*> GetListeners() const EXCLUSIVE_LOCKS_REQUIRED(!cs_listeners);
    // Returns true if recovered sigs should be send to listeners
    [[nodiscard]] bool ProcessRecoveredSig(const std::shared_ptr<const CRecoveredSig>& recoveredSig)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_process, !cs_pending);

private:
    // Used by CSigSharesManager
    CRecoveredSigsDb& GetDb() { return db; }

    // Needed for access to GetDb() and ProcessRecoveredSig()
    friend class CSigSharesManager;

public:
    // public interface
    void RegisterRecoveredSigsListener(CRecoveredSigsListener* l) EXCLUSIVE_LOCKS_REQUIRED(!cs_listeners);
    void UnregisterRecoveredSigsListener(CRecoveredSigsListener* l) EXCLUSIVE_LOCKS_REQUIRED(!cs_listeners);

    bool HasRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const;
    bool HasRecoveredSigForId(Consensus::LLMQType llmqType, const uint256& id) const;
    bool HasRecoveredSigForSession(const uint256& signHash) const;
    // Platform permits multiple messages per request; other quorum types stop after any recovery.
    bool HasRecoveredSigForSigning(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const;
    bool GetRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash,
                         CRecoveredSig& retRecSig) const;
    bool GetRecoveredSigForId(Consensus::LLMQType llmqType, const uint256& id, CRecoveredSig& retRecSig) const;
    bool IsConflicting(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const;

    bool GetVoteForId(Consensus::LLMQType llmqType, const uint256& id, uint256& msgHashRet) const;

public:
    void Cleanup();
};

template<typename NodesContainer, typename Continue, typename Callback>
void IterateNodesRandom(NodesContainer& nodeStates, Continue&& cont, Callback&& callback, FastRandomContext& rnd)
{
    std::vector<typename NodesContainer::iterator> rndNodes;
    rndNodes.reserve(nodeStates.size());
    for (auto it = nodeStates.begin(); it != nodeStates.end(); ++it) {
        rndNodes.emplace_back(it);
    }
    if (rndNodes.empty()) {
        return;
    }
    Shuffle(rndNodes.begin(), rndNodes.end(), rnd);

    size_t idx = 0;
    while (!rndNodes.empty() && cont()) {
        auto nodeId = rndNodes[idx]->first;
        auto& ns = rndNodes[idx]->second;

        if (callback(nodeId, ns)) {
            idx = (idx + 1) % rndNodes.size();
        } else {
            rndNodes.erase(rndNodes.begin() + idx);
            if (rndNodes.empty()) {
                break;
            }
            idx %= rndNodes.size();
        }
    }
}

bool IsQuorumActive(Consensus::LLMQType llmqType, const CQuorumManager& qman, const uint256& quorumHash);

} // namespace llmq

#endif // BITCOIN_LLMQ_SIGNING_H
