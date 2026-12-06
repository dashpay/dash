// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_BLOCKPROCESSOR_H
#define BITCOIN_LLMQ_BLOCKPROCESSOR_H

#include <bls/bls.h>
#include <checkqueue.h>
#include <kernel/cs_main.h> // IWYU pragma: export
#include <llmq/cache.h>
#include <llmq/params.h>
#include <llmq/utils.h>
#include <msg_result.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <sync.h>
#include <unordered_lru_cache.h>

#include <gsl/pointers.h>

#include <deque>
#include <functional>
#include <memory>
#include <optional>

class BlockValidationState;
class CBlock;
class CBlockIndex;
class CBLSSignature;
class CChain;
class Chainstate;
class ChainstateManager;
class DataStream;
class CDeterministicMNManager;
class CEvoDB;
class CNode;
class CTransaction;

namespace llmq
{
class CFinalCommitment;
class CFinalCommitmentTxPayload;
class CQuorumSnapshotManager;

//! Serialized hashes of the commitments mined for the active quorums, by LLMQ type.
using QcHashMap = std::map<Consensus::LLMQType, std::vector<uint256>>;
//! As above, but keyed by quorumIndex, for rotation-enabled types.
using QcIndexedHashMap = std::map<Consensus::LLMQType, std::map<int16_t, uint256>>;

struct SigningRecord {
    int quorum_height;
    bool signed_commitment;
};
using SigningRecords = Uint256HashMap<std::vector<SigningRecord>>;

/** How a scan sequence of mined commitments, as a snapshot chainstate holds
 *  it, continues past its oldest record. */
enum class ScanSequenceEnd : uint8_t {
    //! No older record exists.
    END = 0,
    //! Older records may exist; this node does not have them.
    UNKNOWN = 1,
};

/** One sequence a commitment scan reads: the whole history of a type without
 *  rotation, or of one quorum index with it. */
struct ScanSequence {
    //! Quorum base blocks of the eligible records, newest mined first.
    std::vector<const CBlockIndex*> records;
    ScanSequenceEnd end{ScanSequenceEnd::END};
};

/** The quorum base blocks a scan of `count` returns from `sequences`, in the
 *  order the ordinary scan returns them: newest first without rotation, rank
 *  by rank in ascending quorum index with it. nullopt when an UNKNOWN end is
 *  reached before the prefix is complete, so the vector cannot be proven. */
std::optional<std::vector<const CBlockIndex*>> TraverseScanSequences(bool indexed,
                                                                     const std::vector<ScanSequence>& sequences,
                                                                     size_t count);

/** Local record of how each scan sequence of a type ends in a snapshot
 *  chainstate. Never part of the snapshot wire format. */
struct ScanCoverageRecord {
    static constexpr uint16_t SCHEMA_VERSION{1};
    uint16_t schema_version{SCHEMA_VERSION};
    //! ScanSequenceEnd of each sequence: one per quorum index with rotation,
    //! one otherwise.
    std::vector<uint8_t> ends;

    //! An unrecorded or unknown value never proves an end.
    ScanSequenceEnd End(size_t sequence) const
    {
        return sequence < ends.size() && ends[sequence] == static_cast<uint8_t>(ScanSequenceEnd::END)
                   ? ScanSequenceEnd::END
                   : ScanSequenceEnd::UNKNOWN;
    }

    SERIALIZE_METHODS(ScanCoverageRecord, obj) { READWRITE(obj.schema_version, obj.ends); }
};

class CQuorumBlockProcessor
{
private:
    ChainstateManager& m_chainman;
    CDeterministicMNManager& m_dmnman;
    CEvoDB& m_evoDb;
    CQuorumSnapshotManager& m_qsnapman;
    const evo::StateOrigin& m_origin;

    CCheckQueue<utils::BlsCheck>& m_bls_queue;

    mutable Mutex minableCommitmentsCs;
    std::map<std::pair<Consensus::LLMQType, uint256>, uint256> minableCommitmentsByQuorum GUARDED_BY(minableCommitmentsCs);
    std::map<uint256, CFinalCommitment> minableCommitments GUARDED_BY(minableCommitmentsCs);
    //! Commitments of BLS24-509 from peers that failed their verification, by the hash of their bytes, so that
    //! the same bytes are not asked for and verified again with every connection that announces them
    //! (PeerManagerImpl::AlreadyHave). The bytes name the quorum, and a quorum's members and their keys do not
    //! change: what failed fails again. The last MAX_REFUSED_COMMITMENTS of them are kept, each of which cost its
    //! sender a connection; a commitment that differs in a byte is another.
    static constexpr size_t MAX_REFUSED_COMMITMENTS{2000};
    Uint256HashSet m_refused_commitments GUARDED_BY(minableCommitmentsCs);
    std::deque<uint256> m_refused_commitments_order GUARDED_BY(minableCommitmentsCs);
    void RememberRefusedCommitment(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(!minableCommitmentsCs);

    // Cache the block in which a commitment was mined. Membership in a
    // particular chain is checked on every call so reorgs need no cache flush.
    mutable PerLlmqTypeCache<uint256> mapMinedCommitmentBlockCache GUARDED_BY(minableCommitmentsCs);

    // Memoizes GetQcHashes(). The whole-result cache is keyed on the set of active
    // quorum base blocks, the LRU on those base-block hashes; neither key identifies
    // which CFinalCommitment was mined for a base, so whenever the commitment mined for
    // a base changes the whole result is dropped and that base's LRU entry erased (see
    // DropQcHashesCache). Owning them here keeps that invalidation next to the writes it
    // has to follow, and ties their lifetime to the block index whose CBlockIndex* the
    // outer cache stores.
    mutable Mutex m_qc_hashes_cache_mutex;
    mutable std::map<Consensus::LLMQType, std::vector<const CBlockIndex*>> m_quorums_cached GUARDED_BY(m_qc_hashes_cache_mutex);
    mutable PerLlmqTypeCache<std::pair<uint256, int>> m_qc_hashes_lru GUARDED_BY(m_qc_hashes_cache_mutex);
    mutable QcHashMap m_qc_hashes_cached GUARDED_BY(m_qc_hashes_cache_mutex);
    mutable QcIndexedHashMap m_qc_indexed_hashes_cached GUARDED_BY(m_qc_hashes_cache_mutex);

    using ValidMemberSigners = std::vector<std::pair<uint256, bool>>;
    mutable Mutex m_signing_records_mutex;
    //! By commitment hash, with the quorum base height
    mutable Uint256HashMap<std::pair<int, std::shared_ptr<const ValidMemberSigners>>> m_valid_member_signers_cache
        GUARDED_BY(m_signing_records_mutex);
    //! By hash of the gathering block and the window; DKG sessions of a cycle share it
    mutable Uint256LruHashMap<std::shared_ptr<const SigningRecords>, 4> m_signing_records_cache
        GUARDED_BY(m_signing_records_mutex);

    //! A block's commitment payloads are needed by CheckSpecialTx, the masternode list update,
    //! ProcessBlock and the CbTx quorum merkle root to avoid duplicated decodes of BLS elements.
    mutable Mutex m_commitment_payload_mutex;
    mutable Uint256LruHashMap<std::shared_ptr<const CFinalCommitmentTxPayload>, 64> m_commitment_payload_cache GUARDED_BY(m_commitment_payload_mutex);

    // The active quorum set of a block is its parent's set plus the commitments the block
    // mined, so the lookup for consecutive blocks derives it from the previous answer instead
    // of walking the mined-commitment tables (one iterator seek per quorum index for rotation).
    // The set depends on the EvoDB view it is read through, which the key does not capture, so
    // only GetQcHashes uses it; history lookups (MN list diffs, quorum proofs) always walk.
    struct MinedCommitmentRef {
        Consensus::LLMQType type;
        int quorumIndex;
        const CBlockIndex* base;
    };
    using ActiveQuorums = std::map<Consensus::LLMQType, std::vector<std::pair<int, const CBlockIndex*>>>;
    mutable uint256 m_active_quorums_block GUARDED_BY(m_qc_hashes_cache_mutex);
    mutable ActiveQuorums m_active_quorums GUARDED_BY(m_qc_hashes_cache_mutex);
    mutable std::deque<std::pair<uint256, std::vector<MinedCommitmentRef>>> m_recent_mined GUARDED_BY(m_qc_hashes_cache_mutex);

public:
    CQuorumBlockProcessor() = delete;
    CQuorumBlockProcessor(const CQuorumBlockProcessor&) = delete;
    CQuorumBlockProcessor& operator=(const CQuorumBlockProcessor&) = delete;
    explicit CQuorumBlockProcessor(ChainstateManager& chainman, CDeterministicMNManager& dmnman, CEvoDB& evoDb,
                                   CQuorumSnapshotManager& qsnapman, CCheckQueue<utils::BlsCheck>& bls_queue,
                                   const evo::StateOrigin& origin = evo::GenesisOrigin());
    ~CQuorumBlockProcessor();

    //! Predicate answering "do we have any record of asking this peer for the inv?", consuming that
    //! record as a side effect. An answer that is merely late or was superseded still returns true;
    //! false means we have nothing to show we asked, which is either because we did not or because
    //! the answer came too long after we did (see GetDataResponse). Passed in rather than reached
    //! through PeerManagerInternal because net_processing already depends on this header; see
    //! ProcessMessage for how it is used.
    //!
    //! Must be invoked without ::cs_main held -- the implementation takes it. Thread-safety
    //! analysis cannot check this through the type-erased std::function, so keep any call site
    //! outside ProcessMessage's own LOCK(::cs_main) block.
    using ConsumeRequestFn = std::function<bool(const CInv&)>;

    [[nodiscard]] MessageProcessingResult ProcessMessage(const CNode& peer, std::string_view msg_type,
                                                         DataStream& vRecv,
                                                         const ConsumeRequestFn& consume_request)
        EXCLUSIVE_LOCKS_REQUIRED(!minableCommitmentsCs);

    bool ProcessBlock(Chainstate& chainstate, const CBlock& block, gsl::not_null<const CBlockIndex*> pindex, BlockValidationState& state,
                      bool fJustCheck, bool fBLSChecks)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !minableCommitmentsCs, !m_qc_hashes_cache_mutex, !m_commitment_payload_mutex);
    bool UndoBlock(const Chainstate& chainstate, const CBlock& block, gsl::not_null<const CBlockIndex*> pindex)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !minableCommitmentsCs, !m_qc_hashes_cache_mutex, !m_commitment_payload_mutex);
    //! Drop the commitments mined by a block that has been fully connected from the mineable pool.
    void RemoveMineableCommitmentsForBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindex)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !minableCommitmentsCs, !m_commitment_payload_mutex);

    //! The parsed payload of a quorum commitment transaction, or nullptr if it does not parse.
    std::shared_ptr<const CFinalCommitmentTxPayload> GetCommitmentTxPayload(const CTransaction& tx) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_commitment_payload_mutex);

    //! it returns hash of commitment if it should be relay, otherwise nullopt
    std::optional<CInv> AddMineableCommitment(const CFinalCommitment& fqc) EXCLUSIVE_LOCKS_REQUIRED(!minableCommitmentsCs);
    bool HasMineableCommitment(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!minableCommitmentsCs);
    //! Whether these are the bytes of a commitment that a peer sent and that failed its verification
    bool IsRefusedCommitment(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!minableCommitmentsCs);
    bool GetMineableCommitmentByHash(const uint256& commitmentHash, CFinalCommitment& ret) const
        EXCLUSIVE_LOCKS_REQUIRED(!minableCommitmentsCs);
    std::optional<std::vector<CFinalCommitment>> GetMineableCommitments(const Consensus::LLMQParams& llmqParams,
                                                                        int nHeight) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !minableCommitmentsCs);
    bool GetMineableCommitmentsTx(const Consensus::LLMQParams& llmqParams, int nHeight, std::vector<CTransactionRef>& ret) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !minableCommitmentsCs);
    bool HasMinedCommitment(Consensus::LLMQType llmqType, const uint256& quorumHash) const
        EXCLUSIVE_LOCKS_REQUIRED(!minableCommitmentsCs);
    bool HasMinedCommitment(Consensus::LLMQType llmqType, const uint256& quorumHash, const CChain& chain) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !minableCommitmentsCs);
    std::pair<CFinalCommitment, uint256> GetMinedCommitment(Consensus::LLMQType llmqType, const uint256& quorumHash) const;
    //! Whether this chainstate's state was seeded from a snapshot.
    bool FromSnapshot() const { return m_origin.FromSnapshot(); }
    /** Store how the scan sequences of a type end for a snapshot chainstate,
     *  inside its open EvoDB transaction. */
    bool SeedScanCoverage(Consensus::LLMQType llmqType, const ScanCoverageRecord& coverage);
    //! The scan coverage seeded for a type, if any.
    std::optional<ScanCoverageRecord> GetScanCoverage(Consensus::LLMQType llmqType) const;
    //! How this chainstate's history of one scan sequence (a quorum index of
    //! the `indexed` family, or the non-indexed one) ends: END where it holds
    //! every commitment mined on its chain, UNKNOWN where older ones may exist
    //! that it lacks.
    ScanSequenceEnd SequenceEnd(Consensus::LLMQType llmqType, bool indexed, size_t sequence) const;
    /** Store a carried mined commitment and its height index for a snapshot
     *  chainstate, inside its open EvoDB transaction. */
    bool SeedMinedCommitment(Consensus::LLMQType llmqType, const uint256& quorum_hash,
                             const CFinalCommitment& commitment, const uint256& mined_block_hash)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !minableCommitmentsCs, !m_qc_hashes_cache_mutex);

    /**
     * Serialized hashes of the commitments mined for the quorums active as of pindexPrev.
     *
     * Memoized; returns nullopt if a commitment recorded as mined could not be read back,
     * which should never happen.
     */
    std::optional<std::pair<QcHashMap, QcIndexedHashMap>> GetQcHashes(const CBlockIndex* pindexPrev) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_qc_hashes_cache_mutex);

    //! The walks below that take `unreadable` set it, and then return an
    //! incomplete result, when they stop at an index entry they cannot read or
    //! on an iterator read error instead of at the end of their range.
    std::vector<const CBlockIndex*> GetMinedCommitmentsUntilBlock(Consensus::LLMQType llmqType,
                                                                  gsl::not_null<const CBlockIndex*> pindex,
                                                                  size_t maxCount, bool* unreadable = nullptr) const;
    std::map<Consensus::LLMQType, std::vector<const CBlockIndex*>> GetMinedAndActiveCommitmentsUntilBlock(
        gsl::not_null<const CBlockIndex*> pindex) const;

    std::vector<const CBlockIndex*> GetMinedCommitmentsIndexedUntilBlock(Consensus::LLMQType llmqType, const CBlockIndex* pindex, size_t maxCount) const;
    std::vector<const CBlockIndex*> GetLastMinedCommitmentsPerQuorumIndexUntilBlock(Consensus::LLMQType llmqType,
                                                                                    const CBlockIndex* pindex, size_t cycle,
                                                                                    bool* unreadable = nullptr) const;
    std::optional<const CBlockIndex*> GetLastMinedCommitmentsByQuorumIndexUntilBlock(Consensus::LLMQType llmqType,
                                                                                     const CBlockIndex* pindex,
                                                                                     int quorumIndex, size_t cycle,
                                                                                     bool* unreadable = nullptr) const;

    //! The up to `maxCount` most recent commitments of one quorum index mined
    //! at or below `pindex`, newest first.
    std::vector<const CBlockIndex*> GetMinedCommitmentsByQuorumIndexUntilBlock(Consensus::LLMQType llmqType,
                                                                               const CBlockIndex* pindex,
                                                                               int quorumIndex, size_t maxCount,
                                                                               bool* unreadable = nullptr) const;

    /**
     * Signing records of every masternode that was a valid member of a non-null commitment mined until pindex
     * for a quorum based in (pindex->nHeight - window, pindex->nHeight].
     * Returns nullptr without caching the result if the view is incomplete or the chain changed underneath.
     */
    std::shared_ptr<const SigningRecords> GetSigningRecords(gsl::not_null<const CBlockIndex*> pindex, int window) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_signing_records_mutex) LOCKS_EXCLUDED(::cs_main);
private:
    std::shared_ptr<const ValidMemberSigners> GetValidMemberSigners(const CFinalCommitment& qc,
                                                                    gsl::not_null<const CBlockIndex*> pQuorumBaseBlockIndex) const
        EXCLUSIVE_LOCKS_REQUIRED(m_signing_records_mutex);

    //! Called from every site that writes or erases the commitment mined for a quorum base.
    void DropQcHashesCache(Consensus::LLMQType llmqType, const uint256& quorumHash)
        EXCLUSIVE_LOCKS_REQUIRED(!m_qc_hashes_cache_mutex);
    //! Walks the mined-commitment tables for the quorums active as of pindex.
    ActiveQuorums WalkActiveQuorums(gsl::not_null<const CBlockIndex*> pindex) const;
    //! GetMinedAndActiveCommitmentsUntilBlock through the rolling cache, for GetQcHashes only.
    std::map<Consensus::LLMQType, std::vector<const CBlockIndex*>> GetActiveCommitmentsCached(
        gsl::not_null<const CBlockIndex*> pindex) const EXCLUSIVE_LOCKS_REQUIRED(!m_qc_hashes_cache_mutex);
    //! The active set of pindex derived from its parent's cached set, if both the parent's set
    //! and pindex's mined commitments are known.
    std::optional<ActiveQuorums> DeriveActiveQuorums(gsl::not_null<const CBlockIndex*> pindex) const
        EXCLUSIVE_LOCKS_REQUIRED(m_qc_hashes_cache_mutex);
    //! Whether this chainstate lacks quorum history: it starts at a snapshot
    //! base at or above DIP3.
    bool LacksQuorumHistory() const;
    //! Whether headers and the carried sequences prove that the quorum at
    //! `quorum_index`, at or below the snapshot base, was never mined.
    bool ProvenNeverMined(Consensus::LLMQType llmqType, gsl::not_null<const CBlockIndex*> quorum_index) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Whether a scan of one sequence of `llmqType` from `pindex` that came up
    //! short read everything mined: it started below DIP3, or SequenceEnd()
    //! says the sequence ends there.
    bool ShortScanIsComplete(Consensus::LLMQType llmqType, bool indexed, size_t sequence,
                             const CBlockIndex* pindex) const;
    //! Raise BlockDataUnavailableError for a short scan unless
    //! ShortScanIsComplete().
    void RequireSatisfiedScan(Consensus::LLMQType llmqType, bool indexed, size_t sequence, const CBlockIndex* pindex,
                              const char* func) const;

    bool GetCommitmentsFromBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindex, std::multimap<Consensus::LLMQType, CFinalCommitment>& ret, BlockValidationState& state) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_commitment_payload_mutex);
    bool ProcessCommitment(Chainstate& chainstate, int nHeight, const uint256& blockHash, const CFinalCommitment& qc, BlockValidationState& state,
                           bool fJustCheck) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !minableCommitmentsCs, !m_qc_hashes_cache_mutex);
public:
    // Public for multi-chainstate accounting tests and callers which validate
    // against a chainstate other than the active one.
    size_t GetNumCommitmentsRequired(const Consensus::LLMQParams& llmqParams, const CChain& chain, int nHeight) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !minableCommitmentsCs);
private:
    static uint256 GetQuorumBlockHash(const Consensus::LLMQParams& llmqParams, const CChain& active_chain, int nHeight, int quorumIndex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
};
} // namespace llmq

#endif // BITCOIN_LLMQ_BLOCKPROCESSOR_H
