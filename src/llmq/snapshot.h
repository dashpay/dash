// Copyright (c) 2021-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_SNAPSHOT_H
#define BITCOIN_LLMQ_SNAPSHOT_H

#include <evo/smldiff.h>
#include <evo/snapshot_types.h>
#include <evo/types.h>
#include <llmq/cache.h>
#include <llmq/commitment.h>
#include <unordered_lru_cache.h>
#include <util/helpers.h>

#include <saltedhasher.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>

#include <optional>
#include <ranges>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

class CDeterministicMNManager;
class ChainstateManager;
namespace Consensus {
enum class LLMQType : uint8_t;
} // namespace Consensus
namespace llmq {
class CQuorumSnapshotManager;
} // namespace llmq
template <typename C>
class Span;

class CBlockIndex;
class CEvoDB;
struct RPCResult;
namespace llmq {
class CQuorumBlockProcessor;
class CQuorumManager;
} // namespace llmq

class UniValue;

enum class SnapshotSkipMode : int {
    MODE_NO_SKIPPING = 0,
    MODE_SKIPPING_ENTRIES = 1,
    MODE_NO_SKIPPING_ENTRIES = 2,
    MODE_ALL_SKIPPED = 3,
    MODE_SHORT_QUARTERS = 4, // Some quarter is short or empty; the list holds the walk steps at which a candidate was skipped
};
template<> struct is_serializable_enum<SnapshotSkipMode> : std::true_type {};

namespace llmq {
constexpr int WORK_DIFF_DEPTH{8};

class CQuorumSnapshot
{
public:
    std::vector<bool> activeQuorumMembers;
    SnapshotSkipMode mnSkipListMode{SnapshotSkipMode::MODE_NO_SKIPPING};
    std::vector<int> mnSkipList;

public:
    CQuorumSnapshot();
    CQuorumSnapshot(std::vector<bool> active_quorum_members, SnapshotSkipMode skip_mode, std::vector<int> skip_list);
    ~CQuorumSnapshot();

    template <typename Stream, typename Operation>
    inline void SerializationOpBase(Stream& s, Operation ser_action)
    {
        READWRITE(mnSkipListMode);
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        const_cast<CQuorumSnapshot*>(this)->SerializationOpBase(s, ActionSerialize());

        WriteCompactSize(s, activeQuorumMembers.size());
        WriteFixedBitSet(s, activeQuorumMembers, activeQuorumMembers.size());
        WriteCompactSize(s, mnSkipList.size());
        for (const auto& obj : mnSkipList) {
            s << obj;
        }
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        SerializationOpBase(s, ActionUnserialize());

        size_t cnt = ReadCompactSize(s);
        ReadFixedBitSet(s, activeQuorumMembers, cnt);
        cnt = ReadCompactSize(s);
        // Reset destination before decoding so in-place re-deserialization does not
        // append onto stale entries. Intentionally omit reserve(cnt) because cnt is
        // peer-controlled via ReadCompactSize.
        mnSkipList.clear();
        for ([[maybe_unused]] const auto _ : util::irange(cnt)) {
            int obj;
            s >> obj;
            mnSkipList.push_back(obj);
        }
    }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;
};

/** Upper bound on the diff bases a GETQUORUMROTATIONINFO request may carry.
 *
 * Only the highest base at or below each constructed diff target is ever used, and a
 * response builds at most 3 * signingActiveQuorumCount snapshot diffs (96 for llmq_60_75)
 * plus the target cycles and the tip, so no request can usefully carry more than ~101 bases.
 * Shipping clients send far fewer: DashSync sends one, dashj at most six, dash-spv at most
 * one. Without a limit the wire format allows MAX_PROTOCOL_MESSAGE_LENGTH / sizeof(uint256)
 * = 294912 entries, each of which costs a block-index lookup under cs_main. */
static constexpr size_t MAX_BASE_BLOCK_HASHES{4096};

class CGetQuorumRotationInfo
{
public:
    std::vector<uint256> baseBlockHashes;
    uint256 blockRequestHash;
    bool extraShare{false};

    SERIALIZE_METHODS(CGetQuorumRotationInfo, obj)
    {
        READWRITE(LIMITED_VECTOR(obj.baseBlockHashes, MAX_BASE_BLOCK_HASHES), obj.blockRequestHash, obj.extraShare);
    }
};

struct CycleBase {
    CQuorumSnapshot m_snap;
    const CBlockIndex* m_cycle_index{nullptr};
};

struct CycleData : public CycleBase {
    CSimplifiedMNListDiff m_diff;
    const CBlockIndex* m_work_index{nullptr};
};

class CQuorumRotationInfo
{
public:
    bool extraShare{false};
    CycleData cycleHMinusC;
    CycleData cycleHMinus2C;
    CycleData cycleHMinus3C;
    std::optional<CycleData> cycleHMinus4C;
    CSimplifiedMNListDiff mnListDiffTip;
    CSimplifiedMNListDiff mnListDiffH;
    std::vector<llmq::CFinalCommitment> lastCommitmentPerIndex;
    std::vector<CQuorumSnapshot> quorumSnapshotList;
    std::vector<CSimplifiedMNListDiff> mnListDiffList;

public:
    CQuorumRotationInfo();
    CQuorumRotationInfo(const CQuorumRotationInfo& dmn) = delete;
    ~CQuorumRotationInfo();

    template <typename Stream, typename Operation>
    inline void SerializationOpBase(Stream& s, Operation ser_action)
    {
        READWRITE(cycleHMinusC.m_snap,
                  cycleHMinus2C.m_snap,
                  cycleHMinus3C.m_snap,
                  mnListDiffTip,
                  mnListDiffH,
                  cycleHMinusC.m_diff,
                  cycleHMinus2C.m_diff,
                  cycleHMinus3C.m_diff,
                  extraShare);
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        const_cast<CQuorumRotationInfo*>(this)->SerializationOpBase(s, ActionSerialize());

        if (extraShare) {
            // Needed to maintain compatibility with existing on-disk format
            ::Serialize(s, cycleHMinus4C.value_or(CycleData{}).m_snap);
            ::Serialize(s, cycleHMinus4C.value_or(CycleData{}).m_diff);
        }

        WriteCompactSize(s, lastCommitmentPerIndex.size());
        for (const auto& obj : lastCommitmentPerIndex) {
            ::Serialize(s, obj);
        }

        WriteCompactSize(s, quorumSnapshotList.size());
        for (const auto& obj : quorumSnapshotList) {
            ::Serialize(s, obj);
        }

        WriteCompactSize(s, mnListDiffList.size());
        for (const auto& obj : mnListDiffList) {
            ::Serialize(s, obj);
        }
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        SerializationOpBase(s, ActionUnserialize());

        if (extraShare) {
            CycleData val{};
            ::Unserialize(s, val.m_snap);
            ::Unserialize(s, val.m_diff);
            cycleHMinus4C = val;
        } else {
            cycleHMinus4C.reset();
        }

        size_t cnt = ReadCompactSize(s);
        lastCommitmentPerIndex.clear();
        for ([[maybe_unused]] const auto _ : util::irange(cnt)) {
            CFinalCommitment qc;
            ::Unserialize(s, qc);
            lastCommitmentPerIndex.push_back(std::move(qc));
        }

        cnt = ReadCompactSize(s);
        quorumSnapshotList.clear();
        for ([[maybe_unused]] const auto _ : util::irange(cnt)) {
            CQuorumSnapshot snap;
            ::Unserialize(s, snap);
            quorumSnapshotList.push_back(std::move(snap));
        }

        cnt = ReadCompactSize(s);
        mnListDiffList.clear();
        for ([[maybe_unused]] const auto _ : util::irange(cnt)) {
            CSimplifiedMNListDiff mnlist;
            ::Unserialize(s, mnlist);
            mnListDiffList.push_back(std::move(mnlist));
        }
    }

    std::vector<CycleData*> GetCycles();
    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;
};

bool BuildQuorumRotationInfo(CDeterministicMNManager& dmnman, CQuorumSnapshotManager& qsnapman,
                             const ChainstateManager& chainman, const CQuorumManager& qman,
                             const CQuorumBlockProcessor& qblockman, const CGetQuorumRotationInfo& request,
                             bool use_legacy_construction, CQuorumRotationInfo& response, std::string& errorRet)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
//! Highest base block at or below blockIndex, or the genesis hash if there is none.
//! baseBlockIndexes must be sorted by height.
uint256 GetLastBaseBlockHash(Span<const CBlockIndex* const> baseBlockIndexes, const CBlockIndex* blockIndex,
                             const Consensus::Params& consensus_params);

class CQuorumSnapshotManager
{
private:
    mutable RecursiveMutex snapshotCacheCs;

    CEvoDB& m_evoDb;
    const evo::StateOrigin& m_origin;

    Uint256LruHashMap<CQuorumSnapshot> quorumSnapshotCache GUARDED_BY(snapshotCacheCs);

public:
    CQuorumSnapshotManager() = delete;
    CQuorumSnapshotManager(const CQuorumSnapshotManager&) = delete;
    CQuorumSnapshotManager& operator=(const CQuorumSnapshotManager&) = delete;
    explicit CQuorumSnapshotManager(CEvoDB& evoDb, const evo::StateOrigin& origin = evo::GenesisOrigin());
    ~CQuorumSnapshotManager();

    /** Quorum members computed from this chainstate's state. Each chainstate
     *  keeps its own: a hit skips the computation that stores a rotation
     *  cycle's quarters in this chainstate's EvoDB. */
    struct MembersCache {
        RecursiveMutex cs_members;
        PerLlmqTypeCache<std::vector<CDeterministicMNCPtr>> by_quorum GUARDED_BY(cs_members);
        RecursiveMutex cs_indexed;
        //! By cycle base block hash and quorum index.
        PerLlmqTypeCache<std::vector<CDeterministicMNCPtr>, std::pair<uint256, int>> by_cycle_index
            GUARDED_BY(cs_indexed);
        RecursiveMutex cs_quarters;
        //! The quarter a cycle added, by cycle base block hash.
        PerLlmqTypeCache<std::vector<std::vector<CDeterministicMNCPtr>>> quarters_by_cycle GUARDED_BY(cs_quarters);
    };
    MembersCache m_members_cache;

    std::optional<CQuorumSnapshot> GetSnapshotForBlock(Consensus::LLMQType llmqType, const CBlockIndex* pindex);
    void StoreSnapshotForBlock(Consensus::LLMQType llmqType, const CBlockIndex* pindex, const CQuorumSnapshot& snapshot);

    //! Whether the quarters at `pindex` are only what a snapshot carried.
    bool IsCarriedOnly(const CBlockIndex* pindex) const;
    //! Whether this chainstate's state starts at a snapshot base.
    bool FromSnapshot() const { return m_origin.FromSnapshot(); }
    /** Store a carried rotation quarter for a snapshot chainstate, inside its
     *  open EvoDB transaction. */
    bool SeedSnapshotForBlock(Consensus::LLMQType llmqType, const CBlockIndex* pindex, const CQuorumSnapshot& snapshot);
    /** Store the exact score modifier of a work block for a snapshot
     *  chainstate, inside its open EvoDB transaction. */
    bool SeedQuorumModifier(Consensus::LLMQType llmq_type, const uint256& work_block_hash, const uint256& modifier);
    //! The modifier a snapshot carried for a work block.
    std::optional<uint256> GetSeededQuorumModifier(Consensus::LLMQType llmq_type, const uint256& work_block_hash) const;
};
} // namespace llmq

#endif // BITCOIN_LLMQ_SNAPSHOT_H
