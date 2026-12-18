// Copyright (c) 2021-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_MNHFTX_H
#define BITCOIN_EVO_MNHFTX_H

#include <evo/snapshot_types.h>
#include <saltedhasher.h>
#include <sync.h>
#include <versionbits.h>

#include <bls/bls.h>
#include <kernel/cs_main.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>
#include <unordered_lru_cache.h>

#include <univalue.h>

#include <optional>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <utility>

namespace Consensus {
struct Params;
} // namespace Consensus

class BlockValidationState;
class CBlock;
class CBlockIndex;
class CChain;
class CEvoDB;
class TxValidationState;
struct RPCResult;
namespace kernel {
class Notifications;
} // namespace kernel
namespace llmq {
class CQuorumManager;
}
namespace node {
class BlockManager;
} // namespace node

// mnhf signal special transaction
class MNHFTx
{
public:
    uint8_t versionBit{0};
    uint256 quorumHash{0};
    CBLSSignature sig{};

    MNHFTx() = default;

    SERIALIZE_METHODS(MNHFTx, obj)
    {
        READWRITE(obj.versionBit, obj.quorumHash);
        READWRITE(obj.sig);
    }

    std::string ToString() const;

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;
};

class MNHFTxPayload
{
public:
    static constexpr auto SPECIALTX_TYPE = TRANSACTION_MNHF_SIGNAL;
    static constexpr uint16_t CURRENT_VERSION = 1;

    uint8_t nVersion{CURRENT_VERSION};
    MNHFTx signal;

public:
    /**
     * helper function to calculate Request ID used for signing
     */
    uint256 GetRequestId() const;

    /**
     * helper function to prepare special transaction for signing
     */
    CMutableTransaction PrepareTx() const;

    /**
     * Checks that don't depend on chain state or the BLS signature (payload version
     * and signal version bit bounds).
     */
    bool IsTriviallyValid(TxValidationState& state) const;

    SERIALIZE_METHODS(MNHFTxPayload, obj)
    {
        READWRITE(obj.nVersion, obj.signal);
    }

    std::string ToString() const;

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;
};

class CMNHFManager : public AbstractEHFManager
{
private:
    CEvoDB& m_evoDb;
    // TODO: store in database active EHF signals not for each block;
    // but quite opposite: keep only hash of block where signal is added.
    // TODO: implement migration to a new format
    const node::BlockManager& m_blockman;
    const Consensus::Params& m_consensus_params;
    kernel::Notifications& m_notifications;
    const evo::StateOrigin& m_origin;

    static constexpr size_t MNHFCacheSize = 1000;
    Mutex cs_cache;
    // versionBit <-> height
    Uint256LruHashMap<Signals> mnhfCache GUARDED_BY(cs_cache){MNHFCacheSize};

public:
    CMNHFManager() = delete;
    CMNHFManager(const CMNHFManager&) = delete;
    CMNHFManager& operator=(const CMNHFManager&) = delete;
    explicit CMNHFManager(CEvoDB& evoDb, const node::BlockManager& blockman, const Consensus::Params& consensus_params,
                          kernel::Notifications& notifications,
                          const evo::StateOrigin& origin = evo::GenesisOrigin());
    ~CMNHFManager() override;

    /**
     * Every new block should be processed when Tip() is updated by calling of CMNHFManager::ProcessBlock.
     * This function actually does only validate EHF transaction for this block and update internal caches/evodb state
     */
    std::optional<Signals> ProcessBlock(const CBlock& block, const CBlockIndex* const pindex, bool fJustCheck,
                                        BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);

    /**
     * Every undo block should be processed when Tip() is updated by calling of CMNHFManager::UndoBlock
     * This function actually does nothing at the moment, because status of ancestor block is already known.
     * Although it should be still called to do some sanity checks
     */
    bool UndoBlock(const CBlock& block, const CBlockIndex* const pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);

    // Implements interface. Only reads state computed when a block was connected, and throws if
    // pindexPrev has none (e.g. it was never connected); a snapshot chainstate derives the stage of
    // its base and the base's ancestors from the record it carries. A block whose connection failed after its
    // special transactions were processed can still be in the cache, so a caller that takes a block
    // from outside must check that it is valid first.
    Signals GetSignalsStage(const CBlockIndex* const pindexPrev) override EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    //! Whether GetSignalsStage() answers for pindexPrev instead of throwing.
    bool HasSignalsStage(const CBlockIndex* const pindexPrev) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    //! Whether this manager holds the signal record of `pindex`.
    bool HasSignals(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache) { return GetFromCache(pindex).has_value(); }

    bool ForceSignalDBUpdate(const CBlockIndex* tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs_cache);

    /**
     * Recompute missing state from block data, walking back from pindex to the first block whose
     * state is stored. Throws for a block that did not pass script validation. Only for startup,
     * inside an EvoDB transaction: pindex must be a block that was connected.
     */
    void RebuildSignals(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs_cache);

    /** Store the signal record of a snapshot base for a snapshot chainstate,
     *  inside its open EvoDB transaction. */
    bool SeedSignals(const CBlockIndex* pindex, const Signals& signals) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);

    /**
     * The raw signal record of a block, before GetSignalsStage() filters it, from the cache or
     * EvoDB; it is never rebuilt. Throws EvoDbMissingStateError if there is none, e.g. because
     * the block was never connected, or BlockDataUnavailableError in a snapshot chainstate, which
     * lacks what its snapshot did not carry.
     * NOTE: that some signals could expired between blocks.
     */
    Signals GetForBlock(const CBlockIndex* const pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);

private:
    /**
     * GetForBlock(), except that with `derive_requested` the record of
     * `pindex` itself may be derived. A snapshot chainstate holds the record
     * of its base and none below it; for a block on the base's chain at or
     * below the base, the base record's signals mined up to that block are a
     * record with the block's own stage: a signal is only ever dropped by the
     * expiry rule, which depends on the signal alone and which
     * GetSignalsStage() re-applies. A derived record is never cached or
     * persisted, and never derived for a block off the base's chain.
     */
    Signals GetRecord(const CBlockIndex* pindex, bool derive_requested) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    //! GetRecord(), with nullopt where it throws.
    std::optional<Signals> FindRecord(const CBlockIndex* pindex, bool derive_requested) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    //! The snapshot base and the signal record it carries, if any.
    std::optional<std::pair<const CBlockIndex*, Signals>> SeededBase() EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);

    void AddToCache(const Signals& signals, const CBlockIndex* const pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);

    /**
     * This function access to in-memory cache or to evo db but does not calculate anything
     * NOTE: that some signals could expired between blocks.
     */
    std::optional<Signals> GetFromCache(const CBlockIndex* const pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
};

std::optional<uint8_t> extractEHFSignal(const CTransaction& tx);
/**
 * Validate params for Masternodes EHF
 *
 * @param[in] nBit The version bit to update
 * @param[in] timePast The block time to validate if release is already time-outed
 * @return Whether params are legit and params are updated (if release is known)
 */
bool IsValidMNActivation(const Consensus::Params& consensus, int nBit, int64_t timePast);
//! With recent_quorum_only (DEPLOYMENT_PQAI active after pindexPrev) the signal's quorum must be one of the
//! keepOldConnections newest quorums of llmqTypeMnhf mined at or below pindexPrev
bool CheckMNHFTx(const node::BlockManager& blockman, const llmq::CQuorumManager& qman, const CTransaction& tx,
                 const CBlockIndex* pindexPrev, bool recent_quorum_only, TxValidationState& state);
bool CheckMNHFTx(const node::BlockManager& blockman, const llmq::CQuorumManager& qman, const CChain& chain,
                 const CTransaction& tx, const CBlockIndex* pindexPrev, bool recent_quorum_only, TxValidationState& state)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

#endif // BITCOIN_EVO_MNHFTX_H
