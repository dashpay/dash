// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_SPECIALTXMAN_H
#define BITCOIN_EVO_SPECIALTXMAN_H

#include <bls/bls.h>
#include <bls/scheme.h>
#include <consensus/amount.h>
#include <consensus/blocksize.h>
#include <evo/cbtx.h>
#include <evo/deterministicmns.h>
#include <evo/snapshot_types.h>
#include <evo/types.h>
#include <gsl/pointers.h>
#include <kernel/cs_main.h> // IWYU pragma: export
#include <sync.h>
#include <util/chaintype.h>

#include <memory>
#include <optional>
#include <stdint.h>
#include <string>

class BlockValidationState;
class CBlock;
class CBlockIndex;
class CChain;
class CCoinsViewCache;
class CCreditPoolManager;
class CEvoDB;
class CProDisTx;
class CRangesSet;
class CTransaction;
class ChainstateManager;
class Chainstate;
class CMNHFManager;
class TxValidationState;
class uint256;

namespace chainlock {
class Chainlocks;
}
namespace Consensus { struct Params; }
namespace kernel {
class Notifications;
} // namespace kernel
namespace llmq {
class CQuorumBlockProcessor;
class CQuorumManager;
class CQuorumSnapshotManager;
} // namespace llmq
namespace node {
class BlockManager;
} // namespace node

/** Activation state of the deployments that special transaction validation depends on, evaluated by the
 *  caller for the block after pindexPrev (see GetSpecialTxRules() in validation.h) */
struct SpecialTxRules {
    bool v24{false};
    //! EvoNodes may register with shared collateral and have multiple owner payouts
    bool evo_shares{false};
    //! A masternode's primary addresses need not be IPv4
    bool ipv4_optional{false};
    //! Version the coinbase payload has to have
    CCbTx::Version cbtx_version{CCbTx::Version::MERKLE_ROOT_MNLIST};
    //! An EHF signal must be signed by one of the keepOldConnections newest quorums of llmqTypeMnhf (DEPLOYMENT_PQAI)
    bool ehf_recent_quorum{false};
    //! Scheme for operator signatures in provider transactions. Commitment signatures are derived
    //! by the quorum block processor from BLSSchemeAfter.
    BLSScheme bls_scheme{BLSScheme::Basic};
    //! DEPLOYMENT_PQAI: lattice masternode keys and the collateral lock
    bool pqmn{false};
    //! A registration must carry the masternode's lattice keys
    bool pqmn_keys_required{false};
    //! The block is applied again to coins that may already hold what later blocks did
    //! (Chainstate::RollforwardBlock). What a rule reads from a coin it was judged by when the
    //! block was first connected.
    bool coins_replayed{false};
};

/** The ChainLock a block's coinbase certifies, as far as this node can tell. */
struct CoinbaseChainlock {
    enum class Status {
        //! The coinbase carries a non-null ChainLock.
        CERTIFIED,
        //! The coinbase is known to carry none (or there is no CbTx ChainLock yet).
        NONE,
        //! This node cannot tell: the block's data is not available to its chainstate.
        UNAVAILABLE,
    };
    Status status{Status::NONE};
    CBLSSignature signature{};
    uint32_t height_diff{0};
};

class CSpecialTxProcessor
{
public:
    //! Credit-pool and EHF-signal state is carried by special transactions,
    //! so the processor owns their managers; other consumers reach them here.
    const std::unique_ptr<CCreditPoolManager> m_cpoolman;
    const std::unique_ptr<CMNHFManager> m_mnhfman;

    //! The coinbase ChainLock of the block CheckCbTxBestChainlock() last checked on this chain.
    struct CheckedCbTxChainlock {
        const CBlockIndex* pindex{nullptr};
        CBLSSignature sig;
        uint32_t height_diff{0};
        //! Passed VerifyChainLock in this process (or was carried over from such a block) rather than
        //! merely matched the chainlock handler's best lock, whose verification scheme is unknown here
        bool verified_here{false};
    };
    mutable Mutex m_checked_cbtx_chainlock_mutex;
    mutable std::optional<CheckedCbTxChainlock> m_checked_cbtx_chainlock GUARDED_BY(m_checked_cbtx_chainlock_mutex);

private:
    CEvoDB& m_evodb;
    const evo::StateOrigin& m_origin;
    CDeterministicMNManager& m_dmnman;
    llmq::CQuorumBlockProcessor& m_qblockman;
    llmq::CQuorumSnapshotManager& m_qsnapman;
    const ChainstateManager& m_chainman;
    const node::BlockManager& m_blockman;
    const Consensus::Params& m_consensus_params;
    const ChainType m_chain_type;
    const chainlock::Chainlocks& m_chainlocks;
    const llmq::CQuorumManager& m_qman;

public:
    explicit CSpecialTxProcessor(CEvoDB& evodb, CDeterministicMNManager& dmnman,
                                 llmq::CQuorumBlockProcessor& qblockman, llmq::CQuorumSnapshotManager& qsnapman,
                                 const ChainstateManager& chainman, const node::BlockManager& blockman,
                                 const Consensus::Params& consensus_params, ChainType chain_type,
                                 kernel::Notifications& notifications, const chainlock::Chainlocks& chainlocks,
                                 const llmq::CQuorumManager& qman, const evo::StateOrigin& origin = evo::GenesisOrigin());
    ~CSpecialTxProcessor();

    /** `check_pops`: false where the proofs of possession and the signature of a move are
     *  checked apart, after everything else (CheckPqProofs(), CheckMoveSignature()) */
    bool CheckSpecialTx(const CTransaction& tx, const CBlockIndex* pindexPrev, SpecialTxRules rules,
                        const CCoinsViewCache& view, bool check_sigs, TxValidationState& state, bool check_pops = true)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool ProcessSpecialTxsInBlock(Chainstate& chainstate, const CChain& chain, const CBlock& block,
                                  const CBlockIndex* pindex, SpecialTxRules rules, const CCoinsViewCache& view,
                                  CAmount blockSubsidy, bool fJustCheck, bool fCheckCbTxMerkleRoots,
                                  BlockValidationState& state, MNListUpdates& updatesRet)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool UndoSpecialTxsInBlock(const Chainstate& chainstate, const CBlock& block, const CBlockIndex* pindex, MNListUpdates& updatesRet)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void RemoveMineableCommitmentsForBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindex)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);


    // the returned list will not contain the correct block hash (we can't know it yet as the coinbase TX is not updated yet)
    bool BuildNewListFromBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindexPrev, bool is_v24_active,
                               const CCoinsViewCache& view, bool debugLogs, BlockValidationState& state,
                               CDeterministicMNList& mnListRet) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    // Variant that takes an explicit starting list instead of loading from GetListForBlock
    // Used for rebuilding diffs from trusted snapshots
    // payeeRet, when given, receives the masternode the block pays as selected from prevList
    bool RebuildListFromBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindexPrev, bool is_v24_active,
                              const CDeterministicMNList& prevList, const CCoinsViewCache& view, bool debugLogs,
                              BlockValidationState& state, CDeterministicMNList& mnListRet,
                              CDeterministicMNCPtr* payeeRet = nullptr);

    /** CheckCollateralLockSpends() against the masternode list of pindexPrev: for a
     *  transaction that would be in the block after it. */
    bool CheckCollateralLockSpends(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                                   TxValidationState& state) const;
    /** Whether an input of `tx` is a collateral whose address binds the block after pindexPrev. */
    bool SpendsLockedCollateral(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev) const;
    /** For a ProUpPqTx that sets a withdrawal address: the collateral of the masternode it names
     *  in the list of pindexPrev. InstantSend counts the transaction as a spend of it. */
    std::optional<COutPoint> GetWithdrawalAddressClaim(const CTransaction& tx,
                                                       gsl::not_null<const CBlockIndex*> pindexPrev) const;
    /** Whether a block that gave a collateral its withdrawal address is final for InstantSend on
     *  the branch of tip: an ancestor of tip that is ChainLocked or nInstantSendKeepLock blocks deep. */
    bool IsFinalForInstantSend(gsl::not_null<const CBlockIndex*> pindex, gsl::not_null<const CBlockIndex*> tip) const;
    /** Whether a lock on these inputs no longer binds: one of them is the collateral of a
     *  masternode that, in the list of list_block, has a withdrawal address set in a block that is
     *  final for InstantSend at list_block. False if that list cannot be read. */
    bool LockLostToWithdrawalAddress(const std::vector<COutPoint>& inputs,
                                     gsl::not_null<const CBlockIndex*> list_block) const;
    /** The signature a registration carries for the collateral it takes over
     *  (CProRegTx::pqMoveAuth), by the lattice owner key of the masternode that the list of
     *  pindexPrev has on that collateral. True for every other transaction. */
    bool CheckMoveSignature(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                            TxValidationState& state) const;
    /** Whether the deadline for lattice masternode keys applies to the block after pindexPrev. */
    bool PqmnDeadlinePassed(gsl::not_null<const CBlockIndex*> pindexPrev) const;
    /** The ChainLock certified by `pindex`'s coinbase. At the base of a snapshot
     *  chainstate it comes from the carried coinbase. Without the block's data a
     *  snapshot chainstate answers UNAVAILABLE; one validated from genesis keeps
     *  the legacy answer NONE. A block this node has but cannot read raises
     *  BlockDataReadError. */
    CoinbaseChainlock GetCoinbaseChainlock(const CBlockIndex* pindex) const;
    /** Store the header-proven coinbase of a snapshot base for a snapshot
     *  chainstate, inside its open EvoDB transaction, and with it what the
     *  coinbase commits to for the block size limit. */
    bool SeedBaseCoinbase(const CBlockIndex* base, const CTransaction& coinbase);

    /** The block size state the block after pindexPrev is mined under, for a block the adaptive
     *  rules are in force for. It follows from what pindexPrev's coinbase commits to, which this
     *  chainstate's EvoDB holds for every block with such a coinbase that it connected and for the
     *  base of a snapshot. A block without one is from before the rules: the block after it is
     *  their first and has the initial state. `parent_commits` says that the rules were in force
     *  for pindexPrev itself: its commitment missing is then an EvoDbMissingStateError. A stored
     *  commitment that no block of this chain can have is an EvoDbInconsistencyError. */
    Consensus::BlockSizeState GetBlockSizeState(const CBlockIndex* pindexPrev, bool parent_commits) const;
    /** Check a block the adaptive rules are in force for against them: the state and the counted
     *  size its coinbase commits to, and its size. Returns the block's size limit, or nullopt
     *  with `state` invalid, or in error if this chainstate lacks the parent's commitment. */
    std::optional<uint64_t> CheckBlockSize(const CBlock& block, gsl::not_null<const CBlockIndex*> pindex,
                                           bool parent_commits, BlockValidationState& state) const;

    const Consensus::Params& ConsensusParams() const { return m_consensus_params; }
    CDeterministicMNManager& DeterministicMNManager() { return m_dmnman; }
    llmq::CQuorumBlockProcessor& QuorumBlockProcessor() { return m_qblockman; }
    llmq::CQuorumSnapshotManager& QuorumSnapshotManager() { return m_qsnapman; }

    /** Passthrough to CDeterministicMNManager::UpdatedBlockTip */
    void UpdatedMNListTip(gsl::not_null<const CBlockIndex*> pindex);

    /** Passthrough to CMNHFManager::RebuildSignals */
    void RebuildMNHFSignals(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    void ResetPlatformBans(const CBlock& block, const CBlockIndex& index) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void DiscardDeterministicMNBlock(const uint256& block_hash);
    void DiscardDeterministicMNBlocks(const CBlockIndex* pindex, const CBlockIndex* pindex_below);

private:
    friend class CMNListBuilder;

    // The three phases of RebuildListFromBlock(): per-block updates, one provider transaction, and
    // collateral spends plus payee bookkeeping once every transaction has been applied.
    CDeterministicMNList BeginListForBlock(gsl::not_null<const CBlockIndex*> pindexPrev,
                                           const CDeterministicMNList& prevList) const;
    bool ApplyTxToList(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, bool is_v24_active,
                       const CDeterministicMNList& prevList, const CCoinsViewCache& view, bool debugLogs,
                       CDeterministicMNList& newList, BlockValidationState& state) const;
    bool FinishListForBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindexPrev,
                            const CDeterministicMNList& prevList, const CDeterministicMNCPtr& payee, bool debugLogs,
                            CDeterministicMNList newList, BlockValidationState& state,
                            CDeterministicMNList& mnListRet) const;

    bool CheckSpecialTxInner(const CChain* chain, const CTransaction& tx, const CBlockIndex* pindexPrev,
                             SpecialTxRules rules, const CCoinsViewCache& view,
                             const std::optional<CRangesSet>& indexes, bool check_sigs, TxValidationState& state,
                             bool check_pops = true) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool CheckCreditPoolDiffForBlock(const CBlock& block, const CBlockIndex* pindex, const CCbTx& cbTx,
                                     CAmount blockSubsidy, BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
};

/**
 * Builds the masternode list for a block one transaction at a time, with the same result as
 * CSpecialTxProcessor::RebuildListFromBlock() over the same transactions. Block assembly uses it to
 * try a package on a copy and keep the copy only if every transaction in it applies, so conflicting
 * transactions are left out instead of failing the whole template. Copying is cheap: the list is
 * backed by persistent maps.
 */
class CMNListBuilder
{
public:
    CMNListBuilder(const CSpecialTxProcessor& processor, const CDeterministicMNList& prevList,
                   gsl::not_null<const CBlockIndex*> pindexPrev, bool is_v24_active, const CCoinsViewCache& view,
                   bool debugLogs);
    //! Starts from the list at pindexPrev, as BuildNewListFromBlock() does.
    CMNListBuilder(const CSpecialTxProcessor& processor, gsl::not_null<const CBlockIndex*> pindexPrev,
                   bool is_v24_active, const CCoinsViewCache& view, bool debugLogs) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Same result, and same exceptions, as RebuildListFromBlock() processing this transaction next.
    [[nodiscard]] bool ApplyTx(const CTransaction& tx, BlockValidationState& state);
    //! Collateral spends and payee bookkeeping for the whole block. Does not modify the builder.
    [[nodiscard]] bool Finish(const CBlock& block, BlockValidationState& state, CDeterministicMNList& mnListRet) const;

private:
    const CSpecialTxProcessor* m_processor;
    CDeterministicMNList m_prev_list;
    gsl::not_null<const CBlockIndex*> m_pindex_prev;
    bool m_is_v24_active;
    const CCoinsViewCache* m_view;
    bool m_debug_logs;
    CDeterministicMNCPtr m_payee;
    CDeterministicMNList m_list;
};

/**
 * This helper does some trivial validations that doesn't depends on collateral and
 * masternode list. Use CheckPro*Tx for the full validation of transaction,
 * including bls signatures, list of masternodes and collateral
 */
template <typename ProTx>
std::optional<ProTx> GetValidatedPayload(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                                         const Consensus::Params& consensus_params, bool is_v24_active,
                                         TxValidationState& state, bool is_pqmn_active = false);

/** Validates the bestCLSignature / bestCLHeightDiff fields embedded in a CbTx payload. */
bool CheckCbTxBestChainlock(const CCbTx& cbTx, const CBlockIndex* pindex, const Consensus::Params& consensus_params,
                            const CChain& chain, const llmq::CQuorumManager& qman, const chainlock::Chainlocks& chainlocks,
                            const CSpecialTxProcessor& special_tx, BlockValidationState& state);

bool CheckProRegTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                   const CCoinsViewCache& view, const Consensus::Params& consensus_params, SpecialTxRules rules,
                   TxValidationState& state, bool check_sigs, bool check_pops = true);
bool CheckProUpServTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                      CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params, SpecialTxRules rules,
                      TxValidationState& state, bool check_sigs);
bool CheckProUpRegTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                     const CCoinsViewCache& view, const Consensus::Params& consensus_params, SpecialTxRules rules,
                     TxValidationState& state, bool check_sigs);
bool CheckProUpPqTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                    const CCoinsViewCache& view, const Consensus::Params& consensus_params, ChainType chain,
                    SpecialTxRules rules, TxValidationState& state, bool check_sigs, bool check_pops = true);
/** The proofs of possession of the key entries of a ProRegTx or a ProUpPqTx, which depend on the
 *  transaction alone. The mempool checks them last, once the inputs' scripts verify. */
bool CheckPqProofs(const CTransaction& tx, const Consensus::Params& consensus_params, TxValidationState& state);
/** What the checks of the keys a transaction asks for cost a block (pqmn::MAX_BLOCK_KEY_CHECK_COST), from its
 *  payload alone, whether or not they are made */
[[nodiscard]] int64_t PqKeyCheckCost(const CTransaction& tx);
bool CheckProUpRevTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                     CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params, SpecialTxRules rules,
                     TxValidationState& state, bool check_sigs);
bool CheckProDisTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                   const Consensus::Params& consensus_params, bool is_v24_active, TxValidationState& state,
                   bool check_sigs);
bool CheckProUpShareTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                       CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params, bool is_v24_active,
                       TxValidationState& state, bool check_sigs);
bool CheckProUpSharedRegTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                           CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params,
                           bool is_v24_active, TxValidationState& state, bool check_sigs);
/** Full ProDisTx validation against a given masternode list and spend height. The masternode must
 *  already be in the list at the previous block: registering and dissolving a shared masternode in
 *  the same block is deliberately invalid, which lets block validation reuse the mempool path. */
bool CheckProDisTxForList(const CTransaction& tx, const CProDisTx& ptx, const CDeterministicMNList& mnList,
                          int nSpendHeight, TxValidationState& state, bool check_sigs);

/** Consensus rule (v24): an input whose prevout pays the shared-collateral template script may
 *  only be spent by a ProDisTx. Applies to every transaction; callers gate on v24 activation. */
bool CheckSharedCollateralSpends(const CTransaction& tx, const CCoinsViewCache& view, TxValidationState& state);
/** Consensus rule (v24): an output paying the shared-collateral template script is only valid as
 *  the collateral output of a shared registration. Applies to every transaction, including the
 *  coinbase; callers gate on v24 activation. */
bool CheckSharedCollateralTemplateOutputs(const CTransaction& tx, TxValidationState& state, bool pq_sections);


/**
 * Asset lock transactions with more than 100 inputs (and so over ~20 kB) can not
 * be processed by Platform, so Dash Core nodes should not relay them: they are
 * marked non-standard, which keeps the network from propagating them over p2p.
 *
 * Asset lock v2 is enabled by the v24 fork, but Platform can not process it yet.
 * It is kept non-standard so it can be enabled later without another hard fork.
 *
 * These are relay/mempool checks only: a rejected transaction stays valid inside
 * a block.
 *
 * Returns false (with `reason` set) for a non-standard asset lock, and
 * true for any transaction that is not an asset lock or not special-tx.
 */
bool IsStandardSpecialTx(const CTransaction& tx, std::string& reason);
#endif // BITCOIN_EVO_SPECIALTXMAN_H
