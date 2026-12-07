// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_SPECIALTXMAN_H
#define BITCOIN_EVO_SPECIALTXMAN_H

#include <bls/bls.h>
#include <bls/scheme.h>
#include <consensus/amount.h>
#include <consensus/blocksize.h>
#include <evo/deterministicmns.h>
#include <gsl/pointers.h>
#include <kernel/cs_main.h> // IWYU pragma: export
#include <saltedhasher.h>
#include <sync.h>
#include <threadsafety.h>
#include <unordered_lru_cache.h>

#include <functional>
#include <memory>
#include <optional>

class BlockValidationState;
class CBlock;
class CBlockIndex;
class CCbTx;
class CChain;
class CCoinsViewCache;
class CCreditPoolManager;
class CDeterministicMNManager;
class CEvoDB;
class CProDisTx;
class CRangesSet;
class CTransaction;
class ChainstateManager;
class Chainstate;
class CMNHFManager;
class TxValidationState;
class uint256;
struct MNListUpdates;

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
    //! An EHF signal must be signed by one of the keepOldConnections newest quorums of llmqTypeMnhf (DEPLOYMENT_PQAI)
    bool ehf_recent_quorum{false};
    //! The adaptive block size rules are in force for the block
    bool adaptive_blocksize{false};
    //! Scheme for operator signatures in provider transactions. Commitment signatures are derived
    //! by the quorum block processor from BLSSchemeAfter.
    BLSScheme bls_scheme{BLSScheme::Basic};
    //! Masternode payout and collateral scripts may be post-quantum outputs
    bool pq_mn_payouts{false};
    //! The ECDSA freeze is active: a provider transaction authorised by an ECDSA signature or a
    //! BLS operator signature alone is invalid
    bool ecdsa_frozen{false};
    //! The pqai2 deployment is active: a masternode with an operator key on BLS24-509 is operated with it
    bool bls24{false};
    //! The quorums on BLS24-509 sign: BLS12-381 is no longer relied on
    bool bls24_signing{false};
    //! DEPLOYMENT_PQAI: lattice masternode keys and the collateral lock
    bool pqmn{false};
    //! A registration must carry the masternode's lattice keys
    bool pqmn_keys_required{false};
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
    kernel::Notifications& m_notifications;
    const chainlock::Chainlocks& m_chainlocks;
    const llmq::CQuorumManager& m_qman;

public:
    [[nodiscard]] const ChainstateManager& Chainman() const { return m_chainman; }

    explicit CSpecialTxProcessor(CEvoDB& evodb, CDeterministicMNManager& dmnman,
                                 llmq::CQuorumBlockProcessor& qblockman, llmq::CQuorumSnapshotManager& qsnapman,
                                 const ChainstateManager& chainman, const node::BlockManager& blockman,
                                 const Consensus::Params& consensus_params, kernel::Notifications& notifications,
                                 const chainlock::Chainlocks& chainlocks, const llmq::CQuorumManager& qman,
                                 const evo::StateOrigin& origin = evo::GenesisOrigin());
    ~CSpecialTxProcessor();

    /** `check_pops`: false where the proofs of possession are checked apart, after everything
     *  else (CheckPqProofs()) */
    bool CheckSpecialTx(const CTransaction& tx, const CBlockIndex* pindexPrev, const SpecialTxRules& rules,
                        const CCoinsViewCache& view, bool check_sigs, TxValidationState& state,
                        bool check_pops = true) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** For the block after pindexPrev: which inputs the ECDSA freeze exempts, empty where none is (pqsig/rules.h) */
    [[nodiscard]] std::function<bool(const COutPoint&)> EcdsaFreezeExemptFilter(gsl::not_null<const CBlockIndex*> pindexPrev) const;
    /** For the block after pindexPrev: where the ECDSA freeze exempts the coin at `outpoint`, the script that a
     *  spend of it must pay its whole value to (a masternode collateral's withdrawal address); none otherwise */
    [[nodiscard]] std::optional<CScript> EcdsaFreezeWithdrawalScript(gsl::not_null<const CBlockIndex*> pindexPrev,
                                                                     const COutPoint& outpoint) const;
    bool ProcessSpecialTxsInBlock(Chainstate& chainstate, const CChain& chain, const CBlock& block,
                                  const CBlockIndex* pindex, const SpecialTxRules& rules, const CCoinsViewCache& view,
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
    /** For the block after pindexPrev: which inputs of an InstantSend lock make it bind nothing
     *  there. A collateral whose address binds the block, and one whose address a block of this
     *  chain ended while it was in force: a lock that decided nothing once decides nothing on
     *  that chain again. Empty where DEPLOYMENT_PQAI is not active. Ask it only of the inputs of
     *  a lock: it reads the EvoDB. */
    [[nodiscard]] std::function<bool(const COutPoint&)> LockBindsNothingFilter(const CBlockIndex* pindexPrev) const;
    /** Whether the deadline for lattice masternode keys applies to the block after pindexPrev. */
    bool PqmnDeadlinePassed(gsl::not_null<const CBlockIndex*> pindexPrev) const;
    /** The ChainLock certified by `pindex`'s coinbase. At the base of a snapshot
     *  chainstate it comes from the carried coinbase. Without the block's data a
     *  snapshot chainstate answers UNAVAILABLE; one validated from genesis keeps
     *  the legacy answer NONE. A block this node has but cannot read raises
     *  BlockDataReadError. */
    CoinbaseChainlock GetCoinbaseChainlock(const CBlockIndex* pindex) const;
    /** Store the header-proven coinbase of a snapshot base for a snapshot
     *  chainstate, inside its open EvoDB transaction. */
    bool SeedBaseCoinbase(const CBlockIndex* base, const CTransaction& coinbase);

    /** The block size state the block after pindexPrev is mined under, or nullopt where the
     *  adaptive rules are not in force for it. `rules` are those of that block. It follows
     *  from pindexPrev's coinbase alone (the carried one at the base of a snapshot chainstate):
     *  the initial state if that coinbase has none, which makes the block the first of the
     *  rules. Raises BlockDataUnavailableError or BlockDataReadError if this node cannot read it. */
    std::optional<Consensus::BlockSizeState> GetBlockSizeState(const CBlockIndex* pindexPrev,
                                                               const SpecialTxRules& rules) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_block_size_commitments_mutex);
    /** Check a block against the adaptive block size rules: the state and the counted size its
     *  coinbase commits to, and its size. Returns the block's size limit, or nullopt where the
     *  rules are not in force for it; on failure `state` is invalid. */
    std::optional<uint64_t> CheckBlockSize(const CBlock& block, gsl::not_null<const CBlockIndex*> pindex,
                                           const SpecialTxRules& rules, bool fJustCheck,
                                           BlockValidationState& state) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_block_size_commitments_mutex);
    //! Where the chain stands with the switch to the quorums on BLS24-509, as the block after
    //! pindexPrev sees it. The deployment has to be active for that block.
    struct Bls24SwitchStatus {
        //! The height the chain has decided, 0 if it has not
        int switch_height{0};
        //! The first height at or above that of the block after pindexPrev that may decide
        int next_decision_height{0};
        //! Valid masternodes, those of them with a key on BLS24-509, and how many the switch asks for
        size_t valid{0};
        size_t registered{0};
        size_t required{0};
        //! The same among the evo masternodes, counted when Platform passes to a quorum on BLS24-509
        size_t valid_evo{0};
        size_t registered_evo{0};
        size_t required_evo{0};
        struct Quorums {
            Consensus::LLMQType type{Consensus::LLMQType::LLMQ_NONE};
            size_t mined{0};
            size_t needed{0};
            //! The members of those quorums, and those of them that their commitments name as valid
            size_t seats{0};
            size_t valid_seats{0};
        };
        //! For each type on BLS24-509 that takes over a role: the quorums it has and the number it signs with
        std::vector<Quorums> quorums;
        //! The seats of all of them and the valid among them; and of the quorums that Platform passes to
        size_t seats{0};
        size_t valid_seats{0};
        size_t seats_evo{0};
        size_t valid_seats_evo{0};
        /** The masternodes that take part, of those that registered a key: as many of them as there are valid
         *  seats among the seats of the quorums in use. A masternode that registers a key and takes part in no
         *  DKG is a member that its quorums' commitments leave out, and it counts for the switch as one that
         *  registered nothing does. So a key by itself moves the decision only until the masternode is drawn. */
        [[nodiscard]] static size_t TakingPart(size_t registered, size_t seats, size_t valid_seats)
        {
            return seats == 0 ? registered : registered * valid_seats / seats;
        }
        //! False while Platform is to pass to a quorum on BLS24-509 and v24 is not active: an
        //! asset unlock signed on that curve is a payload of v24, so the switch would stop
        //! every withdrawal
        bool withdrawals_ready{true};
        [[nodiscard]] bool Ready() const
        {
            return withdrawals_ready && TakingPart(registered, seats, valid_seats) >= required &&
                   TakingPart(registered_evo, seats_evo, valid_seats_evo) >= required_evo &&
                   std::ranges::all_of(quorums, [](const auto& q) { return q.mined >= q.needed; });
        }
    };
    Bls24SwitchStatus GetBls24SwitchStatus(gsl::not_null<const CBlockIndex*> pindexPrev) const;
    /** The switch height the coinbase of the block after pindexPrev has to name: the height its
     *  parent names if it names one, else the height the block decides if it is at a decision
     *  height and its parent meets the conditions of the switch, else 0. */
    int ExpectedBls24SwitchHeight(gsl::not_null<const CBlockIndex*> pindexPrev) const;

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

private:
    friend class CMNListBuilder;

    //! What a block's coinbase says about the block size state
    struct BlockSizeCommitment {
        Consensus::BlockSizeState state;
        uint32_t counted{0};
    };
    mutable Mutex m_block_size_commitments_mutex;
    mutable Uint256LruHashMap<std::optional<BlockSizeCommitment>, 64> m_block_size_commitments GUARDED_BY(m_block_size_commitments_mutex);
    //! nullopt for a block from before the rules, whose coinbase says nothing
    std::optional<BlockSizeCommitment> GetBlockSizeCommitment(gsl::not_null<const CBlockIndex*> pindex) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_block_size_commitments_mutex);

    // The three phases of RebuildListFromBlock(): per-block updates, one provider transaction, and
    // collateral spends plus payee bookkeeping once every transaction has been applied.
    CDeterministicMNList BeginListForBlock(gsl::not_null<const CBlockIndex*> pindexPrev,
                                           const CDeterministicMNList& prevList) const;
    bool ApplyTxToList(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, bool is_v24_active,
                       const CCoinsViewCache& view, bool debugLogs, CDeterministicMNList& newList,
                       BlockValidationState& state) const;
    bool FinishListForBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindexPrev,
                            const CDeterministicMNList& prevList, const CDeterministicMNCPtr& payee, bool debugLogs,
                            CDeterministicMNList newList, BlockValidationState& state,
                            CDeterministicMNList& mnListRet) const;

    bool CheckSpecialTxInner(const CChain* chain, const CTransaction& tx, const CBlockIndex* pindexPrev,
                             const SpecialTxRules& rules, const CCoinsViewCache& view, const std::optional<CRangesSet>& indexes,
                             bool check_sigs, TxValidationState& state, bool check_pops = true)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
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
                   const CCoinsViewCache& view, const Consensus::Params& consensus_params, const SpecialTxRules& rules,
                   TxValidationState& state, bool check_sigs, bool check_pops = true);
bool CheckProUpServTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                      CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params, const SpecialTxRules& rules,
                      TxValidationState& state, bool check_sigs);
bool CheckProUpRegTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                     const CCoinsViewCache& view, const Consensus::Params& consensus_params, const SpecialTxRules& rules,
                     TxValidationState& state, bool check_sigs);
bool CheckProUpPqTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                    const CCoinsViewCache& view, const Consensus::Params& consensus_params, const SpecialTxRules& rules,
                    TxValidationState& state, bool check_sigs, bool check_pops = true);
/** The operator's BLS12-381 key in a masternode's state: the key that signs a provider transaction
 *  of the operator (ProUpServTx, ProUpRevTx, a ProUpPqTx with nAuth 3), wherever that signature is
 *  checked. None (an invalid key) once the quorums on BLS24-509 sign (`bls24_signing`): from then
 *  the operator's lattice key authorises. A key on BLS24-509 signs no provider transaction. */
const CBLSPublicKey& OperatorBlsKeyFor(const CDeterministicMNState& mn_state, bool bls24_signing);
/** Whether `sig` is that key's signature of `hash`. `scheme`: the BLS scheme of the block that
 *  holds the transaction (BLSSchemeAfter() of its parent), as for every signature of a
 *  provider transaction. */
bool VerifyOperatorBlsSig(const CDeterministicMNState& mn_state, bool bls24_signing, const uint256& hash,
                          Span<const uint8_t> sig, BLSScheme scheme);
/** The proofs of possession of the key entries of a ProRegTx or a ProUpPqTx, which depend on the
 *  transaction alone. The mempool checks them last, once the inputs' scripts verify. */
bool CheckPqProofs(const CTransaction& tx, const Consensus::Params& consensus_params, TxValidationState& state);
/** What the checks of lattice and BLS24-509 keys a transaction asks for cost a block's budget
 *  (pqmn::MAX_BLOCK_KEY_CHECK_COST), from its payload alone */
[[nodiscard]] int64_t PqKeyCheckCost(const CTransaction& tx);
bool CheckProUpRevTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                     CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params, const SpecialTxRules& rules,
                     TxValidationState& state, bool check_sigs);
bool CheckProDisTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                   const Consensus::Params& consensus_params, bool is_v24_active, TxValidationState& state,
                   bool check_sigs);
bool CheckProUpShareTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                       CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params, bool is_v24_active,
                       TxValidationState& state, bool check_sigs);
bool CheckProUpSharedRegTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                           CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params,
                           bool is_v24_active, TxValidationState& state, bool check_sigs, bool bls24_signing = false);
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
bool CheckSharedCollateralTemplateOutputs(const CTransaction& tx, TxValidationState& state);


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
