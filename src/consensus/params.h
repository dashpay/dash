// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <consensus/blocksize.h>
#include <consensus/consensus.h>
#include <uint256.h>
#include <llmq/params.h>

#include <algorithm>
#include <chrono>
#include <initializer_list>
#include <limits>
#include <map>
#include <utility>
#include <vector>

namespace Consensus {

/**
 * A buried deployment is one where the height of the activation has been hardcoded into
 * the client implementation long after the consensus change has activated. See BIP 90.
 */
enum BuriedDeployment : int16_t {
    // buried deployments get negative values to avoid overlap with DeploymentPos
    DEPLOYMENT_HEIGHTINCB = std::numeric_limits<int16_t>::min(),
    DEPLOYMENT_DERSIG,
    DEPLOYMENT_CLTV,
    DEPLOYMENT_BIP147,
    DEPLOYMENT_CSV,
    DEPLOYMENT_DIP0001,
    DEPLOYMENT_DIP0003,
    DEPLOYMENT_DIP0008,
    DEPLOYMENT_DIP0020,
    DEPLOYMENT_DIP0024,
    DEPLOYMENT_BRR,
    DEPLOYMENT_V19,
    DEPLOYMENT_V20,
    DEPLOYMENT_MN_RR,
    DEPLOYMENT_WITHDRAWALS,
    DEPLOYMENT_IPV4_OPTIONAL, // Masternodes may operate without IPv4
};
constexpr bool ValidDeployment(BuriedDeployment dep) { return dep <= DEPLOYMENT_IPV4_OPTIONAL; }

enum DeploymentPos : uint16_t {
    DEPLOYMENT_TESTDUMMY,
    DEPLOYMENT_V24,         // Deployment of doubling withdrawal limit, extended addresses
    DEPLOYMENT_EVO_SHARES,  // Deployment of EvoNode shared collateral and multiple owner payouts
    DEPLOYMENT_RELAY_FEE,   // The default minimum relay fee rises in the block that has this deployment's EHF signal; activation changes nothing
    DEPLOYMENT_PQAI,        // Deployment of post-quantum / post-AI hardening
    DEPLOYMENT_PQAI2,       // Deployment of the second set of post-quantum / post-AI changes
    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in deploymentinfo.cpp
    MAX_VERSION_BITS_DEPLOYMENTS
};
constexpr bool ValidDeployment(DeploymentPos dep) { return dep < MAX_VERSION_BITS_DEPLOYMENTS; }

/** The post-quantum masternode rules, which DEPLOYMENT_PQAI activates. Chain parameters, not options. */
struct PQMNParams {
    //! Blocks from pqai's activation to the deadline, at which every masternode without its
    //! lattice keys is banned. Mainnet and testnet: a placeholder (six weeks) until pqai's dates
    //! are set, chosen then so that the deadline lands before pqai2's switch.
    int deadlineDelayBlocks{24192};
    //! Blocks after an operator lattice key is mined for which a masternode still authenticates
    //! to its peers with its BLS key alone. Not a consensus rule.
    int mnauthGraceBlocks{576};
    //! Blocks after the block that first gave a collateral its withdrawal address from which
    //! every spend of the collateral must pay it, and no InstantSend lock decides about it
    int lockDelayBlocks{576};
};

/** The heights of the post-quantum masternode rules on a chain where pqai is active */
struct PqmnSchedule {
    int activation;
    //! From here a registration carries the full set of lattice keys, and a masternode without
    //! it is selected for no new quorum
    int selection;
    //! Here every masternode without its full set is banned
    int deadline;

    [[nodiscard]] bool KeysRequiredAt(int height) const { return height >= selection; }
    [[nodiscard]] bool IsDeadline(int height) const { return height == deadline; }
    [[nodiscard]] bool DeadlinePassedAt(int height) const { return height >= deadline; }
};

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit{28};
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime{NEVER_ACTIVE};
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout{NEVER_ACTIVE};
    /** If lock in occurs, delay activation until at least this block
     *  height.  Note that activation will only occur on a retarget
     *  boundary.
     */
    int min_activation_height{0};
    /** Test chains only: a height from which the deployment is active without any signalling,
     *  in place of everything else in this structure. -1 for a deployment that is signalled for.
     *  A devnet considers no signalling below MinBIP9WarningHeight, which is days of blocks, so
     *  a deployment that a devnet is to rehearse needs a way to be activated by its parameters. */
    int nFixedActivationHeight{-1};
    /** The number of past blocks (including the block under consideration) to be taken into account for locking in a fork. */
    int64_t nWindowSize{0};
    /** A starting number of blocks, in the range of 1..nWindowSize, which must signal for a fork in order to lock it in. */
    int64_t nThresholdStart{0};
    /** A minimum number of blocks, in the range of 1..nWindowSize, which must signal for a fork in order to lock it in. */
    int64_t nThresholdMin{0};
    /** A coefficient which adjusts the speed a required number of signaling blocks is decreasing from nThresholdStart to nThresholdMin at with each period. */
    int64_t nFalloffCoeff{0};
    /** This value is used for forks activated by masternodes.
      * false means it is a regular fork, no masternodes confirmation is needed.
      * true means that a signalling of masternodes is expected first to determine a height when miners signals are matter.
      */
    bool useEHF{false};

    /** Constant for nTimeout very far in the future. */
    static constexpr int64_t NO_TIMEOUT = std::numeric_limits<int64_t>::max();

    /** Special value for nStartTime indicating that the deployment is always active.
     *  This is useful for testing, as it means tests don't need to deal with the activation
     *  process (which takes at least 3 BIP9 intervals). Only tests that specifically test the
     *  behaviour during activation cannot use this. */
    static constexpr int64_t ALWAYS_ACTIVE = -1;

    /** Special value for nStartTime indicating that the deployment is never active.
     *  This is useful for integrating the code changes for a new feature
     *  prior to deploying it on some or all networks. */
    static constexpr int64_t NEVER_ACTIVE = -2;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;
    uint256 hashDevnetGenesisBlock;
    int nSubsidyHalvingInterval;
    /** Block height at which BIP16 becomes active */
    int nMasternodePaymentsStartBlock;
    int nMasternodePaymentsIncreaseBlock;
    int nMasternodePaymentsIncreasePeriod; // in blocks
    int nInstantSendConfirmationsRequired; // in blocks
    int nInstantSendKeepLock; // in blocks
    int nBudgetPaymentsStartBlock;
    int nBudgetPaymentsCycleBlocks;
    int nBudgetPaymentsWindowBlocks;
    int nSuperblockStartBlock;
    uint256 nSuperblockStartHash;
    int nSuperblockCycle; // in blocks
    int nSuperblockMaturityWindow; // in blocks
    int nGovernanceMinQuorum; // Min absolute vote count to trigger an action
    int nGovernanceFilterElements;
    int nMasternodeMinimumConfirmations;
    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    uint256 BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    // Deployment of BIP147 (NULLDUMMY)
    int BIP147Height;
    /** Block height at which CSV (BIP68, BIP112 and BIP113) becomes active */
    int CSVHeight;
    /** Block height at which DIP0001 becomes active */
    int DIP0001Height;
    /** Block height at which DIP0002 and DIP0003 (txv3 and deterministic MN lists) becomes active */
    int DIP0003Height;
    /** Block height at which DIP0003 becomes enforced */
    int DIP0003EnforcementHeight;
    uint256 DIP0003EnforcementHash;
    /** Block height at which DIP0008 becomes active */
    int DIP0008Height;
    /** Block height at which BRR (Block Reward Reallocation) becomes active */
    int BRRHeight;
    /** Block height at which DIP0020, DIP0021 and LLMQ_100_67 quorums become active */
    int DIP0020Height;
    /** Block height at which DIP0024 (Quorum Rotation) and decreased governance proposal fee becomes active */
    int DIP0024Height;
    /** Block height at which the first DIP0024 quorum was mined */
    int DIP0024QuorumsHeight;
    /** Block height at which V19 (Basic BLS and EvoNodes) becomes active */
    int V19Height;
    /** Block height at which V20 (Deployment of EHF, LLMQ Randomness Beacon) becomes active */
    int V20Height;
    /** Block height at which MN_RR (Deployment of Masternode Reward Location Reallocation) becomes active */
    int MN_RRHeight;
    /** Block height at which WITHDRAWALS (Deployment of quorum fix and higher limits for withdrawals) becomes active */
    int WithdrawalsHeight;
    /** Block height from which a masternode's primary addresses no longer need to be IPv4.
     *  std::numeric_limits<int>::max() while no activation is scheduled. A placeholder: a version bits (EHF)
     *  deployment replacing it must stay always active on testnet and devnets. The mainnet primary port pins
     *  don't depend on it, so a first entry that can't use the standard port (such as I2P, which uses port 0)
     *  stays invalid there. */
    int IPv4OptionalHeight;
    /** Blocks between the event that starts the retirement of ECDSA (a tripwire proof in a block)
     *  and the first block in which a spend that rests on
     *  ECDSA signatures alone is invalid. At least 1, and on every chain but regtest at least
     *  CChainParams::MinPQRetirementGrace(). */
    int nPQRetirementGrace{4032};
    /** Height from which a masternode's payout scripts may be post-quantum outputs. Separate from
     *  DEPLOYMENT_PQAI2 because Dash Platform cannot parse such a masternode list entry until it is
     *  upgraded. std::numeric_limits<int>::max() while not scheduled. */
    int PQMasternodePayoutHeight{std::numeric_limits<int>::max()};
    /** Whether a masternode's payout scripts may also be post-quantum outputs from the moment a
     *  retirement of ECDSA is foreseen (a tripwire proof in a block), whatever PQMasternodePayoutHeight says. Without it, payouts stay ECDSA-only
     *  through a retirement that comes before that height, and are frozen by it. With it, the
     *  first such payout reaches a Dash Platform that may not be able to parse it. */
    bool fPQMasternodePayoutsWithRetirement{false};
    /** A compressed secp256k1 key that replaces the tripwire key, so that a devnet or a regtest can
     *  rehearse a break of ECDSA with a key whose private key is known. Empty everywhere else: the
     *  tripwire key is then the one nobody has the private key of. */
    std::vector<unsigned char> pqTestTripwirePubKey;
    /** Don't warn about unknown BIP 9 activations below this height.
     * This prevents us from warning about the CSV and DIP activations. */
    int MinBIP9WarningHeight;
    /**
     * Minimum blocks including miner confirmation of the total of nMinerConfirmationWindow blocks in a retargeting period,
     * (nPowTargetTimespan / nPowTargetSpacing) which is also used for BIP9 deployments.
     * Default BIP9Deployment::nThresholdStart value for deployments where it's not specified and for unknown deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t nRuleChangeActivationThreshold;
    // Default BIP9Deployment::nWindowSize value for deployments where it's not specified and for unknown deployments.
    uint32_t nMinerConfirmationWindow;
    BIP9Deployment vDeployments[MAX_VERSION_BITS_DEPLOYMENTS];
    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    bool fPowNoRetargeting;
    /**
     * Nominal consensus target spacing. Do not treat it as an exact
     * user-facing wall-clock ETA: mainnet's observed spacing is about
     * 2.626 min/block due to the historical DGW off-by-one documented by
     * DarkGravityWave() in pow.cpp.
     */
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    int nPowKGWHeight;
    int nPowDGWHeight;
    std::chrono::seconds PowTargetSpacing() const
    {
        return std::chrono::seconds{nPowTargetSpacing};
    }
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }
    /** The best chain should have at least this much work */
    uint256 nMinimumChainWork;
    /** By default assume that the signatures in ancestors of this block are valid */
    uint256 defaultAssumeValid;

    /** these parameters are only used on devnet and can be configured from the outside */
    int nMinimumDifficultyBlocks{0};
    int nHighSubsidyBlocks{0};
    int nHighSubsidyFactor{1};

    std::vector<LLMQParams> llmqs;
    LLMQType llmqTypeChainLocks;
    LLMQType llmqTypeDIP0024InstantSend{LLMQType::LLMQ_NONE};
    LLMQType llmqTypePlatform{LLMQType::LLMQ_NONE};
    LLMQType llmqTypeMnhf{LLMQType::LLMQ_NONE};

    AdaptiveBlockSizeParams adaptive_blocksize;
    //! Whether the adaptive block size rules can ever be in force on this chain: whether
    //! DEPLOYMENT_PQAI can activate. Where it cannot, every bound is the constant it has always been.
    [[nodiscard]] bool AdaptiveBlockSizeCanActivate() const
    {
        return vDeployments[DEPLOYMENT_PQAI].nStartTime != BIP9Deployment::NEVER_ACTIVE;
    }
    //! Largest serialized block that any rule of this chain can accept
    [[nodiscard]] uint64_t MaxBlockSizeCeiling() const
    {
        return AdaptiveBlockSizeCanActivate() ? adaptive_blocksize.CeilingBytes() : MAX_DIP0001_BLOCK_SIZE;
    }
    /** The quorum types on BLS24-509 that take over the four roles above at the switch height the
     *  chain decides once DEPLOYMENT_PQAI2 is active. LLMQ_NONE leaves a role with its BLS12-381
     *  type. */
    LLMQType llmqTypeChainLocksBls24{LLMQType::LLMQ_NONE};
    LLMQType llmqTypeDIP0024InstantSendBls24{LLMQType::LLMQ_NONE};
    LLMQType llmqTypePlatformBls24{LLMQType::LLMQ_NONE};
    LLMQType llmqTypeMnhfBls24{LLMQType::LLMQ_NONE};
    /** The least number of blocks between the activation of DEPLOYMENT_PQAI2, when masternodes
     *  may register keys on BLS24-509, and the first block that may decide the switch. The switch
     *  itself waits for the keys and the quorums: see Bls24SwitchDecisionHeight. */
    int nBls24SwitchDelay{0};
    static constexpr int MIN_BLS24_SWITCH_DELAY{24};
    /** A block decides the switch only at a height that is a multiple of this, and the switch it
     *  decides is this many blocks above it. The quorum that signs for a height is selected a few
     *  blocks below it, and whether the BLS24-509 quorums sign for a height has to be the same
     *  seen from there as from the height itself: the distance between the decision and the
     *  switch covers that. */
    int nBls24SwitchWindow{24};
    /** For this many blocks below the switch no InstantSend lock is signed: the last locks of BLS12-381 reach
     *  every node while it still takes them, which it does for the blocks below the switch. Four blocks are ten
     *  minutes, and a lock takes seconds to be signed and relayed. */
    static constexpr int BLS24_INSTANTSEND_PAUSE{4};
    /** The share of the valid masternodes, in percent, that must have registered an operator key
     *  on BLS24-509 for the switch to be decided and, until it is, for a quorum on BLS24-509 to
     *  take members at all. Members are drawn from the registered masternodes only, so with a
     *  share q registered an adversary that holds a share a of all masternodes holds up to a/q of
     *  those a quorum is drawn from. */
    int nBls24MinKeyPercent{80};
    //! Whether a block at this height may decide the switch, the deployment being active since
    //! active_since
    [[nodiscard]] bool IsBls24DecisionHeight(int height, int active_since) const
    {
        return nBls24SwitchWindow > 0 && height % nBls24SwitchWindow == 0 && height >= active_since + nBls24SwitchDelay;
    }
    //! Whether `registered` of `valid` masternodes are enough for the quorums on BLS24-509
    [[nodiscard]] bool HasBls24KeyShare(size_t registered, size_t valid) const
    {
        return valid > 0 && registered * 100 >= valid * static_cast<size_t>(nBls24MinKeyPercent);
    }

    //! The heights from which a mined commitment of a quorum type on BLS24-509 penalises the members it
    //! leaves out, for the types where that is not the default of the type (LLMQParams::dkgPoSePenalty). A
    //! negative height turns the penalty off for the type. A release that has measured a shape names its type
    //! and a height here, and nothing else about the type changes. Whatever is named here, no such commitment
    //! penalises below the switch that its block's chain decided (llmq::CommitmentPenalisesMembers).
    std::map<LLMQType, int> bls24DkgPoSeHeights;
    //! The same counted from the switch that the block's chain decided, in blocks: for a network whose
    //! deployment is signalled, which knows no height of its switch when its release is made, and whose first
    //! cycles on BLS24-509 are to be counted before a member is penalised for them. A type is named in one of
    //! the two.
    std::map<LLMQType, int> bls24DkgPoSeAfterSwitch;
    //! `switch_height`: the height from which the quorums on BLS24-509 sign on the block's chain, 0 if it has
    //! decided none
    [[nodiscard]] bool Bls24CommitmentPenalises(const LLMQParams& params, int height, int switch_height) const
    {
        if (const auto it{bls24DkgPoSeAfterSwitch.find(params.type)}; it != bls24DkgPoSeAfterSwitch.end()) {
            // Not their sum: a network may name any number of blocks, also one that means never
            return switch_height != 0 && height >= switch_height && height - switch_height >= it->second;
        }
        if (const auto it{bls24DkgPoSeHeights.find(params.type)}; it != bls24DkgPoSeHeights.end()) {
            return it->second >= 0 && height >= it->second;
        }
        return params.dkgPoSePenalty;
    }
    //! The height from which that is so by the parameters this node was started with, -1 for never; the switch
    //! of the block's chain comes on top of it (llmq::CommitmentPenalisesMembers). Nodes of one network must
    //! agree on it, as on any chain parameter, and nothing in the protocol tells
    //! them when they do not: it is logged at the start and shown by getdeploymentinfo, for an operator or a
    //! harness to compare.
    [[nodiscard]] int Bls24DkgPoSeHeight(const LLMQParams& params) const
    {
        // Counted from the switch, there is no height before a chain has decided one
        if (bls24DkgPoSeAfterSwitch.count(params.type) != 0) return -1;
        if (const auto it{bls24DkgPoSeHeights.find(params.type)}; it != bls24DkgPoSeHeights.end()) {
            return it->second >= 0 ? it->second : -1;
        }
        return params.dkgPoSePenalty ? 0 : -1;
    }
    //! The quorum type of a role: its type on BLS24-509 once those quorums sign, if it has one
    [[nodiscard]] LLMQType ChainLocksType(bool bls24_signing) const
    {
        return bls24_signing && llmqTypeChainLocksBls24 != LLMQType::LLMQ_NONE ? llmqTypeChainLocksBls24 : llmqTypeChainLocks;
    }
    /** The quorum type that signs InstantSend locks for a block at next_height on a chain that decided
     *  switch_height (0: none): the one of BLS12-381 until BLS24_INSTANTSEND_PAUSE blocks below the switch, none
     *  from there, the one of BLS24-509 from the switch */
    [[nodiscard]] LLMQType InstantSendSigningType(int switch_height, int next_height) const
    {
        if (switch_height == 0) return llmqTypeDIP0024InstantSend;
        if (next_height >= switch_height) return llmqTypeDIP0024InstantSendBls24;
        return next_height >= switch_height - BLS24_INSTANTSEND_PAUSE ? LLMQType::LLMQ_NONE : llmqTypeDIP0024InstantSend;
    }
    /** Whether a node takes an InstantSend lock of the curve while the next block is at next_height: one of
     *  BLS12-381 below the switch, one of BLS24-509 once the chain has decided it, so that a node that trails
     *  the signers by a block loses none. A lock that was taken binds until its transaction is mined. */
    [[nodiscard]] static bool TakesInstantSendLock(bool bls24_lock, int switch_height, int next_height)
    {
        return bls24_lock ? switch_height != 0 : switch_height == 0 || next_height < switch_height;
    }
    [[nodiscard]] LLMQType InstantSendType(bool bls24_signing) const
    {
        return bls24_signing && llmqTypeDIP0024InstantSendBls24 != LLMQType::LLMQ_NONE ? llmqTypeDIP0024InstantSendBls24
                                                                                      : llmqTypeDIP0024InstantSend;
    }
    [[nodiscard]] LLMQType PlatformType(bool bls24_signing) const
    {
        return bls24_signing && llmqTypePlatformBls24 != LLMQType::LLMQ_NONE ? llmqTypePlatformBls24 : llmqTypePlatform;
    }
    [[nodiscard]] LLMQType MnhfType(bool bls24_signing) const
    {
        return bls24_signing && llmqTypeMnhfBls24 != LLMQType::LLMQ_NONE ? llmqTypeMnhfBls24 : llmqTypeMnhf;
    }
    //! Whether the EHF signals, or the asset unlocks, of a block are those of BLS24-509: by the
    //! curve of the type that signs them, which is the one on BLS12-381 for as long as the
    //! quorums on BLS24-509 do not sign and for good where the role was left with it.
    [[nodiscard]] bool MnhfOnBls24(bool bls24_signing) const { return IsBls24LLMQ(MnhfType(bls24_signing)); }
    [[nodiscard]] bool PlatformOnBls24(bool bls24_signing) const { return IsBls24LLMQ(PlatformType(bls24_signing)); }
    //! Whether a type has a role on either curve
    [[nodiscard]] bool IsPlatformType(LLMQType type) const
    {
        return type != LLMQType::LLMQ_NONE && (type == llmqTypePlatform || type == llmqTypePlatformBls24);
    }
    [[nodiscard]] bool IsInstantSendType(LLMQType type) const
    {
        return type != LLMQType::LLMQ_NONE && (type == llmqTypeDIP0024InstantSend || type == llmqTypeDIP0024InstantSendBls24);
    }
    //! Whether this network has quorum types on BLS24-509. Devnets and regtest have them, mainnet and testnet
    //! have not; they take roles only once pqai2 is active.
    [[nodiscard]] bool HasBls24Quorums() const
    {
        return std::ranges::any_of(llmqs, [](const LLMQParams& params) { return params.bls24; });
    }
    //! Whether a quorum type on BLS24-509 takes over a role on this network. One that does not runs no DKG.
    [[nodiscard]] bool HasBls24Role(LLMQType type) const
    {
        return type != LLMQType::LLMQ_NONE &&
               (type == llmqTypeChainLocksBls24 || type == llmqTypeDIP0024InstantSendBls24 ||
                type == llmqTypePlatformBls24 || type == llmqTypeMnhfBls24);
    }
    [[nodiscard]] bool IsChainLocksType(LLMQType type) const
    {
        return type != LLMQType::LLMQ_NONE && (type == llmqTypeChainLocks || type == llmqTypeChainLocksBls24);
    }
    //! Whether a BLS12-381 type runs no further DKG once the quorums on BLS24-509 have taken
    //! over: every one does, with or without a role, unless it keeps a role because that role
    //! was given no type on BLS24-509. A quorum of BLS12-381 is then one an adversary of that
    //! curve can forge: it is left to sign for the roles this network chose to leave with it and
    //! is consulted for nothing else.
    [[nodiscard]] bool IsRetiredByBls24(LLMQType type) const
    {
        for (const auto& [role, counterpart] : {std::pair{llmqTypeChainLocks, llmqTypeChainLocksBls24},
                                                std::pair{llmqTypeDIP0024InstantSend, llmqTypeDIP0024InstantSendBls24},
                                                std::pair{llmqTypePlatform, llmqTypePlatformBls24},
                                                std::pair{llmqTypeMnhf, llmqTypeMnhfBls24}}) {
            if (role == type && counterpart == LLMQType::LLMQ_NONE) return false;
        }
        return true;
    }

    PQMNParams pqmn;
    //! Whether DEPLOYMENT_PQAI can ever be active on this chain. Where it cannot, nothing of the
    //! post-quantum masternode rules exists: type 19 is unknown and no payload is larger than it
    //! ever was.
    [[nodiscard]] bool PqmnCanActivate() const
    {
        return vDeployments[DEPLOYMENT_PQAI].nStartTime != BIP9Deployment::NEVER_ACTIVE;
    }

    //! The longest time, in blocks, from the block a quorum's members are selected at to the
    //! last block at which that quorum, or for rotation a later one that still holds a quarter
    //! selected then, may sign: over every quorum type of this chain, with two DKG intervals
    //! added. The first is the DKG with its mining window and the offsets of selection and
    //! signing. The second covers a DKG that fails and leaves the oldest quorum in use where
    //! the longest-lived type has a long interval (mainnet, testnet); with the 24-block
    //! intervals of regtest and devnets it is slack of some blocks only.
    [[nodiscard]] int PqmnQuorumLifeBlocks() const
    {
        int life{0};
        for (const LLMQParams& llmq : llmqs) {
            const int cycles{(llmq.useRotation ? 4 : llmq.signingActiveQuorumCount) + 2};
            life = std::max(life, llmq.dkgInterval * cycles);
        }
        return life;
    }
    //! The heights for an activation of pqai at `activation`. The selection height is one quorum
    //! life before the deadline, so that at the ban the masternode is in no quorum that still signs.
    [[nodiscard]] PqmnSchedule PqmnScheduleFrom(int activation) const
    {
        const int deadline{activation + pqmn.deadlineDelayBlocks};
        return {activation, deadline - PqmnQuorumLifeBlocks(), deadline};
    }

    int DeploymentHeight(BuriedDeployment dep) const
    {
        switch (dep) {
        case DEPLOYMENT_HEIGHTINCB:
            return BIP34Height;
        case DEPLOYMENT_DERSIG:
            return BIP66Height;
        case DEPLOYMENT_CLTV:
            return BIP65Height;
        case DEPLOYMENT_BIP147:
            return BIP147Height;
        case DEPLOYMENT_CSV:
            return CSVHeight;
        case DEPLOYMENT_DIP0001:
            return DIP0001Height;
        case DEPLOYMENT_DIP0003:
            return DIP0003Height;
        case DEPLOYMENT_DIP0008:
            return DIP0008Height;
        case DEPLOYMENT_DIP0020:
            return DIP0020Height;
        case DEPLOYMENT_DIP0024:
            return DIP0024Height;
        case DEPLOYMENT_BRR:
            return BRRHeight;
        case DEPLOYMENT_V19:
            return V19Height;
        case DEPLOYMENT_V20:
            return V20Height;
        case DEPLOYMENT_MN_RR:
            return MN_RRHeight;
        case DEPLOYMENT_WITHDRAWALS:
            return WithdrawalsHeight;
        case DEPLOYMENT_IPV4_OPTIONAL:
            return IPv4OptionalHeight;
        } // no default case, so the compiler can warn about missing cases
        return std::numeric_limits<int>::max();
    }
};

} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
