// Copyright (c) 2021-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_PARAMS_H
#define BITCOIN_LLMQ_PARAMS_H

#include <bls/scheme.h>
#include <bls/bls24_enabled.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <string_view>

namespace Consensus {

//! The largest quorum size the signing protocol supports. The signing session inventory
//! and batched sig-share messages are bounded against this value, so quorum sizes above it
//! (only reachable through the devnet/regtest size overrides) cannot sign end-to-end.
constexpr int MAX_LLMQ_SIZE{400};

enum class LLMQType : uint8_t {
    LLMQ_NONE = 0xff,

    LLMQ_50_60 = 1,  // 50 members, 30 (60%) threshold, one per hour
    LLMQ_400_60 = 2, // 400 members, 240 (60%) threshold, one every 12 hours
    LLMQ_400_85 = 3, // 400 members, 340 (85%) threshold, one every 24 hours
    LLMQ_100_67 = 4, // 100 members, 67 (67%) threshold, one per hour
    LLMQ_60_75 = 5,  // 60 members, 45 (75%) threshold, one every 12 hours
    LLMQ_25_67 = 6, // 25 members, 17 (67%) threshold, one per hour

    // for testing only
    LLMQ_TEST = 100, // 3 members, 2 (66%) threshold, one per hour. Params might differ when -llmqtestparams is used

    // for devnets only
    LLMQ_DEVNET = 101, // 12 members, 6 (50%) threshold, one per hour. Params might differ when -llmqdevnetparams is used
    LLMQ_DEVNET_PLATFORM = 107, // 12 members, 8 (67%) threshold, one per hour.

    // for testing activation of new quorums only
    LLMQ_TEST_V17 = 102, // 3 members, 2 (66%) threshold, one per hour. Params might differ when -llmqtestparams is used

    // for testing only
    LLMQ_TEST_DIP0024 = 103,     // 4 members, 3 (75%) threshold, one per hour.
    LLMQ_TEST_INSTANTSEND = 104, // 3 members, 2 (66%) threshold, one per hour. Params might differ when -llmqtestinstantsendparams is used
    LLMQ_TEST_PLATFORM = 106,    // 3 members, 2 (66%) threshold, one per hour.

    // for devnets only. rotated version (v2) for devnets
    LLMQ_DEVNET_DIP0024 = 105, // 8 members, 4 (50%) threshold, one per hour. Params might differ when -llmqdevnetparams is used

    // Quorums on BLS24-509. A type number means one curve and one shape for ever: the sign hash of a quorum
    // has the number in it and nothing else of the curve. Numbers by range, here and outside this file:
    //     7 to 99     types on BLS12-381 for networks with users (1 to 6 are taken)
    //   100 to 107    types on BLS12-381 for tests and devnets
    //   110 to 119    BLS24-509: the shapes of regtest, devnets and testnet. Full. 111 is never used: it is
    //                 taken outside of Dash Core
    //   120 to 129    reserved for the quorum types of another curve (120 to 123 are taken there)
    //   130 to 139    reserved for attestation quorums (130 to 137 are taken there)
    //   140 to 149    BLS24-509: the shapes of mainnet. 140 and 141 are retired and never assigned again
    //                 (they were LLMQ_400_60 and LLMQ_400_85 on this curve; no network gave them a role).
    //                 145 is kept for a type of 200 members with a threshold of 170, should that shape be
    //                 chosen for EHF signals in place of 144
    // The types 110 to 119 and 142 have the shape of the BLS12-381 type they are named after. 143 and 144 are
    // shapes of their own. Each takes over a role once pqai2 has switched signing.
    LLMQ_TEST_BLS24 = 110,            // as LLMQ_TEST
    LLMQ_TEST_DIP0024_BLS24 = 112,    // as LLMQ_TEST_DIP0024
    LLMQ_TEST_PLATFORM_BLS24 = 113,   // as LLMQ_TEST_PLATFORM
    LLMQ_DEVNET_BLS24 = 114,          // as LLMQ_DEVNET
    LLMQ_DEVNET_DIP0024_BLS24 = 115,  // as LLMQ_DEVNET_DIP0024
    LLMQ_DEVNET_PLATFORM_BLS24 = 116, // as LLMQ_DEVNET_PLATFORM
    LLMQ_50_60_BLS24 = 117,           // as LLMQ_50_60
    LLMQ_60_75_BLS24 = 118,           // as LLMQ_60_75
    LLMQ_25_67_BLS24 = 119,           // as LLMQ_25_67
    // The shapes of mainnet. No network has them among its types by default.
    LLMQ_100_67_BLS24 = 142,          // as LLMQ_100_67: Platform, if it moves
    LLMQ_100_67_CL_BLS24 = 143,       // 100 members, 67 (67%) threshold, one every 12 hours: ChainLocks
    LLMQ_100_85_BLS24 = 144,          // 100 members, 85 (85%) threshold, one every 24 hours: EHF signals
};

// Configures a LLMQ and its DKG
// See https://github.com/dashpay/dips/blob/master/dip-0006.md for more details
struct LLMQParams {
    LLMQType type{LLMQType::LLMQ_NONE};

    // not consensus critical, only used in logging, RPC and UI
    std::string_view name;

    // Whether this is a DIP0024 quorum or not
    bool useRotation{false};

    // the size of the quorum, e.g. 50 or 400
    int size{0};

    // The minimum number of valid members after the DKG. If less members are determined valid, no commitment can be
    // created. Should be higher then the threshold to allow some room for failing nodes, otherwise quorum might end up
    // not being able to ever created a recovered signature if more nodes fail after the DKG
    int minSize{0};

    // The threshold required to recover a final signature. Should be at least 50%+1 of the quorum size. This value
    // also controls the size of the public key verification vector and has a large influence on the performance of
    // recovery. It also influences the amount of minimum messages that need to be exchanged for a single signing session.
    // This value has the most influence on the security of the quorum. The number of total malicious masternodes
    // required to negatively influence signing sessions highly correlates to the threshold percentage.
    int threshold{0};

    // The interval in number blocks for DKGs and the creation of LLMQs. If set to 24 for example, a DKG will start
    // every 24 blocks, which is approximately once every hour.
    int dkgInterval{0};

    // The number of blocks per phase in a DKG session. There are 6 phases plus the mining phase that need to be processed
    // per DKG. Set this value to a number of blocks so that each phase has enough time to propagate all required
    // messages to all members before the next phase starts. If blocks are produced too fast, whole DKG sessions will
    // fail.
    int dkgPhaseBlocks{0};

    // The starting block inside the DKG interval for when mining of commitments starts. The value is inclusive.
    // Starting from this block, the inclusion of (possibly null) commitments is enforced until the first non-null
    // commitment is mined. The chosen value should be at least 5 * dkgPhaseBlocks so that it starts right after the
    // finalization phase.
    int dkgMiningWindowStart{0};

    // The ending block inside the DKG interval for when mining of commitments ends. The value is inclusive.
    // Choose a value so that miners have enough time to receive the commitment and mine it. Also take into consideration
    // that miners might omit real commitments and revert to always including null commitments. The mining window should
    // be large enough so that other miners have a chance to produce a block containing a non-null commitment. The window
    // should at the same time not be too large so that not too much space is wasted with null commitments in case a DKG
    // session failed.
    int dkgMiningWindowEnd{0};

    // In the complaint phase, members will vote on other members being bad (missing valid contribution). If at least
    // dkgBadVotesThreshold have voted for another member to be bad, it will considered to be bad by all other members
    // as well. This serves as a protection against late-comers who send their contribution on the bring of
    // phase-transition, which would otherwise result in inconsistent views of the valid members set
    int dkgBadVotesThreshold{0};

    // Number of quorums to consider "active" for signing sessions
    int signingActiveQuorumCount{0};

    // Used for intra-quorum communication. This is the number of quorums for which we should keep old connections.
    // For non-rotated quorums it should be at least one more than the active quorums set.
    // For rotated quorums it should be equal to 2 x active quorums set.
    int keepOldConnections{0};

    // The number of quorums for which we should keep keys. Usually it's equal to signingActiveQuorumCount * 2.
    // Unlike for other quorum types we want to keep data (secret key shares and vvec)
    // for Platform quorums for much longer because Platform can be restarted and
    // it must be able to re-sign stuff.

    int keepOldKeys{0};

    // How many members should we try to send all sigShares to before we give up.
    int recoveryMembers{0};

    // Whether the quorum's keys and signatures are on BLS24-509 instead of BLS12-381. Such a quorum has
    // a 256-byte public key and 64-byte signatures, and its members are masternodes that registered a
    // BLS24-509 operator key.
    bool bls24{false};

    // Whether a member that a mined commitment leaves out of its valid members is PoSe-penalised. A DKG phase ends
    // after dkgPhaseBlocks blocks whatever the time they took, and a member that has not finished its work by then
    // is left out. For a type on BLS24-509 that work costs between 20 and several hundred times that of the
    // BLS12-381 type it has the shape of. The penalty is on for the shapes whose DKG has been run and found to fit
    // its phases (the regtest and devnet types), and off for the others until one of their shape has been measured
    // on the hardware masternodes run on: an honest member that is only slow is not to lose its payments. This is
    // the default of the type. A network turns the penalty on for a type from a height, or off, in its consensus
    // parameters (Consensus::Params::bls24DkgPoSeHeights), without another rule changing.
    bool dkgPoSePenalty{true};

public:
    [[nodiscard]] constexpr int max_cycles(int quorums_count) const
    {
        return useRotation ? quorums_count / signingActiveQuorumCount : quorums_count;
    }

    // For how many blocks recent DKG info should be kept
    [[nodiscard]] constexpr int max_store_depth() const { return max_cycles(keepOldKeys) * dkgInterval; }
    [[nodiscard]] constexpr bool is_single_member() const { return size == 1; }
};

//static_assert(std::is_trivial_v<Consensus::LLMQParams>, "LLMQParams is not a trivial type");
static_assert(std::is_trivially_copyable_v<Consensus::LLMQParams>, "LLMQParams is not trivially copyable");
//static_assert(std::is_trivially_default_constructible_v<Consensus::LLMQParams>, "LLMQParams is not trivially default constructible");
static_assert(std::is_trivially_assignable_v<Consensus::LLMQParams, Consensus::LLMQParams>, "LLMQParams is not trivially assignable");


static constexpr std::array<LLMQParams, 26> available_llmqs = {

    /**
     * llmq_test
     * This quorum is only used for testing
     *
     */
    LLMQParams{
        .type = LLMQType::LLMQ_TEST,
        .name = "llmq_test",
        .useRotation = false,
        .size = 3,
        .minSize = 2,
        .threshold = 2,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 2,

        .signingActiveQuorumCount = 2, // just a few ones to allow easier testing

        .keepOldConnections = 3,
        .keepOldKeys = 4,
        .recoveryMembers = 3,
    },

    /**
     * llmq_test_instantsend (same as llmq_test but used for InstantSend exclusively)
     * This quorum is only used for testing
     *
     */
    LLMQParams{
        .type = LLMQType::LLMQ_TEST_INSTANTSEND,
        .name = "llmq_test_instantsend",
        .useRotation = false,
        .size = 3,
        .minSize = 2,
        .threshold = 2,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 2,

        .signingActiveQuorumCount = 2, // just a few ones to allow easier testing

        .keepOldConnections = 3,
        .keepOldKeys = 4,
        .recoveryMembers = 3,
    },

    /**
     * llmq_test (Dash Core 0.17) aka llmq_test_v17
     * This quorum is only used for testing
     *
     */
    LLMQParams{
        .type = LLMQType::LLMQ_TEST_V17,
        .name = "llmq_test_v17",
        .useRotation = false,
        .size = 3,
        .minSize = 2,
        .threshold = 2,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 2,

        .signingActiveQuorumCount = 2, // just a few ones to allow easier testing

        .keepOldConnections = 3,
        .keepOldKeys = 4,
        .recoveryMembers = 3,
    },

    /**
     * llmq_test_dip0024
     * This quorum is only used for testing
     *
     */
    LLMQParams{
        .type = LLMQType::LLMQ_TEST_DIP0024,
        .name = "llmq_test_dip0024",
        .useRotation = true,
        .size = 4,
        .minSize = 4,
        .threshold = 3,

        .dkgInterval = 24, // DKG cycle
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 12, // signingActiveQuorumCount + dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 20,
        .dkgBadVotesThreshold = 2,

        .signingActiveQuorumCount = 2, // just a few ones to allow easier testing

        .keepOldConnections = 4,
        .keepOldKeys = 4,
        .recoveryMembers = 3,
    },

    /**
     * llmq_test_platform
     * This quorum is only used for testing
     *
     */
    LLMQParams{
        .type = LLMQType::LLMQ_TEST_PLATFORM,
        .name = "llmq_test_platform",
        .useRotation = false,
        .size = 3,
        .minSize = 2,
        .threshold = 2,

        .dkgInterval = 24, // DKG cycle
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // signingActiveQuorumCount + dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 2,

        .signingActiveQuorumCount = 2, // just a few ones to allow easier testing

        .keepOldConnections = 4,
        .keepOldKeys = 24 * 30 * 2, // 2 months of quorums
        .recoveryMembers = 3,
    },

    /**
     * llmq_devnet
     * This quorum is only used for testing on devnets
     *
     */
    LLMQParams{
        .type = LLMQType::LLMQ_DEVNET,
        .name = "llmq_devnet",
        .useRotation = false,
        .size = 12,
        .minSize = 7,
        .threshold = 6,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 7,

        .signingActiveQuorumCount = 4, // just a few ones to allow easier testing

        .keepOldConnections = 5,
        .keepOldKeys = 8,
        .recoveryMembers = 6,
    },

    /**
     * llmq_devnet_dip0024
     * This quorum is only used for testing on devnets
     *
     */
    LLMQParams{
        .type = LLMQType::LLMQ_DEVNET_DIP0024,
        .name = "llmq_devnet_dip0024",
        .useRotation = true,
        .size = 8,
        .minSize = 6,
        .threshold = 4,

        .dkgInterval = 48, // DKG cycle
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 12, // signingActiveQuorumCount + dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 20,
        .dkgBadVotesThreshold = 7,

        .signingActiveQuorumCount = 2, // just a few ones to allow easier testing

        .keepOldConnections = 4,
        .keepOldKeys = 4,
        .recoveryMembers = 4,
    },

    /**
     * llmq_devnet_platform
     * This quorum is only used for testing on devnets
     *
     */
    LLMQParams{
        .type = LLMQType::LLMQ_DEVNET_PLATFORM,
        .name = "llmq_devnet_platform",
        .useRotation = false,
        .size = 12,
        .minSize = 9,
        .threshold = 8,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 7,

        .signingActiveQuorumCount = 4, // just a few ones to allow easier testing

        .keepOldConnections = 5,
        .keepOldKeys = 24 * 30 * 2, // 2 months of quorums
        .recoveryMembers = 6,
    },

    /**
     * llmq_50_60
     * This quorum is deployed on mainnet and requires
     * 40 - 50 participants
     *
     */
    LLMQParams{
        .type = LLMQType::LLMQ_50_60,
        .name = "llmq_50_60",
        .useRotation = false,
        .size = 50,
        .minSize = 40,
        .threshold = 30,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 40,

        .signingActiveQuorumCount = 24, // a full day worth of LLMQs
        .keepOldConnections = 25,
        .keepOldKeys = 48,
        .recoveryMembers = 25,
    },

    /**
     * llmq_60_75
     * This quorum is deployed on mainnet and requires
     * 50 - 60 participants
     *
     */
    LLMQParams{
        .type = LLMQType::LLMQ_60_75,
        .name = "llmq_60_75",
        .useRotation = true,
        .size = 60,
        .minSize = 50,
        .threshold = 45,

        .dkgInterval = 24 * 12, // DKG cycle every 12 hours
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 42, // signingActiveQuorumCount + dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 50,
        .dkgBadVotesThreshold = 48,

        .signingActiveQuorumCount = 32,
        .keepOldConnections = 64,
        .keepOldKeys = 64,
        .recoveryMembers = 25,
    },

    /**
     * llmq_400_60
     * This quorum is deployed on mainnet and requires
     * 300 - 400 participants
     *
     */
    LLMQParams{
        .type = LLMQType::LLMQ_400_60,
        .name = "llmq_400_60",
        .useRotation = false,
        .size = 400,
        .minSize = 300,
        .threshold = 240,

        .dkgInterval = 24 * 12, // one DKG every 12 hours
        .dkgPhaseBlocks = 4,
        .dkgMiningWindowStart = 20, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 28,
        .dkgBadVotesThreshold = 300,

        .signingActiveQuorumCount = 4, // two days worth of LLMQs

        .keepOldConnections = 5,
        .keepOldKeys = 8,
        .recoveryMembers = 100,
    },

    /**
     * llmq_400_85
     * This quorum is deployed on mainnet and requires
     * 300 - 400 participants _with_ a supermajority
     *
     * Used for deployment and min-proto-version signalling
     */
    LLMQParams{
        .type = LLMQType::LLMQ_400_85,
        .name = "llmq_400_85",
        .useRotation = false,
        .size = 400,
        .minSize = 350,
        .threshold = 340,

        .dkgInterval = 24 * 24, // one DKG every 24 hours
        .dkgPhaseBlocks = 4,
        .dkgMiningWindowStart = 20, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 48,   // give it a larger mining window to make sure it is mined
        .dkgBadVotesThreshold = 300,

        .signingActiveQuorumCount = 4, // four days worth of LLMQs

        .keepOldConnections = 5,
        .keepOldKeys = 8,
        .recoveryMembers = 100,
    },

    /**
     * llmq_100_67
     * This quorum is deployed on mainnet and requires
     * 80 - 100 participants
     *
     * Used by Dash Platform
     */
    LLMQParams{
        .type = LLMQType::LLMQ_100_67,
        .name = "llmq_100_67",
        .useRotation = false,
        .size = 100,
        .minSize = 80,
        .threshold = 67,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 80,

        .signingActiveQuorumCount = 24, // a full day worth of LLMQs

        .keepOldConnections = 25,
        .keepOldKeys = 24 * 30 * 2, // 2 months of quorums
        .recoveryMembers = 50,
    },

    /**
     * llmq_25_67
     * This quorum is deployed on Testnet and requires
     * 25 participants
     *
     * Used by Dash Platform
     */
    LLMQParams{
        .type = LLMQType::LLMQ_25_67,
        .name = "llmq_25_67",
        .useRotation = false,
        .size = 25,
        .minSize = 22,
        .threshold = 17,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 22,

        .signingActiveQuorumCount = 24, // a full day worth of LLMQs

        .keepOldConnections = 25,
        .keepOldKeys = 24 * 30 * 2, // 2 months of quorums
        .recoveryMembers = 12,
    },

    /**
     * LLMQ_TEST on BLS24-509
     */
    LLMQParams{
        .type = LLMQType::LLMQ_TEST_BLS24,
        .name = "llmq_test_bls24",
        .useRotation = false,
        .size = 3,
        .minSize = 2,
        .threshold = 2,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 2,

        .signingActiveQuorumCount = 2, // just a few ones to allow easier testing

        .keepOldConnections = 3,
        .keepOldKeys = 4,
        .recoveryMembers = 3,
        .bls24 = true,
        .dkgPoSePenalty = true,
    },

    /**
     * LLMQ_TEST_DIP0024 on BLS24-509
     */
    LLMQParams{
        .type = LLMQType::LLMQ_TEST_DIP0024_BLS24,
        .name = "llmq_test_dip0024_bls24",
        .useRotation = true,
        .size = 4,
        .minSize = 4,
        .threshold = 3,

        .dkgInterval = 24, // DKG cycle
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 12, // signingActiveQuorumCount + dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 20,
        .dkgBadVotesThreshold = 2,

        .signingActiveQuorumCount = 2, // just a few ones to allow easier testing

        .keepOldConnections = 4,
        .keepOldKeys = 4,
        .recoveryMembers = 3,
        .bls24 = true,
        .dkgPoSePenalty = true,
    },

    /**
     * LLMQ_TEST_PLATFORM on BLS24-509
     */
    LLMQParams{
        .type = LLMQType::LLMQ_TEST_PLATFORM_BLS24,
        .name = "llmq_test_platform_bls24",
        .useRotation = false,
        .size = 3,
        .minSize = 2,
        .threshold = 2,

        .dkgInterval = 24, // DKG cycle
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // signingActiveQuorumCount + dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 2,

        .signingActiveQuorumCount = 2, // just a few ones to allow easier testing

        .keepOldConnections = 4,
        .keepOldKeys = 24 * 30 * 2, // 2 months of quorums
        .recoveryMembers = 3,
        .bls24 = true,
        .dkgPoSePenalty = true,
    },

    /**
     * LLMQ_DEVNET on BLS24-509
     */
    LLMQParams{
        .type = LLMQType::LLMQ_DEVNET_BLS24,
        .name = "llmq_devnet_bls24",
        .useRotation = false,
        .size = 12,
        .minSize = 7,
        .threshold = 6,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 7,

        .signingActiveQuorumCount = 4, // just a few ones to allow easier testing

        .keepOldConnections = 5,
        .keepOldKeys = 8,
        .recoveryMembers = 6,
        .bls24 = true,
        .dkgPoSePenalty = true,
    },

    /**
     * LLMQ_DEVNET_DIP0024 on BLS24-509
     */
    LLMQParams{
        .type = LLMQType::LLMQ_DEVNET_DIP0024_BLS24,
        .name = "llmq_devnet_dip0024_bls24",
        .useRotation = true,
        .size = 8,
        .minSize = 6,
        .threshold = 4,

        .dkgInterval = 48, // DKG cycle
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 12, // signingActiveQuorumCount + dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 20,
        .dkgBadVotesThreshold = 7,

        .signingActiveQuorumCount = 2, // just a few ones to allow easier testing

        .keepOldConnections = 4,
        .keepOldKeys = 4,
        .recoveryMembers = 4,
        .bls24 = true,
        .dkgPoSePenalty = true,
    },

    /**
     * LLMQ_DEVNET_PLATFORM on BLS24-509
     */
    LLMQParams{
        .type = LLMQType::LLMQ_DEVNET_PLATFORM_BLS24,
        .name = "llmq_devnet_platform_bls24",
        .useRotation = false,
        .size = 12,
        .minSize = 9,
        .threshold = 8,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 7,

        .signingActiveQuorumCount = 4, // just a few ones to allow easier testing

        .keepOldConnections = 5,
        .keepOldKeys = 24 * 30 * 2, // 2 months of quorums
        .recoveryMembers = 6,
        .bls24 = true,
        .dkgPoSePenalty = true,
    },

    /**
     * LLMQ_50_60 on BLS24-509
     */
    LLMQParams{
        .type = LLMQType::LLMQ_50_60_BLS24,
        .name = "llmq_50_60_bls24",
        .useRotation = false,
        .size = 50,
        .minSize = 40,
        .threshold = 30,

        // Longer phases than the type of BLS12-381: what a member of this shape needs for its part of a DKG on a
        // node of four cores at 3 G instructions a second, twice over, in all but one phase in a hundred (DIP,
        // "DKG phases, PoSe and the hardware a shape needs"). From a model: no DKG of this size has run.
        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 3,
        .dkgMiningWindowStart = 15, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 23,
        .dkgBadVotesThreshold = 40,

        .signingActiveQuorumCount = 24, // a full day worth of LLMQs
        .keepOldConnections = 25,
        .keepOldKeys = 48,
        .recoveryMembers = 25,
        .bls24 = true,
        .dkgPoSePenalty = false,
    },

    /**
     * LLMQ_60_75 on BLS24-509
     */
    LLMQParams{
        .type = LLMQType::LLMQ_60_75_BLS24,
        .name = "llmq_60_75_bls24",
        .useRotation = true,
        .size = 60,
        .minSize = 50,
        .threshold = 45,

        // Longer phases than the type of BLS12-381. A lone DKG of this shape fits three blocks on a node of four
        // cores at 3 G instructions a second, twice over, in all but one phase in a hundred. But the 32 DKGs of a
        // cycle begin a block apart, so that on a network of a few hundred masternodes a member is in several at
        // once, and a phase counted in blocks is as short as its blocks come: with six, a phase holds the work of
        // such a member at half that speed while blocks come twice as fast, and at that speed when six blocks
        // come within a minute (DIP, "DKG phases, PoSe and the hardware a shape needs").
        .dkgInterval = 24 * 12, // DKG cycle every 12 hours
        .dkgPhaseBlocks = 6,
        .dkgMiningWindowStart = 62, // signingActiveQuorumCount + dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 70,
        .dkgBadVotesThreshold = 48,

        .signingActiveQuorumCount = 32,
        .keepOldConnections = 64,
        .keepOldKeys = 64,
        .recoveryMembers = 25,
        .bls24 = true,
        .dkgPoSePenalty = false,
    },

    /**
     * LLMQ_25_67 on BLS24-509
     */
    LLMQParams{
        .type = LLMQType::LLMQ_25_67_BLS24,
        .name = "llmq_25_67_bls24",
        .useRotation = false,
        .size = 25,
        .minSize = 22,
        .threshold = 17,

        .dkgInterval = 24, // one DKG per hour
        .dkgPhaseBlocks = 2,
        .dkgMiningWindowStart = 10, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 18,
        .dkgBadVotesThreshold = 22,

        .signingActiveQuorumCount = 24, // a full day worth of LLMQs

        .keepOldConnections = 25,
        .keepOldKeys = 24 * 30 * 2, // 2 months of quorums
        .recoveryMembers = 12,
        .bls24 = true,
        .dkgPoSePenalty = false,
    },

    /**
     * LLMQ_100_67 on BLS24-509
     */
    LLMQParams{
        .type = LLMQType::LLMQ_100_67_BLS24,
        .name = "llmq_100_67_bls24",
        .useRotation = false,
        .size = 100,
        .minSize = 80,
        .threshold = 67,

        // Longer phases than the type of BLS12-381: what a member of this shape needs for its part of a DKG on a
        // node of four cores at 3 G instructions a second, twice over, in all but one phase in a hundred (DIP,
        // "DKG phases, PoSe and the hardware a shape needs"). From a model: no DKG of this size has run.
        // Six phases of five blocks and the blocks in which the commitment is mined do not fit the 24 blocks
        // between two DKGs of LLMQ_100_67: this type runs one DKG every two hours, and half as many quorums are
        // a day's worth. Whether Platform takes that is Platform's to say; until it has, this is a placeholder.
        .dkgInterval = 48, // one DKG every two hours
        .dkgPhaseBlocks = 5,
        .dkgMiningWindowStart = 25, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 33,
        .dkgBadVotesThreshold = 80,

        .signingActiveQuorumCount = 12, // a full day worth of LLMQs

        .keepOldConnections = 13,
        .keepOldKeys = 12 * 30 * 2, // 2 months of quorums
        .recoveryMembers = 50,
        .bls24 = true,
        .dkgPoSePenalty = false,
    },

    /**
     * ChainLocks on BLS24-509: a type of its own, not the shape of LLMQ_400_60 nor Platform's type of this size.
     * Used on mainnet, from the block at which pqai2 switches signing.
     */
    LLMQParams{
        .type = LLMQType::LLMQ_100_67_CL_BLS24,
        .name = "llmq_100_67_cl_bls24",
        .useRotation = false,
        .size = 100,
        // A DKG in which more than 20 of the drawn members take no part makes no quorum, and the quorums that
        // exist go on: 6 in 10,000 DKGs with a tenth of all masternodes away, one in sixteen with 15%. A quorum
        // that forms with 80 members signs while 67 of them answer.
        .minSize = 80,
        .threshold = 67,

        // The life and the turnover of LLMQ_400_60: four quorums, one new every 12 hours.
        .dkgInterval = 24 * 12,
        // A member's contribution phase is 78 s on a node of four cores at 3 G instructions a second, measured as
        // one member's replay. For a node of half that speed, in all but one phase in a hundred: 5 blocks at a block
        // every 150 s, 7 at every 75 s, 10 if six blocks may also come within a minute. The interval has room for
        // the last. No DKG of this type has run on a network.
        .dkgPhaseBlocks = 10,
        .dkgMiningWindowStart = 50, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 58,
        .dkgBadVotesThreshold = 80,

        .signingActiveQuorumCount = 4, // two days worth of LLMQs

        .keepOldConnections = 5,
        .keepOldKeys = 8,
        .recoveryMembers = 50,
        .bls24 = true,
        .dkgPoSePenalty = false,
    },

    /**
     * EHF signals on BLS24-509: a type of its own, in the place of LLMQ_400_85.
     * Used on mainnet, from the block at which pqai2 switches signing.
     */
    LLMQParams{
        .type = LLMQType::LLMQ_100_85_BLS24,
        .name = "llmq_100_85_bls24",
        .useRotation = false,
        .size = 100,
        // The threshold and three more, the proportion LLMQ_400_85 has (350 for 340): a quorum that forms can lose
        // members and still sign.
        .minSize = 88,
        .threshold = 85,

        // The life and the turnover of LLMQ_400_85: four quorums, one new every 24 hours.
        .dkgInterval = 24 * 24,
        // 96 s for a member's contribution phase, measured and reckoned as for LLMQ_100_67_CL_BLS24: 6, 8 and 11
        // blocks. No DKG of this type has run on a network.
        .dkgPhaseBlocks = 11,
        .dkgMiningWindowStart = 55, // dkgPhaseBlocks * 5 = after finalization
        .dkgMiningWindowEnd = 83,   // the larger mining window of LLMQ_400_85, to make sure it is mined
        .dkgBadVotesThreshold = 80,

        .signingActiveQuorumCount = 4, // four days worth of LLMQs

        .keepOldConnections = 5,
        .keepOldKeys = 8,
        .recoveryMembers = 50,
        .bls24 = true,
        .dkgPoSePenalty = false,
    },

}; // available_llmqs

//! The types of mainnet's sizes. Where SPORK_21 has the value 1 their members are not all connected to each other,
//! and a recovered signature of theirs is not sent to peers ahead of being asked for. The types on BLS24-509 that
//! take their roles are among them: a hundred members and more.
[[nodiscard]] constexpr bool IsMainnetSizedLLMQ(LLMQType type)
{
    return type == LLMQType::LLMQ_100_67 || type == LLMQType::LLMQ_400_60 || type == LLMQType::LLMQ_400_85 ||
           type == LLMQType::LLMQ_100_67_BLS24 || type == LLMQType::LLMQ_100_67_CL_BLS24 ||
           type == LLMQType::LLMQ_100_85_BLS24;
}

//! Whether a quorum type is on BLS24-509. A type that Dash Core does not know is not.
[[nodiscard]] constexpr bool IsBls24LLMQ(LLMQType type)
{
    return std::ranges::any_of(available_llmqs, [type](const LLMQParams& params) { return params.type == type && params.bls24; });
}

} // namespace Consensus

namespace llmq {
//! The scheme of the keys and signatures of a quorum type: that of its curve. On a network
//! without BLS24-509 the types of that curve are numbers like any other that names no type, and
//! what comes with one is read as it was before the curve existed.
[[nodiscard]] inline BLSScheme GetBLSScheme(Consensus::LLMQType type)
{
    return bls24::Enabled() && Consensus::IsBls24LLMQ(type) ? BLSScheme::Bls24 : BLSScheme::Basic;
}

//! DKG intervals beyond its signing-active period during which a Platform quorum is still accepted
//! as the signer of Platform state.
static constexpr int PLATFORM_QUORUM_SLACK{2};

//! DKG intervals during which a Platform quorum may sign Platform state. A quorum of a non-rotating
//! type is signing-active for signingActiveQuorumCount intervals, one of a rotating type for one.
[[nodiscard]] constexpr int PlatformEligibleIntervals(const Consensus::LLMQParams& params)
{
    return (params.useRotation ? 1 : params.signingActiveQuorumCount) + PLATFORM_QUORUM_SLACK;
}

//! How many of the newest mined Platform quorums may sign Platform state. A non-rotating type mines
//! one quorum per DKG interval, a rotating type one per quorum index.
[[nodiscard]] constexpr int PlatformEligibleQuorumCount(const Consensus::LLMQParams& params)
{
    return PlatformEligibleIntervals(params) * (params.useRotation ? params.signingActiveQuorumCount : 1);
}

//! Lowest Core chain-locked height that Platform state may carry for this node to verify its
//! quorum signature, given the node's ChainLock height. Bounding by the ChainLock rather than the
//! tip keeps state signed before a ChainLock stall verifiable while the tip keeps moving.
[[nodiscard]] constexpr int PlatformQuorumMinSignedHeight(const Consensus::LLMQParams& params, int cl_height)
{
    const int64_t window{int64_t{PlatformEligibleIntervals(params)} * params.dkgInterval};
    return static_cast<int>(std::max<int64_t>(0, int64_t{cl_height} - window));
}
} // namespace llmq

// This must be outside of all namespaces. We must also duplicate the forward declaration of is_serializable_enum to
// avoid inclusion of serialize.h here.
template<typename T> struct is_serializable_enum;
template<> struct is_serializable_enum<Consensus::LLMQType> : std::true_type {};

#endif // BITCOIN_LLMQ_PARAMS_H
