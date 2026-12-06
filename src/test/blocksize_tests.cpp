// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/blocksize_vectors.json.h>

#include <chainparams.h>
#include <consensus/blocksize.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <evo/cbtx.h>
#include <net.h>
#include <protocol.h>
#include <random.h>
#include <streams.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <limits>
#include <optional>
#include <string>

using Consensus::AdaptiveBlockSizeParams;
using Consensus::BlockSizeLimit;
using Consensus::BlockSizeState;
using Consensus::InitialBlockSizeState;
using Consensus::NextBlockSizeState;

namespace {

constexpr unsigned int FRAC_BITS{AdaptiveBlockSizeParams::FRAC_BITS};
constexpr int BLOCKS_PER_DAY{576};

AdaptiveBlockSizeParams ParamsFromJson(const UniValue& obj)
{
    AdaptiveBlockSizeParams params;
    params.ceiling = obj["ceiling"].getInt<uint64_t>() << FRAC_BITS;
    params.gamma_reciprocal = obj["gamma_reciprocal"].getInt<uint64_t>();
    params.theta_reciprocal = obj["theta_reciprocal"].getInt<uint64_t>();
    // The algorithm has no bound of its own; vectors go past the largest ceiling a chain may set
    AdaptiveBlockSizeParams configurable{params};
    configurable.ceiling = std::min(params.ceiling, AdaptiveBlockSizeParams::MAX_CEILING_BYTES << FRAC_BITS);
    BOOST_REQUIRE(configurable.IsValid());
    return params;
}

AdaptiveBlockSizeParams FastParams(uint64_t ceiling_bytes, uint64_t reciprocal)
{
    AdaptiveBlockSizeParams params;
    params.ceiling = ceiling_bytes << FRAC_BITS;
    params.gamma_reciprocal = reciprocal;
    params.theta_reciprocal = reciprocal;
    BOOST_REQUIRE(params.IsValid());
    return params;
}

void CheckStateBounds(const AdaptiveBlockSizeParams& params, const BlockSizeState& state)
{
    BOOST_REQUIRE(Consensus::IsBlockSizeStateInRange(params, state));
    BOOST_REQUIRE_GE(state.control, params.control_floor);
    BOOST_REQUIRE_LE(state.control, params.ceiling - params.buffer_floor);
    BOOST_REQUIRE_GE(state.buffer, params.buffer_floor);
    BOOST_REQUIRE_LE(state.control + state.buffer, params.ceiling);
    BOOST_REQUIRE_GE(BlockSizeLimit(state), params.FloorBytes());
    BOOST_REQUIRE_LE(BlockSizeLimit(state), params.CeilingBytes());
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(blocksize_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(vectors)
{
    const UniValue cases{read_json(json_tests::blocksize_vectors)};
    BOOST_REQUIRE_GE(cases.size(), 9U);
    size_t steps_checked{0};
    for (size_t i{0}; i < cases.size(); ++i) {
        const UniValue& test{cases[i]};
        const std::string name{test["name"].get_str()};
        const AdaptiveBlockSizeParams params{ParamsFromJson(test["params"])};
        BlockSizeState state{InitialBlockSizeState(params)};
        if (test.exists("steps")) {
            const bool chained{test["chained"].get_bool()};
            for (size_t j{0}; j < test["steps"].size(); ++j) {
                const UniValue& step{test["steps"][j]};
                const BlockSizeState next{NextBlockSizeState(params, state, step[0].getInt<uint64_t>())};
                BOOST_CHECK_MESSAGE(next.control == step[1].getInt<uint64_t>() && next.buffer == step[2].getInt<uint64_t>() &&
                                        BlockSizeLimit(next) == step[3].getInt<uint64_t>(),
                                    strprintf("%s, step %d: control %d buffer %d", name, j, next.control, next.buffer));
                CheckStateBounds(params, next);
                if (chained) state = next;
                ++steps_checked;
            }
        } else {
            for (size_t j{0}; j < test["runs"].size(); ++j) {
                const UniValue& run{test["runs"][j]};
                const std::string pattern{run[0].get_str()};
                for (int64_t n{run[1].getInt<int64_t>()}; n > 0; --n) {
                    const uint64_t limit{BlockSizeLimit(state)};
                    const uint64_t counted{pattern == "full" ? limit : pattern == "half" ? limit / 2 : pattern == "empty" ? 0 : *Assert(ToIntegral<uint64_t>(pattern))};
                    state = NextBlockSizeState(params, state, counted);
                    ++steps_checked;
                }
                BOOST_CHECK_MESSAGE(state.control == run[2].getInt<uint64_t>() && state.buffer == run[3].getInt<uint64_t>() &&
                                        BlockSizeLimit(state) == run[4].getInt<uint64_t>(),
                                    strprintf("%s, run %d: control %d buffer %d", name, j, state.control, state.buffer));
                CheckStateBounds(params, state);
            }
        }
    }
    BOOST_CHECK_GT(steps_checked, 1'000'000U);
}

BOOST_AUTO_TEST_CASE(mainnet_parameters)
{
    const AdaptiveBlockSizeParams params;
    BOOST_CHECK(params.IsValid());
    BOOST_CHECK_EQUAL(params.FloorBytes(), MAX_DIP0001_BLOCK_SIZE);
    BOOST_CHECK_EQUAL(params.CeilingBytes(), 8'000'000U);
    BOOST_CHECK_EQUAL(Consensus::BlockSigOpsLimit(params.FloorBytes()), MaxBlockSigOps());

    const BlockSizeState initial{InitialBlockSizeState(params)};
    BOOST_CHECK_EQUAL(BlockSizeLimit(initial), 2'000'000U);
    BOOST_CHECK_EQUAL(Consensus::NeutralBlockSize(params, initial), 666'666U);

    // The first block of the deployment cannot move the limit of the second by more than 29 bytes
    BOOST_CHECK_EQUAL(BlockSizeLimit(NextBlockSizeState(params, initial, 2'000'000)), 2'000'029U);
    BOOST_CHECK(NextBlockSizeState(params, initial, 0) == initial);
    BOOST_CHECK(NextBlockSizeState(params, initial, 668'247) == initial);
    BOOST_CHECK_GT(NextBlockSizeState(params, initial, 668'248).control, initial.control);

    // Every block full: the fastest rise. One day, then the ceiling.
    BlockSizeState state{initial};
    int blocks{0};
    uint64_t previous_limit{BlockSizeLimit(state)};
    for (; blocks < BLOCKS_PER_DAY; ++blocks) state = NextBlockSizeState(params, state, BlockSizeLimit(state));
    BOOST_CHECK_EQUAL(BlockSizeLimit(state), 2'017'058U);
    previous_limit = BlockSizeLimit(state);
    for (; BlockSizeLimit(state) < params.CeilingBytes(); ++blocks) {
        state = NextBlockSizeState(params, state, BlockSizeLimit(state));
        BOOST_REQUIRE_GE(BlockSizeLimit(state), previous_limit);
        // No block raises the limit by more than a 66,000th: 0.88% in a day
        BOOST_REQUIRE_LE(BlockSizeLimit(state) - previous_limit, previous_limit / 66000 + 1);
        previous_limit = BlockSizeLimit(state);
    }
    BOOST_CHECK_EQUAL(blocks, 207'912);
    for (int i{0}; i < 3 * 365 * BLOCKS_PER_DAY; ++i) {
        state = NextBlockSizeState(params, state, BlockSizeLimit(state));
        BOOST_REQUIRE_EQUAL(BlockSizeLimit(state), params.CeilingBytes());
    }
    BOOST_CHECK(state == (BlockSizeState{params.ceiling - params.buffer_floor, params.buffer_floor}));

    // Every block empty: the fastest fall, which starts with the first block and ends at the floor.
    previous_limit = BlockSizeLimit(state);
    for (blocks = 0; BlockSizeLimit(state) > params.FloorBytes(); ++blocks) {
        state = NextBlockSizeState(params, state, 0);
        BOOST_REQUIRE_LT(BlockSizeLimit(state), previous_limit);
        BOOST_REQUIRE_LE(previous_limit - BlockSizeLimit(state), previous_limit / 151752 + 2);
        previous_limit = BlockSizeLimit(state);
    }
    BOOST_CHECK_EQUAL(blocks, 295'334);
    BOOST_CHECK(state == initial);
    BOOST_CHECK(NextBlockSizeState(params, state, 0) == initial);
}

BOOST_AUTO_TEST_CASE(invariants_over_random_chains)
{
    FastRandomContext rng{uint256{42}};
    for (const AdaptiveBlockSizeParams& params : {AdaptiveBlockSizeParams{}, FastParams(8'000'000, 20), FastParams(16'000'000, 600),
                                                  FastParams(16'000'000, 3), FastParams(2'000'000, 20), FastParams(2'000'001, 1)}) {
        BlockSizeState state{InitialBlockSizeState(params)};
        for (int height{0}; height < 30'000; ++height) {
            CheckStateBounds(params, state);
            const uint64_t limit{BlockSizeLimit(state)};

            const uint64_t mode{rng.randrange(10)};
            const uint64_t counted{mode < 4 ? limit : mode < 5 ? 0 : mode < 9 ? rng.randrange(limit + 1) : limit + rng.randrange(1 << 20)};
            const BlockSizeState next{NextBlockSizeState(params, state, counted)};

            // A larger block never leaves a smaller limit, and every size above the limit counts the same
            const uint64_t smaller{counted == 0 ? 0 : rng.randrange(counted)};
            const BlockSizeState next_smaller{NextBlockSizeState(params, state, smaller)};
            BOOST_REQUIRE_LE(next_smaller.control, next.control);
            BOOST_REQUIRE_LE(BlockSizeLimit(next_smaller), BlockSizeLimit(next));
            if (counted > limit) BOOST_REQUIRE(next == NextBlockSizeState(params, state, limit + 1));
            BOOST_REQUIRE(NextBlockSizeState(params, state, std::numeric_limits<uint64_t>::max()) == NextBlockSizeState(params, state, limit + 1));
            BOOST_REQUIRE_LE(BlockSizeLimit(NextBlockSizeState(params, state, limit)), BlockSizeLimit(NextBlockSizeState(params, state, limit + 1)));

            state = next;
        }
    }
}

BOOST_AUTO_TEST_CASE(parameter_validity)
{
    BOOST_CHECK(AdaptiveBlockSizeParams{}.IsValid());
    const auto invalid = [](auto&& change) {
        AdaptiveBlockSizeParams params;
        change(params);
        return !params.IsValid();
    };
    BOOST_CHECK(invalid([](auto& p) { p.zeta = AdaptiveBlockSizeParams::ZETA_DENOMINATOR; }));
    BOOST_CHECK(invalid([](auto& p) { p.zeta = 2 * AdaptiveBlockSizeParams::ZETA_DENOMINATOR + 1; }));
    BOOST_CHECK(invalid([](auto& p) { p.gamma_reciprocal = 0; }));
    BOOST_CHECK(invalid([](auto& p) { p.theta_reciprocal = 0; }));
    BOOST_CHECK(invalid([](auto& p) { p.delta = 33; }));
    BOOST_CHECK(invalid([](auto& p) { p.ceiling = p.control_floor + p.buffer_floor - 1; }));
    BOOST_CHECK(invalid([](auto& p) { p.ceiling = ((AdaptiveBlockSizeParams::MAX_CEILING_BYTES + 1) << FRAC_BITS); }));
    BOOST_CHECK(!invalid([](auto& p) { p.ceiling = AdaptiveBlockSizeParams::MAX_CEILING_BYTES << FRAC_BITS; }));
    BOOST_CHECK(!invalid([](auto& p) { p.ceiling = p.control_floor + p.buffer_floor; }));
    // A reciprocal so large that the value it divides could never move. For the control value
    // the measure is a block that a miner can build: one that counts the whole limit does not exist.
    BOOST_CHECK(!invalid([](auto& p) { p.gamma_reciprocal = 127'808'000; }));
    BOOST_CHECK(invalid([](auto& p) { p.gamma_reciprocal = 127'808'001; }));
    BOOST_CHECK(invalid([](auto& p) { p.gamma_reciprocal = 128'000'000; }));
    BOOST_CHECK(!invalid([](auto& p) { p.theta_reciprocal = 256'000'000; }));
    BOOST_CHECK(invalid([](auto& p) { p.theta_reciprocal = 256'000'001; }));
    {
        AdaptiveBlockSizeParams slowest;
        slowest.gamma_reciprocal = 127'808'000;
        slowest.theta_reciprocal = 256'000'000;
        BOOST_REQUIRE(slowest.IsValid());
        const BlockSizeState initial{InitialBlockSizeState(slowest)};
        const uint64_t full{BlockSizeLimit(initial) - AdaptiveBlockSizeParams::FULL_BLOCK_MARGIN};
        const BlockSizeState risen{NextBlockSizeState(slowest, initial, full)};
        BOOST_CHECK_EQUAL(risen.control, initial.control + 1);
        BOOST_CHECK_EQUAL(NextBlockSizeState(slowest, initial, full - 1).control, initial.control);
        const BlockSizeState fallen{NextBlockSizeState(slowest, risen, 0)};
        BOOST_CHECK_LT(fallen.buffer, risen.buffer);
    }

    {
        // A ceiling equal to the floor is a limit that never moves, and needs no room of its own
        AdaptiveBlockSizeParams fixed;
        fixed.ceiling = fixed.control_floor + fixed.buffer_floor;
        BOOST_REQUIRE(fixed.IsValid());
        BlockSizeState state{InitialBlockSizeState(fixed)};
        for (const uint64_t counted : {uint64_t{0}, uint64_t{1'000'000}, uint64_t{2'000'000}, uint64_t{5'000'000}}) {
            state = NextBlockSizeState(fixed, state, counted);
            BOOST_CHECK(state == InitialBlockSizeState(fixed));
            BOOST_CHECK_EQUAL(BlockSizeLimit(state), 2'000'000U);
        }
        BOOST_CHECK_EQUAL(MaxProtocolMessageLength(fixed.CeilingBytes()), MAX_PROTOCOL_MESSAGE_LENGTH);
    }

    using Options = CChainParams::AdaptiveBlockSizeOptions;
    BOOST_CHECK((Options{}).IsValid());
    BOOST_CHECK((Options{.ceiling_bytes = 16'000'000, .gamma_reciprocal = 1, .theta_reciprocal = 1}).IsValid());
    BOOST_CHECK(!(Options{.ceiling_bytes = 16'000'001}).IsValid());
    BOOST_CHECK(!(Options{.ceiling_bytes = std::numeric_limits<uint64_t>::max()}).IsValid());
    BOOST_CHECK(!(Options{.ceiling_bytes = 1'999'999}).IsValid());
    BOOST_CHECK(!(Options{.gamma_reciprocal = 0}).IsValid());
    BOOST_CHECK(!(Options{.theta_reciprocal = 0}).IsValid());
}

//! A transport takes no message above 3 MiB until it is told to, which the peer manager does when
//! the handshake is complete
BOOST_AUTO_TEST_CASE(message_limit_before_and_after_the_handshake)
{
    const auto accepts = [](unsigned int message_size, std::optional<unsigned int> raised_to) {
        V1Transport transport{NodeId{0}};
        if (raised_to) transport.SetMaxMessageLength(*raised_to);
        DataStream stream{};
        stream << CMessageHeader{Params().MessageStart(), "block", message_size};
        Span<const uint8_t> bytes{MakeUCharSpan(stream)};
        return transport.ReceivedBytes(bytes);
    };
    BOOST_CHECK(accepts(MAX_PROTOCOL_MESSAGE_LENGTH, std::nullopt));
    BOOST_CHECK(!accepts(MAX_PROTOCOL_MESSAGE_LENGTH + 1, std::nullopt));
    BOOST_CHECK(!accepts(8'000'100, std::nullopt));
    const unsigned int raised{MaxProtocolMessageLength(8'000'000)};
    BOOST_CHECK_EQUAL(raised, 9'048'576U);
    BOOST_CHECK(accepts(MAX_PROTOCOL_MESSAGE_LENGTH + 1, raised));
    BOOST_CHECK(accepts(raised, raised));
    BOOST_CHECK(!accepts(raised + 1, raised));
}

//! The rules come with DEPLOYMENT_PQAI. Where it cannot activate (mainnet and testnet), every
//! bound is the constant it was; where it can (devnets and regtest), the bounds are the ceiling's.
BOOST_AUTO_TEST_CASE(bounds_follow_whether_pqai_can_activate)
{
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST, ChainType::DEVNET}) {
        const auto chain_params{CreateChainParams(*m_node.args, chain)};
        const Consensus::Params& consensus{chain_params->GetConsensus()};
        const bool dormant{chain == ChainType::MAIN || chain == ChainType::TESTNET};
        BOOST_CHECK_EQUAL(consensus.vDeployments[Consensus::DEPLOYMENT_PQAI].nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE, dormant);
        BOOST_CHECK_EQUAL(consensus.AdaptiveBlockSizeCanActivate(), !dormant);
        BOOST_CHECK_EQUAL(consensus.MaxBlockSizeCeiling(), dormant ? MaxBlockSize() : 8'000'000U);
        BOOST_CHECK_EQUAL(Consensus::BlockSigOpsLimit(consensus.MaxBlockSizeCeiling()), dormant ? MaxBlockSigOps() : 160'000U);
        BOOST_CHECK_EQUAL(MaxProtocolMessageLength(consensus.MaxBlockSizeCeiling()), dormant ? MAX_PROTOCOL_MESSAGE_LENGTH : 9'048'576U);
    }
    BOOST_CHECK(!CCbTx::BlockSizeFieldsExist());

    // A payload of version 5 is one of an unknown version: its known fields are read and what
    // follows them is left over, as before the version existed
    CCbTx cbtx;
    cbtx.nVersion = CCbTx::Version::BLOCK_SIZE_STATE;
    cbtx.blockSizeControl = 1;
    DataStream stream{};
    stream << cbtx;
    cbtx.nVersion = CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS;
    DataStream stream_v4{};
    stream_v4 << cbtx;
    BOOST_CHECK_EQUAL(stream.size(), stream_v4.size());
    TxValidationState state;
    cbtx.nVersion = CCbTx::Version::BLOCK_SIZE_STATE;
    BOOST_CHECK(!CheckCbTx(cbtx, /*pindexPrev=*/nullptr, /*is_v24_active=*/true, /*is_adaptive_blocksize_active=*/false, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-cbtx-version");
}

BOOST_AUTO_TEST_SUITE_END()
