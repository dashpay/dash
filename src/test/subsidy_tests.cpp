// Copyright (c) 2014-2023 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <limits>

BOOST_FIXTURE_TEST_SUITE(subsidy_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(block_subsidy_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);

    // The subsidy is for the block after prev_height.
    struct TestCase {
        uint32_t prev_bits;
        int32_t prev_height;
        bool v20_active;
        CAmount expected;
    };
    constexpr TestCase cases[]{
        {0x1c4a47c4, 4249, false, 50000000000},
        // v20 changes the subsidy at low difficulty regardless of height.
        {0x1c4a47c4, 4249, true, 500000000},
        {0x1c4a47c4, 4501, false, 5600000000},
        {0x1c29ec00, 5464, false, 2100000000},
        {0x1c29ec00, 5465, false, 12200000000},
        {0x1c08ba34, 17588, false, 6100000000},
        {0x1b10cf42, 99999, false, 500000000},
        {0x1b11548e, 210239, false, 500000000},
        // First subsidy reduction.
        {0x1b10d50b, 210240, false, 464285715},
        // v20 makes no difference at high difficulty before budgets activate.
        {0x1b10d50b, 210240, true, 464285715},
        // With budgets active, reallocation matters.
        {0x1b10d50b, 420480, false, 388010205}, // 431122450 * 0.9
        {0x1b10d50b, 420480, true, 344897960},  // 431122450 * 0.8
    };
    for (const auto& [prev_bits, prev_height, v20_active, expected] : cases) {
        BOOST_TEST_CONTEXT("prev_bits=" << prev_bits << " prev_height=" << prev_height << " v20_active=" << v20_active)
        {
            BOOST_CHECK_EQUAL(GetBlockSubsidyInner(prev_bits, prev_height, chainParams->GetConsensus(), v20_active),
                              expected);
        }
    }
}

BOOST_AUTO_TEST_CASE(superblock_limit_near_max_height_test)
{
    const auto test_params = CreateChainParams(*m_node.args, ChainType::TESTNET);
    const auto& consensus = test_params->GetConsensus();
    const int last_halving_height{std::numeric_limits<int>::max() / consensus.nSubsidyHalvingInterval *
                                  consensus.nSubsidyHalvingInterval};
    const int first_superblock{(last_halving_height / consensus.nSuperblockCycle + 1) * consensus.nSuperblockCycle};
    const CAmount expected{GetSuperblockPaymentsLimit(first_superblock, consensus)};
    BOOST_CHECK_GT(expected, 0);
    for (const int height : {2147483592, 2147483616, 2147483640}) {
        BOOST_CHECK_EQUAL(GetSuperblockPaymentsLimit(height, consensus), expected);
    }
}

BOOST_AUTO_TEST_SUITE_END()
