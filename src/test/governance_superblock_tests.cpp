// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <governance/superblock.h>
#include <key.h>
#include <masternode/payments.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>

#include <serialize.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <vector>

struct SuperblockRegtestSetup : public BasicTestingSetup {
    SuperblockRegtestSetup() : BasicTestingSetup(ChainType::REGTEST) {}
};

BOOST_FIXTURE_TEST_SUITE(governance_superblock_tests, SuperblockRegtestSetup)

// Regression test for: CSuperblock::IsValid was matching expected payments
// against coinbase outputs using a forward scan that re-started at the
// previously matched index, which allowed two adjacent expected payments
// with identical scriptPubKey and amount to both match the same coinbase
// output. Each expected payment must consume a distinct output.
BOOST_AUTO_TEST_CASE(isvalid_duplicate_payments_require_distinct_outputs)
{
    const auto& consensus = Params().GetConsensus();
    const int nBlockHeight = consensus.nSuperblockStartBlock + consensus.nSuperblockCycle;
    BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(nBlockHeight));

    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    const CTxDestination dest{PKHash(key.GetPubKey())};
    const CScript scriptPayee = GetScriptForDestination(dest);
    const CAmount nPayAmount = 1 * COIN;

    // Two identical expected payments (same script, same amount).
    const SuperblockStatus superblock{.state = SuperblockStatus::State::Triggered, .payments = {{nPayAmount, scriptPayee}, {nPayAmount, scriptPayee}}};
    const CAmount nPaymentsLimit = CSuperblock::GetPaymentsLimit(nBlockHeight);

    const CScript scriptMinerOrMN = CScript() << OP_RETURN;
    const CAmount blockReward = 500 * COIN;

    // Case 1 (regression, V24): coinbase carries only ONE output matching the
    // duplicate expected payment. With the buggy forward scan that restarted
    // at the previously matched index, both expected payments would match the
    // single matching vout and IsValid would (incorrectly) return true.
    // From V24 on, the second expected payment must find a distinct output
    // and validation must fail.
    {
        CMutableTransaction txNew;
        txNew.vout.emplace_back(blockReward - nPayAmount, scriptMinerOrMN);
        txNew.vout.emplace_back(nPayAmount, scriptPayee); // single matching output
        BOOST_CHECK(!IsSuperblockValid(superblock, CTransaction(txNew), blockReward, /*is_v24=*/true, nPaymentsLimit));
    }

    // Case 2 (V24): coinbase carries TWO outputs matching the duplicate expected
    // payments. The fix must still accept this legitimate case.
    {
        CMutableTransaction txNew;
        txNew.vout.emplace_back(blockReward - 2 * nPayAmount, scriptMinerOrMN);
        txNew.vout.emplace_back(nPayAmount, scriptPayee);
        txNew.vout.emplace_back(nPayAmount, scriptPayee);
        BOOST_CHECK(IsSuperblockValid(superblock, CTransaction(txNew), blockReward, /*is_v24=*/true, nPaymentsLimit));
    }

    // Case 3 (pre-V24): the stricter distinct-output rule is gated behind V24.
    // Before activation the legacy scan is preserved, so the single-output
    // coinbase from Case 1 must still be accepted to avoid changing consensus
    // for already-validated history.
    {
        CMutableTransaction txNew;
        txNew.vout.emplace_back(blockReward - nPayAmount, scriptMinerOrMN);
        txNew.vout.emplace_back(nPayAmount, scriptPayee); // single matching output
        BOOST_CHECK(IsSuperblockValid(superblock, CTransaction(txNew), blockReward, /*is_v24=*/false, nPaymentsLimit));
    }
}

BOOST_AUTO_TEST_CASE(isvalid_payments_must_fit_the_limit)
{
    const auto& consensus = Params().GetConsensus();
    const int nBlockHeight = consensus.nSuperblockStartBlock + consensus.nSuperblockCycle;
    const CAmount nPaymentsLimit = CSuperblock::GetPaymentsLimit(nBlockHeight);
    BOOST_REQUIRE(nPaymentsLimit > 0);
    const CAmount blockReward = 500 * COIN;
    const CScript scriptPayee = CScript() << OP_TRUE;
    const size_t max_money_payments_without_overflow = std::numeric_limits<CAmount>::max() / MAX_MONEY;

    const auto pays = [&](const std::vector<CAmount>& amounts) {
        std::vector<CTxOut> outputs;
        outputs.reserve(amounts.size());
        for (const CAmount amount : amounts) {
            outputs.emplace_back(amount, scriptPayee);
        }
        return outputs;
    };
    const auto is_valid = [&](const std::vector<CTxOut>& payments, const std::vector<CTxOut>& coinbase_outputs) {
        CMutableTransaction txNew;
        txNew.vout = coinbase_outputs;
        const SuperblockStatus superblock{.state = SuperblockStatus::State::Triggered, .payments = payments};
        return IsSuperblockValid(superblock, CTransaction(txNew), blockReward, /*is_v24=*/true, nPaymentsLimit);
    };

    BOOST_CHECK(is_valid(pays({nPaymentsLimit}), pays({nPaymentsLimit})));
    BOOST_CHECK(is_valid(pays({nPaymentsLimit - 1, 1}), pays({nPaymentsLimit - 1, 1})));
    {
        ASSERT_DEBUG_LOG("payments limit exceeded");
        BOOST_CHECK(!is_valid(pays({nPaymentsLimit, 1}), pays({nPaymentsLimit, 1})));
    }
    for (const size_t count : {max_money_payments_without_overflow, max_money_payments_without_overflow + 1}) {
        const std::vector<CTxOut> schedule(count, CTxOut{MAX_MONEY, scriptPayee});
        const std::vector<CTxOut> unpaid(count, CTxOut{0, scriptPayee});
        ASSERT_DEBUG_LOG("payments limit exceeded");
        BOOST_CHECK(!is_valid(schedule, unpaid));
    }
}

// A node that refuses a trigger the network funds rejects the superblock paying it, so every trigger whose payments
// fit in a coinbase must be within the trigger data limit.
BOOST_AUTO_TEST_CASE(largest_payable_trigger_fits_the_data_limit)
{
    const uint160 max_hash{std::vector<unsigned char>(uint160::size(), 0xff)};
    for (const CTxDestination& dest : {CTxDestination{PKHash{max_hash}}, CTxDestination{ScriptHash{max_hash}}}) {
        const CGovernancePayment payment{dest, MAX_MONEY, uint256::ONE};
        BOOST_REQUIRE(payment.IsValid());
        const size_t max_payments{MAX_STANDARD_TX_SIZE / ::GetSerializeSize(CTxOut{payment.nAmount, payment.script})};
        const CSuperblock superblock{std::numeric_limits<int>::max(),
                                     std::vector<CGovernancePayment>(max_payments, payment)};
        BOOST_CHECK_LE(superblock.GetHexStrData().size() / 2, governance::MAX_TRIGGER_DATA_SIZE);
    }
}

// The masternode building a trigger estimates the superblock's time from its own height and clock, within the last
// maturity window before the superblock, and accepts a proposal whose window is at most two hours off that estimate.
// Counting from any superblock, the payments left in the window are the chosen superblocks not yet behind it, and
// the payments requested are all of them.
BOOST_AUTO_TEST_CASE(proposal_window_holds_exactly_the_chosen_superblocks)
{
    const int cycle{16616};
    const int maturity_window{1662};
    const int next_superblock{155 * cycle};
    const int64_t now{1'800'000'000};
    const int64_t fudge{2 * 60 * 60};

    for (const double block_seconds : {2.62 * 60 * 0.99, 2.62 * 60, 2.62 * 60 * 1.01}) {
        for (const int blocks_to_next : {maturity_window + 1, cycle / 2 - 1, cycle / 2 + 1, cycle - 1}) {
            const int tip{next_superblock - blocks_to_next};
            const auto clock_at = [&](int height) { return static_cast<int64_t>(now + (height - tip) * block_seconds); };
            for (int skipped{0}; skipped < 12; ++skipped) {
                for (int payments{1}; payments <= 12; ++payments) {
                    const int first_superblock{next_superblock + skipped * cycle};
                    const auto window{governance::EstimateProposalWindow(first_superblock, payments, cycle, tip, now)};

                    for (int n{-1}; n <= payments; ++n) {
                        const int superblock{first_superblock + n * cycle};
                        if (superblock <= tip) continue;
                        const bool chosen{n >= 0 && n < payments};
                        const int64_t slack{chosen ? 0 : fudge};
                        for (const int trigger_height : {superblock - maturity_window, superblock - 1}) {
                            const int64_t trigger_time{clock_at(trigger_height)};
                            const int64_t time{governance::EstimateBlockTime(superblock, trigger_height, trigger_time)};
                            const bool inside{window.start_epoch - slack <= time && time <= window.end_epoch + slack};
                            BOOST_CHECK_MESSAGE(inside == chosen,
                                                "blocks_to_next=" << blocks_to_next << " skipped=" << skipped
                                                                  << " payments=" << payments << " n=" << n
                                                                  << " trigger_height=" << trigger_height);
                            BOOST_CHECK_EQUAL(governance::CountRemainingPayments(window, superblock, cycle,
                                                                                 trigger_height, trigger_time),
                                              payments - std::max(n, 0));
                            BOOST_CHECK_EQUAL(governance::CountRequestedPayments(window, superblock, cycle,
                                                                                 trigger_height, trigger_time),
                                              payments);
                        }
                    }
                }
            }
        }
    }

    const int tip{next_superblock - cycle / 2};
    const int64_t cycle_seconds{governance::EstimateBlockTime(cycle, 0, 0)};
    BOOST_CHECK_EQUAL(governance::CountRemainingPayments({now - 3 * cycle_seconds, now - cycle_seconds},
                                                         next_superblock, cycle, tip, now),
                      0);
    BOOST_CHECK_EQUAL(governance::CountRemainingPayments({now, now + cycle_seconds}, next_superblock,
                                                         /*superblock_cycle=*/0, tip, now),
                      0);
    BOOST_CHECK_EQUAL(governance::CountRemainingPayments({std::numeric_limits<int64_t>::min(),
                                                          std::numeric_limits<int64_t>::max()},
                                                         next_superblock, cycle, tip, now),
                      (std::numeric_limits<int>::max() - next_superblock) / cycle);

    const int mainnet_cycle{16616};
    const int mainnet_superblock{156 * mainnet_cycle};
    const int64_t mainnet_superblock_time{governance::EstimateBlockTime(mainnet_superblock, tip, now)};
    const governance::ProposalWindow gov_dashhq_one_payment{mainnet_superblock_time - 2'612'040 / 2,
                                                            mainnet_superblock_time + 2'612'040 / 2};
    for (const int offset : {-mainnet_cycle, 0, mainnet_cycle}) {
        const int height{mainnet_superblock + offset};
        const int next{mainnet_superblock + (offset < 0 ? 0 : mainnet_cycle)};
        BOOST_CHECK_EQUAL(governance::CountRequestedPayments(gov_dashhq_one_payment, next, mainnet_cycle, height,
                                                             governance::EstimateBlockTime(height, tip, now)),
                          1);
    }
    BOOST_CHECK_EQUAL(governance::CountRequestedPayments({now, now + cycle_seconds}, next_superblock,
                                                         /*superblock_cycle=*/0, tip, now),
                      0);
    BOOST_CHECK_EQUAL(
        governance::CountRemainingPayments({std::numeric_limits<int64_t>::min(), std::numeric_limits<int64_t>::max()},
                                           /*next_superblock=*/0, /*superblock_cycle=*/1, /*ref_height=*/0, now),
        std::numeric_limits<int>::max());
}

BOOST_AUTO_TEST_SUITE_END()
