// Copyright (c) 2021-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/fees.h>
#include <script/solver.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>

#include <boost/test/unit_test.hpp>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(spend_tests, WalletTestingSetup)

BOOST_FIXTURE_TEST_CASE(SubtractFee, TestChain100Setup)
{
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, *Assert(m_node.chainman), coinbaseKey);

    // Check that a subtract-from-recipient transaction slightly less than the
    // coinbase input amount does not create a change output (because it would
    // be uneconomical to add and spend the output), and make sure it pays the
    // leftover input amount which would have been change to the recipient
    // instead of the miner.
    auto check_tx = [&wallet](CAmount leftover_input_amount) {
        CRecipient recipient{PubKeyDestination({}), 500 * COIN - leftover_input_amount, /*subtract_fee=*/true};
        bilingual_str error;
        CCoinControl coin_control;
        coin_control.m_feerate.emplace(10000);
        coin_control.fOverrideFeeRate = true;
        auto res = CreateTransaction(*wallet, {recipient}, RANDOM_CHANGE_POSITION, coin_control);
        BOOST_CHECK(res);
        const auto& txr = *res;
        BOOST_CHECK_EQUAL(txr.tx->vout.size(), 1);
        BOOST_CHECK_EQUAL(txr.tx->vout[0].nValue, recipient.nAmount + leftover_input_amount - txr.fee);
        BOOST_CHECK_GT(txr.fee, 0);
        return txr.fee;
    };

    // Send full input amount to recipient, check that only nonzero fee is
    // subtracted (to_reduce == fee).
    const CAmount fee{check_tx(0)};

    // Send slightly less than full input amount to recipient, check leftover
    // input amount is paid to recipient not the miner (to_reduce == fee - 123)
    BOOST_CHECK_EQUAL(fee, check_tx(123));

    // Send full input minus fee amount to recipient, check leftover input
    // amount is paid to recipient not the miner (to_reduce == 0)
    BOOST_CHECK_EQUAL(fee, check_tx(fee));

    // Send full input minus more than the fee amount to recipient, check
    // leftover input amount is paid to recipient not the miner (to_reduce ==
    // -123). This overpays the recipient instead of overpaying the miner more
    // than double the neccesary fee.
    BOOST_CHECK_EQUAL(fee, check_tx(fee + 123));
}

static void TestFillInputToWeight(int64_t additional_weight, int64_t expected_scriptsig_size)
{
    static const int64_t EMPTY_INPUT_WEIGHT = ::GetSerializeSize(CTxIn());

    CTxIn input;
    int64_t target_weight = EMPTY_INPUT_WEIGHT + additional_weight;
    BOOST_CHECK(FillInputToWeight(input, target_weight));

    BOOST_CHECK_LE(::GetSerializeSize(input), target_weight);
    BOOST_CHECK_GE(::GetSerializeSize(input), target_weight - 2);

    BOOST_CHECK_EQUAL(input.scriptSig.size(), expected_scriptsig_size);
}

BOOST_FIXTURE_TEST_CASE(FillInputToWeightTest, BasicTestingSetup)
{
    {
        // Less than or equal minimum of 41 should not add any witness data
        CTxIn input;
        BOOST_CHECK(!FillInputToWeight(input, -1));
        BOOST_CHECK_EQUAL(::GetSerializeSize(input), 41);
        BOOST_CHECK(!FillInputToWeight(input, 0));
        BOOST_CHECK_EQUAL(::GetSerializeSize(input), 41);
        BOOST_CHECK(!FillInputToWeight(input, 40));
        BOOST_CHECK_EQUAL(::GetSerializeSize(input), 41);
        BOOST_CHECK(FillInputToWeight(input, 41));
        BOOST_CHECK_EQUAL(::GetSerializeSize(input), 41);
    }

    // Make sure we can add at least one weight
    TestFillInputToWeight(1, 1);

    // 1 byte compact size uint boundary
    TestFillInputToWeight(252, 252);
    TestFillInputToWeight(253, 251);
    TestFillInputToWeight(262, 260);
    TestFillInputToWeight(263, 261);

    // 3 byte compact size uint boundary
    TestFillInputToWeight(65535, 65533);
    TestFillInputToWeight(65536, 65532);
    TestFillInputToWeight(65545, 65541);
    TestFillInputToWeight(65546, 65542);

    // Note: We don't test the next boundary because of memory allocation constraints.
}

BOOST_FIXTURE_TEST_CASE(wallet_duplicated_preset_inputs_test, TestChain100Setup)
{
    // Verify that the wallet's Coin Selection process does not include pre-selected inputs twice in a transaction.

    // Add 4 spendable UTXO, 500 DASH each, to the wallet (total balance 2000 DASH)
    for (int i = 0; i < 4; i++) CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, *Assert(m_node.chainman), coinbaseKey);

    LOCK(wallet->cs_wallet);
    auto available_coins = AvailableCoins(*wallet);
    std::vector<COutput> coins = available_coins.All();
    // Preselect the first 3 UTXO (1500 DASH total)
    std::set<COutPoint> preset_inputs = {coins[0].outpoint, coins[1].outpoint, coins[2].outpoint};

    // Try to create a tx that spends more than what preset inputs + wallet selected inputs are covering for.
    // The wallet can cover up to 2000 DASH, and the tx target is 2999 DASH.
    std::vector<CRecipient> recipients = {{GetScriptForDestination(*Assert(wallet->GetNewDestination("dummy"))),
                                           /*nAmount=*/2999 * COIN, /*fSubtractFeeFromAmount=*/true}};
    CCoinControl coin_control;
    coin_control.m_allow_other_inputs = true;
    for (const auto& outpoint : preset_inputs) {
        coin_control.Select(outpoint);
    }

    // Attempt to send 2999 DASH from a wallet that only has 2000 DASH. The wallet should exclude
    // the preset inputs from the pool of available coins, realize that there is not enough
    // money to fund the 2999 DASH payment, and fail with "Insufficient funds".
    //
    // Even with SFFO, the wallet can only afford to send 2000 DASH.
    // If the wallet does not properly exclude preset inputs from the pool of available coins
    // prior to coin selection, it may create a transaction that does not fund the full payment
    // amount or, through SFFO, incorrectly reduce the recipient's amount by the difference
    // between the original target and the wrongly counted inputs (in this case 999 DASH)
    // so that the recipient's amount is no longer equal to the user's selected target of 2999 DASH.

    // First case, use 'subtract_fee_from_outputs=true'
    util::Result<CreatedTransactionResult> res_tx = CreateTransaction(*wallet, recipients, /*change_pos*/-1, coin_control);
    BOOST_CHECK(!res_tx.has_value());

    // Second case, don't use 'subtract_fee_from_outputs'.
    recipients[0].fSubtractFeeFromAmount = false;
    res_tx = CreateTransaction(*wallet, recipients, /*change_pos*/-1, coin_control);
    BOOST_CHECK(!res_tx.has_value());
}

BOOST_AUTO_TEST_CASE(fee_rate_covering_pays_the_fee)
{
    // The case from review: 1,749 duffs for 1,551 bytes, where the truncated rate pays 1,748
    BOOST_CHECK_EQUAL(CFeeRate(1'749, 1'551).GetFee(1'551), 1'748);
    BOOST_CHECK_GE(FeeRateCovering(1'749, 1'551).GetFee(1'551), 1'749);
    BOOST_CHECK(FeeRateCovering(22'600, 226) == CFeeRate{100'000});
    for (int64_t size{1}; size < 3'000; size += 7) {
        for (const CAmount fee : {CAmount{1}, CAmount{226}, CAmount{1'749}, CAmount{22'600}, CAmount{9'999'999}}) {
            const CFeeRate rate{FeeRateCovering(fee, size)};
            BOOST_CHECK_GE(rate.GetFee(size), fee);
            // At most a duff per kB above the exact rate
            BOOST_CHECK_LE(rate.GetFeePerK() * size, fee * 1000 + size - 1);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
