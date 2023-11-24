// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <consensus/amount.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <random.h>
#include <script/script.h>
#include <serialize.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <txmempool.h>

#include <boost/test/unit_test.hpp>

#include <initializer_list>
#include <limits>
#include <stddef.h>
#include <stdint.h>
#include <vector>

namespace {
// 100 duffs per byte, discounted to 1 duff per byte
const CFeeRate MIN_RELAY{100'000};
const CFeeRate COIN_AGE{1'000};
constexpr int BLOCKS_PER_DAY{576};
constexpr uint32_t INPUT_SIZE{148};
constexpr uint32_t OUTPUT_SIZE{34};

uint32_t TxSize(size_t inputs, size_t outputs) { return 10 + INPUT_SIZE * inputs + OUTPUT_SIZE * outputs; }

std::vector<CTxOut> Outputs(const std::vector<CAmount>& values)
{
    std::vector<CTxOut> vout;
    vout.reserve(values.size());
    for (const CAmount value : values) {
        vout.emplace_back(value, GetScriptForDestination(PKHash{}));
    }
    BOOST_REQUIRE(vout.empty() || GetSerializeSize(vout.front()) == OUTPUT_SIZE);
    return vout;
}

CAmount Fee(size_t inputs, const std::vector<CAmount>& outputs, CAmount credit)
{
    return GetMinRelayFee(MIN_RELAY, COIN_AGE, TxSize(inputs, outputs.size()), Outputs(outputs), credit);
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(coin_age_relayfee_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(coin_earns_credit_for_its_value_and_age)
{
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(COIN, BLOCKS_PER_DAY), 22'500);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(COIN, 1), 39);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(COIN / 100, 100 * BLOCKS_PER_DAY), 22'500);
    // The 546 duff outputs of a flood earn an eighth of a duff per day
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(546, BLOCKS_PER_DAY), 0);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(546, 365 * BLOCKS_PER_DAY), 44);

    BOOST_CHECK_EQUAL(GetCoinAgeCredit(COIN, 0), 0);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(COIN, -1), 0);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(0, BLOCKS_PER_DAY), 0);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(-COIN, BLOCKS_PER_DAY), 0);

    // No overflow, and never more than MAX_MONEY
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(MAX_MONEY, 1), MAX_MONEY / COIN_AGE_CREDIT_BLOCKS);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(MAX_MONEY, std::numeric_limits<int>::max()), MAX_MONEY);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(std::numeric_limits<CAmount>::max(), std::numeric_limits<int>::max()), MAX_MONEY);
}

BOOST_AUTO_TEST_CASE(credit_counts_confirmed_inputs_only)
{
    CCoinsView base;
    CCoinsViewCache view{&base};
    const int tip_height{1000};

    std::vector<CTxIn> vin;
    const auto add_coin = [&](CAmount value, uint32_t height) {
        const COutPoint outpoint{Txid::FromUint256(InsecureRand256()), 0};
        view.AddCoin(outpoint, Coin{CTxOut{value, CScript{}}, static_cast<int>(height), /*fCoinBaseIn=*/false},
                     /*possible_overwrite=*/false);
        vin.emplace_back(outpoint);
    };

    add_coin(COIN, tip_height - BLOCKS_PER_DAY + 1);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(vin, view, tip_height), 22'500);

    // A coin in the tip block has one confirmation
    add_coin(10 * COIN, tip_height);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(vin, view, tip_height), 22'500 + 390);

    // Neither a coin still in the mempool nor one the view doesn't have adds anything
    add_coin(1000 * COIN, MEMPOOL_HEIGHT);
    vin.emplace_back(COutPoint{Txid::FromUint256(InsecureRand256()), 0});
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(vin, view, tip_height), 22'500 + 390);

    // Negative tip heights earn nothing
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(vin, view, -1), 0);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(vin, view, -2), 0);

    add_coin(MAX_MONEY, 1);
    add_coin(MAX_MONEY, 1);
    BOOST_CHECK_EQUAL(GetCoinAgeCredit(vin, view, std::numeric_limits<int>::max() - 1), MAX_MONEY);
}

BOOST_AUTO_TEST_CASE(payment_fee_falls_with_coin_age)
{
    // 1 input, 2 outputs: 226 bytes
    const std::vector<CAmount> payment{COIN / 20, COIN / 20};
    const CAmount full_fee{22'600};
    const CAmount lowest_fee{226};

    BOOST_CHECK_EQUAL(Fee(1, payment, /*credit=*/0), full_fee);
    BOOST_CHECK_EQUAL(Fee(1, payment, /*credit=*/-1), full_fee);
    BOOST_CHECK_EQUAL(Fee(1, payment, /*credit=*/1), full_fee - 1);
    BOOST_CHECK_EQUAL(Fee(1, payment, /*credit=*/10'000), full_fee - 10'000);
    BOOST_CHECK_EQUAL(Fee(1, payment, full_fee - lowest_fee - 1), lowest_fee + 1);
    BOOST_CHECK_EQUAL(Fee(1, payment, full_fee - lowest_fee), lowest_fee);
    BOOST_CHECK_EQUAL(Fee(1, payment, MAX_MONEY), lowest_fee);

    struct Case {
        CAmount value;
        int days;
        CAmount fee;
    };
    for (const auto& [value, days, fee] : {
             Case{COIN, 0, full_fee},
             Case{COIN, 1, lowest_fee},
             Case{COIN / 10, 1, 20'350},
             Case{COIN / 10, 7, 6'850},
             Case{COIN / 10, 10, lowest_fee},
             Case{COIN / 100, 7, 21'025},
             Case{COIN / 100, 100, lowest_fee},
         }) {
        BOOST_CHECK_EQUAL(Fee(1, payment, GetCoinAgeCredit(value, days * BLOCKS_PER_DAY)), fee);
    }
}

BOOST_AUTO_TEST_CASE(small_outputs_keep_the_full_rate)
{
    const CAmount plenty{MAX_MONEY};
    const CAmount full_value{COIN_AGE_FULL_OUTPUT_VALUE};

    // The 34 bytes of an output pay 99 duffs/byte more the closer its value is to zero
    BOOST_CHECK_EQUAL(Fee(1, {full_value, full_value}, plenty), 226);
    BOOST_CHECK_EQUAL(Fee(1, {full_value, full_value - 1}, plenty), 226 + 99);
    BOOST_CHECK_EQUAL(Fee(1, {full_value, full_value / 2}, plenty), 226 + 17 * 99);
    BOOST_CHECK_EQUAL(Fee(1, {full_value, 546}, plenty), 226 + 34 * 99);
    BOOST_CHECK_EQUAL(Fee(1, {full_value, 0}, plenty), 226 + 34 * 99);
    BOOST_CHECK_EQUAL(Fee(1, {0, 0}, plenty), 226 + 68 * 99);

    // A flood transaction: 1 input, 2850 outputs of 546 duffs
    const std::vector<CAmount> flood(2850, 546);
    const uint32_t flood_size{TxSize(1, flood.size())};
    BOOST_CHECK_EQUAL(Fee(1, flood, /*credit=*/0), MIN_RELAY.GetFee(flood_size));
    BOOST_CHECK_EQUAL(Fee(1, flood, plenty), MIN_RELAY.GetFee(flood_size) - 99 * (flood_size - 96'371));

    // Sweeping 600 of them, aged a year, into one output
    BOOST_CHECK_EQUAL(Fee(600, {600 * 546 - 88'844}, 600 * GetCoinAgeCredit(546, 365 * BLOCKS_PER_DAY)),
                      MIN_RELAY.GetFee(TxSize(600, 1)) - 600 * 44);
}

BOOST_AUTO_TEST_CASE(fee_stays_between_both_rates)
{
    FastRandomContext rng{/*fDeterministic=*/true};
    for (int i{0}; i < 1000; ++i) {
        std::vector<CAmount> values(rng.randrange(20));
        for (CAmount& value : values) {
            value = rng.randrange(3 * COIN_AGE_FULL_OUTPUT_VALUE);
        }
        const size_t inputs{1 + rng.randrange(10)};
        const uint32_t size{TxSize(inputs, values.size())};
        const CAmount credit{static_cast<CAmount>(rng.randrange(2 * MIN_RELAY.GetFee(size)))};
        const CAmount fee{Fee(inputs, values, credit)};
        BOOST_CHECK_GE(fee, COIN_AGE.GetFee(size));
        BOOST_CHECK_LE(fee, MIN_RELAY.GetFee(size));
        BOOST_CHECK_GE(fee, MIN_RELAY.GetFee(size) - credit);
        BOOST_CHECK_GE(fee, Fee(inputs, values, credit + 1));
    }
}

BOOST_AUTO_TEST_CASE(no_discount_without_a_lower_rate)
{
    const std::vector<CTxOut> vout{Outputs({COIN, COIN})};
    BOOST_CHECK_EQUAL(GetMinRelayFee(MIN_RELAY, MIN_RELAY, 226, vout, MAX_MONEY), 22'600);
    BOOST_CHECK_EQUAL(GetMinRelayFee(COIN_AGE, MIN_RELAY, 226, vout, MAX_MONEY), 226);
    BOOST_CHECK_EQUAL(GetMinRelayFee(CFeeRate{0}, CFeeRate{0}, 226, vout, MAX_MONEY), 0);
    BOOST_CHECK_EQUAL(GetMinRelayFee(MIN_RELAY, CFeeRate{0}, 226, vout, MAX_MONEY), 0);
}

BOOST_AUTO_TEST_CASE(coinjoin_collateral_shape)
{
    CCoinsView base;
    CCoinsViewCache view{&base};
    const auto coin = [&](CAmount value) {
        const COutPoint outpoint{Txid::FromUint256(InsecureRand256()), 0};
        view.AddCoin(outpoint, Coin{CTxOut{value, CScript{}}, /*nHeightIn=*/1, /*fCoinBaseIn=*/false},
                     /*possible_overwrite=*/false);
        return CTxIn{outpoint};
    };
    const CScript p2pkh{GetScriptForDestination(PKHash{})};
    const CScript burn{CScript{} << OP_RETURN};
    const CAmount fee{COINJOIN_COLLATERAL_FEE};
    const CAmount max_value{MAX_COINJOIN_COLLATERAL_VALUE};

    const auto is_collateral = [&](const std::vector<CTxIn>& vin, const std::vector<CTxOut>& vout,
                                   uint16_t type = TRANSACTION_NORMAL) {
        CMutableTransaction tx;
        tx.vin = vin;
        tx.vout = vout;
        if (type != TRANSACTION_NORMAL) {
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = type;
        }
        return IsCoinJoinCollateral(CTransaction{tx}, view);
    };

    BOOST_CHECK(is_collateral({coin(max_value)}, {{max_value - fee, p2pkh}}));
    BOOST_CHECK(is_collateral({coin(2 * fee)}, {{fee, p2pkh}}));
    BOOST_CHECK(is_collateral({coin(fee)}, {{0, burn}}));
    BOOST_CHECK(is_collateral({coin(max_value)}, {{0, burn}}));

    BOOST_CHECK(!is_collateral({coin(max_value)}, {{max_value - fee + 1, p2pkh}}));
    BOOST_CHECK(!is_collateral({coin(max_value + 1)}, {{max_value + 1 - fee, p2pkh}}));
    BOOST_CHECK(!is_collateral({coin(fee - 1)}, {{0, burn}}));
    BOOST_CHECK(!is_collateral({coin(max_value)}, {{max_value - fee, GetScriptForDestination(ScriptHash{})}}));
    BOOST_CHECK(!is_collateral({coin(max_value)}, {{fee, p2pkh}, {fee, p2pkh}}));
    BOOST_CHECK(!is_collateral({coin(fee), coin(fee)}, {{fee, p2pkh}}));
    BOOST_CHECK(!is_collateral({coin(max_value)}, {}));
    BOOST_CHECK(!is_collateral({}, {{0, burn}}));
    BOOST_CHECK(!is_collateral({coin(max_value)}, {{max_value - fee, p2pkh}}, TRANSACTION_ASSET_LOCK));
    BOOST_CHECK(!is_collateral({CTxIn{COutPoint{Txid::FromUint256(InsecureRand256()), 0}}}, {{0, burn}}));
}

BOOST_AUTO_TEST_SUITE_END()
