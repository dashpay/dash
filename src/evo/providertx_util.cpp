// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/providertx.h>

#include <addresstype.h>
#include <arith_uint256.h>
#include <base58.h>
#include <consensus/amount.h>
#include <kernel/chainparams.h>
#include <script/script.h>
#include <span.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <stddef.h>
#include <stdint.h>
#include <variant>
#include <vector>

// Owner payout list helpers that operate purely on the serialized representation. They live in
// libbitcoin_common (rather than libbitcoin_node alongside the rest of providertx.cpp) so that
// common-layer consumers like the bloom filter can use them without pulling
// in node-only dependencies.

MasternodePayoutShares LegacyPayoutAsList(const CScript& script_payout)
{
    return {{script_payout, MasternodePayoutShare::MAX_REWARD}};
}

namespace {
//! The chain parameters holding a chain's Base58 prefixes: mainnet's, or testnet's, which all test chains share
const CChainParams& Base58Params(bool is_test_chain)
{
    static const auto main_params{CChainParams::Main()};
    static const auto test_params{CChainParams::TestNet()};
    return is_test_chain ? *test_params : *main_params;
}
} // anonymous namespace

std::string EncodeBase58Address(const CTxDestination& dest, bool is_test_chain)
{
    const CChainParams& params{Base58Params(is_test_chain)};
    std::vector<unsigned char> data;
    if (const auto* id{std::get_if<PKHash>(&dest)}) {
        data = params.Base58Prefix(CChainParams::PUBKEY_ADDRESS);
        data.insert(data.end(), id->begin(), id->end());
    } else if (const auto* id{std::get_if<ScriptHash>(&dest)}) {
        data = params.Base58Prefix(CChainParams::SCRIPT_ADDRESS);
        data.insert(data.end(), id->begin(), id->end());
    } else {
        return {};
    }
    return EncodeBase58Check(data);
}

std::string WithdrawalConsentMessage(ChainType chain, const uint256& pro_tx_hash, const COutPoint& collateral,
                                     const CScript& withdrawal_script)
{
    CTxDestination dest;
    const bool has_address{ExtractDestination(withdrawal_script, dest)};
    Assume(has_address);
    return strprintf("%s is the withdrawal address of Dash masternode %s (collateral %s:%u, chain %s)",
                     EncodeBase58Address(dest, chain != ChainType::MAIN), pro_tx_hash.ToString(),
                     collateral.hash.ToString(), collateral.n, ChainTypeToString(chain));
}

std::string PayoutListToString(const MasternodePayoutShares& payouts, bool is_test_chain)
{
    std::string ret;
    for (const auto& payout : payouts) {
        CTxDestination dest;
        const std::string payout_str = ExtractDestination(payout.scriptPayout, dest)
                                           ? EncodeBase58Address(dest, is_test_chain)
                                           : HexStr(payout.scriptPayout);
        if (!ret.empty()) ret += ",";
        ret += strprintf("%s:%d", payout_str, payout.reward);
    }
    return ret;
}

CAmount ProRataFloor(const CAmount total, const CAmount weight, const CAmount weight_total)
{
    // 128-bit intermediate: total * weight overflows int64 for real-world values
    arith_uint256 v{static_cast<uint64_t>(total)};
    v *= arith_uint256{static_cast<uint64_t>(weight)};
    v /= arith_uint256{static_cast<uint64_t>(weight_total)};
    return static_cast<CAmount>(v.GetLow64());
}

std::vector<CAmount> SplitAmountByShares(const CAmount total, const CollateralShares& shares)
{
    // DIP-0026's single rounding convention, with share amounts as weights: every entry except
    // the last receives floor(total * amount / weight_total) and the last entry receives the
    // remainder, so the split always sums to total exactly.
    CAmount weight_total{0};
    for (const auto& share : shares) {
        weight_total += share.amount;
    }
    std::vector<CAmount> ret;
    ret.reserve(shares.size());
    CAmount paid{0};
    for (size_t i = 0; i < shares.size(); i++) {
        const CAmount payout{i + 1 == shares.size() ? total - paid : ProRataFloor(total, shares[i].amount, weight_total)};
        paid += payout;
        ret.push_back(payout);
    }
    return ret;
}
