// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/providertx.h>

#include <addresstype.h>
#include <arith_uint256.h>
#include <consensus/amount.h>
#include <key_io.h>
#include <script/script.h>
#include <span.h>
#include <tinyformat.h>
#include <util/strencodings.h>

#include <stddef.h>
#include <stdint.h>
#include <vector>

// Owner payout list helpers that operate purely on the serialized representation. They live in
// libbitcoin_common (rather than libbitcoin_node alongside the rest of providertx.cpp) so that
// common-layer consumers like the bloom filter can use them without pulling
// in node-only dependencies.

MasternodePayoutShares LegacyPayoutAsList(const CScript& script_payout)
{
    return {{script_payout, MasternodePayoutShare::MAX_REWARD}};
}

std::string PayoutListToString(const MasternodePayoutShares& payouts)
{
    std::string ret;
    for (const auto& payout : payouts) {
        CTxDestination dest;
        const std::string payout_str = ExtractDestination(payout.scriptPayout, dest) ? EncodeDestination(dest) : HexStr(payout.scriptPayout);
        if (!ret.empty()) ret += ",";
        ret += strprintf("%s:%d", payout_str, payout.reward);
    }
    return ret;
}

std::string PayoutListToString(const CollateralShares& shares, uint32_t early_period_blocks, CAmount early_penalty)
{
    std::string ret;
    for (const auto& share : shares) {
        CTxDestination dest;
        const std::string refund_str = ExtractDestination(share.scriptRefund, dest) ? EncodeDestination(dest)
                                                                                    : HexStr(share.scriptRefund);
        if (!ret.empty()) ret += ",";
        ret += strprintf("%s:%d", refund_str, share.amount);
    }
    return strprintf("shares(%s), earlyPeriodBlocks=%d, earlyPenalty=%d", ret, early_period_blocks, early_penalty);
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
