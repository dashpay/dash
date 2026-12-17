// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <coinjoin/coinjoin.h>
#include <coinjoin/common.h>
#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/time.h>

#include <cassert>
#include <cstdint>
#include <cstring>
#include <functional>
#include <ios>
#include <limits>
#include <string>
#include <vector>

namespace {
void initialize_coinjoin() { SelectParams(ChainType::REGTEST); }
} // namespace

FUZZ_TARGET(coinjoin_denominations)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    const CAmount amount = fuzzed_data_provider.ConsumeIntegral<CAmount>();
    const int denom = CoinJoin::AmountToDenomination(amount);
    if (denom > 0) {
        assert(CoinJoin::DenominationToAmount(denom) == amount);
        assert(CoinJoin::IsDenominatedAmount(amount));
        assert(CoinJoin::IsValidDenomination(denom));
    }

    const int fuzzed_denom = fuzzed_data_provider.ConsumeIntegral<int>();
    const CAmount denom_amount = CoinJoin::DenominationToAmount(fuzzed_denom);
    if (denom_amount > 0) {
        assert(CoinJoin::IsDenominatedAmount(denom_amount));
        assert(CoinJoin::AmountToDenomination(denom_amount) == fuzzed_denom);
    }

    const CAmount collateral_amount = fuzzed_data_provider.ConsumeIntegral<CAmount>();
    (void)CoinJoin::IsCollateralAmount(collateral_amount);
    (void)CoinJoin::CalculateAmountPriority(amount);
    (void)CoinJoin::CalculateAmountPriority(collateral_amount);
}

FUZZ_TARGET(coinjoin_queue)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    CCoinJoinQueue queue;
    {
        DataStream ds{fuzzed_data_provider.ConsumeRemainingBytes<uint8_t>()};
        try {
            ds >> queue;
        } catch (const std::ios_base::failure&) {
            return;
        }
    }

    (void)queue.GetHash();
    (void)queue.GetSignatureHash();
    (void)queue.ToString();

    (void)queue.IsTimeOutOfBounds();
    (void)queue.IsTimeOutOfBounds(NodeSeconds{std::chrono::seconds{0}});
    (void)queue.IsTimeOutOfBounds(NodeSeconds{std::chrono::seconds{queue.nTime}});
    const int64_t kTimeout = COINJOIN_QUEUE_TIMEOUT;
    const int64_t time_plus = (queue.nTime <= std::numeric_limits<int64_t>::max() - kTimeout)
                                  ? queue.nTime + kTimeout
                                  : std::numeric_limits<int64_t>::max();
    const int64_t time_minus = (queue.nTime >= std::numeric_limits<int64_t>::min() + kTimeout)
                                   ? queue.nTime - kTimeout
                                   : std::numeric_limits<int64_t>::min();
    (void)queue.IsTimeOutOfBounds(NodeSeconds{std::chrono::seconds{time_plus}});
    (void)queue.IsTimeOutOfBounds(NodeSeconds{std::chrono::seconds{time_minus}});
    (void)queue.IsTimeOutOfBounds(NodeSeconds{std::chrono::seconds{std::numeric_limits<int64_t>::max()}});
    (void)queue.IsTimeOutOfBounds(NodeSeconds{std::chrono::seconds{std::numeric_limits<int64_t>::min()}});
}

FUZZ_TARGET(coinjoin_broadcasttx, .init = initialize_coinjoin)
{
    DataStream ds{buffer};
    CCoinJoinBroadcastTx dstx;
    try {
        ds >> dstx;
    } catch (const std::ios_base::failure&) {
        return;
    }

    (void)dstx.IsValidStructure();
    (void)dstx.GetSignatureHash();
    (void)static_cast<bool>(dstx);
}

FUZZ_TARGET(coinjoin_entry_addscriptsig)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    CCoinJoinEntry entry;
    const size_t num_inputs = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 20);
    for (size_t i = 0; i < num_inputs; ++i) {
        CTxDSIn dsin;
        const uint256 hash = ConsumeUInt256(fuzzed_data_provider);
        dsin.prevout = COutPoint(Txid::FromUint256(hash), fuzzed_data_provider.ConsumeIntegral<uint32_t>());
        dsin.nSequence = fuzzed_data_provider.ConsumeIntegral<uint32_t>();
        dsin.fHasSig = fuzzed_data_provider.ConsumeBool();
        entry.vecTxDSIn.push_back(dsin);
    }

    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 50)
    {
        CTxIn txin;
        const uint256 hash = ConsumeUInt256(fuzzed_data_provider);
        txin.prevout = COutPoint(Txid::FromUint256(hash), fuzzed_data_provider.ConsumeIntegral<uint32_t>());
        txin.nSequence = fuzzed_data_provider.ConsumeIntegral<uint32_t>();
        const auto script_bytes = fuzzed_data_provider.ConsumeBytes<uint8_t>(
            fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 100));
        txin.scriptSig = CScript(script_bytes.begin(), script_bytes.end());
        (void)entry.AddScriptSig(txin);
    }
}

FUZZ_TARGET(coinjoin_status_update)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    const auto raw_msg = fuzzed_data_provider.ConsumeIntegral<int32_t>();
    (void)CoinJoin::GetMessageByID(static_cast<PoolMessage>(raw_msg));

    DataStream ds{fuzzed_data_provider.ConsumeRemainingBytes<uint8_t>()};
    CCoinJoinStatusUpdate status;
    try {
        ds >> status;
    } catch (const std::ios_base::failure&) {
        return;
    }
    (void)CoinJoin::GetMessageByID(status.nMessageID);
}
