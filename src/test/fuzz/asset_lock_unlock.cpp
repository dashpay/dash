// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <evo/assetlocktx.h>
#include <evo/creditpool.h>
#include <evo/specialtx.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/ranges_set.h>

#include <cassert>
#include <cstdint>
#include <functional>
#include <ios>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <stddef.h>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

void initialize_asset_lock_unlock() { SelectParams(ChainType::REGTEST); }

CScript ConsumeRandomScript(FuzzedDataProvider& fuzzed_data_provider, size_t max_size = 64)
{
    const auto raw = fuzzed_data_provider.ConsumeBytes<uint8_t>(
        fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, max_size));
    return CScript(raw.begin(), raw.end());
}

CScript ConsumeP2PKHScript(FuzzedDataProvider& fuzzed_data_provider)
{
    auto key_hash = fuzzed_data_provider.ConsumeBytes<uint8_t>(20);
    key_hash.resize(20);
    return CScript() << OP_DUP << OP_HASH160 << key_hash << OP_EQUALVERIFY << OP_CHECKSIG;
}

CScript ConsumeP2SHScript(FuzzedDataProvider& fuzzed_data_provider)
{
    auto script_hash = fuzzed_data_provider.ConsumeBytes<uint8_t>(20);
    script_hash.resize(20);
    return CScript() << OP_HASH160 << script_hash << OP_EQUAL;
}

CAmount ConsumeAmount(FuzzedDataProvider& fuzzed_data_provider)
{
    return fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(-1, MAX_MONEY + 1);
}

CTransactionRef MakeStructuredAssetLockTx(FuzzedDataProvider& fuzzed_data_provider, bool force_valid)
{
    CMutableTransaction mtx;
    mtx.nVersion = force_valid ? 3 : fuzzed_data_provider.ConsumeIntegralInRange<int16_t>(0, 4);
    mtx.nType = force_valid ? static_cast<uint16_t>(TRANSACTION_ASSET_LOCK)
                            : fuzzed_data_provider.ConsumeIntegralInRange<uint16_t>(0, 12);

    const size_t num_credits = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(force_valid ? 1 : 0, 5);
    std::vector<CTxOut> credit_outputs;
    credit_outputs.reserve(num_credits);
    CAmount total_credit{0};
    for (size_t i = 0; i < num_credits; ++i) {
        CAmount amt = force_valid ? fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(1, 10 * COIN)
                                  : ConsumeAmount(fuzzed_data_provider);
        CScript spk;
        if (force_valid) {
            spk = fuzzed_data_provider.ConsumeBool() ? ConsumeP2PKHScript(fuzzed_data_provider)
                                                     : ConsumeP2SHScript(fuzzed_data_provider);
        } else {
            switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 2)) {
            case 0:
                spk = ConsumeP2PKHScript(fuzzed_data_provider);
                break;
            case 1:
                spk = ConsumeP2SHScript(fuzzed_data_provider);
                break;
            default:
                spk = ConsumeRandomScript(fuzzed_data_provider);
                break;
            }
        }
        credit_outputs.emplace_back(amt, spk);
        if (amt > 0 && total_credit <= MAX_MONEY - amt) {
            total_credit += amt;
        }
    }

    const uint8_t payload_ver = force_valid ? CAssetLockPayload::CURRENT_VERSION
                                            : fuzzed_data_provider.ConsumeIntegralInRange<uint8_t>(0, 4);
    if (!force_valid && fuzzed_data_provider.ConsumeBool()) {
        mtx.vExtraPayload = fuzzed_data_provider.ConsumeBytes<uint8_t>(
            fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 256));
    } else {
        SetTxPayload(mtx, CAssetLockPayload{credit_outputs, payload_ver});
    }

    // OP_RETURN output locking the credit amount
    if (force_valid || fuzzed_data_provider.ConsumeBool()) {
        const CAmount burn_amt = (force_valid || fuzzed_data_provider.ConsumeBool())
                                     ? total_credit
                                     : ConsumeAmount(fuzzed_data_provider);
        CScript op_ret = CScript() << OP_RETURN << std::vector<uint8_t>{};
        if (!force_valid && fuzzed_data_provider.ConsumeBool()) {
            op_ret = CScript() << OP_RETURN << fuzzed_data_provider.ConsumeBytes<uint8_t>(4);
        }
        mtx.vout.emplace_back(burn_amt, op_ret);
    }
    if (!force_valid && fuzzed_data_provider.ConsumeBool()) {
        const CAmount extra_amt = ConsumeAmount(fuzzed_data_provider);
        const CScript extra_script = ConsumeRandomScript(fuzzed_data_provider);
        mtx.vout.emplace_back(extra_amt, extra_script);
    }

    return MakeTransactionRef(std::move(mtx));
}

CTransactionRef MakeStructuredAssetUnlockTx(FuzzedDataProvider& fuzzed_data_provider, uint64_t unlock_index)
{
    CMutableTransaction mtx;
    mtx.nVersion = 3;
    mtx.nType = TRANSACTION_ASSET_UNLOCK;

    const size_t num_outs = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 4);
    for (size_t i = 0; i < num_outs; ++i) {
        const CAmount amt = fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(1, 10 * COIN);
        mtx.vout.emplace_back(amt, ConsumeP2PKHScript(fuzzed_data_provider));
    }

    const uint32_t fee = fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, COIN);
    const uint32_t req_height = fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(1, 1000);
    const uint256 quorum_hash = ConsumeUInt256(fuzzed_data_provider);
    CBLSSignature sig;
    CAssetUnlockPayload payload(CAssetUnlockPayload::CURRENT_VERSION, unlock_index, fee, req_height, quorum_hash, sig);
    SetTxPayload(mtx, payload);
    return MakeTransactionRef(std::move(mtx));
}

} // namespace

FUZZ_TARGET(asset_lock_tx, .init = initialize_asset_lock_unlock)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    const auto tx = MakeStructuredAssetLockTx(fuzzed_data_provider, /*force_valid=*/false);
    TxValidationState state;
    const bool valid = CheckAssetLockTx(*tx, state);
    if (valid) {
        assert(state.IsValid());
        const auto payload = GetTxPayload<CAssetLockPayload>(*tx);
        assert(payload.has_value());
        (void)payload->ToString();
    } else {
        assert(state.IsInvalid());
    }
}

FUZZ_TARGET(asset_lock_tx_raw, .init = initialize_asset_lock_unlock)
{
    DataStream ds{buffer};
    CMutableTransaction mtx;
    try {
        ds >> mtx;
    } catch (const std::ios_base::failure&) {
        return;
    }
    const CTransaction tx(mtx);
    TxValidationState state;
    (void)CheckAssetLockTx(tx, state);
}

FUZZ_TARGET(asset_unlock_fee, .init = initialize_asset_lock_unlock)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    const auto raw = fuzzed_data_provider.ConsumeRemainingBytes<uint8_t>();
    DataStream ds{raw};
    CAssetUnlockPayload payload;
    try {
        ds >> payload;
    } catch (const std::ios_base::failure&) {
        return;
    }
    (void)payload.getVersion();
    (void)payload.getIndex();
    (void)payload.getFee();
    (void)payload.getRequestedHeight();
    (void)payload.getHeightToExpiry();
    (void)payload.getQuorumHash();
    (void)payload.ToString();
}

FUZZ_TARGET(credit_pool_diff_state_machine, .init = initialize_asset_lock_unlock)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    CCreditPool starter;
    starter.locked = fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(0, 100000 * COIN);
    starter.currentLimit = fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(0, starter.locked);
    starter.latelyUnlocked = fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(0, starter.currentLimit);
    const size_t initial_indices = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 16);
    for (size_t i = 0; i < initial_indices; ++i) {
        (void)starter.indexes.Add(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(0, 64));
    }

    CBlockIndex prev_index;
    prev_index.nHeight = fuzzed_data_provider.ConsumeIntegralInRange<int>(1, 100000);
    const CAmount block_subsidy = fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(0, 500 * COIN);

    CCreditPoolDiff diff(starter, &prev_index, Params().GetConsensus(), block_subsidy);

    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 24)
    {
        switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 3)) {
        case 0: {
            // Valid Asset Lock transaction (non-negative output values, as enforced by CheckTransaction)
            const auto tx = MakeStructuredAssetLockTx(fuzzed_data_provider, /*force_valid=*/true);
            TxValidationState state;
            std::optional<uint64_t> inserted_idx;
            (void)diff.ProcessLockUnlockTransaction(*tx, state, &inserted_idx);
            assert(!inserted_idx.has_value());
            break;
        }
        case 1: {
            // Structured Asset Unlock transaction with index reuse / limit pressure
            const uint64_t idx = fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(0, 64);
            const auto tx = MakeStructuredAssetUnlockTx(fuzzed_data_provider, idx);
            TxValidationState state;
            std::optional<uint64_t> inserted_idx;
            const bool ok = diff.ProcessLockUnlockTransaction(*tx, state, &inserted_idx);
            if (ok) {
                assert(inserted_idx.has_value() && *inserted_idx == idx);
                // Replaying the same unlock index in the same block must fail
                TxValidationState dup_state;
                const bool dup_ok = diff.ProcessLockUnlockTransaction(*tx, dup_state);
                assert(!dup_ok);
            }
            break;
        }
        case 2: {
            // Atomic package processing (mix of locks + unlocks)
            const size_t pkg_len = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 4);
            std::vector<CTransactionRef> pkg;
            pkg.reserve(pkg_len);
            for (size_t i = 0; i < pkg_len; ++i) {
                if (fuzzed_data_provider.ConsumeBool()) {
                    pkg.push_back(MakeStructuredAssetLockTx(fuzzed_data_provider, true));
                } else {
                    pkg.push_back(
                        MakeStructuredAssetUnlockTx(fuzzed_data_provider,
                                                    fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(0, 64)));
                }
            }
            TxValidationState state;
            (void)diff.ProcessLockUnlockTransactions(pkg, state);
            break;
        }
        case 3: {
            // Query total locked balance (may throw on overflow)
            try {
                const CAmount total = diff.GetTotalLocked();
                assert(total >= 0);
            } catch (const std::runtime_error&) {
            }
            (void)diff.ToString();
            break;
        }
        }
    }
}

FUZZ_TARGET(ranges_set)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    // Compare CRangesSet against std::set<uint64_t> across dense, sparse, and UINT64_MAX boundary values
    CRangesSet ranges;
    std::set<uint64_t> oracle;

    const auto pick_val = [&]() -> uint64_t {
        switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 3)) {
        case 0:
            return fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(0, 64);
        case 1:
            return std::numeric_limits<uint64_t>::max() - fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(0, 16);
        case 2:
            return fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1000, 1064);
        default:
            return fuzzed_data_provider.ConsumeIntegral<uint64_t>();
        }
    };

    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 128)
    {
        switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 4)) {
        case 0: {
            const uint64_t v = pick_val();
            const bool ok = ranges.Add(v);
            const bool oracle_ok = oracle.insert(v).second;
            assert(ok == oracle_ok);
            assert(ranges.Contains(v));
            break;
        }
        case 1: {
            const uint64_t v = pick_val();
            const bool ok = ranges.Remove(v);
            const bool oracle_ok = oracle.erase(v) > 0;
            assert(ok == oracle_ok);
            assert(!ranges.Contains(v));
            break;
        }
        case 2: {
            const uint64_t v = pick_val();
            assert(ranges.Contains(v) == (oracle.count(v) > 0));
            break;
        }
        case 3: {
            assert(ranges.IsEmpty() == oracle.empty());
            assert(ranges.Size() == oracle.size());
            break;
        }
        case 4: {
            // Canonical serialization roundtrip
            DataStream ds{};
            ds << ranges;
            CRangesSet decoded;
            ds >> decoded;
            assert(decoded.Size() == oracle.size());
            assert(decoded.RangeCount() == ranges.RangeCount());
            for (uint64_t v : oracle) {
                assert(decoded.Contains(v));
            }
            break;
        }
        }
    }

    // Also fuzz untrusted UnserializeBounded
    if (fuzzed_data_provider.remaining_bytes() > 0) {
        DataStream raw_ds{fuzzed_data_provider.ConsumeRemainingBytes<uint8_t>()};
        try {
            CRangesSet untrusted;
            untrusted.UnserializeBounded(raw_ds, 64);
            (void)untrusted.Size();
            (void)untrusted.IsEmpty();
        } catch (const std::ios_base::failure&) {
        }
    }
}
