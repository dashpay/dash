// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls/scheme.h>
#include <chain.h>
#include <chainparams.h>
#include <gsl/pointers.h>
#include <llmq/params.h>
#include <llmq/utils.h>
#include <span.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util_dash.h>
#include <uint256.h>
#include <util/chaintype.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

void initialize_llmq_rotation_quarters() { SelectParams(ChainType::REGTEST); }

constexpr std::array<Consensus::LLMQType, 4> WATCH_LLMQ_TYPES{
    Consensus::LLMQType::LLMQ_50_60,
    Consensus::LLMQType::LLMQ_60_75,
    Consensus::LLMQType::LLMQ_400_60,
    Consensus::LLMQType::LLMQ_100_67,
};

} // namespace

FUZZ_TARGET(llmq_rotation_quarters, .init = initialize_llmq_rotation_quarters)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    const size_t list_size = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 64);
    const size_t quorum_count = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 8);
    const size_t quarter_size = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 16);

    // Build a fuzzer-controlled eligibility mask per (quorum_idx, position)
    std::vector<std::set<size_t>> blocked(quorum_count);
    for (size_t q = 0; q < quorum_count; ++q) {
        const size_t n_blocked = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, std::min<size_t>(list_size, 8));
        for (size_t b = 0; b < n_blocked; ++b) {
            if (list_size > 0) {
                blocked[q].insert(fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, list_size - 1));
            }
        }
    }

    // 1. WalkNewQuarters -> ReplayNewQuarters exact inverse invariant
    {
        std::vector<std::set<size_t>> chosen(quorum_count);
        const auto can_add = [&](size_t q_idx, size_t pos) {
            if (q_idx >= quorum_count || pos >= list_size) return false;
            if (blocked[q_idx].count(pos) > 0 || chosen[q_idx].count(pos) > 0) return false;
            chosen[q_idx].insert(pos);
            return true;
        };

        const auto walk = llmq::utils::WalkNewQuarters(list_size, quorum_count, quarter_size, can_add);
        if (walk.has_value()) {
            assert(walk->quarters.size() == quorum_count);
            const auto replayed = llmq::utils::ReplayNewQuarters(list_size, quorum_count, quarter_size, walk->skip_list);
            assert(replayed.has_value());
            assert(*replayed == walk->quarters);

            const bool all_full = std::all_of(walk->quarters.begin(), walk->quarters.end(),
                                              [&](const auto& q) { return q.size() == quarter_size; });
            if (all_full && list_size > 0 && quorum_count > 0 && quarter_size > 0) {
                const auto legacy_skips = llmq::utils::LegacySkipListForWalk(list_size, *walk);
                (void)llmq::utils::ReplayLegacyQuarters(list_size, quorum_count, quarter_size, legacy_skips);
            }
        }
    }

    // 2. WalkLegacyQuarters -> ReplayLegacyQuarters
    {
        std::vector<size_t> used_counts(quorum_count, 0);
        for (size_t i = 0; i < quorum_count; ++i) {
            used_counts[i] = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, std::min<size_t>(list_size, 16));
        }
        std::vector<std::set<size_t>> chosen(quorum_count);
        const auto can_add = [&](size_t q_idx, size_t pos) {
            if (q_idx >= quorum_count || pos >= list_size) return false;
            if (blocked[q_idx].count(pos) > 0 || chosen[q_idx].count(pos) > 0) return false;
            chosen[q_idx].insert(pos);
            return true;
        };
        const auto legacy_walk = llmq::utils::WalkLegacyQuarters(list_size, quorum_count, quarter_size, used_counts,
                                                                 can_add);
        if (legacy_walk.has_value()) {
            assert(legacy_walk->quarters.size() == quorum_count);
            (void)llmq::utils::ReplayLegacyQuarters(list_size, quorum_count, quarter_size, legacy_walk->skip_list);
        }
    }

    // 3. Untrusted arbitrary skip_list inputs to ReplayNewQuarters and ReplayLegacyQuarters
    {
        const size_t skip_len = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 48);
        std::vector<int> hostile_skips;
        hostile_skips.reserve(skip_len);
        for (size_t i = 0; i < skip_len; ++i) {
            hostile_skips.push_back(fuzzed_data_provider.ConsumeIntegralInRange<int>(-10, 200));
        }
        (void)llmq::utils::ReplayNewQuarters(list_size, quorum_count, quarter_size, hostile_skips);
        (void)llmq::utils::ReplayLegacyQuarters(list_size, quorum_count, quarter_size, hostile_skips);
    }

    // 4. DeterministicOutboundConnection, CalcDeterministicWatchConnections, and BlsCheck
    {
        const uint256 h1 = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 32));
        const uint256 h2 = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 32));
        assert(llmq::utils::DeterministicOutboundConnection(h1, h2) ==
               llmq::utils::DeterministicOutboundConnection(h2, h1));

        uint256 qhash = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 64));
        CBlockIndex qidx;
        qidx.nHeight = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 100000);
        qidx.phashBlock = &qhash;
        const size_t member_count = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 400);
        const size_t conn_count = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 16);
        const auto conns = llmq::utils::CalcDeterministicWatchConnections(fuzzed_data_provider.PickValueInArray(
                                                                              WATCH_LLMQ_TYPES),
                                                                          &qidx, member_count, conn_count);
        assert(conns.size() <= std::min(member_count, conn_count));
        for (const size_t idx : conns) {
            assert(idx < member_count);
        }

        // BlsCheck wrapper verification (both valid and invalid)
        const CBLSSecretKey sk = MakeDeterministicBLSSecretKey(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 8));
        const uint256 msg = ConsumeUInt256(fuzzed_data_provider);
        const CBLSSignature sig = fuzzed_data_provider.ConsumeBool() ? sk.Sign(msg) : CBLSSignature{};
        llmq::utils::BlsCheck check(sig, {sk.GetPublicKey()}, msg, "fuzz", BLSScheme::Basic);
        (void)check();
    }
}
