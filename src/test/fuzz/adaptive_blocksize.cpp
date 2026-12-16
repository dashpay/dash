// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/blocksize.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>

#include <cassert>
#include <cstdint>

FUZZ_TARGET(adaptive_blocksize)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    // 1. Test AdaptiveBlockSizeParams::IsValid() on arbitrary fuzzed parameters
    {
        Consensus::AdaptiveBlockSizeParams arbitrary;
        arbitrary.control_floor = fuzzed_data_provider.ConsumeIntegral<uint64_t>();
        arbitrary.buffer_floor = fuzzed_data_provider.ConsumeIntegral<uint64_t>();
        arbitrary.zeta = fuzzed_data_provider.ConsumeIntegral<uint64_t>();
        arbitrary.gamma_reciprocal = fuzzed_data_provider.ConsumeIntegral<uint64_t>();
        arbitrary.theta_reciprocal = fuzzed_data_provider.ConsumeIntegral<uint64_t>();
        arbitrary.delta = fuzzed_data_provider.ConsumeIntegral<uint64_t>();
        arbitrary.ceiling = fuzzed_data_provider.ConsumeIntegral<uint64_t>();
        if (arbitrary.IsValid()) {
            const auto init = Consensus::InitialBlockSizeState(arbitrary);
            const uint64_t sz = fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(0, arbitrary.CeilingBytes());
            const auto next = Consensus::NextBlockSizeState(arbitrary, init, sz);
            assert(next.control >= arbitrary.control_floor);
            assert(next.buffer >= arbitrary.buffer_floor);
            assert(next.control + next.buffer <= arbitrary.ceiling);
            const uint64_t lim = Consensus::BlockSizeLimit(next);
            assert(lim >= arbitrary.FloorBytes() && lim <= arbitrary.CeilingBytes());
            (void)Consensus::BlockSigOpsLimit(lim);
        }
    }

    // 2. Drive the default Dash AdaptiveBlockSizeParams state machine over a sequence of blocks
    const Consensus::AdaptiveBlockSizeParams params{};
    assert(params.IsValid());
    Consensus::BlockSizeState state = Consensus::InitialBlockSizeState(params);

    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 64)
    {
        const uint64_t limit = Consensus::BlockSizeLimit(state);
        assert(limit >= params.FloorBytes() && limit <= params.CeilingBytes());
        (void)Consensus::BlockSigOpsLimit(limit);

        const uint64_t counted_a = fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(0, limit);
        const uint64_t counted_b = fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(counted_a, limit);
        const auto next_a = Consensus::NextBlockSizeState(params, state, counted_a);
        const auto next_b = Consensus::NextBlockSizeState(params, state, counted_b);

        // Bounds and monotonicity invariants
        assert(next_a.control >= params.control_floor && next_a.buffer >= params.buffer_floor);
        assert(next_a.control + next_a.buffer <= params.ceiling);
        assert(next_b.control >= next_a.control);
        assert(next_b.buffer >= next_a.buffer);

        state = fuzzed_data_provider.ConsumeBool() ? next_a : next_b;
    }
}
