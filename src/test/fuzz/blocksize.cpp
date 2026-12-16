// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/blocksize.h>
#include <consensus/validation.h>
#include <evo/cbtx.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <ios>
#include <stddef.h>
#include <string>

FUZZ_TARGET(blocksize)
{
    using Consensus::AdaptiveBlockSizeParams;
    using Consensus::BlockSizeLimit;
    using Consensus::BlockSizeState;
    using Consensus::NextBlockSizeState;

    FuzzedDataProvider provider(buffer.data(), buffer.size());
    AdaptiveBlockSizeParams params;
    params.ceiling = provider.ConsumeIntegralInRange<uint64_t>(params.FloorBytes(), AdaptiveBlockSizeParams::MAX_CEILING_BYTES)
                     << AdaptiveBlockSizeParams::FRAC_BITS;
    params.zeta = provider.ConsumeIntegralInRange<uint64_t>(AdaptiveBlockSizeParams::ZETA_DENOMINATOR + 1,
                                                            2 * AdaptiveBlockSizeParams::ZETA_DENOMINATOR);
    params.delta = provider.ConsumeIntegralInRange<uint64_t>(0, 32);
    // Every reciprocal the parameters allow: the largest for the control value depends on zeta
    params.gamma_reciprocal = 1;
    params.theta_reciprocal = provider.ConsumeIntegralInRange<uint64_t>(1, params.buffer_floor);
    assert(params.IsValid());
    uint64_t largest_gamma{1};
    for (uint64_t bit{uint64_t{1} << 27}; bit != 0; bit >>= 1) {
        params.gamma_reciprocal = largest_gamma | bit;
        if (params.IsValid()) largest_gamma |= bit;
    }
    params.gamma_reciprocal = provider.ConsumeIntegralInRange<uint64_t>(1, largest_gamma);
    assert(params.IsValid());

    BlockSizeState state{Consensus::InitialBlockSizeState(params)};
    LIMITED_WHILE(provider.remaining_bytes() > 0, 10'000)
    {
        const uint64_t limit{BlockSizeLimit(state)};
        const uint64_t counted{provider.ConsumeBool() ? provider.ConsumeIntegralInRange<uint64_t>(0, limit)
                                                      : provider.ConsumeIntegral<uint64_t>()};
        const BlockSizeState next{NextBlockSizeState(params, state, counted)};

        assert(next.control >= params.control_floor);
        assert(next.control <= params.ceiling - params.buffer_floor);
        assert(next.buffer >= params.buffer_floor);
        assert(next.control + next.buffer <= params.ceiling);
        assert(BlockSizeLimit(next) >= params.FloorBytes());
        assert(BlockSizeLimit(next) <= params.CeilingBytes());

        // A larger block never leaves a smaller limit, and every size above the limit counts the same
        const BlockSizeState smaller{
            NextBlockSizeState(params, state, provider.ConsumeIntegralInRange<uint64_t>(0, counted))};
        assert(smaller.control <= next.control);
        assert(BlockSizeLimit(smaller) <= BlockSizeLimit(next));
        if (counted > limit) assert(next == NextBlockSizeState(params, state, limit + 1));

        state = next;
    }
}

FUZZ_TARGET(cbtx_payload)
{
    DataStream stream{buffer};
    CCbTx cbtx;
    try {
        stream >> cbtx;
    } catch (const std::ios_base::failure&) {
        return;
    }
    // What was read is written back byte for byte, so the bytes alone decide what a payload is
    DataStream written{};
    written << cbtx;
    const size_t read{buffer.size() - stream.size()};
    assert(written.size() == read);
    assert(std::equal(written.begin(), written.end(), MakeByteSpan(buffer).begin()));
    if (!cbtx.HasBlockSizeState()) {
        assert(cbtx.blockSizeControl == 0 && cbtx.blockSizeBuffer == 0 && cbtx.blockSizeCounted == 0);
    }
    (void)cbtx.ToString();

    FuzzedDataProvider provider(buffer.data(), buffer.size());
    TxValidationState state;
    const auto version{static_cast<CCbTx::Version>(provider.ConsumeIntegralInRange<uint16_t>(
        static_cast<uint16_t>(CCbTx::Version::MERKLE_ROOT_MNLIST), static_cast<uint16_t>(CCbTx::Version::BLOCK_SIZE_STATE)))};
    if (CheckCbTx(cbtx, /*pindexPrev=*/nullptr, version, state)) {
        assert(cbtx.nVersion == version ||
               (version == CCbTx::Version::MERKLE_ROOT_MNLIST && cbtx.nVersion == CCbTx::Version::MERKLE_ROOT_QUORUMS));
        assert(cbtx.HasBlockSizeState() == (version == CCbTx::Version::BLOCK_SIZE_STATE));
    }
}
