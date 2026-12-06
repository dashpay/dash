// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/blocksize.h>

#include <serialize.h>

#include <algorithm>
#include <cassert>
#include <limits>

#ifndef __SIZEOF_INT128__
#include <arith_uint256.h>
#endif

namespace Consensus {

static_assert(AdaptiveBlockSizeParams::MAX_CEILING_BYTES + 4'000'000 + 1'048'576 <= MAX_SIZE);

namespace {

//! x * y / z, rounded down. The callers' operands keep the result within 64 bits.
uint64_t MulDiv(uint64_t x, uint64_t y, uint64_t z)
{
    assert(z != 0);
#ifdef __SIZEOF_INT128__
    const unsigned __int128 result{static_cast<unsigned __int128>(x) * y / z};
    assert(result <= std::numeric_limits<uint64_t>::max());
    return static_cast<uint64_t>(result);
#else
    arith_uint256 result{x};
    result *= arith_uint256{y};
    result /= arith_uint256{z};
    assert(result <= arith_uint256{std::numeric_limits<uint64_t>::max()});
    return result.GetLow64();
#endif
}

} // namespace

bool AdaptiveBlockSizeParams::IsValid() const
{
    if (zeta <= ZETA_DENOMINATOR || zeta > 2 * ZETA_DENOMINATOR) return false;
    if (gamma_reciprocal == 0 || theta_reciprocal == 0) return false;
    if (delta > 32) return false;
    if (control_floor == 0 || buffer_floor == 0) return false;
    if (ceiling > (MAX_CEILING_BYTES << FRAC_BITS)) return false;
    if (ceiling < control_floor + buffer_floor) return false;
    // A value whose smallest step rounds to nothing never moves. The buffer has to decay, and
    // the control value has to rise from the floor under the largest block a miner builds: one
    // that leaves room for a header and a coinbase.
    if (theta_reciprocal > buffer_floor) return false;
    // (Leaving the ceiling aside: one at the floor is a limit that is meant not to move.)
    AdaptiveBlockSizeParams unbounded{*this};
    unbounded.ceiling = MAX_CEILING_BYTES << FRAC_BITS;
    const BlockSizeState initial{InitialBlockSizeState(unbounded)};
    if (BlockSizeLimit(initial) <= FULL_BLOCK_MARGIN) return false;
    if (NextBlockSizeState(unbounded, initial, BlockSizeLimit(initial) - FULL_BLOCK_MARGIN).control <= control_floor) return false;
    return true;
}

BlockSizeState InitialBlockSizeState(const AdaptiveBlockSizeParams& params)
{
    return {params.control_floor, params.buffer_floor};
}

BlockSizeState NextBlockSizeState(const AdaptiveBlockSizeParams& params, const BlockSizeState& state,
                                  uint64_t counted_size)
{
    constexpr uint64_t ZETA_DENOMINATOR{AdaptiveBlockSizeParams::ZETA_DENOMINATOR};
    constexpr unsigned int FRAC_BITS{AdaptiveBlockSizeParams::FRAC_BITS};

    const uint64_t sum{state.control + state.buffer};
    const uint64_t size{counted_size > (sum >> FRAC_BITS) ? sum : counted_size << FRAC_BITS};
    const uint64_t amplified{MulDiv(params.zeta, size, ZETA_DENOMINATOR)};
    const uint64_t decay{state.buffer / params.theta_reciprocal};

    BlockSizeState next;
    if (amplified > state.control) {
        const uint64_t to_add{amplified - state.control};
        const uint64_t add_max{MulDiv(params.zeta, sum, ZETA_DENOMINATOR) - state.control};
        const uint64_t scaling{MulDiv(MulDiv(params.zeta, state.buffer, ZETA_DENOMINATOR), to_add, add_max)};
        next.control = state.control + (to_add - scaling) / params.gamma_reciprocal;
        next.buffer = state.buffer - decay + (next.control - state.control) * params.delta;
    } else {
        next.control = std::max(state.control - (state.control - amplified) / params.gamma_reciprocal,
                                params.control_floor);
        next.buffer = state.buffer - decay;
    }
    next.control = std::min(next.control, params.ceiling - params.buffer_floor);
    next.buffer = std::min(std::max(next.buffer, params.buffer_floor), params.ceiling - next.control);
    return next;
}

} // namespace Consensus
