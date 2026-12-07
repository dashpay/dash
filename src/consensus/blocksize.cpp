// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/blocksize.h>

#include <util/check.h>

#include <algorithm>

namespace Consensus {

bool AdaptiveBlockSizeParams::IsValid() const
{
    if (zeta <= ZETA_DENOMINATOR || zeta > 2 * ZETA_DENOMINATOR) return false;
    if (gamma_reciprocal == 0 || theta_reciprocal == 0) return false;
    if (delta > MAX_DELTA) return false;
    if (control_floor == 0 || buffer_floor == 0) return false;
    if (ceiling > MAX_CEILING) return false;
    if (control_floor > ceiling || buffer_floor > ceiling - control_floor) return false;
    // Every value must be able to move: the buffer has to decay at its floor, and a full block
    // at the initial limit has to raise the control value. The ceiling is left aside: one at the
    // floor is a limit that is meant not to move.
    if (theta_reciprocal > buffer_floor) return false;
    AdaptiveBlockSizeParams unbounded{*this};
    unbounded.ceiling = MAX_CEILING;
    const BlockSizeState initial{InitialBlockSizeState(unbounded)};
    if (BlockSizeLimit(initial) <= FULL_BLOCK_MARGIN) return false;
    if (NextBlockSizeState(unbounded, initial, BlockSizeLimit(initial) - FULL_BLOCK_MARGIN).control <= control_floor)
        return false;
    return true;
}

BlockSizeState InitialBlockSizeState(const AdaptiveBlockSizeParams& params)
{
    return {params.control_floor, params.buffer_floor};
}

BlockSizeState NextBlockSizeState(const AdaptiveBlockSizeParams& params, const BlockSizeState& state, uint64_t counted_size)
{
    constexpr uint64_t ZETA_DENOMINATOR{AdaptiveBlockSizeParams::ZETA_DENOMINATOR};
    constexpr unsigned int FRAC_BITS{AdaptiveBlockSizeParams::FRAC_BITS};

    Assume(state.control <= params.ceiling && state.buffer <= params.ceiling - state.control);
    const uint64_t sum{state.control + state.buffer};
    const uint64_t size{counted_size > (sum >> FRAC_BITS) ? sum : counted_size << FRAC_BITS};
    const uint64_t amplified{params.zeta * size / ZETA_DENOMINATOR};
    const uint64_t decay{state.buffer / params.theta_reciprocal};

    BlockSizeState next;
    if (amplified > state.control) {
        const uint64_t to_add{amplified - state.control};
        const uint64_t add_max{params.zeta * sum / ZETA_DENOMINATOR - state.control};
        const uint64_t scaling{params.zeta * state.buffer / ZETA_DENOMINATOR * to_add / add_max};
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
