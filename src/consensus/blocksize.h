// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_BLOCKSIZE_H
#define BITCOIN_CONSENSUS_BLOCKSIZE_H

#include <cstdint>

namespace Consensus {

/**
 * Parameters of the adaptive block size limit: the Adaptive Blocksize Limit Algorithm of
 * CHIP-2023-04 with Dash's block interval, sizes carried with FRAC_BITS fractional bits, and a
 * ceiling on the sum of the two state values.
 */
struct AdaptiveBlockSizeParams {
    static constexpr unsigned int FRAC_BITS{8};
    static constexpr uint64_t ZETA_DENOMINATOR{128};
    //! A block may hold limit / SIGOPS_DIVISOR signature operations, as MaxBlockSigOps() has it
    static constexpr uint64_t SIGOPS_DIVISOR{50};
    //! Largest ceiling a chain may configure, in bytes: a block at it, with the most witness data a
    //! block may carry (4 MB) and the framing of its message, must fit one serialized object
    static constexpr uint64_t MAX_CEILING_BYTES{16'000'000};
    //! What a full block does not count: the miner stops this far short of the limit
    static constexpr uint64_t FULL_BLOCK_MARGIN{2'000};

    //! Initial and lowest value of the control state
    uint64_t control_floor{uint64_t{1'000'000} << FRAC_BITS};
    //! Initial and lowest value of the buffer state
    uint64_t buffer_floor{uint64_t{1'000'000} << FRAC_BITS};
    //! Asymmetry factor times ZETA_DENOMINATOR: a block counts this much of its size
    uint64_t zeta{192};
    //! Reciprocal of the share one block has in the control state
    uint64_t gamma_reciprocal{151752};
    //! Reciprocal of the buffer's decay per block
    uint64_t theta_reciprocal{151752};
    //! How much faster the buffer grows than the control state
    uint64_t delta{10};
    //! Largest value of control + buffer
    uint64_t ceiling{uint64_t{8'000'000} << FRAC_BITS};

    [[nodiscard]] bool IsValid() const;
    [[nodiscard]] uint64_t FloorBytes() const { return (control_floor + buffer_floor) >> FRAC_BITS; }
    [[nodiscard]] uint64_t CeilingBytes() const { return ceiling >> FRAC_BITS; }
};

/** The state a block is mined under. Its limit is BlockSizeLimit(). */
struct BlockSizeState {
    uint64_t control{0};
    uint64_t buffer{0};

    friend bool operator==(const BlockSizeState& a, const BlockSizeState& b) = default;
};

/** State of the first block the rules are in force for */
BlockSizeState InitialBlockSizeState(const AdaptiveBlockSizeParams& params);

/** State of the block after one that was mined under `state` and counted `counted_size` bytes */
BlockSizeState NextBlockSizeState(const AdaptiveBlockSizeParams& params, const BlockSizeState& state,
                                  uint64_t counted_size);

/** Whether a block can be mined under `state`: every state NextBlockSizeState() returns is, and it
 *  takes no other. */
constexpr bool IsBlockSizeStateInRange(const AdaptiveBlockSizeParams& params, const BlockSizeState& state)
{
    return state.control >= params.control_floor && state.control <= params.ceiling - params.buffer_floor &&
           state.buffer >= params.buffer_floor && state.buffer <= params.ceiling - state.control;
}

/** Largest serialized size, in bytes, of a block mined under `state` */
constexpr uint64_t BlockSizeLimit(const BlockSizeState& state)
{
    return (state.control + state.buffer) >> AdaptiveBlockSizeParams::FRAC_BITS;
}

/** Counted size, in bytes, at which a block mined under `state` leaves the control state as it is:
 *  a larger block raises it, a smaller one lowers it */
constexpr uint64_t NeutralBlockSize(const AdaptiveBlockSizeParams& params, const BlockSizeState& state)
{
    return (state.control * AdaptiveBlockSizeParams::ZETA_DENOMINATOR / params.zeta) >> AdaptiveBlockSizeParams::FRAC_BITS;
}

/** Most signature operations a block of this size limit may hold */
constexpr uint64_t BlockSigOpsLimit(uint64_t size_limit) { return size_limit / AdaptiveBlockSizeParams::SIGOPS_DIVISOR; }

} // namespace Consensus

#endif // BITCOIN_CONSENSUS_BLOCKSIZE_H
