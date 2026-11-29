// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_SNAPSHOT_TYPES_H
#define BITCOIN_EVO_SNAPSHOT_TYPES_H

#include <uint256.h>

#include <atomic>
#include <optional>
#include <string>
#include <utility>

class CBlockIndex;

namespace evo {

/** Base of the errors that describe this node's own Evo state rather than the
 *  block, transaction or peer being processed. It deliberately does not derive
 *  from std::exception, so no generic catch can turn it into consensus
 *  invalidity or a peer penalty: only the sites that catch it by name classify
 *  it. */
class LocalStateError
{
public:
    explicit LocalStateError(std::string message) : m_message{std::move(message)} {}
    virtual ~LocalStateError() = default;
    const char* what() const noexcept { return m_message.c_str(); }

private:
    std::string m_message;
};

/** Evo state carried by an assumeutxo snapshot disagrees with state derived
 *  independently. The block is not at fault. */
class SnapshotStateMismatchError : public LocalStateError
{
public:
    using LocalStateError::LocalStateError;
};

/** Where a chainstate's Evo state begins: at genesis, or at the base of the
 *  snapshot the chainstate was loaded from. At or below that base it holds only
 *  what the snapshot carried. The base height is known once the block index is
 *  loaded. */
class StateOrigin
{
public:
    explicit StateOrigin(std::optional<uint256> snapshot_base) : m_snapshot_base{std::move(snapshot_base)} {}

    bool FromSnapshot() const { return m_snapshot_base.has_value(); }
    //! The snapshot base block, if the state starts at one.
    const std::optional<uint256>& SnapshotBase() const { return m_snapshot_base; }
    void SetSnapshotBaseIndex(const CBlockIndex* index, int height)
    {
        m_base_index = index;
        m_base_height = height;
    }
    //! The index of the snapshot base block, or null for state from genesis
    //! and until the base is in the block index.
    const CBlockIndex* SnapshotBaseIndex() const { return m_base_index.load(); }
    //! The snapshot base height, or -1 for state from genesis and until the
    //! height is known.
    int SnapshotBaseHeight() const { return m_base_height.load(); }
    //! Whether the state of a block at `height` is what the snapshot carried.
    bool IsCarried(int height) const
    {
        const int base{m_base_height.load()};
        return base >= 0 && height <= base;
    }

private:
    const std::optional<uint256> m_snapshot_base;
    std::atomic<const CBlockIndex*> m_base_index{nullptr};
    std::atomic<int> m_base_height{-1};
};

//! The origin of Evo state derived from genesis.
inline const StateOrigin& GenesisOrigin()
{
    static const StateOrigin origin{std::nullopt};
    return origin;
}

} // namespace evo

/** Thrown when Evo state for a block cannot be reconstructed because the data
 *  is not on this node yet (pruned, or below an unvalidated snapshot base, or
 *  pending in another chainstate's unflushed EvoDB overlay). Distinct from the
 *  plain std::runtime_error that CDeterministicMNList::ApplyDiff raises for
 *  genuine local corruption, which must never be swallowed. Messages about a
 *  masternode list carry BLOCK_DATA_UNAVAILABLE_SUFFIX, matched by
 *  IsBlockDataUnavailableError(). */
class BlockDataUnavailableError : public evo::LocalStateError
{
public:
    using evo::LocalStateError::LocalStateError;
};

/** A block body this node has (BLOCK_HAVE_DATA) could not be read back to
 *  derive Evo state: local disk corruption or I/O failure. Like a block that
 *  ConnectTip cannot read, it stops the node; it is never the block's or a
 *  peer's fault. */
class BlockDataReadError : public evo::LocalStateError
{
public:
    using evo::LocalStateError::LocalStateError;
};

#endif // BITCOIN_EVO_SNAPSHOT_TYPES_H
