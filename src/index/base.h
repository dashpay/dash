// Copyright (c) 2017-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INDEX_BASE_H
#define BITCOIN_INDEX_BASE_H

#include <attributes.h>
#include <dbwrapper.h>
#include <interfaces/chain.h>
#include <kernel/cs_main.h>
#include <primitives/block.h>
#include <threadsafety.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/threadinterrupt.h>
#include <validationinterface.h>

#include <atomic>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>

class CBlockIndex;
class Chainstate;
namespace node {
class BlockManager;
} // namespace node

struct IndexSummary {
    std::string name;
    bool synced{false};
    int best_block_height{0};
    uint256 best_block_hash;
};

/**
 * Base class for indices of blockchain data. This implements
 * CValidationInterface and ensures blocks are indexed sequentially according
 * to their position in the active chain.
 *
 * In the presence of multiple chainstates (i.e. if a UTXO snapshot is loaded),
 * only the background "IBD" chainstate will be indexed to avoid building the
 * index out of order. When the background chainstate completes validation, the
 * index will be reinitialized and indexing will continue.
 */
class BaseIndex : public CValidationInterface
{
protected:
    /**
     * The database stores a block locator of the chain the database is synced to
     * so that the index can efficiently determine the point it last stopped at.
     * A locator is used instead of a simple hash of the chain tip because blocks
     * and block index entries may not be flushed to disk until after this database
     * is updated.
    */
    class DB : public CDBWrapper
    {
    public:
        DB(const fs::path& path, size_t n_cache_size,
           bool f_memory = false, bool f_wipe = false, bool f_obfuscate = false);

        /// Read block locator of the chain that the index is in sync with.
        /// Note, the returned locator will be empty if no record exists.
        CBlockLocator ReadBestBlock() const;

        /// Write block locator of the chain that the index is in sync with.
        void WriteBestBlock(CDBBatch& batch, const CBlockLocator& locator);

        /// The index tip that Commit() last skipped, if no commit has succeeded since. See WritesEagerly().
        std::optional<uint256> ReadUncommittedTip() const;
        void WriteUncommittedTip(CDBBatch& batch, const uint256& block_hash);
        void EraseUncommittedTip(CDBBatch& batch);
    };

private:
    [[nodiscard]] bool CheckPQOutputs(const CBlockIndex* resume) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /// Whether the index has been initialized or not.
    std::atomic<bool> m_init{false};
    /// Whether the index is in sync with the main chain. The flag is flipped
    /// from false to true once, after which point this starts processing
    /// ValidationInterface notifications to stay in sync.
    ///
    /// Note that this will latch to true *immediately* upon startup if
    /// `m_chainstate->m_chain` is empty, which will be the case upon startup
    /// with an empty datadir if, e.g., `-txindex=1` is specified.
    std::atomic<bool> m_synced{false};

    /// The last block in the chain that the index is in sync with.
    std::atomic<const CBlockIndex*> m_best_block_index{nullptr};

    std::thread m_thread_sync;
    CThreadInterrupt m_interrupt;

    /// Write the current index state (eg. chain block locator and subclass-specific items) to disk.
    /// Will skip the commit if no block has been indexed yet or if the index's best block is
    /// ahead of the chainstate's last flushed block. This avoids persisting state an unclean shutdown
    /// could not roll back from. A later call commits when the chainstate has flushed far enough.
    /// Indexes that write eagerly record a skipped tip instead, see WritesEagerly(). Returns whether it wrote the
    /// locator.
    bool Commit();

    /// Loop over disconnected blocks and call CustomRewind.
    bool Rewind(const CBlockIndex* current_tip, const CBlockIndex* new_tip);

    virtual bool AllowPrune() const = 0;

    /// Whether CustomAppend() persists a block's entries right away. Commit() can't write the locator for a tip
    /// above the last flush, so for these indexes it records that tip separately, and Init() resumes from it, or
    /// fails if the block index lost it. Otherwise a restart would resume from the older locator and never rewind the
    /// entries of blocks above it that are no longer on the active chain.
    virtual bool WritesEagerly() const { return false; }

    /// Whether readers ignore entries of blocks that aren't on the active chain, so leftover entries of blocks that
    /// left it are harmless. Init() then resumes from the locator when the block index lost the uncommitted tip,
    /// instead of failing.
    virtual bool IgnoresEntriesOffActiveChain() const { return false; }

    template <typename... Args>
    void FatalErrorf(const char* fmt, const Args&... args);

protected:
    std::unique_ptr<interfaces::Chain> m_chain;
    Chainstate* m_chainstate{nullptr};
    const std::string m_name;

    void BlockConnected(ChainstateRole role, const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override;

    void BlockDisconnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override;

    void ChainStateFlushed(ChainstateRole role, const CBlockLocator& locator) override;

    /// Initialize internal state from the database and block index.
    [[nodiscard]] virtual bool CustomInit(const std::optional<interfaces::BlockKey>& block) { return true; }

    /// Write update index entries for a newly connected block.
    [[nodiscard]] virtual bool CustomAppend(const interfaces::BlockInfo& block) { return true; }

    /// Virtual method called internally by Commit that can be overridden to atomically
    /// commit more index state.
    virtual bool CustomCommit(CDBBatch& batch) { return true; }

    /// Rewind index to an earlier chain tip during a chain reorg. The tip must
    /// be an ancestor of the current best block.
    [[nodiscard]] virtual bool CustomRewind(const interfaces::BlockKey& current_tip, const interfaces::BlockKey& new_tip) { return true; }

    /// For indexes whose CustomRewind() erases entries: if the committed locator is above new_tip on the same
    /// branch, move it to new_tip. Commit() may not write new_tip yet (it can be ahead of the last flush), but
    /// leaving the old locator above erased entries would make an unclean restart resume past them.
    void WriteRewindLocator(CDBBatch& batch, const CBlockIndex* new_tip) const;

    /// The block Init() resumes from, given the block of the committed locator: the uncommitted tip if the block
    /// index has it above that block (see WritesEagerly()), otherwise the locator block itself.
    const CBlockIndex* ResumeBlock(const node::BlockManager& blockman, const CBlockIndex* locator_block) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /// For indexes that erase per block in CustomRewind(): walk from current_tip down to new_tip and write each
    /// block's erasures, filled in by rewind_block, in one batch with WriteRewindLocator() for its parent. A rewind
    /// interrupted between blocks then never leaves the committed locator above erased entries.
    [[nodiscard]] bool RewindBlockByBlock(const CBlockIndex* current_tip, const CBlockIndex* new_tip,
                                          const std::function<bool(const CBlockIndex* pindex, CDBBatch& batch)>& rewind_block);

    /// Whether the index files outputs and spends under post-quantum addresses.
    virtual bool IndexesPQOutputs() const { return false; }

    /// The height from which post-quantum outputs are active on the chain of block, if they are for it. False where
    /// this node lacks what decides it.
    [[nodiscard]] bool PQActiveSinceFor(const CBlockIndex* block, std::optional<int>& active_since) const;

    virtual DB& GetDB() const = 0;

    /// Update the internal best block index as well as the prune lock.
    void SetBestBlockIndex(const CBlockIndex* block);

public:
    BaseIndex(std::unique_ptr<interfaces::Chain> chain, std::string name);
    /// Destructor interrupts sync thread if running and blocks until it exits.
    virtual ~BaseIndex();

    /// Get the name of the index for display in logs.
    const std::string& GetName() const LIFETIMEBOUND { return m_name; }

    /// Blocks the current thread until the index is caught up to the current
    /// state of the block chain. This only blocks if the index has gotten in
    /// sync once and only needs to process blocks in the ValidationInterface
    /// queue. If the index is catching up from far behind, this method does
    /// not block and immediately returns false.
    bool BlockUntilSyncedToCurrentChain() const LOCKS_EXCLUDED(::cs_main);

    void Interrupt();

    /// Initializes the sync state and registers the instance to the
    /// validation interface so that it stays in sync with blockchain updates.
    [[nodiscard]] bool Init();

    /// Starts the initial sync process on a background thread.
    [[nodiscard]] bool StartBackgroundSync();

    /// Sync the index with the block index starting from the current best block.
    /// Intended to be run in its own thread, m_thread_sync, and can be
    /// interrupted with m_interrupt. Once the index gets in sync, the m_synced
    /// flag is set and the BlockConnected ValidationInterface callback takes
    /// over and the sync thread exits.
    void Sync();

    /// Stops the instance from staying in sync with blockchain updates.
    void Stop();

    /// Get a summary of the index and its state.
    IndexSummary GetSummary() const;
};

#endif // BITCOIN_INDEX_BASE_H
