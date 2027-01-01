// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/blockstorage.h>

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/blocksize.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <flatfile.h>
#include <hash.h>
#include <index/addressindex_types.h>
#include <index/spentindex_types.h>
#include <index/timestampindex_types.h>
#include <kernel/chain.h>
#include <kernel/chainparams.h>
#include <kernel/messagestartchars.h>
#include <kernel/notifications_interface.h>
#include <logging.h>
#include <pow.h>
#include <random.h>
#include <streams.h>
#include <sync.h>
#include <txdb.h>
#include <undo.h>
#include <util/batchpriority.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/obfuscation.h>
#include <util/signalinterrupt.h>
#include <util/translation.h>
#include <util/zstd.h>
#include <validation.h>
#include <walletinitinterface.h>

#include <map>
#include <optional>
#include <ranges>
#include <tuple>
#include <unordered_map>
#include <utility>

namespace kernel {
static constexpr uint8_t DB_BLOCK_FILES{'f'};
static constexpr uint8_t DB_BLOCK_INDEX{'b'};
static constexpr uint8_t DB_FLAG{'F'};
static constexpr uint8_t DB_REINDEX_FLAG{'R'};
static constexpr uint8_t DB_LAST_BLOCK{'l'};
static constexpr uint8_t DB_BEST_BLOCK{'B'};
// Keys used in previous version that might still be found in the DB:
// BlockTreeDB::DB_TXINDEX_BLOCK{'T'};
// BlockTreeDB::DB_TXINDEX{'t'}
// BlockTreeDB::ReadFlag("txindex")

// Old synchronous index keys (deprecated):
static constexpr uint8_t DB_ADDRESSINDEX{'a'};
static constexpr uint8_t DB_ADDRESSUNSPENTINDEX{'u'};
static constexpr uint8_t DB_SPENTINDEX{'p'};
static constexpr uint8_t DB_TIMESTAMPINDEX{'s'};

bool BlockTreeDB::ReadBlockFileInfo(int nFile, CBlockFileInfo& info)
{
    return Read(std::make_pair(DB_BLOCK_FILES, nFile), info);
}

bool BlockTreeDB::WriteReindexing(bool fReindexing)
{
    if (fReindexing) {
        return Write(DB_REINDEX_FLAG, uint8_t{'1'});
    } else {
        return Erase(DB_REINDEX_FLAG);
    }
}

void BlockTreeDB::ReadReindexing(bool& fReindexing)
{
    fReindexing = Exists(DB_REINDEX_FLAG);
}

bool BlockTreeDB::ReadLastBlockFile(int& nFile)
{
    return Read(DB_LAST_BLOCK, nFile);
}

bool BlockTreeDB::WriteBatchSync(const std::vector<std::pair<int, const CBlockFileInfo*>>& fileInfo, int nLastFile, const std::vector<const CBlockIndex*>& blockinfo)
{
    CDBBatch batch(*this);
    for (const auto& [file, info] : fileInfo) {
        batch.Write(std::make_pair(DB_BLOCK_FILES, file), *info);
    }
    batch.Write(DB_LAST_BLOCK, nLastFile);
    for (const CBlockIndex* bi : blockinfo) {
        batch.Write(std::make_pair(DB_BLOCK_INDEX, bi->GetBlockHash()), CDiskBlockIndex{bi});
    }
    return WriteBatch(batch, true);
}

bool BlockTreeDB::WriteFlag(const std::string& name, bool fValue)
{
    return Write(std::make_pair(DB_FLAG, name), fValue ? uint8_t{'1'} : uint8_t{'0'});
}

bool BlockTreeDB::ReadFlag(const std::string& name, bool& fValue)
{
    uint8_t ch;
    if (!Read(std::make_pair(DB_FLAG, name), ch)) {
        return false;
    }
    fValue = ch == uint8_t{'1'};
    return true;
}

bool BlockTreeDB::LoadBlockIndexGuts(const Consensus::Params& consensusParams, std::function<CBlockIndex*(const uint256&)> insertBlockIndex, const util::SignalInterrupt& interrupt)
{
    AssertLockHeld(::cs_main);
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(std::make_pair(DB_BLOCK_INDEX, uint256()));

    // Load m_block_index
    while (pcursor->Valid()) {
        if (interrupt) return false;
        std::pair<uint8_t, uint256> key;
        if (pcursor->GetKey(key) && key.first == DB_BLOCK_INDEX) {
            CDiskBlockIndex diskindex;
            if (pcursor->GetValue(diskindex)) {
                // Construct block index object
                CBlockIndex* pindexNew = insertBlockIndex(diskindex.ConstructBlockHash());
                pindexNew->pprev          = insertBlockIndex(diskindex.hashPrev);
                pindexNew->nHeight        = diskindex.nHeight;
                pindexNew->nFile          = diskindex.nFile;
                pindexNew->nDataPos       = diskindex.nDataPos;
                pindexNew->nUndoPos       = diskindex.nUndoPos;
                pindexNew->nWitnessPos    = diskindex.nWitnessPos;
                pindexNew->nVersion       = diskindex.nVersion;
                pindexNew->hashMerkleRoot = diskindex.hashMerkleRoot;
                pindexNew->nTime          = diskindex.nTime;
                pindexNew->nBits          = diskindex.nBits;
                pindexNew->nNonce         = diskindex.nNonce;
                pindexNew->nStatus        = diskindex.nStatus;
                pindexNew->nTx            = diskindex.nTx;

                if (!CheckProofOfWork(pindexNew->GetBlockHash(), pindexNew->nBits, consensusParams)) {
                    LogError("%s: CheckProofOfWork failed: %s\n", __func__, pindexNew->ToString());
                    return false;
                }

                pcursor->Next();
            } else {
                LogError("%s: failed to read value\n", __func__);
                return false;
            }
        } else {
            break;
        }
    }

    return true;
}

/**
 * Template helper to migrate a single index type from the old block index database
 * to a new async index database.
 *
 * @tparam DbKey         The key prefix byte for this index type
 * @tparam KeyType       The index key struct type
 * @tparam ValueType     The index value type
 * @param source_db      The old database to migrate from (BlockTreeDB)
 * @param target_db      The new database to migrate to, or nullptr to discard
 *                       source entries without copying them (for stale legacy data)
 * @param index_name     Human-readable name for logging
 * @param batch_size     Maximum batch size before flushing
 * @param interrupt      Interrupt checked before each batch to abort a long-running migration
 * @return               Number of source entries processed, -1 on error,
 *                       or -2 if shutdown was requested mid-migration
 */
template <uint8_t DbKey, typename KeyType, typename ValueType>
static int64_t MigrateIndex(BlockTreeDB& source_db, CDBWrapper* target_db,
                            const char* index_name, size_t batch_size, const util::SignalInterrupt& interrupt)
{
    using KeyPair = std::pair<uint8_t, KeyType>;

    size_t count = 0;
    std::optional<CDBBatch> new_batch;
    if (target_db) new_batch.emplace(*target_db);
    CDBBatch erase_batch(source_db);

    KeyPair start = std::make_pair(DbKey, KeyType());
    KeyPair key;
    ValueType value;

    // Compact after erasing this much data to reclaim disk space
    const size_t compact_threshold = 256 << 20; // 256 MiB
    size_t erased_since_compact = 0;

    std::unique_ptr<CDBIterator> pcursor(source_db.NewIterator());
    pcursor->Seek(start);

    while (pcursor->Valid()) {
        // Allow the user to abort a long-running migration without leaving
        // the source/target DBs in a half-applied state.
        if (interrupt) {
            LogPrintf("Shutdown requested during %s migration, aborting before next batch\n", index_name);
            return -2;
        }
        if (pcursor->GetKey(key) && key.first == DbKey) {
            if (target_db) {
                if (!pcursor->GetValue(value)) {
                    LogPrintf("Failed to read %s value\n", index_name);
                    return -1;
                }
                new_batch->Write(key, value);
            }
            erase_batch.Erase(key);
            count++;
            pcursor->Next();

            const size_t estimated = new_batch ? new_batch->SizeEstimate() : erase_batch.SizeEstimate();
            if (estimated > batch_size) {
                LogPrintf("Processing partial batch of %s entries (%.2f MiB, %d entries)...\n",
                         index_name, estimated * (1.0 / 1048576.0), count);
                erased_since_compact += erase_batch.SizeEstimate();
                // Sync target writes before erasing source so a crash cannot leave
                // entries erased from source without durably reaching target.
                if (target_db && !target_db->WriteBatch(*new_batch, /*fSync=*/true)) {
                    LogPrintf("Failed to write %s batch to new database\n", index_name);
                    return -1;
                }
                if (!source_db.WriteBatch(erase_batch)) {
                    LogPrintf("Failed to erase old %s data\n", index_name);
                    return -1;
                }
                if (new_batch) new_batch->Clear();
                erase_batch.Clear();

                // Compact periodically to reclaim disk space
                if (erased_since_compact >= compact_threshold) {
                    // Close iterator before compaction so LevelDB can delete old SST files
                    pcursor.reset();
                    source_db.CompactRange(start, key);
                    erased_since_compact = 0;

                    // Reopen iterator - seek to start finds next unprocessed key since we erased previous ones
                    pcursor.reset(source_db.NewIterator());
                    pcursor->Seek(start);
                }
            }
        } else {
            break;
        }
    }

    // Always write final batch with sync to ensure durability
    if (target_db && !target_db->WriteBatch(*new_batch, /*fSync=*/true)) {
        LogPrintf("Failed to write final %s batch\n", index_name);
        return -1;
    }
    if (!source_db.WriteBatch(erase_batch, true)) {
        LogPrintf("Failed to erase final %s batch\n", index_name);
        return -1;
    }
    if (new_batch) new_batch->Clear();
    erase_batch.Clear();

    // Close iterator before final compaction
    pcursor.reset();

    // Compact final range if we processed any keys
    if (count > 0) {
        source_db.CompactRange(start, key);
    }

    return static_cast<int64_t>(count);
}

/**
 * Write best block locator to an index database.
 * Note: Source database compaction is done incrementally in MigrateIndex.
 */
static bool FinalizeMigration(CDBWrapper& target_db, const uint256& best_block_hash,
                              const char* index_name)
{
    if (!best_block_hash.IsNull()) {
        CBlockLocator locator;
        locator.vHave.push_back(best_block_hash);
        CDBBatch best_block_batch(target_db);
        best_block_batch.Write(DB_BEST_BLOCK, locator);
        if (!target_db.WriteBatch(best_block_batch, true)) {
            LogError("%s: Failed to write best block for %s\n", __func__, index_name);
            return false;
        }
        LogPrintf("Set %s best block to %s\n", index_name, best_block_hash.ToString());
    }

    return true;
}

// Returns true if the target index database holds migrated entries but no best-block
// locator yet, i.e. a migration copied data that was never finalized. Used to guard
// FinalizeMigration so we don't regress an already-advanced locator (e.g. left by
// ThreadSync after a previous successful migration), and so we never stamp the chain
// tip onto an empty target (e.g. index directories deleted after an earlier migration
// already moved the legacy entries), which would report an empty index as synced.
static bool TargetNeedsLocator(CDBWrapper& target_db)
{
    CBlockLocator existing;
    if (target_db.Read(DB_BEST_BLOCK, existing) && !existing.IsNull()) return false;
    return !target_db.IsEmpty();
}

bool BlockTreeDB::MigrateOldIndexData(const fs::path& data_dir, const IndexMigrationOptions& options, const util::SignalInterrupt& interrupt)
{
    // Migrate old synchronous index data that was stored in the block index database
    // to new async indexes in separate databases under indexes/{timestampindex,spentindex,addressindex}/
    // This preserves existing index data so users don't need to rebuild.
    // Indexes are migrated independently since they can be enabled individually.

    // Only migrate indexes that are actually enabled
    const bool fTimestampIndex = options.timestamp_index;
    const bool fSpentIndex = options.spent_index;
    const bool fAddressIndex = options.address_index;

    // The flags read below say whether the legacy rows still cover the chain tip. Nothing
    // maintains those rows any more, so a disabled index falls behind from this run on:
    // record that now, or a later run that enables the index would adopt the stale rows.
    if (!fTimestampIndex) WriteFlag("timestampindex", false);
    if (!fSpentIndex) WriteFlag("spentindex", false);
    if (!fAddressIndex) WriteFlag("addressindex", false);

    if (!fTimestampIndex && !fSpentIndex && !fAddressIndex) {
        // No indexes enabled, skip migration entirely
        return true;
    }

    LogPrintf("Checking for old index data in block index database...\n");

    // The legacy synchronous index code persisted a flag in the block index DB whenever
    // the user changed -addressindex/-spentindex/-timestampindex, and refused to start
    // with a re-enabled index unless the user reindexed. That re-enable check is gone now,
    // so we use these flags to detect stale on-disk data: if the flag is missing or false,
    // the legacy entries don't cover the suffix of the chain that ran with the index
    // disabled, and copying them while stamping the chainstate tip as the locator would
    // mark an incomplete index as fully synced. In that case we discard the source entries
    // instead and let the new async index resync from genesis. Once an enabled index has been
    // processed its legacy entries are gone, so its flag is cleared: a later start must never
    // adopt whatever the new database then holds (for example a partial rebuild after the
    // index directory was deleted) as migrated data, and older versions see that their
    // synchronous index needs a reindex.
    bool legacy_flag = false;
    const bool addressindex_was_current   = ReadFlag("addressindex",   legacy_flag) && legacy_flag;
    const bool spentindex_was_current     = ReadFlag("spentindex",     legacy_flag) && legacy_flag;
    const bool timestampindex_was_current = ReadFlag("timestampindex", legacy_flag) && legacy_flag;

    const size_t batch_size = options.batch_size;
    size_t total_count = 0;
    const fs::path indexes_path = data_dir / "indexes";

    // Read the best block hash from coins database to set as best block for migrated indexes
    // Old synchronous indexes were updated during ConnectBlock, so they're synced to the active chain tip
    uint256 best_block_hash;
    {
        fs::path chainstate_path = data_dir / "chainstate";
        CDBWrapper coins_db{DBParams{.path = chainstate_path, .cache_bytes = 0}};
        if (!coins_db.Read(DB_BEST_BLOCK, best_block_hash)) {
            // If we can't read the best block, the indexes will resync from scratch
            LogPrintf("Warning: Could not read best block from chainstate, migrated indexes will resync\n");
            best_block_hash.SetNull();
        } else {
            LogPrintf("Migrating indexes with best block: %s\n", best_block_hash.ToString());
        }
    }

    // Returns true if migration of this index step succeeded (count >= 0); on
    // shutdown (-2) and error (-1) returns false, leaving the caller to bail
    // without finalizing — the source DB still has the un-processed remainder
    // so the next start can resume.
    auto handle_count = [](int64_t count, const char* index_name, const char* func_name,
                           bool was_current, size_t& total) -> bool {
        if (count < 0) {
            LogError("%s: Failed to migrate %s\n", func_name, index_name);
            return false;
        }
        if (count > 0) {
            LogPrintf("%s %d %s entries\n",
                      was_current ? "Migrated" : "Discarded stale", count, index_name);
            total += count;
        }
        return true;
    };

    // Migrate timestamp index (only if enabled)
    if (fTimestampIndex) {
        const fs::path db_path = indexes_path / "timestampindex";
        CDBWrapper timestamp_db{DBParams{.path = db_path, .cache_bytes = 0}};

        // Pass nullptr to discard rather than copy if legacy data is stale.
        CDBWrapper* target = timestampindex_was_current ? &timestamp_db : nullptr;
        int64_t count = MigrateIndex<DB_TIMESTAMPINDEX, CTimestampIndexKey, bool>(
            *this, target, "timestamp index", batch_size, interrupt);
        if (!handle_count(count, "timestamp index", __func__, timestampindex_was_current, total_count)) {
            return false;
        }
        // Finalize even when count==0 to recover from a previous run that crashed
        // after writing target data but before writing the locator. An empty target is
        // left without a locator, so the index rebuilds from genesis.
        if (timestampindex_was_current && TargetNeedsLocator(timestamp_db)) {
            if (!FinalizeMigration(timestamp_db, best_block_hash, "timestamp index")) {
                return false;
            }
        }
        WriteFlag("timestampindex", false);
    }

    // Migrate spent index (only if enabled)
    if (fSpentIndex) {
        const fs::path db_path = indexes_path / "spentindex";
        CDBWrapper spent_db{DBParams{.path = db_path, .cache_bytes = 0}};

        CDBWrapper* target = spentindex_was_current ? &spent_db : nullptr;
        int64_t count = MigrateIndex<DB_SPENTINDEX, CSpentIndexKey, CSpentIndexValue>(
            *this, target, "spent index", batch_size, interrupt);
        if (!handle_count(count, "spent index", __func__, spentindex_was_current, total_count)) {
            return false;
        }
        if (spentindex_was_current && TargetNeedsLocator(spent_db)) {
            if (!FinalizeMigration(spent_db, best_block_hash, "spent index")) {
                return false;
            }
        }
        WriteFlag("spentindex", false);
    }

    // Migrate address index (includes both address and unspent indexes) (only if enabled)
    if (fAddressIndex) {
        const fs::path db_path = indexes_path / "addressindex";
        CDBWrapper address_db{DBParams{.path = db_path, .cache_bytes = 0}};

        CDBWrapper* target = addressindex_was_current ? &address_db : nullptr;

        // Migrate address index (transaction history)
        int64_t address_count = MigrateIndex<DB_ADDRESSINDEX, CAddressIndexKey, CAmount>(
            *this, target, "address index", batch_size, interrupt);
        if (!handle_count(address_count, "address index", __func__, addressindex_was_current, total_count)) {
            return false;
        }

        // Migrate address unspent index
        int64_t unspent_count = MigrateIndex<DB_ADDRESSUNSPENTINDEX, CAddressUnspentKey, CAddressUnspentValue>(
            *this, target, "address unspent index", batch_size, interrupt);
        if (!handle_count(unspent_count, "address unspent index", __func__, addressindex_was_current, total_count)) {
            return false;
        }

        if (addressindex_was_current && TargetNeedsLocator(address_db)) {
            if (!FinalizeMigration(address_db, best_block_hash, "address and address unspent indexes")) {
                return false;
            }
        }
        WriteFlag("addressindex", false);
    }

    if (total_count > 0) {
        LogPrintf("Compacting remaining block index database...\n");
        CompactFull();
        LogPrintf("Successfully processed %d legacy index entries\n", total_count);
    } else {
        LogPrintf("No old index data found\n");
    }

    return true;
}
} // namespace kernel

namespace node {
std::atomic_bool fImporting(false);
std::atomic_bool fReindex(false);

bool CBlockIndexWorkComparator::operator()(const CBlockIndex* pa, const CBlockIndex* pb) const
{
    // First sort by most total work, ...
    if (pa->nChainWork > pb->nChainWork) return false;
    if (pa->nChainWork < pb->nChainWork) return true;

    // ... then by earliest time received, ...
    if (pa->nSequenceId < pb->nSequenceId) return false;
    if (pa->nSequenceId > pb->nSequenceId) return true;

    // Use pointer address as tie breaker (should only happen with blocks
    // loaded from disk, as those all have id 0).
    if (pa < pb) return false;
    if (pa > pb) return true;

    // Identical blocks.
    return false;
}

bool CBlockIndexHeightOnlyComparator::operator()(const CBlockIndex* pa, const CBlockIndex* pb) const
{
    return pa->nHeight < pb->nHeight;
}

static uint32_t ReadRecordSizeField(AutoFile& filein);

std::vector<CBlockIndex*> BlockManager::GetAllBlockIndices()
{
    AssertLockHeld(cs_main);
    std::vector<CBlockIndex*> rv;
    rv.reserve(m_block_index.size());
    for (auto& [_, block_index] : m_block_index) {
        rv.push_back(&block_index);
    }
    return rv;
}

CBlockIndex* BlockManager::LookupBlockIndex(const uint256& hash)
{
    AssertLockHeld(cs_main);
    BlockMap::iterator it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}

const CBlockIndex* BlockManager::LookupBlockIndex(const uint256& hash) const
{
    AssertLockHeld(cs_main);
    BlockMap::const_iterator it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}

CBlockIndex* BlockManager::AddToBlockIndex(const CBlockHeader& block, const uint256& hash, CBlockIndex*& best_header,
                                           enum BlockStatus nStatus)
{
    assert(!(nStatus & BLOCK_FAILED_MASK)); // no failed blocks allowed
    AssertLockHeld(cs_main);

    auto [mi, inserted] = m_block_index.try_emplace(hash, block);
    if (!inserted) {
        return &mi->second;
    }
    CBlockIndex* pindexNew = &(*mi).second;

    // We assign the sequence id to blocks only when the full data is available,
    // to avoid miners withholding blocks but broadcasting headers, to get a
    // competitive advantage.
    pindexNew->nSequenceId = 0;

    pindexNew->phashBlock = &((*mi).first);
    BlockMap::iterator miPrev = m_block_index.find(block.hashPrevBlock);
    if (miPrev != m_block_index.end()) {
        pindexNew->pprev = &(*miPrev).second;
        pindexNew->m_next_sibling = std::exchange(pindexNew->pprev->m_first_child, pindexNew);
        pindexNew->nHeight = pindexNew->pprev->nHeight + 1;
        pindexNew->BuildSkip();
    }
    pindexNew->nTimeMax = (pindexNew->pprev ? std::max(pindexNew->pprev->nTimeMax, pindexNew->nTime) : pindexNew->nTime);
    pindexNew->nChainWork = (pindexNew->pprev ? pindexNew->pprev->nChainWork : 0) + GetBlockProof(*pindexNew);
    if (nStatus & BLOCK_VALID_MASK) {
        pindexNew->RaiseValidity(nStatus);
        if (best_header == nullptr || best_header->nChainWork < pindexNew->nChainWork) {
            best_header = pindexNew;
        }
    } else {
        pindexNew->RaiseValidity(BLOCK_VALID_TREE); // required validity level
        pindexNew->nStatus |= nStatus;
    }

    m_dirty_blockindex.insert(pindexNew);

    return pindexNew;
}

void BlockManager::PruneBlockFiles(const std::set<int>& setFilesToPrune)
{
    AssertLockHeld(cs_main);
    LOCK(cs_LastBlockFile);

    if (setFilesToPrune.empty()) {
        return;
    }

    for (int fileNumber : setFilesToPrune) {
        m_blockfile_info.at(fileNumber) = CBlockFileInfo{};
        m_dirty_fileinfo.insert(fileNumber);
        if (static_cast<size_t>(fileNumber) < m_witness_file_sizes.size()) m_witness_file_sizes[fileNumber] = 0;
        m_dirty_witness_files.erase(fileNumber);
    }

    for (auto& entry : m_block_index) {
        CBlockIndex* pindex = &entry.second;
        // Entries without data have nFile == 0 too, but nothing in file 0
        if (!(pindex->nStatus & BLOCK_HAVE_MASK)) {
            continue;
        }
        if (setFilesToPrune.contains(pindex->nFile)) {
            pindex->nStatus &= ~BLOCK_HAVE_DATA;
            pindex->nStatus &= ~BLOCK_HAVE_UNDO;
            pindex->nStatus &= ~BLOCK_HAVE_WITNESSES;
            pindex->nFile = 0;
            pindex->nDataPos = 0;
            pindex->nUndoPos = 0;
            pindex->nWitnessPos = 0;
            m_dirty_blockindex.insert(pindex);

            // Prune from m_blocks_unlinked -- any block we prune would have
            // to be downloaded again in order to consider its chain, at which
            // point it would be considered as a candidate for
            // m_blocks_unlinked or setBlockIndexCandidates.
            auto range = m_blocks_unlinked.equal_range(pindex->pprev);
            while (range.first != range.second) {
                std::multimap<CBlockIndex*, CBlockIndex*>::iterator _it = range.first;
                range.first++;
                if (_it->second == pindex) {
                    m_blocks_unlinked.erase(_it);
                }
            }
        }
    }
}

void BlockManager::FindFilesToPruneManual(
    std::set<int>& setFilesToPrune,
    int nManualPruneHeight,
    const Chainstate& chain,
    ChainstateManager& chainman)
{
    assert(IsPruneMode() && nManualPruneHeight > 0);

    LOCK2(cs_main, cs_LastBlockFile);
    if (chain.m_chain.Height() < 0) {
        return;
    }

    const auto [min_block_to_prune, last_block_can_prune] = chainman.GetPruneRange(chain, nManualPruneHeight);

    int count = 0;
    for (int fileNumber = 0; fileNumber < this->MaxBlockfileNum(); fileNumber++) {
        const auto& fileinfo = m_blockfile_info[fileNumber];
        if (fileinfo.nSize == 0 || fileinfo.nHeightLast > (unsigned)last_block_can_prune || fileinfo.nHeightFirst < (unsigned)min_block_to_prune) {
            continue;
        }

        setFilesToPrune.insert(fileNumber);
        count++;
    }
    PruneBlockFiles(setFilesToPrune);
    LogPrintf("[%s] Prune (Manual): prune_height=%d removed %d blk/rev pairs\n",
        chain.GetRole(), last_block_can_prune, count);
}

void BlockManager::FindFilesToPrune(
    std::set<int>& setFilesToPrune,
    int last_prune,
    const Chainstate& chain,
    ChainstateManager& chainman)
{
    LOCK2(cs_main, cs_LastBlockFile);
    // Distribute our -prune budget over all chainstates. The floor of a share is capped
    // at the budget itself, because regtest allows -prune below MIN_DISK_SPACE_FOR_BLOCK_FILES.
    const auto target = std::max(
        std::min(GetPruneTarget(), MIN_DISK_SPACE_FOR_BLOCK_FILES), GetPruneTarget() / chainman.GetAll().size());
    const uint64_t target_sync_height = chainman.m_best_header->nHeight;

    if (chain.m_chain.Height() < 0 || target == 0) {
        return;
    }
    if (static_cast<uint64_t>(chain.m_chain.Height()) <= chainman.GetParams().PruneAfterHeight()) {
        return;
    }

    const auto [min_block_to_prune, last_block_can_prune] = chainman.GetPruneRange(chain, last_prune);

    uint64_t nCurrentUsage = CalculateCurrentUsage();
    // We don't check to prune until after we've allocated new space for files
    // So we should leave a buffer under our target to account for another allocation
    // before the next pruning.
    uint64_t nBuffer = BLOCKFILE_CHUNK_SIZE + UNDOFILE_CHUNK_SIZE;
    uint64_t nBytesToPrune;
    int count = 0;

    if (nCurrentUsage + nBuffer >= target) {
        // On a prune event, the chainstate DB is flushed.
        // To avoid excessive prune events negating the benefit of high dbcache
        // values, we should not prune too rapidly.
        // So when pruning in IBD, increase the buffer to avoid a re-prune too soon.
        const auto chain_tip_height = chain.m_chain.Height();
        if (chainman.IsInitialBlockDownload() && target_sync_height > (uint64_t)chain_tip_height) {
            // Since this is only relevant during IBD, we assume blocks are at least 1 MB on average
            static constexpr uint64_t average_block_size = 1000000;  /* 1 MB */
            const uint64_t remaining_blocks = target_sync_height - chain_tip_height;
            nBuffer += average_block_size * remaining_blocks;
        }

        for (int fileNumber = 0; fileNumber < this->MaxBlockfileNum(); fileNumber++) {
            const auto& fileinfo = m_blockfile_info[fileNumber];
            nBytesToPrune = fileinfo.nSize + fileinfo.nUndoSize;
            if (static_cast<size_t>(fileNumber) < m_witness_file_sizes.size()) nBytesToPrune += m_witness_file_sizes[fileNumber];

            if (fileinfo.nSize == 0) {
                continue;
            }

            if (nCurrentUsage + nBuffer < target) { // are we below our target?
                break;
            }

            // don't prune files that could have a block that's not within the allowable
            // prune range for the chain being pruned.
            if (fileinfo.nHeightLast > (unsigned)last_block_can_prune || fileinfo.nHeightFirst < (unsigned)min_block_to_prune) {
                continue;
            }

            // Queue up the files for removal
            setFilesToPrune.insert(fileNumber);
            nCurrentUsage -= nBytesToPrune;
            count++;
        }
        PruneBlockFiles(setFilesToPrune);
    }

    LogPrint(BCLog::PRUNE, "[%s] target=%dMiB actual=%dMiB diff=%dMiB min_height=%d max_prune_height=%d removed %d blk/rev pairs\n",
             chain.GetRole(), target / 1024 / 1024, nCurrentUsage / 1024 / 1024,
             (int64_t(target) - int64_t(nCurrentUsage)) / 1024 / 1024,
             min_block_to_prune, last_block_can_prune, count);
}

void BlockManager::UpdatePruneLock(const std::string& name, const PruneLockInfo& lock_info) {
    AssertLockHeld(::cs_main);
    m_prune_locks[name] = lock_info;
}

CBlockIndex* BlockManager::InsertBlockIndex(const uint256& hash)
{
    AssertLockHeld(cs_main);

    if (hash.IsNull()) {
        return nullptr;
    }

    const auto [mi, inserted]{m_block_index.try_emplace(hash)};
    CBlockIndex* pindex = &(*mi).second;
    if (inserted) {
        pindex->phashBlock = &((*mi).first);
    }
    return pindex;
}

bool BlockManager::LoadBlockIndex(const std::optional<uint256>& snapshot_blockhash)
{
    // Snapshot promotion reloads the block index a second time in the same
    // process (see node::LoadChainstate), and m_blocks_unlinked is rebuilt from
    // m_block_index by this function. It is a multimap, so without clearing it
    // the second load would duplicate every unlinked entry for the lifetime of
    // the process.
    m_blocks_unlinked.clear();

    if (!m_block_tree_db->LoadBlockIndexGuts(GetConsensus(), [this](const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return this->InsertBlockIndex(hash); }, m_interrupt)) {
        return false;
    }

    if (snapshot_blockhash) {
        const std::optional<AssumeutxoData> maybe_au_data = GetParams().AssumeutxoForBlockhash(*snapshot_blockhash);
        if (!maybe_au_data) {
            m_opts.notifications.fatalError(strprintf(_("Assumeutxo data not found for the given blockhash '%s'."), snapshot_blockhash->ToString()));
            return false;
        }
        const AssumeutxoData& au_data = *Assert(maybe_au_data);
        m_snapshot_height = au_data.height;
        // Unlike upstream, which dereferences the base unconditionally, skip
        // the bootstrap when the block index lacks the base: the node then
        // fails startup in ChainstateManager::LoadBlockIndex() instead of
        // crashing here (chainstatemanager_snapshot_missing_base_fails_load).
        if (CBlockIndex* base{LookupBlockIndex(*snapshot_blockhash)}) {
            // Since m_chain_tx_count (responsible for estimated progress) isn't persisted
            // to disk, we must bootstrap the value for assumedvalid chainstates
            // from the hardcoded assumeutxo chainparams.
            base->m_chain_tx_count = au_data.m_chain_tx_count;
            LogPrintf("[snapshot] set m_chain_tx_count=%d for %s\n", au_data.m_chain_tx_count, snapshot_blockhash->ToString());
        }
    } else {
        // If this isn't called with a snapshot blockhash, make sure the cached snapshot height
        // is null. This is relevant during snapshot completion, when the blockman may be loaded
        // with a height that then needs to be cleared after the snapshot is fully validated.
        m_snapshot_height.reset();
    }

    Assert(m_snapshot_height.has_value() == snapshot_blockhash.has_value());

    // Calculate nChainWork
    std::vector<CBlockIndex*> vSortedByHeight{GetAllBlockIndices()};
    std::sort(vSortedByHeight.begin(), vSortedByHeight.end(),
              CBlockIndexHeightOnlyComparator());

    CBlockIndex* previous_index{nullptr};
    for (CBlockIndex* pindex : vSortedByHeight) {
        if (m_interrupt) return false;
        if (previous_index && pindex->nHeight > previous_index->nHeight + 1) {
            LogError("%s: block index is non-contiguous, index of height %d missing\n", __func__, previous_index->nHeight + 1);
            return false;
        }
        previous_index = pindex;
        // Parents come first, so a repeated load drops the old child list before relinking it.
        pindex->m_first_child = nullptr;
        if (pindex->pprev) {
            pindex->m_next_sibling = std::exchange(pindex->pprev->m_first_child, pindex);
        }
        pindex->nChainWork = (pindex->pprev ? pindex->pprev->nChainWork : 0) + GetBlockProof(*pindex);
        pindex->nTimeMax = (pindex->pprev ? std::max(pindex->pprev->nTimeMax, pindex->nTime) : pindex->nTime);

        // We can link the chain of blocks for which we've received transactions at some point, or
        // blocks that are assumed-valid on the basis of snapshot load (see
        // PopulateAndValidateSnapshot()).
        // Pruned nodes may have deleted the block.
        if (pindex->nTx > 0) {
            if (pindex->pprev) {
                if (m_snapshot_height && pindex->nHeight == *m_snapshot_height &&
                        pindex->GetBlockHash() == *snapshot_blockhash) {
                    // Should have been set above; don't disturb it with code below.
                    Assert(pindex->m_chain_tx_count > 0);
                } else if (pindex->pprev->m_chain_tx_count > 0) {
                    pindex->m_chain_tx_count = pindex->pprev->m_chain_tx_count + pindex->nTx;
                } else {
                    pindex->m_chain_tx_count = 0;
                    m_blocks_unlinked.insert(std::make_pair(pindex->pprev, pindex));
                }
            } else {
                pindex->m_chain_tx_count = pindex->nTx;
            }
        }
        if (!(pindex->nStatus & BLOCK_FAILED_MASK) && pindex->pprev && (pindex->pprev->nStatus & BLOCK_FAILED_MASK)) {
            pindex->nStatus |= BLOCK_FAILED_CHILD;
            m_dirty_blockindex.insert(pindex);
        }
        if (pindex->pprev) {
            pindex->BuildSkip();
        }
    }

    return true;
}

bool BlockManager::WriteBlockIndexDB()
{
    AssertLockHeld(::cs_main);
    {
        // A witness record is synced to disk before the block index names it
        LOCK(cs_LastBlockFile);
        while (!m_dirty_witness_files.empty()) {
            if (!m_witness_file_seq.Flush(FlatFilePos{*m_dirty_witness_files.begin(), 0})) return false;
            m_dirty_witness_files.erase(m_dirty_witness_files.begin());
        }
    }
    std::vector<std::pair<int, const CBlockFileInfo*>> vFiles;
    vFiles.reserve(m_dirty_fileinfo.size());
    for (std::set<int>::iterator it = m_dirty_fileinfo.begin(); it != m_dirty_fileinfo.end();) {
        vFiles.emplace_back(*it, &m_blockfile_info[*it]);
        m_dirty_fileinfo.erase(it++);
    }
    std::vector<const CBlockIndex*> vBlocks;
    vBlocks.reserve(m_dirty_blockindex.size());
    for (std::set<CBlockIndex*>::iterator it = m_dirty_blockindex.begin(); it != m_dirty_blockindex.end();) {
        vBlocks.push_back(*it);
        m_dirty_blockindex.erase(it++);
    }
    if (m_have_compressed_records && !m_block_tree_db->WriteFlag("compressedrecords", true)) {
        return false;
    }
    int max_blockfile = WITH_LOCK(cs_LastBlockFile, return this->MaxBlockfileNum());
    if (!m_block_tree_db->WriteBatchSync(vFiles, max_blockfile, vBlocks)) {
        return false;
    }
    return true;
}

bool BlockManager::LoadBlockIndexDB(const std::optional<uint256>& snapshot_blockhash)
{
    if (!LoadBlockIndex(snapshot_blockhash)) {
        return false;
    }
    int max_blockfile_num{0};

    // Load block file info
    m_block_tree_db->ReadLastBlockFile(max_blockfile_num);
    m_blockfile_info.resize(max_blockfile_num + 1);
    LogPrintf("%s: last block file = %i\n", __func__, max_blockfile_num);
    for (int nFile = 0; nFile <= max_blockfile_num; nFile++) {
        m_block_tree_db->ReadBlockFileInfo(nFile, m_blockfile_info[nFile]);
    }
    LogPrintf("%s: last block file info: %s\n", __func__, m_blockfile_info[max_blockfile_num].ToString());
    for (int nFile = max_blockfile_num + 1; true; nFile++) {
        CBlockFileInfo info;
        if (m_block_tree_db->ReadBlockFileInfo(nFile, info)) {
            m_blockfile_info.push_back(info);
        } else {
            break;
        }
    }

    // Check presence of blk files
    LogPrintf("Checking all blk files are present...\n");
    std::set<int> setBlkDataFiles;
    for (const auto& [_, block_index] : m_block_index) {
        if (block_index.nStatus & BLOCK_HAVE_DATA) {
            setBlkDataFiles.insert(block_index.nFile);
        }
    }
    for (std::set<int>::iterator it = setBlkDataFiles.begin(); it != setBlkDataFiles.end(); it++) {
        FlatFilePos pos(*it, 0);
        if (OpenBlockFile(pos, /*fReadOnly=*/true).IsNull()) {
            return false;
        }
    }

    {
        // Initialize the blockfile cursors.
        LOCK(cs_LastBlockFile);
        for (size_t i = 0; i < m_blockfile_info.size(); ++i) {
            const auto last_height_in_file = m_blockfile_info[i].nHeightLast;
            m_blockfile_cursors[BlockfileTypeForHeight(last_height_in_file)] = {static_cast<int>(i), 0};
        }
    }

    // Check whether we have ever pruned block & undo files
    m_block_tree_db->ReadFlag("prunedblockfiles", m_have_pruned);
    m_block_tree_db->ReadFlag("compressedrecords", m_have_compressed_records);
    if (m_have_pruned) {
        LogPrintf("LoadBlockIndexDB(): Block files have previously been pruned\n");
    }

    // Check whether we need to continue reindexing
    bool fReindexing = false;
    m_block_tree_db->ReadReindexing(fReindexing);
    if (fReindexing) fReindex = true;

    LoadWitnessFileSizes();

    return true;
}

void BlockManager::ScanAndUnlinkAlreadyPrunedFiles()
{
    AssertLockHeld(::cs_main);
    int max_blockfile = WITH_LOCK(cs_LastBlockFile, return this->MaxBlockfileNum());
    if (!m_have_pruned) {
        return;
    }

    std::set<int> block_files_to_prune;
    for (int file_number = 0; file_number < max_blockfile; file_number++) {
        if (m_blockfile_info[file_number].nSize == 0) {
            block_files_to_prune.insert(file_number);
        }
    }

    UnlinkPrunedFiles(block_files_to_prune);
}

const CBlockIndex* BlockManager::GetLastCheckpoint(const CCheckpointData& data)
{
    const MapCheckpoints& checkpoints = data.mapCheckpoints;

    for (const MapCheckpoints::value_type& i : checkpoints | std::views::reverse) {
        const uint256& hash = i.second;
        const CBlockIndex* pindex = LookupBlockIndex(hash);
        if (pindex) {
            return pindex;
        }
    }
    return nullptr;
}

bool BlockManager::IsBlockPruned(const CBlockIndex& block) const
{
    AssertLockHeld(::cs_main);
    return m_have_pruned && !(block.nStatus & BLOCK_HAVE_DATA) && (block.nTx > 0);
}

const CBlockIndex* BlockManager::GetFirstBlock(const CBlockIndex& upper_block, uint32_t status_mask, const CBlockIndex* lower_block) const
{
    AssertLockHeld(::cs_main);
    const CBlockIndex* last_block = &upper_block;
    assert((last_block->nStatus & status_mask) == status_mask); // 'upper_block' must satisfy the status mask
    while (last_block->pprev && ((last_block->pprev->nStatus & status_mask) == status_mask)) {
        if (lower_block) {
            // Return if we reached the lower_block
            if (last_block == lower_block) return lower_block;
            // if range was surpassed, means that 'lower_block' is not part of the 'upper_block' chain
            // and so far this is not allowed.
            assert(last_block->nHeight >= lower_block->nHeight);
        }
        last_block = last_block->pprev;
    }
    assert(last_block != nullptr);
    return last_block;
}

bool BlockManager::CheckBlockDataAvailability(const CBlockIndex& upper_block, const CBlockIndex& lower_block)
{
    if (!(upper_block.nStatus & BLOCK_HAVE_DATA)) return false;
    return GetFirstBlock(upper_block, BLOCK_HAVE_DATA, &lower_block) == &lower_block;
}

// If we're using -prune with -reindex, then delete block files that will be ignored by the
// reindex.  Since reindexing works by starting at block file 0 and looping until a blockfile
// is missing, do the same here to delete any later block files after a gap.  Also delete all
// rev files since they'll be rewritten by the reindex anyway.  This ensures that m_blockfile_info
// is in sync with what's actually on disk by the time we start downloading, so that pruning
// works correctly.
void BlockManager::CleanupBlockRevFiles() const
{
    std::map<std::string, fs::path> mapBlockFiles;

    // Glob all blk?????.dat, rev?????.dat and wit?????.dat files from the blocks directory.
    // Remove the rev and wit files immediately and insert the blk file paths into an
    // ordered map keyed by block file index.
    LogPrintf("Removing unusable blk?????.dat, rev?????.dat and wit?????.dat files for -reindex with -prune\n");
    for (fs::directory_iterator it(m_opts.blocks_dir); it != fs::directory_iterator(); it++) {
        const std::string path = fs::PathToString(it->path().filename());
        if (fs::is_regular_file(*it) &&
            path.length() == 12 &&
            path.substr(8,4) == ".dat")
        {
            if (path.substr(0, 3) == "blk") {
                mapBlockFiles[path.substr(3, 5)] = it->path();
            } else if (path.substr(0, 3) == "rev" || path.substr(0, 3) == "wit") {
                remove(it->path());
            }
        }
    }

    // Remove all block files that aren't part of a contiguous set starting at
    // zero by walking the ordered map (keys are block file indices) by
    // keeping a separate counter.  Once we hit a gap (or if 0 doesn't exist)
    // start removing block files.
    int nContigCounter = 0;
    for (const std::pair<const std::string, fs::path>& item : mapBlockFiles) {
        if (LocaleIndependentAtoi<int>(item.first) == nContigCounter) {
            nContigCounter++;
            continue;
        }
        remove(item.second);
    }
}

CBlockFileInfo* BlockManager::GetBlockFileInfo(size_t n)
{
    LOCK(cs_LastBlockFile);

    return &m_blockfile_info.at(n);
}

bool BlockManager::UndoWriteToDisk(const CBlockUndo& blockundo, const std::optional<std::vector<std::byte>>& compressed, uint32_t size_field, FlatFilePos& pos, const uint256& hashBlock) const
{
    // Open history file to append
    AutoFile file{OpenUndoFile(pos)};
    if (file.IsNull()) {
        LogError("OpenUndoFile failed for %s while writing block undo\n", pos.ToString());
        return false;
    }
    BufferedWriter fileout{file};

    // Write index header
    fileout << GetParams().MessageStart() << size_field;

    // Write undo data
    pos.nPos += STORAGE_HEADER_BYTES;
    if (compressed) {
        fileout.write(*compressed);
    } else {
        fileout << blockundo;
    }

    // calculate & write checksum over the previous block hash and the uncompressed undo data, whichever way it is stored
    HashWriter hasher{};
    hasher << hashBlock;
    hasher << blockundo;
    fileout << hasher.GetHash();

    fileout.flush();

    return true;
}

bool BlockManager::UndoReadFromDisk(CBlockUndo& blockundo, const CBlockIndex& index) const
{
    const FlatFilePos pos{WITH_LOCK(::cs_main, return index.GetUndoPos())};

    // Open history file to read
    AutoFile filein{OpenUndoFile(RecordHeaderPos(pos), true)};
    if (filein.IsNull()) {
        LogError("OpenUndoFile failed for %s while reading block undo\n", pos.ToString());
        return false;
    }

    try {
        // Read block
        const uint32_t size_field{ReadRecordSizeField(filein)};
        const uint32_t payload_size{size_field & BLOCK_RECORD_SIZE_MASK};
        const bool compressed{(size_field & BLOCK_RECORD_COMPRESSED) != 0};
        // the checksum follows the payload; it is outside of a compressed frame, but can be read along with a plain record
        util::ZstdFileReader undo_in{filein, compressed ? payload_size : size_t{payload_size} + uint256::size(), compressed};
        HashVerifier verifier{undo_in}; // Use HashVerifier, as reserializing may lose data, c.f. commit d3424243

        verifier << index.pprev->GetBlockHash();
        verifier >> blockundo;

        uint256 hashChecksum;
        if (compressed) {
            // the decompressor may stop before the end of the frame
            filein.seek(pos.nPos + payload_size, SEEK_SET);
            filein >> hashChecksum;
        } else {
            undo_in >> hashChecksum;
        }

        // Verify checksum
        if (hashChecksum != verifier.GetHash()) {
            LogError("Checksum mismatch at %s while reading block undo\n", pos.ToString());
            return false;
        }
    } catch (const std::exception& e) {
        LogError("Deserialize or I/O error - %s at %s while reading block undo\n", e.what(), pos.ToString());
        return false;
    }

    return true;
}

bool BlockManager::FlushUndoFile(int block_file, bool finalize)
{
    FlatFilePos undo_pos_old(block_file, m_blockfile_info[block_file].nUndoSize);
    if (!m_undo_file_seq.Flush(undo_pos_old, finalize)) {
        m_opts.notifications.flushError(_("Flushing undo file to disk failed. This is likely the result of an I/O error."));
        return false;
    }
    return true;
}

bool BlockManager::FlushBlockFile(int blockfile_num, bool fFinalize, bool finalize_undo)
{
    bool success = true;
    LOCK(cs_LastBlockFile);

    if (m_blockfile_info.size() < 1) {
        // Return if we haven't loaded any blockfiles yet. This happens during
        // chainstate init, when we call ChainstateManager::MaybeRebalanceCaches() (which
        // then calls FlushStateToDisk()), resulting in a call to this function before we
        // have populated `m_blockfile_info` via LoadBlockIndexDB().
        return true;
    }
    assert(static_cast<int>(m_blockfile_info.size()) > blockfile_num);

    FlatFilePos block_pos_old(blockfile_num, m_blockfile_info[blockfile_num].nSize);
    if (!m_block_file_seq.Flush(block_pos_old, fFinalize)) {
        m_opts.notifications.flushError(_("Flushing block file to disk failed. This is likely the result of an I/O error."));
        success = false;
    }
    // we do not always flush the undo file, as the chain tip may be lagging behind the incoming blocks,
    // e.g. during IBD or a sync after a node going offline
    if (!fFinalize || finalize_undo) {
        if (!FlushUndoFile(blockfile_num, finalize_undo)) {
            success = false;
        }
    }
    return success;
}

BlockfileType BlockManager::BlockfileTypeForHeight(int height)
{
    if (!m_snapshot_height) {
        return BlockfileType::NORMAL;
    }
    return (height >= *m_snapshot_height) ? BlockfileType::ASSUMED : BlockfileType::NORMAL;
}

bool BlockManager::FlushChainstateBlockFile(int tip_height)
{
    LOCK(cs_LastBlockFile);
    auto& cursor = m_blockfile_cursors[BlockfileTypeForHeight(tip_height)];
    // If the cursor does not exist, it means an assumeutxo snapshot is loaded,
    // but no blocks past the snapshot height have been written yet, so there
    // is no data associated with the chainstate, and it is safe not to flush.
    if (cursor) {
        return FlushBlockFile(cursor->file_num, /*fFinalize=*/false, /*finalize_undo=*/false);
    }
    // No need to log warnings in this case.
    return true;
}

uint64_t BlockManager::CalculateCurrentUsage()
{
    LOCK(cs_LastBlockFile);

    uint64_t retval = 0;
    for (const CBlockFileInfo& file : m_blockfile_info) {
        retval += file.nSize + file.nUndoSize;
    }
    for (const uint64_t size : m_witness_file_sizes) retval += size;
    return retval;
}

void BlockManager::UnlinkPrunedFiles(const std::set<int>& setFilesToPrune) const
{
    std::error_code ec;
    for (std::set<int>::iterator it = setFilesToPrune.begin(); it != setFilesToPrune.end(); ++it) {
        FlatFilePos pos(*it, 0);
        const bool removed_blockfile{fs::remove(m_block_file_seq.FileName(pos), ec)};
        const bool removed_undofile{fs::remove(m_undo_file_seq.FileName(pos), ec)};
        const bool removed_witnessfile{fs::remove(m_witness_file_seq.FileName(pos), ec)};
        if (removed_blockfile || removed_undofile || removed_witnessfile) {
            LogPrint(BCLog::BLOCKSTORAGE, "Prune: %s deleted blk/rev/wit (%05u)\n", __func__, *it);
        }
    }
}

AutoFile BlockManager::OpenBlockFile(const FlatFilePos& pos, bool fReadOnly) const
{
    return AutoFile{m_block_file_seq.Open(pos, fReadOnly), m_obfuscation};
}

/** Open an undo file (rev?????.dat) */
AutoFile BlockManager::OpenUndoFile(const FlatFilePos& pos, bool fReadOnly) const
{
    return AutoFile{m_undo_file_seq.Open(pos, fReadOnly), m_obfuscation};
}

fs::path BlockManager::GetBlockPosFilename(const FlatFilePos& pos) const
{
    return m_block_file_seq.FileName(pos);
}

FlatFilePos BlockManager::FindNextBlockPos(unsigned int nAddSize, unsigned int nHeight, uint64_t nTime)
{
    LOCK(cs_LastBlockFile);

    const BlockfileType chain_type = BlockfileTypeForHeight(nHeight);

    if (!m_blockfile_cursors[chain_type]) {
        // If a snapshot is loaded during runtime, we may not have initialized this cursor yet.
        assert(chain_type == BlockfileType::ASSUMED);
        const auto new_cursor = BlockfileCursor{this->MaxBlockfileNum() + 1};
        m_blockfile_cursors[chain_type] = new_cursor;
        LogPrint(BCLog::BLOCKSTORAGE, "[%s] initializing blockfile cursor to %s\n", chain_type, new_cursor);
    }
    const int last_blockfile = m_blockfile_cursors[chain_type]->file_num;

    int nFile = last_blockfile;
    if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
        m_blockfile_info.resize(nFile + 1);
    }

    bool finalize_undo = false;
    unsigned int max_blockfile_size{MAX_BLOCKFILE_SIZE};
    // Use smaller blockfiles in test-only -fastprune mode - but avoid
    // the possibility of having a block not fit into the block file.
    if (m_opts.fast_prune) {
        max_blockfile_size = 0x10000; // 64kiB
        if (nAddSize >= max_blockfile_size) {
            // dynamically adjust the blockfile size to be larger than the added size
            max_blockfile_size = nAddSize + 1;
        }
    }
    assert(nAddSize < max_blockfile_size);

    while (m_blockfile_info[nFile].nSize + nAddSize >= max_blockfile_size) {
        // when the undo file is keeping up with the block file, we want to flush it explicitly
        // when it is lagging behind (more blocks arrive than are being connected), we let the
        // undo block write case handle it
        finalize_undo = (static_cast<int>(m_blockfile_info[nFile].nHeightLast) ==
                         Assert(m_blockfile_cursors[chain_type])->undo_height);

        // Try the next unclaimed blockfile number
        nFile = this->MaxBlockfileNum() + 1;
        // Set to increment MaxBlockfileNum() for next iteration
        m_blockfile_cursors[chain_type] = BlockfileCursor{nFile};

        if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
            m_blockfile_info.resize(nFile + 1);
        }
    }
    FlatFilePos pos;
    pos.nFile = nFile;
    pos.nPos = m_blockfile_info[nFile].nSize;

    if (nFile != last_blockfile) {
        LogPrint(BCLog::BLOCKSTORAGE, "Leaving block file %i: %s (onto %i) (height %i)\n",
                 last_blockfile, m_blockfile_info[last_blockfile].ToString(), nFile, nHeight);

        // Do not propagate the return code. The flush concerns a previous block
        // and undo file that has already been written to. If a flush fails
        // here, and we crash, there is no expected additional block data
        // inconsistency arising from the flush failure here. However, the undo
        // data may be inconsistent after a crash if the flush is called during
        // a reindex. A flush error might also leave some of the data files
        // untrimmed.
        if (!FlushBlockFile(last_blockfile, /*fFinalize=*/true, finalize_undo)) {
            LogPrintLevel(BCLog::BLOCKSTORAGE, BCLog::Level::Warning,
                          "Failed to flush previous block file %05i (finalize=1, finalize_undo=%i) before opening new block file %05i\n",
                          last_blockfile, finalize_undo, nFile);
        }
        // No undo data yet in the new file, so reset our undo-height tracking.
        m_blockfile_cursors[chain_type] = BlockfileCursor{nFile};
    }

    m_blockfile_info[nFile].AddBlock(nHeight, nTime);
    m_blockfile_info[nFile].nSize += nAddSize;

    bool out_of_space;
    size_t bytes_allocated = m_block_file_seq.Allocate(pos, nAddSize, out_of_space);
    if (out_of_space) {
        m_opts.notifications.fatalError(_("Disk space is too low!"));
        return {};
    }
    if (bytes_allocated != 0 && IsPruneMode()) {
        m_check_for_pruning = true;
    }

    m_dirty_fileinfo.insert(nFile);
    return pos;
}

void BlockManager::UpdateBlockInfo(const CBlock& block, unsigned int nHeight, const FlatFilePos& pos)
{
    LOCK(cs_LastBlockFile);

    // Update the cursor so it points to the last file.
    const BlockfileType chain_type{BlockfileTypeForHeight(nHeight)};
    auto& cursor{m_blockfile_cursors[chain_type]};
    if (!cursor || cursor->file_num < pos.nFile) {
        m_blockfile_cursors[chain_type] = BlockfileCursor{pos.nFile};
    }

    // Update the file information with the current block.
    // The stored record may be smaller than the serialized block.
    unsigned int added_size = ::GetSerializeSize(TX_NO_WITNESS(block));
    if (const auto stored{StoredBlockSizeField(pos)}) {
        added_size = *stored & BLOCK_RECORD_SIZE_MASK;
        if (*stored & BLOCK_RECORD_COMPRESSED) m_have_compressed_records = true;
    }
    const int nFile = pos.nFile;
    if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
        m_blockfile_info.resize(nFile + 1);
    }
    m_blockfile_info[nFile].AddBlock(nHeight, block.GetBlockTime());
    m_blockfile_info[nFile].nSize = std::max(pos.nPos + added_size, m_blockfile_info[nFile].nSize);
    m_dirty_fileinfo.insert(nFile);
}

bool BlockManager::FindUndoPos(BlockValidationState& state, int nFile, FlatFilePos& pos, unsigned int nAddSize)
{
    pos.nFile = nFile;

    LOCK(cs_LastBlockFile);

    pos.nPos = m_blockfile_info[nFile].nUndoSize;
    m_blockfile_info[nFile].nUndoSize += nAddSize;
    m_dirty_fileinfo.insert(nFile);

    bool out_of_space;
    size_t bytes_allocated = m_undo_file_seq.Allocate(pos, nAddSize, out_of_space);
    if (out_of_space) {
        return FatalError(m_opts.notifications, state, _("Disk space is too low!"));
    }
    if (bytes_allocated != 0 && IsPruneMode()) {
        m_check_for_pruning = true;
    }

    return true;
}

bool BlockManager::WriteBlockToDisk(Span<std::byte> payload, uint32_t size_field, FlatFilePos& pos) const
{
    // Open history file to append
    AutoFile fileout{OpenBlockFile(pos, /*fReadOnly=*/false)};
    if (fileout.IsNull()) {
        LogError("OpenBlockFile failed for %s while writing block\n", pos.ToString());
        return false;
    }

    // Write index header
    fileout << GetParams().MessageStart() << size_field;

    // Write block
    pos.nPos += STORAGE_HEADER_BYTES;
    fileout.write_buffer(payload);

    return true;
}

/** Serialized data as a zstd frame, when compression is enabled and makes it smaller */
static std::optional<std::vector<std::byte>> CompressRecordPayload(Span<const std::byte> data, int level)
{
    if (level <= 0) return std::nullopt;
    std::vector<std::byte> compressed{util::ZstdCompress(data, level)};
    if (compressed.empty() || compressed.size() >= data.size()) return std::nullopt;
    return compressed;
}

/** Store serialized data as a zstd frame when that is smaller. Returns the record payload and its size field. */
static std::pair<DataStream, uint32_t> BuildRecordPayload(DataStream data, int level)
{
    if (const auto compressed{CompressRecordPayload(MakeByteSpan(data), level)}) {
        const uint32_t size_field{static_cast<uint32_t>(compressed->size()) | BLOCK_RECORD_COMPRESSED};
        return {DataStream{*compressed}, size_field};
    }
    const uint32_t size_field{static_cast<uint32_t>(data.size())};
    return {std::move(data), size_field};
}

static std::pair<DataStream, uint32_t> BuildBlockRecordPayload(const CBlock& block, int level)
{
    DataStream ss;
    ss << TX_NO_WITNESS(block);
    return BuildRecordPayload(std::move(ss), level);
}

bool BlockManager::WriteUndoDataForBlock(const CBlockUndo& blockundo, BlockValidationState& state, CBlockIndex& block)
{
    AssertLockHeld(::cs_main);
    const BlockfileType type = BlockfileTypeForHeight(block.nHeight);
    // A block stored before a snapshot was loaded at runtime can connect above
    // the base before FindNextBlockPos() has created the cursor of its type.
    auto& cursor = WITH_LOCK(cs_LastBlockFile, return m_blockfile_cursors[type]);

    // Write undo information to disk
    if (block.GetUndoPos().IsNull()) {
        // only compression needs the serialized undo data in memory, a plain record is streamed to the file
        std::optional<std::vector<std::byte>> compressed;
        if (m_opts.block_compression > 0) {
            DataStream undo_data;
            undo_data << blockundo;
            compressed = CompressRecordPayload(MakeByteSpan(undo_data), m_opts.block_compression);
        }
        const uint32_t size_field{compressed ? static_cast<uint32_t>(compressed->size()) | BLOCK_RECORD_COMPRESSED : static_cast<uint32_t>(::GetSerializeSize(blockundo))};
        FlatFilePos _pos;
        if (!FindUndoPos(state, block.nFile, _pos, (size_field & BLOCK_RECORD_SIZE_MASK) + UNDO_DATA_DISK_OVERHEAD)) {
            LogError("FindUndoPos failed for %s while writing block undo\n", _pos.ToString());
            return false;
        }
        if (compressed) m_have_compressed_records = true;
        if (!UndoWriteToDisk(blockundo, compressed, size_field, _pos, block.pprev->GetBlockHash())) {
            return FatalError(m_opts.notifications, state, _("Failed to write undo data."));
        }
        // rev files are written in block height order, whereas blk files are written as blocks come in (often out of order)
        // we want to flush the rev (undo) file once we've written the last block, which is indicated by the last height
        // in the block file info as below; note that this does not catch the case where the undo writes are keeping up
        // with the block writes (usually when a synced up node is getting newly mined blocks) -- this case is caught in
        // the FindNextBlockPos function
        if (cursor && _pos.nFile < cursor->file_num && static_cast<uint32_t>(block.nHeight) == m_blockfile_info[_pos.nFile].nHeightLast) {
            // Do not propagate the return code, a failed flush here should not
            // be an indication for a failed write. If it were propagated here,
            // the caller would assume the undo data not to be written, when in
            // fact it is. Note though, that a failed flush might leave the data
            // file untrimmed.
            if (!FlushUndoFile(_pos.nFile, true)) {
                LogPrintLevel(BCLog::BLOCKSTORAGE, BCLog::Level::Warning, "Failed to flush undo file %05i\n", _pos.nFile);
            }
        } else if (cursor && _pos.nFile == cursor->file_num && block.nHeight > cursor->undo_height) {
            cursor->undo_height = block.nHeight;
        } else if (!cursor) {
            // FlushChainstateBlockFile() flushes the file of a cursor, and there
            // is none for this block's file yet, so commit the record here,
            // before the block index can refer to it.
            if (!FlushUndoFile(_pos.nFile)) {
                return state.Error(strprintf("Failed to flush undo file %05i", _pos.nFile));
            }
        }
        // update nUndoPos in block index
        block.nUndoPos = _pos.nPos;
        block.nStatus |= BLOCK_HAVE_UNDO;
        m_dirty_blockindex.insert(&block);
    }

    return true;
}

/** A record of the witnesses of a block: the entries and the rows of its header come to less than the most weight
 *  a block may have, since a row takes fewer bytes than its transaction does of that weight */
static constexpr uint64_t MAX_WITNESS_RECORD_SIZE{Consensus::AdaptiveBlockSizeParams::MAX_CEILING_BYTES * WITNESS_SCALE_FACTOR + 1'000'000};

namespace {
//! A transaction in the header of a witness record: the size of its entry, 0 where it has no witness, and then
//! nothing else is kept of it; its wtxid; and the first bytes of the hash of the entry
struct WitnessRow {
    uint32_t bytes{0};
    uint256 wtxid;
    uint32_t checksum{0};

    SERIALIZE_METHODS(WitnessRow, obj)
    {
        READWRITE(COMPACTSIZE(obj.bytes));
        if (obj.bytes > 0) READWRITE(obj.wtxid, obj.checksum);
    }
};

uint32_t EntryChecksum(Span<const std::byte> entry) { return ReadLE32(Hash(entry).begin()); }

//! What a witness record holds before its entries: the block hash and a row for each transaction
struct WitnessRecordHeader {
    uint256 block_hash;
    std::vector<WitnessRow> rows;
    //! The size field of the record: the header, its checksum and the entries
    uint32_t size{0};
};

//! Read the header of the witness record the file is at, checked against its checksum and the size of the
//! record. The file is then at the first entry of the record.
WitnessRecordHeader ReadWitnessRecordHeader(AutoFile& file, const MessageStartChars& magic)
{
    MessageStartChars start;
    WitnessRecordHeader header;
    file >> start >> header.size;
    if (start != magic || header.size > MAX_WITNESS_RECORD_SIZE) throw std::ios_base::failure("no record");
    HashVerifier verifier{file};
    verifier >> header.block_hash;
    // A serialized transaction takes at least 60 bytes of the block
    const uint64_t rows{ReadCompactSize(verifier)};
    if (rows > Consensus::AdaptiveBlockSizeParams::MAX_CEILING_BYTES / 60) throw std::ios_base::failure("too many transactions");
    header.rows.resize(rows);
    for (WitnessRow& row : header.rows) verifier >> row;
    uint256 checksum;
    file >> checksum;
    if (checksum != verifier.GetHash()) throw std::ios_base::failure("header checksum mismatch");
    uint64_t size{::GetSerializeSize(header.block_hash) + ::GetSerializeSize(header.rows) + uint256::size()};
    for (const WitnessRow& row : header.rows) size += row.bytes;
    if (size != header.size) throw std::ios_base::failure("entries do not fill the record");
    return header;
}
} // namespace

std::vector<std::byte> SerializeWitnessRecord(const MessageStartChars& magic, const uint256& block_hash,
                                              const std::vector<CTransactionRef>& txs)
{
    std::vector<WitnessRow> rows;
    DataStream entries;
    for (const CTransactionRef& tx : txs) {
        WitnessRow& row{rows.emplace_back()};
        if (!tx->HasWitness()) continue;
        TxWitnessEntry entry;
        for (const CTxIn& in : tx->vin) entry.witnesses.push_back(in.scriptWitness);
        const size_t start{entries.size()};
        entries << entry;
        row.bytes = static_cast<uint32_t>(entries.size() - start);
        row.wtxid = tx->GetWitnessHash();
        row.checksum = EntryChecksum(Span{entries}.subspan(start));
    }
    DataStream header;
    header << block_hash << rows;
    const uint64_t size{header.size() + uint256::size() + entries.size()};
    DataStream record;
    record << magic << static_cast<uint32_t>(std::min(size, uint64_t{std::numeric_limits<uint32_t>::max()}));
    record.write(MakeByteSpan(header));
    record << Hash(header);
    record.write(MakeByteSpan(entries));
    return {record.begin(), record.end()};
}

bool BlockManager::WriteWitnesses(CBlockIndex& block, const std::vector<CTransactionRef>& txs, BlockValidationState& state)
{
    AssertLockHeld(::cs_main);
    if (block.nStatus & BLOCK_HAVE_WITNESSES) return true;
    if (!(block.nStatus & BLOCK_HAVE_DATA)) return state.Error("block not stored");
    const std::vector<std::byte> record{SerializeWitnessRecord(GetParams().MessageStart(), block.GetBlockHash(), txs)};
    if (record.size() > STORAGE_HEADER_BYTES + MAX_WITNESS_RECORD_SIZE) return state.Error("witness record too large");
    if (!CheckDiskSpace(m_opts.blocks_dir, record.size())) {
        return FatalError(m_opts.notifications, state, _("Disk space is too low!"));
    }
    const FlatFilePos file_pos{block.nFile, 0};
    AutoFile file{m_witness_file_seq.Open(file_pos), m_obfuscation};
    int64_t record_pos{-1};
    bool written{false};
    try {
        file.seek(0, SEEK_END);
        record_pos = file.tell();
        file.write(record);
        written = true;
    } catch (const std::ios_base::failure& e) {
        LogError("%s: %s\n", __func__, e.what());
    }
    written = file.fclose() == 0 && written;
    if (!written && record_pos >= 0) {
        // A record cut short would end the search of -reindex in this file: what reached the file goes
        AutoFile cut{m_witness_file_seq.Open(file_pos)};
        if (cut.IsNull() || !cut.Truncate(record_pos)) LogError("%s: cannot truncate the witness file of block file %05i\n", __func__, block.nFile);
    }
    {
        // Whatever is in the file counts toward -prune, and may let it prune
        LOCK(cs_LastBlockFile);
        UpdateWitnessFileSize(block.nFile);
        if (written) m_dirty_witness_files.insert(block.nFile);
        if (m_prune_mode) m_check_for_pruning = true;
    }
    if (!written) {
        LogError("%s: cannot write the witness file of block file %05i\n", __func__, block.nFile);
        return FatalError(m_opts.notifications, state, _("Failed to write witness data."));
    }
    block.nWitnessPos = record_pos + STORAGE_HEADER_BYTES;
    block.nStatus |= BLOCK_HAVE_WITNESSES;
    m_dirty_blockindex.insert(&block);
    return true;
}

std::optional<StoredWitnesses> BlockManager::ReadWitnessRecord(const FlatFilePos& pos, const uint256& block_hash,
                                                               const std::vector<uint32_t>* indexes, uint64_t max_bytes) const
{
    if (pos.IsNull()) return std::nullopt;
    StoredWitnesses stored;
    try {
        AutoFile file{m_witness_file_seq.Open(RecordHeaderPos(pos), true), m_obfuscation};
        if (file.IsNull()) throw std::ios_base::failure("cannot open the file");
        const WitnessRecordHeader header{ReadWitnessRecordHeader(file, GetParams().MessageStart())};
        if (header.block_hash != block_hash) throw std::ios_base::failure("the record of another block");
        stored.tx_count = header.rows.size();
        int64_t entry_pos{file.tell()};
        bool full{false};
        for (uint32_t i{0}; i < header.rows.size(); ++i) {
            const WitnessRow& row{header.rows[i]};
            if (row.bytes == 0) continue;
            stored.witnessed.push_back(i);
            stored.wtxids.push_back(row.wtxid);
            if (!full && (!indexes || std::ranges::binary_search(*indexes, i))) {
                const size_t start{stored.entries.size()};
                full = start > 0 && start + row.bytes > max_bytes;
                if (!full) {
                    if (file.tell() != entry_pos) file.seek(entry_pos, SEEK_SET);
                    stored.entries.resize(start + row.bytes);
                    const Span entry{Span{stored.entries}.subspan(start)};
                    file.read(entry);
                    if (EntryChecksum(entry) == row.checksum) {
                        stored.indexes.push_back(i);
                    } else if (indexes) {
                        LogError("%s: cannot read the witnesses of block %s: checksum mismatch for transaction %u at %s\n", __func__, block_hash.ToString(), i, pos.ToString());
                        stored.entries.resize(start);
                    } else {
                        throw std::ios_base::failure("checksum mismatch");
                    }
                }
            }
            entry_pos += row.bytes;
        }
    } catch (const std::exception& e) {
        LogError("%s: cannot read the witnesses of block %s: %s at %s\n", __func__, block_hash.ToString(), e.what(), pos.ToString());
        return std::nullopt;
    }
    return stored;
}

std::optional<std::vector<TxWitnessEntry>> BlockManager::ReadWitnesses(const FlatFilePos& pos, const uint256& block_hash) const
{
    const auto stored{ReadWitnessRecord(pos, block_hash)};
    if (!stored) return std::nullopt;
    std::vector<TxWitnessEntry> entries(stored->tx_count);
    try {
        SpanReader reader{MakeUCharSpan(stored->entries)};
        for (const uint32_t index : stored->indexes) reader >> entries[index];
    } catch (const std::ios_base::failure& e) {
        LogError("%s: cannot decode the witnesses of block %s: %s at %s\n", __func__, block_hash.ToString(), e.what(), pos.ToString());
        return std::nullopt;
    }
    return entries;
}

void BlockManager::UpdateWitnessFileSize(int file_num)
{
    AssertLockHeld(cs_LastBlockFile);
    if (file_num < 0) return;
    if (static_cast<size_t>(file_num) >= m_witness_file_sizes.size()) m_witness_file_sizes.resize(file_num + 1, 0);
    std::error_code ec;
    const uint64_t size{fs::file_size(m_witness_file_seq.FileName(FlatFilePos{file_num, 0}), ec)};
    m_witness_file_sizes[file_num] = ec ? 0 : size;
}

void BlockManager::LoadWitnessFileSizes()
{
    LOCK(cs_LastBlockFile);
    m_witness_file_sizes.assign(m_blockfile_info.size(), 0);
    for (size_t file_num{0}; file_num < m_blockfile_info.size(); ++file_num) {
        if (m_blockfile_info[file_num].nSize > 0) UpdateWitnessFileSize(static_cast<int>(file_num));
    }
}

void BlockManager::DropWitnesses(CBlockIndex& block)
{
    AssertLockHeld(::cs_main);
    block.nStatus &= ~BLOCK_HAVE_WITNESSES;
    block.nWitnessPos = 0;
    m_dirty_blockindex.insert(&block);
}

void BlockManager::FindWitnessRecords()
{
    {
        // A -reindex that was interrupted and goes on has the positions it found before
        LOCK(::cs_main);
        for (auto& [_, index] : m_block_index) {
            if (index.nStatus & BLOCK_HAVE_WITNESSES) DropWitnesses(index);
        }
    }
    const int files{WITH_LOCK(cs_LastBlockFile, return static_cast<int>(m_blockfile_info.size()))};
    for (int file_num{0}; file_num < files; ++file_num) {
        const fs::path path{m_witness_file_seq.FileName(FlatFilePos{file_num, 0})};
        std::error_code ec;
        const uint64_t file_size{fs::file_size(path, ec)};
        AutoFile file{ec ? nullptr : m_witness_file_seq.Open(FlatFilePos{file_num, 0}, true), m_obfuscation};
        // Records are taken one after another from the start, each whole and with its checksums, so that
        // no position read is inside the bytes of a record. The first position that holds none, such as a
        // record that a crash cut short, ends the search of the file: the witnesses after it are fetched again.
        uint64_t pos{0};
        try {
            while (!file.IsNull() && !m_interrupt) {
                const WitnessRecordHeader header{ReadWitnessRecordHeader(file, GetParams().MessageStart())};
                const uint64_t end{pos + STORAGE_HEADER_BYTES + header.size};
                if (end > file_size) break;
                const bool whole{std::ranges::all_of(header.rows, [&](const WitnessRow& row) {
                    if (row.bytes == 0) return true;
                    std::vector<std::byte> entry(row.bytes);
                    file.read(entry);
                    return EntryChecksum(entry) == row.checksum;
                })};
                if (!whole) break;
                LOCK(::cs_main);
                if (CBlockIndex* index{LookupBlockIndex(header.block_hash)}; index && (index->nStatus & BLOCK_HAVE_DATA) && index->nFile == file_num) {
                    index->nWitnessPos = pos + STORAGE_HEADER_BYTES;
                    index->nStatus |= BLOCK_HAVE_WITNESSES;
                    m_dirty_blockindex.insert(index);
                    WITH_LOCK(cs_LastBlockFile, m_dirty_witness_files.insert(file_num));
                }
                pos = end;
            }
        } catch (const std::ios_base::failure&) {
        }
        // The next records are found again only if they follow the last one found. A read that failed, though,
        // says nothing about the records after it.
        if (file.IsNull() || m_interrupt || pos >= file_size || file.IsError()) continue;
        LogPrintf("Cutting witness file wit%05i.dat from %u to %u bytes, the end of its last whole record\n", file_num, file_size, pos);
        AutoFile cut{fsbridge::fopen(path, "rb+")};
        if (cut.IsNull() || !cut.Truncate(pos) || !cut.Commit()) {
            LogError("%s: cannot truncate the witness file of block file %05i\n", __func__, file_num);
        }
    }
}

FlatFilePos RecordHeaderPos(const FlatFilePos& pos)
{
    if (pos.nPos < STORAGE_HEADER_BYTES) return {};
    return {pos.nFile, pos.nPos - STORAGE_HEADER_BYTES};
}

/** Size field of the record the file is positioned at; the file is left at the payload */
static uint32_t ReadRecordSizeField(AutoFile& filein)
{
    uint32_t size_field;
    filein.ignore(std::tuple_size_v<MessageStartChars>);
    filein >> size_field;
    return size_field;
}

util::ZstdFileReader OpenRecordPayload(AutoFile& filein)
{
    const uint32_t size_field{ReadRecordSizeField(filein)};
    return {filein, size_field & BLOCK_RECORD_SIZE_MASK, (size_field & BLOCK_RECORD_COMPRESSED) != 0,
            Consensus::AdaptiveBlockSizeParams::MAX_CEILING_BYTES};
}

std::optional<uint256> BlockManager::ReadBlockFromDisk(CBlock& block, const FlatFilePos& pos) const
{
    block.SetNull();

    // Open history file to read
    AutoFile filein{OpenBlockFile(RecordHeaderPos(pos), /*fReadOnly=*/true)};
    if (filein.IsNull()) {
        LogError("OpenBlockFile failed for %s while reading block\n", pos.ToString());
        return std::nullopt;
    }

    try {
        // Read block
        util::ZstdFileReader block_in{OpenRecordPayload(filein)};
        block_in >> TX_NO_WITNESS(block);
    } catch (const std::exception& e) {
        LogError("Deserialize or I/O error - %s at %s while reading block\n", e.what(), pos.ToString());
        return std::nullopt;
    }

    // Check the header
    const uint256 hash{block.GetHash()};
    if (!CheckProofOfWork(hash, block.nBits, GetConsensus())) {
        LogError("Errors in block header at %s while reading block\n", pos.ToString());
        return std::nullopt;
    }

    return hash;
}

bool BlockManager::ReadBlockFromDisk(CBlock& block, const CBlockIndex& index) const
{
    const FlatFilePos block_pos{WITH_LOCK(cs_main, return index.GetBlockPos())};

    const auto hash{ReadBlockFromDisk(block, block_pos)};
    if (!hash) {
        return false;
    }
    if (*hash != index.GetBlockHash()) {
        LogError("GetHash() doesn't match index for %s at %s while reading block\n", index.ToString(), block_pos.ToString());
        return false;
    }
    return true;
}

std::optional<std::vector<std::byte>> BlockManager::ReadRawBlockFromDisk(const FlatFilePos& pos) const
{
    constexpr size_t max_size{Consensus::AdaptiveBlockSizeParams::MAX_CEILING_BYTES};
    AutoFile filein{OpenBlockFile(RecordHeaderPos(pos), /*fReadOnly=*/true)};
    if (filein.IsNull()) return std::nullopt;
    try {
        const uint32_t size_field{ReadRecordSizeField(filein)};
        const size_t size{size_field & BLOCK_RECORD_SIZE_MASK};
        if (size > max_size) return std::nullopt;
        std::vector<std::byte> data(size);
        filein.read(data);
        if (size_field & BLOCK_RECORD_COMPRESSED) return util::ZstdDecompress(data, max_size);
        return data;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::optional<uint32_t> BlockManager::StoredBlockSizeField(const FlatFilePos& pos) const
{
    AutoFile filein{OpenBlockFile(RecordHeaderPos(pos), /*fReadOnly=*/true)};
    if (filein.IsNull()) return std::nullopt;
    try {
        return ReadRecordSizeField(filein);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

FlatFilePos BlockManager::SaveBlockToDisk(const CBlock& block, int nHeight)
{
    auto [payload, size_field] = BuildBlockRecordPayload(block, m_opts.block_compression);
    const auto payload_size{static_cast<unsigned int>(payload.size())};
    FlatFilePos blockPos{FindNextBlockPos(payload_size + STORAGE_HEADER_BYTES, nHeight, block.GetBlockTime())};
    if (blockPos.IsNull()) {
        LogError("FindNextBlockPos failed for %s while writing block\n", blockPos.ToString());
        return FlatFilePos();
    }
    if (size_field & BLOCK_RECORD_COMPRESSED) m_have_compressed_records = true;
    if (!WriteBlockToDisk(MakeWritableByteSpan(payload), size_field, blockPos)) {
        m_opts.notifications.fatalError(_("Failed to write block."));
        return FlatFilePos();
    }
    return blockPos;
}

static auto InitBlocksdirXorKey(const BlockManager::Options& opts)
{
    // Bytes are serialized without length indicator, so this is also the exact
    // size of the XOR-key file.
    std::array<std::byte, Obfuscation::KEY_SIZE> obfuscation{};

    if (opts.use_xor && fs::is_empty(opts.blocks_dir)) {
        // Only use random fresh key when the boolean option is set and on the
        // very first start of the program.
        FastRandomContext{}.fillrand(obfuscation);
    }

    const fs::path xor_key_path{opts.blocks_dir / "xor.dat"};
    if (fs::exists(xor_key_path)) {
        // A pre-existing xor key file has priority.
        AutoFile xor_key_file{fsbridge::fopen(xor_key_path, "rb")};
        xor_key_file >> obfuscation;
    } else {
        // Create initial or missing xor key file
        AutoFile xor_key_file{fsbridge::fopen(xor_key_path,
#ifdef __MINGW64__
            "wb" // Temporary workaround for https://github.com/bitcoin/bitcoin/issues/30210
#else
            "wbx"
#endif
        )};
        xor_key_file << obfuscation;
    }
    // If the user disabled the key, it must be zero.
    if (!opts.use_xor && obfuscation != decltype(obfuscation){}) {
        throw std::runtime_error{
            strprintf("The blocksdir XOR-key can not be disabled when a random key was already stored! "
                      "Stored key: '%s', stored path: '%s'.",
                      HexStr(obfuscation), fs::PathToString(xor_key_path)),
        };
    }
    LogInfo("Using obfuscation key for blocksdir *.dat files (%s): '%s'\n", fs::PathToString(opts.blocks_dir), HexStr(obfuscation));
    return Obfuscation{obfuscation};
}

BlockManager::BlockManager(const util::SignalInterrupt& interrupt, Options opts)
    : m_opts{std::move(opts)},
      m_prune_mode{m_opts.prune_target > 0},
      m_obfuscation{InitBlocksdirXorKey(m_opts)},
      m_block_file_seq{FlatFileSeq{m_opts.blocks_dir, "blk",
                                   m_opts.fast_prune ? 0x4000 /* 16kB */ :
                                    (m_opts.tiny_blk ? 0x10000 /* 64kB */ : BLOCKFILE_CHUNK_SIZE)}},
      m_undo_file_seq{FlatFileSeq{m_opts.blocks_dir, "rev", m_opts.tiny_blk ? 0x10000 /* 64kB */ : UNDOFILE_CHUNK_SIZE}},
      m_witness_file_seq{FlatFileSeq{m_opts.blocks_dir, "wit", UNDOFILE_CHUNK_SIZE}},
      m_interrupt{interrupt} {}

class ImportingNow
{
    std::atomic<bool>& m_importing;

public:
    ImportingNow(std::atomic<bool>& importing) : m_importing{importing}
    {
        assert(m_importing == false);
        m_importing = true;
    }
    ~ImportingNow()
    {
        assert(m_importing == true);
        m_importing = false;
    }
};

void ImportBlocks(ChainstateManager& chainman, std::vector<fs::path> vImportFiles)
{
    ImportingNow imp{fImporting};

    // -reindex
    if (fReindex) {
        int nFile = 0;
        // Map of disk positions for blocks with unknown parent (only used for reindex);
        // parent hash -> child disk position, multiple children can have the same parent.
        std::multimap<uint256, FlatFilePos> blocks_with_unknown_parent;
        while (true) {
            FlatFilePos pos(nFile, 0);
            if (!fs::exists(chainman.m_blockman.GetBlockPosFilename(pos))) {
                break; // No block files left to reindex
            }
            AutoFile file{chainman.m_blockman.OpenBlockFile(pos, /*fReadOnly=*/true)};
            if (file.IsNull()) {
                break; // This error is logged in OpenBlockFile
            }
            LogPrintf("Reindexing block file blk%05u.dat...\n", (unsigned int)nFile);
            chainman.LoadExternalBlockFile(file, &pos, &blocks_with_unknown_parent);
            if (chainman.m_interrupt) {
                LogPrintf("Interrupt requested. Exit %s\n", __func__);
                return;
            }
            nFile++;
        }
        chainman.m_blockman.FindWitnessRecords();
        if (chainman.m_interrupt) {
            LogPrintf("Interrupt requested. Exit %s\n", __func__);
            return;
        }
        chainman.m_blockman.LoadWitnessFileSizes();
        WITH_LOCK(::cs_main, chainman.m_blockman.m_block_tree_db->WriteReindexing(false));
        fReindex = false;
        LogPrintf("Reindexing finished\n");
        // To avoid ending up in a situation without genesis block, re-try initializing (no-op if reindexing worked):
        chainman.ActiveChainstate().LoadGenesisBlock();
    }

    // -loadblock=
    for (const fs::path& path : vImportFiles) {
        AutoFile file{fsbridge::fopen(path, "rb")};
        if (!file.IsNull()) {
            LogPrintf("Importing blocks file %s...\n", fs::PathToString(path));
            chainman.LoadExternalBlockFile(file);
            if (chainman.m_interrupt) {
                LogPrintf("Interrupt requested. Exit %s\n", __func__);
                return;
            }
        } else {
            LogPrintf("Warning: Could not open blocks file %s\n", fs::PathToString(path));
        }
    }

    // scan for better chains in the block chain database, that are not yet connected in the active best chain

    // We can't hold cs_main during ActivateBestChain even though we're accessing
    // the chainman unique_ptrs since ABC requires us not to be holding cs_main, so retrieve
    // the relevant pointers before the ABC call.
    for (Chainstate* chainstate : WITH_LOCK(::cs_main, return chainman.GetAll())) {
        BlockValidationState state;
        if (!chainstate->ActivateBestChain(state, nullptr)) {
            if (IsLocalEvoStateError(state)) {
                // The chainstate stays eligible; the other chainstates
                // and the rest of startup proceed without it.
                LogPrintf("Chainstate cannot advance yet (%s), continuing\n", state.ToString());
                continue;
            }
            chainman.GetNotifications().fatalError(strprintf(_("Failed to connect best block (%s)."), state.ToString()));
            return;
        }
    }
    // End scope of ImportingNow
}

std::ostream& operator<<(std::ostream& os, const BlockfileType& type) {
    switch(type) {
        case BlockfileType::NORMAL: os << "normal"; break;
        case BlockfileType::ASSUMED: os << "assumed"; break;
        default: os.setstate(std::ios_base::failbit);
    }
    return os;
}

std::ostream& operator<<(std::ostream& os, const BlockfileCursor& cursor) {
    os << strprintf("BlockfileCursor(file_num=%d, undo_height=%d)", cursor.file_num, cursor.undo_height);
    return os;
}
} // namespace node
