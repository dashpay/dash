// Copyright (c) 2021-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/chainstate.h>

#include <arith_uint256.h>
#include <chain.h>
#include <coins.h>
#include <chainparamsbase.h>
#include <consensus/params.h>
#include <dbwrapper.h>
#include <logging.h>
#include <node/blockstorage.h>
#include <node/caches.h>
#include <node/utxo_snapshot.h>
#include <sync.h>
#include <threadsafety.h>
#include <tinyformat.h>
#include <txdb.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/signalinterrupt.h>
#include <util/translation.h>
#include <util/zstd.h>
#include <validation.h>

#include <evo/deterministicmns.h>
#include <evo/evochainstate.h>
#include <evo/evodb.h>
#include <evo/mnhftx.h>
#include <evo/specialtxman.h>
#include <gsl/pointers.h>
#include <pqmn/deployment.h>

#include <atomic>
#include <cassert>
#include <limits>
#include <map>
#include <memory>
#include <vector>

namespace node {
//! Recover the coins directories from a crash during ValidatedSnapshotCleanup().
static bool RecoverSnapshotCleanup(const fs::path& data_dir, bilingual_str& error)
{
    const fs::path normal{data_dir / "chainstate"};
    fs::path snapshot{normal};
    snapshot += SNAPSHOT_CHAINSTATE_SUFFIX;
    fs::path to_delete{normal};
    to_delete += SNAPSHOT_TODELETE_SUFFIX;

    // The first validated-cleanup rename completed. Roll it back so the normal
    // cleanup path can deterministically retry both renames.
    if (fs::exists(to_delete) && fs::exists(snapshot) && !fs::exists(normal)) {
        LogPrintf("[snapshot] rolling back interrupted background chainstate rename\n");
        try {
            RenameDurably(to_delete, normal);
        } catch (const fs::filesystem_error& e) {
            error = strprintf(_("Failed to recover interrupted snapshot cleanup: %s"), e.what());
            return false;
        }
        return true;
    }

    // Both renames completed before the old background directory was deleted.
    if (fs::exists(normal) && !fs::exists(snapshot) && fs::exists(to_delete)) {
        try {
            RemoveAllDurably(to_delete);
        } catch (const fs::filesystem_error& e) {
            LogPrintf("[snapshot] unable to remove promoted background chainstate directory: %s\n", e.what());
        }
    }
    return true;
}

//! With no snapshot chainstate left, finish a promotion ValidatedSnapshotCleanup()
//! started and drop the snapshot chainstate's Evo state, which a rejected
//! snapshot also leaves behind.
static bool FinishSnapshotEvoCleanup(ChainstateManager& chainman, bilingual_str& error)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    Chainstate& chainstate{chainman.ActiveChainstate()};
    CEvoDB& evodb{*chainstate.Evo().evodb};
    if (const auto snapshot_tip{evodb.ReadPendingPromotion()}) {
        // The merged records belong to the snapshot chainstate's coins.
        if (chainstate.CoinsTip().GetBestBlock() != *snapshot_tip) {
            error = _("The Evo state of a snapshot chainstate was merged, but its coins were not promoted. Restart with -reindex-chainstate.");
            return false;
        }
        LogPrintf("[snapshot] finishing the promotion of the snapshot chainstate's Evo state\n");
        if (!evodb.FinishPromotion(*snapshot_tip)) {
            error = _("Failed to finish the promotion of the snapshot Evo state.");
            return false;
        }
    }
    if (!DeleteSnapshotEvoFromDisk(chainman.m_options.datadir)) {
        error = _("Failed to remove the snapshot Evo state directory. Remove it manually before restarting.");
        return false;
    }
    return true;
}

// Complete initialization of chainstates after the initial call has been made
// to ChainstateManager::InitializeChainstate().
static ChainstateLoadResult CompleteChainstateInitialization(ChainstateManager& chainman, const CacheSizes& cache_sizes,
                                                             const ChainstateLoadOptions& options)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    auto& pblocktree{chainman.m_blockman.m_block_tree_db};
    // new BlockTreeDB tries to delete the existing file, which
    // fails if it's still open from the previous loop. Close it first:
    pblocktree.reset();
    pblocktree = std::make_unique<BlockTreeDB>(DBParams{
        .path = chainman.m_options.datadir / "blocks" / "index",
        .cache_bytes = static_cast<size_t>(cache_sizes.block_tree_db),
        .memory_only = options.block_tree_db_in_memory,
        .wipe_data = options.reindex,
        .options = chainman.m_options.block_tree_db});

    if (options.reindex) {
        pblocktree->WriteReindexing(true);
        //If we're reindexing in prune mode, wipe away unusable block files and all undo data files
        if (options.prune) {
            chainman.m_blockman.CleanupBlockRevFiles();
        }
    }

    if (chainman.m_interrupt) return {ChainstateLoadStatus::INTERRUPTED, {}};

    bool separate_witness_files;
    try {
        separate_witness_files = pblocktree->HasSeparateWitnessFiles();
    } catch (const dbwrapper_error&) {
        return {ChainstateLoadStatus::FAILURE, _("Error loading block database")};
    }
    if (separate_witness_files) {
        return {ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB, _("This data directory was written by a test version that kept the witnesses of post-quantum spends in files of their own (wit?????.dat). Restart with -reindex: the blocks whose witnesses were kept apart are downloaded again. The wit?????.dat files can then be deleted.")};
    }

    // LoadBlockIndex will load m_have_pruned if we've ever removed a
    // block file from disk.
    // Note that it also sets fReindex global based on the disk flag!
    // From here on, fReindex and options.reindex values may be different!
    if (!chainman.LoadBlockIndex()) {
        if (chainman.m_interrupt) return {ChainstateLoadStatus::INTERRUPTED, {}};
        return {ChainstateLoadStatus::FAILURE, _("Error loading block database")};
    }

    // Migrate old synchronous index data from block index database
    // to async indexes in separate databases
    if (!options.reindex && !chainman.m_blockman.m_block_tree_db->MigrateOldIndexData(options.data_dir, options.index_migration, chainman.m_interrupt)) {
        return {ChainstateLoadStatus::FAILURE, _("Error loading block database")};
    }

    if (!chainman.BlockIndex().empty() &&
            !chainman.m_blockman.LookupBlockIndex(chainman.GetConsensus().hashGenesisBlock)) {
        // If the loaded chain has a wrong genesis, bail out immediately
        // (we're likely using a testnet datadir, or the other way around).
        return {ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB, _("Incorrect or no genesis block found. Wrong datadir for network?")};
    }

    if (!chainman.GetConsensus().hashDevnetGenesisBlock.IsNull() && !chainman.BlockIndex().empty() &&
            !chainman.m_blockman.LookupBlockIndex(chainman.GetConsensus().hashDevnetGenesisBlock)) {
        return {ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB, _("Incorrect or no devnet genesis block found. Wrong datadir for devnet specified?")};
    }

    // Check for changed -prune state.  What we are concerned about is a user who has pruned blocks
    // in the past, but is now trying to run unpruned.
    if (chainman.m_blockman.m_have_pruned && !options.prune) {
        return {ChainstateLoadStatus::FAILURE, _("You need to rebuild the database using -reindex to go back to unpruned mode.  This will redownload the entire blockchain")};
    }

    // Before anything reads block data, e.g. ReplayBlocks after an unclean shutdown
    if (chainman.m_blockman.m_have_compressed_records && !util::ZstdAvailable()) {
        return {ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB, _("The block files contain zstd-compressed records, but this build has no zstd support. Use a build with zstd support, or restart with -reindex to re-download the blocks.")};
    }

    // At this point blocktree args are consistent with what's on disk.
    // If we're not mid-reindex (based on disk + args), add a genesis block on disk
    // (otherwise we use the one already on disk).
    // This is called again in ImportBlocks after the reindex completes.
    if (!fReindex && !chainman.ActiveChainstate().LoadGenesisBlock()) {
        return {ChainstateLoadStatus::FAILURE, _("Error initializing block database")};
    }

    auto is_coinsview_empty = [&](Chainstate* chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return options.reindex || options.reindex_chainstate || chainstate->CoinsTip().GetBestBlock().IsNull();
    };

    assert(chainman.m_total_coinstip_cache > 0);
    assert(chainman.m_total_coinsdb_cache > 0);

    // Conservative value which is arbitrarily chosen, as it will ultimately be changed
    // by a call to `chainman.MaybeRebalanceCaches()`. We just need to make sure
    // that the sum of the two caches (40%) does not exceed the allowable amount
    // during this temporary initialization state.
    double init_cache_fraction = 0.2;

    // At this point we're either in reindex or we've loaded a useful
    // block tree into BlockIndex()!

    // (read before any block is replayed: a replayed block marks the EvoDB as this build's)
    std::map<const Chainstate*, CDeterministicMNManager::PqmnDataDirMarks> pqmn_marks;
    for (Chainstate* chainstate : chainman.GetAll()) {
        LogPrintf("Initializing chainstate %s\n", chainstate->ToString());
        if (chainman.GetConsensus().PqmnCanActivate()) {
            pqmn_marks.emplace(chainstate, chainstate->Evo().dmnman->ReadPqmnDataDirMarks());
        }

        chainstate->InitCoinsDB(
            /*cache_size_bytes=*/chainman.m_total_coinsdb_cache * init_cache_fraction,
            /*in_memory=*/options.coins_db_in_memory,
            /*should_wipe=*/options.reindex || options.reindex_chainstate);

        if (options.coins_error_cb) {
            chainstate->CoinsErrorCatcher().AddReadErrCallback(options.coins_error_cb);
        }

        // Refuse to load unsupported database format.
        // This is a no-op if we cleared the coinsviewdb with -reindex or -reindex-chainstate
        if (chainstate->CoinsDB().NeedsUpgrade()) {
            return {ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB, _("Unsupported chainstate database format found. "
                                                                     "Please restart with -reindex-chainstate. This will "
                                                                     "rebuild the chainstate database.")};
        }

        // ReplayBlocks is a no-op if we cleared the coinsviewdb with -reindex or -reindex-chainstate
        if (!chainstate->ReplayBlocks()) {
            return {ChainstateLoadStatus::FAILURE, _("Unable to replay blocks. You will need to rebuild the database using -reindex-chainstate.")};
        }

        // The on-disk coinsdb is now in a good state, create the cache
        chainstate->InitCoinsCache(chainman.m_total_coinstip_cache * init_cache_fraction);
        assert(chainstate->CanFlushToDisk());

        // ReplayBlocks processes special transactions, and its coins repair is
        // flushed to disk immediately, so flush the EvoDB writes too.
        if (!chainstate->Evo().evodb->CommitRootTransaction()) {
            return {ChainstateLoadStatus::FAILURE, _("Failed to commit Evo database")};
        }

        if (!is_coinsview_empty(chainstate)) {
            // LoadChainTip initializes the chain based on CoinsTip()'s best block
            if (!chainstate->LoadChainTip()) {
                return {ChainstateLoadStatus::FAILURE, _("Error initializing block database")};
            }
            assert(chainstate->m_chain.Tip() != nullptr);
            // The Evo state of a snapshot chainstate has no history to be rebuilt from.
            const CBlockIndex& tip{*chainstate->m_chain.Tip()};
            if (chainstate->m_from_snapshot_blockhash &&
                DeploymentActiveAt(tip, chainman.GetConsensus(), Consensus::DEPLOYMENT_DIP0003) &&
                !chainstate->Evo().evodb->VerifyBestBlock(tip.GetBlockHash())) {
                return {ChainstateLoadStatus::FAILURE, _("Snapshot chainstate Evo state does not match its coins. Reindex is required.")};
            }
            if (bilingual_str error; !chainman.CheckBls24Decisions(*chainstate, error)) {
                return {ChainstateLoadStatus::FAILURE, error};
            }
            if (chainstate == &chainman.ActiveChainstate()) chainman.NoteBls24SigningAtTip(&tip);
        }
    }

    // A snapshot chainstate's Evo state starts at its base, in the current
    // format, and has no history to rebuild from.
    for (Chainstate* chainstate : chainman.GetAll()) {
        if (chainstate->m_from_snapshot_blockhash) continue;
        EvoChainState& evo{chainstate->Evo()};
        if (!evo.special_tx->m_mnhfman->ForceSignalDBUpdate(chainstate->m_chain.Tip())) {
            return {ChainstateLoadStatus::FAILURE, _("Error upgrading evo database for EHF")};
        }

        // Check if nVersion-first migration is needed and perform it
        if (evo.dmnman->IsMigrationRequired() && !evo.dmnman->MigrateLegacyDiffs(chainstate->m_chain.Tip())) {
            return {ChainstateLoadStatus::FAILURE, _("Failed to upgrade Evo database")};
        }
        if (chainman.GetConsensus().PqmnCanActivate()) {
            const CBlockIndex* const tip{chainstate->m_chain.Tip()};
            if (!pqmn_marks.at(chainstate).Usable(tip != nullptr && tip->pprev != nullptr && IsPqmnActiveAfter(tip->pprev, chainman))) {
                return {ChainstateLoadStatus::FAILURE, _("The Evo database was made by an earlier build of the post-quantum branch: restart with -reindex")};
            }
        }
    }

    // The EHF signals of every tip can be read now
    for (Chainstate* chainstate : chainman.GetAll()) {
        chainstate->UpdateRelayFeeSignalled();
    }

    // Now that chainstates are loaded and we're able to flush to
    // disk, rebalance the coins caches to desired levels based
    // on the condition of each chainstate.
    chainman.MaybeRebalanceCaches();

    return {ChainstateLoadStatus::SUCCESS, {}};
}

ChainstateLoadResult LoadChainstate(ChainstateManager& chainman, const CacheSizes& cache_sizes,
                                    const ChainstateLoadOptions& options)
{
    assert(options.chainlocks);

    if (!chainman.AssumedValidBlock().IsNull()) {
        LogPrintf("Assuming ancestors of block %s have valid signatures.\n", chainman.AssumedValidBlock().GetHex());
    } else {
        LogPrintf("Validating signatures for all blocks.\n");
    }
    LogPrintf("Setting nMinimumChainWork=%s\n", chainman.MinimumChainWork().GetHex());
    if (chainman.MinimumChainWork() < UintToArith256(chainman.GetConsensus().nMinimumChainWork)) {
        LogPrintf("Warning: nMinimumChainWork set below default value of %s\n", chainman.GetConsensus().nMinimumChainWork.GetHex());
    }
    if (chainman.m_blockman.GetPruneTarget() == BlockManager::PRUNE_TARGET_MANUAL) {
        LogPrintf("Block pruning enabled.  Use RPC call pruneblockchain(height) to manually prune block and undo files.\n");
    } else if (chainman.m_blockman.GetPruneTarget()) {
        LogPrintf("Prune configured to target %u MiB on disk for block and undo files.\n", chainman.m_blockman.GetPruneTarget() / 1024 / 1024);
    }

    LOCK(cs_main);

    if (!options.dash_dbs_in_memory && !options.reindex && !options.reindex_chainstate) {
        bilingual_str recovery_error;
        if (!RecoverSnapshotCleanup(options.data_dir, recovery_error)) {
            return {ChainstateLoadStatus::FAILURE, recovery_error};
        }
    }
    chainman.m_total_coinstip_cache = cache_sizes.coins;
    chainman.m_total_coinsdb_cache = cache_sizes.coins_db;

    // Load the fully validated chainstate.
    const bool wipe_evo{options.reindex || options.reindex_chainstate};
    chainman.InitializeChainstate(options.mempool, *options.chainlocks, options.isman, wipe_evo);

    // A reindex rebuilds the Evo state from genesis, so a persisted snapshot
    // chainstate can no longer be revived. Discard it here rather than letting
    // startup fail with advice ("reindex") the user has just followed, which
    // would never recover.
    if ((options.reindex || options.reindex_chainstate) && !DeleteSnapshotChainstateFromDisk(chainman.m_options.datadir)) {
        return {ChainstateLoadStatus::FAILURE,
                _("Failed to remove the snapshot chainstate directory. Remove it manually before restarting.")};
    }

    // Load a chain created from a UTXO snapshot, if any exist.
    //
    // Upstream detects the snapshot chainstate first and then removes it with
    // DeleteSnapshotChainstate() when reindexing. Here a reindex has already
    // removed it above, because detection fails when the snapshot's Evo state
    // is missing, and that error asks for the very reindex being run. So
    // detection only reports errors and its result is not checked against
    // the reindex options.
    bilingual_str snapshot_error;
    if (!chainman.DetectSnapshotChainstate(snapshot_error)) {
        return {ChainstateLoadStatus::FAILURE, snapshot_error};
    }

    auto [init_status, init_error] = CompleteChainstateInitialization(chainman, cache_sizes, options);
    if (init_status != ChainstateLoadStatus::SUCCESS) {
        return {init_status, init_error};
    }
    // A snapshot chainstate directory that could not be activated keeps its Evo state and its pending promotion.
    if (!chainman.IsSnapshotActive() && !FindSnapshotChainstateDir(chainman.m_options.datadir) &&
        !FinishSnapshotEvoCleanup(chainman, snapshot_error)) {
        return {ChainstateLoadStatus::FAILURE, snapshot_error};
    }

    // If a snapshot chainstate was fully validated by a background chainstate during
    // the last run, detect it here and clean up the now-unneeded background
    // chainstate.
    //
    // Why is this cleanup done here (on subsequent restart) and not just when the
    // snapshot is actually validated? Because this entails unusual
    // filesystem operations to move leveldb data directories around, and that seems
    // too risky to do in the middle of normal runtime.
    const auto snapshot_completion = chainman.MaybeCompleteSnapshotValidation();

    if (snapshot_completion == SnapshotCompletionResult::SKIPPED ||
        snapshot_completion == SnapshotCompletionResult::EVO_DATA_UNAVAILABLE) {
        // Do nothing; expected case, or completion is retried once the data is there.
    } else if (snapshot_completion == SnapshotCompletionResult::SUCCESS) {
        LogPrintf("[snapshot] cleaning up unneeded background chainstate, then reinitializing\n");
        if (!chainman.ValidatedSnapshotCleanup()) {
            return {ChainstateLoadStatus::FAILURE_FATAL, Untranslated("Background chainstate cleanup failed unexpectedly.")};
        }

        // Because ValidatedSnapshotCleanup() has torn down chainstates with
        // ChainstateManager::ResetChainstates(), reinitialize them here without
        // duplicating the blockindex work above.
        assert(chainman.GetAll().empty());
        assert(!chainman.IsSnapshotActive());
        assert(!chainman.IsSnapshotValidated());

        chainman.InitializeChainstate(options.mempool, *options.chainlocks, options.isman);

        // A reload of the block index is required to recompute setBlockIndexCandidates
        // for the fully validated chainstate.
        chainman.ActiveChainstate().ClearBlockIndexCandidates();

        std::tie(init_status, init_error) = CompleteChainstateInitialization(chainman, cache_sizes, options);
        if (init_status != ChainstateLoadStatus::SUCCESS) {
            return {init_status, init_error};
        }
        if (!FinishSnapshotEvoCleanup(chainman, snapshot_error)) {
            return {ChainstateLoadStatus::FAILURE, snapshot_error};
        }
    } else if (snapshot_completion == SnapshotCompletionResult::EVO_LOCAL_FAILURE ||
               snapshot_completion == SnapshotCompletionResult::EVO_INTERNAL_ERROR) {
        return {ChainstateLoadStatus::FAILURE, SnapshotCompletionStopMessage(snapshot_completion, "see debug.log")};
    } else {
        // The UTXO hashing inside completion takes minutes and aborts with
        // STATS_FAILED when shutdown is requested mid-way. That says nothing
        // about the snapshot, so report the interruption instead of telling
        // the user to discard a perfectly good snapshot.
        if (chainman.m_interrupt) {
            return {ChainstateLoadStatus::INTERRUPTED, {}};
        }
        return {ChainstateLoadStatus::FAILURE, _(
           "UTXO snapshot failed to validate. "
           "Restart to resume normal initial block download, or try loading a different snapshot.")};
    }

    return {ChainstateLoadStatus::SUCCESS, {}};
}

ChainstateLoadResult VerifyLoadedChainstate(ChainstateManager& chainman, const ChainstateLoadOptions& options)
{
    auto is_coinsview_empty = [&](Chainstate* chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return options.reindex || options.reindex_chainstate || chainstate->CoinsTip().GetBestBlock().IsNull();
    };

    LOCK(cs_main);

    for (Chainstate* chainstate : chainman.GetAll()) {
        if (!is_coinsview_empty(chainstate)) {
            const CBlockIndex* tip = chainstate->m_chain.Tip();
            if (tip && tip->nTime > GetTime() + MAX_FUTURE_BLOCK_TIME) {
                return {ChainstateLoadStatus::FAILURE, _("The block database contains a block which appears to be from the future. "
                                                         "This may be due to your computer's date and time being set incorrectly. "
                                                         "Only rebuild the block database if you are sure that your computer's date and time are correct")};
            }
            VerifyDBResult result = CVerifyDB(chainman.GetNotifications()).VerifyDB(
                *chainstate, chainman.GetConsensus(), chainstate->CoinsDB(),
                *chainstate->Evo().evodb,
                options.check_level,
                options.check_blocks);
            switch (result) {
            case VerifyDBResult::SUCCESS:
            case VerifyDBResult::SKIPPED_MISSING_BLOCKS:
                break;
            case VerifyDBResult::INTERRUPTED:
                return {ChainstateLoadStatus::INTERRUPTED, _("Block verification was interrupted")};
            case VerifyDBResult::CORRUPTED_BLOCK_DB:
                return {ChainstateLoadStatus::FAILURE, _("Corrupted block database detected")};
            case VerifyDBResult::SKIPPED_L3_CHECKS:
                if (options.require_full_verification) {
                    return {ChainstateLoadStatus::FAILURE_INSUFFICIENT_DBCACHE, _("Insufficient dbcache for block verification")};
                }
                break;
            } // no default case, so the compiler can warn about missing cases

            if (options.check_level >= 3) {
                chainstate->ResetBlockFailureFlags(nullptr);
            }

        } else {
            if (&chainman.ActiveChainstate() == chainstate && !chainstate->Evo().evodb->IsEmpty()) {
                // EvoDB processed some blocks earlier but we have no blocks anymore, something is wrong
                return {ChainstateLoadStatus::FAILURE, _("Error initializing block database")};
            }
        }
    }

    return {ChainstateLoadStatus::SUCCESS, {}};
}
} // namespace node
