// Copyright (c) 2019-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
#include <chainlock/chainlock.h>
#include <chainlock/handler.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <evo/cbtx.h>
#include <evo/deterministicmns.h>
#include <evo/evochainstate.h>
#include <evo/mnhftx.h>
#include <evo/snapshot.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <governance/superblock.h>
#include <kernel/coinstats.h>
#include <kernel/context.h>
#include <kernel/disconnected_transactions.h>
#include <logging.h>
#include <node/chainstate.h>
#include <node/interface_ui.h>
#include <node/kernel_notifications.h>
#include <node/utxo_snapshot.h>
#include <pow.h>
#include <random.h>
#include <rpc/blockchain.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <spork.h>
#include <sync.h>
#include <test/util/chainstate.h>
#include <test/util/logging.h>
#include <test/util/masternode.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <test/util/txmempool.h>
#include <test/util/validation.h>
#include <uint256.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>
#include <warnings.h>

#include <evo/evodb.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <llmq/context.h>
#include <llmq/quorumsman.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <llmq/utils.h>
#include <node/blockstorage.h>

#include <tinyformat.h>

#include <algorithm>
#include <array>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include <boost/signals2/connection.hpp>
#include <boost/test/unit_test.hpp>

using node::BlockManager;
using node::KernelNotifications;
using node::SnapshotMetadata;

namespace {

//! The chainstate validating the snapshot in the background.
Chainstate& BackgroundChainstate(ChainstateManager& chainman)
{
    for (Chainstate* chainstate : chainman.GetAll()) {
        if (!chainstate->m_from_snapshot_blockhash) return *chainstate;
    }
    throw std::logic_error("no background chainstate");
}

//! The regtest assumeutxo fixture predates DIP3. Activate DIP3 from height 1
//! for the lifetime of this guard, so the cold EvoDB holds no MN-list history
//! for blocks that now count as DIP3-active.
class ScopedDIP3FromGenesis
{
    Consensus::Params& m_params{const_cast<Consensus::Params&>(Params().GetConsensus())};
    const int m_old_height{m_params.DIP0003Height};

public:
    ScopedDIP3FromGenesis() { m_params.DIP0003Height = 1; }
    ~ScopedDIP3FromGenesis() { m_params.DIP0003Height = m_old_height; }
};

//! Turn a pre-DIP3 template into one whose coinbase is a CbTx, as required
//! once DIP3 is active, and solve it again.
CBlock MakeCbTxBlock(CBlock block, int height, CCbTx::Version version = CCbTx::Version::MERKLE_ROOT_QUORUMS)
{
    CCbTx cbtx;
    cbtx.nVersion = version;
    cbtx.nHeight = height;
    CMutableTransaction coinbase{*block.vtx[0]};
    coinbase.nVersion = CTransaction::SPECIAL_VERSION;
    coinbase.nType = TRANSACTION_COINBASE;
    SetTxPayload(coinbase, cbtx);
    block.vtx[0] = MakeTransactionRef(std::move(coinbase));
    block.hashMerkleRoot = BlockMerkleRoot(block);
    while (!CheckProofOfWork(block.GetHash(), block.nBits, Params().GetConsensus()))
        ++block.nNonce;
    return block;
}

//! Counts the masternode-list changes validation announces.
class MnListChangeCounter final : public CValidationInterface
{
public:
    int changes{0};

protected:
    void NotifyMasternodeListChanged(bool, const CDeterministicMNList&, const CDeterministicMNListDiff&) override
    {
        ++changes;
    }
};

bool WarningsContain(std::string_view text)
{
    for (const bilingual_str& warning : GetWarnings()) {
        if (warning.original.find(text) != std::string::npos) return true;
    }
    return false;
}

//! The last tip validation announced, synchronously and through the queue.
class TipAnnouncements final : public CValidationInterface
{
public:
    const CBlockIndex* synchronous{nullptr};
    const CBlockIndex* queued{nullptr};

protected:
    void SynchronousUpdatedBlockTip(const CBlockIndex* new_tip, const CBlockIndex*, bool) override
    {
        synchronous = new_tip;
    }
    void UpdatedBlockTip(const CBlockIndex* new_tip, const CBlockIndex*, bool) override { queued = new_tip; }
};

//! The validation result announced for one block.
class BlockCheckedCatcher final : public CValidationInterface
{
public:
    explicit BlockCheckedCatcher(const uint256& hash) :
        m_hash{hash}
    {
    }
    std::optional<BlockValidationState> state{};

protected:
    void BlockChecked(const CBlock& block, const uint256& hash, const BlockValidationState& checked) override
    {
        if (hash == m_hash) state = checked;
    }

private:
    const uint256 m_hash{};
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(validation_chainstatemanager_tests, TestingSetup)

//! Basic tests for ChainstateManager.
//!
//! First create a legacy (IBD) chainstate, then create a snapshot chainstate.
BOOST_FIXTURE_TEST_CASE(chainstatemanager, TestChain100Setup)
{
    ChainstateManager& manager = *m_node.chainman;
    CTxMemPool& mempool = *m_node.mempool;
    std::vector<Chainstate*> chainstates;

    BOOST_CHECK(!manager.SnapshotBlockhash().has_value());

    // Create a legacy (IBD) chainstate.
    //
    Chainstate& c1 = manager.ActiveChainstate();
    chainstates.push_back(&c1);

    BOOST_CHECK(!manager.IsSnapshotActive());
    BOOST_CHECK(WITH_LOCK(::cs_main, return !manager.IsSnapshotValidated()));
    auto all = manager.GetAll();
    BOOST_CHECK_EQUAL_COLLECTIONS(all.begin(), all.end(), chainstates.begin(), chainstates.end());

    auto& active_chain = WITH_LOCK(manager.GetMutex(), return manager.ActiveChain());
    BOOST_CHECK_EQUAL(&active_chain, &c1.m_chain);

    // Get to a valid assumeutxo tip (per chainparams);
    mineBlocks(10);
    BOOST_CHECK_EQUAL(WITH_LOCK(manager.GetMutex(), return manager.ActiveHeight()), 110);
    auto active_tip = WITH_LOCK(manager.GetMutex(), return manager.ActiveTip());
    auto exp_tip = c1.m_chain.Tip();
    BOOST_CHECK_EQUAL(active_tip, exp_tip);

    BOOST_CHECK(!manager.SnapshotBlockhash().has_value());

    // Create a snapshot-based chainstate.
    //
    const uint256 snapshot_blockhash = active_tip->GetBlockHash();
    Chainstate& c2 = WITH_LOCK(::cs_main, return manager.ActivateExistingSnapshot(snapshot_blockhash));
    chainstates.push_back(&c2);

    // Only the active chainstate keeps the mempool.
    BOOST_CHECK_EQUAL(c2.GetMempool(), &mempool);
    BOOST_CHECK(!c1.GetMempool());

    c2.InitCoinsDB(
        /*cache_size_bytes=*/1 << 23, /*in_memory=*/true, /*should_wipe=*/false);
    {
        LOCK(::cs_main);
        c2.InitCoinsCache(1 << 23);
        c2.CoinsTip().SetBestBlock(active_tip->GetBlockHash());
        c2.setBlockIndexCandidates.insert(manager.m_blockman.LookupBlockIndex(active_tip->GetBlockHash()));
        c2.LoadChainTip();
    }
    BlockValidationState _;
    BOOST_CHECK(c2.ActivateBestChain(_, nullptr));

    BOOST_CHECK_EQUAL(manager.SnapshotBlockhash().value(), snapshot_blockhash);
    BOOST_CHECK(manager.IsSnapshotActive());
    BOOST_CHECK(WITH_LOCK(::cs_main, return !manager.IsSnapshotValidated()));
    BOOST_CHECK_EQUAL(&c2, &manager.ActiveChainstate());
    BOOST_CHECK(&c1 != &manager.ActiveChainstate());
    auto all2 = manager.GetAll();
    BOOST_CHECK_EQUAL_COLLECTIONS(all2.begin(), all2.end(), chainstates.begin(), chainstates.end());

    auto& active_chain2 = WITH_LOCK(manager.GetMutex(), return manager.ActiveChain());
    BOOST_CHECK_EQUAL(&active_chain2, &c2.m_chain);

    BOOST_CHECK_EQUAL(WITH_LOCK(manager.GetMutex(), return manager.ActiveHeight()), 110);
    mineBlocks(1);
    BOOST_CHECK_EQUAL(WITH_LOCK(manager.GetMutex(), return manager.ActiveHeight()), 111);
    BOOST_CHECK_EQUAL(WITH_LOCK(manager.GetMutex(), return c1.m_chain.Height()), 110);

    auto active_tip2 = WITH_LOCK(manager.GetMutex(), return manager.ActiveTip());
    BOOST_CHECK_EQUAL(active_tip, active_tip2->pprev);
    BOOST_CHECK_EQUAL(active_tip, c1.m_chain.Tip());
    BOOST_CHECK_EQUAL(active_tip2, c2.m_chain.Tip());

    // Let scheduler events finish running to avoid accessing memory that is going to be unloaded
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
}

//! Test rebalancing the caches associated with each chainstate.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_rebalance_caches, TestChain100Setup)
{
    ChainstateManager& manager = *m_node.chainman;
    size_t max_cache = 10000;
    manager.m_total_coinsdb_cache = max_cache;
    manager.m_total_coinstip_cache = max_cache;

    std::vector<Chainstate*> chainstates;

    // Create a legacy (IBD) chainstate.
    //
    Chainstate& c1 = manager.ActiveChainstate();
    chainstates.push_back(&c1);
    {
        LOCK(::cs_main);
        c1.InitCoinsCache(1 << 23);
        manager.MaybeRebalanceCaches();
    }

    BOOST_CHECK_EQUAL(c1.m_coinstip_cache_size_bytes, max_cache);
    BOOST_CHECK_EQUAL(c1.m_coinsdb_cache_size_bytes, max_cache);

    // Create a snapshot-based chainstate.
    //
    CBlockIndex* snapshot_base{WITH_LOCK(manager.GetMutex(), return manager.ActiveChain()[manager.ActiveChain().Height() / 2])};
    Chainstate& c2 = WITH_LOCK(cs_main, return manager.ActivateExistingSnapshot(*snapshot_base->phashBlock));
    chainstates.push_back(&c2);
    c2.InitCoinsDB(
        /*cache_size_bytes=*/1 << 23, /*in_memory=*/true, /*should_wipe=*/false);

    // Reset IBD state so IsInitialBlockDownload() returns true and causes
    // MaybeRebalancesCaches() to prioritize the snapshot chainstate, giving it
    // more cache space than the snapshot chainstate. Calling ResetIbd() is
    // necessary because m_cached_finished_ibd is already latched to true before
    // the test starts due to the test setup. After ResetIbd() is called.
    // IsInitialBlockDownload will return true because at this point the active
    // chainstate has a null chain tip.
    static_cast<TestChainstateManager&>(manager).ResetIbd();

    {
        LOCK(::cs_main);
        c2.InitCoinsCache(1 << 23);
        manager.MaybeRebalanceCaches();
    }

    BOOST_CHECK_CLOSE(double(c1.m_coinstip_cache_size_bytes), max_cache * 0.05, 1);
    BOOST_CHECK_CLOSE(double(c1.m_coinsdb_cache_size_bytes), max_cache * 0.05, 1);
    BOOST_CHECK_CLOSE(double(c2.m_coinstip_cache_size_bytes), max_cache * 0.95, 1);
    BOOST_CHECK_CLOSE(double(c2.m_coinsdb_cache_size_bytes), max_cache * 0.95, 1);
}

struct SnapshotTestSetup : TestChain100Setup {
    // Run with coinsdb on the filesystem to support, e.g., moving invalidated
    // chainstate dirs to "*_invalid".
    //
    // Note that this means the tests run considerably slower than in-memory DB
    // tests, but we can't otherwise test this functionality since it relies on
    // destructive filesystem operations.
    explicit SnapshotTestSetup(const std::vector<const char*>& extra_args = {}) :
        TestChain100Setup{
                              ChainType::REGTEST,
                              extra_args,
                              /*coins_db_in_memory=*/false,
                              /*block_tree_db_in_memory=*/false,
                              /*dash_dbs_in_memory=*/false,
                          }
    {
    }

    std::tuple<Chainstate*, Chainstate*> SetupSnapshot()
    {
        ChainstateManager& chainman = *Assert(m_node.chainman);

        BOOST_CHECK(!chainman.IsSnapshotActive());

        {
            LOCK(::cs_main);
            BOOST_CHECK(!chainman.IsSnapshotValidated());
            BOOST_CHECK(!node::FindSnapshotChainstateDir(chainman.m_options.datadir));
        }

        size_t initial_size;
        size_t initial_total_coins{100};

        // Make some initial assertions about the contents of the chainstate.
        {
            LOCK(::cs_main);
            CCoinsViewCache& ibd_coinscache = chainman.ActiveChainstate().CoinsTip();
            initial_size = ibd_coinscache.GetCacheSize();
            size_t total_coins{0};

            for (CTransactionRef& txn : m_coinbase_txns) {
                COutPoint op{txn->GetHash(), 0};
                BOOST_CHECK(ibd_coinscache.HaveCoin(op));
                total_coins++;
            }

            BOOST_CHECK_EQUAL(total_coins, initial_total_coins);
            BOOST_CHECK_EQUAL(initial_size, initial_total_coins);
        }

        Chainstate& validation_chainstate = chainman.ActiveChainstate();

        // Snapshot should refuse to load at this height.
        BOOST_REQUIRE(!CreateAndActivateUTXOSnapshot(this));
        BOOST_CHECK(!chainman.ActiveChainstate().m_from_snapshot_blockhash);
        BOOST_CHECK(!chainman.SnapshotBlockhash());

        // Mine 10 more blocks, putting at us height 110 where a valid assumeutxo value can
        // be found.
        constexpr int snapshot_height = 110;
        mineBlocks(10);
        initial_size += 10;
        initial_total_coins += 10;

        // Should not load malleated snapshots
        BOOST_REQUIRE(!CreateAndActivateUTXOSnapshot(
            this, [](AutoFile& auto_infile, SnapshotMetadata& metadata) {
                // A UTXO is missing but count is correct
                metadata.m_coins_count -= 1;

                uint256 txid;
                auto_infile >> txid;
                // coins size
                (void)ReadCompactSize(auto_infile);
                // vout index
                (void)ReadCompactSize(auto_infile);
                Coin coin;
                auto_infile >> coin;
        }));

        BOOST_CHECK(!node::FindSnapshotChainstateDir(chainman.m_options.datadir));

        BOOST_REQUIRE(!CreateAndActivateUTXOSnapshot(
            this, [](AutoFile& auto_infile, SnapshotMetadata& metadata) {
                // Coins count is larger than coins in file
                metadata.m_coins_count += 1;
        }));
        BOOST_REQUIRE(!CreateAndActivateUTXOSnapshot(
            this, [](AutoFile& auto_infile, SnapshotMetadata& metadata) {
                // Coins count is smaller than coins in file
                metadata.m_coins_count -= 1;
        }));
        BOOST_REQUIRE(!CreateAndActivateUTXOSnapshot(
            this, [](AutoFile& auto_infile, SnapshotMetadata& metadata) {
                // Wrong hash
                metadata.m_base_blockhash = uint256::ZERO;
        }));
        BOOST_REQUIRE(!CreateAndActivateUTXOSnapshot(
            this, [](AutoFile& auto_infile, SnapshotMetadata& metadata) {
                // Wrong hash
                metadata.m_base_blockhash = uint256::ONE;
        }));

        BOOST_REQUIRE(CreateAndActivateUTXOSnapshot(this));
        BOOST_CHECK(fs::exists(*node::FindSnapshotChainstateDir(chainman.m_options.datadir)));

        // Ensure our active chain is the snapshot chainstate.
        BOOST_CHECK(!chainman.ActiveChainstate().m_from_snapshot_blockhash->IsNull());
        BOOST_CHECK_EQUAL(
            *chainman.ActiveChainstate().m_from_snapshot_blockhash,
            *chainman.SnapshotBlockhash());

        Chainstate& snapshot_chainstate = chainman.ActiveChainstate();

        // To be checked against later when we try loading a subsequent snapshot.
        uint256 loaded_snapshot_blockhash{*chainman.SnapshotBlockhash()};

        // Each chainstate keeps its own Evo state, the snapshot chainstate's in
        // its own directory.
        BOOST_CHECK(fs::exists(node::SnapshotEvoDir(chainman.m_options.datadir)));
        BOOST_CHECK(&snapshot_chainstate.Evo() == &chainman.ActiveEvo());
        BOOST_CHECK(&BackgroundChainstate(chainman).Evo() != &chainman.ActiveEvo());
        BOOST_CHECK(snapshot_chainstate.Evo().evodb->VerifyBestBlock(loaded_snapshot_blockhash));
        BOOST_CHECK(BackgroundChainstate(chainman).Evo().evodb->VerifyBestBlock(loaded_snapshot_blockhash));

        {
            LOCK(::cs_main);

            fs::path found = *node::FindSnapshotChainstateDir(chainman.m_options.datadir);

            // Note: WriteSnapshotBaseBlockhash() is implicitly tested above.
            BOOST_CHECK_EQUAL(
                *node::ReadSnapshotBaseBlockhash(found),
                *chainman.SnapshotBlockhash());
        }

        const auto& au_data = ::Params().AssumeutxoForHeight(snapshot_height);
        const CBlockIndex* tip = WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());

        BOOST_CHECK_EQUAL(tip->m_chain_tx_count, au_data->m_chain_tx_count);

        // Make some assertions about the both chainstates. These checks ensure the
        // legacy chainstate hasn't changed and that the newly created chainstate
        // reflects the expected content.
        {
            LOCK(::cs_main);
            int chains_tested{0};

            for (Chainstate* chainstate : chainman.GetAll()) {
                BOOST_TEST_MESSAGE("Checking coins in " << chainstate->ToString());
                CCoinsViewCache& coinscache = chainstate->CoinsTip();

                // Both caches will be empty initially.
                BOOST_CHECK_EQUAL((unsigned int)0, coinscache.GetCacheSize());

                size_t total_coins{0};

                for (CTransactionRef& txn : m_coinbase_txns) {
                    COutPoint op{txn->GetHash(), 0};
                    BOOST_CHECK(coinscache.HaveCoin(op));
                    total_coins++;
                }

                BOOST_CHECK_EQUAL(initial_size , coinscache.GetCacheSize());
                BOOST_CHECK_EQUAL(total_coins, initial_total_coins);
                chains_tested++;
            }

            BOOST_CHECK_EQUAL(chains_tested, 2);
        }

        // Mine some new blocks on top of the activated snapshot chainstate.
        constexpr size_t new_coins{100};
        mineBlocks(new_coins);  // Defined in TestChain100Setup.

        const uint256 snapshot_tip = WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip()->GetBlockHash());
        BOOST_CHECK(snapshot_chainstate.Evo().evodb->VerifyBestBlock(snapshot_tip));
        BOOST_CHECK(BackgroundChainstate(chainman).Evo().evodb->VerifyBestBlock(loaded_snapshot_blockhash));

        {
            LOCK(::cs_main);
            size_t coins_in_active{0};
            size_t coins_in_background{0};
            size_t coins_missing_from_background{0};

            for (Chainstate* chainstate : chainman.GetAll()) {
                BOOST_TEST_MESSAGE("Checking coins in " << chainstate->ToString());
                CCoinsViewCache& coinscache = chainstate->CoinsTip();
                bool is_background = chainstate != &chainman.ActiveChainstate();

                for (CTransactionRef& txn : m_coinbase_txns) {
                    COutPoint op{txn->GetHash(), 0};
                    if (coinscache.HaveCoin(op)) {
                        (is_background ? coins_in_background : coins_in_active)++;
                    } else if (is_background) {
                        coins_missing_from_background++;
                    }
                }
            }

            BOOST_CHECK_EQUAL(coins_in_active, initial_total_coins + new_coins);
            BOOST_CHECK_EQUAL(coins_in_background, initial_total_coins);
            BOOST_CHECK_EQUAL(coins_missing_from_background, new_coins);
        }

        // Snapshot should refuse to load after one has already loaded.
        BOOST_REQUIRE(!CreateAndActivateUTXOSnapshot(this));

        // Snapshot blockhash should be unchanged.
        BOOST_CHECK_EQUAL(
            *chainman.ActiveChainstate().m_from_snapshot_blockhash,
            loaded_snapshot_blockhash);
        return std::make_tuple(&validation_chainstate, &snapshot_chainstate);
    }

    // Simulate a restart of the node by optionally flushing all state to disk,
    // clearing the existing ChainstateManager, and unloading the block index.
    //
    // @returns a reference to the "restarted" ChainstateManager
    ChainstateManager& SimulateNodeRestart(bool flush_chainstates = true)
    {
        ChainstateManager& chainman = *Assert(m_node.chainman);

        BOOST_TEST_MESSAGE("Simulating node restart");
        {
            if (flush_chainstates) {
                for (Chainstate* cs : chainman.GetAll()) {
                    LOCK(::cs_main);
                    cs->ForceFlushStateToDisk();
                }
            }
            // Process all callbacks referring to the old manager before wiping it.
            m_node.validation_signals->SyncWithValidationInterfaceQueue();
            LOCK(::cs_main);
            chainman.ResetChainstates();
            m_node.llmq_ctx.reset();
            BOOST_CHECK_EQUAL(chainman.GetAll().size(), 0);
            m_node.notifications = std::make_unique<KernelNotifications>(*Assert(m_node.shutdown), m_node.exit_status);
            const ChainstateManager::Options chainman_opts{
                .chainparams = ::Params(),
                .datadir = chainman.m_options.datadir,
                .superblock_status = [&sbman = *m_node.sbman](const CDeterministicMNList& mn_list, int height) { return sbman.GetStatus(mn_list, height); },
                .mn_sync = m_node.mn_sync.get(),
                .instantsend_evidence = chainman.m_options.instantsend_evidence,
                .notifications = *m_node.notifications,
                .signals = m_node.validation_signals.get(),
            };
            const BlockManager::Options blockman_opts{
                .chainparams = chainman_opts.chainparams,
                .blocks_dir = m_args.GetBlocksDirPath(),
                .notifications = chainman_opts.notifications,
            };
            // For robustness, ensure the old manager is destroyed before creating a
            // new one.
            m_node.chainman.reset();
            m_node.chainman = std::make_unique<ChainstateManager>(*Assert(m_node.shutdown), chainman_opts, blockman_opts);
        }
        return *Assert(m_node.chainman);
    }
};

//! Test basic snapshot activation.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_activate_snapshot, SnapshotTestSetup)
{
    this->SetupSnapshot();
}

//! A snapshot whose base's chain has an invalid block, or a block that conflicts
//! with a ChainLock, is refused.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_refused_on_bad_base_chain, SnapshotTestSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    mineBlocks(10);
    CBlockIndex* base{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    BOOST_REQUIRE_EQUAL(base->nHeight, 110);

    const fs::path snapshot_path{m_path_root / "bad_base_chain_snapshot.dat"};
    {
        AutoFile out{fsbridge::fopen(snapshot_path, "wb")};
        CreateUTXOSnapshot(m_node, chainman.ActiveChainstate(), out, snapshot_path, snapshot_path);
    }
    const auto activate{[&] {
        AutoFile in{fsbridge::fopen(snapshot_path, "rb")};
        SnapshotMetadata metadata{chainman.GetParams().MessageStart()};
        in >> metadata;
        return chainman.ActivateSnapshot(in, metadata, /*in_memory=*/false);
    }};

    // The base's parent is invalid; the active tip falls behind the base.
    {
        BlockValidationState state;
        BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(state, base->pprev));
    }
    {
        const auto res{activate()};
        BOOST_CHECK(!res);
        BOOST_CHECK_EQUAL(util::ErrorString(res).original,
                          strprintf("The base block header (%s) is part of an invalid chain", base->GetBlockHash().ToString()));
    }

    // The parent is valid again but conflicts with a ChainLock.
    {
        LOCK(::cs_main);
        chainman.ActiveChainstate().ResetBlockFailureFlags(base->pprev);
        base->pprev->nStatus |= BLOCK_CONFLICT_CHAINLOCK;
    }
    {
        ASSERT_DEBUG_LOG("in the snapshot base's chain is invalid or conflicts with a ChainLock");
        BOOST_CHECK(!activate());
    }
    BOOST_CHECK(!chainman.SnapshotBlockhash());
    BOOST_CHECK(!node::FindSnapshotChainstateDir(chainman.m_options.datadir));
}

//! A snapshot needs strictly more work than the active chain. Its base must not
//! get through when the active tip is another block with the same work, even
//! though CBlockIndexWorkComparator ranks the base ahead because it was received
//! first: the background chainstate would stay on the active tip, and the next
//! startup would reject the snapshot at its base.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_refused_at_equal_work, SnapshotTestSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    mineBlocks(10);
    CBlockIndex* base{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    BOOST_REQUIRE_EQUAL(base->nHeight, 110);

    const fs::path snapshot_path{m_path_root / "equal_work_snapshot.dat"};
    {
        AutoFile out{fsbridge::fopen(snapshot_path, "wb")};
        CreateUTXOSnapshot(m_node, chainman.ActiveChainstate(), out, snapshot_path, snapshot_path);
    }

    // Replace the base by a sibling with the same work, then clear the base's
    // failure flags without activating it again.
    {
        BlockValidationState state;
        BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(state, base));
    }
    CreateAndProcessBlock({}, CScript() << OP_TRUE);
    {
        LOCK(::cs_main);
        const CBlockIndex* tip{chainman.ActiveTip()};
        BOOST_REQUIRE(tip != base);
        BOOST_REQUIRE_EQUAL(tip->nHeight, base->nHeight);
        chainman.ActiveChainstate().ResetBlockFailureFlags(base);
        BOOST_CHECK(tip->nChainWork == base->nChainWork);
        BOOST_CHECK(node::CBlockIndexWorkComparator()(tip, base));
    }

    AutoFile in{fsbridge::fopen(snapshot_path, "rb")};
    SnapshotMetadata metadata{chainman.GetParams().MessageStart()};
    in >> metadata;
    BOOST_CHECK(!chainman.ActivateSnapshot(in, metadata, /*in_memory=*/false));
    BOOST_CHECK(!chainman.SnapshotBlockhash());
    BOOST_CHECK(!node::FindSnapshotChainstateDir(chainman.m_options.datadir));
}

//! A snapshot chainstate on a cold EvoDB, which never derived the MN lists
//! below the snapshot base. While a test holds a ScopedDIP3FromGenesis, DIP3
//! is active at the base, so a block that needs one of those lists stalls the
//! chainstate on its own Evo state.
struct EvoStallTestSetup : SnapshotTestSetup {
    Chainstate& m_snapshot_cs{*std::get<1>(SetupSnapshot())};

    CBlockIndex* SnapshotTip() const { return WITH_LOCK(::cs_main, return m_snapshot_cs.m_chain.Tip()); }

    //! Mine until the next block is outside every regtest LLMQ mining window
    //! (dkgInterval 24, windows end at offset 20), so it needs no quorum
    //! commitment.
    void MineOutsideLLMQWindows()
    {
        while (WITH_LOCK(::cs_main, return (m_snapshot_cs.m_chain.Height() + 1) % 24) < 21) {
            const int height{WITH_LOCK(::cs_main, return m_snapshot_cs.m_chain.Height())};
            mineBlocks(1);
            BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return m_snapshot_cs.m_chain.Height()), height + 1);
        }
    }

    //! Make undoing `block` change the MN list, which needs the pre-base list.
    void MakeUndoNeedPreBaseList(const CBlockIndex& block)
    {
        LOCK(::cs_main);
        CDeterministicMNListDiff diff;
        diff.removedMns.emplace(0);
        // The key mirrors DB_LIST_DIFF in evo/deterministicmns.cpp.
        CEvoDB& evodb{*m_snapshot_cs.Evo().evodb};
        auto tx{evodb.BeginTransaction()};
        evodb.Write(std::make_pair(std::string{"dmn_D4"}, block.GetBlockHash()), diff);
        tx->Commit();
        BOOST_REQUIRE(evodb.CommitRootTransaction());
    }

    //! A CbTx block on `parent` at `height`, built from `block_template`.
    static std::shared_ptr<const CBlock> ChildOf(const CBlock& block_template, const CBlock& parent, int height,
                                                 CCbTx::Version version = CCbTx::Version::MERKLE_ROOT_QUORUMS)
    {
        CBlock child{block_template};
        child.hashPrevBlock = parent.GetHash();
        CMutableTransaction coinbase{*child.vtx[0]};
        coinbase.vin[0].scriptSig = CScript{} << height << CScriptNum{1};
        child.vtx[0] = MakeTransactionRef(std::move(coinbase));
        return std::make_shared<const CBlock>(MakeCbTxBlock(child, height, version));
    }
};

//! A historical block body this node does not have is local state, not
//! invalidity: a snapshot chainstate that has to rebuild the credit pool or the
//! EHF signals from it stalls, and the block it was connecting stays valid.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_missing_body_stalls, EvoStallTestSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    Chainstate* snapshot_chainstate{&m_snapshot_cs};
    CBlockIndex* tip{SnapshotTip()};
    const CBlock template_block{CreateBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()), *snapshot_chainstate)};
    // Prune the tip's body.
    const uint32_t tip_status{WITH_LOCK(::cs_main, return tip->nStatus)};
    {
        LOCK(::cs_main);
        chainman.m_blockman.m_have_pruned = true;
        tip->nStatus &= ~(BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO);
    }

    // With V20 active, the next block needs the credit pool at the tip, which
    // the snapshot view has to rebuild from the bodies.
    ScopedDIP3FromGenesis dip3_active;
    Consensus::Params& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct V20HeightRestore {
        Consensus::Params& params;
        const int height;
        ~V20HeightRestore() { params.V20Height = height; }
    } v20_restore{consensus, std::exchange(consensus.V20Height, 1)};
    const auto block{std::make_shared<const CBlock>(
        MakeCbTxBlock(template_block, tip->nHeight + 1, CCbTx::Version::CLSIG_AND_BALANCE))};
    // Connecting it announces the stall as a local error, which blames no peer.
    const auto checked{std::make_shared<BlockCheckedCatcher>(block->GetHash())};
    m_node.validation_signals->RegisterSharedValidationInterface(checked);
    BOOST_CHECK(!chainman.ProcessNewBlock(block, /*force_processing=*/true, /*new_block=*/nullptr));
    m_node.validation_signals->UnregisterSharedValidationInterface(checked);
    BOOST_REQUIRE(checked->state);
    BOOST_CHECK(IsLocalEvoStateError(*checked->state));
    BlockValidationState state;
    BOOST_CHECK(!snapshot_chainstate->ActivateBestChain(state, block));
    BOOST_CHECK(IsLocalEvoStateError(state));
    {
        LOCK(::cs_main);
        const CBlockIndex* index{chainman.m_blockman.LookupBlockIndex(block->GetHash())};
        BOOST_REQUIRE(index);
        BOOST_CHECK_EQUAL(index->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK_EQUAL(snapshot_chainstate->m_chain.Tip(), tip);
    }
    BOOST_CHECK(!*Assert(m_node.shutdown));

    // A tip body this node has but cannot read is not the block's fault
    // either: checking the block stops the node, as a block ConnectTip cannot
    // read does.
    {
        LOCK(::cs_main);
        const uint32_t pruned_status{tip->nStatus};
        const int tip_file{tip->nFile};
        tip->nStatus = tip_status;
        tip->nFile = 999999;
        BlockValidationState read_state;
        BOOST_CHECK(!TestBlockValidity(read_state, *m_node.chainlocks, *m_node.chainman->ActiveEvo().evodb, Params(), *snapshot_chainstate,
                                       *block, tip, /*fCheckPOW=*/true, /*fCheckMerkleRoot=*/true));
        BOOST_CHECK(read_state.IsError());
        BOOST_CHECK(!IsLocalEvoStateError(read_state));
        BOOST_CHECK_EQUAL(tip->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK(*Assert(m_node.shutdown));
        BOOST_CHECK(Assert(m_node.shutdown)->reset());
        tip->nFile = tip_file;
        tip->nStatus = pruned_status;
    }
    // Processing a sibling that needs it stops the node the same way, and
    // leaves the sibling valid.
    {
        CBlock sibling_template{template_block};
        ++sibling_template.nTime;
        const auto sibling{std::make_shared<const CBlock>(
            MakeCbTxBlock(sibling_template, tip->nHeight + 1, CCbTx::Version::CLSIG_AND_BALANCE))};
        const auto [pruned_status, tip_file]{WITH_LOCK(::cs_main, return std::make_pair(tip->nStatus, tip->nFile))};
        WITH_LOCK(::cs_main, tip->nStatus = tip_status; tip->nFile = 999999);
        BOOST_CHECK(!chainman.ProcessNewBlock(sibling, /*force_processing=*/true, /*new_block=*/nullptr));
        LOCK(::cs_main);
        const CBlockIndex* sibling_index{chainman.m_blockman.LookupBlockIndex(sibling->GetHash())};
        BOOST_REQUIRE(sibling_index);
        BOOST_CHECK_EQUAL(sibling_index->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK_EQUAL(snapshot_chainstate->m_chain.Tip(), tip);
        BOOST_CHECK(*Assert(m_node.shutdown));
        BOOST_CHECK(Assert(m_node.shutdown)->reset());
        tip->nFile = tip_file;
        tip->nStatus = pruned_status;
    }

    // Checking a child's EHF signals never rebuilds those of the block it
    // extends, which was never connected: the snapshot chainstate lacks them.
    const auto child{ChildOf(template_block, *block, tip->nHeight + 2, CCbTx::Version::CLSIG_AND_BALANCE)};
    chainman.ProcessNewBlock(child, /*force_processing=*/true, /*new_block=*/nullptr);
    {
        LOCK(::cs_main);
        const CBlockIndex* child_index{chainman.m_blockman.LookupBlockIndex(child->GetHash())};
        BOOST_REQUIRE(child_index);
        BlockValidationState mnhf_state;
        BOOST_CHECK_THROW(snapshot_chainstate->Evo().special_tx->m_mnhfman->ProcessBlock(*child, child_index, /*fJustCheck=*/true, mnhf_state),
                          BlockDataUnavailableError);
    }
    {
        LOCK(::cs_main);
        tip->nStatus = tip_status;
        chainman.m_blockman.m_have_pruned = false;
    }
}

//! A block that needs the pre-base MN list stalls the chainstate with a local
//! error instead of being marked invalid. Each stalled block is validated
//! once, however many branches stall, startup's block import goes on past the
//! stall, and a branch that needs no unavailable state still advances the
//! chain although every stalled branch has more work.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_stall_passes_over_stalled_branches, EvoStallTestSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    MineOutsideLLMQWindows();
    const CBlockIndex* snapshot_tip{SnapshotTip()};
    const CBlock template_block{CreateBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()), m_snapshot_cs)};

    std::optional<ScopedDIP3FromGenesis> dip3_active{std::in_place};
    int evo_state_errors{0};
    const auto log_callback{LogInstance().PushBackCallback([&](const std::string& line) {
        if (line.find("local Evo state error") != std::string::npos) ++evo_state_errors;
    })};
    int alerts{0};
    const boost::signals2::scoped_connection alert_connection{uiInterface.NotifyAlertChanged_connect([&] { ++alerts; })};
    const auto block{std::make_shared<const CBlock>(MakeCbTxBlock(template_block, snapshot_tip->nHeight + 1))};
    BOOST_CHECK(!chainman.ProcessNewBlock(block, /*force_processing=*/true, /*new_block=*/nullptr));
    BlockValidationState state;
    BOOST_CHECK(!m_snapshot_cs.ActivateBestChain(state, block));
    BOOST_CHECK(IsLocalEvoStateError(state));
    BOOST_CHECK(state.GetLocalEvoStateResult() == LocalEvoStateResult::UNAVAILABLE);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "evo-local-unavailable");
    chainman.CheckBlockIndex();

    // Longer branches, each stalling at its own first block, are out of reach
    // together: no stall makes the chainstate forget another.
    BOOST_CHECK(!chainman.ProcessNewBlock(ChildOf(template_block, *block, snapshot_tip->nHeight + 2),
                                          /*force_processing=*/true, /*new_block=*/nullptr));
    // However many there are: every stalled block is remembered.
    constexpr int stalled_branches{40};
    for (int i{1}; i < stalled_branches; ++i) {
        CBlock other_template{template_block};
        other_template.nTime += i;
        const auto other{std::make_shared<const CBlock>(MakeCbTxBlock(other_template, snapshot_tip->nHeight + 1))};
        BOOST_CHECK(!chainman.ProcessNewBlock(other, /*force_processing=*/true, /*new_block=*/nullptr));
        BOOST_CHECK(!chainman.ProcessNewBlock(ChildOf(template_block, *other, snapshot_tip->nHeight + 2),
                                              /*force_processing=*/true, /*new_block=*/nullptr));
    }
    BOOST_CHECK_LE(alerts, 1);

    // Startup's block import goes on past the stalled chainstate instead of
    // aborting the node.
    {
        ASSERT_DEBUG_LOG("Chainstate cannot advance yet");
        node::ImportBlocks(chainman, /*vImportFiles=*/{});
    }
    BOOST_CHECK(!*Assert(m_node.shutdown));
    BOOST_CHECK(Assert(m_node.shutdown)->reset());

    // Retrying cannot succeed before the snapshot's Evo state changes, so each
    // stalled block was validated once and every later attempt refused it
    // outright.
    LogInstance().DeleteCallback(log_callback);
    BOOST_CHECK_EQUAL(evo_state_errors, stalled_branches);
    {
        LOCK(::cs_main);
        const CBlockIndex* index{chainman.m_blockman.LookupBlockIndex(block->GetHash())};
        BOOST_REQUIRE(index);
        BOOST_CHECK_EQUAL(index->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK_EQUAL(m_snapshot_cs.m_chain.Tip(), snapshot_tip);
    }
    chainman.CheckBlockIndex();

    // The stalls keep out only the branches through the stalled blocks: a
    // block that needs no unavailable data still advances the chain, although
    // every stalled branch has more work.
    dip3_active.reset();
    const auto usable{std::make_shared<const CBlock>(template_block)};
    BOOST_CHECK(chainman.ProcessNewBlock(usable, /*force_processing=*/true, /*new_block=*/nullptr));
    BOOST_CHECK_EQUAL(SnapshotTip()->GetBlockHash(), usable->GetHash());
}

//! A chainstate that stalls partway back still announces the tip it got to,
//! whether it was invalidating a block, moving away from a block that
//! conflicts with a ChainLock, or reorganizing.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_stall_partway_back_announces_tip, EvoStallTestSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    MineOutsideLLMQWindows();
    const CBlockIndex* snapshot_tip{SnapshotTip()};
    const CBlock template_block{CreateBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()), m_snapshot_cs)};

    // A stalled branch, `block` and its child, and the block `usable` on the
    // same parent, which needs no unavailable data and becomes the tip.
    std::optional<ScopedDIP3FromGenesis> dip3_active{std::in_place};
    const auto block{std::make_shared<const CBlock>(MakeCbTxBlock(template_block, snapshot_tip->nHeight + 1))};
    const auto behind_block{ChildOf(template_block, *block, snapshot_tip->nHeight + 2)};
    BOOST_CHECK(!chainman.ProcessNewBlock(block, /*force_processing=*/true, /*new_block=*/nullptr));
    BOOST_CHECK(!chainman.ProcessNewBlock(behind_block, /*force_processing=*/true, /*new_block=*/nullptr));
    dip3_active.reset();
    const auto usable{std::make_shared<const CBlock>(template_block)};
    BOOST_REQUIRE(chainman.ProcessNewBlock(usable, /*force_processing=*/true, /*new_block=*/nullptr));
    BOOST_REQUIRE_EQUAL(SnapshotTip()->GetBlockHash(), usable->GetHash());

    // Undoing `usable` stalls once it changes the MN list: that needs the
    // pre-base list.
    CBlockIndex* usable_index{WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(usable->GetHash()))};
    MakeUndoNeedPreBaseList(*usable_index);
    TipAnnouncements tips;
    m_node.validation_signals->RegisterValidationInterface(&tips);
    // After each step the block index is consistent with wherever the chain
    // got to.
    const auto check_announced{[&](const CBlockIndex* expected_tip) {
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        BOOST_CHECK_EQUAL(SnapshotTip(), expected_tip);
        BOOST_CHECK_EQUAL(tips.synchronous, expected_tip);
        BOOST_CHECK_EQUAL(tips.queued, expected_tip);
        chainman.CheckBlockIndex();
    }};

    mineBlocks(1);
    CBlockIndex* above_usable{SnapshotTip()};
    dip3_active.emplace();
    BlockValidationState state;
    BOOST_CHECK(!m_snapshot_cs.InvalidateBlock(state, usable_index));
    BOOST_CHECK(IsLocalEvoStateError(state));
    check_announced(usable_index);

    // Resetting the block it was asked to invalidate, as a temporary
    // invalidation does, leaves none of the blocks the stalled attempt
    // disconnected marked invalid.
    dip3_active.reset();
    {
        LOCK(::cs_main);
        m_snapshot_cs.ResetBlockFailureFlags(usable_index);
        BOOST_CHECK_EQUAL(above_usable->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK_EQUAL(usable_index->nStatus & BLOCK_FAILED_MASK, 0U);
    }
    BOOST_REQUIRE(m_snapshot_cs.ActivateBestChain(state));
    BOOST_REQUIRE_EQUAL(SnapshotTip(), above_usable);

    // Invalidating it again is refused before anything is disconnected: the
    // stall still stands, so nothing is announced and no block is marked.
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    tips.synchronous = tips.queued = nullptr;
    state = BlockValidationState();
    BOOST_CHECK(!m_snapshot_cs.InvalidateBlock(state, usable_index));
    BOOST_CHECK(IsLocalEvoStateError(state));
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK(tips.synchronous == nullptr && tips.queued == nullptr);
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(m_snapshot_cs.m_chain.Tip(), above_usable);
        BOOST_CHECK_EQUAL(above_usable->nStatus & BLOCK_FAILED_MASK, 0U);
    }

    // Enforcing a ChainLock on the stalled sibling moves the chain away from
    // `usable`.
    const CBlockIndex* stalled_sibling{WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(block->GetHash()))};
    m_snapshot_cs.EnforceBlock(state, stalled_sibling);
    check_announced(usable_index);
    BOOST_CHECK(WITH_LOCK(::cs_main, return above_usable->nStatus & BLOCK_CONFLICT_CHAINLOCK));

    // A reorganization from a new tip above `usable` to a longer branch that
    // forks at `usable` disconnects that tip, then stalls connecting the
    // branch. The tip it left was mined before DIP3 counted from genesis and
    // no longer connects either, so the chain stays at `usable`.
    // The stalled branch through `block`, whose body is pruned, is set aside
    // each time the stall lists it again, and linked once when the body
    // arrives.
    CBlockIndex* pruned{WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(block->GetHash()))};
    const CBlockIndex* behind_pruned{
        WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(behind_block->GetHash()))};
    BOOST_REQUIRE(pruned && behind_pruned);
    WITH_LOCK(::cs_main, chainman.m_blockman.m_have_pruned = true; pruned->nStatus &= ~BLOCK_HAVE_DATA);
    mineBlocks(1);
    dip3_active.emplace();
    const auto reorg_first{ChildOf(template_block, *usable, snapshot_tip->nHeight + 2)};
    const auto reorg_second{ChildOf(template_block, *reorg_first, snapshot_tip->nHeight + 3)};
    chainman.ProcessNewBlock(reorg_first, /*force_processing=*/true, /*new_block=*/nullptr);
    BOOST_CHECK(!chainman.ProcessNewBlock(reorg_second, /*force_processing=*/true, /*new_block=*/nullptr));
    check_announced(usable_index);
    {
        LOCK(::cs_main);
        const auto [first, last]{chainman.m_blockman.m_blocks_unlinked.equal_range(pruned)};
        BOOST_CHECK_EQUAL(std::count_if(first, last, [&](const auto& entry) { return entry.second == behind_pruned; }), 1);
    }
    chainman.ProcessNewBlock(block, /*force_processing=*/true, /*new_block=*/nullptr);
    {
        LOCK(::cs_main);
        BOOST_CHECK(pruned->nStatus & BLOCK_HAVE_DATA);
        BOOST_CHECK_EQUAL(behind_pruned->nSequenceId, pruned->nSequenceId + 1);
        chainman.m_blockman.m_have_pruned = false;
    }
    chainman.CheckBlockIndex();

    m_node.validation_signals->UnregisterValidationInterface(&tips);
}

//! A chainstate whose first disconnect stalls has not moved, so its best
//! header stays where it was, whether it was invalidating that block or moving
//! away from it for a ChainLock.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_stall_keeps_best_header, EvoStallTestSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    Chainstate* snapshot_chainstate{&m_snapshot_cs};
    MineOutsideLLMQWindows();
    const CBlock sibling_template{CreateBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()), *snapshot_chainstate)};
    mineBlocks(1);
    CBlockIndex* tip{SnapshotTip()};
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return chainman.m_best_header), tip);
    MakeUndoNeedPreBaseList(*tip);
    ScopedDIP3FromGenesis dip3_active;
    const auto check_unmoved{[&] {
        WITH_LOCK(::cs_main, BOOST_CHECK_EQUAL(snapshot_chainstate->m_chain.Tip(), tip));
        WITH_LOCK(::cs_main, BOOST_CHECK_EQUAL(chainman.m_best_header, tip));
        chainman.CheckBlockIndex();
    }};

    BlockValidationState state;
    BOOST_CHECK(!snapshot_chainstate->InvalidateBlock(state, tip));
    BOOST_CHECK(IsLocalEvoStateError(state));
    check_unmoved();

    const auto sibling{std::make_shared<const CBlock>(MakeCbTxBlock(sibling_template, tip->nHeight))};
    chainman.ProcessNewBlock(sibling, /*force_processing=*/true, /*new_block=*/nullptr);
    const CBlockIndex* sibling_index{WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(sibling->GetHash()))};
    BOOST_REQUIRE(sibling_index);
    BlockValidationState enforce_state;
    snapshot_chainstate->EnforceBlock(enforce_state, sibling_index);
    BOOST_CHECK(IsLocalEvoStateError(enforce_state));
    check_unmoved();
}

//! A ChainLock enforcement that stalls partway back stops there, and the next
//! ChainLock round attempts it again. Going on with the stall's error would
//! connect a sibling of the disconnected tip and record its consensus failure
//! as another stall instead of marking it invalid.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_stalled_chainlock_enforcement_stops, EvoStallTestSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    Chainstate* snapshot_chainstate{&m_snapshot_cs};
    // Stay outside every regtest LLMQ mining window, so no block below needs a
    // quorum commitment.
    while (WITH_LOCK(::cs_main, return snapshot_chainstate->m_chain.Height() % 24) != 20) {
        const int height{WITH_LOCK(::cs_main, return snapshot_chainstate->m_chain.Height())};
        mineBlocks(1);
        BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return snapshot_chainstate->m_chain.Height()), height + 1);
    }
    // A block of its own, not the one mined next from the same template.
    const auto other_than_mined{[&] {
        CBlock block{CreateBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()), *snapshot_chainstate)};
        ++block.nTime;
        while (!CheckProofOfWork(block.GetHash(), block.nBits, Params().GetConsensus())) {
            ++block.nNonce;
        }
        return block;
    }};
    const CBlock locked_first{other_than_mined()};
    mineBlocks(1);
    CBlockIndex* stalling{SnapshotTip()};
    const CBlock sibling{other_than_mined()};
    mineBlocks(1);
    MakeUndoNeedPreBaseList(*stalling);

    // A sibling of the tip, received before the ChainLock, at the height the
    // ChainLock locks another block, plus an unvalidated header above the
    // disconnecting tip so the stall has to drop m_best_header off that branch.
    BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(sibling), /*force_processing=*/true,
                                           /*new_block=*/nullptr));
    const CBlockIndex* mined_tip{SnapshotTip()};
    CBlockHeader above_tip{mined_tip->GetBlockHeader()};
    above_tip.hashPrevBlock = mined_tip->GetBlockHash();
    above_tip.nTime = mined_tip->GetBlockTime() + 1;
    above_tip.nNonce = 0;
    while (!CheckProofOfWork(above_tip.GetHash(), above_tip.nBits, Params().GetConsensus())) {
        ++above_tip.nNonce;
    }
    CBlockHeader locked_second{locked_first.GetBlockHeader()};
    locked_second.hashPrevBlock = locked_first.GetHash();
    while (!CheckProofOfWork(locked_second.GetHash(), locked_second.nBits, Params().GetConsensus())) {
        ++locked_second.nNonce;
    }
    BlockValidationState state;
    BOOST_REQUIRE(chainman.ProcessNewBlockHeaders({above_tip}, state));
    BOOST_REQUIRE(chainman.ProcessNewBlockHeaders({locked_first.GetBlockHeader(), locked_second}, state));
    CBlockIndex* sibling_index;
    const CBlockIndex* locked_index;
    const CBlockIndex* above_tip_index;
    {
        LOCK(::cs_main);
        sibling_index = chainman.m_blockman.LookupBlockIndex(sibling.GetHash());
        locked_index = chainman.m_blockman.LookupBlockIndex(locked_second.GetHash());
        above_tip_index = chainman.m_blockman.LookupBlockIndex(above_tip.GetHash());
        BOOST_REQUIRE_EQUAL(chainman.m_best_header, above_tip_index);
    }
    BOOST_REQUIRE(sibling_index && locked_index && above_tip_index);
    BOOST_REQUIRE_EQUAL(locked_index->nHeight, sibling_index->nHeight);

    constexpr const char* spork_key{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(spork_key));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_19_CHAINLOCKS_ENABLED, 0).has_value());
    m_node.clhandler->CheckActiveState();
    BOOST_REQUIRE(m_node.chainlocks->UpdateBestChainlock(
        locked_index->GetBlockHash(), chainlock::ChainLockSig{locked_index->nHeight, locked_index->GetBlockHash(), {}},
        locked_index));

    ScopedDIP3FromGenesis dip3_active;
    m_node.clhandler->EnforceBestChainLock();
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(snapshot_chainstate->m_chain.Tip(), stalling);
        BOOST_CHECK_EQUAL(sibling_index->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK_EQUAL(sibling_index->nStatus & BLOCK_CONFLICT_CHAINLOCK, 0U);
        BOOST_CHECK_EQUAL(chainman.m_best_header, locked_index);
    }

    // The next attempt to advance the chain finds the sibling invalid.
    state = BlockValidationState();
    snapshot_chainstate->ActivateBestChain(state);
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(snapshot_chainstate->m_chain.Tip(), stalling);
        BOOST_CHECK(sibling_index->nStatus & BLOCK_FAILED_VALID);
        BOOST_CHECK_EQUAL(chainman.m_best_header, locked_index);
    }
    chainman.CheckBlockIndex();

    m_node.chainlocks->ResetChainlock();
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_19_CHAINLOCKS_ENABLED, 4070908800).has_value());
}

//! Enforcing a ChainLock recalculates m_best_header whether the best header was
//! stepped back with the disconnected tip, sat on unvalidated headers above the
//! conflicting chain, or sat on a non-active conflicting header branch, while
//! preserving a higher-work non-conflicting best header.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_enforce_block_updates_best_header, TestChain100Setup)
{
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    Chainstate& active{chainman.ActiveChainstate()};
    const CScript coinbase_script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};
    const CBlock block_template{CreateBlock({}, coinbase_script, active)};

    const auto add_block = [&](const CBlockIndex& parent, uint32_t time_offset) {
        CBlock block{block_template};
        block.hashPrevBlock = parent.GetBlockHash();
        block.nTime = std::max<uint32_t>(parent.GetBlockTime(), static_cast<uint32_t>(parent.GetMedianTimePast())) + time_offset;
        CMutableTransaction coinbase{*block.vtx[0]};
        coinbase.vin[0].scriptSig = CScript{} << (parent.nHeight + 1) << CScriptNum{static_cast<int64_t>(time_offset)};
        block.vtx[0] = MakeTransactionRef(std::move(coinbase));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        block.nNonce = 0;
        while (!CheckProofOfWork(block.GetHash(), block.nBits, Params().GetConsensus())) {
            ++block.nNonce;
        }
        BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true,
                                               /*new_block=*/nullptr));
        const CBlockIndex* idx{WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(block.GetHash()))};
        BOOST_REQUIRE(idx);
        return idx;
    };

    const auto add_header = [&](const CBlockIndex& parent, uint32_t time_offset) {
        CBlockHeader header{parent.GetBlockHeader()};
        header.hashPrevBlock = parent.GetBlockHash();
        header.nTime = std::max<uint32_t>(parent.GetBlockTime(), static_cast<uint32_t>(parent.GetMedianTimePast())) + time_offset;
        header.nNonce = 0;
        while (!CheckProofOfWork(header.GetHash(), header.nBits, Params().GetConsensus())) {
            ++header.nNonce;
        }
        BlockValidationState hdr_state;
        BOOST_REQUIRE(chainman.ProcessNewBlockHeaders({header}, hdr_state));
        const CBlockIndex* idx{WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(header.GetHash()))};
        BOOST_REQUIRE(idx);
        return idx;
    };

    // Case 1: m_best_header is the active tip of the losing fork and is stepped
    // back to the fork point during disconnection.
    const CBlockIndex* fork1{WITH_LOCK(::cs_main, return active.m_chain.Tip())};
    const CBlockIndex* b1{add_block(*fork1, 1)};
    const CBlockIndex* b2{add_block(*b1, 1)};
    const CBlockIndex* a1{add_block(*fork1, 2)};
    const CBlockIndex* a2{add_block(*a1, 1)};
    const CBlockIndex* a3{add_block(*a2, 1)};
    {
        LOCK(::cs_main);
        BOOST_REQUIRE_EQUAL(active.m_chain.Tip(), a3);
        BOOST_REQUIRE_EQUAL(chainman.m_best_header, a3);
    }

    BlockValidationState state;
    active.EnforceBlock(state, b2);
    BOOST_REQUIRE(active.ActivateBestChain(state));
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(active.m_chain.Tip(), b2);
        BOOST_CHECK_EQUAL(chainman.m_best_header, b2);
    }

    // Case 2: unvalidated headers sit above the losing active fork, so
    // disconnecting the active blocks does not step m_best_header back.
    const CBlockIndex* c1{add_block(*b2, 1)};
    const CBlockIndex* c2{add_block(*c1, 1)};
    const CBlockIndex* c3{add_header(*c2, 1)};
    const CBlockIndex* c4{add_header(*c3, 1)};
    const CBlockIndex* d1{add_block(*b2, 2)};
    {
        LOCK(::cs_main);
        BOOST_REQUIRE_EQUAL(active.m_chain.Tip(), c2);
        BOOST_REQUIRE_EQUAL(chainman.m_best_header, c4);
    }

    state = BlockValidationState();
    active.EnforceBlock(state, d1);
    BOOST_REQUIRE(active.ActivateBestChain(state));
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(active.m_chain.Tip(), d1);
        BOOST_CHECK_EQUAL(chainman.m_best_header, d1);
    }

    // Case 3: conflicting branch was never in the active chain (headers-only
    // fork with more work than both the active chain and the enforced block).
    const CBlockIndex* g1{add_block(*d1, 1)};
    const CBlockIndex* g2{add_block(*g1, 1)};
    const CBlockIndex* f1{add_block(*d1, 2)};
    const CBlockIndex* e1{add_header(*d1, 3)};
    const CBlockIndex* e2{add_header(*e1, 1)};
    const CBlockIndex* e3{add_header(*e2, 1)};
    {
        LOCK(::cs_main);
        BOOST_REQUIRE_EQUAL(active.m_chain.Tip(), g2);
        BOOST_REQUIRE(f1->IsValid(BLOCK_VALID_TRANSACTIONS));
        BOOST_REQUIRE_EQUAL(chainman.m_best_header, e3);
    }

    state = BlockValidationState();
    active.EnforceBlock(state, f1);
    BOOST_REQUIRE(active.ActivateBestChain(state));
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(active.m_chain.Tip(), f1);
        BOOST_CHECK_EQUAL(chainman.m_best_header, f1);
    }

    // Case 4 (negative): marking an unrelated lower-work sibling conflicting
    // leaves a higher-work non-conflicting m_best_header intact.
    const CBlockIndex* f2{add_header(*f1, 1)};
    const CBlockIndex* f3{add_header(*f2, 1)};
    const CBlockIndex* h2{add_header(*f1, 2)};
    BOOST_REQUIRE(h2 != f2);
    {
        LOCK(::cs_main);
        BOOST_REQUIRE_EQUAL(chainman.m_best_header, f3);
    }

    state = BlockValidationState();
    active.EnforceBlock(state, f2);
    {
        LOCK(::cs_main);
        BOOST_CHECK(h2->nStatus & BLOCK_CONFLICT_CHAINLOCK);
        BOOST_CHECK_EQUAL(chainman.m_best_header, f3);
    }

    // The remaining cases need the ChainLock itself: enforcement marks only
    // the siblings of the locked branch, so every other fork the lock rules
    // out is recognised by its ancestry.
    constexpr const char* spork_key{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(spork_key));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_19_CHAINLOCKS_ENABLED, 0).has_value());
    const auto lock = [&](const CBlockIndex* locked) {
        BOOST_REQUIRE(m_node.chainlocks->UpdateBestChainlock(
            locked->GetBlockHash(), chainlock::ChainLockSig{locked->nHeight, locked->GetBlockHash(), {}}, locked));
        state = BlockValidationState();
        active.EnforceBlock(state, locked);
        BOOST_REQUIRE(active.ActivateBestChain(state));
    };

    // Case 5: the unmarked headers-only fork f2..f4 leaves the active chain
    // below the fork point of the reorg and has more work than the locked
    // block, so it must not replace the displaced best header.
    const CBlockIndex* p1{add_block(*f1, 3)};
    const CBlockIndex* a4{add_block(*p1, 1)};
    const CBlockIndex* a5{add_block(*a4, 1)};
    const CBlockIndex* l1{add_block(*p1, 2)};
    const CBlockIndex* f4{add_header(*f3, 1)};
    {
        LOCK(::cs_main);
        BOOST_REQUIRE_EQUAL(active.m_chain.Tip(), a5);
        BOOST_REQUIRE_EQUAL(chainman.m_best_header, a5);
        BOOST_REQUIRE_EQUAL(f4->nHeight, a5->nHeight);
    }

    lock(l1);
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(active.m_chain.Tip(), l1);
        BOOST_CHECK_EQUAL(f2->nStatus & BLOCK_CONFLICT_CHAINLOCK, 0U);
        BOOST_CHECK_EQUAL(chainman.m_best_header, l1);
    }

    // Case 6: a header that arrives later on that fork is indexed, but does
    // not take the best header back.
    const CBlockIndex* f5{add_header(*f4, 1)};
    {
        LOCK(::cs_main);
        BOOST_CHECK(f5->nChainWork > l1->nChainWork);
        BOOST_CHECK_EQUAL(chainman.m_best_header, l1);
    }

    // Case 7: headers building on the locked block still become the best
    // header, until a ChainLock on an already active sibling rules them out
    // without marking anything.
    const CBlockIndex* n1{add_block(*l1, 1)};
    const CBlockIndex* x1{add_header(*l1, 2)};
    const CBlockIndex* x2{add_header(*x1, 1)};
    {
        LOCK(::cs_main);
        BOOST_REQUIRE_EQUAL(active.m_chain.Tip(), n1);
        BOOST_REQUIRE_EQUAL(chainman.m_best_header, x2);
    }

    lock(n1);
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(x1->nStatus & BLOCK_CONFLICT_CHAINLOCK, 0U);
        BOOST_CHECK_EQUAL(chainman.m_best_header, n1);
    }

    // Case 8 (negative): a ChainLock on an ancestor of the best header leaves
    // it intact.
    const CBlockIndex* n2{add_header(*n1, 1)};
    const CBlockIndex* n3{add_header(*n2, 1)};
    {
        LOCK(::cs_main);
        BOOST_REQUIRE_EQUAL(chainman.m_best_header, n3);
    }

    lock(n2);
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(active.m_chain.Tip(), n1);
        BOOST_CHECK_EQUAL(chainman.m_best_header, n3);
    }

    chainman.CheckBlockIndex();

    m_node.chainlocks->ResetChainlock();
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_19_CHAINLOCKS_ENABLED, 4070908800).has_value());
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_reconsider_block_candidates, SnapshotTestSetup)
{
    auto [background_chainstate, snapshot_chainstate] = this->SetupSnapshot();
    ChainstateManager& chainman = *Assert(m_node.chainman);

    // Build a valid fork block directly on the background tip. Since the
    // background tip is the snapshot base, this block is not on the path the
    // background chainstate is allowed to validate.
    CScript script_pub_key = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    CBlock fork_block = CreateBlock(/*txns=*/{}, script_pub_key, *background_chainstate);
    BOOST_REQUIRE_EQUAL(fork_block.hashPrevBlock, WITH_LOCK(::cs_main, return background_chainstate->m_chain.Tip()->GetBlockHash()));
    BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(fork_block), /*force_processing=*/true, /*new_block=*/nullptr));

    CBlockIndex* fork_index{WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(fork_block.GetHash()))};
    BOOST_REQUIRE(fork_index);

    {
        LOCK(::cs_main);
        const arith_uint256 original_work{fork_index->nChainWork};
        const CBlockIndex* snapshot_base{snapshot_chainstate->SnapshotBase()};
        BOOST_REQUIRE(snapshot_base);
        BOOST_REQUIRE_EQUAL(background_chainstate->m_chain.Tip(), snapshot_base);
        BOOST_REQUIRE(!snapshot_base->GetAncestor(fork_index->nHeight));

        // Make the fork the highest-work block and simulate validation having
        // marked it failed. ResetBlockFailureFlags used to add it only to the
        // invoking background chainstate's candidate set.
        fork_index->nChainWork = snapshot_chainstate->m_chain.Tip()->nChainWork + 1;
        fork_index->nStatus |= BLOCK_FAILED_VALID;
        chainman.m_failed_blocks.insert(fork_index);
        background_chainstate->setBlockIndexCandidates.erase(fork_index);
        snapshot_chainstate->setBlockIndexCandidates.erase(fork_index);

        background_chainstate->ResetBlockFailureFlags(fork_index);

        BOOST_CHECK(fork_index->IsValid());
        BOOST_CHECK_EQUAL(background_chainstate->setBlockIndexCandidates.count(fork_index), 0);
        BOOST_CHECK_EQUAL(snapshot_chainstate->setBlockIndexCandidates.count(fork_index), 1);
        for (const CBlockIndex* candidate : background_chainstate->setBlockIndexCandidates) {
            BOOST_CHECK_EQUAL(snapshot_base->GetAncestor(candidate->nHeight), candidate);
        }

        // Restore the synthetic work value so the shared block index remains
        // internally consistent for fixture teardown.
        snapshot_chainstate->setBlockIndexCandidates.erase(fork_index);
        fork_index->nChainWork = original_work;
    }
}

//! Test LoadBlockIndex behavior when multiple chainstates are in use.
//!
//! - First, verify that setBlockIndexCandidates is as expected when using a single,
//!   fully-validating chainstate.
//!
//! - Then mark a region of the chain as missing data and introduce a second chainstate
//!   that will tolerate assumed-valid blocks. Run LoadBlockIndex() and ensure that the first
//!   chainstate only contains fully validated blocks and the other chainstate contains all blocks,
//!   except those marked assume-valid, because those entries don't HAVE_DATA.
//!
BOOST_FIXTURE_TEST_CASE(chainstatemanager_loadblockindex, TestChain100Setup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    Chainstate& cs1 = chainman.ActiveChainstate();

    int num_indexes{0};
    // Blocks in range [assumed_valid_start_idx, last_assumed_valid_idx) will be
    // marked as assumed-valid and not having data.
    const int expected_assumed_valid{20};
    const int last_assumed_valid_idx{111};
    const int assumed_valid_start_idx = last_assumed_valid_idx - expected_assumed_valid;

    // Mine to height 120, past the hardcoded regtest assumeutxo snapshot at
    // height 110
    mineBlocks(20);

    CBlockIndex* validated_tip{nullptr};
    CBlockIndex* assumed_base{nullptr};
    CBlockIndex* assumed_tip{WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain().Tip())};
    BOOST_CHECK_EQUAL(assumed_tip->nHeight, 120);

    auto reload_all_block_indexes = [&]() {
        // For completeness, we also reset the block sequence counters to
        // ensure that no state which affects the ranking of tip-candidates is
        // retained (even though this isn't strictly necessary).
        WITH_LOCK(::cs_main, return chainman.ResetBlockSequenceCounters());
        for (Chainstate* cs : chainman.GetAll()) {
            LOCK(::cs_main);
            cs->ClearBlockIndexCandidates();
            BOOST_CHECK(cs->setBlockIndexCandidates.empty());
        }

        WITH_LOCK(::cs_main, chainman.LoadBlockIndex());
    };

    // Ensure that without any assumed-valid BlockIndex entries, only the current tip is
    // considered as a candidate.
    reload_all_block_indexes();
    BOOST_CHECK_EQUAL(cs1.setBlockIndexCandidates.size(), 1);

    // Reset some region of the chain's nStatus, removing the HAVE_DATA flag.
    for (int i = 0; i <= cs1.m_chain.Height(); ++i) {
        LOCK(::cs_main);
        auto index = cs1.m_chain[i];

        // Blocks with heights in range [91, 110] are marked as missing data.
        if (i < last_assumed_valid_idx && i >= assumed_valid_start_idx) {
            index->nStatus = BlockStatus::BLOCK_VALID_TREE;
            index->nTx = 0;
            index->m_chain_tx_count = 0;
        }

        ++num_indexes;

        // Note the last fully-validated block as the expected validated tip.
        if (i == (assumed_valid_start_idx - 1)) {
            validated_tip = index;
        }
        // Note the last assumed valid block as the snapshot base
        if (i == last_assumed_valid_idx - 1) {
            assumed_base = index;
        }
    }

    // Note: cs2's tip is not set when ActivateExistingSnapshot is called.
    Chainstate& cs2 = WITH_LOCK(::cs_main,
        return chainman.ActivateExistingSnapshot(*assumed_base->phashBlock));

    // Set tip of the fully validated chain to be the validated tip
    cs1.m_chain.SetTip(*validated_tip);

    // Set tip of the assume-valid-based chain to the assume-valid block
    cs2.m_chain.SetTip(*assumed_base);

    // Sanity check test variables.
    BOOST_CHECK_EQUAL(num_indexes, 121); // 121 total blocks, including genesis
    BOOST_CHECK_EQUAL(assumed_tip->nHeight, 120);  // original chain has height 120
    BOOST_CHECK_EQUAL(validated_tip->nHeight, 90); // current cs1 chain has height 90
    BOOST_CHECK_EQUAL(assumed_base->nHeight, 110); // current cs2 chain has height 110

    // Regenerate cs1.setBlockIndexCandidates and cs2.setBlockIndexCandidate and
    // check contents below.
    reload_all_block_indexes();

    // The fully validated chain should only have the current validated tip and
    // the assumed valid base as candidates, blocks 90 and 110. Specifically:
    //
    // - It does not have blocks 0-89 because they contain less work than the
    //   chain tip.
    //
    // - It has block 90 because it has data and equal work to the chain tip,
    //   (since it is the chain tip).
    //
    // - It does not have blocks 91-109 because they do not contain data.
    //
    // - It has block 110 even though it does not have data, because
    //   LoadBlockIndex has a special case to always add the snapshot block as a
    //   candidate. The special case is only actually intended to apply to the
    //   snapshot chainstate cs2, not the background chainstate cs1, but it is
    //   written broadly and applies to both.
    //
    // - It does not have any blocks after height 110 because cs1 is a background
    //   chainstate, and only blocks where are ancestors of the snapshot block
    //   are added as candidates for the background chainstate.
    BOOST_CHECK_EQUAL(cs1.setBlockIndexCandidates.size(), 2);
    BOOST_CHECK_EQUAL(cs1.setBlockIndexCandidates.count(validated_tip), 1);
    BOOST_CHECK_EQUAL(cs1.setBlockIndexCandidates.count(assumed_base), 1);

    // The assumed-valid tolerant chain has the assumed valid base as a
    // candidate, but otherwise has none of the assumed-valid (which do not
    // HAVE_DATA) blocks as candidates.
    //
    // Specifically:
    // - All blocks below height 110 are not candidates, because cs2 chain tip
    //   has height 110 and they have less work than it does.
    //
    // - Block 110 is a candidate even though it does not have data, because it
    //   is the snapshot block, which is assumed valid.
    //
    // - Blocks 111-120 are added because they have data.

    // Check that block 90 is absent
    BOOST_CHECK_EQUAL(cs2.setBlockIndexCandidates.count(validated_tip), 0);
    // Check that block 109 is absent
    BOOST_CHECK_EQUAL(cs2.setBlockIndexCandidates.count(assumed_base->pprev), 0);
    // Check that block 110 is present
    BOOST_CHECK_EQUAL(cs2.setBlockIndexCandidates.count(assumed_base), 1);
    // Check that block 120 is present
    BOOST_CHECK_EQUAL(cs2.setBlockIndexCandidates.count(assumed_tip), 1);
    // Check that 11 blocks total are present.
    BOOST_CHECK_EQUAL(cs2.setBlockIndexCandidates.size(), num_indexes - last_assumed_valid_idx + 1);
}

//! Ensure that snapshot chainstates initialize properly when found on disk.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_init, SnapshotTestSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    Chainstate& bg_chainstate = chainman.ActiveChainstate();

    this->SetupSnapshot();

    fs::path snapshot_chainstate_dir = *node::FindSnapshotChainstateDir(chainman.m_options.datadir);
    BOOST_CHECK(fs::exists(snapshot_chainstate_dir));
    BOOST_CHECK_EQUAL(snapshot_chainstate_dir, gArgs.GetDataDirNet() / "chainstate_snapshot");

    BOOST_CHECK(chainman.IsSnapshotActive());
    const uint256 snapshot_tip_hash = WITH_LOCK(chainman.GetMutex(),
        return chainman.ActiveTip()->GetBlockHash());

    auto all_chainstates = chainman.GetAll();
    BOOST_CHECK_EQUAL(all_chainstates.size(), 2);

    // Runtime activation moved the mempool to the (active) snapshot chainstate.
    BOOST_CHECK_EQUAL(chainman.ActiveChainstate().GetMempool(), m_node.mempool.get());
    BOOST_CHECK(!bg_chainstate.GetMempool());

    // "Rewind" the background chainstate so that its tip is not at the
    // base block of the snapshot - this is so after simulating a node restart,
    // it will initialize instead of attempting to complete validation.
    //
    // Note that this is not a realistic use of DisconnectTip().
    DisconnectedBlockTransactions unused_pool{MAX_DISCONNECTED_TX_POOL_BYTES};
    BlockValidationState unused_state;
    {
        LOCK2(::cs_main, bg_chainstate.MempoolMutex());
        BOOST_CHECK(bg_chainstate.DisconnectTip(unused_state, &unused_pool));
        unused_pool.clear();  // to avoid queuedTx assertion errors on teardown
    }
    BOOST_CHECK_EQUAL(bg_chainstate.m_chain.Height(), 109);

    // Test that simulating a shutdown (resetting ChainstateManager) and then performing
    // chainstate reinitializing successfully cleans up the background-validation
    // chainstate data, and we end up with a single chainstate that is at tip.
    ChainstateManager& chainman_restarted = this->SimulateNodeRestart();

    BOOST_TEST_MESSAGE("Performing Load/Verify/Activate of chainstate");

    // This call reinitializes the chainstates.
    this->LoadVerifyActivateChainstate();

    {
        LOCK(chainman_restarted.GetMutex());
        BOOST_CHECK_EQUAL(chainman_restarted.GetAll().size(), 2);
        BOOST_CHECK(chainman_restarted.IsSnapshotActive());
        BOOST_CHECK(!chainman_restarted.IsSnapshotValidated());

        BOOST_CHECK_EQUAL(chainman_restarted.ActiveTip()->GetBlockHash(), snapshot_tip_hash);
        BOOST_CHECK_EQUAL(chainman_restarted.ActiveHeight(), 210);
    }

    BOOST_TEST_MESSAGE(
        "Ensure we can mine blocks on top of the initialized snapshot chainstate");
    mineBlocks(10);
    {
        LOCK(chainman_restarted.GetMutex());
        BOOST_CHECK_EQUAL(chainman_restarted.ActiveHeight(), 220);

        // Background chainstate should be unaware of new blocks on the snapshot
        // chainstate.
        for (Chainstate* cs : chainman_restarted.GetAll()) {
            if (cs != &chainman_restarted.ActiveChainstate()) {
                BOOST_CHECK_EQUAL(cs->m_chain.Height(), 109);
            }
        }
    }
}

//! A record the snapshot chainstate writes to its EvoDB is invisible to the
//! background chainstate, which has its own EvoDB and managers.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_state_is_per_chainstate, SnapshotTestSetup)
{
    auto [background_chainstate, snapshot_chainstate] = this->SetupSnapshot();
    const auto llmq_type = Consensus::LLMQType::LLMQ_TEST;
    const auto llmq_params = Params().GetLLMQ(llmq_type).value();
    const int target_height = background_chainstate->m_chain.Height() + 1;
    BOOST_REQUIRE_GE(target_height % llmq_params.dkgInterval, llmq_params.dkgMiningWindowStart);
    BOOST_REQUIRE_LE(target_height % llmq_params.dkgInterval, llmq_params.dkgMiningWindowEnd);

    const CBlockIndex* quorum_base;
    const CBlockIndex* snapshot_mined_block;
    {
        LOCK(::cs_main);
        quorum_base = background_chainstate->m_chain[target_height - (target_height % llmq_params.dkgInterval)];
        snapshot_mined_block = snapshot_chainstate->m_chain[target_height];
        BOOST_REQUIRE(quorum_base);
        BOOST_REQUIRE(snapshot_mined_block);
    }

    EvoChainState& snapshot_evo{snapshot_chainstate->Evo()};
    EvoChainState& background_evo{background_chainstate->Evo()};
    BOOST_CHECK(&snapshot_evo == &m_node.chainman->ActiveEvo());
    BOOST_CHECK(snapshot_evo.evodb.get() != background_evo.evodb.get());

    const uint256 quorum_hash = quorum_base->GetBlockHash();
    const auto key = std::make_pair(std::string{"q_mc"}, std::make_pair(llmq_type, quorum_hash));
    const llmq::CFinalCommitment seeded_commitment{llmq_params, quorum_hash};
    {
        LOCK(::cs_main);
        auto tx = snapshot_evo.evodb->BeginTransaction();
        snapshot_evo.evodb->Write(key, std::make_pair(seeded_commitment, snapshot_mined_block->GetBlockHash()));
        tx->Commit();
        BOOST_REQUIRE(snapshot_evo.evodb->CommitRootTransaction());
    }

    LOCK(::cs_main);
    BOOST_CHECK(snapshot_evo.quorum_block_processor->HasMinedCommitment(llmq_type, quorum_hash));
    BOOST_CHECK(!background_evo.quorum_block_processor->HasMinedCommitment(llmq_type, quorum_hash));
    BOOST_CHECK(snapshot_evo.qman->GetQuorum(llmq_type, quorum_hash) != nullptr);
    BOOST_CHECK(background_evo.qman->GetQuorum(llmq_type, quorum_hash) == nullptr);

    // The background chainstate still requires the commitment it has not seen
    // mined, so the snapshot's record cannot suppress it.
    BOOST_CHECK_EQUAL(snapshot_evo.quorum_block_processor->GetNumCommitmentsRequired(
                          llmq_params, snapshot_chainstate->m_chain, target_height), 0);
    BOOST_CHECK_EQUAL(background_evo.quorum_block_processor->GetNumCommitmentsRequired(
                          llmq_params, background_chainstate->m_chain, target_height), 1);
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_evodb_snapshot_only_flush_restart, SnapshotTestSetup)
{
    auto chainstates = this->SetupSnapshot();
    Chainstate* background_chainstate = std::get<0>(chainstates);
    ChainstateManager& chainman = *Assert(m_node.chainman);

    // Mine first: each new block also drives the background chainstate, which
    // would connect the base again after the disconnect below.
    mineBlocks(1);
    const uint256 snapshot_best_block = WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip()->GetBlockHash());
    WITH_LOCK(::cs_main, chainman.ActiveChainstate().ForceFlushStateToDisk());

    // Keep this M2 marker-independence test below completion height; #25740 now
    // completes and cleans up immediately on restart when background is at base.
    DisconnectedBlockTransactions unused_pool{MAX_DISCONNECTED_TX_POOL_BYTES};
    BlockValidationState unused_state;
    {
        LOCK2(::cs_main, background_chainstate->MempoolMutex());
        BOOST_CHECK(background_chainstate->DisconnectTip(unused_state, &unused_pool));
        unused_pool.clear();
        background_chainstate->TryAddBlockIndexCandidate(background_chainstate->m_chain.Tip());
        background_chainstate->ForceFlushStateToDisk();
    }
    BOOST_CHECK_EQUAL(background_chainstate->m_chain.Height(), 109);

    uint256 background_best_block;
    BOOST_REQUIRE(background_chainstate->Evo().evodb->ReadBestBlock(background_best_block));

    ChainstateManager& restarted = this->SimulateNodeRestart(/*flush_chainstates=*/false);
    this->LoadVerifyActivateChainstate();

    BOOST_CHECK(restarted.ActiveEvo().evodb->VerifyBestBlock(snapshot_best_block));
    BOOST_CHECK(BackgroundChainstate(restarted).Evo().evodb->VerifyBestBlock(background_best_block));
    {
        LOCK(::cs_main);
        BOOST_REQUIRE_EQUAL(restarted.GetAll().size(), 2);
        for (Chainstate* chainstate : restarted.GetAll()) {
            BOOST_CHECK(chainstate->Evo().evodb->VerifyBestBlock(chainstate->CoinsTip().GetBestBlock()));
        }
    }
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_evodb_legacy_pair_after_snapshot, SnapshotTestSetup)
{
    auto [background_chainstate, snapshot_chainstate] = this->SetupSnapshot();
    WITH_LOCK(::cs_main, background_chainstate->ForceFlushStateToDisk());
    WITH_LOCK(::cs_main, snapshot_chainstate->ForceFlushStateToDisk());

    uint256 legacy_marker;
    BOOST_REQUIRE(background_chainstate->Evo().evodb->GetRawDB().Read(EVODB_BEST_BLOCK, legacy_marker));
    const uint256 background_coins_tip = WITH_LOCK(::cs_main, return background_chainstate->CoinsTip().GetBestBlock());
    BOOST_CHECK_EQUAL(legacy_marker, background_coins_tip);
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_init_missing_evo_state, SnapshotTestSetup)
{
    this->SetupSnapshot();

    ChainstateManager& restarted = this->SimulateNodeRestart();
    fs::remove_all(node::SnapshotEvoDir(m_args.GetDataDirNet()));
    MakeDashChainContexts(/*llmq_dbs_wipe=*/false);
    WITH_LOCK(::cs_main, restarted.InitializeChainstate(m_node.mempool.get(), *Assert(m_node.chainlocks), m_node.isman.get()));

    bilingual_str error;
    BOOST_CHECK(!WITH_LOCK(::cs_main, return restarted.DetectSnapshotChainstate(error)));
    BOOST_CHECK(error.original.find("Snapshot chainstate Evo state is missing") != std::string::npos);

    WITH_LOCK(::cs_main, restarted.ResetChainstates());
    fs::remove_all(gArgs.GetDataDirNet() / "chainstate_snapshot");
    this->LoadVerifyActivateChainstate();
}

//! Reindexing rebuilds the Evo state from genesis, so startup discards the
//! persisted snapshot chainstate together with its Evo state.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_discarded_on_reindex, SnapshotTestSetup)
{
    this->SetupSnapshot();
    BOOST_REQUIRE(node::FindSnapshotChainstateDir(m_args.GetDataDirNet()));

    this->SimulateNodeRestart();
    m_args.ForceSetArg("-reindex-chainstate", "1");
    this->LoadVerifyActivateChainstate();
    m_args.ForceSetArg("-reindex-chainstate", "0");

    ChainstateManager& reindexed = *Assert(m_node.chainman);
    LOCK(::cs_main);
    BOOST_CHECK(!node::FindSnapshotChainstateDir(m_args.GetDataDirNet()));
    BOOST_CHECK(!reindexed.IsSnapshotActive());
    BOOST_CHECK_EQUAL(reindexed.GetAll().size(), 1);
    BOOST_CHECK(!fs::exists(node::SnapshotEvoDir(m_args.GetDataDirNet())));
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_completion, SnapshotTestSetup)
{
    this->SetupSnapshot();

    ChainstateManager& chainman = *Assert(m_node.chainman);
    Chainstate& active_cs = chainman.ActiveChainstate();
    auto tip_cache_before_complete = active_cs.m_coinstip_cache_size_bytes;
    auto db_cache_before_complete = active_cs.m_coinsdb_cache_size_bytes;

    SnapshotCompletionResult res;
    m_node.notifications->m_shutdown_on_fatal_error = false;

    fs::path snapshot_chainstate_dir = *node::FindSnapshotChainstateDir(chainman.m_options.datadir);
    BOOST_CHECK(fs::exists(snapshot_chainstate_dir));
    BOOST_CHECK_EQUAL(snapshot_chainstate_dir, gArgs.GetDataDirNet() / "chainstate_snapshot");

    BOOST_CHECK(chainman.IsSnapshotActive());
    const uint256 snapshot_tip_hash = WITH_LOCK(chainman.GetMutex(),
        return chainman.ActiveTip()->GetBlockHash());

    res = WITH_LOCK(::cs_main, return chainman.MaybeCompleteSnapshotValidation());
    BOOST_CHECK_EQUAL(res, SnapshotCompletionResult::SUCCESS);

    WITH_LOCK(::cs_main, BOOST_CHECK(chainman.IsSnapshotValidated()));
    BOOST_CHECK(chainman.IsSnapshotActive());

    // Cache should have been rebalanced and reallocated to the "only" remaining
    // chainstate.
    BOOST_CHECK(active_cs.m_coinstip_cache_size_bytes > tip_cache_before_complete);
    BOOST_CHECK(active_cs.m_coinsdb_cache_size_bytes > db_cache_before_complete);

    auto all_chainstates = chainman.GetAll();
    BOOST_CHECK_EQUAL(all_chainstates.size(), 1);
    BOOST_CHECK_EQUAL(all_chainstates[0], &active_cs);

    // Trying completion again should return false.
    res = WITH_LOCK(::cs_main, return chainman.MaybeCompleteSnapshotValidation());
    BOOST_CHECK_EQUAL(res, SnapshotCompletionResult::SKIPPED);

    // The invalid snapshot path should not have been used.
    fs::path snapshot_invalid_dir = gArgs.GetDataDirNet() / "chainstate_snapshot_INVALID";
    BOOST_CHECK(!fs::exists(snapshot_invalid_dir));
    // chainstate_snapshot should still exist.
    BOOST_CHECK(fs::exists(snapshot_chainstate_dir));

    // Test that simulating a shutdown (resetting ChainstateManager) and then performing
    // chainstate reinitializing successfully cleans up the background-validation
    // chainstate data, and we end up with a single chainstate that is at tip.
    ChainstateManager& chainman_restarted = this->SimulateNodeRestart();

    BOOST_TEST_MESSAGE("Performing Load/Verify/Activate of chainstate");

    // This call reinitializes the chainstates, and should clean up the now unnecessary
    // background-validation leveldb contents.
    this->LoadVerifyActivateChainstate();

    BOOST_CHECK(!fs::exists(snapshot_invalid_dir));
    // chainstate_snapshot should now *not* exist.
    BOOST_CHECK(!fs::exists(snapshot_chainstate_dir));
    // The snapshot chainstate's Evo state joined the background chainstate's
    // EvoDB, which now continues at the snapshot tip.
    BOOST_CHECK(!fs::exists(node::SnapshotEvoDir(m_args.GetDataDirNet())));
    BOOST_CHECK(m_node.chainman->ActiveEvo().evodb->VerifyBestBlock(snapshot_tip_hash));
    BOOST_CHECK(!m_node.chainman->ActiveEvo().evodb->ReadPendingPromotion());

    const Chainstate& active_cs2 = chainman_restarted.ActiveChainstate();

    {
        LOCK(chainman_restarted.GetMutex());
        BOOST_CHECK_EQUAL(chainman_restarted.GetAll().size(), 1);
        BOOST_CHECK(!chainman_restarted.IsSnapshotActive());
        BOOST_CHECK(!chainman_restarted.IsSnapshotValidated());
        BOOST_CHECK(active_cs2.m_coinstip_cache_size_bytes > tip_cache_before_complete);
        BOOST_CHECK(active_cs2.m_coinsdb_cache_size_bytes > db_cache_before_complete);

        BOOST_CHECK_EQUAL(chainman_restarted.ActiveTip()->GetBlockHash(), snapshot_tip_hash);
        BOOST_CHECK_EQUAL(chainman_restarted.ActiveHeight(), 210);
    }

    BOOST_TEST_MESSAGE(
        "Ensure we can mine blocks on top of the \"new\" IBD chainstate");
    mineBlocks(10);
    {
        LOCK(chainman_restarted.GetMutex());
        BOOST_CHECK_EQUAL(chainman_restarted.ActiveHeight(), 220);
    }
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_cleanup_recovers_first_rename, SnapshotTestSetup)
{
    this->SetupSnapshot();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 snapshot_tip = WITH_LOCK(::cs_main, return chainman.ActiveChainstate().CoinsTip().GetBestBlock());
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main,
        return chainman.MaybeCompleteSnapshotValidation()),
        SnapshotCompletionResult::SUCCESS);

    this->SimulateNodeRestart();
    const fs::path data_dir{gArgs.GetDataDirNet()};
    fs::rename(data_dir / "chainstate", data_dir / "chainstate_todelete");

    this->LoadVerifyActivateChainstate();

    BOOST_CHECK(fs::exists(data_dir / "chainstate"));
    BOOST_CHECK(!fs::exists(data_dir / "chainstate_snapshot"));
    BOOST_CHECK(!fs::exists(data_dir / "chainstate_todelete"));
    BOOST_CHECK(!fs::exists(node::SnapshotEvoDir(data_dir)));
    BOOST_CHECK(m_node.chainman->ActiveEvo().evodb->VerifyBestBlock(snapshot_tip));
}

//! A crash after both coins directories were swapped leaves the merged Evo
//! state's promotion pending; the next startup finishes it.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_cleanup_recovers_completed_swap, SnapshotTestSetup)
{
    auto [background_chainstate, snapshot_chainstate] = this->SetupSnapshot();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 snapshot_tip = WITH_LOCK(::cs_main, return chainman.ActiveChainstate().CoinsTip().GetBestBlock());
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main,
        return chainman.MaybeCompleteSnapshotValidation()),
        SnapshotCompletionResult::SUCCESS);
    {
        LOCK(::cs_main);
        background_chainstate->ForceFlushStateToDisk();
        snapshot_chainstate->ForceFlushStateToDisk();
        BOOST_REQUIRE(background_chainstate->Evo().evodb->MergeSnapshot(*snapshot_chainstate->Evo().evodb, snapshot_tip));
    }

    this->SimulateNodeRestart(/*flush_chainstates=*/false);
    const fs::path data_dir{gArgs.GetDataDirNet()};
    fs::rename(data_dir / "chainstate", data_dir / "chainstate_todelete");
    fs::rename(data_dir / "chainstate_snapshot", data_dir / "chainstate");

    this->LoadVerifyActivateChainstate();
    BOOST_CHECK(!fs::exists(data_dir / "chainstate_todelete"));
    BOOST_CHECK(!fs::exists(node::SnapshotEvoDir(data_dir)));
    BOOST_CHECK(m_node.chainman->ActiveEvo().evodb->VerifyBestBlock(snapshot_tip));
    BOOST_CHECK(!m_node.chainman->ActiveEvo().evodb->ReadPendingPromotion());

    // A restart of the already-promoted state is an idempotent no-op.
    this->SimulateNodeRestart();
    this->LoadVerifyActivateChainstate();
    BOOST_CHECK(m_node.chainman->ActiveEvo().evodb->VerifyBestBlock(snapshot_tip));
}

//! A crash after the Evo state was merged, before the coins directories were
//! swapped, leaves the promotion to be resumed.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_cleanup_resumes_merged_promotion, SnapshotTestSetup)
{
    auto [background_chainstate, snapshot_chainstate] = this->SetupSnapshot();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 snapshot_tip = WITH_LOCK(::cs_main, return chainman.ActiveChainstate().CoinsTip().GetBestBlock());
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main,
        return chainman.MaybeCompleteSnapshotValidation()),
        SnapshotCompletionResult::SUCCESS);
    {
        LOCK(::cs_main);
        background_chainstate->ForceFlushStateToDisk();
        snapshot_chainstate->ForceFlushStateToDisk();
        BOOST_REQUIRE(background_chainstate->Evo().evodb->MergeSnapshot(*snapshot_chainstate->Evo().evodb, snapshot_tip));
    }

    this->SimulateNodeRestart(/*flush_chainstates=*/false);
    const fs::path data_dir{gArgs.GetDataDirNet()};
    {
        // The background EvoDB holds the merged records: the snapshot is not validated against it again.
        ASSERT_DEBUG_LOG("resuming the promotion of the validated snapshot");
        this->LoadVerifyActivateChainstate();
    }
    BOOST_CHECK(!fs::exists(data_dir / "chainstate_snapshot"));
    BOOST_CHECK(!fs::exists(node::SnapshotEvoDir(data_dir)));
    BOOST_CHECK(m_node.chainman->ActiveEvo().evodb->VerifyBestBlock(snapshot_tip));
    BOOST_CHECK(!m_node.chainman->ActiveEvo().evodb->ReadPendingPromotion());
}

//! The merged Evo state belongs to the snapshot chainstate's coins: without
//! them startup does not finish the promotion on the background chainstate's.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_cleanup_refuses_promotion_without_its_coins, SnapshotTestSetup)
{
    auto [background_chainstate, snapshot_chainstate] = this->SetupSnapshot();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 snapshot_tip = WITH_LOCK(::cs_main, return chainman.ActiveChainstate().CoinsTip().GetBestBlock());
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main,
        return chainman.MaybeCompleteSnapshotValidation()),
        SnapshotCompletionResult::SUCCESS);
    {
        LOCK(::cs_main);
        background_chainstate->ForceFlushStateToDisk();
        snapshot_chainstate->ForceFlushStateToDisk();
        BOOST_REQUIRE(background_chainstate->Evo().evodb->MergeSnapshot(*snapshot_chainstate->Evo().evodb, snapshot_tip));
    }

    ChainstateManager& restarted = this->SimulateNodeRestart(/*flush_chainstates=*/false);
    fs::remove_all(gArgs.GetDataDirNet() / "chainstate_snapshot");
    MakeDashChainContexts(/*llmq_dbs_wipe=*/false);
    const auto [status, error] = node::LoadChainstate(restarted, m_cache_sizes, ChainstateLoadOptionsForTest());
    BOOST_CHECK(status == node::ChainstateLoadStatus::FAILURE);
    BOOST_CHECK(error.original.find("-reindex-chainstate") != std::string::npos);
    BOOST_CHECK(!restarted.ActiveEvo().evodb->VerifyBestBlock(snapshot_tip));
    BOOST_CHECK(restarted.ActiveEvo().evodb->ReadPendingPromotion() == snapshot_tip);
}

//! A crash after a rejected snapshot's coins directory was set aside leaves its
//! Evo state behind; the next startup removes it.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_cleanup_recovers_invalid_rename, SnapshotTestSetup)
{
    this->SetupSnapshot();
    ChainstateManager& restarted = this->SimulateNodeRestart();
    const fs::path data_dir{gArgs.GetDataDirNet()};
    fs::rename(data_dir / "chainstate_snapshot", data_dir / "chainstate_snapshot_INVALID");

    this->LoadVerifyActivateChainstate();

    BOOST_CHECK(fs::exists(data_dir / "chainstate_snapshot_INVALID"));
    BOOST_CHECK(!fs::exists(data_dir / "chainstate_snapshot"));
    BOOST_CHECK(!fs::exists(node::SnapshotEvoDir(data_dir)));
    LOCK(::cs_main);
    BOOST_CHECK(!restarted.IsSnapshotActive());
    BOOST_CHECK(restarted.ActiveEvo().evodb->VerifyBestBlock(restarted.ActiveChainstate().CoinsTip().GetBestBlock()));
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_base_is_cached, SnapshotTestSetup)
{
    this->SetupSnapshot();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 base_hash{*chainman.SnapshotBlockhash()};

    {
        LOCK(::cs_main);
        const CBlockIndex* cached_base = chainman.ActiveChainstate().SnapshotBase();
        BOOST_REQUIRE(cached_base);
        auto node = chainman.BlockIndex().extract(base_hash);
        BOOST_REQUIRE(!node.empty());
        BOOST_CHECK_EQUAL(chainman.ActiveChainstate().SnapshotBase(), cached_base);
        chainman.BlockIndex().insert(std::move(node));
    }
}

//! A snapshot chainstate whose base block is missing from the on-disk block
//! index must fail startup with a recoverable error (reindex discards the
//! snapshot), not abort in candidate admission.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_missing_base_fails_load, SnapshotTestSetup)
{
    this->SetupSnapshot();
    this->SimulateNodeRestart();

    // Simulate a block-tree database that has lost the snapshot's history
    // (wiped or swapped blocks/index) while the snapshot chainstate directory
    // and its EvoDB marker survive.
    fs::remove_all(gArgs.GetDataDirNet() / "blocks" / "index");

    ChainstateManager& chainman = *Assert(m_node.chainman);
    node::ChainstateLoadStatus status;
    bilingual_str error;
    {
        ASSERT_DEBUG_LOG("missing from the block index");
        MakeDashChainContexts(/*llmq_dbs_wipe=*/false);
        std::tie(status, error) = node::LoadChainstate(chainman, m_cache_sizes, ChainstateLoadOptionsForTest());
    }
    BOOST_CHECK(status == node::ChainstateLoadStatus::FAILURE);
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_snapshot_completion_hash_mismatch, SnapshotTestSetup)
{
    auto chainstates = this->SetupSnapshot();
    Chainstate& validation_chainstate = *std::get<0>(chainstates);
    ChainstateManager& chainman = *Assert(m_node.chainman);
    SnapshotCompletionResult res;
    m_node.notifications->m_shutdown_on_fatal_error = false;

    // Test tampering with the IBD UTXO set with an extra coin to ensure it causes
    // snapshot completion to fail.
    CCoinsViewCache& ibd_coins = WITH_LOCK(::cs_main,
        return validation_chainstate.CoinsTip());
    Coin badcoin;
    badcoin.out.nValue = InsecureRand32();
    badcoin.nHeight = 1;
    badcoin.out.scriptPubKey.assign(InsecureRandBits(6), 0);
    Txid txid = Txid::FromUint256(InsecureRand256());
    ibd_coins.AddCoin(COutPoint(txid, 0), std::move(badcoin), false);

    fs::path snapshot_chainstate_dir = gArgs.GetDataDirNet() / "chainstate_snapshot";
    BOOST_CHECK(fs::exists(snapshot_chainstate_dir));

    {
        ASSERT_DEBUG_LOG("failed to validate the -assumeutxo snapshot state");
        res = WITH_LOCK(::cs_main,
            return chainman.MaybeCompleteSnapshotValidation());
        BOOST_CHECK_EQUAL(res, SnapshotCompletionResult::HASH_MISMATCH);
    }

    auto all_chainstates = chainman.GetAll();
    BOOST_CHECK_EQUAL(all_chainstates.size(), 1);
    BOOST_CHECK_EQUAL(all_chainstates[0], &validation_chainstate);
    BOOST_CHECK_EQUAL(&chainman.ActiveChainstate(), &validation_chainstate);

    fs::path snapshot_invalid_dir = gArgs.GetDataDirNet() / "chainstate_snapshot_INVALID";
    BOOST_CHECK(fs::exists(snapshot_invalid_dir));

    // The rejected snapshot chainstate stays until a restart, so another
    // snapshot is refused instead of reaching the switch.
    {
        ASSERT_DEBUG_LOG("a snapshot chainstate already exists");
        BOOST_CHECK(!CreateAndActivateUTXOSnapshot(this));
    }

    // Test that simulating a shutdown (resetting ChainstateManager) and then performing
    // chainstate reinitializing successfully loads only the fully-validated
    // chainstate data, and we end up with a single chainstate that is at tip.
    ChainstateManager& chainman_restarted = this->SimulateNodeRestart();

    BOOST_TEST_MESSAGE("Performing Load/Verify/Activate of chainstate");

    // This call reinitializes the chainstates, and should clean up the now unnecessary
    // background-validation leveldb contents.
    this->LoadVerifyActivateChainstate();

    BOOST_CHECK(fs::exists(snapshot_invalid_dir));
    BOOST_CHECK(!fs::exists(snapshot_chainstate_dir));

    // The rejected chainstate is kept for reporting, and a new rejection could
    // not move its own there, so no snapshot is loaded until it is removed.
    {
        ASSERT_DEBUG_LOG("an earlier rejected snapshot chainstate is still at");
        // The snapshot at the pinned base, so the load gets past the base checks.
        AutoFile in{fsbridge::fopen(m_path_root / "test_snapshot.110.dat", "rb")};
        SnapshotMetadata metadata{chainman_restarted.GetParams().MessageStart()};
        in >> metadata;
        BOOST_CHECK(!chainman_restarted.ActivateSnapshot(in, metadata, /*in_memory=*/false));
    }

    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(chainman_restarted.GetAll().size(), 1);
        BOOST_CHECK(!chainman_restarted.IsSnapshotActive());
        BOOST_CHECK(!chainman_restarted.IsSnapshotValidated());
        BOOST_CHECK_EQUAL(chainman_restarted.ActiveHeight(), 210);
    }

    BOOST_TEST_MESSAGE(
        "Ensure we can mine blocks on top of the \"new\" IBD chainstate");
    mineBlocks(10);
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(chainman_restarted.ActiveHeight(), 220);
    }
}

//! Replaces the assumeutxo entry at a height for the lifetime of the guard.
class ScopedAssumeutxoEntry
{
    struct ParamsAccess : CChainParams {
        static std::vector<AssumeutxoData>& Entries()
        {
            return const_cast<CChainParams&>(Params()).*&ParamsAccess::m_assumeutxo_data;
        }
    };
    std::vector<AssumeutxoData>& m_entries{ParamsAccess::Entries()};
    const int m_height;
    std::optional<AssumeutxoData> m_saved;

    void Erase() { std::erase_if(m_entries, [&](const auto& entry) { return entry.height == m_height; }); }

public:
    ScopedAssumeutxoEntry(int height, AssumeutxoData data) :
        m_height{height}
    {
        m_saved = Params().AssumeutxoForHeight(height);
        Erase();
        data.height = height;
        m_entries.push_back(data);
    }
    ~ScopedAssumeutxoEntry()
    {
        Erase();
        if (m_saved) m_entries.push_back(*m_saved);
    }
};

/**
 * A chain with DIP3, v20 and MN_RR active from height 130 and four masternodes
 * registered with fixed keys at height 131. The snapshot base is at 219 and
 * PinTip() pins it from the state of the node that validated it. No DKG runs, so
 * every quorum type has an empty history; the rotating type stores a quarter
 * for each cycle from 144 on.
 */
struct EvoSnapshotTestSetup : public SnapshotTestSetup {
    static constexpr int DIP3_HEIGHT{130};
    static constexpr int BASE_HEIGHT{219};
    static constexpr int MN_COUNT{4};

    std::optional<ScopedAssumeutxoEntry> m_pin;
    //! The blocks this node mined, by height, for a node that downloads them
    //! again after ForgetChainstate().
    std::vector<std::shared_ptr<const CBlock>> m_blocks;
    int m_dumps{0};

    explicit EvoSnapshotTestSetup(std::vector<const char*> extra_args = {}) :
        SnapshotTestSetup{[&] {
            extra_args.insert(extra_args.begin(), {"-dip3params=130:130", "-testactivationheight=v20@130",
                                                   "-testactivationheight=mn_rr@130"});
            return extra_args;
        }()}
    {
        MineTo(DIP3_HEIGHT);
        auto utxos{BuildSimpleUtxoMap(m_coinbase_txns)};
        std::vector<CMutableTransaction> registrations;
        for (int i{0}; i < MN_COUNT; ++i) {
            const auto secret = [i](unsigned char role) {
                std::array<unsigned char, 32> key{};
                key[30] = role;
                key[31] = static_cast<unsigned char>(i + 1);
                return key;
            };
            CKey owner_key;
            const auto owner_secret{secret(1)};
            owner_key.Set(owner_secret.begin(), owner_secret.end(), /*fCompressedIn=*/true);
            CKey payout_key;
            const auto payout_secret{secret(2)};
            payout_key.Set(payout_secret.begin(), payout_secret.end(), /*fCompressedIn=*/true);
            const CBLSSecretKey operator_key{secret(3)};
            registrations.push_back(CreateProRegTx(*m_node.chainman, utxos, /*port=*/1 + i,
                                                   GetScriptForDestination(PKHash(payout_key.GetPubKey())), coinbaseKey,
                                                   owner_key, operator_key));
        }
        CreateAndProcessBlock(registrations, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        MineTo(BASE_HEIGHT);
    }

    void MineTo(int height)
    {
        while (WITH_LOCK(::cs_main, return m_node.chainman->ActiveHeight()) < height)
            mineBlocks(1);
    }

    using SectionMutation = std::function<void(std::optional<evo::EvoSnapshot>&)>;

    //! Pin the base at the tip from the state of this node, which validated
    //! it, after applying `mutate` to the section.
    void PinTip(const SectionMutation& mutate = nullptr)
    {
        m_pin.reset();
        LOCK(::cs_main);
        Chainstate& chainstate{m_node.chainman->ActiveChainstate()};
        const CBlockIndex* base{chainstate.m_chain.Tip()};
        auto& special_tx{chainstate.m_special_tx};
        evo::EvoSnapshot section;
        std::string error;
        BOOST_REQUIRE_MESSAGE(evo::BuildEvoSnapshot(Params(), *m_node.chainman, special_tx.DeterministicMNManager(),
                                                    special_tx.QuorumBlockProcessor(), special_tx.QuorumSnapshotManager(),
                                                    *special_tx.m_cpoolman, *special_tx.m_mnhfman, base, section, error),
                              error);
        std::optional<evo::EvoSnapshot> pinned{std::move(section)};
        if (mutate) mutate(pinned);
        chainstate.ForceFlushStateToDisk();
        const auto stats{*kernel::ComputeUTXOStats(kernel::CoinStatsHashType::HASH_SERIALIZED, &chainstate.CoinsDB(),
                                                   m_node.chainman->m_blockman)};
        m_pin.emplace(base->nHeight, AssumeutxoData{base->nHeight, AssumeutxoHash{stats.hashSerialized},
                                                    EvoSnapshotHash{evo::GetEvoSnapshotHash(*pinned)},
                                                    base->m_chain_tx_count, base->GetBlockHash()});
    }

    //! Dump the active chainstate and apply `mutate` to its evo section
    //! (absent for a UTXO-only file).
    fs::path DumpEvoSnapshot(const SectionMutation& mutate = nullptr)
    {
        const fs::path path{m_path_root / fs::u8path(strprintf("evo_snapshot.%d.dat", m_dumps++))};
        {
            AutoFile out{fsbridge::fopen(path, "wb")};
            CreateUTXOSnapshot(m_node, m_node.chainman->ActiveChainstate(), out, path, path);
        }
        if (!mutate) return path;
        SnapshotMetadata metadata{m_node.chainman->GetParams().MessageStart()};
        std::vector<std::pair<COutPoint, Coin>> coins;
        std::optional<evo::EvoSnapshot> section;
        {
            AutoFile in{fsbridge::fopen(path, "rb")};
            in >> metadata;
            while (coins.size() < metadata.m_coins_count) {
                uint256 txid;
                in >> txid;
                for (uint64_t outputs{ReadCompactSize(in)}; outputs > 0; --outputs) {
                    auto& [outpoint, coin] = coins.emplace_back();
                    outpoint = COutPoint{Txid::FromUint256(txid), static_cast<uint32_t>(ReadCompactSize(in))};
                    in >> coin;
                }
            }
            uint64_t marker;
            in >> marker;
            evo::EvoSnapshotFileReader{in} >> section.emplace();
        }
        mutate(section);
        AutoFile out{fsbridge::fopen(path, "wb")};
        out << metadata;
        for (size_t i{0}; i < coins.size();) {
            size_t end{i};
            while (end < coins.size() && coins[end].first.hash == coins[i].first.hash) ++end;
            out << coins[i].first.hash;
            WriteCompactSize(out, end - i);
            for (; i < end; ++i) {
                WriteCompactSize(out, coins[i].first.n);
                out << coins[i].second;
            }
        }
        if (section) out << evo::EVO_SNAPSHOT_MARKER << *section;
        return path;
    }

    bool LoadEvoSnapshot(const fs::path& path)
    {
        AutoFile in{fsbridge::fopen(path, "rb")};
        SnapshotMetadata metadata{m_node.chainman->GetParams().MessageStart()};
        in >> metadata;
        // Disconnect a block so that the snapshot chainstate will be ahead, as
        // CreateAndActivateUTXOSnapshot() does.
        auto& active = m_node.chainman->ActiveChainstate();
        auto* tip = active.m_chain.Tip();
        if (tip->pprev) {
            WITH_LOCK(::cs_main, active.m_chain.SetTip(*(tip->pprev)));
        }
        auto res{m_node.chainman->ActivateSnapshot(in, metadata, /*in_memory=*/false)};
        if (!res) LogPrintf("[snapshot] activation failed: %s\n", util::ErrorString(res).original);
        WITH_LOCK(::cs_main, active.m_chain.SetTip(*tip));
        return !!res;
    }

    //! Roll the chainstate and its Evo state back to genesis, as on a node
    //! that only has the headers, keeping the bodies in m_blocks.
    //!
    //! TODO: consider replacing this with CreateAndActivateUTXOSnapshot()'s
    //! reset_chainstate once bitcoin#29370 is backported. It is not trivial
    //! and may be impossible: that helper dumps, resets and activates in one
    //! call, keeps the reset coins in memory and leaves the Evo state, while
    //! tests here reset between a dump and a later load and restart after.
    void ForgetChainstate()
    {
        LOCK(::cs_main);
        ChainstateManager& chainman{*m_node.chainman};
        const CBlockIndex* tip{chainman.ActiveTip()};
        m_blocks.assign(tip->nHeight + 1, nullptr);
        for (const CBlockIndex* index{tip}; index; index = index->pprev) {
            auto block{std::make_shared<CBlock>()};
            BOOST_REQUIRE(chainman.m_blockman.ReadBlockFromDisk(*block, *index));
            m_blocks[index->nHeight] = std::move(block);
        }
        CBlockIndex* orig_tip{chainman.ActiveTip()};
        const uint256 genesis{chainman.ActiveChain()[0]->GetBlockHash()};
        chainman.ResetChainstates();
        chainman.InitializeChainstate(m_node.mempool.get(), *Assert(m_node.chainlocks), m_node.isman.get(),
                                      /*wipe_evo=*/true);
        Chainstate& chainstate{chainman.ActiveChainstate()};
        BOOST_REQUIRE(chainstate.LoadGenesisBlock());
        chainstate.InitCoinsDB(1 << 20, /*in_memory=*/false, /*should_wipe=*/true);
        chainstate.InitCoinsCache(1 << 20);
        chainstate.CoinsTip().SetBestBlock(genesis);
        chainstate.setBlockIndexCandidates.insert(chainman.m_blockman.LookupBlockIndex(genesis));
        chainstate.LoadChainTip();
        chainman.MaybeRebalanceCaches();
        {
            auto tx{chainstate.Evo().evodb->BeginTransaction()};
            chainstate.Evo().evodb->WriteBestBlock(genesis);
            tx->Commit();
        }
        BOOST_REQUIRE(chainstate.Evo().evodb->CommitRootTransaction(/*sync=*/true));
        for (CBlockIndex* index{orig_tip}; index && index != chainstate.m_chain.Tip(); index = index->pprev) {
            index->nStatus = BLOCK_VALID_TREE;
            index->nTx = 0;
            index->m_chain_tx_count = 0;
            index->nSequenceId = 0;
        }
    }

    //! Download the forgotten blocks in [from, height] again.
    void RedownloadBlocks(int height, int from = 1)
    {
        for (int i{from}; i <= height; ++i) {
            BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(m_blocks[i], /*force_processing=*/true,
                                                           /*new_block=*/nullptr));
        }
    }

    SnapshotCompletionResult Complete()
    {
        m_node.notifications->m_shutdown_on_fatal_error = false;
        return WITH_LOCK(::cs_main, return m_node.chainman->MaybeCompleteSnapshotValidation());
    }

    bool AnyBlockFailed()
    {
        LOCK(::cs_main);
        for (const auto& [_, index] : m_node.chainman->BlockIndex()) {
            if (index.nStatus & BLOCK_FAILED_MASK) return true;
        }
        return false;
    }
};

//! A DIP3-active base needs its section and the pin of exactly that section.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_requires_its_pin, EvoSnapshotTestSetup)
{
    ChainstateManager& chainman{*m_node.chainman};
    const auto refused{[&](const std::string& reason, const fs::path& path) {
        ASSERT_DEBUG_LOG(reason);
        BOOST_CHECK(!LoadEvoSnapshot(path));
    }};
    const auto identity{[](auto&) {}};
    refused("in snapshot metadata not recognized", DumpEvoSnapshot());
    PinTip();
    const AssumeutxoData pinned{*Params().AssumeutxoForHeight(BASE_HEIGHT)};
    const auto repin{[&](const EvoSnapshotHash& evo_hash, const uint256& blockhash) {
        m_pin.reset();
        m_pin.emplace(BASE_HEIGHT, AssumeutxoData{BASE_HEIGHT, pinned.hash_serialized, evo_hash, pinned.m_chain_tx_count, blockhash});
    }};
    repin(EvoSnapshotHash{uint256::ZERO}, pinned.blockhash);
    refused("A DIP3-active base needs an evo section and a pinned evo hash", DumpEvoSnapshot());
    repin(pinned.evo_hash, uint256::ONE);
    refused("in snapshot metadata not recognized", DumpEvoSnapshot());
    repin(pinned.evo_hash, pinned.blockhash);
    refused("A DIP3-active base needs an evo section and a pinned evo hash",
            DumpEvoSnapshot([](auto& section) { section.reset(); }));
    refused("Bad evo section hash", DumpEvoSnapshot([](auto& section) { section->credit_pool.currentLimit -= 1; }));
    // A byte after the section, or a partial marker after the coins.
    for (const bool keep_section : {true, false}) {
        const fs::path path{DumpEvoSnapshot([keep_section](auto& section) {
            if (!keep_section) section.reset();
        })};
        AutoFile{fsbridge::fopen(path, "ab")} << uint8_t{0};
        refused(keep_section ? "data left over after the evo section" : "or a bad evo section", path);
    }
    BOOST_CHECK(!chainman.IsSnapshotActive());
    BOOST_CHECK(!fs::exists(node::SnapshotEvoDir(chainman.m_options.datadir)));

    // The honest snapshot loads, also after DumpEvoSnapshot() rewrote it.
    BOOST_REQUIRE(LoadEvoSnapshot(DumpEvoSnapshot(identity)));
    BOOST_CHECK(chainman.IsSnapshotActive());
    LOCK(::cs_main);
    const CBlockIndex* base{chainman.ActiveTip()};
    BOOST_CHECK_EQUAL(base->nHeight, BASE_HEIGHT);
    // Background validation is already at the base and derives the section.
    BOOST_CHECK_EQUAL(chainman.MaybeCompleteSnapshotValidation(), SnapshotCompletionResult::SUCCESS);
    BOOST_CHECK(chainman.IsSnapshotValidated());
    BOOST_CHECK_EQUAL(chainman.ActiveEvo().dmnman->GetListForBlock(base).GetCounts().total(), MN_COUNT);
}

//! A node with only the headers loads the snapshot, extends it from the
//! carried state alone, validates it in the background and promotes it at the
//! next start.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_cold_load, EvoSnapshotTestSetup)
{
    PinTip();
    const fs::path path{DumpEvoSnapshot()};
    // A chainstate numbers the masternodes as their registrations come, the
    // snapshot its own way.
    const auto internal_ids = [](const CDeterministicMNList& list) {
        std::map<uint256, uint64_t> ids;
        list.ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) { ids.emplace(dmn.proTxHash, dmn.GetInternalId()); });
        return ids;
    };
    const auto validated_ids{WITH_LOCK(::cs_main, return internal_ids(m_node.chainman->ActiveEvo().dmnman->GetListForBlock(m_node.chainman->ActiveTip())))};
    const AssumeutxoData pinned{*Params().AssumeutxoForHeight(BASE_HEIGHT)};
    EvoSnapshotHash unproven_hash{uint256::ZERO};
    const fs::path unproven{DumpEvoSnapshot([&](auto& section) {
        section->base_coinbase_branch.push_back(uint256::ONE);
        unproven_hash = EvoSnapshotHash{evo::GetEvoSnapshotHash(*section)};
    })};
    ForgetChainstate();
    ChainstateManager& chainman{*m_node.chainman};

    // A section refused after its pin matched leaves the block index alone.
    m_pin.reset();
    m_pin.emplace(BASE_HEIGHT, AssumeutxoData{BASE_HEIGHT, pinned.hash_serialized, unproven_hash, pinned.m_chain_tx_count, pinned.blockhash});
    {
        ASSERT_DEBUG_LOG("Bad evo section for the chain");
        BOOST_CHECK(!LoadEvoSnapshot(unproven));
        LOCK(::cs_main);
        const CBlockIndex* base{chainman.m_blockman.LookupBlockIndex(pinned.blockhash)};
        BOOST_CHECK_EQUAL(base->nTx, 0U);
        BOOST_CHECK_EQUAL(base->m_chain_tx_count, 0U);
    }
    m_pin.reset();
    m_pin.emplace(BASE_HEIGHT, pinned);

    BOOST_REQUIRE(LoadEvoSnapshot(path));
    Chainstate& snapshot_chainstate{chainman.ActiveChainstate()};
    {
        LOCK(::cs_main);
        BOOST_REQUIRE(internal_ids(snapshot_chainstate.Evo().dmnman->GetListForBlock(chainman.ActiveTip())) != validated_ids);
        BOOST_CHECK_EQUAL(snapshot_chainstate.Evo().dmnman->GetListForBlock(chainman.ActiveTip()).GetCounts().total(),
                          MN_COUNT);
        BOOST_CHECK_EQUAL(BackgroundChainstate(chainman).m_chain.Height(), 0);
    }

    // Past the next rotation cycle base, from carried state only.
    MineTo(BASE_HEIGHT + 30);
    const uint256 snapshot_tip{WITH_LOCK(::cs_main, return chainman.ActiveTip()->GetBlockHash())};
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(chainman.ActiveHeight(), BASE_HEIGHT + 30);
        BOOST_CHECK_EQUAL(snapshot_chainstate.Evo().dmnman->GetListForBlock(chainman.ActiveTip()).GetCounts().total(),
                          MN_COUNT);
    }

    RedownloadBlocks(BASE_HEIGHT);
    {
        LOCK(::cs_main);
        BOOST_CHECK(chainman.IsSnapshotValidated());
    }

    ChainstateManager& restarted{SimulateNodeRestart()};
    LoadVerifyActivateChainstate();
    {
        LOCK(::cs_main);
        BOOST_CHECK(!restarted.IsSnapshotActive());
        BOOST_CHECK_EQUAL(restarted.ActiveTip()->GetBlockHash(), snapshot_tip);
        // Promotion carried the snapshot's lists over into the validated numbering.
        for (const int height : {BASE_HEIGHT, BASE_HEIGHT + 30}) {
            BOOST_CHECK(internal_ids(restarted.ActiveEvo().dmnman->GetListForBlock(restarted.ActiveChain()[height])) == validated_ids);
        }
    }
    MineTo(BASE_HEIGHT + 40);
}

//! Whether the adaptive block size rules are in force for a block follows from
//! the masternode signals up to its parent. A snapshot chainstate has them for
//! its base, not for a block above it that it has yet to connect, so a block
//! that arrives before such a parent is held to the ceiling and stored; on the
//! base, where the rules are known not to be in force, the same block is
//! refused at today's limit.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_block_before_its_parent, EvoSnapshotTestSetup)
{
    ChainstateManager& chainman{*m_node.chainman};
    BOOST_REQUIRE(chainman.GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQAI].useEHF);
    BOOST_REQUIRE(DeploymentEnabled(chainman.GetConsensus(), Consensus::DEPLOYMENT_PQAI));
    PinTip();
    const fs::path path{DumpEvoSnapshot()};
    MineTo(BASE_HEIGHT + 2);
    ForgetChainstate();
    BOOST_REQUIRE(LoadEvoSnapshot(path));

    // A block of 2,100,000 bytes or more on `parent` that passes every check made on arrival
    const auto oversized = [&](const CBlock& model, const uint256& parent) {
        auto block{std::make_shared<CBlock>(model)};
        block->hashPrevBlock = parent;
        for (int i{0}; i < 22; ++i) {
            CMutableTransaction filler;
            filler.vin.emplace_back(COutPoint{Txid::FromUint256(GetRandHash()), 0});
            filler.vout.emplace_back(0, CScript{} << OP_RETURN << std::vector<unsigned char>(99'000, 0));
            block->vtx.push_back(MakeTransactionRef(std::move(filler)));
        }
        block->hashMerkleRoot = BlockMerkleRoot(*block);
        while (!CheckProofOfWork(block->GetHash(), block->nBits, chainman.GetConsensus())) ++block->nNonce;
        BOOST_REQUIRE_GT(::GetSerializeSize(*block), 2'100'000U);
        return block;
    };
    const auto index_of = [&](const uint256& hash) {
        return WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(hash));
    };

    const CBlockIndex* base{index_of(m_blocks[BASE_HEIGHT]->GetHash())};
    const CBlockIndex* parent{index_of(m_blocks[BASE_HEIGHT + 1]->GetHash())};
    BOOST_REQUIRE(chainman.HasEHFSignalsAfter(base));
    BOOST_REQUIRE(!chainman.HasEHFSignalsAfter(parent));

    const auto early{oversized(*m_blocks[BASE_HEIGHT + 2], parent->GetBlockHash())};
    bool new_block{false};
    BOOST_CHECK(chainman.ProcessNewBlock(early, /*force_processing=*/true, &new_block));
    BOOST_CHECK(new_block);
    {
        LOCK(::cs_main);
        const CBlockIndex* index{chainman.m_blockman.LookupBlockIndex(early->GetHash())};
        BOOST_REQUIRE(index != nullptr);
        BOOST_CHECK(index->nStatus & BLOCK_HAVE_DATA);
        BOOST_CHECK(!(index->nStatus & BLOCK_FAILED_MASK));
    }

    const auto on_base{oversized(*m_blocks[BASE_HEIGHT + 1], base->GetBlockHash())};
    {
        ASSERT_DEBUG_LOG("bad-blk-length");
        BOOST_CHECK(!chainman.ProcessNewBlock(on_base, /*force_processing=*/true, /*new_block=*/nullptr));
    }
    LOCK(::cs_main);
    const CBlockIndex* index{chainman.m_blockman.LookupBlockIndex(on_base->GetHash())};
    BOOST_CHECK(index == nullptr || !(index->nStatus & BLOCK_HAVE_DATA));
}

//! The same chain with v24 and DEPLOYMENT_PQAI, and so the adaptive block size
//! rules, in force from heights 140 and 150, well below the base. Miners signal
//! pqai once the blocks of TestChain100Setup are past.
struct BlockSizeEvoSnapshotTestSetup : public EvoSnapshotTestSetup {
    BlockSizeEvoSnapshotTestSetup() :
        EvoSnapshotTestSetup{{"-testactivationheight=v24@140",
                              "-vbparams=pqai:1598888060:9999999999:150:1:1:1:5:0",
                              "-adaptiveblocksizeparams=8000000:20:20"}}
    {
    }

    //! Mine a block of about 1 MB, which raises the limit above its floor
    void MineLargeBlock()
    {
        const CScript script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};
        FillableSigningProvider keystore;
        BOOST_REQUIRE(keystore.AddKey(coinbaseKey));
        const auto coinbase{std::find_if(m_coinbase_txns.begin(), m_coinbase_txns.end(), [&](const auto& tx) {
            LOCK(::cs_main);
            return m_node.chainman->ActiveChainstate().CoinsTip().HaveCoin({tx->GetHash(), 0});
        })};
        BOOST_REQUIRE(coinbase != m_coinbase_txns.end());
        COutPoint coin{(*coinbase)->GetHash(), 0};
        const CAmount value{(*coinbase)->vout[0].nValue};
        std::vector<CMutableTransaction> txs;
        for (int i{0}; i < 11; ++i) {
            CMutableTransaction& tx{txs.emplace_back()};
            tx.vin.emplace_back(coin);
            tx.vout.emplace_back(value, script);
            tx.vout.emplace_back(0, CScript{} << OP_RETURN << std::vector<unsigned char>(90'000));
            SignatureData sig_data;
            BOOST_REQUIRE(SignSignature(keystore, script, tx, 0, value, SIGHASH_ALL, sig_data));
            coin = COutPoint{tx.GetHash(), 0};
        }
        const CBlock block{CreateAndProcessBlock(txs, script)};
        BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip()->GetBlockHash()), block.GetHash());
    }
};

//! A snapshot chainstate whose base is under the adaptive block size rules
//! takes the state from the base coinbase it carries: it reports the limit of
//! the block after the base, also to network code, and connects that block and
//! mines on it.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_block_size_state, BlockSizeEvoSnapshotTestSetup)
{
    ChainstateManager& chainman{*m_node.chainman};
    const auto limit_after_tip = [&] {
        LOCK(::cs_main);
        return GetBlockSizeLimit(chainman.ActiveTip(), chainman.ActiveChainstate());
    };
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return AdaptiveBlockSizeInForce(chainman.ActiveTip()->pprev, chainman)));
    MineLargeBlock();
    const int base_height{BASE_HEIGHT + 1};
    const uint64_t limit{limit_after_tip()};
    BOOST_REQUIRE_GT(limit, MAX_DIP0001_BLOCK_SIZE);
    PinTip();
    const fs::path path{DumpEvoSnapshot()};
    MineTo(base_height + 1);
    ForgetChainstate();
    BOOST_CHECK_EQUAL(chainman.ActiveEvo().next_block_size_limit.load(), MAX_DIP0001_BLOCK_SIZE);
    BOOST_REQUIRE(LoadEvoSnapshot(path));
    BOOST_REQUIRE(chainman.IsSnapshotActive());

    BOOST_CHECK_EQUAL(limit_after_tip(), limit);
    BOOST_CHECK_EQUAL(chainman.ActiveEvo().next_block_size_limit.load(), limit);
    BOOST_CHECK(WITH_LOCK(::cs_main, return CommitsToBlockSize(chainman.ActiveTip(), chainman)));
    BOOST_REQUIRE(chainman.ProcessNewBlock(m_blocks[base_height + 1], /*force_processing=*/true, /*new_block=*/nullptr));
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveTip()->GetBlockHash()),
                      m_blocks[base_height + 1]->GetHash());
    MineTo(base_height + 3);
    BOOST_CHECK(!AnyBlockFailed());
}

//! A pinned section that every load check accepts but that background
//! validation does not derive is rejected at completion.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_completion_rejects_a_lying_section, EvoSnapshotTestSetup)
{
    m_node.notifications->m_shutdown_on_fatal_error = false;
    const SectionMutation lie{[](auto& section) { section->credit_pool.currentLimit -= 1; }};
    PinTip(lie);
    const fs::path path{DumpEvoSnapshot(lie)};
    ForgetChainstate();
    ChainstateManager& chainman{*m_node.chainman};
    BOOST_REQUIRE(LoadEvoSnapshot(path));
    Chainstate* snapshot_chainstate{&chainman.ActiveChainstate()};
    MineTo(BASE_HEIGHT + 5);

    RedownloadBlocks(BASE_HEIGHT);
    LOCK(::cs_main);
    BOOST_CHECK(!chainman.IsSnapshotValidated());
    BOOST_CHECK(&chainman.ActiveChainstate() != snapshot_chainstate);
    BOOST_CHECK_EQUAL(chainman.ActiveHeight(), BASE_HEIGHT);
    BOOST_CHECK(fs::exists(m_args.GetDataDirNet() / "chainstate_snapshot_INVALID"));
}

//! A section that passes every gate up to completion, under a pin that was
//! reviewed against it, but differs from the state background validation
//! derives in one field the earlier gates cannot check, is rejected when
//! completion rebuilds the section, and only then.
void CheckRejectedAtCompletion(EvoSnapshotTestSetup& setup, const std::function<void(evo::EvoSnapshot&)>& mutate)
{
    ChainstateManager& chainman{*setup.m_node.chainman};
    const EvoSnapshotTestSetup::SectionMutation lie{[&](auto& section) { mutate(*section); }};
    setup.PinTip(lie);
    BOOST_REQUIRE(setup.LoadEvoSnapshot(setup.DumpEvoSnapshot(lie)));
    // The snapshot chainstate's own processing accepts it.
    setup.mineBlocks(2);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveHeight()), EvoSnapshotTestSetup::BASE_HEIGHT + 2);
    BOOST_CHECK(setup.Complete() == SnapshotCompletionResult::EVO_STATE_MISMATCH);
    BOOST_CHECK(!chainman.IsSnapshotActive());
    BOOST_CHECK(!chainman.ActiveEvo().origin.FromSnapshot());
    BOOST_CHECK(!setup.AnyBlockFailed());
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_completion_rebuild_indexes, EvoSnapshotTestSetup)
{
    CheckRejectedAtCompletion(*this, [](auto& evo_section) { BOOST_REQUIRE(evo_section.credit_pool.indexes.Add(12345)); });
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_completion_rebuild_signal, EvoSnapshotTestSetup)
{
    CheckRejectedAtCompletion(*this, [](auto& evo_section) { evo_section.mnhf_signals.emplace(27, BASE_HEIGHT - 1); });
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_completion_rebuild_quarter, EvoSnapshotTestSetup)
{
    CheckRejectedAtCompletion(*this, [](auto& evo_section) {
        const auto rotated{std::ranges::find_if(evo_section.quorums, [](const auto& data) {
            return data.llmq_type == Consensus::LLMQType::LLMQ_TEST_DIP0024;
        })};
        BOOST_REQUIRE(rotated != evo_section.quorums.end());
        auto& quarter{rotated->rotation_snapshots.front().snapshot.activeQuorumMembers};
        quarter.front() = !quarter.front();
    });
}

BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_completion_rebuild_credit_history, EvoSnapshotTestSetup)
{
    // An entry after v20, where it may be non-zero, that the snapshot
    // chainstate does not consume before completion.
    const size_t entry{static_cast<size_t>(DIP3_HEIGHT - (BASE_HEIGHT - Params().CreditPoolPeriodBlocks() + 1)) + 50};
    CheckRejectedAtCompletion(*this,
                              [entry](auto& evo_section) { evo_section.credit_history.at(entry).credit_pool += 1; });
}

//! A score modifier can only be checked at load against a work block the node
//! has. Without it the carried one is used, and completion catches a wrong one
//! once background validation has connected the work block.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_completion_checks_carried_modifiers, EvoSnapshotTestSetup)
{
    const SectionMutation lie{[](auto& evo_section) {
        for (auto& entry : evo_section->quorum_modifiers) {
            if (entry.llmq_type == Consensus::LLMQType::LLMQ_TEST_DIP0024) {
                entry.modifier = uint256::ONE;
                return;
            }
        }
        BOOST_FAIL("no rotating modifier");
    }};
    PinTip(lie);
    const fs::path path{DumpEvoSnapshot(lie)};
    ForgetChainstate();
    ChainstateManager& chainman{*m_node.chainman};
    BOOST_REQUIRE(LoadEvoSnapshot(path));
    Chainstate& background{BackgroundChainstate(chainman)};
    // Completion runs when the background chainstate connects the base, and
    // shuts the node down on a mismatch.
    BOOST_REQUIRE_EQUAL(m_node.exit_status.load(), EXIT_SUCCESS);
    RedownloadBlocks(BASE_HEIGHT);
    BOOST_CHECK_EQUAL(m_node.exit_status.load(), EXIT_FAILURE);
    BOOST_CHECK(!chainman.IsSnapshotActive());
    BOOST_CHECK(&chainman.ActiveChainstate() == &background);
    BOOST_CHECK(!chainman.ActiveEvo().origin.FromSnapshot());
    BOOST_CHECK(!AnyBlockFailed());
    BOOST_CHECK(*Assert(m_node.shutdown));
    BOOST_CHECK(Assert(m_node.shutdown)->reset());
}

//! The honest run on a node that has only the headers: the snapshot chainstate
//! connects blocks above the base, the node restarts, and background
//! validation announces none of the MN-list changes it connects. Completion
//! then promotes the snapshot chainstate's Evo state, which the active
//! chainstate's consumers read afterwards.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_honest_completion, EvoSnapshotTestSetup)
{
    PinTip();
    const fs::path snapshot{DumpEvoSnapshot()};
    const int tip_height{BASE_HEIGHT + 10};
    MineTo(tip_height);
    const CAmount tip_pool{WITH_LOCK(
        ::cs_main, return m_node.chainman->ActiveEvo().special_tx->m_cpoolman->GetCreditPool(m_node.chainman->ActiveTip()).locked)};
    ForgetChainstate();
    BOOST_REQUIRE(LoadEvoSnapshot(snapshot));
    RedownloadBlocks(BASE_HEIGHT + 5, /*from=*/BASE_HEIGHT + 1);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return m_node.chainman->ActiveHeight()), BASE_HEIGHT + 5);
    SimulateNodeRestart();
    LoadVerifyActivateChainstate();
    BOOST_REQUIRE(m_node.chainman->IsSnapshotActive());
    RedownloadBlocks(tip_height, /*from=*/BASE_HEIGHT + 6);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return m_node.chainman->ActiveHeight()), tip_height);

    MnListChangeCounter events;
    m_node.validation_signals->RegisterValidationInterface(&events);
    int ui_mn_list_changed{0};
    auto ui_connection{uiInterface.NotifyMasternodeListChanged_connect(
        [&](const CDeterministicMNList&, const CBlockIndex*) { ++ui_mn_list_changed; })};
    RedownloadBlocks(BASE_HEIGHT);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    ui_connection.disconnect();
    m_node.validation_signals->UnregisterValidationInterface(&events);
    // The masternodes were registered below the base.
    BOOST_CHECK_EQUAL(events.changes, 0);
    BOOST_CHECK_EQUAL(ui_mn_list_changed, 0);

    BOOST_CHECK(WITH_LOCK(::cs_main, return m_node.chainman->IsSnapshotValidated()));
    BOOST_CHECK(!*Assert(m_node.shutdown));

    SimulateNodeRestart();
    LoadVerifyActivateChainstate();
    LOCK(::cs_main);
    BOOST_REQUIRE(!m_node.chainman->IsSnapshotActive());
    BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveHeight(), tip_height);
    auto& evo{m_node.chainman->ActiveEvo()};
    BOOST_CHECK_EQUAL(evo.dmnman->GetListForBlock(m_node.chainman->ActiveTip()).GetCounts().total(), size_t{MN_COUNT});
    BOOST_CHECK_EQUAL(evo.special_tx->m_cpoolman->GetCreditPool(m_node.chainman->ActiveTip()).locked, tip_pool);
}

//! A failure of this node's own state while completion checks the snapshot's
//! Evo state says nothing about the snapshot: the node stops and neither
//! rejects nor validates it, and completes once its own data is whole again.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_completion_stops_on_local_failures, EvoSnapshotTestSetup)
{
    ChainstateManager& chainman{*m_node.chainman};
    const uint256 base{WITH_LOCK(::cs_main, return chainman.ActiveTip()->GetBlockHash())};
    CBlockIndex* base_index{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    PinTip();
    BOOST_REQUIRE(LoadEvoSnapshot(DumpEvoSnapshot()));
    int stops{0};
    const boost::signals2::scoped_connection stop_connection{uiInterface.ThreadSafeMessageBox_connect(
        [&](const bilingual_str&, const std::string&, unsigned int) {
            ++stops;
            return false;
        })};
    const auto stopped_keeping_the_snapshot = [&](const std::string& advice) {
        stops = 0;
        {
            ASSERT_DEBUG_LOG(advice);
            BOOST_CHECK(Complete() == SnapshotCompletionResult::EVO_LOCAL_FAILURE);
        }
        BOOST_CHECK_EQUAL(m_node.exit_status.exchange(EXIT_SUCCESS), EXIT_FAILURE);
        BOOST_CHECK_EQUAL(stops, 1);
        LOCK(::cs_main);
        BOOST_CHECK(chainman.IsSnapshotActive());
        BOOST_CHECK(!chainman.IsSnapshotValidated());
        BOOST_CHECK(fs::exists(node::SnapshotEvoDir(chainman.m_options.datadir)));
        BOOST_CHECK(!fs::exists(m_args.GetDataDirNet() / "chainstate_snapshot_INVALID"));
    };
    const auto write = [&](CEvoDB& evodb, const std::function<void()>& write) {
        LOCK(::cs_main);
        {
            auto tx{evodb.BeginTransaction()};
            write();
            tx->Commit();
        }
        BOOST_REQUIRE(evodb.CommitRootTransaction(/*sync=*/true));
    };
    CEvoDB& background_db{*BackgroundChainstate(chainman).Evo().evodb};

    // The base body the rebuild needs is on disk but unreadable.
    const int base_file{WITH_LOCK(::cs_main, return base_index->nFile)};
    WITH_LOCK(::cs_main, base_index->nFile = 99999);
    stopped_keeping_the_snapshot("[snapshot] cannot validate the snapshot (");
    WITH_LOCK(::cs_main, base_index->nFile = base_file);

    // The background chainstate's Evo best block is not its coins tip.
    write(background_db, [&] { background_db.WriteBestBlock(uint256::ONE); });
    stopped_keeping_the_snapshot("-reindex-chainstate");
    write(background_db, [&] { background_db.WriteBestBlock(base); });

    // With its own data whole again the node validates the snapshot.
    BOOST_CHECK(Complete() == SnapshotCompletionResult::SUCCESS);
    BOOST_CHECK(WITH_LOCK(::cs_main, return chainman.IsSnapshotValidated()));
    BOOST_CHECK_EQUAL(m_node.exit_status.load(), EXIT_SUCCESS);
}

//! A seeded record the snapshot chainstate needs but no longer has is a local
//! failure: the chainstate stalls, and the block is not marked invalid.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_missing_seed_stalls, EvoSnapshotTestSetup)
{
    // The pool of the block whose window drops the first carried entry, the
    // one at DIP3 (earlier ones are known to be empty), is the starting pool
    // of the block after it.
    const int stall_height{DIP3_HEIGHT + Params().CreditPoolPeriodBlocks() + 1};
    BOOST_REQUIRE_GT(stall_height, BASE_HEIGHT + 1);
    PinTip();
    const fs::path snapshot{DumpEvoSnapshot()};
    MineTo(stall_height);
    ForgetChainstate();
    BOOST_REQUIRE(LoadEvoSnapshot(snapshot));
    const auto height = [](const Chainstate& chainstate) { return WITH_LOCK(::cs_main, return chainstate.m_chain.Height()); };
    Chainstate& active{m_node.chainman->ActiveChainstate()};
    RedownloadBlocks(stall_height - 1, /*from=*/BASE_HEIGHT + 1);
    BOOST_REQUIRE_EQUAL(height(active), stall_height - 1);
    {
        // The key mirrors DB_CREDITPOOL_HISTORY in evo/creditpool.cpp
        // (file-local there).
        LOCK(::cs_main);
        CEvoDB& evodb{*active.Evo().evodb};
        auto tx{evodb.BeginTransaction()};
        evodb.Erase(std::make_pair(std::string{"cpm_H"}, m_blocks.at(DIP3_HEIGHT)->GetHash()));
        tx->Commit();
    }
    SetMiscWarning(Untranslated("unrelated warning"));
    const auto warned = [](const std::string& text) { return WarningsContain(text); };
    m_node.chainman->ProcessNewBlock(m_blocks.at(stall_height), /*force_processing=*/true, /*new_block=*/nullptr);
    BlockValidationState state;
    BOOST_CHECK(!active.ActivateBestChain(state, m_blocks.at(stall_height)));
    BOOST_CHECK(IsLocalEvoStateError(state));
    BOOST_CHECK_EQUAL(height(active), stall_height - 1);
    const CBlockIndex* stalled{
        WITH_LOCK(::cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(m_blocks.at(stall_height)->GetHash()))};
    BOOST_CHECK(!(WITH_LOCK(::cs_main, return stalled->nStatus) & BLOCK_FAILED_MASK));
    BOOST_CHECK(warned("unrelated warning"));

    // The stall does not hold up the background chainstate.
    BOOST_CHECK(!m_node.chainman->ProcessNewBlock(m_blocks.at(1), /*force_processing=*/true, /*new_block=*/nullptr));
    BOOST_CHECK_EQUAL(height(BackgroundChainstate(*m_node.chainman)), 1);
    BOOST_CHECK_EQUAL(height(active), stall_height - 1);

    // Completing the snapshot does not reach the snapshot chainstate's own
    // Evo state, so it stays stalled. The restart that promotes the snapshot
    // leaves the other warning, and the block connects on the validated
    // state.
    for (int i{2}; i <= BASE_HEIGHT; ++i) {
        m_node.chainman->ProcessNewBlock(m_blocks.at(i), /*force_processing=*/true, /*new_block=*/nullptr);
    }
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return m_node.chainman->IsSnapshotValidated()));
    BOOST_CHECK_EQUAL(height(active), stall_height - 1);
    SimulateNodeRestart();
    LoadVerifyActivateChainstate();
    BOOST_REQUIRE(!m_node.chainman->IsSnapshotActive());
    BOOST_CHECK(!warned("Snapshot state unavailable"));
    BOOST_CHECK(warned("unrelated warning"));
    BlockValidationState restarted_state;
    BOOST_CHECK(m_node.chainman->ActiveChainstate().ActivateBestChain(restarted_state));
    BOOST_CHECK_EQUAL(height(m_node.chainman->ActiveChainstate()), stall_height);
    SetMiscWarning(Untranslated(""));
}

//! A body the node has but cannot read refuses the load, as bad input would:
//! the read error does not escape activation, and no snapshot Evo state is
//! left.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_refuses_an_unreadable_input, EvoSnapshotTestSetup)
{
    std::optional<evo::EvoSnapshot> section;
    PinTip([&](auto& pinned) { section = pinned; });
    BOOST_REQUIRE(section);
    const fs::path snapshot{DumpEvoSnapshot()};
    ForgetChainstate();
    ChainstateManager& chainman{*m_node.chainman};
    // A carried v20 work block whose body the node holds, but cannot read: the
    // load recomputes its modifier from that body.
    CBlockIndex* work{nullptr};
    std::pair<uint32_t, int> saved;
    {
        LOCK(::cs_main);
        for (const auto& entry : section->quorum_modifiers) {
            CBlockIndex* index{chainman.m_blockman.LookupBlockIndex(entry.work_block_hash)};
            if (index && DeploymentActiveAfter(index, Params().GetConsensus(), Consensus::DEPLOYMENT_V20)) work = index;
        }
        BOOST_REQUIRE(work);
        saved = std::make_pair(work->nStatus, work->nFile);
        work->nStatus |= BLOCK_HAVE_DATA;
        work->nFile = 99999;
    }
    bool loaded{true};
    BOOST_CHECK_NO_THROW(loaded = LoadEvoSnapshot(snapshot));
    BOOST_CHECK(!loaded);
    BOOST_CHECK(!chainman.IsSnapshotActive());
    BOOST_CHECK(!fs::exists(node::SnapshotEvoDir(chainman.m_options.datadir)));
    WITH_LOCK(::cs_main, std::tie(work->nStatus, work->nFile) = saved);
    // Without that body the carried modifier stands, and the same file loads.
    BOOST_CHECK(LoadEvoSnapshot(snapshot));
}

//! A snapshot is of use only ahead of the active chain. At the active tip
//! itself, or at an equal-work sibling of it, it is refused, and stays refused
//! after a restart in that state: activated at the sibling, startup completion
//! would find the sibling at the base height and reject the honest snapshot.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_needs_more_work_than_the_active_chain, EvoSnapshotTestSetup)
{
    PinTip();
    const fs::path snapshot{DumpEvoSnapshot()};
    const fs::path data_dir{m_args.GetDataDirNet()};
    const uint256 base_hash{WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip()->GetBlockHash())};
    // Without the fixture's hiding of the tip, as the loader activates.
    const auto load = [&] {
        AutoFile in{fsbridge::fopen(snapshot, "rb")};
        SnapshotMetadata metadata{m_node.chainman->GetParams().MessageStart()};
        in >> metadata;
        return !!m_node.chainman->ActivateSnapshot(in, metadata, /*in_memory=*/false);
    };
    const auto refused = [&] {
        BOOST_CHECK(!load());
        LOCK(::cs_main);
        ChainstateManager& chainman{*m_node.chainman};
        BOOST_CHECK(!chainman.IsSnapshotActive());
        BOOST_CHECK(!fs::exists(node::SnapshotEvoDir(data_dir)));
        BOOST_CHECK(!node::FindSnapshotChainstateDir(data_dir));
        BOOST_CHECK(!fs::exists(data_dir / "chainstate_snapshot_INVALID"));
        BOOST_CHECK(!(Assert(chainman.m_blockman.LookupBlockIndex(base_hash))->nStatus & BLOCK_FAILED_MASK));
        BOOST_CHECK(!*Assert(m_node.shutdown));
    };

    // At the active tip.
    refused();

    // At an equal-work sibling of the active tip, the base being valid.
    {
        ChainstateManager& chainman{*m_node.chainman};
        CBlockIndex* base_index{WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(base_hash))};
        BlockValidationState state;
        BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(state, base_index));
        CreateAndProcessBlock({}, CScript{} << OP_TRUE);
        LOCK(::cs_main);
        const CBlockIndex* sibling{chainman.ActiveTip()};
        BOOST_REQUIRE(sibling != base_index);
        BOOST_REQUIRE(sibling->nChainWork == base_index->nChainWork);
        chainman.ActiveChainstate().ResetBlockFailureFlags(base_index);
        BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 0U);
    }
    const uint256 sibling_hash{WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip()->GetBlockHash())};
    refused();

    SimulateNodeRestart();
    LoadVerifyActivateChainstate();
    // Startup activation may settle on either of the equal-work tips.
    const uint256 restarted_tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip()->GetBlockHash())};
    BOOST_REQUIRE(restarted_tip == sibling_hash || restarted_tip == base_hash);
    refused();
    BOOST_CHECK(Assert(m_node.shutdown)->reset());
}

//! What the switch refuses is refused before any coin is loaded too, and a
//! rejected snapshot, in this run or one whose chainstate is still on disk, is
//! not loaded again.
BOOST_FIXTURE_TEST_CASE(chainstatemanager_evo_snapshot_refused_when_loaded, EvoSnapshotTestSetup)
{
    // The pinned section is one completion will reject.
    const SectionMutation lie{[](auto& section) { section->credit_pool.currentLimit -= 1; }};
    PinTip(lie);
    const fs::path snapshot{DumpEvoSnapshot(lie)};
    ChainstateManager& chainman{*m_node.chainman};
    CBlockIndex* base_index{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    const auto refusal = [&](const std::string& reason) {
        return strprintf("refusing to activate snapshot %s: %s", base_index->GetBlockHash().ToString(), reason);
    };
    const auto refused_at_load = [&](const std::string& log_msg) {
        ASSERT_DEBUG_LOG(log_msg);
        BOOST_CHECK(!LoadEvoSnapshot(snapshot));
        LOCK(::cs_main);
        BOOST_CHECK(!chainman.IsSnapshotActive());
        BOOST_CHECK(!fs::exists(node::SnapshotEvoDir(chainman.m_options.datadir)));
        BOOST_CHECK(!node::FindSnapshotChainstateDir(chainman.m_options.datadir));
    };

    // The base is invalid.
    BlockValidationState state;
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(state, base_index));
    refused_at_load(strprintf("The base block header (%s) is part of an invalid chain", base_index->GetBlockHash().ToString()));
    WITH_LOCK(::cs_main, chainman.ActiveChainstate().ResetBlockFailureFlags(base_index));
    BOOST_REQUIRE(chainman.ActiveChainstate().ActivateBestChain(state));
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveTip()), base_index);

    // An ancestor of the base conflicts with a ChainLock.
    CBlockIndex* ancestor{base_index->pprev};
    WITH_LOCK(::cs_main, ancestor->nStatus |= BLOCK_CONFLICT_CHAINLOCK);
    refused_at_load(refusal(strprintf("block %s in the snapshot base's chain is invalid or conflicts with a ChainLock",
                                      ancestor->GetBlockHash().ToString())));
    WITH_LOCK(::cs_main, ancestor->nStatus &= ~BLOCK_CONFLICT_CHAINLOCK);

    // The mempool is not empty.
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(InsecureRand256()), 0});
    mtx.vout.emplace_back(COIN, CScript{} << OP_TRUE);
    const CTransactionRef tx{MakeTransactionRef(mtx)};
    {
        LOCK2(::cs_main, m_node.mempool->cs);
        m_node.mempool->addUnchecked(TestMemPoolEntryHelper{}.FromTx(tx));
    }
    refused_at_load("Can't activate a snapshot when mempool not empty");
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->removeRecursive(*tx, MemPoolRemovalReason::MANUAL));

    // The chainstate of a snapshot rejected earlier is still on disk.
    const fs::path rejected_dir{chainman.m_options.datadir / "chainstate_snapshot_INVALID"};
    const fs::path rejected_file{rejected_dir / "000001.ldb"};
    const std::string_view rejected_data{"rejected earlier"};
    fs::create_directories(rejected_dir);
    AutoFile{fsbridge::fopen(rejected_file, "wb")}.write(MakeByteSpan(rejected_data));
    refused_at_load(refusal(strprintf("an earlier rejected snapshot chainstate is still at %s",
                                      fs::PathToString(rejected_dir))));
    BOOST_CHECK(fs::exists(rejected_dir));
    BOOST_CHECK_EQUAL(fs::file_size(rejected_file), rejected_data.size());
    fs::remove_all(rejected_dir);

    // A snapshot that was rejected in this run, also once its chainstate has
    // been removed.
    BOOST_REQUIRE(LoadEvoSnapshot(snapshot));
    BOOST_REQUIRE(Complete() == SnapshotCompletionResult::EVO_STATE_MISMATCH);
    BOOST_REQUIRE(!chainman.IsSnapshotActive());
    BOOST_REQUIRE(fs::exists(rejected_dir));
    fs::remove_all(rejected_dir);
    {
        ASSERT_DEBUG_LOG("a snapshot chainstate already exists");
        BOOST_CHECK(!LoadEvoSnapshot(snapshot));
    }
    BOOST_CHECK(!chainman.IsSnapshotActive());
}

BOOST_AUTO_TEST_SUITE_END()
