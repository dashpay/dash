// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <coins.h>
#include <dbwrapper.h>
#include <index/base.h>
#include <index/timestampindex.h>
#include <interfaces/chain.h>
#include <node/blockstorage.h>
#include <support/allocators/pool.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <uint256.h>
#include <util/check.h>
#include <util/fs.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <stddef.h>
#include <string>
#include <vector>

using kernel::BlockTreeDB;

namespace {
struct IndexMigrationSetup : public TestChainSetup {
    IndexMigrationSetup() :
        TestChainSetup{100, ChainType::REGTEST, {"-timestampindex=1"}}
    {
    }

    //! Give MigrateOldIndexData() the on-disk chainstate best block it reads on a real node.
    void WriteChainstateBestBlock()
    {
        const uint256 tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash())};
        CCoinsViewDB coins_db{DBParams{.path = gArgs.GetDataDirNet() / "chainstate", .cache_bytes = 1 << 20},
                              CoinsViewOptions{}};
        CoinsCachePair sentinel{};
        sentinel.second.SelfRef(sentinel);
        CCoinsMapMemoryResource resource;
        CCoinsMap no_coins{0, CCoinsMap::hasher{}, CCoinsMap::key_equal{}, &resource};
        size_t usage{0};
        auto cursor{CoinsViewCacheCursor(usage, sentinel, no_coins, /*will_erase=*/true)};
        BOOST_REQUIRE(coins_db.BatchWrite(cursor, tip));
    }

    //! Height the timestamp index resumes from, read before its sync thread can advance it.
    int LoadedTimestampIndexHeight()
    {
        TimestampIndex index{interfaces::MakeChain(m_node), /*n_cache_size=*/1 << 20};
        BOOST_REQUIRE(index.Init());
        const int height{index.GetSummary().best_block_height};
        index.Interrupt();
        index.Stop();
        return height;
    }
};
} // namespace

BOOST_AUTO_TEST_SUITE(index_migration_tests)

// A datadir upgraded from v23 keeps its legacy "timestampindex" flag. If the index's own
// database is then missing (deleted to rebuild it), there is nothing left to migrate, and
// the empty database must not be stamped with the chain tip as if it were synced.
BOOST_FIXTURE_TEST_CASE(empty_index_is_not_adopted_as_migrated, IndexMigrationSetup)
{
    WriteChainstateBestBlock();
    BlockTreeDB& block_tree_db{*WITH_LOCK(cs_main, return m_node.chainman->m_blockman.m_block_tree_db.get())};
    BOOST_REQUIRE(block_tree_db.WriteFlag("timestampindex", true));

    BOOST_REQUIRE(
        WITH_LOCK(cs_main, return block_tree_db.MigrateOldIndexData(gArgs.GetDataDirNet(), {.timestamp_index = true},
                                                                    *Assert(m_node.shutdown))));

    BOOST_CHECK_EQUAL(LoadedTimestampIndexHeight(), 0);
    // The legacy entries are gone, so older versions must not trust their synchronous index either.
    bool legacy_current{true};
    BOOST_REQUIRE(block_tree_db.ReadFlag("timestampindex", legacy_current));
    BOOST_CHECK(!legacy_current);
}

BOOST_AUTO_TEST_SUITE_END()
