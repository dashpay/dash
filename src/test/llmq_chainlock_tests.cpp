// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <test/util/llmq_tests.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>

#include <chainparams.h>
#include <evo/cbtx.h>
#include <evo/evochainstate.h>
#include <evo/specialtx.h>
#include <hash.h>
#include <masternode/meta.h>
#include <masternode/sync.h>
#include <net.h>
#include <net_processing.h>
#include <spork.h>
#include <streams.h>
#include <validation.h>

#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainlock/clsig.h>
#include <chainlock/handler.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <flatfile.h>
#include <key.h>
#include <llmq/quorumsman.h>
#include <msg_result.h>
#include <node/blockstorage.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/script.h>
#include <script/solver.h>
#include <sync.h>
#include <uint256.h>
#include <util/time.h>

#include <boost/test/unit_test.hpp>

#include <deque>
#include <initializer_list>
#include <limits>
#include <memory>
#include <optional>
#include <stddef.h>
#include <stdexcept>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

using chainlock::ChainLockSig;
using namespace llmq;
using namespace llmq::testutils;

namespace {
constexpr size_t MAX_SEEN_CHAINLOCKS{2500};
constexpr size_t RECENT_CHAINLOCKS_TO_RETAIN{2};
} // namespace

BOOST_AUTO_TEST_SUITE(llmq_chainlock_tests)

BOOST_FIXTURE_TEST_CASE(historical_coinbase_lookup_from_disk, RegTestingSetup)
{
    const int activation = Params().GetConsensus().V20Height;
    const auto signature = CreateRandomBLSSignature();
    std::deque<uint256> hashes;
    std::deque<CBlockIndex> indexes;
    CChain chain;
    for (int height = 0; height <= activation + 17000; ++height) {
        CCbTx payload;
        payload.nVersion = CCbTx::Version::CLSIG_AND_BALANCE;
        payload.nHeight = height;
        if (height >= activation + 20) {
            int certified;
            if (height < activation + 80) {
                certified = activation + 1;
            } else if (height < activation + 110) {
                certified = activation + 65;
            } else if (height < activation + 17000) {
                certified = activation + 99;
            } else {
                certified = activation + 16999;
            }
            payload.bestCLSignature.Set(signature);
            payload.bestCLHeightDiff = height - certified - 1;
        }
        CMutableTransaction coinbase;
        coinbase.nVersion = 3;
        coinbase.nType = TRANSACTION_COINBASE;
        coinbase.vin.resize(1);
        coinbase.vin[0].scriptSig = CScript() << height << OP_0;
        coinbase.vout.emplace_back(0, CScript() << OP_TRUE);
        SetTxPayload(coinbase, payload);
        CBlock block;
        block.nVersion = 1;
        block.hashPrevBlock = height ? hashes.back() : uint256{};
        block.nBits = Params().GenesisBlock().nBits;
        block.nTime = Params().GenesisBlock().nTime + height;
        block.vtx = {MakeTransactionRef(coinbase)};
        block.hashMerkleRoot = BlockMerkleRoot(block);
        while (!CheckProofOfWork(block.GetHash(), block.nBits, Params().GetConsensus()))
            ++block.nNonce;
        hashes.push_back(block.GetHash());
        indexes.emplace_back(block);
        auto& index = indexes.back();
        index.phashBlock = &hashes.back();
        index.nHeight = height;
        index.pprev = height ? &indexes[height - 1] : nullptr;
        index.BuildSkip();
        const auto pos = m_node.chainman->m_blockman.SaveBlockToDisk(block, height);
        BOOST_REQUIRE(!pos.IsNull());
        {
            LOCK(cs_main);
            index.nFile = pos.nFile;
            index.nDataPos = pos.nPos;
            index.nStatus = BLOCK_HAVE_DATA;
        }
        chain.SetTip(index);
    }
    chainlock::CoinbaseChainLockReader reader(chain.Tip(), m_node.chainman->m_blockman, m_node.chainman->GetConsensus());
    BOOST_CHECK(!reader.Read(activation + 2));
    BOOST_CHECK(!reader.Find(-1, activation + 128));
    BOOST_CHECK(!reader.Find(activation + 128, activation + 128));
    for (int minimum = activation; minimum <= activation + 100; ++minimum) {
        const int expected = minimum <= activation + 1    ? activation + 1
                             : minimum <= activation + 65 ? activation + 65
                                                          : activation + 99;
        const auto entry = reader.Find(minimum, activation + 128);
        if (minimum > activation + 99) {
            BOOST_CHECK(!entry);
            continue;
        }
        BOOST_REQUIRE(entry);
        BOOST_CHECK_EQUAL(entry->height, expected);
        BOOST_CHECK(entry->block_hash == chain[expected]->GetBlockHash());
        BOOST_CHECK(entry->Signed().getSig() == signature);
        const int carrier = expected == activation + 1    ? activation + 20
                            : expected == activation + 65 ? activation + 80
                                                          : activation + 110;
        BOOST_CHECK_EQUAL(entry->carrier->nHeight, carrier);
        BOOST_CHECK(!reader.Find(minimum, expected - 1));
    }
    // A repeated certificate spanning more than the request's disk-read budget
    // must still allow finding the next certificate (or reporting its absence).
    chainlock::CoinbaseChainLockReader long_gap(chain.Tip(), m_node.chainman->m_blockman, m_node.chainman->GetConsensus());
    const auto late = long_gap.Find(activation + 100, activation + 16999);
    BOOST_REQUIRE(late);
    BOOST_CHECK_EQUAL(late->carrier->nHeight, activation + 17000);
    BOOST_CHECK_EQUAL(late->height, activation + 16999);
    BOOST_CHECK(!long_gap.Find(activation + 100, activation + 16998));
    // A new request on a shorter chain must not reuse the old request's cache.
    chainlock::CoinbaseChainLockReader after_disconnect(chain[activation + 66], m_node.chainman->m_blockman,
                                                        m_node.chainman->GetConsensus());
    BOOST_CHECK(!after_disconnect.Find(activation + 65, activation + 65));
    BOOST_REQUIRE(after_disconnect.Find(activation + 1, activation + 1));

    chainlock::ClearCoinbaseChainLockCacheForTesting();
    const auto after = chainlock::CoinbaseChainLockReader(chain.Tip(), m_node.chainman->m_blockman,
                                                          m_node.chainman->GetConsensus())
                           .Read(activation + 40);
    BOOST_REQUIRE(after);
    BOOST_CHECK(after->Signed().getSig() == signature);
    BOOST_CHECK_EQUAL(after->height, activation + 1);

    // A carrier's certificate is a fact about its block hash, so once read it is
    // served from the process-wide memo even if the block data goes away...
    BOOST_REQUIRE(
        chainlock::CoinbaseChainLockReader(chain.Tip(), m_node.chainman->m_blockman, m_node.chainman->GetConsensus())
            .Read(activation + 30));
    WITH_LOCK(cs_main, indexes[activation + 30].nStatus &= ~BLOCK_HAVE_DATA);
    const auto memoized = chainlock::CoinbaseChainLockReader(chain.Tip(), m_node.chainman->m_blockman,
                                                             m_node.chainman->GetConsensus())
                              .Read(activation + 30);
    BOOST_REQUIRE(memoized);
    BOOST_CHECK(memoized->Signed().getSig() == signature);

    // ...while unavailable block data that was never read is an error, distinct
    // from an absent certificate.
    chainlock::ClearCoinbaseChainLockCacheForTesting();
    chainlock::CoinbaseChainLockReader unavailable(chain.Tip(), m_node.chainman->m_blockman,
                                                   m_node.chainman->GetConsensus());
    BOOST_CHECK_THROW(unavailable.Read(activation + 30), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(chainlock_null_test)
{
    ChainLockSig clsig;

    // Default constructed should be null
    BOOST_CHECK(clsig.IsNull());

    // With height set but null hash, should not be null
    clsig = ChainLockSig(100, uint256(), CBLSSignature());
    BOOST_CHECK(!clsig.IsNull());

    // With valid data should not be null
    clsig = CreateChainLock(100, GetTestBlockHash(1));
    BOOST_CHECK(!clsig.IsNull());
}

BOOST_AUTO_TEST_CASE(chainlock_serialization_test)
{
    // Test with valid chainlock
    ChainLockSig clsig = CreateChainLock(67890, GetTestBlockHash(42));

    // Test serialization preserves all fields
    DataStream ss{};
    ss << clsig;

    ChainLockSig deserialized;
    ss >> deserialized;

    BOOST_CHECK_EQUAL(clsig.getHeight(), deserialized.getHeight());
    BOOST_CHECK(clsig.getBlockHash() == deserialized.getBlockHash());
    BOOST_CHECK(clsig.getSig() == deserialized.getSig());
    BOOST_CHECK_EQUAL(clsig.IsNull(), deserialized.IsNull());
}

BOOST_AUTO_TEST_CASE(chainlock_edge_cases_test)
{
    // Test with edge case heights
    ChainLockSig clsig1 = CreateChainLock(0, GetTestBlockHash(1));
    BOOST_CHECK_EQUAL(clsig1.getHeight(), 0);
    BOOST_CHECK(!clsig1.IsNull());

    ChainLockSig clsig2 = CreateChainLock(std::numeric_limits<int32_t>::max(), GetTestBlockHash(2));
    BOOST_CHECK_EQUAL(clsig2.getHeight(), std::numeric_limits<int32_t>::max());

    // Test serialization with extreme values
    DataStream ss1{};
    ss1 << clsig1;
    ChainLockSig clsig1_deserialized;
    ss1 >> clsig1_deserialized;
    BOOST_CHECK_EQUAL(clsig1.getHeight(), clsig1_deserialized.getHeight());

    DataStream ss2{};
    ss2 << clsig2;
    ChainLockSig clsig2_deserialized;
    ss2 >> clsig2_deserialized;
    BOOST_CHECK_EQUAL(clsig2.getHeight(), clsig2_deserialized.getHeight());
}

BOOST_FIXTURE_TEST_CASE(stale_chainlocks_are_remembered_for_duplicate_suppression, TestingSetup)
{
    m_node.clhandler->CheckActiveState();

    auto best_clsig = CreateChainLock(100, GetTestBlockHash(1));
    BOOST_REQUIRE(m_node.chainlocks->UpdateBestChainlock(::SerializeHash(best_clsig), best_clsig, /*pindex=*/nullptr));

    BOOST_CHECK_EQUAL(m_node.clhandler->SeenChainLockCacheSizeForTesting(), 0U);

    for (uint32_t i = 0; i < 10; ++i) {
        auto stale_clsig = CreateChainLock(100, GetTestBlockHash(1000 + i));
        const auto hash = ::SerializeHash(stale_clsig);

        [[maybe_unused]] const auto result =
            m_node.clhandler->ProcessNewChainLock(/*from=*/0, stale_clsig, *m_node.chainman->ActiveEvo().qman, hash);

        BOOST_CHECK(m_node.clhandler->AlreadyHave(CInv{MSG_CLSIG, hash}));
        BOOST_CHECK_EQUAL(m_node.clhandler->SeenChainLockCacheSizeForTesting(), static_cast<size_t>(i) + 1U);
    }
}

BOOST_FIXTURE_TEST_CASE(seen_chainlock_cache_is_bounded, TestingSetup)
{
    m_node.clhandler->CheckActiveState();

    const auto process = [&](size_t i) {
        SetMockTime(std::chrono::seconds{100000 + static_cast<int64_t>(i)});
        auto clsig = CreateChainLock(100, GetTestBlockHash(static_cast<uint32_t>(2000 + i)));
        const auto hash = ::SerializeHash(clsig);
        [[maybe_unused]] const auto result =
            m_node.clhandler->ProcessNewChainLock(/*from=*/-1, clsig, *m_node.chainman->ActiveEvo().qman, hash);
        return hash;
    };

    std::vector<uint256> recent_hashes;
    for (size_t i = 0; i <= MAX_SEEN_CHAINLOCKS; ++i) {
        const auto hash = process(i);
        if (i >= MAX_SEEN_CHAINLOCKS + 1 - RECENT_CHAINLOCKS_TO_RETAIN) {
            recent_hashes.emplace_back(hash);
        }
        BOOST_CHECK_LE(m_node.clhandler->SeenChainLockCacheSizeForTesting(), MAX_SEEN_CHAINLOCKS);
    }

    for (const auto& hash : recent_hashes) {
        BOOST_CHECK(m_node.clhandler->AlreadyHave(CInv{MSG_CLSIG, hash}));
    }
    SetMockTime(0s);
}

BOOST_FIXTURE_TEST_CASE(best_chainlock_is_already_have_after_seen_cache_eviction, TestingSetup)
{
    m_node.clhandler->CheckActiveState();

    auto best_clsig = CreateChainLock(100, GetTestBlockHash(1));
    const auto best_hash = ::SerializeHash(best_clsig);
    BOOST_REQUIRE(m_node.chainlocks->UpdateBestChainlock(best_hash, best_clsig, /*pindex=*/nullptr));
    BOOST_CHECK(m_node.clhandler->AlreadyHave(CInv{MSG_CLSIG, best_hash}));

    // Insert enough unique CLSIGs to force at least one prune of the seen cache.
    for (size_t i = 0; i <= MAX_SEEN_CHAINLOCKS; ++i) {
        auto clsig = CreateChainLock(static_cast<int32_t>(101 + i), GetTestBlockHash(static_cast<uint32_t>(3000 + i)));
        [[maybe_unused]] const auto result =
            m_node.clhandler->ProcessNewChainLock(/*from=*/-1, clsig, *m_node.chainman->ActiveEvo().qman, ::SerializeHash(clsig));
        BOOST_CHECK_LE(m_node.clhandler->SeenChainLockCacheSizeForTesting(), MAX_SEEN_CHAINLOCKS);
    }

    BOOST_CHECK(m_node.clhandler->AlreadyHave(CInv{MSG_CLSIG, best_hash}));
}

namespace {
//! Regtest spork key matching Params().SporkAddress(), as used by the functional tests.
constexpr const char* REGTEST_SPORK_PRIVKEY{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
} // namespace

BOOST_FIXTURE_TEST_CASE(coinbase_chainlock_processing, RegTestingSetup)
{
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_19_CHAINLOCKS_ENABLED, 0).has_value());
    m_node.mn_sync->SwitchToNextAsset();
    BOOST_REQUIRE(m_node.mn_sync->IsBlockchainSynced());

    std::vector<CBlockIndex> indexes(501);
    std::vector<uint256> hashes(indexes.size());
    for (size_t i = 0; i < indexes.size(); ++i) {
        hashes[i] = GetTestBlockHash(i);
        indexes[i].nHeight = i;
        indexes[i].phashBlock = &hashes[i];
        if (i > 0) indexes[i].pprev = &indexes[i - 1];
        indexes[i].BuildSkip();
    }

    CCbTx cbtx;
    cbtx.nVersion = CCbTx::Version::CLSIG_AND_BALANCE;
    cbtx.bestCLSignature.Set(CreateRandomBLSSignature());
    CMutableTransaction tx;
    tx.nVersion = CTransaction::SPECIAL_VERSION;
    tx.nType = TRANSACTION_COINBASE;
    tx.vin.resize(1);
    CBlock block;
    const auto set_payload = [&] {
        SetTxPayload(tx, cbtx);
        block.vtx = {MakeTransactionRef(tx)};
    };
    const auto process = [&](const CBlockIndex* index) {
        const auto result = m_node.clhandler->ProcessCoinbaseChainLock(block, index, *m_node.chainman->ActiveEvo().qman);
        BOOST_CHECK(!result.m_error);
        BOOST_CHECK(result.m_inventory.empty());
        // A structurally valid signature still requires quorum verification.
        BOOST_CHECK(m_node.chainlocks->GetBestChainLock().IsNull());
    };

    // ProcessNewChainLock records the derived signature before verification. No quorum exists in this fixture.
    for (const uint32_t offset : {0U, 5U, 499U}) {
        cbtx.bestCLHeightDiff = offset;
        set_payload();
        process(&indexes.back());
        const int32_t height = 499 - offset;
        const ChainLockSig expected{height, hashes[height], cbtx.bestCLSignature.Get()};
        BOOST_CHECK(m_node.clhandler->AlreadyHave(CInv{MSG_CLSIG, ::SerializeHash(expected)}));
    }
    const auto seen = m_node.clhandler->SeenChainLockCacheSizeForTesting();
    BOOST_CHECK_EQUAL(seen, 3U);

    for (const uint32_t offset :
         {500U, 501U, uint32_t{std::numeric_limits<int32_t>::max()}, std::numeric_limits<uint32_t>::max()}) {
        cbtx.bestCLHeightDiff = offset;
        set_payload();
        process(&indexes.back());
    }
    cbtx.bestCLHeightDiff = 1;
    set_payload();
    process(nullptr);
    process(&indexes.front());
    process(&indexes[431]); // Before v20 activation on regtest.

    m_node.mn_sync->Reset(/*fForce=*/true);
    process(&indexes.back());
    m_node.mn_sync->SwitchToNextAsset();
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_19_CHAINLOCKS_ENABLED, 4070908800).has_value());
    process(&indexes.back());
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_19_CHAINLOCKS_ENABLED, 0).has_value());

    cbtx.bestCLSignature = CBLSLazySignature{};
    set_payload();
    process(&indexes.back());
    cbtx.nVersion = CCbTx::Version::MERKLE_ROOT_QUORUMS;
    set_payload();
    process(&indexes.back());
    tx.vExtraPayload = {0xff};
    block.vtx = {MakeTransactionRef(tx)};
    process(&indexes.back());
    tx.nType = TRANSACTION_NORMAL;
    block.vtx = {MakeTransactionRef(tx)};
    process(&indexes.back());
    block.vtx.clear();
    process(&indexes.back());
    BOOST_CHECK_EQUAL(m_node.clhandler->SeenChainLockCacheSizeForTesting(), seen);
}

BOOST_FIXTURE_TEST_CASE(can_build_only_on_best_chainlock_chain, RegTestingSetup)
{
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_19_CHAINLOCKS_ENABLED, 0).has_value());

    // Heights 0-9 at [0, 9], with a fork of heights 5-7 off height 4 at [10, 12].
    std::vector<CBlockIndex> indexes(13);
    std::vector<uint256> hashes(indexes.size());
    for (size_t i = 0; i < indexes.size(); ++i) {
        hashes[i] = GetTestBlockHash(i);
        indexes[i].phashBlock = &hashes[i];
        if (i > 0) indexes[i].pprev = &indexes[i == 10 ? 4 : i - 1];
        indexes[i].nHeight = indexes[i].pprev ? indexes[i].pprev->nHeight + 1 : 0;
        indexes[i].BuildSkip();
    }
    const CBlockIndex& tip = indexes[9];
    const CBlockIndex& fork_tip = indexes[12];

    CChain chain;
    chain.SetTip(indexes[9]);

    auto& chainlocks = *m_node.chainlocks;
    // Without a ChainLock message only the coinbase of the tip locks a block.
    const auto locked_block = [&](const CBlockIndex* coinbase_locked) {
        return WITH_LOCK(::cs_main, return chainlocks.FindLockedBlock(chain, coinbase_locked));
    };
    BOOST_CHECK(chainlocks.CanBuildOn(tip));
    BOOST_CHECK(locked_block(nullptr) == nullptr);
    BOOST_CHECK(locked_block(&indexes[8]) == &indexes[8]);
    BOOST_CHECK(locked_block(&fork_tip) == &indexes[4]);

    const auto lock = [&](int height, const uint256& hash, const CBlockIndex* index) {
        chainlocks.ResetChainlock();
        const auto clsig = CreateChainLock(height, hash);
        BOOST_REQUIRE(chainlocks.UpdateBestChainlock(::SerializeHash(clsig), clsig, index));
    };
    const auto lock_index = [&](const CBlockIndex& index) { lock(index.nHeight, index.GetBlockHash(), &index); };

    lock_index(tip);
    BOOST_CHECK(chainlocks.CanBuildOn(tip));
    BOOST_CHECK(!chainlocks.CanBuildOn(indexes[7]));
    BOOST_CHECK(!chainlocks.CanBuildOn(fork_tip));
    BOOST_CHECK(locked_block(&indexes[8]) == &tip);

    lock_index(indexes[3]);
    BOOST_CHECK(chainlocks.CanBuildOn(tip));
    BOOST_CHECK(chainlocks.CanBuildOn(fork_tip));
    BOOST_CHECK(locked_block(nullptr) == &indexes[3]);
    BOOST_CHECK(locked_block(&indexes[8]) == &indexes[8]);

    lock_index(fork_tip);
    BOOST_CHECK(chainlocks.CanBuildOn(fork_tip));
    BOOST_CHECK(!chainlocks.CanBuildOn(tip));
    BOOST_CHECK(locked_block(nullptr) == &indexes[4]);

    // The locked block is ahead of the chain, which has not connected it yet.
    chain.SetTip(indexes[6]);
    lock_index(tip);
    BOOST_CHECK(locked_block(nullptr) == &indexes[6]);
    chain.SetTip(indexes[9]);

    // The locked block is not known yet.
    lock(10, GetTestBlockHash(1000), nullptr);
    BOOST_CHECK(!chainlocks.CanBuildOn(tip));
    BOOST_CHECK(locked_block(nullptr) == nullptr);
    lock(6, GetTestBlockHash(1000), nullptr);
    BOOST_CHECK(!chainlocks.CanBuildOn(tip));

    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_19_CHAINLOCKS_ENABLED, 4070908800).has_value());
    BOOST_CHECK(chainlocks.CanBuildOn(tip));
    BOOST_CHECK(locked_block(&indexes[8]) == nullptr);
}

// A CLSIG is only ever sent in reply to a GETDATA, so one that the peer neither announced nor was
// asked for must be dropped before ProcessNewChainLock -- which would otherwise remember its hash
// and do that work again for every distinct signature blob, at no cost to the sender.
BOOST_FIXTURE_TEST_CASE(unrequested_clsig_is_dropped_and_scored, TestChain100Setup)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    // INV announcements for non-spork objects are only tracked outside IBD; the 100 mined blocks
    // of this fixture already take us out of it.
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());

    // Every Dash-specific message is offered to CMNAuth first, which asserts a loaded metadata
    // manager. The fixture leaves it unloaded, so initialise an empty cache here.
    BOOST_REQUIRE(m_node.mn_metaman->LoadCache(/*load_cache=*/false));

    // The CLSIG branch in net_processing is gated on spork 19. The test fixture builds a bare
    // CSporkManager, so wire up the regtest signer before setting the spork.
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_19_CHAINLOCKS_ENABLED, 0).has_value());
    BOOST_REQUIRE(m_node.chainlocks->IsEnabled());

    auto unsolicited_peer{MakeTestPeer(/*id=*/41)};
    auto announcing_peer{MakeTestPeer(/*id=*/42)};
    m_node.peerman->InitializeNode(*unsolicited_peer, NODE_NETWORK);
    m_node.peerman->InitializeNode(*announcing_peer, NODE_NETWORK);

    const auto unsolicited_clsig = CreateChainLock(200, GetTestBlockHash(41));
    const CInv unsolicited_inv{MSG_CLSIG, ::SerializeHash(unsolicited_clsig)};

    // Sent twice on purpose. Without the gate the first copy would still be scored (this chain is
    // too short to resolve a signing quorum for height 200) but the second would hit the seen-cache
    // dedup and cost the peer nothing -- so only charging for both proves the gate is what rejected
    // them, and that an unsolicited peer cannot keep repeating the work for free.
    for (int i = 0; i < 2; ++i) {
        DataStream unsolicited_payload{};
        unsolicited_payload << unsolicited_clsig;
        SendMessage(*m_node.peerman, *unsolicited_peer, NetMsgType::CLSIG, std::move(unsolicited_payload));
    }

    // Never reached ProcessNewChainLock: the hash was not recorded in the seen cache, so the peer
    // could not have displaced a genuine entry, and it was scored for each attempt.
    BOOST_CHECK(!m_node.clhandler->AlreadyHave(unsolicited_inv));
    BOOST_CHECK_EQUAL(MisbehaviorScore(*m_node.peerman, *unsolicited_peer),
                      2 * UNREQUESTED_OBJECT_MISBEHAVIOR_SCORE);

    // Announcing the CLSIG is NOT enough to authorise it. An INV creates a candidate immediately,
    // but the GETDATA only goes out later from SendMessages, so accepting on the announcement alone
    // would let a peer authorise its own payload by racing INV and payload back to back -- which
    // costs it nothing and defeats the gate entirely.
    const auto announced_clsig = CreateChainLock(201, GetTestBlockHash(42));
    const CInv announced_inv{MSG_CLSIG, ::SerializeHash(announced_clsig)};

    AnnounceInv(*m_node.peerman, *announcing_peer, announced_inv);
    {
        const int score_before_race = MisbehaviorScore(*m_node.peerman, *announcing_peer);
        DataStream raced_payload{};
        raced_payload << announced_clsig;
        SendMessage(*m_node.peerman, *announcing_peer, NetMsgType::CLSIG, std::move(raced_payload));

        BOOST_CHECK(!m_node.clhandler->AlreadyHave(announced_inv));
        BOOST_CHECK_EQUAL(MisbehaviorScore(*m_node.peerman, *announcing_peer),
                          score_before_race + UNREQUESTED_OBJECT_MISBEHAVIOR_SCORE);
    }

    // Once SendMessages has actually issued the GETDATA the same payload is authorised. The
    // rejection above must not have consumed the candidate, or no GETDATA would go out at all.
    SetMockTime(GetTime<std::chrono::seconds>() + 61s);
    m_node.peerman->SendMessages(announcing_peer.get());
    const int score_before = MisbehaviorScore(*m_node.peerman, *announcing_peer);

    DataStream announced_payload{};
    announced_payload << announced_clsig;
    SendMessage(*m_node.peerman, *announcing_peer, NetMsgType::CLSIG, std::move(announced_payload));

    BOOST_CHECK(m_node.clhandler->AlreadyHave(announced_inv));
    // Exactly the pre-existing invalid-CLSIG penalty and nothing else. This fixture's chain is 100
    // blocks, so a CLSIG at height 201 resolves to no signing quorum and ProcessNewChainLock scores
    // 10 -- which is what proves the message got past the gate. Asserting the total exactly is what
    // would catch the gate also charging an authorised peer.
    BOOST_CHECK_EQUAL(MisbehaviorScore(*m_node.peerman, *announcing_peer), score_before + 10);
    // One GETDATA authorises exactly one answer. Both the in-flight request and the late-answer
    // grace are spent, so a replay of the very payload we asked for is unsolicited again -- a peer
    // must not be able to induce one request and then repeat the payload for free.
    const int score_before_replay = MisbehaviorScore(*m_node.peerman, *announcing_peer);
    DataStream replayed_payload{};
    replayed_payload << announced_clsig;
    SendMessage(*m_node.peerman, *announcing_peer, NetMsgType::CLSIG, std::move(replayed_payload));
    BOOST_CHECK_EQUAL(MisbehaviorScore(*m_node.peerman, *announcing_peer),
                      score_before_replay + UNREQUESTED_OBJECT_MISBEHAVIOR_SCORE);

    // A node that has the headers but has not connected the blocks yet cannot resolve the signing
    // quorum either. That is our lag, not the peer's fault: no score, and the hash remains pending.
    const int tip_height = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height());
    std::vector<CBlockHeader> headers_ahead;
    CBlockHeader header{
        CreateBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()), m_node.chainman->ActiveChainstate())};
    for (int i = 0; i < llmq::SIGN_HEIGHT_OFFSET + 1; ++i) {
        if (!headers_ahead.empty()) header.hashPrevBlock = headers_ahead.back().GetHash();
        ++header.nTime;
        while (!CheckProofOfWork(header.GetHash(), header.nBits, Params().GetConsensus()))
            ++header.nNonce;
        headers_ahead.push_back(header);
    }
    BlockValidationState header_state;
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders(headers_ahead, header_state));
    const int ahead_height = tip_height + static_cast<int>(headers_ahead.size());

    const auto send_requested_clsig =
        [&](const ChainLockSig& clsig) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
            AnnounceInv(*m_node.peerman, *announcing_peer, CInv{MSG_CLSIG, ::SerializeHash(clsig)});
            SetMockTime(GetTime<std::chrono::seconds>() + 61s);
            m_node.peerman->SendMessages(announcing_peer.get());
            DataStream payload{};
            payload << clsig;
            SendMessage(*m_node.peerman, *announcing_peer, NetMsgType::CLSIG, std::move(payload));
        };

    const auto lagging_clsig = CreateChainLock(ahead_height, headers_ahead.back().GetHash());
    const int score_before_lag = MisbehaviorScore(*m_node.peerman, *announcing_peer);
    send_requested_clsig(lagging_clsig);
    BOOST_CHECK_EQUAL(MisbehaviorScore(*m_node.peerman, *announcing_peer), score_before_lag);
    const CInv lagging_inv{MSG_CLSIG, ::SerializeHash(lagging_clsig)};
    BOOST_CHECK(m_node.clhandler->AlreadyHave(lagging_inv));

    // Keep a deferred CLSIG known until the active chain reaches its signing start block. This
    // suppresses repeated GETDATA requests while retaining the payload for a later retry.
    AnnounceInv(*m_node.peerman, *announcing_peer, lagging_inv);
    SetMockTime(GetTime<std::chrono::seconds>() + 61s);
    m_node.peerman->SendMessages(announcing_peer.get());
    BOOST_CHECK_EQUAL(m_node.peerman->GetRequestedObjectCount(announcing_peer->GetId()), 0U);

    // A known header only excuses the CLSIG at its own height.
    const auto misplaced_clsig = CreateChainLock(ahead_height + 1, headers_ahead.back().GetHash());
    send_requested_clsig(misplaced_clsig);
    BOOST_CHECK_EQUAL(MisbehaviorScore(*m_node.peerman, *announcing_peer), score_before_lag + 10);
    BOOST_CHECK(m_node.clhandler->AlreadyHave(CInv{MSG_CLSIG, ::SerializeHash(misplaced_clsig)}));

    // Nor does it excuse a CLSIG so low that its signing quorum would start below genesis.
    const auto below_genesis_clsig =
        CreateChainLock(1, WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain()[1]->GetBlockHash()));
    send_requested_clsig(below_genesis_clsig);
    BOOST_CHECK_EQUAL(MisbehaviorScore(*m_node.peerman, *announcing_peer), score_before_lag + 20);
    BOOST_CHECK(m_node.clhandler->AlreadyHave(CInv{MSG_CLSIG, ::SerializeHash(below_genesis_clsig)}));

    m_node.peerman->FinalizeNode(*unsolicited_peer);
    m_node.peerman->FinalizeNode(*announcing_peer);
    SetMockTime(0s);
}

BOOST_AUTO_TEST_SUITE_END()
