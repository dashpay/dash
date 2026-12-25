// Copyright (c) 2024-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <blockencodings.h>
#include <chainparams.h>
#include <consensus/validation.h>
#include <net.h>
#include <net_processing.h>
#include <node/blockstorage.h>
#include <node/miner.h>
#include <node/protocol_version.h>
#include <pow.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/logging.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <util/fs.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(peerman_tests, RegTestingSetup)

/** Window, in blocks, for connecting to NODE_NETWORK_LIMITED peers */
static constexpr int64_t NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS = 144;

static void mineBlock(const node::NodeContext& node, std::chrono::seconds block_time)
{
    auto curr_time = GetTime<std::chrono::seconds>();
    SetMockTime(block_time); // update time so the block is created with it
    node::BlockAssembler::Options options;
    CBlock block = node::BlockAssembler{node.chainman->ActiveChainstate(), node, nullptr, options}.CreateNewBlock(CScript() << OP_TRUE)->block;
    while (!CheckProofOfWork(block.GetHash(), block.nBits, node.chainman->GetConsensus())) ++block.nNonce;
    block.fChecked = true; // little speedup
    SetMockTime(curr_time); // process block at current time
    Assert(node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, /*new_block=*/nullptr));
    node.validation_signals->SyncWithValidationInterfaceQueue(); // drain events queue
}

// Verifying when network-limited peer connections are desirable based on the node's proximity to the tip
BOOST_AUTO_TEST_CASE(connections_desirable_service_flags)
{
    std::unique_ptr<PeerManager> peerman = MakePeerManager(*m_node.connman, m_node, /*banman=*/nullptr, {});
    auto consensus = m_node.chainman->GetParams().GetConsensus();

    // Check we start connecting to full nodes
    ServiceFlags peer_flags{NODE_NETWORK_LIMITED};
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK));

    // Make peerman aware of the initial best block and verify we accept limited peers when we start close to the tip time.
    auto tip = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
    uint64_t tip_block_time = tip->GetBlockTime();
    int tip_block_height = tip->nHeight;
    peerman->SetBestBlock(tip_block_height, std::chrono::seconds{tip_block_time});

    SetMockTime(tip_block_time + 1); // Set node time to tip time
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK_LIMITED));

    // Check we don't disallow limited peers connections when we are behind but still recoverable (below the connection safety window)
    SetMockTime(GetTime<std::chrono::seconds>() + std::chrono::seconds{consensus.nPowTargetSpacing * (NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS - 1)});
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK_LIMITED));

    // Check we disallow limited peers connections when we are further than the limited peers safety window
    SetMockTime(GetTime<std::chrono::seconds>() + std::chrono::seconds{consensus.nPowTargetSpacing * 2});
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK));

    // By now, we tested that the connections desirable services flags change based on the node's time proximity to the tip.
    // Now, perform the same tests for when the node receives a block.
    m_node.validation_signals->RegisterValidationInterface(peerman.get());

    // First, verify a block in the past doesn't enable limited peers connections
    // At this point, our time is (NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS + 1) * 2.5 minutes ahead the tip's time.
    mineBlock(m_node, /*block_time=*/std::chrono::seconds{tip_block_time + 1});
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK));

    // Verify a block close to the tip enables limited peers connections
    mineBlock(m_node, /*block_time=*/GetTime<std::chrono::seconds>());
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK_LIMITED));

    // Lastly, verify the stale tip checks can disallow limited peers connections after not receiving blocks for a prolonged period.
    SetMockTime(GetTime<std::chrono::seconds>() + std::chrono::seconds{consensus.nPowTargetSpacing * NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS + 1});
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK));
}

//! getwitnesses is answered from the stored set of a block, in parts of at most 4,000,000 bytes of entries, with no
//! entries where the node does not have the set, and a run outside the block's transactions is penalised; a compact
//! block is made from the block with its stored set; a record that cannot be read is dropped
BOOST_FIXTURE_TEST_CASE(getwitnesses_is_answered_from_the_store, TestChain100Setup)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    // so that the second coinbase is mature
    mineBlocks(1);
    std::vector<CMutableTransaction> spends;
    for (int i{0}; i < 2; ++i) {
        spends.push_back(CreateValidMempoolTransaction(m_coinbase_txns[i], 0, 0, coinbaseKey, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())),
                                                       CAmount(1 * COIN), /*submit=*/false));
    }
    const CBlock block{CreateAndProcessBlock(spends, CScript() << OP_TRUE)};
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()) == block.GetHash());
    // Two entries of 2,100,000 bytes each: the three entries do not fit one message
    std::vector<TxWitnessEntry> set(3);
    for (size_t i : {1, 2}) {
        CScriptWitness witness;
        witness.stack.emplace_back(2'100'000, static_cast<unsigned char>(i));
        set[i].witnesses.push_back(witness);
    }
    CBlockIndex& index{*Assert(WITH_LOCK(::cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(block.GetHash())))};
    const auto store{[&] {
        LOCK(::cs_main);
        BlockValidationState state;
        BOOST_REQUIRE(m_node.chainman->m_blockman.WriteWitnesses(index, set, state));
    }};
    store();

    CNode peer{/*id=*/0, /*sock=*/nullptr, CAddress{CService{}, NODE_NETWORK}, /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"", ConnectionType::INBOUND, /*inbound_onion=*/false};
    peer.nVersion = PROTOCOL_VERSION;
    peer.SetCommonVersion(PROTOCOL_VERSION);
    peer.fSuccessfullyConnected = true;
    m_node.peerman->InitializeNode(peer, NODE_NETWORK);
    const auto bytes{[](const std::vector<TxWitnessEntry>& entries) {
        DataStream stream{};
        stream << entries;
        return stream.str();
    }};
    // The serialized entries of the answer, or nullopt where there is none
    const auto ask_from{[&](CNode& node, const uint256& hash, uint32_t first, uint32_t count) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) -> std::optional<std::string> {
        static_cast<ConnmanTestMsg&>(*m_node.connman).FlushSendBuffer(node);
        DataStream request{};
        request << hash << first << count;
        std::atomic<bool> interrupt{false};
        m_node.peerman->ProcessMessage(node, NetMsgType::GETWITNESSES, request, GetTime<std::chrono::microseconds>(), interrupt);
        LOCK(node.cs_vSend);
        if (node.vSendMsg.empty()) return std::nullopt;
        BOOST_REQUIRE_EQUAL(node.vSendMsg.back().m_type, NetMsgType::WITNESSES);
        uint256 answered_hash;
        uint32_t answered_first;
        std::vector<TxWitnessEntry> entries;
        SpanReader{node.vSendMsg.back().data} >> answered_hash >> answered_first >> entries;
        BOOST_CHECK(answered_hash == hash);
        BOOST_CHECK_EQUAL(answered_first, first);
        return bytes(entries);
    }};
    const auto ask{[&](const uint256& hash, uint32_t first, uint32_t count) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        return ask_from(peer, hash, first, count);
    }};

    // The type of the answer to a request for the compact block, and the answer
    const auto ask_compact{[&]() EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        static_cast<ConnmanTestMsg&>(*m_node.connman).FlushSendBuffer(peer);
        // the buffer is sent, as the socket handler would have sent it: getdata is answered again
        peer.fPauseSend = false;
        DataStream request{};
        request << std::vector<CInv>{CInv{MSG_CMPCT_BLOCK, block.GetHash()}};
        std::atomic<bool> interrupt{false};
        m_node.peerman->ProcessMessage(peer, NetMsgType::GETDATA, request, GetTime<std::chrono::microseconds>(), interrupt);
        LOCK(peer.cs_vSend);
        BOOST_REQUIRE(!peer.vSendMsg.empty());
        return std::pair{peer.vSendMsg.back().m_type, peer.vSendMsg.back().data};
    }};

    // A compact block is made from the block with its stored set: the short ids are those of the wtxids
    {
        const auto [type, data]{ask_compact()};
        BOOST_REQUIRE_EQUAL(type, NetMsgType::CMPCTBLOCK);
        CBlockHeaderAndShortTxIDs compact;
        SpanReader{data} >> compact;
        CBlock witnessed{block};
        BOOST_REQUIRE(AttachWitnesses(witnessed, set));
        std::vector<std::pair<uint256, CTransactionRef>> extra;
        for (size_t i{1}; i < witnessed.vtx.size(); ++i) extra.emplace_back(witnessed.vtx[i]->GetWitnessHash(), witnessed.vtx[i]);
        PartiallyDownloadedBlock partial{m_node.mempool.get()};
        BOOST_REQUIRE(partial.InitData(compact, extra) == READ_STATUS_OK);
        for (size_t i{1}; i < witnessed.vtx.size(); ++i) BOOST_CHECK(partial.IsTxAvailable(i));
    }
    BOOST_CHECK(ask(block.GetHash(), 0, 3) == bytes({set[0], set[1]}));
    BOOST_CHECK(ask(block.GetHash(), 2, 1) == bytes({set[2]}));
    BOOST_CHECK(ask(block.GetHash(), 1, 1) == bytes({set[1]}));
    // a block whose set is not stored, and a block that is not known
    BOOST_CHECK(ask(block.hashPrevBlock, 0, 1) == bytes({}));
    BOOST_CHECK(ask(uint256::ONE, 0, 1) == bytes({}));
    // A record that cannot be read is dropped, as validation drops one, and the block is then answered as one without a
    // stored set; where its compact block is asked for, it is sent whole
    const fs::path witness_file{m_args.GetBlocksDirPath() / fs::PathFromString(strprintf("wit%05u.dat", WITH_LOCK(::cs_main, return index.nFile)))};
    const auto damage_last_part{[&] {
        std::fstream file{witness_file, std::ios::in | std::ios::out | std::ios::binary};
        file.seekg(-1, std::ios::end);
        const char byte = static_cast<char>(file.get() ^ 0xff);
        file.seekp(-1, std::ios::end);
        file.put(byte);
    }};
    const auto stored{[&] { return WITH_LOCK(::cs_main, return (index.nStatus & BLOCK_HAVE_WITNESSES) != 0); }};
    damage_last_part();
    BOOST_CHECK(ask(block.GetHash(), 0, 1) == bytes({set[0]}));
    BOOST_CHECK(stored());
    {
        ASSERT_DEBUG_LOG("cannot read the witnesses of block " + block.GetHash().ToString());
        BOOST_CHECK(ask(block.GetHash(), 2, 1) == bytes({}));
    }
    BOOST_CHECK(!stored());
    BOOST_CHECK(ask(block.GetHash(), 0, 1) == bytes({}));
    store();
    damage_last_part();
    BOOST_CHECK_EQUAL(ask_compact().first, NetMsgType::BLOCK);
    BOOST_CHECK(!stored());
    store();
    BOOST_CHECK(ask(block.GetHash(), 2, 1) == bytes({set[2]}));
    // A pruned node gives the witnesses of no block deeper than the blocks it serves, except to a peer with noban
    mineBlocks(291);
    const auto limited_peer{[&](NodeId id, NetPermissionFlags permissions) {
        auto node{std::make_unique<CNode>(id, /*sock=*/nullptr, CAddress{CService{}, NODE_NETWORK}, /*nKeyedNetGroupIn=*/0,
                                          /*nLocalHostNonceIn=*/0, CAddress{}, /*addrNameIn=*/"", ConnectionType::INBOUND,
                                          /*inbound_onion=*/false, CNodeOptions{.permission_flags = permissions})};
        node->nVersion = PROTOCOL_VERSION;
        node->SetCommonVersion(PROTOCOL_VERSION);
        node->fSuccessfullyConnected = true;
        m_node.peerman->InitializeNode(*node, NODE_NETWORK_LIMITED);
        return node;
    }};
    const auto limited{limited_peer(1, NetPermissionFlags::None)};
    const auto noban{limited_peer(2, NetPermissionFlags::NoBan)};
    BOOST_CHECK(ask_from(*limited, block.GetHash(), 2, 1) == bytes({}));
    BOOST_CHECK(ask_from(*noban, block.GetHash(), 2, 1) == bytes({set[2]}));
    // and a run outside the block's transactions counts against the peer as for a block it has
    BOOST_CHECK(!ask_from(*limited, block.GetHash(), 3, 1));
    BOOST_CHECK_EQUAL(MisbehaviorScore(*m_node.peerman, *limited), 100);
    m_node.peerman->FinalizeNode(*limited);
    m_node.peerman->FinalizeNode(*noban);
    // nor is a block that this node would not send, as one found invalid
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, WITH_LOCK(::cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(block.GetHash()))));
    BOOST_CHECK(ask(block.GetHash(), 2, 1) == bytes({}));
    BOOST_CHECK_EQUAL(MisbehaviorScore(*m_node.peerman, peer), 0);
    // a run that is not within the block's transactions
    for (const auto& [first, count, score] : {std::tuple{3u, 1u, 100}, {4u, 1u, 200}, {0u, 0u, 300}, {2u, 2u, 400}}) {
        BOOST_CHECK(!ask(block.GetHash(), first, count));
        BOOST_CHECK_EQUAL(MisbehaviorScore(*m_node.peerman, peer), score);
    }
    m_node.peerman->FinalizeNode(peer);
}

BOOST_AUTO_TEST_SUITE_END()
