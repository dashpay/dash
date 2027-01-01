// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <blockencodings.h>
#include <chain.h>
#include <chainparams.h>
#include <common/bloom.h>
#include <consensus/amount.h>
#include <consensus/blocksize.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <evo/cbtx.h>
#include <evo/deterministicmns.h>
#include <evo/evochainstate.h>
#include <evo/evodb.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <flatfile.h>
#include <interfaces/mining.h>
#include <key.h>
#include <masternode/payments.h>
#include <mldsa/mldsa65.h>
#include <net.h>
#include <net_processing.h>
#include <netaddress.h>
#include <node/blockstorage.h>
#include <node/connection_types.h>
#include <node/kernel_notifications.h>
#include <node/mempool_persist.h>
#include <node/miner.h>
#include <node/protocol_version.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <random.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <serialize.h>
#include <slhdsa/slhdsa128s.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <test/util/net.h>
#include <test/util/txmempool.h>
#include <tinyformat.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/obfuscation.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <deque>
#include <fcntl.h>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

using namespace std::chrono_literals;

using Consensus::AdaptiveBlockSizeParams;
using Consensus::BlockSizeLimit;
using Consensus::BlockSizeState;
using Consensus::InitialBlockSizeState;
using Consensus::NextBlockSizeState;

namespace {

constexpr int ACTIVATION_HEIGHT{150};

//! The chain of TestChainV24SignalBeforeV19Setup with DEPLOYMENT_PQAI, and so the adaptive block size
//! rules, in force from height 150, ten blocks after v24, with rates that move the limit within a few blocks.
//! Miners signal pqai only after the 124 blocks whose hashes are checkpointed: its start time is the median
//! time past of block 124 (mock time + 118), one second after that of block 123.
struct AdaptiveBlockSizeSetup : public TestChainSetup {
    explicit AdaptiveBlockSizeSetup(const char* pqai = "-vbparams=pqai:1598888070:9999999999:150:1:1:1:5:0",
                                    const char* blocksize = "-adaptiveblocksizeparams=8000000:20:20") :
        TestChainSetup{124,
                       ChainType::REGTEST,
                       {"-dip3params=109:120", "-testactivationheight=v19@130", "-testactivationheight=v20@130",
                        "-testactivationheight=mn_rr@141", "-testactivationheight=v24@140", pqai, blocksize}},
        m_script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())},
        m_params{m_node.chainman->GetConsensus().adaptive_blocksize}
    {
        BOOST_REQUIRE(m_keystore.AddKey(coinbaseKey));
        for (int i{0}; i < 24; ++i) {
            m_coins.emplace_back(COutPoint{m_coinbase_txns[i]->GetHash(), 0}, m_coinbase_txns[i]->vout[0].nValue);
        }
    }

    ChainstateManager& Chainman() { return *m_node.chainman; }
    const CBlockIndex* Tip() { return WITH_LOCK(::cs_main, return Chainman().ActiveChain().Tip()); }
    int Height() { return Tip()->nHeight; }

    std::optional<BlockSizeState> StateAfter(const CBlockIndex* index)
    {
        LOCK(::cs_main);
        return GetBlockSizeState(index, Chainman().ActiveChainstate());
    }
    uint64_t LimitAfter(const CBlockIndex* index)
    {
        LOCK(::cs_main);
        return GetBlockSizeLimit(index, Chainman().ActiveChainstate());
    }

    //! The limit that network code reads
    uint64_t PublishedLimit() { return Chainman().ActiveEvo().next_block_size_limit; }

    //! A transaction of exactly `size` bytes that spends `coin` and returns it as its first output.
    //! Its signature does not cover the outputs, so the padding can be sized after signing.
    CMutableTransaction Filler(std::pair<COutPoint, CAmount>& coin, size_t size, unsigned int sigops = 0)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(coin.first);
        tx.vout.emplace_back(coin.second, m_script);
        tx.vout.emplace_back(0, CScript{} << OP_RETURN);
        SignatureData sig_data;
        BOOST_REQUIRE(SignSignature(m_keystore, m_script, tx, 0, coin.second, SIGHASH_NONE, sig_data));
        const size_t base_size{::GetSerializeSize(tx) - 2};
        // The padding script is preceded by its length, which takes 1, 3 or 5 bytes
        size_t script_size{0};
        for (const size_t length_size : {1, 3, 5}) {
            if (size < base_size + length_size + 1) continue;
            script_size = size - base_size - length_size;
            if (GetSizeOfCompactSize(script_size) == length_size) break;
            script_size = 0;
        }
        BOOST_REQUIRE_GT(script_size, sigops);
        std::vector<unsigned char> padding(script_size, 0);
        padding[0] = OP_RETURN;
        std::fill_n(padding.begin() + 1, sigops, static_cast<unsigned char>(OP_CHECKSIG));
        tx.vout[1].scriptPubKey = CScript{padding.begin(), padding.end()};
        BOOST_REQUIRE_EQUAL(::GetSerializeSize(tx), size);
        coin.first = COutPoint{tx.GetHash(), 0};
        return tx;
    }

    //! Transactions of `counted` bytes in all, none above the transaction size limit. They spend
    //! the first of `coins` one after the other and return it as the last.
    std::vector<CMutableTransaction> Fillers(std::vector<std::pair<COutPoint, CAmount>>& coins, size_t counted,
                                             unsigned int sigops = 0)
    {
        BOOST_REQUIRE(!coins.empty());
        std::pair<COutPoint, CAmount> coin{coins.front()};
        coins.erase(coins.begin());
        constexpr size_t LARGEST{99'000};
        const size_t count{(counted + LARGEST - 1) / LARGEST};
        std::vector<CMutableTransaction> txs;
        for (size_t i{0}; i < count; ++i) {
            const size_t size{counted / count + (i == 0 ? counted % count : 0)};
            txs.push_back(Filler(coin, size, i == 0 ? sigops : 0));
        }
        coins.push_back(coin);
        return txs;
    }

    //! Whether the node kept the block's data
    bool Stored(const CBlock& block)
    {
        LOCK(::cs_main);
        const CBlockIndex* index{Chainman().m_blockman.LookupBlockIndex(block.GetHash())};
        return index != nullptr && (index->nStatus & BLOCK_HAVE_DATA) != 0;
    }

    static void Finalize(CBlock& block)
    {
        block.hashMerkleRoot = BlockMerkleRoot(block);
        while (!CheckProofOfWork(block.GetHash(), block.nBits, Params().GetConsensus()))
            ++block.nNonce;
    }

    static void SetCbTx(CBlock& block, const std::function<void(CCbTx&)>& change)
    {
        auto cbtx{GetTxPayload<CCbTx>(*block.vtx[0])};
        BOOST_REQUIRE(cbtx.has_value());
        change(*cbtx);
        CMutableTransaction coinbase{*block.vtx[0]};
        SetTxPayload(coinbase, *cbtx);
        block.vtx[0] = MakeTransactionRef(coinbase);
        Finalize(block);
    }

    //! A block on the tip whose serialized size is exactly `block_size`
    CBlock BlockOfSize(std::vector<std::pair<COutPoint, CAmount>>& coins, size_t block_size)
    {
        const CBlock empty{CreateBlock({}, m_script, Chainman().ActiveChainstate())};
        const size_t overhead{::GetSerializeSize(empty)};
        BOOST_REQUIRE_GT(block_size, overhead + 1'000);
        const std::vector<CMutableTransaction> txs{Fillers(coins, block_size - overhead)};
        // A block of more than 252 transactions would need a longer transaction count
        BOOST_REQUIRE_LT(txs.size(), 252U);
        const CBlock block{CreateBlock(txs, m_script, Chainman().ActiveChainstate())};
        BOOST_REQUIRE_EQUAL(::GetSerializeSize(block), block_size);
        return block;
    }

    std::string Validity(const CBlock& block)
    {
        LOCK(::cs_main);
        BlockValidationState state;
        Chainstate& chainstate{Chainman().ActiveChainstate()};
        if (TestBlockValidity(state, *m_node.chainlocks, *chainstate.Evo().evodb, Params(), chainstate, block,
                              chainstate.m_chain.Tip(), /*fCheckPOW=*/true, /*fCheckMerkleRoot=*/true)) {
            return "";
        }
        return state.GetRejectReason();
    }

    bool Process(const CBlock& block)
    {
        bool new_block{false};
        Chainman().ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, &new_block);
        return Tip()->GetBlockHash() == block.GetHash();
    }

    //! The state after `index`, recomputed from the blocks on disk since activation
    BlockSizeState Recomputed(const CBlockIndex* index)
    {
        std::vector<const CBlockIndex*> chain;
        for (const CBlockIndex* walk{index}; walk && walk->nHeight >= ACTIVATION_HEIGHT; walk = walk->pprev)
            chain.push_back(walk);
        BlockSizeState state{InitialBlockSizeState(m_params)};
        for (auto it{chain.rbegin()}; it != chain.rend(); ++it) {
            CBlock block;
            BOOST_REQUIRE(Chainman().m_blockman.ReadBlockFromDisk(block, **it));
            uint64_t counted{0};
            for (size_t i{1}; i < block.vtx.size(); ++i)
                counted += ::GetSerializeSize(*block.vtx[i]);
            const auto cbtx{GetTxPayload<CCbTx>(*block.vtx[0])};
            BOOST_REQUIRE(cbtx && cbtx->nVersion == CCbTx::Version::BLOCK_SIZE_STATE);
            BOOST_REQUIRE(state == (BlockSizeState{cbtx->blockSizeControl, cbtx->blockSizeBuffer}));
            BOOST_REQUIRE_EQUAL(cbtx->blockSizeCounted, counted);
            BOOST_REQUIRE(cbtx->merkleRootWitnesses == BlockWitnessMerkleRoot(block));
            BOOST_REQUIRE_LE(::GetSerializeSize(block), BlockSizeLimit(state));
            state = NextBlockSizeState(m_params, state, counted);
        }
        return state;
    }

    void MineTo(int height)
    {
        while (Height() < height) {
            const CBlock block{CreateAndProcessBlock({}, m_script)};
            BOOST_REQUIRE(Tip()->GetBlockHash() == block.GetHash());
        }
    }

    void Invalidate(const CBlockIndex* index)
    {
        BlockValidationState state;
        BOOST_REQUIRE(Chainman().ActiveChainstate().InvalidateBlock(state, const_cast<CBlockIndex*>(index)));
        BOOST_REQUIRE(Chainman().ActiveChainstate().ActivateBestChain(state));
    }

    void Reconsider(const CBlockIndex* index)
    {
        {
            LOCK(::cs_main);
            Chainman().ActiveChainstate().ResetBlockFailureFlags(const_cast<CBlockIndex*>(index));
        }
        BlockValidationState state;
        BOOST_REQUIRE(Chainman().ActiveChainstate().ActivateBestChain(state));
    }

    //! `block`, which is built on the tip, as a child of `parent` instead, with a coinbase of that
    //! height: what a node takes in when it arrives. Its size is the first thing about it that is
    //! checked when it is connected.
    static CBlock OnParent(CBlock block, const CBlock& parent)
    {
        block.hashPrevBlock = parent.GetHash();
        SetCbTx(block, [](CCbTx& cbtx) { ++cbtx.nHeight; });
        return block;
    }

    bool AcceptHeader(const CBlock& block)
    {
        BlockValidationState state;
        return Chainman().ProcessNewBlockHeaders({block.GetBlockHeader()}, state);
    }

    const CScript m_script;
    const AdaptiveBlockSizeParams& m_params;
    FillableSigningProvider m_keystore;
    //! Outputs of m_script the tests may spend, in the order they are spent
    std::vector<std::pair<COutPoint, CAmount>> m_coins;
};

//! Remembers why a block was refused when the node tried to connect it
struct ConnectResult : public CValidationInterface {
    explicit ConnectResult(ValidationSignals& signals, const CBlock& block) :
        m_signals{signals},
        m_hash{block.GetHash()}
    {
        m_signals.RegisterValidationInterface(this);
    }
    ~ConnectResult()
    {
        m_signals.UnregisterValidationInterface(this);
        m_signals.SyncWithValidationInterfaceQueue();
    }
    void BlockChecked(const CBlock& block, const uint256& hash, const BlockValidationState& state) override
    {
        if (hash == m_hash) m_reject_reason = state.GetRejectReason();
    }

    ValidationSignals& m_signals;
    const uint256 m_hash;
    std::optional<std::string> m_reject_reason;
};

//! The same chain with pqai as regtest has it by default: scheduled, and activated by a masternode signal
struct SignalledPqaiSetup : public AdaptiveBlockSizeSetup {
    SignalledPqaiSetup() :
        AdaptiveBlockSizeSetup{"-vbparams=pqai:0:9999999999:0:250:200:150:5:1"}
    {
    }
};

//! The same chain without pqai, as mainnet and testnet have it
struct NoPqaiSetup : public AdaptiveBlockSizeSetup {
    NoPqaiSetup() :
        AdaptiveBlockSizeSetup{"-vbparams=pqai:-2:9999999999"}
    {
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(blocksize_chain_tests, AdaptiveBlockSizeSetup)

BOOST_AUTO_TEST_CASE(activation)
{
    BOOST_CHECK_EQUAL(Chainman().GetConsensus().MaxBlockSizeCeiling(), 8'000'000U);

    MineTo(ACTIVATION_HEIGHT - 2);
    BOOST_CHECK(!StateAfter(Tip()).has_value());
    BOOST_CHECK_EQUAL(LimitAfter(Tip()), 2'000'000U);

    // The last block before the rules: no state in its coinbase, today's limit, and a block that
    // carries the state is refused
    CBlock block{CreateBlock({}, m_script, Chainman().ActiveChainstate())};
    BOOST_CHECK(GetTxPayload<CCbTx>(*block.vtx[0])->nVersion == CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS);
    CBlock early{block};
    SetCbTx(early, [&](CCbTx& cbtx) {
        cbtx.nVersion = CCbTx::Version::BLOCK_SIZE_STATE;
        cbtx.blockSizeControl = m_params.control_floor;
        cbtx.blockSizeBuffer = m_params.buffer_floor;
    });
    BOOST_CHECK_EQUAL(Validity(early), "bad-cbtx-version");
    BOOST_CHECK(!Process(early));
    std::vector<std::pair<COutPoint, CAmount>> coins{m_coins};
    {
        // Before the rules a block over today's limit is refused when it arrives, as it always
        // was: nothing of it is stored
        const CBlock over{BlockOfSize(coins, 2'000'001)};
        BOOST_CHECK_EQUAL(Validity(over), "bad-blk-length");
        BOOST_CHECK(!Process(over));
        BOOST_CHECK(!Stored(over));
    }
    coins = m_coins;
    BOOST_CHECK(Process(BlockOfSize(coins, 2'000'000)));
    m_coins = coins;
    BOOST_CHECK_EQUAL(Height(), ACTIVATION_HEIGHT - 1);

    // The first block of the rules is mined under the initial state, whatever came before it
    BOOST_CHECK(StateAfter(Tip()) == InitialBlockSizeState(m_params));
    BOOST_CHECK_EQUAL(LimitAfter(Tip()), 2'000'000U);
    block = CreateBlock({}, m_script, Chainman().ActiveChainstate());
    {
        const auto cbtx{GetTxPayload<CCbTx>(*block.vtx[0])};
        BOOST_REQUIRE(cbtx.has_value());
        BOOST_CHECK(cbtx->nVersion == CCbTx::Version::BLOCK_SIZE_STATE);
        BOOST_CHECK_EQUAL(cbtx->blockSizeControl, m_params.control_floor);
        BOOST_CHECK_EQUAL(cbtx->blockSizeBuffer, m_params.buffer_floor);
        BOOST_CHECK_EQUAL(cbtx->blockSizeCounted, 0U);
    }
    CBlock late{block};
    SetCbTx(late, [](CCbTx& cbtx) { cbtx.nVersion = CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS; });
    BOOST_CHECK_EQUAL(Validity(late), "bad-cbtx-version");
    BOOST_CHECK(!Process(late));
    coins = m_coins;
    BOOST_CHECK_EQUAL(Validity(BlockOfSize(coins, 2'000'001)), "bad-blk-length");
    coins = m_coins;
    block = BlockOfSize(coins, 2'000'000);
    BOOST_CHECK_EQUAL(Validity(block), "");
    BOOST_CHECK(Process(block));
    m_coins = coins;
    BOOST_CHECK_EQUAL(Height(), ACTIVATION_HEIGHT);

    // The second block's state follows from the first block's coinbase
    const uint64_t counted{GetTxPayload<CCbTx>(*block.vtx[0])->blockSizeCounted};
    BOOST_CHECK_GT(counted, 1'999'000U);
    const BlockSizeState second{NextBlockSizeState(m_params, InitialBlockSizeState(m_params), counted)};
    BOOST_CHECK(StateAfter(Tip()) == second);
    BOOST_CHECK(Recomputed(Tip()) == second);
    BOOST_CHECK_GT(BlockSizeLimit(second), 2'200'000U);
    BOOST_CHECK_EQUAL(LimitAfter(Tip()), BlockSizeLimit(second));
}

BOOST_AUTO_TEST_CASE(commitment_and_limits)
{
    MineTo(ACTIVATION_HEIGHT - 1);
    // Three full blocks lift the limit
    for (int i{0}; i < 3; ++i) {
        BOOST_REQUIRE(Process(BlockOfSize(m_coins, LimitAfter(Tip()))));
    }
    const BlockSizeState state{*StateAfter(Tip())};
    const uint64_t limit{BlockSizeLimit(state)};
    BOOST_CHECK_GT(limit, 2'600'000U);
    BOOST_CHECK(Recomputed(Tip()) == state);

    const CBlock valid{CreateBlock({}, m_script, Chainman().ActiveChainstate())};
    BOOST_CHECK_EQUAL(Validity(valid), "");
    for (const auto& [reason, change] : std::vector<std::pair<std::string, std::function<void(CCbTx&)>>>{
             {"bad-cbtx-blocksize-state", [](CCbTx& cbtx) { cbtx.blockSizeControl += 1; }},
             {"bad-cbtx-blocksize-state", [](CCbTx& cbtx) { cbtx.blockSizeControl -= 1; }},
             {"bad-cbtx-blocksize-state", [](CCbTx& cbtx) { cbtx.blockSizeBuffer += 1; }},
             {"bad-cbtx-blocksize-state", [](CCbTx& cbtx) { cbtx.blockSizeBuffer -= 1; }},
             {"bad-cbtx-blocksize-state", [](CCbTx& cbtx) { std::swap(cbtx.blockSizeControl, cbtx.blockSizeBuffer); }},
             {"bad-cbtx-blocksize-state",
              [&](CCbTx& cbtx) {
                  cbtx.blockSizeControl = m_params.control_floor;
                  cbtx.blockSizeBuffer = m_params.buffer_floor;
              }},
             {"bad-cbtx-blocksize-counted", [](CCbTx& cbtx) { cbtx.blockSizeCounted = 1; }},
             {"bad-cbtx-version", [](CCbTx& cbtx) { cbtx.nVersion = CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS; }},
         }) {
        CBlock block{valid};
        SetCbTx(block, change);
        BOOST_CHECK_EQUAL(Validity(block), reason);
        BOOST_CHECK(!Process(block));
    }
    {
        // The counted size is of the block's own transactions
        std::vector<std::pair<COutPoint, CAmount>> coins{m_coins};
        CBlock block{CreateBlock(Fillers(coins, 300'000), m_script, Chainman().ActiveChainstate())};
        BOOST_CHECK_EQUAL(Validity(block), "");
        SetCbTx(block, [](CCbTx& cbtx) { cbtx.blockSizeCounted -= 1; });
        BOOST_CHECK_EQUAL(Validity(block), "bad-cbtx-blocksize-counted");
        SetCbTx(block, [](CCbTx& cbtx) { cbtx.blockSizeCounted += 2; });
        BOOST_CHECK_EQUAL(Validity(block), "bad-cbtx-blocksize-counted");
    }

    // The size limit is the block's own: one byte over is refused. Under the ceiling that is when
    // the block is connected: on arrival it is held to the ceiling alone, so the node has stored it.
    std::vector<std::pair<COutPoint, CAmount>> coins{m_coins};
    const CBlock over{BlockOfSize(coins, limit + 1)};
    BOOST_CHECK_LT(limit + 1, m_params.CeilingBytes());
    BOOST_CHECK_EQUAL(Validity(over), "bad-blk-length");
    BOOST_CHECK(!Process(over));
    BOOST_CHECK(WITH_LOCK(::cs_main,
                          return Chainman().m_blockman.LookupBlockIndex(over.GetHash())->nStatus & BLOCK_FAILED_VALID));
    BOOST_CHECK(Stored(over));

    // Signature operations follow the limit: more than 2 MB ever allowed, and one over is refused
    const unsigned int max_sigops{static_cast<unsigned int>(Consensus::BlockSigOpsLimit(limit))};
    BOOST_CHECK_GT(max_sigops, FixedMaxBlockSigOps(/*fDIP0001Active=*/true) + 10'000);
    const auto sigops_block = [&](std::vector<std::pair<COutPoint, CAmount>>& spend_from, unsigned int sigops) {
        const CBlock empty{CreateBlock({}, m_script, Chainman().ActiveChainstate())};
        // The coinbase's outputs and the output that returns the filler's coin have signature operations too
        unsigned int other_sigops{m_script.GetSigOpCount(/*fAccurate=*/false)};
        for (const auto& out : empty.vtx[0]->vout)
            other_sigops += out.scriptPubKey.GetSigOpCount(/*fAccurate=*/false);
        return CreateBlock(Fillers(spend_from, 99'000, sigops - other_sigops), m_script, Chainman().ActiveChainstate());
    };
    coins = m_coins;
    {
        const CBlock over_sigops{sigops_block(coins, max_sigops + 1)};
        BOOST_CHECK_LT(max_sigops + 1, Consensus::BlockSigOpsLimit(m_params.CeilingBytes()));
        BOOST_CHECK_EQUAL(Validity(over_sigops), "bad-blk-sigops");
        BOOST_CHECK(!Process(over_sigops));
        BOOST_CHECK(WITH_LOCK(::cs_main, return Chainman().m_blockman.LookupBlockIndex(over_sigops.GetHash())->nStatus &
                                                BLOCK_FAILED_VALID));
        BOOST_CHECK(Stored(over_sigops));
    }
    coins = m_coins;
    BOOST_CHECK_EQUAL(Validity(sigops_block(coins, max_sigops)), "");
    BOOST_CHECK(Process(sigops_block(m_coins, max_sigops)));

    // Empty blocks bring the limit down; a block that fit yesterday no longer does
    const uint64_t before{LimitAfter(Tip())};
    for (int i{0}; i < 12; ++i)
        CreateAndProcessBlock({}, m_script);
    const uint64_t after{LimitAfter(Tip())};
    BOOST_CHECK_LT(after, before - 200'000);
    BOOST_CHECK(Recomputed(Tip()) == *StateAfter(Tip()));
    coins = m_coins;
    BOOST_CHECK_EQUAL(Validity(BlockOfSize(coins, before)), "bad-blk-length");
    coins = m_coins;
    BOOST_CHECK_EQUAL(Validity(BlockOfSize(coins, after + 1)), "bad-blk-length");
    BOOST_CHECK(Process(BlockOfSize(m_coins, after)));
    BOOST_CHECK(Recomputed(Tip()) == *StateAfter(Tip()));
}

//! A version 5 payload is version 4's fields, the 20 bytes of the state and the 32 bytes of the
//! witness root, nothing else
BOOST_AUTO_TEST_CASE(payload_version5)
{
    MineTo(ACTIVATION_HEIGHT - 2);
    const CBlockIndex* prev{Tip()};

    CCbTx version4;
    version4.nVersion = CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS;
    version4.nHeight = prev->nHeight + 1;
    DataStream stream{};
    stream << version4;
    const std::vector<unsigned char> head{UCharCast(stream.data()), UCharCast(stream.data()) + stream.size()};
    // blockSizeControl 0x0102030405060708, blockSizeBuffer 0x1112131415161718, blockSizeCounted 0x21222324
    std::vector<unsigned char> state_fields{0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x18, 0x17,
                                            0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0x24, 0x23, 0x22, 0x21};
    const uint256 witness_root{uint256S("3f3e3d3c3b3a393837363534333231302f2e2d2c2b2a29282726252423222120")};
    state_fields.insert(state_fields.end(), witness_root.begin(), witness_root.end());

    const auto payload = [&](uint8_t version, size_t extra_bytes, bool short_by_one = false) {
        std::vector<unsigned char> bytes{head};
        bytes[0] = version;
        bytes.insert(bytes.end(), state_fields.begin(), state_fields.end() - (short_by_one ? 1 : 0));
        bytes.insert(bytes.end(), extra_bytes, 0x00);
        return bytes;
    };
    const auto decode = [](const std::vector<unsigned char>& bytes) {
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = TRANSACTION_COINBASE;
        tx.vin.emplace_back(COutPoint{});
        tx.vExtraPayload = bytes;
        return DecodeCbTxPayload(CTransaction{tx});
    };
    const auto check = [&](const CCbTx& cbtx, bool in_force) {
        TxValidationState state;
        const auto version{in_force ? CCbTx::Version::BLOCK_SIZE_STATE : CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS};
        return CheckCbTx(cbtx, prev, version, state) ? std::string{} : state.GetRejectReason();
    };

    const auto cbtx{decode(payload(5, 0))};
    BOOST_REQUIRE(cbtx.has_value());
    BOOST_CHECK(cbtx->nVersion == CCbTx::Version::BLOCK_SIZE_STATE);
    BOOST_CHECK(cbtx->HasBlockSizeState());
    BOOST_CHECK_EQUAL(cbtx->blockSizeControl, 0x0102030405060708U);
    BOOST_CHECK_EQUAL(cbtx->blockSizeBuffer, 0x1112131415161718U);
    BOOST_CHECK_EQUAL(cbtx->blockSizeCounted, 0x21222324U);
    BOOST_CHECK(cbtx->merkleRootWitnesses == witness_root);
    BOOST_CHECK_EQUAL(cbtx->merkleRootAssetUnlocks, version4.merkleRootAssetUnlocks);
    DataStream written{};
    written << *cbtx;
    BOOST_CHECK(std::ranges::equal(MakeUCharSpan(written), payload(5, 0)));
    BOOST_CHECK_EQUAL(written.size(), stream.size() + 52);
    // Neither fewer nor more bytes
    BOOST_CHECK(!decode(payload(5, 1)).has_value());
    BOOST_CHECK(!decode(payload(5, 0, /*short_by_one=*/true)).has_value());

    // Version 5 exactly when the rules are in force
    BOOST_CHECK_EQUAL(check(version4, false), "");
    BOOST_CHECK_EQUAL(check(version4, true), "bad-cbtx-version");
    BOOST_CHECK_EQUAL(check(*cbtx, false), "bad-cbtx-version");
    BOOST_CHECK_EQUAL(check(*cbtx, true), "");
    // A version above 5 is unknown
    const auto version6{decode(payload(6, 0))};
    BOOST_REQUIRE(version6.has_value());
    BOOST_CHECK_EQUAL(check(*version6, true), "bad-cbtx-version");
}

BOOST_AUTO_TEST_CASE(ceiling)
{
    MineTo(ACTIVATION_HEIGHT - 1);
    int blocks{0};
    while (LimitAfter(Tip()) < m_params.CeilingBytes()) {
        BOOST_REQUIRE(Process(BlockOfSize(m_coins, LimitAfter(Tip()))));
        BOOST_REQUIRE_LT(++blocks, 100);
    }
    BOOST_CHECK_EQUAL(LimitAfter(Tip()), 8'000'000U);
    // A block over the ceiling is refused when it arrives, before anything of it is kept
    std::vector<std::pair<COutPoint, CAmount>> coins{m_coins};
    const CBlock over{BlockOfSize(coins, 8'000'001)};
    BOOST_CHECK_EQUAL(Validity(over), "bad-blk-length");
    BOOST_CHECK(!Process(over));
    BOOST_CHECK(WITH_LOCK(::cs_main, return Chainman().m_blockman.LookupBlockIndex(over.GetHash()) == nullptr));
    for (int i{0}; i < 3; ++i) {
        BOOST_REQUIRE(Process(BlockOfSize(m_coins, 8'000'000)));
        BOOST_CHECK_EQUAL(LimitAfter(Tip()), 8'000'000U);
    }
    BOOST_CHECK(Recomputed(Tip()) == *StateAfter(Tip()));
}

BOOST_AUTO_TEST_CASE(reorganisations)
{
    MineTo(ACTIVATION_HEIGHT - 2);
    const CBlockIndex* const fork_point{Tip()};
    const std::vector<std::pair<COutPoint, CAmount>> fork_coins{m_coins};

    // Branch A crosses the activation with full blocks
    BOOST_REQUIRE(Process(BlockOfSize(m_coins, 2'000'000)));
    const CBlockIndex* const a_first{Tip()};
    for (int i{0}; i < 5; ++i)
        BOOST_REQUIRE(Process(BlockOfSize(m_coins, LimitAfter(Tip()))));
    const CBlockIndex* const a_tip{Tip()};
    const BlockSizeState a_state{*StateAfter(a_tip)};
    BOOST_CHECK_GT(BlockSizeLimit(a_state), 3'000'000U);
    BOOST_CHECK_EQUAL(PublishedLimit(), BlockSizeLimit(a_state));
    BOOST_CHECK(Recomputed(a_tip) == a_state);
    const std::vector<std::pair<COutPoint, CAmount>> a_coins{m_coins};

    // Branch B crosses it with empty blocks and is longer
    Invalidate(a_first);
    BOOST_REQUIRE(Tip() == fork_point);
    BOOST_CHECK(!StateAfter(Tip()).has_value());
    BOOST_CHECK_EQUAL(PublishedLimit(), 2'000'000U);
    MineTo(a_tip->nHeight + 2);
    const CBlockIndex* const b_tip{Tip()};
    const CBlockIndex* const b_first{b_tip->GetAncestor(fork_point->nHeight + 1)};
    BOOST_CHECK(*StateAfter(b_tip) == InitialBlockSizeState(m_params));
    BOOST_CHECK(Recomputed(b_tip) == InitialBlockSizeState(m_params));
    // A block that branch A's limit would allow does not fit branch B
    std::vector<std::pair<COutPoint, CAmount>> coins{fork_coins};
    BOOST_CHECK_EQUAL(Validity(BlockOfSize(coins, 2'000'001)), "bad-blk-length");

    // Back to branch A: its blocks connect again under their own limits
    Reconsider(a_first);
    BOOST_REQUIRE(Tip() == b_tip);
    Invalidate(b_first);
    BOOST_REQUIRE(Tip() == a_tip);
    BOOST_CHECK(*StateAfter(a_tip) == a_state);
    BOOST_CHECK_EQUAL(PublishedLimit(), BlockSizeLimit(a_state));
    BOOST_CHECK(Recomputed(a_tip) == a_state);
    m_coins = a_coins;
    BOOST_REQUIRE(Process(BlockOfSize(m_coins, BlockSizeLimit(a_state))));
    const CBlockIndex* const a_common{Tip()};
    const std::vector<std::pair<COutPoint, CAmount>> common_coins{m_coins};

    // A fork after activation: one side keeps filling, the other does not, and the limits part
    for (int i{0}; i < 3; ++i)
        BOOST_REQUIRE(Process(BlockOfSize(m_coins, LimitAfter(Tip()))));
    const CBlockIndex* const full_tip{Tip()};
    const BlockSizeState full_state{*StateAfter(full_tip)};
    const std::vector<std::pair<COutPoint, CAmount>> full_coins{m_coins};
    Invalidate(full_tip->GetAncestor(a_common->nHeight + 1));
    BOOST_REQUIRE(Tip() == a_common);
    MineTo(full_tip->nHeight + 1);
    const CBlockIndex* const quiet_tip{Tip()};
    const BlockSizeState quiet_state{*StateAfter(quiet_tip)};
    BOOST_CHECK_LT(BlockSizeLimit(quiet_state) + 1'000'000, BlockSizeLimit(full_state));
    BOOST_CHECK(Recomputed(quiet_tip) == quiet_state);
    coins = common_coins;
    BOOST_CHECK_EQUAL(Validity(BlockOfSize(coins, BlockSizeLimit(quiet_state) + 1)), "bad-blk-length");

    Reconsider(full_tip->GetAncestor(a_common->nHeight + 1));
    Invalidate(quiet_tip->GetAncestor(a_common->nHeight + 1));
    BOOST_REQUIRE(Tip() == full_tip);
    BOOST_CHECK(*StateAfter(full_tip) == full_state);
    BOOST_CHECK(Recomputed(full_tip) == full_state);
    m_coins = full_coins;
    BOOST_CHECK(Process(BlockOfSize(m_coins, BlockSizeLimit(full_state))));
    BOOST_CHECK(Recomputed(Tip()) == *StateAfter(Tip()));
}

//! A chainstate keeps what the coinbase of a block it connected commits to, so it can connect
//! another block on a parent whose body is gone, as on a pruned node: here after a reorganisation
//! back to such a block
BOOST_AUTO_TEST_CASE(parent_without_block_data)
{
    MineTo(ACTIVATION_HEIGHT - 1);
    for (int i{0}; i < 3; ++i) BOOST_REQUIRE(Process(BlockOfSize(m_coins, LimitAfter(Tip()))));
    const CBlockIndex* const fork_point{Tip()};
    const BlockSizeState state{*StateAfter(fork_point)};
    BOOST_CHECK_GT(BlockSizeLimit(state), 2'600'000U);
    const std::vector<std::pair<COutPoint, CAmount>> fork_coins{m_coins};

    MineTo(fork_point->nHeight + 3);
    const CBlockIndex* const old_branch{Tip()->GetAncestor(fork_point->nHeight + 1)};
    {
        // As pruning leaves the block
        LOCK(::cs_main);
        Chainman().m_blockman.m_have_pruned = true;
        const_cast<CBlockIndex*>(fork_point)->nStatus &= ~(BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO);
    }
    BOOST_CHECK(*StateAfter(fork_point) == state);

    Invalidate(old_branch);
    BOOST_REQUIRE(Tip() == fork_point);
    m_coins = fork_coins;
    BOOST_CHECK(Process(BlockOfSize(m_coins, BlockSizeLimit(state))));
    BOOST_CHECK_GT(LimitAfter(Tip()), BlockSizeLimit(state));
}

//! A commitment that the chainstate has to have and does not is an error of this node: the next
//! block is neither connected nor marked invalid
BOOST_AUTO_TEST_CASE(missing_commitment)
{
    MineTo(ACTIVATION_HEIGHT + 2);
    const CBlockIndex* const tip{Tip()};
    const CBlock block{CreateBlock({}, m_script, Chainman().ActiveChainstate())};
    {
        LOCK(::cs_main);
        CEvoDB& evodb{*Chainman().ActiveEvo().evodb};
        auto tx{evodb.BeginTransaction()};
        evodb.Erase(std::make_pair(std::string{"bsz_c"}, tip->GetBlockHash()));
        tx->Commit();
    }

    BOOST_CHECK_THROW(StateAfter(tip), EvoDbMissingStateError);
    BOOST_CHECK(Validity(block).find("is missing") != std::string::npos);
    BOOST_CHECK(!Process(block));
    BOOST_CHECK(Tip() == tip);
    {
        LOCK(::cs_main);
        const CBlockIndex* const index{Chainman().m_blockman.LookupBlockIndex(block.GetHash())};
        BOOST_REQUIRE(index != nullptr);
        BOOST_CHECK(!(index->nStatus & BLOCK_FAILED_MASK));
        // The published limit is kept rather than computed from nothing
        Chainman().ActiveEvo().next_block_size_limit = 3'000'000;
        Chainman().ActiveChainstate().UpdateBlockSizeLimit();
    }
    BOOST_CHECK_EQUAL(PublishedLimit(), 3'000'000U);
}

//! A stored commitment that is not a state of this chain is the node's error as well
BOOST_AUTO_TEST_CASE(corrupt_commitment)
{
    MineTo(ACTIVATION_HEIGHT + 2);
    const CBlockIndex* const tip{Tip()};
    const CBlock block{CreateBlock({}, m_script, Chainman().ActiveChainstate())};
    struct Record {
        uint64_t control;
        uint64_t buffer;
        uint32_t counted;
    };
    const auto write{[&](const Record& record) {
        LOCK(::cs_main);
        CEvoDB& evodb{*Chainman().ActiveEvo().evodb};
        auto tx{evodb.BeginTransaction()};
        evodb.Write(std::make_pair(std::string{"bsz_c"}, tip->GetBlockHash()),
                    std::make_pair(record.control, std::make_pair(record.buffer, record.counted)));
        tx->Commit();
        // Read back from disk, where a record has no type
        BOOST_REQUIRE(evodb.CommitRootTransaction());
    }};
    // A size counted above the limit is a state: virtual sizes rounded up one by one can add up to
    // more than the limit, and such a block counts as a full one
    for (const uint32_t counted : {2'000'001U, 4'000'000U}) {
        write({m_params.control_floor, m_params.buffer_floor, counted});
        BOOST_CHECK(StateAfter(tip) == NextBlockSizeState(m_params, InitialBlockSizeState(m_params), 2'000'000));
    }
    for (const Record& record : {
             // A value below its floor, a size counted of more than twice the limit, a sum above the ceiling
             Record{m_params.control_floor - 1, m_params.buffer_floor, 0},
             Record{m_params.control_floor, m_params.buffer_floor - 1, 0},
             Record{m_params.control_floor, m_params.buffer_floor, 4'000'001},
             Record{m_params.ceiling, m_params.buffer_floor, 0},
             Record{0, uint64_t{1} << 58, 1},
         }) {
        write(record);
        BOOST_CHECK_THROW(StateAfter(tip), EvoDbInconsistencyError);
    }

    BOOST_CHECK(Validity(block).find("is not a state of this chain") != std::string::npos);
    BOOST_CHECK(!Process(block));
    BOOST_CHECK(Tip() == tip);
    LOCK(::cs_main);
    const CBlockIndex* const index{Chainman().m_blockman.LookupBlockIndex(block.GetHash())};
    BOOST_REQUIRE(index != nullptr);
    BOOST_CHECK(!(index->nStatus & BLOCK_FAILED_MASK));
}

//! The payload version a block's coinbase has to have follows the deployments active after its
//! parent. The miner chooses its version on its own, and a block with any other is refused.
BOOST_AUTO_TEST_CASE(payload_version_at_each_activation)
{
    // DIP0008 from the start, v20 at 130, v24 at 140, the rules at ACTIVATION_HEIGHT
    const auto expected = [](int height) {
        if (height >= ACTIVATION_HEIGHT) return CCbTx::Version::BLOCK_SIZE_STATE;
        if (height >= 140) return CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS;
        if (height >= 130) return CCbTx::Version::CLSIG_AND_BALANCE;
        return CCbTx::Version::MERKLE_ROOT_QUORUMS;
    };
    while (Height() <= ACTIVATION_HEIGHT) {
        const int height{Height() + 1};
        const CCbTx::Version version{WITH_LOCK(::cs_main, return GetSpecialTxRules(Tip(), Chainman()).cbtx_version)};
        BOOST_CHECK_MESSAGE(version == expected(height), "version at height " << height);
        const CBlock block{CreateBlock({}, m_script, Chainman().ActiveChainstate())};
        BOOST_CHECK_MESSAGE(GetTxPayload<CCbTx>(*block.vtx[0])->nVersion == version, "mined version at height " << height);
        for (const auto other : {CCbTx::Version::MERKLE_ROOT_MNLIST, CCbTx::Version::MERKLE_ROOT_QUORUMS,
                                 CCbTx::Version::CLSIG_AND_BALANCE, CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS,
                                 CCbTx::Version::BLOCK_SIZE_STATE}) {
            if (other == version) continue;
            CBlock changed{block};
            SetCbTx(changed, [&](CCbTx& cbtx) { cbtx.nVersion = other; });
            BOOST_CHECK_MESSAGE(Validity(changed) == "bad-cbtx-version",
                                "version " << static_cast<int>(other) << " at height " << height);
        }
        BOOST_REQUIRE(Process(block));
        // A witness on an input whose output takes none fails its script from the same height
        BOOST_CHECK_MESSAGE(((GetBlockScriptFlags(Tip(), Chainman()) & SCRIPT_VERIFY_WITNESS) != 0) == (height >= ACTIVATION_HEIGHT),
                            "script flags at height " << height);
    }
}

//! Whether pqai is active after a block follows from the masternode signals up to it, which a node
//! has once it connected the block. A block that arrives before its parent is held to the ceiling
//! and taken in; what it may be is decided when it is connected.
BOOST_FIXTURE_TEST_CASE(block_before_its_parent, SignalledPqaiSetup)
{
    BOOST_REQUIRE(DeploymentEnabled(Chainman().GetConsensus(), Consensus::DEPLOYMENT_PQAI));
    BOOST_REQUIRE(Chainman().GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQAI].useEHF);
    MineTo(ACTIVATION_HEIGHT - 2);
    BOOST_REQUIRE(!StateAfter(Tip()).has_value());

    const CBlock parent{CreateBlock({}, m_script, Chainman().ActiveChainstate())};
    std::vector<std::pair<COutPoint, CAmount>> coins{m_coins};
    const CBlock child{OnParent(BlockOfSize(coins, 2'000'001), parent)};
    BOOST_REQUIRE(AcceptHeader(parent));
    BOOST_CHECK(!Process(child));
    BOOST_CHECK(Stored(child));
    coins = m_coins;
    const CBlock over_ceiling{OnParent(BlockOfSize(coins, 8'000'001), parent)};
    BOOST_CHECK(!Process(over_ceiling));
    BOOST_CHECK(WITH_LOCK(::cs_main, return Chainman().m_blockman.LookupBlockIndex(over_ceiling.GetHash()) == nullptr));

    // When it is connected, the child is held to today's limit: the rules are not in force
    {
        ConnectResult result{*m_node.validation_signals, child};
        BOOST_CHECK(Process(parent));
        BOOST_REQUIRE(result.m_reject_reason.has_value());
        BOOST_CHECK_EQUAL(*result.m_reject_reason, "bad-blk-length");
    }
    BOOST_CHECK(WITH_LOCK(::cs_main,
                          return Chainman().m_blockman.LookupBlockIndex(child.GetHash())->nStatus & BLOCK_FAILED_VALID));
    coins = m_coins;
    const CBlock over{BlockOfSize(coins, 2'000'001)};
    BOOST_CHECK_EQUAL(Validity(over), "bad-blk-length");
    BOOST_CHECK(!Process(over));
    BOOST_CHECK(!Stored(over));
}

//! Where pqai is not scheduled nothing changes: today's limit, on arrival too and whatever the
//! order of arrival, and no version 5
BOOST_FIXTURE_TEST_CASE(not_scheduled, NoPqaiSetup)
{
    BOOST_REQUIRE(!DeploymentEnabled(Chainman().GetConsensus(), Consensus::DEPLOYMENT_PQAI));
    MineTo(ACTIVATION_HEIGHT + 1);
    BOOST_CHECK(!StateAfter(Tip()).has_value());
    BOOST_CHECK_EQUAL(LimitAfter(Tip()), 2'000'000U);

    CBlock block{CreateBlock({}, m_script, Chainman().ActiveChainstate())};
    BOOST_CHECK(GetTxPayload<CCbTx>(*block.vtx[0])->nVersion == CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS);
    SetCbTx(block, [&](CCbTx& cbtx) {
        cbtx.nVersion = CCbTx::Version::BLOCK_SIZE_STATE;
        cbtx.blockSizeControl = m_params.control_floor;
        cbtx.blockSizeBuffer = m_params.buffer_floor;
    });
    BOOST_CHECK_EQUAL(Validity(block), "bad-cbtx-version");
    BOOST_CHECK(!Process(block));

    std::vector<std::pair<COutPoint, CAmount>> coins{m_coins};
    const CBlock over{BlockOfSize(coins, 2'000'001)};
    BOOST_CHECK_EQUAL(Validity(over), "bad-blk-length");
    BOOST_CHECK(!Process(over));
    BOOST_CHECK(!Stored(over));
    const CBlock parent{CreateBlock({}, m_script, Chainman().ActiveChainstate())};
    const CBlock child{OnParent(over, parent)};
    BOOST_REQUIRE(AcceptHeader(parent));
    BOOST_CHECK(!Process(child));
    BOOST_CHECK(!Stored(child));

    // Full blocks do not move the limit
    for (int i{0}; i < 3; ++i)
        BOOST_REQUIRE(Process(BlockOfSize(m_coins, 2'000'000)));
    BOOST_CHECK(!StateAfter(Tip()).has_value());
    BOOST_CHECK_EQUAL(LimitAfter(Tip()), 2'000'000U);
}

//! The part of a block that its header and its coinbase take is set aside before its transactions are chosen, where
//! the coinbase takes more than the 1,000 bytes and 100 signature operations set aside for any, and where it turns out
//! larger once the payments of a superblock are in it: the transactions are then chosen again
BOOST_FIXTURE_TEST_CASE(a_block_is_assembled_around_its_coinbase, AdaptiveBlockSizeSetup)
{
    MineTo(ACTIVATION_HEIGHT + 1);
    const uint64_t limit{WITH_LOCK(::cs_main, return GetBlockSizeLimit(Tip(), Chainman().ActiveChainstate()))};
    std::vector<std::pair<COutPoint, CAmount>> coins{m_coins};
    std::map<COutPoint, CAmount> values{coins.begin(), coins.end()};
    for (const CMutableTransaction& tx : Fillers(coins, limit + 200'000)) {
        CAmount fee{-CTransaction{tx}.GetValueOut()};
        for (const CTxIn& in : tx.vin) fee += values.at(in.prevout);
        for (uint32_t i{0}; i < tx.vout.size(); ++i) values.emplace(COutPoint{tx.GetHash(), i}, tx.vout[i].nValue);
        LOCK2(::cs_main, m_node.mempool->cs);
        m_node.mempool->addUnchecked(TestMemPoolEntryHelper{}.Fee(fee).FromTx(tx));
    }
    // CreateNewBlock() checks the block as a block that arrives is checked; the fillers pay no fee
    const auto assemble{[&](const CScript& script) {
        node::BlockAssembler::Options options;
        options.blockMinFeeRate = CFeeRate{0};
        return node::BlockAssembler{Chainman().ActiveChainstate(), m_node, m_node.mempool.get(), options}.CreateNewBlock(script);
    }};
    CScript large;
    for (int i{0}; i < 150; ++i)
        large << OP_CHECKSIG;
    large << std::vector<unsigned char>(5'000, 0x42) << OP_DROP;
    // full, short of a transaction
    const auto full{[&](const CBlock& block) { return ::GetSerializeSize(block) <= limit && ::GetSerializeSize(block) + 100'000 > limit; }};
    const CBlock assembled{assemble(large)->block};
    BOOST_CHECK(full(assembled));
    BOOST_CHECK(Assert(GetTxPayload<CCbTx>(*assembled.vtx[0]))->merkleRootWitnesses == BlockWitnessMerkleRoot(assembled));

    std::vector<bool> triggered{false, true};
    size_t asked{0};
    m_superblock_status = [&] {
        SuperblockStatus status;
        status.state = SuperblockStatus::State::NotTriggered;
        if (triggered[std::min(asked++, triggered.size() - 1)]) {
            status.state = SuperblockStatus::State::Triggered;
            status.payments.assign(10, CTxOut{0, CScript{} << std::vector<unsigned char>(9'800, 0x42) << OP_DROP});
        }
        return status;
    };
    const auto paid{assemble(m_script)};
    BOOST_CHECK_EQUAL(paid->voutSuperblockPayments.size(), 10U);
    BOOST_CHECK(full(paid->block));
    // where the payments were in it when its part was taken, and are no longer, the coinbase is without them
    triggered = {true, false};
    asked = 0;
    BOOST_CHECK(assemble(m_script)->voutSuperblockPayments.empty());
    m_superblock_status = nullptr;
}

//! Counts the blocks that the active chain gives up
struct Disconnects : public CValidationInterface {
    explicit Disconnects(ValidationSignals& signals) :
        m_signals{signals}
    {
        // only blocks given up from now on
        m_signals.SyncWithValidationInterfaceQueue();
        m_signals.RegisterValidationInterface(this);
    }
    ~Disconnects()
    {
        m_signals.UnregisterValidationInterface(this);
        m_signals.SyncWithValidationInterfaceQueue();
    }
    void BlockDisconnected(const std::shared_ptr<const CBlock>&, const CBlockIndex*) override { ++m_count; }
    int Count()
    {
        m_signals.SyncWithValidationInterfaceQueue();
        return m_count;
    }
    ValidationSignals& m_signals;
    std::atomic<int> m_count{0};
};

//! The chain with a ceiling of 2.5 MB. The witnesses of the scenarios below sit on inputs that do not
//! spend post-quantum outputs, or do not spend them through a leaf of their tree, so every witness
//! fails the script of its input, and a block that has one is invalid, unless it breaks a limit first.
struct WitnessBlocksSetup : public AdaptiveBlockSizeSetup {
    WitnessBlocksSetup() :
        AdaptiveBlockSizeSetup{"-vbparams=pqai:1598888070:9999999999:150:1:1:1:5:0",
                               "-adaptiveblocksizeparams=2500000:20:20"}
    {
    }

    //! A witness of `items` items of MAX_WITNESS_ITEM_SIZE bytes
    static std::vector<std::vector<unsigned char>> Items(size_t items)
    {
        return std::vector<std::vector<unsigned char>>(items, std::vector<unsigned char>(MAX_WITNESS_ITEM_SIZE, 0x11));
    }

    //! A standard transaction that spends `coin`, an output of m_script, and pays a fee
    CMutableTransaction Spend(std::pair<COutPoint, CAmount>& coin)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(coin.first);
        tx.vout.emplace_back(coin.second - 1000, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
        SignatureData sig_data;
        BOOST_REQUIRE(SignSignature(m_keystore, m_script, tx, 0, coin.second, SIGHASH_ALL, sig_data));
        coin = {COutPoint{tx.GetHash(), 0}, tx.vout[0].nValue};
        return tx;
    }

    static CMutableTransaction WithWitness(CMutableTransaction tx, std::vector<std::vector<unsigned char>> stack)
    {
        tx.vin[0].scriptWitness.stack = std::move(stack);
        return tx;
    }

    //! The block as it arrives, without the witnesses of its transactions
    static CBlock Arriving(const CBlock& block)
    {
        CBlock arriving{block};
        BOOST_REQUIRE(AttachWitnesses(arriving, std::vector<TxWitnessEntry>(block.vtx.size())));
        return arriving;
    }

    //! The set of the block's witnesses
    static std::vector<TxWitnessEntry> SetOf(const CBlock& block)
    {
        std::vector<TxWitnessEntry> entries(block.vtx.size());
        for (size_t i{0}; i < block.vtx.size(); ++i) {
            if (!block.vtx[i]->HasWitness()) continue;
            for (const CTxIn& in : block.vtx[i]->vin)
                entries[i].witnesses.push_back(in.scriptWitness);
        }
        return entries;
    }

    //! What validation makes of a set for the block: "" where it is taken
    std::string Hand(const CBlock& block, const std::vector<TxWitnessEntry>& entries)
    {
        BlockValidationState state;
        if (Chainman().ProcessBlockWitnesses(block.GetHash(), entries, state)) return "";
        return state.GetRejectReason();
    }

    //! `block`, built on the tip, as a child of `parent` at the same height
    static CBlock WithParent(CBlock block, const CBlock& parent)
    {
        block.hashPrevBlock = parent.GetHash();
        Finalize(block);
        return block;
    }

    //! Has the block stored with another transaction in place of its last one, as damage to the file can
    void DamageStored(const CBlock& block)
    {
        CBlock damaged{block};
        CMutableTransaction tx{*damaged.vtx.back()};
        ++tx.nLockTime;
        damaged.vtx.back() = MakeTransactionRef(std::move(tx));
        LOCK(::cs_main);
        CBlockIndex& index{*Assert(Chainman().m_blockman.LookupBlockIndex(block.GetHash()))};
        const FlatFilePos pos{Chainman().m_blockman.SaveBlockToDisk(damaged, index.nHeight)};
        BOOST_REQUIRE(!pos.IsNull());
        index.nFile = pos.nFile;
        index.nDataPos = pos.nPos;
    }

    uint32_t Status(const CBlock& block)
    {
        LOCK(::cs_main);
        return Chainman().m_blockman.LookupBlockIndex(block.GetHash())->nStatus;
    }
};

//! A block connected with its witnesses is held to its limits by virtual size, and witnesses count
//! signature operations; the block is judged as the miner has it, with its witnesses
BOOST_FIXTURE_TEST_CASE(blocks_with_witnesses, WitnessBlocksSetup)
{
    MineTo(ACTIVATION_HEIGHT + 1);
    std::vector<std::pair<COutPoint, CAmount>> coins{m_coins};

    {
        // The limit bounds the virtual size: a block of the largest virtual size is judged by its
        // scripts although it serializes to more than the limit, and one a byte larger is too large
        const uint64_t limit{LimitAfter(Tip())};
        std::pair<COutPoint, CAmount> coin{coins[1]};
        std::vector<CMutableTransaction> witnessed;
        for (int i{0}; i < 30; ++i) {
            witnessed.push_back(WithWitness(Filler(coin, 300), Items(6)));
        }
        const uint64_t witnessed_size{GetBlockVirtualSize(CreateBlock(witnessed, m_script, Chainman().ActiveChainstate()))};
        const auto block_of{[&](uint64_t virtual_size) {
            std::vector<std::pair<COutPoint, CAmount>> filler_coins{coins[2]};
            std::vector<CMutableTransaction> txs{witnessed};
            for (const CMutableTransaction& filler : Fillers(filler_coins, virtual_size - witnessed_size))
                txs.push_back(filler);
            const CBlock block{CreateBlock(txs, m_script, Chainman().ActiveChainstate())};
            BOOST_REQUIRE_EQUAL(GetBlockVirtualSize(block), virtual_size);
            return block;
        }};
        const CBlock at_limit{block_of(limit)};
        BOOST_CHECK_GT(::GetSerializeSize(TX_WITH_WITNESS(at_limit)), Chainman().GetConsensus().MaxBlockSizeCeiling());
        // The coinbase counts the virtual sizes of the other transactions, each rounded up
        uint64_t counted{0};
        for (size_t i{1}; i < at_limit.vtx.size(); ++i)
            counted += (GetTransactionWeight(*at_limit.vtx[i]) + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
        BOOST_CHECK_EQUAL(GetTxPayload<CCbTx>(*at_limit.vtx[0])->blockSizeCounted, counted);
        BOOST_CHECK_EQUAL(Validity(at_limit), "block-validation-failed");
        BOOST_CHECK_EQUAL(Validity(block_of(limit + 1)), "bad-blk-length");
    }

    // Witnesses on inputs that spend OP_2 <32 bytes> count signature operations
    std::pair<COutPoint, CAmount> coin{coins[3]};
    CMutableTransaction outputs{Spend(coin)};
    const CScript merkle_root_output{CScript{} << OP_2 << std::vector<unsigned char>(32, 7)};
    outputs.vout.assign(3, CTxOut{COIN, merkle_root_output});
    SignatureData sig_data;
    BOOST_REQUIRE(SignSignature(m_keystore, m_script, outputs, 0, coin.second, SIGHASH_ALL, sig_data));
    BOOST_REQUIRE(Process(CreateBlock({outputs}, m_script, Chainman().ActiveChainstate())));

    const uint64_t sigops_limit{Consensus::BlockSigOpsLimit(LimitAfter(Tip()))};
    const auto leaf{[](size_t checks) {
        return std::vector<std::vector<unsigned char>>{std::vector<unsigned char>(checks, OP_CHECKSIG), {0xd1}};
    }};
    const auto spend_with{[&](size_t last_checks) {
        CMutableTransaction spend;
        for (uint32_t i{0}; i < 3; ++i) {
            spend.vin.emplace_back(COutPoint{outputs.GetHash(), i});
            spend.vin.back().scriptWitness.stack = leaf(i < 2 ? 16'000 : last_checks);
        }
        spend.vout.emplace_back(2 * COIN, m_script);
        return spend;
    }};
    const auto sigops{[](const CBlock& block) {
        uint64_t count{0};
        for (const auto& tx : block.vtx) {
            count += GetLegacySigOpCount(*tx);
            for (const CTxIn& in : tx->vin)
                count += GetWitnessSigOpCount(in.scriptWitness);
        }
        return count;
    }};
    // The leaf of the last input brings the block to the limit, and one more
    const CBlock probe{CreateBlock({spend_with(0)}, m_script, Chainman().ActiveChainstate())};
    BOOST_REQUIRE_LT(sigops(probe), sigops_limit);
    size_t last_checks{0};
    while (sigops(probe) - GetWitnessSigOpCount(probe.vtx.back()->vin[2].scriptWitness) +
               GetWitnessSigOpCount(spend_with(last_checks).vin[2].scriptWitness) <
           sigops_limit)
        ++last_checks;
    const CBlock at_limit{CreateBlock({spend_with(last_checks)}, m_script, Chainman().ActiveChainstate())};
    BOOST_REQUIRE_EQUAL(sigops(at_limit), sigops_limit);
    BOOST_CHECK_EQUAL(Validity(at_limit), "block-validation-failed");
    const CBlock over{CreateBlock({spend_with(last_checks + 1)}, m_script, Chainman().ActiveChainstate())};
    BOOST_REQUIRE_GT(sigops(over), sigops_limit);
    BOOST_CHECK_EQUAL(Validity(over), "bad-blk-sigops");
}

//! A block that commits to a witness arrives without it and is not connected until its set comes:
//! a block of the same height is connected meanwhile. Only a set that passes the root check and then
//! breaks a rule makes the block invalid, and among blocks of equal work the one whose set passed first
//! counts as received first.
BOOST_FIXTURE_TEST_CASE(a_block_waits_for_its_witnesses, WitnessBlocksSetup)
{
    MineTo(ACTIVATION_HEIGHT + 1);
    const CBlockIndex* const parent{Tip()};
    std::pair<COutPoint, CAmount> coin{m_coins[0]};
    const CBlock withheld{CreateBlock({WithWitness(Spend(coin), {{0x01}})}, m_script, Chainman().ActiveChainstate())};
    const std::vector<TxWitnessEntry> set{SetOf(withheld)};
    const CBlock arriving{Arriving(withheld)};
    BOOST_REQUIRE(arriving.GetHash() == withheld.GetHash());
    std::pair<COutPoint, CAmount> second_coin{m_coins[2]};
    const CBlock second{Arriving(CreateBlock({WithWitness(Spend(second_coin), {{0x01}})}, m_script, Chainman().ActiveChainstate()))};
    const CBlock competing{CreateBlock({}, m_script, Chainman().ActiveChainstate())};

    // It is stored, and is neither connected nor marked invalid; the competing block is connected
    BOOST_CHECK(!Process(arriving));
    BOOST_CHECK(Tip() == parent);
    BOOST_CHECK(Status(arriving) & BLOCK_HAVE_DATA);
    BOOST_REQUIRE(Process(competing));

    // A set that is not the block's, entries that do not fit it: the block still waits
    std::vector<TxWitnessEntry> other{set};
    other.back().witnesses[0].stack[0][0] = 0x02;
    BOOST_CHECK_EQUAL(Hand(arriving, other), "bad-witness-merkle-match");
    std::vector<TxWitnessEntry> misfit{set};
    misfit.back().witnesses.push_back(misfit.back().witnesses[0]);
    BOOST_CHECK_EQUAL(Hand(arriving, misfit), "bad-witness-entries");
    BOOST_CHECK(!(Status(arriving) & (BLOCK_FAILED_MASK | BLOCK_HAVE_WITNESSES)));

    // nor is a set for a block that is connected taken
    BOOST_CHECK_EQUAL(Hand(competing, SetOf(competing)), "");
    BOOST_CHECK(!(Status(competing) & BLOCK_HAVE_WITNESSES));

    // Its set: taken and stored, and the block does not displace the block that was connected first
    BOOST_CHECK_EQUAL(Hand(arriving, set), "");
    BOOST_CHECK(Status(arriving) & BLOCK_HAVE_WITNESSES);
    BOOST_CHECK(Tip()->GetBlockHash() == competing.GetHash());
    BOOST_CHECK(!(Status(arriving) & BLOCK_FAILED_MASK));

    // A child gives its branch more work. Where the stored set turns out damaged it is dropped, and the
    // block waits again
    const CBlock child{WithParent(CreateBlock({}, m_script, Chainman().ActiveChainstate()), arriving)};
    {
        LOCK(::cs_main);
        const CBlockIndex& index{*Assert(Chainman().m_blockman.LookupBlockIndex(arriving.GetHash()))};
        AutoFile file{fsbridge::fopen(m_args.GetBlocksDirPath() / fs::PathFromString(strprintf("wit%05u.dat", index.nFile)), "rb+")};
        file.seek(index.nWitnessPos + 40, SEEK_SET);
        uint8_t byte;
        file >> byte;
        file.seek(index.nWitnessPos + 40, SEEK_SET);
        file << static_cast<uint8_t>(byte ^ 0xff);
    }
    BOOST_CHECK(!Process(child));
    BOOST_CHECK(Tip()->GetBlockHash() == competing.GetHash());
    BOOST_CHECK(!(Status(arriving) & (BLOCK_FAILED_MASK | BLOCK_HAVE_WITNESSES)));
    // with the set again, the block is connected with its witnesses, which fail their script: it is invalid
    BOOST_CHECK_EQUAL(Hand(arriving, set), "");
    BOOST_CHECK(Tip()->GetBlockHash() == competing.GetHash());
    BOOST_CHECK(Status(arriving) & BLOCK_FAILED_VALID);

    // A block of equal work that waits for its witnesses, arrived after the tip: a child of it does not
    // have the tip disconnected for it
    Disconnects disconnects{*m_node.validation_signals};
    BOOST_CHECK(!Process(second));
    BOOST_CHECK(!Process(WithParent(CreateBlock({}, m_script, Chainman().ActiveChainstate()), second)));
    BOOST_CHECK(Tip()->GetBlockHash() == competing.GetHash());
    BOOST_CHECK_EQUAL(disconnects.Count(), 0);

    // A set that never comes: the block, which has more work than the tip, waits
    std::pair<COutPoint, CAmount> next_coin{m_coins[1]};
    const CBlock never{Arriving(CreateBlock({WithWitness(Spend(next_coin), {{0x01}})}, m_script, Chainman().ActiveChainstate()))};
    BOOST_CHECK(!Process(never));
    BOOST_CHECK(Tip()->GetBlockHash() == competing.GetHash());
    BOOST_CHECK(!(Status(never) & BLOCK_FAILED_MASK));
    const auto awaited{[&](const CBlock& block) {
        LOCK(::cs_main);
        const auto awaiting{Chainman().BlocksAwaitingWitnesses()};
        return std::ranges::find(awaiting, block.GetHash(), &CBlockIndex::GetBlockHash) != awaiting.end();
    }};
    BOOST_CHECK(awaited(never));

    // A block and a child of it arrive before a competing block and its child are connected: once the set
    // passes, the child counts as received after the competing child, which keeps its place
    std::pair<COutPoint, CAmount> deep_coin{m_coins[3]};
    const CBlock deep{CreateBlock({WithWitness(Spend(deep_coin), {{0x01}})}, m_script, Chainman().ActiveChainstate())};
    BOOST_CHECK(!Process(Arriving(deep)));
    const CBlock rival{CreateAndProcessBlock({}, m_script)};
    BOOST_CHECK(!Process(WithParent(CreateBlock({}, m_script, Chainman().ActiveChainstate()), deep)));
    const CBlock never_child{WithParent(CreateBlock({}, m_script, Chainman().ActiveChainstate()), never)};
    const CBlock rival_child{CreateAndProcessBlock({}, m_script)};
    BOOST_REQUIRE(Tip()->GetBlockHash() == rival_child.GetHash());
    // Its witnesses are still wanted, those of a block that fell behind only once a branch on it has more work
    BOOST_CHECK(awaited(deep));
    BOOST_CHECK(!awaited(never));
    BOOST_CHECK(!Process(never_child));
    BOOST_CHECK(!awaited(never));
    BOOST_CHECK(!Process(WithParent(CreateBlock({}, m_script, Chainman().ActiveChainstate()), never_child)));
    BOOST_CHECK(awaited(never));
    const int disconnected{disconnects.Count()};
    BOOST_CHECK_EQUAL(Hand(deep, SetOf(deep)), "");
    BOOST_CHECK(Tip()->GetBlockHash() == rival_child.GetHash());
    BOOST_CHECK_EQUAL(disconnects.Count(), disconnected);

    // So does a child that has less work than the tip when the set passes, once the tip is invalidated
    std::pair<COutPoint, CAmount> late_coin{m_coins[4]};
    const CBlock late{CreateBlock({WithWitness(Spend(late_coin), {{0x01}})}, m_script, Chainman().ActiveChainstate())};
    BOOST_CHECK(!Process(Arriving(late)));
    CreateAndProcessBlock({}, m_script);
    BOOST_CHECK(!Process(WithParent(CreateBlock({}, m_script, Chainman().ActiveChainstate()), late)));
    const CBlock late_rival_child{CreateAndProcessBlock({}, m_script)};
    CreateAndProcessBlock({}, m_script);
    BOOST_CHECK_EQUAL(Hand(late, SetOf(late)), "");
    Invalidate(Tip());
    BOOST_CHECK(Tip()->GetBlockHash() == late_rival_child.GetHash());
    BOOST_CHECK(!(Status(late) & BLOCK_FAILED_MASK));
}

//! A damaged copy of a block is not taken for one that lacks its witnesses
BOOST_FIXTURE_TEST_CASE(a_damaged_copy_of_a_block, WitnessBlocksSetup)
{
    MineTo(ACTIVATION_HEIGHT + 1);
    std::pair<COutPoint, CAmount> coin{m_coins[0]};
    const CBlock waiting{CreateBlock({WithWitness(Spend(coin), {{0x01}})}, m_script, Chainman().ActiveChainstate())};
    BOOST_CHECK(!Process(Arriving(waiting)));
    DamageStored(Arriving(waiting));
    BOOST_CHECK_EQUAL(Hand(waiting, SetOf(waiting)), "failed to read block");
    BOOST_CHECK(!(Status(waiting) & (BLOCK_FAILED_MASK | BLOCK_HAVE_WITNESSES)));

    std::pair<COutPoint, CAmount> other_coin{m_coins[1]};
    const CBlock connected{CreateAndProcessBlock({Spend(other_coin)}, m_script)};
    CBlockIndex* const index{WITH_LOCK(::cs_main, return Chainman().m_blockman.LookupBlockIndex(connected.GetHash()))};
    BOOST_REQUIRE(Tip() == index);
    Invalidate(index);
    DamageStored(connected);
    m_node.notifications->m_shutdown_on_fatal_error = false;
    WITH_LOCK(::cs_main, Chainman().ActiveChainstate().ResetBlockFailureFlags(index));
    BlockValidationState state;
    BOOST_CHECK(!Chainman().ActiveChainstate().ActivateBestChain(state));
    BOOST_CHECK(state.IsError());
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txnmrklroot");
}

//! Once a set passes the root check, the limits of a transaction and its witnesses are rules of the
//! block, checked when the set is handed over, as is the script of a transaction whose copy without
//! witnesses passed in the mempool
BOOST_FIXTURE_TEST_CASE(witness_limits_on_a_set, WitnessBlocksSetup)
{
    MineTo(ACTIVATION_HEIGHT + 1);
    std::pair<COutPoint, CAmount> coin{m_coins[0]};
    const CMutableTransaction tx{Spend(coin)};
    std::vector<std::vector<unsigned char>> long_item{Items(1)};
    long_item[0].push_back(0x11);
    CMutableTransaction heavy{tx};
    while (heavy.vin.size() < 17)
        heavy.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), static_cast<uint32_t>(heavy.vin.size())});
    for (CTxIn& in : heavy.vin)
        in.scriptWitness.stack = Items(6);
    BOOST_REQUIRE_GT(GetTransactionWeight(CTransaction{heavy}), MAX_TX_WEIGHT);
    for (const auto& [reason, witnessed] : std::vector<std::pair<std::string, CMutableTransaction>>{
             {"bad-witness-size", WithWitness(tx, long_item)},
             {"bad-txns-overweight", heavy},
         }) {
        const CBlock block{CreateBlock({witnessed}, m_script, Chainman().ActiveChainstate())};
        BOOST_CHECK(!Process(Arriving(block)));
        BOOST_CHECK(!(Status(block) & BLOCK_FAILED_MASK));
        ConnectResult checked{*m_node.validation_signals, block};
        BOOST_CHECK_EQUAL(Hand(block, SetOf(block)), reason);
        BOOST_CHECK(checked.m_reject_reason == reason);
        BOOST_CHECK(Status(block) & BLOCK_FAILED_VALID);
        BOOST_CHECK(!(Status(block) & BLOCK_HAVE_WITNESSES));
    }

    // A part of the set is enough where it makes the block larger than its limit. What counts is proven by its wtxid
    const uint64_t limit{LimitAfter(Tip())};
    std::vector<std::pair<COutPoint, CAmount>> filler_coins{m_coins[2]};
    std::vector<CMutableTransaction> txs{Fillers(filler_coins, limit - 100'000)};
    const size_t fillers{txs.size()};
    std::pair<COutPoint, CAmount> large_coin{m_coins[3]};
    for (int i{0}; i < 20; ++i) txs.push_back(WithWitness(Spend(large_coin), Items(6)));
    const CBlock oversized{CreateBlock(txs, m_script, Chainman().ActiveChainstate())};
    const size_t first{oversized.vtx.size() - (txs.size() - fillers)};
    BOOST_CHECK(!Process(Arriving(oversized)));
    std::vector<uint256> wtxids;
    wtxids.reserve(oversized.vtx.size());
    for (const auto& tx : oversized.vtx) wtxids.push_back(tx->GetWitnessHash());
    CBlock partial{Arriving(oversized)};
    BOOST_REQUIRE_LT(GetBlockVirtualSize(partial), limit);
    size_t next{first};
    const auto add{[&] { partial.vtx.at(next) = oversized.vtx.at(next); ++next; }};
    while (true) {
        CBlock more{partial};
        more.vtx.at(next) = oversized.vtx.at(next);
        if (GetBlockVirtualSize(more) > limit) break;
        add();
    }
    BOOST_REQUIRE_GT(next, first);
    BOOST_REQUIRE_LT(next + 1, oversized.vtx.size());
    BOOST_CHECK(!Chainman().RejectOversizedBlock(partial, wtxids));
    CBlock with_other_copies{partial};
    for (size_t i{next}; i < partial.vtx.size(); ++i) {
        std::vector<std::vector<unsigned char>> other{Items(6)};
        other[0][0] ^= 1;
        with_other_copies.vtx[i] = MakeTransactionRef(WithWitness(CMutableTransaction{*partial.vtx[i]}, other));
    }
    BOOST_REQUIRE_GT(GetBlockVirtualSize(with_other_copies), limit);
    BOOST_CHECK(!Chainman().RejectOversizedBlock(with_other_copies, wtxids));
    // nor does a list of wtxids that is not the block's prove anything, or a block with other transactions
    std::vector<uint256> other_wtxids;
    other_wtxids.reserve(with_other_copies.vtx.size());
    for (const auto& tx : with_other_copies.vtx) other_wtxids.push_back(tx->GetWitnessHash());
    BOOST_CHECK(!Chainman().RejectOversizedBlock(with_other_copies, other_wtxids));
    add();
    CBlock other_txs{partial};
    std::swap(other_txs.vtx[1], other_txs.vtx[2]);
    BOOST_CHECK(!Chainman().RejectOversizedBlock(other_txs, wtxids));
    BOOST_CHECK(!(Status(oversized) & BLOCK_FAILED_MASK));
    {
        ConnectResult checked{*m_node.validation_signals, oversized};
        BOOST_CHECK(Chainman().RejectOversizedBlock(partial, wtxids));
        BOOST_CHECK(checked.m_reject_reason == "bad-blk-length");
    }
    BOOST_CHECK(Status(oversized) & BLOCK_FAILED_VALID);
    BOOST_CHECK(!(Status(oversized) & BLOCK_HAVE_WITNESSES));
    BOOST_CHECK(!Chainman().RejectOversizedBlock(partial, wtxids));

    // The limit is that of the state in the coinbase payload, and no state gives more than the ceiling
    const uint64_t ceiling{Chainman().GetConsensus().MaxBlockSizeCeiling()};
    BOOST_CHECK_EQUAL(CommittedBlockSizeLimit(oversized, Chainman().GetConsensus()), limit);
    for (const auto& [control, buffer, expected] : std::vector<std::tuple<uint64_t, uint64_t, uint64_t>>{
             {300 << 8, 200 << 8, 500},
             {ceiling << 8, 0, ceiling},
             {ceiling << 8, 1 << 8, ceiling},
             {std::numeric_limits<uint64_t>::max(), 0, ceiling},
             {uint64_t{1} << 63, (uint64_t{1} << 63) + (100 << 8), ceiling},
         }) {
        CCbTx payload{*Assert(GetTxPayload<CCbTx>(*oversized.vtx[0]))};
        payload.blockSizeControl = control;
        payload.blockSizeBuffer = buffer;
        CMutableTransaction coinbase{*oversized.vtx[0]};
        SetTxPayload(coinbase, payload);
        CBlock block;
        block.vtx.push_back(MakeTransactionRef(coinbase));
        BOOST_CHECK_EQUAL(CommittedBlockSizeLimit(block, Chainman().GetConsensus()), expected);
    }

    // The script check of a transaction in the mempool is cached by its wtxid: a block that has the same
    // transaction with a witness has it checked again, and the witness fails its script
    std::pair<COutPoint, CAmount> cached_coin{m_coins[1]};
    const CMutableTransaction cached{Spend(cached_coin)};
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return Chainman().ProcessTransaction(MakeTransactionRef(cached))).m_result_type ==
                  MempoolAcceptResult::ResultType::VALID);
    const CBlock block{CreateBlock({WithWitness(cached, {{0x01}})}, m_script, Chainman().ActiveChainstate())};
    BOOST_CHECK(!Process(Arriving(block)));
    BOOST_CHECK_EQUAL(Hand(block, SetOf(block)), "");
    BOOST_CHECK(Status(block) & BLOCK_FAILED_VALID);
}

//! A branch that leaves the chain below the activation of pqai counts as arrived up to its first block
//! for which pqai is active: a reorganisation that reaches that block without its witnesses goes back
//! to the chain of most work among the blocks that have arrived, and nothing is marked invalid
BOOST_FIXTURE_TEST_CASE(a_branch_across_the_activation, WitnessBlocksSetup)
{
    MineTo(ACTIVATION_HEIGHT - 3);
    const CBlockIndex* const fork_point{Tip()};
    MineTo(ACTIVATION_HEIGHT + 2);
    const CBlockIndex* const old_tip{Tip()};
    const CBlockIndex* const old_first{old_tip->GetAncestor(fork_point->nHeight + 1)};

    // The branch: two blocks before the activation, then one with a witness and three after it. Each
    // block after it is made at its height on a stand-in for it and then put on the branch.
    // its coinbases pay elsewhere, so that its blocks are not those of the chain
    const CScript branch_script{CScript{} << OP_TRUE};
    Invalidate(old_first);
    std::vector<CBlock> branch;
    branch.push_back(CreateAndProcessBlock({}, branch_script));
    branch.push_back(CreateAndProcessBlock({}, branch_script));
    std::pair<COutPoint, CAmount> coin{m_coins[0]};
    const CBlock first_in_force{CreateBlock({WithWitness(Spend(coin), {{0x01}})}, branch_script, Chainman().ActiveChainstate())};
    branch.push_back(Arriving(first_in_force));
    const CBlock stand_in{CreateAndProcessBlock({}, branch_script)};
    for (int i{0}; i < 3; ++i) {
        const CBlock made{CreateBlock({}, branch_script, Chainman().ActiveChainstate())};
        branch.push_back(WithParent(made, branch.back()));
        BOOST_REQUIRE(Process(made));
    }
    Invalidate(WITH_LOCK(::cs_main, return Chainman().m_blockman.LookupBlockIndex(stand_in.GetHash())));
    Reconsider(old_first);
    BOOST_REQUIRE(Tip() == old_tip);
    BOOST_REQUIRE_GT(ACTIVATION_HEIGHT + 3, old_tip->nHeight);

    for (const CBlock& block : branch) Process(block);
    BOOST_CHECK(Tip() == old_tip);
    BOOST_CHECK(Chainman().ActiveEvo().dmnman->GetListAtChainTip().GetBlockHash() == old_tip->GetBlockHash());
    BOOST_CHECK(DeploymentActiveAfter(Tip()->pprev, Chainman(), Consensus::DEPLOYMENT_PQAI));
    for (const CBlock& block : branch) BOOST_CHECK(!(Status(block) & BLOCK_FAILED_MASK));
    // a set for a block for which pqai is not active is not taken
    BOOST_CHECK_EQUAL(Hand(branch[1], SetOf(branch[1])), "");
    BOOST_CHECK(!(Status(branch[1]) & BLOCK_HAVE_WITNESSES));
    // the blocks before the activation were connected again on the way, the first one after it never
    BOOST_CHECK((Status(branch[1]) & BLOCK_VALID_MASK) == BLOCK_VALID_SCRIPTS);
    BOOST_CHECK((Status(branch[2]) & BLOCK_VALID_MASK) < BLOCK_VALID_SCRIPTS);
    // Its set, which comes after the chain went back below the activation, is taken: the branch of more
    // work is tried again with it, and its witness fails its script
    BOOST_CHECK_EQUAL(Hand(branch[2], SetOf(first_in_force)), "");
    BOOST_CHECK(Tip() == old_tip);
    BOOST_CHECK(Status(branch[2]) & BLOCK_FAILED_VALID);

    // The chain reconnects across the activation, each block with the set it was connected with
    LOCK(::cs_main);
    Chainstate& chainstate{Chainman().ActiveChainstate()};
    BOOST_CHECK(CVerifyDB{Chainman().GetNotifications()}.VerifyDB(chainstate, Chainman().GetConsensus(), chainstate.CoinsTip(),
                                                                  *chainstate.Evo().evodb, /*nCheckLevel=*/4, /*nCheckDepth=*/6) ==
                VerifyDBResult::SUCCESS);
}

//! The chain of WitnessBlocksSetup with an output OP_2 <root> of a tree of three leaf scripts, one
//! for each scheme: ((ML-DSA-65, SLH-DSA-SHA2-128s), ECDSA)
struct PqOutputsSetup : public WitnessBlocksSetup {
    using valtype = std::vector<unsigned char>;
    using Stack = std::vector<valtype>;
    enum class Leaf { MLDSA,
                      SLHDSA,
                      ECDSA };

    PqOutputsSetup()
    {
        BOOST_REQUIRE(mldsa65::KeyGen(std::array<uint8_t, mldsa65::SEED_SIZE>{3}, m_mldsa_public, m_mldsa_secret));
        BOOST_REQUIRE(slhdsa128s::KeyGen(std::array<uint8_t, slhdsa128s::SEED_SIZE>{4}, m_slhdsa_public, m_slhdsa_secret));
        const std::array<unsigned char, 32> secret{5};
        m_ecdsa_key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
        BOOST_REQUIRE(m_ecdsa_key.IsValid());
        m_scripts[Leaf::MLDSA] = CScript{} << valtype(m_mldsa_public.begin(), m_mldsa_public.end()) << OP_CHECKMLDSA65SIG;
        m_scripts[Leaf::SLHDSA] = CScript{} << valtype(m_slhdsa_public.begin(), m_slhdsa_public.end()) << OP_CHECKSLHDSA128SSIG;
        m_scripts[Leaf::ECDSA] = CScript{} << ToByteVector(m_ecdsa_key.GetPubKey()) << OP_CHECKSIG;
        for (const auto& [leaf, script] : m_scripts) m_hashes[leaf] = LeafHash(script);
        const uint256 inner{ComputeTapbranchHash(m_hashes[Leaf::MLDSA], m_hashes[Leaf::SLHDSA])};
        m_paths[Leaf::MLDSA] = {m_hashes[Leaf::SLHDSA], m_hashes[Leaf::ECDSA]};
        m_paths[Leaf::SLHDSA] = {m_hashes[Leaf::MLDSA], m_hashes[Leaf::ECDSA]};
        m_paths[Leaf::ECDSA] = {inner};
        m_output = OutputOf(ComputeTapbranchHash(inner, m_hashes[Leaf::ECDSA]));
    }

    static valtype Bytes(const CScript& script) { return {script.begin(), script.end()}; }
    static uint256 LeafHash(const CScript& script) { return ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(script)); }
    static CScript OutputOf(const uint256& root) { return CScript{} << OP_2 << ToByteVector(root); }
    static valtype Control(const std::vector<uint256>& path = {})
    {
        valtype control{PQ_LEAF_VERSION | 1};
        for (const uint256& node : path) control.insert(control.end(), node.begin(), node.end());
        return control;
    }

    //! A transaction that spends `coin`, an output of m_script, into `values` outputs of `script` and
    //! returns the rest to m_script as its last output
    CMutableTransaction Pay(std::pair<COutPoint, CAmount>& coin, const std::vector<std::pair<CAmount, CScript>>& outputs)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(coin.first);
        CAmount rest{coin.second - 1000};
        for (const auto& [value, script] : outputs) {
            tx.vout.emplace_back(value, script);
            rest -= value;
        }
        tx.vout.emplace_back(rest, m_script);
        SignatureData sig_data;
        BOOST_REQUIRE(SignSignature(m_keystore, m_script, tx, 0, coin.second, SIGHASH_ALL, sig_data));
        coin = {COutPoint{tx.GetHash(), static_cast<uint32_t>(tx.vout.size() - 1)}, rest};
        return tx;
    }

    //! A transaction that spends the outputs `outs` of `paid` to m_script, without witnesses yet
    static std::pair<CMutableTransaction, std::vector<CTxOut>> Unsigned(const CMutableTransaction& paid, const std::vector<uint32_t>& outs)
    {
        CMutableTransaction tx;
        std::vector<CTxOut> spent;
        CAmount value{0};
        for (const uint32_t n : outs) {
            tx.vin.emplace_back(COutPoint{paid.GetHash(), n});
            spent.push_back(paid.vout[n]);
            value += paid.vout[n].nValue;
        }
        tx.vout.emplace_back(value - 10'000, CScript{} << OP_TRUE);
        return {tx, spent};
    }

    static uint256 Message(const CMutableTransaction& tx, size_t input, const std::vector<CTxOut>& spent,
                           const uint256& leaf_hash, LeafKeyVersion key_version)
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent});
        ScriptExecutionData execdata;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_tapleaf_hash = leaf_hash;
        uint256 message;
        BOOST_REQUIRE(SignatureHashLeaf(message, execdata, tx, input, SIGHASH_ALL, key_version, txdata, MissingDataBehavior::FAIL));
        return message;
    }

    valtype SignEcdsa(const uint256& message) const
    {
        valtype sig;
        BOOST_REQUIRE(m_ecdsa_key.Sign(message, sig));
        sig.push_back(SIGHASH_ALL);
        return sig;
    }

    //! The signature of input `input` of `tx` through `leaf`, with the hash type appended
    valtype Sign(const CMutableTransaction& tx, size_t input, const std::vector<CTxOut>& spent, Leaf leaf) const
    {
        valtype sig;
        switch (leaf) {
        case Leaf::MLDSA: {
            mldsa65::Signature out;
            BOOST_REQUIRE(mldsa65::Sign(m_mldsa_secret, Message(tx, input, spent, m_hashes.at(leaf), LeafKeyVersion::MLDSA65), {},
                                        mldsa65::Randomness{}, out));
            sig.assign(out.begin(), out.end());
            break;
        }
        case Leaf::SLHDSA: {
            slhdsa128s::Signature out;
            BOOST_REQUIRE(slhdsa128s::Sign(m_slhdsa_secret, Message(tx, input, spent, m_hashes.at(leaf), LeafKeyVersion::SLHDSA128S), {},
                                           slhdsa128s::Randomness{}, out));
            sig.assign(out.begin(), out.end());
            break;
        }
        case Leaf::ECDSA:
            return SignEcdsa(Message(tx, input, spent, m_hashes.at(leaf), LeafKeyVersion::ECDSA));
        }
        sig.push_back(SIGHASH_ALL);
        return sig;
    }

    //! The witness of input `input` of `tx` that spends its output of m_output through `leaf`
    Stack Witness(const CMutableTransaction& tx, size_t input, const std::vector<CTxOut>& spent, Leaf leaf) const
    {
        return {Sign(tx, input, spent, leaf), Bytes(m_scripts.at(leaf)), Control(m_paths.at(leaf))};
    }

    //! A spend of the outputs `outs` of `paid`, each an output of m_output, through one leaf each
    CMutableTransaction Spend(const CMutableTransaction& paid, const std::vector<uint32_t>& outs, const std::vector<Leaf>& leaves)
    {
        auto [tx, spent]{Unsigned(paid, outs)};
        BOOST_REQUIRE_EQUAL(leaves.size(), outs.size());
        for (size_t i{0}; i < outs.size(); ++i) tx.vin[i].scriptWitness.stack = Witness(tx, i, spent, leaves[i]);
        return tx;
    }

    //! Whether a block that arrives without its witnesses becomes the tip once its set is handed over
    bool Connect(const CBlock& block)
    {
        BOOST_CHECK(!Process(Arriving(block)));
        return Hand(block, SetOf(block)).empty() && Tip()->GetBlockHash() == block.GetHash();
    }

    //! Whether the output is in the UTXO set of the active chain
    bool Unspent(const COutPoint& outpoint)
    {
        LOCK(::cs_main);
        return Chainman().ActiveChainstate().CoinsTip().HaveCoin(outpoint);
    }

    mldsa65::PublicKey m_mldsa_public;
    mldsa65::SecretKeyBytes m_mldsa_secret;
    slhdsa128s::PublicKey m_slhdsa_public;
    slhdsa128s::SecretKeyBytes m_slhdsa_secret;
    CKey m_ecdsa_key;
    std::map<Leaf, CScript> m_scripts;
    std::map<Leaf, uint256> m_hashes;
    std::map<Leaf, std::vector<uint256>> m_paths;
    CScript m_output;
};

//! Once pqai is active an output OP_2 <32 bytes> is spent only through a leaf of its tree, with the
//! spend in the input's witness; before, anyone can spend it. A block with valid spends is connected
//! once its set comes, reconnected from the stored set, and checked again at level 4.
BOOST_FIXTURE_TEST_CASE(spends_of_post_quantum_outputs, PqOutputsSetup)
{
    MineTo(ACTIVATION_HEIGHT - 3);
    std::pair<COutPoint, CAmount> coin{m_coins[0]};
    const CMutableTransaction paid{Pay(coin, std::vector<std::pair<CAmount, CScript>>(8, {COIN, m_output}))};
    BOOST_REQUIRE(Process(CreateBlock({paid}, m_script, Chainman().ActiveChainstate())));

    // Before pqai: an input without a witness spends the output as anyone could
    BOOST_REQUIRE(!DeploymentActiveAfter(Tip(), Chainman(), Consensus::DEPLOYMENT_PQAI));
    const CMutableTransaction anyone{Unsigned(paid, {0}).first};
    BOOST_CHECK(Process(CreateBlock({anyone}, m_script, Chainman().ActiveChainstate())));
    BOOST_CHECK(!Unspent(anyone.vin[0].prevout));

    // From the first block for which pqai is active, only through a leaf
    MineTo(ACTIVATION_HEIGHT - 1);
    BOOST_REQUIRE(DeploymentActiveAfter(Tip(), Chainman(), Consensus::DEPLOYMENT_PQAI));
    const CMutableTransaction without_witness{Unsigned(paid, {1}).first};
    const CMutableTransaction mldsa_spend{Spend(paid, {1}, {Leaf::MLDSA})};
    CMutableTransaction wrong_signature{mldsa_spend};
    wrong_signature.vin[0].scriptWitness.stack[0][10] ^= 1;
    CMutableTransaction wrong_path{mldsa_spend};
    wrong_path.vin[0].scriptWitness.stack.back()[1] ^= 1;
    CMutableTransaction wrong_leaf{mldsa_spend};
    wrong_leaf.vin[0].scriptWitness.stack = Witness(Spend(paid, {2}, {Leaf::MLDSA}), 0, {paid.vout[2]}, Leaf::MLDSA);
    for (const CMutableTransaction& invalid : {without_witness, wrong_signature, wrong_path, wrong_leaf}) {
        const CBlock block{CreateBlock({invalid}, m_script, Chainman().ActiveChainstate())};
        BOOST_CHECK(!Connect(block));
        BOOST_CHECK(Status(block) & BLOCK_FAILED_VALID);
    }

    // A spend through each leaf, and one transaction whose inputs go through different leaves
    const CBlock mldsa_block{CreateBlock({mldsa_spend}, m_script, Chainman().ActiveChainstate())};
    BOOST_CHECK_EQUAL(Validity(mldsa_block), "");
    BOOST_CHECK(Connect(mldsa_block));
    BOOST_CHECK(!Unspent(mldsa_spend.vin[0].prevout));
    const CMutableTransaction slhdsa_spend{Spend(paid, {2}, {Leaf::SLHDSA})};
    const CMutableTransaction ecdsa_spend{Spend(paid, {3}, {Leaf::ECDSA})};
    const CMutableTransaction two_leaves{Spend(paid, {4, 5}, {Leaf::ECDSA, Leaf::MLDSA})};
    for (const CMutableTransaction& spend : {slhdsa_spend, ecdsa_spend, two_leaves}) {
        BOOST_CHECK(Connect(CreateBlock({spend}, m_script, Chainman().ActiveChainstate())));
        for (const CTxIn& in : spend.vin) BOOST_CHECK(!Unspent(in.prevout));
    }

    // Taken back, the block of the ML-DSA-65 spend gives its output back; reconsidered, it is connected
    // again from its stored set
    const CBlockIndex* const tip{Tip()};
    const CBlockIndex* const mldsa_index{WITH_LOCK(::cs_main, return Chainman().m_blockman.LookupBlockIndex(mldsa_block.GetHash()))};
    Invalidate(mldsa_index);
    BOOST_CHECK(Unspent(mldsa_spend.vin[0].prevout));
    BOOST_CHECK(Unspent(ecdsa_spend.vin[0].prevout));
    Reconsider(mldsa_index);
    BOOST_CHECK(Tip() == tip);
    BOOST_CHECK(!Unspent(mldsa_spend.vin[0].prevout));

    // Level 4 reconnects each block with its stored set
    LOCK(::cs_main);
    Chainstate& chainstate{Chainman().ActiveChainstate()};
    BOOST_CHECK(CVerifyDB{Chainman().GetNotifications()}.VerifyDB(chainstate, Chainman().GetConsensus(), chainstate.CoinsTip(),
                                                                  *chainstate.Evo().evodb, /*nCheckLevel=*/4, /*nCheckDepth=*/6) ==
                VerifyDBResult::SUCCESS);
}

//! The limits of a block with witnesses are reached by valid spends: its virtual size, also where the
//! coinbase counts more than the limit by rounding; its signature operations, those of witnesses
//! included; and the validation budget of an input
BOOST_FIXTURE_TEST_CASE(valid_blocks_at_the_limits, PqOutputsSetup)
{
    MineTo(ACTIVATION_HEIGHT + 1);
    const valtype pubkey{ToByteVector(m_ecdsa_key.GetPubKey())};

    // A leaf whose witness is padded, which the signature does not cover, so that its weight is one
    // more than a multiple of WITNESS_SCALE_FACTOR: each spend's virtual size is rounded up by 15/16
    const CScript padded_leaf{CScript{} << OP_DROP << pubkey << OP_CHECKSIG};
    // A leaf of 100 signature checks with empty signatures, each false at no cost
    CScript checks_leaf;
    for (int i{0}; i < 100; ++i) checks_leaf << OP_0 << pubkey << OP_CHECKSIG << OP_DROP;
    checks_leaf << OP_1;
    // A leaf of ten checks of one signature, which cost 50 each
    constexpr int BUDGET_CHECKS{10};
    CScript budget_leaf{CScript{} << pubkey};
    for (int i{1}; i < BUDGET_CHECKS; ++i) budget_leaf << OP_2DUP << OP_CHECKSIGVERIFY;
    budget_leaf << OP_CHECKSIG << OP_NIP;

    constexpr uint32_t PADDED{600}, MLDSA{20};
    std::vector<std::pair<CAmount, CScript>> outputs(PADDED, {COIN / 10, OutputOf(LeafHash(padded_leaf))});
    outputs.insert(outputs.end(), MLDSA, {COIN / 10, m_output});
    outputs.emplace_back(COIN, OutputOf(LeafHash(checks_leaf)));
    outputs.emplace_back(COIN, OutputOf(LeafHash(budget_leaf)));
    std::pair<COutPoint, CAmount> coin{m_coins[0]};
    const CMutableTransaction paid{Pay(coin, outputs)};
    BOOST_REQUIRE(Process(CreateBlock({paid}, m_script, Chainman().ActiveChainstate())));

    const auto ecdsa_sig{[&](const CMutableTransaction& tx, const std::vector<CTxOut>& spent, const CScript& leaf) {
        return SignEcdsa(Message(tx, 0, spent, LeafHash(leaf), LeafKeyVersion::ECDSA));
    }};

    {
        std::vector<CMutableTransaction> spends;
        for (uint32_t n{0}; n < PADDED; ++n) {
            auto [tx, spent]{Unsigned(paid, {n})};
            const valtype sig{ecdsa_sig(tx, spent, padded_leaf)};
            for (size_t pad{0};; ++pad) {
                tx.vin[0].scriptWitness.stack = {sig, valtype(pad, 0x42), Bytes(padded_leaf), Control()};
                if (GetTransactionWeight(CTransaction{tx}) % WITNESS_SCALE_FACTOR == 1) break;
            }
            spends.push_back(tx);
        }
        for (uint32_t n{PADDED}; n < PADDED + MLDSA; ++n) spends.push_back(Spend(paid, {n}, {Leaf::MLDSA}));
        const int64_t spends_weight{GetBlockWeight(CreateBlock(spends, m_script, Chainman().ActiveChainstate()))};
        const auto block_of{[&](int64_t weight) {
            std::vector<std::pair<COutPoint, CAmount>> filler_coins{m_coins[1]};
            std::vector<CMutableTransaction> txs{spends};
            valtype& pad{txs[0].vin[0].scriptWitness.stack[1]};
            pad.resize(pad.size() + (weight - spends_weight) % WITNESS_SCALE_FACTOR, 0x42);
            for (const CMutableTransaction& filler : Fillers(filler_coins, (weight - spends_weight) / WITNESS_SCALE_FACTOR))
                txs.push_back(filler);
            const CBlock block{CreateBlock(txs, m_script, Chainman().ActiveChainstate())};
            BOOST_REQUIRE_EQUAL(GetBlockWeight(block), weight);
            return block;
        }};
        const uint64_t limit{LimitAfter(Tip())};
        const int64_t max_weight{static_cast<int64_t>(limit) * WITNESS_SCALE_FACTOR};
        const CBlock over{block_of(max_weight + 1)};
        BOOST_CHECK_EQUAL(Validity(over), "bad-blk-length");
        // Its set makes it invalid and is not stored
        BOOST_CHECK(!Process(Arriving(over)));
        BOOST_CHECK_EQUAL(Hand(over, SetOf(over)), "bad-blk-length");
        BOOST_CHECK(Status(over) & BLOCK_FAILED_VALID);
        BOOST_CHECK(!(Status(over) & BLOCK_HAVE_WITNESSES));
        const CBlock at_limit{block_of(max_weight)};
        BOOST_CHECK_GT(::GetSerializeSize(TX_WITH_WITNESS(at_limit)), limit);
        const uint64_t counted{GetTxPayload<CCbTx>(*at_limit.vtx[0])->blockSizeCounted};
        BOOST_REQUIRE_GT(counted, limit);
        const BlockSizeState state{*Assert(StateAfter(Tip()))};
        BOOST_CHECK(Connect(at_limit));
        BOOST_CHECK(*Assert(StateAfter(Tip())) == NextBlockSizeState(m_params, state, counted));
    }

    {
        CMutableTransaction checks{Unsigned(paid, {PADDED + MLDSA}).first};
        checks.vin[0].scriptWitness.stack = {Bytes(checks_leaf), Control()};
        const unsigned int witness_sigops{GetWitnessSigOpCount(checks.vin[0].scriptWitness)};
        BOOST_REQUIRE_GE(witness_sigops, 100U);
        const auto block_with{[&](unsigned int legacy_sigops) {
            std::vector<std::pair<COutPoint, CAmount>> filler_coins{m_coins[2]};
            std::vector<CMutableTransaction> txs{checks};
            for (const CMutableTransaction& filler : Fillers(filler_coins, 60'000, legacy_sigops))
                txs.push_back(filler);
            return CreateBlock(txs, m_script, Chainman().ActiveChainstate());
        }};
        unsigned int base_sigops{0};
        for (const auto& tx : block_with(0).vtx) base_sigops += GetLegacySigOpCount(*tx);
        const uint64_t sigops_limit{Consensus::BlockSigOpsLimit(LimitAfter(Tip()))};
        const unsigned int legacy{static_cast<unsigned int>(sigops_limit - base_sigops - witness_sigops)};
        BOOST_CHECK_EQUAL(Validity(block_with(legacy + 1)), "bad-blk-sigops");
        BOOST_CHECK(Connect(block_with(legacy)));
        BOOST_CHECK(!Unspent(checks.vin[0].prevout));
    }

    {
        const auto [tx, spent]{Unsigned(paid, {PADDED + MLDSA + 1})};
        const valtype sig{ecdsa_sig(tx, spent, budget_leaf)};
        const CMutableTransaction unsigned_tx{tx};
        const auto with_pad{[&](size_t pad) {
            CMutableTransaction padded{unsigned_tx};
            padded.vin[0].scriptWitness.stack = {valtype(pad, 0x42), sig, Bytes(budget_leaf), Control()};
            return padded;
        }};
        // The budget is 50 plus the size of the witness; the checks cost 50 each
        size_t pad{0};
        while (::GetSerializeSize(with_pad(pad).vin[0].scriptWitness.stack) + LEAF_VALIDATION_BUDGET_BASE <
               BUDGET_CHECKS * LEAF_VALIDATION_COST_ECDSA)
            ++pad;
        BOOST_REQUIRE_EQUAL(::GetSerializeSize(with_pad(pad).vin[0].scriptWitness.stack) + LEAF_VALIDATION_BUDGET_BASE,
                            BUDGET_CHECKS * LEAF_VALIDATION_COST_ECDSA);
        const CBlock over_budget{CreateBlock({with_pad(pad - 1)}, m_script, Chainman().ActiveChainstate())};
        BOOST_CHECK(!Connect(over_budget));
        BOOST_CHECK(Status(over_budget) & BLOCK_FAILED_VALID);
        BOOST_CHECK(Connect(CreateBlock({with_pad(pad)}, m_script, Chainman().ActiveChainstate())));
        BOOST_CHECK(!Unspent(tx.vin[0].prevout));
    }
}

//! A block is assembled up to its limit with witnesses, which count 1/16 of their bytes. Submitted with witnesses that
//! make it larger than any block, it is refused, and its own witnesses are still taken.
BOOST_FIXTURE_TEST_CASE(a_block_is_assembled_with_witnesses, PqOutputsSetup)
{
    MineTo(ACTIVATION_HEIGHT + 1);
    const CScript leaf{CScript{} << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << ToByteVector(m_ecdsa_key.GetPubKey()) << OP_CHECKSIG};
    constexpr uint32_t SPENDS{30};
    std::pair<COutPoint, CAmount> coin{m_coins[0]};
    const CMutableTransaction paid{Pay(coin, std::vector<std::pair<CAmount, CScript>>(SPENDS, {COIN, OutputOf(LeafHash(leaf))}))};
    BOOST_REQUIRE(Process(CreateBlock({paid}, m_script, Chainman().ActiveChainstate())));

    const uint64_t limit{LimitAfter(Tip())};
    {
        LOCK2(::cs_main, m_node.mempool->cs);
        for (uint32_t n{0}; n < SPENDS; ++n) {
            auto [tx, spent]{Unsigned(paid, {n})};
            Stack stack(8, valtype(MAX_LEAF_STACK_ELEMENT_SIZE, 0x42));
            stack.insert(stack.begin(), SignEcdsa(Message(tx, 0, spent, LeafHash(leaf), LeafKeyVersion::ECDSA)));
            stack.push_back(Bytes(leaf));
            stack.push_back(Control());
            tx.vin[0].scriptWitness.stack = std::move(stack);
            m_node.mempool->addUnchecked(TestMemPoolEntryHelper{}.Fee(10'000).SigOps(GetWitnessSigOpCount(tx.vin[0].scriptWitness)).FromTx(tx));
        }
        std::vector<std::pair<COutPoint, CAmount>> coins{m_coins[1]};
        for (const CMutableTransaction& filler : Fillers(coins, limit)) m_node.mempool->addUnchecked(TestMemPoolEntryHelper{}.FromTx(filler));
    }
    // CreateNewBlock() checks the block as a block that arrives is checked; the fillers pay no fee
    const auto assemble{[&](bool include_witnesses) {
        node::BlockAssembler::Options options;
        options.blockMinFeeRate = CFeeRate{0};
        options.include_witnesses = include_witnesses;
        CBlock block{node::BlockAssembler{Chainman().ActiveChainstate(), m_node, m_node.mempool.get(), options}.CreateNewBlock(m_script)->block};
        BOOST_CHECK_LE(GetBlockVirtualSize(block), limit);
        BOOST_CHECK_GT(GetBlockVirtualSize(block) + 100'000, limit);
        Finalize(block);
        return block;
    }};
    const auto has_witness{[](const CTransactionRef& tx) { return tx->HasWitness(); }};
    BOOST_CHECK_EQUAL(std::ranges::count_if(assemble(/*include_witnesses=*/false).vtx, has_witness), 0);
    const CBlock block{assemble(/*include_witnesses=*/true)};
    BOOST_CHECK_EQUAL(std::ranges::count_if(block.vtx, has_witness), SPENDS);
    BOOST_CHECK_GT(::GetSerializeSize(TX_WITH_WITNESS(block)), limit);

    CBlock other{block};
    CMutableTransaction heavier{**std::ranges::find_if(other.vtx, has_witness)};
    heavier.vin[0].scriptWitness.stack = Items(MAX_WITNESS_ITEMS);
    *std::ranges::find_if(other.vtx, has_witness) = MakeTransactionRef(std::move(heavier));
    BOOST_REQUIRE_GT(GetBlockVirtualSize(other), limit);
    const std::unique_ptr<interfaces::Mining> mining{interfaces::MakeMining(m_node)};
    BlockValidationState refused;
    bool new_block{false};
    BOOST_CHECK(!mining->processNewBlock(std::make_shared<const CBlock>(other), &new_block, refused));
    BOOST_CHECK_EQUAL(refused.GetRejectReason(), "bad-witness-merkle-match");
    BOOST_CHECK(!new_block);
    BlockValidationState state;
    BOOST_CHECK(mining->processNewBlock(std::make_shared<const CBlock>(block), &new_block, state));
    BOOST_CHECK(state.IsValid());
    BOOST_CHECK(new_block);
    BOOST_CHECK(Tip()->GetBlockHash() == block.GetHash());
}

//! The mempool takes no transaction with a witness before pqai is active after the tip; after, a witness is
//! held to the relay limit and to the limits of the network, and fails its script. A copy of a transaction that
//! it holds with other witnesses is refused before anything of the copy is checked.
BOOST_FIXTURE_TEST_CASE(transactions_with_witnesses_in_the_mempool, WitnessBlocksSetup)
{
    using enum TxValidationResult;
    const auto accept{[&](const CMutableTransaction& tx, bool test_accept = true) {
        LOCK(::cs_main);
        const TxValidationState state{Chainman().ProcessTransaction(MakeTransactionRef(tx), test_accept).m_state};
        return std::pair{state.GetResult(), state.GetRejectReason()};
    }};
    std::pair<COutPoint, CAmount> coin{m_coins[0]};
    const CMutableTransaction spend{Spend(coin)};
    MineTo(ACTIVATION_HEIGHT - 2);
    BOOST_REQUIRE(!WITH_LOCK(::cs_main, return DeploymentActiveAfter(Tip(), Chainman(), Consensus::DEPLOYMENT_PQAI)));
    BOOST_CHECK(accept(WithWitness(spend, {{0x01}})) == std::pair(TX_NOT_STANDARD, std::string{"no-witness-yet"}));

    MineTo(ACTIVATION_HEIGHT - 1);
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return DeploymentActiveAfter(Tip(), Chainman(), Consensus::DEPLOYMENT_PQAI)));
    const std::vector<unsigned char> too_long(MAX_WITNESS_ITEM_SIZE + 1, 0x11);
    BOOST_CHECK(accept(WithWitness(spend, Items(2))) == std::pair(TX_NOT_STANDARD, std::string{"bad-witness-nonstandard"}));
    BOOST_CHECK(accept(WithWitness(spend, {too_long})) == std::pair(TX_CONSENSUS, std::string{"bad-witness-size"}));
    BOOST_CHECK(accept(WithWitness(spend, {{0x01}})).first == TX_CONSENSUS);

    BOOST_CHECK(accept(spend, /*test_accept=*/false) == std::pair(TX_RESULT_UNSET, std::string{}));
    BOOST_CHECK(accept(WithWitness(spend, {too_long})) == std::pair(TX_CONFLICT, std::string{"txn-same-nonwitness-data-in-mempool"}));
    BOOST_CHECK(accept(spend) == std::pair(TX_CONFLICT, std::string{"txn-already-in-mempool"}));

    // A transaction with a witness is held by its virtual size
    const CTransactionRef witnessed{MakeTransactionRef(WithWitness(Spend(coin), Items(1)))};
    const int64_t vsize{static_cast<int64_t>(WeightToVirtualSize(GetTransactionWeight(*witnessed)))};
    BOOST_CHECK_EQUAL(TestMemPoolEntryHelper{}.FromTx(witnessed).GetTxSize(), vsize);
    BOOST_CHECK_EQUAL(GetVirtualTransactionSize(*witnessed), vsize);
    BOOST_CHECK_LT(vsize, static_cast<int64_t>(::GetSerializeSize(TX_WITH_WITNESS(*witnessed))));
}

//! Once pqai is active for the next block the mempool takes payments to post-quantum outputs and spends of them;
//! what relay policy alone refuses is no failure of consensus and is valid in a block. A reorganisation to a tip
//! after which pqai is not active takes both out. The script check of a transaction in the mempool is not reused
//! for a block that has it with another witness.
BOOST_FIXTURE_TEST_CASE(post_quantum_outputs_in_the_mempool, PqOutputsSetup)
{
    using enum TxValidationResult;
    const auto accept{[&](const CMutableTransaction& tx) {
        const TxValidationState state{WITH_LOCK(::cs_main, return Chainman().ProcessTransaction(MakeTransactionRef(tx)).m_state)};
        return std::pair{state.GetResult(), state.GetRejectReason()};
    }};
    const std::pair accepted{TX_RESULT_UNSET, std::string{}};
    const auto in_mempool{[&](const CMutableTransaction& tx) { return m_node.mempool->exists(tx.GetHash()); }};

    const CScript failing_leaf{CScript{} << OP_RETURN};
    const CScript success_leaf{CScript{} << OP_RETURN << static_cast<opcodetype>(0xc0)};
    constexpr uint8_t OTHER_VERSION{0xc0};
    MineTo(ACTIVATION_HEIGHT - 3);
    std::pair<COutPoint, CAmount> coin{m_coins[0]};
    const CMutableTransaction paid{Pay(coin, {{COIN, m_output},
                                              {COIN, m_output},
                                              {COIN, OutputOf(ComputeTapleafHash(OTHER_VERSION, Bytes(failing_leaf)))},
                                              {COIN, OutputOf(LeafHash(success_leaf))}})};
    BOOST_REQUIRE(Process(CreateBlock({paid}, m_script, Chainman().ActiveChainstate())));

    const CScript p2pkh{GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()))};
    CMutableTransaction payment;
    payment.vin.emplace_back(m_coins[1].first);
    payment.vout.emplace_back(COIN, m_output);
    payment.vout.emplace_back(m_coins[1].second - COIN - 10'000, p2pkh);
    SignatureData sig_data;
    BOOST_REQUIRE(SignSignature(m_keystore, m_script, payment, 0, m_coins[1].second, SIGHASH_ALL, sig_data));
    const auto unsigned_spend{[&](uint32_t n) {
        CMutableTransaction tx{Unsigned(paid, {n}).first};
        tx.vout[0].scriptPubKey = p2pkh;
        return tx;
    }};
    CMutableTransaction spend{unsigned_spend(0)};
    spend.vin[0].scriptWitness.stack = Witness(spend, 0, {paid.vout[0]}, Leaf::MLDSA);
    CMutableTransaction wrong_signature{spend};
    wrong_signature.vin[0].scriptWitness.stack[0][10] ^= 1;
    CMutableTransaction other_version{unsigned_spend(2)};
    other_version.vin[0].scriptWitness.stack = {Bytes(failing_leaf), {OTHER_VERSION | 1}};
    CMutableTransaction success{unsigned_spend(3)};
    success.vin[0].scriptWitness.stack = {Bytes(success_leaf), Control()};

    BOOST_REQUIRE(!DeploymentActiveAfter(Tip(), Chainman(), Consensus::DEPLOYMENT_PQAI));
    BOOST_CHECK(accept(payment) == std::pair(TX_NOT_STANDARD, std::string{"scriptpubkey"}));
    BOOST_CHECK(accept(unsigned_spend(1)) == std::pair(TX_INPUTS_NOT_STANDARD, std::string{"bad-txns-nonstandard-inputs"}));

    MineTo(ACTIVATION_HEIGHT - 1);
    const CBlockIndex* const activating_tip{Tip()};
    BOOST_REQUIRE(DeploymentActiveAfter(activating_tip, Chainman(), Consensus::DEPLOYMENT_PQAI));
    BOOST_CHECK(accept(wrong_signature) ==
                std::pair(TX_CONSENSUS, std::string{"mandatory-script-verify-flag-failed (Invalid signature in a leaf script)"}));
    BOOST_CHECK(accept(other_version) ==
                std::pair(TX_NOT_STANDARD, std::string{"non-mandatory-script-verify-flag (Leaf version reserved for soft-fork upgrades)"}));
    BOOST_CHECK(accept(success) ==
                std::pair(TX_NOT_STANDARD, std::string{"non-mandatory-script-verify-flag (OP_SUCCESSx reserved for soft-fork upgrades)"}));
    BOOST_CHECK(accept(payment) == accepted);
    BOOST_CHECK(accept(spend) == accepted);

    Invalidate(activating_tip);
    BOOST_CHECK(!in_mempool(payment));
    BOOST_CHECK(!in_mempool(spend));
    Reconsider(activating_tip);
    BOOST_REQUIRE(Tip() == activating_tip);

    BOOST_CHECK(accept(spend) == accepted);
    const CBlock invalid{CreateBlock({wrong_signature}, m_script, Chainman().ActiveChainstate())};
    BOOST_CHECK(!Connect(invalid));
    BOOST_CHECK(Status(invalid) & BLOCK_FAILED_VALID);
    BOOST_CHECK(in_mempool(spend));
    BOOST_CHECK(Connect(CreateBlock({spend, other_version, success}, m_script, Chainman().ActiveChainstate())));
    BOOST_CHECK(!in_mempool(spend));
}

//! A transaction with a witness, put into the mempool as it is (none passes its script yet), is sent with its
//! witnesses to a peer that asks so, and is neither announced nor sent to a peer from before witnesses unless that
//! peer has loaded a filter. A peer that relays by wtxid is announced and sent it by its wtxid. A compact block of it
//! is completed from the mempool, and the set is handed over with the block.
BOOST_FIXTURE_TEST_CASE(a_transaction_with_a_witness_between_peers, WitnessBlocksSetup)
{
    MineTo(ACTIVATION_HEIGHT + 1);
    std::pair<COutPoint, CAmount> coin{m_coins[0]};
    const std::vector<unsigned char> item(32, 0x5a);
    const CMutableTransaction spend{WithWitness(Spend(coin), {item})};
    const CTransactionRef tx{MakeTransactionRef(spend)};
    {
        LOCK2(::cs_main, m_node.mempool->cs);
        m_node.mempool->addUnchecked(TestMemPoolEntryHelper{}.Fee(10'000).Time(Now<NodeSeconds>()).FromTx(tx));
    }

    // mempool.dat keeps its witness and is read with it
    const fs::path path{m_args.GetDataDirNet() / "mempool_with_witnesses.dat"};
    BOOST_REQUIRE(node::DumpMempool(*m_node.mempool, path));
    {
        AutoFile file{fsbridge::fopen(path, "rb")};
        uint64_t version, count;
        Obfuscation obfuscation;
        file >> version >> obfuscation;
        file.SetObfuscation(obfuscation);
        CMutableTransaction dumped;
        file >> count >> TX_WITH_WITNESS(dumped);
        BOOST_CHECK(CTransaction{dumped}.GetWitnessHash() == tx->GetWitnessHash());
    }
    BOOST_CHECK(node::LoadMempool(*m_node.mempool, path, Chainman().ActiveChainstate(), {}));
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    PeerManager& peerman{*m_node.peerman};
    LOCK(NetEventsInterface::g_msgproc_mutex);
    //! The messages sent to the peer since the last call, which drops them
    const auto sent{[&](CNode& node) {
        std::vector<std::pair<std::string, std::vector<unsigned char>>> messages;
        {
            LOCK(node.cs_vSend);
            for (const auto& message : node.vSendMsg) messages.emplace_back(message.m_type, message.data);
        }
        connman.FlushSendBuffer(node);
        return messages;
    }};
    std::vector<std::unique_ptr<CNode>> nodes;
    const auto connect{[&](int version, bool wtxid_relay = false) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) -> CNode& {
        nodes.push_back(std::make_unique<CNode>(nodes.size(), /*sock=*/nullptr, CAddress{CService{}, NODE_NETWORK}, /*nKeyedNetGroupIn=*/0,
                                                /*nLocalHostNonceIn=*/0, CAddress{}, /*addrNameIn=*/"", ConnectionType::INBOUND, /*inbound_onion=*/false));
        connman.Handshake(*nodes.back(), /*successfully_connected=*/!wtxid_relay, NODE_NETWORK, ServiceFlags(NODE_NETWORK | NODE_BLOOM), version,
                          /*relay_txs=*/true);
        if (wtxid_relay) {
            for (const auto* type : {NetMsgType::WTXIDRELAY, NetMsgType::VERACK}) {
                DataStream empty{};
                std::atomic<bool> interrupt{false};
                peerman.ProcessMessage(*nodes.back(), type, empty, GetTime<std::chrono::microseconds>(), interrupt);
            }
        }
        // what the node sends once connected
        peerman.SendMessages(nodes.back().get());
        sent(*nodes.back());
        return *nodes.back();
    }};
    const auto receive{[&](CNode& node, const std::string& type, const auto& payload) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        DataStream stream{};
        stream << payload;
        std::atomic<bool> interrupt{false};
        node.fPauseSend = false;
        peerman.ProcessMessage(node, type, stream, GetTime<std::chrono::microseconds>(), interrupt);
    }};
    const auto message{[](const std::string& type, const auto& payload) {
        DataStream stream{};
        stream << payload;
        const auto span{MakeUCharSpan(stream)};
        return std::vector<std::pair<std::string, std::vector<unsigned char>>>{{type, {span.begin(), span.end()}}};
    }};
    const auto ask_for{[&](CNode& node, const CInv& inv) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        receive(node, NetMsgType::GETDATA, std::vector<CInv>{inv});
        return sent(node);
    }};
    const auto ask{[&](CNode& node, uint32_t type) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        return ask_for(node, CInv{type, tx->GetHash()});
    }};
    const CInv by_txid{MSG_TX, tx->GetHash()};
    const CInv by_wtxid{MSG_WTX, tx->GetWitnessHash()};
    const CInv txid_as_wtxid{MSG_WTX, tx->GetHash()};

    CNode& reads{connect(PROTOCOL_VERSION)};
    CNode& older{connect(WITNESS_VERSION - 1)};
    CNode& filtered{connect(WITNESS_VERSION - 1)};
    CNode& relays{connect(PROTOCOL_VERSION, /*wtxid_relay=*/true)};
    CBloomFilter filter{10, 0.000001, 0, BLOOM_UPDATE_ALL};
    filter.insert(tx->GetHash().ToUint256());
    receive(filtered, NetMsgType::FILTERLOAD, filter);
    sent(filtered);

    BOOST_CHECK(ask(reads, MSG_TX | MSG_WITNESS_FLAG) == message(NetMsgType::TX, TX_WITH_WITNESS(*tx)));
    BOOST_CHECK(ask(reads, MSG_DSTX | MSG_WITNESS_FLAG) == message(NetMsgType::TX, TX_WITH_WITNESS(*tx)));
    BOOST_CHECK(ask(reads, MSG_TX) == message(NetMsgType::TX, TX_NO_WITNESS(*tx)));
    BOOST_CHECK(ask(older, MSG_TX) == message(NetMsgType::NOTFOUND, std::vector<CInv>{CInv{MSG_TX, tx->GetHash()}}));
    BOOST_CHECK(ask(older, MSG_TX | MSG_WITNESS_FLAG).empty());
    BOOST_CHECK(ask(filtered, MSG_TX) == message(NetMsgType::TX, TX_NO_WITNESS(*tx)));
    BOOST_CHECK(ask_for(relays, by_wtxid) == message(NetMsgType::TX, TX_WITH_WITNESS(*tx)));
    BOOST_CHECK(ask_for(relays, txid_as_wtxid) == message(NetMsgType::NOTFOUND, std::vector{txid_as_wtxid}));
    BOOST_CHECK(ask(relays, MSG_TX | MSG_WITNESS_FLAG) == message(NetMsgType::TX, TX_WITH_WITNESS(*tx)));
    BOOST_CHECK(ask_for(older, by_wtxid) == message(NetMsgType::NOTFOUND, std::vector{by_wtxid}));

    //! The entries for the transaction, or another copy of it, in the messages of this type that the node sends
    const CInv other_copy{MSG_WTX, MakeTransactionRef(WithWitness(Spend(coin), {std::vector<unsigned char>(32, 0x5b)}))->GetWitnessHash()};
    const auto entries{[&](CNode& node, const std::string& of_type) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        peerman.SendMessages(&node);
        std::vector<CInv> ret;
        for (const auto& [type, payload] : sent(node)) {
            std::vector<CInv> invs;
            if (type == of_type) SpanReader{payload} >> invs;
            std::ranges::copy_if(invs, std::back_inserter(ret), [&](const CInv& inv) {
                return inv == by_txid || inv == by_wtxid || inv == other_copy;
            });
        }
        return ret;
    }};
    // Announced to a peer that reads witnesses and one that loaded a filter by txid, and by wtxid to one that relays so
    peerman.RelayTransaction(tx->GetHash());
    const auto now{GetTime<std::chrono::seconds>()};
    SetMockTime(now + 1min);
    BOOST_CHECK(entries(reads, NetMsgType::INV) == std::vector{by_txid});
    BOOST_CHECK(entries(older, NetMsgType::INV).empty());
    BOOST_CHECK(entries(filtered, NetMsgType::INV) == std::vector{by_txid});
    BOOST_CHECK(entries(relays, NetMsgType::INV) == std::vector{by_wtxid});

    // Of the copy in the mempool and another one, announced by wtxid, only the other is asked for
    receive(relays, NetMsgType::INV, std::vector{by_wtxid, other_copy});
    SetMockTime(now + 2min);
    BOOST_CHECK(entries(relays, NetMsgType::GETDATA) == std::vector{other_copy});
    SetMockTime(now);

    // A compact block of a block with the transaction: the block is completed from the mempool, and checked at once with the
    // witnesses there (on a tip whose next block has no quorum commitment, which the mempool does not have)
    while (CreateBlock({}, m_script, Chainman().ActiveChainstate()).vtx.size() > 1) {
        BOOST_REQUIRE(Process(CreateBlock({}, m_script, Chainman().ActiveChainstate())));
    }
    const CBlock block{CreateBlock({spend}, m_script, Chainman().ActiveChainstate())};
    receive(reads, NetMsgType::CMPCTBLOCK, CBlockHeaderAndShortTxIDs{block, GetRand<uint64_t>()});
    BOOST_CHECK(Status(block) & BLOCK_HAVE_DATA);
    BOOST_CHECK(Status(block) & BLOCK_HAVE_WITNESSES);
    BOOST_CHECK(Status(block) & BLOCK_FAILED_VALID);
    BOOST_CHECK(std::ranges::none_of(sent(reads), [](const auto& sent_message) { return sent_message.first == NetMsgType::GETBLOCKTXN; }));

    // A reorganisation to a tip after which pqai is not active takes it out of the mempool
    BOOST_REQUIRE(m_node.mempool->exists(tx->GetHash()));
    Invalidate(Tip()->GetAncestor(ACTIVATION_HEIGHT - 1));
    BOOST_CHECK(!m_node.mempool->exists(tx->GetHash()));

    for (const auto& node : nodes) peerman.FinalizeNode(*node);
}

//! A block of a compact block whose witnesses the node has all in its mempool is connected at once: nobody is asked,
//! and a peer that was asked first, with a false short id, and does not answer holds nothing back. Where the mempool
//! has a transaction with another witness than the block, the wtxids tell, and that one entry is asked for. The block is
//! at its size limit, and would be above it with the witness that the mempool has. Where witnesses of the mempool that are
//! the block's bring it above its limit, the wtxids are enough to make it invalid.
BOOST_FIXTURE_TEST_CASE(witnesses_from_the_mempool, PqOutputsSetup)
{
    MineTo(ACTIVATION_HEIGHT - 1);
    std::pair<COutPoint, CAmount> coin{m_coins[0]};
    const CMutableTransaction paid{Pay(coin, std::vector<std::pair<CAmount, CScript>>(4, {COIN, m_output}))};
    BOOST_REQUIRE(Process(CreateBlock({paid}, m_script, Chainman().ActiveChainstate())));
    // to a tip whose next block has no quorum commitment, which the mempool would not have
    while (CreateBlock({}, m_script, Chainman().ActiveChainstate()).vtx.size() > 1) {
        BOOST_REQUIRE(Process(CreateBlock({}, m_script, Chainman().ActiveChainstate())));
    }
    const auto to_mempool{[&](const CMutableTransaction& tx) {
        LOCK2(::cs_main, m_node.mempool->cs);
        m_node.mempool->addUnchecked(TestMemPoolEntryHelper{}.Fee(10'000).Time(Now<NodeSeconds>()).FromTx(MakeTransactionRef(tx)));
    }};

    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    PeerManager& peerman{*m_node.peerman};
    std::vector<std::unique_ptr<CNode>> nodes;
    //! The payload of each message sent to the peer since the last call, by type
    const auto sent{[&](CNode& node) {
        std::map<std::string, std::vector<unsigned char>> messages;
        {
            LOCK(node.cs_vSend);
            for (const auto& message : node.vSendMsg) messages.emplace(message.m_type, message.data);
        }
        connman.FlushSendBuffer(node);
        return messages;
    }};
    for (NodeId id{0}; id < 2; ++id) {
        nodes.push_back(std::make_unique<CNode>(id, /*sock=*/nullptr, CAddress{CService{}, NODE_NETWORK}, /*nKeyedNetGroupIn=*/0,
                                                /*nLocalHostNonceIn=*/0, CAddress{}, /*addrNameIn=*/"", ConnectionType::INBOUND, /*inbound_onion=*/false));
        connman.Handshake(*nodes.back(), /*successfully_connected=*/true, NODE_NETWORK, NODE_NETWORK, PROTOCOL_VERSION, /*relay_txs=*/true);
        peerman.SendMessages(nodes.back().get());
        sent(*nodes.back());
    }
    CNode &silent{*nodes[0]}, &honest{*nodes[1]};
    const auto receive{[&](CNode& node, const std::string& type, const auto&... payload) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        DataStream stream{};
        (stream << ... << payload);
        std::atomic<bool> interrupt{false};
        node.fPauseSend = false;
        peerman.ProcessMessage(node, type, stream, GetTime<std::chrono::microseconds>(), interrupt);
    }};
    const auto compact{[](const CBlock& block) { return CBlockHeaderAndShortTxIDs{block, GetRand<uint64_t>()}; }};

    const CMutableTransaction spend{Spend(paid, {0}, {Leaf::MLDSA})};
    to_mempool(spend);
    const CBlock block{CreateBlock({spend}, m_script, Chainman().ActiveChainstate())};
    CBlock false_ids{block};
    false_ids.vtx.back() = MakeTransactionRef(Unsigned(paid, {2}).first);
    receive(silent, NetMsgType::CMPCTBLOCK, compact(false_ids));
    BOOST_CHECK(sent(silent).contains(NetMsgType::GETWITNESSES));
    receive(honest, NetMsgType::CMPCTBLOCK, compact(block));
    BOOST_CHECK(Tip()->GetBlockHash() == block.GetHash());
    BOOST_CHECK(Status(block) & BLOCK_HAVE_WITNESSES);
    BOOST_CHECK(!sent(honest).contains(NetMsgType::GETWTXIDS));

    const CMutableTransaction other_copy{Spend(paid, {1}, {Leaf::MLDSA})};
    const CMutableTransaction mined{Spend(paid, {1}, {Leaf::ECDSA})};
    BOOST_REQUIRE(other_copy.GetHash() == mined.GetHash());
    to_mempool(other_copy);
    const uint64_t limit{LimitAfter(Tip())};
    std::vector<std::pair<COutPoint, CAmount>> filler_coins{m_coins[1]};
    std::vector<CMutableTransaction> txs{Fillers(filler_coins, limit - GetBlockVirtualSize(CreateBlock({mined}, m_script, Chainman().ActiveChainstate())))};
    for (const CMutableTransaction& filler : txs) to_mempool(filler);
    txs.push_back(mined);
    const CBlock other{CreateBlock(txs, m_script, Chainman().ActiveChainstate())};
    BOOST_REQUIRE_EQUAL(GetBlockVirtualSize(other), limit);
    // only a peer known to have the block is asked
    receive(honest, NetMsgType::HEADERS, TX_NO_WITNESS(std::vector<CBlock>{other.GetBlockHeader()}));
    receive(honest, NetMsgType::BLOCK, TX_NO_WITNESS(other));
    BOOST_CHECK(Tip()->GetBlockHash() == block.GetHash());
    peerman.SendMessages(&honest);
    // nothing seems to be missing, so only the wtxids are asked for
    auto messages{sent(honest)};
    BOOST_CHECK(messages.contains(NetMsgType::GETWTXIDS) && !messages.contains(NetMsgType::GETWITNESSES));
    const uint32_t index{static_cast<uint32_t>(other.vtx.size() - 1)};
    const BlockTxIndexes last{other.GetHash(), {index}};
    receive(honest, NetMsgType::WTXIDS, last, other.vtx.back()->GetWitnessHash().ToUint256());
    peerman.SendMessages(&honest);
    messages = sent(honest);
    BOOST_REQUIRE(messages.contains(NetMsgType::GETWITNESSES));
    BlockTxIndexes asked;
    SpanReader{messages[NetMsgType::GETWITNESSES]} >> asked;
    BOOST_CHECK(asked.block_hash == other.GetHash() && asked.indexes == last.indexes);
    receive(honest, NetMsgType::WITNESSES, last, SetOf(other).back());
    BOOST_CHECK(Tip()->GetBlockHash() == other.GetHash());

    const CMutableTransaction known{Spend(paid, {2}, {Leaf::MLDSA})};
    const CMutableTransaction unknown{Spend(paid, {3}, {Leaf::ECDSA})};
    to_mempool(known);
    const uint64_t too_large{LimitAfter(Tip()) + 100};
    txs = Fillers(filler_coins, too_large - GetBlockVirtualSize(CreateBlock({known, unknown}, m_script, Chainman().ActiveChainstate())));
    txs.push_back(known);
    txs.push_back(unknown);
    const CBlock oversized{CreateBlock(txs, m_script, Chainman().ActiveChainstate())};
    BOOST_REQUIRE_EQUAL(GetBlockVirtualSize(oversized), too_large);
    receive(honest, NetMsgType::HEADERS, TX_NO_WITNESS(std::vector<CBlock>{oversized.GetBlockHeader()}));
    receive(honest, NetMsgType::BLOCK, TX_NO_WITNESS(oversized));
    peerman.SendMessages(&honest);
    BOOST_CHECK(!(Status(oversized) & BLOCK_FAILED_MASK));
    const uint32_t known_index{static_cast<uint32_t>(oversized.vtx.size() - 2)};
    receive(honest, NetMsgType::WTXIDS, BlockTxIndexes{oversized.GetHash(), {known_index, known_index + 1}},
            oversized.vtx[known_index]->GetWitnessHash().ToUint256(), oversized.vtx[known_index + 1]->GetWitnessHash().ToUint256());
    BOOST_CHECK(Status(oversized) & BLOCK_FAILED_VALID);
    BOOST_CHECK(Tip()->GetBlockHash() == other.GetHash());

    for (const auto& node : nodes) peerman.FinalizeNode(*node);
}

BOOST_AUTO_TEST_SUITE_END()
