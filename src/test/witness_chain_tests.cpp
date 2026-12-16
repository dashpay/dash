// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <common/bloom.h>
#include <compat/compat.h>
#include <consensus/amount.h>
#include <consensus/blocksize.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <context.h>
#include <core_memusage.h>
#include <deploymentstatus.h>
#include <evo/cbtx.h>
#include <evo/evochainstate.h>
#include <evo/evodb.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <flatfile.h>
#include <interfaces/mining.h>
#include <kernel/cs_main.h>
#include <kernel/mempool_entry.h>
#include <key.h>
#include <masternode/payments.h>
#include <memusage.h>
#include <net.h>
#include <net_processing.h>
#include <netaddress.h>
#include <node/blockstorage.h>
#include <node/connection_types.h>
#include <node/mempool_persist.h>
#include <node/miner.h>
#include <node/protocol_version.h>
#include <policy/feerate.h>
#include <policy/packages.h>
#include <policy/policy.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <random.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/txmempool.h>
#include <threadsafety.h>
#include <txmempool.h>
#include <txorphanage.h>
#include <uint256.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/fs.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

using namespace std::chrono_literals;

namespace {
using valtype = std::vector<unsigned char>;
using Utxo = std::pair<COutPoint, CAmount>;

constexpr int WITNESS_HEIGHT{160};
//! How a block is refused for a script that fails
const std::string SCRIPT_FAILURE{"block-validation-failed"};
const std::string TX_SCRIPT_FAILURE{"mandatory-script-verify-flag-failed (OP_RETURN was encountered)"};

//! What the node made of a block it was given
struct Outcome {
    BlockValidationResult result{BlockValidationResult::BLOCK_RESULT_UNSET};
    std::string reason;
    bool stored{false};
    bool failed{false};
};

//! Remembers the last verdict on a block
struct Verdict : public CValidationInterface {
    explicit Verdict(const uint256& hash) :
        m_hash{hash}
    {
        RegisterValidationInterface(this);
    }
    ~Verdict()
    {
        UnregisterValidationInterface(this);
        SyncWithValidationInterfaceQueue();
    }
    void BlockChecked(const CBlock& block, const uint256& hash, const BlockValidationState& state) override
    {
        if (hash == m_hash) m_state = state;
    }

    const uint256 m_hash;
    BlockValidationState m_state;
};

//! The chain of TestChainV24SignalBeforeV19Setup with the adaptive block size rules from height
//! 150 and witnesses from height 160, both by miners' signals: whether witnesses are active for a
//! block then follows from headers alone.
struct WitnessChainSetup : public TestChainSetup {
    explicit WitnessChainSetup(const char* pqai2 = "-vbparams=pqai2:1598888070:9999999999:160:1:1:1:5:0") :
        TestChainSetup{124,
                       ChainType::REGTEST,
                       {"-dip3params=109:120", "-testactivationheight=v19@130", "-testactivationheight=v20@130",
                        "-testactivationheight=mn_rr@141", "-testactivationheight=v24@140",
                        "-vbparams=pqai:1598888070:9999999999:150:1:1:1:5:0", pqai2, "-acceptnonstdtxn=1"}},
        m_script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())}
    {
        BOOST_REQUIRE(m_keystore.AddKey(coinbaseKey));
        for (int i{0}; i < 24; ++i) {
            m_coins.emplace_back(COutPoint{m_coinbase_txns[i]->GetHash(), 0}, m_coinbase_txns[i]->vout[0].nValue);
        }
    }

    ChainstateManager& Chainman() { return *m_node.chainman; }
    const CBlockIndex* Tip() { return WITH_LOCK(::cs_main, return Chainman().ActiveChain().Tip()); }
    int Height() { return Tip()->nHeight; }
    WitnessRule RuleAfter(const CBlockIndex* index)
    {
        return WITH_LOCK(::cs_main, return GetWitnessRule(index, Chainman()));
    }
    const CBlockIndex* Index(const uint256& hash)
    {
        return WITH_LOCK(::cs_main, return Chainman().m_blockman.LookupBlockIndex(hash));
    }

    void MineTo(int height)
    {
        while (Height() < height) {
            const CBlock block{CreateAndProcessBlock({}, m_script)};
            BOOST_REQUIRE(Tip()->GetBlockHash() == block.GetHash());
        }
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

    CBlock Block(const std::vector<CMutableTransaction>& txs)
    {
        return CreateBlock(txs, m_script, Chainman().ActiveChainstate());
    }

    //! Why the block would be refused on the tip, or nothing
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

    Outcome Process(const CBlock& block)
    {
        const uint256 hash{block.GetHash()};
        Verdict verdict{hash};
        bool new_block{false};
        Chainman().ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, &new_block);
        LOCK(::cs_main);
        const CBlockIndex* index{Chainman().m_blockman.LookupBlockIndex(hash)};
        return {verdict.m_state.GetResult(), verdict.m_state.GetRejectReason(),
                index != nullptr && (index->nStatus & BLOCK_HAVE_DATA) != 0,
                index != nullptr && (index->nStatus & BLOCK_FAILED_MASK) != 0};
    }

    //! A transaction that spends the coins with these witnesses and pays them to one output
    CMutableTransaction WitnessSpend(const std::vector<Utxo>& coins, const std::vector<std::vector<valtype>>& stacks)
    {
        BOOST_REQUIRE_EQUAL(coins.size(), stacks.size());
        CMutableTransaction tx;
        CAmount value{0};
        for (size_t i{0}; i < coins.size(); ++i) {
            CTxIn& in{tx.vin.emplace_back(coins[i].first)};
            in.scriptWitness.stack = stacks[i];
            in.scriptSig = WitnessCommitmentScript(in.scriptWitness);
            value += coins[i].second;
        }
        tx.vout.emplace_back(value - 10'000, m_script);
        return tx;
    }

    static CMutableTransaction Stripped(CMutableTransaction tx)
    {
        for (CTxIn& in : tx.vin)
            in.scriptWitness.SetNull();
        return tx;
    }

    //! The block with another copy of its last transaction
    static CBlock WithCopy(CBlock block, const CMutableTransaction& tx)
    {
        BOOST_REQUIRE(block.vtx.back()->GetHash() == tx.GetHash());
        block.vtx.back() = MakeTransactionRef(tx);
        return block;
    }

    //! A signed transaction that spends the coin into `count` outputs of the script, which are returned
    std::pair<CMutableTransaction, std::vector<Utxo>> Split(const Utxo& coin, size_t count, const CScript& script)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(coin.first);
        const CAmount value{coin.second / static_cast<CAmount>(count)};
        for (size_t i{0}; i < count; ++i)
            tx.vout.emplace_back(value, script);
        SignatureData sig_data;
        BOOST_REQUIRE(SignSignature(m_keystore, m_script, tx, 0, coin.second, SIGHASH_ALL, sig_data));
        const uint256 txid{tx.GetHash()};
        std::vector<Utxo> coins;
        for (uint32_t i{0}; i < count; ++i)
            coins.emplace_back(COutPoint{txid, i}, value);
        return {tx, coins};
    }

    //! A signed transaction of exactly `size` bytes that spends the coin
    CMutableTransaction Filler(const Utxo& coin, size_t size)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(coin.first);
        tx.vout.emplace_back(coin.second, m_script);
        tx.vout.emplace_back(0, CScript{} << OP_RETURN);
        SignatureData sig_data;
        BOOST_REQUIRE(SignSignature(m_keystore, m_script, tx, 0, coin.second, SIGHASH_NONE, sig_data));
        const size_t base_size{::GetSerializeSize(tx) - 2};
        size_t script_size{0};
        for (const size_t length_size : {1, 3, 5}) {
            if (size < base_size + length_size + 1) continue;
            script_size = size - base_size - length_size;
            if (GetSizeOfCompactSize(script_size) == length_size) break;
            script_size = 0;
        }
        BOOST_REQUIRE_GT(script_size, 0U);
        valtype padding(script_size, 0);
        padding[0] = OP_RETURN;
        tx.vout[1].scriptPubKey = CScript{padding.begin(), padding.end()};
        BOOST_REQUIRE_EQUAL(::GetSerializeSize(tx), size);
        return tx;
    }

    //! A witness that serializes to exactly `size` bytes, in items of at most `max_item` bytes.
    //! The item before the last, which is read as the leaf script, is `leaf`.
    static std::vector<valtype> Witness(size_t size, const valtype& leaf = {OP_TRUE}, size_t max_item = MAX_WITNESS_ITEM_SIZE)
    {
        std::vector<valtype> stack;
        const auto serialized{[&stack] { return ::GetSerializeSize(stack); }};
        stack.push_back(leaf);
        stack.push_back(valtype{0xd1});
        BOOST_REQUIRE_LE(serialized(), size);
        while (serialized() < size) {
            // An item of n bytes takes n and the 1 or 3 bytes of its length
            const size_t room{size - serialized()};
            size_t item{std::min<size_t>(room > 3 ? room - 3 : 0, max_item)};
            if (room <= 253) item = room - 1;
            stack.insert(stack.begin(), valtype(item, 0x42));
            BOOST_REQUIRE_LE(stack.size(), 250U);
        }
        BOOST_REQUIRE_EQUAL(serialized(), size);
        return stack;
    }

    const CScript m_script;
    FillableSigningProvider m_keystore;
    //! Outputs of m_script the tests may spend
    std::vector<Utxo> m_coins;
};

//! The same chain with witnesses as regtest has them by default: started by a masternode signal.
//! None is mined here, so witnesses stay inactive, which a node can only tell of a block whose
//! parent it has connected.
struct SignalledWitnessSetup : public WitnessChainSetup {
    explicit SignalledWitnessSetup(const char* pqai2 = "-vbparams=pqai2:0:9999999999:0:10:8:6:5:1") :
        WitnessChainSetup{pqai2}
    {
    }

    //! The first height three windows of ten blocks above the tip's
    int UnknownFrom() { return (Height() + 1) / 10 * 10 + 30; }

    //! Blocks that follow one another from the tip, of which the node is given the headers only.
    //! `txs` go into the last one. They keep what is asked of a block before its parent is connected.
    std::vector<CBlock> Branch(int length, const std::vector<CMutableTransaction>& txs = {})
    {
        std::vector<CBlock> blocks;
        CBlock block{Block({})};
        for (int i{0}; i < length; ++i) {
            if (i > 0) {
                block.hashPrevBlock = blocks.back().GetHash();
                ++block.nTime;
                block.vtx.resize(1);
            }
            if (i == length - 1) {
                for (const CMutableTransaction& tx : txs)
                    block.vtx.push_back(MakeTransactionRef(tx));
            }
            SetCbTx(block, [i](CCbTx& cbtx) { cbtx.nHeight += i > 0 ? 1 : 0; });
            blocks.push_back(block);
        }
        std::vector<CBlockHeader> headers;
        headers.reserve(blocks.size());
        for (const CBlock& b : blocks)
            headers.push_back(b.GetBlockHeader());
        BlockValidationState state;
        BOOST_REQUIRE(Chainman().ProcessNewBlockHeaders(headers, state));
        return blocks;
    }
};
} // namespace

BOOST_AUTO_TEST_SUITE(witness_chain_tests)

BOOST_AUTO_TEST_CASE(a_chain_that_does_not_schedule_the_deployment_reads_no_witnesses)
{
    const ArgsManager args;
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET}) {
        const auto chain_params{CreateChainParams(args, chain)};
        const Consensus::Params& params{chain_params->GetConsensus()};
        BOOST_REQUIRE(!DeploymentEnabled(params, Consensus::DEPLOYMENT_PQAI2));
        BOOST_CHECK(!TxReadParams(params).allow_witness);
    }
    const auto regtest_params{CreateChainParams(args, ChainType::REGTEST)};
    const Consensus::Params& regtest{regtest_params->GetConsensus()};
    BOOST_CHECK(TxReadParams(regtest).allow_witness);
}

BOOST_FIXTURE_TEST_CASE(copies_of_a_block_before_and_after_activation, WitnessChainSetup)
{
    MineTo(WITNESS_HEIGHT - 2);
    BOOST_CHECK(RuleAfter(Tip()) == WitnessRule::INACTIVE);

    // Before witnesses are active, a block with one is refused without being held against the
    // block: these are not the block's bytes. Without the witness the block is judged as it
    // always was, by the script of its input.
    {
        const CMutableTransaction spend{WitnessSpend({m_coins[0]}, {Witness(100)})};
        const CBlock stripped{Block({Stripped(spend)})};
        const CBlock whole{WithCopy(stripped, spend)};
        BOOST_REQUIRE(whole.GetHash() == stripped.GetHash());
        BOOST_CHECK_EQUAL(Validity(whole), "bad-witness-premature");
        Outcome outcome{Process(whole)};
        BOOST_CHECK(outcome.result == BlockValidationResult::BLOCK_MUTATED);
        BOOST_CHECK_EQUAL(outcome.reason, "bad-witness-premature");
        BOOST_CHECK(!outcome.stored && !outcome.failed);

        BOOST_CHECK_EQUAL(Validity(stripped), SCRIPT_FAILURE);
        outcome = Process(stripped);
        BOOST_CHECK(outcome.result == BlockValidationResult::BLOCK_CONSENSUS);
        BOOST_CHECK_EQUAL(outcome.reason, SCRIPT_FAILURE);
        BOOST_CHECK(outcome.stored && outcome.failed);
    }

    MineTo(WITNESS_HEIGHT - 1);
    BOOST_CHECK(RuleAfter(Tip()) == WitnessRule::ACTIVE);
    BOOST_CHECK(RuleAfter(Tip()->pprev) == WitnessRule::INACTIVE);

    const CMutableTransaction spend{WitnessSpend({m_coins[1], m_coins[2]}, {Witness(5'000), Witness(70)})};
    const CBlock whole{Block({spend})};
    {
        // A copy that lacks a witness: nobody's fault, and nothing is kept of it
        const CBlock stripped{WithCopy(whole, Stripped(spend))};
        BOOST_REQUIRE(whole.GetHash() == stripped.GetHash());
        BOOST_CHECK_EQUAL(Validity(stripped), "bad-witness-missing");
        const Outcome outcome{Process(stripped)};
        BOOST_CHECK(outcome.result == BlockValidationResult::BLOCK_UNDECIDED);
        BOOST_CHECK_EQUAL(outcome.reason, "bad-witness-missing");
        BOOST_CHECK(!outcome.stored && !outcome.failed);
    }
    {
        // A copy with another witness: not the block's bytes
        CMutableTransaction other{spend};
        other.vin[1].scriptWitness.stack = Witness(71);
        const CBlock malformed{WithCopy(whole, other)};
        BOOST_REQUIRE(whole.GetHash() == malformed.GetHash());
        BOOST_CHECK_EQUAL(Validity(malformed), "bad-witness-commitment");
        const Outcome outcome{Process(malformed)};
        BOOST_CHECK(outcome.result == BlockValidationResult::BLOCK_MUTATED);
        BOOST_CHECK(!outcome.stored && !outcome.failed);
    }
    {
        // The block itself keeps every rule about witnesses and is stored with them. It is refused
        // for the script of its inputs, which nothing can satisfy yet.
        BOOST_CHECK_EQUAL(Validity(whole), SCRIPT_FAILURE);
        const Outcome outcome{Process(whole)};
        BOOST_CHECK_EQUAL(outcome.reason, SCRIPT_FAILURE);
        BOOST_CHECK(outcome.stored && outcome.failed);

        CBlock read;
        BOOST_REQUIRE(Chainman().m_blockman.ReadBlockFromDisk(read, *Index(whole.GetHash())));
        BOOST_CHECK(read.vtx.back()->vin[0].scriptWitness.stack == spend.vin[0].scriptWitness.stack);
        BOOST_CHECK(read.vtx.back()->vin[1].scriptWitness.stack == spend.vin[1].scriptWitness.stack);
        BOOST_CHECK_EQUAL(::GetSerializeSize(TX_WITH_WITNESS(read)), ::GetSerializeSize(TX_WITH_WITNESS(whole)));
        BOOST_CHECK_GT(::GetSerializeSize(TX_WITH_WITNESS(read)), ::GetSerializeSize(TX_NO_WITNESS(read)) + 5'000);
    }

    // What a transaction's id commits to is held against the block
    {
        CMutableTransaction empty{WitnessSpend({m_coins[3]}, {Witness(100)})};
        empty.vin[0].scriptWitness.SetNull();
        empty.vin[0].scriptSig = WitnessCommitmentScript(CScriptWitness{});
        const CBlock block{Block({empty})};
        BOOST_CHECK_EQUAL(Validity(block), "bad-txns-witness-commitment-empty");
        const Outcome outcome{Process(block)};
        BOOST_CHECK(outcome.result == BlockValidationResult::BLOCK_CONSENSUS);
        BOOST_CHECK(!outcome.stored && outcome.failed);
    }
    BOOST_CHECK_EQUAL(Validity(Block({WitnessSpend({m_coins[3]}, {Witness(MAX_WITNESS_SIZE)})})), SCRIPT_FAILURE);
    BOOST_CHECK_EQUAL(Validity(Block({WitnessSpend({m_coins[3]}, {Witness(MAX_WITNESS_SIZE + 1)})})),
                      "bad-witness-size");
}

BOOST_FIXTURE_TEST_CASE(the_mempool_tells_copies_from_the_transaction, WitnessChainSetup)
{
    const auto accept{[&](const CMutableTransaction& tx) {
        LOCK(::cs_main);
        return Chainman().ProcessTransaction(MakeTransactionRef(tx)).m_state;
    }};
    const CMutableTransaction spend{WitnessSpend({m_coins[0]}, {Witness(100)})};
    CMutableTransaction other{spend};
    other.vin[0].scriptWitness.stack = Witness(101);

    MineTo(WITNESS_HEIGHT - 2);
    TxValidationState state{accept(spend)};
    BOOST_CHECK(state.GetResult() == TxValidationResult::TX_WITNESS_PREMATURE);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-witness-premature");
    state = accept(Stripped(spend));
    BOOST_CHECK(state.GetResult() == TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), TX_SCRIPT_FAILURE);

    MineTo(WITNESS_HEIGHT - 1);
    state = accept(Stripped(spend));
    BOOST_CHECK(state.GetResult() == TxValidationResult::TX_WITNESS_STRIPPED);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-witness-missing");
    state = accept(other);
    BOOST_CHECK(state.GetResult() == TxValidationResult::TX_WITNESS_MUTATED);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-witness-commitment");
    // The transaction itself keeps the rules about witnesses and fails for its script
    state = accept(spend);
    BOOST_CHECK(state.GetResult() == TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), TX_SCRIPT_FAILURE);

    // The witness of an input that spends OP_2 <32 bytes> counts against the signature operations
    // of the transaction, and no other does
    auto [root_tx, roots]{Split(m_coins[1], 2, CScript{} << OP_2 << valtype(32, 7))};
    auto [plain_tx, plain]{Split(m_coins[2], 2, m_script)};
    const CBlock funding{CreateAndProcessBlock({root_tx, plain_tx}, m_script)};
    BOOST_REQUIRE(funding.GetHash() == Tip()->GetBlockHash());
    const std::vector<valtype> many{valtype(MAX_STANDARD_TX_SIGOPS + 1, OP_CHECKSIG), valtype{0xd1}};
    state = accept(WitnessSpend({roots[0]}, {many}));
    BOOST_CHECK(state.GetResult() == TxValidationResult::TX_NOT_STANDARD);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-too-many-sigops");
    state = accept(WitnessSpend({plain[0]}, {many}));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), TX_SCRIPT_FAILURE);
}

BOOST_FIXTURE_TEST_CASE(a_transaction_with_a_witness_that_is_in_the_mempool, WitnessChainSetup)
{
    // A transaction with a witness that spends this suite's coins fails its script: one is put
    // into the mempool as it is, as of now, so that it does not expire
    MineTo(WITNESS_HEIGHT - 1);
    CTxMemPool& pool{*m_node.mempool};
    const CMutableTransaction spend{WitnessSpend({m_coins[0]}, {Witness(100)})};
    const CMutableTransaction large{WitnessSpend({m_coins[1]}, {Witness(MAX_TX_WEIGHT)})};
    {
        LOCK2(::cs_main, pool.cs);
        TestMemPoolEntryHelper entry;
        entry.Time(Now<NodeSeconds>());
        pool.addUnchecked(entry.Fee(10'000).SpendsCoinbase(true).FromTx(spend));
    }

    // A package names a transaction that is in the mempool by a copy of it. One without the
    // witness, or with another, is not that transaction.
    CMutableTransaction child;
    child.vin.emplace_back(COutPoint{spend.GetHash(), 0});
    child.vout.emplace_back(spend.vout[0].nValue - 10'000, m_script);
    const auto as_parent{[&](const CMutableTransaction& copy) {
        LOCK(::cs_main);
        const Package package{MakeTransactionRef(copy), MakeTransactionRef(child)};
        const auto result{ProcessNewPackage(Chainman().ActiveChainstate(), pool, package, /*test_accept=*/false)};
        return result.m_tx_results.at(spend.GetHash());
    }};
    BOOST_CHECK(as_parent(spend).m_result_type == MempoolAcceptResult::ResultType::MEMPOOL_ENTRY);
    BOOST_CHECK(as_parent(Stripped(spend)).m_state.GetResult() == TxValidationResult::TX_WITNESS_STRIPPED);
    CMutableTransaction other{spend};
    other.vin[0].scriptWitness.stack = Witness(101);
    BOOST_CHECK(as_parent(other).m_state.GetResult() == TxValidationResult::TX_WITNESS_MUTATED);

    // The mempool is written with its witnesses, and read with no more bytes of them for a
    // transaction than the weight of one may be
    const fs::path path{m_args.GetDataDirNet() / "mempool_with_witnesses.dat"};
    BOOST_REQUIRE(node::DumpMempool(pool, path));
    {
        AutoFile file{fsbridge::fopen(path, "rb")};
        std::vector<unsigned char> bytes(fs::file_size(path));
        file.read(MakeWritableByteSpan(bytes));
        const valtype& item{spend.vin[0].scriptWitness.stack[0]};
        BOOST_CHECK(std::search(bytes.begin(), bytes.end(), item.begin(), item.end()) != bytes.end());
    }
    const auto load{[&] { return node::LoadMempool(pool, path, Chainman().ActiveChainstate(), {}); }};
    BOOST_CHECK(load());
    {
        LOCK2(::cs_main, pool.cs);
        TestMemPoolEntryHelper entry;
        entry.Time(Now<NodeSeconds>());
        pool.addUnchecked(entry.Fee(10'000).SpendsCoinbase(true).FromTx(large));
    }
    BOOST_REQUIRE(node::DumpMempool(pool, path));
    BOOST_CHECK(load());
    {
        LOCK2(::cs_main, pool.cs);
        TestMemPoolEntryHelper entry;
        entry.Time(Now<NodeSeconds>());
        pool.addUnchecked(
            entry.Fee(10'000).SpendsCoinbase(true).FromTx(WitnessSpend({m_coins[2]}, {Witness(MAX_TX_WEIGHT + 1)})));
    }
    BOOST_REQUIRE(node::DumpMempool(pool, path));
    BOOST_CHECK(!load());

    // A reorganisation to a tip for which witnesses are not active leaves no transaction with a
    // witness in the mempool, nor one that spends it, and leaves the others
    CMutableTransaction without_witness;
    without_witness.vin.emplace_back(m_coins[3].first);
    without_witness.vout.emplace_back(m_coins[3].second - 10'000, m_script);
    {
        LOCK2(::cs_main, pool.cs);
        TestMemPoolEntryHelper entry;
        entry.Time(Now<NodeSeconds>());
        pool.addUnchecked(entry.Fee(10'000).FromTx(child));
        pool.addUnchecked(entry.Fee(10'000).SpendsCoinbase(true).FromTx(without_witness));
    }
    BOOST_CHECK_EQUAL(pool.size(), 5U);
    BlockValidationState state;
    BOOST_REQUIRE(Chainman().ActiveChainstate().InvalidateBlock(state, const_cast<CBlockIndex*>(Tip())));
    BOOST_REQUIRE_EQUAL(Height(), WITNESS_HEIGHT - 2);
    BOOST_CHECK_EQUAL(pool.size(), 1U);
    BOOST_CHECK(pool.exists(without_witness.GetHash()));
}

BOOST_FIXTURE_TEST_CASE(a_transaction_with_a_witness_is_sent_to_a_peer_that_reads_it, WitnessChainSetup)
{
    // A transaction with a witness that spends this suite's coins fails its script: one is put
    // into the mempool as it is
    MineTo(WITNESS_HEIGHT - 1);
    const CMutableTransaction spend{WitnessSpend({m_coins[0]}, {Witness(100)})};
    const uint256 txid{spend.GetHash()};
    {
        LOCK2(::cs_main, m_node.mempool->cs);
        TestMemPoolEntryHelper entry;
        m_node.mempool->addUnchecked(entry.Fee(10'000).Time(Now<NodeSeconds>()).SpendsCoinbase(true).FromTx(spend));
    }
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    PeerManager& peerman{*m_node.peerman};
    LOCK(NetEventsInterface::g_msgproc_mutex);

    const auto connect{[&](NodeId id, int version) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        in_addr ip{};
        ip.s_addr = htonl(0x0a000001 + id);
        auto node{std::make_unique<CNode>(id, /*sock=*/nullptr, CAddress{CService{ip, 8333}, NODE_NETWORK},
                                          /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0, CAddress{}, std::string{},
                                          ConnectionType::INBOUND, /*inbound_onion=*/false)};
        connman.Handshake(*node, /*successfully_connected=*/true, /*remote_services=*/NODE_NETWORK,
                          /*local_services=*/ServiceFlags(NODE_NETWORK | NODE_BLOOM), version, /*relay_txs=*/true);
        return node;
    }};
    const auto receive{[&](CNode& node, const std::string& type,
                           const auto& message) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        std::atomic<bool> interrupt{false};
        DataStream payload;
        payload << message;
        connman.FlushSendBuffer(node);
        node.fPauseSend = false;
        peerman.ProcessMessage(node, type, payload, GetTime<std::chrono::microseconds>(), interrupt);
    }};
    //! What the node sent the peer of the type: the payloads of its messages
    const auto sent{[](CNode& node, const std::string& type) {
        LOCK(node.cs_vSend);
        std::vector<std::vector<unsigned char>> payloads;
        for (const CSerializedNetMsg& msg : node.vSendMsg) {
            if (msg.m_type == type) payloads.push_back(msg.data);
        }
        return payloads;
    }};
    const auto ask{[&](CNode& node, uint32_t type) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        receive(node, NetMsgType::GETDATA, std::vector<CInv>{CInv{type, txid}});
        return sent(node, NetMsgType::TX);
    }};
    const auto bytes{[](const auto& obj) {
        DataStream stream;
        stream << obj;
        return std::vector<unsigned char>{UCharCast(stream.data()), UCharCast(stream.data()) + stream.size()};
    }};
    const std::vector<std::vector<unsigned char>> whole{bytes(TX_WITH_WITNESS(spend))};
    const std::vector<std::vector<unsigned char>> stripped{bytes(TX_NO_WITNESS(spend))};
    BOOST_REQUIRE(whole != stripped);

    // A peer that reads witnesses is sent the transaction as it asks for it
    const auto reads{connect(1, WITNESS_VERSION)};
    BOOST_CHECK(ask(*reads, MSG_TX | MSG_WITNESS_FLAG) == whole);
    BOOST_CHECK(ask(*reads, MSG_TX) == stripped);
    // To a peer from before witnesses the transaction is not there, however it asks: it would
    // find a hash where it looks for a signature
    const auto before{connect(2, WITNESS_VERSION - 1)};
    for (const uint32_t type : {uint32_t{MSG_TX}, uint32_t{MSG_DSTX}}) {
        BOOST_CHECK(ask(*before, type).empty());
        BOOST_CHECK(sent(*before, NetMsgType::NOTFOUND) ==
                    (std::vector<std::vector<unsigned char>>{bytes(std::vector<CInv>{CInv{type, txid}})}));
    }
    // unless it has set a filter, as a client that checks no scripts does
    const auto filtering{connect(3, WITNESS_VERSION - 1)};
    receive(*filtering, NetMsgType::FILTERLOAD, CBloomFilter{10, 0.001, 0, BLOOM_UPDATE_NONE});
    BOOST_CHECK(ask(*filtering, MSG_TX) == stripped);

    // The transaction is announced to the peers that are sent it
    peerman.RelayTransaction(txid);
    SetMockTime(GetTime<std::chrono::seconds>() + 10min);
    const auto announced{[&](CNode& node) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        connman.FlushSendBuffer(node);
        peerman.SendMessages(&node);
        for (const auto& payload : sent(node, NetMsgType::INV)) {
            std::vector<CInv> invs;
            DataStream{payload} >> invs;
            if (std::ranges::any_of(invs, [&](const CInv& inv) { return inv.hash == txid; })) return true;
        }
        return false;
    }};
    BOOST_CHECK(announced(*reads));
    BOOST_CHECK(!announced(*before));
    // and named to them when they ask what the mempool holds
    const auto reads_too{connect(4, WITNESS_VERSION)};
    const auto before_too{connect(5, WITNESS_VERSION - 1)};
    for (const auto& node : {reads_too.get(), before_too.get()}) {
        BOOST_CHECK(!announced(*node));
        receive(*node, NetMsgType::MEMPOOL, Span<const unsigned char>{});
    }
    SetMockTime(GetTime<std::chrono::seconds>() + 10min);
    BOOST_CHECK(announced(*reads_too));
    BOOST_CHECK(!announced(*before_too));

    for (const auto& node : {reads.get(), before.get(), filtering.get(), reads_too.get(), before_too.get()}) {
        peerman.FinalizeNode(*node);
    }
}

BOOST_FIXTURE_TEST_CASE(block_assembly_keeps_the_limits_on_witnesses, WitnessChainSetup)
{
    auto [split, coins]{Split(m_coins[2], 43, m_script)};
    const CBlock funding{CreateAndProcessBlock({split}, m_script)};
    BOOST_REQUIRE(funding.GetHash() == Tip()->GetBlockHash());
    MineTo(WITNESS_HEIGHT - 2);

    const auto add{[&](const CMutableTransaction& tx, CAmount fee = 10'000) {
        LOCK2(::cs_main, m_node.mempool->cs);
        TestMemPoolEntryHelper entry;
        m_node.mempool->addUnchecked(entry.Fee(fee).FromTx(tx));
    }};
    // (a transaction with a witness fails for its script, so the block is not given the check a
    // new block is given)
    const auto assemble{[&](bool include_witnesses = true) {
        node::BlockAssembler::Options options;
        options.test_block_validity = false;
        options.include_witnesses = include_witnesses;
        return node::BlockAssembler{Chainman().ActiveChainstate(), m_node, m_node.mempool.get(), options}
            .CreateNewBlock(m_script)
            ->block;
    }};
    const auto has{[](const CBlock& block, const CMutableTransaction& tx) {
        return std::ranges::any_of(block.vtx, [&tx](const CTransactionRef& in) { return in->GetHash() == tx.GetHash(); });
    }};

    const CMutableTransaction with_witness{WitnessSpend({m_coins[0]}, {Witness(100)})};
    CMutableTransaction child;
    child.vin.emplace_back(COutPoint{with_witness.GetHash(), 0});
    child.vout.emplace_back(with_witness.vout[0].nValue - 10'000, m_script);
    // (its signature leaves the outputs free, so that it can pay the fee its entry says)
    CMutableTransaction plain{Filler(m_coins[1], 300)};
    plain.vout[0].nValue -= 10'000;
    for (const CMutableTransaction& tx : {with_witness, child, plain})
        add(tx);

    // Witnesses are not active for the next block: a transaction with one, which a
    // reorganisation can leave in the mempool, stays out with what spends it
    CBlock block{assemble()};
    BOOST_CHECK(has(block, plain));
    BOOST_CHECK(!has(block, with_witness) && !has(block, child));

    // They are for the block after it, where they go to whoever takes them
    MineTo(WITNESS_HEIGHT - 1);
    block = assemble();
    BOOST_CHECK(has(block, plain) && has(block, with_witness) && has(block, child));
    BOOST_CHECK_EQUAL(GetBlockWitnessSize(block), 102U);
    block = assemble(/*include_witnesses=*/false);
    BOOST_CHECK(has(block, plain));
    BOOST_CHECK(!has(block, with_witness) && !has(block, child));

    // The witnesses of a block add up to at most 4,000,000 bytes, each transaction's with the two
    // bytes that say it has any: a block is filled to the byte
    std::vector<CMutableTransaction> large;
    large.push_back(WitnessSpend({coins[0], coins[1]}, {Witness(60'000), Witness(59'876)}));
    for (size_t i{0}; i < 10; ++i) {
        const std::vector<Utxo> spent{coins.begin() + 2 + 4 * i, coins.begin() + 6 + 4 * i};
        large.push_back(WitnessSpend(spent, std::vector<std::vector<valtype>>(4, Witness(97'000))));
    }
    // (at a fee rate that block assembly takes; no block is mined from here on)
    for (const CMutableTransaction& tx : large)
        add(tx, COIN);
    block = assemble();
    BOOST_CHECK(std::ranges::all_of(large, [&](const CMutableTransaction& tx) { return has(block, tx); }));
    BOOST_CHECK_EQUAL(GetBlockWitnessSize(block), MAX_BLOCK_WITNESS_SIZE);
    // and takes no witness more: the transaction that pays least for its size stays out, with
    // what spends it
    const CMutableTransaction one_more{WitnessSpend({coins[42]}, {Witness(50)})};
    add(one_more, COIN);
    block = assemble();
    BOOST_CHECK(has(block, one_more));
    BOOST_CHECK(std::ranges::all_of(large, [&](const CMutableTransaction& tx) { return has(block, tx); }));
    BOOST_CHECK(!has(block, with_witness) && !has(block, child));
    BOOST_CHECK_EQUAL(GetBlockWitnessSize(block), MAX_BLOCK_WITNESS_SIZE - 102 + 52);
}

BOOST_FIXTURE_TEST_CASE(a_block_is_assembled_around_its_coinbase, WitnessChainSetup)
{
    MineTo(WITNESS_HEIGHT - 1);
    CTxMemPool& pool{*m_node.mempool};
    const auto assemble{[&](const CScript& script, node::BlockAssembler::Options options = {}) {
        return node::BlockAssembler{Chainman().ActiveChainstate(), m_node, &pool, options}.CreateNewBlock(script);
    }};
    const auto has{[](const CBlock& block, const CMutableTransaction& tx) {
        return std::ranges::any_of(block.vtx, [&tx](const CTransactionRef& in) { return in->GetHash() == tx.GetHash(); });
    }};
    const uint64_t limit{WITH_LOCK(::cs_main, return GetBlockSizeLimit(Tip(), Chainman().ActiveChainstate()))};
    // A coinbase of more bytes and signature operations than are set aside for one of any kind
    CScript large_script;
    for (int i{0}; i < 150; ++i)
        large_script << OP_CHECKSIG;
    large_script << valtype(5'000, 0x42) << OP_DROP;

    // More transactions than a block holds, of which those that pay most for their size are taken
    std::vector<CMutableTransaction> fillers;
    for (size_t i{0}; i < 23; ++i) {
        fillers.push_back(Filler(m_coins[i], 95'000));
        fillers.back().vout[0].nValue -= static_cast<CAmount>(100'000 * (23 - i));
        LOCK2(::cs_main, pool.cs);
        TestMemPoolEntryHelper entry;
        pool.addUnchecked(entry.Fee(static_cast<CAmount>(100'000 * (23 - i))).SpendsCoinbase(true).FromTx(fillers.back()));
    }

    // The block is within the block size limit with its header and its coinbase, which
    // CreateNewBlock() checks as a block that arrives is checked, and is no smaller for a
    // coinbase that is small
    const auto small{assemble(m_script)};
    BOOST_CHECK_LE(GetBlockVirtualSize(small->block), limit);
    BOOST_CHECK_GT(GetBlockVirtualSize(small->block) + 95'000, limit - 2'000);
    const size_t taken{small->block.vtx.size()};
    const auto large{assemble(large_script)};
    BOOST_CHECK_GT(::GetSerializeSize(*large->block.vtx[0]), 5'000U);
    BOOST_CHECK_LE(GetBlockVirtualSize(large->block), limit);
    BOOST_CHECK_GE(large->block.vtx.size() + 1, taken);

    // and within the size that the operator has set for it
    node::BlockAssembler::Options own;
    own.nBlockMaxSize = 3 * 95'000 + 3'000;
    own.block_max_size_set = true;
    for (const CScript& script : {m_script, large_script}) {
        const CBlock block{assemble(script, own)->block};
        BOOST_CHECK_LE(GetBlockVirtualSize(block), own.nBlockMaxSize);
        BOOST_CHECK_GT(GetBlockVirtualSize(block) + 95'000, own.nBlockMaxSize - 1'000);
    }

    // The payments of a superblock are in the coinbase when they are in it as the block is put
    // together. Where they were not when its part was taken, the transactions are chosen again
    std::vector<bool> triggered;
    size_t asked{0};
    m_superblock_status = [&](const CDeterministicMNList&, int) {
        SuperblockStatus status;
        status.state = SuperblockStatus::State::NotTriggered;
        if (triggered[std::min(asked++, triggered.size() - 1)]) {
            status.state = SuperblockStatus::State::Triggered;
            status.payments.assign(10, CTxOut{0, CScript{} << valtype(9'800, 0x42) << OP_DROP});
        }
        return status;
    };
    triggered = {false, true};
    const auto paid{assemble(m_script)};
    BOOST_CHECK_GT(asked, 2U);
    BOOST_CHECK_EQUAL(paid->voutSuperblockPayments.size(), 10U);
    BOOST_CHECK_GT(::GetSerializeSize(*paid->block.vtx[0]), 98'000U);
    BOOST_CHECK_LE(GetBlockVirtualSize(paid->block), limit);
    BOOST_CHECK_LT(paid->block.vtx.size(), taken);
    // and where they were and are no longer, the coinbase is without them
    triggered = {true, false};
    asked = 0;
    const auto unpaid{assemble(m_script)};
    BOOST_CHECK(unpaid->voutSuperblockPayments.empty());
    BOOST_CHECK_EQUAL(unpaid->block.vtx[0]->vout.size(), small->block.vtx[0]->vout.size());
    m_superblock_status = nullptr;

    // A transaction is taken while the signature operations of the block stay below the limit
    // with those of the coinbase. The mempool counts those of a witness for a transaction.
    {
        LOCK2(::cs_main, pool.cs);
        for (const CMutableTransaction& filler : fillers)
            pool.removeRecursive(CTransaction{filler}, MemPoolRemovalReason::CONFLICT);
    }
    const auto sigop_limit{static_cast<unsigned int>(Consensus::BlockSigOpsLimit(limit))};
    const unsigned int coinbase_sigops{GetLegacySigOpCount(*large->block.vtx[0])};
    BOOST_REQUIRE_GT(coinbase_sigops, 100U);
    node::BlockAssembler::Options unchecked;
    unchecked.test_block_validity = false;
    const auto with_sigops{[&](size_t first_coin, unsigned int sigops) {
        std::vector<std::vector<valtype>> stacks;
        std::vector<Utxo> coins;
        unsigned int counted{0};
        while (counted < sigops) {
            // one for each check in the leaf of a witness, and one for every 400 bytes of it
            unsigned int checks{std::min<unsigned int>(sigops - counted, MAX_WITNESS_ITEM_SIZE)};
            CScriptWitness witness;
            do {
                witness.stack = {valtype(checks, OP_CHECKSIG), valtype{0xd1}};
            } while (GetWitnessSigOpCount(witness) > sigops - counted && checks-- > 0);
            counted += GetWitnessSigOpCount(witness);
            stacks.push_back(witness.stack);
            coins.push_back(m_coins[first_coin + coins.size()]);
        }
        BOOST_REQUIRE_EQUAL(counted, sigops);
        const CMutableTransaction tx{WitnessSpend(coins, stacks)};
        LOCK2(::cs_main, pool.cs);
        TestMemPoolEntryHelper entry;
        pool.addUnchecked(entry.Fee(COIN).SigOps(counted).FromTx(tx));
        return tx;
    }};
    const CMutableTransaction fits{with_sigops(0, sigop_limit - coinbase_sigops - 1)};
    BOOST_CHECK(has(assemble(large_script, unchecked)->block, fits));
    {
        LOCK2(::cs_main, pool.cs);
        pool.removeRecursive(CTransaction{fits}, MemPoolRemovalReason::CONFLICT);
    }
    const CMutableTransaction one_more{with_sigops(8, sigop_limit - coinbase_sigops)};
    BOOST_CHECK(!has(assemble(large_script, unchecked)->block, one_more));
    BOOST_CHECK(has(assemble(m_script, unchecked)->block, one_more));
    {
        LOCK2(::cs_main, pool.cs);
        pool.removeRecursive(CTransaction{one_more}, MemPoolRemovalReason::CONFLICT);
    }

    // The size that the operator has set is a virtual size: a transaction with a witness and one
    // that spends it are taken together while their virtual sizes fit
    const CBlock empty{assemble(m_script, unchecked)->block};
    BOOST_REQUIRE_LT(::GetSerializeSize(CBlockHeader{}) + 5 + ::GetSerializeSize(*empty.vtx[0]), 1'000U);
    // (1,000 bytes are set aside for the header and a coinbase of this size)
    uint64_t taken_before{1'000};
    for (size_t i{1}; i < empty.vtx.size(); ++i)
        taken_before += empty.vtx[i]->GetTotalSize();
    const CMutableTransaction parent{WitnessSpend({m_coins[16]}, {Witness(20'000)})};
    CMutableTransaction child{Filler({COutPoint{parent.GetHash(), 0}, parent.vout[0].nValue}, 1'000)};
    child.vout[0].nValue -= COIN;
    uint64_t package_size{0};
    {
        LOCK2(::cs_main, pool.cs);
        TestMemPoolEntryHelper entry;
        pool.addUnchecked(entry.Fee(0).FromTx(parent));
        pool.addUnchecked(entry.Fee(COIN).FromTx(child));
        package_size = pool.GetIter(child.GetHash()).value()->GetSizeWithAncestors();
    }
    BOOST_CHECK_EQUAL(package_size, GetVirtualTransactionSize(CTransaction{parent}) + 1'000);
    BOOST_CHECK_LT(package_size, ::GetSerializeSize(TX_WITH_WITNESS(parent)));
    node::BlockAssembler::Options room{unchecked};
    room.block_max_size_set = true;
    room.nBlockMaxSize = taken_before + package_size + 1;
    CBlock block{assemble(m_script, room)->block};
    BOOST_CHECK(has(block, parent) && has(block, child));
    room.nBlockMaxSize = taken_before + package_size;
    block = assemble(m_script, room)->block;
    BOOST_CHECK(!has(block, parent) && !has(block, child));
}

//! Hands out the blocks of the node's own Mining interface, with a transaction with a witness
//! added for a client that takes them, and counts how often it is asked for one
class WitnessTemplates : public interfaces::Mining
{
public:
    WitnessTemplates(interfaces::Mining& mining, const CMutableTransaction& with_witness) :
        m_mining{mining},
        m_with_witness{MakeTransactionRef(with_witness)}
    {
    }

    bool isTestChain() override { return m_mining.isTestChain(); }
    bool isInitialBlockDownload() override { return m_mining.isInitialBlockDownload(); }
    std::optional<uint256> getTipHash() override { return m_mining.getTipHash(); }
    std::unique_ptr<node::CBlockTemplate> createNewBlock(const CScript& script_pub_key, bool use_mempool,
                                                         bool include_witnesses) override
    {
        ++m_created[include_witnesses];
        auto block_template{m_mining.createNewBlock(script_pub_key, use_mempool, include_witnesses)};
        if (include_witnesses) {
            block_template->block.vtx.push_back(m_with_witness);
            block_template->vTxFees.push_back(10'000);
            block_template->vTxSigOps.push_back(1);
        }
        return block_template;
    }
    bool processNewBlock(const std::shared_ptr<const CBlock>& block, bool* new_block) override
    {
        return m_mining.processNewBlock(block, new_block);
    }
    unsigned int getTransactionsUpdated() override { return m_mining.getTransactionsUpdated(); }
    bool testBlockValidity(const CBlock& block, bool check_merkle_root, BlockValidationState& state) override
    {
        return m_mining.testBlockValidity(block, check_merkle_root, state);
    }
    node::NodeContext* context() override { return m_mining.context(); }

    interfaces::Mining& m_mining;
    const CTransactionRef m_with_witness;
    //! How many blocks were asked for without and with transactions with witnesses
    std::array<int, 2> m_created{};
};

BOOST_FIXTURE_TEST_CASE(a_template_has_witnesses_for_a_client_that_names_the_rule, WitnessChainSetup)
{
    // A transaction with a witness that spends this suite's coins fails its script, so no block
    // that the node assembles has one: the block that getblocktemplate writes out is handed to
    // it. (The RPC keeps its blocks for as long as the process runs: no other case of this suite
    // asks it for one.)
    MineTo(WITNESS_HEIGHT - 1);
    const CMutableTransaction with_witness{WitnessSpend({m_coins[0]}, {Witness(100)})};
    const std::unique_ptr<interfaces::Mining> mining{interfaces::MakeMining(m_node)};
    m_node.mining = std::make_unique<WitnessTemplates>(*mining, with_witness);
    const auto& templates{static_cast<const WitnessTemplates&>(*m_node.mining)};

    const auto get_template{[&](bool names_rule) {
        UniValue rules{UniValue::VARR};
        if (names_rule) rules.push_back("pqai2");
        UniValue request_object{UniValue::VOBJ};
        request_object.pushKV("rules", rules);
        UniValue params{UniValue::VARR};
        params.push_back(request_object);
        JSONRPCRequest request;
        request.context = CoreContext{m_node};
        request.strMethod = "getblocktemplate";
        request.params = params;
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        return tableRPC.execute(request);
    }};
    const auto has_rule{[](const UniValue& block_template, const std::string& rule) {
        const std::vector<UniValue>& rules{block_template["rules"].getValues()};
        return std::ranges::any_of(rules, [&rule](const UniValue& named) { return named.get_str() == rule; });
    }};

    // A client that names the rule is given the transaction with its witness, in a template that
    // no client can use without knowing the rule
    UniValue with{get_template(/*names_rule=*/true)};
    const UniValue& entry{with["transactions"][with["transactions"].size() - 1]};
    BOOST_CHECK_EQUAL(entry["hash"].get_str(), with_witness.GetHash().GetHex());
    BOOST_CHECK_EQUAL(entry["data"].get_str(), HexStr(DataStream{} << TX_WITH_WITNESS(with_witness)));
    BOOST_CHECK(has_rule(with, "!pqai2") && !has_rule(with, "pqai2"));
    // One that does not is given a block without any, and is told of the rule as of others
    UniValue without{get_template(/*names_rule=*/false)};
    for (size_t i{0}; i < without["transactions"].size(); ++i) {
        BOOST_CHECK(without["transactions"][i]["hash"].get_str() != with_witness.GetHash().GetHex());
    }
    BOOST_CHECK(has_rule(without, "pqai2") && !has_rule(without, "!pqai2"));
    BOOST_CHECK(templates.m_created == (std::array<int, 2>{1, 1}));

    // Each kind of client has its block: neither makes the node assemble the other's again
    for (int i{0}; i < 3; ++i) {
        with = get_template(/*names_rule=*/true);
        BOOST_CHECK(has_rule(with, "!pqai2"));
        without = get_template(/*names_rule=*/false);
        BOOST_CHECK(has_rule(without, "pqai2"));
    }
    BOOST_CHECK(templates.m_created == (std::array<int, 2>{1, 1}));
    m_node.mining.reset();
}

BOOST_FIXTURE_TEST_CASE(an_orphan_counts_with_its_witnesses, WitnessChainSetup)
{
    constexpr size_t WITNESS_SIZE{25'000};
    CMutableTransaction orphan{WitnessSpend({{COutPoint{uint256::ONE, 0}, COIN}}, {Witness(WITNESS_SIZE)})};
    TxOrphanage orphanage;
    FastRandomContext rng{/*fDeterministic=*/true};
    BOOST_REQUIRE(orphanage.AddTx(MakeTransactionRef(orphan), /*peer=*/0));
    orphanage.LimitOrphans(WITNESS_SIZE + ::GetSerializeSize(TX_NO_WITNESS(orphan)) + 1000, rng);
    BOOST_CHECK_EQUAL(orphanage.Size(), 1U);
    orphanage.LimitOrphans(WITNESS_SIZE, rng);
    BOOST_CHECK_EQUAL(orphanage.Size(), 0U);

    // and for the memory it takes, where its witness takes more of that than bytes
    orphan = WitnessSpend({{COutPoint{uint256::ONE, 0}, COIN}}, {std::vector<valtype>(MAX_STACK_SIZE, valtype{1})});
    BOOST_REQUIRE(orphanage.AddTx(MakeTransactionRef(orphan), /*peer=*/0));
    orphanage.LimitOrphans(10 * ::GetSerializeSize(TX_WITH_WITNESS(orphan)), rng);
    BOOST_CHECK_EQUAL(orphanage.Size(), 0U);
    // with its payload
    orphan.nVersion = 3;
    orphan.nType = TRANSACTION_ASSET_LOCK;
    orphan.vExtraPayload.assign(10'000, 0);
    const size_t memory{RecursiveDynamicUsage(CTransaction{orphan}) + memusage::DynamicUsage(orphan.vExtraPayload)};
    BOOST_REQUIRE_GT(memory - orphan.vExtraPayload.size(), ::GetSerializeSize(TX_WITH_WITNESS(orphan)));
    BOOST_REQUIRE(orphanage.AddTx(MakeTransactionRef(orphan), /*peer=*/0));
    orphanage.LimitOrphans(memory, rng);
    BOOST_CHECK_EQUAL(orphanage.Size(), 1U);
    orphanage.LimitOrphans(memory - 1, rng);
    BOOST_CHECK_EQUAL(orphanage.Size(), 0U);

    // An orphan may be as large as a transaction with witnesses may be, and no larger
    const std::vector<Utxo> coins(5, Utxo{COutPoint{uint256::ONE, 0}, COIN});
    CMutableTransaction large{WitnessSpend(coins, std::vector<std::vector<valtype>>(5, Witness(WITNESS_SIZE)))};
    BOOST_REQUIRE_GT(::GetSerializeSize(TX_WITH_WITNESS(large)), MAX_STANDARD_TX_SIZE);
    BOOST_CHECK(orphanage.AddTx(MakeTransactionRef(large), /*peer=*/0));
    const std::vector<Utxo> more(20, Utxo{COutPoint{uint256::ONE, 0}, COIN});
    large = WitnessSpend(more, std::vector<std::vector<valtype>>(20, Witness(WITNESS_SIZE)));
    BOOST_REQUIRE_GT(GetTransactionWeight(CTransaction{large}), MAX_TX_WEIGHT);
    BOOST_CHECK(!orphanage.AddTx(MakeTransactionRef(large), /*peer=*/0));
}

BOOST_FIXTURE_TEST_CASE(relay_policy_for_inputs_with_witnesses, WitnessChainSetup)
{
    // (to an output that is standard: the coins of the fixture are P2PK)
    const auto reason{[&](CMutableTransaction tx) {
        tx.vout[0].scriptPubKey = GetScriptForDestination(PKHash{coinbaseKey.GetPubKey()});
        std::string why;
        return IsStandardTx(CTransaction{tx}, MAX_OP_RETURN_RELAY, /*permit_bare_multisig=*/true,
                            CFeeRate{DUST_RELAY_TX_FEE}, why)
                   ? std::string{}
                   : why;
    }};
    // An input that has a witness commits to it where a signature goes. Without the witness
    // that is no script of pushes.
    const CMutableTransaction spend{WitnessSpend({m_coins[0]}, {Witness(MAX_STANDARD_WITNESS_SIZE)})};
    BOOST_CHECK_EQUAL(reason(spend), "");
    BOOST_CHECK_EQUAL(reason(Stripped(spend)), "scriptsig-not-pushonly");
    BOOST_CHECK_EQUAL(reason(WitnessSpend({m_coins[0]}, {Witness(MAX_STANDARD_WITNESS_SIZE + 1)})), "witness-size");

    // Sizes for fees and limits are virtual sizes: a byte of witness counts a quarter
    const CTransaction tx{spend};
    const int64_t base{static_cast<int64_t>(::GetSerializeSize(TX_NO_WITNESS(tx)))};
    const int64_t total{static_cast<int64_t>(::GetSerializeSize(TX_WITH_WITNESS(tx)))};
    BOOST_REQUIRE_GT(total, base + MAX_STANDARD_WITNESS_SIZE);
    BOOST_CHECK_EQUAL(GetVirtualTransactionSize(tx), (3 * base + total + 3) / 4);
    BOOST_CHECK_EQUAL(GetVirtualTransactionSize(CTransaction{Stripped(spend)}), base);
    const CTxMemPoolEntry entry{MakeTransactionRef(spend),
                                /*fee=*/10'000,
                                /*time=*/0,
                                /*entry_height=*/1,
                                /*entry_sequence=*/0,
                                /*spends_coinbase=*/false,
                                /*sigops_count=*/0,
                                LockPoints{}};
    BOOST_CHECK_EQUAL(entry.GetTxSize(), GetVirtualTransactionSize(tx));
}

BOOST_FIXTURE_TEST_CASE(another_copy_of_a_stored_block_is_not_connected, WitnessChainSetup)
{
    MineTo(WITNESS_HEIGHT - 2);
    // A valid block that the node has stored and not connected yet
    const CMutableTransaction payment{Split(m_coins[0], 2, m_script).first};
    const CBlock block{Block({payment})};
    {
        LOCK(::cs_main);
        BlockValidationState state;
        bool stored{false};
        BOOST_REQUIRE(Chainman().AcceptBlock(std::make_shared<const CBlock>(block), state, nullptr, /*fRequested=*/true,
                                             nullptr, &stored));
        BOOST_REQUIRE(stored);
    }
    BOOST_REQUIRE(Tip()->GetBlockHash() != block.GetHash());

    // It is given a copy with a witness that is not the block's. What it connects is what it stored
    CMutableTransaction with_witness{payment};
    with_witness.vin[0].scriptWitness.stack = Witness(100);
    const Outcome outcome{Process(WithCopy(block, with_witness))};
    BOOST_CHECK(outcome.stored && !outcome.failed);
    BOOST_CHECK(Tip()->GetBlockHash() == block.GetHash());
}

BOOST_FIXTURE_TEST_CASE(limits_of_a_block_with_witnesses, WitnessChainSetup)
{
    // Coins for inputs with witnesses, and outputs that a witness counts for
    const CScript merkle_root_output{CScript{} << OP_2 << valtype(32, 7)};
    MineTo(WITNESS_HEIGHT - 1);
    auto [plain_tx, plain]{Split(m_coins[0], 64, m_script)};
    auto [root_tx, roots]{Split(m_coins[1], 3, merkle_root_output)};
    const CBlock funding{CreateAndProcessBlock({plain_tx, root_tx}, m_script)};
    BOOST_REQUIRE(funding.GetHash() == Tip()->GetBlockHash());

    const uint64_t limit{WITH_LOCK(::cs_main, return GetBlockSizeLimit(Tip(), Chainman().ActiveChainstate()))};
    const BlockCostLimits limits{BlockCostLimitsForSize(limit)};
    BOOST_REQUIRE_EQUAL(limit, 2'000'000U);
    BOOST_REQUIRE_EQUAL(limits.max_witness_size, 4'000'000U);

    // 14 transactions of three inputs with large witnesses. The last witness is cut to make the
    // witnesses of the block add up to `witness_size`, which counts two bytes more for each
    // transaction: its marker and its flag
    constexpr size_t TXS{14}, INPUTS{3};
    constexpr uint64_t EACH{96'000};
    const auto witness_txs{[&](uint64_t witness_size) {
        std::vector<CMutableTransaction> txs;
        for (size_t i{0}; i < TXS; ++i) {
            std::vector<std::vector<valtype>> stacks;
            for (size_t j{0}; j < INPUTS; ++j) {
                const bool last{i == TXS - 1 && j == INPUTS - 1};
                stacks.push_back(Witness(last ? witness_size - 2 * TXS - (TXS * INPUTS - 1) * EACH : EACH));
            }
            txs.push_back(WitnessSpend({plain[3 * i], plain[3 * i + 1], plain[3 * i + 2]}, stacks));
            BOOST_REQUIRE_LE(GetTransactionWeight(CTransaction{txs.back()}), MAX_TX_WEIGHT);
        }
        return txs;
    }};
    //! Fillers that bring the block with `txs` to `weight`
    const auto fill_to{[&](std::vector<CMutableTransaction> txs, uint64_t weight) {
        const uint64_t without{static_cast<uint64_t>(GetBlockWeight(Block(txs)))};
        BOOST_REQUIRE_EQUAL((weight - without) % WITNESS_SCALE_FACTOR, 0U);
        uint64_t left{(weight - without) / WITNESS_SCALE_FACTOR};
        for (size_t i{0}; left > 0; ++i) {
            const uint64_t size{left <= 99'000 ? left : std::min<uint64_t>(99'000, left - 1'000)};
            txs.push_back(Filler(plain[TXS * INPUTS + i], size));
            left -= size;
        }
        return txs;
    }};

    const std::vector<CMutableTransaction> heavy{witness_txs(limits.max_witness_size)};
    {
        // A block at both limits: as many bytes as a block of this size limit can have
        const CBlock full{Block(fill_to(heavy, limits.max_weight))};
        BOOST_CHECK_EQUAL(GetBlockWitnessSize(full), limits.max_witness_size);
        BOOST_CHECK_EQUAL(static_cast<uint64_t>(GetBlockWeight(full)), limits.max_weight);
        BOOST_CHECK_EQUAL(GetBlockVirtualSize(full), limit);
        BOOST_CHECK_EQUAL(::GetSerializeSize(TX_WITH_WITNESS(full)), MaxBlockSerializedSize(limit));
        BOOST_CHECK_EQUAL(Validity(full), SCRIPT_FAILURE);

        // Its coinbase counts the virtual size of each transaction, which is not what all of them
        // weigh together, nor their bytes
        uint64_t counted{0}, weight{0}, bytes{0};
        for (size_t i{1}; i < full.vtx.size(); ++i) {
            const uint64_t tx_weight{3 * ::GetSerializeSize(TX_NO_WITNESS(*full.vtx[i])) +
                                     ::GetSerializeSize(TX_WITH_WITNESS(*full.vtx[i]))};
            counted += (tx_weight + 3) / 4;
            weight += tx_weight;
            bytes += ::GetSerializeSize(TX_WITH_WITNESS(*full.vtx[i]));
        }
        BOOST_CHECK_EQUAL(GetTxPayload<CCbTx>(*full.vtx[0])->blockSizeCounted, counted);
        BOOST_REQUIRE_NE((weight + 3) / 4, counted);
        for (const uint64_t wrong : {(weight + 3) / 4, bytes}) {
            CBlock block{full};
            SetCbTx(block, [wrong](CCbTx& cbtx) { cbtx.blockSizeCounted = static_cast<uint32_t>(wrong); });
            BOOST_CHECK_EQUAL(Validity(block), "bad-cbtx-blocksize-counted");
        }

        // It is stored whole
        const Outcome outcome{Process(full)};
        BOOST_CHECK_EQUAL(outcome.reason, SCRIPT_FAILURE);
        BOOST_CHECK(outcome.stored);
        CBlock read;
        BOOST_REQUIRE(Chainman().m_blockman.ReadBlockFromDisk(read, *Index(full.GetHash())));
        BOOST_CHECK_EQUAL(::GetSerializeSize(TX_WITH_WITNESS(read)), MaxBlockSerializedSize(limit));
    }
    {
        // One unit of weight more, which a byte of witness is: over the size limit. When the block
        // arrives it is held to the ceiling, so this is found when it is connected.
        CBlock over{Block(fill_to(witness_txs(limits.max_witness_size - 3), limits.max_weight - 3))};
        BOOST_CHECK_EQUAL(GetBlockVirtualSize(over), limit);
        BOOST_CHECK_EQUAL(Validity(over), SCRIPT_FAILURE);
        over = Block(fill_to(witness_txs(limits.max_witness_size - 3), limits.max_weight + 1));
        BOOST_CHECK_EQUAL(GetBlockVirtualSize(over), limit + 1);
        BOOST_CHECK_EQUAL(Validity(over), "bad-blk-length");
        const Outcome outcome{Process(over)};
        BOOST_CHECK_EQUAL(outcome.reason, "bad-blk-length");
        BOOST_CHECK(outcome.stored && outcome.failed);
    }
    {
        // One byte of witness more than the witnesses of a block may have, in a block that is
        // otherwise small: refused when it arrives
        const CBlock block{Block(witness_txs(limits.max_witness_size + 1))};
        BOOST_CHECK_LT(GetBlockVirtualSize(block), limit);
        BOOST_CHECK_EQUAL(Validity(block), "bad-blk-witness-length");
        const Outcome outcome{Process(block)};
        BOOST_CHECK(outcome.result == BlockValidationResult::BLOCK_CONSENSUS);
        BOOST_CHECK(!outcome.stored && outcome.failed);
        BOOST_CHECK_EQUAL(Validity(Block(heavy)), SCRIPT_FAILURE);
    }

    // The witnesses of inputs that spend OP_2 <32 bytes> count against the signature operations
    // of the block, those of other inputs do not
    const uint64_t max_sigops{Consensus::BlockSigOpsLimit(limit)};
    const auto sigop_block{[&](const std::vector<Utxo>& coins, unsigned int last_leaf_checks) {
        std::vector<std::vector<valtype>> stacks;
        for (size_t i{0}; i < 3; ++i)
            stacks.push_back(Witness(16'400, valtype(i < 2 ? 16'000 : last_leaf_checks, OP_CHECKSIG)));
        return Block({WitnessSpend(coins, stacks)});
    }};
    const CBlock probe{sigop_block({roots[0], roots[1], roots[2]}, 0)};
    unsigned int legacy{0};
    for (const auto& tx : probe.vtx)
        legacy += GetLegacySigOpCount(*tx);
    // Each of the three witnesses counts 16,400 / 400 for its size
    const unsigned int room{static_cast<unsigned int>(max_sigops) - legacy - 2 * 16'000 - 3 * 41};
    BOOST_REQUIRE_LT(room, 16'000U);
    BOOST_CHECK_EQUAL(Validity(sigop_block({roots[0], roots[1], roots[2]}, room)), SCRIPT_FAILURE);
    BOOST_CHECK_EQUAL(Validity(sigop_block({roots[0], roots[1], roots[2]}, room + 1)), "bad-blk-sigops");
    BOOST_CHECK_EQUAL(Validity(sigop_block({roots[0], roots[1], plain[63]}, room + 1)), SCRIPT_FAILURE);
}

//! With spends of post-quantum outputs a block at both limits is valid: as many bytes as a block of
//! its size limit can have, with witnesses at their cap. It is connected, and the block after it
//! is held to the limit that follows a full block.
BOOST_FIXTURE_TEST_CASE(a_block_of_valid_spends_at_both_limits, WitnessChainSetup)
{
    // A valid witness of a given size: a leaf that drops every item of its initial stack, in items
    // of the size a leaf takes
    const auto leaf_dropping{[](size_t items) {
        CScript leaf;
        for (size_t i{0}; i < items; ++i)
            leaf << OP_DROP;
        leaf << OP_1;
        return valtype{leaf.begin(), leaf.end()};
    }};
    const auto valid_witness{[&](size_t size) {
        for (size_t items{0};;) {
            std::vector<valtype> stack{Witness(size, leaf_dropping(items), MAX_LEAF_STACK_ELEMENT_SIZE)};
            if (stack.size() - 2 == items) return stack;
            items = stack.size() - 2;
        }
    }};
    const auto output_for{[&](const std::vector<valtype>& stack) {
        return CScript{} << OP_2 << ToByteVector(ComputeTapleafHash(PQ_LEAF_VERSION, stack[stack.size() - 2]));
    }};

    MineTo(WITNESS_HEIGHT - 1);
    const uint64_t limit{WITH_LOCK(::cs_main, return GetBlockSizeLimit(Tip(), Chainman().ActiveChainstate()))};
    const BlockCostLimits limits{BlockCostLimitsForSize(limit)};

    // 14 transactions of three inputs whose witnesses come to the witness cap with the marker and
    // flag of each transaction, as in the block of limits_of_a_block_with_witnesses
    constexpr size_t TXS{14}, INPUTS{3};
    constexpr uint64_t EACH{96'000};
    std::vector<std::vector<valtype>> stacks;
    for (size_t i{0}; i < TXS * INPUTS; ++i) {
        const bool last{i == TXS * INPUTS - 1};
        stacks.push_back(valid_witness(last ? limits.max_witness_size - 2 * TXS - (TXS * INPUTS - 1) * EACH : EACH));
    }
    CMutableTransaction funding;
    funding.vin.emplace_back(m_coins[0].first);
    const CAmount each{m_coins[0].second / static_cast<CAmount>(stacks.size() + 1)};
    for (const auto& stack : stacks)
        funding.vout.emplace_back(each, output_for(stack));
    SignatureData sig_data;
    BOOST_REQUIRE(SignSignature(m_keystore, m_script, funding, 0, m_coins[0].second, SIGHASH_ALL, sig_data));
    auto [plain_tx, plain]{Split(m_coins[1], 40, m_script)};
    const CBlock funded{CreateAndProcessBlock({funding, plain_tx}, m_script)};
    BOOST_REQUIRE(funded.GetHash() == Tip()->GetBlockHash());
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return GetBlockSizeLimit(Tip(), Chainman().ActiveChainstate())), limit);

    std::vector<CMutableTransaction> txs;
    for (size_t i{0}; i < TXS; ++i) {
        std::vector<Utxo> coins;
        std::vector<std::vector<valtype>> tx_stacks;
        for (size_t j{0}; j < INPUTS; ++j) {
            coins.emplace_back(COutPoint{funding.GetHash(), static_cast<uint32_t>(INPUTS * i + j)}, each);
            tx_stacks.push_back(stacks[INPUTS * i + j]);
        }
        txs.push_back(WitnessSpend(coins, tx_stacks));
    }
    // Fillers to the weight limit
    uint64_t left{(limits.max_weight - static_cast<uint64_t>(GetBlockWeight(Block(txs)))) / WITNESS_SCALE_FACTOR};
    BOOST_REQUIRE_EQUAL((limits.max_weight - static_cast<uint64_t>(GetBlockWeight(Block(txs)))) % WITNESS_SCALE_FACTOR, 0U);
    for (size_t i{0}; left > 0; ++i) {
        const uint64_t size{left <= 99'000 ? left : std::min<uint64_t>(99'000, left - 1'000)};
        txs.push_back(Filler(plain[i], size));
        left -= size;
    }

    const CBlock full{Block(txs)};
    BOOST_CHECK_EQUAL(GetBlockWitnessSize(full), limits.max_witness_size);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(GetBlockWeight(full)), limits.max_weight);
    BOOST_CHECK_EQUAL(GetBlockVirtualSize(full), limit);
    BOOST_CHECK_EQUAL(::GetSerializeSize(TX_WITH_WITNESS(full)), MaxBlockSerializedSize(limit));
    BOOST_CHECK_EQUAL(Validity(full), "");
    BOOST_CHECK_EQUAL(Process(full).reason, "");
    BOOST_REQUIRE(Tip()->GetBlockHash() == full.GetHash());

    // The coinbase counts the virtual sizes of the other transactions, and the limit of the next
    // block follows from that count
    const auto cbtx{GetTxPayload<CCbTx>(*full.vtx[0])};
    BOOST_REQUIRE(cbtx.has_value());
    uint64_t counted{0};
    for (size_t i{1}; i < full.vtx.size(); ++i)
        counted += WeightToVirtualSize(GetTransactionWeight(*full.vtx[i]));
    BOOST_CHECK_EQUAL(cbtx->blockSizeCounted, counted);
    const Consensus::AdaptiveBlockSizeParams& params{Chainman().GetConsensus().adaptive_blocksize};
    const Consensus::BlockSizeState next{Consensus::NextBlockSizeState(params, {cbtx->blockSizeControl, cbtx->blockSizeBuffer},
                                                                       cbtx->blockSizeCounted)};
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return GetBlockSizeLimit(Tip(), Chainman().ActiveChainstate())),
                      Consensus::BlockSizeLimit(next));
    const CBlock child{CreateAndProcessBlock({}, m_script)};
    BOOST_REQUIRE(Tip()->GetBlockHash() == child.GetHash());
    const auto child_cbtx{GetTxPayload<CCbTx>(*child.vtx[0])};
    BOOST_REQUIRE(child_cbtx.has_value());
    BOOST_CHECK((Consensus::BlockSizeState{child_cbtx->blockSizeControl, child_cbtx->blockSizeBuffer} == next));
}

//! The size a coinbase counts is the sum of the virtual sizes of the transactions, each rounded
//! up, and the virtual size of the block is rounded once: a block within its limit can count more
//! than the limit. The state after it is that after a full block, and the next block is mined and
//! connected.
BOOST_FIXTURE_TEST_CASE(a_block_that_counts_more_than_its_limit, WitnessChainSetup)
{
    MineTo(WITNESS_HEIGHT - 1);
    constexpr size_t TXS{1'200};
    const auto [split_tx, coins]{Split(m_coins[0], TXS + 25, m_script)};
    const CBlock funding{CreateAndProcessBlock({split_tx}, m_script)};
    const CBlockIndex* const tip{Tip()};
    BOOST_REQUIRE(funding.GetHash() == tip->GetBlockHash());
    const uint64_t limit{WITH_LOCK(::cs_main, return GetBlockSizeLimit(tip, Chainman().ActiveChainstate()))};

    // A witness of 7 bytes and the transaction's marker and flag weigh 9: 2.25 bytes of virtual
    // size, counted as 3
    std::vector<CMutableTransaction> txs;
    for (size_t i{0}; i < TXS; ++i)
        txs.push_back(WitnessSpend({coins[i]}, {Witness(7)}));
    const uint64_t weight{static_cast<uint64_t>(GetBlockWeight(Block(txs)))};
    BOOST_REQUIRE_EQUAL(weight % WITNESS_SCALE_FACTOR, 0U);
    for (uint64_t left{limit - weight / WITNESS_SCALE_FACTOR}, i{TXS}; left > 0; ++i) {
        const uint64_t size{left <= 99'000 ? left : std::min<uint64_t>(99'000, left - 1'000)};
        txs.push_back(Filler(coins[i], size));
        left -= size;
    }
    const CBlock block{Block(txs)};
    BOOST_REQUIRE_EQUAL(GetBlockVirtualSize(block), limit);
    const auto cbtx{GetTxPayload<CCbTx>(*block.vtx[0])};
    BOOST_REQUIRE(cbtx.has_value());
    BOOST_CHECK_GT(cbtx->blockSizeCounted, limit);
    // Its size passes; what it fails is the scripts of its inputs
    BOOST_CHECK_EQUAL(Validity(block), SCRIPT_FAILURE);

    // So it cannot be connected until a witness spend can be valid. The block after it is held to
    // what its coinbase commits to, with which the tip is seeded here in its place.
    const Consensus::AdaptiveBlockSizeParams& params{Chainman().GetConsensus().adaptive_blocksize};
    const Consensus::BlockSizeState state{cbtx->blockSizeControl, cbtx->blockSizeBuffer};
    const Consensus::BlockSizeState next{Consensus::NextBlockSizeState(params, state, cbtx->blockSizeCounted)};
    BOOST_CHECK(next == Consensus::NextBlockSizeState(params, state, limit));
    CBlock child{Block({})};
    SetCbTx(child, [&next](CCbTx& payload) {
        payload.blockSizeControl = next.control;
        payload.blockSizeBuffer = next.buffer;
    });
    {
        LOCK(::cs_main);
        EvoChainState& evo{Chainman().ActiveEvo()};
        auto tx{evo.evodb->BeginTransaction()};
        BOOST_REQUIRE(evo.special_tx->SeedBaseCoinbase(tip, *block.vtx[0]));
        tx->Commit();
        BOOST_REQUIRE(evo.evodb->CommitRootTransaction());
    }
    // The node's miner builds on it with that state, and a block with it is connected
    const auto mined_state{[&] {
        const CBlock mined{Block({})};
        const auto payload{GetTxPayload<CCbTx>(*mined.vtx[0])};
        BOOST_REQUIRE(payload.has_value());
        return Consensus::BlockSizeState{payload->blockSizeControl, payload->blockSizeBuffer};
    }};
    std::optional<Consensus::BlockSizeState> mined;
    BOOST_CHECK_NO_THROW(mined = mined_state());
    BOOST_CHECK(mined == next);
    BOOST_CHECK_EQUAL(Validity(child), "");
    BOOST_CHECK_EQUAL(Process(child).reason, "");
    BOOST_CHECK(Tip()->GetBlockHash() == child.GetHash());
    BOOST_CHECK_NO_THROW(CreateAndProcessBlock({}, m_script));
    BOOST_CHECK_EQUAL(Height(), tip->nHeight + 2);
}

//! The state of the case above, reached with a valid block: spends of post-quantum outputs whose
//! witnesses count more than they weigh. The block is connected, the next block is held to the
//! state that follows a full block, and the chain continues.
BOOST_FIXTURE_TEST_CASE(a_valid_block_that_counts_more_than_its_limit, WitnessChainSetup)
{
    // A leaf that drops one empty item: a witness of 7 bytes, as in the case above
    const valtype leaf{OP_DROP, OP_TRUE};
    const std::vector<valtype> witness{{}, leaf, {0xd1}};
    BOOST_REQUIRE_EQUAL(::GetSerializeSize(witness), 7U);
    const CScript output{CScript{} << OP_2 << ToByteVector(ComputeTapleafHash(PQ_LEAF_VERSION, leaf))};

    MineTo(WITNESS_HEIGHT - 1);
    constexpr size_t TXS{1'200};
    const auto [root_tx, roots]{Split(m_coins[0], TXS, output)};
    const auto [plain_tx, plain]{Split(m_coins[1], 25, m_script)};
    const CBlock funding{CreateAndProcessBlock({root_tx, plain_tx}, m_script)};
    BOOST_REQUIRE(funding.GetHash() == Tip()->GetBlockHash());
    const uint64_t limit{WITH_LOCK(::cs_main, return GetBlockSizeLimit(Tip(), Chainman().ActiveChainstate()))};

    std::vector<CMutableTransaction> txs;
    for (size_t i{0}; i < TXS; ++i)
        txs.push_back(WitnessSpend({roots[i]}, {witness}));
    const uint64_t weight{static_cast<uint64_t>(GetBlockWeight(Block(txs)))};
    BOOST_REQUIRE_EQUAL(weight % WITNESS_SCALE_FACTOR, 0U);
    for (uint64_t left{limit - weight / WITNESS_SCALE_FACTOR}, i{0}; left > 0; ++i) {
        const uint64_t size{left <= 99'000 ? left : std::min<uint64_t>(99'000, left - 1'000)};
        txs.push_back(Filler(plain[i], size));
        left -= size;
    }
    const CBlock block{Block(txs)};
    BOOST_REQUIRE_EQUAL(GetBlockVirtualSize(block), limit);
    const auto cbtx{GetTxPayload<CCbTx>(*block.vtx[0])};
    BOOST_REQUIRE(cbtx.has_value());
    BOOST_CHECK_GT(cbtx->blockSizeCounted, limit);
    BOOST_CHECK_EQUAL(Validity(block), "");
    BOOST_CHECK_EQUAL(Process(block).reason, "");
    BOOST_REQUIRE(Tip()->GetBlockHash() == block.GetHash());

    const Consensus::AdaptiveBlockSizeParams& params{Chainman().GetConsensus().adaptive_blocksize};
    const Consensus::BlockSizeState state{cbtx->blockSizeControl, cbtx->blockSizeBuffer};
    const Consensus::BlockSizeState next{Consensus::NextBlockSizeState(params, state, cbtx->blockSizeCounted)};
    BOOST_CHECK(next == Consensus::NextBlockSizeState(params, state, limit));
    const CBlock child{CreateAndProcessBlock({}, m_script)};
    BOOST_REQUIRE(Tip()->GetBlockHash() == child.GetHash());
    const auto child_cbtx{GetTxPayload<CCbTx>(*child.vtx[0])};
    BOOST_REQUIRE(child_cbtx.has_value());
    BOOST_CHECK((Consensus::BlockSizeState{child_cbtx->blockSizeControl, child_cbtx->blockSizeBuffer} == next));
    BOOST_CHECK_NO_THROW(CreateAndProcessBlock({}, m_script));
    BOOST_CHECK_EQUAL(Height(), WITNESS_HEIGHT + 3);
}

BOOST_FIXTURE_TEST_CASE(a_block_before_its_parent_where_a_signal_starts_witnesses, SignalledWitnessSetup)
{
    MineTo(WITNESS_HEIGHT);
    BOOST_CHECK(RuleAfter(Tip()) == WitnessRule::INACTIVE);

    // The deployment is not started at the tip and takes three windows to be active: what follows
    // from that, and no more, is known of a block whose parent is not connected
    const CMutableTransaction spend{WitnessSpend({m_coins[0]}, {Witness(100)})};
    const int unknown_from{UnknownFrom()};
    const std::vector<CBlock> ordinary{Branch(unknown_from - Height() + 1)};
    for (const CBlock& block : ordinary) {
        const CBlockIndex* index{Index(block.GetHash())};
        BOOST_REQUIRE(index != nullptr);
        BOOST_CHECK(RuleAfter(index->pprev) ==
                    (index->nHeight < unknown_from ? WitnessRule::INACTIVE : WitnessRule::UNKNOWN));
    }
    BOOST_REQUIRE(RuleAfter(Index(ordinary.back().hashPrevBlock)) == WitnessRule::UNKNOWN);

    // A block without a witness or a commitment is judged the same either way, and taken
    Outcome outcome{Process(ordinary.back())};
    BOOST_CHECK(outcome.result == BlockValidationResult::BLOCK_RESULT_UNSET);
    BOOST_CHECK(outcome.stored && !outcome.failed);

    // One with a commitment is held to the rules with witnesses, and nothing it fails is held
    // against the block. The copy without the witness cannot be judged. One with another witness
    // is the block under neither answer, and is refused as bytes that are not the block's
    CMutableTransaction other{spend};
    other.vin[0].scriptWitness.stack = Witness(101);
    const std::vector<CBlock> unknown{Branch(unknown_from - Height() + 1, {spend})};
    for (const auto& [copy, result, reason] :
         {std::tuple{Stripped(spend), BlockValidationResult::BLOCK_UNDECIDED, "bad-witness-missing"},
          std::tuple{other, BlockValidationResult::BLOCK_MUTATED, "bad-witness-commitment"}}) {
        outcome = Process(WithCopy(unknown.back(), copy));
        BOOST_CHECK(outcome.result == result);
        BOOST_CHECK_EQUAL(outcome.reason, reason);
        BOOST_CHECK(!outcome.stored && !outcome.failed);
    }
    // The complete copy is kept with its witnesses, to be judged when its parent is connected
    outcome = Process(unknown.back());
    BOOST_CHECK(outcome.result == BlockValidationResult::BLOCK_RESULT_UNSET);
    BOOST_CHECK(outcome.stored && !outcome.failed);
    CBlock read;
    BOOST_REQUIRE(Chainman().m_blockman.ReadBlockFromDisk(read, *Index(unknown.back().GetHash())));
    BOOST_CHECK(read.vtx.back()->vin[0].scriptWitness.stack == spend.vin[0].scriptWitness.stack);

    // Where the answer follows from the headers, such blocks are judged as when the parent is connected
    {
        const std::vector<CBlock> branch{Branch(unknown_from - Height() - 1, {spend})};
        BOOST_REQUIRE(RuleAfter(Index(branch.back().hashPrevBlock)) == WitnessRule::INACTIVE);
        outcome = Process(branch.back());
        BOOST_CHECK(outcome.result == BlockValidationResult::BLOCK_MUTATED);
        BOOST_CHECK_EQUAL(outcome.reason, "bad-witness-premature");
        BOOST_CHECK(!outcome.stored && !outcome.failed);
        outcome = Process(WithCopy(branch.back(), Stripped(spend)));
        BOOST_CHECK(outcome.stored && !outcome.failed);
    }

    // The node's own block files are read again before any parent is connected (-reindex): the
    // same holds for a block in them
    const auto import{[&](const CBlock& block, int file_number) {
        DataStream record;
        record << Params().MessageStart() << static_cast<uint32_t>(::GetSerializeSize(TX_WITH_WITNESS(block)))
               << TX_WITH_WITNESS(block);
        FlatFilePos pos{file_number, 0};
        {
            AutoFile file{Chainman().m_blockman.OpenBlockFile(pos)};
            BOOST_REQUIRE(!file.IsNull());
            file << Span{record};
        }
        std::multimap<uint256, FlatFilePos> unknown_parent;
        AutoFile file{Chainman().m_blockman.OpenBlockFile(pos, /*fReadOnly=*/true)};
        Chainman().LoadExternalBlockFile(file, &pos, &unknown_parent);
        const CBlockIndex* index{Index(block.GetHash())};
        const uint32_t status{WITH_LOCK(::cs_main, return index->nStatus)};
        return Outcome{BlockValidationResult::BLOCK_RESULT_UNSET, "", (status & BLOCK_HAVE_DATA) != 0,
                       (status & BLOCK_FAILED_MASK) != 0};
    }};
    const std::vector<CBlock> imported{Branch(unknown_from - Height() + 2, {spend})};
    outcome = import(WithCopy(imported.back(), Stripped(spend)), 7);
    BOOST_CHECK(!outcome.stored && !outcome.failed);
    outcome = import(imported.back(), 8);
    BOOST_CHECK(outcome.stored && !outcome.failed);
    BOOST_REQUIRE(Chainman().m_blockman.ReadBlockFromDisk(read, *Index(imported.back().GetHash())));
    BOOST_CHECK(read.vtx.back()->vin[0].scriptWitness.stack == spend.vin[0].scriptWitness.stack);
}

//! The same with a start time that no block of the test reaches
struct LateStartWitnessSetup : public SignalledWitnessSetup {
    LateStartWitnessSetup() :
        SignalledWitnessSetup{"-vbparams=pqai2:9999999990:9999999999:0:10:8:6:5:1"}
    {
    }
};

//! The same with a height below which the deployment is not active
struct MinHeightWitnessSetup : public SignalledWitnessSetup {
    static constexpr int MIN_HEIGHT{205};
    MinHeightWitnessSetup() :
        SignalledWitnessSetup{"-vbparams=pqai2:0:9999999999:205:10:8:6:5:1"}
    {
    }
};

BOOST_FIXTURE_TEST_CASE(headers_show_that_the_deployment_has_not_started, LateStartWitnessSetup)
{
    MineTo(WITNESS_HEIGHT);
    for (const CBlock& block : Branch(UnknownFrom() - Height() + 15)) {
        BOOST_CHECK(RuleAfter(Index(block.hashPrevBlock)) == WitnessRule::INACTIVE);
    }
}

BOOST_FIXTURE_TEST_CASE(headers_show_that_the_deployment_is_below_its_height, MinHeightWitnessSetup)
{
    MineTo(WITNESS_HEIGHT);
    BOOST_REQUIRE_LT(UnknownFrom(), MIN_HEIGHT);
    // The state changes where a window of ten blocks starts: the first at or above that height
    const int first_window{(MIN_HEIGHT + 9) / 10 * 10};
    BOOST_REQUIRE_GT(first_window, MIN_HEIGHT);
    for (const CBlock& block : Branch(first_window - Height() + 5)) {
        const CBlockIndex* index{Index(block.GetHash())};
        BOOST_CHECK(RuleAfter(index->pprev) ==
                    (index->nHeight < first_window ? WitnessRule::INACTIVE : WitnessRule::UNKNOWN));
    }
}

BOOST_AUTO_TEST_SUITE_END()
