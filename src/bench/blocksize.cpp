// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/blocksize.h>
#include <consensus/validation.h>
#include <evo/evochainstate.h>
#include <key.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <serialize.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <validation.h>

#include <algorithm>
#include <assert.h>
#include <memory>
#include <ranges>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

namespace {

//! What a benchmark does with the block it builds
enum class Run {
    //! Nothing: the cost of building the chain and the block, to subtract from a whole-process
    //! measurement of UNSEEN
    SETUP_ONLY,
    //! Accept its transactions to the mempool and nothing else: what to subtract from SEEN
    SETUP_SEEN,
    //! Validate it once, as a block of transactions never seen before: nothing before this
    //! validation put its signatures or scripts in the caches, and the validation itself does
    UNSEEN,
    //! Accept its transactions to the mempool, which fills the caches, then validate it
    SEEN,
};

//! Script checks run on worker threads, which the benchmark's own counters do not see: measure the
//! process (perf stat -e instructions:u) and subtract the matching setup run. SEEN validates the
//! block this many times.
constexpr int SEEN_VALIDATIONS{5};

struct PaymentChainSetup : public TestChainSetup {
    PaymentChainSetup(ChainType chain_type, const std::vector<const char*>& extra_args) :
        TestChainSetup{124, chain_type, extra_args}
    {
    }
};

/**
 * A chain on which the adaptive block size rules are in force and the limit is at its 8 MB
 * ceiling, and on its tip a block of `block_size` bytes of payments: one P2PKH input and two
 * P2PKH outputs each, 226 bytes, every signature valid.
 */
void ValidatePaymentBlock(benchmark::Bench& bench, size_t block_size, Run run)
{
    const auto setup{MakeNoLogFileContext<PaymentChainSetup>(
        ChainType::REGTEST, {"-dip3params=109:120", "-testactivationheight=v19@130", "-testactivationheight=v20@130",
                             "-testactivationheight=mn_rr@141", "-testactivationheight=v24@140",
                             "-vbparams=pqai:1598888070:9999999999:150:1:1:1:5:0", "-adaptiveblocksizeparams=8000000:1:1",
                             // The consistency check after every accepted transaction would be most of SETUP_SEEN
                             "-checkmempool=0"})};
    ChainstateManager& chainman{*setup->m_node.chainman};
    Chainstate& chainstate{chainman.ActiveChainstate()};
    const CScript coinbase_script{GetScriptForRawPubKey(setup->coinbaseKey.GetPubKey())};
    const CScript payment_script{GetScriptForDestination(PKHash(setup->coinbaseKey.GetPubKey()))};
    FillableSigningProvider keystore;
    keystore.AddKey(setup->coinbaseKey);

    constexpr size_t PAYMENT_SIZE{226};
    const size_t payments{block_size / PAYMENT_SIZE - 3};

    // One coin, spent along a chain of transactions: first the ones that create the payments'
    // inputs, then padding that makes two blocks full, which takes the limit to the ceiling.
    COutPoint coin{setup->m_coinbase_txns[0]->GetHash(), 0};
    CAmount coin_value{setup->m_coinbase_txns[0]->vout[0].nValue};
    std::vector<std::pair<COutPoint, CAmount>> funded;
    const auto spend_coin = [&](std::vector<CTxOut> outputs) {
        CMutableTransaction tx;
        tx.vin.emplace_back(coin);
        const CAmount input_value{coin_value};
        for (const CTxOut& out : outputs)
            coin_value -= out.nValue;
        tx.vout.emplace_back(coin_value, coinbase_script);
        tx.vout.insert(tx.vout.end(), outputs.begin(), outputs.end());
        SignatureData sig_data;
        const bool is_signed{SignSignature(keystore, coinbase_script, tx, 0, input_value, SIGHASH_ALL, sig_data)};
        assert(is_signed);
        coin = COutPoint{tx.GetHash(), 0};
        return tx;
    };
    const auto padding = [&](size_t size) {
        std::vector<unsigned char> data(size, 0);
        data[0] = OP_RETURN;
        return spend_coin({CTxOut{0, CScript{data.begin(), data.end()}}});
    };
    const auto mine = [&](const std::vector<CMutableTransaction>& txs) {
        const CBlock block{setup->CreateAndProcessBlock(txs, coinbase_script)};
        const bool connected{WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()->GetBlockHash() == block.GetHash())};
        assert(connected);
    };

    while (WITH_LOCK(::cs_main, return chainman.ActiveChain().Height()) < 149)
        mine({});

    std::vector<CMutableTransaction> block_txs;
    // As many outputs as fit a transaction of the largest size
    constexpr size_t OUTPUTS_PER_FUNDING{2'900};
    constexpr CAmount FUNDED_VALUE{100'000};
    for (size_t created{0}; created < payments;) {
        const size_t count{std::min(OUTPUTS_PER_FUNDING, payments - created)};
        block_txs.push_back(spend_coin(std::vector<CTxOut>(count, CTxOut{FUNDED_VALUE, payment_script})));
        for (size_t i{0}; i < count; ++i)
            funded.emplace_back(COutPoint{block_txs.back().GetHash(), static_cast<uint32_t>(i + 1)}, FUNDED_VALUE);
        created += count;
    }
    size_t used{0};
    for (const auto& tx : block_txs)
        used += ::GetSerializeSize(tx);
    // Height 150, the first block of the rules, under the 2 MB of the initial state
    assert(used < 1'500'000);
    for (size_t left{1'990'000 - used}; left > 0;) {
        const size_t size{std::min<size_t>(left, 99'000)};
        block_txs.push_back(padding(size - 200));
        left -= size;
    }
    mine(block_txs);
    // Height 151, as large as the first block allows, after which the limit is the ceiling
    block_txs.clear();
    for (uint64_t left{WITH_LOCK(::cs_main, return GetBlockSizeLimit(chainman.ActiveChain().Tip(), chainstate)) - 10'000};
         left > 0;) {
        const size_t size{std::min<size_t>(left, 99'000)};
        block_txs.push_back(padding(size - 200));
        left -= size;
    }
    mine(block_txs);
    const uint64_t limit{WITH_LOCK(::cs_main, return GetBlockSizeLimit(chainman.ActiveChain().Tip(), chainstate))};
    assert(limit == 8'000'000);

    block_txs.clear();
    block_txs.reserve(payments);
    for (const auto& [outpoint, value] : funded) {
        CMutableTransaction tx;
        tx.vin.emplace_back(outpoint);
        tx.vout.emplace_back(value / 2, payment_script);
        tx.vout.emplace_back(value / 2 - 500, payment_script);
        SignatureData sig_data;
        const bool is_signed{SignSignature(keystore, payment_script, tx, 0, value, SIGHASH_ALL, sig_data)};
        assert(is_signed);
        block_txs.push_back(std::move(tx));
    }
    const CBlock block{setup->CreateBlock(block_txs, coinbase_script, chainstate)};
    const size_t size{::GetSerializeSize(block)};
    // A signature is a byte or two shorter than the 72 bytes the payment size allows for
    assert(size <= block_size && size > block_size - block_size / 100);

    const auto validate = [&] {
        LOCK(::cs_main);
        BlockValidationState state;
        const bool valid{TestBlockValidity(state, *setup->m_node.chainlocks, *chainstate.Evo().evodb, Params(),
                                           chainstate, block, chainman.ActiveChain().Tip(), /*fCheckPOW=*/true,
                                           /*fCheckMerkleRoot=*/true)};
        assert(valid);
    };
    const auto accept_to_mempool = [&] {
        LOCK(::cs_main);
        for (const CTransactionRef& tx : block.vtx | std::views::drop(1)) {
            const MempoolAcceptResult result{chainman.ProcessTransaction(tx)};
            assert(result.m_result_type == MempoolAcceptResult::ResultType::VALID);
        }
    };

    switch (run) {
    case Run::SETUP_ONLY:
        bench.epochs(1).epochIterations(1).run([] {});
        break;
    case Run::SETUP_SEEN:
        bench.epochs(1).epochIterations(1).run(accept_to_mempool);
        break;
    case Run::UNSEEN:
        bench.epochs(1).epochIterations(1).run(validate);
        break;
    case Run::SEEN:
        accept_to_mempool();
        bench.epochs(SEEN_VALIDATIONS).epochIterations(1).run(validate);
        break;
    }
}

void BlockSizeSetup2MB(benchmark::Bench& bench) { ValidatePaymentBlock(bench, 2'000'000, Run::SETUP_ONLY); }
void BlockSizeSetup8MB(benchmark::Bench& bench) { ValidatePaymentBlock(bench, 8'000'000, Run::SETUP_ONLY); }
void BlockSizeSetupSeen2MB(benchmark::Bench& bench) { ValidatePaymentBlock(bench, 2'000'000, Run::SETUP_SEEN); }
void BlockSizeSetupSeen8MB(benchmark::Bench& bench) { ValidatePaymentBlock(bench, 8'000'000, Run::SETUP_SEEN); }
void BlockSizeUnseen2MB(benchmark::Bench& bench) { ValidatePaymentBlock(bench, 2'000'000, Run::UNSEEN); }
void BlockSizeUnseen8MB(benchmark::Bench& bench) { ValidatePaymentBlock(bench, 8'000'000, Run::UNSEEN); }
void BlockSizeSeen2MB(benchmark::Bench& bench) { ValidatePaymentBlock(bench, 2'000'000, Run::SEEN); }
void BlockSizeSeen8MB(benchmark::Bench& bench) { ValidatePaymentBlock(bench, 8'000'000, Run::SEEN); }

void BlockSizeNextState(benchmark::Bench& bench)
{
    const Consensus::AdaptiveBlockSizeParams params;
    Consensus::BlockSizeState state{Consensus::InitialBlockSizeState(params)};
    bench.run([&] { state = Consensus::NextBlockSizeState(params, state, Consensus::BlockSizeLimit(state) / 2); });
}

} // namespace

BENCHMARK(BlockSizeSetup2MB, benchmark::PriorityLevel::LOW);
BENCHMARK(BlockSizeSetup8MB, benchmark::PriorityLevel::LOW);
BENCHMARK(BlockSizeSetupSeen2MB, benchmark::PriorityLevel::LOW);
BENCHMARK(BlockSizeSetupSeen8MB, benchmark::PriorityLevel::LOW);
BENCHMARK(BlockSizeUnseen2MB, benchmark::PriorityLevel::LOW);
BENCHMARK(BlockSizeUnseen8MB, benchmark::PriorityLevel::LOW);
BENCHMARK(BlockSizeSeen2MB, benchmark::PriorityLevel::LOW);
BENCHMARK(BlockSizeSeen8MB, benchmark::PriorityLevel::LOW);
BENCHMARK(BlockSizeNextState, benchmark::PriorityLevel::HIGH);
