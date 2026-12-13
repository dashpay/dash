// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainlock/chainlock.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <evo/evochainstate.h>
#include <evo/evodb.h>
#include <instantsend/signing.h>
#include <kernel/cs_main.h>
#include <mldsa/mldsa65.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <slhdsa/slhdsa128s.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <string>
#include <utility>
#include <vector>

namespace {
using valtype = std::vector<unsigned char>;
using Utxo = std::pair<COutPoint, CAmount>;

//! The first height at which pqai2 is active
constexpr int PQAI2_HEIGHT{160};

valtype Bytes(const CScript& script) { return {script.begin(), script.end()}; }

std::vector<const char*> ChainArgs(const char* pqai2, const std::vector<const char*>& extra_args)
{
    std::vector<const char*> args{"-dip3params=109:120", "-testactivationheight=v19@130", "-testactivationheight=v20@130",
                                  "-testactivationheight=mn_rr@141", "-testactivationheight=v24@140",
                                  "-vbparams=pqai:1598888070:9999999999:150:1:1:1:5:0", pqai2, "-acceptnonstdtxn=1"};
    args.insert(args.end(), extra_args.begin(), extra_args.end());
    return args;
}

//! The chain of witness_chain_tests, with pqai2 from height 160 by miners' signals (or as `pqai2`
//! says), and an output whose tree has an ML-DSA-65 leaf and an SLH-DSA-SHA2-128s leaf
struct PqChainSetup : public TestChainSetup {
    explicit PqChainSetup(const std::vector<const char*>& extra_args = {},
                          const char* pqai2 = "-vbparams=pqai2:1598888070:9999999999:160:1:1:1:5:0") :
        TestChainSetup{124, ChainType::REGTEST, ChainArgs(pqai2, extra_args)},
        m_script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())}
    {
        BOOST_REQUIRE(m_keystore.AddKey(coinbaseKey));
        for (int i{0}; i < 4; ++i) {
            m_coins.emplace_back(COutPoint{m_coinbase_txns[i]->GetHash(), 0}, m_coinbase_txns[i]->vout[0].nValue);
        }
        BOOST_REQUIRE(mldsa65::KeyGen(std::array<uint8_t, mldsa65::SEED_SIZE>{3}, m_mldsa_public, m_mldsa_secret));
        BOOST_REQUIRE(slhdsa128s::KeyGen(std::array<uint8_t, slhdsa128s::SEED_SIZE>{4}, m_slhdsa_public, m_slhdsa_secret));
        m_mldsa_leaf = CScript{} << valtype(m_mldsa_public.begin(), m_mldsa_public.end()) << OP_CHECKMLDSA65SIG;
        m_slhdsa_leaf = CScript{} << valtype(m_slhdsa_public.begin(), m_slhdsa_public.end()) << OP_CHECKSLHDSA128SSIG;
        m_mldsa_hash = ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(m_mldsa_leaf));
        m_slhdsa_hash = ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(m_slhdsa_leaf));
        m_output = CScript{} << OP_2 << ToByteVector(ComputeTapbranchHash(m_mldsa_hash, m_slhdsa_hash));
    }

    const CBlockIndex* Tip() { return WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip()); }
    int Height() { return Tip()->nHeight; }

    void MineTo(int height)
    {
        while (Height() < height) {
            const CBlock block{CreateAndProcessBlock({}, m_script)};
            BOOST_REQUIRE(Tip()->GetBlockHash() == block.GetHash());
        }
    }

    //! Why a block with these transactions would be refused on the tip, or nothing
    std::string Validity(const std::vector<CMutableTransaction>& txs)
    {
        LOCK(::cs_main);
        Chainstate& chainstate{m_node.chainman->ActiveChainstate()};
        const CBlock block{CreateBlock(txs, m_script, chainstate)};
        BlockValidationState state;
        if (TestBlockValidity(state, *m_node.chainlocks, *chainstate.Evo().evodb, Params(), chainstate, block,
                              chainstate.m_chain.Tip(), /*fCheckPOW=*/true, /*fCheckMerkleRoot=*/true)) {
            return "";
        }
        return state.GetRejectReason();
    }

    //! What the mempool says of the transaction: nothing if it accepts it
    std::string Accept(const CMutableTransaction& tx, TxValidationResult* result_out = nullptr)
    {
        const MempoolAcceptResult result{
            WITH_LOCK(::cs_main, return m_node.chainman->ProcessTransaction(MakeTransactionRef(tx)))};
        if (result_out) *result_out = result.m_state.GetResult();
        return result.m_result_type == MempoolAcceptResult::ResultType::VALID ? "" : result.m_state.GetRejectReason();
    }

    bool InMempool(const CMutableTransaction& tx) { return m_node.mempool->exists(tx.GetHash()); }

    //! A transaction that spends the coins, each at its script and signed with the coinbase key, to `outputs`
    CMutableTransaction Spend(const std::vector<std::pair<Utxo, CScript>>& coins, const std::vector<CTxOut>& outputs)
    {
        CMutableTransaction tx;
        for (const auto& [coin, script] : coins) tx.vin.emplace_back(coin.first);
        tx.vout = outputs;
        for (size_t i{0}; i < coins.size(); ++i) {
            SignatureData sig_data;
            BOOST_REQUIRE(SignSignature(m_keystore, coins[i].second, tx, i, coins[i].first.second, SIGHASH_ALL, sig_data));
        }
        return tx;
    }

    //! A signed transaction that spends the coin into `count` outputs of the script
    std::pair<CMutableTransaction, std::vector<Utxo>> Split(const Utxo& coin, size_t count, const CScript& script)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(coin.first);
        const CAmount value{coin.second / static_cast<CAmount>(count)};
        for (size_t i{0}; i < count; ++i)
            tx.vout.emplace_back(value, script);
        SignatureData sig_data;
        BOOST_REQUIRE(SignSignature(m_keystore, m_script, tx, 0, coin.second, SIGHASH_ALL, sig_data));
        std::vector<Utxo> coins;
        for (uint32_t i{0}; i < count; ++i)
            coins.emplace_back(COutPoint{tx.GetHash(), i}, value);
        return {tx, coins};
    }

    //! A transaction that spends the coin of m_output to m_script, without a witness yet
    CMutableTransaction Unsigned(const Utxo& coin)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(coin.first);
        tx.vout.emplace_back(coin.second - 50'000, m_script);
        return tx;
    }

    uint256 Message(const CMutableTransaction& tx, const Utxo& coin, const uint256& leaf_hash, LeafKeyVersion key_version)
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {CTxOut{coin.second, m_output}});
        uint256 message;
        BOOST_REQUIRE(SignatureHashLeaf(message, tx, 0, SIGHASH_ALL, leaf_hash, key_version, txdata, MissingDataBehavior::FAIL));
        return message;
    }

    static void SetWitness(CMutableTransaction& tx, std::vector<valtype> stack)
    {
        tx.vin[0].scriptWitness.stack = std::move(stack);
        tx.vin[0].scriptSig = WitnessCommitmentScript(tx.vin[0].scriptWitness);
    }

    //! A spend of the coin through the ML-DSA-65 leaf
    CMutableTransaction MlDsaSpend(const Utxo& coin)
    {
        CMutableTransaction tx{Unsigned(coin)};
        mldsa65::Signature sig;
        BOOST_REQUIRE(mldsa65::Sign(m_mldsa_secret, Message(tx, coin, m_mldsa_hash, LeafKeyVersion::MLDSA65), {},
                                    mldsa65::Randomness{}, sig));
        valtype item{sig.begin(), sig.end()};
        item.push_back(SIGHASH_ALL);
        valtype control{0xd1};
        control.insert(control.end(), m_slhdsa_hash.begin(), m_slhdsa_hash.end());
        SetWitness(tx, {item, Bytes(m_mldsa_leaf), control});
        return tx;
    }

    //! A spend of the coin through the SLH-DSA-SHA2-128s leaf
    CMutableTransaction SlhDsaSpend(const Utxo& coin)
    {
        CMutableTransaction tx{Unsigned(coin)};
        slhdsa128s::Signature sig;
        BOOST_REQUIRE(slhdsa128s::Sign(m_slhdsa_secret, Message(tx, coin, m_slhdsa_hash, LeafKeyVersion::SLHDSA128S), {},
                                       slhdsa128s::Randomness{}, sig));
        valtype item{sig.begin(), sig.end()};
        item.push_back(SIGHASH_ALL);
        valtype control{0xd1};
        control.insert(control.end(), m_mldsa_hash.begin(), m_mldsa_hash.end());
        SetWitness(tx, {item, Bytes(m_slhdsa_leaf), control});
        return tx;
    }

    bool InChain(const uint256& txid)
    {
        LOCK(::cs_main);
        return !m_node.chainman->ActiveChainstate().CoinsTip().AccessCoin(COutPoint{txid, 0}).IsSpent();
    }

    const CScript m_script;
    FillableSigningProvider m_keystore;
    std::vector<Utxo> m_coins;
    mldsa65::PublicKey m_mldsa_public;
    mldsa65::SecretKeyBytes m_mldsa_secret;
    slhdsa128s::PublicKey m_slhdsa_public;
    slhdsa128s::SecretKeyBytes m_slhdsa_secret;
    CScript m_mldsa_leaf, m_slhdsa_leaf;
    uint256 m_mldsa_hash, m_slhdsa_hash;
    CScript m_output;
};

//! The first height at which ecdsa_freeze is active, after pqai2
constexpr int FREEZE_HEIGHT{170};
const std::string FROZEN{"mandatory-script-verify-flag-failed (Input of more than 100 DASH rests on ECDSA alone)"};

struct FreezeChainSetup : public PqChainSetup {
    FreezeChainSetup() : PqChainSetup{{"-vbparams=ecdsa_freeze:1598888070:9999999999:170:1:1:1:5:0"}} {}
};

//! ecdsa_freeze active from height 150; pqai2 signalled in windows of 100 blocks, so started from
//! 200, locked in from 300 and active from 400
struct FreezeFirstChainSetup : public PqChainSetup {
    FreezeFirstChainSetup() :
        PqChainSetup{{"-vbparams=ecdsa_freeze:1598888070:9999999999:150:1:1:1:5:0"},
                     "-vbparams=pqai2:1598888070:9999999999:160:100:1:1:5:0"} {}
};

Utxo Output(const CMutableTransaction& tx, uint32_t n) { return {COutPoint{tx.GetHash(), n}, tx.vout[n].nValue}; }
} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_chain_tests, PqChainSetup)

BOOST_AUTO_TEST_CASE(spends_before_and_after_activation)
{
    MineTo(PQAI2_HEIGHT - 3);
    const auto [split, coins]{Split(m_coins[0], 8, m_output)};
    CreateAndProcessBlock({split}, m_script);
    BOOST_REQUIRE(InChain(split.GetHash()));

    // Before pqai2: an input without a witness spends the output as anyone could (the mempool
    // holds it to the clean stack of its relay policy, as before), and an input with a witness is
    // not read
    BOOST_REQUIRE(!DeploymentActiveAfter(Tip(), *m_node.chainman, Consensus::DEPLOYMENT_PQAI2));
    const CMutableTransaction mldsa_spend{MlDsaSpend(coins[0])};
    CMutableTransaction anyone{Unsigned(coins[1])};
    BOOST_CHECK_EQUAL(Validity({anyone}), "");
    BOOST_CHECK_EQUAL(Accept(anyone), "non-mandatory-script-verify-flag (Stack size must be exactly one after execution)");
    BOOST_CHECK_EQUAL(Validity({mldsa_spend}), "bad-witness-premature");
    BOOST_CHECK_EQUAL(Accept(mldsa_spend), "bad-witness-premature");
    CreateAndProcessBlock({anyone}, m_script);
    BOOST_REQUIRE(InChain(anyone.GetHash()));

    // From the first block for which pqai2 is active the output is spent through a leaf
    MineTo(PQAI2_HEIGHT - 1);
    BOOST_REQUIRE(DeploymentActiveAfter(Tip(), *m_node.chainman, Consensus::DEPLOYMENT_PQAI2));
    BOOST_CHECK(!EcdsaFreezeLockedInAfter(Tip(), *m_node.chainman));
    const std::string script_failure{"mandatory-script-verify-flag-failed"};

    CMutableTransaction no_witness{Unsigned(coins[2])};
    BOOST_CHECK_EQUAL(Accept(no_witness), script_failure + " (Post-quantum output spent without a witness)");
    BOOST_CHECK_EQUAL(Validity({no_witness}), "block-validation-failed");

    CMutableTransaction wrong_signature{MlDsaSpend(coins[2])};
    std::vector<valtype> stack{wrong_signature.vin[0].scriptWitness.stack};
    stack[0][10] ^= 1;
    SetWitness(wrong_signature, stack);
    BOOST_CHECK_EQUAL(Accept(wrong_signature), script_failure + " (Invalid signature in a leaf script)");
    BOOST_CHECK_EQUAL(Validity({wrong_signature}), "block-validation-failed");

    CMutableTransaction wrong_path{MlDsaSpend(coins[2])};
    stack = wrong_path.vin[0].scriptWitness.stack;
    stack.back()[1] ^= 1;
    SetWitness(wrong_path, stack);
    BOOST_CHECK_EQUAL(Accept(wrong_path), script_failure + " (Leaf script and path do not match the Merkle root)");
    BOOST_CHECK_EQUAL(Validity({wrong_path}), "block-validation-failed");

    // A spend through each leaf: one from the mempool, one in a block directly
    BOOST_CHECK_EQUAL(Accept(mldsa_spend), "");
    BOOST_CHECK(m_node.mempool->exists(mldsa_spend.GetHash()));

    // A reorganisation to the last tip for which pqai2 is not active for the next block takes the
    // spend out of the mempool; once the block is connected again, the spend is admitted again
    CBlockIndex* const activating_tip{const_cast<CBlockIndex*>(Tip())};
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, activating_tip));
    BOOST_REQUIRE_EQUAL(Height(), PQAI2_HEIGHT - 2);
    BOOST_REQUIRE(!DeploymentActiveAfter(Tip(), *m_node.chainman, Consensus::DEPLOYMENT_PQAI2));
    BOOST_CHECK(!m_node.mempool->exists(mldsa_spend.GetHash()));
    BOOST_CHECK_EQUAL(Accept(mldsa_spend), "bad-witness-premature");
    WITH_LOCK(::cs_main, m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(activating_tip));
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(state));
    BOOST_REQUIRE(Tip() == activating_tip);
    BOOST_REQUIRE(DeploymentActiveAfter(Tip(), *m_node.chainman, Consensus::DEPLOYMENT_PQAI2));
    BOOST_CHECK(!m_node.mempool->exists(mldsa_spend.GetHash()));
    BOOST_CHECK_EQUAL(Accept(mldsa_spend), "");
    BOOST_CHECK(m_node.mempool->exists(mldsa_spend.GetHash()));

    const CMutableTransaction slhdsa_spend{SlhDsaSpend(coins[3])};
    BOOST_CHECK_EQUAL(Validity({mldsa_spend, slhdsa_spend}), "");
    const CBlock block{CreateAndProcessBlock({mldsa_spend, slhdsa_spend}, m_script)};
    BOOST_CHECK(Tip()->GetBlockHash() == block.GetHash());
    BOOST_CHECK_EQUAL(Height(), PQAI2_HEIGHT);
    BOOST_CHECK(InChain(mldsa_spend.GetHash()));
    BOOST_CHECK(InChain(slhdsa_spend.GetHash()));
    BOOST_CHECK(!m_node.mempool->exists(mldsa_spend.GetHash()));
}

BOOST_FIXTURE_TEST_CASE(freeze_of_large_inputs_that_rest_on_ecdsa, FreezeChainSetup)
{
    MineTo(PQAI2_HEIGHT);
    constexpr CAmount FEE{50'000};
    constexpr CAmount ABOVE{100 * COIN + 1};
    const CScript p2pkh{GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()))};
    const auto to_self{[&](const Utxo& coin) { return std::vector<CTxOut>{{coin.second - FEE, m_script}}; }};

    // A tree with a leaf that checks ECDSA alone, and one that checks ECDSA and ML-DSA-65
    const valtype ecdsa_key{ToByteVector(coinbaseKey.GetPubKey())};
    const CScript ecdsa_leaf{CScript{} << ecdsa_key << OP_CHECKSIG};
    const CScript hybrid_leaf{CScript{} << ecdsa_key << OP_CHECKSIGVERIFY << valtype(m_mldsa_public.begin(), m_mldsa_public.end())
                                        << OP_CHECKMLDSA65SIG};
    const uint256 ecdsa_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(ecdsa_leaf))};
    const uint256 hybrid_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(hybrid_leaf))};
    const CScript mixed{CScript{} << OP_2 << ToByteVector(ComputeTapbranchHash(ecdsa_hash, hybrid_hash))};
    const auto leaf_spend{[&](const Utxo& coin, const CScript& leaf, const uint256& sibling) {
        CMutableTransaction tx;
        tx.vin.emplace_back(coin.first);
        tx.vout = to_self(coin);
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {CTxOut{coin.second, mixed}});
        const uint256 leaf_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(leaf))};
        uint256 message;
        BOOST_REQUIRE(SignatureHashLeaf(message, tx, 0, SIGHASH_ALL, leaf_hash, LeafKeyVersion::ECDSA, txdata, MissingDataBehavior::FAIL));
        valtype ecdsa_sig;
        BOOST_REQUIRE(coinbaseKey.Sign(message, ecdsa_sig));
        ecdsa_sig.push_back(SIGHASH_ALL);
        std::vector<valtype> stack{ecdsa_sig};
        if (leaf == hybrid_leaf) {
            BOOST_REQUIRE(SignatureHashLeaf(message, tx, 0, SIGHASH_ALL, leaf_hash, LeafKeyVersion::MLDSA65, txdata, MissingDataBehavior::FAIL));
            mldsa65::Signature sig;
            BOOST_REQUIRE(mldsa65::Sign(m_mldsa_secret, message, {}, mldsa65::Randomness{}, sig));
            valtype item{sig.begin(), sig.end()};
            item.push_back(SIGHASH_ALL);
            stack.insert(stack.begin(), item);
        }
        valtype control{0xd1};
        control.insert(control.end(), sibling.begin(), sibling.end());
        stack.push_back(Bytes(leaf));
        stack.push_back(control);
        SetWitness(tx, stack);
        return tx;
    }};

    const CMutableTransaction funding{Spend({{m_coins[0], m_script}}, {{100 * COIN, p2pkh}, {ABOVE, p2pkh}, {ABOVE, p2pkh}, {100 * COIN, p2pkh}})};
    const CMutableTransaction pq_funding{Spend({{m_coins[1], m_script}}, {{150 * COIN, mixed}, {150 * COIN, mixed}, {150 * COIN, m_output}})};
    const CMutableTransaction more_funding{Spend({{m_coins[2], m_script}}, {{100 * COIN, p2pkh}, {100 * COIN, p2pkh}, {ABOVE, p2pkh}, {ABOVE, p2pkh}})};
    const CMutableTransaction more_pq_funding{Spend({{m_coins[3], m_script}}, {{150 * COIN, m_output}})};
    CreateAndProcessBlock({funding, pq_funding, more_funding, more_pq_funding}, m_script);
    BOOST_REQUIRE(InChain(funding.GetHash()) && InChain(pq_funding.GetHash()) && InChain(more_funding.GetHash()) &&
                  InChain(more_pq_funding.GetHash()));
    const Utxo exact{Output(funding, 0)}, above{Output(funding, 1)}, above_too{Output(funding, 2)}, exact_too{Output(funding, 3)};

    // With pqai2 and before the freeze applies, a spend of more than 100 DASH that rests on ECDSA
    // alone is valid, and so is a transaction that spends from it
    BOOST_REQUIRE(!DeploymentActiveAfter(Tip(), *m_node.chainman, Consensus::DEPLOYMENT_ECDSA_FREEZE));
    const CMutableTransaction frozen{Spend({{above, p2pkh}}, {{COIN, m_script}, {above.second - COIN - FEE, m_script}})};
    const CMutableTransaction child{Spend({{Output(frozen, 0), m_script}}, to_self(Output(frozen, 0)))};
    const CMutableTransaction unfrozen{Spend({{exact, p2pkh}}, to_self(exact))};
    BOOST_CHECK_EQUAL(Validity({frozen}), "");
    for (const CMutableTransaction& tx : {frozen, child, unfrozen}) BOOST_CHECK_EQUAL(Accept(tx), "");

    // The freeze is locked in: masternodes lock neither the spend nor its child
    BOOST_REQUIRE(EcdsaFreezeLockedInAfter(Tip(), *m_node.chainman));
    BOOST_CHECK(instantsend::FreezeRefusesLock(*m_node.chainman, *m_node.mempool, frozen.GetHash()));
    BOOST_CHECK(instantsend::FreezeRefusesLock(*m_node.chainman, *m_node.mempool, child.GetHash()));
    BOOST_CHECK(!instantsend::FreezeRefusesLock(*m_node.chainman, *m_node.mempool, unfrozen.GetHash()));

    // The block after which the freeze applies takes the spend and its child out of the mempool
    MineTo(FREEZE_HEIGHT - 2);
    BOOST_CHECK(InMempool(frozen) && InMempool(child));
    MineTo(FREEZE_HEIGHT - 1);
    BOOST_REQUIRE(DeploymentActiveAfter(Tip(), *m_node.chainman, Consensus::DEPLOYMENT_ECDSA_FREEZE));
    BOOST_CHECK(!InMempool(frozen));
    BOOST_CHECK(!InMempool(child));
    BOOST_CHECK(InMempool(unfrozen));

    // From then on it is refused without punishing whoever relays it, and the script cache entry of
    // its admission does not let it into a block
    TxValidationResult result{TxValidationResult::TX_RESULT_UNSET};
    BOOST_CHECK_EQUAL(Accept(frozen, &result), FROZEN);
    BOOST_CHECK(result == TxValidationResult::TX_RECENT_CONSENSUS_CHANGE);
    BOOST_CHECK_EQUAL(Validity({frozen}), "block-validation-failed");

    // 100 DASH exactly is spent; the inputs of a transaction count one by one
    BOOST_CHECK_EQUAL(Validity({unfrozen}), "");
    const CMutableTransaction both{Spend({{above_too, p2pkh}, {exact_too, p2pkh}}, {{above_too.second + exact_too.second - FEE, m_script}})};
    BOOST_CHECK_EQUAL(Accept(both), FROZEN);
    BOOST_CHECK_EQUAL(Validity({both}), "block-validation-failed");
    const CMutableTransaction two_exact{Spend({{Output(more_funding, 0), p2pkh}, {Output(more_funding, 1), p2pkh}}, {{200 * COIN - FEE, m_script}})};
    BOOST_CHECK_EQUAL(Validity({two_exact}), "");
    BOOST_CHECK_EQUAL(Accept(two_exact), "");
    // The post-quantum check of another input does not help an input that rests on ECDSA alone. The
    // post-quantum input comes first, so it is verified, and passes, before the frozen one.
    CMutableTransaction with_pq;
    {
        const Utxo pq_coin{Output(more_pq_funding, 0)};
        const Utxo ecdsa_coin{Output(more_funding, 3)};
        with_pq.vin.emplace_back(pq_coin.first);
        with_pq.vin.emplace_back(ecdsa_coin.first);
        with_pq.vout.emplace_back(pq_coin.second + ecdsa_coin.second - FEE, m_script);
        PrecomputedTransactionData txdata;
        txdata.Init(with_pq, {CTxOut{pq_coin.second, m_output}, CTxOut{ecdsa_coin.second, p2pkh}});
        uint256 message;
        BOOST_REQUIRE(SignatureHashLeaf(message, with_pq, 0, SIGHASH_ALL, m_mldsa_hash, LeafKeyVersion::MLDSA65, txdata, MissingDataBehavior::FAIL));
        mldsa65::Signature sig;
        BOOST_REQUIRE(mldsa65::Sign(m_mldsa_secret, message, {}, mldsa65::Randomness{}, sig));
        valtype item{sig.begin(), sig.end()};
        item.push_back(SIGHASH_ALL);
        valtype control{0xd1};
        control.insert(control.end(), m_slhdsa_hash.begin(), m_slhdsa_hash.end());
        with_pq.vin[0].scriptWitness.stack = {item, Bytes(m_mldsa_leaf), control};
        with_pq.vin[0].scriptSig = WitnessCommitmentScript(with_pq.vin[0].scriptWitness);
        SignatureData sig_data;
        BOOST_REQUIRE(SignSignature(m_keystore, p2pkh, with_pq, 1, ecdsa_coin.second, SIGHASH_ALL, sig_data));
    }
    BOOST_CHECK_EQUAL(Accept(with_pq), FROZEN);
    BOOST_CHECK_EQUAL(Validity({with_pq}), "block-validation-failed");
    // A spend that also fails a policy rule is reported, and not punished, for the freeze
    CMutableTransaction unclean{Spend({{Output(more_funding, 2), p2pkh}}, {{ABOVE - FEE, m_script}})};
    CScript unclean_sig{CScript{} << OP_1};
    unclean_sig.insert(unclean_sig.end(), unclean.vin[0].scriptSig.begin(), unclean.vin[0].scriptSig.end());
    unclean.vin[0].scriptSig = unclean_sig;
    result = TxValidationResult::TX_RESULT_UNSET;
    BOOST_CHECK_EQUAL(Accept(unclean, &result), FROZEN);
    BOOST_CHECK(result == TxValidationResult::TX_RECENT_CONSENSUS_CHANGE);

    // In a leaf, ECDSA alone is frozen; ECDSA with ML-DSA-65, and ML-DSA-65 alone, are not
    const CMutableTransaction ecdsa_spend{leaf_spend(Output(pq_funding, 0), ecdsa_leaf, hybrid_hash)};
    const CMutableTransaction hybrid_spend{leaf_spend(Output(pq_funding, 1), hybrid_leaf, ecdsa_hash)};
    const CMutableTransaction mldsa_spend{MlDsaSpend(Output(pq_funding, 2))};
    BOOST_CHECK_EQUAL(Accept(ecdsa_spend), FROZEN);
    BOOST_CHECK_EQUAL(Validity({ecdsa_spend}), "block-validation-failed");
    BOOST_CHECK_EQUAL(Accept(hybrid_spend), "");
    BOOST_CHECK_EQUAL(Accept(mldsa_spend), "");
    BOOST_CHECK_EQUAL(Validity({unfrozen, hybrid_spend, mldsa_spend}), "");

    // A reorganisation below the activation lets the spend in again; connecting the block again
    // takes it out
    CBlockIndex* const activating{const_cast<CBlockIndex*>(Tip())};
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, activating));
    BOOST_REQUIRE(!DeploymentActiveAfter(Tip(), *m_node.chainman, Consensus::DEPLOYMENT_ECDSA_FREEZE));
    BOOST_CHECK_EQUAL(Accept(frozen), "");
    WITH_LOCK(::cs_main, m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(activating));
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(state));
    BOOST_REQUIRE(Tip() == activating);
    BOOST_CHECK(!InMempool(frozen));
    BOOST_CHECK(InMempool(hybrid_spend) && InMempool(mldsa_spend));

    // A reorganisation that disconnects a block with the spend, from below the activation to above
    // it, does not bring the spend back
    MineTo(FREEZE_HEIGHT + 1);
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, activating));
    const CBlock branch{CreateAndProcessBlock({frozen}, m_script)};
    BOOST_REQUIRE(Tip()->GetBlockHash() == branch.GetHash());
    BOOST_REQUIRE(InChain(frozen.GetHash()));
    WITH_LOCK(::cs_main, m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(activating));
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(state));
    BOOST_REQUIRE_EQUAL(Height(), FREEZE_HEIGHT + 1);
    BOOST_CHECK(!InChain(frozen.GetHash()));
    BOOST_CHECK(!InMempool(frozen));
}

BOOST_FIXTURE_TEST_CASE(freeze_active_before_pqai2, FreezeFirstChainSetup)
{
    // ecdsa_freeze is active from height 150 and pqai2 from 400: the freeze is locked in with pqai2
    // from 300 and applies from 400
    MineTo(155);
    BOOST_REQUIRE(DeploymentActiveAfter(Tip(), *m_node.chainman, Consensus::DEPLOYMENT_ECDSA_FREEZE));
    BOOST_REQUIRE(!DeploymentActiveAfter(Tip(), *m_node.chainman, Consensus::DEPLOYMENT_PQAI2));
    BOOST_REQUIRE(m_coins[0].second > 100 * COIN);
    const CMutableTransaction large{Spend({{m_coins[0], m_script}}, {{m_coins[0].second - 50'000, m_script}})};
    BOOST_CHECK_EQUAL(Validity({large}), "");
    BOOST_CHECK_EQUAL(Accept(large), "");
    BOOST_CHECK(!EcdsaFreezeLockedInAfter(Tip(), *m_node.chainman));
    BOOST_CHECK(!instantsend::FreezeRefusesLock(*m_node.chainman, *m_node.mempool, large.GetHash()));

    MineTo(299);
    BOOST_CHECK(EcdsaFreezeLockedInAfter(Tip(), *m_node.chainman));
    BOOST_CHECK(instantsend::FreezeRefusesLock(*m_node.chainman, *m_node.mempool, large.GetHash()));
    BOOST_CHECK(!EcdsaFreezeLockedInAfter(Tip()->pprev, *m_node.chainman));

    MineTo(398);
    BOOST_REQUIRE(!DeploymentActiveAfter(Tip(), *m_node.chainman, Consensus::DEPLOYMENT_PQAI2));
    BOOST_CHECK(InMempool(large));
    MineTo(399);
    BOOST_REQUIRE(DeploymentActiveAfter(Tip(), *m_node.chainman, Consensus::DEPLOYMENT_PQAI2));
    BOOST_CHECK(!InMempool(large));
    BOOST_CHECK_EQUAL(Accept(large), FROZEN);
    BOOST_CHECK_EQUAL(Validity({large}), "block-validation-failed");
}

BOOST_AUTO_TEST_SUITE_END()
