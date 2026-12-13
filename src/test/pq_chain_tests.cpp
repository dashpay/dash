// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainlock/chainlock.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <evo/evochainstate.h>
#include <evo/evodb.h>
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

//! The chain of witness_chain_tests, with pqai2 from height 160 by miners' signals, and an output
//! whose tree has an ML-DSA-65 leaf and an SLH-DSA-SHA2-128s leaf
struct PqChainSetup : public TestChainSetup {
    PqChainSetup() :
        TestChainSetup{124,
                       ChainType::REGTEST,
                       {"-dip3params=109:120", "-testactivationheight=v19@130", "-testactivationheight=v20@130",
                        "-testactivationheight=mn_rr@141", "-testactivationheight=v24@140",
                        "-vbparams=pqai:1598888070:9999999999:150:1:1:1:5:0",
                        "-vbparams=pqai2:1598888070:9999999999:160:1:1:1:5:0", "-acceptnonstdtxn=1"}},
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
    std::string Accept(const CMutableTransaction& tx)
    {
        const MempoolAcceptResult result{
            WITH_LOCK(::cs_main, return m_node.chainman->ProcessTransaction(MakeTransactionRef(tx)))};
        return result.m_result_type == MempoolAcceptResult::ResultType::VALID ? "" : result.m_state.GetRejectReason();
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

BOOST_AUTO_TEST_SUITE_END()
