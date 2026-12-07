// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/tx_verify.h>
#include <core_io.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <evo/evodb.h>
#include <evo/snapshot_types.h>
#include <hash.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <key.h>
#include <key_io.h>
#include <policy/policy.h>
#include <pow.h>
#include <pqsig/pqscript.h>
#include <pqsig/pqsig.h>
#include <pqsig/rules.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <spork.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <validation.h>
#include <validationinterface.h>
#include <versionbits.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <tuple>
#include <utility>
#include <vector>

bool CheckInputScripts(const CTransaction& tx, TxValidationState& state,
                       const CCoinsViewCache& inputs, unsigned int flags, bool cacheSigStore,
                       bool cacheFullScriptStore, PrecomputedTransactionData& txdata,
                       std::vector<CScriptCheck>* pvChecks, const EcdsaFreeze* freeze = nullptr,
                       std::vector<COutPoint>* ecdsa_only_large_inputs = nullptr) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

namespace {
using valtype = std::vector<unsigned char>;

constexpr unsigned int PQ_FLAGS{STANDARD_PQ_SCRIPT_VERIFY_FLAGS};

struct ShrincsKey {
    shrincs::SecKey sk;
    shrincs::PubKey pk;
    pqsig::TypedPubKey typed;
};

ShrincsKey MakeShrincsKey(uint8_t tweak, uint8_t depth = 4)
{
    std::vector<uint8_t> seed(shrincs::SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i * 7 + tweak);
    ShrincsKey key;
    BOOST_REQUIRE(shrincs::KeyGen(seed, shrincs::SHAPE_UNBALANCED, depth, key.sk, key.pk));
    key.typed = pqsig::TypedShrincsPubKey(key.pk);
    return key;
}

struct SlhDsaKey {
    pqsig::SlhDsaSecKey sk;
    pqsig::SlhDsaPubKey pk;
    pqsig::TypedPubKey typed;
};

SlhDsaKey MakeSlhDsaKey(uint8_t tweak)
{
    std::vector<uint8_t> seed(pqsig::SLHDSA_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i * 3 + tweak);
    SlhDsaKey key;
    BOOST_REQUIRE(pqsig::SlhDsaKeyGen(seed, key.sk, key.pk));
    key.typed = pqsig::TypedSlhDsaPubKey(key.pk);
    return key;
}

struct MlDsaKey {
    pqsig::MlDsa44SecKey sk;
    pqsig::MlDsa44PubKey pk;
    pqsig::TypedPubKey typed;
};

MlDsaKey MakeMlDsaKey(uint8_t tweak)
{
    std::vector<uint8_t> seed(pqsig::MLDSA44_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i * 5 + tweak);
    MlDsaKey key;
    BOOST_REQUIRE(pqsig::MlDsa44KeyGen(seed, key.sk, key.pk));
    key.typed = pqsig::TypedMlDsa44PubKey(key.pk);
    return key;
}

struct MlDsa65Key {
    pqsig::MlDsa65SecKey sk;
    pqsig::MlDsa65PubKey pk;
    pqsig::TypedPubKey typed;
};

MlDsa65Key MakeMlDsa65Key(uint8_t tweak)
{
    std::vector<uint8_t> seed(pqsig::MLDSA65_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i * 7 + tweak);
    MlDsa65Key key;
    BOOST_REQUIRE(pqsig::MlDsa65KeyGen(seed, key.sk, key.pk));
    key.typed = pqsig::TypedMlDsa65PubKey(key.pk);
    return key;
}

CKey MakeEcdsaKey(uint8_t tweak)
{
    std::array<unsigned char, 32> secret;
    secret.fill(tweak);
    secret[0] = 1;
    CKey key;
    key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}

/** A transaction that spends the given outputs, one per input, and the data to check it with. */
struct SpendContext {
    std::vector<CTxOut> spent;
    CMutableTransaction tx;

    explicit SpendContext(std::vector<CTxOut> spent_in) : spent{std::move(spent_in)}
    {
        tx.nVersion = 2;
        tx.nLockTime = 7;
        for (size_t i = 0; i < spent.size(); ++i) {
            tx.vin.emplace_back(COutPoint{uint256{static_cast<uint8_t>(i + 1)}, static_cast<uint32_t>(i)}, CScript{}, 0xfffffffe - i);
        }
        tx.vout.emplace_back(40 * COIN, CScript{} << OP_TRUE);
        tx.vout.emplace_back(2 * COIN, CScript{} << OP_2 << OP_DROP << OP_TRUE);
    }

    PrecomputedTransactionData TxData() const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        return txdata;
    }

    uint256 SigHash(size_t in, const uint256& leaf_hash, uint8_t hash_type, uint8_t key_type) const
    {
        ScriptExecutionData execdata;
        execdata.m_leaf_hash = leaf_hash;
        execdata.m_leaf_hash_init = true;
        uint256 hash;
        const PrecomputedTransactionData txdata{TxData()};
        BOOST_REQUIRE(SignatureHashPQ(hash, execdata, tx, in, hash_type, key_type, txdata));
        return hash;
    }

    ScriptError Verify(size_t in, unsigned int flags = PQ_FLAGS) const
    {
        const PrecomputedTransactionData txdata{TxData()};
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        const MutableTransactionSignatureChecker checker{&tx, static_cast<unsigned int>(in), spent[in].nValue, txdata, MissingDataBehavior::FAIL};
        const bool ok{VerifyScript(tx.vin[in].scriptSig, spent[in].scriptPubKey, &tx.vin[in].scriptWitness, flags, checker, &err)};
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        return err;
    }
};

valtype WithHashType(valtype sig, uint8_t hash_type = SIGHASH_ALL)
{
    sig.push_back(hash_type);
    return sig;
}

valtype ShrincsSig(const SpendContext& ctx, size_t in, const uint256& leaf_hash, const ShrincsKey& key,
                   std::optional<uint64_t> state, uint8_t hash_type = SIGHASH_ALL)
{
    const uint256 sighash{ctx.SigHash(in, leaf_hash, hash_type, pqsig::KEY_TYPE_SHRINCS)};
    auto sig = shrincs::Sign(sighash, {}, key.sk, state);
    BOOST_REQUIRE(sig.has_value());
    return WithHashType(*sig, hash_type);
}

valtype SlhDsaSig(const SpendContext& ctx, size_t in, const uint256& leaf_hash, const SlhDsaKey& key, uint8_t hash_type = SIGHASH_ALL)
{
    const uint256 sighash{ctx.SigHash(in, leaf_hash, hash_type, pqsig::KEY_TYPE_SLHDSA_SHA2_128S)};
    std::vector<uint8_t> sig;
    BOOST_REQUIRE(pqsig::SlhDsaSign(sighash, key.sk, {}, sig));
    return WithHashType(sig, hash_type);
}

valtype MlDsaSig(const SpendContext& ctx, size_t in, const uint256& leaf_hash, const MlDsaKey& key, uint8_t hash_type = SIGHASH_ALL)
{
    const uint256 sighash{ctx.SigHash(in, leaf_hash, hash_type, pqsig::KEY_TYPE_MLDSA44)};
    std::vector<uint8_t> sig;
    BOOST_REQUIRE(pqsig::MlDsa44Sign(sighash, key.sk, std::vector<uint8_t>(pqsig::MLDSA44_RND_SIZE, 0), sig));
    return WithHashType(sig, hash_type);
}

valtype MlDsa65Sig(const SpendContext& ctx, size_t in, const uint256& leaf_hash, const MlDsa65Key& key, uint8_t hash_type = SIGHASH_ALL)
{
    const uint256 sighash{ctx.SigHash(in, leaf_hash, hash_type, pqsig::KEY_TYPE_MLDSA65)};
    std::vector<uint8_t> sig;
    BOOST_REQUIRE(pqsig::MlDsa65Sign(sighash, key.sk, std::vector<uint8_t>(pqsig::MLDSA65_RND_SIZE, 0), sig));
    return WithHashType(sig, hash_type);
}

valtype EcdsaSig(const SpendContext& ctx, size_t in, const uint256& leaf_hash, const CKey& key, uint8_t hash_type = SIGHASH_ALL)
{
    const uint256 sighash{ctx.SigHash(in, leaf_hash, hash_type, key.GetPubKey()[0])};
    valtype sig;
    BOOST_REQUIRE(key.Sign(sighash, sig));
    return WithHashType(sig, hash_type);
}

/** Witness of a spend: the stack elements, bottom first, then the leaf script and control block. */
CScriptWitness SpendWitness(const std::vector<valtype>& stack, const pqsig::LeafSpend& leaf)
{
    CScriptWitness witness;
    witness.stack = stack;
    witness.stack.emplace_back(leaf.script.begin(), leaf.script.end());
    witness.stack.push_back(leaf.control);
    return witness;
}

/** Give an input a witness and the scriptSig that commits to it. */
void SetWitness(CTxIn& in, const std::vector<valtype>& witness_stack)
{
    in.scriptWitness.stack = witness_stack;
    in.scriptSig = WitnessCommitmentScript(in.scriptWitness);
}

void SetSpend(CTxIn& in, const std::vector<valtype>& stack, const pqsig::LeafSpend& leaf)
{
    SetWitness(in, SpendWitness(stack, leaf).stack);
}

/** The serialized size of the witness of an input, which is what its validation budget follows. */
size_t WitnessSize(const CTxIn& in) { return ::GetSerializeSize(in.scriptWitness.stack); }

pqsig::ScriptTree SingleLeaf(const CScript& leaf_script)
{
    const auto tree = pqsig::BuildScriptTree({leaf_script});
    BOOST_REQUIRE(tree.has_value());
    return *tree;
}

CTxOut PQOutput(const pqsig::ScriptTree& tree, CAmount amount = 50 * COIN)
{
    return CTxOut{amount, pqsig::ScriptForMerkleRoot(tree.root)};
}

uint256 LeafHash(const pqsig::LeafSpend& leaf)
{
    return ComputePQLeafHash(PQ_LEAF_VERSION, leaf.script);
}

/** The chains the tests select have no schedule for post-quantum outputs. Most tests need one. */
void SelectParamsWithPQ(ChainType chain)
{
    SelectParams(chain);
    SetPQOutputsKnown(true);
}

struct PQOutputsKnownSetup : BasicTestingSetup {
    PQOutputsKnownSetup() { SetPQOutputsKnown(true); }
    ~PQOutputsKnownSetup() { SetPQOutputsKnown(false); }
};
//! The same with the node's managers, for the rules that ask the InstantSend manager
struct PQOutputsKnownTestingSetup : TestingSetup {
    PQOutputsKnownTestingSetup() { SetPQOutputsKnown(true); }
    ~PQOutputsKnownTestingSetup() { SetPQOutputsKnown(false); }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_script_tests, PQOutputsKnownSetup)

BOOST_AUTO_TEST_CASE(unknown_without_a_schedule)
{
    // On a chain whose rules do not schedule post-quantum outputs, the script is one of the many
    // that mean nothing and the address is not one: mainnet and testnet as they are. (Regtest
    // can activate pqai2, and knows them.)
    const CScript spk{pqsig::ScriptForMerkleRoot(uint256::ONE)};
    const std::string address{EncodeDestination(PQMerkleRoot{uint256::ONE})};
    SelectParams(ChainType::REGTEST);
    BOOST_CHECK(ArePQOutputsKnown());
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET}) {
        SelectParams(chain);
        BOOST_CHECK(!ArePQOutputsKnown());
        std::vector<valtype> solutions;
        BOOST_CHECK(Solver(spk, solutions) == TxoutType::NONSTANDARD);
        CTxDestination dest;
        BOOST_CHECK(!ExtractDestination(spk, dest));
        BOOST_CHECK(!IsValidDestination(DecodeDestination(EncodeDestination(PQMerkleRoot{uint256::ONE}))));
        TxoutType type;
        BOOST_CHECK(!IsStandard(spk, std::nullopt, type, /*pq_active=*/true));
    }
    SelectParams(ChainType::MAIN);
    BOOST_CHECK(!IsValidDestination(DecodeDestination(address)));
    SetPQOutputsKnown(true);
    BOOST_CHECK(IsValidDestination(DecodeDestination(address)));
}

BOOST_AUTO_TEST_CASE(described_as_a_post_quantum_output_only_when_active)
{
    // What the node takes the script for does not follow the tip of its chain: a wallet's own
    // outputs and addresses are the same before and after a block. What the node tells whoever
    // asks about the script does: until the outputs are active, anyone can spend it.
    const CScript spk{PQOutput(SingleLeaf(CScript{} << OP_TRUE)).scriptPubKey};
    const auto described{[&] {
        UniValue out{UniValue::VOBJ};
        ScriptToUniv(spk, out, /*include_hex=*/true, /*include_address=*/true);
        return out;
    }};
    std::vector<valtype> solutions;
    const UniValue before{described()};
    BOOST_CHECK_EQUAL(before["type"].get_str(), "nonstandard");
    BOOST_CHECK(!before.exists("address"));
    BOOST_CHECK_EQUAL(before["desc"].get_str().substr(0, 8), "raw(5220");
    BOOST_CHECK(Solver(spk, solutions) == TxoutType::PQ_MERKLEROOT);

    pqsig::SetOutputsActiveAtTip(true);
    const UniValue active{described()};
    BOOST_CHECK_EQUAL(active["type"].get_str(), GetTxnOutputType(TxoutType::PQ_MERKLEROOT));
    BOOST_CHECK(active.exists("address"));
    BOOST_CHECK(active["desc"].get_str().substr(0, 4) != "raw(");
    pqsig::SetOutputsActiveAtTip(false);
    BOOST_CHECK_EQUAL(described().write(), before.write());
    BOOST_CHECK(Solver(spk, solutions) == TxoutType::PQ_MERKLEROOT);
}

BOOST_AUTO_TEST_CASE(pq_deployments_on_each_network)
{
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST}) {
        const auto params = CreateChainParams(*m_node.args, chain);
        const Consensus::Params& consensus{params->GetConsensus()};
        // The outputs come with pqai2, which regtest can activate and the other networks cannot
        BOOST_CHECK_EQUAL(consensus.vDeployments[Consensus::DEPLOYMENT_PQAI2].nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE, chain != ChainType::REGTEST);
        BOOST_CHECK_EQUAL(consensus.vDeployments[Consensus::DEPLOYMENT_PQAI2].bit, 17);
        // The freeze is an EHF deployment on bit 18 without a timeout, which only regtest can
        // activate until its start is set
        const Consensus::BIP9Deployment& freeze{consensus.vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE]};
        BOOST_CHECK_EQUAL(freeze.bit, 18);
        BOOST_CHECK(freeze.useEHF);
        BOOST_CHECK_EQUAL(freeze.nTimeout, Consensus::BIP9Deployment::NO_TIMEOUT);
        BOOST_CHECK_EQUAL(freeze.nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE, chain != ChainType::REGTEST);
        BOOST_CHECK(consensus.PQMasternodePayoutHeight == std::numeric_limits<int>::max());
        // The freeze opens post-quantum payouts on every network
        BOOST_CHECK(consensus.fPQMasternodePayoutsWithFreeze);
    }
    // On no network can the freeze come while masternodes can only be paid, and withdraw their
    // collateral, at outputs it freezes
    const auto freeze_leaves_a_way_out{[](const Consensus::Params& consensus) {
        return consensus.vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE].nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE ||
               consensus.fPQMasternodePayoutsWithFreeze || consensus.PQMasternodePayoutHeight != std::numeric_limits<int>::max();
    }};
    CChainParams::DevNetOptions any_devnet;
    any_devnet.name = "pq";
    std::vector<std::unique_ptr<const CChainParams>> networks;
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST}) networks.push_back(CreateChainParams(*m_node.args, chain));
    networks.push_back(CChainParams::DevNet(any_devnet));
    for (const auto& params : networks) {
        BOOST_CHECK(freeze_leaves_a_way_out(params->GetConsensus()));
        Consensus::Params scheduled_without{params->GetConsensus()};
        scheduled_without.vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE].nStartTime = 0;
        scheduled_without.fPQMasternodePayoutsWithFreeze = false;
        scheduled_without.PQMasternodePayoutHeight = std::numeric_limits<int>::max();
        BOOST_CHECK(!freeze_leaves_a_way_out(scheduled_without));
    }
    BOOST_CHECK_EQUAL(pqsig::ECDSA_FREEZE_MIN_EXCLUSIVE, 100 * COIN);
    BOOST_CHECK(!pqsig::IsFreezeAmount(100 * COIN));
    BOOST_CHECK(pqsig::IsFreezeAmount(100 * COIN + 1));
    // A devnet opens payouts with the freeze unless it is told not to
    CChainParams::DevNetOptions devnet;
    devnet.name = "pq";
    BOOST_CHECK(CChainParams::DevNet(devnet)->GetConsensus().fPQMasternodePayoutsWithFreeze);
    BOOST_CHECK_EQUAL(CChainParams::DevNet(devnet)->GetConsensus().vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE].nStartTime, 0);
    devnet.pq.masternode_payouts_with_freeze = false;
    BOOST_CHECK(!CChainParams::DevNet(devnet)->GetConsensus().fPQMasternodePayoutsWithFreeze);
}

BOOST_AUTO_TEST_CASE(a_change_of_the_parameters_reaches_back_only_as_far_as_it_judges_otherwise)
{
    // A chain on which post-quantum outputs are active from the start, and every block signals the freeze
    Consensus::Params base{CreateChainParams(*m_node.args, ChainType::REGTEST)->GetConsensus()};
    base.vDeployments[Consensus::DEPLOYMENT_PQAI2].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
    base.vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
    // (counted from miners' version bits: this test has no masternodes to signal)
    base.vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE].useEHF = false;
    base.fPQMasternodePayoutsWithFreeze = false;
    std::vector<CBlockIndex> blocks(40);
    for (size_t i = 0; i < blocks.size(); ++i) {
        blocks[i].nHeight = static_cast<int>(i);
        blocks[i].pprev = i > 0 ? &blocks[i - 1] : nullptr;
        blocks[i].nVersion = VERSIONBITS_TOP_BITS | (1 << 18);
    }
    CChain chain;
    chain.SetTip(blocks.back());
    const int above_tip{chain.Height() + 1};
    const auto from{[&](const std::function<void(Consensus::Params&)>& change, bool revision_changed = false) {
        Consensus::Params other{base};
        change(other);
        return pqsig::FirstHeightJudgedOtherwise(chain, base, other, revision_changed);
    }};

    BOOST_CHECK_EQUAL(from([](Consensus::Params&) {}), above_tip);
    // A payout height above the tip, or a start of the freeze still to come, judges no block otherwise
    BOOST_CHECK_EQUAL(from([](Consensus::Params& p) { p.PQMasternodePayoutHeight = 1000; }), above_tip);
    BOOST_CHECK_EQUAL(from([](Consensus::Params& p) { p.vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE].nStartTime = 4'000'000'000; }), above_tip);
    BOOST_CHECK_EQUAL(from([](Consensus::Params& p) { p.fPQMasternodePayoutsWithFreeze = true; }), above_tip);
    // One within the chain reaches back to where it takes effect
    BOOST_CHECK_EQUAL(from([](Consensus::Params& p) { p.PQMasternodePayoutHeight = 20; }), 20);
    {
        Consensus::Params freezing{base};
        Consensus::BIP9Deployment& freeze{freezing.vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE]};
        freeze.nStartTime = 0;
        freeze.nWindowSize = 10;
        freeze.nThresholdStart = 8;
        freeze.nThresholdMin = 8;
        freeze.nFalloffCoeff = 5;
        const int locked_in{pqsig::FirstHeightJudgedOtherwise(chain, base, freezing, false)};
        BOOST_CHECK(locked_in > 1 && locked_in < above_tip);
        VersionBitsCache cache;
        BOOST_CHECK(pqsig::GetPQState(chain[locked_in - 1], freezing, cache).freeze_locked_in);
        BOOST_CHECK(!pqsig::GetPQState(chain[locked_in - 2], freezing, cache).freeze_locked_in);
    }
    // Without the outputs, or under another revision of the rules, every block from the first is judged otherwise
    BOOST_CHECK_EQUAL(from([](Consensus::Params& p) { p.vDeployments[Consensus::DEPLOYMENT_PQAI2].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE; }), 1);
    BOOST_CHECK_EQUAL(from([](Consensus::Params&) {}, /*revision_changed=*/true), 1);
}

BOOST_AUTO_TEST_CASE(what_the_block_index_records_of_the_rules)
{
    // That a block was connected under the post-quantum rules holds under one value of this
    // hash. Everything the rules read when a block is connected is in it, and nothing else.
    const auto params = CreateChainParams(*m_node.args, ChainType::REGTEST);
    const Consensus::Params base{params->GetConsensus()};
    const uint256 hash{pqsig::PQRulesParamsHash(base)};
    BOOST_CHECK(pqsig::PQRulesParamsHash(base) == hash);

    const auto changed{[&](const std::function<void(Consensus::Params&)>& change) {
        Consensus::Params other{base};
        change(other);
        // and what is kept of them is put back as it was
        Consensus::Params restored{base};
        pqsig::ApplyPQRulesParams(restored, pqsig::PQRulesParamsOf(other));
        BOOST_CHECK(pqsig::PQRulesParamsHash(restored) == pqsig::PQRulesParamsHash(other));
        return pqsig::PQRulesParamsHash(other) != hash;
    }};
    for (const Consensus::DeploymentPos pos : {Consensus::DEPLOYMENT_PQAI2, Consensus::DEPLOYMENT_ECDSA_FREEZE}) {
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nStartTime += 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nTimeout = 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].min_activation_height += 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nWindowSize += 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nThresholdStart += 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nThresholdMin += 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nFalloffCoeff += 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].useEHF = !p.vDeployments[pos].useEHF; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].bit += 1; }));
    }
    BOOST_CHECK(changed([](Consensus::Params& p) { p.PQMasternodePayoutHeight = 1000; }));
    BOOST_CHECK(changed([](Consensus::Params& p) { p.fPQMasternodePayoutsWithFreeze = !p.fPQMasternodePayoutsWithFreeze; }));

    // A parameter these rules do not read sends no node back over its chain
    BOOST_CHECK(!changed([](Consensus::Params& p) { p.vDeployments[Consensus::DEPLOYMENT_V24].nStartTime = 0; }));
    BOOST_CHECK(!changed([](Consensus::Params& p) { p.nPowTargetSpacing += 1; }));
    BOOST_CHECK(!changed([](Consensus::Params& p) { p.IPv4OptionalHeight = 7; }));

    // The revision of the rules is in it: the hash of the parameters of the main network is
    // fixed here, so that whoever changes it sees that nodes will connect their blocks again
    const auto main_params = CreateChainParams(*m_node.args, ChainType::MAIN);
    BOOST_CHECK_EQUAL(pqsig::PQ_RULES_REVISION, 15);
    BOOST_CHECK_EQUAL(pqsig::PQRulesParamsHash(main_params->GetConsensus()).ToString(), "2ad0e6f2804625b66aec1fbba2461df426b96f4e2c8809a827830b4a1526d8ef");
}

//! A regtest chain on which pqai2 can never activate, as on mainnet and testnet today
struct UnscheduledChain100Setup : TestChain100Setup {
    UnscheduledChain100Setup() : TestChain100Setup{ChainType::REGTEST, {"-vbparams=pqai2:-2:0"}} {}
};

BOOST_FIXTURE_TEST_CASE(nothing_recorded_where_nothing_is_scheduled, UnscheduledChain100Setup)
{
    // Where the outputs are not scheduled, the block index is what a version without this code
    // writes: no entry carries a bit of ours, and nothing is stored next to the entries
    LOCK(::cs_main);
    ChainstateManager& chainman{*m_node.chainman};
    BOOST_REQUIRE_EQUAL(chainman.ActiveChain().Height(), 100);
    bilingual_str error;
    BOOST_REQUIRE(chainman.DropStalePQChecks(error));
    for (const auto& [hash, index] : chainman.m_blockman.m_block_index) {
        BOOST_CHECK_EQUAL(index.nStatus & (BLOCK_PQ_DRAFT_MARK | BLOCK_PQ_CHECKED), 0U);
    }
    const std::string key{"pqrulesparams"};
    const std::string draft_key{"pqtripwiremarkparams"};
    uint256 stored;
    BOOST_CHECK(!chainman.m_blockman.m_block_tree_db->Read(key, stored));
    BOOST_REQUIRE(chainman.DisconnectPQUntrackedBlocks(error));
    BOOST_CHECK_EQUAL(chainman.ActiveChain().Height(), 100);

    // What an earlier build of this code left there is taken out: its bits and its record,
    // under its key and under the key of an earlier draft
    CBlockIndex* const marked{chainman.ActiveChain()[50]};
    marked->nStatus |= BLOCK_PQ_DRAFT_MARK | BLOCK_PQ_CHECKED;
    BOOST_REQUIRE(chainman.m_blockman.m_block_tree_db->Write(key, uint256::ONE));
    BOOST_REQUIRE(chainman.m_blockman.m_block_tree_db->Write(draft_key, uint256::ONE));
    BOOST_REQUIRE(chainman.DropStalePQChecks(error));
    BOOST_CHECK_EQUAL(marked->nStatus & (BLOCK_PQ_DRAFT_MARK | BLOCK_PQ_CHECKED), 0U);
    BOOST_CHECK(!chainman.m_blockman.m_block_tree_db->Read(key, stored));
    BOOST_CHECK(!chainman.m_blockman.m_block_tree_db->Read(draft_key, stored));
    BOOST_REQUIRE(chainman.DropStalePQChecks(error));
    BOOST_CHECK(!chainman.m_blockman.m_block_tree_db->Read(key, stored));
}

namespace {
//! The signals of the deployment, as a chain state that does not hold them answers
template <typename Error>
struct MissingSignals final : AbstractEHFManager {
    Signals GetSignalsStage(const CBlockIndex* const) override { throw Error{"no signals here"}; }
};

template <typename Error>
void CheckWithoutSignals(const CBlockIndex* tip, ChainstateManager& chainman, WitnessRule expected) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    BOOST_REQUIRE(ArePQOutputsKnown());
    MissingSignals<Error> missing;
    // (the node's manager is back however the checks end)
    const auto restore{[node_manager = AbstractEHFManager::getInstance().get()](void*) { AbstractEHFManager::SetInstance(node_manager); }};
    AbstractEHFManager::SetInstance(&missing);
    const std::unique_ptr<void, decltype(restore)> restored{&missing, restore};
    bool thrown{false};
    try {
        GetPQState(tip, chainman);
    } catch (const Error&) {
        thrown = true;
    }
    BOOST_CHECK(thrown);
    BOOST_CHECK(GetWitnessRule(tip, chainman) == expected);
}

//! A deployment that starts after every block of this chain
struct PQStartsLaterSetup : TestChain100Setup {
    PQStartsLaterSetup() : TestChain100Setup{ChainType::REGTEST, {"-vbparams=pqai2:9999999990:9999999999:0:10:8:8:5:1"}} {}
};
//! One that may be active only from a height above this chain's
struct PQActiveHigherSetup : TestChain100Setup {
    PQActiveHigherSetup() : TestChain100Setup{ChainType::REGTEST, {"-vbparams=pqai2:0:9999999999:1000:10:8:8:5:1"}} {}
};
//! One that has started, in windows of 10 blocks, and that no signal has started yet
struct PQWindowsOfTenSetup : TestChain100Setup {
    PQWindowsOfTenSetup() : TestChain100Setup{ChainType::REGTEST, {"-vbparams=pqai2:0:9999999999:0:10:8:8:5:1"}} {}
};

//! The signals up to a height, as a chain state that has connected the blocks up to it alone holds them
struct SignalsUpTo final : AbstractEHFManager {
    int height{0};
    Signals GetSignalsStage(const CBlockIndex* const pindex) override
    {
        if (pindex != nullptr && pindex->nHeight > height) throw BlockDataUnavailableError{"no signals here"};
        return {};
    }
};
} // namespace

BOOST_FIXTURE_TEST_CASE(the_state_of_the_outputs_where_the_evo_state_cannot_tell, TestChain100Setup)
{
    // A chain state that lacks the signals the deployment (an EHF start on regtest) is read from,
    // as one loaded from a snapshot does below its base, cannot tell whether the outputs are
    // active: it says so, and nothing is thrown at its caller
    LOCK(::cs_main);
    ChainstateManager& chainman{*m_node.chainman};
    const CBlockIndex* const tip{chainman.ActiveChain().Tip()};
    BOOST_CHECK(GetWitnessRule(tip, chainman) == WitnessRule::INACTIVE);
    CheckWithoutSignals<BlockDataUnavailableError>(tip, chainman, WitnessRule::UNKNOWN);
    CheckWithoutSignals<EvoDbMissingStateError>(tip, chainman, WitnessRule::UNKNOWN);
    BOOST_CHECK(GetWitnessRule(tip, chainman) == WitnessRule::INACTIVE);
}

BOOST_FIXTURE_TEST_CASE(the_state_of_the_outputs_before_the_start_time, PQStartsLaterSetup)
{
    // Without the signals the headers still show it: nothing is active before the start time
    LOCK(::cs_main);
    ChainstateManager& chainman{*m_node.chainman};
    CheckWithoutSignals<BlockDataUnavailableError>(chainman.ActiveChain().Tip(), chainman, WitnessRule::INACTIVE);
}

BOOST_FIXTURE_TEST_CASE(the_state_of_the_outputs_from_a_connected_block_below, PQWindowsOfTenSetup)
{
    // Where neither tells, the state after a connected block below does, for as many windows as
    // the deployment needs to become active from it: three, from one waiting for its start
    ChainstateManager& chainman{*m_node.chainman};
    const CBlockIndex* const far_tip{WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    for (const auto& [connected, expected] : {std::pair{89, WitnessRule::INACTIVE}, std::pair{69, WitnessRule::UNKNOWN}}) {
        BlockValidationState state;
        BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(state, WITH_LOCK(::cs_main, return chainman.ActiveChain()[connected + 1])));
        LOCK(::cs_main);
        BOOST_REQUIRE_EQUAL(chainman.ActiveChain().Height(), connected);
        SignalsUpTo signals;
        signals.height = connected;
        const auto restore{[node_manager = AbstractEHFManager::getInstance().get()](void*) { AbstractEHFManager::SetInstance(node_manager); }};
        AbstractEHFManager::SetInstance(&signals);
        const std::unique_ptr<void, decltype(restore)> restored{&signals, restore};
        BOOST_CHECK_THROW(GetPQState(far_tip, chainman), BlockDataUnavailableError);
        BOOST_CHECK(GetWitnessRule(far_tip, chainman) == expected);
    }
}

BOOST_FIXTURE_TEST_CASE(the_state_of_the_outputs_below_the_activation_height, PQActiveHigherSetup)
{
    // nor below the height from which the deployment may be active
    LOCK(::cs_main);
    ChainstateManager& chainman{*m_node.chainman};
    CheckWithoutSignals<EvoDbMissingStateError>(chainman.ActiveChain().Tip(), chainman, WitnessRule::INACTIVE);
}

BOOST_AUTO_TEST_CASE(dip_test_vectors)
{
    // The fixed values the DIP lists under "Test vectors"
    valtype counting(32);
    for (size_t i = 0; i < counting.size(); ++i) counting[i] = static_cast<unsigned char>(i);
    const uint256 counting_root{counting};
    BOOST_CHECK_EQUAL(HexStr(pqsig::ScriptForMerkleRoot(counting_root)), "5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    BOOST_CHECK_EQUAL(EncodeDestination(PQMerkleRoot{counting_root}), "dash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p735sl35");

    // From here on the values are those contrib/pqsig/gen_dip_vectors.py computes from the
    // text of the DIP, and of DIP-18 for the addresses, with no code of ours.
    pqsig::TypedPubKey slhdsa_key{pqsig::KEY_TYPE_SLHDSA_SHA2_128S};
    for (unsigned char i = 1; i <= 32; ++i) slhdsa_key.push_back(i);
    pqsig::TypedPubKey shrincs_key{pqsig::KEY_TYPE_SHRINCS};
    for (unsigned char i = 1; i <= 48; ++i) shrincs_key.push_back(i);
    const pqsig::TypedPubKey ecdsa_key{ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
    const CScript leaf_a{pqsig::AllOfLeafScript({slhdsa_key})};
    const CScript leaf_b{pqsig::AllOfLeafScript({shrincs_key})};
    const CScript leaf_c{pqsig::AllOfLeafScript({ecdsa_key})};
    BOOST_CHECK_EQUAL(HexStr(leaf_a), "21100102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20ac");
    BOOST_CHECK_EQUAL(HexStr(leaf_b), "31010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30ac");
    BOOST_CHECK_EQUAL(HexStr(leaf_c), "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac");
    const uint256 hash_a{ComputePQLeafHash(PQ_LEAF_VERSION, leaf_a)};
    const uint256 hash_b{ComputePQLeafHash(PQ_LEAF_VERSION, leaf_b)};
    const uint256 hash_c{ComputePQLeafHash(PQ_LEAF_VERSION, leaf_c)};
    BOOST_CHECK_EQUAL(HexStr(hash_a), "469005860639b70e270dcf9b76691037b25ebbcc1864c7a969407d018c76416a");
    BOOST_CHECK_EQUAL(HexStr(hash_b), "ffbf7a80a03a5f76ee14be30ef94939b6f30bcc23b74540dbbe2500924c103b0");
    BOOST_CHECK_EQUAL(HexStr(hash_c), "6e083c7c4c0e68871137e3b582cb9f20a1617290589d705a2a992bc663f644ac");

    const pqsig::ScriptTree one_leaf{SingleLeaf(leaf_a)};
    BOOST_CHECK(one_leaf.root == hash_a);
    BOOST_CHECK_EQUAL(HexStr(one_leaf.leaves[0].control), "d1");
    BOOST_CHECK_EQUAL(EncodeDestination(PQMerkleRoot{one_leaf.root}), "dash1xprfqpvxqcumwr38ph8ekanfzqmmyh4mesvxf3afd9q86qvvweqk59ch2h6");

    const auto two_leaves{pqsig::BuildScriptTree({leaf_a, leaf_b})};
    BOOST_REQUIRE(two_leaves);
    BOOST_CHECK_EQUAL(HexStr(two_leaves->root), "b5f1d484fbbb53afdede90802432d51bf1d931318d98dd46f7791fe35a2d9d33");
    BOOST_CHECK_EQUAL(HexStr(two_leaves->leaves[0].control), "d1" + HexStr(hash_b));
    BOOST_CHECK_EQUAL(HexStr(two_leaves->leaves[1].control), "d1" + HexStr(hash_a));
    BOOST_CHECK_EQUAL(EncodeDestination(PQMerkleRoot{two_leaves->root}), "dash1xz6lr4yylwa48t77m6ggqfpj65dlrkf3xxxe3h2x7au3lc669kwnx7pxwt2");

    // Signature hashes. Input 0 spends the one-leaf tree of leaf c, input 1 the two-leaf tree of
    // a and b; once in a plain transaction, once in one that carries a payload.
    SpendContext ctx{{CTxOut{50 * COIN, pqsig::ScriptForMerkleRoot(hash_c)}, CTxOut{30 * COIN, pqsig::ScriptForMerkleRoot(two_leaves->root)}}};
    const auto sighash{[&](size_t in, const uint256& leaf, uint8_t hash_type, uint8_t key_type) {
        return HexStr(ctx.SigHash(in, leaf, hash_type, key_type));
    }};
    BOOST_CHECK_EQUAL(sighash(0, hash_c, SIGHASH_ALL, 0x02), "74b0db6c246606f273b31ee5294d493176457a5dbdafb068f9b069435d158f3c");
    BOOST_CHECK_EQUAL(sighash(1, hash_a, SIGHASH_ALL, pqsig::KEY_TYPE_SLHDSA_SHA2_128S), "a6c956caae95d2c0f7a5e7be21f96099ab2a2b7dffd8e6891856b32bea0a9bf6");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_ALL, pqsig::KEY_TYPE_SHRINCS), "f9573f248bb28d537beba1b5c888f9cfbdfa37e35974a613f1763f3763034808");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_NONE, pqsig::KEY_TYPE_SHRINCS), "e136a39fbae9cfa4fe66375bdc71bee88a902ceeced09706f5909bbd3361466e");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_SINGLE, pqsig::KEY_TYPE_SHRINCS), "486a5a386c3279c93124b358dd32c262c11b2ebf92791d079a730c956d0f8b17");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_ALL | SIGHASH_ANYONECANPAY, pqsig::KEY_TYPE_SHRINCS), "797e2a6b51032e7e27a5aab80ccc8fca5657143983a2548a63f3f4aaae96b0ec");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_NONE | SIGHASH_ANYONECANPAY, pqsig::KEY_TYPE_SHRINCS), "346863dc5f6139f74199d84595794970b7970b74efdef7b474253736a6246b50");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, pqsig::KEY_TYPE_SHRINCS), "2df0e77698ec6182394c6712fb092751493bf85cd4f19654f711d8ff5ac30fdc");
    ctx.tx.nVersion = 3;
    ctx.tx.nType = 8;
    for (unsigned char byte = 0xa0; byte < 0xb0; ++byte) ctx.tx.vExtraPayload.push_back(byte);
    BOOST_CHECK_EQUAL(sighash(0, hash_c, SIGHASH_ALL, 0x02), "cef87661a593a509f1ba83a2131bfc5c8fdeca70807145fba11b1949300a1044");
    BOOST_CHECK_EQUAL(sighash(1, hash_a, SIGHASH_ALL, pqsig::KEY_TYPE_SLHDSA_SHA2_128S), "9cee19ef939ac1a0f2da513056086e04645d29d31e50225f1be9b4f20b5cbb48");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_ALL, pqsig::KEY_TYPE_SHRINCS), "da0a918b8c517eff99579fccd66962bf2236e90832e13dc2325efcb2138b337d");

    SelectParamsWithPQ(ChainType::TESTNET);
    BOOST_CHECK_EQUAL(EncodeDestination(PQMerkleRoot{counting_root}), "tdash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7w4yukl");
    BOOST_CHECK_EQUAL(EncodeDestination(PQMerkleRoot{one_leaf.root}), "tdash1xprfqpvxqcumwr38ph8ekanfzqmmyh4mesvxf3afd9q86qvvweqk56erfs3");
    SelectParamsWithPQ(ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(output_type_and_address)
{
    const ShrincsKey key = MakeShrincsKey(1);
    const pqsig::ScriptTree tree = SingleLeaf(pqsig::AllOfLeafScript({key.typed}));
    const CScript spk = pqsig::ScriptForMerkleRoot(tree.root);
    BOOST_CHECK_EQUAL(spk.size(), 34U);
    BOOST_CHECK(spk.IsPayToMerkleRoot());
    BOOST_CHECK(!(CScript{} << OP_1 << ToByteVector(tree.root)).IsPayToMerkleRoot());
    BOOST_CHECK(!(CScript{} << OP_2 << valtype(31, 1)).IsPayToMerkleRoot());

    std::vector<valtype> solutions;
    BOOST_CHECK(Solver(spk, solutions) == TxoutType::PQ_MERKLEROOT);
    BOOST_REQUIRE_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(uint256{solutions[0]} == tree.root);
    BOOST_CHECK_EQUAL(GetTxnOutputType(TxoutType::PQ_MERKLEROOT), "pqmerkleroot");

    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(spk, dest));
    BOOST_REQUIRE(std::holds_alternative<PQMerkleRoot>(dest));
    BOOST_CHECK(IsValidDestination(dest));
    BOOST_CHECK(GetScriptForDestination(dest) == spk);

    const std::string address{EncodeDestination(dest)};
    BOOST_CHECK_EQUAL(address.substr(0, 6), "dash1x");
    BOOST_CHECK_EQUAL(address.size(), 64U);
    BOOST_CHECK(DecodeDestination(address) == dest);
    std::string mutated{address};
    mutated[10] = mutated[10] == 'a' ? 'b' : 'a';
    BOOST_CHECK(!IsValidDestination(DecodeDestination(mutated)));

    // Regtest has testnet's prefix, and an address of one network does not decode on the other.
    SelectParamsWithPQ(ChainType::REGTEST);
    const std::string test_address{EncodeDestination(dest)};
    BOOST_CHECK_EQUAL(test_address.substr(0, 7), "tdash1x");
    BOOST_CHECK(DecodeDestination(test_address) == dest);
    BOOST_CHECK(!IsValidDestination(DecodeDestination(address)));
    SelectParamsWithPQ(ChainType::MAIN);
    BOOST_CHECK(!IsValidDestination(DecodeDestination(test_address)));
    // Legacy addresses are unaffected.
    const CTxDestination legacy{PKHash(MakeEcdsaKey(3).GetPubKey())};
    BOOST_CHECK(DecodeDestination(EncodeDestination(legacy)) == legacy);
}

BOOST_AUTO_TEST_CASE(standardness_and_dust)
{
    const ShrincsKey key = MakeShrincsKey(1);
    const CScript spk = pqsig::ScriptForMerkleRoot(SingleLeaf(pqsig::AllOfLeafScript({key.typed})).root);
    TxoutType type;
    BOOST_CHECK(!IsStandard(spk, std::nullopt, type));
    BOOST_CHECK(!IsStandard(spk, std::nullopt, type, /*pq_active=*/false));
    BOOST_CHECK(IsStandard(spk, std::nullopt, type, /*pq_active=*/true));
    BOOST_CHECK(type == TxoutType::PQ_MERKLEROOT);

    const CFeeRate rate{3000};
    const CTxOut legacy{0, GetScriptForDestination(PKHash(MakeEcdsaKey(3).GetPubKey()))};
    BOOST_CHECK_EQUAL(GetDustThreshold(legacy, rate), 546);
    // 43 bytes of output and 227 virtual bytes to spend it
    BOOST_CHECK_EQUAL(GetDustThreshold(CTxOut{0, spk}, rate), 810);

    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(COutPoint{uint256::ONE, 0}, CScript{} << valtype(2000, 1));
    tx.vout.emplace_back(COIN, spk);
    std::string reason;
    // The spending data is in the witness: a scriptSig is held to what it always was
    BOOST_CHECK(!IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
    BOOST_CHECK(!IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason, /*pq_active=*/true));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
    SetWitness(tx.vin[0], {valtype(8000, 1), valtype(8000, 1), valtype(8000, 1), valtype(1000, 1)});
    BOOST_CHECK(IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason, /*pq_active=*/true));
    // The commitment is not a list of pushes: it is a standard scriptSig where witnesses are active, and nowhere else
    BOOST_CHECK(!IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason));
    BOOST_CHECK_EQUAL(reason, "scriptsig-not-pushonly");
    // A transaction is standard by its weight: a witness byte counts a quarter
    tx.vin[0].scriptWitness.stack.assign(49, valtype(7990, 1));
    tx.vin[0].scriptWitness.stack.emplace_back(7700, 1);
    tx.vin[0].scriptSig = WitnessCommitmentScript(tx.vin[0].scriptWitness);
    BOOST_CHECK_GT(::GetSerializeSize(TX_WITH_WITNESS(tx)), 399'000U);
    BOOST_CHECK_LT(GetTransactionWeight(CTransaction{tx}), MAX_STANDARD_TX_WEIGHT);
    BOOST_CHECK(IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason, /*pq_active=*/true));
    tx.vin[0].scriptWitness.stack.emplace_back(1000, 1);
    BOOST_CHECK(!IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason, /*pq_active=*/true));
    BOOST_CHECK_EQUAL(reason, "tx-size");
    tx.vin[0].scriptWitness.SetNull();
    tx.vin[0].scriptSig = CScript{};
    BOOST_CHECK(!IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason, /*pq_active=*/false));
    BOOST_CHECK_EQUAL(reason, "scriptpubkey");
    tx.vout[0].nValue = 809;
    BOOST_CHECK(!IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason, /*pq_active=*/true));
    BOOST_CHECK_EQUAL(reason, "dust");
}

BOOST_AUTO_TEST_CASE(leaf_script_and_tree_helpers)
{
    const ShrincsKey shrincs_key = MakeShrincsKey(1);
    const SlhDsaKey slh_key = MakeSlhDsaKey(2);
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const pqsig::TypedPubKey ecdsa{pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())};

    BOOST_CHECK(pqsig::IsValidTypedPubKey(shrincs_key.typed));
    BOOST_CHECK(pqsig::IsValidTypedPubKey(slh_key.typed));
    BOOST_CHECK(pqsig::IsValidTypedPubKey(ecdsa));
    BOOST_CHECK(!pqsig::IsValidTypedPubKey({}));
    BOOST_CHECK(!pqsig::IsValidTypedPubKey(Span{shrincs_key.typed}.first(48)));
    BOOST_CHECK(!pqsig::IsValidTypedPubKey(valtype(33, 0x55)));
    CKey uncompressed;
    uncompressed.Set(ecdsa_key.begin(), ecdsa_key.end(), /*fCompressedIn=*/false);
    BOOST_CHECK(pqsig::TypedEcdsaPubKey(uncompressed.GetPubKey()).empty());

    for (const std::vector<pqsig::TypedPubKey>& keys : {std::vector<pqsig::TypedPubKey>{shrincs_key.typed},
                                                        {ecdsa, shrincs_key.typed},
                                                        {slh_key.typed, ecdsa, shrincs_key.typed}}) {
        const CScript script = pqsig::AllOfLeafScript(keys);
        const auto parsed = pqsig::ParseAllOfLeafScript(script);
        BOOST_REQUIRE(parsed.has_value());
        BOOST_CHECK(*parsed == keys);
    }
    BOOST_CHECK(!pqsig::ParseAllOfLeafScript(CScript{}).has_value());
    BOOST_CHECK(!pqsig::ParseAllOfLeafScript(CScript{} << shrincs_key.typed << OP_CHECKSIGVERIFY).has_value());
    BOOST_CHECK(!pqsig::ParseAllOfLeafScript(CScript{} << shrincs_key.typed << OP_CHECKSIG << OP_NOP).has_value());
    BOOST_CHECK(!pqsig::ParseAllOfLeafScript(CScript{} << valtype(33, 0x55) << OP_CHECKSIG).has_value());

    BOOST_CHECK(!pqsig::BuildScriptTree({}).has_value());
    // Every leaf of trees of 1 to 9 leaves proves the root through its control block.
    for (size_t count = 1; count <= 9; ++count) {
        std::vector<CScript> scripts;
        scripts.reserve(count);
        for (size_t i = 0; i < count; ++i) scripts.push_back(CScript{} << static_cast<int64_t>(i + 100) << OP_DROP << OP_TRUE);
        const auto tree = pqsig::BuildScriptTree(scripts);
        BOOST_REQUIRE(tree.has_value());
        BOOST_REQUIRE_EQUAL(tree->leaves.size(), count);
        for (size_t i = 0; i < count; ++i) {
            const pqsig::LeafSpend& leaf{tree->leaves[i]};
            BOOST_CHECK(leaf.script == scripts[i]);
            BOOST_CHECK_EQUAL(leaf.control[0], PQ_LEAF_VERSION | 1);
            BOOST_CHECK_EQUAL((leaf.control.size() - 1) % 32, 0U);
            BOOST_CHECK(ComputePQMerkleRoot(leaf.control, LeafHash(leaf)) == tree->root);
        }
        if (count == 1) {
            BOOST_CHECK(tree->root == ComputePQLeafHash(PQ_LEAF_VERSION, scripts[0]));
            BOOST_CHECK_EQUAL(tree->leaves[0].control.size(), 1U);
        }
    }
    // Branch hashing does not depend on the order of the children.
    const uint256 a{uint256::ONE}, b{uint256{2}};
    BOOST_CHECK(ComputePQBranchHash(a, b) == ComputePQBranchHash(b, a));
    BOOST_CHECK(ComputePQBranchHash(a, b) != ComputePQBranchHash(a, a));
}

BOOST_AUTO_TEST_CASE(valid_spends_with_each_scheme)
{
    const ShrincsKey shrincs_key = MakeShrincsKey(1);
    const SlhDsaKey slh_key = MakeSlhDsaKey(2);
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const MlDsaKey mldsa_key = MakeMlDsaKey(4);
    const pqsig::TypedPubKey ecdsa{pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())};

    const pqsig::ScriptTree shrincs_tree = SingleLeaf(pqsig::AllOfLeafScript({shrincs_key.typed}));
    const pqsig::ScriptTree slh_tree = SingleLeaf(pqsig::AllOfLeafScript({slh_key.typed}));
    const pqsig::ScriptTree ecdsa_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa}));
    const pqsig::ScriptTree hybrid_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa, shrincs_key.typed}));
    const pqsig::ScriptTree mldsa_tree = SingleLeaf(pqsig::AllOfLeafScript({mldsa_key.typed}));
    // A lattice key and a hash-based one together: the spend holds while either scheme does
    const pqsig::ScriptTree both_tree = SingleLeaf(pqsig::AllOfLeafScript({mldsa_key.typed, shrincs_key.typed}));

    SpendContext ctx{{PQOutput(shrincs_tree), PQOutput(slh_tree, 3 * COIN), PQOutput(ecdsa_tree), PQOutput(hybrid_tree), PQOutput(shrincs_tree, COIN), PQOutput(shrincs_tree, 5 * COIN),
                      PQOutput(mldsa_tree, 7 * COIN), PQOutput(both_tree, 9 * COIN)}};
    const auto& sl{shrincs_tree.leaves[0]};
    SetSpend(ctx.tx.vin[0], {ShrincsSig(ctx, 0, LeafHash(sl), shrincs_key, 0)}, sl);
    SetSpend(ctx.tx.vin[1], {SlhDsaSig(ctx, 1, LeafHash(slh_tree.leaves[0]), slh_key)}, slh_tree.leaves[0]);
    SetSpend(ctx.tx.vin[2], {EcdsaSig(ctx, 2, LeafHash(ecdsa_tree.leaves[0]), ecdsa_key)}, ecdsa_tree.leaves[0]);
    const auto& hl{hybrid_tree.leaves[0]};
    // The script checks the ECDSA key first, so its signature is on top.
    SetSpend(ctx.tx.vin[3], {ShrincsSig(ctx, 3, LeafHash(hl), shrincs_key, 1), EcdsaSig(ctx, 3, LeafHash(hl), ecdsa_key)}, hl);
    // A later state, and the stateless path, of the same key
    SetSpend(ctx.tx.vin[4], {ShrincsSig(ctx, 4, LeafHash(sl), shrincs_key, 4)}, sl);
    SetSpend(ctx.tx.vin[5], {ShrincsSig(ctx, 5, LeafHash(sl), shrincs_key, std::nullopt)}, sl);
    const auto& ml{mldsa_tree.leaves[0]};
    SetSpend(ctx.tx.vin[6], {MlDsaSig(ctx, 6, LeafHash(ml), mldsa_key)}, ml);
    const auto& bl{both_tree.leaves[0]};
    SetSpend(ctx.tx.vin[7], {ShrincsSig(ctx, 7, LeafHash(bl), shrincs_key, 5), MlDsaSig(ctx, 7, LeafHash(bl), mldsa_key)}, bl);

    for (size_t in = 0; in < ctx.tx.vin.size(); ++in) {
        BOOST_CHECK_MESSAGE(ctx.Verify(in) == SCRIPT_ERR_OK, "input " << in << ": " << ScriptErrorString(ctx.Verify(in)));
    }
    // Sizes of the spending data: the witness is the number of its items, then the signature,
    // the leaf script and the control block, each with its length
    BOOST_CHECK_EQUAL(WitnessSize(ctx.tx.vin[0]), 1 + 3 + 549 + 1 + 51 + 1 + 1U);
    BOOST_CHECK_EQUAL(WitnessSize(ctx.tx.vin[1]), 1 + 3 + 7857 + 1 + 35 + 1 + 1U);
    BOOST_CHECK_EQUAL(WitnessSize(ctx.tx.vin[5]), 1 + 3 + 5778 + 1 + 51 + 1 + 1U);
    // An ML-DSA-44 key is 1,312 bytes, and it is in the leaf: the witness of a spend is 3,747
    // bytes, of which the signature is 2,421
    BOOST_CHECK_EQUAL(ml.script.size(), 3 + 1 + pqsig::MLDSA44_PUBKEY_SIZE + 1);
    BOOST_CHECK_EQUAL(WitnessSize(ctx.tx.vin[6]), 1 + 3 + 2421 + 3 + 1317 + 1 + 1U);
    // What the txid covers of each of them is 34 bytes
    for (const CTxIn& in : ctx.tx.vin) BOOST_CHECK_EQUAL(in.scriptSig.size(), WITNESS_COMMITMENT_SIZE);

    // Without the post-quantum flag the old rules apply: nothing has a witness, the scriptSig
    // that commits to one fails as any OP_RETURN does, and the output is spendable with
    // nothing at all.
    BOOST_CHECK(ctx.Verify(0, STANDARD_SCRIPT_VERIFY_FLAGS) == SCRIPT_ERR_WITNESS_UNEXPECTED);
    ctx.tx.vin[0].scriptWitness.SetNull();
    BOOST_CHECK(ctx.Verify(0, STANDARD_SCRIPT_VERIFY_FLAGS) == SCRIPT_ERR_OP_RETURN);
    BOOST_CHECK(ctx.Verify(0) == SCRIPT_ERR_WITNESS_MISSING);
    ctx.tx.vin[0].scriptSig = CScript{};
    BOOST_CHECK(ctx.Verify(0, SCRIPT_VERIFY_P2SH) == SCRIPT_ERR_OK);
    BOOST_CHECK(ctx.Verify(0) == SCRIPT_ERR_WITNESS_COMMITMENT);

    // Signatures are bound to their input.
    ctx.tx.vin[4].scriptSig = ctx.tx.vin[5].scriptSig;
    ctx.tx.vin[4].scriptWitness = ctx.tx.vin[5].scriptWitness;
    BOOST_CHECK(ctx.Verify(4) == SCRIPT_ERR_PQ_SIG);

    // The caching checker gives the same answers, with and without a warm cache.
    const CTransaction tx{ctx.tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{ctx.spent}, true);
    for (int round = 0; round < 2; ++round) {
        for (const size_t in : {size_t{1}, size_t{3}, size_t{5}}) {
            ScriptError err;
            BOOST_CHECK(VerifyScript(tx.vin[in].scriptSig, ctx.spent[in].scriptPubKey, &tx.vin[in].scriptWitness, PQ_FLAGS,
                                     CachingTransactionSignatureChecker{&tx, static_cast<unsigned int>(in), ctx.spent[in].nValue, txdata, /*storeIn=*/true}, &err));
        }
        ScriptError err;
        BOOST_CHECK(!VerifyScript(tx.vin[4].scriptSig, ctx.spent[4].scriptPubKey, &tx.vin[4].scriptWitness, PQ_FLAGS,
                                  CachingTransactionSignatureChecker{&tx, 4, ctx.spent[4].nValue, txdata, /*storeIn=*/true}, &err));
        BOOST_CHECK(err == SCRIPT_ERR_PQ_SIG);
    }
}

BOOST_AUTO_TEST_CASE(merkle_paths_and_control_blocks)
{
    const ShrincsKey key_a = MakeShrincsKey(1);
    const ShrincsKey key_b = MakeShrincsKey(2);
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const std::vector<CScript> scripts{
        pqsig::AllOfLeafScript({pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())}),
        pqsig::AllOfLeafScript({key_a.typed}),
        pqsig::AllOfLeafScript({key_b.typed}),
    };
    const auto tree = pqsig::BuildScriptTree(scripts);
    BOOST_REQUIRE(tree.has_value());
    SpendContext ctx{{PQOutput(*tree), PQOutput(*tree), PQOutput(*tree)}};
    SetSpend(ctx.tx.vin[0], {EcdsaSig(ctx, 0, LeafHash(tree->leaves[0]), ecdsa_key)}, tree->leaves[0]);
    SetSpend(ctx.tx.vin[1], {ShrincsSig(ctx, 1, LeafHash(tree->leaves[1]), key_a, 0)}, tree->leaves[1]);
    SetSpend(ctx.tx.vin[2], {ShrincsSig(ctx, 2, LeafHash(tree->leaves[2]), key_b, 0)}, tree->leaves[2]);
    for (size_t in = 0; in < 3; ++in) BOOST_CHECK(ctx.Verify(in) == SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(tree->leaves[0].control.size(), 1 + 2 * 32U);
    BOOST_CHECK_EQUAL(tree->leaves[2].control.size(), 1 + 32U);

    const valtype sig{ShrincsSig(ctx, 1, LeafHash(tree->leaves[1]), key_a, 0)};
    const auto with_control = [&](valtype control) {
        pqsig::LeafSpend leaf{tree->leaves[1]};
        leaf.control = std::move(control);
        SetSpend(ctx.tx.vin[1], {sig}, leaf);
        return ctx.Verify(1);
    };
    const valtype good{tree->leaves[1].control};
    BOOST_CHECK(with_control(good) == SCRIPT_ERR_OK);
    // A path to another leaf, a damaged path, and paths of the wrong length
    BOOST_CHECK(with_control(tree->leaves[2].control) == SCRIPT_ERR_PQ_ROOT_MISMATCH);
    valtype flipped{good};
    flipped[40] ^= 1;
    BOOST_CHECK(with_control(flipped) == SCRIPT_ERR_PQ_ROOT_MISMATCH);
    BOOST_CHECK(with_control(valtype(good.begin(), good.begin() + 33)) == SCRIPT_ERR_PQ_ROOT_MISMATCH);
    BOOST_CHECK(with_control({}) == SCRIPT_ERR_PQ_CONTROL_SIZE);
    BOOST_CHECK(with_control(valtype(good.begin(), good.end() - 1)) == SCRIPT_ERR_PQ_CONTROL_SIZE);
    valtype longer{good};
    longer.push_back(0);
    BOOST_CHECK(with_control(longer) == SCRIPT_ERR_PQ_CONTROL_SIZE);
    BOOST_CHECK(with_control(valtype(1 + 32 * 129, 0xd1)) == SCRIPT_ERR_PQ_CONTROL_SIZE);
    BOOST_CHECK(with_control(valtype(1 + 32 * 128, 0xd1)) == SCRIPT_ERR_PQ_ROOT_MISMATCH);
    // The low bit of the control byte must be set.
    valtype even{good};
    even[0] = PQ_LEAF_VERSION;
    BOOST_CHECK(with_control(even) == SCRIPT_ERR_PQ_CONTROL_SIZE);
    // Another leaf version commits to another leaf hash.
    valtype other_version{good};
    other_version[0] = 0xc1;
    BOOST_CHECK(with_control(other_version) == SCRIPT_ERR_PQ_ROOT_MISMATCH);

    // A leaf of a version reserved for upgrades passes whatever its script is, and is discouraged.
    const CScript nonsense{CScript{} << OP_RETURN};
    const uint256 future_leaf{ComputePQLeafHash(0xc2, nonsense)};
    SpendContext future{{CTxOut{COIN, pqsig::ScriptForMerkleRoot(future_leaf)}}};
    SetWitness(future.tx.vin[0], {valtype{nonsense.begin(), nonsense.end()}, valtype{0xc3}});
    BOOST_CHECK(future.Verify(0, PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ) == SCRIPT_ERR_OK);
    BOOST_CHECK(future.Verify(0) == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ_LEAF_VERSION);
}

BOOST_AUTO_TEST_CASE(invalid_signatures_and_keys)
{
    const ShrincsKey key = MakeShrincsKey(1);
    const SlhDsaKey slh_key = MakeSlhDsaKey(2);
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const pqsig::ScriptTree tree = SingleLeaf(pqsig::AllOfLeafScript({key.typed}));
    const auto& leaf{tree.leaves[0]};
    SpendContext ctx{{PQOutput(tree)}};
    const valtype good{ShrincsSig(ctx, 0, LeafHash(leaf), key, 0)};
    const auto with_sig = [&](const valtype& sig) {
        SetSpend(ctx.tx.vin[0], {sig}, leaf);
        return ctx.Verify(0);
    };
    BOOST_CHECK(with_sig(good) == SCRIPT_ERR_OK);

    for (const size_t pos : {size_t{0}, size_t{1}, size_t{17}, size_t{18}, size_t{20}, size_t{300}, good.size() - 2}) {
        valtype bad{good};
        bad[pos] ^= 0x04;
        const ScriptError err{with_sig(bad)};
        BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_PQ_SIG, "byte " << pos << ": " << ScriptErrorString(err));
    }
    // Hash type: another defined one signs another message, an undefined one is refused outright.
    valtype other_type{good};
    other_type.back() = SIGHASH_NONE;
    BOOST_CHECK(with_sig(other_type) == SCRIPT_ERR_PQ_SIG);
    for (const uint8_t undefined : {uint8_t{0}, uint8_t{4}, uint8_t{0x80}, uint8_t{0x84}, uint8_t{0x41}}) {
        valtype bad{good};
        bad.back() = undefined;
        BOOST_CHECK(with_sig(bad) == SCRIPT_ERR_SIG_HASHTYPE);
    }
    // Sizes no SHRINCS signature has
    BOOST_CHECK(with_sig(valtype(548, 1)) == SCRIPT_ERR_PQ_SIG_SIZE);
    BOOST_CHECK(with_sig(valtype(5779, 1)) == SCRIPT_ERR_PQ_SIG_SIZE);
    BOOST_CHECK(with_sig(valtype(1, SIGHASH_ALL)) == SCRIPT_ERR_PQ_SIG_SIZE);
    // A size some SHRINCS signature has, with contents none has
    BOOST_CHECK(with_sig(valtype(549, 1)) == SCRIPT_ERR_PQ_SIG);
    // An empty signature is a failed check, not a failed script, until the script ends on it.
    BOOST_CHECK(with_sig({}) == SCRIPT_ERR_EVAL_FALSE);

    const auto run_leaf = [&](const CScript& leaf_script, const std::vector<valtype>& stack, unsigned int flags = PQ_FLAGS) {
        const pqsig::ScriptTree t = SingleLeaf(leaf_script);
        SpendContext c{{PQOutput(t)}};
        SetSpend(c.tx.vin[0], stack, t.leaves[0]);
        return c.Verify(0, flags);
    };
    BOOST_CHECK(run_leaf(CScript{} << key.typed << OP_CHECKSIGVERIFY << OP_TRUE, {{}}) == SCRIPT_ERR_CHECKSIGVERIFY);
    BOOST_CHECK(run_leaf(CScript{} << key.typed << OP_CHECKSIG << OP_NOT, {{}}) == SCRIPT_ERR_OK);

    // Public keys: empty, of the wrong size for their type, and of a type that is never valid
    const valtype any_sig(549, 1);
    BOOST_CHECK(run_leaf(CScript{} << valtype{} << OP_CHECKSIG, {any_sig}) == SCRIPT_ERR_PUBKEYTYPE);
    BOOST_CHECK(run_leaf(CScript{} << valtype(key.typed.begin(), key.typed.end() - 1) << OP_CHECKSIG, {any_sig}) == SCRIPT_ERR_PUBKEYTYPE);
    BOOST_CHECK(run_leaf(CScript{} << valtype(slh_key.typed.begin(), slh_key.typed.end() - 1) << OP_CHECKSIG, {{}}) == SCRIPT_ERR_PUBKEYTYPE);
    valtype long_ecdsa{pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())};
    long_ecdsa.push_back(0);
    BOOST_CHECK(run_leaf(CScript{} << long_ecdsa << OP_CHECKSIG, {any_sig}) == SCRIPT_ERR_PUBKEYTYPE);
    CKey uncompressed;
    uncompressed.Set(ecdsa_key.begin(), ecdsa_key.end(), false);
    BOOST_CHECK(run_leaf(CScript{} << ToByteVector(uncompressed.GetPubKey()) << OP_CHECKSIG, {any_sig}) == SCRIPT_ERR_PUBKEYTYPE);
    for (const uint8_t never : {uint8_t{0}, uint8_t{4}, uint8_t{6}, uint8_t{7}}) {
        BOOST_CHECK(run_leaf(CScript{} << valtype(33, never) << OP_CHECKSIG, {any_sig}) == SCRIPT_ERR_PUBKEYTYPE);
    }
    // A key type reserved for upgrades accepts any non-empty signature, and is discouraged.
    const CScript reserved{CScript{} << valtype(20, 0x55) << OP_CHECKSIG};
    BOOST_CHECK(run_leaf(reserved, {valtype{1}}) == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ_KEY_TYPE);
    BOOST_CHECK(run_leaf(reserved, {valtype{1}}, PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(reserved, {{}}, PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ) == SCRIPT_ERR_EVAL_FALSE);

    // ML-DSA-44: a signature has one size, a key has one size, and every bit of both counts
    {
        const MlDsaKey mldsa_key = MakeMlDsaKey(4);
        const pqsig::ScriptTree mldsa_tree = SingleLeaf(pqsig::AllOfLeafScript({mldsa_key.typed}));
        const auto& ml{mldsa_tree.leaves[0]};
        SpendContext mctx{{PQOutput(mldsa_tree)}};
        const valtype mldsa_good{MlDsaSig(mctx, 0, LeafHash(ml), mldsa_key)};
        BOOST_CHECK_EQUAL(mldsa_good.size(), pqsig::MLDSA44_SIG_SIZE + 1);
        const auto with_mldsa = [&](const valtype& sig) {
            SetSpend(mctx.tx.vin[0], {sig}, ml);
            return mctx.Verify(0);
        };
        BOOST_CHECK(with_mldsa(mldsa_good) == SCRIPT_ERR_OK);
        for (const size_t pos : {size_t{0}, size_t{31}, size_t{32}, size_t{1200}, mldsa_good.size() - 2}) {
            valtype bad{mldsa_good};
            bad[pos] ^= 0x04;
            const ScriptError err{with_mldsa(bad)};
            BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_PQ_SIG, "byte " << pos << ": " << ScriptErrorString(err));
        }
        valtype none_type{mldsa_good};
        none_type.back() = SIGHASH_NONE;
        BOOST_CHECK(with_mldsa(none_type) == SCRIPT_ERR_PQ_SIG);
        none_type.back() = 0x04;
        BOOST_CHECK(with_mldsa(none_type) == SCRIPT_ERR_SIG_HASHTYPE);
        BOOST_CHECK(with_mldsa(valtype(pqsig::MLDSA44_SIG_SIZE, 1)) == SCRIPT_ERR_PQ_SIG_SIZE);
        BOOST_CHECK(with_mldsa(valtype(pqsig::MLDSA44_SIG_SIZE + 2, 1)) == SCRIPT_ERR_PQ_SIG_SIZE);
        BOOST_CHECK(with_mldsa(valtype(pqsig::MLDSA44_SIG_SIZE + 1, 1)) == SCRIPT_ERR_PQ_SIG);
        // In a block as well: the key type is assigned, not one that is reserved
        BOOST_CHECK(mctx.Verify(0, PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ) == SCRIPT_ERR_PQ_SIG);
        BOOST_CHECK(with_mldsa({}) == SCRIPT_ERR_EVAL_FALSE);
        // The signature of another scheme, and this one under the key of another scheme
        BOOST_CHECK(with_mldsa(good) == SCRIPT_ERR_PQ_SIG_SIZE);
        const ScriptError under_shrincs{with_sig(mldsa_good)};
        BOOST_CHECK(under_shrincs == SCRIPT_ERR_PQ_SIG_SIZE || under_shrincs == SCRIPT_ERR_PQ_SIG);
        // The signature of another input of the same transaction, and of another key
        SpendContext two{{PQOutput(mldsa_tree), PQOutput(mldsa_tree)}};
        SetSpend(two.tx.vin[0], {MlDsaSig(two, 1, LeafHash(ml), mldsa_key)}, ml);
        BOOST_CHECK(two.Verify(0) == SCRIPT_ERR_PQ_SIG);
        const MlDsaKey other_key = MakeMlDsaKey(5);
        BOOST_CHECK(with_mldsa(MlDsaSig(mctx, 0, LeafHash(ml), other_key)) == SCRIPT_ERR_PQ_SIG);

        valtype short_key{mldsa_key.typed.begin(), mldsa_key.typed.end() - 1};
        BOOST_CHECK(run_leaf(CScript{} << short_key << OP_CHECKSIG, {mldsa_good}) == SCRIPT_ERR_PUBKEYTYPE);
        valtype long_key{mldsa_key.typed};
        long_key.push_back(0);
        BOOST_CHECK(run_leaf(CScript{} << long_key << OP_CHECKSIG, {mldsa_good}) == SCRIPT_ERR_PUBKEYTYPE);
        BOOST_CHECK(run_leaf(CScript{} << valtype{pqsig::KEY_TYPE_MLDSA44} << OP_CHECKSIG, {{}}) == SCRIPT_ERR_PUBKEYTYPE);
        // A key this large is in a leaf once: it cannot be copied
        BOOST_CHECK(run_leaf(CScript{} << mldsa_key.typed << OP_DUP << OP_2DROP << OP_TRUE, {}) == SCRIPT_ERR_PUSH_SIZE);
        BOOST_CHECK(run_leaf(CScript{} << mldsa_key.typed << OP_CHECKSIG << OP_NOT, {{}}) == SCRIPT_ERR_OK);
        BOOST_CHECK(run_leaf(CScript{} << mldsa_key.typed << OP_CHECKSIGVERIFY << OP_TRUE, {{}}) == SCRIPT_ERR_CHECKSIGVERIFY);
    }

    // ML-DSA-65 as ML-DSA-44, with its own sizes, and neither takes the other's signatures
    {
        const MlDsa65Key key65 = MakeMlDsa65Key(4);
        const MlDsaKey key44 = MakeMlDsaKey(4);
        const pqsig::ScriptTree tree65 = SingleLeaf(pqsig::AllOfLeafScript({key65.typed}));
        const pqsig::ScriptTree tree44 = SingleLeaf(pqsig::AllOfLeafScript({key44.typed}));
        const auto& leaf65{tree65.leaves[0]};
        SpendContext mctx{{PQOutput(tree65), PQOutput(tree44)}};
        const valtype good65{MlDsa65Sig(mctx, 0, LeafHash(leaf65), key65)};
        BOOST_CHECK_EQUAL(good65.size(), pqsig::MLDSA65_SIG_SIZE + 1);
        const auto with_65 = [&](const valtype& sig) {
            SetSpend(mctx.tx.vin[0], {sig}, leaf65);
            return mctx.Verify(0);
        };
        BOOST_CHECK(with_65(good65) == SCRIPT_ERR_OK);
        // A key of 1,952 bytes in the leaf: the witness of a spend is 5,276 bytes, of which the
        // signature is 3,310
        BOOST_CHECK_EQUAL(leaf65.script.size(), 3 + 1 + pqsig::MLDSA65_PUBKEY_SIZE + 1);
        BOOST_CHECK_EQUAL(WitnessSize(mctx.tx.vin[0]), 1 + 3 + 3310 + 3 + 1957 + 1 + 1U);
        BOOST_CHECK(mctx.Verify(0, PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ) == SCRIPT_ERR_OK);
        for (const size_t pos : {size_t{0}, size_t{32}, size_t{1600}, good65.size() - 2}) {
            valtype bad{good65};
            bad[pos] ^= 0x04;
            BOOST_CHECK_MESSAGE(with_65(bad) == SCRIPT_ERR_PQ_SIG, "byte " << pos);
        }
        BOOST_CHECK(with_65(valtype(pqsig::MLDSA65_SIG_SIZE, 1)) == SCRIPT_ERR_PQ_SIG_SIZE);
        BOOST_CHECK(with_65(valtype(pqsig::MLDSA65_SIG_SIZE + 2, 1)) == SCRIPT_ERR_PQ_SIG_SIZE);
        BOOST_CHECK(mctx.Verify(0, PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ) == SCRIPT_ERR_PQ_SIG_SIZE);
        BOOST_CHECK(with_65({}) == SCRIPT_ERR_EVAL_FALSE);
        BOOST_CHECK(with_65(MlDsa65Sig(mctx, 0, LeafHash(leaf65), MakeMlDsa65Key(5))) == SCRIPT_ERR_PQ_SIG);
        BOOST_CHECK(with_65(MlDsaSig(mctx, 0, LeafHash(leaf65), key44)) == SCRIPT_ERR_PQ_SIG_SIZE);
        SetSpend(mctx.tx.vin[1], {MlDsa65Sig(mctx, 1, LeafHash(tree44.leaves[0]), key65)}, tree44.leaves[0]);
        BOOST_CHECK(mctx.Verify(1) == SCRIPT_ERR_PQ_SIG_SIZE);

        valtype short_key{key65.typed.begin(), key65.typed.end() - 1};
        BOOST_CHECK(run_leaf(CScript{} << short_key << OP_CHECKSIG, {good65}) == SCRIPT_ERR_PUBKEYTYPE);
        valtype as_44_key{key65.typed};
        as_44_key[0] = pqsig::KEY_TYPE_MLDSA44;
        BOOST_CHECK(run_leaf(CScript{} << as_44_key << OP_CHECKSIG, {good65}) == SCRIPT_ERR_PUBKEYTYPE);
        BOOST_CHECK(run_leaf(CScript{} << valtype{pqsig::KEY_TYPE_MLDSA65} << OP_CHECKSIG, {{}}) == SCRIPT_ERR_PUBKEYTYPE);
    }

    // ECDSA in a leaf: strict encoding and low S are consensus there.
    const pqsig::ScriptTree ecdsa_tree = SingleLeaf(pqsig::AllOfLeafScript({pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())}));
    SpendContext ectx{{PQOutput(ecdsa_tree)}};
    const valtype ecdsa_good{EcdsaSig(ectx, 0, LeafHash(ecdsa_tree.leaves[0]), ecdsa_key)};
    const auto with_ecdsa = [&](const valtype& sig) {
        SetSpend(ectx.tx.vin[0], {sig}, ecdsa_tree.leaves[0]);
        return ectx.Verify(0, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ);
    };
    BOOST_CHECK(with_ecdsa(ecdsa_good) == SCRIPT_ERR_OK);
    valtype wrong{ecdsa_good};
    wrong[10] ^= 1;
    BOOST_CHECK(with_ecdsa(wrong) == SCRIPT_ERR_PQ_SIG);
    BOOST_CHECK(with_ecdsa(valtype(72, 1)) == SCRIPT_ERR_SIG_DER);
    valtype bad_type{ecdsa_good};
    bad_type.back() = 0x04;
    BOOST_CHECK(with_ecdsa(bad_type) == SCRIPT_ERR_SIG_HASHTYPE);
    // The legacy signature hash does not verify in a leaf.
    valtype legacy_sig;
    BOOST_REQUIRE(ecdsa_key.Sign(SignatureHash(ecdsa_tree.leaves[0].script, ectx.tx, 0, SIGHASH_ALL, 50 * COIN, SigVersion::BASE), legacy_sig));
    BOOST_CHECK(with_ecdsa(WithHashType(legacy_sig)) == SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(signature_hash_commitments)
{
    const ShrincsKey key = MakeShrincsKey(1);
    const pqsig::ScriptTree tree = SingleLeaf(pqsig::AllOfLeafScript({key.typed}));
    const auto& leaf{tree.leaves[0]};
    const uint256 leaf_hash{LeafHash(leaf)};
    const CTxOut other{7 * COIN, GetScriptForDestination(PKHash(MakeEcdsaKey(3).GetPubKey()))};

    const auto signed_ctx = [&](uint8_t hash_type) {
        SpendContext ctx{{other, PQOutput(tree), other}};
        SetSpend(ctx.tx.vin[1], {ShrincsSig(ctx, 1, leaf_hash, key, 0, hash_type)}, leaf);
        BOOST_REQUIRE(ctx.Verify(1) == SCRIPT_ERR_OK);
        return ctx;
    };
    const auto expect = [&](uint8_t hash_type, const std::function<void(SpendContext&)>& mutate, bool still_valid, const std::string& what) {
        SpendContext ctx = signed_ctx(hash_type);
        mutate(ctx);
        BOOST_CHECK_MESSAGE((ctx.Verify(1) == SCRIPT_ERR_OK) == still_valid, what << " under hash type " << int{hash_type});
    };

    for (const uint8_t base : {uint8_t{SIGHASH_ALL}, uint8_t{SIGHASH_NONE}, uint8_t{SIGHASH_SINGLE}}) {
        for (const uint8_t acp : {uint8_t{0}, uint8_t{SIGHASH_ANYONECANPAY}}) {
            const uint8_t ht = base | acp;
            const bool commits_all_inputs{acp == 0};
            // Always committed: version, type, lock time, extra payload, this input's outpoint,
            // sequence, amount and script.
            expect(ht, [](SpendContext& c) { c.tx.nVersion = 1; }, false, "version");
            expect(ht, [](SpendContext& c) { c.tx.nType = 9; }, false, "type");
            expect(ht, [](SpendContext& c) { c.tx.nLockTime += 1; }, false, "lock time");
            expect(ht, [](SpendContext& c) { c.tx.nVersion = 3; c.tx.nType = 0; }, false, "special version");
            expect(ht, [](SpendContext& c) { c.tx.vExtraPayload = {1, 2, 3}; }, false, "extra payload");
            expect(ht, [](SpendContext& c) { c.tx.vin[1].prevout.n += 1; }, false, "own outpoint");
            expect(ht, [](SpendContext& c) { c.tx.vin[1].nSequence -= 1; }, false, "own sequence");
            expect(ht, [](SpendContext& c) { c.spent[1].nValue -= 1; }, false, "own amount");
            // Other inputs
            expect(ht, [](SpendContext& c) { c.tx.vin[0].prevout.n += 1; }, !commits_all_inputs, "other outpoint");
            expect(ht, [](SpendContext& c) { c.tx.vin[2].nSequence -= 1; }, !commits_all_inputs, "other sequence");
            expect(ht, [](SpendContext& c) { c.spent[0].nValue += 1; }, !commits_all_inputs, "other amount");
            expect(ht, [](SpendContext& c) { c.spent[2].scriptPubKey << OP_NOP; }, !commits_all_inputs, "other script");
            // The scriptSigs of other inputs are never committed.
            expect(ht, [](SpendContext& c) { c.tx.vin[0].scriptSig << OP_TRUE; }, true, "other scriptSig");
            // Outputs
            expect(ht, [](SpendContext& c) { c.tx.vout[1].nValue -= 1; }, base == SIGHASH_NONE, "matching output");
            expect(ht, [](SpendContext& c) { c.tx.vout[0].nValue -= 1; }, base != SIGHASH_ALL, "other output");
            expect(ht, [](SpendContext& c) { c.tx.vout.emplace_back(1, CScript{} << OP_TRUE); }, base != SIGHASH_ALL, "added output");
        }
    }
    // SIGHASH_SINGLE commits to the output at the input's index and to no other.
    expect(SIGHASH_SINGLE, [](SpendContext& c) { c.tx.vout[1].scriptPubKey << OP_NOP; }, false, "matching output script");

    // SIGHASH_SINGLE without a matching output has no signature hash at all.
    SpendContext ctx{{other, PQOutput(tree), other}};
    ctx.tx.vout.resize(1);
    ScriptExecutionData execdata;
    execdata.m_leaf_hash = leaf_hash;
    execdata.m_leaf_hash_init = true;
    uint256 hash;
    const PrecomputedTransactionData txdata{ctx.TxData()};
    BOOST_CHECK(!SignatureHashPQ(hash, execdata, ctx.tx, 1, SIGHASH_SINGLE, pqsig::KEY_TYPE_SHRINCS, txdata));
    BOOST_CHECK(SignatureHashPQ(hash, execdata, ctx.tx, 0, SIGHASH_SINGLE, pqsig::KEY_TYPE_SHRINCS, txdata));
    BOOST_CHECK(!SignatureHashPQ(hash, execdata, ctx.tx, 0, 0, pqsig::KEY_TYPE_SHRINCS, txdata));
    BOOST_CHECK(!SignatureHashPQ(hash, execdata, ctx.tx, 0, 4, pqsig::KEY_TYPE_SHRINCS, txdata));
    // The leaf and the key type are committed.
    uint256 base_hash, other_hash;
    BOOST_REQUIRE(SignatureHashPQ(base_hash, execdata, ctx.tx, 0, SIGHASH_ALL, pqsig::KEY_TYPE_SHRINCS, txdata));
    BOOST_REQUIRE(SignatureHashPQ(other_hash, execdata, ctx.tx, 0, SIGHASH_ALL, pqsig::KEY_TYPE_SLHDSA_SHA2_128S, txdata));
    BOOST_CHECK(base_hash != other_hash);
    execdata.m_leaf_hash = uint256::ONE;
    BOOST_REQUIRE(SignatureHashPQ(other_hash, execdata, ctx.tx, 0, SIGHASH_ALL, pqsig::KEY_TYPE_SHRINCS, txdata));
    BOOST_CHECK(base_hash != other_hash);
    // Without the spent outputs there is nothing to sign or verify.
    PrecomputedTransactionData no_spent;
    no_spent.Init(ctx.tx, {}, true);
    BOOST_CHECK(!SignatureHashPQ(hash, execdata, ctx.tx, 0, SIGHASH_ALL, pqsig::KEY_TYPE_SHRINCS, no_spent));
}

BOOST_AUTO_TEST_CASE(witness_rules)
{
    const ShrincsKey key = MakeShrincsKey(1);
    const pqsig::ScriptTree tree = SingleLeaf(pqsig::AllOfLeafScript({key.typed}));
    const auto& leaf{tree.leaves[0]};
    SpendContext ctx{{PQOutput(tree)}};
    const valtype sig{ShrincsSig(ctx, 0, LeafHash(leaf), key, 0)};
    const valtype script_bytes{leaf.script.begin(), leaf.script.end()};
    const auto with_witness = [&](const std::vector<valtype>& stack) {
        SetWitness(ctx.tx.vin[0], stack);
        return ctx.Verify(0);
    };
    const auto with_scriptsig = [&](const CScript& script_sig) {
        ctx.tx.vin[0].scriptWitness.stack = {sig, script_bytes, leaf.control};
        ctx.tx.vin[0].scriptSig = script_sig;
        return ctx.Verify(0);
    };
    BOOST_CHECK(with_witness({sig, script_bytes, leaf.control}) == SCRIPT_ERR_OK);
    const CScript commitment{ctx.tx.vin[0].scriptSig};
    BOOST_CHECK(commitment.IsWitnessCommitment());
    BOOST_CHECK(commitment == (CScript{} << OP_RETURN << ToByteVector(ComputeWitnessHash(ctx.tx.vin[0].scriptWitness))));

    // The scriptSig is the commitment to the witness and nothing else: not the spending data
    // itself, not nothing, not the hash alone, not the commitment with something around it,
    // and not the same bytes pushed another way.
    BOOST_CHECK(with_scriptsig(CScript{} << sig << script_bytes << leaf.control) == SCRIPT_ERR_WITNESS_COMMITMENT);
    BOOST_CHECK(with_scriptsig(CScript{}) == SCRIPT_ERR_WITNESS_COMMITMENT);
    BOOST_CHECK(with_scriptsig(CScript{} << ToByteVector(ComputeWitnessHash(ctx.tx.vin[0].scriptWitness))) == SCRIPT_ERR_WITNESS_COMMITMENT);
    BOOST_CHECK(with_scriptsig(CScript{commitment} << OP_NOP) == SCRIPT_ERR_WITNESS_COMMITMENT);
    BOOST_CHECK(with_scriptsig(CScript{} << OP_NOP << OP_RETURN << ToByteVector(ComputeWitnessHash(ctx.tx.vin[0].scriptWitness))) == SCRIPT_ERR_WITNESS_COMMITMENT);
    CScript other_push{CScript{} << OP_RETURN << OP_PUSHDATA1};
    other_push.insert(other_push.end(), commitment.begin() + 1, commitment.end());
    BOOST_CHECK(with_scriptsig(other_push) == SCRIPT_ERR_WITNESS_COMMITMENT);
    BOOST_CHECK(with_scriptsig(commitment) == SCRIPT_ERR_OK);

    // The commitment is to this witness, every byte of it
    CScript other_hash{commitment};
    other_hash.back() ^= 1;
    BOOST_CHECK(with_scriptsig(other_hash) == SCRIPT_ERR_WITNESS_MISMATCH);
    ctx.tx.vin[0].scriptSig = commitment;
    ctx.tx.vin[0].scriptWitness.stack = {sig, script_bytes, leaf.control, valtype{}};
    BOOST_CHECK(ctx.Verify(0) == SCRIPT_ERR_WITNESS_MISMATCH);
    ctx.tx.vin[0].scriptWitness.stack = {sig, script_bytes};
    BOOST_CHECK(ctx.Verify(0) == SCRIPT_ERR_WITNESS_MISMATCH);
    // A witness that was left out is told apart from one that is wrong
    ctx.tx.vin[0].scriptWitness.SetNull();
    BOOST_CHECK(ctx.Verify(0) == SCRIPT_ERR_WITNESS_MISSING);

    // An output of another kind has no witness, with or without the rules for post-quantum outputs
    {
        SpendContext legacy{{CTxOut{COIN, CScript{} << OP_TRUE}}};
        BOOST_CHECK(legacy.Verify(0) == SCRIPT_ERR_OK);
        legacy.tx.vin[0].scriptWitness.stack = {valtype{1}};
        BOOST_CHECK(legacy.Verify(0) == SCRIPT_ERR_WITNESS_UNEXPECTED);
        BOOST_CHECK(legacy.Verify(0, STANDARD_SCRIPT_VERIFY_FLAGS) == SCRIPT_ERR_WITNESS_UNEXPECTED);
        // and nothing is spent through the scriptSig that commits to one
        SetWitness(legacy.tx.vin[0], {valtype{1}});
        BOOST_CHECK(legacy.Verify(0) == SCRIPT_ERR_WITNESS_UNEXPECTED);
        legacy.tx.vin[0].scriptWitness.SetNull();
        BOOST_CHECK(legacy.Verify(0) == SCRIPT_ERR_OP_RETURN);
        BOOST_CHECK(legacy.Verify(0, SCRIPT_VERIFY_NONE) == SCRIPT_ERR_OP_RETURN);
    }

    // An element left over, below the signature
    BOOST_CHECK(with_witness({valtype{0x42}, sig, script_bytes, leaf.control}) == SCRIPT_ERR_CLEANSTACK);
    BOOST_CHECK(with_witness({valtype{5}, sig, script_bytes, leaf.control}) == SCRIPT_ERR_CLEANSTACK);
    BOOST_CHECK(with_witness({valtype{}, sig, script_bytes, leaf.control}) == SCRIPT_ERR_CLEANSTACK);
    // Too few elements
    BOOST_CHECK(with_witness({leaf.control}) == SCRIPT_ERR_PQ_SPEND_STACK);
    BOOST_CHECK(with_witness({script_bytes, leaf.control}) == SCRIPT_ERR_INVALID_STACK_OPERATION);

    // Element and witness size limits, on a leaf that drops what it is given
    const pqsig::ScriptTree drop_tree = SingleLeaf(CScript{} << OP_DROP << OP_TRUE);
    const auto& drop_leaf{drop_tree.leaves[0]};
    SpendContext dctx{{PQOutput(drop_tree)}};
    SetSpend(dctx.tx.vin[0], {valtype(MAX_PQ_SCRIPT_ELEMENT_SIZE, 1)}, drop_leaf);
    BOOST_CHECK(dctx.Verify(0) == SCRIPT_ERR_OK);
    SetSpend(dctx.tx.vin[0], {valtype(MAX_PQ_SCRIPT_ELEMENT_SIZE + 1, 1)}, drop_leaf);
    BOOST_CHECK(dctx.Verify(0) == SCRIPT_ERR_PUSH_SIZE);

    const pqsig::ScriptTree many_tree = SingleLeaf(CScript{} << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_DROP << OP_TRUE);
    SpendContext mctx{{PQOutput(many_tree)}};
    std::vector<valtype> big(13, valtype(7680, 1));
    SetSpend(mctx.tx.vin[0], big, many_tree.leaves[0]);
    BOOST_CHECK_GT(WitnessSize(mctx.tx.vin[0]), MAX_PQ_WITNESS_SIZE - 150);
    BOOST_CHECK_LE(WitnessSize(mctx.tx.vin[0]), MAX_PQ_WITNESS_SIZE);
    BOOST_CHECK(mctx.Verify(0) == SCRIPT_ERR_OK);
    big[0].resize(7900);
    SetSpend(mctx.tx.vin[0], big, many_tree.leaves[0]);
    BOOST_CHECK_GT(WitnessSize(mctx.tx.vin[0]), MAX_PQ_WITNESS_SIZE);
    BOOST_CHECK(mctx.Verify(0) == SCRIPT_ERR_WITNESS_SIZE);

    // More elements than the stack may hold
    const pqsig::ScriptTree true_tree = SingleLeaf(CScript{} << OP_TRUE);
    SpendContext sctx{{PQOutput(true_tree)}};
    SetSpend(sctx.tx.vin[0], std::vector<valtype>(MAX_STACK_SIZE, valtype{}), true_tree.leaves[0]);
    BOOST_CHECK(sctx.Verify(0) == SCRIPT_ERR_STACK_SIZE);
}

BOOST_AUTO_TEST_CASE(leaf_script_rules)
{
    const auto run_leaf = [&](const CScript& leaf_script, const std::vector<valtype>& stack) {
        const pqsig::ScriptTree t = SingleLeaf(leaf_script);
        SpendContext c{{PQOutput(t)}};
        SetSpend(c.tx.vin[0], stack, t.leaves[0]);
        return c.Verify(0);
    };
    const valtype big(600, 3);
    const valtype small(MAX_SCRIPT_ELEMENT_SIZE, 3);

    // Opcodes that are not available, executed or not
    for (const opcodetype op : {OP_CODESEPARATOR, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKDATASIG, OP_CHECKDATASIGVERIFY}) {
        BOOST_CHECK(run_leaf(CScript{} << OP_TRUE << OP_FALSE << OP_IF << op << OP_ENDIF, {}) == SCRIPT_ERR_PQ_OPCODE);
    }
    // OP_IF takes exactly empty or 0x01.
    const CScript branch{CScript{} << OP_IF << OP_TRUE << OP_ELSE << OP_TRUE << OP_ENDIF};
    BOOST_CHECK(run_leaf(branch, {valtype{1}}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(branch, {valtype{}}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(branch, {valtype{2}}) == SCRIPT_ERR_PQ_MINIMALIF);
    BOOST_CHECK(run_leaf(branch, {valtype{0}}) == SCRIPT_ERR_PQ_MINIMALIF);
    BOOST_CHECK(run_leaf(branch, {valtype{1, 0}}) == SCRIPT_ERR_PQ_MINIMALIF);
    BOOST_CHECK(run_leaf(CScript{} << OP_NOTIF << OP_TRUE << OP_ELSE << OP_TRUE << OP_ENDIF, {valtype{2}}) == SCRIPT_ERR_PQ_MINIMALIF);
    // Numbers must be minimally encoded.
    BOOST_CHECK(run_leaf(CScript{} << OP_1ADD << OP_DROP << OP_TRUE, {valtype{1, 0}}) == SCRIPT_ERR_UNKNOWN_ERROR);
    // A push in the leaf may be larger than the 520 bytes an element was. What bounds it is the
    // leaf, which is an item of the witness: the largest push that fits a leaf with two more
    // opcodes is five bytes short of what an item may be.
    BOOST_CHECK(run_leaf(CScript{} << small << OP_DROP << OP_TRUE, {}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << valtype(521, 1) << OP_DROP << OP_TRUE, {}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << valtype(MAX_PQ_SCRIPT_ELEMENT_SIZE - 5, 1) << OP_DROP << OP_TRUE, {}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << valtype(MAX_PQ_SCRIPT_ELEMENT_SIZE - 4, 1) << OP_DROP << OP_TRUE, {}) == SCRIPT_ERR_PUSH_SIZE);
    // In a branch that is not taken it is the same push, allowed as it is where it is taken
    BOOST_CHECK(run_leaf(CScript{} << OP_FALSE << OP_IF << valtype(1313, 1) << OP_DROP << OP_ENDIF << OP_TRUE, {}) == SCRIPT_ERR_OK);
    // Outside a leaf the limit is the 520 bytes it was, with the rules for post-quantum outputs
    // or without: in what unlocks an output, and in the output's own script
    {
        SpendContext legacy{{CTxOut{COIN, CScript{} << OP_DROP << OP_TRUE}}};
        legacy.tx.vin[0].scriptSig = CScript{} << small;
        BOOST_CHECK(legacy.Verify(0, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ) == SCRIPT_ERR_OK);
        legacy.tx.vin[0].scriptSig = CScript{} << valtype(521, 1);
        BOOST_CHECK(legacy.Verify(0, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ) == SCRIPT_ERR_PUSH_SIZE);
        BOOST_CHECK(legacy.Verify(0, SCRIPT_VERIFY_P2SH) == SCRIPT_ERR_PUSH_SIZE);

        SpendContext in_output{{CTxOut{COIN, CScript{} << valtype(521, 1) << OP_DROP << OP_TRUE}}};
        BOOST_CHECK(in_output.Verify(0, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ) == SCRIPT_ERR_PUSH_SIZE);
        BOOST_CHECK(in_output.Verify(0, SCRIPT_VERIFY_P2SH) == SCRIPT_ERR_PUSH_SIZE);
        SpendContext not_taken{{CTxOut{COIN, CScript{} << OP_FALSE << OP_IF << valtype(521, 1) << OP_ENDIF << OP_TRUE}}};
        BOOST_CHECK(not_taken.Verify(0, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ) == SCRIPT_ERR_PUSH_SIZE);
    }
    // A leaf script is itself an element of the scriptSig, which bounds its size.
    CScript long_script;
    for (int i = 0; i < 15; ++i) long_script << small << OP_DROP;
    long_script << OP_TRUE;
    BOOST_CHECK_LE(long_script.size(), size_t{MAX_PQ_SCRIPT_ELEMENT_SIZE});
    BOOST_CHECK(run_leaf(long_script, {}) == SCRIPT_ERR_OK);
    long_script << small << OP_DROP;
    BOOST_CHECK_GT(long_script.size(), size_t{MAX_PQ_SCRIPT_ELEMENT_SIZE});
    BOOST_CHECK(run_leaf(long_script, {}) == SCRIPT_ERR_PUSH_SIZE);

    // A large element may be moved, measured, compared, hashed and dropped, but not copied.
    BOOST_CHECK(run_leaf(CScript{} << OP_DROP << OP_TRUE, {big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_SIZE << 600 << OP_EQUALVERIFY << OP_DROP << OP_TRUE, {big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_SHA256 << OP_SIZE << 32 << OP_EQUALVERIFY << OP_DROP << OP_TRUE, {big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_EQUAL, {big, big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_SWAP << OP_DROP << OP_SIZE << 600 << OP_EQUALVERIFY << OP_DROP << OP_TRUE, {valtype{9}, big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_TOALTSTACK << OP_FROMALTSTACK << OP_DROP << OP_TRUE, {big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_1 << OP_ROLL << OP_DROP << OP_DROP << OP_TRUE, {big, valtype{9}}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_DUP << OP_2DROP << OP_TRUE, {big}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_IFDUP << OP_2DROP << OP_TRUE, {big}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_2DUP << OP_2DROP << OP_2DROP << OP_TRUE, {big, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_2DUP << OP_2DROP << OP_2DROP << OP_TRUE, {valtype{9}, big}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_3DUP << OP_2DROP << OP_2DROP << OP_2DROP << OP_TRUE, {valtype{9}, big, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_OVER << OP_2DROP << OP_DROP << OP_TRUE, {big, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_2OVER << OP_2DROP << OP_2DROP << OP_2DROP << OP_TRUE, {big, valtype{9}, valtype{9}, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_1 << OP_PICK << OP_2DROP << OP_DROP << OP_TRUE, {big, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_TUCK << OP_2DROP << OP_DROP << OP_TRUE, {valtype{9}, big}) == SCRIPT_ERR_PUSH_SIZE);
    // At the limit a copy is allowed.
    BOOST_CHECK(run_leaf(CScript{} << OP_DUP << OP_2DROP << OP_TRUE, {small}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_TUCK << OP_2DROP << OP_DROP << OP_TRUE, {valtype{9}, small}) == SCRIPT_ERR_OK);
    // OP_CAT cannot build a large element.
    BOOST_CHECK(run_leaf(CScript{} << OP_CAT << OP_DROP << OP_TRUE, {small, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
}

BOOST_AUTO_TEST_CASE(validation_budget)
{
    // One ECDSA signature checked again and again: each check costs 50 units against a budget of
    // 50 plus the size of the scriptSig, and each repetition adds only 36 bytes of script.
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const pqsig::TypedPubKey ecdsa{pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())};
    const auto run = [&](int repeats) {
        CScript leaf_script;
        for (int i = 0; i < repeats; ++i) leaf_script << OP_DUP << ecdsa << OP_CHECKSIGVERIFY;
        leaf_script << ecdsa << OP_CHECKSIG;
        const pqsig::ScriptTree tree = SingleLeaf(leaf_script);
        SpendContext ctx{{PQOutput(tree)}};
        SetSpend(ctx.tx.vin[0], {EcdsaSig(ctx, 0, LeafHash(tree.leaves[0]), ecdsa_key)}, tree.leaves[0]);
        const int64_t budget{PQ_VALIDATION_BUDGET_OFFSET + static_cast<int64_t>(WitnessSize(ctx.tx.vin[0]))};
        const bool affordable{budget >= PQ_VALIDATION_COST_ECDSA * (repeats + 1)};
        const ScriptError err{ctx.Verify(0)};
        BOOST_CHECK_MESSAGE(err == (affordable ? SCRIPT_ERR_OK : SCRIPT_ERR_PQ_VALIDATION_BUDGET), repeats << " repeats: " << ScriptErrorString(err));
        return affordable;
    };
    bool seen_affordable{false}, seen_exceeded{false};
    for (int repeats = 0; repeats <= 14; ++repeats) {
        (run(repeats) ? seen_affordable : seen_exceeded) = true;
    }
    BOOST_CHECK(seen_affordable && seen_exceeded);

    // A check against a key type that is not defined yet costs what the cheapest check costs,
    // so that the type can be given a cost later without a spend that is valid today failing.
    {
        const pqsig::TypedPubKey future_key{0x30, 0x01};
        const auto run_future{[&](int checks) {
            CScript leaf_script;
            for (int i = 1; i < checks; ++i) leaf_script << OP_DUP << future_key << OP_CHECKSIGVERIFY;
            leaf_script << future_key << OP_CHECKSIG;
            const pqsig::ScriptTree tree = SingleLeaf(leaf_script);
            SpendContext ctx{{PQOutput(tree)}};
            SetSpend(ctx.tx.vin[0], {valtype{0x2a}}, tree.leaves[0]);
            const int64_t budget{PQ_VALIDATION_BUDGET_OFFSET + static_cast<int64_t>(WitnessSize(ctx.tx.vin[0]))};
            const ScriptError err{ctx.Verify(0, PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ)};
            BOOST_CHECK_MESSAGE(err == (budget >= PQ_VALIDATION_COST_UNKNOWN * checks ? SCRIPT_ERR_OK : SCRIPT_ERR_PQ_VALIDATION_BUDGET),
                                checks << " checks of an unknown key type: " << ScriptErrorString(err));
            return err;
        }};
        BOOST_CHECK(run_future(1) == SCRIPT_ERR_OK);
        BOOST_CHECK(run_future(14) == SCRIPT_ERR_PQ_VALIDATION_BUDGET);
        BOOST_CHECK_EQUAL(PQ_VALIDATION_COST_UNKNOWN, std::min({PQ_VALIDATION_COST_ECDSA, PQ_VALIDATION_COST_SHRINCS, PQ_VALIDATION_COST_SLHDSA, PQ_VALIDATION_COST_MLDSA44, PQ_VALIDATION_COST_MLDSA65}));
    }

    // Every post-quantum signature is larger than what its check costs.
    BOOST_CHECK_LT(PQ_VALIDATION_COST_SHRINCS, int64_t{shrincs::STATEFUL_SIG_SIZE_MIN});
    BOOST_CHECK_LT(PQ_VALIDATION_COST_SLHDSA, int64_t{pqsig::SLHDSA_SIG_SIZE});
    BOOST_CHECK_LT(PQ_VALIDATION_COST_MLDSA44, int64_t{pqsig::MLDSA44_SIG_SIZE});
    BOOST_CHECK_LT(PQ_VALIDATION_COST_MLDSA65, int64_t{pqsig::MLDSA65_SIG_SIZE});

    // No leaf can ask for more ML-DSA-44 checks than its witness pays for: a signature cannot be
    // copied, nor can a key, so every check that is not of an empty signature brings both
    BOOST_CHECK_LT(PQ_VALIDATION_COST_MLDSA44, int64_t{pqsig::MLDSA44_PUBKEY_SIZE});
    BOOST_CHECK_LT(PQ_VALIDATION_COST_MLDSA65, int64_t{pqsig::MLDSA65_PUBKEY_SIZE});
    {
        const MlDsaKey mldsa_key = MakeMlDsaKey(4);
        const pqsig::ScriptTree tree = SingleLeaf(CScript{} << OP_DUP << mldsa_key.typed << OP_CHECKSIGVERIFY << mldsa_key.typed << OP_CHECKSIG);
        SpendContext ctx{{PQOutput(tree)}};
        SetSpend(ctx.tx.vin[0], {MlDsaSig(ctx, 0, LeafHash(tree.leaves[0]), mldsa_key)}, tree.leaves[0]);
        BOOST_CHECK(ctx.Verify(0) == SCRIPT_ERR_PUSH_SIZE);
    }
}

/** Spends of every kind of output that the ECDSA freeze tells apart, each valid before it. */
struct SpendsOfEveryKind {
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const CPubKey pubkey{ecdsa_key.GetPubKey()};
    std::optional<SpendContext> spends;
    //! What rests on ECDSA alone: every legacy signature check, and a leaf that only checks ECDSA.
    //! A check against a key of an unknown type counts as a post-quantum one: if it did not, a
    //! fork that defines the type would make a spend valid that is invalid now.
    const std::vector<bool> ecdsa_only{true, true, true, true, true, false, true, false, false, false, false, false, true, false, false, false, false, true, false};

    SpendsOfEveryKind()
    {
        const ShrincsKey shrincs_key = MakeShrincsKey(1);
        const SlhDsaKey slh_key = MakeSlhDsaKey(2);
        const MlDsaKey mldsa_key = MakeMlDsaKey(4);
        const MlDsa65Key mldsa65_key = MakeMlDsa65Key(4);
        const CKey ecdsa_key2 = MakeEcdsaKey(4);
        const pqsig::TypedPubKey ecdsa{pqsig::TypedEcdsaPubKey(pubkey)};

        const pqsig::ScriptTree ecdsa_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa}));
        const pqsig::ScriptTree hybrid_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa, shrincs_key.typed}));
        const pqsig::ScriptTree shrincs_tree = SingleLeaf(pqsig::AllOfLeafScript({shrincs_key.typed}));
        const pqsig::ScriptTree slh_tree = SingleLeaf(pqsig::AllOfLeafScript({slh_key.typed}));
        const pqsig::ScriptTree hashlock_tree = SingleLeaf(CScript{} << OP_SHA256 << OP_SIZE << 32 << OP_EQUALVERIFY << OP_DROP << OP_TRUE);
        const pqsig::ScriptTree reserved_tree = SingleLeaf(CScript{} << valtype(20, 0x55) << OP_CHECKSIG);
        // An ECDSA key and a key of a type that a later fork may define
        const pqsig::ScriptTree upgrade_tree = SingleLeaf(CScript{} << ecdsa << OP_CHECKSIGVERIFY << valtype(20, 0x55) << OP_CHECKSIG);
        // Either an ECDSA signature or a SHRINCS one
        const pqsig::ScriptTree either_tree = SingleLeaf(CScript{} << OP_IF << ecdsa << OP_ELSE << shrincs_key.typed << OP_ENDIF << OP_CHECKSIG);
        const pqsig::ScriptTree mldsa_tree = SingleLeaf(pqsig::AllOfLeafScript({mldsa_key.typed}));
        const pqsig::ScriptTree ecdsa_mldsa_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa, mldsa_key.typed}));
        // Either an ECDSA signature or an ML-DSA one
        const pqsig::ScriptTree either_mldsa_tree = SingleLeaf(CScript{} << OP_IF << ecdsa << OP_ELSE << mldsa_key.typed << OP_ENDIF << OP_CHECKSIG);
        const pqsig::ScriptTree mldsa65_tree = SingleLeaf(pqsig::AllOfLeafScript({mldsa65_key.typed}));

        const CScript p2pkh{GetScriptForDestination(PKHash(pubkey))};
        const CScript p2pk{GetScriptForRawPubKey(pubkey)};
        const CScript multisig{GetScriptForMultisig(1, {pubkey, ecdsa_key2.GetPubKey()})};
        const CScript p2sh{GetScriptForDestination(ScriptHash(multisig))};
        const CScript datasig{CScript{} << ToByteVector(pubkey) << OP_CHECKDATASIG};
        const CScript anyone{CScript{} << OP_TRUE};

        spends.emplace(std::vector<CTxOut>{CTxOut{COIN, p2pkh}, CTxOut{COIN, p2pk}, CTxOut{COIN, multisig}, CTxOut{COIN, p2sh}, CTxOut{COIN, datasig}, CTxOut{COIN, anyone},
                          PQOutput(ecdsa_tree), PQOutput(hybrid_tree), PQOutput(shrincs_tree), PQOutput(slh_tree), PQOutput(hashlock_tree),
                          PQOutput(reserved_tree), PQOutput(either_tree), PQOutput(either_tree), PQOutput(upgrade_tree),
                          PQOutput(mldsa_tree), PQOutput(ecdsa_mldsa_tree), PQOutput(either_mldsa_tree), PQOutput(mldsa65_tree)});
        SpendContext& ctx{*spends};
        const auto legacy_sig = [&](size_t in, const CScript& script_code) {
            valtype sig;
            BOOST_REQUIRE(ecdsa_key.Sign(SignatureHash(script_code, ctx.tx, in, SIGHASH_ALL, COIN, SigVersion::BASE), sig));
            return WithHashType(sig);
        };
        ctx.tx.vin[0].scriptSig = CScript{} << legacy_sig(0, p2pkh) << ToByteVector(pubkey);
        ctx.tx.vin[1].scriptSig = CScript{} << legacy_sig(1, p2pk);
        ctx.tx.vin[2].scriptSig = CScript{} << OP_0 << legacy_sig(2, multisig);
        ctx.tx.vin[3].scriptSig = CScript{} << OP_0 << legacy_sig(3, multisig) << valtype{multisig.begin(), multisig.end()};
        {
            const valtype message{1, 2, 3};
            uint256 digest;
            CSHA256().Write(message.data(), message.size()).Finalize(digest.begin());
            valtype sig;
            BOOST_REQUIRE(ecdsa_key.Sign(digest, sig));
            // OP_CHECKDATASIG takes a signature with a trailing byte, as OP_CHECKSIG does.
            ctx.tx.vin[4].scriptSig = CScript{} << WithHashType(sig) << message;
        }
        SetSpend(ctx.tx.vin[6], {EcdsaSig(ctx, 6, LeafHash(ecdsa_tree.leaves[0]), ecdsa_key)}, ecdsa_tree.leaves[0]);
        const auto& hl{hybrid_tree.leaves[0]};
        SetSpend(ctx.tx.vin[7], {ShrincsSig(ctx, 7, LeafHash(hl), shrincs_key, 0), EcdsaSig(ctx, 7, LeafHash(hl), ecdsa_key)}, hl);
        SetSpend(ctx.tx.vin[8], {ShrincsSig(ctx, 8, LeafHash(shrincs_tree.leaves[0]), shrincs_key, 1)}, shrincs_tree.leaves[0]);
        SetSpend(ctx.tx.vin[9], {SlhDsaSig(ctx, 9, LeafHash(slh_tree.leaves[0]), slh_key)}, slh_tree.leaves[0]);
        SetSpend(ctx.tx.vin[10], {valtype(700, 1)}, hashlock_tree.leaves[0]);
        SetSpend(ctx.tx.vin[11], {valtype{1}}, reserved_tree.leaves[0]);
        const auto& el{either_tree.leaves[0]};
        SetSpend(ctx.tx.vin[12], {EcdsaSig(ctx, 12, LeafHash(el), ecdsa_key), valtype{1}}, el);
        SetSpend(ctx.tx.vin[13], {ShrincsSig(ctx, 13, LeafHash(el), shrincs_key, 2), valtype{}}, el);
        const auto& ul{upgrade_tree.leaves[0]};
        SetSpend(ctx.tx.vin[14], {valtype{1}, EcdsaSig(ctx, 14, LeafHash(ul), ecdsa_key)}, ul);
        SetSpend(ctx.tx.vin[15], {MlDsaSig(ctx, 15, LeafHash(mldsa_tree.leaves[0]), mldsa_key)}, mldsa_tree.leaves[0]);
        const auto& eml{ecdsa_mldsa_tree.leaves[0]};
        SetSpend(ctx.tx.vin[16], {MlDsaSig(ctx, 16, LeafHash(eml), mldsa_key), EcdsaSig(ctx, 16, LeafHash(eml), ecdsa_key)}, eml);
        const auto& oml{either_mldsa_tree.leaves[0]};
        SetSpend(ctx.tx.vin[17], {EcdsaSig(ctx, 17, LeafHash(oml), ecdsa_key), valtype{1}}, oml);
        const auto& ml65{mldsa65_tree.leaves[0]};
        SetSpend(ctx.tx.vin[18], {MlDsa65Sig(ctx, 18, LeafHash(ml65), mldsa65_key)}, ml65);
        BOOST_REQUIRE_EQUAL(ecdsa_only.size(), ctx.tx.vin.size());
    }
};

// The count in bytes, for whoever makes it elsewhere: two implementations that count
// differently do not agree on which blocks are within the limit. It is made of the item
// before the last, read as a script from its first byte whatever the last item says of the
// version of the leaf; of OP_CHECKSIG and OP_CHECKSIGVERIFY alone, run or not; up to the
// first opcode that does not decode; and of the size of the stack as a transaction has it.
BOOST_AUTO_TEST_CASE(the_signature_operations_of_a_witness_from_its_bytes)
{
    struct Vector {
        std::vector<std::string> items;
        size_t size;
        unsigned int checks;
        unsigned int counted;
    };
    const auto zeros{[](size_t bytes) { return std::string(2 * bytes, '0'); }};
    const std::vector<Vector> vectors{
        {{}, 1, 0, 0},
        {{"acacac"}, 5, 0, 0},                    // one item is no leaf
        {{"acacad", "d1"}, 7, 3, 3},
        {{"acacad", "c1"}, 7, 3, 3},              // a version of the leaf that is not defined
        {{"acacad", ""}, 6, 3, 3},                // or no control block
        {{"00", "ac4c05acac", "d1"}, 11, 1, 1},   // a push that says five bytes and has two
        {{"02acadac", "d1"}, 8, 1, 1},            // what a push holds is not an opcode
        {{"63ac67ad68", "d1"}, 9, 2, 2},          // both branches of a condition
        {{"aeafbabb", "d1"}, 8, 0, 0},            // OP_CHECKMULTISIG(VERIFY), OP_CHECKDATASIG(VERIFY)
        {{zeros(391), "51", "d1"}, 399, 0, 0},
        {{zeros(392), "51", "d1"}, 400, 0, 1},
        {{zeros(791), "ac", "d1"}, 799, 1, 2},
        {{zeros(792), "ac", "d1"}, 800, 1, 3},
    };
    for (const Vector& vector : vectors) {
        CScriptWitness witness;
        for (const std::string& item : vector.items) witness.stack.push_back(ParseHex(item));
        const std::string name{vector.items.empty() ? "no items" : vector.items[vector.items.size() > 1 ? vector.items.size() - 2 : 0].substr(0, 16)};
        BOOST_CHECK_MESSAGE(::GetSerializeSize(witness.stack) == vector.size, name << ": " << ::GetSerializeSize(witness.stack) << " bytes");
        BOOST_CHECK_MESSAGE(CountPQLeafSigChecks(witness) == vector.checks, name << ": " << CountPQLeafSigChecks(witness) << " checks");
        BOOST_CHECK_MESSAGE(GetPQWitnessSigOpCount(witness) == vector.counted, name << ": counted " << GetPQWitnessSigOpCount(witness));
    }
}

BOOST_AUTO_TEST_CASE(what_a_witness_counts_for_against_the_signature_operations_of_a_block)
{
    const ShrincsKey shrincs_key = MakeShrincsKey(1);
    const SlhDsaKey slh_key = MakeSlhDsaKey(2);
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const MlDsaKey mldsa_key = MakeMlDsaKey(4);
    const pqsig::TypedPubKey ecdsa{pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())};

    const pqsig::ScriptTree ecdsa_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa}));
    const pqsig::ScriptTree shrincs_tree = SingleLeaf(pqsig::AllOfLeafScript({shrincs_key.typed}));
    const pqsig::ScriptTree slh_tree = SingleLeaf(pqsig::AllOfLeafScript({slh_key.typed}));
    const pqsig::ScriptTree mldsa_tree = SingleLeaf(pqsig::AllOfLeafScript({mldsa_key.typed}));
    const pqsig::ScriptTree hybrid_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa, shrincs_key.typed}));
    // One ECDSA signature checked a hundred times: 2 bytes of leaf for a check, and the
    // validation budget asks for 50 bytes of witness for each, which the first item is for
    CScript repeating;
    repeating << OP_SWAP << OP_DROP << ecdsa;
    for (int i = 0; i < 99; ++i) repeating << OP_2DUP << OP_CHECKSIGVERIFY;
    repeating << OP_CHECKSIG;
    const pqsig::ScriptTree repeating_tree = SingleLeaf(repeating);
    const pqsig::ScriptTree hashlock_tree = SingleLeaf(CScript{} << OP_SHA256 << OP_SIZE << 32 << OP_EQUALVERIFY << OP_DROP << OP_TRUE);
    // Either of two keys: one check is made, and two are counted, as for a script hash
    const pqsig::ScriptTree either_tree = SingleLeaf(CScript{} << OP_IF << ecdsa << OP_CHECKSIG << OP_ELSE << shrincs_key.typed << OP_CHECKSIG << OP_ENDIF);
    const CScript p2pkh{GetScriptForDestination(PKHash(ecdsa_key.GetPubKey()))};

    SpendContext ctx{{PQOutput(ecdsa_tree), PQOutput(shrincs_tree), PQOutput(shrincs_tree), PQOutput(slh_tree), PQOutput(mldsa_tree), PQOutput(hybrid_tree),
                      PQOutput(repeating_tree), PQOutput(hashlock_tree), PQOutput(either_tree), CTxOut{COIN, p2pkh}}};
    SetSpend(ctx.tx.vin[0], {EcdsaSig(ctx, 0, LeafHash(ecdsa_tree.leaves[0]), ecdsa_key)}, ecdsa_tree.leaves[0]);
    SetSpend(ctx.tx.vin[1], {ShrincsSig(ctx, 1, LeafHash(shrincs_tree.leaves[0]), shrincs_key, 0)}, shrincs_tree.leaves[0]);
    SetSpend(ctx.tx.vin[2], {ShrincsSig(ctx, 2, LeafHash(shrincs_tree.leaves[0]), shrincs_key, std::nullopt)}, shrincs_tree.leaves[0]);
    SetSpend(ctx.tx.vin[3], {SlhDsaSig(ctx, 3, LeafHash(slh_tree.leaves[0]), slh_key)}, slh_tree.leaves[0]);
    SetSpend(ctx.tx.vin[4], {MlDsaSig(ctx, 4, LeafHash(mldsa_tree.leaves[0]), mldsa_key)}, mldsa_tree.leaves[0]);
    const auto& hl{hybrid_tree.leaves[0]};
    SetSpend(ctx.tx.vin[5], {ShrincsSig(ctx, 5, LeafHash(hl), shrincs_key, 1), EcdsaSig(ctx, 5, LeafHash(hl), ecdsa_key)}, hl);
    const auto& rl{repeating_tree.leaves[0]};
    SetSpend(ctx.tx.vin[6], {valtype(4700, 0), EcdsaSig(ctx, 6, LeafHash(rl), ecdsa_key)}, rl);
    SetSpend(ctx.tx.vin[7], {valtype(700, 1)}, hashlock_tree.leaves[0]);
    const auto& el{either_tree.leaves[0]};
    SetSpend(ctx.tx.vin[8], {EcdsaSig(ctx, 8, LeafHash(el), ecdsa_key), valtype{1}}, el);
    // (the last input is of another kind, and has no witness)

    // Every one of them is valid in a block
    constexpr unsigned int BLOCK_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ};
    for (size_t in = 0; in < 9; ++in) {
        BOOST_CHECK_MESSAGE(ctx.Verify(in, BLOCK_FLAGS) == SCRIPT_ERR_OK, "input " << in << ": " << ScriptErrorString(ctx.Verify(in, BLOCK_FLAGS)));
    }

    // The checks its leaf can make, and one for each 400 bytes of the witness: no scheme asks
    // for more work to verify a byte of signature than an ECDSA verification for 400
    struct Expected {
        unsigned int checks;
        unsigned int counted;
    };
    const std::vector<Expected> expected{
        {1, 1},     // an ECDSA key: 111 to 113 bytes
        {1, 2},     // a SHRINCS signature made with a state: 607 bytes
        {1, 15},    // a stateless one: 5,836
        {1, 20},    // SLH-DSA: 7,899
        {1, 10},    // ML-DSA-44: 3,747
        {2, 3},     // an ECDSA and a SHRINCS key
        {100, 112}, // the signature that is checked a hundred times
        {0, 1},     // no check at all, and 700 bytes
        {2, 2},     // either of two keys
    };
    unsigned int sum{0};
    for (size_t in = 0; in < expected.size(); ++in) {
        const CScriptWitness& witness{ctx.tx.vin[in].scriptWitness};
        BOOST_CHECK_MESSAGE(CountPQLeafSigChecks(witness) == expected[in].checks, "input " << in << ": " << CountPQLeafSigChecks(witness) << " checks");
        BOOST_CHECK_MESSAGE(GetPQWitnessSigOpCount(witness) == expected[in].counted, "input " << in << ": counted " << GetPQWitnessSigOpCount(witness) << " for " << WitnessSize(ctx.tx.vin[in]) << " bytes");
        BOOST_CHECK_EQUAL(GetPQWitnessSigOpCount(witness), expected[in].checks + WitnessSize(ctx.tx.vin[in]) / PQ_WITNESS_BYTES_PER_SIGOP);
        sum += expected[in].counted;
    }
    // What is not the witness of a post-quantum spend counts for nothing
    BOOST_CHECK_EQUAL(GetPQWitnessSigOpCount(CScriptWitness{}), 0U);
    CScriptWitness one_item;
    one_item.stack = {valtype(3, OP_CHECKSIG)};
    BOOST_CHECK_EQUAL(CountPQLeafSigChecks(one_item), 0U);
    // and a leaf that does not parse to its end counts for what parses
    CScriptWitness broken;
    broken.stack = {valtype{OP_CHECKSIG, OP_CHECKSIGVERIFY, 0x4c}, valtype{0xd1}};
    BOOST_CHECK_EQUAL(CountPQLeafSigChecks(broken), 2U);

    // In a transaction: beside what its other scripts count for, where post-quantum outputs
    // are active, and only for the inputs that spend one
    CCoinsView no_coins;
    CCoinsViewCache view{&no_coins};
    for (size_t in = 0; in < ctx.tx.vin.size(); ++in) view.AddCoin(ctx.tx.vin[in].prevout, Coin{ctx.spent[in], 1, false}, false);
    const CTransaction tx{ctx.tx};
    BOOST_CHECK_EQUAL(GetLegacySigOpCount(tx), 0U);
    BOOST_CHECK_EQUAL(GetTransactionSigOpCount(tx, view, SCRIPT_VERIFY_P2SH), 0U);
    BOOST_CHECK_EQUAL(GetPQSpendSigOpCount(tx, view), sum);
    BOOST_CHECK_EQUAL(sum, 166U);
    BOOST_CHECK_EQUAL(GetTransactionSigOpCount(tx, view, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ), sum);
    {
        CMutableTransaction with_output{ctx.tx};
        with_output.vout.emplace_back(COIN, p2pkh);
        BOOST_CHECK_EQUAL(GetTransactionSigOpCount(CTransaction{with_output}, view, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ), sum + 1);
        // A witness on an input of another kind is not counted (and makes the input invalid)
        with_output.vin[9].scriptWitness = ctx.tx.vin[6].scriptWitness;
        BOOST_CHECK_EQUAL(GetPQSpendSigOpCount(CTransaction{with_output}, view), sum);
    }

    // Relay: an input has to weigh 168 for each ECDSA signature its leaf verified, which is
    // 42 bytes of an input without a witness. Every spend above is relayed but the one that
    // checks its signature a hundred times in 5,300 units of weight
    constexpr unsigned int RELAY_FLAGS{STANDARD_PQ_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_DISCOURAGE_DENSE_PQ_CHECKS};
    for (size_t in = 0; in < 9; ++in) {
        BOOST_CHECK_MESSAGE(ctx.Verify(in, RELAY_FLAGS) == (in == 6 ? SCRIPT_ERR_DISCOURAGE_DENSE_PQ_CHECKS : SCRIPT_ERR_OK), "input " << in << ": " << ScriptErrorString(ctx.Verify(in, RELAY_FLAGS)));
    }
    // At the bound exactly: ten checks need 1,680 units of weight, of which 300 are outside the witness
    {
        CScript ten;
        ten << OP_SWAP << OP_DROP << ecdsa;
        for (int i = 0; i < 9; ++i) ten << OP_2DUP << OP_CHECKSIGVERIFY;
        ten << OP_CHECKSIG;
        const pqsig::ScriptTree ten_tree = SingleLeaf(ten);
        SpendContext bound{{PQOutput(ten_tree)}};
        const valtype sig{EcdsaSig(bound, 0, LeafHash(ten_tree.leaves[0]), ecdsa_key)};
        size_t padding{1200};
        SetSpend(bound.tx.vin[0], {valtype(padding, 0), sig}, ten_tree.leaves[0]);
        padding += 1380 - WitnessSize(bound.tx.vin[0]);
        SetSpend(bound.tx.vin[0], {valtype(padding, 0), sig}, ten_tree.leaves[0]);
        BOOST_REQUIRE_EQUAL(PQ_INPUT_BASE_WEIGHT + static_cast<int64_t>(WitnessSize(bound.tx.vin[0])), 10 * PQ_STANDARD_WEIGHT_PER_ECDSA_CHECK);
        BOOST_CHECK(bound.Verify(0, RELAY_FLAGS) == SCRIPT_ERR_OK);
        SetSpend(bound.tx.vin[0], {valtype(padding - 1, 0), sig}, ten_tree.leaves[0]);
        BOOST_CHECK(bound.Verify(0, RELAY_FLAGS) == SCRIPT_ERR_DISCOURAGE_DENSE_PQ_CHECKS);
        BOOST_CHECK(bound.Verify(0, BLOCK_FLAGS) == SCRIPT_ERR_OK);
    }
    BOOST_CHECK(STANDARD_NOT_MANDATORY_VERIFY_FLAGS & SCRIPT_VERIFY_DISCOURAGE_DENSE_PQ_CHECKS);
    BOOST_CHECK(!(pqsig::PQScriptFlagsMask() & SCRIPT_VERIFY_DISCOURAGE_DENSE_PQ_CHECKS));
    // A leaf that needs the signatures of several ECDSA keys brings a key and a signature for
    // each, 107 bytes or more: up to four such keys are relayed, and from six on none is (five
    // are when their signatures are not the shortest)
    for (const size_t keys : {size_t{2}, size_t{4}, size_t{6}}) {
        std::vector<CKey> ecdsa_keys;
        std::vector<pqsig::TypedPubKey> typed;
        for (size_t i = 0; i < keys; ++i) {
            ecdsa_keys.push_back(MakeEcdsaKey(10 + i));
            typed.push_back(pqsig::TypedEcdsaPubKey(ecdsa_keys.back().GetPubKey()));
        }
        const pqsig::ScriptTree all_of_tree = SingleLeaf(pqsig::AllOfLeafScript(typed));
        SpendContext all_of{{PQOutput(all_of_tree)}};
        std::vector<valtype> sigs;
        for (auto key = ecdsa_keys.rbegin(); key != ecdsa_keys.rend(); ++key) sigs.push_back(EcdsaSig(all_of, 0, LeafHash(all_of_tree.leaves[0]), *key));
        SetSpend(all_of.tx.vin[0], sigs, all_of_tree.leaves[0]);
        BOOST_CHECK(all_of.Verify(0, BLOCK_FLAGS) == SCRIPT_ERR_OK);
        BOOST_CHECK_MESSAGE(all_of.Verify(0, RELAY_FLAGS) == (keys <= 4 ? SCRIPT_ERR_OK : SCRIPT_ERR_DISCOURAGE_DENSE_PQ_CHECKS), keys << " keys: " << ScriptErrorString(all_of.Verify(0, RELAY_FLAGS)));
        BOOST_CHECK_EQUAL(CountPQLeafSigChecks(all_of.tx.vin[0].scriptWitness), keys);
    }
}

BOOST_AUTO_TEST_CASE(ecdsa_freeze_rule)
{
    const SpendsOfEveryKind kinds;
    const SpendContext& ctx{*kinds.spends};
    const std::vector<bool>& ecdsa_only{kinds.ecdsa_only};
    const CPubKey& pubkey{kinds.pubkey};

    // An input the freeze applies to fails if it checked an ECDSA signature and no post-quantum
    // one: a hybrid leaf that checks both, and a script that checks no signature, pass
    const unsigned int before{(PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ)};
    const unsigned int after{before | SCRIPT_VERIFY_ECDSA_FROZEN};
    for (size_t in = 0; in < ctx.tx.vin.size(); ++in) {
        BOOST_CHECK_MESSAGE(ctx.Verify(in, before) == SCRIPT_ERR_OK, "input " << in << " before: " << ScriptErrorString(ctx.Verify(in, before)));
        const ScriptError err{ctx.Verify(in, after)};
        BOOST_CHECK_MESSAGE(err == (ecdsa_only[in] ? SCRIPT_ERR_ECDSA_FROZEN : SCRIPT_ERR_OK), "input " << in << " after: " << ScriptErrorString(err));
    }
    // The flag alone, without post-quantum outputs, still freezes legacy spends.
    BOOST_CHECK(ctx.Verify(0, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_ECDSA_FROZEN) == SCRIPT_ERR_ECDSA_FROZEN);
    // A failed ECDSA check does not count: this script is satisfied without any signature.
    SpendContext not_ctx{{CTxOut{COIN, CScript{} << ToByteVector(pubkey) << OP_CHECKSIG << OP_NOT}}};
    not_ctx.tx.vin[0].scriptSig = CScript{} << OP_0;
    BOOST_CHECK(not_ctx.Verify(0, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_ECDSA_FROZEN) == SCRIPT_ERR_OK);
}

BOOST_FIXTURE_TEST_CASE(the_freeze_applies_per_input_above_100_dash, TestingSetup)
{
    // Coins of one key worth exactly 100 DASH and one duff more, spent by one transaction
    const CKey key{MakeEcdsaKey(11)};
    const CScript script{GetScriptForDestination(PKHash(key.GetPubKey()))};
    CMutableTransaction funding;
    funding.vin.emplace_back(COutPoint{uint256::ONE, 0});
    funding.vout.emplace_back(100 * COIN, script);
    funding.vout.emplace_back(100 * COIN + 1, script);
    const CTransaction funding_tx{funding};
    const COutPoint at_limit{funding_tx.GetHash(), 0}, above{funding_tx.GetHash(), 1};

    LOCK(cs_main);
    CCoinsViewCache view{&m_node.chainman->ActiveChainstate().CoinsTip()};
    for (uint32_t i = 0; i < funding_tx.vout.size(); ++i) {
        view.AddCoin(COutPoint{funding_tx.GetHash(), i}, Coin{funding_tx.vout[i], 1, false}, false);
    }
    FillableSigningProvider keystore;
    BOOST_REQUIRE(keystore.AddKey(key));
    const auto spending = [&](std::vector<COutPoint> inputs) {
        CMutableTransaction spend;
        for (const COutPoint& input : inputs) spend.vin.emplace_back(input);
        spend.vout.emplace_back(COIN, CScript{} << OP_TRUE);
        for (unsigned int i = 0; i < spend.vin.size(); ++i) {
            SignatureData sigdata;
            BOOST_REQUIRE(SignSignature(keystore, funding_tx, spend, i, SIGHASH_ALL, sigdata));
        }
        return CTransaction{spend};
    };
    constexpr unsigned int flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DERSIG};
    const auto check = [&](const CTransaction& tx, const EcdsaFreeze* freeze, bool cache_store = false) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        TxValidationState state;
        PrecomputedTransactionData txdata;
        const bool ok{CheckInputScripts(tx, state, view, flags, /*cacheSigStore=*/true, cache_store, txdata, /*pvChecks=*/nullptr, freeze)};
        BOOST_CHECK_EQUAL(!ok, state.GetResult() == TxValidationResult::TX_RECENT_CONSENSUS_CHANGE);
        return ok;
    };
    const EcdsaFreeze freeze{};
    const EcdsaFreeze exempt_above{[&](const COutPoint& outpoint) { return outpoint == above; }};

    // The coin of 100 DASH is spent as before; the other is frozen, and with it the transaction,
    // whatever its other inputs are; unless the freeze exempts it
    const CTransaction small{spending({at_limit})}, large{spending({above})}, both{spending({at_limit, above})};
    BOOST_CHECK(check(small, &freeze));
    BOOST_CHECK(check(large, nullptr));
    BOOST_CHECK(!check(large, &freeze));
    BOOST_CHECK(!check(both, &freeze));
    BOOST_CHECK(check(large, &exempt_above));
    BOOST_CHECK(check(both, &exempt_above));

    // The cache of script results knows which inputs were frozen: a transaction checked and stored
    // without the freeze is not taken from it under the freeze, nor one stored under an exemption
    BOOST_CHECK(check(both, nullptr, /*cache_store=*/true));
    BOOST_CHECK(!check(both, &freeze));
    BOOST_CHECK(check(both, &exempt_above, /*cache_store=*/true));
    BOOST_CHECK(!check(both, &freeze));
    // Checked in parallel, the frozen input carries the flag in its own check
    {
        std::vector<CScriptCheck> checks;
        TxValidationState state;
        PrecomputedTransactionData txdata;
        BOOST_REQUIRE(CheckInputScripts(both, state, view, flags, true, false, txdata, &checks, &freeze));
        BOOST_REQUIRE_EQUAL(checks.size(), 2U);
        BOOST_CHECK(checks[0]());
        BOOST_CHECK(!checks[1]());
        BOOST_CHECK_EQUAL(checks[1].GetScriptError(), SCRIPT_ERR_ECDSA_FROZEN);
    }

    // What is recorded of a transaction for the mempool: its inputs worth more than 100 DASH
    // that rest on ECDSA alone, exempt or not
    std::vector<COutPoint> recorded;
    TxValidationState state;
    PrecomputedTransactionData txdata;
    BOOST_REQUIRE(CheckInputScripts(both, state, view, flags, true, false, txdata, nullptr, &exempt_above, &recorded));
    BOOST_CHECK(recorded == std::vector<COutPoint>{above});
}

// What the post-quantum rules decide on a fixed set of cases, as one value for each revision of
// the rules (pqsig::PQ_RULES_REVISION). A change to what the rules accept changes the value, and
// the test below fails until the revision is raised and a row is added for it: with another
// revision every node connects again the blocks that a version with the other rules connected.
// A row that is there is never changed (test/lint/lint-pq-rules-revision.py).
// BEGIN PQ_RULES_DIGESTS
const std::vector<std::pair<int32_t, std::string>> PQ_RULES_DIGESTS{
    {2, "c9057bb03e7be65b373a23e0aa65f4af65e7563894b2d3a7032ba9d0db77fd47"},
    {3, "e3cb1553d471394416f5a24127d38256af34cd6b64247b8040605eb6f5083ec1"},
    {4, "f1dc4b674c812314ff9b93ba5b134f23d3fc541e9802f43884bd17e4268a4458"},
    {5, "a7f7182feed82a3c83fa164adc2777a9cb77e3bc530e518b8c13c6ada8c3984a"},
    {6, "6a3597a81873eb3f092d4c3d6b30f6936381475337b1594a5f3646570b1a1740"},
    {7, "2862ef1deb174d2973f3713004595b76bf6a27c81e90390b5f8c944b20264c7e"},
    {8, "ad01df20c5bebceb9183aa3096c43d3748c2c010cc10a9bf2e98ef184b1ddd0e"},
    {9, "3732459655742ecfaef07495cc69d274057193a4320f0bf8ea9571e60564dd7a"},
    {10, "ad01df20c5bebceb9183aa3096c43d3748c2c010cc10a9bf2e98ef184b1ddd0e"},
    {11, "a34d3d27d24ef8fe367418f2ee08ec94f686d4dda511d9a6ac74602d2b76a079"},
    {12, "3e73d2c2fd946ef64e4f61e547be0efe1b6c1b64431bcc1bfead50cc5c06f454"},
    {13, "33a0da6c0526b2400d1d57c2137cd6434a47ca43f0e47ecc1b790cac1280c9be"},
    {14, "ddebb6300b8edd4018ba39b5ac649c2e95a1d8afd9811d779e077a5415b1cf64"},
    {15, "fd1f83dffe1cedd835f5e447b105039dcfb3555945c6f880c0342eb1688fb78d"},
};
// END PQ_RULES_DIGESTS

BOOST_FIXTURE_TEST_CASE(the_revision_of_the_rules_follows_the_rules, PQOutputsKnownTestingSetup)
{
    HashWriter verdicts{};

    // The state of each block of a chain: with nothing scheduled, with post-quantum outputs
    // active, with the freeze going from started through locked in to active, and with the
    // freeze active without the outputs, where it does not apply
    const Consensus::Params regtest{CreateChainParams(*m_node.args, ChainType::REGTEST)->GetConsensus()};
    Consensus::Params active{regtest};
    active.vDeployments[Consensus::DEPLOYMENT_PQAI2].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
    Consensus::Params freezing{active};
    {
        Consensus::BIP9Deployment& freeze{freezing.vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE]};
        freeze.useEHF = false;
        freeze.nStartTime = 0;
        freeze.nWindowSize = 2;
        freeze.nThresholdStart = 1;
        freeze.nThresholdMin = 1;
        freeze.nFalloffCoeff = 1;
    }
    Consensus::Params frozen_alone{regtest};
    frozen_alone.vDeployments[Consensus::DEPLOYMENT_ECDSA_FREEZE].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;

    std::vector<CBlockIndex> chain(14);
    for (size_t i = 0; i < chain.size(); ++i) {
        chain[i].nHeight = static_cast<int>(i);
        chain[i].pprev = i > 0 ? &chain[i - 1] : nullptr;
        chain[i].nVersion = VERSIONBITS_TOP_BITS | (1 << 18);
    }

    std::vector<pqsig::PQState> states;
    const auto walk{[&](const Consensus::Params& params) {
        VersionBitsCache cache;
        for (const CBlockIndex& prev : chain) {
            const pqsig::PQState state{pqsig::GetPQState(&prev, params, cache)};
            verdicts << state.pq_active << state.freeze_locked_in << state.freeze_active << pqsig::ScriptFlagsFor(state);
            // Payouts of masternodes at post-quantum outputs: from a height of their own, and
            // with the freeze locked in where the chain says so
            for (const int payout_height : {8, std::numeric_limits<int>::max()}) {
                for (const bool with_freeze : {false, true}) {
                    Consensus::Params payouts{params};
                    payouts.PQMasternodePayoutHeight = payout_height;
                    payouts.fPQMasternodePayoutsWithFreeze = with_freeze;
                    verdicts << pqsig::MasternodePayoutsAllowed(state, prev.nHeight + 1, payouts);
                }
            }
            states.push_back(state);
        }
    }};
    walk(regtest);
    walk(active);
    walk(freezing);
    walk(frozen_alone);
    // Among them: nothing active, the outputs alone, the freeze locked in and active with them,
    // and never the freeze without them
    const auto have{[&](bool pq_active, bool locked_in, bool frozen) {
        return std::any_of(states.begin(), states.end(), [&](const pqsig::PQState& state) {
            return state.pq_active == pq_active && state.freeze_locked_in == locked_in && state.freeze_active == frozen;
        });
    }};
    BOOST_REQUIRE(have(false, false, false) && have(true, false, false) && have(true, true, false) && have(true, true, true));
    BOOST_REQUIRE(!have(false, true, false) && !have(false, true, true));

    // What leaves the mempool, and can be in no block, by what was recorded of a transaction,
    // where the freeze exempts nothing and where it exempts every input
    const EcdsaFreeze exempts_nothing{};
    const EcdsaFreeze exempts_all{[](const COutPoint&) { return true; }};
    for (const auto& [version, type] : std::vector<std::pair<uint16_t, uint16_t>>{
             {2, TRANSACTION_NORMAL}, {3, TRANSACTION_NORMAL}, {3, TRANSACTION_PROVIDER_REGISTER}, {3, TRANSACTION_PROVIDER_UPDATE_REGISTRAR},
             {3, TRANSACTION_ASSET_LOCK}, {3, TRANSACTION_ASSET_UNLOCK}, {3, TRANSACTION_MNHF_SIGNAL}}) {
        CMutableTransaction mtx;
        mtx.nVersion = version;
        mtx.nType = type;
        const CTransaction tx{mtx};
        for (int facts = 0; facts < 8; ++facts) {
            PQFacts recorded{.spends_pq = (facts & 1) != 0, .creates_pq = (facts & 2) != 0, .ecdsa_only_large_inputs = {}};
            if (facts & 4) recorded.ecdsa_only_large_inputs.emplace_back(uint256::ONE, 0);
            for (const pqsig::PQState& state : states) {
                verdicts << PQRulesRefuse(tx, recorded, state, state.freeze_active ? &exempts_nothing : nullptr)
                         << PQRulesRefuse(tx, recorded, state, state.freeze_active ? &exempts_all : nullptr);
            }
        }
    }

    // Spends of every kind, and each post-quantum output spent with nothing at all, under the
    // script rules of a block before the activation and after it, for an input the freeze
    // applies to and for one it does not
    constexpr unsigned int BLOCK_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
                                       SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_NULLDUMMY};
    const SpendsOfEveryKind kinds;
    SpendContext with_nothing{*kinds.spends};
    for (CTxIn& in : with_nothing.tx.vin) {
        in.scriptSig = CScript{};
        in.scriptWitness.SetNull();
    }
    // An ML-DSA-65 key with a signature of its size that is not one, which passed while the key
    // type was not assigned
    const pqsig::ScriptTree mldsa65_tree{SingleLeaf(pqsig::AllOfLeafScript({MakeMlDsa65Key(4).typed}))};
    SpendContext not_a_signature{{PQOutput(mldsa65_tree)}};
    SetSpend(not_a_signature.tx.vin[0], {valtype(pqsig::MLDSA65_SIG_SIZE + 1, 1)}, mldsa65_tree.leaves[0]);
    // What each of those spends counts for against the signature operations of its block
    for (const CTxIn& in : kinds.spends->tx.vin) verdicts << GetPQWitnessSigOpCount(in.scriptWitness);

    for (const bool pq_active : {false, true}) {
        for (const bool frozen : {false, true}) {
            pqsig::PQState state;
            state.pq_active = pq_active;
            const unsigned int flags{BLOCK_FLAGS | pqsig::ScriptFlagsFor(state) | (frozen ? SCRIPT_VERIFY_ECDSA_FROZEN : 0U)};
            verdicts << (not_a_signature.Verify(0, flags) == SCRIPT_ERR_OK);
            for (size_t in = 0; in < kinds.spends->tx.vin.size(); ++in) {
                const ScriptError err{kinds.spends->Verify(in, flags)};
                verdicts << (err == SCRIPT_ERR_OK) << (err == SCRIPT_ERR_ECDSA_FROZEN) << (with_nothing.Verify(in, flags) == SCRIPT_ERR_OK);
            }
        }
    }
    verdicts << pqsig::ECDSA_FREEZE_MIN_EXCLUSIVE;

    const std::string digest{HexStr(verdicts.GetSHA256())};
    BOOST_REQUIRE(!PQ_RULES_DIGESTS.empty());
    BOOST_CHECK_MESSAGE(PQ_RULES_DIGESTS.back().first == pqsig::PQ_RULES_REVISION,
                        "the last row of PQ_RULES_DIGESTS is for revision " << PQ_RULES_DIGESTS.back().first << ", the rules are at " << pqsig::PQ_RULES_REVISION);
    BOOST_CHECK_MESSAGE(digest == PQ_RULES_DIGESTS.back().second,
                        "what the rules decide on the cases of this test is " << digest << ", not what the last row of PQ_RULES_DIGESTS has: "
                        "raise pqsig::PQ_RULES_REVISION and add a row for the new revision with this value");
}

BOOST_AUTO_TEST_CASE(mempool_follows_recorded_facts)
{
    // What leaves the mempool when the rules change is decided from what was recorded of each
    // transaction when it was accepted
    CMutableTransaction plain;
    plain.vin.resize(1);
    plain.vout.resize(1);
    CMutableTransaction unlock{plain};
    unlock.vin.clear();
    unlock.nVersion = 3;
    unlock.nType = TRANSACTION_ASSET_UNLOCK;

    pqsig::PQState inactive, active, frozen;
    active.pq_active = true;
    frozen.pq_active = true;
    frozen.freeze_locked_in = true;
    frozen.freeze_active = true;

    const COutPoint large{uint256::ONE, 0}, other_large{uint256::ONE, 1};
    const PQFacts none{};
    const PQFacts spends{.spends_pq = true, .creates_pq = false, .ecdsa_only_large_inputs = {}};
    const PQFacts creates{.spends_pq = false, .creates_pq = true, .ecdsa_only_large_inputs = {}};
    const PQFacts ecdsa_large{.ecdsa_only_large_inputs = {large}};
    const PQFacts ecdsa_large_to_pq{.creates_pq = true, .ecdsa_only_large_inputs = {large}};
    const PQFacts two_large{.ecdsa_only_large_inputs = {large, other_large}};

    // Before the activation, and after a reorganisation to before it: nothing that spends or
    // makes a post-quantum output, as either would be anyone's
    BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, none, inactive, nullptr));
    BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, ecdsa_large, inactive, nullptr));
    BOOST_CHECK(PQRulesRefuse(CTransaction{plain}, spends, inactive, nullptr));
    BOOST_CHECK(PQRulesRefuse(CTransaction{plain}, creates, inactive, nullptr));
    BOOST_CHECK(!PQRulesRefuse(CTransaction{unlock}, none, inactive, nullptr));

    // With the outputs active everything stays
    for (const PQFacts& facts : {none, spends, creates, ecdsa_large, ecdsa_large_to_pq}) {
        BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, facts, active, nullptr));
    }
    BOOST_CHECK(!PQRulesRefuse(CTransaction{unlock}, none, active, nullptr));

    // With the freeze active: an input of more than 100 DASH that rests on ECDSA alone,
    // wherever it pays, unless the freeze exempts it. An asset unlock stays.
    const EcdsaFreeze freeze{};
    const EcdsaFreeze exempt_large{[&](const COutPoint& outpoint) { return outpoint == large; }};
    BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, none, frozen, &freeze));
    BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, spends, frozen, &freeze));
    BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, creates, frozen, &freeze));
    BOOST_CHECK(PQRulesRefuse(CTransaction{plain}, ecdsa_large, frozen, &freeze));
    BOOST_CHECK(PQRulesRefuse(CTransaction{plain}, ecdsa_large_to_pq, frozen, &freeze));
    BOOST_CHECK(!PQRulesRefuse(CTransaction{unlock}, none, frozen, &freeze));
    BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, ecdsa_large, frozen, &exempt_large));
    BOOST_CHECK(PQRulesRefuse(CTransaction{plain}, two_large, frozen, &exempt_large));
}

BOOST_AUTO_TEST_CASE(signing_through_providers)
{
    const ShrincsKey shrincs_key = MakeShrincsKey(1);
    const SlhDsaKey slh_key = MakeSlhDsaKey(2);
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const pqsig::TypedPubKey ecdsa{pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())};

    const pqsig::ScriptTree shrincs_tree = SingleLeaf(pqsig::AllOfLeafScript({shrincs_key.typed}));
    const pqsig::ScriptTree slh_tree = SingleLeaf(pqsig::AllOfLeafScript({slh_key.typed}));
    const pqsig::ScriptTree hybrid_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa, shrincs_key.typed}));
    // Two leaves: ECDSA alone, or SHRINCS alone
    const auto fallback_tree = pqsig::BuildScriptTree({pqsig::AllOfLeafScript({ecdsa}), pqsig::AllOfLeafScript({shrincs_key.typed})});
    BOOST_REQUIRE(fallback_tree.has_value());
    const CScript legacy{GetScriptForDestination(PKHash(ecdsa_key.GetPubKey()))};

    FlatSigningProvider provider;
    provider.keys[ecdsa_key.GetPubKey().GetID()] = ecdsa_key;
    provider.pubkeys[ecdsa_key.GetPubKey().GetID()] = ecdsa_key.GetPubKey();
    provider.pq_keys[shrincs_key.typed] = FlatSigningProvider::PQSecret{shrincs_key.sk.begin(), shrincs_key.sk.end()};
    provider.pq_keys[slh_key.typed] = FlatSigningProvider::PQSecret{slh_key.sk.begin(), slh_key.sk.end()};
    provider.pq_leaves[shrincs_tree.root] = shrincs_tree.leaves;
    provider.pq_leaves[slh_tree.root] = slh_tree.leaves;
    provider.pq_leaves[hybrid_tree.root] = hybrid_tree.leaves;
    provider.pq_leaves[fallback_tree->root] = fallback_tree->leaves;

    SpendContext ctx{{PQOutput(shrincs_tree), PQOutput(slh_tree), PQOutput(hybrid_tree), PQOutput(*fallback_tree), CTxOut{COIN, legacy}}};
    std::map<COutPoint, Coin> coins;
    for (size_t i = 0; i < ctx.spent.size(); ++i) coins[ctx.tx.vin[i].prevout] = Coin{ctx.spent[i], 1, false};

    // Dummy signatures have the sizes of the real ones this provider would make.
    for (size_t in = 0; in < ctx.spent.size(); ++in) BOOST_CHECK(IsSolvable(provider, ctx.spent[in].scriptPubKey));
    SignatureData dummy;
    BOOST_REQUIRE(ProduceSignature(provider, DUMMY_MAXIMUM_SIGNATURE_CREATOR, ctx.spent[0].scriptPubKey, dummy));
    BOOST_CHECK_EQUAL(::GetSerializeSize(dummy.scriptWitness.stack), 1 + 3 + shrincs::STATELESS_SIG_SIZE + 1 + 1 + 51 + 1 + 1);
    BOOST_CHECK(dummy.scriptSig.IsWitnessCommitment());

    std::map<int, bilingual_str> errors;
    BOOST_CHECK(SignTransaction(ctx.tx, &provider, coins, SIGHASH_ALL, errors));
    BOOST_CHECK(errors.empty());
    for (size_t in = 0; in < ctx.spent.size(); ++in) {
        BOOST_CHECK_MESSAGE(ctx.Verify(in) == SCRIPT_ERR_OK, "input " << in << ": " << ScriptErrorString(ctx.Verify(in)));
    }
    BOOST_CHECK_EQUAL(WitnessSize(ctx.tx.vin[0]), ::GetSerializeSize(dummy.scriptWitness.stack));
    // The first leaf that can be signed is used: ECDSA for the two-leaf output.
    BOOST_CHECK_LT(WitnessSize(ctx.tx.vin[3]), 200U);

    // Signing again changes nothing: complete inputs are recognised and left alone.
    const CMutableTransaction signed_tx{ctx.tx};
    BOOST_CHECK(SignTransaction(ctx.tx, &provider, coins, SIGHASH_ALL, errors));
    for (size_t in = 0; in < ctx.spent.size(); ++in) {
        BOOST_CHECK(ctx.tx.vin[in].scriptSig == signed_tx.vin[in].scriptSig);
        BOOST_CHECK(ctx.tx.vin[in].scriptWitness.stack == signed_tx.vin[in].scriptWitness.stack);
    }
    PrecomputedTransactionData txdata{ctx.TxData()};
    BOOST_CHECK(DataFromTransaction(ctx.tx, 0, ctx.spent[0], &txdata).complete);
    BOOST_CHECK(!DataFromTransaction(ctx.tx, 0, ctx.spent[0]).complete);

    // Without the ECDSA key the two-leaf output is signed through its SHRINCS leaf, and the
    // hybrid one cannot be signed.
    FlatSigningProvider pq_only{provider};
    pq_only.keys.clear();
    SpendContext ctx2{ctx.spent};
    BOOST_CHECK(!SignTransaction(ctx2.tx, &pq_only, coins, SIGHASH_ALL, errors));
    BOOST_CHECK(errors.count(2) && errors.count(4));
    BOOST_CHECK(!errors.count(0) && !errors.count(1) && !errors.count(3));
    BOOST_CHECK(ctx2.Verify(3) == SCRIPT_ERR_OK);
    BOOST_CHECK_GT(WitnessSize(ctx2.tx.vin[3]), shrincs::STATELESS_SIG_SIZE);
    BOOST_CHECK(ctx2.tx.vin[2].scriptSig.empty() && ctx2.tx.vin[2].scriptWitness.IsNull());

    // A provider that hides secrets signs nothing but still knows the scripts.
    const HidingSigningProvider hiding{&provider, /*hide_secret=*/true, /*hide_origin=*/false};
    SpendContext ctx3{ctx.spent};
    BOOST_CHECK(!SignTransaction(ctx3.tx, &hiding, coins, SIGHASH_ALL, errors));
    BOOST_CHECK_EQUAL(errors.size(), ctx.spent.size());
    BOOST_CHECK(IsSolvable(hiding, ctx.spent[0].scriptPubKey));

    // With a spent output unknown there is no signature hash, so nothing post-quantum is signed.
    SpendContext ctx4{ctx.spent};
    std::map<COutPoint, Coin> partial{coins};
    partial.erase(ctx4.tx.vin[4].prevout);
    BOOST_CHECK(!SignTransaction(ctx4.tx, &provider, partial, SIGHASH_ALL, errors));
    BOOST_CHECK(ctx4.tx.vin[0].scriptSig.empty() && ctx4.tx.vin[0].scriptWitness.IsNull());
}

BOOST_AUTO_TEST_SUITE_END()
