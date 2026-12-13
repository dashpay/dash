// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <key.h>
#include <mldsa/mldsa65.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/solver.h>
#include <serialize.h>
#include <slhdsa/slhdsa128s.h>
#include <span.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

namespace {
using valtype = std::vector<unsigned char>;
using Stack = std::vector<valtype>;

constexpr unsigned int FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ_OUTPUTS};
constexpr CAmount AMOUNT{30 * COIN};

valtype Bytes(const CScript& script) { return {script.begin(), script.end()}; }

valtype Control(uint8_t leaf_version, const std::vector<uint256>& path = {})
{
    valtype control{static_cast<unsigned char>(leaf_version | 1)};
    for (const uint256& node : path) control.insert(control.end(), node.begin(), node.end());
    return control;
}

//! The negation of a DER signature's S, which is valid and has a high S (from script_tests)
valtype NegateS(valtype sig)
{
    const unsigned char hash_type{sig.back()};
    const valtype r(sig.begin() + 4, sig.begin() + 4 + sig[3]);
    valtype s(sig.begin() + 6 + sig[3], sig.begin() + 6 + sig[3] + sig[5 + sig[3]]);
    static const unsigned char order[33]{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                         0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0,
                                         0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41};
    while (s.size() < 33) s.insert(s.begin(), 0x00);
    int carry{0};
    for (int p = 32; p >= 1; p--) {
        const int n{static_cast<int>(order[p]) - s[p] - carry};
        s[p] = static_cast<unsigned char>((n + 256) & 0xFF);
        carry = n < 0;
    }
    if (s.size() > 1 && s[0] == 0 && s[1] < 0x80) s.erase(s.begin());
    valtype out{0x30, static_cast<unsigned char>(4 + r.size() + s.size()), 0x02, static_cast<unsigned char>(r.size())};
    out.insert(out.end(), r.begin(), r.end());
    out.push_back(0x02);
    out.push_back(static_cast<unsigned char>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
    out.push_back(hash_type);
    return out;
}

//! A transaction whose first input spends a post-quantum output, and the keys that sign it
struct PqSpendSetup : public BasicTestingSetup {
    CKey ecdsa_key;
    mldsa65::PublicKey mldsa_public;
    mldsa65::SecretKeyBytes mldsa_secret;

    PqSpendSetup()
    {
        const std::array<unsigned char, 32> secret{1};
        ecdsa_key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
        BOOST_REQUIRE(ecdsa_key.IsValid());
        BOOST_REQUIRE(mldsa65::KeyGen(std::array<uint8_t, mldsa65::SEED_SIZE>{7}, mldsa_public, mldsa_secret));
    }

    valtype EcdsaKey() const
    {
        const CPubKey pubkey{ecdsa_key.GetPubKey()};
        return {pubkey.begin(), pubkey.end()};
    }
    valtype MlDsaKey() const { return {mldsa_public.begin(), mldsa_public.end()}; }

    //! The transaction that spends an output with `root`, and the outputs it spends
    static std::pair<CMutableTransaction, std::vector<CTxOut>> SpendOf(const uint256& root, size_t outputs = 1)
    {
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.vin.emplace_back(COutPoint{uint256::ONE, 0});
        tx.vin.emplace_back(COutPoint{uint256::ONE, 1});
        for (size_t i = 0; i < outputs; ++i) tx.vout.emplace_back(COIN, CScript{} << OP_TRUE);
        return {tx, {CTxOut{AMOUNT, CScript{} << OP_2 << ToByteVector(root)}, CTxOut{COIN, CScript{} << OP_TRUE}}};
    }

    static uint256 Message(const CMutableTransaction& tx, const std::vector<CTxOut>& spent, const uint256& leaf_hash,
                           LeafKeyVersion key_version, uint8_t hash_type)
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent});
        uint256 hash;
        BOOST_REQUIRE(SignatureHashLeaf(hash, tx, 0, hash_type, leaf_hash, key_version, txdata, MissingDataBehavior::FAIL));
        return hash;
    }

    valtype SignEcdsa(const uint256& message, uint8_t hash_type = SIGHASH_ALL) const
    {
        valtype sig;
        BOOST_REQUIRE(ecdsa_key.Sign(message, sig));
        sig.push_back(hash_type);
        return sig;
    }

    valtype SignMlDsa(const uint256& message, uint8_t hash_type = SIGHASH_ALL) const
    {
        mldsa65::Signature sig;
        BOOST_REQUIRE(mldsa65::Sign(mldsa_secret, message, {}, mldsa65::Randomness{}, sig));
        valtype out{sig.begin(), sig.end()};
        out.push_back(hash_type);
        return out;
    }

    //! Verify the first input of `tx` with `witness`; its scriptSig commits to the witness. The
    //! signature checks that succeeded go to `counts`.
    static ScriptError Verify(CMutableTransaction tx, const std::vector<CTxOut>& spent, const Stack& witness,
                              unsigned int flags = FLAGS, SignatureCheckCounts* counts = nullptr)
    {
        tx.vin[0].scriptWitness.stack = witness;
        tx.vin[0].scriptSig = WitnessCommitmentScript(tx.vin[0].scriptWitness);
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent});
        const MutableTransactionSignatureChecker checker{&tx, 0, spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
        const CountingSignatureChecker counting{checker};
        ScriptError error;
        const bool valid{VerifyScript(tx.vin[0].scriptSig, spent[0].scriptPubKey, &tx.vin[0].scriptWitness, flags, counting, &error)};
        BOOST_CHECK_EQUAL(valid, error == SCRIPT_ERR_OK);
        if (counts) *counts = counting.GetCounts();
        return error;
    }

    //! Verify a spend of a one-leaf tree of `leaf` with the initial stack `stack`
    static ScriptError VerifyLeaf(const CScript& leaf, const Stack& stack, unsigned int flags = FLAGS,
                                  SignatureCheckCounts* counts = nullptr)
    {
        const auto [tx, spent]{SpendOf(ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(leaf)))};
        Stack witness{stack};
        witness.push_back(Bytes(leaf));
        witness.push_back(Control(PQ_LEAF_VERSION));
        return Verify(tx, spent, witness, flags, counts);
    }
};

std::string Counted(const SignatureCheckCounts& counts)
{
    return strprintf("ecdsa %d, post-quantum %d", counts.ecdsa, counts.post_quantum);
}

#define CHECK_ERROR(expr, expected) BOOST_CHECK_EQUAL(ScriptErrorString(expr), ScriptErrorString(expected))
} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_script_tests, PqSpendSetup)

BOOST_AUTO_TEST_CASE(spends_through_each_scheme)
{
    const CScript mldsa_leaf{CScript{} << MlDsaKey() << OP_CHECKMLDSA65SIG};
    const CScript ecdsa_leaf{CScript{} << EcdsaKey() << OP_CHECKSIG};
    const CScript hybrid_leaf{CScript{} << EcdsaKey() << OP_CHECKSIGVERIFY << MlDsaKey() << OP_CHECKMLDSA65SIG};
    const uint256 mldsa_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(mldsa_leaf))};
    const uint256 ecdsa_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(ecdsa_leaf))};
    const uint256 hybrid_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(hybrid_leaf))};

    // ML-DSA-65: a signature, a damaged one, an empty one, and signatures of the wrong size
    {
        const auto [tx, spent]{SpendOf(mldsa_hash)};
        const valtype sig{SignMlDsa(Message(tx, spent, mldsa_hash, LeafKeyVersion::MLDSA65, SIGHASH_ALL))};
        BOOST_CHECK_EQUAL(sig.size(), 3310U);
        const auto spend{[&](const valtype& s) { return Verify(tx, spent, {s, Bytes(mldsa_leaf), Control(PQ_LEAF_VERSION)}); }};
        SignatureCheckCounts counts;
        CHECK_ERROR(Verify(tx, spent, {sig, Bytes(mldsa_leaf), Control(PQ_LEAF_VERSION)}, FLAGS, &counts), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(Counted(counts), "ecdsa 0, post-quantum 1");
        valtype damaged{sig};
        damaged[100] ^= 1;
        CHECK_ERROR(spend(damaged), SCRIPT_ERR_PQ_SIG);
        CHECK_ERROR(spend({}), SCRIPT_ERR_EVAL_FALSE);
        CHECK_ERROR(spend(valtype(sig.begin(), sig.end() - 1)), SCRIPT_ERR_PQ_SIG_SIZE);
        valtype longer{sig};
        longer.insert(longer.end() - 1, 0);
        CHECK_ERROR(spend(longer), SCRIPT_ERR_PQ_SIG_SIZE);
        // The message commits to the key version: the same signature under another scheme's
        // message, and the ML-DSA signature of another leaf, do not verify
        const valtype other_message{SignMlDsa(Message(tx, spent, mldsa_hash, LeafKeyVersion::ECDSA, SIGHASH_ALL))};
        CHECK_ERROR(spend(other_message), SCRIPT_ERR_PQ_SIG);
        CHECK_ERROR(spend(SignMlDsa(Message(tx, spent, ecdsa_hash, LeafKeyVersion::MLDSA65, SIGHASH_ALL))), SCRIPT_ERR_PQ_SIG);
        // The VERIFY form takes the result of a valid signature off the stack, and fails where the check is false
        const CScript verify_leaf{CScript{} << MlDsaKey() << OP_CHECKMLDSA65SIGVERIFY << OP_1};
        const uint256 verify_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(verify_leaf))};
        const auto [verify_tx, verify_spent]{SpendOf(verify_hash)};
        const valtype verify_sig{SignMlDsa(Message(verify_tx, verify_spent, verify_hash, LeafKeyVersion::MLDSA65, SIGHASH_ALL))};
        CHECK_ERROR(Verify(verify_tx, verify_spent, {verify_sig, Bytes(verify_leaf), Control(PQ_LEAF_VERSION)}, FLAGS, &counts), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(Counted(counts), "ecdsa 0, post-quantum 1");
        CHECK_ERROR(VerifyLeaf(verify_leaf, {{}}), SCRIPT_ERR_CHECKSIGVERIFY);
    }

    // A key of another size fails whatever the signature, the empty one included
    for (const size_t size : {size_t{0}, size_t{33}, size_t{1951}, size_t{1953}}) {
        CHECK_ERROR(VerifyLeaf(CScript{} << valtype(size, 2) << OP_CHECKMLDSA65SIG << OP_NOT, {{}}), SCRIPT_ERR_PQ_PUBKEY_SIZE);
    }
    for (const size_t size : {size_t{31}, size_t{33}, size_t{48}}) {
        CHECK_ERROR(VerifyLeaf(CScript{} << valtype(size, 2) << OP_CHECKSLHDSA128SSIG << OP_NOT, {{}}), SCRIPT_ERR_PQ_PUBKEY_SIZE);
    }
    valtype uncompressed(65, 4);
    CHECK_ERROR(VerifyLeaf(CScript{} << uncompressed << OP_CHECKSIG << OP_NOT, {{}}), SCRIPT_ERR_PQ_PUBKEY_SIZE);
    valtype odd_prefix(33, 4);
    CHECK_ERROR(VerifyLeaf(CScript{} << odd_prefix << OP_CHECKSIG << OP_NOT, {{}}), SCRIPT_ERR_PQ_PUBKEY_SIZE);
    // A key of the right size that is no key: an empty signature makes the check false, any other fails
    SignatureCheckCounts counts;
    CHECK_ERROR(VerifyLeaf(CScript{} << valtype(1952, 2) << OP_CHECKMLDSA65SIG << OP_NOT, {{}}, FLAGS, &counts), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Counted(counts), "ecdsa 0, post-quantum 0");
    CHECK_ERROR(VerifyLeaf(CScript{} << valtype(32, 2) << OP_CHECKSLHDSA128SSIG << OP_NOT, {{}}, FLAGS, &counts), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Counted(counts), "ecdsa 0, post-quantum 0");
    valtype off_curve_key(33, 0);
    off_curve_key[0] = 0x02;
    BOOST_CHECK(!CPubKey{off_curve_key}.IsFullyValid());
    CHECK_ERROR(VerifyLeaf(CScript{} << off_curve_key << OP_CHECKSIG << OP_NOT, {{}}), SCRIPT_ERR_OK);
    {
        const CScript off_curve{CScript{} << off_curve_key << OP_CHECKSIG};
        const uint256 leaf_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(off_curve))};
        const auto [tx, spent]{SpendOf(leaf_hash)};
        const valtype sig{SignEcdsa(Message(tx, spent, leaf_hash, LeafKeyVersion::ECDSA, SIGHASH_ALL))};
        CHECK_ERROR(Verify(tx, spent, {sig, Bytes(off_curve), Control(PQ_LEAF_VERSION)}), SCRIPT_ERR_PQ_SIG);
    }

    // ECDSA in a leaf: strict DER and low S are consensus, and a failed signature fails the script
    {
        const auto [tx, spent]{SpendOf(ecdsa_hash)};
        const valtype sig{SignEcdsa(Message(tx, spent, ecdsa_hash, LeafKeyVersion::ECDSA, SIGHASH_ALL))};
        const auto spend{[&](const valtype& s) { return Verify(tx, spent, {s, Bytes(ecdsa_leaf), Control(PQ_LEAF_VERSION)}); }};
        CHECK_ERROR(Verify(tx, spent, {sig, Bytes(ecdsa_leaf), Control(PQ_LEAF_VERSION)}, FLAGS, &counts), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(Counted(counts), "ecdsa 1, post-quantum 0");
        CHECK_ERROR(spend(NegateS(sig)), SCRIPT_ERR_SIG_HIGH_S);
        valtype not_der{sig};
        not_der[0] = 0x31;
        CHECK_ERROR(spend(not_der), SCRIPT_ERR_SIG_DER);
        valtype damaged{sig};
        damaged[10] ^= 1;
        CHECK_ERROR(spend(damaged), SCRIPT_ERR_PQ_SIG);
        // The legacy signature message of the same input does not verify
        CHECK_ERROR(spend(SignEcdsa(SignatureHash(CScript{} << OP_2 << ToByteVector(ecdsa_hash), tx, 0, SIGHASH_ALL, AMOUNT, SigVersion::BASE))),
                    SCRIPT_ERR_PQ_SIG);
        // A failed check is not hidden behind OP_NOT: only an empty signature makes it false
        const CScript negated{CScript{} << EcdsaKey() << OP_CHECKSIG << OP_NOT};
        const uint256 negated_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(negated))};
        const auto [negated_tx, negated_spent]{SpendOf(negated_hash)};
        valtype wrong{SignEcdsa(Message(negated_tx, negated_spent, negated_hash, LeafKeyVersion::ECDSA, SIGHASH_ALL))};
        wrong[10] ^= 1;
        CHECK_ERROR(Verify(negated_tx, negated_spent, {wrong, Bytes(negated), Control(PQ_LEAF_VERSION)}), SCRIPT_ERR_PQ_SIG);
        CHECK_ERROR(Verify(negated_tx, negated_spent, {{}, Bytes(negated), Control(PQ_LEAF_VERSION)}, FLAGS, &counts), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(Counted(counts), "ecdsa 0, post-quantum 0");
    }

    // Both keys in one leaf need both signatures
    {
        const auto [tx, spent]{SpendOf(hybrid_hash)};
        const valtype ecdsa_sig{SignEcdsa(Message(tx, spent, hybrid_hash, LeafKeyVersion::ECDSA, SIGHASH_ALL))};
        const valtype mldsa_sig{SignMlDsa(Message(tx, spent, hybrid_hash, LeafKeyVersion::MLDSA65, SIGHASH_ALL))};
        CHECK_ERROR(Verify(tx, spent, {mldsa_sig, ecdsa_sig, Bytes(hybrid_leaf), Control(PQ_LEAF_VERSION)}, FLAGS, &counts), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(Counted(counts), "ecdsa 1, post-quantum 1");
        CHECK_ERROR(Verify(tx, spent, {{}, ecdsa_sig, Bytes(hybrid_leaf), Control(PQ_LEAF_VERSION)}), SCRIPT_ERR_EVAL_FALSE);
        CHECK_ERROR(Verify(tx, spent, {mldsa_sig, {}, Bytes(hybrid_leaf), Control(PQ_LEAF_VERSION)}), SCRIPT_ERR_CHECKSIGVERIFY);
    }
}

BOOST_AUTO_TEST_CASE(slhdsa_leaf)
{
    // Two SLH-DSA signatures: each takes a third of a second to make
    slhdsa128s::PublicKey public_key;
    slhdsa128s::SecretKeyBytes secret_key;
    BOOST_REQUIRE(slhdsa128s::KeyGen(std::array<uint8_t, slhdsa128s::SEED_SIZE>{9}, public_key, secret_key));
    const CScript leaf{CScript{} << valtype(public_key.begin(), public_key.end()) << OP_CHECKSLHDSA128SSIG};
    const uint256 leaf_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(leaf))};
    const auto [tx, spent]{SpendOf(leaf_hash)};
    slhdsa128s::Signature sig;
    BOOST_REQUIRE(slhdsa128s::Sign(secret_key, Message(tx, spent, leaf_hash, LeafKeyVersion::SLHDSA128S, SIGHASH_ALL), {},
                                   slhdsa128s::Randomness{}, sig));
    valtype item{sig.begin(), sig.end()};
    item.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(item.size(), 7857U);
    const auto spend{[&](const valtype& s) { return Verify(tx, spent, {s, Bytes(leaf), Control(PQ_LEAF_VERSION)}); }};
    SignatureCheckCounts counts;
    CHECK_ERROR(Verify(tx, spent, {item, Bytes(leaf), Control(PQ_LEAF_VERSION)}, FLAGS, &counts), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Counted(counts), "ecdsa 0, post-quantum 1");
    valtype damaged{item};
    damaged[5000] ^= 1;
    CHECK_ERROR(spend(damaged), SCRIPT_ERR_PQ_SIG);
    CHECK_ERROR(spend(valtype(item.begin() + 1, item.end())), SCRIPT_ERR_PQ_SIG_SIZE);
    CHECK_ERROR(spend({}), SCRIPT_ERR_EVAL_FALSE);
    // An ML-DSA-sized signature for an SLH-DSA key
    CHECK_ERROR(spend(valtype(3310, 1)), SCRIPT_ERR_PQ_SIG_SIZE);

    // The VERIFY form takes the result of a valid signature off the stack, and fails where the check is false
    const CScript verify_leaf{CScript{} << valtype(public_key.begin(), public_key.end()) << OP_CHECKSLHDSA128SSIGVERIFY << OP_1};
    const uint256 verify_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(verify_leaf))};
    const auto [verify_tx, verify_spent]{SpendOf(verify_hash)};
    BOOST_REQUIRE(slhdsa128s::Sign(secret_key, Message(verify_tx, verify_spent, verify_hash, LeafKeyVersion::SLHDSA128S, SIGHASH_ALL), {},
                                   slhdsa128s::Randomness{}, sig));
    valtype verify_item{sig.begin(), sig.end()};
    verify_item.push_back(SIGHASH_ALL);
    CHECK_ERROR(Verify(verify_tx, verify_spent, {verify_item, Bytes(verify_leaf), Control(PQ_LEAF_VERSION)}, FLAGS, &counts), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Counted(counts), "ecdsa 0, post-quantum 1");
    CHECK_ERROR(VerifyLeaf(verify_leaf, {{}}), SCRIPT_ERR_CHECKSIGVERIFY);
}

BOOST_AUTO_TEST_CASE(tree_paths_and_control_blocks)
{
    const CScript leaf_a{CScript{} << OP_1};
    const CScript leaf_b{CScript{} << OP_2 << OP_DROP << OP_1};
    const CScript leaf_c{CScript{} << OP_3 << OP_DROP << OP_1};
    const uint256 hash_a{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(leaf_a))};
    const uint256 hash_b{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(leaf_b))};
    const uint256 hash_c{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(leaf_c))};
    const uint256 ab{ComputeTapbranchHash(hash_a, hash_b)};
    const uint256 root{ComputeTapbranchHash(ab, hash_c)};
    const auto [tx, spent]{SpendOf(root)};

    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_a), Control(PQ_LEAF_VERSION, {hash_b, hash_c})}), SCRIPT_ERR_OK);
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_b), Control(PQ_LEAF_VERSION, {hash_a, hash_c})}), SCRIPT_ERR_OK);
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_c), Control(PQ_LEAF_VERSION, {ab})}), SCRIPT_ERR_OK);

    // A wrong path, a wrong leaf, a path in the wrong order or one node short
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_a), Control(PQ_LEAF_VERSION, {hash_c, hash_b})}), SCRIPT_ERR_PQ_WRONG_ROOT);
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_a), Control(PQ_LEAF_VERSION, {hash_b})}), SCRIPT_ERR_PQ_WRONG_ROOT);
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_c), Control(PQ_LEAF_VERSION, {hash_a, hash_b})}), SCRIPT_ERR_PQ_WRONG_ROOT);
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_a), Control(PQ_LEAF_VERSION, {hash_a, hash_c})}), SCRIPT_ERR_PQ_WRONG_ROOT);
    // The leaf version is part of the leaf hash
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_a), Control(0xc0, {hash_b, hash_c})}), SCRIPT_ERR_PQ_WRONG_ROOT);

    // Control blocks of a wrong size or with the low bit clear
    valtype control{Control(PQ_LEAF_VERSION, {hash_b, hash_c})};
    valtype even{control};
    even[0] = PQ_LEAF_VERSION;
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_a), even}), SCRIPT_ERR_PQ_CONTROL_SIZE);
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_a), valtype(control.begin(), control.end() - 1)}), SCRIPT_ERR_PQ_CONTROL_SIZE);
    valtype longer{control};
    longer.push_back(0);
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_a), longer}), SCRIPT_ERR_PQ_CONTROL_SIZE);
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_a), valtype(control.begin() + 1, control.end())}), SCRIPT_ERR_PQ_CONTROL_SIZE);
    CHECK_ERROR(Verify(tx, spent, {Bytes(leaf_a), {}}), SCRIPT_ERR_PQ_CONTROL_SIZE);

    // A path of 128 nodes is the deepest
    for (const size_t depth : {size_t{128}, size_t{129}}) {
        std::vector<uint256> path(depth, uint256::ONE);
        uint256 node{hash_a};
        for (const uint256& sibling : path) node = ComputeTapbranchHash(node, sibling);
        const auto [deep_tx, deep_spent]{SpendOf(node)};
        CHECK_ERROR(Verify(deep_tx, deep_spent, {Bytes(leaf_a), Control(PQ_LEAF_VERSION, path)}),
                    depth == 128 ? SCRIPT_ERR_OK : SCRIPT_ERR_PQ_CONTROL_SIZE);
    }

    // A witness needs a leaf script and a control block
    CHECK_ERROR(Verify(tx, spent, {Control(PQ_LEAF_VERSION, {hash_b, hash_c})}), SCRIPT_ERR_PQ_WITNESS_STACK);
    CHECK_ERROR(Verify(tx, spent, {}), SCRIPT_ERR_PQ_WITNESS_STACK);
}

BOOST_AUTO_TEST_CASE(upgrade_hooks)
{
    // A leaf version other than 0xd0 succeeds without running its script
    const CScript failing{CScript{} << OP_RETURN};
    for (const uint8_t version : {uint8_t{0xc0}, uint8_t{0xd2}, uint8_t{0x00}, uint8_t{0xfe}}) {
        const uint256 leaf_hash{ComputeTapleafHash(version, Bytes(failing))};
        const auto [tx, spent]{SpendOf(leaf_hash)};
        CHECK_ERROR(Verify(tx, spent, {Bytes(failing), Control(version)}), SCRIPT_ERR_OK);
    }
    CHECK_ERROR(VerifyLeaf(failing, {}), SCRIPT_ERR_OP_RETURN);

    // OP_SUCCESSx, 0xc0 to 0xfe, executed or not and before any push that runs past the end
    for (const int opcode : {0xc0, 0xd0, 0xfe}) {
        const auto op{static_cast<opcodetype>(opcode)};
        CHECK_ERROR(VerifyLeaf(CScript{} << OP_RETURN << op, {}), SCRIPT_ERR_OK);
        CHECK_ERROR(VerifyLeaf(CScript{} << OP_0 << OP_IF << op << OP_ENDIF << OP_RETURN, {}), SCRIPT_ERR_OK);
        CScript truncated_after{CScript{} << op};
        truncated_after.push_back(0x4c);
        CHECK_ERROR(VerifyLeaf(truncated_after, {}), SCRIPT_ERR_OK);
        CScript truncated_before{CScript{} << OP_1};
        truncated_before.push_back(0x05);
        truncated_before.push_back(static_cast<unsigned char>(op));
        CHECK_ERROR(VerifyLeaf(truncated_before, {}), SCRIPT_ERR_BAD_OPCODE);
        // Without the limits of the leaf script and its stack
        CScript big{CScript{} << valtype(MAX_LEAF_SCRIPT_SIZE, 1) << op};
        CHECK_ERROR(VerifyLeaf(big, {valtype(MAX_WITNESS_ITEM_SIZE, 1)}), SCRIPT_ERR_OK);
    }
    // OP_SUCCESSx pre-empts the rules of execution: opcodes that fail wherever they appear,
    // disabled opcodes, non-minimal pushes
    CScript non_minimal_push;
    non_minimal_push.push_back(OP_PUSHDATA1);
    non_minimal_push.push_back(1);
    non_minimal_push.push_back(7);
    for (const CScript& before : {CScript{} << OP_CHECKMULTISIG, CScript{} << OP_INVERT, non_minimal_push}) {
        CHECK_ERROR(VerifyLeaf(CScript{before} << static_cast<opcodetype>(0xc0), {}), SCRIPT_ERR_OK);
        CHECK_ERROR(VerifyLeaf(CScript{before} << OP_1, {}), before == non_minimal_push   ? SCRIPT_ERR_MINIMALDATA :
                                                             before[0] == OP_INVERT     ? SCRIPT_ERR_DISABLED_OPCODE :
                                                                                          SCRIPT_ERR_PQ_OPCODE);
    }
    // Another leaf version pre-empts the decoding and the sizes of steps 4 and 5
    for (const valtype& leaf : {valtype{0x4c}, valtype(MAX_LEAF_SCRIPT_SIZE + 1, OP_NOP)}) {
        const uint256 leaf_hash{ComputeTapleafHash(0xc2, leaf)};
        const auto [tx, spent]{SpendOf(leaf_hash)};
        CHECK_ERROR(Verify(tx, spent, {valtype(MAX_WITNESS_ITEM_SIZE, 1), leaf, Control(0xc2)}), SCRIPT_ERR_OK);
    }

    // A leaf that succeeds by an OP_SUCCESSx checks no signature, also where a valid one comes before it
    const CScript ecdsa_then_success{CScript{} << EcdsaKey() << OP_CHECKSIGVERIFY << static_cast<opcodetype>(0xc0)};
    const uint256 success_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(ecdsa_then_success))};
    const auto [success_tx, success_spent]{SpendOf(success_hash)};
    const valtype success_sig{SignEcdsa(Message(success_tx, success_spent, success_hash, LeafKeyVersion::ECDSA, SIGHASH_ALL))};
    SignatureCheckCounts counts;
    CHECK_ERROR(Verify(success_tx, success_spent, {success_sig, Bytes(ecdsa_then_success), Control(PQ_LEAF_VERSION)}, FLAGS, &counts),
                SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Counted(counts), "ecdsa 0, post-quantum 0");

    // 0xff is not an OP_SUCCESSx
    CHECK_ERROR(VerifyLeaf(CScript{} << OP_1 << OP_INVALIDOPCODE, {}), SCRIPT_ERR_BAD_OPCODE);
}

BOOST_AUTO_TEST_CASE(sizes_of_leaf_and_stack)
{
    const CScript drop{CScript{} << OP_DROP << OP_1};
    CHECK_ERROR(VerifyLeaf(drop, {valtype(MAX_LEAF_STACK_ELEMENT_SIZE, 1)}), SCRIPT_ERR_OK);
    CHECK_ERROR(VerifyLeaf(drop, {valtype(MAX_LEAF_STACK_ELEMENT_SIZE + 1, 1)}), SCRIPT_ERR_PUSH_SIZE);
    // The limit is the same for a leaf with a signature opcode of any scheme
    for (const opcodetype op : {OP_CHECKMLDSA65SIG, OP_CHECKSLHDSA128SSIG, OP_CHECKSLHDSA128SSIGVERIFY}) {
        const CScript leaf{CScript{} << OP_DROP << OP_1 << OP_0 << OP_IF << op << OP_ENDIF};
        CHECK_ERROR(VerifyLeaf(leaf, {valtype(MAX_LEAF_STACK_ELEMENT_SIZE, 1)}), SCRIPT_ERR_OK);
        CHECK_ERROR(VerifyLeaf(leaf, {valtype(MAX_LEAF_STACK_ELEMENT_SIZE + 1, 1)}), SCRIPT_ERR_PUSH_SIZE);
    }

    // A leaf script of up to 8,000 bytes, whose pushes may be larger than 520 bytes
    const valtype push(7994, 1);
    const CScript longest{CScript{} << push << OP_DROP << OP_1 << OP_NOP};
    const CScript too_long{CScript{longest} << OP_NOP};
    BOOST_CHECK_EQUAL(longest.size(), 8000U);
    BOOST_CHECK_EQUAL(too_long.size(), 8001U);
    CHECK_ERROR(VerifyLeaf(CScript{} << push << OP_DROP << OP_1, {}), SCRIPT_ERR_OK);
    CHECK_ERROR(VerifyLeaf(longest, {}), SCRIPT_ERR_OK);
    CHECK_ERROR(VerifyLeaf(too_long, {}), SCRIPT_ERR_SCRIPT_SIZE);
    // Outside a leaf the limit of 520 bytes is unchanged
    std::vector<valtype> stack;
    ScriptError error;
    BOOST_CHECK(!EvalScript(stack, CScript{} << valtype(521, 1), FLAGS, BaseSignatureChecker{}, SigVersion::BASE, &error));
    CHECK_ERROR(error, SCRIPT_ERR_PUSH_SIZE);
}

BOOST_AUTO_TEST_CASE(leaf_script_rules)
{
    // These fail wherever they appear
    for (const opcodetype op : {OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKDATASIG, OP_CHECKDATASIGVERIFY, OP_CODESEPARATOR}) {
        CHECK_ERROR(VerifyLeaf(CScript{} << OP_1 << OP_0 << OP_IF << op << OP_ENDIF, {}), SCRIPT_ERR_PQ_OPCODE);
    }
    // Copies of an element over 520 bytes fail, moves do not
    const valtype big(MAX_SCRIPT_ELEMENT_SIZE + 1, 1), small(MAX_SCRIPT_ELEMENT_SIZE, 1), one{1};
    struct Case {
        CScript script;
        Stack (*stack)(const valtype& element, const valtype& other);
        bool copies;
    };
    const std::vector<Case> cases{
        {CScript{} << OP_DUP << OP_2DROP << OP_1, [](const valtype& e, const valtype&) { return Stack{e}; }, true},
        {CScript{} << OP_2DUP << OP_2DROP << OP_2DROP << OP_1, [](const valtype& e, const valtype& o) { return Stack{e, o}; }, true},
        {CScript{} << OP_3DUP << OP_2DROP << OP_2DROP << OP_2DROP << OP_1, [](const valtype& e, const valtype& o) { return Stack{o, e, o}; }, true},
        {CScript{} << OP_OVER << OP_2DROP << OP_DROP << OP_1, [](const valtype& e, const valtype& o) { return Stack{e, o}; }, true},
        {CScript{} << OP_2OVER << OP_2DROP << OP_2DROP << OP_2DROP << OP_1, [](const valtype& e, const valtype& o) { return Stack{e, o, o, o}; }, true},
        {CScript{} << OP_1 << OP_PICK << OP_2DROP << OP_DROP << OP_1, [](const valtype& e, const valtype& o) { return Stack{e, o}; }, true},
        {CScript{} << OP_TUCK << OP_2DROP << OP_DROP << OP_1, [](const valtype& e, const valtype& o) { return Stack{o, e}; }, true},
        {CScript{} << OP_IFDUP << OP_2DROP << OP_1, [](const valtype& e, const valtype&) { return Stack{e}; }, true},
        {CScript{} << OP_1 << OP_ROLL << OP_2DROP << OP_1, [](const valtype& e, const valtype& o) { return Stack{e, o}; }, false},
        {CScript{} << OP_SWAP << OP_2DROP << OP_1, [](const valtype& e, const valtype& o) { return Stack{e, o}; }, false},
        {CScript{} << OP_TOALTSTACK << OP_FROMALTSTACK << OP_DROP << OP_1, [](const valtype& e, const valtype&) { return Stack{e}; }, false},
    };
    for (const Case& c : cases) {
        BOOST_TEST_CONTEXT(ScriptToAsmStr(c.script))
        {
            CHECK_ERROR(VerifyLeaf(c.script, c.stack(small, one)), SCRIPT_ERR_OK);
            CHECK_ERROR(VerifyLeaf(c.script, c.stack(big, one)), c.copies ? SCRIPT_ERR_PUSH_SIZE : SCRIPT_ERR_OK);
        }
    }

    // Minimal pushes and OP_IF arguments are consensus in a leaf
    CScript non_minimal;
    non_minimal.push_back(OP_PUSHDATA1);
    non_minimal.push_back(1);
    non_minimal.push_back(7);
    CHECK_ERROR(VerifyLeaf(non_minimal, {}), SCRIPT_ERR_MINIMALDATA);
    // Minimal numbers are not: they are what the flags say, as outside a leaf
    const CScript pick{CScript{} << OP_PICK << OP_2DROP << OP_1};
    CHECK_ERROR(VerifyLeaf(pick, {one, {}}), SCRIPT_ERR_OK);
    CHECK_ERROR(VerifyLeaf(pick, {one, valtype{0}}), SCRIPT_ERR_OK);
    CHECK_ERROR(VerifyLeaf(pick, {one, valtype{0}}, FLAGS | SCRIPT_VERIFY_MINIMALDATA), SCRIPT_ERR_UNKNOWN_ERROR);
    CHECK_ERROR(VerifyLeaf(CScript{} << OP_1ADD << OP_2 << OP_EQUAL, {valtype{1, 0}}), SCRIPT_ERR_OK);
    const CScript branch{CScript{} << OP_IF << OP_1 << OP_ELSE << OP_1 << OP_ENDIF};
    CHECK_ERROR(VerifyLeaf(branch, {one}), SCRIPT_ERR_OK);
    CHECK_ERROR(VerifyLeaf(branch, {{}}), SCRIPT_ERR_OK);
    CHECK_ERROR(VerifyLeaf(branch, {valtype{2}}), SCRIPT_ERR_MINIMALIF);
    CHECK_ERROR(VerifyLeaf(branch, {valtype{1, 0}}), SCRIPT_ERR_MINIMALIF);
    CHECK_ERROR(VerifyLeaf(branch, {valtype{0}}), SCRIPT_ERR_MINIMALIF);
    CHECK_ERROR(VerifyLeaf(CScript{} << OP_NOTIF << OP_1 << OP_ELSE << OP_1 << OP_ENDIF, {valtype{2}}), SCRIPT_ERR_MINIMALIF);

    // Exactly one true element at the end
    CHECK_ERROR(VerifyLeaf(CScript{} << OP_1 << OP_1, {}), SCRIPT_ERR_CLEANSTACK);
    CHECK_ERROR(VerifyLeaf(CScript{} << OP_1, {one}), SCRIPT_ERR_CLEANSTACK);
    CHECK_ERROR(VerifyLeaf(CScript{} << OP_0, {}), SCRIPT_ERR_EVAL_FALSE);
    CHECK_ERROR(VerifyLeaf(CScript{} << OP_DROP, {one}), SCRIPT_ERR_CLEANSTACK);
    CHECK_ERROR(VerifyLeaf(CScript{}, {one}), SCRIPT_ERR_OK);

    // The operation and stack limits apply
    CScript ops;
    for (int i = 0; i < MAX_OPS_PER_SCRIPT; ++i) ops << OP_NOP;
    CHECK_ERROR(VerifyLeaf(CScript{ops} << OP_1, {}), SCRIPT_ERR_OK);
    CHECK_ERROR(VerifyLeaf(CScript{ops} << OP_NOP << OP_1, {}), SCRIPT_ERR_OP_COUNT);
    Stack wide(400, valtype{});
    wide[0] = one;
    CScript drops;
    for (int i = 0; i < 199; ++i) drops << OP_2DROP;
    CHECK_ERROR(VerifyLeaf(CScript{drops} << OP_DROP, wide), SCRIPT_ERR_OK);
    // The largest initial stack, 998 elements, may grow to 1,000
    const Stack deep(998, valtype{});
    CHECK_ERROR(VerifyLeaf(CScript{} << OP_1 << OP_1, deep), SCRIPT_ERR_CLEANSTACK);
    CHECK_ERROR(VerifyLeaf(CScript{} << OP_1 << OP_1 << OP_1, deep), SCRIPT_ERR_STACK_SIZE);
}

BOOST_AUTO_TEST_CASE(validation_budget)
{
    // The costs and the base of dashpay/dips#202
    BOOST_CHECK_EQUAL(LEAF_VALIDATION_BUDGET_BASE, 50);
    BOOST_CHECK_EQUAL(LEAF_VALIDATION_COST_ECDSA, 50);
    BOOST_CHECK_EQUAL(LEAF_VALIDATION_COST_MLDSA65, 400);
    BOOST_CHECK_EQUAL(LEAF_VALIDATION_COST_SLHDSA128S, 1000);

    // A check with a signature costs 50 for ECDSA against a budget of 50 plus the size of the
    // witness. The same signature checked n times: each check adds 36 bytes of leaf script.
    const auto leaf_of{[&](int checks) {
        CScript leaf;
        for (int i = 0; i < checks; ++i) leaf << OP_DUP << EcdsaKey() << OP_CHECKSIGVERIFY;
        return leaf << EcdsaKey() << OP_CHECKSIG;
    }};
    int passed{0};
    for (int checks = 1; checks < 40; ++checks) {
        const CScript leaf{leaf_of(checks)};
        const uint256 leaf_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(leaf))};
        const auto [tx, spent]{SpendOf(leaf_hash)};
        const Stack witness{SignEcdsa(Message(tx, spent, leaf_hash, LeafKeyVersion::ECDSA, SIGHASH_ALL)), Bytes(leaf), Control(PQ_LEAF_VERSION)};
        const int64_t budget{LEAF_VALIDATION_BUDGET_BASE + static_cast<int64_t>(::GetSerializeSize(witness)) -
                             LEAF_VALIDATION_COST_ECDSA * (checks + 1)};
        const ScriptError error{Verify(tx, spent, witness)};
        if (budget >= 0) {
            CHECK_ERROR(error, SCRIPT_ERR_OK);
            ++passed;
        } else {
            CHECK_ERROR(error, SCRIPT_ERR_PQ_VALIDATION_BUDGET);
            break;
        }
    }
    BOOST_CHECK_GT(passed, 0);
    BOOST_CHECK_LT(passed, 38);

    // Empty signatures cost nothing
    CScript empties;
    for (int i = 0; i < 20; ++i) empties << OP_0 << EcdsaKey() << OP_CHECKSIG << OP_DROP;
    CHECK_ERROR(VerifyLeaf(empties << OP_1, {}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(hash_types)
{
    const CScript leaf{CScript{} << EcdsaKey() << OP_CHECKSIG};
    const uint256 leaf_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(leaf))};
    for (const size_t outputs : {size_t{1}, size_t{2}}) {
        const auto [tx, spent]{SpendOf(leaf_hash, outputs)};
        for (const uint8_t hash_type : {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}) {
            BOOST_TEST_CONTEXT("hash type " << int{hash_type} << ", " << outputs << " outputs")
            {
                const valtype sig{SignEcdsa(Message(tx, spent, leaf_hash, LeafKeyVersion::ECDSA, hash_type), hash_type)};
                CHECK_ERROR(Verify(tx, spent, {sig, Bytes(leaf), Control(PQ_LEAF_VERSION)}), SCRIPT_ERR_OK);
                // The hash type is part of the message
                valtype other{sig};
                other.back() = hash_type == SIGHASH_ALL ? SIGHASH_NONE : SIGHASH_ALL;
                CHECK_ERROR(Verify(tx, spent, {other, Bytes(leaf), Control(PQ_LEAF_VERSION)}), SCRIPT_ERR_PQ_SIG);
            }
        }
        const valtype sig{SignEcdsa(Message(tx, spent, leaf_hash, LeafKeyVersion::ECDSA, SIGHASH_ALL))};
        for (const uint8_t hash_type : {0x00, 0x04, 0x80, 0x84, 0x41}) {
            valtype undefined{sig};
            undefined.back() = hash_type;
            CHECK_ERROR(Verify(tx, spent, {undefined, Bytes(leaf), Control(PQ_LEAF_VERSION)}), SCRIPT_ERR_SIG_HASHTYPE);
        }
    }
    // SINGLE where the input has no output: the second input of a transaction with one output
    const auto [tx, spent]{SpendOf(leaf_hash, 1)};
    CMutableTransaction second_input{tx};
    std::swap(second_input.vin[0], second_input.vin[1]);
    const std::vector<CTxOut> swapped{spent[1], spent[0]};
    second_input.vin[1].scriptWitness.stack = {SignEcdsa(uint256::ONE, SIGHASH_SINGLE), Bytes(leaf), Control(PQ_LEAF_VERSION)};
    second_input.vin[1].scriptSig = WitnessCommitmentScript(second_input.vin[1].scriptWitness);
    PrecomputedTransactionData txdata;
    txdata.Init(second_input, std::vector<CTxOut>{swapped});
    const MutableTransactionSignatureChecker checker{&second_input, 1, AMOUNT, txdata, MissingDataBehavior::ASSERT_FAIL};
    ScriptError error;
    BOOST_CHECK(!VerifyScript(second_input.vin[1].scriptSig, swapped[1].scriptPubKey, &second_input.vin[1].scriptWitness, FLAGS, checker, &error));
    CHECK_ERROR(error, SCRIPT_ERR_SIG_HASHTYPE);
}

BOOST_AUTO_TEST_CASE(outside_the_rule)
{
    const CScript leaf{CScript{} << OP_1};
    const uint256 root{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(leaf))};
    const auto [tx, spent]{SpendOf(root)};
    const Stack witness{Bytes(leaf), Control(PQ_LEAF_VERSION)};
    CHECK_ERROR(Verify(tx, spent, witness), SCRIPT_ERR_OK);

    // Without the flag the commitment's OP_RETURN fails, as it does for every witness input
    CHECK_ERROR(Verify(tx, spent, witness, SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OP_RETURN);

    // An input without a witness: anyone can spend the output without the flag, nobody with it
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent});
    const MutableTransactionSignatureChecker checker{&tx, 0, AMOUNT, txdata, MissingDataBehavior::ASSERT_FAIL};
    ScriptError error;
    BOOST_CHECK(VerifyScript(CScript{}, spent[0].scriptPubKey, nullptr, SCRIPT_VERIFY_P2SH, checker, &error));
    BOOST_CHECK(VerifyScript(CScript{}, spent[0].scriptPubKey, SCRIPT_VERIFY_P2SH, checker, &error));
    BOOST_CHECK(!VerifyScript(CScript{}, spent[0].scriptPubKey, nullptr, FLAGS, checker, &error));
    CHECK_ERROR(error, SCRIPT_ERR_PQ_WITNESS_REQUIRED);
    BOOST_CHECK(!VerifyScript(CScript{} << OP_1, spent[0].scriptPubKey, FLAGS, checker, &error));
    CHECK_ERROR(error, SCRIPT_ERR_PQ_WITNESS_REQUIRED);
    // A commitment without the witness it commits to
    BOOST_CHECK(!VerifyScript(WitnessCommitmentScript(CScriptWitness{}), spent[0].scriptPubKey, nullptr, FLAGS, checker, &error));
    CHECK_ERROR(error, SCRIPT_ERR_PQ_WITNESS_STACK);

    // Other output scripts are not read as post-quantum outputs
    for (const CScript& other : {CScript{} << OP_1 << ToByteVector(root), CScript{} << OP_2 << ToByteVector(root) << OP_DROP,
                                 CScript{} << OP_2 << valtype(31, 1)}) {
        CScriptWitness other_witness;
        other_witness.stack = witness;
        BOOST_CHECK(!VerifyScript(WitnessCommitmentScript(other_witness), other, &other_witness, FLAGS, checker, &error));
        CHECK_ERROR(error, SCRIPT_ERR_OP_RETURN);
    }

    // The new opcodes are unknown outside a leaf, executed or not, as they were
    for (const opcodetype op : {OP_CHECKMLDSA65SIG, OP_CHECKMLDSA65SIGVERIFY, OP_CHECKSLHDSA128SSIG, OP_CHECKSLHDSA128SSIGVERIFY}) {
        Stack stack{valtype{}, valtype{}};
        BOOST_CHECK(!EvalScript(stack, CScript{} << op, FLAGS, checker, SigVersion::BASE, &error));
        CHECK_ERROR(error, SCRIPT_ERR_BAD_OPCODE);
        stack.clear();
        BOOST_CHECK(EvalScript(stack, CScript{} << OP_0 << OP_IF << op << OP_ENDIF, FLAGS, checker, SigVersion::BASE, &error));
    }

    // A checker that was not given the spent outputs has no message to check a signature against
    const CScript sig_leaf{CScript{} << EcdsaKey() << OP_CHECKSIG};
    const uint256 sig_root{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(sig_leaf))};
    auto [sig_tx, sig_spent]{SpendOf(sig_root)};
    sig_tx.vin[0].scriptWitness.stack = {SignEcdsa(Message(sig_tx, sig_spent, sig_root, LeafKeyVersion::ECDSA, SIGHASH_ALL)),
                                         Bytes(sig_leaf), Control(PQ_LEAF_VERSION)};
    sig_tx.vin[0].scriptSig = WitnessCommitmentScript(sig_tx.vin[0].scriptWitness);
    PrecomputedTransactionData without_spent{sig_tx};
    const MutableTransactionSignatureChecker missing{&sig_tx, 0, AMOUNT, without_spent, MissingDataBehavior::FAIL};
    BOOST_CHECK(!VerifyScript(sig_tx.vin[0].scriptSig, sig_spent[0].scriptPubKey, &sig_tx.vin[0].scriptWitness, FLAGS, missing, &error));
    CHECK_ERROR(error, SCRIPT_ERR_PQ_SIG);
    PrecomputedTransactionData with_spent;
    with_spent.Init(sig_tx, std::vector<CTxOut>{sig_spent});
    const MutableTransactionSignatureChecker complete{&sig_tx, 0, AMOUNT, with_spent, MissingDataBehavior::FAIL};
    BOOST_CHECK(VerifyScript(sig_tx.vin[0].scriptSig, sig_spent[0].scriptPubKey, &sig_tx.vin[0].scriptWitness, FLAGS, complete, &error));
}

BOOST_AUTO_TEST_CASE(signature_check_counts)
{
    // The checks of scripts outside a leaf: each signature that verifies is an ECDSA check
    std::vector<CKey> keys(3);
    for (size_t i = 0; i < keys.size(); ++i) {
        const std::array<unsigned char, 32> secret{static_cast<unsigned char>(i + 2)};
        keys[i].Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    }
    const auto pubkey{[&](size_t i) { return ToByteVector(keys[i].GetPubKey()); }};
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{uint256::ONE, 0});
    tx.vout.emplace_back(COIN, CScript{} << OP_TRUE);
    const auto sign{[&](size_t i, const CScript& script_code) {
        valtype sig;
        BOOST_REQUIRE(keys[i].Sign(SignatureHash(script_code, tx, 0, SIGHASH_ALL, AMOUNT, SigVersion::BASE), sig));
        sig.push_back(SIGHASH_ALL);
        return sig;
    }};
    const auto verify{[&](const CScript& script_sig, const CScript& script_pubkey, unsigned int flags = FLAGS) {
        const MutableTransactionSignatureChecker checker{&tx, 0, AMOUNT, MissingDataBehavior::ASSERT_FAIL};
        const CountingSignatureChecker counting{checker};
        ScriptError error;
        const bool valid{VerifyScript(script_sig, script_pubkey, flags, counting, &error)};
        BOOST_CHECK_EQUAL(valid, error == SCRIPT_ERR_OK);
        return strprintf("%s: %s", ScriptErrorString(error), Counted(counting.GetCounts()));
    }};
    const std::string none{"No error: ecdsa 0, post-quantum 0"};
    const std::string one{"No error: ecdsa 1, post-quantum 0"};

    // P2PK and P2PKH, OP_CHECKSIG and OP_CHECKSIGVERIFY
    const CScript p2pk{CScript{} << pubkey(0) << OP_CHECKSIG};
    BOOST_CHECK_EQUAL(verify(CScript{} << sign(0, p2pk), p2pk), one);
    const CScript p2pkh{GetScriptForDestination(PKHash(keys[0].GetPubKey()))};
    BOOST_CHECK_EQUAL(verify(CScript{} << sign(0, p2pkh) << pubkey(0), p2pkh), one);
    const CScript checksigverify{CScript{} << pubkey(0) << OP_CHECKSIGVERIFY << OP_1};
    BOOST_CHECK_EQUAL(verify(CScript{} << sign(0, checksigverify), checksigverify), one);
    // A check that does not verify counts nothing: an empty signature, and without NULLFAIL a wrong one
    const CScript negated{CScript{} << pubkey(0) << OP_CHECKSIG << OP_NOT};
    BOOST_CHECK_EQUAL(verify(CScript{} << OP_0, negated), none);
    BOOST_CHECK_EQUAL(verify(CScript{} << sign(1, negated), negated), none);
    BOOST_CHECK_EQUAL(verify(CScript{} << sign(1, negated), negated, FLAGS | SCRIPT_VERIFY_NULLFAIL),
                      "Signature must be zero for failed CHECK(MULTI)SIG operation: ecdsa 0, post-quantum 0");
    // A check in a branch that does not run counts nothing
    const CScript branch{CScript{} << OP_IF << pubkey(0) << OP_CHECKSIG << OP_ELSE << OP_DROP << OP_1 << OP_ENDIF};
    BOOST_CHECK_EQUAL(verify(CScript{} << sign(0, branch) << OP_1, branch), one);
    BOOST_CHECK_EQUAL(verify(CScript{} << sign(0, branch) << OP_0, branch), none);

    // Bare multisig: each signature that matches a key, not each key tried
    const CScript one_of_one{GetScriptForMultisig(1, {keys[0].GetPubKey()})};
    BOOST_CHECK_EQUAL(verify(CScript{} << OP_0 << sign(0, one_of_one), one_of_one), one);
    const CScript one_of_two{GetScriptForMultisig(1, {keys[0].GetPubKey(), keys[1].GetPubKey()})};
    BOOST_CHECK_EQUAL(verify(CScript{} << OP_0 << sign(1, one_of_two), one_of_two), one);
    const CScript two_of_three{GetScriptForMultisig(2, {keys[0].GetPubKey(), keys[1].GetPubKey(), keys[2].GetPubKey()})};
    BOOST_CHECK_EQUAL(verify(CScript{} << OP_0 << sign(0, two_of_three) << sign(2, two_of_three), two_of_three),
                      "No error: ecdsa 2, post-quantum 0");
    const CScript multisigverify{CScript{} << OP_1 << pubkey(0) << pubkey(1) << OP_2 << OP_CHECKMULTISIGVERIFY << OP_1};
    BOOST_CHECK_EQUAL(verify(CScript{} << OP_0 << sign(0, multisigverify), multisigverify), one);
    BOOST_CHECK_EQUAL(verify(CScript{} << OP_0 << OP_0, CScript{} << OP_1 << pubkey(0) << OP_1 << OP_CHECKMULTISIG << OP_NOT), none);
    // A signature that matches its key counts where the opcode then pushes false for another
    const CScript failed_multisig{CScript{} << OP_2 << pubkey(0) << pubkey(1) << OP_2 << OP_CHECKMULTISIG << OP_NOT};
    BOOST_CHECK_EQUAL(verify(CScript{} << OP_0 << sign(2, failed_multisig) << sign(1, failed_multisig), failed_multisig), one);

    // P2SH: the redeem script's checks; a redeem script that checks none
    const CScript p2sh_multisig{GetScriptForDestination(ScriptHash(one_of_one))};
    BOOST_CHECK_EQUAL(verify(CScript{} << OP_0 << sign(0, one_of_one) << ToByteVector(one_of_one), p2sh_multisig), one);
    const CScript anyone{CScript{} << OP_TRUE};
    BOOST_CHECK_EQUAL(verify(CScript{} << ToByteVector(anyone), GetScriptForDestination(ScriptHash(anyone))), none);

    // OP_CHECKDATASIG and OP_CHECKDATASIGVERIFY
    const valtype message{1, 2, 3};
    uint256 message_hash;
    CSHA256().Write(message.data(), message.size()).Finalize(message_hash.begin());
    valtype data_sig;
    BOOST_REQUIRE(keys[0].Sign(message_hash, data_sig));
    data_sig.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(verify(CScript{} << data_sig << message, CScript{} << pubkey(0) << OP_CHECKDATASIG), one);
    BOOST_CHECK_EQUAL(verify(CScript{} << data_sig << message, CScript{} << pubkey(0) << OP_CHECKDATASIGVERIFY << OP_1), one);
    BOOST_CHECK_EQUAL(verify(CScript{} << OP_0 << message, CScript{} << pubkey(0) << OP_CHECKDATASIG << OP_NOT), none);

    // Every check of the input counts: the scriptSig's and the output's, and both of a redeem script
    BOOST_CHECK_EQUAL(verify(CScript{} << sign(0, p2pk) << data_sig << message << pubkey(0) << OP_CHECKDATASIGVERIFY, p2pk),
                      "No error: ecdsa 2, post-quantum 0");
    const CScript redeem{CScript{} << pubkey(1) << OP_CHECKSIGVERIFY << pubkey(2) << OP_CHECKSIG};
    BOOST_CHECK_EQUAL(verify(CScript{} << sign(2, redeem) << sign(1, redeem) << ToByteVector(redeem), GetScriptForDestination(ScriptHash(redeem))),
                      "No error: ecdsa 2, post-quantum 0");
}

BOOST_AUTO_TEST_CASE(frozen_inputs)
{
    // An input of more than 100 DASH that verified an ECDSA signature and no post-quantum one
    const SignatureCheckCounts ecdsa{.ecdsa = 1, .post_quantum = 0};
    BOOST_CHECK(!IsFrozenInput(100 * COIN, ecdsa));
    BOOST_CHECK(IsFrozenInput(100 * COIN + 1, ecdsa));
    BOOST_CHECK(IsFrozenInput(MAX_MONEY, {.ecdsa = 2, .post_quantum = 0}));
    for (const SignatureCheckCounts& counts : {SignatureCheckCounts{}, SignatureCheckCounts{.ecdsa = 1, .post_quantum = 1},
                                               SignatureCheckCounts{.ecdsa = 0, .post_quantum = 1}}) {
        BOOST_CHECK(!IsFrozenInput(MAX_MONEY, counts));
    }
}

BOOST_AUTO_TEST_CASE(relay_policy)
{
    constexpr unsigned int POLICY{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ_OUTPUTS};

    // Upgrade hooks are valid and not relayed
    const CScript failing{CScript{} << OP_RETURN};
    const uint256 hook{ComputeTapleafHash(0xc0, Bytes(failing))};
    const auto [tx, spent]{SpendOf(hook)};
    CHECK_ERROR(Verify(tx, spent, {Bytes(failing), Control(0xc0)}, FLAGS), SCRIPT_ERR_OK);
    CHECK_ERROR(Verify(tx, spent, {Bytes(failing), Control(0xc0)}, POLICY), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_LEAF_VERSION);
    const CScript success{CScript{} << OP_RETURN << static_cast<opcodetype>(0xc0)};
    CHECK_ERROR(VerifyLeaf(success, {}, FLAGS), SCRIPT_ERR_OK);
    CHECK_ERROR(VerifyLeaf(success, {}, POLICY), SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);
    // A spend that fails is reported for its failure
    CHECK_ERROR(VerifyLeaf(CScript{} << OP_0, {}, POLICY), SCRIPT_ERR_EVAL_FALSE);
    CHECK_ERROR(VerifyLeaf(CScript{} << OP_1, {}, POLICY), SCRIPT_ERR_OK);

    // At most one verified ECDSA signature per 168 units of 300 plus the size of the witness: the
    // same signature checked n + 1 times, after a push of `padding` bytes that the leaf drops
    const auto spend_of{[&](int checks, size_t padding) {
        CScript leaf;
        if (padding > 0) leaf << valtype(padding, 0x42) << OP_DROP;
        for (int i = 0; i < checks; ++i) leaf << OP_DUP << EcdsaKey() << OP_CHECKSIGVERIFY;
        leaf << EcdsaKey() << OP_CHECKSIG;
        const uint256 leaf_hash{ComputeTapleafHash(PQ_LEAF_VERSION, Bytes(leaf))};
        const auto [spend, outputs] = SpendOf(leaf_hash);
        Stack witness{SignEcdsa(Message(spend, outputs, leaf_hash, LeafKeyVersion::ECDSA, SIGHASH_ALL)), Bytes(leaf), Control(PQ_LEAF_VERSION)};
        return std::make_tuple(spend, outputs, witness);
    }};
    int dense{0};
    for (int checks = 0; checks < 6; ++checks) {
        const auto [spend, outputs, witness]{spend_of(checks, 0)};
        const bool too_dense{(checks + 1) * 168 > 300 + static_cast<int64_t>(::GetSerializeSize(witness))};
        SignatureCheckCounts counts;
        CHECK_ERROR(Verify(spend, outputs, witness, FLAGS, &counts), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(counts.ecdsa, checks + 1);
        CHECK_ERROR(Verify(spend, outputs, witness, POLICY), too_dense ? SCRIPT_ERR_LEAF_ECDSA_DENSITY : SCRIPT_ERR_OK);
        dense += too_dense;
    }
    BOOST_CHECK(dense > 0 && dense < 6);
    // Four signatures need a witness of 4 * 168 - 300 = 372 bytes: one byte less is too dense
    bool at_limit{false}, below_limit{false};
    for (size_t padding = 2; padding < 300; ++padding) {
        const auto [spend, outputs, witness]{spend_of(3, padding)};
        const int64_t witness_size{static_cast<int64_t>(::GetSerializeSize(witness))};
        if (witness_size == 372) {
            CHECK_ERROR(Verify(spend, outputs, witness, POLICY), SCRIPT_ERR_OK);
            at_limit = true;
        } else if (witness_size == 371) {
            CHECK_ERROR(Verify(spend, outputs, witness, FLAGS), SCRIPT_ERR_OK);
            CHECK_ERROR(Verify(spend, outputs, witness, POLICY), SCRIPT_ERR_LEAF_ECDSA_DENSITY);
            below_limit = true;
        }
    }
    BOOST_CHECK(at_limit && below_limit);
    // Checks with empty signatures verify nothing and count nothing
    CScript empties;
    for (int i = 0; i < 10; ++i) empties << OP_0 << EcdsaKey() << OP_CHECKSIG << OP_DROP;
    SignatureCheckCounts counts;
    CHECK_ERROR(VerifyLeaf(empties << OP_1, {}, POLICY, &counts), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Counted(counts), "ecdsa 0, post-quantum 0");
}

BOOST_AUTO_TEST_SUITE_END()
