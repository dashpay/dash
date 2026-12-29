// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <consensus/amount.h>
#include <crypto/sha256.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <span.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <util/transaction_identifier.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace {
using valtype = std::vector<unsigned char>;

//! The keys and leaves of the test vectors of dashpay/dips#202
valtype SlhDsaKey()
{
    valtype key(32);
    for (size_t i = 0; i < key.size(); ++i) key[i] = static_cast<unsigned char>(i + 1);
    return key;
}

valtype MlDsaKey()
{
    valtype key(1952);
    for (size_t i = 0; i < key.size(); ++i) key[i] = static_cast<unsigned char>((i + 1) % 256);
    return key;
}

valtype Leaf(const valtype& key, opcodetype opcode)
{
    const CScript script{CScript{} << key << opcode};
    return {script.begin(), script.end()};
}

valtype LeafA() { return Leaf(SlhDsaKey(), OP_CHECKSLHDSA128SSIG); }
valtype LeafB() { return Leaf(MlDsaKey(), OP_CHECKMLDSA65SIG); }
valtype LeafC() { return Leaf(ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"), OP_CHECKSIG); }

std::string Sha256Hex(Span<const unsigned char> data)
{
    std::array<unsigned char, CSHA256::OUTPUT_SIZE> hash;
    CSHA256().Write(data.data(), data.size()).Finalize(hash.data());
    return HexStr(hash);
}

CScript RootScript(const uint256& root)
{
    return CScript{} << OP_2 << ToByteVector(root);
}

valtype Control(const uint256& sibling)
{
    valtype control{0xd1};
    control.insert(control.end(), sibling.begin(), sibling.end());
    return control;
}

Txid TxidStartingWith(unsigned char first)
{
    uint256 txid;
    *txid.begin() = first;
    return Txid::FromUint256(txid);
}

//! The transaction of the signature hash vectors of dashpay/dips#202, without or with a payload
CMutableTransaction VectorTx(bool with_payload)
{
    CMutableTransaction tx;
    tx.nVersion = with_payload ? 3 : 2;
    tx.nType = with_payload ? 8 : 0;
    tx.nLockTime = 7;
    tx.vin.emplace_back(COutPoint{TxidStartingWith(1), 0}, CScript{}, 0xfffffffe);
    tx.vin.emplace_back(COutPoint{TxidStartingWith(2), 1}, CScript{}, 0xfffffffd);
    tx.vout.emplace_back(40 * COIN, CScript{} << OP_TRUE);
    tx.vout.emplace_back(2 * COIN, CScript{} << OP_2 << OP_DROP << OP_TRUE);
    if (with_payload) {
        for (unsigned char byte = 0xa0; byte < 0xb0; ++byte) tx.vExtraPayload.push_back(byte);
    }
    return tx;
}

std::vector<CTxOut> SpentOutputs()
{
    const uint256 leaf_c{ComputeTapleafHash(PQ_LEAF_VERSION, LeafC())};
    const uint256 root_ab{ComputeTapbranchHash(ComputeTapleafHash(PQ_LEAF_VERSION, LeafA()),
                                                  ComputeTapleafHash(PQ_LEAF_VERSION, LeafB()))};
    return {CTxOut{50 * COIN, RootScript(leaf_c)}, CTxOut{30 * COIN, RootScript(root_ab)}};
}

ScriptExecutionData ExecData(const uint256& leaf_hash)
{
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_tapleaf_hash = leaf_hash;
    return execdata;
}

std::string SigHash(const CMutableTransaction& tx, const PrecomputedTransactionData& txdata, unsigned int in_pos,
                    uint8_t hash_type, const valtype& leaf, LeafKeyVersion key_version)
{
    uint256 hash;
    BOOST_REQUIRE(SignatureHashLeaf(hash, ExecData(ComputeTapleafHash(PQ_LEAF_VERSION, leaf)), tx, in_pos, hash_type,
                                    key_version, txdata, MissingDataBehavior::FAIL));
    return HexStr(hash);
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(script_tree_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(leaves_branches_and_roots)
{
    const valtype leaf_a{LeafA()}, leaf_b{LeafB()}, leaf_c{LeafC()};
    BOOST_CHECK_EQUAL(HexStr(leaf_a), "200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20be");
    BOOST_CHECK_EQUAL(HexStr(Span{leaf_b}.first(5)), "4da0070102");
    BOOST_CHECK_EQUAL(Sha256Hex(leaf_b), "332af85477710a42823f41b5a861f1c15c0e4bf35776fb294c7ae2d44e416dfb");
    BOOST_CHECK_EQUAL(HexStr(leaf_c), "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac");

    // uint256 displays its bytes reversed: compare the bytes as they are hashed
    const uint256 hash_a{ComputeTapleafHash(PQ_LEAF_VERSION, leaf_a)};
    const uint256 hash_b{ComputeTapleafHash(PQ_LEAF_VERSION, leaf_b)};
    const uint256 hash_c{ComputeTapleafHash(PQ_LEAF_VERSION, leaf_c)};
    BOOST_CHECK_EQUAL(HexStr(hash_a), "3f8180dc28dbfc8ff9995b8052ba808c3a85b9f8e3053fb8e011ac3c83290749");
    BOOST_CHECK_EQUAL(HexStr(hash_b), "50124229cc72192d9772716f64f92cfba628aac96ee713b93a840a1f4d6fe7ec");
    BOOST_CHECK_EQUAL(HexStr(hash_c), "0e2116d8b22a2e0680da863531caf1fdcb91a76ace824e779d75f02273f49086");

    // The leaf version is part of the leaf hash
    BOOST_CHECK(ComputeTapleafHash(0xc0, leaf_a) != hash_a);

    // A branch sorts its children
    const uint256 root_ab{ComputeTapbranchHash(hash_a, hash_b)};
    BOOST_CHECK_EQUAL(HexStr(root_ab), "e359b5d92990b29500572cad9b78541064b4ba656c89673d728c7b8b8c909fa0");
    BOOST_CHECK(ComputeTapbranchHash(hash_b, hash_a) == root_ab);
    BOOST_CHECK(ComputeTapbranchHash(hash_a, hash_a) != root_ab);
    BOOST_CHECK_EQUAL(HexStr(RootScript(root_ab)), "5220" + HexStr(root_ab));
    BOOST_CHECK(RootScript(root_ab).IsPayToMerkleRoot());

    // The builder gives the root and the control blocks of the vectors
    auto builder{ScriptTreeBuilder{}.Add(1, leaf_a, PQ_LEAF_VERSION).Add(1, leaf_b, PQ_LEAF_VERSION)};
    BOOST_CHECK(builder.GetOutput() == PQMerkleRoot{root_ab});
    auto spend_data{builder.GetSpendData()};
    using control_set = decltype(ScriptTreeSpendData::scripts)::mapped_type;
    BOOST_CHECK((spend_data.scripts[{leaf_a, PQ_LEAF_VERSION}] == control_set{Control(hash_b)}));
    BOOST_CHECK((spend_data.scripts[{leaf_b, PQ_LEAF_VERSION}] == control_set{Control(hash_a)}));

    // The root a control block leads to: a one-leaf tree is its leaf, a path folds in each node
    BOOST_CHECK(ComputeScriptTreeRoot(valtype{0xd1}, hash_a) == hash_a);
    BOOST_CHECK(ComputeScriptTreeRoot(Control(hash_b), hash_a) == root_ab);
    BOOST_CHECK(ComputeScriptTreeRoot(Control(hash_a), hash_b) == root_ab);
    valtype two_deep{Control(hash_b)};
    two_deep.insert(two_deep.end(), hash_c.begin(), hash_c.end());
    BOOST_CHECK(ComputeScriptTreeRoot(two_deep, hash_a) == ComputeTapbranchHash(root_ab, hash_c));
    // The first byte of a control block is not part of the root
    valtype other_version{Control(hash_b)};
    other_version[0] = 0xc1;
    BOOST_CHECK(ComputeScriptTreeRoot(other_version, hash_a) == root_ab);
}

BOOST_AUTO_TEST_CASE(signature_hash_vectors)
{
    const CMutableTransaction plain{VectorTx(/*with_payload=*/false)};
    const CMutableTransaction special{VectorTx(/*with_payload=*/true)};
    PrecomputedTransactionData plain_data, special_data;
    plain_data.Init(plain, SpentOutputs());
    special_data.Init(special, SpentOutputs());

    const valtype leaf_a{LeafA()}, leaf_b{LeafB()}, leaf_c{LeafC()};
    const auto check{[&](const CMutableTransaction& tx, const PrecomputedTransactionData& txdata, unsigned int in_pos,
                         uint8_t hash_type, const valtype& leaf, LeafKeyVersion key_version, const std::string& expected) {
        BOOST_CHECK_EQUAL(SigHash(tx, txdata, in_pos, hash_type, leaf, key_version), expected);
    }};
    check(plain, plain_data, 0, 0x01, leaf_c, LeafKeyVersion::ECDSA, "85232e7778b68e4c25ecadeef70a553e1cba92c0a040f1f1955f1376e36d5141");
    check(plain, plain_data, 1, 0x01, leaf_a, LeafKeyVersion::SLHDSA128S, "49d85400fa1b9472baa8f33182373ccd0c17804ef0e560b9b54b2afcf6790f0d");
    check(plain, plain_data, 1, 0x01, leaf_b, LeafKeyVersion::MLDSA65, "bd5ac0e36f21405152bb564c757f50f5bfe5389de31134d8c5c2b0cb0f23bd8e");
    check(plain, plain_data, 1, 0x02, leaf_b, LeafKeyVersion::MLDSA65, "0273fc2408f4f408df92abdda21b6a3e8776db492e73d0853fa904c2f282cb22");
    check(plain, plain_data, 1, 0x03, leaf_b, LeafKeyVersion::MLDSA65, "b6600b56779682395ad1994bcd779da49f719c0e07b8f0da4caaa9701f154312");
    check(plain, plain_data, 1, 0x81, leaf_b, LeafKeyVersion::MLDSA65, "d8ddb9988fcd51cf353ccd0e86e06be654755cef8e86771731dfb6a46a48f0c9");
    check(plain, plain_data, 1, 0x82, leaf_b, LeafKeyVersion::MLDSA65, "da3407a3b352931b313180c73e73caabfdd3262d69a7c321334a7d0450beb3e8");
    check(plain, plain_data, 1, 0x83, leaf_b, LeafKeyVersion::MLDSA65, "fa558fa7fb64949b384065074ddcbfbca1621431a256363e513cf80ec817d10a");
    check(special, special_data, 0, 0x01, leaf_c, LeafKeyVersion::ECDSA, "584378c1299b46bad2f96e23d25f2dd3b7e7e41c6f759279ddf6a567e3e7c912");
    check(special, special_data, 1, 0x01, leaf_a, LeafKeyVersion::SLHDSA128S, "b873735687ba7d2bd1bbe8c05c1cc742ec13ded6e7371956d3f2454aed3c5d87");
    check(special, special_data, 1, 0x01, leaf_b, LeafKeyVersion::MLDSA65, "67152944e649a921e1b2abdb4ba4856666fb225f09599dea63ebdb147a619e88");

    // The same message for a CTransaction
    const CTransaction plain_tx{plain};
    PrecomputedTransactionData tx_data;
    tx_data.Init(plain_tx, SpentOutputs());
    uint256 hash;
    BOOST_REQUIRE(SignatureHashLeaf(hash, ExecData(ComputeTapleafHash(PQ_LEAF_VERSION, leaf_b)), plain_tx, 1, 0x01,
                                    LeafKeyVersion::MLDSA65, tx_data, MissingDataBehavior::FAIL));
    BOOST_CHECK_EQUAL(HexStr(hash), "bd5ac0e36f21405152bb564c757f50f5bfe5389de31134d8c5c2b0cb0f23bd8e");
}

BOOST_AUTO_TEST_CASE(signature_hash_failures)
{
    const CMutableTransaction tx{VectorTx(/*with_payload=*/false)};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, SpentOutputs());
    const uint256 leaf{ComputeTapleafHash(PQ_LEAF_VERSION, LeafB())};
    const ScriptExecutionData execdata{ExecData(leaf)};
    uint256 hash;

    // Hash types other than ALL, NONE and SINGLE, alone or with ANYONECANPAY
    for (const int hash_type : {0x00, 0x04, 0x05, 0x41, 0x80, 0x84, 0xc1, 0xff}) {
        BOOST_CHECK_MESSAGE(!SignatureHashLeaf(hash, execdata, tx, 1, static_cast<uint8_t>(hash_type), LeafKeyVersion::MLDSA65,
                                               txdata, MissingDataBehavior::FAIL),
                            "hash type " << hash_type);
    }

    // SINGLE without an output at the input's index
    CMutableTransaction one_output{tx};
    one_output.vout.resize(1);
    PrecomputedTransactionData one_output_data;
    one_output_data.Init(one_output, SpentOutputs());
    for (const uint8_t hash_type : {0x03, 0x83}) {
        BOOST_CHECK(!SignatureHashLeaf(hash, execdata, one_output, 1, hash_type, LeafKeyVersion::MLDSA65, one_output_data,
                                       MissingDataBehavior::FAIL));
        BOOST_CHECK(SignatureHashLeaf(hash, execdata, one_output, 0, hash_type, LeafKeyVersion::MLDSA65, one_output_data,
                                      MissingDataBehavior::FAIL));
    }
    BOOST_CHECK(SignatureHashLeaf(hash, execdata, one_output, 1, 0x01, LeafKeyVersion::MLDSA65, one_output_data,
                                  MissingDataBehavior::FAIL));

    // Without the outputs it spends, or where none of them is a post-quantum output unless asked
    // for, nothing is precomputed and there is no message
    PrecomputedTransactionData without_spent{tx};
    BOOST_CHECK(!SignatureHashLeaf(hash, execdata, tx, 1, 0x01, LeafKeyVersion::MLDSA65, without_spent, MissingDataBehavior::FAIL));
    const std::vector<CTxOut> legacy{CTxOut{50 * COIN, CScript{} << OP_TRUE}, CTxOut{30 * COIN, CScript{} << OP_TRUE}};
    PrecomputedTransactionData legacy_data, forced_data;
    legacy_data.Init(tx, std::vector<CTxOut>{legacy});
    BOOST_CHECK(!SignatureHashLeaf(hash, execdata, tx, 1, 0x01, LeafKeyVersion::MLDSA65, legacy_data, MissingDataBehavior::FAIL));
    forced_data.Init(tx, std::vector<CTxOut>{legacy}, /*force=*/true);
    BOOST_CHECK(SignatureHashLeaf(hash, execdata, tx, 1, 0x01, LeafKeyVersion::MLDSA65, forced_data, MissingDataBehavior::FAIL));

    // Every field that the message commits to changes it
    const auto message{[&](const CMutableTransaction& changed, const std::vector<CTxOut>& spent, unsigned int in_pos,
                           uint8_t hash_type, LeafKeyVersion key_version, const uint256& leaf_hash) {
        PrecomputedTransactionData data;
        data.Init(changed, std::vector<CTxOut>{spent});
        uint256 out;
        BOOST_REQUIRE(SignatureHashLeaf(out, ExecData(leaf_hash), changed, in_pos, hash_type, key_version, data, MissingDataBehavior::FAIL));
        return out;
    }};
    const std::vector<CTxOut> spent{SpentOutputs()};
    const uint256 base{message(tx, spent, 1, 0x01, LeafKeyVersion::MLDSA65, leaf)};
    BOOST_CHECK(message(tx, spent, 0, 0x01, LeafKeyVersion::MLDSA65, leaf) != base);
    BOOST_CHECK(message(tx, spent, 1, 0x01, LeafKeyVersion::SLHDSA128S, leaf) != base);
    BOOST_CHECK(message(tx, spent, 1, 0x01, LeafKeyVersion::MLDSA65, uint256::ONE) != base);
    std::vector<CTxOut> other_amount{spent};
    other_amount[0].nValue += 1;
    BOOST_CHECK(message(tx, other_amount, 1, 0x01, LeafKeyVersion::MLDSA65, leaf) != base);
    std::vector<CTxOut> other_script{spent};
    other_script[0].scriptPubKey = CScript{} << OP_2 << ToByteVector(uint256::ONE);
    BOOST_CHECK(message(tx, other_script, 1, 0x01, LeafKeyVersion::MLDSA65, leaf) != base);
    CMutableTransaction changed{tx};
    changed.nType = 1;
    BOOST_CHECK(message(changed, spent, 1, 0x01, LeafKeyVersion::MLDSA65, leaf) != base);
    changed = tx;
    changed.vin[0].nSequence = 0;
    BOOST_CHECK(message(changed, spent, 1, 0x01, LeafKeyVersion::MLDSA65, leaf) != base);
    // ANYONECANPAY leaves the other inputs out, NONE the outputs
    BOOST_CHECK(message(changed, spent, 1, 0x81, LeafKeyVersion::MLDSA65, leaf) == message(tx, spent, 1, 0x81, LeafKeyVersion::MLDSA65, leaf));
    changed = tx;
    changed.vout[0].nValue -= 1;
    BOOST_CHECK(message(changed, spent, 1, 0x02, LeafKeyVersion::MLDSA65, leaf) == message(tx, spent, 1, 0x02, LeafKeyVersion::MLDSA65, leaf));
    BOOST_CHECK(message(changed, spent, 1, 0x03, LeafKeyVersion::MLDSA65, leaf) == message(tx, spent, 1, 0x03, LeafKeyVersion::MLDSA65, leaf));
    BOOST_CHECK(message(changed, spent, 0, 0x03, LeafKeyVersion::MLDSA65, leaf) != message(tx, spent, 0, 0x03, LeafKeyVersion::MLDSA65, leaf));
    // The payload is hashed as the transaction serializes it: a special transaction's, and none for
    // a normal transaction, whatever it holds in memory
    changed = tx;
    changed.nVersion = 3;
    changed.nType = 8;
    BOOST_CHECK(message(changed, spent, 1, 0x01, LeafKeyVersion::MLDSA65, leaf) != message(VectorTx(true), spent, 1, 0x01, LeafKeyVersion::MLDSA65, leaf));
    changed = tx;
    changed.vExtraPayload = {1, 2, 3};
    BOOST_CHECK(message(changed, spent, 1, 0x01, LeafKeyVersion::MLDSA65, leaf) == base);
    changed.nVersion = 3;
    CMutableTransaction version_3{tx};
    version_3.nVersion = 3;
    BOOST_CHECK(message(changed, spent, 1, 0x01, LeafKeyVersion::MLDSA65, leaf) ==
                message(version_3, spent, 1, 0x01, LeafKeyVersion::MLDSA65, leaf));
}

BOOST_AUTO_TEST_SUITE_END()
