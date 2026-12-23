// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <span.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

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

BOOST_AUTO_TEST_SUITE_END()
