// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256.h>
#include <pqsig/pqsig.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <wallet/bip39.h>
#include <wallet/hardenedtree.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <variant>
#include <vector>

using wallet::hardened::Node;

namespace {
// key-wallet's mnemonic and pinned values (rust-dashcore, key-wallet/src/derivation_hardened.rs at
// d57ba6ed19da), which key-wallet checked against Python's hmac and hashlib and OpenSSL 4.1.0
const SecureString MNEMONIC{"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"};

using Level = std::variant<uint32_t, std::array<unsigned char, 32>>;

std::array<unsigned char, 32> Id(unsigned char byte)
{
    std::array<unsigned char, 32> id;
    id.fill(byte);
    return id;
}

Node Master()
{
    SecureVector seed;
    CMnemonic::ToSeed(MNEMONIC, "", seed);
    return Node::Master(seed);
}

struct Case {
    std::vector<Level> path;
    std::string tag;
    std::string secret;
    std::string chain_code;
    std::string private_key;
    //! SHA-256 of the SLH-DSA public key, for the SLH-DSA cases
    std::string public_key_sha256;
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(hardenedtree_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(key_wallet_vectors)
{
    const Node master{Master()};
    BOOST_CHECK_EQUAL(HexStr(master.Secret()), "0dfed934f180600c7f52c0d0ba4d13345ec80186f8edff3b31e329e3c0c4c001");
    BOOST_CHECK_EQUAL(HexStr(master.ChainCode()), "119f6564fd75049d5c2175c456a932cf294d1cd6fde515787000a1cf5ed3cccd");

    const std::vector<Case> cases{
        {{9u, 5u, 5u, 0u, 5u, 0u, 0u}, "Dash hardened ML_DSA_65",
         "87b56645b312ade7a7522767f3dd3bd8384d52aa19c6718c90fdb4ec0a8a3abb",
         "9e34021fee1cadd6f7238d01259a782b38c861ed3d473f12ac68efd1ea3891af",
         "49292269c9b7a3617e500d3d6106a565539e73763d5e9decb7e76c6584972b17", ""},
        {{9u, 5u, 5u, 0u, 8u, 0u, 0u}, "Dash hardened SLH_DSA_SHA2_128S",
         "7e4a078a962f1c3b1f93314f1b45efea16129e9347d302659a99fd35a24bbbd3",
         "ce497bcaca135d70346c30ae6aa1f8779bd6876b1e7e9aa95e41672e3e3b98eb",
         "cc98baa251f7222545a3dcdc02a463b8b9d67defe1abfb37b9bb57cd2712db41",
         "dbd4be9205dfb8d14ccb40335d7bc173f5084772aec42cd503bb9af625ba1b5d"},
        {{9u, 5u, 5u, 0u, 9u, 0u, 0u}, "Dash hardened ML_DSA_65_HASH256",
         "2ff21c787999d06f0565c6d910bfbce9c9a6ac6066f05d54daab21909c741766",
         "246d847a1f46cb6876599f6a28ffb719166f20a7a6df6f58e63a248a92b4c68e",
         "3f16dc6a80366e55bfa8e21a87c9da00a2954eb05ee2059c5af8884904196f13", ""},
        {{9u, 1u, 5u, 0u, 5u, 1u, 2u}, "Dash hardened ML_DSA_65",
         "58a3881d14973877c696dbdb7857165841cc7aea15ac64570c4abbafdc6ebc9f",
         "503cb38a6627ed6298bd73dd255de61980c43e79f8eb1794b9269a5b1beaaea3",
         "47ec49862f0eff151083bbf7c09bb6dca920fc7050bcbc91120028f58f061fdf", ""},
        {{9u, 1u, 5u, 6u, 5u, Id(0x11), Id(0x22)}, "Dash hardened ML_DSA_65",
         "64d29957a04f642c7506bb0ac4fac2c9938bd383abff755d0c85ecd40ceda18d",
         "f1beda99d9884999de22950c13d955dfab268936625a46d9e441e96aae3b8872",
         "b13d19ed2c5e76305941e0e782a119b21b48d08d1a6de97299d495a650960b73", ""},
        {{9u, 5u, 5u, 7u, 5u, Id(0x11), Id(0x33), 1u, 0u}, "Dash hardened ML_DSA_65",
         "e93c54bcef5fb5f8465412336c6c9d845fd6caddd781a6b561e355b135def195",
         "bf97482269a1ce80e0a02753d66ad64da1ff795c647c4877d212591b8c6f342e",
         "49dcbb3dcff15a6245df1cc6bed9b54a49d18e6f82c4787248fb3c5962fbfc2b", ""},
        {{9u, 5u, 17u, 0u, 0u, 5u, 0u}, "Dash hardened ML_DSA_65",
         "c0ca2cad41b61e93a67c109ce3d852a066c23cdd35749fd4bc269b81df24ff32",
         "def86d88441757079aee198e06a7e1efabe596d855dabfa37b76105337befb35",
         "31af06301512b52de9c62e75c87c899c79dc4f4aad343ea791cf3220c95175b0", ""},
        {{9u, 1u, 17u, 0u, 0u, 8u, 3u}, "Dash hardened SLH_DSA_SHA2_128S",
         "df9fb6ae5cecb957f9787a25d23add603529e47600f1af1d6b099a6dcd76d303",
         "488f9fae9b3d0582f5ab935c85d9d4f688fdd17c8af18835131112f7d5c197fe",
         "c1aa188cfc16c77eda247512d28b5e7f4cb60d2162d47a9b1b2903ba1af19340",
         "f99758e86619e4ea836d331051a974489b821b0d3fff9550a26e5802b6dd6455"},
    };
    for (const auto& c : cases) {
        Node node{master};
        for (const auto& level : c.path) {
            if (const auto* index{std::get_if<uint32_t>(&level)}) {
                node = node.Child(*index);
            } else {
                node = node.Child256(std::get<1>(level));
            }
        }
        BOOST_CHECK_EQUAL(HexStr(node.Secret()), c.secret);
        BOOST_CHECK_EQUAL(HexStr(node.ChainCode()), c.chain_code);
        std::array<unsigned char, 32> key;
        wallet::hardened::LeafKey(node, c.tag, key);
        BOOST_CHECK_EQUAL(HexStr(key), c.private_key);
        if (c.public_key_sha256.empty()) continue;
        // dashcore-crypto's SLH-DSA key generation from a 32-byte seed (crypto/src/slh_dsa.rs)
        std::array<unsigned char, pqsig::SLHDSA_SEED_SIZE> slh_seed;
        wallet::hardened::HkdfSha256(key, "SLH-DSA-SHA2-128s", slh_seed);
        pqsig::SlhDsaSecKey seckey;
        pqsig::SlhDsaPubKey pubkey;
        BOOST_REQUIRE(pqsig::SlhDsaKeyGen(slh_seed, seckey, pubkey));
        unsigned char digest[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(digest);
        BOOST_CHECK_EQUAL(HexStr(digest), c.public_key_sha256);
    }
}

BOOST_AUTO_TEST_CASE(a_256_bit_child_is_not_the_32_bit_child_of_the_same_number)
{
    const Node master{Master()};
    std::array<unsigned char, 32> index{};
    index[31] = 5;
    const Node wide{master.Child256(index)};
    const Node narrow{master.Child(5)};
    BOOST_CHECK(HexStr(wide.Secret()) != HexStr(narrow.Secret()));
    BOOST_CHECK(HexStr(wide.ChainCode()) != HexStr(narrow.ChainCode()));
}

BOOST_AUTO_TEST_CASE(hkdf_rfc5869_case_3)
{
    // RFC 5869 A.3: SHA-256, empty salt and info, IKM 22 bytes of 0x0b, L = 42
    const std::vector<unsigned char> ikm(22, 0x0b);
    std::vector<unsigned char> okm(42);
    wallet::hardened::HkdfSha256(ikm, "", okm);
    BOOST_CHECK_EQUAL(HexStr(okm), "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
}

BOOST_AUTO_TEST_SUITE_END()
