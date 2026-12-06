// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/pqsig.h>
#include <pqsig/shrincs.h>
#include <test/data/pqsig_shrincs.json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <optional>
#include <vector>

namespace {
UniValue ReadDoc()
{
    UniValue doc;
    BOOST_REQUIRE(doc.read(json_tests::pqsig_shrincs) && doc.isObject());
    return doc;
}

shrincs::SecKey SecKeyFromHex(const std::string& hex)
{
    const auto bytes = ParseHex(hex);
    BOOST_REQUIRE_EQUAL(bytes.size(), shrincs::SECKEY_SIZE);
    shrincs::SecKey sk;
    std::copy(bytes.begin(), bytes.end(), sk.begin());
    return sk;
}

std::optional<uint64_t> CounterOf(const UniValue& v)
{
    if (v.isNull()) return std::nullopt;
    return v.getInt<uint64_t>();
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqsig_shrincs_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(reference_keygen_vectors)
{
    const UniValue doc = ReadDoc();
    const UniValue& cases = doc["keygen"];
    BOOST_REQUIRE_GE(cases.size(), 6U);
    for (size_t i = 0; i < cases.size(); ++i) {
        const UniValue& c = cases[i];
        const auto seed = ParseHex(c["seed"].get_str());
        const auto structure = ParseHex(c["structure"].get_str());
        shrincs::SecKey sk;
        shrincs::PubKey pk;
        BOOST_REQUIRE(shrincs::KeyGen(seed, structure[0], structure[1], sk, pk));
        BOOST_CHECK_EQUAL(HexStr(sk), c["seckey"].get_str());
        BOOST_CHECK_EQUAL(HexStr(pk), c["pubkey"].get_str());
        BOOST_CHECK_EQUAL(HexStr(shrincs::PubKeyFromSecKey(sk)), c["pubkey"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(reference_signature_vectors)
{
    const UniValue doc = ReadDoc();
    const UniValue& cases = doc["sign"];
    BOOST_REQUIRE_GE(cases.size(), 4U);
    for (size_t i = 0; i < cases.size(); ++i) {
        const UniValue& c = cases[i];
        const shrincs::SecKey sk = SecKeyFromHex(c["seckey"].get_str());
        const auto pk = ParseHex(c["pubkey"].get_str());
        const auto msg = ParseHex(c["message"].get_str());
        const auto ctx = ParseHex(c["ctx"].get_str());
        const auto expected = ParseHex(c["signature"].get_str());
        const auto ctr = CounterOf(c["state_ctr"]);
        const auto opt_rand = c["opt_rand"].isNull() ? std::vector<uint8_t>{} : ParseHex(c["opt_rand"].get_str());

        const auto sig = shrincs::Sign(msg, ctx, sk, ctr, opt_rand);
        BOOST_REQUIRE_MESSAGE(sig.has_value(), "case " << i);
        BOOST_CHECK_MESSAGE(*sig == expected, "signature mismatch in case " << i);
        BOOST_CHECK_MESSAGE(shrincs::Verify(msg, expected, ctx, pk), "case " << i);
        BOOST_CHECK_EQUAL(expected.size(), shrincs::SignatureSize(sk[64], sk[65], ctr));

        const uint64_t capacity{shrincs::StatefulCapacity(sk[64], sk[65])};
        const bool stateful{ctr && *ctr < capacity};
        BOOST_CHECK_EQUAL(shrincs::IsStatelessSignature(expected), !stateful);
        const auto recovered = shrincs::StateCounterFromSignature(expected, sk[64], sk[65]);
        if (stateful) {
            BOOST_REQUIRE(recovered.has_value());
            BOOST_CHECK_EQUAL(*recovered, *ctr);
        } else {
            BOOST_CHECK(!recovered.has_value());
        }
        if (ctx.empty()) BOOST_CHECK(pqsig::ShrincsVerify(msg, expected, pk));
    }
}

BOOST_AUTO_TEST_CASE(reference_rejections)
{
    const UniValue doc = ReadDoc();
    const UniValue& valid = doc["sign"];
    const UniValue& cases = doc["invalid"];
    BOOST_REQUIRE_GE(cases.size(), 100U);
    for (size_t i = 0; i < cases.size(); ++i) {
        const UniValue& c = cases[i];
        const UniValue& base = valid[c["base"].getInt<int>()];
        auto msg = ParseHex(base["message"].get_str());
        auto ctx = ParseHex(base["ctx"].get_str());
        auto pk = ParseHex(base["pubkey"].get_str());
        auto sig = ParseHex(base["signature"].get_str());
        if (c.exists("message")) msg = ParseHex(c["message"].get_str());
        if (c.exists("ctx")) ctx = ParseHex(c["ctx"].get_str());
        if (c.exists("pubkey")) pk = ParseHex(c["pubkey"].get_str());
        if (c.exists("signature")) sig = ParseHex(c["signature"].get_str());
        if (c.exists("sig_xor")) {
            const UniValue& edits = c["sig_xor"];
            for (size_t j = 0; j < edits.size(); ++j) {
                sig.at(edits[j][0].getInt<int>()) ^= static_cast<uint8_t>(edits[j][1].getInt<int>());
            }
        }
        BOOST_CHECK_MESSAGE(!shrincs::Verify(msg, sig, ctx, pk), "accepted: " << c["comment"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(structure_limits)
{
    BOOST_CHECK(shrincs::IsSupportedStructure(shrincs::SHAPE_UNBALANCED, 0));
    BOOST_CHECK(shrincs::IsSupportedStructure(shrincs::SHAPE_UNBALANCED, 255));
    BOOST_CHECK(shrincs::IsSupportedStructure(shrincs::SHAPE_BALANCED, shrincs::BXMSS_MAX_SUPPORTED_DEPTH));
    BOOST_CHECK(!shrincs::IsSupportedStructure(shrincs::SHAPE_BALANCED, shrincs::BXMSS_MAX_SUPPORTED_DEPTH + 1));
    BOOST_CHECK(!shrincs::IsSupportedStructure(2, 4));

    BOOST_CHECK_EQUAL(shrincs::StatefulCapacity(shrincs::SHAPE_UNBALANCED, 0), 0U);
    BOOST_CHECK_EQUAL(shrincs::StatefulCapacity(shrincs::SHAPE_UNBALANCED, 255), 256U);
    BOOST_CHECK_EQUAL(shrincs::StatefulCapacity(shrincs::SHAPE_BALANCED, 5), 32U);
    BOOST_CHECK_EQUAL(shrincs::StatefulCapacity(2, 5), 0U);

    BOOST_CHECK_EQUAL(shrincs::SignatureSize(shrincs::SHAPE_UNBALANCED, 255, 0), shrincs::STATEFUL_SIG_SIZE_MIN);
    BOOST_CHECK_EQUAL(shrincs::SignatureSize(shrincs::SHAPE_UNBALANCED, 255, 1), shrincs::STATEFUL_SIG_SIZE_MIN + 16);
    BOOST_CHECK_EQUAL(shrincs::SignatureSize(shrincs::SHAPE_UNBALANCED, 255, 256), shrincs::STATELESS_SIG_SIZE);
    BOOST_CHECK_EQUAL(shrincs::SignatureSize(shrincs::SHAPE_UNBALANCED, 255, std::nullopt), shrincs::STATELESS_SIG_SIZE);

    const std::vector<uint8_t> seed(shrincs::SEED_SIZE, 7);
    shrincs::SecKey sk;
    shrincs::PubKey pk;
    BOOST_CHECK(!shrincs::KeyGen(seed, 2, 4, sk, pk));
    BOOST_CHECK(!shrincs::KeyGen(seed, shrincs::SHAPE_BALANCED, shrincs::BXMSS_MAX_SUPPORTED_DEPTH + 1, sk, pk));
    BOOST_CHECK(!shrincs::KeyGen(Span{seed}.first(47), shrincs::SHAPE_UNBALANCED, 4, sk, pk));

    BOOST_REQUIRE(shrincs::KeyGen(seed, shrincs::SHAPE_UNBALANCED, 4, sk, pk));
    const std::vector<uint8_t> msg(32, 1);
    BOOST_CHECK(!shrincs::Sign(msg, std::vector<uint8_t>(256), sk, 0).has_value());
    BOOST_CHECK(!shrincs::Sign(msg, {}, sk, std::nullopt, std::vector<uint8_t>(15)).has_value());
    shrincs::SecKey bad{sk};
    bad[shrincs::STRUCTURE_OFFSET] = 2;
    BOOST_CHECK(!shrincs::Sign(msg, {}, bad, 0).has_value());
}

/** Every counter of a small key signs and verifies; the two paths never verify as each other. */
BOOST_AUTO_TEST_CASE(sign_verify_roundtrip_all_states)
{
    std::vector<uint8_t> seed(shrincs::SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i * 5 + 1);
    for (const auto& [shape, depth] : {std::pair<uint8_t, uint8_t>{shrincs::SHAPE_UNBALANCED, 9},
                                       {shrincs::SHAPE_BALANCED, 3}}) {
        shrincs::SecKey sk;
        shrincs::PubKey pk;
        BOOST_REQUIRE(shrincs::KeyGen(seed, shape, depth, sk, pk));
        const uint64_t capacity{shrincs::StatefulCapacity(shape, depth)};
        std::vector<std::vector<uint8_t>> sigs;
        for (uint64_t ctr = 0; ctr < capacity; ++ctr) {
            const std::vector<uint8_t> msg(32, static_cast<uint8_t>(ctr));
            const auto sig = shrincs::Sign(msg, {}, sk, ctr);
            BOOST_REQUIRE(sig.has_value());
            BOOST_CHECK(shrincs::Verify(msg, *sig, {}, pk));
            BOOST_CHECK_EQUAL(sig->size(), shrincs::SignatureSize(shape, depth, ctr));
            BOOST_CHECK_EQUAL(shrincs::StateCounterFromSignature(*sig, shape, depth).value_or(~uint64_t{0}), ctr);
            const std::vector<uint8_t> other(32, static_cast<uint8_t>(ctr + 1));
            BOOST_CHECK(!shrincs::Verify(other, *sig, {}, pk));
            // Signing is deterministic on the stateful path.
            BOOST_CHECK(*shrincs::Sign(msg, {}, sk, ctr) == *sig);
            sigs.push_back(*sig);
        }
        // Past the capacity the stateless path is used.
        const std::vector<uint8_t> msg(32, 0xAB);
        const auto fallback = shrincs::Sign(msg, {}, sk, capacity);
        BOOST_REQUIRE(fallback.has_value());
        BOOST_CHECK_EQUAL(fallback->size(), shrincs::STATELESS_SIG_SIZE);
        BOOST_CHECK(shrincs::Verify(msg, *fallback, {}, pk));
    }
}

BOOST_AUTO_TEST_SUITE_END()
