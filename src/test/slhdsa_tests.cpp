// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <slhdsa/slhdsa128s.h>

#include <crypto/sha256.h>
#include <span.h>
#include <test/data/slhdsa128s_acvp.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <vector>

namespace {
std::string Sha256Hex(Span<const uint8_t> data)
{
    std::array<uint8_t, CSHA256::OUTPUT_SIZE> hash;
    CSHA256().Write(data.data(), data.size()).Finalize(hash.data());
    return HexStr(hash);
}

std::vector<uint8_t> Bytes(const UniValue& value) { return ParseHex(value.get_str()); }

template <size_t N>
std::array<uint8_t, N> FixedBytes(const UniValue& value)
{
    const std::vector<uint8_t> bytes{Bytes(value)};
    BOOST_REQUIRE_EQUAL(bytes.size(), N);
    std::array<uint8_t, N> out;
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

//! The SLH-DSA-SHA2-128s cases of the NIST ACVP vectors for FIPS 205: every KeyGen case, and
//! every SigGen and SigVer case of the pure mode through the external interface. Secret keys and
//! signatures that are only compared are stored as their SHA-256.
UniValue AcvpVectors(const std::string& algorithm) { return read_json(json_tests::slhdsa128s_acvp)[0][algorithm]; }

slhdsa128s::Randomness PublicSeed(const slhdsa128s::SecretKeyBytes& secret_key)
{
    slhdsa128s::Randomness seed;
    std::copy_n(secret_key.begin() + 2 * slhdsa128s::N, slhdsa128s::N, seed.begin());
    return seed;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(slhdsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(acvp_keygen)
{
    const UniValue vectors{AcvpVectors("keygen")};
    BOOST_REQUIRE_EQUAL(vectors.size(), 10U);
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        BOOST_TEST_CONTEXT("tcId " << test["tcId"].getInt<int>())
        {
            slhdsa128s::PublicKey public_key;
            slhdsa128s::SecretKeyBytes secret_key;
            BOOST_REQUIRE(slhdsa128s::KeyGen(Bytes(test["seed"]), public_key, secret_key));
            BOOST_CHECK_EQUAL(HexStr(public_key), test["pk"].get_str());
            BOOST_CHECK_EQUAL(Sha256Hex(secret_key), test["sk_sha256"].get_str());
        }
    }
}

BOOST_AUTO_TEST_CASE(acvp_siggen)
{
    const UniValue vectors{AcvpVectors("siggen")};
    BOOST_REQUIRE_EQUAL(vectors.size(), 14U);
    size_t deterministic{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        BOOST_TEST_CONTEXT("tcId " << test["tcId"].getInt<int>())
        {
            const auto secret_key{FixedBytes<slhdsa128s::SECRET_KEY_SIZE>(test["sk"])};
            const auto randomness{FixedBytes<slhdsa128s::RANDOMNESS_SIZE>(test["rnd"])};
            if (test["deterministic"].get_bool()) {
                ++deterministic;
                BOOST_CHECK(randomness == PublicSeed(secret_key));
            }
            slhdsa128s::Signature signature;
            BOOST_REQUIRE(
                slhdsa128s::Sign(secret_key, Bytes(test["message"]), Bytes(test["context"]), randomness, signature));
            BOOST_CHECK_EQUAL(Sha256Hex(signature), test["sig_sha256"].get_str());
        }
    }
    BOOST_CHECK_EQUAL(deterministic, 7U);
}

BOOST_AUTO_TEST_CASE(acvp_sigver)
{
    const UniValue vectors{AcvpVectors("sigver")};
    BOOST_REQUIRE_EQUAL(vectors.size(), 14U);
    size_t accepted{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        BOOST_TEST_CONTEXT("tcId " << test["tcId"].getInt<int>() << ": " << test["reason"].get_str())
        {
            const bool valid{slhdsa128s::Verify(Bytes(test["pk"]), Bytes(test["message"]), Bytes(test["context"]),
                                                Bytes(test["signature"]))};
            BOOST_CHECK_EQUAL(valid, test["passed"].get_bool());
            if (valid) ++accepted;
        }
    }
    BOOST_CHECK_EQUAL(accepted, 2U);
}

BOOST_AUTO_TEST_CASE(sign_and_verify)
{
    std::vector<uint8_t> seed(slhdsa128s::SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i)
        seed[i] = static_cast<uint8_t>(i);
    slhdsa128s::PublicKey public_key;
    slhdsa128s::SecretKeyBytes secret_key;
    BOOST_REQUIRE(slhdsa128s::KeyGen(seed, public_key, secret_key));
    BOOST_CHECK(std::equal(public_key.begin(), public_key.begin() + slhdsa128s::N, seed.begin() + 2 * slhdsa128s::N));

    // A signature takes most of a second: one, with the longest context, serves every check
    const std::vector<uint8_t> message{1, 2, 3};
    const std::vector<uint8_t> context(slhdsa128s::MAX_CONTEXT_SIZE, 7);
    slhdsa128s::Randomness randomness;
    randomness.fill(0x5a);
    slhdsa128s::Signature signature;
    BOOST_REQUIRE(slhdsa128s::Sign(secret_key, message, context, randomness, signature));
    BOOST_CHECK(slhdsa128s::Verify(public_key, message, context, signature));

    std::vector<uint8_t> other_context{context};
    other_context.back() ^= 1;
    BOOST_CHECK(!slhdsa128s::Verify(public_key, message, other_context, signature));
    BOOST_CHECK(!slhdsa128s::Verify(public_key, message, {}, signature));
    BOOST_CHECK(!slhdsa128s::Verify(public_key, std::vector<uint8_t>{1, 2, 4}, context, signature));
    BOOST_CHECK(!slhdsa128s::Verify(public_key, {}, context, signature));

    seed[0] ^= 1;
    slhdsa128s::PublicKey other_key;
    slhdsa128s::SecretKeyBytes other_secret;
    BOOST_REQUIRE(slhdsa128s::KeyGen(seed, other_key, other_secret));
    BOOST_CHECK(!slhdsa128s::Verify(other_key, message, context, signature));

    for (const size_t pos : {size_t{0}, size_t{slhdsa128s::N}, signature.size() / 2, signature.size() - 1}) {
        for (int bit = 0; bit < 8; bit += 3) {
            auto flipped{signature};
            flipped[pos] ^= static_cast<uint8_t>(1 << bit);
            BOOST_CHECK(!slhdsa128s::Verify(public_key, message, context, flipped));
        }
    }

    // Wrong sizes
    BOOST_CHECK(!slhdsa128s::KeyGen(std::vector<uint8_t>(slhdsa128s::SEED_SIZE - 1), other_key, other_secret));
    BOOST_CHECK(!slhdsa128s::KeyGen(std::vector<uint8_t>(slhdsa128s::SEED_SIZE + 1), other_key, other_secret));
    const Span<const uint8_t> whole{signature};
    std::vector<uint8_t> longer{signature.begin(), signature.end()};
    longer.push_back(0);
    BOOST_CHECK(!slhdsa128s::Verify(public_key, message, context, whole.first(whole.size() - 1)));
    BOOST_CHECK(!slhdsa128s::Verify(public_key, message, context, longer));
    const Span<const uint8_t> key{public_key};
    BOOST_CHECK(!slhdsa128s::Verify(key.first(slhdsa128s::PUBLIC_KEY_SIZE - 1), message, context, signature));
    std::vector<uint8_t> long_key{public_key.begin(), public_key.end()};
    long_key.push_back(0);
    BOOST_CHECK(!slhdsa128s::Verify(long_key, message, context, signature));

    const std::vector<uint8_t> long_context(slhdsa128s::MAX_CONTEXT_SIZE + 1, 7);
    slhdsa128s::Signature refused;
    refused.fill(1);
    BOOST_CHECK(!slhdsa128s::Sign(secret_key, message, long_context, randomness, refused));
    BOOST_CHECK(refused == slhdsa128s::Signature{});
    BOOST_CHECK(!slhdsa128s::Verify(public_key, message, long_context, signature));
}

BOOST_AUTO_TEST_SUITE_END()
