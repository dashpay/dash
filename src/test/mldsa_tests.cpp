// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <mldsa/mldsa65.h>

#include <crypto/sha256.h>
#include <span.h>
#include <test/data/mldsa65_acvp.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <initializer_list>
#include <optional>
#include <stddef.h>
#include <stdint.h>
#include <utility>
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

//! The ML-DSA-65 cases of the NIST ACVP vectors for FIPS 204: every KeyGen case, and every
//! SigGen and SigVer case of the pure mode through the external interface. Keys and
//! signatures that are only compared are stored as their SHA-256.
UniValue AcvpVectors(const std::string& algorithm) { return read_json(json_tests::mldsa65_acvp)[0][algorithm]; }
} // namespace

BOOST_FIXTURE_TEST_SUITE(mldsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(acvp_keygen)
{
    const UniValue vectors{AcvpVectors("keygen")};
    BOOST_REQUIRE_EQUAL(vectors.size(), 25U);
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        BOOST_TEST_CONTEXT("tcId " << test["tcId"].getInt<int>())
        {
            const std::vector<uint8_t> seed{Bytes(test["seed"])};
            mldsa65::PublicKey public_key;
            mldsa65::SecretKeyBytes secret_key;
            BOOST_REQUIRE(mldsa65::KeyGen(seed, public_key, secret_key));
            BOOST_CHECK_EQUAL(Sha256Hex(public_key), test["pk_sha256"].get_str());
            BOOST_CHECK_EQUAL(Sha256Hex(secret_key), test["sk_sha256"].get_str());

            const auto key{mldsa65::SecretKey::FromSeed(seed)};
            BOOST_REQUIRE(key);
            BOOST_CHECK(key->GetPublicKey() == public_key);
        }
    }
}

BOOST_AUTO_TEST_CASE(acvp_siggen)
{
    const UniValue vectors{AcvpVectors("siggen")};
    BOOST_REQUIRE_EQUAL(vectors.size(), 30U);
    size_t deterministic{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        BOOST_TEST_CONTEXT("tcId " << test["tcId"].getInt<int>())
        {
            const auto randomness{FixedBytes<mldsa65::RANDOMNESS_SIZE>(test["rnd"])};
            if (test["deterministic"].get_bool()) {
                ++deterministic;
                BOOST_CHECK(randomness == mldsa65::Randomness{});
            }
            mldsa65::Signature signature;
            BOOST_REQUIRE(mldsa65::Sign(FixedBytes<mldsa65::SECRET_KEY_SIZE>(test["sk"]), Bytes(test["message"]),
                                        Bytes(test["context"]), randomness, signature));
            BOOST_CHECK_EQUAL(Sha256Hex(signature), test["sig_sha256"].get_str());
        }
    }
    BOOST_CHECK_EQUAL(deterministic, 15U);
}

BOOST_AUTO_TEST_CASE(acvp_sigver)
{
    const UniValue vectors{AcvpVectors("sigver")};
    BOOST_REQUIRE_EQUAL(vectors.size(), 15U);
    size_t accepted{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        BOOST_TEST_CONTEXT("tcId " << test["tcId"].getInt<int>() << ": " << test["reason"].get_str())
        {
            const bool valid{mldsa65::Verify(Bytes(test["pk"]), Bytes(test["message"]), Bytes(test["context"]),
                                             Bytes(test["signature"]))};
            BOOST_CHECK_EQUAL(valid, test["passed"].get_bool());
            if (valid) ++accepted;
        }
    }
    BOOST_CHECK_EQUAL(accepted, 3U);
}

BOOST_AUTO_TEST_CASE(sign_hedged_and_verify)
{
    const std::vector<uint8_t> seed(mldsa65::SEED_SIZE, 0x42);
    const std::vector<uint8_t> message{1, 2, 3};
    const std::vector<uint8_t> context{'c', 't', 'x'};

    const auto key{mldsa65::SecretKey::FromSeed(seed)};
    BOOST_REQUIRE(key);
    const mldsa65::PublicKey& public_key{key->GetPublicKey()};

    const auto signature{key->Sign(message, context)};
    const auto second{key->Sign(message, context)};
    BOOST_REQUIRE(signature && second);
    BOOST_CHECK(*signature != *second);
    BOOST_CHECK(mldsa65::Verify(public_key, message, context, *signature));
    BOOST_CHECK(mldsa65::Verify(public_key, message, context, *second));

    BOOST_CHECK(!mldsa65::Verify(public_key, message, std::vector<uint8_t>{'c', 't', 'y'}, *signature));
    BOOST_CHECK(!mldsa65::Verify(public_key, message, {}, *signature));
    BOOST_CHECK(!mldsa65::Verify(public_key, std::vector<uint8_t>{1, 2, 4}, context, *signature));
    BOOST_CHECK(!mldsa65::Verify(public_key, {}, context, *signature));

    const auto other_key{mldsa65::SecretKey::FromSeed(std::vector<uint8_t>(mldsa65::SEED_SIZE, 0x43))};
    BOOST_REQUIRE(other_key);
    BOOST_CHECK(!mldsa65::Verify(other_key->GetPublicKey(), message, context, *signature));

    for (const size_t pos : {size_t{0}, size_t{1}, signature->size() / 2, signature->size() - 1}) {
        for (int bit = 0; bit < 8; ++bit) {
            auto flipped{*signature};
            flipped[pos] ^= static_cast<uint8_t>(1 << bit);
            BOOST_CHECK(!mldsa65::Verify(public_key, message, context, flipped));
        }
    }

    const auto empty{key->Sign({}, {})};
    BOOST_REQUIRE(empty);
    BOOST_CHECK(mldsa65::Verify(public_key, {}, {}, *empty));
    BOOST_CHECK(!mldsa65::Verify(public_key, {}, context, *empty));

    const std::vector<uint8_t> longest_context(mldsa65::MAX_CONTEXT_SIZE, 0x07);
    const auto with_longest_context{key->Sign(message, longest_context)};
    BOOST_REQUIRE(with_longest_context);
    BOOST_CHECK(mldsa65::Verify(public_key, message, longest_context, *with_longest_context));

    auto moved_from{mldsa65::SecretKey::FromSeed(seed)};
    BOOST_REQUIRE(moved_from);
    const mldsa65::SecretKey moved_to{std::move(*moved_from)};
    const auto from_moved_to{moved_to.Sign(message, context)};
    BOOST_REQUIRE(from_moved_to);
    BOOST_CHECK(mldsa65::Verify(public_key, message, context, *from_moved_to));
    BOOST_CHECK(!moved_from->Sign(message, context)); // NOLINT(bugprone-use-after-move)
}

BOOST_AUTO_TEST_CASE(wrong_sizes_fail)
{
    const std::vector<uint8_t> seed(mldsa65::SEED_SIZE, 0x42);
    const std::vector<uint8_t> message{1, 2, 3};
    const std::vector<uint8_t> context{'c', 't', 'x'};
    const std::vector<uint8_t> too_long_context(mldsa65::MAX_CONTEXT_SIZE + 1, 0x07);

    const auto key{mldsa65::SecretKey::FromSeed(seed)};
    BOOST_REQUIRE(key);
    const auto signature{key->Sign(message, context)};
    BOOST_REQUIRE(signature);
    const std::vector<uint8_t> public_key{key->GetPublicKey().begin(), key->GetPublicKey().end()};
    const std::vector<uint8_t> sig{signature->begin(), signature->end()};
    BOOST_REQUIRE(mldsa65::Verify(public_key, message, context, sig));

    BOOST_CHECK(!mldsa65::SecretKey::FromSeed(Span{seed}.first(mldsa65::SEED_SIZE - 1)));
    BOOST_CHECK(!mldsa65::SecretKey::FromSeed(std::vector<uint8_t>(mldsa65::SEED_SIZE + 1, 0x42)));
    BOOST_CHECK(!mldsa65::SecretKey::FromSeed({}));

    BOOST_CHECK(!key->Sign(message, too_long_context));
    BOOST_CHECK(!mldsa65::Verify(public_key, message, too_long_context, sig));

    BOOST_CHECK(!mldsa65::Verify(Span{public_key}.first(public_key.size() - 1), message, context, sig));
    BOOST_CHECK(!mldsa65::Verify({}, message, context, sig));
    BOOST_CHECK(!mldsa65::Verify(public_key, message, context, Span{sig}.first(sig.size() - 1)));
    BOOST_CHECK(!mldsa65::Verify(public_key, message, context, {}));
    auto longer_public_key{public_key};
    longer_public_key.push_back(0);
    BOOST_CHECK(!mldsa65::Verify(longer_public_key, message, context, sig));
    auto longer_sig{sig};
    longer_sig.push_back(0);
    BOOST_CHECK(!mldsa65::Verify(public_key, message, context, longer_sig));
}

BOOST_AUTO_TEST_SUITE_END()
