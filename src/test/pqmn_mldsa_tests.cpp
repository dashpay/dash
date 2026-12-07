// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/mldsa.h>

#include <crypto/sha256.h>
#include <test/data/pqattest_mldsa65_acvp.json.h>
#include <test/data/pqmn_mldsa44_acvp.json.h>
#include <test/data/pqmn_mldsa87_acvp.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <string>
#include <vector>

using namespace pqmn;

namespace {
std::string Sha256Hex(Span<const uint8_t> data)
{
    std::array<uint8_t, CSHA256::OUTPUT_SIZE> hash;
    CSHA256().Write(data.data(), data.size()).Finalize(hash.data());
    return HexStr(hash);
}

std::vector<uint8_t> Bytes(const UniValue& value) { return ParseHex(value.get_str()); }

struct LevelVectors {
    MlDsa level;
    UniValue vectors;
};

std::vector<LevelVectors> AllVectors()
{
    return {
        {MlDsa::LEVEL_44, read_json(json_tests::pqmn_mldsa44_acvp)[0]},
        {MlDsa::LEVEL_65, read_json(json_tests::pqattest_mldsa65_acvp)[0]},
        {MlDsa::LEVEL_87, read_json(json_tests::pqmn_mldsa87_acvp)[0]},
    };
}

constexpr std::array ALL_LEVELS{MlDsa::LEVEL_44, MlDsa::LEVEL_65, MlDsa::LEVEL_87};
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqmn_mldsa_tests, BasicTestingSetup)

// FIPS 204 ML-DSA.KeyGen_internal against the NIST ACVP vectors, every parameter set.
BOOST_AUTO_TEST_CASE(acvp_keygen)
{
    for (const auto& [level, all] : AllVectors()) {
        const UniValue& vectors{all["keygen"]};
        BOOST_REQUIRE_EQUAL(vectors.size(), 25U);
        for (size_t i = 0; i < vectors.size(); ++i) {
            const UniValue& test{vectors[i]};
            std::vector<uint8_t> pubkey;
            SecureVector seckey;
            BOOST_REQUIRE(MlDsaKeyGen(level, Bytes(test["seed"]), pubkey, seckey));
            BOOST_CHECK_EQUAL(pubkey.size(), GetMlDsaSizes(level).pubkey);
            BOOST_CHECK_EQUAL(seckey.size(), GetMlDsaSizes(level).seckey);
            BOOST_CHECK_MESSAGE(Sha256Hex(pubkey) == test["pk_sha256"].get_str(),
                                MlDsaName(level) << " tcId " << test["tcId"].getInt<int>());
            BOOST_CHECK_MESSAGE(Sha256Hex(seckey) == test["sk_sha256"].get_str(),
                                MlDsaName(level) << " tcId " << test["tcId"].getInt<int>());
        }
    }
}

// FIPS 204 ML-DSA.Sign (pure, with context) for the deterministic and the hedged variant.
BOOST_AUTO_TEST_CASE(acvp_siggen)
{
    for (const auto& [level, all] : AllVectors()) {
        const UniValue& vectors{all["siggen"]};
        BOOST_REQUIRE_EQUAL(vectors.size(), 12U);
        size_t deterministic{0};
        for (size_t i = 0; i < vectors.size(); ++i) {
            const UniValue& test{vectors[i]};
            if (test["deterministic"].get_bool()) ++deterministic;
            std::vector<uint8_t> sig;
            BOOST_REQUIRE(MlDsaSign(level, Bytes(test["sk"]), Bytes(test["message"]), Bytes(test["context"]),
                                    Bytes(test["rnd"]), sig));
            BOOST_CHECK_EQUAL(sig.size(), GetMlDsaSizes(level).sig);
            BOOST_CHECK_MESSAGE(Sha256Hex(sig) == test["sig_sha256"].get_str(),
                                MlDsaName(level) << " tcId " << test["tcId"].getInt<int>());
        }
        BOOST_CHECK_EQUAL(deterministic, 6U);
    }
}

// FIPS 204 ML-DSA.Verify, including the ACVP modified-signature and modified-message cases.
BOOST_AUTO_TEST_CASE(acvp_sigver)
{
    for (const auto& [level, all] : AllVectors()) {
        const UniValue& vectors{all["sigver"]};
        BOOST_REQUIRE_EQUAL(vectors.size(), 15U);
        size_t accepted{0};
        for (size_t i = 0; i < vectors.size(); ++i) {
            const UniValue& test{vectors[i]};
            const bool valid{MlDsaVerify(level, Bytes(test["pk"]), Bytes(test["message"]), Bytes(test["context"]),
                                         Bytes(test["signature"]))};
            BOOST_CHECK_MESSAGE(valid == test["passed"].get_bool(), MlDsaName(level)
                                                                        << " tcId " << test["tcId"].getInt<int>()
                                                                        << ": " << test["reason"].get_str());
            if (valid) ++accepted;
        }
        BOOST_CHECK(accepted > 0 && accepted < vectors.size());
    }
}

BOOST_AUTO_TEST_CASE(sign_verify_and_malformed_input)
{
    const std::vector<uint8_t> seed(MLDSA_SEED_SIZE, 0x42);
    const std::vector<uint8_t> zero_rnd(MLDSA_RND_SIZE, 0);
    const std::vector<uint8_t> other_rnd(MLDSA_RND_SIZE, 1);
    const std::vector<uint8_t> msg{1, 2, 3};
    const std::vector<uint8_t> context{'c', 't', 'x'};

    for (const MlDsa level : ALL_LEVELS) {
        std::vector<uint8_t> pubkey;
        SecureVector seckey;
        BOOST_REQUIRE(MlDsaKeyGen(level, seed, pubkey, seckey));

        std::vector<uint8_t> sig;
        BOOST_REQUIRE(MlDsaSign(level, seckey, msg, context, zero_rnd, sig));
        BOOST_CHECK(MlDsaVerify(level, pubkey, msg, context, sig));

        // Deterministic for fixed rnd; another rnd gives a different, equally valid signature.
        std::vector<uint8_t> again;
        BOOST_REQUIRE(MlDsaSign(level, seckey, msg, context, zero_rnd, again));
        BOOST_CHECK(sig == again);
        std::vector<uint8_t> other;
        BOOST_REQUIRE(MlDsaSign(level, seckey, msg, context, other_rnd, other));
        BOOST_CHECK(sig != other);
        BOOST_CHECK(MlDsaVerify(level, pubkey, msg, context, other));

        // The node's own randomness: two signatures of one message differ and both verify.
        std::vector<uint8_t> hedged_a, hedged_b;
        BOOST_REQUIRE(MlDsaSignHedged(level, seckey, msg, context, hedged_a));
        BOOST_REQUIRE(MlDsaSignHedged(level, seckey, msg, context, hedged_b));
        BOOST_CHECK(hedged_a != hedged_b);
        BOOST_CHECK(MlDsaVerify(level, pubkey, msg, context, hedged_a));
        BOOST_CHECK(MlDsaVerify(level, pubkey, msg, context, hedged_b));

        // The context string is part of what is signed.
        BOOST_CHECK(!MlDsaVerify(level, pubkey, msg, std::vector<uint8_t>{'c', 't', 'y'}, sig));
        BOOST_CHECK(!MlDsaVerify(level, pubkey, msg, {}, sig));
        BOOST_CHECK(!MlDsaVerify(level, pubkey, std::vector<uint8_t>{1, 2, 4}, context, sig));

        // Every single-bit change at four positions of the signature is rejected.
        for (const size_t pos : {size_t{0}, size_t{1}, sig.size() / 2, sig.size() - 1}) {
            for (int bit = 0; bit < 8; ++bit) {
                auto bad{sig};
                bad[pos] ^= static_cast<uint8_t>(1 << bit);
                BOOST_CHECK(!MlDsaVerify(level, pubkey, msg, context, bad));
            }
        }

        // Wrong sizes are failures, not crashes.
        auto short_sig{sig};
        short_sig.pop_back();
        BOOST_CHECK(!MlDsaVerify(level, pubkey, msg, context, short_sig));
        auto long_sig{sig};
        long_sig.push_back(0);
        BOOST_CHECK(!MlDsaVerify(level, pubkey, msg, context, long_sig));
        BOOST_CHECK(!MlDsaVerify(level, pubkey, msg, context, {}));
        auto short_key{pubkey};
        short_key.pop_back();
        BOOST_CHECK(!MlDsaVerify(level, short_key, msg, context, sig));
        BOOST_CHECK(!MlDsaVerify(level, {}, msg, context, sig));
        const std::vector<uint8_t> long_context(MLDSA_MAX_CONTEXT_SIZE + 1, 0);
        BOOST_CHECK(!MlDsaVerify(level, pubkey, msg, long_context, sig));
        std::vector<uint8_t> unused;
        BOOST_CHECK(!MlDsaSign(level, seckey, msg, long_context, zero_rnd, unused));
        BOOST_CHECK(!MlDsaSign(level, Span<const uint8_t>{seckey}.first(seckey.size() - 1), msg, context, zero_rnd, unused));
        BOOST_CHECK(!MlDsaSign(level, seckey, msg, context, Span<const uint8_t>{zero_rnd}.first(31), unused));
        std::vector<uint8_t> no_pubkey;
        SecureVector no_seckey;
        BOOST_CHECK(!MlDsaKeyGen(level, Span<const uint8_t>{seed}.first(31), no_pubkey, no_seckey));
        BOOST_CHECK(no_pubkey.empty());

        // A key or a signature of one parameter set is nothing to another.
        for (const MlDsa other_level : ALL_LEVELS) {
            if (other_level == level) continue;
            BOOST_CHECK(!MlDsaVerify(other_level, pubkey, msg, context, sig));
        }
    }

    // An id that names no parameter set
    BOOST_CHECK(!IsValidMlDsa(0));
    BOOST_CHECK(!IsValidMlDsa(2));
    BOOST_CHECK(!IsValidMlDsa(5));
    std::vector<uint8_t> pubkey;
    SecureVector seckey;
    BOOST_CHECK(!MlDsaKeyGen(static_cast<MlDsa>(2), seed, pubkey, seckey));
    BOOST_CHECK(!MlDsaVerify(static_cast<MlDsa>(2), pubkey, msg, context, {}));
}

BOOST_AUTO_TEST_SUITE_END()
