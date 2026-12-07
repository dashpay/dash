// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256.h>
#include <pqsig/pqsig.h>
#include <test/data/pqsig_slhdsa_acvp.json.h>
#include <test/util/sanitizer.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <slh_dsa.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace {
UniValue ReadDoc()
{
    UniValue doc;
    BOOST_REQUIRE(doc.read(json_tests::pqsig_slhdsa_acvp) && doc.isObject());
    return doc;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqsig_slhdsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(parameter_sizes)
{
    BOOST_CHECK_EQUAL(slh_pk_sz(&slh_dsa_sha2_128s), pqsig::SLHDSA_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(slh_sk_sz(&slh_dsa_sha2_128s), pqsig::SLHDSA_SECKEY_SIZE);
    BOOST_CHECK_EQUAL(slh_sig_sz(&slh_dsa_sha2_128s), pqsig::SLHDSA_SIG_SIZE);
}

BOOST_AUTO_TEST_CASE(acvp_keygen)
{
    const UniValue doc = ReadDoc();
    const UniValue& cases = doc["keygen"];
    BOOST_REQUIRE_EQUAL(cases.size(), 10U);
    for (size_t i = 0; i < cases.size(); ++i) {
        const UniValue& c = cases[i];
        std::vector<uint8_t> seed = ParseHex(c["sk_seed"].get_str());
        const auto prf = ParseHex(c["sk_prf"].get_str());
        const auto pk_seed = ParseHex(c["pk_seed"].get_str());
        seed.insert(seed.end(), prf.begin(), prf.end());
        seed.insert(seed.end(), pk_seed.begin(), pk_seed.end());
        pqsig::SlhDsaSecKey sk;
        pqsig::SlhDsaPubKey pk;
        BOOST_REQUIRE(pqsig::SlhDsaKeyGen(seed, sk, pk));
        BOOST_CHECK_EQUAL(ToUpper(HexStr(sk)), c["sk"].get_str());
        BOOST_CHECK_EQUAL(ToUpper(HexStr(pk)), c["pk"].get_str());
    }
    pqsig::SlhDsaSecKey sk;
    pqsig::SlhDsaPubKey pk;
    BOOST_CHECK(!pqsig::SlhDsaKeyGen(std::vector<uint8_t>(47), sk, pk));
}

BOOST_AUTO_TEST_CASE(acvp_siggen)
{
    const UniValue doc = ReadDoc();
    const UniValue& cases = doc["siggen"];
    BOOST_REQUIRE_EQUAL(cases.size(), 28U);
    // (a signing takes seconds under a sanitizer: there, one case of each kind)
    std::set<std::tuple<std::string, bool, bool>> kinds_seen;
    for (size_t i = 0; i < cases.size(); ++i) {
        const UniValue& c = cases[i];
        if (UNDER_SANITIZER &&
            !kinds_seen.emplace(c["interface"].get_str(), c["addrnd"].isNull(), c["context"].isNull() || c["context"].get_str().empty()).second) {
            continue;
        }
        const auto sk = ParseHex(c["sk"].get_str());
        const auto msg = ParseHex(c["message"].get_str());
        const auto addrnd = c["addrnd"].isNull() ? std::vector<uint8_t>{} : ParseHex(c["addrnd"].get_str());
        const uint8_t* rnd{addrnd.empty() ? nullptr : addrnd.data()};
        BOOST_REQUIRE_EQUAL(sk.size(), pqsig::SLHDSA_SECKEY_SIZE);

        std::vector<uint8_t> sig(pqsig::SLHDSA_SIG_SIZE);
        size_t written;
        if (c["interface"].get_str() == "internal") {
            written = slh_sign_internal(sig.data(), msg.data(), msg.size(), sk.data(), rnd, &slh_dsa_sha2_128s);
        } else {
            const auto ctx = ParseHex(c["context"].get_str());
            written = slh_sign(sig.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), sk.data(), rnd,
                               &slh_dsa_sha2_128s);
            if (ctx.empty()) {
                pqsig::SlhDsaSecKey key;
                std::copy(sk.begin(), sk.end(), key.begin());
                std::vector<uint8_t> wrapped;
                BOOST_REQUIRE(pqsig::SlhDsaSign(msg, key, addrnd, wrapped));
                BOOST_CHECK(wrapped == sig);
            }
        }
        BOOST_REQUIRE_EQUAL(written, pqsig::SLHDSA_SIG_SIZE);
        uint8_t digest[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(sig.data(), sig.size()).Finalize(digest);
        BOOST_CHECK_MESSAGE(HexStr(digest) == c["signature_sha256"].get_str(), "ACVP sigGen tcId " << c["tc"].getInt<int>());
    }
}

BOOST_AUTO_TEST_CASE(acvp_sigver)
{
    const UniValue doc = ReadDoc();
    const UniValue& cases = doc["sigver"];
    BOOST_REQUIRE_EQUAL(cases.size(), 28U);
    size_t accepted{0};
    for (size_t i = 0; i < cases.size(); ++i) {
        const UniValue& c = cases[i];
        const auto pk = ParseHex(c["pk"].get_str());
        const auto msg = ParseHex(c["message"].get_str());
        const auto sig = ParseHex(c["signature"].get_str());
        const bool expected{c["passed"].get_bool()};
        bool ok;
        if (c["interface"].get_str() == "internal") {
            ok = slh_verify_internal(msg.data(), msg.size(), sig.data(), sig.size(), pk.data(), &slh_dsa_sha2_128s) == 1;
        } else {
            const auto ctx = ParseHex(c["context"].get_str());
            ok = slh_verify(msg.data(), msg.size(), sig.data(), sig.size(), ctx.data(), ctx.size(), pk.data(),
                            &slh_dsa_sha2_128s) == 1;
            if (ctx.empty()) BOOST_CHECK_EQUAL(pqsig::SlhDsaVerify(msg, sig, pk), expected);
        }
        BOOST_CHECK_MESSAGE(ok == expected, "ACVP sigVer tcId " << c["tc"].getInt<int>() << ": " << c["reason"].get_str());
        accepted += ok;
    }
    BOOST_CHECK_EQUAL(accepted, 4U);
}

/** The wrapper signs with an empty context, the hedged variant verifies, and malformed inputs are refused. */
BOOST_AUTO_TEST_CASE(wrapper_roundtrip_and_malformed)
{
    std::vector<uint8_t> seed(pqsig::SLHDSA_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i);
    pqsig::SlhDsaSecKey sk;
    pqsig::SlhDsaPubKey pk;
    BOOST_REQUIRE(pqsig::SlhDsaKeyGen(seed, sk, pk));

    const std::vector<uint8_t> msg(32, 0x42);
    std::vector<uint8_t> det, hedged;
    BOOST_REQUIRE(pqsig::SlhDsaSign(msg, sk, {}, det));
    BOOST_REQUIRE(pqsig::SlhDsaSign(msg, sk, std::vector<uint8_t>(16, 9), hedged));
    BOOST_CHECK(det != hedged);
    BOOST_CHECK(pqsig::SlhDsaVerify(msg, det, pk));
    BOOST_CHECK(pqsig::SlhDsaVerify(msg, hedged, pk));
    BOOST_CHECK(!pqsig::SlhDsaSign(msg, sk, std::vector<uint8_t>(15), hedged));

    BOOST_CHECK(!pqsig::SlhDsaVerify(std::vector<uint8_t>(32, 0x43), det, pk));
    BOOST_CHECK(!pqsig::SlhDsaVerify(msg, Span{det}.first(det.size() - 1), pk));
    std::vector<uint8_t> longer{det};
    longer.push_back(0);
    BOOST_CHECK(!pqsig::SlhDsaVerify(msg, longer, pk));
    BOOST_CHECK(!pqsig::SlhDsaVerify(msg, det, Span{pk}.first(31)));
    BOOST_CHECK(!pqsig::SlhDsaVerify(msg, {}, pk));
    for (const size_t pos : {size_t{0}, size_t{16}, size_t{3000}, det.size() - 1}) {
        std::vector<uint8_t> bad{det};
        bad[pos] ^= 0x80;
        BOOST_CHECK(!pqsig::SlhDsaVerify(msg, bad, pk));
    }
    pqsig::SlhDsaPubKey other{pk};
    other[31] ^= 1;
    BOOST_CHECK(!pqsig::SlhDsaVerify(msg, det, other));
}

BOOST_AUTO_TEST_SUITE_END()
