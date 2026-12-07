// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/pqsig.h>

#include <crypto/sha256.h>
#include <test/data/pqsig_mldsa44_acvp.json.h>
#include <test/data/pqsig_mldsa65_acvp.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <string>
#include <tuple>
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

template <typename Key>
Key FixedBytes(const UniValue& value)
{
    const std::vector<uint8_t> bytes{Bytes(value)};
    Key key;
    BOOST_REQUIRE_EQUAL(bytes.size(), key.size());
    std::copy(bytes.begin(), bytes.end(), key.begin());
    return key;
}

//! The two parameter sets of post-quantum outputs, and how many of their ACVP cases sign
struct MlDsa44 {
    using SecKey = pqsig::MlDsa44SecKey;
    using PubKey = pqsig::MlDsa44PubKey;
    static constexpr uint8_t KEY_TYPE{pqsig::KEY_TYPE_MLDSA44};
    static constexpr size_t SEED_SIZE{pqsig::MLDSA44_SEED_SIZE}, RND_SIZE{pqsig::MLDSA44_RND_SIZE}, SIG_SIZE{pqsig::MLDSA44_SIG_SIZE};
    static constexpr size_t SIGGEN{14}, DETERMINISTIC{7};
    static UniValue Acvp() { return read_json(json_tests::pqsig_mldsa44_acvp)[0]; }
    template <typename... Args> static bool KeyGen(Args&&... args) { return pqsig::MlDsa44KeyGen(std::forward<Args>(args)...); }
    template <typename... Args> static bool Sign(Args&&... args) { return pqsig::MlDsa44Sign(std::forward<Args>(args)...); }
    template <typename... Args> static bool Verify(Args&&... args) { return pqsig::MlDsa44Verify(std::forward<Args>(args)...); }
};

struct MlDsa65 {
    using SecKey = pqsig::MlDsa65SecKey;
    using PubKey = pqsig::MlDsa65PubKey;
    static constexpr uint8_t KEY_TYPE{pqsig::KEY_TYPE_MLDSA65};
    static constexpr size_t SEED_SIZE{pqsig::MLDSA65_SEED_SIZE}, RND_SIZE{pqsig::MLDSA65_RND_SIZE}, SIG_SIZE{pqsig::MLDSA65_SIG_SIZE};
    static constexpr size_t SIGGEN{13}, DETERMINISTIC{6};
    static UniValue Acvp() { return read_json(json_tests::pqsig_mldsa65_acvp)[0]; }
    template <typename... Args> static bool KeyGen(Args&&... args) { return pqsig::MlDsa65KeyGen(std::forward<Args>(args)...); }
    template <typename... Args> static bool Sign(Args&&... args) { return pqsig::MlDsa65Sign(std::forward<Args>(args)...); }
    template <typename... Args> static bool Verify(Args&&... args) { return pqsig::MlDsa65Verify(std::forward<Args>(args)...); }
};

// FIPS 204 ML-DSA.KeyGen_internal against the NIST ACVP vectors
template <typename Set>
void CheckAcvpKeyGen()
{
    const UniValue vectors{Set::Acvp()["keygen"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 25U);
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        typename Set::SecKey seckey;
        typename Set::PubKey pubkey;
        BOOST_REQUIRE(Set::KeyGen(Bytes(test["seed"]), seckey, pubkey));
        BOOST_CHECK_MESSAGE(Sha256Hex(pubkey) == test["pk_sha256"].get_str(), "tcId " << test["tcId"].getInt<int>());
        BOOST_CHECK_MESSAGE(Sha256Hex(seckey) == test["sk_sha256"].get_str(), "tcId " << test["tcId"].getInt<int>());
    }
}

// FIPS 204 ML-DSA.Sign (pure), the deterministic and the hedged variant, with a context and,
// as post-quantum outputs sign, with none
template <typename Set>
void CheckAcvpSigGen()
{
    const UniValue vectors{Set::Acvp()["siggen"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), Set::SIGGEN);
    size_t deterministic{0}, without_context{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        if (test["deterministic"].get_bool()) ++deterministic;
        const std::vector<uint8_t> context{Bytes(test["context"])};
        const auto seckey{FixedBytes<typename Set::SecKey>(test["sk"])};
        std::vector<uint8_t> sig;
        BOOST_REQUIRE(Set::Sign(Bytes(test["message"]), seckey, Bytes(test["rnd"]), sig, context));
        BOOST_CHECK_EQUAL(sig.size(), Set::SIG_SIZE);
        BOOST_CHECK_MESSAGE(Sha256Hex(sig) == test["sig_sha256"].get_str(), "tcId " << test["tcId"].getInt<int>());
        if (context.empty()) {
            // The default of the argument is the empty context
            ++without_context;
            std::vector<uint8_t> by_default;
            BOOST_REQUIRE(Set::Sign(Bytes(test["message"]), seckey, Bytes(test["rnd"]), by_default));
            BOOST_CHECK(by_default == sig);
        }
    }
    BOOST_CHECK_EQUAL(deterministic, Set::DETERMINISTIC);
    BOOST_CHECK_EQUAL(without_context, 2U);
}

// FIPS 204 ML-DSA.Verify, with the ACVP cases of a modified signature, message and key
template <typename Set>
void CheckAcvpSigVer()
{
    const UniValue vectors{Set::Acvp()["sigver"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 15U);
    size_t accepted{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        const bool valid{Set::Verify(Bytes(test["message"]), Bytes(test["signature"]), Bytes(test["pk"]), Bytes(test["context"]))};
        BOOST_CHECK_MESSAGE(valid == test["passed"].get_bool(), "tcId " << test["tcId"].getInt<int>() << ": " << test["reason"].get_str());
        if (valid) ++accepted;
    }
    BOOST_CHECK(accepted > 0 && accepted < vectors.size());
}

template <typename Set>
void CheckSignVerifyAndMalformedInput()
{
    const std::vector<uint8_t> seed(Set::SEED_SIZE, 0x42);
    const std::vector<uint8_t> zero_rnd(Set::RND_SIZE, 0);
    const std::vector<uint8_t> other_rnd(Set::RND_SIZE, 1);
    const std::vector<uint8_t> msg(32, 0x5a);
    typename Set::SecKey seckey;
    typename Set::PubKey pubkey;
    BOOST_REQUIRE(Set::KeyGen(seed, seckey, pubkey));
    BOOST_CHECK(!Set::KeyGen(Span{seed}.first(31), seckey, pubkey));

    std::vector<uint8_t> sig;
    BOOST_REQUIRE(Set::Sign(msg, seckey, zero_rnd, sig));
    BOOST_CHECK_EQUAL(sig.size(), Set::SIG_SIZE);
    BOOST_CHECK(Set::Verify(msg, sig, pubkey));

    // The same for the same randomness; other randomness gives another signature that is as valid
    std::vector<uint8_t> again;
    BOOST_REQUIRE(Set::Sign(msg, seckey, zero_rnd, again));
    BOOST_CHECK(sig == again);
    std::vector<uint8_t> hedged;
    BOOST_REQUIRE(Set::Sign(msg, seckey, other_rnd, hedged));
    BOOST_CHECK(sig != hedged);
    BOOST_CHECK(Set::Verify(msg, hedged, pubkey));
    BOOST_CHECK(!Set::Sign(msg, seckey, Span{zero_rnd}.first(16), again));

    // The context is part of what is signed, and so is every bit of the message
    const std::vector<uint8_t> context{'c', 't', 'x'};
    BOOST_CHECK(!Set::Verify(msg, sig, pubkey, context));
    std::vector<uint8_t> other_msg{msg};
    other_msg[31] ^= 1;
    BOOST_CHECK(!Set::Verify(other_msg, sig, pubkey));

    // A change of one bit of the signature is a signature that fails
    for (const size_t pos : {size_t{0}, size_t{1}, sig.size() / 2, sig.size() - 1}) {
        for (int bit = 0; bit < 8; ++bit) {
            auto bad{sig};
            bad[pos] ^= static_cast<uint8_t>(1 << bit);
            BOOST_CHECK(!Set::Verify(msg, bad, pubkey));
        }
    }

    // A wrong size is a failure, not a crash
    auto short_sig{sig};
    short_sig.pop_back();
    BOOST_CHECK(!Set::Verify(msg, short_sig, pubkey));
    auto long_sig{sig};
    long_sig.push_back(0);
    BOOST_CHECK(!Set::Verify(msg, long_sig, pubkey));
    BOOST_CHECK(!Set::Verify(msg, Span<const uint8_t>{}, pubkey));
    BOOST_CHECK(!Set::Verify(msg, sig, Span{pubkey}.first(pubkey.size() - 1)));
    BOOST_CHECK(!Set::Verify(msg, sig, Span<const uint8_t>{}));
    BOOST_CHECK(!Set::Verify(msg, sig, pubkey, std::vector<uint8_t>(256, 0)));

    // SignTyped signs as post-quantum outputs verify: with an empty context
    const std::vector<uint8_t> random(pqsig::SIGN_RANDOM_SIZE, 7);
    std::vector<uint8_t> typed_sig;
    BOOST_REQUIRE(pqsig::SignTyped(Set::KEY_TYPE, seckey, std::nullopt, random, msg, typed_sig));
    BOOST_CHECK(Set::Verify(msg, typed_sig, pubkey));
    // All 32 bytes reach the scheme as its rnd: the signature is the one it makes with them
    std::array<uint8_t, Set::RND_SIZE> rnd;
    rnd.fill(7);
    std::vector<uint8_t> direct_sig;
    BOOST_REQUIRE(Set::Sign(msg, seckey, rnd, direct_sig));
    BOOST_CHECK(typed_sig == direct_sig);
    rnd[31] = 8;
    BOOST_REQUIRE(Set::Sign(msg, seckey, rnd, direct_sig));
    BOOST_CHECK(typed_sig != direct_sig);
    BOOST_CHECK(!pqsig::SignTyped(Set::KEY_TYPE, seckey, std::nullopt, Span{random}.first(16), msg, typed_sig));
    BOOST_CHECK(!pqsig::SignTyped(Set::KEY_TYPE, Span{seckey}.first(100), std::nullopt, random, msg, typed_sig));
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqsig_mldsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(acvp_keygen)
{
    CheckAcvpKeyGen<MlDsa44>();
    CheckAcvpKeyGen<MlDsa65>();
}

BOOST_AUTO_TEST_CASE(acvp_siggen)
{
    CheckAcvpSigGen<MlDsa44>();
    CheckAcvpSigGen<MlDsa65>();
}

BOOST_AUTO_TEST_CASE(acvp_sigver)
{
    CheckAcvpSigVer<MlDsa44>();
    CheckAcvpSigVer<MlDsa65>();
}

BOOST_AUTO_TEST_CASE(sign_verify_and_malformed_input)
{
    CheckSignVerifyAndMalformedInput<MlDsa44>();
    CheckSignVerifyAndMalformedInput<MlDsa65>();
}

// Made outside this tree (FIPS 204's signing with the check of the size of z left out; key
// and message are those of the test below): see the vectors of the DIP.
const char* const Z_AT_THE_BOUND{
    "a96a6808bb52f12e36d4c3888713ac81fd558ec9272a7474634c12bd764ece42888e1a8e23ddec9caf1aca7a3fbe88165279b2d1af275b"
    "cd779516a5bb13154fc7069ba4d8199745d0a6338cad64b737e17429b93496d48699823e9014e54a2f2d59d71ec6eb13fa099ae9929379"
    "e97dd1b12a88f3c29a0f275fcafe96be3a9954197974ffc4547d434761a4acd01b4803c7d4af40a7e1abe78b4364c6bf2260f86b81f952"
    "ce2a365853973b5733e5d946c93eb08a0ccb3fbebe609e7fe0f5b90022878e5632771833485706ad82c26ec96e38957e21af44c2652a3a"
    "dfd04f826b9a1195c404943b7687eae4cbe9f3e3ee6e2e6de89eabe40aec09c7612711dc027be75aaacc4d17c7a5b2a9be414f1c5d2269"
    "07176f8032d43869cd8a0c44aec6bf9a6755babf75ba90bf286abcb136d17fb8b60e250cb08c74d19ffc0437ab43c2f7d4949b90653467"
    "d6c28222c05a3470f3a46cb6c5a1c3c47382ee42dc9a0fa31f87eb72bc1ce5d72b20fabf1605c254779510cf5522f4aa919d1b0ceed61e"
    "53b0300797c44dd535871b31645bb3f4a47dfa8a9f194b2dcc55514d5a8fa17b7172bbb179302f361716cb147808994bbb20c73cbc961d"
    "a594796b30b908f7cbd32bab8a0c698c53a573babf5c73addfc7efc8fab9c5c70d29f7a51a37b60328a3d6a7f00ea2582940ecc923c1b1"
    "32da461b4395e4dcf3bff710b1b840e0e1719f04ddc987389cc8384e5cac9c8655707e7e79fa8911317cb56b4b1304e6263033a0d48481"
    "a6ce963170dd150073deaf1d39df24b3f42df4be0f770ef30ceed4a9b9c5a226cb06b06593b61aa1b1327087e041a2d8347585d3bf6226"
    "c66d725e118c94f57658e23f0e1ad88cef7423719a3a44fb2f5123c48d03788dbe9c4cceb917dbb622429d67dcd9f3bd7dfe1cba02627e"
    "7e0cdc1c1dfd3bd0638a596edf8574bcd7932c780b60333e54a20a7015d1a4efdaaa0fb894be6ace14a307998a44f00c45b18424460f31"
    "bab4e90d383aca6fa7702f2f6f47255b26012cd305b3eeebfdfce394078851ef4664f13a2c27111797c1923c37cd1a7f068a64727b8a62"
    "526067c846c82a64ec697d9e5fbcdae7621ed9f2de3e42971ebeae6e5af6ec3596f7923d7d8d5dabfca1faf0ccb9cbe8add3b4be635246"
    "8aea898e144c692a6c803c1c66ebeab0b8f33a1931734623dafac1a022dbfb2a2a98cc0f89eca3328eb58d3d3c65a9d1b4007126c87be3"
    "43ebab021e7da3f8086e6bfc5d0b8956588a3523c97f6fda5651df291bf9f680a9f70da503a4cd3ceb7144cd0c36a02019ad5cb36195f5"
    "0733978dc1bec27c7cf5b1c1d7446912865cb3103cb60d3b045b65eff59757bdbb200de35c1bcd71d8f610800567e0edab41bcede78154"
    "010b113cabb7885da41345ae30946b34cb635a042fe26878002faaf9b4ca7d34fad62261672fcd5c5912c36f3876a1e662e84a7508f4a5"
    "bafbd1ecf36683c5ef6f4bba9b527768f8594604548c6293404c3df547a03b7c31a8bdd47aec173d48a9d24f63679b05b78da78c8b8f5b"
    "f32b9f7e8f58e38cc1a83deb8cbf6faec3250b7cc6a77bd0ddccef6f154adc022d659c16abc79a23200a95669d0fede4d287ae58b70d4a"
    "960b8ed972a373f4b6f69a14e4a7b504607074fd719514a655162a8d5f0b176f5a8e6b3ed4489253114ede0e84327771fba84b5c6b517b"
    "63564fbb35db63b4f265d396393660f8c327d1ac59b0473346484fe56b44c5fe142609993c306376ca789cee851143363cca9c3f4a0677"
    "cf3d6c329df08611cd82af0c547094983fb6875e1b27a4c4f1f469a754fd21ef501e286e9a29c1ea55a0619535f926eab5bbb640a2bd25"
    "1c63fdc9352e58965241c3e80ff202b790d60cf95a5b808e1580d6f4227c79332b6833d4b1df9a49dce84888309943345d7eeca5d9cb3d"
    "f652254e9f91fae319947ab5866dba960d7a6f0375f1339842e686a759ea76bc9637b61d32ee4a0e19df82eff60a211cf8358b961a9d2e"
    "456a4ac76bcee3f17a7bdd2ae3337e1da964123db4e37ca20f00fdf25dd3a6276b23f205b6cb513ac7a15ba2641908007a242b47076271"
    "488ad87cf9418dee843d3e8c89fefbd66e8112a7af5a13263edff98f6cd38271484d6705259a7d3f98d7b8f6d9f519a8d26ac9541799f5"
    "7d96f6063dd3fc154a80c8788fe9fc857083c737a606bfbeb27219af4287bed4875caee34de332a223d1ee4b52715b0da0b2eb039f925c"
    "612051fbe9fdaf467ebe23ca0109aeb72d0b258b88c7ce21c54c077abbaa060da7b48166291f01f80699edfabcbc45a6369db201bb5215"
    "2bfea3721ee3e45e565bab11e9415414fd6247cdfbf8f9f50dae98967950fb40632a5d1ab958ca74da05f6d87d7fd2874ca7289b1f442a"
    "d2d3812e37b33771d1cadb4dd80b996b1654409285854a0a70b7b37ca27523a3a8bbd78deb57687338a584b337d6dbf630b600cfd3b26f"
    "8d6bcfc375b44aea9638d010434b6f82517f08ecb43812bfd6d386e92c67c4d1cf89fbe2010d5a43d5ab9b0f33573ca3e32bd59272134a"
    "91661be741f5131a39f6c279e875dcbad44c87e6aa1f7313e891a06f861e39c24dfa144e006c5ea623e62b38d8e2eb3a6fb8422e17e6bc"
    "a4d36afac7d8649f1a405fd8eb4eb0325e785e34d7c61df60f1d776905301120de78aa133c9998efa236b2c8326a7c3ff9e82a261f3bed"
    "8317d45a39e1312f5e5b41e1c4aacce6b1c6f50db62065c521a6c6be8f7948522c311931291f29a2f023296f5e2ddec2766b8ba98f6e22"
    "48ef6c09f9c39ef2fc0b8c2fdd86103696727436aabbf5018687ac4b57d677f23f96e12810487964ebec8e73f2eadb006d46bd8040d81c"
    "8ceb3967971b9f8e5069ca654cf5b485a93c49a01e705fd00c59ca5da3dc68408151316e270e6edc5e29b401cc1b45a14d1856760191eb"
    "0e395d7e7bcdb2144c2ec53e99e34d25b91432f5d670eaa91f62a5303bce00c89e81944a2bc6f3f030522afa752a9cf12cdeb863e8c8f0"
    "a528c6e9d6772ca2cd8bccee9ac1ea5a748af57eb1ef96f7bd39fadc0a7d9c3c33cc76582b973a52c5cb84748b40f2886d11c4c5349a4b"
    "9684f82966e41a8ea139691992ec912d9cf0e3696bb131a526bce48e7529dfff75c054f1dbcda131d429ac0c41de670eb8f4d25315d1ce"
    "6fdd87cbc9b6849af7cb8d979a2c435a86c13d9c4f2e9def9d9cbc52cc976af72b446b200f4818b593e24b9435ba0bbea315f7c60ce16e"
    "25d59c2c9a6262fcbf705644ab3e47751d5a6c15cfdc08bbeabb0e3b414b656989939699a5b9bfc2c8dde0e321244f5167686e6f7e82ab"
    "aec9eaef030a0b0c191d28364a535b5c78929baaf61f2244a1a4aad0d3db0000000000000000000000000000000000000000001221323b"};
const char* const Z_ABOVE_THE_BOUND{
    "1e3dd76ea4e85fb3657c521cceb9cf42a2ad6b4a004c53e1519619cee09407f763caa1d07a4aab335f9ea9aa053cd2a3fd468b51dbbffe"
    "7ec8089106f48f7d65987272a84935c04489e2ce8b193f4e5230d388c24843f2369ad9c7ab85070f17551b64b13a82925fda1cd4ab1489"
    "81e736e6c5f5d3014fad85f346715c691b61793713790fe03b5b489084abc5903465f1f28b23055d5a9f50260c6e0b58e1edafcd9dc0bd"
    "a596413341bbcd15196db3c9186af9ffa9990d8c519573b4fd2d7520fa7b26f5c2abd15718e122ffa21116fb1394b7064d2cd5e303d666"
    "977708d26ec79a907dedec2360fd934c802dffb8924d1f182534588467cf7f52afcd2cee0dea2650444cb32fdcb945e3ba84bd44039bfd"
    "2d6dbaa6e984ffb64773e43de594e747fc40821c03fa25304b1345978c1da74207a78b2d26075a913c7dff72e5b636ca20aebf376fc0ae"
    "94f3d8821a6239c172c9d5ba33db9d0719a45754b7946b9365e8aee7b12a8988fdd299180fa9b5e4779bb0b58d76f0159b61d634797a04"
    "51fc9a7f46ce017ca2f06c276b3bb7fbc520922754d3ca807277e601545ea0e28514d683a313c38bb27c2d554544fb72f23d2869627be4"
    "a89453c88361f8391704c47731c1735d7659e7e43bd6a535060d75f720316b2e06b94cb6628c65c40306ec88d0212fe2a82aa40a0a1b7b"
    "4a3e18daffba0c71389a4d147942140c09f0c2843f0c8695b9de2f369b37a7e0d1a513ac3ed84ea881642167df58063f6ec15fe88004d1"
    "c7d4d5655f09a907ccf6d70430ad0dff892f0935c7e4750a2d6e8581b7c48c5fbc7225875e5437ac34d7e382bbc5cbc7a8961e334f01e7"
    "c8d8c1c4d6cab21620373407d86207e0501c0b3a2dbad313732f2de7d6a61ff287304f2e542c74d760d3ad5cd18443e68a37d465caae79"
    "147a59eb45495454e7ccf283a5c977f8d770db3c39e66929a9ccfb710f60cd64a227f3b3ed3525f15434839802d63768162d8227ea939b"
    "2c0c13d9fd41be1ec63eef73cab3135e9ddc7eba478c9d4047a8d65258abd52bb69da929ee851e890aa97dbf5a3682e7c22a8c0513ce44"
    "32ee7bd853bd0402cbd2ffe383c003b140fc2a8090722fa8dcadfc266e14a73038adcd7162fffde930a58bacf2d69b5a48806bcd48369f"
    "f70a8f036e52a9c2129512068d6e9e7e46eddfae228d3c927c14e8d9766719810c9cefdf323b04ab75414e723491784ae3a83d43739813"
    "cc6f7cbcd27165804dfce7fcbe2d4e2e1678c1761b39b572fd2880c3df947082ce070e82917263d187da5163af007d9f123966ec2d8b19"
    "d582bd31b677c287bd3588d321aa8611c87ad0f8499bbd8594eee507115494c6770aec862f4973b1f862b2433330d314b203cc538d3ed2"
    "16b1acb65d7523b3c418f8092a167d14ac8c35e96e8b6bd002abfe77b5577ae4923fc3da11ed65886e6ccb808a61acad7489a5fbdcb30f"
    "ed1a1c6d6c33d0c1cf2b61cba66d69870be86f44234611306b28b69f66feb6c7f199db2acaee3c61a15570502ae31686f9ca448a28a2f2"
    "829b7e62b9a26f84fd29fa89284e14dce25ce6e844f24feed341ae47af0d964b9f2d3f8449523a138b3ad646759e19378b8c3762e32f26"
    "5766a2243d4d253e534a6c182de52cbb3a9c69b6dd877c503fdeaf44a1d195d9bb10e54f2dce217d501955b669ea6aa81c3b44f6692e95"
    "5fcfffe16b22a69013fcc668b99b5ad9b61c1a1e80cd4374daca4e55845f6f1e57f616afe2e7a7593e355b5e97049053dd80c0bbad8ef1"
    "96477d099dbcad701fba70150d53cca4c17e4c21ce05c0495c0301d6a8edc4d6a83a4bff92515af4d46e9caa59f13db29655a67b990c32"
    "4e3c8bb02c89b8a7f6e09a8fbc4ed8b2d029e7e334ca9343ed4e77303540394b875e61dff4f7875b5ce3fc8895f1e7cad3c8b18853b932"
    "17a05992ae93ed69026e11d747156df98dc03d8fde0d98b676351f232eea65103bd66b758fd9ff3f32ca32391a4851685cc7342b0935d0"
    "7ed96517303bd6cb1a7192d32a4d47a275cd1d17202c7e2b1a98a7599df1892bd40f83f4ab2da29cb63a92f286bb2ea1e74861330feeda"
    "fc40f1592584dcc296a6fe87dc76debadf639ced6349c2e5ced6a07b5ed386ec5cd9358e7af7d0f7637e8e09426f8b78d675164942a6b7"
    "335c4f3299b0da80a24422e20d80793c69ef2fa86c4f18aac7ca327de120d2feed6f97edb9b1d567cb45a69f0c2bb73db54f16b93a726f"
    "1c8a34978a71a0a2e05a38d77120d63ffa1d4671e55cd6e4c0d9407e5773916218f3cb046cf4d1aab25363e3390678768564f453ee05ca"
    "dea87bbee727b726d19001bde4c0909993eed0516bc405a6e4a31a58909b7f88dd3518011d7e76daf5c104ef3d559a258305f3e5f14c49"
    "4c101c278722dd9f48765fe2974b22eda0a11a114318b6369c95b30a256366aabc18c75108b251579f832486a1e51963380ea7d71dc21e"
    "2246079bed09c31d26a7f7d0ddd6d0a652a28a12aa1ff47c7776cc3f3bbc1237703477f4f6ee3fad15e7185376295abd70e8f58bbc9a28"
    "55f606b0f9fc778ee32895e7fb95d027e062cdf93e168437e52cbe841910310eedfde2e76f4cc0fc3680bd78f2c0c124a110440cb6381d"
    "4617eb816b3b3f78aac413f9ca03c5350597ee8758d81e943be1d14f35be696dbf3f605c3b8102ad88dda58473031faa9fe94da32da9a1"
    "158703caa4b531e8b4b010e1e2c523d85622e26b190524950b0fae69542e6064b172cd92e314631502c9eefffa19935656d564dafdbc2c"
    "44c40bcba15775a470cc8a0014a55a0832ae5da05632d6a6975c5028bbd3cfd7e64e8d2d969389826077c169cdc10dd6c7779b2fca25bf"
    "bdc0c561fb09d6eb56e0712da76e995ace753e6784b6c95b4c1bdc2d5acbded269fdaaecc1ce7cd78869ae488bae97ecf8096e0b77b61c"
    "eb82f6b3689e090a18c462b660b03f2e0c234c16868560ba5ce356ec76489f37df86fd7fe7df274d3f50ca59c6e339b0f2a7458e5c0815"
    "ed2915e97d9f871d5092e30ff7ae03283b70715627a71c652693a90ff1218044d8b208e0887a602002a14f417f754a58d884e983acadc4"
    "e3e99db8552de3ca2a32cdf23fcf3028d70852ddbae821f5bdec8a1c7231f411683ed19fb16e8d984e066e5102fde38668f5e77188d2b8"
    "c31b91deef9c2c419d401d242cc9f2139f3bbe1e98b1c0424fd2c2533838755765afae4b170b2cc1805b0eaecca93ccfb4e25b29ee214c"
    "dbf7a543d036b8f23b9ad2524936195307bf3c72ed02603097120510132640484a68a8bbbcdafafe010f1b33373b637b7e88909b9fbdd6"
    "e80f1324475e8297afb3bbc2c304112833373a3d4349515d6377819eb3b4b8b9d00000000000000000000000000000000000000e1e2a3e"};

BOOST_AUTO_TEST_CASE(signatures_that_only_a_loose_decoder_takes)
{
    // A signature is its challenge (32 bytes), the response z (4 polynomials of 576 bytes) and
    // the hint: 80 index bytes, then for each of the 4 polynomials the count of indices up to
    // and with it. FIPS 204 reads the hint strictly: the indices of a polynomial go up, the
    // index bytes that are not used are zero, and the counts do not go down or past 80. A
    // verifier that reads it loosely takes the first two of the signatures below for the
    // valid one they were made from, and a chain with both verifiers splits at such a spend.
    constexpr size_t Z_OFFSET{32};
    constexpr size_t HINT_OFFSET{32 + 4 * 576};
    constexpr size_t OMEGA{80};
    BOOST_REQUIRE_EQUAL(HINT_OFFSET + OMEGA + 4, pqsig::MLDSA44_SIG_SIZE);

    std::vector<uint8_t> seed(pqsig::MLDSA44_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i);
    const std::vector<uint8_t> zero_rnd(pqsig::MLDSA44_RND_SIZE, 0);
    pqsig::MlDsa44SecKey seckey;
    pqsig::MlDsa44PubKey pubkey;
    BOOST_REQUIRE(pqsig::MlDsa44KeyGen(seed, seckey, pubkey));

    // The first message, counting up its first byte, whose signature has two indices in its
    // first polynomial and an index byte to spare
    std::vector<uint8_t> msg(32, 0x5a);
    std::vector<uint8_t> sig;
    for (int first = 0; first < 256; ++first) {
        msg[0] = static_cast<uint8_t>(first);
        BOOST_REQUIRE(pqsig::MlDsa44Sign(msg, seckey, zero_rnd, sig));
        if (sig[HINT_OFFSET + OMEGA] >= 2 && sig[HINT_OFFSET + OMEGA + 3] < OMEGA) break;
    }
    const size_t in_first{sig[HINT_OFFSET + OMEGA]};
    const size_t total{sig[HINT_OFFSET + OMEGA + 3]};
    BOOST_REQUIRE(in_first >= 2 && total < OMEGA);
    BOOST_REQUIRE(pqsig::MlDsa44Verify(msg, sig, pubkey));
    const auto sha{[](const std::vector<uint8_t>& data) {
        uint256 out;
        CSHA256().Write(data.data(), data.size()).Finalize(out.begin());
        return HexStr(out);
    }};
    BOOST_CHECK_EQUAL(HexStr(Span{msg}.first(1)), "00");
    BOOST_CHECK_EQUAL(sha({pubkey.begin(), pubkey.end()}), "9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46");
    BOOST_CHECK_EQUAL(sha(sig), "a0e2b64c775000360d1e66bf441150d62edc77d8f0fdbda11db263861e9470f8");

    const auto refused{[&](const std::vector<uint8_t>& changed, const std::string& expected_sha) {
        BOOST_CHECK(changed != sig);
        BOOST_CHECK(!pqsig::MlDsa44Verify(msg, changed, pubkey));
        BOOST_CHECK_EQUAL(sha(changed), expected_sha);
    }};
    // 1. Two indices of the first polynomial change places: the same hint, read loosely
    {
        auto changed{sig};
        std::swap(changed[HINT_OFFSET], changed[HINT_OFFSET + 1]);
        refused(changed, "502792406974c63e15fb595395667c30b5ed274cd0bc5a734c78eaf39e41dc6c");
    }
    // 2. An index byte that is not used is not zero
    {
        auto changed{sig};
        BOOST_REQUIRE_EQUAL(changed[HINT_OFFSET + total], 0);
        changed[HINT_OFFSET + total] = 1;
        refused(changed, "c71d8d31e44a1a4058ecc140c3d5e2f29166cd70bd7b7adf85d492e38402bf00");
    }
    // 3. More indices than a signature may have
    {
        auto changed{sig};
        changed[HINT_OFFSET + OMEGA + 3] = OMEGA + 1;
        refused(changed, "ecf9407d78e565b24270e919be2bbc63350cbcded70b978042145ba5f99d49a3");
    }
    // 4. A count that goes down
    {
        auto changed{sig};
        changed[HINT_OFFSET + OMEGA + 1] = static_cast<uint8_t>(in_first - 1);
        refused(changed, "b21976a4d1b58fa5d5965926a0944915150bb3236962a2865c22a08063e335d2");
    }
    // 5. A coefficient of z written as its bound. No verifier takes this one, whatever it asks
    // of z: the response no longer answers the challenge. It is here for the decoding alone.
    {
        auto changed{sig};
        constexpr uint32_t AT_THE_BOUND{(1U << 18) - 78};
        changed[Z_OFFSET] = AT_THE_BOUND & 0xff;
        changed[Z_OFFSET + 1] = (AT_THE_BOUND >> 8) & 0xff;
        changed[Z_OFFSET + 2] = static_cast<uint8_t>((changed[Z_OFFSET + 2] & ~0x03) | (AT_THE_BOUND >> 16));
        refused(changed, "a418745c94d7b33c1aab12412323259b9f21896fef580fdb384b1f2e45fc01ad");
    }
    // 6 and 7. What only the holder of the key can make: signatures of the same message by the
    // same key that are right in everything but the size of z, made by signing without the
    // step that throws such a z away. The largest coefficient of the first is the bound
    // itself, 2^17 - 78, and a verifier that asks for "at most" where FIPS 204 asks for
    // "below" takes it; that of the second is above it, and a verifier that does not ask
    // takes both. A chain with such a verifier and this one splits when the holder spends.
    const auto largest_of_z{[&](const std::vector<uint8_t>& signature) {
        int largest{0};
        for (size_t coefficient = 0; coefficient < 4 * 256; ++coefficient) {
            const size_t bit{coefficient * 18};
            uint32_t written{0};
            for (size_t byte = 0; byte < 4 && Z_OFFSET + bit / 8 + byte < HINT_OFFSET; ++byte) written |= uint32_t{signature[Z_OFFSET + bit / 8 + byte]} << (8 * byte);
            const int value{(1 << 17) - static_cast<int>((written >> (bit % 8)) & 0x3ffff)};
            largest = std::max(largest, std::abs(value));
        }
        return largest;
    }};
    BOOST_CHECK_LT(largest_of_z(sig), (1 << 17) - 78);
    for (const auto& [hex, expected_sha, largest] : {std::tuple{Z_AT_THE_BOUND, "ce54925dedff8cae02a5da16c65b2c0472d77aed3d836e7fd0afb3a2e3bc9990", 130994},
                                                     std::tuple{Z_ABOVE_THE_BOUND, "745468cab11aaf1c4628c3227b8a100fc81211e5715e352c54b284307d990b79", 131026}}) {
        const std::vector<uint8_t> made{ParseHex(hex)};
        BOOST_REQUIRE_EQUAL(made.size(), pqsig::MLDSA44_SIG_SIZE);
        BOOST_CHECK_EQUAL(largest_of_z(made), largest);
        refused(made, expected_sha);
    }
}

// The same strict reading of the hint for ML-DSA-65: a challenge of 48 bytes, 5 polynomials of
// 640 bytes for z, 55 index bytes and the counts of 6 polynomials
BOOST_AUTO_TEST_CASE(the_hint_of_an_ml_dsa_65_signature_is_read_strictly)
{
    constexpr size_t HINT_OFFSET{48 + 5 * 640};
    constexpr size_t OMEGA{55};
    constexpr size_t K{6};
    BOOST_REQUIRE_EQUAL(HINT_OFFSET + OMEGA + K, pqsig::MLDSA65_SIG_SIZE);

    std::vector<uint8_t> seed(pqsig::MLDSA65_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i);
    const std::vector<uint8_t> zero_rnd(pqsig::MLDSA65_RND_SIZE, 0);
    pqsig::MlDsa65SecKey seckey;
    pqsig::MlDsa65PubKey pubkey;
    BOOST_REQUIRE(pqsig::MlDsa65KeyGen(seed, seckey, pubkey));

    std::vector<uint8_t> msg(32, 0x5a);
    std::vector<uint8_t> sig;
    for (int first = 0; first < 256; ++first) {
        msg[0] = static_cast<uint8_t>(first);
        BOOST_REQUIRE(pqsig::MlDsa65Sign(msg, seckey, zero_rnd, sig));
        if (sig[HINT_OFFSET + OMEGA] >= 2 && sig[HINT_OFFSET + OMEGA + K - 1] < OMEGA) break;
    }
    const size_t in_first{sig[HINT_OFFSET + OMEGA]};
    const size_t total{sig[HINT_OFFSET + OMEGA + K - 1]};
    BOOST_REQUIRE(in_first >= 2 && total < OMEGA);
    BOOST_REQUIRE(pqsig::MlDsa65Verify(msg, sig, pubkey));

    std::vector<std::vector<uint8_t>> changes(4, sig);
    // Two indices of the first polynomial change places
    std::swap(changes[0][HINT_OFFSET], changes[0][HINT_OFFSET + 1]);
    // An index byte that is not used is not zero
    BOOST_REQUIRE_EQUAL(changes[1][HINT_OFFSET + total], 0);
    changes[1][HINT_OFFSET + total] = 1;
    // More indices than a signature may have
    changes[2][HINT_OFFSET + OMEGA + K - 1] = OMEGA + 1;
    // A count that goes down
    changes[3][HINT_OFFSET + OMEGA + 1] = static_cast<uint8_t>(in_first - 1);
    for (size_t i = 0; i < changes.size(); ++i) {
        BOOST_CHECK(changes[i] != sig);
        BOOST_CHECK_MESSAGE(!pqsig::MlDsa65Verify(msg, changes[i], pubkey), "change " << i);
    }
}

BOOST_AUTO_TEST_SUITE_END()
