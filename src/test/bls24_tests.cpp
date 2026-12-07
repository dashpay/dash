// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/bls24.h>

#include <bls/bls.h>
#include <bls/bls_batchverifier.h>
#include <bls/bls_ies.h>
#include <bls/bls_worker.h>
#include <bls24/fr.h>
#include <crypto/sha256.h>
#include <random.h>
#include <streams.h>
#include <test/data/bls24_vectors.json.h>
#include <test/util/json.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <pthread.h>

#include <algorithm>
#include <array>
#include <functional>
#include <set>
#include <thread>
#include <vector>

namespace {
using Secret = std::array<uint8_t, bls24::SCALAR_SIZE>;
using SigBytes = std::array<uint8_t, bls24::G1_SIZE>;
using KeyBytes = std::array<uint8_t, bls24::G2_SIZE>;

Secret RandomSecret(FastRandomContext& rng)
{
    Secret secret;
    do {
        rng.fillrand(MakeWritableByteSpan(secret));
        // The group order has 409 bits
        secret[0] &= 0x01;
    } while (!bls24::IsSecretScalar(secret.data()));
    return secret;
}

//! What the reference's known answers prove possession over: SHA-256("dash bls24 test m_pop")
uint256 TestMPop()
{
    uint256 out;
    CSHA256().Write(UCharCast("dash bls24 test m_pop"), 21).Finalize(out.begin());
    return out;
}

SigBytes Encoded(const bls24::G1& point)
{
    SigBytes bytes;
    point.Encode(bytes.data());
    return bytes;
}

KeyBytes Encoded(const bls24::G2& point)
{
    KeyBytes bytes;
    point.Encode(bytes.data());
    return bytes;
}

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
constexpr bool SANITIZED{true};
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
constexpr bool SANITIZED{true};
#else
constexpr bool SANITIZED{false};
#endif
#else
constexpr bool SANITIZED{false};
#endif

//! The stack of a thread that is not the first on the hosts that give it the least. The
//! instrumentation of a sanitizer makes every frame larger, so such a build gets more.
constexpr size_t SMALL_STACK{(SANITIZED ? 4 : 1) * 512 * 1024};

struct SmallStackWork {
    std::function<bool()> run;
    bool ok{false};
};

void* RunSmallStackWork(void* arg)
{
    auto& work{*static_cast<SmallStackWork*>(arg)};
    work.ok = work.run();
    return nullptr;
}

uint256 Id(uint32_t n)
{
    // As Dash builds the id of a quorum member: a hash, read as a number
    return (HashWriter{} << n).GetHash();
}

struct Quorum {
    std::vector<Secret> coefficients;
    std::vector<bls24::G2> verification_vector;
    std::vector<uint256> ids;
    std::vector<Secret> shares;

    Quorum(FastRandomContext& rng, size_t size, size_t threshold)
    {
        for (size_t i{0}; i < threshold; i++) {
            coefficients.push_back(RandomSecret(rng));
            verification_vector.push_back(bls24::PublicKeyOf(coefficients.back().data()));
        }
        std::vector<const uint8_t*> pointers;
        pointers.reserve(coefficients.size());
        for (const Secret& coefficient : coefficients) {
            pointers.push_back(coefficient.data());
        }
        for (size_t i{0}; i < size; i++) {
            ids.push_back(Id(i));
            BOOST_REQUIRE(bls24::SecretKeyShare(shares.emplace_back().data(), pointers, ids.back()));
        }
    }

    const bls24::G2& PublicKey() const { return verification_vector.front(); }

    bls24::G2 PublicKeyShare(size_t member) const
    {
        std::vector<const bls24::G2*> pointers;
        pointers.reserve(verification_vector.size());
        for (const bls24::G2& coefficient : verification_vector) {
            pointers.push_back(&coefficient);
        }
        bls24::G2 share;
        BOOST_REQUIRE(bls24::PublicKeyShare(share, pointers, ids[member]));
        return share;
    }
};

//! Recovers from the shares of the given members and checks the result against the quorum key.
void CheckRecovery(const Quorum& quorum, const std::vector<size_t>& signers, const uint256& hash, bool expect_valid)
{
    std::vector<bls24::G1> shares;
    std::vector<uint256> ids;
    for (const size_t member : signers) {
        shares.push_back(bls24::Sign(quorum.shares[member].data(), hash));
        ids.push_back(quorum.ids[member]);
    }
    std::vector<const bls24::G1*> pointers;
    pointers.reserve(shares.size());
    for (const bls24::G1& share : shares) {
        pointers.push_back(&share);
    }
    bls24::G1 recovered;
    BOOST_REQUIRE(bls24::Recover(recovered, pointers, ids));
    BOOST_CHECK_EQUAL(bls24::Verify(quorum.PublicKey(), hash, recovered), expect_valid);
    if (expect_valid) {
        // The signature is unique: it is the one the whole secret would have made
        BOOST_CHECK(recovered == bls24::Sign(quorum.coefficients.front().data(), hash));
    }
}

void CheckQuorumShape(size_t size, size_t threshold, size_t shares_to_verify)
{
    FastRandomContext rng{uint256{static_cast<uint8_t>(size)}};
    const Quorum quorum{rng, size, threshold};
    const uint256 hash{rng.rand256()};

    // A member's signature share verifies under its public key share
    for (size_t i{0}; i < shares_to_verify; i++) {
        const size_t member{rng.randrange(size)};
        const bls24::G2 pk_share{quorum.PublicKeyShare(member)};
        BOOST_CHECK(pk_share == bls24::PublicKeyOf(quorum.shares[member].data()));
        BOOST_CHECK(bls24::Verify(pk_share, hash, bls24::Sign(quorum.shares[member].data(), hash)));
    }

    std::vector<size_t> members(size);
    for (size_t i{0}; i < size; i++) members[i] = i;
    std::shuffle(members.begin(), members.end(), rng);

    // Any threshold of members recovers the quorum's signature, and so does a different one
    CheckRecovery(quorum, {members.begin(), members.begin() + threshold}, hash, true);
    CheckRecovery(quorum, {members.end() - threshold, members.end()}, hash, true);
    // One share short of the threshold recovers something else
    CheckRecovery(quorum, {members.begin(), members.begin() + threshold - 1}, hash, false);
}

// Known answers from src/bls24/reference/reference.py, an implementation of the curve, of RFC 9380's
// hash_to_curve and of the encodings that shares no code with RELIC or with src/bls24.
struct HashToCurveVector {
    const char* message;
    bool pop_domain;
    const char* point;
};

const HashToCurveVector HASH_TO_CURVE_VECTORS[]{
    {
        "",
        false,
        "b28cdc400607002713723d959fb2ad9ac18448540d605d2e02ffe96e6e2f9be8a2cc3a1f999b117a7fbd2bd7fe2ba3cb"
        "2df4a387769759b0866ee27539a69a1f",
    },
    {
        "",
        true,
        "8b4f99a63732a525605c1aeeef1f09157206912d6b053b6fbe54c79ed3f0c92834441620132a4abfc60058d786193ea2"
        "5f6ec087c542ef138f116f304332300f",
    },
    {
        "616263",
        false,
        "8bc5fc5b07e7f33ae394bc34a39748353e7c9d282b6b7a823f77ac2e86549c9d65a72bc23f7c32e45408d66f15f4e98b"
        "99c4d7a1809f9946e2e7b7d9cdd08054",
    },
    {
        "616263",
        true,
        "8d4996d94b2e1f432933e690af24f939c2fd24bb099d697684aed71f8fd545f37f7d35d47c54d2e49469fbb548518193"
        "b3165c7b924d9c378954bc3e29179a40",
    },
    {
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        false,
        "934eb6ac09dd4a5f53e7c22c375b86f82cdc2516cabfd89518536195f6102715de9b438b7f42235f0b53f8703d13fa33"
        "6ff93f312acdca32ae7bb5ea1f883b22",
    },
    {
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        true,
        "81e30951511502a670767b96c24dce51b0e2e5eb40ab8a20fb932592fb6f2a7f8f8b17db2c39da03842ba56172308593"
        "3b0b978bc85dd3e82dd8af71b6086193",
    },
    {
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        false,
        "8089ccd231780cc77402f775473325cae137cc9fb857275175633bbf165b247a37a5c3c6bbfd030f99f91805052de0c6"
        "bc93afb980245033ef8bb6581791cd6f",
    },
    {
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        true,
        "9313244b84fd34305773753e976bbf7c5ef42adb62238dc891629b34c87cf84f154a1e39451b60715f77c07a0de7b68d"
        "c08134a2069897ff4b44632c82b970b9",
    },
    {
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "6161616161616161",
        false,
        "ad5dc034528f399e2348db7ddbf66b843a7301eb95611af349747b655da0d8803de4550ce68fc1d5ddc56edd3f20cb6b"
        "4bfd9ac751829bec64510427a08b76d7",
    },
    {
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "6161616161616161",
        true,
        "b291a93a00c58b3fd0403a0e63843fd62f786590765e4527afdafcc1b52fcd05fd49a92d7aa6c5df643d0ac1b8cb3df2"
        "ad4dc8410dde4aeaf2af56cee9b852c8",
    },
};

struct KeyVector {
    const char* secret;
    const char* public_key;
    const char* message_hash;
    const char* signature;
    const char* possession;
};

const KeyVector KEY_VECTORS[]{
    {
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000001",
        "aeff036115647bc93867f07af4b118021e1a6f14b13133571643b1066e1528811644e97e22cc6b9da44b6bba7d573230"
        "e4744d30aa22dd5c826606f4770590b2122dbc587bbf831b166c137a1d87a5b3236f3a14022bbf90ca7ed890d3fd516e"
        "5b5196c7cbb4d77f10ceb26e17a6c9b6bb259bdb5dccf3a5c4bd8cda65154e7511382fdd19d128c8c8c5cee368ef3897"
        "d40035d21bc430b57262479dc3ea06277c7680ace462dc3780e9140845d431e550106f15748785d7796a1063cff2ca7f"
        "0927879267500f31e123685dfe56521992d6d0eede96f7efa385466503c9ac6bb88ba1fa43b53e8b98e9e7834feb83e1"
        "854ef3dc869fc9d41939ff7a1a3b90bb",
        "9f648f5d813a2e9a7b6dc583745e9f3807abda5c244fb5d08f2bc3f01265a62a",
        "91e28804c2ebe0526337db423c922fc1640205975ec5dabf1d3060c19f3a0dbfff4bb837e6e26f116f022c6cc0890e45"
        "70b25c96837c0b777e688380e6b4a85c",
        "aafbf5a3cd2fe32e289f071e79ec3350ae31771f79fae17a2c90e8c89169de6ba2b454d779debd0f617a0fa0b462f2bb"
        "8bfbd33139341e3006cf3c1d977ea9b6",
    },
    {
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000002",
        "801e22ffbc2a0b8ff2730c9fb270478a10fb72d318b902dff000d15180e9dbc225c335fe765cd2c30d2f030a88307507"
        "87caf9b5803c943dc15a617dc9b0cd7005d4610c38570afdac7021b49efe298271ab7d6b990241aa7145c3bcee27395f"
        "e35d59cf156df880fbf59f171b203bc1c6a319891e8204a24553e1bb8d35ac3400b6a4af688ba0f47b91a562d840a649"
        "a986e64d510373cfc574a31615607cd25564b3fe8cbc89fe2c2ff3eb2c3113e1a6931d4d5866fc6fc3a396ae7e26607c"
        "03460e5d16846ca302ac2c5f6d144aafebea2ec1d31d2b2c1f6f1cba510374ee3c0d0c4c3fedfa96a8653292c577c414"
        "ca6d01c494424bdc28a177d619ed4921",
        "e7827fb319218c003ecb205296027022034fe43768dd96fb13eca7defa8f44af",
        "86e31cfbdcd15dd70b00ef9c32ab4fd7261232df3efad5a7dd181c2785e1cac05863a3a5ecc878d5c305f9ed51e170a8"
        "37a744f4d79a07df7935e344232d7246",
        "90219039ea5eb7f9d184ec7493b8c5018b90135c21054277e0ba61a8225f1ea94fc1e05554478a1286c13d4b477cc285"
        "f9892e4754536b2a5c220c3d8985e0ee",
    },
    {
        "0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998"
        "457fe000",
        "8eff036115647bc93867f07af4b118021e1a6f14b13133571643b1066e1528811644e97e22cc6b9da44b6bba7d573230"
        "e4744d30aa22dd5c826606f4770590b2122dbc587bbf831b166c137a1d87a5b3236f3a14022bbf90ca7ed890d3fd516e"
        "5b5196c7cbb4d77f10ceb26e17a6c9b6bb259bdb5dccf3a5c4bd8cda65154e7511382fdd19d128c8c8c5cee368ef3897"
        "d40035d21bc430b57262479dc3ea06277c7680ace462dc3780e9140845d431e550106f15748785d7796a1063cff2ca7f"
        "0927879267500f31e123685dfe56521992d6d0eede96f7efa385466503c9ac6bb88ba1fa43b53e8b98e9e7834feb83e1"
        "854ef3dc869fc9d41939ff7a1a3b90bb",
        "1d7011af453e61dbdb19bc8561012c1826fa5e1e1213021a34def7a5ad004309",
        "8a9c771ac649bbf676af1ae84a364b44989470d14c5be90d9ecbfee3b8fc35f8379975847ba878825cb2f9372823d3ac"
        "d3281b80d6538c5b5dfdadbd85fc009a",
        "8afbf5a3cd2fe32e289f071e79ec3350ae31771f79fae17a2c90e8c89169de6ba2b454d779debd0f617a0fa0b462f2bb"
        "8bfbd33139341e3006cf3c1d977ea9b6",
    },
    {
        "00d4ddd14bee191aecceab6ad208a8fcb31bea4b0b71925a15c7de5d448fc9d22f35c51843171825ca4fa88b88f04328"
        "f7a9e613",
        "ad6702972dbb60a941fda39b9e22b26da648c748501e8ac6860ace5bc6ceb97bd8eb8a1f898eb87cc638e62d92d8af40"
        "f37f05724c2d2d8d0b21f70d07cb35ef06ed184b5af9057ae4d09911ad07e60b6a0af8db046643e2698cb9c4ac15662e"
        "12540f40d25f1872b94632684649f4c938eddaad3ac341fded8b61637de3a6c513b767779b46a874a0c01c64d4762575"
        "dbdb0c2e8b8149cb8d3b0b1b8605d1f2645271a75a130b565cd5ef05c51807702b3f07a2042a149c61add5fc6c3ebe3f"
        "1294b105be9bc19c2cfefc76552a1b6edde50a0ce111f0aa70a1608516a8a63933e4e6aca988bde5ff93c14a88bbb1a0"
        "08231ddc1077fdf85e89e7b0115e1d84",
        "63764a44fe2a5397484cd96d9dc8c1fea0414ff6646068f4a62976798b6a3d27",
        "ac8aca9d3566af0075fd271fff76a0cf943513a8ca6ab8e0aed0390997e5d3eafc0d8b29b25f370b0730a3c5d0fa47f7"
        "05bc266b91cf5254921795c846dc3158",
        "8d2a454591000af6abc2581ea3c347c364478c3dc34e407494dad0965d2501da50374a5de822f6095e23ee30e6159b15"
        "4ec33dbcb84c51bba89161f7b0d61720",
    },
};

const char* const G1_GENERATOR{
    "918f08cec4c82dcaa9c240b50ec60aaff53da181abb24f4f1bb96c09c696da1ffb1794746cf9a0582e5ed2ecb5689c3d"
    "57a6140ee29d099619c455279c82e2d3"};
const char* const G2_GENERATOR{
    "aeff036115647bc93867f07af4b118021e1a6f14b13133571643b1066e1528811644e97e22cc6b9da44b6bba7d573230"
    "e4744d30aa22dd5c826606f4770590b2122dbc587bbf831b166c137a1d87a5b3236f3a14022bbf90ca7ed890d3fd516e"
    "5b5196c7cbb4d77f10ceb26e17a6c9b6bb259bdb5dccf3a5c4bd8cda65154e7511382fdd19d128c8c8c5cee368ef3897"
    "d40035d21bc430b57262479dc3ea06277c7680ace462dc3780e9140845d431e550106f15748785d7796a1063cff2ca7f"
    "0927879267500f31e123685dfe56521992d6d0eede96f7efa385466503c9ac6bb88ba1fa43b53e8b98e9e7834feb83e1"
    "854ef3dc869fc9d41939ff7a1a3b90bb"};
} // namespace

//! The curve is off on a network that has not configured it, as regtest has not by default
struct Bls24TestingSetup : BasicTestingSetup {
    //! What the parameters that BasicTestingSetup selected say
    const bool m_was_enabled{bls24::Enabled()};
    Bls24TestingSetup() { bls24::SetEnabled(true); }
    ~Bls24TestingSetup() { bls24::SetEnabled(m_was_enabled); }
};

BOOST_FIXTURE_TEST_SUITE(bls24_tests, Bls24TestingSetup)

BOOST_AUTO_TEST_CASE(group_order_and_sizes)
{
    // r of BLS24-509 with x = -2^51 - 2^28 + 2^11 - 1, r = x^8 - x^4 + 1: 409 bits
    BOOST_CHECK_EQUAL(HexStr(bls24::GroupOrder()),
                      "0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998457fe001");
}

BOOST_AUTO_TEST_CASE(reference_vectors)
{
    for (const HashToCurveVector& vector : HASH_TO_CURVE_VECTORS) {
        const bls24::G1 point{bls24::HashToG1(ParseHex(vector.message), vector.pop_domain ? bls24::POP_DST : bls24::SIG_DST)};
        BOOST_CHECK_EQUAL(HexStr(Encoded(point)), vector.point);
    }
    for (const KeyVector& vector : KEY_VECTORS) {
        const std::vector<uint8_t> secret{ParseHex(vector.secret)};
        BOOST_REQUIRE_EQUAL(secret.size(), bls24::SCALAR_SIZE);
        BOOST_REQUIRE(bls24::IsSecretScalar(secret.data()));
        const uint256 hash{ParseHex(vector.message_hash)};

        const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
        const bls24::G1 sig{bls24::Sign(secret.data(), hash)};
        // The reference proves possession over m_pop = SHA-256("dash bls24 test m_pop")
        const bls24::G1 proof{bls24::ProvePossession(secret.data(), TestMPop())};
        BOOST_CHECK_EQUAL(HexStr(Encoded(pk)), vector.public_key);
        BOOST_CHECK_EQUAL(HexStr(Encoded(sig)), vector.signature);
        BOOST_CHECK_EQUAL(HexStr(Encoded(proof)), vector.possession);

        // The reference's encodings decode to what was computed here, and verify
        bls24::G2 decoded_pk;
        bls24::G1 decoded_sig, decoded_proof;
        BOOST_REQUIRE(decoded_pk.Decode(ParseHex(vector.public_key)));
        BOOST_REQUIRE(decoded_sig.Decode(ParseHex(vector.signature)));
        BOOST_REQUIRE(decoded_proof.Decode(ParseHex(vector.possession)));
        BOOST_CHECK(decoded_pk == pk);
        BOOST_CHECK(bls24::Verify(decoded_pk, hash, decoded_sig));
        BOOST_CHECK(bls24::VerifyPossession(decoded_pk, decoded_proof, TestMPop()));
    }

    // The generators are the public key and, against the generator of G2, the key of secret one
    Secret one{};
    one.back() = 1;
    BOOST_CHECK_EQUAL(HexStr(Encoded(bls24::PublicKeyOf(one.data()))), G2_GENERATOR);
    bls24::G1 g1;
    BOOST_REQUIRE(g1.Decode(ParseHex(G1_GENERATOR)));
    BOOST_CHECK(bls24::InSubgroupByOrder(g1));
}

BOOST_AUTO_TEST_CASE(reference_vectors_of_verification_recovery_aggregation_and_rejection)
{
    // src/bls24/vectors/bls24_vectors.json is written by src/bls24/reference/reference.py --json, which verifies
    // with a pairing of its own and decodes with a decoder of its own: what it accepts and rejects is what this code
    // accepts and rejects
    const UniValue all{read_json(json_tests::bls24_vectors)};
    BOOST_REQUIRE_EQUAL(all.size(), 1U);
    const UniValue& vectors{all[0]};
    const auto g1 = [](const UniValue& hex) {
        bls24::G1 point;
        BOOST_REQUIRE(point.Decode(ParseHex(hex.get_str())));
        return point;
    };
    const auto g2 = [](const UniValue& hex) {
        bls24::G2 point;
        BOOST_REQUIRE(point.Decode(ParseHex(hex.get_str())));
        return point;
    };

    BOOST_REQUIRE_EQUAL(vectors["verification"].size(), 7U);
    for (const UniValue& vector : vectors["verification"].getValues()) {
        BOOST_CHECK_MESSAGE(bls24::Verify(g2(vector["public_key"]), uint256{ParseHex(vector["message"].get_str())},
                                          g1(vector["signature"])) == vector["valid"].get_bool(),
                            vector["case"].get_str());
    }

    const UniValue& recovery{vectors["recovery"]};
    const uint256 message{ParseHex(recovery["message"].get_str())};
    std::vector<bls24::G1> shares;
    std::vector<uint256> ids;
    for (size_t i{0}; i < recovery["ids"].size(); i++) {
        ids.emplace_back(ParseHex(recovery["ids"][i].get_str()));
        shares.push_back(g1(recovery["signature_shares"][i]));
    }
    const auto recover = [&](const UniValue& members) {
        std::vector<const bls24::G1*> member_shares;
        std::vector<uint256> member_ids;
        for (const UniValue& member : members.getValues()) {
            member_shares.push_back(&shares[member.getInt<int>()]);
            member_ids.push_back(ids[member.getInt<int>()]);
        }
        bls24::G1 recovered;
        BOOST_REQUIRE(bls24::Recover(recovered, member_shares, member_ids));
        return recovered;
    };
    BOOST_REQUIRE_EQUAL(recovery["members"].size(), 3U);
    for (const UniValue& members : recovery["members"].getValues()) {
        const bls24::G1 recovered{recover(members)};
        BOOST_CHECK_EQUAL(HexStr(Encoded(recovered)), recovery["recovered"].get_str());
        BOOST_CHECK(bls24::Verify(g2(recovery["public_key"]), message, recovered));
    }
    const bls24::G1 too_few{recover(recovery["too_few"]["members"])};
    BOOST_CHECK_EQUAL(HexStr(Encoded(too_few)), recovery["too_few"]["result"].get_str());
    BOOST_CHECK(!bls24::Verify(g2(recovery["public_key"]), message, too_few));
    // A share at the id zero, two shares at one id: no recovery
    BOOST_REQUIRE_EQUAL(recovery["refused"].size(), 2U);
    for (const UniValue& refused : recovery["refused"].getValues()) {
        std::vector<bls24::G1> refused_shares;
        std::vector<uint256> refused_ids;
        for (size_t i{0}; i < refused["ids"].size(); i++) {
            refused_ids.emplace_back(ParseHex(refused["ids"][i].get_str()));
            refused_shares.push_back(g1(refused["signature_shares"][i]));
        }
        std::vector<const bls24::G1*> refused_pointers;
        refused_pointers.reserve(refused_shares.size());
        for (const bls24::G1& share : refused_shares) {
            refused_pointers.push_back(&share);
        }
        bls24::G1 recovered;
        BOOST_CHECK_MESSAGE(!bls24::Recover(recovered, refused_pointers, refused_ids), refused["case"].get_str());
    }

    const UniValue& aggregate{vectors["aggregate"]};
    std::vector<bls24::G2> keys;
    std::vector<bls24::G1> signatures;
    for (size_t i{0}; i < aggregate["public_keys"].size(); i++) {
        keys.push_back(g2(aggregate["public_keys"][i]));
        signatures.push_back(g1(aggregate["signatures"][i]));
    }
    // The members' signature of a commitment: the sum of the signatures against the sum of the keys
    const auto sum_of = [](const auto& points) {
        auto sum{points[0]};
        for (size_t i{1}; i < points.size(); i++)
            sum.Add(points[i]);
        return sum;
    };
    const uint256 aggregate_message{ParseHex(aggregate["message"].get_str())};
    BOOST_CHECK_EQUAL(HexStr(Encoded(sum_of(keys))), aggregate["aggregate_key"].get_str());
    BOOST_CHECK_EQUAL(HexStr(Encoded(sum_of(signatures))), aggregate["aggregate_signature"].get_str());
    BOOST_CHECK(bls24::Verify(g2(aggregate["aggregate_key"]), aggregate_message, g1(aggregate["aggregate_signature"])));
    // The aggregate with factors that the quorums on BLS12-381 use, of the same signatures: it verifies under its
    // own sum of the keys and is no members' signature, and the members' signature is no such aggregate
    const UniValue& weighted{vectors["aggregate_weighted"]};
    BOOST_CHECK(bls24::Verify(g2(weighted["aggregate_key"]), aggregate_message, g1(weighted["aggregate_signature"])));
    BOOST_CHECK(!bls24::Verify(g2(aggregate["aggregate_key"]), aggregate_message, g1(weighted["aggregate_signature"])));
    BOOST_CHECK(!bls24::Verify(g2(weighted["aggregate_key"]), aggregate_message, g1(aggregate["aggregate_signature"])));
    // A key given twice counts twice
    const UniValue& repeated{vectors["aggregate_repeated"]};
    std::vector<bls24::G2> repeated_keys;
    std::vector<bls24::G1> repeated_signatures;
    for (size_t i{0}; i < repeated["public_keys"].size(); i++) {
        repeated_keys.push_back(g2(repeated["public_keys"][i]));
        repeated_signatures.push_back(g1(repeated["signatures"][i]));
    }
    BOOST_CHECK_EQUAL(HexStr(Encoded(sum_of(repeated_keys))), repeated["aggregate_key"].get_str());
    BOOST_CHECK_EQUAL(HexStr(Encoded(sum_of(repeated_signatures))), repeated["aggregate_signature"].get_str());
    BOOST_CHECK(bls24::Verify(g2(repeated["aggregate_key"]), uint256{ParseHex(repeated["message"].get_str())},
                              g1(repeated["aggregate_signature"])));
    // The signatures of the keys, each once, are not the signature of that sum
    BOOST_CHECK(!bls24::Verify(g2(repeated["aggregate_key"]), uint256{ParseHex(repeated["message"].get_str())},
                               g1(aggregate["aggregate_signature"])));

    BOOST_REQUIRE_EQUAL(vectors["rejected"].size(), 20U);
    for (const UniValue& vector : vectors["rejected"].getValues()) {
        const std::vector<uint8_t> encoding{ParseHex(vector["encoding"].get_str())};
        bls24::G1 point1;
        bls24::G2 point2;
        const bool decoded{vector["group"].get_str() == "G1" ? point1.Decode(encoding) : point2.Decode(encoding)};
        BOOST_CHECK_MESSAGE(!decoded, vector["group"].get_str() + ": " + vector["case"].get_str());
    }
    BOOST_REQUIRE_EQUAL(vectors["accepted"].size(), 6U);
    for (const UniValue& vector : vectors["accepted"].getValues()) {
        const std::vector<uint8_t> encoding{ParseHex(vector["encoding"].get_str())};
        bls24::G1 point1;
        bls24::G2 point2;
        const bool is_g1{vector["group"].get_str() == "G1"};
        BOOST_CHECK_MESSAGE(is_g1 ? point1.Decode(encoding) : point2.Decode(encoding), vector["case"].get_str());
        BOOST_CHECK_EQUAL(is_g1 ? point1.IsInfinity() : point2.IsInfinity(), vector["infinity"].get_bool());
        BOOST_CHECK_EQUAL(is_g1 ? HexStr(Encoded(point1)) : HexStr(Encoded(point2)), vector["encoding"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(reference_vectors_of_proofs_keys_signs_and_encrypted_shares)
{
    // More of what src/bls24/reference/reference.py --json writes: what an implementation in another language needs to
    // get right beside signatures. Each is the script's own computation; this code produced none of it.
    const UniValue all{read_json(json_tests::bls24_vectors)};
    const UniValue& vectors{all[0]};
    const auto g1 = [](const UniValue& hex) {
        bls24::G1 point;
        BOOST_REQUIRE(point.Decode(ParseHex(hex.get_str())));
        return point;
    };
    const auto g2 = [](const UniValue& hex) {
        bls24::G2 point;
        BOOST_REQUIRE(point.Decode(ParseHex(hex.get_str())));
        return point;
    };

    // A proof of possession, and what is none: another key's, another chain's, a signature, the other root
    BOOST_REQUIRE_EQUAL(vectors["possession"].size(), 8U);
    for (const UniValue& vector : vectors["possession"].getValues()) {
        const uint256 m_pop{ParseHex(vector["m_pop"].get_str())};
        BOOST_CHECK_MESSAGE(bls24::VerifyPossession(g2(vector["public_key"]), g1(vector["proof"]), m_pop) ==
                                vector["valid"].get_bool(),
                            vector["case"].get_str());
    }

    // A key and its negative, each with a proof of possession: their sum is no key, and nothing verifies under it
    const UniValue& cancelling{vectors["aggregate_cancelling"]};
    const uint256 message{ParseHex(cancelling["message"].get_str())};
    std::vector<CBLSPublicKey> keys;
    CBLSSignature sum_of_signatures;
    bls24::G2 key_sum;
    bls24::G1 signature_sum;
    for (size_t i{0}; i < 2; i++) {
        const CBLSSecretKey secret{ParseHex(cancelling["secrets"][i].get_str()), BLSCurve::Bls24_509};
        BOOST_REQUIRE(secret.IsValid());
        BOOST_CHECK_EQUAL(secret.GetPublicKey().ToString(), cancelling["public_keys"][i].get_str());
        const uint256 m_pop{ParseHex(cancelling["m_pops"][i].get_str())};
        BOOST_CHECK_EQUAL(secret.ProvePossession(m_pop).ToString(), cancelling["proofs"][i].get_str());
        BOOST_CHECK(bls24::VerifyPossession(g2(cancelling["public_keys"][i]), g1(cancelling["proofs"][i]), m_pop));
        BOOST_CHECK_EQUAL(secret.Sign(message).ToString(), cancelling["signatures"][i].get_str());
        keys.push_back(secret.GetPublicKey());
        key_sum.Add(g2(cancelling["public_keys"][i]));
        signature_sum.Add(g1(cancelling["signatures"][i]));
    }
    BOOST_CHECK(key_sum.IsInfinity());
    BOOST_CHECK(signature_sum.IsInfinity());
    BOOST_CHECK_EQUAL(HexStr(Encoded(key_sum)), cancelling["aggregate_key"].get_str());
    BOOST_CHECK_EQUAL(HexStr(Encoded(signature_sum)), cancelling["aggregate_signature"].get_str());
    BOOST_CHECK(!bls24::Verify(key_sum, message, signature_sum));
    // Through the wrappers, as a commitment's members' signature is verified: the sum of the signatures is no
    // signature, and no signature verifies under keys that sum to nothing
    BOOST_CHECK(!sum_of_signatures.VerifyAggregatedOfPossessedKeys(keys, message));
    CBLSSignature any_signature;
    any_signature.SetBytes(ParseHex(cancelling["signatures"][0].get_str()), BLSScheme::Bls24);
    BOOST_REQUIRE(any_signature.IsValid());
    BOOST_CHECK(!any_signature.VerifyAggregatedOfPossessedKeys(keys, message));
    // Beside a third key the two count for nothing: what verifies is the third key's signature
    const UniValue& third{cancelling["with_a_third"]};
    CBLSPublicKey third_key;
    third_key.SetBytes(ParseHex(third["public_key"].get_str()), BLSScheme::Bls24);
    CBLSSignature third_signature;
    third_signature.SetBytes(ParseHex(third["signature"].get_str()), BLSScheme::Bls24);
    keys.push_back(third_key);
    BOOST_CHECK(third_signature.VerifyAggregatedOfPossessedKeys(keys, message));
    BOOST_CHECK_EQUAL(third["aggregate_key"].get_str(), third["public_key"].get_str());
    BOOST_CHECK_EQUAL(third["aggregate_signature"].get_str(), third["signature"].get_str());

    // hash_to_curve: the script gives every step; here the end of them
    BOOST_REQUIRE_EQUAL(vectors["hash_to_curve"].size(), 6U);
    for (const UniValue& vector : vectors["hash_to_curve"].getValues()) {
        BOOST_CHECK_EQUAL(HexStr(Encoded(bls24::HashToG1(ParseHex(vector["message"].get_str()), vector["dst"].get_str()))),
                          vector["point"].get_str());
    }

    // Which 52 bytes are a secret key
    BOOST_REQUIRE_EQUAL(vectors["secret_keys"].size(), 7U);
    for (const UniValue& vector : vectors["secret_keys"].getValues()) {
        const std::vector<uint8_t> bytes{ParseHex(vector["encoding"].get_str())};
        BOOST_REQUIRE_EQUAL(bytes.size(), bls24::SCALAR_SIZE);
        BOOST_CHECK_MESSAGE(bls24::IsSecretScalar(bytes.data()) == vector["valid"].get_bool(), vector["case"].get_str());
        BOOST_CHECK_MESSAGE(CBLSSecretKey(bytes, BLSCurve::Bls24_509).IsValid() == vector["valid"].get_bool(),
                            vector["case"].get_str());
    }

    // The sign of a y whose highest coordinates are zero. Such a point is outside the group and no key; it is read
    // as a point of the twist, and its sum with the generator tells which of the two y the decoder took.
    BOOST_REQUIRE_EQUAL(vectors["sign_of_y"].size(), 6U);
    for (const UniValue& vector : vectors["sign_of_y"].getValues()) {
        const std::vector<uint8_t> encoding{ParseHex(vector["encoding"].get_str())};
        bls24::G2 point, in_group;
        BOOST_CHECK(!in_group.Decode(encoding));
        BOOST_REQUIRE(bls24::DecodeAnyCurvePoint(point, encoding));
        BOOST_CHECK_EQUAL(HexStr(Encoded(point)), vector["encoding"].get_str());
        BOOST_CHECK_EQUAL((encoding[0] & 0x20) != 0, vector["sign_bit"].get_bool());
        point.Add(bls24::GeneratorOfG2());
        BOOST_CHECK_EQUAL(HexStr(Encoded(point)), vector["sum_with_generator"].get_str());
    }

    // A share of a DKG contribution as it is encrypted to a member
    BOOST_REQUIRE_EQUAL(vectors["share_encryption"].size(), 2U);
    for (const UniValue& vector : vectors["share_encryption"].getValues()) {
        const CBLSSecretKey recipient{ParseHex(vector["recipient_secret"].get_str()), BLSCurve::Bls24_509};
        const CBLSSecretKey ephemeral{ParseHex(vector["ephemeral_secret"].get_str()), BLSCurve::Bls24_509};
        BOOST_CHECK_EQUAL(ephemeral.GetPublicKey().ToString(), vector["ephemeral_public_key"].get_str());
        BOOST_CHECK_EQUAL(recipient.GetPublicKey().ToString(), vector["recipient_public_key"].get_str());
        const CBLSIESEncryptedObject<CBLSSecretKey> encrypted{ephemeral.GetPublicKey(),
                                                              uint256{ParseHex(vector["iv_seed"].get_str())},
                                                              ParseHex(vector["ciphertext"].get_str())};
        const size_t index{static_cast<size_t>(vector["index"].getInt<int>())};
        BOOST_CHECK_EQUAL(HexStr(Span{encrypted.GetIV(index)}.first(16)), vector["iv"].get_str());
        CBLSSecretKey share;
        BOOST_REQUIRE(encrypted.Decrypt(index, recipient, share));
        BOOST_CHECK_EQUAL(HexStr(share.ToByteVector()), vector["share"].get_str());
        // Another member's place in the contribution gives another vector, and not the share
        CBLSSecretKey other;
        BOOST_CHECK(!encrypted.Decrypt(index + 1, recipient, other) ||
                    HexStr(other.ToByteVector()) != vector["share"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(secret_scalar_bounds)
{
    Secret scalar{};
    BOOST_CHECK(!bls24::IsSecretScalar(scalar.data()));
    scalar.back() = 1;
    BOOST_CHECK(bls24::IsSecretScalar(scalar.data()));

    Secret order{bls24::GroupOrder()};
    BOOST_CHECK(!bls24::IsSecretScalar(order.data()));
    order.back() -= 1;
    BOOST_CHECK(bls24::IsSecretScalar(order.data()));
    scalar.fill(0xff);
    BOOST_CHECK(!bls24::IsSecretScalar(scalar.data()));

    // Sums wrap at the group order
    Secret one{}, sum;
    one.back() = 1;
    bls24::ScalarAdd(sum.data(), order.data(), one.data());
    BOOST_CHECK(std::all_of(sum.begin(), sum.end(), [](uint8_t b) { return b == 0; }));
}

BOOST_AUTO_TEST_CASE(point_encodings_round_trip)
{
    FastRandomContext rng{uint256{1}};
    for (int i{0}; i < 8; i++) {
        const Secret secret{RandomSecret(rng)};
        const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
        const bls24::G1 sig{bls24::Sign(secret.data(), rng.rand256())};

        const KeyBytes pk_bytes{Encoded(pk)};
        const SigBytes sig_bytes{Encoded(sig)};
        BOOST_CHECK(pk_bytes[0] & 0x80);
        BOOST_CHECK(sig_bytes[0] & 0x80);
        BOOST_CHECK(!(pk_bytes[0] & 0x40));

        bls24::G2 pk2;
        bls24::G1 sig2;
        BOOST_REQUIRE(pk2.Decode(pk_bytes));
        BOOST_REQUIRE(sig2.Decode(sig_bytes));
        BOOST_CHECK(pk2 == pk);
        BOOST_CHECK(sig2 == sig);
        BOOST_CHECK(Encoded(pk2) == pk_bytes);
        BOOST_CHECK(Encoded(sig2) == sig_bytes);

        // The other sign is the negated point, which is a different valid encoding
        SigBytes negated{sig_bytes};
        negated[0] ^= 0x20;
        bls24::G1 sig3;
        BOOST_REQUIRE(sig3.Decode(negated));
        BOOST_CHECK(!(sig3 == sig));
        sig3.Add(sig);
        BOOST_CHECK(sig3.IsInfinity());
    }
}

BOOST_AUTO_TEST_CASE(infinity_encoding)
{
    SigBytes g1{};
    KeyBytes g2{};
    g1[0] = 0xc0;
    g2[0] = 0xc0;
    BOOST_CHECK(Encoded(bls24::G1{}) == g1);
    BOOST_CHECK(Encoded(bls24::G2{}) == g2);

    bls24::G1 p1;
    bls24::G2 p2;
    BOOST_CHECK(p1.Decode(g1) && p1.IsInfinity());
    BOOST_CHECK(p2.Decode(g2) && p2.IsInfinity());

    // Infinity has one encoding: no sign, no other bit
    g1[0] = 0xe0;
    BOOST_CHECK(!p1.Decode(g1));
    g1[0] = 0xc0;
    g1[63] = 1;
    BOOST_CHECK(!p1.Decode(g1));
    g1[63] = 0;
    g1[0] = 0xc1;
    BOOST_CHECK(!p1.Decode(g1));
    g2[0] = 0xe0;
    BOOST_CHECK(!p2.Decode(g2));
    g2[0] = 0xc0;
    g2[255] = 1;
    BOOST_CHECK(!p2.Decode(g2));
}

BOOST_AUTO_TEST_CASE(malformed_points_are_rejected)
{
    FastRandomContext rng{uint256{2}};
    const Secret secret{RandomSecret(rng)};
    const SigBytes sig{Encoded(bls24::Sign(secret.data(), rng.rand256()))};
    const KeyBytes pk{Encoded(bls24::PublicKeyOf(secret.data()))};
    bls24::G1 p1;
    bls24::G2 p2;

    // Wrong lengths
    BOOST_CHECK(!p1.Decode(Span{sig}.first(63)));
    BOOST_CHECK(!p1.Decode(pk));
    BOOST_CHECK(!p2.Decode(sig));
    BOOST_CHECK(!p2.Decode(Span{pk}.first(255)));
    BOOST_CHECK(!p1.Decode({}));

    // All zero, which is what Dash writes for an object that is not set
    BOOST_CHECK(!p1.Decode(SigBytes{}));
    BOOST_CHECK(!p2.Decode(KeyBytes{}));

    // The compression flag is not optional
    SigBytes bad_sig{sig};
    bad_sig[0] &= 0x7f;
    BOOST_CHECK(!p1.Decode(bad_sig));
    KeyBytes bad_pk{pk};
    bad_pk[0] &= 0x7f;
    BOOST_CHECK(!p2.Decode(bad_pk));

    // A coordinate at or above the field modulus: every low bit set is above it
    bad_sig.fill(0xff);
    bad_sig[0] = 0x9f;
    BOOST_CHECK(!p1.Decode(bad_sig));
    for (size_t coordinate{0}; coordinate < 4; coordinate++) {
        bad_pk = pk;
        std::fill_n(bad_pk.begin() + 64 * coordinate, 64, 0xff);
        bad_pk[0] = (bad_pk[0] & 0x1f) | (pk[0] & 0xe0);
        BOOST_CHECK(!p2.Decode(bad_pk));
    }
    // The spare bits of the later coordinates of a G2 point are no flags and must be zero
    for (size_t coordinate{1}; coordinate < 4; coordinate++) {
        bad_pk = pk;
        bad_pk[64 * coordinate] |= 0x80;
        BOOST_CHECK(!p2.Decode(bad_pk));
    }
}

BOOST_AUTO_TEST_CASE(points_outside_the_subgroup_are_rejected)
{
    // The curves have cofactors of 101 and about 1,630 bits, so a random point of the curve is
    // almost never in the subgroup. Decoding must agree with multiplication by the group order.
    FastRandomContext rng{uint256{3}};
    int g1_on_curve{0}, g2_on_curve{0};
    for (int i{0}; i < 200 && (g1_on_curve < 12 || g2_on_curve < 6); i++) {
        SigBytes g1_bytes;
        rng.fillrand(MakeWritableByteSpan(g1_bytes));
        g1_bytes[0] = (g1_bytes[0] & 0x0f) | 0x80 | (i % 2 ? 0x20 : 0);
        bls24::G1 any1, p1;
        if (g1_on_curve < 12 && bls24::DecodeAnyCurvePoint(any1, g1_bytes)) {
            g1_on_curve++;
            BOOST_CHECK(!bls24::InSubgroupByOrder(any1));
            BOOST_CHECK(!p1.Decode(g1_bytes));
            BOOST_CHECK(p1.IsInfinity());
        }

        KeyBytes g2_bytes;
        rng.fillrand(MakeWritableByteSpan(g2_bytes));
        for (size_t coordinate{0}; coordinate < 4; coordinate++) {
            g2_bytes[64 * coordinate] &= 0x0f;
        }
        g2_bytes[0] |= 0x80 | (i % 2 ? 0x20 : 0);
        bls24::G2 any2, p2;
        if (g2_on_curve < 6 && bls24::DecodeAnyCurvePoint(any2, g2_bytes)) {
            g2_on_curve++;
            BOOST_CHECK(!bls24::InSubgroupByOrder(any2));
            BOOST_CHECK(!p2.Decode(g2_bytes));
            BOOST_CHECK(p2.IsInfinity());
        }
    }
    BOOST_CHECK_GE(g1_on_curve, 12);
    BOOST_CHECK_GE(g2_on_curve, 6);

    // And points of the subgroup pass both tests
    for (int i{0}; i < 4; i++) {
        const Secret secret{RandomSecret(rng)};
        const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
        const bls24::G1 sig{bls24::Sign(secret.data(), rng.rand256())};
        BOOST_CHECK(bls24::InSubgroupByOrder(pk));
        BOOST_CHECK(bls24::InSubgroupByOrder(sig));
    }
}

BOOST_AUTO_TEST_CASE(sign_and_verify)
{
    FastRandomContext rng{uint256{4}};
    const Secret secret{RandomSecret(rng)}, other{RandomSecret(rng)};
    const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
    const uint256 hash{rng.rand256()};
    const bls24::G1 sig{bls24::Sign(secret.data(), hash)};

    BOOST_CHECK(bls24::Verify(pk, hash, sig));
    BOOST_CHECK(!bls24::Verify(pk, rng.rand256(), sig));
    BOOST_CHECK(!bls24::Verify(bls24::PublicKeyOf(other.data()), hash, sig));
    BOOST_CHECK(!bls24::Verify(pk, hash, bls24::Sign(other.data(), hash)));

    // Signing is deterministic
    BOOST_CHECK(sig == bls24::Sign(secret.data(), hash));

    // Infinity is neither a key nor a signature, even though the pairing equation holds for both
    BOOST_CHECK(!bls24::Verify(bls24::G2{}, hash, bls24::G1{}));
    BOOST_CHECK(!bls24::Verify(pk, hash, bls24::G1{}));
    BOOST_CHECK(!bls24::Verify(bls24::G2{}, hash, sig));

    // A negated signature does not verify
    bls24::G1 negated;
    negated.Sub(sig);
    BOOST_CHECK(!bls24::Verify(pk, hash, negated));
}

BOOST_AUTO_TEST_CASE(aggregate_of_distinct_messages)
{
    FastRandomContext rng{uint256{5}};
    // More pairs than one run of the pairing product takes
    constexpr size_t N{19};
    std::vector<bls24::G2> pks;
    std::vector<uint256> hashes;
    bls24::G1 aggregate;
    for (size_t i{0}; i < N; i++) {
        const Secret secret{RandomSecret(rng)};
        pks.push_back(bls24::PublicKeyOf(secret.data()));
        hashes.push_back(rng.rand256());
        aggregate.Add(bls24::Sign(secret.data(), hashes.back()));
    }
    std::vector<const bls24::G2*> pointers;
    pointers.reserve(pks.size());
    for (const bls24::G2& pk : pks) pointers.push_back(&pk);

    BOOST_CHECK(bls24::VerifyAggregated(pointers, hashes, aggregate));
    std::swap(hashes[3], hashes[17]);
    BOOST_CHECK(!bls24::VerifyAggregated(pointers, hashes, aggregate));
    std::swap(hashes[3], hashes[17]);
    pointers.pop_back();
    BOOST_CHECK(!bls24::VerifyAggregated(pointers, hashes, aggregate));
    hashes.pop_back();
    BOOST_CHECK(!bls24::VerifyAggregated(pointers, hashes, aggregate));
    BOOST_CHECK(!bls24::VerifyAggregated({}, {}, aggregate));
}

BOOST_AUTO_TEST_CASE(aggregate_of_one_message)
{
    FastRandomContext rng{uint256{6}};
    constexpr size_t N{11};
    const uint256 hash{rng.rand256()};
    std::vector<Secret> secrets;
    std::vector<bls24::G2> pks;
    std::vector<bls24::G1> sigs;
    for (size_t i{0}; i < N; i++) {
        secrets.push_back(RandomSecret(rng));
        pks.push_back(bls24::PublicKeyOf(secrets.back().data()));
        sigs.push_back(bls24::Sign(secrets.back().data(), hash));
    }
    // The sum of the signatures of one message verifies under the sum of the keys, and under no other sum
    bls24::G2 pk_sum;
    bls24::G1 sig_sum;
    for (size_t i{0}; i < N; i++) {
        pk_sum.Add(pks[i]);
        sig_sum.Add(sigs[i]);
    }
    BOOST_CHECK(bls24::Verify(pk_sum, hash, sig_sum));
    BOOST_CHECK(!bls24::Verify(pk_sum, rng.rand256(), sig_sum));
    bls24::G2 one_more{pk_sum};
    one_more.Add(pks[0]);
    BOOST_CHECK(!bls24::Verify(one_more, hash, sig_sum));
    bls24::G1 one_less{sig_sum};
    one_less.Sub(sigs[0]);
    BOOST_CHECK(!bls24::Verify(pk_sum, hash, one_less));

    // What the sum proves rests on every key being one whose secret its owner has. A key that is chosen freely
    // can be a key of one's own less the sum of the others': the sum of all the keys is then one's own key, and
    // one's own signature is "the signature of all". Nobody has the secret of such a key, so nobody can prove
    // possession of it, which is why a key enters the masternode list with that proof.
    const Secret own{RandomSecret(rng)};
    bls24::Scalar minus_one{bls24::GroupOrder()};
    --minus_one.back();
    bls24::G2 rogue{pk_sum};
    rogue.Mul(minus_one.data());
    rogue.Add(bls24::PublicKeyOf(own.data()));
    bls24::G2 with_rogue{pk_sum};
    with_rogue.Add(rogue);
    BOOST_CHECK(bls24::Verify(with_rogue, hash, bls24::Sign(own.data(), hash)));
    const uint256 m_pop{rng.rand256()};
    BOOST_CHECK(
        bls24::VerifyPossession(bls24::PublicKeyOf(own.data()), bls24::ProvePossession(own.data(), m_pop), m_pop));
    BOOST_CHECK(!bls24::VerifyPossession(rogue, bls24::ProvePossession(own.data(), m_pop), m_pop));
    // Nor is the proof of another key's owner of any use for it, or a signature a proof
    BOOST_CHECK(!bls24::VerifyPossession(rogue, bls24::ProvePossession(secrets[0].data(), m_pop), m_pop));
    BOOST_CHECK(!bls24::VerifyPossession(pks[0], bls24::Sign(secrets[0].data(), m_pop), m_pop));

    // A weighted sum is what the multiplications one by one give
    std::vector<const bls24::G2*> pk_pointers;
    std::vector<const bls24::G1*> sig_pointers;
    for (size_t i{0}; i < N; i++) {
        pk_pointers.push_back(&pks[i]);
        sig_pointers.push_back(&sigs[i]);
    }
    std::vector<bls24::Scalar> factors(N);
    for (bls24::Scalar& factor : factors) {
        const uint256 number{rng.rand256()};
        factor.fill(0);
        std::copy(number.begin(), number.end(), factor.end() - number.size());
    }
    const bls24::G1 weighted{bls24::WeightedSum(sig_pointers, factors)};
    BOOST_CHECK(bls24::Verify(bls24::WeightedSum(pk_pointers, factors), hash, weighted));
    bls24::G1 naive;
    for (size_t i{0}; i < N; i++) {
        bls24::G1 term{sigs[i]};
        term.Mul(factors[i].data());
        naive.Add(term);
    }
    BOOST_CHECK(naive == weighted);

    // An empty sum, and factors of zero
    BOOST_CHECK(bls24::WeightedSum(Span<const bls24::G1* const>{}, {}).IsInfinity());
    const std::vector<bls24::Scalar> zeros(N);
    BOOST_CHECK(bls24::WeightedSum(sig_pointers, zeros).IsInfinity());
    BOOST_CHECK(bls24::WeightedSum(Span<const bls24::G2* const>{pk_pointers}, zeros).IsInfinity());
}

BOOST_AUTO_TEST_CASE(threshold_recovery_at_dash_quorum_shapes)
{
    // The quorums of regtest, of InstantSend, of Platform and of ChainLocks
    CheckQuorumShape(3, 2, 3);
    CheckQuorumShape(4, 2, 2);
    CheckQuorumShape(60, 45, 2);
    CheckQuorumShape(100, 67, 2);
    // Minutes under a sanitizer, where the_largest_quorum_fits_a_small_stack runs this shape's code
    if (!SANITIZED) CheckQuorumShape(400, 240, 1);
}

BOOST_AUTO_TEST_CASE(derived_values_reference_vectors)
{
    // What is derived around keys and signatures, against src/bls24/reference/reference.py, which shares
    // no code with what is tested here: the number a member id is, shares, the key a DKG share is
    // encrypted with and a proof of possession with its context.
    const auto id_of = [](const char* hex) {
        // The 32 bytes as they are serialised
        const auto bytes{ParseHex(hex)};
        uint256 id;
        std::copy(bytes.begin(), bytes.end(), id.begin());
        return id;
    };
    const auto secret_of = [](const char* hex) {
        Secret secret;
        const auto bytes{ParseHex(hex)};
        BOOST_REQUIRE_EQUAL(bytes.size(), secret.size());
        std::copy(bytes.begin(), bytes.end(), secret.begin());
        return secret;
    };

    // A member id is read as a number big-endian and is not reduced
    const std::pair<const char*, const char*> ids[]{
        {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         "0000000000000000000000000000000000000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b"
         "1c1d1e1f"},
        {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "0000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
         "ffffffff"},
        {"2df7baffd5a27c3109e22f3d5bbb1a180ee7de72044fff47bc7776e1ee6de59c",
         "00000000000000000000000000000000000000002df7baffd5a27c3109e22f3d5bbb1a180ee7de72044fff47bc7776e1"
         "ee6de59c"},
    };
    for (const auto& [id, number] : ids) {
        BOOST_CHECK_EQUAL(HexStr(bls24::ScalarFromId(id_of(id))), number);
    }

    // Shares of the polynomial with these coefficients, lowest first
    const std::vector<Secret> coefficients{
        secret_of("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                  "00000002"),
        secret_of("0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998"
                  "457fe000"),
        secret_of("00d4ddd14bee191aecceab6ad208a8fcb31bea4b0b71925a15c7de5d448fc9d22f35c51843171825ca4fa88b88f04328"
                  "f7a9e613"),
    };
    std::vector<const uint8_t*> coefficient_pointers;
    std::vector<bls24::G2> verification_vector;
    for (const Secret& coefficient : coefficients) {
        coefficient_pointers.push_back(coefficient.data());
        verification_vector.push_back(bls24::PublicKeyOf(coefficient.data()));
    }
    std::vector<const bls24::G2*> vvec_pointers;
    vvec_pointers.reserve(verification_vector.size());
    for (const bls24::G2& coefficient : verification_vector) vvec_pointers.push_back(&coefficient);
    struct ShareVector {
        const char* id;
        const char* secret_share;
        const char* public_key_share;
    };
    const ShareVector share_vectors[]{
        {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         "0025950bcce786cab9b853428f22e236f2342fac796d6b612ee7060e4cd395d9b616c210512e555a99813dc8d01d4e38"
         "c95391f9",
         "aae823f65864002c166a0e6b10247945b6db8bb2e871c69f1169eb5ea49ae4620a355b5eb699e496f76d7e7ba20467c3"
         "b54fb7f90e1714b236089433368130140169d67fa6246af33a354462dbbd6667eb61f6c8fa6dd68cbb88273e0feb5d0e"
         "4a8c257d33278b9e64a45c4f6a5394cd89f8baf6aae1bd8140cf24fc41a7f595102a17664159986f7afcfa40e4bd15ce"
         "fb88e49397ecd25023270b235bb302c0403f01efdfcb02b27c9adb5bee56ca50cea4ee048592069aa30cdba66d1ac46a"
         "0d2fa3c7df411f28141bd7fcd29b6dca010913c41f6e405f5697b10184e2dbc3d4087858e0cd4386d8214af380d3094f"
         "9b5a0246e0d07a6b55b256c149ed475b"},
        {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "0097161c903b3b017200b19b104030d0f983c49a6ca39e50926d657d788ce87832736d8105f257a4cc86c0ff991fa8a1"
         "410ec786",
         "9139c4750485fd68c57512420bedbaf384ea5cfc68ecf3467f232b6ebfdcd4b594b0f61862e898b8c26ac612a2e5ea16"
         "4681945e0749115404b793b7e8c01f8310cd9a37d6819d02a9156d382c0be5e5e4b5827cdda890a47040c02be6a3840b"
         "39d0b9dff58935b86333f984b50da7384d16884816d33994cfd67cf215705e030098220c4ecbdaf858319efa53fcc833"
         "9151bd2915b0d05fab2cf4fa4f18ec38a9847fbf271878f90a6302acf8577f2dc66277f90bb5d3be8b220ccbf7f87296"
         "0c8a4bd60443c4cd5f8f6ae47e000ac67fc2a171826db74eccc43708210e7468d8845629f211c0d1ce1e9558db2df358"
         "78252f1eb386aa5c98d018e78d6b39b7"},
        {"2df7baffd5a27c3109e22f3d5bbb1a180ee7de72044fff47bc7776e1ee6de59c",
         "0086540b27279541b70aa86ed8f93afdab03d89662a134c013b86a099c16f9a19a2f8ba76c3602ac39aca84e4dea5267"
         "507c586d",
         "ad6d60184d343c143f1300d03120860ba8edeea84c473876258915820657c24f3f96a9a843fc663fc65b5b8397fd8e4c"
         "3e786b06581ae882beda483599ce16e514c227a1505d18805434f84b010dc25da16b17ed92084b76790ba6931448c47d"
         "04bac83c1a734c4cbf7eaf9ac653f4ef095de627713a3fc8f1f5642b142103740944354bc81870c5eb41978f9143976b"
         "2c1735c13a9f3c3b4eb35b0e8b62dd0eea8f62f995a4669370d2f5a19a975dc76d6006a8ae7a5076d1964a18c78b8f8b"
         "13483fd0e72fffe944d2c313c4a41b9e84ff5247501486c85a257702dbf9d81cc32e68a590cdc8b13e3f59f06c84fd87"
         "7f6c87aa7a21feccf32ea0a730aebd71"},
    };
    for (const ShareVector& vector : share_vectors) {
        Secret share;
        BOOST_REQUIRE(bls24::SecretKeyShare(share.data(), coefficient_pointers, id_of(vector.id)));
        BOOST_CHECK_EQUAL(HexStr(share), vector.secret_share);
        bls24::G2 public_key_share;
        BOOST_REQUIRE(bls24::PublicKeyShare(public_key_share, vvec_pointers, id_of(vector.id)));
        BOOST_CHECK_EQUAL(HexStr(Encoded(public_key_share)), vector.public_key_share);
    }

    // The key that encrypts a DKG share: secret, public key of the other party, AES-256 key
    struct EncryptionVector {
        const char* secret;
        const char* public_key;
        const char* key;
    };
    const EncryptionVector encryption_vectors[]{
        {"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "00000002",
         "ad6702972dbb60a941fda39b9e22b26da648c748501e8ac6860ace5bc6ceb97bd8eb8a1f898eb87cc638e62d92d8af40"
         "f37f05724c2d2d8d0b21f70d07cb35ef06ed184b5af9057ae4d09911ad07e60b6a0af8db046643e2698cb9c4ac15662e"
         "12540f40d25f1872b94632684649f4c938eddaad3ac341fded8b61637de3a6c513b767779b46a874a0c01c64d4762575"
         "dbdb0c2e8b8149cb8d3b0b1b8605d1f2645271a75a130b565cd5ef05c51807702b3f07a2042a149c61add5fc6c3ebe3f"
         "1294b105be9bc19c2cfefc76552a1b6edde50a0ce111f0aa70a1608516a8a63933e4e6aca988bde5ff93c14a88bbb1a0"
         "08231ddc1077fdf85e89e7b0115e1d84",
         "bc9e371e7a846b5a2cc41548acece7d0bf3687ef806f72d0d85522c6576253d2"},
        {"00d4ddd14bee191aecceab6ad208a8fcb31bea4b0b71925a15c7de5d448fc9d22f35c51843171825ca4fa88b88f04328"
         "f7a9e613",
         "8eff036115647bc93867f07af4b118021e1a6f14b13133571643b1066e1528811644e97e22cc6b9da44b6bba7d573230"
         "e4744d30aa22dd5c826606f4770590b2122dbc587bbf831b166c137a1d87a5b3236f3a14022bbf90ca7ed890d3fd516e"
         "5b5196c7cbb4d77f10ceb26e17a6c9b6bb259bdb5dccf3a5c4bd8cda65154e7511382fdd19d128c8c8c5cee368ef3897"
         "d40035d21bc430b57262479dc3ea06277c7680ace462dc3780e9140845d431e550106f15748785d7796a1063cff2ca7f"
         "0927879267500f31e123685dfe56521992d6d0eede96f7efa385466503c9ac6bb88ba1fa43b53e8b98e9e7834feb83e1"
         "854ef3dc869fc9d41939ff7a1a3b90bb",
         "af72c7651f340775b8d72c76b0353fb29c36cb023d42875fb4294e7f3d575129"},
    };
    for (const EncryptionVector& vector : encryption_vectors) {
        CBLSSecretKey secret;
        BOOST_REQUIRE(secret.SetHexStr(vector.secret, BLSCurve::Bls24_509));
        CBLSPublicKey other;
        BOOST_REQUIRE(other.SetHexStr(vector.public_key, BLSScheme::Bls24));
        // The key is not exposed: a blob encrypted to the other party's key with this secret as
        // the ephemeral one opens with the key of the reference
        CBLSPublicKey shared;
        BOOST_REQUIRE(shared.DHKeyExchange(secret, other));
        const auto encoding{shared.ToByteVector()};
        BOOST_REQUIRE_EQUAL(encoding.size(), bls24::G2_SIZE);
        std::vector<uint8_t> preimage{0x09, 'B', 'L', 'S', '2', '4', '-', 'I', 'E', 'S'};
        preimage.insert(preimage.end(), encoding.begin(), encoding.end());
        uint256 key;
        CSHA256().Write(preimage.data(), preimage.size()).Finalize(key.begin());
        BOOST_CHECK_EQUAL(HexStr(key), vector.key);
        BOOST_CHECK(key == (HashWriter{} << std::string{"BLS24-IES"} << Span{encoding}).GetSHA256());
    }

    // The proof of possession of an operator key: secret, m_pop (of a registration), proof
    struct PossessionVector {
        const char* secret;
        const char* m_pop;
        const char* proof;
    };
    const PossessionVector possession_vectors[]{
        {"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "00000002",
         "c0e1d2f4c85be2832d8d39557485fbb17d690362440327fb9c4ed2e6f210b5c6",
         "9023e1f380366efbc9b91f08a1d5e344ab4bf38c690d4e1c838e5817e679aa042db83dabba9bcca1b4c94ff607182111"
         "6291fb28bbb0f0fead28e7b41e92b062"},
        {"00d4ddd14bee191aecceab6ad208a8fcb31bea4b0b71925a15c7de5d448fc9d22f35c51843171825ca4fa88b88f04328"
         "f7a9e613",
         "ed5054714505a8b3b5e294b371854804cee36ac7c153fb986eab942eeb5bc7c6",
         "adcd62761a6cc6749f1ac97a8b4cd665b841b413470b41b628f7c466e269cd5da50e9922d075593e718626f83207cb00"
         "afa3438aa829984edf88c72e56dda5d8"},
    };
    for (const PossessionVector& vector : possession_vectors) {
        const Secret secret{secret_of(vector.secret)};
        const uint256 m_pop{id_of(vector.m_pop)};
        const bls24::G1 proof{bls24::ProvePossession(secret.data(), m_pop)};
        BOOST_CHECK_EQUAL(HexStr(Encoded(proof)), vector.proof);
        BOOST_CHECK(bls24::VerifyPossession(bls24::PublicKeyOf(secret.data()), proof, m_pop));
    }
}

BOOST_AUTO_TEST_CASE(secret_arithmetic_at_the_edges)
{
    // The sum of secret keys and the value of a polynomial with secret coefficients are computed
    // in words of fixed width. Against the group: the key of a sum is the sum of the keys, and
    // the key of a share is the verification vector at the id, which RELIC computes on its own.
    FastRandomContext rng{uint256{33}};
    const bls24::Scalar order{bls24::GroupOrder()};
    Secret one{}, order_less_one;
    one.back() = 1;
    std::copy(order.begin(), order.end(), order_less_one.begin());
    order_less_one.back() -= 1;
    std::vector<Secret> edges{one, order_less_one};
    // 2^384, the first number that needs the seventh word, and the largest number below it
    Secret word_edge{};
    word_edge[bls24::SCALAR_SIZE - 49] = 1;
    edges.push_back(word_edge);
    Secret below_word_edge{};
    std::fill(below_word_edge.end() - 48, below_word_edge.end(), 0xff);
    edges.push_back(below_word_edge);
    for (int i{0}; i < 4; i++) edges.push_back(RandomSecret(rng));

    for (const Secret& a : edges) {
        for (const Secret& b : edges) {
            Secret sum;
            bls24::ScalarAdd(sum.data(), a.data(), b.data());
            bls24::G2 expected{bls24::PublicKeyOf(a.data())};
            expected.Add(bls24::PublicKeyOf(b.data()));
            if (expected.IsInfinity()) {
                // a + b is the order: the sum is zero, which is no secret key
                BOOST_CHECK(std::all_of(sum.begin(), sum.end(), [](uint8_t byte) { return byte == 0; }));
                continue;
            }
            BOOST_REQUIRE(bls24::IsSecretScalar(sum.data()));
            BOOST_CHECK(bls24::PublicKeyOf(sum.data()) == expected);
        }
    }

    // Polynomials whose coefficients are the edges, at ids that are the edges of an id
    uint256 id_one{1}, id_max, id_random{rng.rand256()};
    std::fill(id_max.begin(), id_max.end(), 0xff);
    for (size_t first{0}; first + 3 <= edges.size(); first++) {
        std::vector<const uint8_t*> coefficients;
        std::vector<bls24::G2> keys;
        for (size_t i{first}; i < first + 3; i++) {
            coefficients.push_back(edges[i].data());
            keys.push_back(bls24::PublicKeyOf(edges[i].data()));
        }
        std::vector<const bls24::G2*> vvec;
        vvec.reserve(keys.size());
        for (const bls24::G2& key : keys) vvec.push_back(&key);
        for (const uint256& id : {id_one, id_max, id_random}) {
            Secret share;
            BOOST_REQUIRE(bls24::SecretKeyShare(share.data(), coefficients, id));
            bls24::G2 expected;
            BOOST_REQUIRE(bls24::PublicKeyShare(expected, vvec, id));
            BOOST_CHECK(std::lexicographical_compare(share.begin(), share.end(), order.begin(), order.end()));
            if (expected.IsInfinity()) continue;
            BOOST_CHECK(bls24::PublicKeyOf(share.data()) == expected);
        }
    }
}

BOOST_AUTO_TEST_CASE(secret_arithmetic_in_words_of_32_and_64_bits)
{
    // A host without an integer of 128 bits computes on words of 32 bits, a host with one on
    // words of 64. Both are instances of one template, so the words of 32 bits can be run on
    // any host: here against what the build computes with, and where the host has both, one
    // against the other in the products the public functions do not reach.
    using Narrow = bls24::fr::Field<uint32_t>;
    FastRandomContext rng{uint256{35}};
    const bls24::Scalar order{bls24::GroupOrder()};
    std::vector<Secret> values;
    Secret zero{}, all_ones;
    std::fill(all_ones.begin(), all_ones.end(), 0xff);
    values.push_back(zero);
    values.push_back(all_ones);
    for (const int delta : {-1, 0, 1}) {
        Secret near_order;
        std::copy(order.begin(), order.end(), near_order.begin());
        near_order.back() = static_cast<uint8_t>(near_order.back() + delta);
        values.push_back(near_order);
    }
    // Around every boundary of a word of 32 bits: 2^(32k) and the number below it
    for (size_t k{0}; k < bls24::SCALAR_SIZE / 4; k++) {
        Secret power{}, below{};
        power[bls24::SCALAR_SIZE - 1 - 4 * k] = 1;
        std::fill(below.end() - 4 * k, below.end(), 0xff);
        values.push_back(power);
        values.push_back(below);
    }
    // Every byte random: above the group order as often as not
    for (int i{0}; i < 30; i++) {
        Secret random;
        rng.fillrand(MakeWritableByteSpan(random));
        values.push_back(random);
    }

    for (const Secret& a : values) {
        for (const Secret& b : values) {
            Secret narrow, built;
            Narrow::AddBytes(narrow.data(), a.data(), b.data());
            bls24::ScalarAdd(built.data(), a.data(), b.data());
            BOOST_REQUIRE(narrow == built);
            BOOST_CHECK(std::lexicographical_compare(narrow.begin(), narrow.end(), order.begin(), order.end()));
#ifdef __SIZEOF_INT128__
            using Wide = bls24::fr::Field<uint64_t>;
            Secret narrow_product, wide_product;
            Narrow::Store(narrow_product.data(),
                          Narrow::MontgomeryMul(Narrow::ToMontgomery(Narrow::Load(a.data(), a.size())),
                                                Narrow::Load(b.data(), b.size())));
            Wide::Store(wide_product.data(), Wide::MontgomeryMul(Wide::ToMontgomery(Wide::Load(a.data(), a.size())),
                                                                 Wide::Load(b.data(), b.size())));
            BOOST_REQUIRE(narrow_product == wide_product);
#endif
        }
    }

    // Polynomials of one to nine of these coefficients at ids that are the edges of an id
    uint256 id_one{1}, id_max, id_high;
    std::fill(id_max.begin(), id_max.end(), 0xff);
    *(id_high.end() - 1) = 0x80;
    for (size_t first{0}; first < values.size(); first++) {
        const size_t count{1 + first % 9};
        std::vector<const uint8_t*> coefficients;
        for (size_t i{0}; i < count; i++)
            coefficients.push_back(values[(first + 7 * i) % values.size()].data());
        for (const uint256& id : {id_one, id_max, id_high, rng.rand256()}) {
            Secret narrow, built;
            Narrow::Evaluate(narrow.data(), coefficients.data(), coefficients.size(), id.begin(), id.size());
            BOOST_REQUIRE(bls24::SecretKeyShare(built.data(), coefficients, id));
            BOOST_REQUIRE(narrow == built);
        }
    }

    // The constants of both widths are the same numbers
    BOOST_CHECK_EQUAL(Narrow::WORDS, 14U);
    for (size_t i{0}; i < Narrow::WORDS; i++) {
        BOOST_CHECK_EQUAL(Narrow::ORDER[i], static_cast<uint32_t>(bls24::fr::ORDER_64[i / 2] >> (32 * (i % 2))));
    }
    BOOST_CHECK_EQUAL(static_cast<uint32_t>(uint64_t{Narrow::ORDER[0]} * Narrow::NEGATIVE_INVERSE), 0xffffffffU);
}

BOOST_AUTO_TEST_CASE(no_share_for_id_zero)
{
    // The polynomial at zero is the secret of the quorum: no member is given that share, and no
    // public key share is computed for it, which Recover() refuses too
    FastRandomContext rng{uint256{32}};
    Quorum quorum{rng, 3, 2};
    std::vector<const uint8_t*> coefficients;
    coefficients.reserve(quorum.coefficients.size());
    for (const Secret& coefficient : quorum.coefficients) coefficients.push_back(coefficient.data());
    std::vector<const bls24::G2*> vvec;
    vvec.reserve(quorum.verification_vector.size());
    for (const bls24::G2& coefficient : quorum.verification_vector) vvec.push_back(&coefficient);

    Secret share;
    bls24::G2 pk_share;
    BOOST_CHECK(!bls24::SecretKeyShare(share.data(), coefficients, uint256{}));
    BOOST_CHECK(!bls24::PublicKeyShare(pk_share, vvec, uint256{}));
    BOOST_CHECK(bls24::SecretKeyShare(share.data(), coefficients, uint256{1}));
    BOOST_CHECK(bls24::PublicKeyShare(pk_share, vvec, uint256{1}));
    BOOST_CHECK(pk_share == bls24::PublicKeyOf(share.data()));

    CBLSSecretKey wrapped_share;
    std::vector<CBLSSecretKey> wrapped_coefficients(2);
    for (auto& coefficient : wrapped_coefficients) coefficient.MakeNewKey(BLSCurve::Bls24_509);
    BOOST_CHECK(!wrapped_share.SecretKeyShare(wrapped_coefficients, CBLSId{uint256{}}));
    BOOST_CHECK(!wrapped_share.IsValid());
    CBLSPublicKey wrapped_pk_share;
    std::vector<CBLSPublicKey> wrapped_vvec{wrapped_coefficients[0].GetPublicKey(), wrapped_coefficients[1].GetPublicKey()};
    BOOST_CHECK(!wrapped_pk_share.PublicKeyShare(wrapped_vvec, CBLSId{uint256{}}));
    BOOST_CHECK(!wrapped_pk_share.IsValid());
}

BOOST_AUTO_TEST_CASE(weighted_sum_of_many_points)
{
    // Up to ten points of G2 are summed by RELIC's interleaving, more by the bucket method over
    // the images of the points under the endomorphism. Both against the sum of the single
    // multiples, with the factors that are special: zero, one, the order less one, the order,
    // more than the order, and with a point at infinity among the points.
    FastRandomContext rng{uint256{31}};
    const bls24::Scalar order{bls24::GroupOrder()};
    for (const size_t count : {1U, 2U, 9U, 10U, 11U, 12U, 16U, 33U, 67U, 150U}) {
        std::vector<bls24::G2> points;
        std::vector<bls24::Scalar> factors;
        for (size_t i{0}; i < count; i++) {
            points.push_back(bls24::PublicKeyOf(RandomSecret(rng).data()));
            factors.push_back(RandomSecret(rng));
        }
        const auto set = [&](size_t index, const bls24::Scalar& factor) {
            if (index < count) factors[index] = factor;
        };
        bls24::Scalar zero{}, one{}, order_less_one{order}, above_order{order};
        one.back() = 1;
        order_less_one.back() -= 1;
        above_order.back() += 5;
        set(0, order_less_one);
        set(3, zero);
        set(4, one);
        set(5, order);
        set(6, above_order);
        if (count > 7) points[7] = bls24::G2{};
        // 409 bits is not all a factor can have: every bit of its 52 bytes set
        if (count > 8) factors[8].fill(0xff);

        bls24::G2 expected;
        for (size_t i{0}; i < count; i++) {
            bls24::G2 multiple{points[i]};
            multiple.Mul(factors[i].data());
            expected.Add(multiple);
        }
        std::vector<const bls24::G2*> pointers;
        pointers.reserve(points.size());
        for (const bls24::G2& point : points) pointers.push_back(&point);
        const bls24::G2 sum{bls24::WeightedSum(Span<const bls24::G2* const>{pointers}, factors)};
        BOOST_CHECK_MESSAGE(sum == expected, "sum of " << count << " points");
        BOOST_CHECK_EQUAL(HexStr(Encoded(sum)), HexStr(Encoded(expected)));
    }
}

BOOST_AUTO_TEST_CASE(recovery_rejects_bad_shares)
{
    FastRandomContext rng{uint256{7}};
    const Quorum quorum{rng, 5, 3};
    const uint256 hash{rng.rand256()};
    std::vector<bls24::G1> shares;
    for (size_t i{0}; i < 3; i++) {
        shares.push_back(bls24::Sign(quorum.shares[i].data(), hash));
    }
    const std::vector<const bls24::G1*> pointers{&shares[0], &shares[1], &shares[2]};
    bls24::G1 recovered;

    // Two shares of one id, the id zero, and counts that do not match
    BOOST_CHECK(!bls24::Recover(recovered, pointers, std::vector{quorum.ids[0], quorum.ids[1], quorum.ids[1]}));
    BOOST_CHECK(!bls24::Recover(recovered, pointers, std::vector{quorum.ids[0], quorum.ids[1], uint256{}}));
    BOOST_CHECK(!bls24::Recover(recovered, pointers, std::vector{quorum.ids[0], quorum.ids[1]}));
    BOOST_CHECK(!bls24::Recover(recovered, {}, {}));

    // A share under the wrong id recovers a signature that does not verify
    BOOST_REQUIRE(bls24::Recover(recovered, pointers, std::vector{quorum.ids[0], quorum.ids[1], quorum.ids[3]}));
    BOOST_CHECK(!bls24::Verify(quorum.PublicKey(), hash, recovered));
    BOOST_REQUIRE(bls24::Recover(recovered, pointers, std::vector{quorum.ids[0], quorum.ids[1], quorum.ids[2]}));
    BOOST_CHECK(bls24::Verify(quorum.PublicKey(), hash, recovered));
}

BOOST_AUTO_TEST_CASE(proof_of_possession)
{
    FastRandomContext rng{uint256{8}};
    const Secret secret{RandomSecret(rng)}, other{RandomSecret(rng)};
    const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
    const uint256 m_pop{rng.rand256()};
    const bls24::G1 proof{bls24::ProvePossession(secret.data(), m_pop)};
    BOOST_CHECK(bls24::VerifyPossession(pk, proof, m_pop));
    BOOST_CHECK(!bls24::VerifyPossession(bls24::PublicKeyOf(other.data()), proof, m_pop));
    BOOST_CHECK(!bls24::VerifyPossession(pk, bls24::ProvePossession(other.data(), m_pop), m_pop));
    BOOST_CHECK(!bls24::VerifyPossession(bls24::G2{}, bls24::G1{}, m_pop));

    // A proof is for what it was made for: not for an m_pop that differs in any byte
    for (size_t i{0}; i < m_pop.size(); i += 7) {
        uint256 other_m_pop{m_pop};
        other_m_pop.data()[i] ^= 1;
        BOOST_CHECK(!bls24::VerifyPossession(pk, proof, other_m_pop));
    }
    // and a proof over m_pop is no signature of m_pop, nor a signature a proof
    BOOST_CHECK(!bls24::Verify(pk, m_pop, proof));
    BOOST_CHECK(!bls24::VerifyPossession(pk, bls24::Sign(secret.data(), m_pop), m_pop));

    // A proof is no signature of the key's bytes as a message, and the other way round
    const uint256 hash{rng.rand256()};
    BOOST_CHECK(!(bls24::HashToG1(hash, bls24::SIG_DST) == bls24::HashToG1(hash, bls24::POP_DST)));
}

BOOST_AUTO_TEST_CASE(key_registration_does_not_wait_for_the_quorum_switch)
{
    // A masternode registers its key on the curve before any quorum is on it: the check of the key and
    // its proof of possession takes the library's types, which decode whether the switch is on or not
    const auto registers{[](Span<const uint8_t> pubkey, Span<const uint8_t> pop, const uint256& m_pop) {
        bls24::G2 pk;
        bls24::G1 proof;
        return pk.Decode(pubkey) && !pk.IsInfinity() && proof.Decode(pop) && bls24::VerifyPossession(pk, proof, m_pop);
    }};
    FastRandomContext rng{uint256{10}};
    const Secret secret{RandomSecret(rng)};
    const uint256 m_pop{rng.rand256()}, other_m_pop{rng.rand256()};
    const KeyBytes pubkey{Encoded(bls24::PublicKeyOf(secret.data()))};
    const SigBytes pop{Encoded(bls24::ProvePossession(secret.data(), m_pop))};

    bls24::SetEnabled(false);
    BOOST_CHECK(registers(pubkey, pop, m_pop));
    BOOST_CHECK(!registers(pubkey, pop, other_m_pop));
    BOOST_CHECK(!registers(pubkey, Encoded(bls24::Sign(secret.data(), m_pop)), m_pop));
    KeyBytes not_a_key{pubkey};
    not_a_key[KeyBytes{}.size() - 1] ^= 1;
    BOOST_CHECK(!registers(not_a_key, pop, m_pop));
    BOOST_CHECK(!registers(Encoded(bls24::G2{}), Encoded(bls24::G1{}), m_pop));
    BOOST_CHECK(!registers(Span{pubkey}.first(pubkey.size() - 1), pop, m_pop));

    // Core's own objects are what waits for the switch: they read no key of the curve while it is off
    CBLSPublicKey wrapped;
    wrapped.SetBytes(pubkey, BLSScheme::Bls24);
    BOOST_CHECK(!wrapped.IsValid());
    bls24::SetEnabled(true);
    wrapped.SetBytes(pubkey, BLSScheme::Bls24);
    BOOST_CHECK(wrapped.IsValid());
    BOOST_CHECK(registers(pubkey, pop, m_pop));
}

BOOST_AUTO_TEST_CASE(worker_cache_replaced_while_its_shares_are_queued)
{
    // A DKG session starts the public key shares of its members on the worker pool and is replaced by the next
    // session, or ends, while most of them wait and one or two run. The shares that wait are not computed, the
    // ones that run finish on what they hold themselves, and the next session's shares are what they are
    // computed to be without a pool.
    constexpr size_t THRESHOLD{5}, MEMBERS{24};
    auto vvec{std::make_shared<std::vector<CBLSPublicKey>>()};
    for (size_t i{0}; i < THRESHOLD; i++) {
        CBLSSecretKey coefficient;
        coefficient.MakeNewKey(BLSCurve::Bls24_509);
        vvec->push_back(coefficient.GetPublicKey());
    }
    std::vector<CBLSId> ids;
    for (size_t i{0}; i < MEMBERS; i++)
        ids.emplace_back(InsecureRand256());

    CBLSWorker worker;
    worker.Start(2);
    for (int round{0}; round < 6; round++) {
        auto session{std::make_unique<CBLSWorkerCache>(worker)};
        for (const CBLSId& id : ids)
            session->PrecomputePubKeyShare(id.GetHash(), vvec, id);
        if (round % 2 == 1) {
            // One share is done and others run when the session goes
            BOOST_CHECK(session->BuildPubKeyShare(ids[0].GetHash(), vvec, ids[0]) ==
                        CBLSWorker::BuildPubKeyShare(vvec, ids[0]));
        }
        // Replaced at once: the next session queues its own shares behind what is left of this one's
        auto next{std::make_unique<CBLSWorkerCache>(worker)};
        session.reset();
        for (const CBLSId& id : ids)
            next->PrecomputePubKeyShare(id.GetHash(), vvec, id);
        for (const size_t member : {size_t{1}, MEMBERS / 2, MEMBERS - 1}) {
            BOOST_CHECK(next->BuildPubKeyShare(ids[member].GetHash(), vvec, ids[member]) ==
                        CBLSWorker::BuildPubKeyShare(vvec, ids[member]));
        }
    }
    // The last session goes with shares in the queue, and the pool stops with them there
    {
        CBLSWorkerCache last{worker};
        for (const CBLSId& id : ids)
            last.PrecomputePubKeyShare(id.GetHash(), vvec, id);
    }
    worker.Stop();
}

BOOST_AUTO_TEST_CASE(revealed_shares_in_one_equation)
{
    // What a justification of a DKG on BLS24-509 is checked by (CDKGSession::ReceiveMessage): the shares a dealer
    // reveals to the members that complained, all in one equation against its verification vector. The result is
    // that of checking each share by itself, at the price of one.
    constexpr size_t THRESHOLD{2 * CBLSWorker::REVEALED_SHARES_MIN_PART + 2}, SHARES{12};
    std::vector<CBLSSecretKey> coefficients(THRESHOLD);
    auto vvec{std::make_shared<std::vector<CBLSPublicKey>>()};
    for (CBLSSecretKey& coefficient : coefficients) {
        coefficient.MakeNewKey(BLSCurve::Bls24_509);
        vvec->push_back(coefficient.GetPublicKey());
    }
    std::vector<CBLSId> ids;
    std::vector<CBLSSecretKey> shares;
    for (size_t i{0}; i < SHARES; i++) {
        ids.emplace_back(InsecureRand256());
        BOOST_REQUIRE(shares.emplace_back().SecretKeyShare(coefficients, ids.back()));
    }
    const auto single = [&](const CBLSId& id, const CBLSSecretKey& share) {
        CBLSPublicKey expected;
        return expected.PublicKeyShare(*vvec, id) && expected == share.GetPublicKey();
    };
    // The share plus or minus one: a share that is wrong by a known amount
    const auto moved = [](const CBLSSecretKey& share, int by) {
        std::vector<uint8_t> bytes{share.ToByteVector()};
        BOOST_REQUIRE(bytes.back() > 0 && bytes.back() < 255);
        bytes.back() = static_cast<uint8_t>(bytes.back() + by);
        return CBLSSecretKey{bytes, BLSCurve::Bls24_509};
    };

    CBLSWorker worker;
    worker.Start(2);
    BOOST_CHECK(worker.VerifyRevealedShares(ids, vvec, shares));
    BOOST_CHECK(worker.VerifyRevealedShares(Span{ids}.first(1), vvec, Span{shares}.first(1)));
    for (size_t i{0}; i < SHARES; i++) {
        BOOST_CHECK(single(ids[i], shares[i]));
    }

    // One wrong share among them, wherever it is, and one alone
    for (const size_t wrong : {size_t{0}, SHARES / 2, SHARES - 1}) {
        std::vector<CBLSSecretKey> altered{shares};
        altered[wrong] = shares[(wrong + 1) % SHARES];
        BOOST_CHECK(!single(ids[wrong], altered[wrong]));
        BOOST_CHECK(!worker.VerifyRevealedShares(ids, vvec, altered));
        BOOST_CHECK(!worker.VerifyRevealedShares(Span{ids}.subspan(wrong, 1), vvec, Span{altered}.subspan(wrong, 1)));
    }
    // Two shares in each other's place
    {
        std::vector<CBLSSecretKey> swapped{shares};
        std::swap(swapped[2], swapped[7]);
        BOOST_CHECK(!worker.VerifyRevealedShares(ids, vvec, swapped));
    }
    // Two wrong shares whose errors cancel: their sum is the sum of the right ones, so that an equation without
    // factors holds for them. The factors are what a dealer cannot foresee.
    {
        size_t a{0}, b{1};
        while (shares[a].ToByteVector().back() % 255 == 0)
            a += 2;
        while (shares[b].ToByteVector().back() % 255 == 0)
            b += 2;
        BOOST_REQUIRE(a < SHARES && b < SHARES);
        std::vector<CBLSSecretKey> cancelling{shares};
        cancelling[a] = moved(shares[a], +1);
        cancelling[b] = moved(shares[b], -1);
        BOOST_CHECK(!single(ids[a], cancelling[a]));
        BOOST_CHECK(!single(ids[b], cancelling[b]));
        CBLSPublicKey right{shares[a].GetPublicKey()}, wrong{cancelling[a].GetPublicKey()};
        right.AggregateInsecure(shares[b].GetPublicKey());
        wrong.AggregateInsecure(cancelling[b].GetPublicKey());
        BOOST_CHECK(right == wrong);
        for (int attempt{0}; attempt < 4; attempt++) {
            BOOST_CHECK(!worker.VerifyRevealedShares(ids, vvec, cancelling));
        }
    }
    // Another polynomial
    {
        auto other{std::make_shared<std::vector<CBLSPublicKey>>(*vvec)};
        std::swap((*other)[1], (*other)[2]);
        BOOST_CHECK(!worker.VerifyRevealedShares(ids, other, shares));
    }

    // What is no set of shares of this curve
    BOOST_CHECK(!worker.VerifyRevealedShares(ids, nullptr, shares));
    BOOST_CHECK(!worker.VerifyRevealedShares(ids, std::make_shared<std::vector<CBLSPublicKey>>(), shares));
    BOOST_CHECK(!worker.VerifyRevealedShares({}, vvec, {}));
    BOOST_CHECK(!worker.VerifyRevealedShares(ids, vvec, Span{shares}.first(SHARES - 1)));
    {
        std::vector<CBLSSecretKey> with_none{shares};
        with_none[3] = CBLSSecretKey{};
        BOOST_CHECK(!worker.VerifyRevealedShares(ids, vvec, with_none));
        std::vector<CBLSSecretKey> other_curve{shares};
        other_curve[3].MakeNewKey(BLSCurve::Bls12_381);
        BOOST_CHECK(!worker.VerifyRevealedShares(ids, vvec, other_curve));
        std::vector<CBLSId> no_id{ids};
        no_id[3] = CBLSId{};
        BOOST_CHECK(!worker.VerifyRevealedShares(no_id, vvec, shares));
    }
    worker.Stop();

    // The sum in parts, wherever it is cut, and the generator's part alone
    std::vector<CBLSRevealedShares::Weight> weights(ids.size());
    for (CBLSRevealedShares::Weight& weight : weights) {
        GetRandBytes(weight);
    }
    const auto check{CBLSRevealedShares::Make(*vvec, ids, shares, weights)};
    BOOST_REQUIRE(check);
    // A weight of zero would let any share pass, so none is taken
    std::vector<CBLSRevealedShares::Weight> with_zero{weights};
    with_zero[1].fill(0);
    BOOST_CHECK(!CBLSRevealedShares::Make(*vvec, ids, shares, with_zero));
    BOOST_CHECK(!CBLSRevealedShares::Make(*vvec, Span{ids}.first(1), Span{shares}.first(1), Span{with_zero}.subspan(1, 1)));
    BOOST_CHECK_EQUAL(check->Points(), THRESHOLD + 1);
    for (const size_t cut : {size_t{1}, THRESHOLD / 3, THRESHOLD}) {
        BOOST_CHECK(CBLSRevealedShares::Holds(std::array{check->SumOf(0, cut), check->SumOf(cut, THRESHOLD + 1)}));
        // A part left out
        BOOST_CHECK(!CBLSRevealedShares::Holds(std::array{check->SumOf(cut, THRESHOLD + 1)}));
    }
    BOOST_CHECK(!CBLSRevealedShares::Holds(std::array{check->SumOf(0, THRESHOLD)}));
}

BOOST_AUTO_TEST_CASE(every_thread_can_use_the_curve)
{
    // RELIC keeps the curve in a context of the thread, set up on first use
    FastRandomContext rng{uint256{9}};
    const Secret secret{RandomSecret(rng)};
    const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
    const uint256 hash{rng.rand256()};
    const SigBytes expected{Encoded(bls24::Sign(secret.data(), hash))};

    std::array<bool, 4> ok{};
    std::vector<std::thread> threads;
    for (size_t i{0}; i < ok.size(); i++) {
        threads.emplace_back([&, i] {
            const bls24::G1 sig{bls24::Sign(secret.data(), hash)};
            bls24::G1 bad;
            ok[i] = Encoded(sig) == expected && bls24::Verify(pk, hash, sig) && !bad.Decode(SigBytes{}) &&
                    bls24::Verify(pk, hash, sig);
        });
    }
    for (std::thread& thread : threads) thread.join();
    for (const bool result : ok) BOOST_CHECK(result);

    // Whatever a thread does first sets the context up: making a point, asking whether one is
    // the point at infinity, or reading a key or a signature off the wire as a node does with
    // what a peer sent
    CBLSSecretKey sk;
    sk.SetBytes(secret, BLSCurve::Bls24_509);
    const auto pk_bytes{sk.GetPublicKey().ToByteVector(BLSScheme::Bls24)};
    const auto sig_bytes{sk.Sign(hash).ToByteVector(BLSScheme::Bls24)};
    const bls24::G1 infinity_g1;
    const bls24::G2 infinity_g2;
    const std::vector<std::function<bool()>> first_uses{
        [] { return bls24::G1{}.IsInfinity(); },
        [] { return bls24::G2{}.IsInfinity(); },
        [&] { return infinity_g1.IsInfinity() && infinity_g2.IsInfinity(); },
        [&] { return !pk.IsInfinity(); },
        [&] {
            CBLSPublicKey read;
            read.SetBytes(pk_bytes, BLSScheme::Bls24);
            return read.IsValid() && read == sk.GetPublicKey();
        },
        [&] {
            CBLSSignature read;
            read.SetBytes(sig_bytes, BLSScheme::Bls24);
            return read.IsValid() && read.VerifyInsecure(sk.GetPublicKey(), hash);
        },
        [&] {
            CBLSSecretKey fresh;
            fresh.MakeNewKey(BLSCurve::Bls24_509);
            return fresh.IsValid() && fresh.ProvePossession(uint256::ONE).VerifyPossession(fresh.GetPublicKey(), uint256::ONE);
        },
        [&] { return bls24::IsSecretScalar(secret.data()); },
    };
    std::vector<char> first_ok(first_uses.size(), 0);
    threads.clear();
    for (size_t i{0}; i < first_uses.size(); i++) {
        threads.emplace_back([&, i] { first_ok[i] = first_uses[i]() ? 1 : 0; });
    }
    for (std::thread& thread : threads) thread.join();
    for (size_t i{0}; i < first_ok.size(); i++) BOOST_CHECK_MESSAGE(first_ok[i] == 1, "first use " << i);
}

BOOST_AUTO_TEST_CASE(the_largest_quorum_fits_a_small_stack)
{
    // Threads other than the first have 512 kB of stack on some hosts. What a member of a quorum
    // of 400 with a threshold of 240 computes must fit, whatever it leaves to RELIC: a public key
    // share, a recovered signature, the sum of all verification vectors' first entries, the
    // verification of an aggregate and of a single signature.
    FastRandomContext rng{uint256{77}};
    const size_t size{400}, threshold{240};
    std::vector<Secret> coefficients;
    std::vector<bls24::G2> verification_vector;
    std::vector<const bls24::G2*> vector_pointers;
    std::vector<bls24::Scalar> factors;
    for (size_t i{0}; i < size; i++) {
        coefficients.push_back(RandomSecret(rng));
        // Multiples of one point, which cost a fifth of what fresh keys would
        verification_vector.push_back(i == 0 ? bls24::PublicKeyOf(coefficients[0].data()) : verification_vector[0]);
        if (i != 0) verification_vector.back().Mul(coefficients[i].data());
        factors.push_back(RandomSecret(rng));
    }
    vector_pointers.reserve(verification_vector.size());
    for (const bls24::G2& point : verification_vector) {
        vector_pointers.push_back(&point);
    }
    const uint256 hash{rng.rand256()};
    std::vector<bls24::G1> shares;
    std::vector<const bls24::G1*> share_pointers;
    std::vector<uint256> ids;
    for (size_t i{0}; i < threshold; i++) {
        shares.push_back(bls24::Sign(coefficients[i].data(), hash));
        ids.push_back(Id(i));
    }
    share_pointers.reserve(shares.size());
    for (const bls24::G1& share : shares) {
        share_pointers.push_back(&share);
    }
    const bls24::G1 sig{bls24::Sign(coefficients[0].data(), hash)};
    std::vector<uint256> hashes(20);
    std::generate(hashes.begin(), hashes.end(), [&] { return rng.rand256(); });

    SmallStackWork work{[&] {
        bls24::G2 pk_share;
        bls24::G1 recovered;
        if (!bls24::PublicKeyShare(pk_share, Span{vector_pointers}.first(threshold), ids[1])) return false;
        if (!bls24::Recover(recovered, share_pointers, ids)) return false;
        if (bls24::WeightedSum(Span<const bls24::G2* const>{vector_pointers}, factors).IsInfinity()) return false;
        const auto share_factors{Span{factors}.first(threshold)};
        if (bls24::WeightedSum(Span<const bls24::G1* const>{share_pointers}, share_factors).IsInfinity()) return false;
        // The aggregate is not of these hashes: what is measured is the verification running
        if (bls24::VerifyAggregated(Span{vector_pointers}.first(hashes.size()), hashes, sig)) return false;
        return bls24::Verify(verification_vector[0], hash, sig);
    }};

    pthread_attr_t attributes;
    BOOST_REQUIRE_EQUAL(pthread_attr_init(&attributes), 0);
    BOOST_REQUIRE_EQUAL(pthread_attr_setstacksize(&attributes, SMALL_STACK), 0);
    pthread_t thread;
    BOOST_REQUIRE_EQUAL(pthread_create(&thread, &attributes, RunSmallStackWork, &work), 0);
    BOOST_REQUIRE_EQUAL(pthread_join(thread, nullptr), 0);
    pthread_attr_destroy(&attributes);
    BOOST_CHECK(work.ok);
}

// From here on the curve is used the way the rest of the code uses it: through the CBLS objects.

BOOST_AUTO_TEST_CASE(wrapper_objects_carry_their_curve)
{
    CBLSSecretKey sk;
    sk.MakeNewKey(BLSCurve::Bls24_509);
    BOOST_REQUIRE(sk.IsValid());
    BOOST_CHECK(sk.IsBls24());
    BOOST_CHECK(sk.GetCurve() == BLSCurve::Bls24_509);
    const CBLSPublicKey pk{sk.GetPublicKey()};
    const uint256 hash{InsecureRand256()};
    const CBLSSignature sig{sk.Sign(hash)};
    BOOST_CHECK(pk.IsValid() && pk.IsBls24());
    BOOST_CHECK(sig.IsValid() && sig.IsBls24());
    BOOST_CHECK(sig.VerifyInsecure(pk, hash));
    BOOST_CHECK(!sig.VerifyInsecure(pk, InsecureRand256()));

    // Sizes: a signature is the short object on this curve, a public key the long one
    BOOST_CHECK_EQUAL(sk.ToByteVector().size(), 52U);
    BOOST_CHECK_EQUAL(pk.ToByteVector().size(), 256U);
    BOOST_CHECK_EQUAL(sig.ToByteVector().size(), 64U);
    BOOST_CHECK_EQUAL(GetSerializeSize(sk), 52U);
    BOOST_CHECK_EQUAL(GetSerializeSize(pk), 256U);
    BOOST_CHECK_EQUAL(GetSerializeSize(sig), 64U);
    BOOST_CHECK_EQUAL(pk.ToString().size(), 512U);
    BOOST_CHECK_EQUAL(CBLSPublicKey::SizeFor(BLSScheme::Bls24), 256U);
    BOOST_CHECK_EQUAL(CBLSSignature::SizeFor(BLSScheme::Bls24), 64U);
    BOOST_CHECK_EQUAL(CBLSSecretKey::SizeFor(BLSCurve::Bls24_509), 52U);

    // Under a scheme of the other curve an object has no encoding. To ask for it is a mistake
    // of the caller that a debug build stops at, so what is checked is what the caller can ask.
    BOOST_CHECK(pk.EncodesAs(BLSScheme::Bls24) && !pk.EncodesAs(BLSScheme::Basic) && !pk.EncodesAs(BLSScheme::Legacy));
    BOOST_CHECK(sig.EncodesAs(BLSScheme::Bls24) && !sig.EncodesAs(BLSScheme::Basic) && !sig.EncodesAs(BLSScheme::Legacy));
    BOOST_CHECK(CBLSPublicKey{}.EncodesAs(BLSScheme::Basic) && CBLSPublicKey{}.EncodesAs(BLSScheme::Bls24));

    // An object of BLS12-381 is what it always was
    CBLSSecretKey sk381;
    sk381.MakeNewKey();
    BOOST_CHECK(!sk381.IsBls24());
    const CBLSPublicKey pk381{sk381.GetPublicKey()};
    const CBLSSignature sig381{sk381.Sign(hash)};
    BOOST_CHECK_EQUAL(GetSerializeSize(pk381), 48U);
    BOOST_CHECK_EQUAL(GetSerializeSize(sig381), 96U);
    BOOST_CHECK(pk381.EncodesAs(BLSScheme::Basic) && pk381.EncodesAs(BLSScheme::Legacy) &&
                !pk381.EncodesAs(BLSScheme::Bls24));
    BOOST_CHECK(sig381.VerifyInsecure(pk381, hash));

    // Objects of the two curves are never equal and never verify each other
    BOOST_CHECK(!(pk == pk381));
    BOOST_CHECK(!(sig == sig381));
    BOOST_CHECK(!sig.VerifyInsecure(pk381, hash));
    BOOST_CHECK(!sig381.VerifyInsecure(pk, hash));
    std::vector<CBLSPublicKey> mixed{pk, pk381};
    BOOST_CHECK(!sig.VerifySecureAggregated(mixed, hash));
    BOOST_CHECK(!sig381.VerifySecureAggregated(mixed, hash));
    BOOST_CHECK(!sig.VerifyAggregatedOfPossessedKeys(mixed, hash));
    BOOST_CHECK(!sig381.VerifyAggregatedOfPossessedKeys(mixed, hash));

    // An object that is not set has no curve and takes the size of the scheme asked for
    BOOST_CHECK(!CBLSPublicKey{}.IsBls24());
    BOOST_CHECK_EQUAL(CBLSPublicKey{}.ToByteVector(BLSScheme::Bls24).size(), 256U);
    BOOST_CHECK_EQUAL(GetSerializeSize(CBLSSignature{}), 96U);
}

BOOST_AUTO_TEST_CASE(wrapper_serialization_names_the_scheme)
{
    CBLSSecretKey sk;
    sk.MakeNewKey(BLSCurve::Bls24_509);
    const CBLSPublicKey pk{sk.GetPublicKey()};
    const uint256 hash{InsecureRand256()};
    const CBLSSignature sig{sk.Sign(hash)};

    // Written under the scheme of its curve where none is named, read under the one named
    DataStream stream{};
    stream << pk << sig << sk;
    BOOST_CHECK_EQUAL(stream.size(), 256U + 64U + 52U);
    CBLSPublicKey pk2;
    CBLSSignature sig2;
    CBLSSecretKey sk2;
    pk2.Unserialize(stream, BLSScheme::Bls24);
    sig2.Unserialize(stream, BLSScheme::Bls24);
    sk2.Unserialize(stream, BLSCurve::Bls24_509);
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(pk2 == pk && sig2 == sig && sk2 == sk);
    BOOST_CHECK(pk2.GetHash() == pk.GetHash());

    // Zeros read as an object that is not set
    DataStream zeros{std::vector<uint8_t>(256 + 64, 0)};
    pk2.Unserialize(zeros, BLSScheme::Bls24);
    sig2.Unserialize(zeros, BLSScheme::Bls24);
    BOOST_CHECK(!pk2.IsValid() && !sig2.IsValid() && zeros.empty());

    // Anything else that is no encoding of a point of the subgroup fails the read
    for (const uint8_t fill : {uint8_t{0xff}, uint8_t{0x80}, uint8_t{0x01}}) {
        DataStream bad_pk{std::vector<uint8_t>(256, fill)};
        BOOST_CHECK_THROW(pk2.Unserialize(bad_pk, BLSScheme::Bls24), std::ios_base::failure);
        BOOST_CHECK(!pk2.IsValid());
        DataStream bad_sig{std::vector<uint8_t>(64, fill)};
        BOOST_CHECK_THROW(sig2.Unserialize(bad_sig, BLSScheme::Bls24), std::ios_base::failure);
        BOOST_CHECK(!sig2.IsValid());
    }
    // So does infinity, which is a point but neither a key nor a signature
    std::vector<uint8_t> infinity(64, 0);
    infinity[0] = 0xc0;
    DataStream infinite_sig{infinity};
    BOOST_CHECK_THROW(sig2.Unserialize(infinite_sig, BLSScheme::Bls24), std::ios_base::failure);
    // A secret key at or above the group order
    DataStream big_sk{std::vector<uint8_t>(52, 0xff)};
    BOOST_CHECK_THROW(sk2.Unserialize(big_sk, BLSCurve::Bls24_509), std::ios_base::failure);
    // And a read that runs out of bytes: the encodings of BLS12-381 are shorter
    DataStream short_pk{std::vector<uint8_t>(48, 0)};
    BOOST_CHECK_THROW(pk2.Unserialize(short_pk, BLSScheme::Bls24), std::ios_base::failure);

    // SetBytes and SetHexStr take the size of the scheme and nothing else
    CBLSPublicKey pk3;
    BOOST_CHECK(pk3.SetHexStr(pk.ToString(), BLSScheme::Bls24));
    BOOST_CHECK(pk3 == pk);
    BOOST_CHECK(!pk3.SetHexStr(pk.ToString()));
    BOOST_CHECK(!pk3.IsValid());
    pk3.SetBytes(pk.ToByteVector(), BLSScheme::Basic);
    BOOST_CHECK(!pk3.IsValid());
    CBLSSecretKey sk3{sk.ToByteVector(), BLSCurve::Bls24_509};
    BOOST_CHECK(sk3 == sk);
    BOOST_CHECK(!CBLSSecretKey{sk.ToByteVector()}.IsValid());

    // The lazy form keeps the bytes and decodes on first use
    CBLSLazySignature lazy;
    lazy.Set(sig);
    DataStream lazy_stream{};
    lazy_stream << lazy;
    BOOST_CHECK_EQUAL(lazy_stream.size(), 64U);
    CBLSLazySignature lazy2;
    lazy2.Unserialize(lazy_stream, BLSScheme::Bls24);
    BOOST_CHECK(lazy2.Get() == sig);
    BOOST_CHECK(lazy2 == lazy);
    BOOST_CHECK(lazy2.GetHash() == lazy.GetHash());
    BOOST_CHECK(lazy2.Get().VerifyInsecure(pk, hash));
    DataStream lazy_again{};
    lazy_again << lazy2;
    BOOST_CHECK_EQUAL(lazy_again.size(), 64U);
    // Bytes that are no signature decode to an object that is not set, as on BLS12-381
    DataStream lazy_bad{std::vector<uint8_t>(64, 0xff)};
    lazy2.Unserialize(lazy_bad, BLSScheme::Bls24);
    BOOST_CHECK(!lazy2.Get().IsValid());
    // A lazy signature of BLS12-381 is still 96 bytes
    CBLSSecretKey sk381;
    sk381.MakeNewKey();
    lazy.Set(sk381.Sign(hash));
    DataStream lazy381{};
    lazy381 << lazy;
    BOOST_CHECK_EQUAL(lazy381.size(), 96U);
}

BOOST_AUTO_TEST_CASE(wrapper_threshold_operations)
{
    constexpr size_t SIZE{5}, THRESHOLD{3};
    std::vector<CBLSSecretKey> coefficients(THRESHOLD);
    std::vector<CBLSPublicKey> verification_vector;
    for (CBLSSecretKey& coefficient : coefficients) {
        coefficient.MakeNewKey(BLSCurve::Bls24_509);
        verification_vector.push_back(coefficient.GetPublicKey());
    }
    const uint256 hash{InsecureRand256()};
    std::vector<CBLSId> ids;
    std::vector<CBLSSecretKey> shares(SIZE);
    std::vector<CBLSSignature> sig_shares;
    for (size_t i{0}; i < SIZE; i++) {
        ids.emplace_back(Id(i));
        BOOST_REQUIRE(shares[i].SecretKeyShare(coefficients, ids[i]));
        BOOST_CHECK(shares[i].IsBls24());
        CBLSPublicKey pk_share;
        BOOST_REQUIRE(pk_share.PublicKeyShare(verification_vector, ids[i]));
        BOOST_CHECK(pk_share == shares[i].GetPublicKey());
        sig_shares.push_back(shares[i].Sign(hash));
        BOOST_CHECK(sig_shares.back().VerifyInsecure(pk_share, hash));
    }
    CBLSSignature recovered;
    BOOST_REQUIRE(recovered.Recover(Span{sig_shares}.first(THRESHOLD), Span{ids}.first(THRESHOLD)));
    BOOST_CHECK(recovered.IsBls24());
    BOOST_CHECK(recovered.VerifyInsecure(verification_vector[0], hash));
    BOOST_CHECK(recovered == coefficients[0].Sign(hash));
    CBLSSignature recovered_again;
    BOOST_REQUIRE(recovered_again.Recover(Span{sig_shares}.last(THRESHOLD), Span{ids}.last(THRESHOLD)));
    BOOST_CHECK(recovered_again == recovered);

    // The DKG adds up the contributions of the members: keys, verification vectors, shares
    std::vector<CBLSSecretKey> two{coefficients[0], coefficients[1]};
    std::vector<CBLSPublicKey> two_pks{verification_vector[0], verification_vector[1]};
    const CBLSSecretKey sum{CBLSSecretKey::AggregateInsecure(two)};
    BOOST_CHECK(sum.GetPublicKey() == CBLSPublicKey::AggregateInsecure(two_pks));
    CBLSSecretKey running{coefficients[0]};
    running.AggregateInsecure(coefficients[1]);
    BOOST_CHECK(running == sum);
    std::vector<CBLSSignature> two_sigs{coefficients[0].Sign(hash), coefficients[1].Sign(hash)};
    BOOST_CHECK(CBLSSignature::AggregateInsecure(two_sigs).VerifyInsecure(sum.GetPublicKey(), hash));
    CBLSSignature difference{CBLSSignature::AggregateInsecure(two_sigs)};
    difference.SubInsecure(two_sigs[1]);
    BOOST_CHECK(difference == two_sigs[0]);

    // Shares of both curves in one recovery have no result
    CBLSSecretKey sk381;
    sk381.MakeNewKey();
    std::vector<CBLSSignature> mixed{sig_shares[0], sig_shares[1], sk381.Sign(hash)};
    BOOST_CHECK(!recovered.Recover(mixed, Span{ids}.first(THRESHOLD)));
    BOOST_CHECK(!recovered.IsValid());
}

BOOST_AUTO_TEST_CASE(wrapper_operator_key_operations)
{
    // What an operator key does for a quorum: it signs with the others into the members'
    // aggregate, it is verified in a batch under random weights, and it is the key the DKG
    // encrypts a member's share to.
    constexpr size_t N{4};
    const uint256 hash{InsecureRand256()};
    std::vector<CBLSSecretKey> sks(N);
    std::vector<CBLSPublicKey> pks;
    std::vector<CBLSSignature> sigs;
    for (CBLSSecretKey& sk : sks) {
        sk.MakeNewKey(BLSCurve::Bls24_509);
        pks.push_back(sk.GetPublicKey());
        sigs.push_back(sk.Sign(hash));
    }
    // The members' aggregate of this curve is the sum of the signatures, verified against the sum of the keys
    const CBLSSignature aggregate{CBLSSignature::AggregateInsecure(sigs)};
    BOOST_REQUIRE(aggregate.IsValid() && aggregate.IsBls24());
    BOOST_CHECK(aggregate.VerifyAggregatedOfPossessedKeys(pks, hash));
    BOOST_CHECK(!aggregate.VerifyAggregatedOfPossessedKeys(Span{pks}.first(N - 1), hash));
    BOOST_CHECK(!aggregate.VerifyAggregatedOfPossessedKeys(pks, InsecureRand256()));
    BOOST_CHECK(!aggregate.VerifyAggregatedOfPossessedKeys({}, hash));
    BOOST_CHECK(!sigs[0].VerifyAggregatedOfPossessedKeys(pks, hash));
    // One key is a sum of one
    BOOST_CHECK(sigs[0].VerifyAggregatedOfPossessedKeys(Span{pks}.first(1), hash));
    // The curve has no aggregate with factors: none is made, and nothing verifies as one
    BOOST_CHECK(!CBLSSignature::AggregateSecure(sigs, pks, hash).IsValid());
    BOOST_CHECK(!aggregate.VerifySecureAggregated(pks, hash));
    // Keys of BLS12-381 come with no proof of possession: their sum verifies nothing
    {
        std::vector<CBLSPublicKey> pks381;
        std::vector<CBLSSignature> sigs381;
        for (size_t i{0}; i < N; i++) {
            CBLSSecretKey sk381;
            sk381.MakeNewKey();
            pks381.push_back(sk381.GetPublicKey());
            sigs381.push_back(sk381.Sign(hash));
        }
        BOOST_CHECK(!CBLSSignature::AggregateInsecure(sigs381).VerifyAggregatedOfPossessedKeys(pks381, hash));
        BOOST_CHECK(CBLSSignature::AggregateSecure(sigs381, pks381, hash).VerifySecureAggregated(pks381, hash));
    }

    FastRandomContext rng{uint256{11}};
    const CBLSSecretKey weight{MakeBatchVerificationWeight(rng)};
    CBLSSignature weighted_sig{sigs[0]};
    CBLSPublicKey weighted_pk{pks[0]};
    weighted_sig.MulInsecure(weight);
    weighted_pk.MulInsecure(weight);
    BOOST_CHECK(weighted_sig.VerifyInsecure(weighted_pk, hash));
    BOOST_CHECK(!weighted_sig.VerifyInsecure(pks[0], hash));

    // Signatures of distinct messages, added up and verified in one go
    std::vector<uint256> hashes;
    std::vector<CBLSSignature> distinct;
    for (size_t i{0}; i < N; i++) {
        hashes.push_back(InsecureRand256());
        distinct.push_back(sks[i].Sign(hashes.back()));
    }
    const CBLSSignature sum{CBLSSignature::AggregateInsecure(distinct)};
    BOOST_CHECK(sum.VerifyInsecureAggregated(pks, hashes));
    std::swap(hashes[0], hashes[1]);
    BOOST_CHECK(!sum.VerifyInsecureAggregated(pks, hashes));

    // Both sides of a key exchange arrive at the same point
    CBLSPublicKey shared1, shared2;
    BOOST_REQUIRE(shared1.DHKeyExchange(sks[0], pks[1]));
    BOOST_REQUIRE(shared2.DHKeyExchange(sks[1], pks[0]));
    BOOST_CHECK(shared1 == shared2);
    BOOST_CHECK(shared1.IsBls24());
    CBLSSecretKey sk381;
    sk381.MakeNewKey();
    BOOST_CHECK(!shared1.DHKeyExchange(sk381, pks[1]));
    BOOST_CHECK(!shared1.DHKeyExchange(sks[0], sk381.GetPublicKey()));

    // A proof of possession is for the key that made it, and is no signature of a message
    const uint256 m_pop{uint256::ONE};
    const CBLSSignature proof{sks[0].ProvePossession(m_pop)};
    BOOST_CHECK(proof.VerifyPossession(pks[0], m_pop));
    BOOST_CHECK(!proof.VerifyPossession(pks[0], uint256::ZERO));
    BOOST_CHECK(!proof.VerifyPossession(pks[1], m_pop));
    BOOST_CHECK(!sigs[0].VerifyPossession(pks[0], m_pop));
    BOOST_CHECK(!sk381.ProvePossession(m_pop).IsValid());
}

BOOST_AUTO_TEST_CASE(batch_verifier_keeps_the_curves_apart)
{
    // A peer relays signatures of quorums on both curves, and they are verified in one batch. A
    // source is bad for a signature that does not verify and for nothing else.
    struct Signed {
        uint256 hash;
        CBLSSignature sig;
        CBLSPublicKey pk;
    };
    const auto sign = [](BLSCurve curve, bool valid) {
        CBLSSecretKey sk;
        sk.MakeNewKey(curve);
        Signed out{InsecureRand256(), {}, sk.GetPublicKey()};
        out.sig = sk.Sign(valid ? out.hash : InsecureRand256());
        return out;
    };
    for (const bool secure : {false, true}) {
        for (const bool per_message : {false, true}) {
            CBLSBatchVerifier<int, int> all_valid(secure, per_message);
            int id{0};
            for (const int source : {1, 2}) {
                for (const BLSCurve curve : {BLSCurve::Bls12_381, BLSCurve::Bls24_509, BLSCurve::Bls12_381}) {
                    const Signed msg{sign(curve, /*valid=*/true)};
                    all_valid.PushMessage(source, id++, msg.hash, msg.sig, msg.pk);
                }
            }
            all_valid.Verify();
            BOOST_CHECK(all_valid.badSources.empty());
            BOOST_CHECK(all_valid.badMessages.empty());

            // One source with signatures of both curves and nothing wrong, and a batch of one source
            CBLSBatchVerifier<int, int> one_source(secure, per_message);
            for (const BLSCurve curve : {BLSCurve::Bls12_381, BLSCurve::Bls24_509}) {
                const Signed msg{sign(curve, /*valid=*/true)};
                one_source.PushMessage(7, id++, msg.hash, msg.sig, msg.pk);
            }
            one_source.Verify();
            BOOST_CHECK(one_source.badSources.empty());

            // A bad signature on one curve does not taint what the same batch holds of the other
            for (const BLSCurve bad_curve : {BLSCurve::Bls12_381, BLSCurve::Bls24_509}) {
                CBLSBatchVerifier<int, int> one_bad(secure, per_message);
                std::set<int> expected_bad;
                id = 0;
                for (const int source : {1, 2, 3}) {
                    for (const BLSCurve curve : {BLSCurve::Bls12_381, BLSCurve::Bls24_509}) {
                        const bool valid{!(source == 2 && curve == bad_curve)};
                        if (!valid) expected_bad.insert(id);
                        const Signed msg{sign(curve, valid)};
                        one_bad.PushMessage(source, id++, msg.hash, msg.sig, msg.pk);
                    }
                }
                one_bad.Verify();
                BOOST_CHECK(one_bad.badSources == std::set<int>{2});
                if (per_message) BOOST_CHECK(one_bad.badMessages == expected_bad);
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
