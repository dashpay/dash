// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/bls24.h>

#include <bls24/fr.h>
#include <test/harness.h>

#include <algorithm>
#include <array>
#include <numeric>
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
    static const char text[] = "dash bls24 test m_pop";
    uint256 out;
    md_map_sh256(out.data(), reinterpret_cast<const uint8_t*>(text), sizeof(text) - 1);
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

// Known answers from reference/reference.py, an implementation of the curve, of RFC 9380's
// hash_to_curve and of the encodings that shares no code with RELIC or with the library.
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
        "886c71f1c9a51ae6aeec302981522c554f80479568fbd94cc88f13507a9dfb996eedbb728f17104aa0b8bdc129ef769a"
        "644f991180ed0ea144b6b335ea6c48a503de8a4c14160d408a6bea37ba5d3444acd95078eca5a76ca38efaf845f41385"
        "40b701bb015b5a69ce63d0c815b94d4a566e0860e776b2910be8fc05926fd0f60f97c7e528532cf37f3b8a21fdc07f53"
        "f2260d16bb6fa7aecfbce145377167600553784fe96252efecbb3720d2f07bc6f33dfd5aa25dbffd4510405463ffc9f3"
        "123cc561d1499dae80798048d9f46fdbfcbcd51c4508d60a0c46179bcbff78f80d597747c6b5b97953e9d62586992e2c"
        "2a1fc5462c47ae295c72638e85273f8f",
        "9f648f5d813a2e9a7b6dc583745e9f3807abda5c244fb5d08f2bc3f01265a62a",
        "91e28804c2ebe0526337db423c922fc1640205975ec5dabf1d3060c19f3a0dbfff4bb837e6e26f116f022c6cc0890e45"
        "70b25c96837c0b777e688380e6b4a85c",
        "aafbf5a3cd2fe32e289f071e79ec3350ae31771f79fae17a2c90e8c89169de6ba2b454d779debd0f617a0fa0b462f2bb"
        "8bfbd33139341e3006cf3c1d977ea9b6",
    },
    {
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000002",
        "a50ce576c31a4350aee4f7127a74762f5dfb38856dc4be7d09dea7bf69c37553b2654cf17bc33d9769c54c8cd0186cd5"
        "92479e25ea984976b40fd93e500779af0411ff2128c01174db8aa7da79cc39a57f32c321f48621c96a0d294076cf2a08"
        "8cb46dcba8c561f8bf36f9e60025be79ee11544e6143f4154f6a1e46f10a7dbf0dcc58b7ab7c1dfd780e6b85084ec5cf"
        "f69d8399e170cc4f35831c21d256fa8f320cf7bf47f62569923a7f4c3a96f0a247132d7ee4681aa3883f59ea480c9e6d"
        "0de9f2f64d5a44ea6d26d04f06ebbd5dff93232df122c0c57f33bad16360eba47eb064a992509621b159c75765150404"
        "238c064803bb900a6e8f1a1f2cfc8250",
        "e7827fb319218c003ecb205296027022034fe43768dd96fb13eca7defa8f44af",
        "86e31cfbdcd15dd70b00ef9c32ab4fd7261232df3efad5a7dd181c2785e1cac05863a3a5ecc878d5c305f9ed51e170a8"
        "37a744f4d79a07df7935e344232d7246",
        "90219039ea5eb7f9d184ec7493b8c5018b90135c21054277e0ba61a8225f1ea94fc1e05554478a1286c13d4b477cc285"
        "f9892e4754536b2a5c220c3d8985e0ee",
    },
    {
        "0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998"
        "457fe000",
        "a86c71f1c9a51ae6aeec302981522c554f80479568fbd94cc88f13507a9dfb996eedbb728f17104aa0b8bdc129ef769a"
        "644f991180ed0ea144b6b335ea6c48a503de8a4c14160d408a6bea37ba5d3444acd95078eca5a76ca38efaf845f41385"
        "40b701bb015b5a69ce63d0c815b94d4a566e0860e776b2910be8fc05926fd0f60f97c7e528532cf37f3b8a21fdc07f53"
        "f2260d16bb6fa7aecfbce145377167600553784fe96252efecbb3720d2f07bc6f33dfd5aa25dbffd4510405463ffc9f3"
        "123cc561d1499dae80798048d9f46fdbfcbcd51c4508d60a0c46179bcbff78f80d597747c6b5b97953e9d62586992e2c"
        "2a1fc5462c47ae295c72638e85273f8f",
        "1d7011af453e61dbdb19bc8561012c1826fa5e1e1213021a34def7a5ad004309",
        "8a9c771ac649bbf676af1ae84a364b44989470d14c5be90d9ecbfee3b8fc35f8379975847ba878825cb2f9372823d3ac"
        "d3281b80d6538c5b5dfdadbd85fc009a",
        "8afbf5a3cd2fe32e289f071e79ec3350ae31771f79fae17a2c90e8c89169de6ba2b454d779debd0f617a0fa0b462f2bb"
        "8bfbd33139341e3006cf3c1d977ea9b6",
    },
    {
        "00d4ddd14bee191aecceab6ad208a8fcb31bea4b0b71925a15c7de5d448fc9d22f35c51843171825ca4fa88b88f04328"
        "f7a9e613",
        "865dd71f1ec28bf3bc0eecafa60f4bdf758e2ec8dc3b0dd454db176d28c5693766efc5d5dea1020032620832529b6e06"
        "77a1ddd1537371045c356a00cca8ef280f6275c854c1b56598e6f8d4294ac18d435c7ee9a55b0b4fee4b42206ffdb427"
        "11f23a5c12e098900406745c42085c5d90a36b87e2ab2ba80c5c676fc3d5237a0195a358fef3c5bc7897e0d93666e67b"
        "46ad214c015ccc2f9257b163f5cf30f9ebec135324a8b7846f9392b0b2aac9c651be4fd225441d2a1fb03c507920673f"
        "0069d430a22aed42bb4860d12b87437d9cb248dcb0a0a6369232018095dc1506aaabca9e89ec09845def49edc0c25e04"
        "9aeea25b113ab6cbec2a1c19e9b57601",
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
    "886c71f1c9a51ae6aeec302981522c554f80479568fbd94cc88f13507a9dfb996eedbb728f17104aa0b8bdc129ef769a"
    "644f991180ed0ea144b6b335ea6c48a503de8a4c14160d408a6bea37ba5d3444acd95078eca5a76ca38efaf845f41385"
    "40b701bb015b5a69ce63d0c815b94d4a566e0860e776b2910be8fc05926fd0f60f97c7e528532cf37f3b8a21fdc07f53"
    "f2260d16bb6fa7aecfbce145377167600553784fe96252efecbb3720d2f07bc6f33dfd5aa25dbffd4510405463ffc9f3"
    "123cc561d1499dae80798048d9f46fdbfcbcd51c4508d60a0c46179bcbff78f80d597747c6b5b97953e9d62586992e2c"
    "2a1fc5462c47ae295c72638e85273f8f"};
} // namespace

BOOST_AUTO_TEST_CASE(group_order_and_sizes)
{
    // r of BLS24-509 with x = -2^51 - 2^28 + 2^11 - 1, r = x^8 - x^4 + 1: 409 bits
    BOOST_CHECK_EQUAL(HexStr(bls24::GroupOrder()),
                      "0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998457fe001");
}

BOOST_AUTO_TEST_CASE(key_generation_from_a_seed)
{
    // Known answers of the reference script (vectors/keys.json, keygen)
    std::vector<uint8_t> seed_0_to_31(32), seed_0_to_47(48);
    std::iota(seed_0_to_31.begin(), seed_0_to_31.end(), 0);
    std::iota(seed_0_to_47.begin(), seed_0_to_47.end(), 0);
    const std::vector<uint8_t> seed_ff(32, 0xff);
    const std::pair<const std::vector<uint8_t>&, const char*> known[]{
        {seed_0_to_31, "00a5cf807bde80bb1cb9be7477e9693f9a9a729d541451f72abf15e18efc251cacb317b7e417ce4a4c0980293749e2f70252fff3"},
        {seed_ff, "00224187a348d517dbdcdb40be93d4af6a75377e625a718567800f3f55760071234880a08da6ed0a0f10d036c3042fb7b993769b"},
        {seed_0_to_47, "002096ad1e9813792a5794a769d99bdce68a05036e1ce105f35fd8bd7729b9f41cd9f041f7bed5ed707580db0ac0c15a41eef8d1"},
    };
    for (const auto& [seed, expected] : known) {
        Secret secret{};
        BOOST_REQUIRE(bls24::KeyGen(secret.data(), seed));
        BOOST_CHECK_EQUAL(HexStr(secret), expected);
        BOOST_CHECK(bls24::IsSecretScalar(secret.data()));
    }

    Secret untouched;
    untouched.fill(0xa5);
    BOOST_CHECK(!bls24::KeyGen(untouched.data(), std::span{seed_0_to_31}.first(bls24::SEED_MIN_SIZE - 1)));
    BOOST_CHECK(std::all_of(untouched.begin(), untouched.end(), [](uint8_t b) { return b == 0xa5; }));
    BOOST_CHECK(!bls24::KeyGen(untouched.data(), {}));

    // A seed longer than the minimum is used whole: one more byte gives another key
    Secret shorter, longer;
    BOOST_REQUIRE(bls24::KeyGen(shorter.data(), std::span{seed_0_to_47}.first(40)));
    BOOST_REQUIRE(bls24::KeyGen(longer.data(), std::span{seed_0_to_47}.first(41)));
    BOOST_CHECK(shorter != longer);
}

BOOST_AUTO_TEST_CASE(wide_numbers_are_reduced)
{
    // (2^616 - 1) mod r, the largest output KeyGen can reduce
    const std::vector<uint8_t> all_ones(77, 0xff);
    Secret reduced;
    bls24::fr::Native::Store(reduced.data(), bls24::fr::Native::LoadWide(all_ones.data(), all_ones.size()));
    BOOST_CHECK_EQUAL(HexStr(reduced), "00ba61616000615236c83a09e006406d4f2ab9376eaa480a504a8c135faaa77d238e5b4cfdf7595eeb1aca5d0c869cdd9bfffb7f");

    // r itself, with zeros above it, is zero; r + 1 is one
    std::vector<uint8_t> order(77, 0);
    const Secret r{bls24::GroupOrder()};
    std::copy(r.begin(), r.end(), order.end() - r.size());
    bls24::fr::Native::Store(reduced.data(), bls24::fr::Native::LoadWide(order.data(), order.size()));
    BOOST_CHECK(std::all_of(reduced.begin(), reduced.end(), [](uint8_t b) { return b == 0; }));
    order.back() += 1;
    bls24::fr::Native::Store(reduced.data(), bls24::fr::Native::LoadWide(order.data(), order.size()));
    BOOST_CHECK(reduced.back() == 1 && std::all_of(reduced.begin(), reduced.end() - 1, [](uint8_t b) { return b == 0; }));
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
    BOOST_CHECK(!p1.Decode(std::span{sig}.first(63)));
    BOOST_CHECK(!p1.Decode(pk));
    BOOST_CHECK(!p2.Decode(sig));
    BOOST_CHECK(!p2.Decode(std::span{pk}.first(255)));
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
    BOOST_CHECK(bls24::WeightedSum(std::span<const bls24::G1* const>{}, {}).IsInfinity());
    const std::vector<bls24::Scalar> zeros(N);
    BOOST_CHECK(bls24::WeightedSum(sig_pointers, zeros).IsInfinity());
    BOOST_CHECK(bls24::WeightedSum(std::span<const bls24::G2* const>{pk_pointers}, zeros).IsInfinity());
}

BOOST_AUTO_TEST_CASE(threshold_recovery_at_dash_quorum_shapes)
{
    // The quorums of regtest, of InstantSend, of Platform and of ChainLocks
    CheckQuorumShape(3, 2, 3);
    CheckQuorumShape(4, 2, 2);
    CheckQuorumShape(60, 45, 2);
    CheckQuorumShape(100, 67, 2);
    CheckQuorumShape(400, 240, 1);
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
        for (const bls24::G2& point : points) pointers.push_back(&point);
        const bls24::G2 sum{bls24::WeightedSum(std::span<const bls24::G2* const>{pointers}, factors)};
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

BOOST_AUTO_TEST_CASE(threads_have_their_own_contexts)
{
    // Points made in one thread are used in others, which come and go: each gets a context on
    // its first call and frees it when it ends, which the leak checker of the sanitizer job sees
    FastRandomContext rng{uint256{9}};
    const Secret secret{RandomSecret(rng)};
    const uint256 hash{rng.rand256()};
    const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
    const bls24::G1 sig{bls24::Sign(secret.data(), hash)};
    for (int round{0}; round < 3; round++) {
        std::vector<std::thread> threads;
        std::vector<char> verified(4, 0);
        for (size_t i{0}; i < verified.size(); i++) {
            threads.emplace_back([&, i] {
                verified[i] = bls24::Verify(pk, hash, sig) && bls24::Sign(secret.data(), hash) == sig;
            });
        }
        for (std::thread& thread : threads) thread.join();
        BOOST_CHECK(std::all_of(verified.begin(), verified.end(), [](char v) { return v == 1; }));
    }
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

int main(int argc, char** argv) { return test::RunAll(argc > 1 ? argv[1] : "") ? 1 : 0; }
