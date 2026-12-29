// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/bls24.h>

#include <hash.h>
#include <random.h>
#include <span.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <pthread.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <numeric>
#include <span>
#include <stddef.h>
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

template <typename Point>
std::vector<const Point*> Pointers(const std::vector<Point>& points)
{
    std::vector<const Point*> pointers;
    pointers.reserve(points.size());
    for (const Point& point : points) {
        pointers.push_back(&point);
    }
    return pointers;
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

//! The stack macOS gives a thread that is not the first. The instrumentation of a sanitizer
//! makes every frame larger, so such a build gets more.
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

//! The id of a quorum member: a hash, read as a number
uint256 Id(uint32_t n) { return (HashWriter{} << n).GetHash(); }
} // namespace

BOOST_FIXTURE_TEST_SUITE(bls24_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(generators_and_key_derivation_are_the_specified_ones)
{
    // No standard fixes these for BLS24-509: an implementation with other generators, or another hash in KeyGen,
    // has other keys. The values are those of src/bls24/vectors (curve.json, keys.json).
    Secret one{};
    one.back() = 1;
    BOOST_CHECK(bls24::PublicKeyOf(one.data()) == bls24::GeneratorOfG2());
    BOOST_CHECK_EQUAL(HexStr(Encoded(bls24::GeneratorOfG2())),
                      "886c71f1c9a51ae6aeec302981522c554f80479568fbd94cc88f13507a9dfb996eedbb728f17104aa0b8bdc129ef769a"
                      "644f991180ed0ea144b6b335ea6c48a503de8a4c14160d408a6bea37ba5d3444acd95078eca5a76ca38efaf845f41385"
                      "40b701bb015b5a69ce63d0c815b94d4a566e0860e776b2910be8fc05926fd0f60f97c7e528532cf37f3b8a21fdc07f53"
                      "f2260d16bb6fa7aecfbce145377167600553784fe96252efecbb3720d2f07bc6f33dfd5aa25dbffd4510405463ffc9f3"
                      "123cc561d1499dae80798048d9f46fdbfcbcd51c4508d60a0c46179bcbff78f80d597747c6b5b97953e9d62586992e2c"
                      "2a1fc5462c47ae295c72638e85273f8f");
    BOOST_CHECK_EQUAL(HexStr(Encoded(bls24::GeneratorOfG1())),
                      "918f08cec4c82dcaa9c240b50ec60aaff53da181abb24f4f1bb96c09c696da1ffb1794746cf9a0582e5ed2ecb5689c3d"
                      "57a6140ee29d099619c455279c82e2d3");

    std::array<uint8_t, 32> seed;
    std::iota(seed.begin(), seed.end(), 0);
    Secret secret;
    BOOST_REQUIRE(bls24::KeyGen(secret.data(), seed));
    BOOST_CHECK_EQUAL(HexStr(secret),
                      "00a5cf807bde80bb1cb9be7477e9693f9a9a729d541451f72abf15e18efc251cacb317b7e417ce4a4c0980293749e2f7"
                      "0252fff3");
    BOOST_CHECK(!bls24::KeyGen(secret.data(), std::span{seed}.first(bls24::SEED_MIN_SIZE - 1)));
}

BOOST_AUTO_TEST_CASE(a_key_and_its_proof_of_possession_are_checked_from_bytes)
{
    // What a registration of a key will check of the bytes it is given: the key and the proof decode, which includes
    // that they are in their groups, the key is not the point at infinity, and the proof is of this key
    const auto registers{[](std::span<const uint8_t> pubkey, std::span<const uint8_t> pop) {
        bls24::G2 pk;
        bls24::G1 proof;
        return pk.Decode(pubkey) && !pk.IsInfinity() && proof.Decode(pop) && bls24::VerifyPossession(pk, proof);
    }};
    // The secret 2 and its proof, "prove_possession" of src/bls24/vectors/signatures.json: the encoding of the public
    // key under the tag of proofs, as PopProve of the IETF BLS signature draft has it
    Secret two{};
    two.back() = 2;
    BOOST_CHECK_EQUAL(HexStr(Encoded(bls24::ProvePossession(two.data()))),
                      "91ec18d02fd48ee1827aaac80ce9c044d12c9093b48f952a7717afd98c5025e783380cc58c5df1e079abe5b321047900"
                      "3728ae1adcd3035f0b62c5d498764eb4");

    FastRandomContext rng{uint256{10}};
    const Secret secret{RandomSecret(rng)};
    const KeyBytes pubkey{Encoded(bls24::PublicKeyOf(secret.data()))};
    const SigBytes pop{Encoded(bls24::ProvePossession(secret.data()))};

    BOOST_CHECK(registers(pubkey, pop));
    // A signature is under another tag and is no proof
    const uint256 hash{rng.rand256()};
    const bls24::G1 signature{bls24::Sign(secret.data(), hash)};
    BOOST_CHECK(bls24::Verify(bls24::PublicKeyOf(secret.data()), hash, signature));
    BOOST_CHECK(!registers(pubkey, Encoded(signature)));
    const Secret other{RandomSecret(rng)};
    BOOST_CHECK(!registers(Encoded(bls24::PublicKeyOf(other.data())), pop));
    BOOST_CHECK(!registers(pubkey, Encoded(bls24::ProvePossession(other.data()))));
    KeyBytes not_a_key{pubkey};
    not_a_key.back() ^= 1;
    BOOST_CHECK(!registers(not_a_key, pop));
    BOOST_CHECK(!registers(Encoded(bls24::G2{}), Encoded(bls24::G1{})));
    BOOST_CHECK(!registers(std::span{pubkey}.first(pubkey.size() - 1), pop));
    BOOST_CHECK(!registers(pubkey, std::span{pop}.first(pop.size() - 1)));
}

BOOST_AUTO_TEST_CASE(the_work_of_the_largest_quorum_runs_on_a_small_stack)
{
    // What a member of a quorum of 400 with a threshold of 340, the largest shape of a quorum, computes must fit
    // the stack of a thread that has 512 kB, whatever it leaves to RELIC: a public key share, a recovery, the sum
    // of all verification vectors' first entries, the verification of an aggregate and of one signature. The inputs
    // are of the right sizes and are not those of one quorum: the results are not compared.
    FastRandomContext rng{uint256{77}};
    const size_t size{400}, threshold{340};
    std::vector<Secret> coefficients;
    std::vector<bls24::G2> verification_vector;
    std::vector<bls24::Scalar> factors;
    coefficients.reserve(size);
    verification_vector.reserve(size);
    factors.reserve(size);
    for (size_t i{0}; i < size; i++) {
        coefficients.push_back(RandomSecret(rng));
        // Multiples of one point, which cost a fifth of what fresh keys would
        verification_vector.push_back(i == 0 ? bls24::PublicKeyOf(coefficients[0].data()) : verification_vector[0]);
        if (i != 0) verification_vector.back().Mul(coefficients[i].data());
        factors.push_back(RandomSecret(rng));
    }
    const auto vector_pointers{Pointers(verification_vector)};
    const uint256 hash{rng.rand256()};
    std::vector<bls24::G1> shares;
    std::vector<uint256> ids;
    shares.reserve(threshold);
    ids.reserve(threshold);
    for (size_t i{0}; i < threshold; i++) {
        shares.push_back(bls24::Sign(coefficients[i].data(), hash));
        ids.push_back(Id(i));
    }
    const auto share_pointers{Pointers(shares)};
    const bls24::G1 sig{bls24::Sign(coefficients[0].data(), hash)};
    std::vector<uint256> hashes(20);
    std::generate(hashes.begin(), hashes.end(), [&] { return rng.rand256(); });

    SmallStackWork work{[&] {
        bls24::G2 pk_share;
        bls24::G1 recovered;
        if (!bls24::PublicKeyShare(pk_share, std::span{vector_pointers}.first(threshold), ids[1])) return false;
        if (!bls24::Recover(recovered, share_pointers, ids)) return false;
        if (bls24::WeightedSum(std::span{vector_pointers}, factors).IsInfinity()) return false;
        const auto share_factors{std::span{factors}.first(threshold)};
        if (bls24::WeightedSum(std::span{share_pointers}, share_factors).IsInfinity()) return false;
        // The aggregate is not of these hashes: what is measured is the verification running
        if (bls24::VerifyAggregated(std::span{vector_pointers}.first(hashes.size()), hashes, sig)) return false;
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

BOOST_AUTO_TEST_SUITE_END()
