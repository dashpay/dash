// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A known-answer harness for the library on any host, such as a big-endian one or one of
// 32 bits: the vectors of reference/reference.py, encodings both
// ways, signing, verification with the pairing, shares and recovery. Exits 0 only if every
// check holds.
#include <bls24/bls24.h>
#include <bls24/fr.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <span>
#include <string>
#include <vector>

// SHA-256 as RELIC has it, which the library links anyway
#include <relic.h>

//! A message hash or a member id
using Hash = std::array<uint8_t, 32>;

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { std::cout << "FAILED line " << __LINE__ << ": " << #cond << "\n"; failures++; } } while (0)

static const char HEX_DIGITS[] = "0123456789abcdef";

static uint8_t Nibble(char c) { return static_cast<uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10); }

static std::vector<uint8_t> Hex(const char* hex)
{
    std::vector<uint8_t> out;
    for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
        out.push_back(static_cast<uint8_t>(Nibble(hex[i]) << 4 | Nibble(hex[i + 1])));
    }
    return out;
}
template <typename T>
static std::string ToHex(const T& bytes)
{
    std::string out;
    for (uint8_t b : bytes) {
        out += HEX_DIGITS[b >> 4];
        out += HEX_DIGITS[b & 15];
    }
    return out;
}
static Hash Id(const char* hex)
{
    const auto bytes = Hex(hex);
    Hash id;
    std::memcpy(id.data(), bytes.data(), 32);
    return id;
}

#include <vectors.inc>

//! What the known answers' proofs of possession sign: SHA-256("dash bls24 test m_pop")
static const Hash TEST_M_POP = [] {
    static const char text[] = "dash bls24 test m_pop";
    Hash out;
    md_map_sh256(out.data(), reinterpret_cast<const uint8_t*>(text), sizeof(text) - 1);
    return out;
}();

//! Bytes that are the same on every host: SHA-256 of a seed and a counter, both written byte by byte
static void Fill(uint8_t* out, size_t size, uint32_t seed, uint32_t counter)
{
    size_t done = 0;
    while (done < size) {
        const uint8_t in[8] = {static_cast<uint8_t>(seed), static_cast<uint8_t>(seed >> 8), static_cast<uint8_t>(seed >> 16),
                               static_cast<uint8_t>(seed >> 24), static_cast<uint8_t>(counter), static_cast<uint8_t>(counter >> 8),
                               static_cast<uint8_t>(counter >> 16), static_cast<uint8_t>(counter >> 24)};
        uint8_t hash[32];
        md_map_sh256(hash, in, sizeof(in));
        const size_t take = std::min(sizeof(hash), size - done);
        std::memcpy(out + done, hash, take);
        done += take;
        counter += 1000003;
    }
}

static std::vector<uint8_t> Secret(uint32_t seed, uint32_t counter)
{
    std::vector<uint8_t> secret(bls24::SCALAR_SIZE);
    do {
        Fill(secret.data(), secret.size(), seed, counter++);
        secret[0] &= 1;
    } while (!bls24::IsSecretScalar(secret.data()));
    return secret;
}

template <typename Point, size_t Size>
static std::string Encoded(const Point& point)
{
    std::array<uint8_t, Size> bytes;
    point.Encode(bytes.data());
    return ToHex(bytes);
}

/** Everything the wrapper computes, from inputs that do not depend on the host, one result a
 *  line. Two builds agree if their transcripts are the same bytes. */
static void Transcript()
{
    for (uint32_t round = 0; round < 6; round++) {
        const auto secret = Secret(round, 1);
        Hash hash;
        Fill(hash.data(), 32, round, 2);
        Hash m_pop;
        Fill(m_pop.data(), m_pop.size(), round, 9);
        Hash other_m_pop{m_pop};
        other_m_pop[31] ^= 1;
        const bls24::G2 pk = bls24::PublicKeyOf(secret.data());
        const bls24::G1 sig = bls24::Sign(secret.data(), hash);
        const bls24::G1 pop = bls24::ProvePossession(secret.data(), m_pop);
        std::cout << "pk " << Encoded<bls24::G2, bls24::G2_SIZE>(pk) << "\nsig " << Encoded<bls24::G1, bls24::G1_SIZE>(sig) << "\npop "
                  << Encoded<bls24::G1, bls24::G1_SIZE>(pop) << "\nverify " << bls24::Verify(pk, hash, sig) << " "
                  << bls24::VerifyPossession(pk, pop, m_pop) << " " << bls24::VerifyPossession(pk, pop, other_m_pop) << "\n";
        std::vector<uint8_t> seed(32 + 7 * round);
        Fill(seed.data(), seed.size(), round, 10);
        std::array<uint8_t, bls24::SCALAR_SIZE> from_seed{};
        const bool generated = bls24::KeyGen(from_seed.data(), seed);
        std::cout << "keygen " << generated << " " << ToHex(from_seed) << " "
                  << bls24::KeyGen(from_seed.data(), std::span{seed}.first(31)) << "\n";

        // Bytes that are mostly no point, some a point outside the group
        for (uint32_t k = 0; k < 20; k++) {
            std::array<uint8_t, bls24::G1_SIZE> b1;
            Fill(b1.data(), b1.size(), round * 100 + k, 3);
            b1[0] = static_cast<uint8_t>((b1[0] & 0x3f) | 0x80);
            bls24::G1 g1;
            const bool on_curve1 = bls24::DecodeAnyCurvePoint(g1, b1);
            std::cout << "decode1 " << on_curve1;
            if (on_curve1) std::cout << " " << bls24::InSubgroupByOrder(g1) << " " << bls24::G1().Decode(b1);
            std::array<uint8_t, bls24::G2_SIZE> b2;
            Fill(b2.data(), b2.size(), round * 100 + k, 4);
            for (size_t c = 0; c < 4; c++) b2[c * 64] &= 0x0f;
            b2[0] |= static_cast<uint8_t>(0x80 | (k & 1 ? 0x20 : 0));
            bls24::G2 g2;
            const bool on_curve2 = bls24::DecodeAnyCurvePoint(g2, b2);
            std::cout << " decode2 " << on_curve2;
            if (on_curve2) {
                std::cout << " " << bls24::InSubgroupByOrder(g2) << " " << bls24::G2().Decode(b2);
                g2.Mul(bls24::GroupOrder().data());
                std::cout << " " << Encoded<bls24::G2, bls24::G2_SIZE>(g2);
            }
            std::cout << "\n";
        }

        // A polynomial of degree four, eight shares, recovery from five
        std::vector<std::vector<uint8_t>> coefficients;
        std::vector<const uint8_t*> coefficient_pointers;
        std::vector<bls24::G2> vvec;
        for (uint32_t c = 0; c < 5; c++) {
            coefficients.push_back(Secret(round * 7 + c, 5));
        }
        for (const auto& c : coefficients) {
            coefficient_pointers.push_back(c.data());
            vvec.push_back(bls24::PublicKeyOf(c.data()));
        }
        std::vector<const bls24::G2*> vvec_pointers;
        for (const auto& v : vvec) vvec_pointers.push_back(&v);
        std::vector<bls24::G1> share_sigs;
        std::vector<Hash> ids;
        std::vector<bls24::Scalar> share_numbers;
        for (uint32_t m = 0; m < 8; m++) {
            Hash id;
            Fill(id.data(), 32, round * 13 + m, 6);
            std::array<uint8_t, bls24::SCALAR_SIZE> share;
            const bool share_ok = bls24::SecretKeyShare(share.data(), coefficient_pointers, id);
            share_numbers.push_back(share);
            bls24::G2 pk_share;
            const bool pk_share_ok = bls24::PublicKeyShare(pk_share, vvec_pointers, id);
            std::cout << "share " << share_ok << " " << ToHex(share) << " " << pk_share_ok << " "
                      << (bls24::PublicKeyOf(share.data()) == pk_share) << " " << ToHex(bls24::ScalarFromId(id)) << "\n";
            share_sigs.push_back(bls24::Sign(share.data(), hash));
            ids.push_back(id);
        }
        std::vector<const bls24::G1*> sig_pointers;
        for (size_t m = 2; m < 7; m++) sig_pointers.push_back(&share_sigs[m]);
        bls24::G1 recovered;
        const bool recover_ok = bls24::Recover(recovered, sig_pointers, std::span<const Hash>{ids}.subspan(2, 5));
        std::cout << "recover " << recover_ok << " " << Encoded<bls24::G1, bls24::G1_SIZE>(recovered) << " "
                  << bls24::Verify(vvec[0], hash, recovered) << "\n";

        // The shares in one equation against the verification vector, as a justification is checked: the factors
        // of the points, whether their sum is nothing, and whether it is with a share that is another member's
        {
            std::vector<bls24::Scalar> weights;
            for (uint32_t m = 0; m < 8; m++) {
                bls24::Scalar weight{};
                Fill(weight.data() + bls24::SCALAR_SIZE - 16, 16, round * 19 + m, 10);
                weights.push_back(weight);
            }
            const bls24::G2 generator = bls24::GeneratorOfG2();
            std::vector<const bls24::G2*> points{vvec_pointers};
            points.push_back(&generator);
            std::vector<bls24::Scalar> check;
            const bool factors_ok = bls24::RevealedSharesFactors(check, vvec.size(), ids, share_numbers, weights);
            std::cout << "revealed " << factors_ok;
            for (const auto& factor : check) std::cout << " " << ToHex(factor);
            std::cout << " " << bls24::WeightedSum(std::span<const bls24::G2* const>{points}, check).IsInfinity();
            std::swap(share_numbers[1], share_numbers[6]);
            const bool wrong_ok = bls24::RevealedSharesFactors(check, vvec.size(), ids, share_numbers, weights);
            std::cout << " " << wrong_ok << " " << bls24::WeightedSum(std::span<const bls24::G2* const>{points}, check).IsInfinity() << "\n";
        }

        // The plain sum that a members' aggregate is, and weighted sums by the short path and by the bucket method
        bls24::G2 plain;
        for (const auto& point : vvec) plain.Add(point);
        std::cout << "sum " << Encoded<bls24::G2, bls24::G2_SIZE>(plain) << "\n";
        std::vector<bls24::Scalar> factors;
        for (uint32_t k = 0; k < vvec.size(); k++) {
            // Of 256 bits
            bls24::Scalar factor{};
            Fill(factor.data() + 20, 32, round * 17 + k, 9);
            factors.push_back(factor);
        }
        std::cout << "sum5 " << Encoded<bls24::G2, bls24::G2_SIZE>(bls24::WeightedSum(std::span<const bls24::G2* const>{vvec_pointers}, factors)) << "\n";
        std::vector<bls24::G2> many;
        std::vector<bls24::Scalar> many_factors;
        for (uint32_t k = 0; k < 13; k++) {
            many.push_back(vvec[k % vvec.size()]);
            bls24::Scalar factor;
            // Factors of all 52 bytes: above the group order as often as not
            Fill(factor.data(), factor.size(), round * 31 + k, 7);
            many_factors.push_back(factor);
        }
        std::vector<const bls24::G2*> many_pointers;
        for (const auto& point : many) many_pointers.push_back(&point);
        std::cout << "sum13 " << Encoded<bls24::G2, bls24::G2_SIZE>(bls24::WeightedSum(std::span<const bls24::G2* const>{many_pointers}, many_factors)) << "\n";

        // Sums of numbers that are not below the group order
        std::array<uint8_t, bls24::SCALAR_SIZE> a, b, sum;
        Fill(a.data(), a.size(), round, 8);
        Fill(b.data(), b.size(), round + 50, 8);
        bls24::ScalarAdd(sum.data(), a.data(), b.data());
        std::cout << "add " << ToHex(sum) << "\n";
    }
}

int main(int argc, char** argv)
{
    if (argc > 1 && std::string{argv[1]} == "--transcript") {
        Transcript();
        return 0;
    }
    const unsigned probe = 1;
    std::cout << "host is " << (*reinterpret_cast<const unsigned char*>(&probe) ? "little" : "big") << "-endian, pointers of "
              << 8 * sizeof(void*) << " bits, numbers modulo the group order in words of "
              << bls24::fr::Native::WORD_BITS << " bits\n";
    CHECK(ToHex(bls24::GroupOrder()) == "0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998457fe001");

    for (const auto& v : HASH_VECTORS) {
        const auto msg = Hex(v.message);
        std::array<uint8_t, bls24::G1_SIZE> enc;
        bls24::HashToG1(msg, v.pop ? bls24::POP_DST : bls24::SIG_DST).Encode(enc.data());
        CHECK(ToHex(enc) == v.point);
    }
    for (const auto& v : KEY_VECTORS) {
        const auto secret = Hex(v.secret);
        const Hash hash = Id(v.hash);
        const bls24::G2 pk = bls24::PublicKeyOf(secret.data());
        const bls24::G1 sig = bls24::Sign(secret.data(), hash);
        std::array<uint8_t, bls24::G2_SIZE> pk_enc;
        std::array<uint8_t, bls24::G1_SIZE> sig_enc, pop_enc;
        pk.Encode(pk_enc.data());
        sig.Encode(sig_enc.data());
        bls24::ProvePossession(secret.data(), TEST_M_POP).Encode(pop_enc.data());
        CHECK(ToHex(pk_enc) == v.pk);
        CHECK(ToHex(sig_enc) == v.sig);
        CHECK(ToHex(pop_enc) == v.pop);
        bls24::G2 pk2;
        bls24::G1 sig2;
        CHECK(pk2.Decode(Hex(v.pk)));
        CHECK(sig2.Decode(Hex(v.sig)));
        CHECK(pk2 == pk);
        CHECK(sig2 == sig);
        CHECK(bls24::Verify(pk2, hash, sig2));
        Hash other{hash};
        other[0] ^= 1;
        CHECK(!bls24::Verify(pk2, other, sig2));
        bls24::G1 pop;
        CHECK(pop.Decode(Hex(v.pop)));
        CHECK(bls24::VerifyPossession(pk2, pop, TEST_M_POP));
    }
    for (const auto& v : ID_VECTORS) {
        CHECK(ToHex(bls24::ScalarFromId(Id(v.id))) == v.number);
    }
    {
        std::vector<std::vector<uint8_t>> coefficients;
        for (const char* c : SHARE_COEFFICIENTS) coefficients.push_back(Hex(c));
        std::vector<const uint8_t*> pointers;
        std::vector<bls24::G2> vvec;
        for (const auto& c : coefficients) {
            pointers.push_back(c.data());
            vvec.push_back(bls24::PublicKeyOf(c.data()));
        }
        std::vector<const bls24::G2*> vvec_pointers;
        for (const auto& c : vvec) vvec_pointers.push_back(&c);
        std::vector<bls24::G1> shares_sigs;
        std::vector<Hash> ids;
        const Hash hash = Id(KEY_VECTORS[0].hash);
        for (const auto& v : SHARE_VECTORS) {
            std::array<uint8_t, bls24::SCALAR_SIZE> share;
            CHECK(bls24::SecretKeyShare(share.data(), pointers, Id(v.id)));
            CHECK(ToHex(share) == v.share);
            bls24::G2 pk_share;
            CHECK(bls24::PublicKeyShare(pk_share, vvec_pointers, Id(v.id)));
            std::array<uint8_t, bls24::G2_SIZE> enc;
            pk_share.Encode(enc.data());
            CHECK(ToHex(enc) == v.pk_share);
            shares_sigs.push_back(bls24::Sign(share.data(), hash));
            ids.push_back(Id(v.id));
        }
        // Three shares of a polynomial of degree two recover the signature of its constant term
        std::vector<const bls24::G1*> sig_pointers;
        for (const auto& s : shares_sigs) sig_pointers.push_back(&s);
        bls24::G1 recovered;
        CHECK(bls24::Recover(recovered, sig_pointers, ids));
        CHECK(bls24::Verify(vvec[0], hash, recovered));
        CHECK(recovered == bls24::Sign(coefficients[0].data(), hash));
    }
    {
        // The members' aggregate: the sum of the signatures of one message under the sum of the keys
        const Hash hash = Id(AGGREGATE_VECTOR.hash);
        bls24::G2 keys;
        bls24::G1 sigs;
        for (const auto& v : KEY_VECTORS) {
            const auto secret = Hex(v.secret);
            keys.Add(bls24::PublicKeyOf(secret.data()));
            sigs.Add(bls24::Sign(secret.data(), hash));
        }
        CHECK((Encoded<bls24::G2, bls24::G2_SIZE>(keys) == AGGREGATE_VECTOR.pk));
        CHECK((Encoded<bls24::G1, bls24::G1_SIZE>(sigs) == AGGREGATE_VECTOR.sig));
        CHECK(bls24::Verify(keys, hash, sigs));
    }
    for (const auto& v : POSSESSION_VECTORS) {
        const auto secret = Hex(v.secret);
        const Hash m_pop = Id(v.m_pop);
        std::array<uint8_t, bls24::G1_SIZE> enc;
        const bls24::G1 proof = bls24::ProvePossession(secret.data(), m_pop);
        proof.Encode(enc.data());
        CHECK(ToHex(enc) == v.proof);
        CHECK(bls24::VerifyPossession(bls24::PublicKeyOf(secret.data()), proof, m_pop));
    }
    // Sums of secret keys at the edges: (r - 1) + 2, (2^416 - 1) + 0, (2^416 - 1) + (2^416 - 1)
    {
        const auto order_minus_one = Hex("0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998457fe000");
        const std::vector<uint8_t> all_ones(bls24::SCALAR_SIZE, 0xff);
        std::vector<uint8_t> zero(bls24::SCALAR_SIZE, 0), one(zero), two(zero);
        one.back() = 1;
        two.back() = 2;
        std::array<uint8_t, bls24::SCALAR_SIZE> sum;
        bls24::ScalarAdd(sum.data(), order_minus_one.data(), two.data());
        CHECK(ToHex(sum) == ToHex(one));
        bls24::ScalarAdd(sum.data(), all_ones.data(), zero.data());
        CHECK(ToHex(sum) == "00fff0100787716dc3b4bba7fec30819f153f7cae84ddc9237949fb108834b1699a90d0e57ed30986f7368e5e85aa152c59fdf00");
        bls24::ScalarAdd(sum.data(), all_ones.data(), all_ones.data());
        CHECK(ToHex(sum) == "00ffe0100f1671dbf59b5df247cf1c4810c7630106ba256d4a3be6a9090719fc18d14251f375e9ea30a806695421090d45bfddff");
    }
    // A sum of more than ten points goes by the bucket method
    {
        std::vector<bls24::G2> points;
        std::vector<bls24::Scalar> factors;
        bls24::G2 expected;
        for (int i = 0; i < 13; i++) {
            std::array<uint8_t, bls24::SCALAR_SIZE> s{};
            s.back() = static_cast<uint8_t>(i + 2);
            s[20] = static_cast<uint8_t>(0x10 + i);
            points.push_back(bls24::PublicKeyOf(s.data()));
            bls24::Scalar f{};
            f[10] = static_cast<uint8_t>(3 * i + 1);
            f.back() = static_cast<uint8_t>(i);
            factors.push_back(f);
            bls24::G2 multiple{points.back()};
            multiple.Mul(f.data());
            expected.Add(multiple);
        }
        std::vector<const bls24::G2*> pointers;
        for (const auto& p : points) pointers.push_back(&p);
        CHECK(bls24::WeightedSum(std::span<const bls24::G2* const>{pointers}, factors) == expected);
    }
    std::cout << (failures ? "FAIL" : "PASS") << ": " << failures << " failures\n";
    return failures ? 1 : 0;
}
