// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls24.h>

#include <bls/bls.h>
#include <random.h>
#include <span.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <bls24/fr.h>

#include <algorithm>
#include <array>
#include <assert.h>
#include <cstring>
#include <map>
#include <stddef.h>
#include <string_view>

namespace {
//! The ciphersuite of the proof-of-possession scheme, by draft-irtf-cfrg-bls-signature
constexpr std::string_view SIG_DST{"BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_"};

//! blst has no numbers modulo the group order of this curve. These compute in constant time and wipe themselves.
using Field = bls24::fr::Native;
using Number = Field::Element;
using NumberBytes = std::array<uint8_t, BLS24_SECKEY_SIZE>;

Number SmallNumber(uint8_t value) { return Field::Load(&value, 1); }

//! The group order less a small number that is not zero
Number OrderMinus(uint8_t value)
{
    Number number{Field::ORDER};
    number.w[0] -= value;
    return number;
}

Number Mul(const Number& a, const Number& b) { return Field::MontgomeryMul(Field::ToMontgomery(a), b); }

bool IsZero(const Number& a) { return a.w == Number{}.w; }

//! The inverse of a number that is not zero, by Fermat's little theorem
Number Inverse(const Number& a)
{
    NumberBytes exponent;
    Field::Store(exponent.data(), OrderMinus(2));
    const Number base{Field::ToMontgomery(a)};
    Number power{Field::ToMontgomery(SmallNumber(1))};
    for (const uint8_t byte : exponent) {
        for (int bit{7}; bit >= 0; --bit) {
            power = Field::MontgomeryMul(power, power);
            if ((byte >> bit) & 1) power = Field::MontgomeryMul(power, base);
        }
    }
    return Field::MontgomeryMul(power, SmallNumber(1));
}

Number NumberOf(const CBLS24SecretScalar& secret) { return Field::Load(secret.data(), secret.size()); }

Number NumberOf(const CBLSId& id)
{
    const auto bytes{id.ToBytes()};
    return Field::Load(bytes.data(), bytes.size());
}

//! blst reads numbers from little-endian bytes
void StoreLittleEndian(uint8_t* out, const Number& number)
{
    Field::Store(out, number);
    std::reverse(out, out + BLS24_SECKEY_SIZE);
}

// The multiplications by a secret, in constant time. They are only for points of the group.
void MulSecret(blst24_p1& out, const blst24_p1& point, const Number& secret)
{
    NumberBytes bytes;
    StoreLittleEndian(bytes.data(), secret);
    blst24_p1_mult_g1(&out, &point, bytes.data(), BLST24_SCALAR_BITS);
    memory_cleanse(bytes.data(), bytes.size());
}

void MulSecret(blst24_p2& out, const blst24_p2& point, const Number& secret)
{
    NumberBytes bytes;
    StoreLittleEndian(bytes.data(), secret);
    blst24_p2_mult_g2(&out, &point, bytes.data(), BLST24_SCALAR_BITS);
    memory_cleanse(bytes.data(), bytes.size());
}

// blst's multi-scalar functions under one name for both groups
void MultiScalar(blst24_p1& sum, const std::vector<blst24_p1>& points, const std::vector<uint8_t>& factors)
{
    std::vector<limb_t> scratch(blst24_p1s_mult_scratch_sizeof(points.size()) / sizeof(limb_t) + 1);
    blst24_p1s_mult(&sum, points.data(), points.size(), factors.data(), BLS24_SECKEY_SIZE, scratch.data());
}

void MultiScalar(blst24_p2& sum, const std::vector<blst24_p2>& points, const std::vector<uint8_t>& factors)
{
    std::vector<limb_t> scratch(blst24_p2s_mult_scratch_sizeof(points.size()) / sizeof(limb_t) + 1);
    blst24_p2s_mult(&sum, points.data(), points.size(), factors.data(), BLS24_SECKEY_SIZE, scratch.data());
}

//! The sum of every point multiplied by its factor. Only for points of the group and factors that are no secret.
template <typename Point>
Point WeightedSum(const std::vector<Point>& points, const std::vector<Number>& factors)
{
    assert(!points.empty() && points.size() == factors.size());
    std::vector<uint8_t> bytes(factors.size() * BLS24_SECKEY_SIZE);
    for (size_t i = 0; i < factors.size(); i++) {
        StoreLittleEndian(bytes.data() + i * BLS24_SECKEY_SIZE, factors[i]);
    }
    Point sum;
    MultiScalar(sum, points, bytes);
    return sum;
}

//! x^0, x^1, ... x^(count - 1)
std::vector<Number> PowersOf(const Number& x, size_t count)
{
    std::vector<Number> powers;
    powers.reserve(count);
    powers.push_back(SmallNumber(1));
    while (powers.size() < count) {
        powers.push_back(Mul(powers.back(), x));
    }
    return powers;
}

//! The points that objects hold
template <typename T, typename Point, typename Base>
std::vector<Point> PointsOf(Span<T> objects, Point Base::* impl)
{
    std::vector<Point> points;
    points.reserve(objects.size());
    for (const T& object : objects) {
        points.push_back(object.*impl);
    }
    return points;
}

blst24_p1 HashToG1(const uint256& hash)
{
    blst24_p1 point;
    blst24_hash_to_g1(&point, hash.begin(), hash.size(), UCharCast(SIG_DST.data()), SIG_DST.size());
    return point;
}

//! Whether e(sig, g2) == prod e(H(m_i), pk_i), as 1 == e(sig, -g2) * prod e(H(m_i), pk_i)
class SignatureCheck
{
    //! blst keeps a few kilobytes for each pair of a Miller loop on the stack
    static constexpr size_t BATCH_SIZE{8};
    std::array<blst24_p1_affine, BATCH_SIZE> m_g1;
    std::array<blst24_p2_affine, BATCH_SIZE> m_g2;
    size_t m_pending{0};
    blst24_p1_affine m_sig;
    blst24_fp24 m_product;
    //! Whether the product has the signature in it, which goes through the first loop
    bool m_started{false};
    //! The point at infinity is no signature and no public key
    bool m_valid;

    //! What a Miller loop computes from the negated generator alone
    static const void* GeneratorLines()
    {
        static const std::vector<uint8_t> lines{[] {
            blst24_p2 negated{*blst24_p2_generator()};
            blst24_p2_cneg(&negated, 1);
            blst24_p2_affine affine;
            blst24_p2_to_affine(&affine, &negated);
            std::vector<uint8_t> ret(blst24_lines_sizeof());
            blst24_precompute_lines(ret.data(), &affine);
            return ret;
        }()};
        return lines.data();
    }

    void Flush()
    {
        if (!m_started) {
            blst24_miller_loop_n_fixed(&m_product, GeneratorLines(), &m_sig, m_g2.data(), m_g1.data(), m_pending);
        } else if (m_pending > 0) {
            blst24_fp24 loops;
            blst24_miller_loop_n(&loops, m_g2.data(), m_g1.data(), m_pending);
            blst24_fp24_mul(&m_product, &m_product, &loops);
        }
        m_started = true;
        m_pending = 0;
    }

public:
    explicit SignatureCheck(const blst24_p1& sig) :
        m_valid{!blst24_p1_is_inf(&sig)}
    {
        blst24_p1_to_affine(&m_sig, &sig);
    }

    void Add(const blst24_p2& pk, const uint256& hash)
    {
        m_valid = m_valid && !blst24_p2_is_inf(&pk);
        if (!m_valid) return;
        const blst24_p1 point{HashToG1(hash)};
        blst24_p1_to_affine(&m_g1[m_pending], &point);
        blst24_p2_to_affine(&m_g2[m_pending], &pk);
        if (++m_pending == BATCH_SIZE) Flush();
    }

    bool Verify()
    {
        if (!m_valid) return false;
        Flush();
        blst24_final_exp(&m_product, &m_product);
        return blst24_fp24_is_one(&m_product);
    }
};

#ifndef BUILD_BITCOIN_INTERNAL
//! A factor of a batch (MakeBatchVerificationWeight) as a number of this curve, whose group order is the larger one
Number MakeWeight(FastRandomContext& rng)
{
    const auto bytes{MakeBatchVerificationWeight(rng).ToBytes()};
    return Field::Load(bytes.data(), bytes.size());
}
#endif

template <typename T>
bool AllValid(Span<T> objects)
{
    return std::all_of(objects.begin(), objects.end(), [](const T& object) { return object.IsValid(); });
}

//! No object unless all of them are valid
template <typename T>
T Sum(Span<T> objects)
{
    if (objects.empty() || !AllValid(objects)) return {};
    T sum{objects[0]};
    for (const T& object : objects.subspan(1)) {
        sum.AggregateInsecure(object);
    }
    return sum;
}
} // namespace

// blst accepts nothing but the canonical encoding of infinity or of a point of the curve
bool BLSDecode(blst24_p1& out, Span<const uint8_t> bytes, BLSNoScheme)
{
    blst24_p1_affine point;
    if (blst24_p1_uncompress(&point, bytes.data()) != BLST_SUCCESS) return false;
    blst24_p1_from_affine(&out, &point);
    return blst24_p1_in_g1(&out);
}

bool BLSDecode(blst24_p2& out, Span<const uint8_t> bytes, BLSNoScheme)
{
    blst24_p2_affine point;
    if (blst24_p2_uncompress(&point, bytes.data()) != BLST_SUCCESS) return false;
    blst24_p2_from_affine(&out, &point);
    return blst24_p2_in_g2(&out);
}

bool BLSDecode(CBLS24SecretScalar& out, Span<const uint8_t> bytes, BLSNoScheme)
{
    NumberBytes order;
    Field::Store(order.data(), Number{Field::ORDER});
    // The wrapper refuses zero
    if (memcmp(bytes.data(), order.data(), order.size()) >= 0) return false;
    out.assign(bytes.begin(), bytes.end());
    return true;
}

void BLSEncode(uint8_t* out, const blst24_p1& in, BLSNoScheme) { blst24_p1_compress(out, &in); }
void BLSEncode(uint8_t* out, const blst24_p2& in, BLSNoScheme) { blst24_p2_compress(out, &in); }
void BLSEncode(uint8_t* out, const CBLS24SecretScalar& in, BLSNoScheme) { std::copy(in.begin(), in.end(), out); }

void CBLS24SecretKey::AggregateInsecure(const CBLS24SecretKey& o)
{
    assert(IsValid() && o.IsValid());
    Field::AddBytes(impl.data(), impl.data(), o.impl.data());
    cachedHash.SetNull();
}

CBLS24SecretKey CBLS24SecretKey::AggregateInsecure(Span<CBLS24SecretKey> sks) { return Sum(sks); }

#ifndef BUILD_BITCOIN_INTERNAL
void CBLS24SecretKey::MakeNewKey()
{
    std::array<unsigned char, SerSize> bytes{};
    do {
        // The generator gives at most 32 bytes at a time
        GetStrongRandBytes(Span{bytes}.first(32));
        GetStrongRandBytes(Span{bytes}.subspan(32));
        // The group order has 409 bits, so that a number of as many is below it about every other time.
        bytes[0] &= 0x01;
        SetBytes(bytes);
    } while (!IsValid());
    memory_cleanse(bytes.data(), bytes.size());
}
#endif

bool CBLS24SecretKey::SecretKeyShare(Span<CBLS24SecretKey> msk, const CBLSId& id)
{
    Reset();
    if (!id.IsValid() || IsZero(NumberOf(id)) || msk.size() < 2 || !AllValid(msk)) return false;

    std::vector<const uint8_t*> coefficients;
    coefficients.reserve(msk.size());
    for (const CBLS24SecretKey& sk : msk) {
        coefficients.push_back(sk.impl.data());
    }
    const auto x{id.ToBytes()};
    impl.resize(SerSize);
    Field::Evaluate(impl.data(), coefficients.data(), coefficients.size(), x.data(), x.size());
    fValid = true;
    return true;
}

CBLS24PublicKey CBLS24SecretKey::GetPublicKey() const
{
    CBLS24PublicKey ret;
    if (!IsValid()) return ret;
    MulSecret(ret.impl, *blst24_p2_generator(), NumberOf(impl));
    ret.fValid = true;
    return ret;
}

CBLS24Signature CBLS24SecretKey::Sign(const uint256& hash) const
{
    CBLS24Signature ret;
    if (!IsValid()) return ret;
    MulSecret(ret.impl, HashToG1(hash), NumberOf(impl));
    ret.fValid = true;
    return ret;
}

void CBLS24PublicKey::AggregateInsecure(const CBLS24PublicKey& o)
{
    assert(IsValid() && o.IsValid());
    blst24_p2_add(&impl, &impl, &o.impl);
    cachedHash.SetNull();
}

CBLS24PublicKey CBLS24PublicKey::AggregateInsecure(Span<CBLS24PublicKey> pks) { return Sum(pks); }

bool CBLS24PublicKey::PublicKeyShare(Span<CBLS24PublicKey> mpk, const CBLSId& id)
{
    Reset();
    if (!id.IsValid() || IsZero(NumberOf(id)) || mpk.size() < 2 || !AllValid(mpk)) return false;
    impl = WeightedSum(PointsOf(mpk, &CBLS24PublicKey::impl), PowersOf(NumberOf(id), mpk.size()));
    fValid = true;
    return true;
}

#ifndef BUILD_BITCOIN_INTERNAL
bool CBLS24PublicKey::VerifyKeyShares(Span<const BLS24VerificationVectorPtr> vvecs,
                                      Span<const CBLS24SecretKey> skShares, const CBLSId& id)
{
    assert(vvecs.size() == skShares.size());
    if (!id.IsValid() || IsZero(NumberOf(id)) || vvecs.empty() || vvecs[0] == nullptr || vvecs[0]->size() < 2)
        return false;
    const size_t threshold{vvecs[0]->size()};
    const std::vector<Number> powers{PowersOf(NumberOf(id), threshold)};

    // As on BLS12-381: sum_i w_i * s_i * G == sum_i sum_j (w_i * x^j) * V_i[j]
    FastRandomContext rng;
    Number weighted_sum;
    std::vector<blst24_p2> points;
    std::vector<Number> factors;
    points.reserve(vvecs.size() * threshold);
    factors.reserve(vvecs.size() * threshold);
    for (size_t i = 0; i < vvecs.size(); i++) {
        const auto& vvec{vvecs[i]};
        if (vvec == nullptr || vvec->size() != threshold || !skShares[i].IsValid() || !AllValid(Span{*vvec}))
            return false;
        const Number weight{MakeWeight(rng)};
        weighted_sum = Field::Add(weighted_sum, Mul(weight, NumberOf(skShares[i].impl)));
        for (size_t j = 0; j < threshold; j++) {
            points.push_back((*vvec)[j].impl);
            factors.push_back(Mul(weight, powers[j]));
        }
    }

    blst24_p2 expected;
    MulSecret(expected, *blst24_p2_generator(), weighted_sum);
    return expected == WeightedSum(points, factors);
}
#endif

bool CBLS24PublicKey::DHKeyExchange(const CBLS24SecretKey& sk, const CBLS24PublicKey& pk)
{
    if (!sk.IsValid() || !pk.IsValid()) {
        Reset();
        return false;
    }
    MulSecret(impl, pk.impl, NumberOf(sk.impl));
    fValid = true;
    cachedHash.SetNull();
    return true;
}

void CBLS24Signature::AggregateInsecure(const CBLS24Signature& o)
{
    assert(IsValid() && o.IsValid());
    blst24_p1_add(&impl, &impl, &o.impl);
    cachedHash.SetNull();
}

CBLS24Signature CBLS24Signature::AggregateInsecure(Span<CBLS24Signature> sigs) { return Sum(sigs); }

void CBLS24Signature::SubInsecure(const CBLS24Signature& o)
{
    assert(IsValid() && o.IsValid());
    blst24_p1 negated{o.impl};
    blst24_p1_cneg(&negated, 1);
    blst24_p1_add(&impl, &impl, &negated);
    cachedHash.SetNull();
}

bool CBLS24Signature::VerifyInsecure(const CBLS24PublicKey& pubKey, const uint256& hash) const
{
    if (!IsValid() || !pubKey.IsValid()) return false;
    SignatureCheck check{impl};
    check.Add(pubKey.impl, hash);
    return check.Verify();
}

bool CBLS24Signature::VerifyInsecureAggregated(Span<CBLS24PublicKey> pubKeys, Span<uint256> hashes) const
{
    if (!IsValid()) return false;
    assert(!pubKeys.empty() && !hashes.empty() && pubKeys.size() == hashes.size());

    // The scheme is only secure for an aggregate over distinct messages.
    std::vector<uint256> sorted{hashes.begin(), hashes.end()};
    std::sort(sorted.begin(), sorted.end());
    if (std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end()) return false;

    if (!AllValid(pubKeys)) return false;
    SignatureCheck check{impl};
    for (size_t i = 0; i < pubKeys.size(); i++) {
        check.Add(pubKeys[i].impl, hashes[i]);
    }
    return check.Verify();
}

#ifndef BUILD_BITCOIN_INTERNAL
// With w_i the weight of signature i: e(sum_i w_i * sig_i, g2) == prod_h e(H(h), sum_{i of hash h} w_i * pk_i)
bool CBLS24Signature::VerifyInsecureBatch(Span<const CBLS24Signature* const> sigs,
                                          Span<const CBLS24PublicKey* const> pubKeys, Span<const uint256* const> hashes,
                                          FastRandomContext& rng)
{
    struct Group {
        std::vector<blst24_p2> keys;
        std::vector<Number> weights;
    };

    assert(pubKeys.size() == sigs.size() && hashes.size() == sigs.size());
    if (sigs.empty()) return true;
    if (sigs.size() == 1) return sigs[0]->VerifyInsecure(*pubKeys[0], *hashes[0]);

    std::vector<blst24_p1> points;
    std::vector<Number> weights;
    std::map<uint256, Group> groups;
    points.reserve(sigs.size());
    weights.reserve(sigs.size());
    for (size_t i = 0; i < sigs.size(); i++) {
        if (!sigs[i]->IsValid() || !pubKeys[i]->IsValid()) return false;
        // A sum of keys or signatures can be the point at infinity, which verifies nothing but would not fail the sums
        if (blst24_p1_is_inf(&sigs[i]->impl) || blst24_p2_is_inf(&pubKeys[i]->impl)) return false;
        points.push_back(sigs[i]->impl);
        weights.push_back(MakeWeight(rng));
        Group& group{groups[*hashes[i]]};
        group.keys.push_back(pubKeys[i]->impl);
        group.weights.push_back(weights.back());
    }

    SignatureCheck check{WeightedSum(points, weights)};
    for (const auto& [hash, group] : groups) {
        check.Add(WeightedSum(group.keys, group.weights), hash);
    }
    return check.Verify();
}
#endif

bool CBLS24Signature::VerifyAggregatedOfPossessedKeys(Span<CBLS24PublicKey> pks, const uint256& hash) const
{
    // Verifying is false for a sum of the keys at infinity
    return VerifyInsecure(CBLS24PublicKey::AggregateInsecure(pks), hash);
}

bool CBLS24Signature::Recover(Span<CBLS24Signature> sigs, Span<CBLSId> ids)
{
    Reset();
    if (sigs.size() < 2 || sigs.size() != ids.size() || !AllValid(sigs) || !AllValid(ids)) return false;

    // Lagrange interpolation at zero. The share of x_i is weighted by
    //   prod_{j != i} x_j / (x_j - x_i) = (prod_j x_j) / (x_i * prod_{j != i} (x_j - x_i))
    std::vector<Number> xs;
    xs.reserve(ids.size());
    for (const CBLSId& id : ids) {
        xs.push_back(NumberOf(id));
    }
    Number numerator{SmallNumber(1)};
    // The products of the first i denominators: one inversion is enough for all of them
    std::vector<Number> denominators, products{SmallNumber(1)};
    denominators.reserve(ids.size());
    products.reserve(ids.size() + 1);
    for (size_t i = 0; i < xs.size(); i++) {
        const Number negated_x{Mul(xs[i], OrderMinus(1))};
        Number denominator{xs[i]};
        for (size_t j = 0; j < xs.size(); j++) {
            if (j != i) denominator = Mul(denominator, Field::Add(xs[j], negated_x));
        }
        // The id zero, or two shares of the same id
        if (IsZero(denominator)) return false;
        numerator = Mul(numerator, xs[i]);
        denominators.push_back(denominator);
        products.push_back(Mul(products.back(), denominator));
    }

    std::vector<Number> weights(ids.size());
    Number inverse{Mul(numerator, Inverse(products.back()))};
    for (size_t i = ids.size(); i-- > 0;) {
        weights[i] = Mul(inverse, products[i]);
        inverse = Mul(inverse, denominators[i]);
    }
    impl = WeightedSum(PointsOf(sigs, &CBLS24Signature::impl), weights);
    fValid = true;
    return true;
}
