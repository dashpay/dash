// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls24.h>

#include <bls/bls.h>
#include <random.h>
#include <span.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <assert.h>
#include <map>
#include <optional>
#include <span>
#include <stddef.h>

namespace {
//! The points that valid objects hold, as the library takes them
template <typename T, typename Point, typename Base>
std::vector<const Point*> PointsOf(Span<T> objects, std::optional<Point> Base::* impl)
{
    std::vector<const Point*> points;
    points.reserve(objects.size());
    for (const T& object : objects) {
        points.push_back(&*(object.*impl));
    }
    return points;
}

#ifndef BUILD_BITCOIN_INTERNAL
//! A factor of a batch (MakeBatchVerificationWeight) as a number of this curve, whose group order is the larger one
bls24::Scalar MakeWeight(FastRandomContext& rng)
{
    const auto bytes{MakeBatchVerificationWeight(rng).ToBytes()};
    bls24::Scalar weight{};
    std::copy(bytes.begin(), bytes.end(), weight.end() - bytes.size());
    return weight;
}
#endif

template <typename Point>
bool Decode(std::optional<Point>& out, Span<const uint8_t> bytes)
{
    out.emplace();
    return out->Decode(bytes) && !out->IsInfinity();
}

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

bool BLSDecode(CBLS24G1& out, Span<const uint8_t> bytes, BLSNoScheme) { return Decode(out, bytes); }
bool BLSDecode(CBLS24G2& out, Span<const uint8_t> bytes, BLSNoScheme) { return Decode(out, bytes); }

bool BLSDecode(CBLS24SecretScalar& out, Span<const uint8_t> bytes, BLSNoScheme)
{
    if (!bls24::IsSecretScalar(bytes.data())) return false;
    out.assign(bytes.begin(), bytes.end());
    return true;
}

void BLSEncode(uint8_t* out, const CBLS24G1& in, BLSNoScheme) { in->Encode(out); }
void BLSEncode(uint8_t* out, const CBLS24G2& in, BLSNoScheme) { in->Encode(out); }
void BLSEncode(uint8_t* out, const CBLS24SecretScalar& in, BLSNoScheme) { std::copy(in.begin(), in.end(), out); }

void CBLS24SecretKey::AggregateInsecure(const CBLS24SecretKey& o)
{
    assert(IsValid() && o.IsValid());
    bls24::ScalarAdd(impl.data(), impl.data(), o.impl.data());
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
    if (!id.IsValid() || msk.size() < 2 || !AllValid(msk)) return false;

    std::vector<const uint8_t*> coefficients;
    coefficients.reserve(msk.size());
    for (const CBLS24SecretKey& sk : msk) {
        coefficients.push_back(sk.impl.data());
    }
    impl.resize(SerSize);
    if (!bls24::SecretKeyShare(impl.data(), coefficients, id.ToBytes())) {
        Reset();
        return false;
    }
    fValid = true;
    return true;
}

CBLS24PublicKey CBLS24SecretKey::GetPublicKey() const
{
    CBLS24PublicKey ret;
    if (!IsValid()) return ret;
    ret.impl = bls24::PublicKeyOf(impl.data());
    ret.fValid = true;
    return ret;
}

CBLS24Signature CBLS24SecretKey::Sign(const uint256& hash) const
{
    CBLS24Signature ret;
    if (!IsValid()) return ret;
    ret.impl = bls24::Sign(impl.data(), hash);
    ret.fValid = true;
    return ret;
}

void CBLS24PublicKey::AggregateInsecure(const CBLS24PublicKey& o)
{
    assert(IsValid() && o.IsValid());
    impl->Add(*o.impl);
    cachedHash.SetNull();
}

CBLS24PublicKey CBLS24PublicKey::AggregateInsecure(Span<CBLS24PublicKey> pks) { return Sum(pks); }

bool CBLS24PublicKey::PublicKeyShare(Span<CBLS24PublicKey> mpk, const CBLSId& id)
{
    Reset();
    if (!id.IsValid() || mpk.size() < 2 || !AllValid(mpk)) return false;
    if (!bls24::PublicKeyShare(impl.emplace(), PointsOf(mpk, &CBLS24PublicKey::impl), id.ToBytes())) {
        Reset();
        return false;
    }
    fValid = true;
    return true;
}

#ifndef BUILD_BITCOIN_INTERNAL
// The library multiplies points by numbers but not numbers by each other, so the weights go on the public keys of the
// shares and on the vectors: sum_i w_i * (s_i * G) == the polynomial with coefficients sum_i w_i * V_i[j].
bool CBLS24PublicKey::VerifyKeyShares(Span<const BLS24VerificationVectorPtr> vvecs,
                                      Span<const CBLS24SecretKey> skShares, const CBLSId& id)
{
    assert(vvecs.size() == skShares.size());
    if (!id.IsValid() || vvecs.empty() || vvecs[0] == nullptr || vvecs[0]->size() < 2) return false;
    const size_t threshold{vvecs[0]->size()};

    FastRandomContext rng;
    std::vector<bls24::Scalar> weights;
    std::vector<bls24::G2> share_keys;
    std::vector<const bls24::G2*> share_points;
    weights.reserve(vvecs.size());
    share_keys.reserve(vvecs.size());
    share_points.reserve(vvecs.size());
    for (size_t i = 0; i < vvecs.size(); i++) {
        const auto& vvec{vvecs[i]};
        if (vvec == nullptr || vvec->size() != threshold || !skShares[i].IsValid() || !AllValid(Span{*vvec}))
            return false;
        weights.push_back(MakeWeight(rng));
        share_points.push_back(&share_keys.emplace_back(bls24::PublicKeyOf(skShares[i].impl.data())));
    }

    std::vector<bls24::G2> weighted_vvec;
    std::vector<const bls24::G2*> weighted_coefficients;
    std::vector<const bls24::G2*> coefficients(vvecs.size());
    weighted_vvec.reserve(threshold);
    weighted_coefficients.reserve(threshold);
    for (size_t j = 0; j < threshold; j++) {
        for (size_t i = 0; i < vvecs.size(); i++) {
            coefficients[i] = &*(*vvecs[i])[j].impl;
        }
        weighted_coefficients.push_back(&weighted_vvec.emplace_back(bls24::WeightedSum(coefficients, weights)));
    }
    bls24::G2 actual;
    return bls24::PublicKeyShare(actual, weighted_coefficients, id.ToBytes()) &&
           bls24::WeightedSum(share_points, weights) == actual;
}
#endif

bool CBLS24PublicKey::DHKeyExchange(const CBLS24SecretKey& sk, const CBLS24PublicKey& pk)
{
    if (!sk.IsValid() || !pk.IsValid()) {
        Reset();
        return false;
    }
    impl = pk.impl;
    impl->MulSecret(sk.impl.data());
    fValid = true;
    cachedHash.SetNull();
    return true;
}

void CBLS24Signature::AggregateInsecure(const CBLS24Signature& o)
{
    assert(IsValid() && o.IsValid());
    impl->Add(*o.impl);
    cachedHash.SetNull();
}

CBLS24Signature CBLS24Signature::AggregateInsecure(Span<CBLS24Signature> sigs) { return Sum(sigs); }

void CBLS24Signature::SubInsecure(const CBLS24Signature& o)
{
    assert(IsValid() && o.IsValid());
    impl->Sub(*o.impl);
    cachedHash.SetNull();
}

bool CBLS24Signature::VerifyInsecure(const CBLS24PublicKey& pubKey, const uint256& hash) const
{
    return IsValid() && pubKey.IsValid() && bls24::Verify(*pubKey.impl, hash, *impl);
}

bool CBLS24Signature::VerifyInsecureAggregated(Span<CBLS24PublicKey> pubKeys, Span<uint256> hashes) const
{
    if (!IsValid()) return false;
    assert(!pubKeys.empty() && !hashes.empty() && pubKeys.size() == hashes.size());

    // The scheme is only secure for an aggregate over distinct messages.
    std::vector<uint256> sorted{hashes.begin(), hashes.end()};
    std::sort(sorted.begin(), sorted.end());
    if (std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end()) return false;

    return AllValid(pubKeys) && bls24::VerifyAggregated(PointsOf(pubKeys, &CBLS24PublicKey::impl), hashes, *impl);
}

#ifndef BUILD_BITCOIN_INTERNAL
// With w_i the weight of signature i: e(sum_i w_i * sig_i, g2) == prod_h e(H(h), sum_{i of hash h} w_i * pk_i)
bool CBLS24Signature::VerifyInsecureBatch(Span<const CBLS24Signature* const> sigs,
                                          Span<const CBLS24PublicKey* const> pubKeys, Span<const uint256* const> hashes,
                                          FastRandomContext& rng)
{
    struct Group {
        std::vector<const bls24::G2*> keys;
        std::vector<bls24::Scalar> weights;
    };

    assert(pubKeys.size() == sigs.size() && hashes.size() == sigs.size());
    if (sigs.empty()) return true;
    if (sigs.size() == 1) return sigs[0]->VerifyInsecure(*pubKeys[0], *hashes[0]);

    std::vector<const bls24::G1*> points;
    std::vector<bls24::Scalar> weights;
    std::map<uint256, Group> groups;
    points.reserve(sigs.size());
    weights.reserve(sigs.size());
    for (size_t i = 0; i < sigs.size(); i++) {
        if (!sigs[i]->IsValid() || !pubKeys[i]->IsValid()) return false;
        // A sum of keys or signatures can be the point at infinity, which verifies nothing but would not fail the sums
        if (sigs[i]->impl->IsInfinity() || pubKeys[i]->impl->IsInfinity()) return false;
        points.push_back(&*sigs[i]->impl);
        weights.push_back(MakeWeight(rng));
        Group& group{groups[*hashes[i]]};
        group.keys.push_back(&*pubKeys[i]->impl);
        group.weights.push_back(weights.back());
    }

    std::vector<uint256> group_hashes;
    std::vector<bls24::G2> group_keys;
    std::vector<const bls24::G2*> group_points;
    group_hashes.reserve(groups.size());
    group_keys.reserve(groups.size());
    group_points.reserve(groups.size());
    for (const auto& [hash, group] : groups) {
        group_hashes.push_back(hash);
        group_points.push_back(&group_keys.emplace_back(bls24::WeightedSum(group.keys, group.weights)));
    }
    return bls24::VerifyAggregated(group_points, group_hashes, bls24::WeightedSum(points, weights));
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

    std::vector<std::array<uint8_t, BLS_CURVE_ID_SIZE>> id_bytes;
    id_bytes.reserve(ids.size());
    for (const CBLSId& id : ids) {
        id_bytes.push_back(id.ToBytes());
    }
    if (!bls24::Recover(impl.emplace(), PointsOf(sigs, &CBLS24Signature::impl), id_bytes)) {
        Reset();
        return false;
    }
    fValid = true;
    return true;
}
