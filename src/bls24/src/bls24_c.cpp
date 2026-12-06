// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/bls24_c.h>

#include <bls24/bls24.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <span>
#include <string_view>
#include <vector>

namespace {
using bls24::Bytes32;
//! 32 bytes of the library's own, where a view will not do
using Array32 = std::array<uint8_t, 32>;
using bls24::G1;
using bls24::G2;
using bls24::Scalar;

static_assert(BLS24_SCALAR_SIZE == bls24::SCALAR_SIZE);
static_assert(BLS24_G1_SIZE == bls24::G1_SIZE);
static_assert(BLS24_G2_SIZE == bls24::G2_SIZE);
static_assert(BLS24_HASH_SIZE == Bytes32::SIZE && BLS24_ID_SIZE == Bytes32::SIZE);
static_assert(BLS24_SEED_MIN_SIZE == bls24::SEED_MIN_SIZE);

//! No exception leaves the library: what the C++ below can throw is the failure of an allocation
template <typename Function>
bls24_status Run(Function&& function) noexcept
{
    try {
        return function();
    } catch (...) {
        return BLS24_INTERNAL_ERROR;
    }
}

bls24_status FromRefusal(bls24::Refusal refusal)
{
    switch (refusal) {
    case bls24::Refusal::NotCompressed: return BLS24_NOT_COMPRESSED;
    case bls24::Refusal::InfinityWithSign: return BLS24_INFINITY_WITH_SIGN;
    case bls24::Refusal::InfinityNotZero: return BLS24_INFINITY_NOT_ZERO;
    case bls24::Refusal::CoordinateNotBelowP: return BLS24_COORDINATE_NOT_BELOW_P;
    case bls24::Refusal::NotOnCurve: return BLS24_NOT_ON_CURVE;
    case bls24::Refusal::NotInSubgroup: return BLS24_NOT_IN_SUBGROUP;
    // The sizes are fixed here, and a refusal has a reason
    case bls24::Refusal::WrongSize:
    case bls24::Refusal::None: break;
    }
    return BLS24_INTERNAL_ERROR;
}

enum class Infinity { Taken, Refused };

bls24_status Decode(G1& out, const uint8_t* bytes, Infinity infinity)
{
    const std::span<const uint8_t> view{bytes, bls24::G1_SIZE};
    if (!out.Decode(view)) return FromRefusal(bls24::WhyNotG1(view));
    if (infinity == Infinity::Refused && out.IsInfinity()) return BLS24_IS_INFINITY;
    return BLS24_OK;
}

bls24_status Decode(G2& out, const uint8_t* bytes, Infinity infinity)
{
    const std::span<const uint8_t> view{bytes, bls24::G2_SIZE};
    if (!out.Decode(view)) return FromRefusal(bls24::WhyNotG2(view));
    if (infinity == Infinity::Refused && out.IsInfinity()) return BLS24_IS_INFINITY;
    return BLS24_OK;
}

//! `count` points that follow one another, and pointers to them as the C++ interface takes them
template <typename Point, size_t SIZE>
struct Points {
    std::vector<Point> points;
    std::vector<const Point*> pointers;

    bls24_status Decode(const uint8_t* bytes, size_t count, Infinity infinity)
    {
        points.resize(count);
        pointers.reserve(count + 1);
        for (size_t i{0}; i < count; i++) {
            if (const bls24_status status{::Decode(points[i], bytes + i * SIZE, infinity)}; status != BLS24_OK) {
                return status;
            }
            pointers.push_back(&points[i]);
        }
        return BLS24_OK;
    }
};

//! Views of `count` values of 32 bytes that follow one another
std::vector<Bytes32> Views(const uint8_t* bytes, size_t count)
{
    std::vector<Bytes32> out;
    out.reserve(count);
    for (size_t i{0}; i < count; i++) {
        out.emplace_back(bytes + i * Bytes32::SIZE);
    }
    return out;
}

std::vector<Scalar> ToScalars(const uint8_t* bytes, size_t count)
{
    std::vector<Scalar> out(count);
    for (size_t i{0}; i < count; i++) {
        std::memcpy(out[i].data(), bytes + i * bls24::SCALAR_SIZE, bls24::SCALAR_SIZE);
    }
    return out;
}

bool IsZero(const uint8_t* bytes, size_t size)
{
    return std::all_of(bytes, bytes + size, [](uint8_t b) { return b == 0; });
}

bool HasRepeated(const std::vector<Bytes32>& values)
{
    std::vector<Array32> sorted(values.size());
    for (size_t i{0}; i < values.size(); i++) {
        std::copy(values[i].begin(), values[i].end(), sorted[i].begin());
    }
    std::sort(sorted.begin(), sorted.end());
    return std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end();
}

bls24_status CheckSecret(const uint8_t* secret)
{
    if (IsZero(secret, bls24::SCALAR_SIZE)) return BLS24_SECRET_ZERO;
    if (!bls24::IsSecretScalar(secret)) return BLS24_SECRET_NOT_BELOW_R;
    return BLS24_OK;
}

//! No member has the id zero
bls24_status CheckId(const Bytes32& id) { return IsZero(id.data(), id.size()) ? BLS24_ID_ZERO : BLS24_OK; }

bls24_status CheckIds(const std::vector<Bytes32>& ids)
{
    for (const Bytes32& id : ids) {
        if (const bls24_status status{CheckId(id)}; status != BLS24_OK) return status;
    }
    return BLS24_OK;
}

template <typename Point>
bls24_status Encoded(uint8_t* out, const Point& point)
{
    point.Encode(out);
    return BLS24_OK;
}
} // namespace

extern "C" {

const char* bls24_status_name(bls24_status status)
{
    switch (status) {
    case BLS24_OK: return "ok";
    case BLS24_NOT_COMPRESSED: return "not_compressed";
    case BLS24_INFINITY_WITH_SIGN: return "infinity_with_sign";
    case BLS24_INFINITY_NOT_ZERO: return "infinity_not_zero";
    case BLS24_COORDINATE_NOT_BELOW_P: return "coordinate_not_below_p";
    case BLS24_NOT_ON_CURVE: return "not_on_curve";
    case BLS24_NOT_IN_SUBGROUP: return "not_in_subgroup";
    case BLS24_IS_INFINITY: return "is_infinity";
    case BLS24_SECRET_ZERO: return "secret_zero";
    case BLS24_SECRET_NOT_BELOW_R: return "secret_not_below_r";
    case BLS24_ID_ZERO: return "id_zero";
    case BLS24_ID_REPEATED: return "id_repeated";
    case BLS24_MESSAGE_REPEATED: return "message_repeated";
    case BLS24_NOT_VERIFIED: return "not_verified";
    case BLS24_BAD_ARGUMENT: return "bad_argument";
    case BLS24_INTERNAL_ERROR: return "internal_error";
    case BLS24_SEED_TOO_SHORT: return "seed_too_short";
    }
    return "unknown";
}

const char* bls24_version(void) { return "0.1.0"; }

bls24_status bls24_group_order(uint8_t* out)
{
    return Run([&] {
        if (!out) return BLS24_BAD_ARGUMENT;
        const Scalar order{bls24::GroupOrder()};
        std::memcpy(out, order.data(), order.size());
        return BLS24_OK;
    });
}

bls24_status bls24_g1_generator(uint8_t* out)
{
    return Run([&] { return out ? Encoded(out, bls24::GeneratorOfG1()) : BLS24_BAD_ARGUMENT; });
}

bls24_status bls24_g2_generator(uint8_t* out)
{
    return Run([&] { return out ? Encoded(out, bls24::GeneratorOfG2()) : BLS24_BAD_ARGUMENT; });
}

bls24_status bls24_g1_check(const uint8_t* point)
{
    return Run([&] {
        if (!point) return BLS24_BAD_ARGUMENT;
        G1 decoded;
        return Decode(decoded, point, Infinity::Taken);
    });
}

bls24_status bls24_g2_check(const uint8_t* point)
{
    return Run([&] {
        if (!point) return BLS24_BAD_ARGUMENT;
        G2 decoded;
        return Decode(decoded, point, Infinity::Taken);
    });
}

bls24_status bls24_hash_to_g1(uint8_t* out, const uint8_t* message, size_t message_size, const uint8_t* dst,
                              size_t dst_size)
{
    return Run([&] {
        if (!out || (!message && message_size != 0) || !dst || dst_size == 0 || dst_size > 255) return BLS24_BAD_ARGUMENT;
        const std::string_view tag{reinterpret_cast<const char*>(dst), dst_size};
        return Encoded(out, bls24::HashToG1(std::span<const uint8_t>{message, message_size}, tag));
    });
}

bls24_status bls24_g1_weighted_sum(uint8_t* out, const uint8_t* points, const uint8_t* factors, size_t count)
{
    return Run([&] {
        if (!out || (count != 0 && (!points || !factors))) return BLS24_BAD_ARGUMENT;
        Points<G1, bls24::G1_SIZE> decoded;
        if (const bls24_status status{decoded.Decode(points, count, Infinity::Taken)}; status != BLS24_OK) return status;
        return Encoded(out, bls24::WeightedSum(std::span<const G1* const>{decoded.pointers}, ToScalars(factors, count)));
    });
}

bls24_status bls24_g2_weighted_sum(uint8_t* out, const uint8_t* points, const uint8_t* factors, size_t count)
{
    return Run([&] {
        if (!out || (count != 0 && (!points || !factors))) return BLS24_BAD_ARGUMENT;
        Points<G2, bls24::G2_SIZE> decoded;
        if (const bls24_status status{decoded.Decode(points, count, Infinity::Taken)}; status != BLS24_OK) return status;
        return Encoded(out, bls24::WeightedSum(std::span<const G2* const>{decoded.pointers}, ToScalars(factors, count)));
    });
}

bls24_status bls24_secret_key_from_seed(uint8_t* secret, const uint8_t* seed, size_t seed_size)
{
    return Run([&] {
        if (!secret || !seed) return BLS24_BAD_ARGUMENT;
        return bls24::KeyGen(secret, {seed, seed_size}) ? BLS24_OK : BLS24_SEED_TOO_SHORT;
    });
}

bls24_status bls24_secret_key_check(const uint8_t* secret)
{
    return Run([&] { return secret ? CheckSecret(secret) : BLS24_BAD_ARGUMENT; });
}

bls24_status bls24_secret_key_public_key(uint8_t* public_key, const uint8_t* secret)
{
    return Run([&] {
        if (!public_key || !secret) return BLS24_BAD_ARGUMENT;
        if (const bls24_status status{CheckSecret(secret)}; status != BLS24_OK) return status;
        return Encoded(public_key, bls24::PublicKeyOf(secret));
    });
}

bls24_status bls24_secret_key_sign(uint8_t* signature, const uint8_t* secret, const uint8_t* hash)
{
    return Run([&] {
        if (!signature || !secret || !hash) return BLS24_BAD_ARGUMENT;
        if (const bls24_status status{CheckSecret(secret)}; status != BLS24_OK) return status;
        return Encoded(signature, bls24::Sign(secret, Bytes32{hash}));
    });
}

bls24_status bls24_secret_key_prove_possession(uint8_t* proof, const uint8_t* secret, const uint8_t* m_pop)
{
    return Run([&] {
        if (!proof || !secret || !m_pop) return BLS24_BAD_ARGUMENT;
        if (const bls24_status status{CheckSecret(secret)}; status != BLS24_OK) return status;
        return Encoded(proof, bls24::ProvePossession(secret, Bytes32{m_pop}));
    });
}

bls24_status bls24_secret_key_add(uint8_t* out, const uint8_t* a, const uint8_t* b)
{
    return Run([&] {
        if (!out || !a || !b) return BLS24_BAD_ARGUMENT;
        bls24::ScalarAdd(out, a, b);
        return BLS24_OK;
    });
}

bls24_status bls24_secret_key_share(uint8_t* share, const uint8_t* coefficients, size_t count, const uint8_t* id)
{
    return Run([&] {
        if (!share || !coefficients || count == 0 || !id) return BLS24_BAD_ARGUMENT;
        const Bytes32 member{id};
        if (const bls24_status status{CheckId(member)}; status != BLS24_OK) return status;
        std::vector<const uint8_t*> pointers(count);
        for (size_t i{0}; i < count; i++) {
            pointers[i] = coefficients + i * bls24::SCALAR_SIZE;
        }
        return bls24::SecretKeyShare(share, pointers, member) ? BLS24_OK : BLS24_INTERNAL_ERROR;
    });
}

bls24_status bls24_secret_key_share_verify(const uint8_t* share, const uint8_t* verification_vector, size_t count,
                                           const uint8_t* id)
{
    return Run([&] {
        if (!share || !verification_vector || count == 0 || !id) return BLS24_BAD_ARGUMENT;
        if (const bls24_status status{CheckSecret(share)}; status != BLS24_OK) return status;
        const Bytes32 member{id};
        if (const bls24_status status{CheckId(member)}; status != BLS24_OK) return status;
        Points<G2, bls24::G2_SIZE> vector;
        if (const bls24_status status{vector.Decode(verification_vector, count, Infinity::Refused)}; status != BLS24_OK) {
            return status;
        }
        G2 expected;
        if (!bls24::PublicKeyShare(expected, vector.pointers, member)) return BLS24_INTERNAL_ERROR;
        return bls24::PublicKeyOf(share) == expected ? BLS24_OK : BLS24_NOT_VERIFIED;
    });
}

bls24_status bls24_verify(const uint8_t* public_key, const uint8_t* hash, const uint8_t* signature)
{
    return Run([&] {
        if (!public_key || !hash || !signature) return BLS24_BAD_ARGUMENT;
        G2 pk;
        G1 sig;
        if (const bls24_status status{Decode(pk, public_key, Infinity::Refused)}; status != BLS24_OK) return status;
        if (const bls24_status status{Decode(sig, signature, Infinity::Refused)}; status != BLS24_OK) return status;
        return bls24::Verify(pk, Bytes32{hash}, sig) ? BLS24_OK : BLS24_NOT_VERIFIED;
    });
}

bls24_status bls24_verify_aggregated(const uint8_t* public_keys, const uint8_t* hashes, size_t count,
                                     const uint8_t* signature)
{
    return Run([&] {
        if (!public_keys || !hashes || count == 0 || !signature) return BLS24_BAD_ARGUMENT;
        const std::vector<Bytes32> messages{Views(hashes, count)};
        if (HasRepeated(messages)) return BLS24_MESSAGE_REPEATED;
        Points<G2, bls24::G2_SIZE> keys;
        G1 sig;
        if (const bls24_status status{keys.Decode(public_keys, count, Infinity::Refused)}; status != BLS24_OK) return status;
        if (const bls24_status status{Decode(sig, signature, Infinity::Refused)}; status != BLS24_OK) return status;
        return bls24::VerifyAggregated(keys.pointers, std::span<const Bytes32>{messages}, sig) ? BLS24_OK : BLS24_NOT_VERIFIED;
    });
}

bls24_status bls24_verify_possession(const uint8_t* public_key, const uint8_t* proof, const uint8_t* m_pop)
{
    return Run([&] {
        if (!public_key || !proof || !m_pop) return BLS24_BAD_ARGUMENT;
        G2 pk;
        G1 pop;
        if (const bls24_status status{Decode(pk, public_key, Infinity::Refused)}; status != BLS24_OK) return status;
        if (const bls24_status status{Decode(pop, proof, Infinity::Refused)}; status != BLS24_OK) return status;
        return bls24::VerifyPossession(pk, pop, Bytes32{m_pop}) ? BLS24_OK : BLS24_NOT_VERIFIED;
    });
}

bls24_status bls24_aggregate_public_keys(uint8_t* out, const uint8_t* public_keys, size_t count)
{
    return Run([&] {
        if (!out || !public_keys || count == 0) return BLS24_BAD_ARGUMENT;
        Points<G2, bls24::G2_SIZE> keys;
        if (const bls24_status status{keys.Decode(public_keys, count, Infinity::Refused)}; status != BLS24_OK) return status;
        G2 sum;
        for (const G2& key : keys.points) {
            sum.Add(key);
        }
        sum.Encode(out);
        return sum.IsInfinity() ? BLS24_IS_INFINITY : BLS24_OK;
    });
}

bls24_status bls24_aggregate_signatures(uint8_t* out, const uint8_t* signatures, size_t count)
{
    return Run([&] {
        if (!out || !signatures || count == 0) return BLS24_BAD_ARGUMENT;
        Points<G1, bls24::G1_SIZE> sigs;
        if (const bls24_status status{sigs.Decode(signatures, count, Infinity::Refused)}; status != BLS24_OK) return status;
        G1 sum;
        for (const G1& sig : sigs.points) {
            sum.Add(sig);
        }
        sum.Encode(out);
        return sum.IsInfinity() ? BLS24_IS_INFINITY : BLS24_OK;
    });
}

bls24_status bls24_public_key_share(uint8_t* out, const uint8_t* verification_vector, size_t count, const uint8_t* id)
{
    return Run([&] {
        if (!out || !verification_vector || count == 0 || !id) return BLS24_BAD_ARGUMENT;
        const Bytes32 member{id};
        if (const bls24_status status{CheckId(member)}; status != BLS24_OK) return status;
        Points<G2, bls24::G2_SIZE> vector;
        if (const bls24_status status{vector.Decode(verification_vector, count, Infinity::Refused)}; status != BLS24_OK) {
            return status;
        }
        G2 share;
        if (!bls24::PublicKeyShare(share, vector.pointers, member)) return BLS24_INTERNAL_ERROR;
        return Encoded(out, share);
    });
}

bls24_status bls24_recover_signature(uint8_t* out, const uint8_t* signature_shares, const uint8_t* ids, size_t count)
{
    return Run([&] {
        if (!out || !signature_shares || !ids || count == 0) return BLS24_BAD_ARGUMENT;
        const std::vector<Bytes32> members{Views(ids, count)};
        if (const bls24_status status{CheckIds(members)}; status != BLS24_OK) return status;
        if (HasRepeated(members)) return BLS24_ID_REPEATED;
        Points<G1, bls24::G1_SIZE> shares;
        if (const bls24_status status{shares.Decode(signature_shares, count, Infinity::Refused)}; status != BLS24_OK) {
            return status;
        }
        G1 recovered;
        if (!bls24::Recover(recovered, shares.pointers, std::span<const Bytes32>{members})) return BLS24_INTERNAL_ERROR;
        return Encoded(out, recovered);
    });
}

bls24_status bls24_revealed_shares_verify(const uint8_t* verification_vector, size_t coefficients, const uint8_t* ids,
                                          const uint8_t* shares, const uint8_t* weights, size_t count)
{
    return Run([&] {
        if (!verification_vector || coefficients == 0 || !ids || !shares || !weights || count == 0) {
            return BLS24_BAD_ARGUMENT;
        }
        const std::vector<Bytes32> members{Views(ids, count)};
        if (const bls24_status status{CheckIds(members)}; status != BLS24_OK) return status;
        for (size_t i{0}; i < count; i++) {
            if (const bls24_status status{CheckSecret(shares + i * bls24::SCALAR_SIZE)}; status != BLS24_OK) return status;
        }
        Points<G2, bls24::G2_SIZE> vector;
        if (const bls24_status status{vector.Decode(verification_vector, coefficients, Infinity::Refused)}; status != BLS24_OK) {
            return status;
        }
        std::vector<Scalar> factors;
        if (!bls24::RevealedSharesFactors(factors, coefficients, std::span<const Bytes32>{members}, ToScalars(shares, count),
                                          ToScalars(weights, count))) {
            return BLS24_INTERNAL_ERROR;
        }
        const G2 generator{bls24::GeneratorOfG2()};
        vector.pointers.push_back(&generator);
        return bls24::WeightedSum(std::span<const G2* const>{vector.pointers}, factors).IsInfinity() ? BLS24_OK :
                                                                                                         BLS24_NOT_VERIFIED;
    });
}

} // extern "C"
