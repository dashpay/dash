// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The fuzz targets on the C++ interface: the decoders, the arithmetic on secrets, and shares
// and recovery. The bodies are those of Dash Core's targets of the same names.

#include <bls24/bls24.h>
#include <bls24/fr.h>
#include <fuzz/fuzz.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <span>
#include <vector>

namespace {
/**
 * What decoding promises of any bytes: an accepted encoding is that of infinity or of a point of
 * the subgroup, it is the only encoding of that point, and a point of the curve that is refused
 * is outside of the subgroup. The subgroup is tested here by its definition, which is not the
 * test the decoder runs.
 */
template <typename Point, size_t SIZE>
void CheckDecoding(std::span<const uint8_t> buffer)
{
    Point point;
    const bool accepted{point.Decode(buffer)};
    if (accepted) {
        assert(buffer.size() == SIZE);
        std::array<uint8_t, SIZE> encoded;
        point.Encode(encoded.data());
        assert(std::equal(buffer.begin(), buffer.end(), encoded.begin()));
        assert(point.IsInfinity() || bls24::InSubgroupByOrder(point));
        Point again;
        assert(again.Decode(encoded) && again == point);
        return;
    }
    assert(point.IsInfinity());
    Point any;
    if (bls24::DecodeAnyCurvePoint(any, buffer) && !any.IsInfinity()) {
        assert(!bls24::InSubgroupByOrder(any));
    }
}

} // namespace

FUZZ_TARGET(bls24_decode_g1) { CheckDecoding<bls24::G1, bls24::G1_SIZE>(buffer); }

FUZZ_TARGET(bls24_decode_g2) { CheckDecoding<bls24::G2, bls24::G2_SIZE>(buffer); }

namespace {
using ScalarBytes = std::array<uint8_t, bls24::SCALAR_SIZE>;
//! A number of up to twice the size of a scalar and a byte, big-endian: the reference that the arithmetic of
//! bls24/fr.h is compared with works on bytes, one at a time, and shares nothing with it
using WideBytes = std::array<uint8_t, 2 * bls24::SCALAR_SIZE + 1>;

WideBytes WideOf(std::span<const uint8_t> bytes)
{
    WideBytes wide{};
    std::copy(bytes.begin(), bytes.end(), wide.end() - bytes.size());
    return wide;
}

WideBytes Sum(const WideBytes& a, const WideBytes& b)
{
    WideBytes sum;
    unsigned carry{0};
    for (size_t i{sum.size()}; i > 0; i--) {
        carry += a[i - 1] + b[i - 1];
        sum[i - 1] = static_cast<uint8_t>(carry);
        carry >>= 8;
    }
    assert(carry == 0);
    return sum;
}

//! The product of two numbers of at most the size of a scalar each
WideBytes Product(std::span<const uint8_t> a, std::span<const uint8_t> b)
{
    assert(a.size() <= bls24::SCALAR_SIZE && b.size() <= bls24::SCALAR_SIZE);
    std::array<uint32_t, 2 * bls24::SCALAR_SIZE + 1> columns{};
    for (size_t i{0}; i < a.size(); i++) {
        for (size_t j{0}; j < b.size(); j++) {
            columns[(a.size() - 1 - i) + (b.size() - 1 - j)] += uint32_t{a[i]} * b[j];
        }
    }
    WideBytes product;
    uint32_t carry{0};
    for (size_t k{0}; k < columns.size(); k++) {
        carry += columns[k];
        product[product.size() - 1 - k] = static_cast<uint8_t>(carry);
        carry >>= 8;
    }
    assert(carry == 0);
    return product;
}

//! The remainder modulo the group order, bit by bit
ScalarBytes Remainder(const WideBytes& number, const ScalarBytes& order)
{
    std::array<uint8_t, bls24::SCALAR_SIZE + 1> remainder{};
    for (size_t bit{0}; bit < 8 * number.size(); bit++) {
        for (size_t i{0}; i + 1 < remainder.size(); i++) {
            remainder[i] = static_cast<uint8_t>(remainder[i] << 1 | remainder[i + 1] >> 7);
        }
        remainder.back() = static_cast<uint8_t>(remainder.back() << 1 | (number[bit / 8] >> (7 - bit % 8) & 1));
        if (remainder[0] != 0 ||
            !std::lexicographical_compare(remainder.begin() + 1, remainder.end(), order.begin(), order.end())) {
            int borrow{0};
            for (size_t i{remainder.size()}; i > 0; i--) {
                const int difference{remainder[i - 1] - (i > 1 ? order[i - 2] : 0) - borrow};
                remainder[i - 1] = static_cast<uint8_t>(difference);
                borrow = difference < 0;
            }
            assert(borrow == 0);
        }
    }
    assert(remainder[0] == 0);
    ScalarBytes out;
    std::copy(remainder.begin() + 1, remainder.end(), out.begin());
    return out;
}

ScalarBytes ConsumeScalarBytes(FuzzedDataProvider& provider)
{
    ScalarBytes bytes{};
    const std::vector<uint8_t> consumed{provider.ConsumeBytes<uint8_t>(bytes.size())};
    std::copy(consumed.begin(), consumed.end(), bytes.begin());
    return bytes;
}

/** The arithmetic modulo the group order in words of one width, on numbers and a polynomial from the
 *  input, against the reference: the sum, the product, the reduction of any 52 bytes and the value of a
 *  polynomial at a point. Returns what it computed, for the other width to be compared with. */
template <typename Word>
std::array<ScalarBytes, 4> CheckField(const std::vector<ScalarBytes>& coefficients, std::span<const uint8_t> x,
                                      const ScalarBytes& order)
{
    using Field = bls24::fr::Field<Word>;
    const ScalarBytes& a{coefficients.front()};
    const ScalarBytes& b{coefficients.back()};
    std::array<ScalarBytes, 4> out;

    Field::AddBytes(out[0].data(), a.data(), b.data());
    assert(out[0] == Remainder(Sum(WideOf(a), WideOf(b)), order));

    Field::Store(out[1].data(), Field::MontgomeryMul(Field::ToMontgomery(Field::Load(a.data(), a.size())),
                                                     Field::Load(b.data(), b.size())));
    assert(out[1] == Remainder(Product(a, b), order));

    Field::Store(out[2].data(), Field::Load(a.data(), a.size()));
    assert(out[2] == Remainder(WideOf(a), order));

    std::vector<const uint8_t*> pointers;
    ScalarBytes value{};
    for (const ScalarBytes& coefficient : coefficients) {
        pointers.push_back(coefficient.data());
    }
    for (size_t i{coefficients.size()}; i > 0; i--) {
        value = Remainder(Sum(Product(value, x), WideOf(coefficients[i - 1])), order);
    }
    Field::Evaluate(out[3].data(), pointers.data(), pointers.size(), x.data(), x.size());
    assert(out[3] == value);
    return out;
}
} // namespace

FUZZ_TARGET(bls24_scalar_fields)
{
    // The arithmetic that secret keys and their shares go through, which no peer reaches with
    // bytes of its own: on any numbers, in words of 32 bits and of 64, against big numbers
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    std::vector<ScalarBytes> coefficients(provider.ConsumeIntegralInRange<size_t>(1, 8));
    for (ScalarBytes& coefficient : coefficients) {
        coefficient = ConsumeScalarBytes(provider);
    }
    const std::vector<uint8_t> x{
        provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, bls24::SCALAR_SIZE))};
    const ScalarBytes order{bls24::GroupOrder()};

    const auto narrow{CheckField<uint32_t>(coefficients, x, order)};
#ifdef __SIZEOF_INT128__
    assert(CheckField<uint64_t>(coefficients, x, order) == narrow);
#endif
    // And what the build computes with
    ScalarBytes sum;
    bls24::ScalarAdd(sum.data(), coefficients.front().data(), coefficients.back().data());
    assert(sum == narrow[0]);
}

FUZZ_TARGET(bls24_recover)
{
    // A polynomial, member ids and a message from the input: the shares of the members, their
    // public key shares, and the signature recovered from a threshold of them and from one fewer
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const size_t threshold{provider.ConsumeIntegralInRange<size_t>(1, 4)};
    const size_t members{provider.ConsumeIntegralInRange<size_t>(threshold, threshold + 3)};
    const ScalarBytes zero{};
    std::vector<ScalarBytes> coefficients(threshold);
    std::vector<const uint8_t*> coefficient_pointers;
    for (ScalarBytes& coefficient : coefficients) {
        const ScalarBytes any{ConsumeScalarBytes(provider)};
        // Below the group order, and not zero: a secret key
        bls24::ScalarAdd(coefficient.data(), any.data(), zero.data());
        if (!bls24::IsSecretScalar(coefficient.data())) return;
        coefficient_pointers.push_back(coefficient.data());
    }
    std::vector<uint256> ids;
    for (size_t i{0}; i < members; i++) {
        ids.push_back(ConsumeUInt256(provider));
        if (ids.back().IsNull()) return;
    }
    const uint256 hash{ConsumeUInt256(provider)};

    std::vector<bls24::G2> verification_vector;
    std::vector<const bls24::G2*> verification_pointers;
    for (const ScalarBytes& coefficient : coefficients) {
        verification_vector.push_back(bls24::PublicKeyOf(coefficient.data()));
    }
    for (const bls24::G2& point : verification_vector) {
        verification_pointers.push_back(&point);
    }
    std::vector<bls24::G1> shares;
    for (const uint256& id : ids) {
        ScalarBytes share;
        const bool shared{bls24::SecretKeyShare(share.data(), coefficient_pointers, id)};
        assert(shared);
        bls24::G2 public_share;
        const bool public_shared{bls24::PublicKeyShare(public_share, verification_pointers, id)};
        assert(public_shared);
        if (!bls24::IsSecretScalar(share.data())) return;
        // The share of the keys is the key of the share
        assert(public_share == bls24::PublicKeyOf(share.data()));
        shares.push_back(bls24::Sign(share.data(), hash));
        assert(bls24::Verify(public_share, hash, shares.back()));
    }

    const size_t first{provider.ConsumeIntegralInRange<size_t>(0, members - 1)};
    const auto recover = [&](size_t count, bls24::G1& out) {
        std::vector<const bls24::G1*> share_pointers;
        std::vector<uint256> share_ids;
        bool subset_distinct{true};
        for (size_t i{0}; i < count; i++) {
            const size_t member{(first + i) % members};
            subset_distinct = subset_distinct &&
                              std::find(share_ids.begin(), share_ids.end(), ids[member]) == share_ids.end();
            share_pointers.push_back(&shares[member]);
            share_ids.push_back(ids[member]);
        }
        const bool recovered{bls24::Recover(out, share_pointers, share_ids)};
        // Two shares of one id are no two shares
        assert(recovered == (subset_distinct && count > 0));
        return recovered;
    };
    const bls24::G1 expected{bls24::Sign(coefficients.front().data(), hash)};
    bls24::G1 recovered;
    if (recover(threshold, recovered)) {
        assert(recovered == expected);
        assert(bls24::Verify(verification_vector.front(), hash, recovered));
    }
    // One share fewer gives the value of another polynomial: the difference at zero is the highest
    // coefficient times the ids, none of which is zero
    bls24::G1 too_few;
    if (threshold > 1 && recover(threshold - 1, too_few)) {
        assert(!(too_few == expected));
        assert(!bls24::Verify(verification_vector.front(), hash, too_few));
    }
}
