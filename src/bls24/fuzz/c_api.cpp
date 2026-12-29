// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The fuzz targets on the C interface, which is what a binding calls with bytes from anywhere.

#include <bls24/bls24_c.h>
#include <fuzz/fuzz.h>

#include <array>
#include <cassert>
#include <cstring>
#include <vector>

namespace {
using Scalar = std::array<uint8_t, BLS24_SCALAR_SIZE>;
using Key = std::array<uint8_t, BLS24_PUBLIC_KEY_SIZE>;
using Signature = std::array<uint8_t, BLS24_SIGNATURE_SIZE>;

template <size_t SIZE>
std::array<uint8_t, SIZE> Consume(FuzzedDataProvider& provider)
{
    std::array<uint8_t, SIZE> bytes{};
    const std::vector<uint8_t> consumed{provider.ConsumeBytes<uint8_t>(SIZE)};
    std::copy(consumed.begin(), consumed.end(), bytes.begin());
    return bytes;
}

//! A secret key from 52 bytes of the input, reduced; false for the few inputs that reduce to zero
bool ConsumeSecret(FuzzedDataProvider& provider, Scalar& secret)
{
    const Scalar any{Consume<BLS24_SCALAR_SIZE>(provider)}, zero{};
    bls24_secret_key_add(secret.data(), any.data(), zero.data());
    return bls24_secret_key_check(secret.data()) == BLS24_OK;
}

bool IsDecodingRefusal(bls24_status status)
{
    return status >= BLS24_NOT_COMPRESSED && status <= BLS24_NOT_IN_SUBGROUP;
}
} // namespace

FUZZ_TARGET(bls24_c_verify)
{
    // A public key, a signature and a message, all from the input: every answer is one of those
    // the interface names, is the same each time, and agrees with what the checks of the parts say
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const Key pk{Consume<BLS24_PUBLIC_KEY_SIZE>(provider)};
    const Signature sig{Consume<BLS24_SIGNATURE_SIZE>(provider)};
    const std::array<uint8_t, BLS24_HASH_SIZE> hash{Consume<BLS24_HASH_SIZE>(provider)};

    const bls24_status pk_status{bls24_g2_check(pk.data())}, sig_status{bls24_g1_check(sig.data())};
    assert(pk_status == BLS24_OK || IsDecodingRefusal(pk_status));
    assert(sig_status == BLS24_OK || IsDecodingRefusal(sig_status));
    const bls24_status status{bls24_verify(pk.data(), hash.data(), sig.data())};
    assert(status == bls24_verify(pk.data(), hash.data(), sig.data()));
    if (pk_status != BLS24_OK) {
        assert(status == pk_status);
    } else if (pk[0] == 0xc0) {
        assert(status == BLS24_IS_INFINITY);
    } else if (sig_status != BLS24_OK) {
        assert(status == sig_status);
    } else if (sig[0] == 0xc0) {
        assert(status == BLS24_IS_INFINITY);
    } else {
        assert(status == BLS24_OK || status == BLS24_NOT_VERIFIED);
        // A sum of one key is that key, and one message is distinct
        Key sum;
        assert(bls24_aggregate_public_keys(sum.data(), pk.data(), 1) == BLS24_OK && sum == pk);
        assert(bls24_verify_aggregated(pk.data(), hash.data(), 1, sig.data()) == status);
    }
    (void)bls24_verify_possession(pk.data(), sig.data());

    // A key and a signature that verify, then the same with one bit of the three changed: what
    // decodes still is another point or another message, and does not verify
    Scalar secret;
    if (!ConsumeSecret(provider, secret)) return;
    Key good_pk;
    Signature good_sig;
    std::array<uint8_t, BLS24_HASH_SIZE> good_hash{hash};
    assert(bls24_secret_key_public_key(good_pk.data(), secret.data()) == BLS24_OK);
    assert(bls24_secret_key_sign(good_sig.data(), secret.data(), good_hash.data()) == BLS24_OK);
    assert(bls24_verify(good_pk.data(), good_hash.data(), good_sig.data()) == BLS24_OK);

    const size_t bit{provider.ConsumeIntegralInRange<size_t>(0, 8 * (good_pk.size() + good_sig.size() + good_hash.size()) - 1)};
    const auto flip = [](uint8_t* bytes, size_t at) { bytes[at / 8] ^= static_cast<uint8_t>(1 << (at % 8)); };
    if (bit < 8 * good_pk.size()) {
        flip(good_pk.data(), bit);
    } else if (bit < 8 * (good_pk.size() + good_sig.size())) {
        flip(good_sig.data(), bit - 8 * good_pk.size());
    } else {
        flip(good_hash.data(), bit - 8 * (good_pk.size() + good_sig.size()));
    }
    assert(bls24_verify(good_pk.data(), good_hash.data(), good_sig.data()) != BLS24_OK);
}

FUZZ_TARGET(bls24_c_possession)
{
    // The proof of possession of a secret verifies for its key, a signature of the same key is
    // none, and neither the key nor the proof can differ in one bit
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    Scalar secret;
    if (!ConsumeSecret(provider, secret)) return;
    const std::array<uint8_t, BLS24_HASH_SIZE> hash{Consume<BLS24_HASH_SIZE>(provider)};
    Key pk;
    Signature proof, sig;
    assert(bls24_secret_key_public_key(pk.data(), secret.data()) == BLS24_OK);
    assert(bls24_secret_key_prove_possession(proof.data(), secret.data()) == BLS24_OK);
    assert(bls24_verify_possession(pk.data(), proof.data()) == BLS24_OK);
    assert(bls24_secret_key_sign(sig.data(), secret.data(), hash.data()) == BLS24_OK);
    assert(bls24_verify_possession(pk.data(), sig.data()) == BLS24_NOT_VERIFIED);
    assert(bls24_verify(pk.data(), hash.data(), proof.data()) == BLS24_NOT_VERIFIED);
    const size_t bit{provider.ConsumeIntegralInRange<size_t>(0, 8 * (pk.size() + proof.size()) - 1)};
    uint8_t& byte{bit < 8 * pk.size() ? pk[bit / 8] : proof[bit / 8 - pk.size()]};
    byte ^= static_cast<uint8_t>(1 << (bit % 8));
    assert(bls24_verify_possession(pk.data(), proof.data()) != BLS24_OK);

    // The rest of the input as a seed: a key from 32 bytes or more, the same twice; fewer are refused
    const std::vector<uint8_t> seed{provider.ConsumeRemainingBytes<uint8_t>()};
    Scalar from_seed, again;
    const bls24_status status{bls24_secret_key_from_seed(from_seed.data(), seed.data(), seed.size())};
    if (seed.size() < BLS24_SEED_MIN_SIZE) {
        assert(status == BLS24_SEED_TOO_SHORT || (seed.empty() && status == BLS24_BAD_ARGUMENT));
        return;
    }
    assert(status == BLS24_OK);
    assert(bls24_secret_key_check(from_seed.data()) == BLS24_OK);
    assert(bls24_secret_key_from_seed(again.data(), seed.data(), seed.size()) == BLS24_OK && again == from_seed);
}

FUZZ_TARGET(bls24_c_threshold)
{
    // A polynomial, member ids and a message from the input, through the C interface: shares
    // against the verification vector, one by one and in one equation, and recovery
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const size_t threshold{provider.ConsumeIntegralInRange<size_t>(1, 4)};
    const size_t members{provider.ConsumeIntegralInRange<size_t>(threshold, threshold + 2)};
    std::vector<uint8_t> coefficients, vector(threshold * BLS24_PUBLIC_KEY_SIZE);
    for (size_t i{0}; i < threshold; i++) {
        Scalar coefficient;
        if (!ConsumeSecret(provider, coefficient)) return;
        coefficients.insert(coefficients.end(), coefficient.begin(), coefficient.end());
        assert(bls24_secret_key_public_key(vector.data() + i * BLS24_PUBLIC_KEY_SIZE, coefficient.data()) == BLS24_OK);
    }
    const std::array<uint8_t, BLS24_HASH_SIZE> hash{Consume<BLS24_HASH_SIZE>(provider)};
    std::vector<uint8_t> ids, shares(members * BLS24_SECRET_KEY_SIZE), share_sigs(members * BLS24_SIGNATURE_SIZE), weights;
    bool distinct{true}, zero_id{false};
    for (size_t i{0}; i < members; i++) {
        const std::array<uint8_t, BLS24_ID_SIZE> id{Consume<BLS24_ID_SIZE>(provider)};
        for (size_t j{0}; j < i; j++) {
            distinct = distinct && std::memcmp(ids.data() + j * BLS24_ID_SIZE, id.data(), id.size()) != 0;
        }
        zero_id = zero_id || id == std::array<uint8_t, BLS24_ID_SIZE>{};
        ids.insert(ids.end(), id.begin(), id.end());
        // A weight of 128 bits that is not zero
        Scalar weight{};
        const std::vector<uint8_t> drawn{provider.ConsumeBytes<uint8_t>(16)};
        std::copy(drawn.begin(), drawn.end(), weight.end() - 16);
        weight.back() |= 1;
        weights.insert(weights.end(), weight.begin(), weight.end());
    }
    uint8_t* const first_share{shares.data()};
    if (zero_id) {
        Signature out;
        assert(bls24_recover_signature(out.data(), share_sigs.data(), ids.data(), members) == BLS24_ID_ZERO);
        assert(bls24_revealed_shares_verify(vector.data(), threshold, ids.data(), first_share, weights.data(), members) == BLS24_ID_ZERO);
        return;
    }
    for (size_t i{0}; i < members; i++) {
        uint8_t* const share{shares.data() + i * BLS24_SECRET_KEY_SIZE};
        const uint8_t* const id{ids.data() + i * BLS24_ID_SIZE};
        assert(bls24_secret_key_share(share, coefficients.data(), threshold, id) == BLS24_OK);
        // A share is zero for no id anyone can find
        if (bls24_secret_key_check(share) != BLS24_OK) return;
        assert(bls24_secret_key_share_verify(share, vector.data(), threshold, id) == BLS24_OK);
        Key key_share;
        assert(bls24_public_key_share(key_share.data(), vector.data(), threshold, id) == BLS24_OK);
        uint8_t* const share_sig{share_sigs.data() + i * BLS24_SIGNATURE_SIZE};
        assert(bls24_secret_key_sign(share_sig, share, hash.data()) == BLS24_OK);
        assert(bls24_verify(key_share.data(), hash.data(), share_sig) == BLS24_OK);
    }
    assert(bls24_revealed_shares_verify(vector.data(), threshold, ids.data(), first_share, weights.data(), members) == BLS24_OK);

    Signature recovered, expected;
    assert(bls24_secret_key_sign(expected.data(), coefficients.data(), hash.data()) == BLS24_OK);
    const bls24_status status{bls24_recover_signature(recovered.data(), share_sigs.data(), ids.data(), members)};
    if (distinct) {
        assert(status == BLS24_OK && recovered == expected);
        assert(bls24_verify(vector.data(), hash.data(), recovered.data()) == BLS24_OK);
    } else {
        assert(status == BLS24_ID_REPEATED);
    }

    // One share changed by one: the equation does not hold, and the share is not the member's
    const size_t wrong{provider.ConsumeIntegralInRange<size_t>(0, members - 1)};
    uint8_t* const share{shares.data() + wrong * BLS24_SECRET_KEY_SIZE};
    Scalar one{};
    one.back() = 1;
    bls24_secret_key_add(share, share, one.data());
    if (bls24_secret_key_check(share) != BLS24_OK) return;
    assert(bls24_secret_key_share_verify(share, vector.data(), threshold, ids.data() + wrong * BLS24_ID_SIZE) == BLS24_NOT_VERIFIED);
    assert(bls24_revealed_shares_verify(vector.data(), threshold, ids.data(), first_share, weights.data(), members) == BLS24_NOT_VERIFIED);
}

FUZZ_TARGET(bls24_c_sums)
{
    // Points and factors from the input: a weighted sum is refused exactly when a point is, and the
    // sum of points with the factors one is their aggregate
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const size_t count{provider.ConsumeIntegralInRange<size_t>(1, 4)};
    const bool own_points{provider.ConsumeIntegralInRange<int>(0, 1) == 1};
    std::vector<uint8_t> points, ones(count * BLS24_SCALAR_SIZE), factors;
    for (size_t i{0}; i < count; i++) {
        Signature point{Consume<BLS24_SIGNATURE_SIZE>(provider)};
        if (own_points) {
            // A message's point, which is in the group
            assert(bls24_hash_to_g1(point.data(), point.data(), point.size(), reinterpret_cast<const uint8_t*>("fuzz"), 4) == BLS24_OK);
        }
        points.insert(points.end(), point.begin(), point.end());
        ones[(i + 1) * BLS24_SCALAR_SIZE - 1] = 1;
        const Scalar factor{Consume<BLS24_SCALAR_SIZE>(provider)};
        factors.insert(factors.end(), factor.begin(), factor.end());
    }
    bls24_status first_refusal{BLS24_OK};
    bool any_infinity{false};
    for (size_t i{0}; i < count && first_refusal == BLS24_OK; i++) {
        first_refusal = bls24_g1_check(points.data() + i * BLS24_SIGNATURE_SIZE);
        any_infinity = any_infinity || points[i * BLS24_SIGNATURE_SIZE] == 0xc0;
    }
    Signature sum, weighted, aggregate;
    assert(bls24_g1_weighted_sum(weighted.data(), points.data(), factors.data(), count) == first_refusal);
    assert(bls24_g1_weighted_sum(sum.data(), points.data(), ones.data(), count) == first_refusal);
    if (first_refusal != BLS24_OK) return;
    assert(bls24_g1_check(weighted.data()) == BLS24_OK);
    const bls24_status status{bls24_aggregate_signatures(aggregate.data(), points.data(), count)};
    if (any_infinity) {
        assert(status == BLS24_IS_INFINITY);
    } else {
        assert(status == (sum[0] == 0xc0 ? BLS24_IS_INFINITY : BLS24_OK) && aggregate == sum);
    }
}
