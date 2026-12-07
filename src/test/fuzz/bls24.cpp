// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls/bls_worker.h>
#include <bls24/bls24.h>
#include <bls24/fr.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <evo/assetlocktx.h>
#include <evo/cbtx.h>
#include <evo/dmnstate.h>
#include <evo/mnauth.h>
#include <evo/mnhftx.h>
#include <evo/smldiff.h>
#include <instantsend/lock.h>
#include <llmq/commitment.h>
#include <llmq/dkgmessages.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <node/protocol_version.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <memory>
#include <vector>

namespace {
/**
 * What decoding promises of any bytes: an accepted encoding is that of infinity or of a point of
 * the subgroup, it is the only encoding of that point, and a point of the curve that is refused
 * is outside of the subgroup. The subgroup is tested here by its definition, which is not the
 * test the decoder runs.
 */
template <typename Point, size_t SIZE>
void CheckDecoding(Span<const uint8_t> buffer)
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
        const bool decoded{again.Decode(encoded)};
        assert(decoded && again == point);
        return;
    }
    assert(point.IsInfinity());
    Point any;
    if (bls24::DecodeAnyCurvePoint(any, buffer) && !any.IsInfinity()) {
        assert(!bls24::InSubgroupByOrder(any));
    }
}

template <typename Object, typename Scheme>
void CheckWrapper(Span<const uint8_t> buffer, Scheme scheme)
{
    DataStream stream{buffer};
    Object object;
    try {
        object.Unserialize(stream, scheme);
    } catch (const std::ios_base::failure&) {
        assert(!object.IsValid());
        return;
    }
    // What was read is either not set, from zeros, or is written back as the bytes it came from
    const auto consumed{buffer.first(Object::SizeFor(scheme))};
    const std::vector<uint8_t> written{object.ToByteVector(scheme)};
    assert(std::equal(consumed.begin(), consumed.end(), written.begin(), written.end()));
    assert(object.IsValid() == object.IsBls24());
    if (object.IsValid()) {
        DataStream out{};
        out << object;
        assert(out.size() == Object::SizeFor(scheme));
        Object copy;
        copy.SetBytes(written, scheme);
        assert(copy == object);
    }
}
/**
 * What reading promises of any bytes for a structure that carries keys or signatures of either
 * curve: it fails with the stream's exception or gives an object that is written and read back
 * as the same bytes.
 */
template <typename T, typename Read, typename Write>
void CheckStructure(Span<const uint8_t> buffer, Read&& read, Write&& write)
{
    T obj;
    try {
        DataStream stream{buffer};
        read(stream, obj);
    } catch (const std::ios_base::failure&) {
        return;
    }
    DataStream written{};
    write(written, obj);
    T again;
    DataStream stream{written};
    read(stream, again);
    assert(stream.empty());
    DataStream rewritten{};
    write(rewritten, again);
    assert(std::equal(written.begin(), written.end(), rewritten.begin(), rewritten.end()));
}

template <typename T>
void CheckStructure(Span<const uint8_t> buffer)
{
    CheckStructure<T>(buffer, [](DataStream& s, T& obj) { s >> obj; }, [](DataStream& s, const T& obj) { s << obj; });
}

//! The curve is off on a network that has not configured it: these targets are about it being on
void initialize_bls24() { bls24::SetEnabled(true); }
void initialize_bls24_structures()
{
    SelectParams(ChainType::REGTEST);
    initialize_bls24();
}
} // namespace

FUZZ_TARGET(bls24_structures_deserialize, .init = initialize_bls24_structures)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const auto which{provider.ConsumeIntegralInRange<int>(0, 17)};
    const std::vector<uint8_t> bytes{provider.ConsumeRemainingBytes<uint8_t>()};
    switch (which) {
    case 0: CheckStructure<chainlock::ChainLockSig>(bytes); break;
    case 1:
        // the form of the clsigbls24 message
        CheckStructure<chainlock::ChainLockSig>(
            bytes, [](DataStream& s, chainlock::ChainLockSig& obj) { obj.UnserializeWithScheme(s); },
            [](DataStream& s, const chainlock::ChainLockSig& obj) { s << obj; });
        break;
    case 2: CheckStructure<CCbTx>(bytes); break;
    case 3: CheckStructure<instantsend::InstantSendLock>(bytes); break;
    case 4: CheckStructure<MNHFTxPayload>(bytes); break;
    case 5: CheckStructure<CAssetUnlockPayload>(bytes); break;
    case 6: CheckStructure<CMNAuth>(bytes); break;
    case 7: CheckStructure<llmq::CFinalCommitment>(bytes); break;
    case 8: CheckStructure<llmq::CDKGContribution>(bytes); break;
    case 9: CheckStructure<llmq::CDKGComplaint>(bytes); break;
    case 10: CheckStructure<llmq::CDKGJustification>(bytes); break;
    case 11: CheckStructure<llmq::CDKGPrematureCommitment>(bytes); break;
    case 12: CheckStructure<llmq::CSigShare>(bytes); break;
    case 13: CheckStructure<llmq::CRecoveredSig>(bytes); break;
    case 14:
    case 17: {
        // the message a batch comes in names the curve of its shares: qbsigs or qbsigs24
        const BLSScheme scheme{which == 14 ? BLSScheme::Basic : BLSScheme::Bls24};
        CheckStructure<llmq::CBatchedSigShares>(
            bytes, [&](DataStream& s, llmq::CBatchedSigShares& obj) { obj.scheme = scheme; s >> obj; },
            [](DataStream& s, const llmq::CBatchedSigShares& obj) { s << obj; });
        break;
    }
    case 15: CheckStructure<CDeterministicMNState>(bytes); break;
    case 16: {
        const auto params{ProtocolSerParams::Network(PROTOCOL_VERSION)};
        CheckStructure<CSimplifiedMNListDiff>(
            bytes, [&](DataStream& s, CSimplifiedMNListDiff& obj) { s >> params(obj); },
            [&](DataStream& s, const CSimplifiedMNListDiff& obj) { s << params(obj); });
        break;
    }
    }
}

FUZZ_TARGET(bls24_decode_g1, .init = initialize_bls24) { CheckDecoding<bls24::G1, bls24::G1_SIZE>(buffer); }

FUZZ_TARGET(bls24_decode_g2, .init = initialize_bls24) { CheckDecoding<bls24::G2, bls24::G2_SIZE>(buffer); }

FUZZ_TARGET(bls24_objects_deserialize, .init = initialize_bls24)
{
    CheckWrapper<CBLSPublicKey>(buffer, BLSScheme::Bls24);
    CheckWrapper<CBLSSignature>(buffer, BLSScheme::Bls24);
    CheckWrapper<CBLSSecretKey>(buffer, BLSCurve::Bls24_509);

    // The lazy form of a signature accepts any bytes and decodes them to the same result
    DataStream stream{buffer};
    CBLSLazySignature lazy;
    try {
        lazy.Unserialize(stream, BLSScheme::Bls24);
    } catch (const std::ios_base::failure&) {
        return;
    }
    CBLSSignature direct;
    direct.SetBytes(buffer.first(CBLSSignature::SizeFor(BLSScheme::Bls24)), BLSScheme::Bls24);
    assert(lazy.Get().IsValid() == direct.IsValid());
    if (direct.IsValid()) assert(lazy.Get() == direct);
}

namespace {
using ScalarBytes = std::array<uint8_t, bls24::SCALAR_SIZE>;
//! A number of up to twice the size of a scalar and a byte, big-endian: the reference that the arithmetic of
//! src/bls24/fr.h is compared with works on bytes, one at a time, and shares nothing with it
using WideBytes = std::array<uint8_t, 2 * bls24::SCALAR_SIZE + 1>;

WideBytes WideOf(Span<const uint8_t> bytes)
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
WideBytes Product(Span<const uint8_t> a, Span<const uint8_t> b)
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
std::array<ScalarBytes, 4> CheckField(const std::vector<ScalarBytes>& coefficients, Span<const uint8_t> x,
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
    pointers.reserve(coefficients.size());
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

FUZZ_TARGET(bls24_scalar_fields, .init = initialize_bls24)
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

FUZZ_TARGET(bls24_recover, .init = initialize_bls24)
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
    verification_vector.reserve(coefficients.size());
    verification_pointers.reserve(coefficients.size());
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

namespace {
//! The pool of the node, with enough workers for a sum to be made in four parts
CBLSWorker& RevealedSharesWorker()
{
    static CBLSWorker worker;
    static const bool started{(worker.Start(4), true)};
    (void)started;
    return worker;
}

/** Numbers for a target: of the input while it lasts and derived from the whole input after that, so that an input
 *  of any length gives a polynomial of every degree asked for. A corpus of short inputs then reaches the sums of
 *  more than ten points, which is how a node makes its sums of 45 to 340; an input that is long enough chooses
 *  every number itself. */
class Numbers
{
public:
    Numbers(FuzzedDataProvider& provider, Span<const uint8_t> buffer) :
        m_provider{provider}
    {
        CSHA256().Write(buffer.data(), buffer.size()).Finalize(m_seed.begin());
    }

    template <size_t SIZE>
    std::array<uint8_t, SIZE> Next()
    {
        std::array<uint8_t, SIZE> out{};
        if (m_provider.remaining_bytes() >= SIZE) {
            const std::vector<uint8_t> consumed{m_provider.ConsumeBytes<uint8_t>(SIZE)};
            std::copy(consumed.begin(), consumed.end(), out.begin());
            return out;
        }
        std::array<uint8_t, CSHA512::OUTPUT_SIZE> derived;
        const uint64_t count{m_count++};
        CSHA512()
            .Write(m_seed.begin(), m_seed.size())
            .Write(reinterpret_cast<const uint8_t*>(&count), sizeof(count))
            .Finalize(derived.data());
        static_assert(SIZE <= CSHA512::OUTPUT_SIZE);
        std::copy(derived.begin(), derived.begin() + SIZE, out.begin());
        return out;
    }

private:
    FuzzedDataProvider& m_provider;
    uint256 m_seed;
    uint64_t m_count{0};
};
} // namespace

FUZZ_TARGET(bls24_revealed_shares, .init = initialize_bls24)
{
    // A polynomial, ids, factors and one error from the input. The one equation that the shares of a DKG
    // justification are checked by holds for the shares of the polynomial whatever the factors, and for a set
    // with one wrong share exactly when that share's factor is zero. Then the same shares through what the DKG
    // calls: the check that draws its own factors, summed in one to seven parts, and by the workers of the pool.
    //
    // The sizes: a node sums the 46 to 341 points of a quorum's threshold and one more, by the bucket method at
    // window widths of 4 to 7, and its workers take a sum in as many parts as there are sixteen points for, four at
    // most. One input in 32 has 45 to 340 coefficients, which is those widths and two to four parts on the pool.
    // A public key for each coefficient is what makes an input slow with the sanitizers, so the coefficients of
    // such an input are a first one and a step, and their keys are made by adding the step's key: two
    // multiplications whatever the size. One input in four of the others has 11 to 24 coefficients, each drawn by
    // itself (widths 2 and 3, one part on the pool), and the rest have up to five and are run many to the second.
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const size_t size_class{provider.ConsumeIntegralInRange<size_t>(0, 31)};
    const bool in_steps{size_class == 0};
    const size_t threshold{in_steps            ? provider.ConsumeIntegralInRange<size_t>(45, 340)
                           : size_class % 4 == 1 ? provider.ConsumeIntegralInRange<size_t>(11, 24)
                                                 : provider.ConsumeIntegralInRange<size_t>(1, 5)};
    const size_t count{provider.ConsumeIntegralInRange<size_t>(1, 8)};
    const size_t wrong{provider.ConsumeIntegralInRange<size_t>(0, count - 1)};
    const size_t parts_asked{provider.ConsumeIntegralInRange<size_t>(1, 7)};
    Numbers numbers{provider, buffer};
    const ScalarBytes zero{};
    std::vector<ScalarBytes> coefficients(threshold);
    std::vector<const uint8_t*> coefficient_pointers;
    std::vector<bls24::G2> points;
    ScalarBytes step;
    bls24::G2 step_key;
    for (size_t i{0}; i < coefficients.size(); i++) {
        ScalarBytes& coefficient{coefficients[i]};
        if (in_steps && i >= 2) {
            bls24::ScalarAdd(coefficient.data(), coefficients[i - 1].data(), step.data());
        } else {
            ScalarBytes any{numbers.Next<bls24::SCALAR_SIZE>()};
            any[0] &= 0x01; // below 2^409, as the bytes of a secret key are
            bls24::ScalarAdd(coefficient.data(), any.data(), zero.data());
            if (in_steps && i == 1) {
                // The second coefficient is the first and the step
                step = coefficient;
                if (!bls24::IsSecretScalar(step.data())) return;
                step_key = bls24::PublicKeyOf(step.data());
                bls24::ScalarAdd(coefficient.data(), coefficients[0].data(), step.data());
            }
        }
        if (!bls24::IsSecretScalar(coefficient.data())) return;
        coefficient_pointers.push_back(coefficient.data());
        if (in_steps && i >= 1) {
            points.push_back(points.back());
            points.back().Add(step_key);
        } else {
            points.push_back(bls24::PublicKeyOf(coefficient.data()));
        }
    }
    points.push_back(bls24::GeneratorOfG2());
    std::vector<const bls24::G2*> point_pointers;
    point_pointers.reserve(points.size());
    for (const bls24::G2& point : points) {
        point_pointers.push_back(&point);
    }

    std::vector<uint256> ids;
    std::vector<ScalarBytes> shares, factors_of_shares;
    for (size_t i{0}; i < count; i++) {
        ids.emplace_back(numbers.Next<32>());
        if (ids.back().IsNull()) return;
        const bool shared{bls24::SecretKeyShare(shares.emplace_back().data(), coefficient_pointers, ids.back())};
        assert(shared);
        if (!bls24::IsSecretScalar(shares.back().data())) return;
        // 128 bits, as a node draws them
        const auto drawn{numbers.Next<16>()};
        ScalarBytes& factor{factors_of_shares.emplace_back()};
        factor.fill(0);
        std::copy(drawn.begin(), drawn.end(), factor.end() - 16);
    }
    const auto holds = [&](const std::vector<ScalarBytes>& revealed) {
        std::vector<bls24::Scalar> factors;
        const bool made{bls24::RevealedSharesFactors(factors, threshold, ids, revealed, factors_of_shares)};
        assert(made);
        assert(factors.size() == points.size());
        return bls24::WeightedSum(point_pointers, factors).IsInfinity();
    };
    assert(holds(shares));

    ScalarBytes by;
    ScalarBytes any{numbers.Next<bls24::SCALAR_SIZE>()};
    any[0] &= 0x01;
    bls24::ScalarAdd(by.data(), any.data(), zero.data());
    if (by == zero) return;
    std::vector<ScalarBytes> altered{shares};
    bls24::ScalarAdd(altered[wrong].data(), shares[wrong].data(), by.data());
    if (!bls24::IsSecretScalar(altered[wrong].data())) return;
    assert(holds(altered) == (factors_of_shares[wrong] == zero));

    // As the DKG has them: the vector of a dealer, the ids of the members that complained, the shares revealed
    auto vvec{std::make_shared<std::vector<CBLSPublicKey>>()};
    for (size_t i{0}; i < threshold; i++) {
        std::array<uint8_t, bls24::G2_SIZE> encoded;
        points[i].Encode(encoded.data());
        CBLSPublicKey& key{vvec->emplace_back()};
        key.SetBytes(encoded, BLSScheme::Bls24);
        assert(key.IsValid());
    }
    std::vector<CBLSId> member_ids;
    std::vector<CBLSSecretKey> revealed, revealed_altered;
    for (size_t i{0}; i < count; i++) {
        member_ids.emplace_back(ids[i]);
        revealed.emplace_back(shares[i], BLSCurve::Bls24_509);
        revealed_altered.emplace_back(altered[i], BLSCurve::Bls24_509);
    }
    // A dealer's vector has no coefficient twice (CBLSWorker::VerifyVerificationVector)
    std::vector<ScalarBytes> sorted{coefficients};
    std::sort(sorted.begin(), sorted.end());
    const bool distinct{std::adjacent_find(sorted.begin(), sorted.end()) == sorted.end()};
    // The factors come from the input, so that a run is repeated from it. Only one share is wrong, so any factor
    // but zero, which is refused, finds it.
    std::vector<CBLSRevealedShares::Weight> weights(member_ids.size());
    for (CBLSRevealedShares::Weight& weight : weights) {
        const std::vector<uint8_t> bytes{provider.ConsumeBytes<uint8_t>(weight.size())};
        std::copy(bytes.begin(), bytes.end(), weight.begin());
        if (std::ranges::all_of(weight, [](uint8_t b) { return b == 0; })) weight.back() = 1;
    }
    const auto in_parts = [&](const std::vector<CBLSSecretKey>& of) {
        const auto check{CBLSRevealedShares::Make(*vvec, member_ids, of, weights)};
        assert(check.has_value());
        const size_t all{check->Points()};
        assert(all == threshold + 1);
        const size_t parts{std::min(parts_asked, all)};
        std::vector<CBLSRevealedShares::Sum> sums;
        for (size_t part{0}; part < parts; part++) {
            sums.push_back(check->SumOf(all * part / parts, all * (part + 1) / parts));
        }
        return CBLSRevealedShares::Holds(sums);
    };
    // The factors are the node's own now, of 128 random bits: a wrong share passes once in 2^128 times
    assert(in_parts(revealed));
    assert(!in_parts(revealed_altered));
    const bool verified{RevealedSharesWorker().VerifyRevealedShares(member_ids, vvec, revealed)};
    const bool verified_altered{RevealedSharesWorker().VerifyRevealedShares(member_ids, vvec, revealed_altered)};
    assert(verified == distinct);
    assert(!verified_altered);
}

FUZZ_TARGET(bls24_verify, .init = initialize_bls24)
{
    // A public key, a signature and a message, all from the input: verification of whatever
    // decodes must give an answer, and the same one each time.
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const std::vector<uint8_t> pk_bytes{provider.ConsumeBytes<uint8_t>(bls24::G2_SIZE)};
    const std::vector<uint8_t> sig_bytes{provider.ConsumeBytes<uint8_t>(bls24::G1_SIZE)};
    const uint256 hash{ConsumeUInt256(provider)};

    CBLSPublicKey pk;
    CBLSSignature sig;
    pk.SetBytes(pk_bytes, BLSScheme::Bls24);
    sig.SetBytes(sig_bytes, BLSScheme::Bls24);
    const bool valid{sig.VerifyInsecure(pk, hash)};
    assert(!valid || (pk.IsValid() && sig.IsValid()));
    assert(valid == sig.VerifyInsecure(pk, hash));
    std::vector<CBLSPublicKey> pks{pk};
    std::vector<uint256> hashes{hash};
    if (sig.IsValid() && pk.IsValid()) {
        assert(valid == sig.VerifyInsecureAggregated(pks, hashes));
        // A sum of one key is that key, and the curve has no aggregate with factors
        assert(valid == sig.VerifyAggregatedOfPossessedKeys(pks, hash));
        assert(!sig.VerifySecureAggregated(pks, hash));
        (void)sig.VerifyPossession(pk, hash);
    }

    // Random bytes are no point of either group but once in 2^100 tries. A key and a signature
    // that verify, then, and the same with one bit of the three changed: what decodes still is
    // another point or another message, and does not verify
    const ScalarBytes any{ConsumeScalarBytes(provider)};
    const ScalarBytes zero{};
    ScalarBytes secret;
    bls24::ScalarAdd(secret.data(), any.data(), zero.data());
    if (!bls24::IsSecretScalar(secret.data())) return;
    std::vector<uint8_t> good_pk(bls24::G2_SIZE);
    std::vector<uint8_t> good_sig(bls24::G1_SIZE);
    bls24::PublicKeyOf(secret.data()).Encode(good_pk.data());
    bls24::Sign(secret.data(), hash).Encode(good_sig.data());
    uint256 good_hash{hash};

    CBLSPublicKey signer;
    CBLSSignature signature;
    signer.SetBytes(good_pk, BLSScheme::Bls24);
    signature.SetBytes(good_sig, BLSScheme::Bls24);
    assert(signer.IsValid() && signature.IsValid());
    assert(signature.VerifyInsecure(signer, good_hash));
    pks = {signer};
    hashes = {good_hash};
    assert(signature.VerifyInsecureAggregated(pks, hashes));

    const size_t bit{
        provider.ConsumeIntegralInRange<size_t>(0, 8 * (good_pk.size() + good_sig.size() + good_hash.size()) - 1)};
    const auto flip = [](uint8_t* bytes, size_t at) { bytes[at / 8] ^= uint8_t{1} << (at % 8); };
    if (bit < 8 * good_pk.size()) {
        flip(good_pk.data(), bit);
    } else if (bit < 8 * (good_pk.size() + good_sig.size())) {
        flip(good_sig.data(), bit - 8 * good_pk.size());
    } else {
        flip(good_hash.begin(), bit - 8 * (good_pk.size() + good_sig.size()));
    }
    signer.SetBytes(good_pk, BLSScheme::Bls24);
    signature.SetBytes(good_sig, BLSScheme::Bls24);
    assert(!signature.VerifyInsecure(signer, good_hash));
    if (signer.IsValid() && signature.IsValid()) {
        pks = {signer};
        hashes = {good_hash};
        assert(!signature.VerifyInsecureAggregated(pks, hashes));
    }
}
