// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls/bls24.h>
#include <bls/bls_ies.h>
#include <random.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util_dash.h>
#include <uint256.h>

#include <bls24/bls24.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <ios>
#include <memory>
#include <span>
#include <stddef.h>
#include <type_traits>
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
    if (point.Decode(buffer)) {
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
} // namespace

FUZZ_TARGET(bls24_decode)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const bool g1{provider.ConsumeBool()};
    const std::vector<uint8_t> bytes{provider.ConsumeRemainingBytes<uint8_t>()};
    if (g1) {
        CheckDecoding<bls24::G1, bls24::G1_SIZE>(bytes);
    } else {
        CheckDecoding<bls24::G2, bls24::G2_SIZE>(bytes);
    }
}

namespace {
//! A secret key below 2^404, so that a sum of a few of them is neither zero nor the group order
CBLS24SecretKey ConsumeSecretKey(FuzzedDataProvider& provider)
{
    auto bytes{provider.ConsumeBytes<uint8_t>(BLS24_SECKEY_SIZE)};
    bytes.resize(BLS24_SECKEY_SIZE);
    bytes[0] = 0;
    bytes[1] &= 0x0f;
    bytes.back() |= 1;
    const CBLS24SecretKey sk{bytes};
    assert(sk.IsValid());
    return sk;
}

template <typename Object>
Object ObjectOf(const CBLS24SecretKey& sk)
{
    if constexpr (std::is_same_v<Object, CBLS24PublicKey>) {
        return sk.GetPublicKey();
    } else if constexpr (std::is_same_v<Object, CBLS24Signature>) {
        return sk.Sign(uint256::ONE);
    } else {
        return sk;
    }
}

//! Of any bytes, or of a valid encoding with bits flipped: what is accepted is written back as the same bytes, a read
//! accepts exactly that or zeros, and the lazy wrapper agrees with the object.
template <typename Object, typename Lazy>
void CheckObjectDecoding(FuzzedDataProvider& provider)
{
    std::vector<uint8_t> bytes;
    if (provider.ConsumeBool()) {
        bytes = ObjectOf<Object>(ConsumeSecretKey(provider)).ToByteVector();
        const auto mask{provider.ConsumeBytes<uint8_t>(Object::SerSize)};
        for (size_t i = 0; i < mask.size(); ++i) {
            bytes[i] ^= mask[i];
        }
    } else {
        bytes = provider.ConsumeBytes<uint8_t>(Object::SerSize);
        bytes.resize(Object::SerSize);
    }

    Object obj;
    obj.SetBytes(bytes);
    const bool canonical{obj.IsValid() && obj.ToByteVector() == bytes};

    DataStream ds{bytes};
    Object read;
    bool read_ok{true};
    try {
        ds >> read;
    } catch (const std::ios_base::failure&) {
        read_ok = false;
    }
    const bool all_zero{std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; })};
    assert(read_ok == (canonical || all_zero));
    if (canonical) assert(read == obj);
    if (read_ok && !canonical) assert(!read.IsValid());

    Object wrong_size;
    wrong_size.SetBytes(Span{bytes}.first(Object::SerSize - 1));
    assert(!wrong_size.IsValid());

    if constexpr (!std::is_same_v<Lazy, void>) {
        DataStream lazy_ds{bytes};
        Lazy lazy;
        lazy_ds >> lazy;
        DataStream written{};
        written << lazy;
        assert(written.size() == Object::SerSize && std::equal(bytes.begin(), bytes.end(), UCharCast(written.data())));
        const Object& decoded{lazy.Get()};
        assert(decoded.IsValid() == canonical);
        if (canonical) assert(decoded == obj);
    }
}

//! One contribution of a DKG: a verification vector and the secret key share of it for an id
struct Contribution {
    BLS24VerificationVectorPtr vvec;
    CBLS24SecretKey share;
};

Contribution MakeContribution(FuzzedDataProvider& provider, size_t threshold, const CBLSId& id)
{
    std::vector<CBLS24SecretKey> msk;
    Contribution contribution{std::make_shared<std::vector<CBLS24PublicKey>>(), {}};
    for (size_t j = 0; j < threshold; ++j) {
        msk.push_back(ConsumeSecretKey(provider));
        contribution.vvec->push_back(msk.back().GetPublicKey());
    }
    const bool shared{contribution.share.SecretKeyShare(msk, id)};
    assert(shared);
    return contribution;
}

//! The share checked against its vector alone, without a batch
bool ShareMatchesVector(const Contribution& contribution, const CBLSId& id)
{
    if (contribution.vvec == nullptr || !contribution.share.IsValid()) return false;
    CBLS24PublicKey expected;
    return expected.PublicKeyShare(*contribution.vvec, id) && expected == contribution.share.GetPublicKey();
}

//! The batch check of DKG contributions is the AND of the shares checked one by one, for vectors of one size
void CheckKeyShares(FuzzedDataProvider& provider)
{
    const CBLSId id{HashFromTag(provider.ConsumeIntegralInRange<uint64_t>(1, 1000))};
    const size_t threshold{provider.ConsumeIntegralInRange<size_t>(2, 3)};
    const size_t count{provider.ConsumeIntegralInRange<size_t>(1, 3)};
    std::vector<BLS24VerificationVectorPtr> vvecs;
    std::vector<CBLS24SecretKey> shares;
    bool one_by_one{true};
    for (size_t i = 0; i < count; ++i) {
        const size_t size{provider.ConsumeIntegralInRange<int>(0, 7) == 0 ? provider.ConsumeIntegralInRange<size_t>(2, 4)
                                                                          : threshold};
        Contribution contribution{MakeContribution(provider, size, id)};
        switch (provider.ConsumeIntegralInRange<int>(0, 9)) {
        case 0:
            contribution.share = ConsumeSecretKey(provider);
            break;
        case 1:
            contribution.share.AggregateInsecure(ConsumeSecretKey(provider));
            break;
        case 2:
            contribution.share.Reset();
            break;
        case 3:
            (*contribution.vvec)[provider.ConsumeIntegralInRange<size_t>(0, size - 1)] =
                ConsumeSecretKey(provider).GetPublicKey();
            break;
        case 4:
            (*contribution.vvec)[provider.ConsumeIntegralInRange<size_t>(0, size - 1)].Reset();
            break;
        case 5:
            contribution.vvec.reset();
            break;
        default:
            break;
        }
        one_by_one &= ShareMatchesVector(contribution, id);
        vvecs.push_back(contribution.vvec);
        shares.push_back(contribution.share);
    }
    const bool same_size{std::all_of(vvecs.begin(), vvecs.end(), [&](const auto& vvec) {
        return vvec != nullptr && vvecs[0] != nullptr && vvec->size() == vvecs[0]->size();
    })};
    assert(CBLS24PublicKey::VerifyKeyShares(vvecs, shares, id) == (one_by_one && same_size));
    const CBLSId no_id{};
    assert(!CBLS24PublicKey::VerifyKeyShares(vvecs, shares, no_id));
}

//! A threshold of the members' shares of a signature recovers the quorum's signature
void CheckThreshold(FuzzedDataProvider& provider)
{
    const size_t threshold{provider.ConsumeIntegralInRange<size_t>(2, 4)};
    const uint64_t first_member{provider.ConsumeIntegralInRange<uint64_t>(0, 2)};
    std::vector<CBLS24SecretKey> msk;
    std::vector<CBLS24PublicKey> mpk;
    for (size_t j = 0; j < threshold; ++j) {
        msk.push_back(ConsumeSecretKey(provider));
        mpk.push_back(msk.back().GetPublicKey());
    }
    const uint256 hash{ConsumeUInt256(provider)};
    std::vector<CBLS24Signature> sigs;
    std::vector<CBLSId> ids;
    for (size_t i = 0; i < threshold; ++i) {
        ids.emplace_back(HashFromTag(1000 + first_member + i));
        CBLS24SecretKey sk_share;
        const bool shared{sk_share.SecretKeyShare(msk, ids.back())};
        assert(shared);
        sigs.push_back(sk_share.Sign(hash));
    }
    const size_t index{provider.ConsumeIntegralInRange<size_t>(0, threshold - 1)};
    CBLS24PublicKey pk_share;
    bool ok{pk_share.PublicKeyShare(mpk, ids[index])};
    assert(ok && sigs[index].VerifyInsecure(pk_share, hash));

    const CBLS24Signature expected{msk[0].Sign(hash)};
    CBLS24Signature recovered;
    ok = recovered.Recover(sigs, ids);
    assert(ok && recovered == expected);

    switch (provider.ConsumeIntegralInRange<int>(0, 4)) {
    case 0:
        ids[index] = ids[(index + 1) % threshold];
        ok = recovered.Recover(sigs, ids);
        assert(!ok && !recovered.IsValid());
        break;
    case 1:
        sigs[index].Reset();
        ok = recovered.Recover(sigs, ids);
        assert(!ok && !recovered.IsValid());
        break;
    case 2:
        sigs[index] = expected;
        ok = recovered.Recover(sigs, ids);
        assert(ok && recovered != expected);
        break;
    case 3: {
        mpk[index].Reset();
        msk[index].Reset();
        CBLS24SecretKey sk_share;
        ok = pk_share.PublicKeyShare(mpk, ids[0]);
        assert(!ok && !pk_share.IsValid());
        ok = sk_share.SecretKeyShare(msk, ids[0]);
        assert(!ok && !sk_share.IsValid());
        break;
    }
    default: {
        const CBLSId no_id{};
        CBLS24SecretKey sk_share;
        ok = pk_share.PublicKeyShare(mpk, no_id);
        assert(!ok);
        ok = sk_share.SecretKeyShare(msk, no_id);
        assert(!ok);
        break;
    }
    }
}

void CheckAggregation(FuzzedDataProvider& provider)
{
    const size_t count{provider.ConsumeIntegralInRange<size_t>(1, 3)};
    const uint256 hash{ConsumeUInt256(provider)};
    std::vector<CBLS24SecretKey> sks;
    std::vector<CBLS24PublicKey> pks;
    std::vector<CBLS24Signature> sigs;
    std::vector<uint256> hashes;
    std::vector<CBLS24Signature> distinct_sigs;
    for (size_t i = 0; i < count; ++i) {
        sks.push_back(ConsumeSecretKey(provider));
        pks.push_back(sks.back().GetPublicKey());
        sigs.push_back(sks.back().Sign(hash));
        hashes.push_back(i > 0 && provider.ConsumeBool() ? hashes[0] : ConsumeUInt256(provider));
        distinct_sigs.push_back(sks.back().Sign(hashes.back()));
    }

    const CBLS24Signature agg_sig{CBLS24Signature::AggregateInsecure(sigs)};
    const CBLS24PublicKey agg_pk{CBLS24PublicKey::AggregateInsecure(pks)};
    const CBLS24SecretKey agg_sk{CBLS24SecretKey::AggregateInsecure(sks)};
    assert(agg_sk.GetPublicKey() == agg_pk && agg_sk.Sign(hash) == agg_sig);
    if (count > 1 && provider.ConsumeBool()) {
        assert(!agg_sig.VerifyAggregatedOfPossessedKeys(Span{pks}.first(count - 1), hash));
    } else {
        assert(agg_sig.VerifyAggregatedOfPossessedKeys(pks, hash));
    }

    CBLS24Signature running{sigs[0]};
    CBLS24PublicKey running_pk{pks[0]};
    for (size_t i = 1; i < count; ++i) {
        running.AggregateInsecure(sigs[i]);
        running_pk.AggregateInsecure(pks[i]);
    }
    assert(running == agg_sig && running_pk == agg_pk);
    if (count > 1) {
        running.SubInsecure(sigs.back());
        assert(running == CBLS24Signature::AggregateInsecure(Span{sigs}.first(count - 1)));
    }

    if (provider.ConsumeBool()) {
        const CBLS24Signature agg_distinct{CBLS24Signature::AggregateInsecure(distinct_sigs)};
        std::vector<uint256> sorted{hashes};
        std::sort(sorted.begin(), sorted.end());
        const bool unique{std::adjacent_find(sorted.begin(), sorted.end()) == sorted.end()};
        assert(agg_distinct.VerifyInsecureAggregated(pks, hashes) == unique);
        return;
    }
    std::vector<const CBLS24Signature*> sig_ptrs;
    std::vector<const CBLS24PublicKey*> pk_ptrs;
    std::vector<const uint256*> hash_ptrs;
    const size_t bad{provider.ConsumeIntegralInRange<size_t>(0, count)};
    for (size_t i = 0; i < count; ++i) {
        sig_ptrs.push_back(i == bad ? &sigs[i] : &distinct_sigs[i]);
        pk_ptrs.push_back(&pks[i]);
        hash_ptrs.push_back(&hashes[i]);
    }
    FastRandomContext rng{/*fDeterministic=*/true};
    assert(CBLS24Signature::VerifyInsecureBatch(sig_ptrs, pk_ptrs, hash_ptrs, rng) ==
           (bad == count || hashes[bad] == hash));
}

//! Shares encrypted to several recipients decrypt to themselves, and a tampered message to nothing else
void CheckIes(FuzzedDataProvider& provider)
{
    const size_t count{provider.ConsumeIntegralInRange<size_t>(1, 2)};
    CBLSIESMultiRecipientObjects<CBLS24SecretKey> multi;
    multi.InitEncrypt(count);
    const CBLS24SecretKey no_sk{};
    const CBLS24PublicKey no_pk{};
    std::vector<CBLS24SecretKey> recipients;
    std::vector<CBLS24SecretKey> plaintexts;
    for (size_t i = 0; i < count; ++i) {
        recipients.push_back(ConsumeSecretKey(provider));
        plaintexts.push_back(ConsumeSecretKey(provider));
        assert(!multi.Encrypt(i, no_pk, plaintexts[i]));
        assert(multi.Encrypt(i, recipients[i].GetPublicKey(), plaintexts[i]));
    }
    CBLS24PublicKey dh;
    const bool exchanged{dh.DHKeyExchange(no_sk, multi.ephemeralPubKey)};
    assert(!exchanged && !dh.IsValid());
    CBLS24SecretKey decrypted;
    assert(multi.Get(count - 1).Decrypt(count - 1, recipients.back(), decrypted) && decrypted == plaintexts.back());

    DataStream ds{};
    ds << multi;
    const size_t offset{provider.ConsumeIntegralInRange<size_t>(0, ds.size() - 1)};
    const auto mask{provider.ConsumeBytes<uint8_t>(ds.size() - offset)};
    for (size_t i = 0; i < mask.size(); ++i) {
        ds[offset + i] ^= std::byte{mask[i]};
    }
    const bool tampered{std::any_of(mask.begin(), mask.end(), [](uint8_t b) { return b != 0; })};
    CBLSIESMultiRecipientObjects<CBLS24SecretKey> read;
    try {
        ds >> read;
    } catch (const std::ios_base::failure&) {
        assert(tampered);
        return;
    }
    assert(!read.Decrypt(read.blobs.size(), recipients[0], decrypted));
    for (size_t i = 0; i < count && i < read.blobs.size(); ++i) {
        const bool ok{read.Decrypt(i, recipients[i], decrypted)};
        if (!tampered) assert(ok && decrypted == plaintexts[i]);
        if (ok) assert(decrypted.IsValid());
        CBLS24SecretKey wrong{recipients[i]};
        wrong.AggregateInsecure(plaintexts[i]);
        assert(!read.Decrypt(i, wrong, decrypted));
    }
}
} // namespace

//! One scenario per input: a pairing on this curve takes milliseconds.
FUZZ_TARGET(bls24_operations)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    switch (provider.ConsumeIntegralInRange<int>(0, 6)) {
    case 0:
        CheckObjectDecoding<CBLS24SecretKey, void>(provider);
        break;
    case 1:
        CheckObjectDecoding<CBLS24PublicKey, void>(provider);
        break;
    case 2:
        CheckObjectDecoding<CBLS24Signature, CBLS24LazySignature>(provider);
        break;
    case 3:
        CheckKeyShares(provider);
        break;
    case 4:
        CheckThreshold(provider);
        break;
    case 5:
        CheckAggregation(provider);
        break;
    case 6:
        CheckIes(provider);
        break;
    }
}
