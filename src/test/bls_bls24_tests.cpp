// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls/bls_batchverifier.h>
#include <bls/bls_ies.h>
#include <bls/bls_worker.h>
#include <bls/scheme.h>
#include <hash.h>
#include <random.h>
#include <span.h>
#include <streams.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <functional>
#include <initializer_list>
#include <ios>
#include <memory>
#include <set>
#include <stddef.h>
#include <stdint.h>
#include <utility>
#include <vector>

namespace {
//! The public key of the secret key 1: the generator of G2 (dips#201, "Generators")
constexpr std::string_view G2_HEX{
    "886c71f1c9a51ae6aeec302981522c554f80479568fbd94cc88f13507a9dfb996eedbb728f17104aa0b8bdc129ef769a"
    "644f991180ed0ea144b6b335ea6c48a503de8a4c14160d408a6bea37ba5d3444acd95078eca5a76ca38efaf845f41385"
    "40b701bb015b5a69ce63d0c815b94d4a566e0860e776b2910be8fc05926fd0f60f97c7e528532cf37f3b8a21fdc07f53"
    "f2260d16bb6fa7aecfbce145377167600553784fe96252efecbb3720d2f07bc6f33dfd5aa25dbffd4510405463ffc9f3"
    "123cc561d1499dae80798048d9f46fdbfcbcd51c4508d60a0c46179bcbff78f80d597747c6b5b97953e9d62586992e2c"
    "2a1fc5462c47ae295c72638e85273f8f"};
//! The secret key of the seed 00 01 .. 1f (dips#201, "Key derivation")
constexpr std::string_view KEYGEN_SK_HEX{
    "00a5cf807bde80bb1cb9be7477e9693f9a9a729d541451f72abf15e18efc251cacb317b7e417ce4a4c0980293749e2f70252fff3"};

CBLSSecretKey NewKey()
{
    CBLSSecretKey sk;
    sk.MakeNewKey(BLSCurve::Bls24_509);
    return sk;
}

CBLSId Id(uint32_t n) { return CBLSId{(HashWriter{} << n).GetHash()}; }

//! An encoding of the given size: a first byte of flags, zeros, and a last byte (src/bls24/vectors/encoding.json)
std::vector<uint8_t> Encoding(size_t size, uint8_t first, uint8_t last)
{
    std::vector<uint8_t> bytes(size, 0);
    bytes.front() = first;
    bytes.back() = last;
    return bytes;
}

template <typename T>
DataStream Serialized(const T& obj)
{
    DataStream ds{};
    ds << obj;
    return ds;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(bls_bls24_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(keys_have_the_specified_encodings)
{
    std::array<uint8_t, BLS24_SECKEY_SIZE> one{};
    one.back() = 1;
    const CBLSSecretKey sk_one{one, BLSCurve::Bls24_509};
    BOOST_REQUIRE(sk_one.IsValid());
    BOOST_CHECK(sk_one.GetCurve() == BLSCurve::Bls24_509);
    const CBLSPublicKey g2{sk_one.GetPublicKey()};
    BOOST_CHECK(g2.IsBls24());
    BOOST_CHECK_EQUAL(g2.ToString(), G2_HEX);
    BOOST_CHECK_EQUAL(g2.ToByteVector().size(), size_t{BLS24_PUBKEY_SIZE});

    CBLSPublicKey parsed;
    BOOST_CHECK(parsed.SetHexStr(std::string{G2_HEX}, BLSScheme::Bls24));
    BOOST_CHECK(parsed == g2);
    // The same bytes are no key under a scheme of BLS12-381, whose keys are of another size
    BOOST_CHECK(!parsed.SetHexStr(std::string{G2_HEX}, BLSScheme::Basic));

    const auto sk_bytes{ParseHex(KEYGEN_SK_HEX)};
    const CBLSSecretKey sk{sk_bytes, BLSCurve::Bls24_509};
    BOOST_REQUIRE(sk.IsValid());
    BOOST_CHECK_EQUAL(HexStr(sk.ToByteVector()), KEYGEN_SK_HEX);
    // A number that is a secret key of BLS24-509 has 52 bytes: as a key of BLS12-381 it has the wrong size
    BOOST_CHECK(!CBLSSecretKey(sk_bytes).IsValid());

    std::array<uint8_t, BLS24_SECKEY_SIZE> zero{};
    BOOST_CHECK(!CBLSSecretKey(zero, BLSCurve::Bls24_509).IsValid());
    std::array<uint8_t, BLS24_SECKEY_SIZE> above_order;
    above_order.fill(0xff);
    BOOST_CHECK(!CBLSSecretKey(above_order, BLSCurve::Bls24_509).IsValid());
}

BOOST_AUTO_TEST_CASE(decoding_refuses_what_is_no_point_of_the_group)
{
    const CBLSPublicKey pk{NewKey().GetPublicKey()};
    const auto bytes{pk.ToByteVector()};

    std::vector<uint8_t> wrong_size{bytes};
    wrong_size.pop_back();
    std::vector<uint8_t> infinity(BLS24_PUBKEY_SIZE, 0);
    infinity[0] = 0xc0;
    std::vector<uint8_t> uncompressed{bytes};
    uncompressed[0] &= 0x7f;
    std::vector<uint8_t> above_modulus(BLS24_PUBKEY_SIZE, 0xff);
    above_modulus[0] = 0x9f;
    // encoding/g2_decode/23 and /24: no point of the curve has the abscissa 1, and the one of abscissa 2 is outside the
    // group
    const auto off_curve{Encoding(BLS24_PUBKEY_SIZE, 0x80, 0x01)};
    const auto off_group{Encoding(BLS24_PUBKEY_SIZE, 0xa0, 0x02)};
    for (const auto& refused : {wrong_size, infinity, uncompressed, above_modulus, off_curve, off_group}) {
        CBLSPublicKey key;
        key.SetBytes(refused, BLSScheme::Bls24);
        BOOST_CHECK(!key.IsValid());
        DataStream refused_ds{refused};
        if (refused.size() == BLS24_PUBKEY_SIZE) {
            BOOST_CHECK_THROW(key.Unserialize(refused_ds, BLSScheme::Bls24), std::ios_base::failure);
        }
    }

    // The same for signatures, points of G1: encoding/g1_decode/11, /12 and /13 (a point of order two)
    const auto sig_bytes{NewKey().Sign(InsecureRand256()).ToByteVector()};
    BOOST_REQUIRE_EQUAL(sig_bytes.size(), size_t{BLS24_SIG_SIZE});
    std::vector<uint8_t> sig_uncompressed{sig_bytes};
    sig_uncompressed[0] &= 0x7f;
    std::vector<uint8_t> sig_above_modulus(BLS24_SIG_SIZE, 0xff);
    sig_above_modulus[0] = 0x9f;
    const auto order_two{
        ParseHex("955556ffff39ca9bfcedf2b4f9c0ecf6cb8ac8495d187e8c32ea0103e01090bb626e85bf7c18a0f0cfcb5c6"
                 "071bad3d2ee63bd076e8d9300a13d118db8bfd2aa")};
    for (const auto& refused : {Encoding(BLS24_SIG_SIZE, 0xc0, 0x00), sig_uncompressed, sig_above_modulus,
                                Encoding(BLS24_SIG_SIZE, 0x80, 0x01), Encoding(BLS24_SIG_SIZE, 0xa0, 0x02), order_two}) {
        CBLSSignature sig;
        sig.SetBytes(refused, BLSScheme::Bls24);
        BOOST_CHECK(!sig.IsValid());
        DataStream refused_ds{refused};
        BOOST_CHECK_THROW(sig.Unserialize(refused_ds, BLSScheme::Bls24), std::ios_base::failure);
    }
    CBLSSignature sig;
    sig.SetBytes(sig_bytes, BLSScheme::Bls24);
    BOOST_CHECK(sig.IsValid());

    // All zeros is an object that is not set; any other bytes that are no encoding fail the read
    DataStream zeros{std::vector<uint8_t>(BLS24_PUBKEY_SIZE, 0)};
    CBLSPublicKey not_set;
    not_set.Unserialize(zeros, BLSScheme::Bls24);
    BOOST_CHECK(!not_set.IsValid());
    DataStream refused{infinity};
    CBLSPublicKey key;
    BOOST_CHECK_THROW(key.Unserialize(refused, BLSScheme::Bls24), std::ios_base::failure);

    DataStream ds{Serialized(pk)};
    BOOST_CHECK_EQUAL(ds.size(), size_t{BLS24_PUBKEY_SIZE});
    CBLSPublicKey read;
    read.Unserialize(ds, BLSScheme::Bls24);
    BOOST_CHECK(read == pk);
    BOOST_CHECK(ds.empty());
}

BOOST_AUTO_TEST_CASE(signatures_verify_on_their_own_curve_only)
{
    const CBLSSecretKey sk{NewKey()};
    const uint256 hash{InsecureRand256()};
    const CBLSSignature sig{sk.Sign(hash)};
    BOOST_REQUIRE(sig.IsBls24());
    BOOST_CHECK_EQUAL(sig.ToByteVector().size(), size_t{BLS24_SIG_SIZE});
    BOOST_CHECK(sig.VerifyInsecure(sk.GetPublicKey(), hash));
    BOOST_CHECK(!sig.VerifyInsecure(sk.GetPublicKey(), InsecureRand256()));
    BOOST_CHECK(!sig.VerifyInsecure(NewKey().GetPublicKey(), hash));

    CBLSSecretKey sk12;
    sk12.MakeNewKey();
    BOOST_CHECK(!sk12.GetPublicKey().IsBls24());
    BOOST_CHECK(!sig.VerifyInsecure(sk12.GetPublicKey(), hash));
    BOOST_CHECK(!sk12.Sign(hash).VerifyInsecure(sk.GetPublicKey(), hash));

    // A scheme that is named must be the one of the operands' curve
    const CBLSSignature sig12{sk12.Sign(hash)};
    BOOST_CHECK(sig.VerifyInsecure(sk.GetPublicKey(), hash, BLSScheme::Bls24));
    BOOST_CHECK(!sig.VerifyInsecure(sk.GetPublicKey(), hash, BLSScheme::Basic));
    BOOST_CHECK(!sig.VerifyInsecure(sk.GetPublicKey(), hash, BLSScheme::Legacy)); // NOLINT(bls-legacy-scheme)
    BOOST_CHECK(sig12.VerifyInsecure(sk12.GetPublicKey(), hash));
    BOOST_CHECK(sig12.VerifyInsecure(sk12.GetPublicKey(), hash, BLSScheme::Basic));
    BOOST_CHECK(!sig12.VerifyInsecure(sk12.GetPublicKey(), hash, BLSScheme::Bls24));
    std::vector<CBLSPublicKey> pks12{sk12.GetPublicKey()};
    std::vector<CBLSSignature> sigs12{sig12};
    const CBLSSignature secure12{CBLSSignature::AggregateSecure(sigs12, pks12, hash)};
    BOOST_CHECK(secure12.VerifySecureAggregated(pks12, hash, BLSScheme::Basic));
    BOOST_CHECK(!secure12.VerifySecureAggregated(pks12, hash, BLSScheme::Bls24));

    // The aggregate of distinct messages
    const CBLSSecretKey other{NewKey()};
    std::vector<CBLSPublicKey> agg_pks{sk.GetPublicKey(), other.GetPublicKey()};
    std::vector<uint256> agg_hashes{hash, InsecureRand256()};
    std::vector<CBLSSignature> agg_sigs{sig, other.Sign(agg_hashes[1])};
    const CBLSSignature agg{CBLSSignature::AggregateInsecure(agg_sigs)};
    BOOST_CHECK(agg.VerifyInsecureAggregated(agg_pks, agg_hashes));
    std::swap(agg_hashes[0], agg_hashes[1]);
    BOOST_CHECK(!agg.VerifyInsecureAggregated(agg_pks, agg_hashes));
    std::vector<uint256> same_hash{hash, hash};
    std::vector<CBLSSignature> same_hash_sigs{sig, other.Sign(hash)};
    BOOST_CHECK(!CBLSSignature::AggregateInsecure(same_hash_sigs).VerifyInsecureAggregated(agg_pks, same_hash));
    std::vector<CBLSPublicKey> mixed_pks{sk.GetPublicKey(), sk12.GetPublicKey()};
    std::swap(agg_hashes[0], agg_hashes[1]);
    BOOST_CHECK(!agg.VerifyInsecureAggregated(mixed_pks, agg_hashes));

    // Objects of the two curves are never equal, summed or exchanged with each other
    CBLSSignature mixed{sig};
    mixed.AggregateInsecure(sk12.Sign(hash));
    BOOST_CHECK(!mixed.IsValid());
    CBLSPublicKey shared;
    BOOST_CHECK(!shared.DHKeyExchange(sk12, sk.GetPublicKey()));

    DataStream ds{Serialized(sig)};
    CBLSSignature read;
    read.Unserialize(ds, BLSScheme::Bls24);
    BOOST_CHECK(read == sig);
    CBLSLazySignature lazy;
    DataStream lazy_ds{Serialized(sig)};
    lazy.Unserialize(lazy_ds, BLSScheme::Bls24);
    BOOST_CHECK(lazy.Get() == sig);
    BOOST_CHECK(lazy.NativeScheme() == BLSScheme::Bls24);
    BOOST_CHECK_EQUAL(Serialized(lazy).size(), size_t{BLS24_SIG_SIZE});
    BOOST_CHECK(lazy.GetHash() == sig.GetHash());
    DataStream too_short{};
    BOOST_CHECK_THROW(lazy.Unserialize(too_short), std::ios_base::failure);
    BOOST_CHECK(Serialized(lazy).str() == Serialized(sig).str());
    BOOST_CHECK(lazy.GetHash() == sig.GetHash());

    // A signature that is not set is written and hashed as on BLS12-381, whatever it held before: read as zeros under
    // this curve, where it also equals a default one, or set to nothing after one of this curve was read
    DataStream zeros{std::vector<uint8_t>(BLS24_SIG_SIZE, 0)};
    CBLSLazySignature not_set;
    not_set.Unserialize(zeros, BLSScheme::Bls24);
    BOOST_CHECK(!not_set.Get().IsValid());
    BOOST_CHECK(not_set.NativeScheme() == BLSScheme::Basic);
    BOOST_CHECK_EQUAL(Serialized(not_set).size(), size_t{BLS_CURVE_SIG_SIZE});
    const CBLSLazySignature default_lazy;
    BOOST_CHECK(not_set == default_lazy);
    BOOST_CHECK(not_set.GetHash() == default_lazy.GetHash());
    BOOST_CHECK(Serialized(not_set).str() == Serialized(default_lazy).str());
    lazy.Set(CBLSSignature{});
    BOOST_CHECK(lazy.NativeScheme() == BLSScheme::Basic);
    BOOST_CHECK(Serialized(lazy).str() == Serialized(default_lazy).str());
    BOOST_CHECK(lazy.GetHash() == default_lazy.GetHash());
    lazy.Set(sig);
    BOOST_CHECK_EQUAL(Serialized(lazy).size(), size_t{BLS24_SIG_SIZE});
}

BOOST_AUTO_TEST_CASE(members_signature_is_the_plain_sum)
{
    const uint256 hash{InsecureRand256()};
    std::vector<CBLSSecretKey> sks;
    std::vector<CBLSPublicKey> pks;
    std::vector<CBLSSignature> sigs;
    for (int i = 0; i < 5; ++i) {
        sks.push_back(NewKey());
        pks.push_back(sks.back().GetPublicKey());
        sigs.push_back(sks.back().Sign(hash));
    }
    const CBLSSignature sum{CBLSSignature::AggregateInsecure(sigs)};
    BOOST_CHECK(sum.VerifyAggregatedOfPossessedKeys(pks, hash));
    BOOST_CHECK(sum.VerifyInsecure(CBLSPublicKey::AggregateInsecure(pks), hash));
    BOOST_CHECK(!sum.VerifyAggregatedOfPossessedKeys(Span{pks}.first(4), hash));
    BOOST_CHECK(!sum.VerifyAggregatedOfPossessedKeys(pks, InsecureRand256()));

    // The weighted aggregate is BLS12-381's: it gives nothing on this curve and verifies nothing
    BOOST_CHECK(!CBLSSignature::AggregateSecure(sigs, pks, hash).IsValid());
    BOOST_CHECK(!sum.VerifySecureAggregated(pks, hash));

    // No keys, a key that is not set, a key or a signature of BLS12-381, and keys whose sum is the point at infinity
    BOOST_CHECK(!sum.VerifyAggregatedOfPossessedKeys({}, hash));
    std::vector<CBLSPublicKey> with_unset{pks};
    with_unset.emplace_back();
    BOOST_CHECK(!sum.VerifyAggregatedOfPossessedKeys(with_unset, hash));
    CBLSSecretKey sk12;
    sk12.MakeNewKey();
    std::vector<CBLSPublicKey> with_bls12{pks};
    with_bls12.push_back(sk12.GetPublicKey());
    BOOST_CHECK(!sum.VerifyAggregatedOfPossessedKeys(with_bls12, hash));
    std::vector<CBLSPublicKey> only_bls12{sk12.GetPublicKey()};
    BOOST_CHECK(!sk12.Sign(hash).VerifyAggregatedOfPossessedKeys(only_bls12, hash));
    // encoding/secret_key/02: the group order less one, whose public key is the generator negated
    const CBLSSecretKey minus_one{ParseHex(
                                      "0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc64"
                                      "7746ae3ecb627c943998457fe000"),
                                  BLSCurve::Bls24_509};
    BOOST_REQUIRE(minus_one.IsValid());
    const CBLSSecretKey one{Encoding(BLS24_SECKEY_SIZE, 0, 1), BLSCurve::Bls24_509};
    BOOST_REQUIRE(one.IsValid());
    std::vector<CBLSPublicKey> to_infinity{one.GetPublicKey(), minus_one.GetPublicKey()};
    BOOST_CHECK(!sigs[0].VerifyAggregatedOfPossessedKeys(to_infinity, hash));
    BOOST_CHECK(!sum.VerifyAggregatedOfPossessedKeys(to_infinity, hash));

    std::vector<const CBLSSignature*> sig_ptrs;
    std::vector<const CBLSPublicKey*> pk_ptrs;
    std::vector<const uint256*> hash_ptrs;
    for (size_t i = 0; i < sigs.size(); ++i) {
        sig_ptrs.push_back(&sigs[i]);
        pk_ptrs.push_back(&pks[i]);
        hash_ptrs.push_back(&hash);
    }
    FastRandomContext rng;
    BOOST_CHECK(CBLSSignature::VerifyInsecureBatch(sig_ptrs, pk_ptrs, hash_ptrs, rng));
    std::swap(pk_ptrs[0], pk_ptrs[1]);
    BOOST_CHECK(!CBLSSignature::VerifyInsecureBatch(sig_ptrs, pk_ptrs, hash_ptrs, rng));

    // Signatures of BLS12-381 under keys of both curves
    CBLSSecretKey other12;
    other12.MakeNewKey();
    const CBLSSignature sig12{sk12.Sign(hash)}, other_sig12{other12.Sign(hash)};
    const CBLSPublicKey pk12{sk12.GetPublicKey()}, other_pk12{other12.GetPublicKey()};
    std::vector<const CBLSSignature*> sigs12{&sig12, &other_sig12};
    std::vector<const CBLSPublicKey*> pks12{&pk12, &other_pk12};
    std::vector<const uint256*> hashes12{&hash, &hash};
    BOOST_CHECK(CBLSSignature::VerifyInsecureBatch(sigs12, pks12, hashes12, rng));
    pks12[1] = &pks[0];
    BOOST_CHECK(!CBLSSignature::VerifyInsecureBatch(sigs12, pks12, hashes12, rng));
}

BOOST_AUTO_TEST_CASE(threshold_shares_recover_the_quorum_signature)
{
    constexpr size_t THRESHOLD{3}, MEMBERS{5};
    std::vector<CBLSSecretKey> msk;
    std::vector<CBLSPublicKey> mpk;
    for (size_t i = 0; i < THRESHOLD; ++i) {
        msk.push_back(NewKey());
        mpk.push_back(msk.back().GetPublicKey());
    }
    const uint256 hash{InsecureRand256()};
    std::vector<CBLSId> ids;
    std::vector<CBLSSignature> shares;
    for (uint32_t i = 0; i < MEMBERS; ++i) {
        ids.push_back(Id(i));
        CBLSSecretKey share;
        BOOST_REQUIRE(share.SecretKeyShare(msk, ids.back()));
        CBLSPublicKey pk_share;
        BOOST_REQUIRE(pk_share.PublicKeyShare(mpk, ids.back()));
        BOOST_CHECK(share.GetPublicKey() == pk_share);
        shares.push_back(share.Sign(hash));
        BOOST_CHECK(shares.back().VerifyInsecure(pk_share, hash));
    }

    CBLSSignature recovered;
    BOOST_REQUIRE(recovered.Recover(Span{shares}.subspan(1, THRESHOLD), Span{ids}.subspan(1, THRESHOLD)));
    BOOST_CHECK(recovered == msk[0].Sign(hash));
    BOOST_CHECK(recovered.VerifyInsecure(mpk[0], hash));

    // Fewer shares than two recover nothing; fewer than the threshold recover a signature that is not the quorum's
    BOOST_CHECK(!recovered.Recover(Span{shares}.first(1), Span{ids}.first(1)));
    BOOST_CHECK(recovered.Recover(Span{shares}.first(THRESHOLD - 1), Span{ids}.first(THRESHOLD - 1)));
    BOOST_CHECK(!recovered.VerifyInsecure(mpk[0], hash));

    std::vector<CBLSId> repeated{ids[0], ids[0], ids[1]};
    BOOST_CHECK(!recovered.Recover(Span{shares}.first(THRESHOLD), repeated));
    std::vector<CBLSId> with_zero{CBLSId{uint256{}}, ids[1], ids[2]};
    BOOST_CHECK(!recovered.Recover(Span{shares}.first(THRESHOLD), with_zero));
}

BOOST_AUTO_TEST_CASE(operations_on_objects_of_both_curves_give_no_object)
{
    const CBLSSecretKey sk24{NewKey()}, sk24b{NewKey()};
    CBLSSecretKey sk12, sk12b;
    sk12.MakeNewKey();
    sk12b.MakeNewKey();
    const uint256 hash{InsecureRand256()};
    const CBLSId id{Id(7)};

    // Each operation once on objects of one curve, then with one operand of the other
    for (const bool mixed : {false, true}) {
        BOOST_TEST_CONTEXT("mixed " << mixed)
        {
            const CBLSSecretKey& sk_b{mixed ? sk12 : sk24b};
            const CBLSPublicKey pk_b{sk_b.GetPublicKey()};
            const CBLSSignature sig_b{sk_b.Sign(hash)};

            CBLSSecretKey sk_sum{sk24};
            sk_sum.AggregateInsecure(sk_b);
            BOOST_CHECK_EQUAL(sk_sum.IsValid(), !mixed);
            std::vector<CBLSSecretKey> sks{sk24, sk_b};
            BOOST_CHECK_EQUAL(CBLSSecretKey::AggregateInsecure(sks).IsValid(), !mixed);
            CBLSSecretKey sk_share;
            BOOST_CHECK_EQUAL(sk_share.SecretKeyShare(sks, id), !mixed);
            BOOST_CHECK_EQUAL(sk_share.IsValid(), !mixed);

            CBLSPublicKey pk_sum{sk24.GetPublicKey()};
            pk_sum.AggregateInsecure(pk_b);
            BOOST_CHECK_EQUAL(pk_sum.IsValid(), !mixed);
            std::vector<CBLSPublicKey> pks{sk24.GetPublicKey(), pk_b};
            BOOST_CHECK_EQUAL(CBLSPublicKey::AggregateInsecure(pks).IsValid(), !mixed);
            CBLSPublicKey pk_share;
            BOOST_CHECK_EQUAL(pk_share.PublicKeyShare(pks, id), !mixed);
            BOOST_CHECK_EQUAL(pk_share.IsValid(), !mixed);
            CBLSPublicKey shared;
            BOOST_CHECK_EQUAL(shared.DHKeyExchange(sk24, pk_b), !mixed);

            const CBLSSignature sig24{sk24.Sign(hash)};
            CBLSSignature sig_sum{sig24};
            sig_sum.AggregateInsecure(sig_b);
            BOOST_CHECK_EQUAL(sig_sum.IsValid(), !mixed);
            std::vector<CBLSSignature> sigs{sig24, sig_b};
            BOOST_CHECK_EQUAL(CBLSSignature::AggregateInsecure(sigs).IsValid(), !mixed);
            CBLSSignature sig_diff{sig24};
            sig_diff.SubInsecure(sig_b);
            BOOST_CHECK_EQUAL(sig_diff.IsValid(), !mixed);
            std::vector<CBLSId> ids{Id(1), Id(2)};
            CBLSSignature recovered;
            BOOST_CHECK_EQUAL(recovered.Recover(sigs, ids), !mixed);
            BOOST_CHECK_EQUAL(recovered.IsValid(), !mixed);
        }
    }
}

BOOST_AUTO_TEST_CASE(shares_are_encrypted_to_keys_of_the_curve)
{
    const CBLSSecretKey recipient{NewKey()};
    const CBLSSecretKey share{NewKey()};

    CBLSIESMultiRecipientObjects<CBLSSecretKey> encrypted;
    encrypted.curve = BLSCurve::Bls24_509;
    encrypted.InitEncrypt(2);
    BOOST_REQUIRE(encrypted.Encrypt(0, recipient.GetPublicKey(), share));
    CBLSSecretKey share12;
    share12.MakeNewKey();
    BOOST_CHECK(!encrypted.Encrypt(1, recipient.GetPublicKey(), share12));
    BOOST_REQUIRE(encrypted.Encrypt(1, NewKey().GetPublicKey(), NewKey()));
    BOOST_CHECK(encrypted.ephemeralPubKey.IsBls24());
    // 52 bytes of the share, padded with zeros to whole blocks of the cipher
    BOOST_CHECK_EQUAL(encrypted.blobs[0].size(), size_t{64});

    DataStream ds{Serialized(encrypted)};
    CBLSIESMultiRecipientObjects<CBLSSecretKey> read;
    read.curve = BLSCurve::Bls24_509;
    ds >> read;
    CBLSSecretKey decrypted;
    BOOST_REQUIRE(read.Decrypt(0, recipient, decrypted));
    BOOST_CHECK(decrypted == share);
    BOOST_CHECK(!read.Decrypt(1, recipient, decrypted));
    BOOST_CHECK(!read.Decrypt(2, recipient, decrypted));

    auto object{read.Get(0)};
    BOOST_CHECK(object.Decrypt(0, recipient, decrypted));
    BOOST_CHECK(decrypted == share);

    // A blob whose padding is not zeros is no share: encrypt the share followed by a byte that is not zero
    std::vector<unsigned char> padded{share.ToByteVector()};
    padded.resize(64, 0);
    padded.back() = 1;
    CBLSIESMultiRecipientBlobs tampered;
    tampered.curve = BLSCurve::Bls24_509;
    tampered.InitEncrypt(1);
    BOOST_REQUIRE(tampered.Encrypt(0, recipient.GetPublicKey(), padded));
    DataStream tampered_ds{Serialized(tampered)};
    CBLSIESMultiRecipientObjects<CBLSSecretKey> tampered_read;
    tampered_read.curve = BLSCurve::Bls24_509;
    tampered_ds >> tampered_read;
    BOOST_CHECK(!tampered_read.Decrypt(0, recipient, decrypted));
}

BOOST_AUTO_TEST_CASE(share_encryption_has_the_known_answers)
{
    // src/bls24/vectors/bls24_vectors.json, "share_encryption": the key SHA256(0x09 || "BLS24-IES" || encoding of the
    // shared point), the IV of the index from the seed, and a 52-byte share padded with 12 zero bytes
    const std::string ephemeral_hex{"865dd71f1ec28bf3bc0eecafa60f4bdf758e2ec8dc3b0dd454db176d28c5693766efc5d5dea1020032"
                                    "620832529b6e0677a1ddd153737104"
                                    "5c356a00cca8ef280f6275c854c1b56598e6f8d4294ac18d435c7ee9a55b0b4fee4b42206ffdb42711"
                                    "f23a5c12e098900406745c42085c5d"
                                    "90a36b87e2ab2ba80c5c676fc3d5237a0195a358fef3c5bc7897e0d93666e67b46ad214c015ccc2f92"
                                    "57b163f5cf30f9ebec135324a8b784"
                                    "6f9392b0b2aac9c651be4fd225441d2a1fb03c507920673f0069d430a22aed42bb4860d12b87437d9c"
                                    "b248dcb0a0a6369232018095dc1506"
                                    "aaabca9e89ec09845def49edc0c25e049aeea25b113ab6cbec2a1c19e9b57601"};
    CBLSPublicKey ephemeral;
    BOOST_REQUIRE(ephemeral.SetHexStr(ephemeral_hex, BLSScheme::Bls24));
    std::array<uint8_t, BLS24_SECKEY_SIZE> two{};
    two.back() = 2;
    const CBLSSecretKey recipient{two, BLSCurve::Bls24_509};
    const uint256 iv_seed{ParseHex("0e95993c9deee6c52515b9b44503462f62037498b804a6b95403427234f14dee")};
    const std::string share{
        "0086540b27279541b70aa86ed8f93afdab03d89662a134c013b86a099c16f9a19a2f8ba76c3602ac39aca84e4dea5267507c586d"};
    for (const auto& [index, ciphertext] : std::vector<std::pair<size_t, std::string>>{
             {0, "b16282a3486cd92816ae7e65a76e27bf0307631211cdda7543e7b9cd65adb064415d8b3d51e62745f48051d0cad07858299b6"
                 "76dcacb627c24a77bb742bddb38"},
             {2, "4d0b7fa40130aee44f0427a48a54d076e6706eb17cfe7deb197f349b6f5c4b1fd014cc33e901aaa9f80ae42f67adbe9f289eb"
                 "38ec2a677c574659a930c71b950"},
         }) {
        BOOST_TEST_CONTEXT("index " << index)
        {
            const CBLSIESEncryptedObject<CBLSSecretKey> encrypted{ephemeral, iv_seed, ParseHex(ciphertext)};
            BOOST_CHECK(encrypted.curve == BLSCurve::Bls24_509);
            CBLSSecretKey decrypted;
            BOOST_REQUIRE(encrypted.Decrypt(index, recipient, decrypted));
            BOOST_CHECK_EQUAL(HexStr(decrypted.ToByteVector()), share);
            // At another index the IV differs and the share does not come out
            BOOST_CHECK(!encrypted.Decrypt(index + 1, recipient, decrypted));
        }
    }
}

BOOST_AUTO_TEST_CASE(batch_verifier_judges_each_curve_apart)
{
    const uint256 hash{InsecureRand256()};
    const CBLSSecretKey sk24{NewKey()};
    CBLSSecretKey sk12;
    sk12.MakeNewKey();
    CBLSBatchVerifier<int, uint256> verifier{/*secureVerification=*/false, /*perMessageFallback=*/true};
    // Source 1 has a valid signature of BLS12-381 and an invalid one of BLS24-509; source 2 a valid one of each
    verifier.PushMessage(1, uint256::ONE, hash, sk12.Sign(hash), sk12.GetPublicKey());
    verifier.PushMessage(1, uint256{2}, hash, sk24.Sign(InsecureRand256()), sk24.GetPublicKey());
    verifier.PushMessage(2, uint256{3}, hash, sk12.Sign(hash), sk12.GetPublicKey());
    verifier.PushMessage(2, uint256{4}, hash, sk24.Sign(hash), sk24.GetPublicKey());
    // A signature of BLS12-381 under a key of BLS24-509
    verifier.PushMessage(3, uint256{5}, hash, sk12.Sign(hash), sk24.GetPublicKey());
    verifier.Verify();
    BOOST_CHECK((verifier.badSources == std::set<int>{1, 3}));
    BOOST_CHECK((verifier.badMessages == std::set<uint256>{uint256{2}, uint256{5}}));
}

BOOST_AUTO_TEST_CASE(worker_builds_contributions_of_the_curve)
{
    CBLSWorker worker;
    worker.Start(/*worker_count=*/2);
    constexpr int THRESHOLD{3};
    std::vector<CBLSId> ids;
    ids.reserve(4);
    for (uint32_t i = 0; i < 4; ++i) {
        ids.push_back(Id(i));
    }
    std::vector<BLSVerificationVectorPtr> vvecs;
    std::vector<std::vector<CBLSSecretKey>> shares_by_dealer;
    for (size_t dealer = 0; dealer < ids.size(); ++dealer) {
        BLSVerificationVectorPtr vvec;
        std::vector<CBLSSecretKey> shares;
        BOOST_REQUIRE(worker.GenerateContributions(THRESHOLD, ids, vvec, shares, BLSCurve::Bls24_509));
        BOOST_REQUIRE_EQUAL(vvec->size(), size_t{THRESHOLD});
        BOOST_CHECK((*vvec)[0].IsBls24());
        BOOST_CHECK(shares[0].GetCurve() == BLSCurve::Bls24_509);
        vvecs.push_back(vvec);
        shares_by_dealer.push_back(shares);
    }
    BOOST_CHECK(CBLSWorker::VerifyVerificationVectors(vvecs));

    std::vector<CBLSSecretKey> received;
    received.reserve(shares_by_dealer.size());
    for (const auto& shares : shares_by_dealer) {
        received.push_back(shares[1]);
    }
    for (const bool aggregated : {false, true}) {
        const auto valid{worker.VerifyContributionShares(ids[1], vvecs, received, /*parallel=*/true, aggregated)};
        BOOST_CHECK(std::all_of(valid.begin(), valid.end(), [](bool v) { return v; }));
    }
    std::vector<CBLSSecretKey> wrong{received};
    wrong[2] = shares_by_dealer[2][0];
    const auto valid{worker.VerifyContributionShares(ids[1], vvecs, wrong, /*parallel=*/true, /*aggregated=*/true)};
    BOOST_CHECK(valid[0] && valid[1] && !valid[2] && valid[3]);
    BOOST_CHECK(CBLSPublicKey::VerifyKeyShares(vvecs, received, ids[1]));
    BOOST_CHECK(!CBLSPublicKey::VerifyKeyShares(vvecs, wrong, ids[1]));
    BOOST_CHECK(!CBLSPublicKey::VerifyKeyShares(vvecs, received, ids[2]));

    const BLSVerificationVectorPtr quorum_vvec{worker.BuildQuorumVerificationVector(vvecs)};
    const CBLSSecretKey member_share{worker.AggregateSecretKeys(received)};
    BOOST_CHECK(member_share.GetPublicKey() == CBLSWorker::BuildPubKeyShare(quorum_vvec, ids[1]));

    // Vectors of both curves, or one with coefficients of both, are not verification vectors of a quorum
    BLSVerificationVectorPtr vvec12;
    std::vector<CBLSSecretKey> shares12;
    BOOST_REQUIRE(worker.GenerateContributions(THRESHOLD, ids, vvec12, shares12));
    std::vector<BLSVerificationVectorPtr> both_curves{vvecs[0], vvec12};
    BOOST_CHECK(!CBLSWorker::VerifyVerificationVectors(both_curves));
    BOOST_CHECK(worker.BuildQuorumVerificationVector(both_curves) == nullptr);
    // nor is a batch of shares of both curves checked as one, whichever comes first, or a share against a vector of
    // the other curve
    const std::vector<CBLSSecretKey> shares_of_both{received[0], shares12[1]};
    BOOST_CHECK(!CBLSPublicKey::VerifyKeyShares(both_curves, shares_of_both, ids[1]));
    const std::vector<BLSVerificationVectorPtr> both_curves_reversed{vvec12, vvecs[0]};
    const std::vector<CBLSSecretKey> shares_of_both_reversed{shares12[1], received[0]};
    BOOST_CHECK(!CBLSPublicKey::VerifyKeyShares(both_curves_reversed, shares_of_both_reversed, ids[1]));
    const std::vector<BLSVerificationVectorPtr> two_bls24{vvecs[0], vvecs[1]};
    const std::vector<BLSVerificationVectorPtr> two_bls12{vvec12, vvec12};
    BOOST_CHECK(!CBLSPublicKey::VerifyKeyShares(two_bls12, std::vector<CBLSSecretKey>{received[0], received[1]}, ids[1]));
    BOOST_CHECK(!CBLSPublicKey::VerifyKeyShares(two_bls24, std::vector<CBLSSecretKey>{shares12[1], shares12[1]}, ids[1]));
    BOOST_CHECK(!CBLSPublicKey::VerifyKeyShares(two_bls24, std::vector<CBLSSecretKey>{received[0], shares12[1]}, ids[1]));
    BOOST_CHECK(CBLSPublicKey::VerifyKeyShares(two_bls12, std::vector<CBLSSecretKey>{shares12[1], shares12[1]}, ids[1]));
    std::vector<CBLSPublicKey> mixed{*vvecs[0]};
    mixed[1] = (*vvec12)[1];
    BOOST_CHECK(CBLSWorker::VerifyVerificationVector(*vvecs[0]));
    BOOST_CHECK(!CBLSWorker::VerifyVerificationVector(mixed));
    std::vector<BLSVerificationVectorPtr> one_mixed{std::make_shared<std::vector<CBLSPublicKey>>(mixed)};
    BOOST_CHECK(worker.BuildQuorumVerificationVector(one_mixed) == nullptr);

    // The id zero has no share on this curve. With it in the first of several batches of shares the contributions
    // fail, and only once the other batches have written their shares.
    {
        std::vector<CBLSId> with_zero{CBLSId{uint256::ZERO}};
        for (uint32_t i = 1; i < 16384; ++i) {
            with_zero.push_back(Id(i));
        }
        BLSVerificationVectorPtr vvec;
        std::vector<CBLSSecretKey> shares;
        BOOST_CHECK(!worker.GenerateContributions(THRESHOLD, with_zero, vvec, shares, BLSCurve::Bls24_509));
        BOOST_CHECK(std::all_of(shares.begin() + 8, shares.end(), [](const CBLSSecretKey& sk) { return sk.IsValid(); }));
    }
    worker.Stop();
}

BOOST_AUTO_TEST_SUITE_END()
