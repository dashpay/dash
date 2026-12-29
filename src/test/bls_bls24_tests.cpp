// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls/bls24.h>
#include <bls/bls_batchverifier.h>
#include <bls/bls_ies.h>
#include <bls/bls_worker.h>
#include <hash.h>
#include <random.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <bls24/bls24.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <functional>
#include <initializer_list>
#include <ios>
#include <memory>
#include <optional>
#include <set>
#include <stddef.h>
#include <stdint.h>
#include <type_traits>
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

//! The group order less one, whose public key is the generator negated (src/bls24/vectors/encoding.json, secret_key/02)
constexpr std::string_view MINUS_ONE_HEX{
    "0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998457fe000"};

//! Whether an object of one curve can be used where one of another is expected
template <typename A, typename B>
constexpr bool SHARES_TYPES{
    std::is_constructible_v<typename A::SecretKey, const typename B::SecretKey&> ||
    std::is_constructible_v<typename A::PublicKey, const typename B::PublicKey&> ||
    std::is_constructible_v<typename A::Signature, const typename B::Signature&> ||
    requires(const typename A::PublicKey& a, const typename B::PublicKey& b) { a == b; } ||
    requires(typename A::Signature& a, const typename B::Signature& b) { a.AggregateInsecure(b); } ||
    requires(const typename A::Signature& sig, const typename B::PublicKey& pk) { sig.VerifyInsecure(pk, uint256{}); } ||
    requires(typename A::PublicKey& pk, const typename B::SecretKey& sk) { pk.DHKeyExchange(sk, pk); }};
static_assert(SHARES_TYPES<BLS12_381, BLS12_381> && SHARES_TYPES<BLS24_509, BLS24_509>);
static_assert(!SHARES_TYPES<BLS12_381, BLS24_509> && !SHARES_TYPES<BLS24_509, BLS12_381>);

CBLS24SecretKey NewKey()
{
    CBLS24SecretKey sk;
    sk.MakeNewKey();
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
    const CBLS24SecretKey sk_one{one};
    BOOST_REQUIRE(sk_one.IsValid());
    const CBLS24PublicKey g2{sk_one.GetPublicKey()};
    BOOST_CHECK_EQUAL(g2.ToString(), G2_HEX);
    BOOST_CHECK_EQUAL(g2.ToByteVector().size(), size_t{BLS24_PUBKEY_SIZE});

    CBLS24PublicKey parsed;
    BOOST_CHECK(parsed.SetHexStr(std::string{G2_HEX}));
    BOOST_CHECK(parsed == g2);

    const auto sk_bytes{ParseHex(KEYGEN_SK_HEX)};
    const CBLS24SecretKey sk{sk_bytes};
    BOOST_REQUIRE(sk.IsValid());
    BOOST_CHECK_EQUAL(HexStr(sk.ToByteVector()), KEYGEN_SK_HEX);

    std::array<uint8_t, BLS24_SECKEY_SIZE> zero{};
    BOOST_CHECK(!CBLS24SecretKey(zero).IsValid());
    std::array<uint8_t, BLS24_SECKEY_SIZE> above_order;
    above_order.fill(0xff);
    BOOST_CHECK(!CBLS24SecretKey(above_order).IsValid());
}

BOOST_AUTO_TEST_CASE(decoding_refuses_what_is_no_point_of_the_group)
{
    const CBLS24PublicKey pk{NewKey().GetPublicKey()};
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
        CBLS24PublicKey key;
        key.SetBytes(refused);
        BOOST_CHECK(!key.IsValid());
        DataStream refused_ds{refused};
        if (refused.size() == BLS24_PUBKEY_SIZE) {
            BOOST_CHECK_THROW(key.Unserialize(refused_ds), std::ios_base::failure);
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
        CBLS24Signature sig;
        sig.SetBytes(refused);
        BOOST_CHECK(!sig.IsValid());
        DataStream refused_ds{refused};
        BOOST_CHECK_THROW(sig.Unserialize(refused_ds), std::ios_base::failure);
    }
    CBLS24Signature sig;
    sig.SetBytes(sig_bytes);
    BOOST_CHECK(sig.IsValid());

    // All zeros is an object that is not set; any other bytes that are no encoding fail the read
    DataStream zeros{std::vector<uint8_t>(BLS24_PUBKEY_SIZE, 0)};
    CBLS24PublicKey not_set;
    not_set.Unserialize(zeros);
    BOOST_CHECK(!not_set.IsValid());
    DataStream refused{infinity};
    CBLS24PublicKey key;
    BOOST_CHECK_THROW(key.Unserialize(refused), std::ios_base::failure);

    DataStream ds{Serialized(pk)};
    BOOST_CHECK_EQUAL(ds.size(), size_t{BLS24_PUBKEY_SIZE});
    CBLS24PublicKey read;
    read.Unserialize(ds);
    BOOST_CHECK(read == pk);
    BOOST_CHECK(ds.empty());
}

BOOST_AUTO_TEST_CASE(signatures_verify_and_round_trip)
{
    const CBLS24SecretKey sk{NewKey()};
    const uint256 hash{InsecureRand256()};
    const CBLS24Signature sig{sk.Sign(hash)};
    BOOST_REQUIRE(sig.IsValid());
    BOOST_CHECK_EQUAL(sig.ToByteVector().size(), size_t{BLS24_SIG_SIZE});
    BOOST_CHECK(sig.VerifyInsecure(sk.GetPublicKey(), hash));
    BOOST_CHECK(!sig.VerifyInsecure(sk.GetPublicKey(), InsecureRand256()));
    BOOST_CHECK(!sig.VerifyInsecure(NewKey().GetPublicKey(), hash));

    // The aggregate of distinct messages
    const CBLS24SecretKey other{NewKey()};
    std::vector<CBLS24PublicKey> agg_pks{sk.GetPublicKey(), other.GetPublicKey()};
    std::vector<uint256> agg_hashes{hash, InsecureRand256()};
    std::vector<CBLS24Signature> agg_sigs{sig, other.Sign(agg_hashes[1])};
    const CBLS24Signature agg{CBLS24Signature::AggregateInsecure(agg_sigs)};
    BOOST_CHECK(agg.VerifyInsecureAggregated(agg_pks, agg_hashes));
    std::swap(agg_hashes[0], agg_hashes[1]);
    BOOST_CHECK(!agg.VerifyInsecureAggregated(agg_pks, agg_hashes));
    std::vector<uint256> same_hash{hash, hash};
    std::vector<CBLS24Signature> same_hash_sigs{sig, other.Sign(hash)};
    BOOST_CHECK(!CBLS24Signature::AggregateInsecure(same_hash_sigs).VerifyInsecureAggregated(agg_pks, same_hash));
    std::swap(agg_hashes[0], agg_hashes[1]);
    std::vector<CBLS24PublicKey> with_unset{sk.GetPublicKey(), CBLS24PublicKey{}};
    BOOST_CHECK(!agg.VerifyInsecureAggregated(with_unset, agg_hashes));

    CBLS24Signature difference{agg};
    difference.SubInsecure(agg_sigs[1]);
    BOOST_CHECK(difference == sig);

    DataStream ds{Serialized(sig)};
    CBLS24Signature read;
    read.Unserialize(ds);
    BOOST_CHECK(read == sig);
    CBLS24LazySignature lazy;
    DataStream lazy_ds{Serialized(sig)};
    lazy.Unserialize(lazy_ds);
    BOOST_CHECK(lazy.Get() == sig);
    BOOST_CHECK_EQUAL(Serialized(lazy).size(), size_t{BLS24_SIG_SIZE});
    BOOST_CHECK(lazy.GetHash() == sig.GetHash());
    DataStream too_short{};
    BOOST_CHECK_THROW(lazy.Unserialize(too_short), std::ios_base::failure);
    BOOST_CHECK(Serialized(lazy).str() == Serialized(sig).str());
    BOOST_CHECK(lazy.GetHash() == sig.GetHash());

    // One that is not set is written as zeros of the size of this curve
    DataStream zeros{std::vector<uint8_t>(BLS24_SIG_SIZE, 0)};
    CBLS24LazySignature not_set;
    not_set.Unserialize(zeros);
    BOOST_CHECK(!not_set.Get().IsValid());
    const CBLS24LazySignature default_lazy;
    BOOST_CHECK(not_set == default_lazy);
    BOOST_CHECK(not_set.GetHash() == default_lazy.GetHash());
    BOOST_CHECK_EQUAL(HexStr(Serialized(not_set)), std::string(2 * BLS24_SIG_SIZE, '0'));
    not_set.Set(sig);
    BOOST_CHECK(not_set == lazy);
    BOOST_CHECK_EQUAL(GetSerializeSize(not_set), size_t{BLS24_SIG_SIZE});
}

BOOST_AUTO_TEST_CASE(members_signature_is_the_plain_sum)
{
    const uint256 hash{InsecureRand256()};
    std::vector<CBLS24SecretKey> sks;
    std::vector<CBLS24PublicKey> pks;
    std::vector<CBLS24Signature> sigs;
    for (int i = 0; i < 5; ++i) {
        sks.push_back(NewKey());
        pks.push_back(sks.back().GetPublicKey());
        sigs.push_back(sks.back().Sign(hash));
    }
    const CBLS24Signature sum{CBLS24Signature::AggregateInsecure(sigs)};
    BOOST_CHECK(sum.VerifyAggregatedOfPossessedKeys(pks, hash));
    BOOST_CHECK(sum.VerifyInsecure(CBLS24PublicKey::AggregateInsecure(pks), hash));
    BOOST_CHECK(!sum.VerifyAggregatedOfPossessedKeys(Span{pks}.first(4), hash));
    BOOST_CHECK(!sum.VerifyAggregatedOfPossessedKeys(pks, InsecureRand256()));

    // No keys, a key that is not set, and keys whose sum is the point at infinity
    BOOST_CHECK(!sum.VerifyAggregatedOfPossessedKeys({}, hash));
    std::vector<CBLS24PublicKey> with_unset{pks};
    with_unset.emplace_back();
    BOOST_CHECK(!sum.VerifyAggregatedOfPossessedKeys(with_unset, hash));
    const CBLS24SecretKey minus_one{ParseHex(MINUS_ONE_HEX)};
    BOOST_REQUIRE(minus_one.IsValid());
    const CBLS24SecretKey one{Encoding(BLS24_SECKEY_SIZE, 0, 1)};
    BOOST_REQUIRE(one.IsValid());
    std::vector<CBLS24PublicKey> to_infinity{one.GetPublicKey(), minus_one.GetPublicKey()};
    BOOST_CHECK(!sigs[0].VerifyAggregatedOfPossessedKeys(to_infinity, hash));
    BOOST_CHECK(!sum.VerifyAggregatedOfPossessedKeys(to_infinity, hash));
}

BOOST_AUTO_TEST_CASE(batch_is_valid_only_if_every_signature_is)
{
    // Three messages, the first of them signed by three keys
    const uint256 shared{InsecureRand256()};
    const std::vector<uint256> hashes{shared, shared, shared, InsecureRand256(), InsecureRand256()};
    std::vector<CBLS24PublicKey> pks;
    std::vector<CBLS24Signature> sigs;
    for (const uint256& hash : hashes) {
        const CBLS24SecretKey sk{NewKey()};
        pks.push_back(sk.GetPublicKey());
        sigs.push_back(sk.Sign(hash));
    }
    FastRandomContext rng;
    const auto valid = [&](Span<const CBLS24Signature> s, Span<const CBLS24PublicKey> p) {
        return VerifyWeightedBatchInsecure<BLS24_509>(s, p, Span{hashes}.first(s.size()), rng);
    };
    BOOST_CHECK(valid(sigs, pks));
    BOOST_CHECK(valid(Span{sigs}.first(1), Span{pks}.first(1)));
    BOOST_CHECK(CBLS24Signature::VerifyInsecureBatch({}, {}, {}, rng));

    for (const size_t bad : {0, 4}) {
        std::vector<CBLS24Signature> wrong{sigs};
        wrong[bad] = NewKey().Sign(hashes[bad]);
        BOOST_CHECK(!valid(wrong, pks));
        wrong[bad].Reset();
        BOOST_CHECK(!valid(wrong, pks));
    }
    std::vector<CBLS24PublicKey> swapped{pks};
    std::swap(swapped[0], swapped[1]);
    BOOST_CHECK(!valid(sigs, swapped));

    // The point at infinity as a key and a signature, next to valid ones of the same message
    const CBLS24SecretKey one{Encoding(BLS24_SECKEY_SIZE, 0, 1)}, minus_one{ParseHex(MINUS_ONE_HEX)};
    std::vector<CBLS24PublicKey> infinite_pks{pks};
    infinite_pks[0] = one.GetPublicKey();
    infinite_pks[0].AggregateInsecure(minus_one.GetPublicKey());
    std::vector<CBLS24Signature> infinite_sigs{sigs};
    infinite_sigs[0].SubInsecure(sigs[0]);
    BOOST_CHECK(!valid(infinite_sigs, infinite_pks));

    // Two errors that cancel out in the plain sum do not in the weighted one
    std::vector<CBLS24Signature> cancelling{sigs};
    const CBLS24Signature error{NewKey().Sign(shared)};
    cancelling[3].AggregateInsecure(error);
    cancelling[4].SubInsecure(error);
    BOOST_REQUIRE(CBLS24Signature::AggregateInsecure(cancelling) == CBLS24Signature::AggregateInsecure(sigs));
    BOOST_CHECK(!valid(cancelling, pks));
}

BOOST_AUTO_TEST_CASE(threshold_shares_recover_the_quorum_signature)
{
    constexpr size_t THRESHOLD{3}, MEMBERS{5};
    std::vector<CBLS24SecretKey> msk;
    std::vector<CBLS24PublicKey> mpk;
    for (size_t i = 0; i < THRESHOLD; ++i) {
        msk.push_back(NewKey());
        mpk.push_back(msk.back().GetPublicKey());
    }
    const uint256 hash{InsecureRand256()};
    std::vector<CBLSId> ids;
    std::vector<CBLS24Signature> shares;
    for (uint32_t i = 0; i < MEMBERS; ++i) {
        ids.push_back(Id(i));
        CBLS24SecretKey share;
        BOOST_REQUIRE(share.SecretKeyShare(msk, ids.back()));
        CBLS24PublicKey pk_share;
        BOOST_REQUIRE(pk_share.PublicKeyShare(mpk, ids.back()));
        BOOST_CHECK(share.GetPublicKey() == pk_share);
        shares.push_back(share.Sign(hash));
        BOOST_CHECK(shares.back().VerifyInsecure(pk_share, hash));
    }

    CBLS24Signature recovered;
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

BOOST_AUTO_TEST_CASE(operations_that_fail_give_no_object)
{
    const uint256 hash{InsecureRand256()};
    const CBLSId id{Id(7)}, zero_id{uint256{}};
    const CBLS24SecretKey sk{NewKey()};
    // With an operand that is not set, or with the id zero. Every target holds a valid object before.
    std::vector<CBLS24SecretKey> sks{sk, CBLS24SecretKey{}}, valid_sks{sk, NewKey()};
    std::vector<CBLS24PublicKey> pks{sk.GetPublicKey(), CBLS24PublicKey{}}, valid_pks{sk.GetPublicKey(), sk.GetPublicKey()};
    std::vector<CBLS24Signature> sigs{sk.Sign(hash), CBLS24Signature{}}, valid_sigs{sk.Sign(hash), sk.Sign(hash)};
    std::vector<CBLSId> ids{Id(1), Id(2)}, with_zero{Id(1), zero_id}, with_unset{Id(1), CBLSId{}};

    BOOST_CHECK(!CBLS24SecretKey::AggregateInsecure(sks).IsValid());
    BOOST_CHECK(!CBLS24PublicKey::AggregateInsecure(pks).IsValid());
    BOOST_CHECK(!CBLS24Signature::AggregateInsecure(sigs).IsValid());

    const auto fails = [](auto target, auto operation) {
        BOOST_REQUIRE(target.IsValid());
        return !operation(target) && target == decltype(target){};
    };
    BOOST_CHECK(fails(sk, [&](auto& share) { return share.SecretKeyShare(sks, id); }));
    BOOST_CHECK(fails(sk, [&](auto& share) { return share.SecretKeyShare(valid_sks, zero_id); }));
    BOOST_CHECK(fails(sk, [&](auto& share) { return share.SecretKeyShare(valid_sks, CBLSId{}); }));
    BOOST_CHECK(fails(pks[0], [&](auto& share) { return share.PublicKeyShare(pks, id); }));
    BOOST_CHECK(fails(pks[0], [&](auto& share) { return share.PublicKeyShare(valid_pks, zero_id); }));
    BOOST_CHECK(fails(pks[0], [&](auto& shared) { return shared.DHKeyExchange(CBLS24SecretKey{}, pks[0]); }));
    BOOST_CHECK(fails(pks[0], [&](auto& shared) { return shared.DHKeyExchange(sk, CBLS24PublicKey{}); }));
    BOOST_CHECK(fails(sigs[0], [&](auto& recovered) { return recovered.Recover(sigs, ids); }));
    BOOST_CHECK(fails(sigs[0], [&](auto& recovered) { return recovered.Recover(valid_sigs, with_zero); }));
    BOOST_CHECK(fails(sigs[0], [&](auto& recovered) { return recovered.Recover(valid_sigs, with_unset); }));
    BOOST_CHECK(!CBLS24SecretKey{}.GetPublicKey().IsValid());
    BOOST_CHECK(!CBLS24SecretKey{}.Sign(hash).IsValid());
}

BOOST_AUTO_TEST_CASE(shares_are_encrypted_to_keys_of_the_curve)
{
    const CBLS24SecretKey recipient{NewKey()};
    const CBLS24SecretKey share{NewKey()};

    CBLSIESMultiRecipientObjects<CBLS24SecretKey> encrypted;
    encrypted.InitEncrypt(2);
    BOOST_REQUIRE(encrypted.Encrypt(0, recipient.GetPublicKey(), share));
    BOOST_REQUIRE(encrypted.Encrypt(1, NewKey().GetPublicKey(), NewKey()));
    // 52 bytes of the share, padded with zeros to whole blocks of the cipher
    BOOST_CHECK_EQUAL(encrypted.blobs[0].size(), size_t{64});

    DataStream ds{Serialized(encrypted)};
    CBLSIESMultiRecipientObjects<CBLS24SecretKey> read;
    ds >> read;
    CBLS24SecretKey decrypted;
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
    BLSIESMultiRecipientBlobs<BLS24_509> tampered;
    tampered.InitEncrypt(1);
    BOOST_REQUIRE(tampered.Encrypt(0, recipient.GetPublicKey(), padded));
    DataStream tampered_ds{Serialized(tampered)};
    CBLSIESMultiRecipientObjects<CBLS24SecretKey> tampered_read;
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
    CBLS24PublicKey ephemeral;
    BOOST_REQUIRE(ephemeral.SetHexStr(ephemeral_hex));
    std::array<uint8_t, BLS24_SECKEY_SIZE> two{};
    two.back() = 2;
    const CBLS24SecretKey recipient{two};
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
            const CBLSIESEncryptedObject<CBLS24SecretKey> encrypted{ephemeral, iv_seed, ParseHex(ciphertext)};
            CBLS24SecretKey decrypted;
            BOOST_REQUIRE(encrypted.Decrypt(index, recipient, decrypted));
            BOOST_CHECK_EQUAL(HexStr(decrypted.ToByteVector()), share);
            // At another index the IV differs and the share does not come out
            BOOST_CHECK(!encrypted.Decrypt(index + 1, recipient, decrypted));
        }
    }
}

BOOST_AUTO_TEST_CASE(batch_verifier_finds_the_bad_messages)
{
    const uint256 hash{InsecureRand256()};
    const CBLS24SecretKey sk{NewKey()};
    CBLSBatchVerifier<int, int, BLS24_509> verifier{/*secureVerification=*/false, /*perMessageFallback=*/true};
    verifier.PushMessage(1, 1, hash, sk.Sign(hash), sk.GetPublicKey());
    verifier.PushMessage(1, 2, hash, sk.Sign(InsecureRand256()), sk.GetPublicKey());
    verifier.PushMessage(2, 3, hash, sk.Sign(hash), sk.GetPublicKey());
    verifier.Verify();
    BOOST_CHECK((verifier.badSources == std::set<int>{1}));
    BOOST_CHECK((verifier.badMessages == std::set<int>{2}));
}

BOOST_AUTO_TEST_CASE(worker_builds_a_quorum)
{
    CBLSWorker threads;
    threads.Start(/*worker_count=*/2);
    auto worker{threads.ForCurve<BLS24_509>()};
    constexpr int THRESHOLD{3};
    std::vector<CBLSId> ids;
    ids.reserve(4);
    for (uint32_t i = 0; i < 4; ++i) {
        ids.push_back(Id(i));
    }
    std::vector<BLS24VerificationVectorPtr> vvecs;
    std::vector<std::vector<CBLS24SecretKey>> shares_by_dealer;
    for (size_t dealer = 0; dealer < ids.size(); ++dealer) {
        BLS24VerificationVectorPtr vvec;
        std::vector<CBLS24SecretKey> shares;
        BOOST_REQUIRE(worker.GenerateContributions(THRESHOLD, ids, vvec, shares));
        BOOST_REQUIRE_EQUAL(vvec->size(), size_t{THRESHOLD});
        vvecs.push_back(vvec);
        shares_by_dealer.push_back(shares);
    }
    BOOST_CHECK(BLSCurveWorker<BLS24_509>::VerifyVerificationVectors(vvecs));

    std::vector<CBLS24SecretKey> received;
    received.reserve(shares_by_dealer.size());
    for (const auto& shares : shares_by_dealer) {
        received.push_back(shares[1]);
    }
    for (const bool aggregated : {false, true}) {
        const auto valid{worker.VerifyContributionShares(ids[1], vvecs, received, /*parallel=*/true, aggregated)};
        BOOST_CHECK(std::all_of(valid.begin(), valid.end(), [](bool v) { return v; }));
    }
    std::vector<CBLS24SecretKey> wrong{received};
    wrong[2] = shares_by_dealer[2][0];
    const auto valid{worker.VerifyContributionShares(ids[1], vvecs, wrong, /*parallel=*/true, /*aggregated=*/true)};
    BOOST_CHECK(valid[0] && valid[1] && !valid[2] && valid[3]);
    BOOST_CHECK(CBLS24PublicKey::VerifyKeyShares(vvecs, received, ids[1]));
    BOOST_CHECK(!CBLS24PublicKey::VerifyKeyShares(vvecs, wrong, ids[1]));
    BOOST_CHECK(!CBLS24PublicKey::VerifyKeyShares(vvecs, received, ids[2]));

    const BLS24VerificationVectorPtr quorum_vvec{worker.BuildQuorumVerificationVector(vvecs)};
    const CBLS24SecretKey member_share{worker.AggregateSecretKeys(received)};
    BOOST_CHECK(member_share.GetPublicKey() == BLSCurveWorker<BLS24_509>::BuildPubKeyShare(quorum_vvec, ids[1]));

    BLSWorkerCache<BLS24_509> cache{worker};
    const uint256 key{InsecureRand256()};
    BOOST_CHECK(cache.AggregateSecretKeys(key, received) == member_share);
    BOOST_CHECK(cache.BuildPubKeyShare(key, cache.BuildQuorumVerificationVector(key, vvecs), ids[1]) ==
                member_share.GetPublicKey());

    // The id zero has no share. The jobs of the other members are over by the time that is reported.
    BLS24VerificationVectorPtr vvec;
    std::vector<CBLS24SecretKey> shares;
    std::vector<CBLSId> with_zero(24, ids[0]);
    with_zero[0] = CBLSId{uint256{}};
    BOOST_CHECK(!worker.GenerateContributions(THRESHOLD, with_zero, vvec, shares));
    BOOST_CHECK(std::all_of(shares.begin() + 8, shares.end(), [](const auto& share) { return share.IsValid(); }));

    std::vector<CBLS24PublicKey> with_unset{*vvecs[0]};
    with_unset[1].Reset();
    BOOST_CHECK(BLSCurveWorker<BLS24_509>::VerifyVerificationVector(*vvecs[0]));
    BOOST_CHECK(!BLSCurveWorker<BLS24_509>::VerifyVerificationVector(with_unset));
    std::vector<BLS24VerificationVectorPtr> bad_vvecs{std::make_shared<std::vector<CBLS24PublicKey>>(with_unset), vvecs[1]};
    BOOST_CHECK(worker.BuildQuorumVerificationVector(bad_vvecs) == nullptr);
    BOOST_CHECK(!CBLS24PublicKey::VerifyKeyShares(bad_vvecs, Span{received}.first(2), ids[1]));
    threads.Stop();
}

// src/bls computes with blst, and src/bls24 with RELIC
BOOST_AUTO_TEST_CASE(results_are_those_of_an_independent_library)
{
    constexpr size_t THRESHOLD{10}; // more pairs than one Miller loop takes
    std::vector<CBLS24SecretKey> sks;
    std::vector<CBLS24PublicKey> pks;
    std::vector<CBLSId> ids;
    std::vector<uint256> id_hashes, hashes;
    std::vector<CBLS24Signature> sigs, shares;
    std::vector<bls24::G1> lib_shares(THRESHOLD);
    std::vector<bls24::G2> lib_pks(THRESHOLD);
    std::vector<const bls24::G1*> lib_share_ptrs;
    std::vector<const bls24::G2*> lib_pk_ptrs;
    const uint256 hash{InsecureRand256()};
    for (size_t i{0}; i < THRESHOLD; ++i) {
        sks.emplace_back().MakeNewKey();
        pks.push_back(sks[i].GetPublicKey());
        hashes.push_back(InsecureRand256());
        sigs.push_back(sks[i].Sign(hashes[i]));
        ids.emplace_back(id_hashes.emplace_back(InsecureRand256()));

        BOOST_REQUIRE(lib_pks[i].Decode(pks[i].ToBytes()));
        BOOST_CHECK(lib_pks[i] == bls24::PublicKeyOf(sks[i].ToBytes().data()));
        bls24::G1 lib_sig;
        BOOST_REQUIRE(lib_sig.Decode(sigs[i].ToBytes()));
        BOOST_CHECK(lib_sig == bls24::Sign(sks[i].ToBytes().data(), hashes[i]));
        lib_pk_ptrs.push_back(&lib_pks[i]);
    }

    for (size_t i{0}; i < THRESHOLD; ++i) {
        CBLS24SecretKey sk_share;
        CBLS24PublicKey pk_share;
        BOOST_REQUIRE(sk_share.SecretKeyShare(sks, ids[i]) && pk_share.PublicKeyShare(pks, ids[i]));
        shares.push_back(sk_share.Sign(hash));
        BOOST_REQUIRE(lib_shares[i].Decode(shares[i].ToBytes()));
        lib_share_ptrs.push_back(&lib_shares[i]);
        bls24::G2 lib_pk_share, decoded;
        BOOST_REQUIRE(bls24::PublicKeyShare(lib_pk_share, lib_pk_ptrs, id_hashes[i]));
        BOOST_CHECK(decoded.Decode(pk_share.ToBytes()) && decoded == lib_pk_share);
    }
    // Fewer shares than the threshold too, which are the shares of another polynomial
    for (const size_t count : {THRESHOLD, THRESHOLD - 1, size_t{2}}) {
        CBLS24Signature recovered;
        BOOST_REQUIRE(recovered.Recover(Span{shares}.first(count), Span{ids}.first(count)));
        bls24::G1 lib_recovered, decoded;
        BOOST_REQUIRE(bls24::Recover(lib_recovered, std::span{lib_share_ptrs}.first(count),
                                     std::vector<uint256>(id_hashes.begin(), id_hashes.begin() + count)));
        BOOST_CHECK(decoded.Decode(recovered.ToBytes()) && decoded == lib_recovered);
    }

    // One pair, a full Miller loop, and more
    for (const size_t count : {size_t{1}, size_t{8}, THRESHOLD}) {
        const auto sum{CBLS24Signature::AggregateInsecure(Span{sigs}.first(count))};
        BOOST_CHECK(sum.VerifyInsecureAggregated(Span{pks}.first(count), Span{hashes}.first(count)));
        BOOST_CHECK(!sigs[1].VerifyInsecureAggregated(Span{pks}.first(count), Span{hashes}.first(count)));
    }
}

BOOST_AUTO_TEST_SUITE_END()
