// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls/bls_ies.h>
#include <bls/scheme.h>
#include <random.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util_dash.h>
#include <uint256.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <ios>
#include <set>
#include <stddef.h>
#include <string>
#include <utility>
#include <vector>

namespace {

BLSScheme ConsumeScheme(FuzzedDataProvider& fuzzed_data_provider)
{
    return fuzzed_data_provider.ConsumeBool() ? BLSScheme::Legacy : BLSScheme::Basic;
}

CBLSSecretKey MakeSecretKey(FuzzedDataProvider& fuzzed_data_provider)
{
    auto bytes = fuzzed_data_provider.ConsumeBytes<uint8_t>(CBLSSecretKey::SerSize);
    bytes.resize(CBLSSecretKey::SerSize);
    return CBLSSecretKey(bytes);
}

CBLSPublicKey MakePublicKey(FuzzedDataProvider& fuzzed_data_provider)
{
    auto bytes = fuzzed_data_provider.ConsumeBytes<uint8_t>(CBLSPublicKey::SerSize);
    bytes.resize(CBLSPublicKey::SerSize);
    CBLSPublicKey pk;
    pk.SetBytes(bytes, ConsumeScheme(fuzzed_data_provider));
    return pk;
}

CBLSSignature MakeSignature(FuzzedDataProvider& fuzzed_data_provider)
{
    auto bytes = fuzzed_data_provider.ConsumeBytes<uint8_t>(CBLSSignature::SerSize);
    bytes.resize(CBLSSignature::SerSize);
    return CBLSSignature(bytes, ConsumeScheme(fuzzed_data_provider));
}

bool IsInfinityPubKey(const CBLSPublicKey& pk)
{
    // A secret key equal to the BLS12-381 group order r is accepted by BLSDecode
    // for RELIC compatibility and maps to the G1 point at infinity (0xc0, 0x00, ...),
    // which VerifyInsecure/VerifySecureAggregated/DHKeyExchange reject.
    if (!pk.IsValid()) return true;
    const auto bytes = pk.ToByteVector(BLSScheme::Basic);
    return bytes[0] == 0xc0 && std::all_of(bytes.begin() + 1, bytes.end(), [](uint8_t b) { return b == 0; });
}

} // namespace

FUZZ_TARGET(bls_operations)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 24)
    {
        switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 11)) {
        case 0: {
            // Secret key decoding + public key derivation + basic/legacy byte roundtrip
            const CBLSSecretKey sk = MakeSecretKey(fuzzed_data_provider);
            if (sk.IsValid()) {
                const CBLSPublicKey pk = sk.GetPublicKey();
                assert(pk.IsValid());
                const BLSScheme scheme = ConsumeScheme(fuzzed_data_provider);
                const auto ser = pk.ToByteVector(scheme);
                CBLSPublicKey pk2;
                pk2.SetBytes(ser, scheme);
                if (!IsInfinityPubKey(pk)) {
                    assert(pk2.IsValid() && pk2 == pk);
                }
                (void)pk.GetHash();
                (void)pk.ToString(scheme);
            }
            break;
        }
        case 1: {
            // Sign and verify under both Basic and Legacy schemes
            const CBLSSecretKey sk = MakeSecretKey(fuzzed_data_provider);
            const uint256 hash = ConsumeUInt256(fuzzed_data_provider);
            if (sk.IsValid()) {
                const CBLSSignature sig = sk.Sign(hash);
                assert(sig.IsValid());
                const CBLSPublicKey pk = sk.GetPublicKey();
                const bool verified = sig.VerifyInsecure(pk, hash, BLSScheme::Basic);
                if (!IsInfinityPubKey(pk)) {
                    assert(verified);
                }
                (void)sig.VerifyInsecure(pk, hash, BLSScheme::Legacy);
            }
            break;
        }
        case 2: {
            // Untrusted pubkey + signature verification
            const CBLSPublicKey pk = MakePublicKey(fuzzed_data_provider);
            const CBLSSignature sig = MakeSignature(fuzzed_data_provider);
            const uint256 hash = ConsumeUInt256(fuzzed_data_provider);
            const BLSScheme scheme = ConsumeScheme(fuzzed_data_provider);
            (void)sig.VerifyInsecure(pk, hash, scheme);
            break;
        }
        case 3: {
            // Insecure aggregation of valid signatures on distinct hashes
            const size_t n = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 6);
            std::vector<CBLSPublicKey> pks;
            std::vector<CBLSSignature> sigs;
            std::vector<uint256> hashes;
            std::set<uint256> unique_hashes;
            bool any_infinity{false};
            for (size_t i = 0; i < n; ++i) {
                const CBLSSecretKey sk = MakeSecretKey(fuzzed_data_provider);
                const uint256 h = ConsumeUInt256(fuzzed_data_provider);
                if (sk.IsValid()) {
                    const CBLSPublicKey pk = sk.GetPublicKey();
                    if (IsInfinityPubKey(pk)) any_infinity = true;
                    pks.push_back(pk);
                    sigs.push_back(sk.Sign(h));
                    hashes.push_back(h);
                    unique_hashes.insert(h);
                }
            }
            if (!sigs.empty()) {
                const CBLSSignature agg = CBLSSignature::AggregateInsecure(sigs);
                assert(agg.IsValid());
                const bool verified = agg.VerifyInsecureAggregated(pks, hashes);
                if (!any_infinity) {
                    assert(verified == (unique_hashes.size() == hashes.size()));
                }
            }
            break;
        }
        case 4: {
            // Secure aggregation on a shared message hash (deterministic valid positive path + arbitrary path)
            const size_t n = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 6);
            const uint256 hash = ConsumeUInt256(fuzzed_data_provider);
            std::vector<CBLSPublicKey> pks;
            std::vector<CBLSSignature> sigs;
            const bool use_deterministic = fuzzed_data_provider.ConsumeBool();
            bool any_infinity{false};
            for (size_t i = 0; i < n; ++i) {
                const CBLSSecretKey sk = use_deterministic
                                             ? MakeDeterministicBLSSecretKey(
                                                   fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 64))
                                             : MakeSecretKey(fuzzed_data_provider);
                if (sk.IsValid()) {
                    const CBLSPublicKey pk = sk.GetPublicKey();
                    if (IsInfinityPubKey(pk)) any_infinity = true;
                    pks.push_back(pk);
                    sigs.push_back(sk.Sign(hash));
                }
            }
            if (!sigs.empty()) {
                const CBLSSignature agg = CBLSSignature::AggregateSecure(sigs, pks, hash);
                if (use_deterministic || !any_infinity) {
                    assert(agg.IsValid());
                    assert(agg.VerifySecureAggregated(pks, hash, BLSScheme::Basic));
                }
            }
            break;
        }
        case 5: {
            // Batch verification soundness vs individual VerifyInsecure
            const size_t n = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 6);
            std::vector<CBLSSignature> sigs;
            std::vector<CBLSPublicKey> pks;
            std::vector<uint256> hashes;
            bool all_valid{true};
            for (size_t i = 0; i < n; ++i) {
                if (fuzzed_data_provider.ConsumeBool()) {
                    const CBLSSecretKey sk = MakeSecretKey(fuzzed_data_provider);
                    const uint256 h = ConsumeUInt256(fuzzed_data_provider);
                    if (sk.IsValid()) {
                        const CBLSPublicKey pk = sk.GetPublicKey();
                        if (IsInfinityPubKey(pk)) all_valid = false;
                        pks.push_back(pk);
                        sigs.push_back(sk.Sign(h));
                        hashes.push_back(h);
                        continue;
                    }
                }
                const CBLSPublicKey pk = MakePublicKey(fuzzed_data_provider);
                const CBLSSignature sig = MakeSignature(fuzzed_data_provider);
                const uint256 h = ConsumeUInt256(fuzzed_data_provider);
                if (!sig.VerifyInsecure(pk, h, BLSScheme::Basic)) {
                    all_valid = false;
                }
                pks.push_back(pk);
                sigs.push_back(sig);
                hashes.push_back(h);
            }
            std::vector<const CBLSSignature*> sig_ptrs;
            std::vector<const CBLSPublicKey*> pk_ptrs;
            std::vector<const uint256*> hash_ptrs;
            for (size_t i = 0; i < sigs.size(); ++i) {
                sig_ptrs.push_back(&sigs[i]);
                pk_ptrs.push_back(&pks[i]);
                hash_ptrs.push_back(&hashes[i]);
            }
            FastRandomContext rng(/*fDeterministic=*/true);
            const bool batch_ok = CBLSSignature::VerifyInsecureBatch(sig_ptrs, pk_ptrs, hash_ptrs, rng);
            // VerifyInsecureBatch intentionally rejects a multi-sig batch whose weighted aggregate
            // cancels to the identity point; singleton batches must match VerifyInsecure exactly.
            if (sigs.size() == 1) {
                assert(batch_ok == all_valid);
            }
            break;
        }
        case 6: {
            // Threshold key sharing & signature recovery (deterministic valid non-infinity positive path)
            const size_t threshold = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(2, 4);
            const uint256 hash = ConsumeUInt256(fuzzed_data_provider);
            std::vector<CBLSSecretKey> msk;
            std::vector<CBLSPublicKey> mpk;
            msk.reserve(threshold);
            mpk.reserve(threshold);
            for (size_t i = 0; i < threshold; ++i) {
                const CBLSSecretKey sk = MakeDeterministicBLSSecretKey(
                    fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 1000) + i * 1009ULL);
                assert(sk.IsValid());
                const CBLSPublicKey pk = sk.GetPublicKey();
                assert(!IsInfinityPubKey(pk));
                msk.push_back(sk);
                mpk.push_back(pk);
            }
            std::vector<CBLSId> ids;
            std::vector<CBLSSignature> sig_shares;
            ids.reserve(threshold);
            sig_shares.reserve(threshold);
            for (size_t i = 0; i < threshold; ++i) {
                const CBLSId id(HashFromTag(100ULL + i));
                CBLSSecretKey sk_share;
                CBLSPublicKey pk_share;
                const bool sk_ok = sk_share.SecretKeyShare(msk, id);
                const bool pk_ok = pk_share.PublicKeyShare(mpk, id);
                assert(sk_ok);
                assert(pk_ok);
                assert(sk_share.GetPublicKey() == pk_share);
                ids.push_back(id);
                sig_shares.push_back(sk_share.Sign(hash));
            }
            CBLSSignature recovered;
            const bool rec_ok = recovered.Recover(sig_shares, ids);
            assert(rec_ok);
            assert(recovered.VerifyInsecure(mpk[0], hash, BLSScheme::Basic));
            break;
        }
        case 7: {
            // Diffie-Hellman key exchange symmetry (deterministic non-infinity positive path + arbitrary path)
            const bool use_deterministic = fuzzed_data_provider.ConsumeBool();
            const CBLSSecretKey sk1 = use_deterministic
                                          ? MakeDeterministicBLSSecretKey(
                                                fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 1000))
                                          : MakeSecretKey(fuzzed_data_provider);
            const CBLSSecretKey sk2 = use_deterministic
                                          ? MakeDeterministicBLSSecretKey(
                                                fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1001, 2000))
                                          : MakeSecretKey(fuzzed_data_provider);
            if (sk1.IsValid() && sk2.IsValid()) {
                CBLSPublicKey dh1;
                CBLSPublicKey dh2;
                const bool ok1 = dh1.DHKeyExchange(sk1, sk2.GetPublicKey());
                const bool ok2 = dh2.DHKeyExchange(sk2, sk1.GetPublicKey());
                if (use_deterministic) {
                    assert(ok1 && ok2);
                    assert(dh1 == dh2);
                } else if (ok1 && ok2) {
                    assert(dh1 == dh2);
                }
            }
            break;
        }
        case 8: {
            // CBLSLazyPublicKey / CBLSLazySignature: arbitrary parser coverage + canonical reserialization roundtrip
            const BLSScheme scheme = ConsumeScheme(fuzzed_data_provider);
            auto pk_bytes = fuzzed_data_provider.ConsumeBytes<uint8_t>(CBLSPublicKey::SerSize);
            pk_bytes.resize(CBLSPublicKey::SerSize);
            DataStream pk_ds{pk_bytes};
            CBLSLazyPublicKey lpk;
            lpk.Unserialize(pk_ds, scheme);
            (void)lpk.GetHash(scheme);
            (void)lpk.Get();
            (void)lpk.ToString(scheme);

            auto sig_bytes = fuzzed_data_provider.ConsumeBytes<uint8_t>(CBLSSignature::SerSize);
            sig_bytes.resize(CBLSSignature::SerSize);
            DataStream sig_ds{sig_bytes};
            CBLSLazySignature lsig;
            lsig.Unserialize(sig_ds);
            (void)lsig.GetHash();
            (void)lsig.Get();
            (void)lsig.ToString();

            // Canonical valid key & signature must match eager decoding and preserve exact wire bytes
            const CBLSSecretKey valid_sk = MakeDeterministicBLSSecretKey(
                fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 512));
            const CBLSPublicKey valid_pk = valid_sk.GetPublicKey();
            const uint256 msg = ConsumeUInt256(fuzzed_data_provider);
            const CBLSSignature valid_sig = valid_sk.Sign(msg);

            const auto canon_pk = valid_pk.ToByteVector(scheme);
            DataStream canon_pk_in{canon_pk};
            CBLSLazyPublicKey canon_lpk;
            canon_lpk.Unserialize(canon_pk_in, scheme);
            assert(canon_lpk.Get() == valid_pk);
            DataStream canon_pk_out{};
            canon_lpk.Serialize(canon_pk_out, scheme);
            assert(MakeByteSpan(canon_pk_out) == MakeByteSpan(canon_pk));

            const auto canon_sig = valid_sig.ToByteVector(BLSScheme::Basic);
            DataStream canon_sig_in{canon_sig};
            CBLSLazySignature canon_lsig;
            canon_lsig.Unserialize(canon_sig_in);
            assert(canon_lsig.Get() == valid_sig);
            DataStream canon_sig_out{};
            canon_lsig.Serialize(canon_sig_out);
            assert(MakeByteSpan(canon_sig_out) == MakeByteSpan(canon_sig));
            break;
        }
        case 9: {
            // SubInsecure / MulInsecure algebraic identity: (sig1 + sig2) - sig2 == sig1
            const CBLSSecretKey sk1 = MakeSecretKey(fuzzed_data_provider);
            const CBLSSecretKey sk2 = MakeSecretKey(fuzzed_data_provider);
            const uint256 hash = ConsumeUInt256(fuzzed_data_provider);
            if (sk1.IsValid() && sk2.IsValid()) {
                const CBLSSignature s1 = sk1.Sign(hash);
                const CBLSSignature s2 = sk2.Sign(hash);
                CBLSSignature sum = s1;
                sum.AggregateInsecure(s2);
                sum.SubInsecure(s2);
                assert(sum == s1);
            }
            break;
        }
        case 10: {
            // Untrusted CBLSId + PublicKeyShare/Recover error paths
            const size_t n = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 4);
            std::vector<CBLSSignature> sigs;
            std::vector<CBLSId> ids;
            for (size_t i = 0; i < n; ++i) {
                sigs.push_back(MakeSignature(fuzzed_data_provider));
                ids.emplace_back(ConsumeUInt256(fuzzed_data_provider));
            }
            CBLSSignature recovered;
            (void)recovered.Recover(sigs, ids);
            break;
        }
        case 11: {
            // Scheme cross-decoding check (basic bytes parsed as legacy & vice versa)
            auto pk_bytes = fuzzed_data_provider.ConsumeBytes<uint8_t>(CBLSPublicKey::SerSize);
            pk_bytes.resize(CBLSPublicKey::SerSize);
            CBLSPublicKey pk_basic;
            CBLSPublicKey pk_legacy;
            pk_basic.SetBytes(pk_bytes, BLSScheme::Basic);
            pk_legacy.SetBytes(pk_bytes, BLSScheme::Legacy);
            if (pk_basic.IsValid()) {
                (void)pk_basic.ToByteVector(BLSScheme::Legacy);
            }
            if (pk_legacy.IsValid()) {
                (void)pk_legacy.ToByteVector(BLSScheme::Basic);
            }
            break;
        }
        }
    }
}

FUZZ_TARGET(bls_ies)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    if (fuzzed_data_provider.ConsumeBool()) {
        // Untrusted blob decryption (consume recipient key before remaining blob bytes)
        const CBLSSecretKey sk = fuzzed_data_provider.ConsumeBool()
                                     ? MakeDeterministicBLSSecretKey(
                                           fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 64))
                                     : MakeSecretKey(fuzzed_data_provider);
        DataStream ds{fuzzed_data_provider.ConsumeRemainingBytes<uint8_t>()};
        CBLSIESEncryptedBlob blob;
        try {
            ds >> blob;
        } catch (const std::ios_base::failure&) {
            return;
        }
        if (sk.IsValid()) {
            DataStream out{};
            (void)blob.Decrypt(0, sk, out);
        }
        return;
    }

    // Multi-recipient encrypt -> decrypt roundtrip
    const size_t count = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, 4);
    std::vector<CBLSSecretKey> sks;
    std::vector<std::vector<uint8_t>> plaintexts;
    std::vector<bool> encrypted_ok(count, false);
    CBLSIESMultiRecipientBlobs multi;
    multi.InitEncrypt(count);

    for (size_t i = 0; i < count; ++i) {
        const CBLSSecretKey sk = fuzzed_data_provider.ConsumeBool()
                                     ? MakeDeterministicBLSSecretKey(
                                           fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 64) + i * 67ULL)
                                     : MakeSecretKey(fuzzed_data_provider);
        auto pt = fuzzed_data_provider.ConsumeBytes<uint8_t>(fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 128));
        if (sk.IsValid()) {
            const bool ok = multi.Encrypt(i, sk.GetPublicKey(), pt);
            if (ok) {
                encrypted_ok[i] = true;
                std::vector<uint8_t> decrypted;
                assert(multi.Decrypt(i, sk, decrypted));
                assert(decrypted == pt);
            }
        }
        sks.push_back(sk);
        plaintexts.push_back(std::move(pt));
    }

    // Serialize -> deserialize -> verify every encrypted recipient decrypts to the exact plaintext
    DataStream ds{};
    ds << multi;
    CBLSIESMultiRecipientBlobs multi2;
    ds >> multi2;
    assert(multi2.blobs.size() == multi.blobs.size());
    for (size_t i = 0; i < count; ++i) {
        if (encrypted_ok[i]) {
            std::vector<uint8_t> decrypted;
            assert(multi2.Decrypt(i, sks[i], decrypted));
            assert(decrypted == plaintexts[i]);
        }
    }
}
