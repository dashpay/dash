// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/bls.h>

#include <bls/bls.h>
#include <bls/legacy.h>
#include <bls/scheme.h>
#include <blst.h>
#include <chain.h>
#include <consensus/params.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <deploymentstatus.h>
#include <span.h>
#include <sync.h>
#include <uint256.h>
#include <util/check.h>
#include <validation.h>

#include <algorithm>
#include <array>
#include <compare>
#include <stddef.h>
#include <utility>
#include <vector>

CBLSSecretKey SecretFromScalar(uint8_t scalar)
{
    std::vector<uint8_t> bytes(32, 0);
    bytes.back() = scalar;
    CBLSSecretKey sk;
    sk.SetBytes(bytes);
    Assert(sk.IsValid());
    return sk;
}

BLSScheme SchemeForNextBlock(const ChainstateManager& chainman)
{
    LOCK(::cs_main);
    return DeploymentActiveAfter(chainman.ActiveChain().Tip(), chainman.GetConsensus(), Consensus::DEPLOYMENT_V19)
               ? BLSScheme::Basic
               : BLSScheme::Legacy;
}

static blst_p2 PointOf(const CBLSSignature& sig)
{
    blst_p2_affine affine;
    Assert(blst_p2_uncompress(&affine, sig.ToBytes().data()) == BLST_SUCCESS);
    blst_p2 point;
    blst_p2_from_affine(&point, &affine);
    return point;
}

static CBLSSignature SignatureOf(const blst_p2& point)
{
    std::array<uint8_t, BLS_CURVE_SIG_SIZE> bytes;
    blst_p2_compress(bytes.data(), &point);
    return CBLSSignature{bytes};
}

CBLSSignature SignBLS(const CBLSSecretKey& sk, const uint256& hash, const BLSScheme scheme)
{
    if (scheme == BLSScheme::Basic || !sk.IsValid()) {
        return sk.Sign(hash);
    }
    // As CBLSSecretKey::Sign(), with the message mapped to a point the way the legacy scheme does
    blst_scalar scalar;
    blst_scalar_from_bendian(&scalar, sk.ToBytes().data());
    blst_p2 point;
    bls::ep2_map_legacy(&point, hash.begin(), hash.size());
    blst_p2 sig;
    blst_sign_pk_in_g1(&sig, &point, &scalar);
    return SignatureOf(sig);
}

CBLSSignature AggregateSecureBLS(Span<CBLSSignature> sigs, Span<CBLSPublicKey> pks, const uint256& hash,
                                 const BLSScheme scheme)
{
    if (scheme == BLSScheme::Basic || sigs.size() != pks.size() || sigs.empty()) {
        return CBLSSignature::AggregateSecure(sigs, pks, hash);
    }
    // Every signature is multiplied by a number derived from the encodings of all the keys, in their order.
    // The legacy scheme differs in that encoding.
    std::vector<std::pair<std::array<uint8_t, BLS_CURVE_PUBKEY_SIZE>, CBLSSignature>> signers;
    signers.reserve(sigs.size());
    for (size_t i = 0; i < sigs.size(); i++) {
        signers.emplace_back(pks[i].ToBytes(scheme), sigs[i]);
    }
    std::sort(signers.begin(), signers.end(), [](const auto& a, const auto& b) { return a.first < b.first; });

    CSHA256 hasher;
    for (const auto& [pk, _] : signers) {
        hasher.Write(pk.data(), pk.size());
    }
    std::array<uint8_t, 4 + CSHA256::OUTPUT_SIZE> preimage;
    hasher.Finalize(preimage.data() + 4);

    // As CBLSSignature::AggregateSecure(): the sum of the signatures, each times its number modulo the group order
    blst_p2 sum{};
    for (size_t i = 0; i < signers.size(); i++) {
        WriteBE32(preimage.data(), i);
        std::array<uint8_t, CSHA256::OUTPUT_SIZE> hash_i;
        CSHA256().Write(preimage.data(), preimage.size()).Finalize(hash_i.data());
        blst_scalar factor;
        blst_scalar_from_be_bytes(&factor, hash_i.data(), hash_i.size());

        const blst_p2 sig{PointOf(signers[i].second)};
        blst_p2 term;
        blst_p2_mult(&term, &sig, factor.b, 256);
        blst_p2_add_or_double(&sum, &sum, &term);
    }
    return SignatureOf(sum);
}
