// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DASH_CRYPTO_BLS_BLS24_H
#define DASH_CRYPTO_BLS_BLS24_H

#include <bls/bls.h>
#include <span.h>
#include <support/allocators/secure.h>

#include <blst24.h>

#include <memory>
#include <stdint.h>
#include <type_traits>
#include <vector>

class FastRandomContext;
class uint256;

/**
 * Keys and signatures on BLS24-509. They have the operations of their BLS12-381 counterparts (bls/bls.h), so that
 * code written for a curve as its parameter works with either, but nothing converts between the two.
 *
 * Here a signature is the short object and a public key the long one. There is one encoding, and so no BLSScheme.
 */

constexpr int BLS24_SECKEY_SIZE{BLST24_SCALAR_BYTES};
constexpr int BLS24_PUBKEY_SIZE{BLST24_P2_COMPRESSED};
constexpr int BLS24_SIG_SIZE{BLST24_P1_COMPRESSED};

//! The number a secret key is, big-endian, in locked memory that is wiped when it is released.
//! A key that was never set, or was moved from, holds none.
using CBLS24SecretScalar = std::vector<uint8_t, secure_allocator<uint8_t>>;

inline bool operator==(const blst24_p1& a, const blst24_p1& b) { return blst24_p1_is_equal(&a, &b); }
inline bool operator==(const blst24_p2& a, const blst24_p2& b) { return blst24_p2_is_equal(&a, &b); }

template <>
struct BLSHasScheme<blst24_p1> : std::false_type {};
template <>
struct BLSHasScheme<blst24_p2> : std::false_type {};
template <>
struct BLSHasScheme<CBLS24SecretScalar> : std::false_type {};

template <>
inline constexpr bool BLS_WIPES_BYTES<CBLS24SecretScalar>{true};

//! A point decodes from nothing but its encoding, and only if it is in the group of prime order. The wrapper refuses the
//! point at infinity, which is what an object that is not set holds. A secret key decodes from a number above zero and
//! below the group order.
bool BLSDecode(blst24_p1& out, Span<const uint8_t> bytes, BLSNoScheme);
bool BLSDecode(blst24_p2& out, Span<const uint8_t> bytes, BLSNoScheme);
bool BLSDecode(CBLS24SecretScalar& out, Span<const uint8_t> bytes, BLSNoScheme);
void BLSEncode(uint8_t* out, const blst24_p1& in, BLSNoScheme);
void BLSEncode(uint8_t* out, const blst24_p2& in, BLSNoScheme);
void BLSEncode(uint8_t* out, const CBLS24SecretScalar& in, BLSNoScheme);

class CBLS24PublicKey;
class CBLS24Signature;
struct BLS24_509;

class CBLS24SecretKey : public CBLSWrapper<CBLS24SecretScalar, BLS24_SECKEY_SIZE, CBLS24SecretKey>
{
    friend class CBLS24PublicKey;

public:
    using Curve = BLS24_509;

    CBLS24SecretKey() = default;
    explicit CBLS24SecretKey(Span<const unsigned char> bytes) { SetBytes(bytes); }
    CBLS24SecretKey(const CBLS24SecretKey&) = default;
    CBLS24SecretKey(CBLS24SecretKey&&) noexcept = default;
    //! Assigning releases the memory of the key held before, which wipes it.
    CBLS24SecretKey& operator=(const CBLS24SecretKey& other) { return *this = CBLS24SecretKey(other); }
    CBLS24SecretKey& operator=(CBLS24SecretKey&&) noexcept = default;

    void AggregateInsecure(const CBLS24SecretKey& o);
    static CBLS24SecretKey AggregateInsecure(Span<CBLS24SecretKey> sks);

#ifndef BUILD_BITCOIN_INTERNAL
    void MakeNewKey();
#endif
    //! False for the id zero, whose share would be the secret itself
    bool SecretKeyShare(Span<CBLS24SecretKey> msk, const CBLSId& id);

    [[nodiscard]] CBLS24PublicKey GetPublicKey() const;
    [[nodiscard]] CBLS24Signature Sign(const uint256& hash) const;
};

using BLS24VerificationVectorPtr = std::shared_ptr<std::vector<CBLS24PublicKey>>;

class CBLS24PublicKey : public CBLSWrapper<blst24_p2, BLS24_PUBKEY_SIZE, CBLS24PublicKey>
{
    friend class CBLS24SecretKey;
    friend class CBLS24Signature;

public:
    CBLS24PublicKey() = default;

    void AggregateInsecure(const CBLS24PublicKey& o);
    static CBLS24PublicKey AggregateInsecure(Span<CBLS24PublicKey> pks);

    //! False for the id zero, whose share would be the quorum key
    bool PublicKeyShare(Span<CBLS24PublicKey> mpk, const CBLSId& id);
#ifndef BUILD_BITCOIN_INTERNAL
    //! As CBLSPublicKey::VerifyKeyShares()
    [[nodiscard]] static bool VerifyKeyShares(Span<const BLS24VerificationVectorPtr> vvecs,
                                              Span<const CBLS24SecretKey> skShares, const CBLSId& id);
#endif
    bool DHKeyExchange(const CBLS24SecretKey& sk, const CBLS24PublicKey& pk);
};

/**
 * There is no counterpart of CBLSSignature::AggregateSecure(). Signatures of one message are summed by
 * AggregateInsecure() and checked by VerifyAggregatedOfPossessedKeys().
 */
class CBLS24Signature : public CBLSWrapper<blst24_p1, BLS24_SIG_SIZE, CBLS24Signature>
{
    friend class CBLS24SecretKey;

public:
    CBLS24Signature() = default;
    explicit CBLS24Signature(Span<const unsigned char> bytes) { SetBytes(bytes); }

    void AggregateInsecure(const CBLS24Signature& o);
    static CBLS24Signature AggregateInsecure(Span<CBLS24Signature> sigs);

    void SubInsecure(const CBLS24Signature& o);
    [[nodiscard]] bool VerifyInsecure(const CBLS24PublicKey& pubKey, const uint256& hash) const;
    [[nodiscard]] bool VerifyInsecureAggregated(Span<CBLS24PublicKey> pubKeys, Span<uint256> hashes) const;
#ifndef BUILD_BITCOIN_INTERNAL
    //! As CBLSSignature::VerifyInsecureBatch(), with one pairing for each distinct hash
    [[nodiscard]] static bool VerifyInsecureBatch(Span<const CBLS24Signature* const> sigs,
                                                  Span<const CBLS24PublicKey* const> pubKeys,
                                                  Span<const uint256* const> hashes, FastRandomContext& rng);
#endif
    //! Whether this is the sum of the signatures of one message under each of these keys: one check against the sum of
    //! the keys, whatever their number. It proves that every key signed only where each key is known to be possessed by
    //! whoever registered it, which a proof of possession says: a key that can be chosen freely can be the negation of
    //! the others' sum. A key given twice counts twice.
    [[nodiscard]] bool VerifyAggregatedOfPossessedKeys(Span<CBLS24PublicKey> pks, const uint256& hash) const;

    bool Recover(Span<CBLS24Signature> sigs, Span<CBLSId> ids);
};

//! The types of BLS24-509, as the parameter of the code that is the same for every curve (see BLS12_381)
struct BLS24_509 {
    using SecretKey = CBLS24SecretKey;
    using PublicKey = CBLS24PublicKey;
    using Signature = CBLS24Signature;
    using VerificationVectorPtr = BLS24VerificationVectorPtr;
};

class CBLS24LazySignature : public BLSLazySignature<CBLS24Signature>
{
};

#endif // DASH_CRYPTO_BLS_BLS24_H
