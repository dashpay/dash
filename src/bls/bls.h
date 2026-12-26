// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DASH_CRYPTO_BLS_H
#define DASH_CRYPTO_BLS_H

#include <bls/scheme.h>
#include <hash.h>
#include <prevector.h>
#include <random.h>
#include <serialize.h>
#include <span.h>
#include <support/allocators/secure.h>
#include <support/cleanse.h>
#include <uint256.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <blst.h>

#include <algorithm>
#include <array>
#include <ios>
#include <memory>
#include <mutex>
#include <stdint.h>
#include <string.h>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace bls24 {
class G1;
class G2;
} // namespace bls24

//! The number a secret key is, in locked memory that is wiped when it is released.
//! A key that was never set, or was moved from, holds none.
using CBLSSecretScalar = std::vector<blst_scalar, secure_allocator<blst_scalar>>;

//! The number a BLS24-509 secret key is, big-endian, in locked memory. Empty for any other key.
using CBLS24SecretScalar = std::vector<uint8_t, secure_allocator<uint8_t>>;

inline bool operator==(const blst_scalar& a, const blst_scalar& b) { return memcmp(a.b, b.b, sizeof(a.b)) == 0; }
inline bool operator==(const blst_p1& a, const blst_p1& b) { return blst_p1_is_equal(&a, &b); }
inline bool operator==(const blst_p2& a, const blst_p2& b) { return blst_p2_is_equal(&a, &b); }

//! Public keys and signatures are encoded under a scheme. Secret keys and ids are not.
template <typename Impl>
struct BLSHasScheme : std::true_type {};

template <>
struct BLSHasScheme<CBLSSecretScalar> : std::false_type {};

template <>
struct BLSHasScheme<uint256> : std::false_type {};

//! Stands in for the scheme argument of types that have no scheme, so that none can be passed.
struct BLSNoScheme {};

//! What the CBLS* objects hold, from and to bytes of the size of the object. Decoding returns false
//! if the bytes are no encoding. Of a point, the basic encoding is only that of a point of the
//! subgroup. The legacy one is that of any point, and of some values that are no point.
bool BLSDecode(blst_p1& out, Span<const uint8_t> bytes, BLSScheme scheme);
bool BLSDecode(blst_p2& out, Span<const uint8_t> bytes, BLSScheme scheme);
bool BLSDecode(CBLSSecretScalar& out, Span<const uint8_t> bytes, BLSNoScheme);
inline bool BLSDecode(uint256& out, Span<const uint8_t> bytes, BLSNoScheme)
{
    memcpy(out.begin(), bytes.data(), out.size());
    return true;
}
void BLSEncode(uint8_t* out, const blst_p1& in, BLSScheme scheme);
void BLSEncode(uint8_t* out, const blst_p2& in, BLSScheme scheme);
void BLSEncode(uint8_t* out, const CBLSSecretScalar& in, BLSNoScheme);
inline void BLSEncode(uint8_t* out, const uint256& in, BLSNoScheme) { memcpy(out, in.begin(), in.size()); }

// reversed BLS12-381
constexpr int BLS_CURVE_ID_SIZE{32};
constexpr int BLS_CURVE_SECKEY_SIZE{32};
constexpr int BLS_CURVE_PUBKEY_SIZE{48};
constexpr int BLS_CURVE_SIG_SIZE{96};

// BLS24-509, where a signature is the short object and a public key the long one
constexpr int BLS24_SECKEY_SIZE{52};
constexpr int BLS24_PUBKEY_SIZE{256};
constexpr int BLS24_SIG_SIZE{64};

/**
 * What an object holds when it is on BLS24-509, in place of the BLS12-381 form of the same role.
 * Points are shared and never changed in place, as a point of G2 takes 776 bytes. An id is a
 * number below either group order and has one form only.
 */
template <typename Impl>
struct BLS24Form {
    using type = std::monostate;
    static constexpr size_t SIZE{0};
};

template <>
struct BLS24Form<blst_p1> {
    using type = std::shared_ptr<const bls24::G2>;
    static constexpr size_t SIZE{BLS24_PUBKEY_SIZE};
};

template <>
struct BLS24Form<blst_p2> {
    using type = std::shared_ptr<const bls24::G1>;
    static constexpr size_t SIZE{BLS24_SIG_SIZE};
};

template <>
struct BLS24Form<CBLSSecretScalar> {
    using type = CBLS24SecretScalar;
    static constexpr size_t SIZE{BLS24_SECKEY_SIZE};
};

//! Decoding returns false, and leaves the object empty, for anything but the encoding of a point
//! of the subgroup other than infinity, or of a number above zero and below the group order.
bool BLS24Decode(std::shared_ptr<const bls24::G2>& out, Span<const uint8_t> bytes);
bool BLS24Decode(std::shared_ptr<const bls24::G1>& out, Span<const uint8_t> bytes);
bool BLS24Decode(CBLS24SecretScalar& out, Span<const uint8_t> bytes);
inline bool BLS24Decode(std::monostate&, Span<const uint8_t>) { return false; }
void BLS24Encode(uint8_t* out, const std::shared_ptr<const bls24::G2>& in);
void BLS24Encode(uint8_t* out, const std::shared_ptr<const bls24::G1>& in);
void BLS24Encode(uint8_t* out, const CBLS24SecretScalar& in);
inline void BLS24Encode(uint8_t*, const std::monostate&) {}
bool BLS24Equal(const std::shared_ptr<const bls24::G2>& a, const std::shared_ptr<const bls24::G2>& b);
bool BLS24Equal(const std::shared_ptr<const bls24::G1>& a, const std::shared_ptr<const bls24::G1>& b);
inline bool BLS24Equal(const CBLS24SecretScalar& a, const CBLS24SecretScalar& b) { return a == b; }
inline bool BLS24Equal(const std::monostate&, const std::monostate&) { return true; }
template <typename T>
bool BLS24IsSet(const std::shared_ptr<T>& form)
{
    return form != nullptr;
}
inline bool BLS24IsSet(const CBLS24SecretScalar& form) { return !form.empty(); }
inline bool BLS24IsSet(const std::monostate&) { return false; }

constexpr bool BLSIsBls24(BLSScheme scheme) { return scheme == BLSScheme::Bls24; }
constexpr bool BLSIsBls24(BLSCurve curve) { return curve == BLSCurve::Bls24_509; }
constexpr bool BLSIsBls24(BLSNoScheme) { return false; }
constexpr BLSScheme BLSNativeArg(BLSScheme, bool is_bls24) { return is_bls24 ? BLSScheme::Bls24 : BLSScheme::Basic; }
constexpr BLSCurve BLSNativeArg(BLSCurve, bool is_bls24)
{
    return is_bls24 ? BLSCurve::Bls24_509 : BLSCurve::Bls12_381;
}
constexpr BLSNoScheme BLSNativeArg(BLSNoScheme, bool) { return {}; }
//! A secret key is the same bytes under every scheme of its curve
inline bool BLSDecode(CBLSSecretScalar& out, Span<const uint8_t> bytes, BLSCurve)
{
    return BLSDecode(out, bytes, BLSNoScheme{});
}
inline void BLSEncode(uint8_t* out, const CBLSSecretScalar& in, BLSCurve) { BLSEncode(out, in, BLSNoScheme{}); }

class CBLSSignature;
class CBLSPublicKey;

//! The argument that selects an encoding: a scheme for public keys and signatures, a curve for
//! secret keys, nothing for ids.
template <typename Impl>
struct BLSSchemeArg {
    using type = BLSScheme;
};
template <>
struct BLSSchemeArg<CBLSSecretScalar> {
    using type = BLSCurve;
};
template <>
struct BLSSchemeArg<uint256> {
    using type = BLSNoScheme;
};

/**
 * A BLS object of one role: an id, a secret key, a public key or a signature.
 *
 * An object is on BLS12-381 unless it was decoded under BLSScheme::Bls24 (BLSCurve::Bls24_509 for
 * a secret key) or computed from objects that were. SerSize is the size on BLS12-381. An object
 * that is not set has no curve and is written as zeros of the size of the scheme asked for.
 */
template <typename ImplType, size_t _SerSize, typename C>
class CBLSWrapper
{
    friend class CBLSSecretKey;
    friend class CBLSPublicKey;
    friend class CBLSSignature;

protected:
    using Bls24Type = typename BLS24Form<ImplType>::type;

    ImplType impl{};
    //! Set iff the object is on BLS24-509, and then impl is not used
    Bls24Type bls24{};
    bool fValid{false};
    mutable uint256 cachedHash;

public:
    static constexpr size_t SerSize = _SerSize;
    static constexpr size_t Bls24SerSize = BLS24Form<ImplType>::SIZE;
    using SchemeArg = typename BLSSchemeArg<ImplType>::type;
    //! BLSScheme::Basic for keys and signatures, BLS12-381 for secret keys.
    static constexpr SchemeArg DEFAULT_SCHEME{};
    static_assert(BLSScheme{} == BLSScheme::Basic);
    static_assert(BLSCurve{} == BLSCurve::Bls12_381);

    static constexpr size_t SizeFor(SchemeArg scheme) { return BLSIsBls24(scheme) ? Bls24SerSize : SerSize; }

    explicit CBLSWrapper() = default;

    CBLSWrapper(const CBLSWrapper& ref) = default;
    CBLSWrapper& operator=(const CBLSWrapper& ref) = default;
    CBLSWrapper(CBLSWrapper&& ref) noexcept
    {
        std::swap(impl, ref.impl);
        std::swap(bls24, ref.bls24);
        std::swap(fValid, ref.fValid);
        std::swap(cachedHash, ref.cachedHash);
    }
    CBLSWrapper& operator=(CBLSWrapper&& ref) noexcept
    {
        std::swap(impl, ref.impl);
        std::swap(bls24, ref.bls24);
        std::swap(fValid, ref.fValid);
        std::swap(cachedHash, ref.cachedHash);
        return *this;
    }

    bool operator==(const C& r) const
    {
        if (fValid != r.fValid || IsBls24() != r.IsBls24()) return false;
        return IsBls24() ? BLS24Equal(bls24, r.bls24) : impl == r.impl;
    }
    bool operator!=(const C& r) const
    {
        return !((*this) == r);
    }
    bool operator<(const C& r) const
    {
        return GetHash() < r.GetHash();
    }

    bool IsValid() const
    {
        return fValid;
    }

    //! Whether the object is on BLS24-509. An object that is not set is on no curve.
    bool IsBls24() const { return BLS24IsSet(bls24); }

    //! The scheme or curve the object is encoded under where none is named
    SchemeArg NativeScheme() const { return BLSNativeArg(SchemeArg{}, IsBls24()); }

    void Reset()
    {
        *(static_cast<C*>(this)) = C();
    }

    void SetBytes(Span<const uint8_t> vecBytes, SchemeArg scheme = DEFAULT_SCHEME)
    {
        bool ok{false};
        if (vecBytes.size() == SizeFor(scheme) && !std::ranges::all_of(vecBytes, [](uint8_t c) { return c == 0; })) {
            if (BLSIsBls24(scheme)) {
                Bls24Type decoded{};
                if (BLS24Decode(decoded, vecBytes)) {
                    Reset();
                    bls24 = std::move(decoded);
                    ok = true;
                }
            } else {
                bls24 = Bls24Type{};
                ok = BLSDecode(impl, vecBytes, scheme) && !(impl == ImplType());
            }
        }
        if (ok) {
            fValid = true;
        } else {
            Reset();
        }
        cachedHash.SetNull();
    }

    //! Whether the object can be written under the scheme: one that is set has an encoding on its
    //! own curve only. To ask for the other is a mistake of the caller, which would otherwise
    //! write an object that is set as one that is not.
    [[nodiscard]] bool EncodesAs(SchemeArg scheme) const { return !fValid || IsBls24() == BLSIsBls24(scheme); }

    //! The encoding under the scheme: of its size, and zeros for an object that is not set. One
    //! on the other curve has no encoding under the scheme: see EncodesAs().
    std::vector<uint8_t> ToByteVector(SchemeArg scheme) const
    {
        std::vector<uint8_t> ret(SizeFor(scheme), 0);
        if (Assume(EncodesAs(scheme)) && fValid) {
            if (IsBls24()) {
                BLS24Encode(ret.data(), bls24);
            } else {
                BLSEncode(ret.data(), impl, scheme);
            }
        }
        return ret;
    }
    std::vector<uint8_t> ToByteVector() const { return ToByteVector(NativeScheme()); }

    //! The encoding of an object on BLS12-381, of the size of that curve. An object on BLS24-509
    //! has none of that size: ToByteVector() gives its own, and to ask for this one is a mistake
    //! of the caller.
    std::array<uint8_t, SerSize> ToBytes(SchemeArg scheme = DEFAULT_SCHEME) const
    {
        std::array<uint8_t, SerSize> ret{};
        if (Assume(!BLSIsBls24(scheme) && EncodesAs(scheme)) && fValid) BLSEncode(ret.data(), impl, scheme);
        return ret;
    }

    const uint256& GetHash() const
    {
        if (cachedHash.IsNull()) {
            cachedHash = ::SerializeHash(*this);
        }
        return cachedHash;
    }

    bool SetHexStr(const std::string& str, SchemeArg scheme = DEFAULT_SCHEME)
    {
        if (!IsHex(str)) {
            Reset();
            return false;
        }
        auto b = ParseHex(str);
        if (b.size() != SizeFor(scheme)) {
            Reset();
            return false;
        }
        SetBytes(b, scheme);
        return IsValid();
    }

    inline void Serialize(SizeComputer& s) const { s.seek(SizeFor(NativeScheme())); }

    template <typename Stream>
    inline void Serialize(Stream& s, SchemeArg scheme) const
    {
        if (BLSIsBls24(scheme)) {
            auto bytes{ToByteVector(scheme)};
            s.write(AsBytes(Span{bytes}));
            CleanseIfSecret(bytes);
        } else {
            const auto bytes{ToBytes(scheme)};
            s.write(AsBytes(Span{bytes.data(), SerSize}));
        }
    }

    //! Under the scheme of the object's own curve. One that is not set is written as on BLS12-381.
    template <typename Stream>
    inline void Serialize(Stream& s) const
    {
        Serialize(s, NativeScheme());
    }

    template <typename Stream>
    inline void Unserialize(Stream& s, SchemeArg scheme = DEFAULT_SCHEME)
    {
        std::array<uint8_t, std::max(SerSize, Bls24SerSize)> buffer{};
        const Span<uint8_t> vecBytes{buffer.data(), SizeFor(scheme)};
        s.read(AsWritableBytes(vecBytes));
        const bool read{SetBytesOf(vecBytes, scheme)};
        if (BLSIsBls24(scheme)) CleanseIfSecret(buffer);
        if (!read) throw std::ios_base::failure("malleable BLS object");
    }

    inline bool CheckMalleable(Span<const uint8_t> vecBytes, const SchemeArg scheme) const
    {
        // Whether the bytes are what the object is encoded as: any other bytes that decode to the
        // same object would make it malleable.
        if (BLSIsBls24(scheme)) {
            auto bytes{ToByteVector(scheme)};
            const bool same{vecBytes.size() == bytes.size() && memcmp(vecBytes.data(), bytes.data(), bytes.size()) == 0};
            CleanseIfSecret(bytes);
            return same;
        }
        const auto bytes{ToBytes(scheme)};
        return vecBytes.size() == SerSize && memcmp(vecBytes.data(), bytes.data(), SerSize) == 0;
    }

    inline std::string ToString(SchemeArg scheme) const { return HexStr(ToByteVector(scheme)); }
    inline std::string ToString() const { return ToString(NativeScheme()); }

private:
    //! The bytes of a secret key of BLS24-509 are not left in memory that is freed or reused
    static void CleanseIfSecret(Span<uint8_t> bytes)
    {
        if constexpr (std::is_same_v<ImplType, CBLSSecretScalar>) memory_cleanse(bytes.data(), bytes.size());
    }

    //! Unserialize() without the read: false for bytes that are no encoding, which the read refuses
    bool SetBytesOf(Span<const uint8_t> vecBytes, SchemeArg scheme)
    {
        SetBytes(vecBytes, scheme);
        if (CheckMalleable(vecBytes, scheme)) return true;
        if constexpr (BLSHasScheme<ImplType>::value) {
            if (!BLSIsBls24(scheme)) {
                // The bytes may be a valid encoding under the other scheme. Such an object is not kept:
                // it reads as invalid instead of failing the whole deserialization.
                const BLSScheme opposite{scheme == BLSScheme::Legacy ? BLSScheme::Basic : BLSScheme::Legacy};
                SetBytes(vecBytes, opposite);
                if (CheckMalleable(vecBytes, opposite)) {
                    Reset();
                    return true;
                }
            }
        }
        Reset();
        return false;
    }
};

class CBLSId : public CBLSWrapper<uint256, BLS_CURVE_ID_SIZE, CBLSId>
{
public:
    using CBLSWrapper::operator=;
    using CBLSWrapper::operator==;
    using CBLSWrapper::operator!=;
    using CBLSWrapper::CBLSWrapper;

    CBLSId() = default;
    explicit CBLSId(const uint256& nHash);
};

//! A non-dependent requires-expression turns a bad conversion into a hard error, so the
//! negative checks are instantiated through a template.
template <typename T>
constexpr bool BLSToBytesTakesScheme = requires(T& obj) { obj.ToBytes(BLSScheme::Basic); };
template <typename T>
constexpr bool BLSSetBytesTakesScheme = requires(T& obj, Span<const uint8_t> bytes) {
    obj.SetBytes(bytes, BLSScheme::Legacy);
};

static_assert(!BLSToBytesTakesScheme<CBLSId>);

//! CBLSSecretKey is invariant to BLS scheme for Creation / Serialization / Deserialization
class CBLSSecretKey : public CBLSWrapper<CBLSSecretScalar, BLS_CURVE_SECKEY_SIZE, CBLSSecretKey>
{
public:
    using CBLSWrapper::operator=;
    using CBLSWrapper::operator==;
    using CBLSWrapper::operator!=;
    using CBLSWrapper::CBLSWrapper;

    CBLSSecretKey() = default;
    explicit CBLSSecretKey(Span<const unsigned char> vecBytes, BLSCurve curve = BLSCurve::Bls12_381)
    {
        SetBytes(vecBytes, curve);
    }
    CBLSSecretKey(const CBLSSecretKey&) = default;
    CBLSSecretKey(CBLSSecretKey&&) noexcept = default;
    //! Assigning releases the memory of the key held before, which wipes it.
    CBLSSecretKey& operator=(const CBLSSecretKey& other) { return *this = CBLSSecretKey(other); }
    CBLSSecretKey& operator=(CBLSSecretKey&&) noexcept = default;

    void AggregateInsecure(const CBLSSecretKey& o);
    static CBLSSecretKey AggregateInsecure(Span<CBLSSecretKey> sks);

#ifndef BUILD_BITCOIN_INTERNAL
    //! MakeNewKey() is invariant to BLS scheme
    void MakeNewKey(BLSCurve curve = BLSCurve::Bls12_381);
#endif
    //! SecretKeyShare() is invariant to BLS scheme
    bool SecretKeyShare(Span<CBLSSecretKey> msk, const CBLSId& id);

    //! GetPublicKey() is invariant to BLS scheme
    [[nodiscard]] CBLSPublicKey GetPublicKey() const;
    [[nodiscard]] CBLSSignature Sign(const uint256& hash) const;

    [[nodiscard]] BLSCurve GetCurve() const { return NativeScheme(); }
};

static_assert(!BLSSetBytesTakesScheme<CBLSSecretKey>);

using BLSVerificationVectorPtr = std::shared_ptr<std::vector<CBLSPublicKey>>;

class CBLSPublicKey : public CBLSWrapper<blst_p1, BLS_CURVE_PUBKEY_SIZE, CBLSPublicKey>
{
    friend class CBLSSecretKey;
    friend class CBLSSignature;

public:
    using CBLSWrapper::operator=;
    using CBLSWrapper::operator==;
    using CBLSWrapper::operator!=;
    using CBLSWrapper::CBLSWrapper;

    CBLSPublicKey() = default;

    void AggregateInsecure(const CBLSPublicKey& o);
    static CBLSPublicKey AggregateInsecure(Span<CBLSPublicKey> pks);

    bool PublicKeyShare(Span<CBLSPublicKey> mpk, const CBLSId& id);
#ifndef BUILD_BITCOIN_INTERNAL
    //! Whether the public key of every secret key share is the PublicKeyShare() of its verification vector for id.
    //! All of them are checked at once, which takes less time than one by one: each share and its vector are weighted
    //! by a secret random number, so that errors in several of them can't cancel out. Says only whether all of them
    //! are right. Only for verification vectors whose points are in the subgroup.
    [[nodiscard]] static bool VerifyKeyShares(Span<const BLSVerificationVectorPtr> vvecs,
                                              Span<const CBLSSecretKey> skShares, const CBLSId& id);
#endif
    bool DHKeyExchange(const CBLSSecretKey& sk, const CBLSPublicKey& pk);

    [[nodiscard]] BLSCurve GetCurve() const { return BLSCurveOf(NativeScheme()); }

private:
#ifndef BUILD_BITCOIN_INTERNAL
    //! VerifyKeyShares() for shares and vectors on BLS24-509, each vector of `threshold` coefficients
    [[nodiscard]] static bool VerifyKeySharesBls24(Span<const BLSVerificationVectorPtr> vvecs,
                                                   Span<const CBLSSecretKey> skShares, const CBLSId& id, size_t threshold);
#endif
};

//! A BLS object together with the encoding it has in the structure that owns it.
template <typename T>
struct BLSEncoded {
    T& obj;
    BLSScheme scheme;

    BLSEncoded(T& obj, BLSScheme scheme) :
        obj(obj),
        scheme(scheme)
    {
    }

    template <typename Stream>
    inline void Serialize(Stream& s) const
    {
        obj.Serialize(s, scheme);
    }
    template <typename Stream>
    inline void Unserialize(Stream& s)
    {
        obj.Unserialize(s, scheme);
    }

    [[nodiscard]] uint256 GetHash() const { return obj.GetHash(scheme); }
    [[nodiscard]] std::string ToString() const { return obj.ToString(scheme); }
};

//! The size of the weights of a batch
constexpr size_t BLS_BATCH_WEIGHT_BYTES{16};

//! A secret random nonzero scalar of BLS_BATCH_WEIGHT_BYTES bytes, so well below the group order. Weighting each item
//! of a batch by one makes errors in several items unable to cancel out in an aggregate.
inline CBLSSecretKey MakeBatchVerificationWeight(FastRandomContext& rng)
{
    std::array<uint8_t, BLS_CURVE_SECKEY_SIZE> bytes{};
    do {
        const uint256 rand{rng.rand256()};
        std::copy(rand.begin(), rand.begin() + BLS_BATCH_WEIGHT_BYTES, bytes.end() - BLS_BATCH_WEIGHT_BYTES);
    } while (std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; }));
    return CBLSSecretKey{bytes};
}

//! A secret key together with the curve it is on in the structure that owns it, for a reader that takes no argument
struct BLSKeyOnCurve {
    CBLSSecretKey& key;
    BLSCurve curve;

    template <typename Stream>
    inline void Serialize(Stream& s) const
    {
        key.Serialize(s, curve);
    }
    template <typename Stream>
    inline void Unserialize(Stream& s)
    {
        key.Unserialize(s, curve);
    }
};

class CBLSSignature : public CBLSWrapper<blst_p2, BLS_CURVE_SIG_SIZE, CBLSSignature>
{
    friend class CBLSSecretKey;

public:
    using CBLSWrapper::operator==;
    using CBLSWrapper::operator!=;
    using CBLSWrapper::CBLSWrapper;

    CBLSSignature() = default;
    explicit CBLSSignature(Span<const unsigned char> bytes, BLSScheme scheme = BLSScheme::Basic)
    {
        SetBytes(bytes, scheme);
    }
    CBLSSignature(const CBLSSignature&) = default;
    CBLSSignature& operator=(const CBLSSignature&) = default;

    void AggregateInsecure(const CBLSSignature& o);
    static CBLSSignature AggregateInsecure(Span<CBLSSignature> sigs);
    //! Of BLS12-381 alone: BLS24-509 has no aggregate with factors, and this returns no signature for it
    //! (VerifyAggregatedOfPossessedKeys)
    static CBLSSignature AggregateSecure(Span<CBLSSignature> sigs, Span<CBLSPublicKey> pks, const uint256& hash);

    void SubInsecure(const CBLSSignature& o);
    //! Under the scheme of the operands' curve, the basic one on BLS12-381
    [[nodiscard]] bool VerifyInsecure(const CBLSPublicKey& pubKey, const uint256& hash) const;
    //! False where the scheme is not of the operands' curve
    [[nodiscard]] bool VerifyInsecure(const CBLSPublicKey& pubKey, const uint256& hash, BLSScheme scheme) const;
    [[nodiscard]] bool VerifyInsecureAggregated(Span<CBLSPublicKey> pubKeys, Span<uint256> hashes) const;
#ifndef BUILD_BITCOIN_INTERNAL
    /**
     * Batch-verify (sig_i, pubKey_i, hash_i) triples using fresh 128-bit random nonzero weights
     * sampled from rng. Groups pairings by whichever of pubKey or hash has fewer distinct entries
     * and uses Pippenger multi-scalar multiplication so same-quorum batches (e.g. InstantSend
     * locks and recovered signatures) need only one pairing term per distinct quorum public key.
     * Insecure against rogue public keys; callers must only pass trusted/quorum keys (or distinct
     * message hashes).
     */
    [[nodiscard]] static bool VerifyInsecureBatch(Span<const CBLSSignature* const> sigs,
                                                  Span<const CBLSPublicKey* const> pubKeys,
                                                  Span<const uint256* const> hashes,
                                                  FastRandomContext& rng);
#endif

    [[nodiscard]] bool VerifySecureAggregated(Span<CBLSPublicKey> pks, const uint256& hash,
                                              BLSScheme scheme = BLSScheme::Basic) const;
    //! Whether this is the sum of the signatures of one message under each of these keys of BLS24-509, which
    //! AggregateInsecure() makes: one check against the sum of the keys, whatever their number. It proves that
    //! every key signed only where each key is known to be possessed by whoever registered it, which a proof of
    //! possession says: a key that can be chosen freely can be the negation of the others' sum.
    //! A key given twice counts twice. False for keys or a signature of BLS12-381, whose keys come with no proof.
    [[nodiscard]] bool VerifyAggregatedOfPossessedKeys(Span<CBLSPublicKey> pks, const uint256& hash) const;

    bool Recover(Span<CBLSSignature> sigs, Span<CBLSId> ids);

    [[nodiscard]] BLSCurve GetCurve() const { return BLSCurveOf(NativeScheme()); }
};

/**
 * Holds a BLS object as its serialized bytes and decodes it on first use.
 *
 * The object has no scheme of its own. The bytes it was read from are kept together with the scheme
 * they were read under so that decoding can be deferred, and writing it back under that same scheme
 * needs no decoding at all. Anything that depends on an encoding names the scheme.
 */
template <typename BLSObject>
class CBLSLazyWrapper
{
private:
    mutable std::mutex mutex;

    // The encoding of the object under bufScheme, meaningful when bufValid is set. It is of the
    // size of that scheme, and kept in place for a size of BLS12-381.
    using Buffer = prevector<BLSObject::SerSize, uint8_t>;
    mutable Buffer vecBytes;
    mutable bool bufValid{false};
    mutable BLSScheme bufScheme{BLSScheme::Basic};

    mutable BLSObject obj;
    mutable bool objInitialized{false};

    // Hash of vecBytes, null until computed
    mutable uint256 hash;

    const BLSObject& DecodeLocked() const
    {
        static const BLSObject invalidObj;
        if (!bufValid && !objInitialized) {
            return invalidObj;
        }
        if (!objInitialized) {
            obj.SetBytes(vecBytes, bufScheme);
            if (!obj.IsValid() || !obj.CheckMalleable(vecBytes, bufScheme)) {
                bufValid = false;
                return invalidObj;
            }
            objInitialized = true;
        }
        return obj;
    }

    Buffer EncodeLocked(const BLSScheme scheme) const
    {
        if (bufValid && bufScheme == scheme) {
            return vecBytes;
        }
        const auto encoded{DecodeLocked().ToByteVector(scheme)};
        const Buffer bytes(encoded.begin(), encoded.end());
        // An object asked for under a scheme of the other curve has no encoding there (a mistake of the caller,
        // which ToByteVector() reports): what it gives is not kept as the object's encoding
        if (objInitialized && !bufValid && BLSIsBls24(scheme) == BLSIsBls24(obj.NativeScheme())) {
            vecBytes = bytes;
            bufValid = true;
            bufScheme = scheme;
            hash.SetNull();
        }
        return bytes;
    }

    //! The scheme of the object's curve: of the bytes it was read from where it was read, of the object where it was
    //! set, and of BLS12-381 for an object that is not set, whatever it held before
    BLSScheme NativeSchemeLocked() const
    {
        if (objInitialized && obj.IsValid()) return obj.NativeScheme();
        if (bufValid) return BLSSchemeOf(BLSCurveOf(bufScheme));
        return BLSScheme::Basic;
    }

protected:
    template <typename Stream>
    void SerializeAs(Stream& s, const BLSScheme scheme) const
    {
        std::unique_lock<std::mutex> l(mutex);
        s.write(MakeByteSpan(EncodeLocked(scheme)));
    }

    template <typename Stream>
    void SerializeNative(Stream& s) const
    {
        std::unique_lock<std::mutex> l(mutex);
        s.write(MakeByteSpan(EncodeLocked(NativeSchemeLocked())));
    }

    template <typename Stream>
    void UnserializeAs(Stream& s, const BLSScheme scheme)
    {
        std::unique_lock<std::mutex> l(mutex);
        // A read that fails leaves the object as it was
        Buffer bytes(BLSObject::SizeFor(scheme));
        s.read(AsWritableBytes(Span{bytes.data(), bytes.size()}));
        vecBytes = std::move(bytes);
        bufValid = std::any_of(vecBytes.begin(), vecBytes.end(), [](uint8_t c) { return c != 0; });
        bufScheme = scheme;
        objInitialized = false;
        hash.SetNull();
    }

    uint256 GetHashAs(const BLSScheme scheme) const
    {
        std::unique_lock<std::mutex> l(mutex);
        return GetHashLocked(scheme);
    }

    uint256 GetHashNative() const
    {
        std::unique_lock<std::mutex> l(mutex);
        return GetHashLocked(NativeSchemeLocked());
    }

private:
    uint256 GetHashLocked(const BLSScheme scheme) const
    {
        const auto bytes{EncodeLocked(scheme)};
        const bool cacheable{bufValid && bufScheme == scheme};
        if (cacheable && !hash.IsNull()) {
            return hash;
        }
        HashWriter ss{};
        ss.write(MakeByteSpan(bytes));
        const uint256 ret{ss.GetHash()};
        if (cacheable) {
            hash = ret;
        }
        return ret;
    }

public:
    CBLSLazyWrapper() = default;

    explicit CBLSLazyWrapper(const CBLSLazyWrapper& r)
    {
        *this = r;
    }

    CBLSLazyWrapper& operator=(const CBLSLazyWrapper& r)
    {
        std::unique_lock<std::mutex> l(r.mutex);
        bufValid = r.bufValid;
        bufScheme = r.bufScheme;
        if (r.bufValid) {
            vecBytes = r.vecBytes;
        } else {
            vecBytes.clear();
        }
        objInitialized = r.objInitialized;
        if (r.objInitialized) {
            obj = r.obj;
        } else {
            obj.Reset();
        }
        hash = r.hash;
        return *this;
    }

    //! The scheme the object is written under where none is named: that of its curve
    BLSScheme NativeScheme() const
    {
        std::unique_lock<std::mutex> l(mutex);
        return NativeSchemeLocked();
    }

    void Set(const BLSObject& _obj)
    {
        std::unique_lock<std::mutex> l(mutex);
        bufValid = false;
        objInitialized = true;
        obj = _obj;
        hash.SetNull();
    }

    const BLSObject& Get() const
    {
        std::unique_lock<std::mutex> l(mutex);
        return DecodeLocked();
    }

    bool operator==(const CBLSLazyWrapper& r) const
    {
        if (&r == this) return true;
        {
            std::scoped_lock lock(mutex, r.mutex);
            // If neither bufValid or objInitialized are set, then the object is the default object.
            const bool is_default{!bufValid && !objInitialized};
            const bool r_is_default{!r.bufValid && !r.objInitialized};
            // If both are default; they are equal.
            if (is_default && r_is_default) return true;
            // If one is default and the other isn't, we are not equal
            if (is_default != r_is_default) return false;

            if (bufValid && r.bufValid && bufScheme == r.bufScheme) {
                return vecBytes == r.vecBytes;
            }
            if (objInitialized && r.objInitialized) {
                return obj == r.obj;
            }
        }
        return Get() == r.Get();
    }

    bool operator!=(const CBLSLazyWrapper& r) const
    {
        return !(*this == r);
    }
};

//! A signature is written under the scheme of its curve where none is named, and read as one of
//! BLS12-381. A structure that may hold a signature of BLS24-509 names the scheme when it reads.
class CBLSLazySignature : public CBLSLazyWrapper<CBLSSignature>
{
public:
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        CBLSLazyWrapper::SerializeNative(s);
    }

    template <typename Stream>
    void Serialize(Stream& s, const BLSScheme scheme) const
    {
        CBLSLazyWrapper::SerializeAs(s, scheme);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        CBLSLazyWrapper::UnserializeAs(s, BLSScheme::Basic);
    }

    template <typename Stream>
    void Unserialize(Stream& s, const BLSScheme scheme)
    {
        CBLSLazyWrapper::UnserializeAs(s, scheme);
    }

    uint256 GetHash() const { return CBLSLazyWrapper::GetHashNative(); }

    std::string ToString() const { return CBLSLazyWrapper::Get().ToString(); }
};

//! A public key is encoded under the scheme its owner's version selects, so every encoding names one.
class CBLSLazyPublicKey : public CBLSLazyWrapper<CBLSPublicKey>
{
public:
    template <typename Stream>
    void Serialize(Stream& s, const BLSScheme scheme) const
    {
        CBLSLazyWrapper::SerializeAs(s, scheme);
    }

    template <typename Stream>
    void Unserialize(Stream& s, const BLSScheme scheme)
    {
        CBLSLazyWrapper::UnserializeAs(s, scheme);
    }

    uint256 GetHash(const BLSScheme scheme) const { return CBLSLazyWrapper::GetHashAs(scheme); }

    std::string ToString(const BLSScheme scheme) const { return CBLSLazyWrapper::Get().ToString(scheme); }
};

#endif // DASH_CRYPTO_BLS_H
