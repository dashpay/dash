// Copyright (c) 2018-2024 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DASH_CRYPTO_BLS_IES_H
#define DASH_CRYPTO_BLS_IES_H

#include <bls/bls.h>
#include <bls/scheme.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <ios>
#include <type_traits>
#include <vector>

/**
 * All objects in this module working from assumption that basic scheme is
 * available on all masternodes. Serialization of public key for Encrypt and
 * Decrypt by bls_ies.h done using Basic Scheme.
 */
//! A decrypted object is read as one of the curve of the keys it was encrypted between: a secret
//! key share of a quorum is on the curve of the operator keys of its members.
template <typename Object>
void BLSIESReadObject(DataStream& ds, Object& obj, BLSCurve)
{
    ds >> obj;
}
inline void BLSIESReadObject(DataStream& ds, CBLSSecretKey& obj, BLSCurve curve)
{
    obj.Unserialize(ds, curve);
    // The cipher works on whole blocks of 16 bytes without padding of its own. A secret key of
    // BLS12-381 is two blocks, and what follows one is left alone as it always was. One of
    // BLS24-509 is 52 bytes and is followed by the 12 zero bytes that complete its fourth block.
    if (curve != BLSCurve::Bls24_509) return;
    if (ds.size() != 12 || std::any_of(ds.begin(), ds.end(), [](std::byte b) { return b != std::byte{0}; })) {
        throw std::ios_base::failure("padding of an encrypted BLS24-509 secret key that is not 12 zero bytes");
    }
    ds.clear();
}

template <typename Object>
void BLSIESWriteObject(DataStream& ds, const Object& obj, BLSCurve)
{
    ds << obj;
}
inline void BLSIESWriteObject(DataStream& ds, const CBLSSecretKey& obj, BLSCurve curve) { obj.Serialize(ds, curve); }

//! The bytes of an object as they are encrypted: zeros are added up to a whole number of blocks.
template <typename Object>
std::vector<unsigned char> BLSIESPaddedObject(const Object& obj, BLSCurve curve)
{
    DataStream ds{};
    BLSIESWriteObject(ds, obj, curve);
    std::vector<unsigned char> blob((ds.size() + 15) / 16 * 16, 0);
    std::copy(UCharCast(ds.data()), UCharCast(ds.data() + ds.size()), blob.begin());
    return blob;
}

class CBLSIESEncryptedBlob
{
public:
    //! The curve of the ephemeral key and of the recipient's. Not serialized: whoever holds the blob
    //! knows it and sets it before reading.
    BLSCurve curve{BLSCurve::Bls12_381};
    CBLSPublicKey ephemeralPubKey;
    uint256 ivSeed;
    std::vector<unsigned char> data;

    uint256 GetIV(size_t idx) const;

    SERIALIZE_METHODS(CBLSIESEncryptedBlob, obj)
    {
        READWRITE(BLSEncoded(const_cast<CBLSPublicKey&>(obj.ephemeralPubKey), BLSSchemeOf(obj.curve)), obj.ivSeed,
                  obj.data);
    }

    bool Decrypt(size_t idx, const CBLSSecretKey& secretKey, DataStream& decryptedDataRet) const;
    bool IsValid() const;
};

template <typename Object>
class CBLSIESEncryptedObject : public CBLSIESEncryptedBlob
{
public:
    CBLSIESEncryptedObject() = default;

    CBLSIESEncryptedObject(const CBLSPublicKey& ephemeralPubKeyIn, const uint256& ivSeedIn, const std::vector<unsigned char>& dataIn)
    {
        curve = ephemeralPubKeyIn.GetCurve();
        ephemeralPubKey = ephemeralPubKeyIn;
        ivSeed = ivSeedIn;
        data = dataIn;
    }

    bool Decrypt(size_t idx, const CBLSSecretKey& secretKey, Object& objRet) const
    {
        DataStream ds{};
        if (!CBLSIESEncryptedBlob::Decrypt(idx, secretKey, ds)) {
            return false;
        }
        try {
            BLSIESReadObject(ds, objRet, curve);
        } catch (const std::exception&) {
            return false;
        }
        return true;
    }
};

class CBLSIESMultiRecipientBlobs
{
public:
    using Blob = std::vector<unsigned char>;
    using BlobVector = std::vector<Blob>;

    //! As in CBLSIESEncryptedBlob
    BLSCurve curve{BLSCurve::Bls12_381};
    CBLSPublicKey ephemeralPubKey;
    uint256 ivSeed;
    BlobVector blobs;

    // Used while encrypting. Temporary and only in-memory
    CBLSSecretKey ephemeralSecretKey;
    std::vector<uint256> ivVector;

    void InitEncrypt(size_t count);
    bool Encrypt(size_t idx, const CBLSPublicKey& recipient, const Blob& blob);
    bool Decrypt(size_t idx, const CBLSSecretKey& sk, Blob& blobRet) const;

    SERIALIZE_METHODS(CBLSIESMultiRecipientBlobs, obj)
    {
        READWRITE(BLSEncoded(const_cast<CBLSPublicKey&>(obj.ephemeralPubKey), BLSSchemeOf(obj.curve)), obj.ivSeed,
                  obj.blobs);
    }
};

template <typename Object>
class CBLSIESMultiRecipientObjects : public CBLSIESMultiRecipientBlobs
{
public:
    bool Encrypt(size_t idx, const CBLSPublicKey& recipient, const Object& obj)
    {
        if constexpr (std::is_same_v<Object, CBLSSecretKey>) {
            if (!obj.EncodesAs(curve)) return false;
        }
        Blob blob{BLSIESPaddedObject(obj, curve)};
        const bool encrypted{CBLSIESMultiRecipientBlobs::Encrypt(idx, recipient, blob)};
        memory_cleanse(blob.data(), blob.size());
        return encrypted;
    }

    bool Decrypt(size_t idx, const CBLSSecretKey& sk, Object& objectRet) const
    {
        Blob blob;
        bool decrypted{CBLSIESMultiRecipientBlobs::Decrypt(idx, sk, blob)};
        if (decrypted) {
            try {
                DataStream ds{blob};
                BLSIESReadObject(ds, objectRet, curve);
            } catch (const std::exception&) {
                decrypted = false;
            }
        }
        if (!blob.empty()) memory_cleanse(blob.data(), blob.size());
        return decrypted;
    }

    CBLSIESEncryptedObject<Object> Get(const size_t idx)
    {
        CBLSIESEncryptedObject<Object> object{ephemeralPubKey, ivSeed, blobs[idx]};
        object.curve = curve;
        return object;
    }
};

#endif // DASH_CRYPTO_BLS_IES_H
