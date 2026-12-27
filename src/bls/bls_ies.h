// Copyright (c) 2018-2024 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DASH_CRYPTO_BLS_IES_H
#define DASH_CRYPTO_BLS_IES_H

#include <bls/bls.h>
#include <crypto/aes.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <ios>
#include <vector>

//! The cipher works on whole blocks and pads nothing itself: the zero bytes that complete the last block of an object
template <typename Object>
constexpr size_t BLSIESPadding{(AES_BLOCKSIZE - Object::SerSize % AES_BLOCKSIZE) % AES_BLOCKSIZE};

//! Whatever follows an object of whole blocks is left alone. The padding of any other object is all that may follow it.
template <typename Object>
void BLSIESReadObject(DataStream& ds, Object& obj)
{
    ds >> obj;
    if constexpr (BLSIESPadding<Object> != 0) {
        if (ds.size() != BLSIESPadding<Object> || std::any_of(ds.begin(), ds.end(), [](std::byte b) { return b != std::byte{0}; })) {
            throw std::ios_base::failure("malformed padding of an encrypted object");
        }
    }
}

/**
 * All objects in this module working from assumption that basic scheme is
 * available on all masternodes. Serialization of public key for Encrypt and
 * Decrypt by bls_ies.h done using Basic Scheme.
 */
template <typename Curve>
class BLSIESEncryptedBlob
{
public:
    typename Curve::PublicKey ephemeralPubKey;
    uint256 ivSeed;
    std::vector<unsigned char> data;

    uint256 GetIV(size_t idx) const;

    SERIALIZE_METHODS(BLSIESEncryptedBlob, obj)
    {
        READWRITE(obj.ephemeralPubKey, obj.ivSeed, obj.data);
    }

    bool Decrypt(size_t idx, const typename Curve::SecretKey& secretKey, DataStream& decryptedDataRet) const;
    bool IsValid() const;
};
using CBLSIESEncryptedBlob = BLSIESEncryptedBlob<BLS12_381>;

//! An encrypted secret key, between keys of its own curve
template <typename Object>
class CBLSIESEncryptedObject : public BLSIESEncryptedBlob<typename Object::Curve>
{
    using Blob = BLSIESEncryptedBlob<typename Object::Curve>;

public:
    CBLSIESEncryptedObject() = default;

    CBLSIESEncryptedObject(const typename Object::Curve::PublicKey& ephemeralPubKeyIn, const uint256& ivSeedIn, const std::vector<unsigned char>& dataIn)
    {
        this->ephemeralPubKey = ephemeralPubKeyIn;
        this->ivSeed = ivSeedIn;
        this->data = dataIn;
    }

    bool Decrypt(size_t idx, const typename Object::Curve::SecretKey& secretKey, Object& objRet) const
    {
        DataStream ds{};
        if (!Blob::Decrypt(idx, secretKey, ds)) {
            return false;
        }
        try {
            BLSIESReadObject(ds, objRet);
        } catch (const std::exception&) {
            return false;
        }
        return true;
    }
};

template <typename Curve>
class BLSIESMultiRecipientBlobs
{
public:
    using Blob = std::vector<unsigned char>;
    using BlobVector = std::vector<Blob>;

    typename Curve::PublicKey ephemeralPubKey;
    uint256 ivSeed;
    BlobVector blobs;

    // Used while encrypting. Temporary and only in-memory
    typename Curve::SecretKey ephemeralSecretKey;
    std::vector<uint256> ivVector;

    void InitEncrypt(size_t count);
    bool Encrypt(size_t idx, const typename Curve::PublicKey& recipient, const Blob& blob);
    bool Decrypt(size_t idx, const typename Curve::SecretKey& sk, Blob& blobRet) const;

    SERIALIZE_METHODS(BLSIESMultiRecipientBlobs, obj)
    {
        READWRITE(obj.ephemeralPubKey, obj.ivSeed, obj.blobs);
    }
};

using CBLSIESMultiRecipientBlobs = BLSIESMultiRecipientBlobs<BLS12_381>;

//! Encrypted secret keys, between keys of their own curve
template <typename Object>
class CBLSIESMultiRecipientObjects : public BLSIESMultiRecipientBlobs<typename Object::Curve>
{
    using Base = BLSIESMultiRecipientBlobs<typename Object::Curve>;

public:
    using typename Base::Blob;

    bool Encrypt(size_t idx, const typename Object::Curve::PublicKey& recipient, const Object& obj)
    {
        DataStream ds{};
        ds << obj;
        Blob blob(ds.size() + BLSIESPadding<Object>);
        std::copy_n(UCharCast(ds.data()), ds.size(), blob.begin());
        const bool encrypted{Base::Encrypt(idx, recipient, blob)};
        memory_cleanse(blob.data(), blob.size());
        return encrypted;
    }

    bool Decrypt(size_t idx, const typename Object::Curve::SecretKey& sk, Object& objectRet) const
    {
        Blob blob;
        if (!Base::Decrypt(idx, sk, blob)) {
            return false;
        }

        DataStream ds{blob};
        if (!blob.empty()) memory_cleanse(blob.data(), blob.size());
        try {
            BLSIESReadObject(ds, objectRet);
            return true;
        } catch (const std::exception&) {
            return false;
        }
    }

    CBLSIESEncryptedObject<Object> Get(const size_t idx)
    {
        return {this->ephemeralPubKey, this->ivSeed, this->blobs[idx]};
    }
};

#endif // DASH_CRYPTO_BLS_IES_H
