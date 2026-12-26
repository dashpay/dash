// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls_ies.h>

#include <hash.h>
#include <random.h>

#include <bls/bls.h>
#include <bls/bls24.h>
#include <crypto/aes.h>
#include <span.h>
#include <streams.h>
#include <support/allocators/secure.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <array>
#include <assert.h>
#include <string>

static bool EncryptBlob(const void* in, size_t inSize, std::vector<unsigned char>& out, const void* symKey, const void* iv)
{
    out.resize(inSize);

    AES256CBCEncrypt enc(reinterpret_cast<const unsigned char*>(symKey), reinterpret_cast<const unsigned char*>(iv), false);
    int w = enc.Encrypt(reinterpret_cast<const unsigned char*>(in), static_cast<int>(inSize), reinterpret_cast<unsigned char*>(out.data()));
    return w == static_cast<int>(inSize);
}

template <typename Out>
static bool DecryptBlob(const void* in, size_t inSize, Out& out, const void* symKey, const void* iv)
{
    out.resize(inSize);

    AES256CBCDecrypt enc(reinterpret_cast<const unsigned char*>(symKey), reinterpret_cast<const unsigned char*>(iv), false);
    int w = enc.Decrypt(reinterpret_cast<const unsigned char*>(in), static_cast<int>(inSize), reinterpret_cast<unsigned char*>(out.data()));
    return w == static_cast<int>(inSize);
}

//! The AES key of a shared point: the first 32 bytes of its encoding
static SecureVector SymmetricKey(const CBLSPublicKey& shared)
{
    auto encoded{shared.ToBytes()};
    SecureVector key(encoded.begin(), encoded.begin() + AES256_KEYSIZE);
    memory_cleanse(encoded.data(), encoded.size());
    return key;
}

//! On BLS24-509 it is a hash of the encoding, whose first bytes are flag bits and the top of a coordinate that is
//! not uniform.
static SecureVector SymmetricKey(const CBLS24PublicKey& shared)
{
    auto encoded{shared.ToByteVector()};
    uint256 hash{(HashWriter{} << std::string{"BLS24-IES"} << Span{encoded}).GetSHA256()};
    SecureVector key(hash.begin(), hash.end());
    memory_cleanse(hash.data(), hash.size());
    memory_cleanse(encoded.data(), encoded.size());
    return key;
}

template <typename Curve>
uint256 BLSIESEncryptedBlob<Curve>::GetIV(size_t idx) const
{
    uint256 iv = ivSeed;
    for (size_t i = 0; i < idx; i++) {
        iv = ::SerializeHash(iv);
    }
    return iv;
}

template <typename Curve>
bool BLSIESEncryptedBlob<Curve>::Decrypt(size_t idx, const typename Curve::SecretKey& secretKey, DataStream& decryptedDataRet) const
{
    typename Curve::PublicKey pk;
    if (!pk.DHKeyExchange(secretKey, ephemeralPubKey)) {
        return false;
    }

    const SecureVector symKey{SymmetricKey(pk)};

    uint256 iv = GetIV(idx);
    return DecryptBlob(data.data(), data.size(), decryptedDataRet, symKey.data(), iv.begin());
}

template <typename Curve>
bool BLSIESEncryptedBlob<Curve>::IsValid() const
{
    return ephemeralPubKey.IsValid() && !data.empty() && !ivSeed.IsNull();
}

template <typename Curve>
void BLSIESMultiRecipientBlobs<Curve>::InitEncrypt(size_t count)
{
    ephemeralSecretKey.MakeNewKey();
    ephemeralPubKey = ephemeralSecretKey.GetPublicKey();
    GetStrongRandBytes({ivSeed.begin(), ivSeed.size()});

    uint256 iv = ivSeed;
    ivVector.resize(count);
    blobs.resize(count);
    for (size_t i = 0; i < count; i++) {
        ivVector[i] = iv;
        iv = ::SerializeHash(iv);
    }
}

template <typename Curve>
bool BLSIESMultiRecipientBlobs<Curve>::Encrypt(size_t idx, const typename Curve::PublicKey& recipient, const Blob& blob)
{
    assert(idx < blobs.size());

    typename Curve::PublicKey pk;
    if (!pk.DHKeyExchange(ephemeralSecretKey, recipient)) {
        return false;
    }

    const SecureVector symKey{SymmetricKey(pk)};

    return EncryptBlob(blob.data(), blob.size(), blobs[idx], symKey.data(), ivVector[idx].begin());
}

template <typename Curve>
bool BLSIESMultiRecipientBlobs<Curve>::Decrypt(size_t idx, const typename Curve::SecretKey& sk, Blob& blobRet) const
{
    if (idx >= blobs.size()) {
        return false;
    }

    typename Curve::PublicKey pk;
    if (!pk.DHKeyExchange(sk, ephemeralPubKey)) {
        return false;
    }

    const SecureVector symKey{SymmetricKey(pk)};

    uint256 iv = ivSeed;
    for (size_t i = 0; i < idx; i++) {
        iv = ::SerializeHash(iv);
    }

    return DecryptBlob(blobs[idx].data(), blobs[idx].size(), blobRet, symKey.data(), iv.begin());
}

template class BLSIESEncryptedBlob<BLS12_381>;
template class BLSIESEncryptedBlob<BLS24_509>;
template class BLSIESMultiRecipientBlobs<BLS12_381>;
template class BLSIESMultiRecipientBlobs<BLS24_509>;
