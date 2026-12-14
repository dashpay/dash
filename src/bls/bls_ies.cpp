// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls_ies.h>

#include <hash.h>
#include <random.h>

#include <bls/bls.h>
#include <crypto/aes.h>
#include <span.h>
#include <streams.h>
#include <support/allocators/secure.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <algorithm>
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

//! The AES key of a shared point. On BLS12-381 it is the first 32 bytes of the point's encoding,
//! as it always was. On BLS24-509 it is a hash of the encoding, whose first bytes are flag bits and
//! the top of a coordinate that is not uniform.
static SecureVector SymmetricKey(const CBLSPublicKey& shared)
{
    std::vector<unsigned char> encoded{shared.ToByteVector()};
    SecureVector key(32);
    if (shared.IsBls24()) {
        uint256 hash{(HashWriter{} << std::string{"BLS24-IES"} << Span{encoded}).GetSHA256()};
        std::copy(hash.begin(), hash.end(), key.begin());
        memory_cleanse(hash.data(), hash.size());
    } else {
        std::copy_n(encoded.begin(), key.size(), key.begin());
    }
    memory_cleanse(encoded.data(), encoded.size());
    return key;
}

uint256 CBLSIESEncryptedBlob::GetIV(size_t idx) const
{
    uint256 iv = ivSeed;
    for (size_t i = 0; i < idx; i++) {
        iv = ::SerializeHash(iv);
    }
    return iv;
}

bool CBLSIESEncryptedBlob::Decrypt(size_t idx, const CBLSSecretKey& secretKey, DataStream& decryptedDataRet) const
{
    CBLSPublicKey pk;
    if (!pk.DHKeyExchange(secretKey, ephemeralPubKey)) {
        return false;
    }

    const SecureVector symKey{SymmetricKey(pk)};

    uint256 iv = GetIV(idx);
    return DecryptBlob(data.data(), data.size(), decryptedDataRet, symKey.data(), iv.begin());
}

bool CBLSIESEncryptedBlob::IsValid() const
{
    return ephemeralPubKey.IsValid() && !data.empty() && !ivSeed.IsNull();
}

void CBLSIESMultiRecipientBlobs::InitEncrypt(size_t count)
{
    ephemeralSecretKey.MakeNewKey(curve);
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

bool CBLSIESMultiRecipientBlobs::Encrypt(size_t idx, const CBLSPublicKey& recipient, const Blob& blob)
{
    assert(idx < blobs.size());

    CBLSPublicKey pk;
    if (!pk.DHKeyExchange(ephemeralSecretKey, recipient)) {
        return false;
    }

    const SecureVector symKey{SymmetricKey(pk)};

    return EncryptBlob(blob.data(), blob.size(), blobs[idx], symKey.data(), ivVector[idx].begin());
}

bool CBLSIESMultiRecipientBlobs::Decrypt(size_t idx, const CBLSSecretKey& sk, Blob& blobRet) const
{
    if (idx >= blobs.size()) {
        return false;
    }

    CBLSPublicKey pk;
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
