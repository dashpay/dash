// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/pqsig.h>

#include <support/cleanse.h>

#include <slh_dsa.h>

#include <algorithm>

namespace pqsig {

bool SlhDsaKeyGen(Span<const uint8_t> seed, SlhDsaSecKey& seckey, SlhDsaPubKey& pubkey)
{
    if (seed.size() != SLHDSA_SEED_SIZE) return false;
    return slh_keygen_internal(seckey.data(), pubkey.data(), seed.data(), seed.data() + 16, seed.data() + 32,
                               &slh_dsa_sha2_128s) == 0;
}

bool SlhDsaSign(Span<const uint8_t> message, const SlhDsaSecKey& seckey, Span<const uint8_t> addrnd,
                std::vector<uint8_t>& signature)
{
    if (!addrnd.empty() && addrnd.size() != 16) return false;
    signature.resize(SLHDSA_SIG_SIZE);
    const size_t written{slh_sign(signature.data(), message.data(), message.size(), nullptr, 0, seckey.data(),
                                  addrnd.empty() ? nullptr : addrnd.data(), &slh_dsa_sha2_128s)};
    if (written != SLHDSA_SIG_SIZE) {
        signature.clear();
        return false;
    }
    return true;
}

bool SlhDsaVerify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey)
{
    if (pubkey.size() != SLHDSA_PUBKEY_SIZE || signature.size() != SLHDSA_SIG_SIZE) return false;
    return slh_verify(message.data(), message.size(), signature.data(), signature.size(), nullptr, 0, pubkey.data(),
                      &slh_dsa_sha2_128s) == 1;
}

bool ShrincsVerify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey)
{
    return shrincs::Verify(message, signature, {}, pubkey);
}

bool SignTyped(uint8_t key_type, Span<const uint8_t> seckey, std::optional<uint64_t> shrincs_state,
               Span<const uint8_t> random, Span<const uint8_t> message, std::vector<uint8_t>& signature)
{
    if (random.size() != 16) return false;
    switch (key_type) {
    case KEY_TYPE_SHRINCS: {
        if (seckey.size() != shrincs::SECKEY_SIZE) return false;
        shrincs::SecKey key;
        std::copy(seckey.begin(), seckey.end(), key.begin());
        auto sig = shrincs::Sign(message, {}, key, shrincs_state, random);
        memory_cleanse(key.data(), key.size());
        if (!sig) return false;
        signature = std::move(*sig);
        return true;
    }
    case KEY_TYPE_SLHDSA_SHA2_128S: {
        if (seckey.size() != SLHDSA_SECKEY_SIZE) return false;
        SlhDsaSecKey key;
        std::copy(seckey.begin(), seckey.end(), key.begin());
        const bool ok{SlhDsaSign(message, key, random, signature)};
        memory_cleanse(key.data(), key.size());
        return ok;
    }
    }
    return false;
}

} // namespace pqsig
