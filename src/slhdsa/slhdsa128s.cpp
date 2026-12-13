// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <slhdsa/slhdsa128s.h>

#include <slhdsa-c/slh_dsa.h>
#include <span.h>

namespace slhdsa128s {

bool KeyGen(Span<const uint8_t> seed, PublicKey& public_key, SecretKeyBytes& secret_key)
{
    if (seed.size() != SEED_SIZE) return false;
    return slh_keygen_internal(secret_key.data(), public_key.data(), seed.data(), seed.data() + N, seed.data() + 2 * N,
                               &slh_dsa_sha2_128s) == 0;
}

bool Sign(const SecretKeyBytes& secret_key, Span<const uint8_t> message, Span<const uint8_t> context,
          const Randomness& randomness, Signature& signature)
{
    if (slh_sign(signature.data(), message.data(), message.size(), context.data(), context.size(), secret_key.data(),
                 randomness.data(), &slh_dsa_sha2_128s) == SIGNATURE_SIZE) {
        return true;
    }
    signature.fill(0);
    return false;
}

bool Verify(Span<const uint8_t> public_key, Span<const uint8_t> message, Span<const uint8_t> context,
            Span<const uint8_t> signature)
{
    if (public_key.size() != PUBLIC_KEY_SIZE || signature.size() != SIGNATURE_SIZE) return false;
    return slh_verify(message.data(), message.size(), signature.data(), signature.size(), context.data(),
                      context.size(), public_key.data(), &slh_dsa_sha2_128s) == 1;
}

} // namespace slhdsa128s
