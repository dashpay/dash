// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/bls24key.h>

#include <pqmn/keys.h>
#include <support/allocators/secure.h>

#include <bls24/bls24.h>
#include <span.h>
#include <uint256.h>

#include <span>

namespace pqmn {

static_assert(BLS24_OPERATOR_KEY_SIZE == bls24::G2_SIZE && BLS24_POP_SIZE == bls24::G1_SIZE);

std::optional<Bls24KeyPair> Bls24KeyFromSeed(Span<const uint8_t> seed)
{
    Bls24KeyPair pair;
    pair.secret.assign(bls24::SCALAR_SIZE, 0);
    if (!bls24::KeyGen(pair.secret.data(), std::span{seed.data(), seed.size()})) return std::nullopt;
    pair.pubkey.assign(bls24::G2_SIZE, 0);
    bls24::PublicKeyOf(pair.secret.data()).Encode(pair.pubkey.data());
    return pair;
}

std::vector<uint8_t> Bls24ProvePossession(const SecureVector& secret, const uint256& m_pop)
{
    if (secret.size() != bls24::SCALAR_SIZE) return {};
    std::vector<uint8_t> proof(bls24::G1_SIZE);
    bls24::ProvePossession(secret.data(), m_pop).Encode(proof.data());
    return proof;
}

bool Bls24VerifyPossession(Span<const uint8_t> pubkey, Span<const uint8_t> pop, const uint256& m_pop)
{
    bls24::G2 key;
    bls24::G1 proof;
    return key.Decode(std::span{pubkey.data(), pubkey.size()}) && proof.Decode(std::span{pop.data(), pop.size()}) &&
           bls24::VerifyPossession(key, proof, m_pop);
}

} // namespace pqmn
