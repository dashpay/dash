// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/bls24_seam.h>

#include <bls24/bls24.h>

#include <span>

namespace pqmn {

static_assert(BLS24_PUBKEY_SIZE == bls24::G2_SIZE && BLS24_SIG_SIZE == bls24::G1_SIZE);

bool VerifyBls24OperatorKey(Span<const uint8_t> pubkey, Span<const uint8_t> pop, const uint256& m_pop)
{
    if (pubkey.size() != BLS24_PUBKEY_SIZE || pop.size() != BLS24_SIG_SIZE) return false;
    bls24::G2 key;
    bls24::G1 proof;
    if (!key.Decode(std::span{pubkey.data(), pubkey.size()}) || key.IsInfinity() ||
        !proof.Decode(std::span{pop.data(), pop.size()}) || proof.IsInfinity()) {
        return false;
    }
    return bls24::VerifyPossession(key, proof, bls24::Bytes32{m_pop.data()});
}

bool Bls24KeyFromSeed(Span<const uint8_t> seed, SecureVector& secret, std::vector<uint8_t>& pubkey)
{
    secret.assign(bls24::SCALAR_SIZE, 0);
    if (!bls24::KeyGen(secret.data(), std::span{seed.data(), seed.size()})) {
        secret.clear();
        return false;
    }
    pubkey.assign(BLS24_PUBKEY_SIZE, 0);
    bls24::PublicKeyOf(secret.data()).Encode(pubkey.data());
    return true;
}

std::vector<uint8_t> Bls24ProvePossession(Span<const uint8_t> secret, const uint256& m_pop)
{
    if (secret.size() != bls24::SCALAR_SIZE) return {};
    std::vector<uint8_t> proof(BLS24_SIG_SIZE);
    bls24::ProvePossession(secret.data(), bls24::Bytes32{m_pop.data()}).Encode(proof.data());
    return proof;
}

} // namespace pqmn
