// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <bls24/bls24.h>

#include <hash.h>
#include <random.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <span>
#include <stddef.h>
#include <string>
#include <vector>

namespace {
using Secret = std::array<uint8_t, bls24::SCALAR_SIZE>;

Secret RandomSecret(FastRandomContext& rng)
{
    Secret secret;
    do {
        rng.fillrand(MakeWritableByteSpan(secret));
        // The group order has 409 bits
        secret[0] &= 0x01;
    } while (!bls24::IsSecretScalar(secret.data()));
    return secret;
}

void BLS24_Sign(benchmark::Bench& bench)
{
    FastRandomContext rng{uint256{1}};
    const Secret secret{RandomSecret(rng)};
    const uint256 hash{rng.rand256()};
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(bls24::Sign(secret.data(), hash)); });
}

void BLS24_Verify(benchmark::Bench& bench)
{
    FastRandomContext rng{uint256{2}};
    const Secret secret{RandomSecret(rng)};
    const uint256 hash{rng.rand256()};
    const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
    const bls24::G1 sig{bls24::Sign(secret.data(), hash)};
    bench.run([&] {
        const bool ok{bls24::Verify(pk, hash, sig)};
        assert(ok);
    });
}

void BLS24_DecodePublicKey(benchmark::Bench& bench)
{
    FastRandomContext rng{uint256{3}};
    std::array<uint8_t, bls24::G2_SIZE> encoded;
    bls24::PublicKeyOf(RandomSecret(rng).data()).Encode(encoded.data());
    bench.run([&] {
        bls24::G2 pk;
        const bool ok{pk.Decode(encoded)};
        assert(ok);
    });
}

void BLS24_VerifyPossession(benchmark::Bench& bench)
{
    FastRandomContext rng{uint256{4}};
    const Secret secret{RandomSecret(rng)};
    const uint256 m_pop{rng.rand256()};
    const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
    const bls24::G1 proof{bls24::ProvePossession(secret.data(), m_pop)};
    bench.run([&] {
        const bool ok{bls24::VerifyPossession(pk, proof, m_pop)};
        assert(ok);
    });
}

//! The recovery of a signature from the shares of 67 members of 100
void BLS24_Recover_67of100(benchmark::Bench& bench)
{
    constexpr size_t THRESHOLD{67};
    FastRandomContext rng{uint256{5}};
    const uint256 hash{rng.rand256()};
    std::vector<Secret> coefficients;
    std::vector<const uint8_t*> coefficient_pointers;
    coefficients.reserve(THRESHOLD);
    coefficient_pointers.reserve(THRESHOLD);
    for (size_t i{0}; i < THRESHOLD; i++) {
        coefficient_pointers.push_back(coefficients.emplace_back(RandomSecret(rng)).data());
    }
    std::vector<uint256> ids;
    std::vector<bls24::G1> shares;
    std::vector<const bls24::G1*> share_pointers;
    ids.reserve(THRESHOLD);
    shares.reserve(THRESHOLD);
    share_pointers.reserve(THRESHOLD);
    for (uint32_t i{0}; i < THRESHOLD; i++) {
        ids.push_back((HashWriter{} << i).GetHash());
        Secret share;
        const bool shared{bls24::SecretKeyShare(share.data(), coefficient_pointers, ids.back())};
        assert(shared);
        share_pointers.push_back(&shares.emplace_back(bls24::Sign(share.data(), hash)));
    }
    const bls24::G1 expected{bls24::Sign(coefficients[0].data(), hash)};
    bench.run([&] {
        bls24::G1 recovered;
        const bool ok{bls24::Recover(recovered, share_pointers, ids)};
        assert(ok && recovered == expected);
    });
}
} // namespace

BENCHMARK(BLS24_Sign, benchmark::PriorityLevel::HIGH);
BENCHMARK(BLS24_Verify, benchmark::PriorityLevel::HIGH);
BENCHMARK(BLS24_DecodePublicKey, benchmark::PriorityLevel::HIGH);
BENCHMARK(BLS24_VerifyPossession, benchmark::PriorityLevel::HIGH);
BENCHMARK(BLS24_Recover_67of100, benchmark::PriorityLevel::HIGH);
