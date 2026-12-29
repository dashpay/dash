// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <bls/bls24.h>
#include <bls24/bls24.h>

#include <random.h>
#include <uint256.h>

#include <cassert>
#include <memory>
#include <stddef.h>
#include <vector>

namespace {
CBLS24SecretKey NewSecretKey()
{
    CBLS24SecretKey sk;
    sk.MakeNewKey();
    return sk;
}

void BLS24_GetPublicKey(benchmark::Bench& bench)
{
    const CBLS24SecretKey sk{NewSecretKey()};
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(sk.GetPublicKey()); });
}

void BLS24_Sign(benchmark::Bench& bench)
{
    const CBLS24SecretKey sk{NewSecretKey()};
    const uint256 hash{GetRandHash()};
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(sk.Sign(hash)); });
}

void BLS24_Verify(benchmark::Bench& bench)
{
    const CBLS24SecretKey sk{NewSecretKey()};
    const uint256 hash{GetRandHash()};
    const CBLS24PublicKey pk{sk.GetPublicKey()};
    const CBLS24Signature sig{sk.Sign(hash)};
    bench.run([&] {
        const bool ok{sig.VerifyInsecure(pk, hash)};
        assert(ok);
    });
}

template <typename T>
void Decode(benchmark::Bench& bench, const T& obj)
{
    const auto encoded{obj.ToBytes()};
    bench.run([&] {
        T decoded;
        decoded.SetBytes(encoded);
        assert(decoded.IsValid());
    });
}

void BLS24_DecodePublicKey(benchmark::Bench& bench) { Decode(bench, NewSecretKey().GetPublicKey()); }
void BLS24_DecodeSignature(benchmark::Bench& bench) { Decode(bench, NewSecretKey().Sign(GetRandHash())); }

void BLS24_VerifyPossession(benchmark::Bench& bench)
{
    const auto secret{NewSecretKey().ToBytes()};
    const uint256 m_pop{GetRandHash()};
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
    const uint256 hash{GetRandHash()};
    std::vector<CBLS24SecretKey> msk;
    std::vector<CBLSId> ids;
    std::vector<CBLS24Signature> shares;
    for (size_t i{0}; i < THRESHOLD; i++) {
        msk.push_back(NewSecretKey());
    }
    for (size_t i{0}; i < THRESHOLD; i++) {
        CBLS24SecretKey share;
        const bool shared{share.SecretKeyShare(msk, ids.emplace_back(GetRandHash()))};
        assert(shared);
        shares.push_back(share.Sign(hash));
    }
    const CBLS24Signature expected{msk[0].Sign(hash)};
    bench.run([&] {
        CBLS24Signature recovered;
        const bool ok{recovered.Recover(shares, ids)};
        assert(ok && recovered == expected);
    });
}

//! The batch check of the contributions of 8 dealers to one member, at a threshold of 17
void BLS24_VerifyKeyShares_8x17(benchmark::Bench& bench)
{
    const CBLSId id{GetRandHash()};
    std::vector<BLS24VerificationVectorPtr> vvecs;
    std::vector<CBLS24SecretKey> shares;
    for (size_t dealer{0}; dealer < 8; dealer++) {
        std::vector<CBLS24SecretKey> msk;
        const auto vvec{std::make_shared<std::vector<CBLS24PublicKey>>()};
        for (size_t i{0}; i < 17; i++) {
            vvec->push_back(msk.emplace_back(NewSecretKey()).GetPublicKey());
        }
        vvecs.push_back(vvec);
        const bool shared{shares.emplace_back().SecretKeyShare(msk, id)};
        assert(shared);
    }
    bench.run([&] {
        const bool ok{CBLS24PublicKey::VerifyKeyShares(vvecs, shares, id)};
        assert(ok);
    });
}
} // namespace

BENCHMARK(BLS24_GetPublicKey, benchmark::PriorityLevel::HIGH);
BENCHMARK(BLS24_Sign, benchmark::PriorityLevel::HIGH);
BENCHMARK(BLS24_Verify, benchmark::PriorityLevel::HIGH);
BENCHMARK(BLS24_DecodePublicKey, benchmark::PriorityLevel::HIGH);
BENCHMARK(BLS24_DecodeSignature, benchmark::PriorityLevel::HIGH);
BENCHMARK(BLS24_VerifyPossession, benchmark::PriorityLevel::HIGH);
BENCHMARK(BLS24_Recover_67of100, benchmark::PriorityLevel::HIGH);
BENCHMARK(BLS24_VerifyKeyShares_8x17, benchmark::PriorityLevel::HIGH);
