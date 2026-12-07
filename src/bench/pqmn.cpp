// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <hash.h>
#include <pqmn/bls24_seam.h>
#include <pqmn/keys.h>
#include <uint256.h>

#include <cassert>
#include <vector>

namespace {
pqmn::CSecretKey BenchKey(pqmn::Role role) { return *pqmn::CSecretKey::FromSeed(role, std::vector<uint8_t>(32, 42)); }

void KeyGen(benchmark::Bench& bench, pqmn::Role role)
{
    const std::vector<uint8_t> seed(32, 42);
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(pqmn::CSecretKey::FromSeed(role, seed)); });
}

void Sign(benchmark::Bench& bench, pqmn::Role role)
{
    const pqmn::CSecretKey key{BenchKey(role)};
    uint256 message{uint256S("01")};
    std::vector<uint8_t> sig;
    // The time of a signature depends on how often its candidate is rejected: many messages
    bench.minEpochIterations(200).run([&] {
        message = (HashWriter{} << message).GetHash();
        ankerl::nanobench::doNotOptimizeAway(key.Sign(message, sig));
    });
}

void Verify(benchmark::Bench& bench, pqmn::Role role)
{
    const pqmn::CSecretKey key{BenchKey(role)};
    const uint256 message{uint256S("01")};
    std::vector<uint8_t> sig;
    const bool have_sig{key.Sign(message, sig)};
    assert(have_sig);
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(pqmn::Verify(role, key.PubKey(), message, sig)); });
}

//! The check of a key entry's proof of possession for a key on BLS24-509 (role 4)
void Bls24PopVerify(benchmark::Bench& bench)
{
    SecureVector secret;
    std::vector<uint8_t> pubkey;
    const bool have_key{pqmn::Bls24KeyFromSeed(std::vector<uint8_t>(32, 42), secret, pubkey)};
    assert(have_key);
    const uint256 m_pop{uint256S("01")};
    const std::vector<uint8_t> pop{pqmn::Bls24ProvePossession(secret, m_pop)};
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(pqmn::VerifyBls24OperatorKey(pubkey, pop, m_pop)); });
}

void KeyIdOfKey(benchmark::Bench& bench, pqmn::Role role)
{
    const pqmn::CSecretKey key{BenchKey(role)};
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(pqmn::KeyId(role, key.PubKey())); });
}
} // namespace

static void PqmnOwnerKeyGen(benchmark::Bench& bench) { KeyGen(bench, pqmn::Role::OWNER); }
static void PqmnVotingKeyGen(benchmark::Bench& bench) { KeyGen(bench, pqmn::Role::VOTING); }
static void PqmnOperatorKeyGen(benchmark::Bench& bench) { KeyGen(bench, pqmn::Role::OPERATOR); }
static void PqmnOwnerSign(benchmark::Bench& bench) { Sign(bench, pqmn::Role::OWNER); }
static void PqmnVotingSign(benchmark::Bench& bench) { Sign(bench, pqmn::Role::VOTING); }
static void PqmnOperatorSign(benchmark::Bench& bench) { Sign(bench, pqmn::Role::OPERATOR); }
static void PqmnOwnerVerify(benchmark::Bench& bench) { Verify(bench, pqmn::Role::OWNER); }
static void PqmnVotingVerify(benchmark::Bench& bench) { Verify(bench, pqmn::Role::VOTING); }
static void PqmnOperatorVerify(benchmark::Bench& bench) { Verify(bench, pqmn::Role::OPERATOR); }
static void PqmnOwnerKeyId(benchmark::Bench& bench) { KeyIdOfKey(bench, pqmn::Role::OWNER); }
static void PqmnBls24OperatorPopVerify(benchmark::Bench& bench) { Bls24PopVerify(bench); }

BENCHMARK(PqmnOwnerKeyGen, benchmark::PriorityLevel::HIGH);
BENCHMARK(PqmnVotingKeyGen, benchmark::PriorityLevel::HIGH);
BENCHMARK(PqmnOperatorKeyGen, benchmark::PriorityLevel::HIGH);
BENCHMARK(PqmnOwnerSign, benchmark::PriorityLevel::HIGH);
BENCHMARK(PqmnVotingSign, benchmark::PriorityLevel::HIGH);
BENCHMARK(PqmnOperatorSign, benchmark::PriorityLevel::HIGH);
BENCHMARK(PqmnOwnerVerify, benchmark::PriorityLevel::HIGH);
BENCHMARK(PqmnVotingVerify, benchmark::PriorityLevel::HIGH);
BENCHMARK(PqmnOperatorVerify, benchmark::PriorityLevel::HIGH);
BENCHMARK(PqmnOwnerKeyId, benchmark::PriorityLevel::HIGH);
BENCHMARK(PqmnBls24OperatorPopVerify, benchmark::PriorityLevel::HIGH);
