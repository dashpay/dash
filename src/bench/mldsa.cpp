// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <mldsa/mldsa65.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <optional>
#include <string>

namespace {
constexpr std::array<uint8_t, mldsa65::SEED_SIZE> SEED{0x42};
constexpr std::array<uint8_t, 5> CONTEXT{'b', 'e', 'n', 'c', 'h'};
const uint256& MESSAGE{uint256::ONE};
} // namespace

static void MLDSA65_KeyGen(benchmark::Bench& bench)
{
    bench.run([&] {
        const auto key{mldsa65::SecretKey::FromSeed(SEED)};
        assert(key);
        ankerl::nanobench::doNotOptimizeAway(key->GetPublicKey());
    });
}

static void MLDSA65_Sign(benchmark::Bench& bench)
{
    const auto key{mldsa65::SecretKey::FromSeed(SEED)};
    assert(key);
    bench.run([&] {
        const auto signature{key->Sign(MESSAGE, CONTEXT)};
        assert(signature);
        ankerl::nanobench::doNotOptimizeAway(*signature);
    });
}

static void MLDSA65_Verify(benchmark::Bench& bench)
{
    const auto key{mldsa65::SecretKey::FromSeed(SEED)};
    assert(key);
    const auto signature{key->Sign(MESSAGE, CONTEXT)};
    assert(signature);
    bench.run([&] {
        const bool valid{mldsa65::Verify(key->GetPublicKey(), MESSAGE, CONTEXT, *signature)};
        assert(valid);
    });
}

BENCHMARK(MLDSA65_KeyGen, benchmark::PriorityLevel::HIGH)
BENCHMARK(MLDSA65_Sign, benchmark::PriorityLevel::HIGH)
BENCHMARK(MLDSA65_Verify, benchmark::PriorityLevel::HIGH)
