// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <slhdsa/slhdsa128s.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <string>

namespace {
constexpr std::array<uint8_t, slhdsa128s::SEED_SIZE> SEED{0x42};
constexpr std::array<uint8_t, 5> CONTEXT{'b', 'e', 'n', 'c', 'h'};
const uint256& MESSAGE{uint256::ONE};

struct KeyPair {
    slhdsa128s::PublicKey public_key;
    slhdsa128s::SecretKeyBytes secret_key;
};

KeyPair MakeKey()
{
    KeyPair key;
    const bool made{slhdsa128s::KeyGen(SEED, key.public_key, key.secret_key)};
    assert(made);
    return key;
}
} // namespace

static void SLHDSA128S_KeyGen(benchmark::Bench& bench)
{
    bench.run([&] {
        const KeyPair key{MakeKey()};
        ankerl::nanobench::doNotOptimizeAway(key.public_key);
    });
}

static void SLHDSA128S_Sign(benchmark::Bench& bench)
{
    const KeyPair key{MakeKey()};
    slhdsa128s::Randomness randomness{};
    slhdsa128s::Signature signature;
    bench.run([&] {
        ++randomness[0];
        const bool signed_ok{slhdsa128s::Sign(key.secret_key, MESSAGE, CONTEXT, randomness, signature)};
        assert(signed_ok);
        ankerl::nanobench::doNotOptimizeAway(signature);
    });
}

static void SLHDSA128S_Verify(benchmark::Bench& bench)
{
    const KeyPair key{MakeKey()};
    slhdsa128s::Signature signature;
    const bool signed_ok{slhdsa128s::Sign(key.secret_key, MESSAGE, CONTEXT, slhdsa128s::Randomness{}, signature)};
    assert(signed_ok);
    bench.run([&] {
        const bool valid{slhdsa128s::Verify(key.public_key, MESSAGE, CONTEXT, signature)};
        assert(valid);
    });
}

BENCHMARK(SLHDSA128S_KeyGen, benchmark::PriorityLevel::HIGH)
BENCHMARK(SLHDSA128S_Sign, benchmark::PriorityLevel::HIGH)
BENCHMARK(SLHDSA128S_Verify, benchmark::PriorityLevel::HIGH)
