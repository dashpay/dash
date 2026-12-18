// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <slhdsa/slhdsa128s.h>

#include <span.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>

namespace {
const std::array<uint8_t, 3> MESSAGE{'f', 'u', 'z'};

//! A key and a signature of MESSAGE with an empty context: a signature takes too long to make
//! for every input
struct Signed {
    slhdsa128s::PublicKey public_key;
    slhdsa128s::Signature signature;
};
const Signed* g_signed{nullptr};

void initialize_slhdsa128s()
{
    static Signed s;
    std::array<uint8_t, slhdsa128s::SEED_SIZE> seed;
    seed.fill(0x42);
    slhdsa128s::SecretKeyBytes secret_key;
    assert(slhdsa128s::KeyGen(seed, s.public_key, secret_key));
    slhdsa128s::Randomness randomness;
    randomness.fill(0x24);
    assert(slhdsa128s::Sign(secret_key, MESSAGE, {}, randomness, s.signature));
    g_signed = &s;
}

//! Overwrites a range of `bytes` that the fuzzer chooses with bytes that it chooses
template <size_t N>
void Patch(FuzzedDataProvider& provider, std::array<uint8_t, N>& bytes)
{
    const size_t offset{provider.ConsumeIntegralInRange<size_t>(0, N - 1)};
    const std::vector<uint8_t> patch{
        provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, N - offset))};
    std::copy(patch.begin(), patch.end(), bytes.begin() + offset);
}
} // namespace

FUZZ_TARGET(slhdsa128s, .init = initialize_slhdsa128s)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};

    const std::vector<uint8_t> context{
        provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, slhdsa128s::MAX_CONTEXT_SIZE + 1))};
    std::vector<uint8_t> message{MESSAGE.begin(), MESSAGE.end()};
    if (provider.ConsumeBool())
        message = provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 64));

    slhdsa128s::PublicKey public_key{g_signed->public_key};
    slhdsa128s::Signature signature{g_signed->signature};
    LIMITED_WHILE(provider.remaining_bytes() > 0, 8)
    {
        if (provider.ConsumeBool()) {
            Patch(provider, public_key);
        } else {
            Patch(provider, signature);
        }
    }

    const bool valid{slhdsa128s::Verify(public_key, message, context, signature)};
    const bool unchanged{public_key == g_signed->public_key && signature == g_signed->signature && context.empty() &&
                         std::ranges::equal(message, MESSAGE)};
    // A changed input may be another valid one, so only the unchanged case has a known answer
    assert(valid || !unchanged);
    if (context.size() > slhdsa128s::MAX_CONTEXT_SIZE) assert(!valid);

    const Span<const uint8_t> truncated{Span<const uint8_t>{signature}.first(signature.size() - 1)};
    assert(!slhdsa128s::Verify(public_key, message, context, truncated));
}
