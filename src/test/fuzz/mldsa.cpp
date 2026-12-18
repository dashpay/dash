// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <mldsa/mldsa65.h>

#include <span.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <stddef.h>
#include <vector>

namespace {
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

FUZZ_TARGET(mldsa65)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};

    std::vector<uint8_t> seed{provider.ConsumeBytes<uint8_t>(mldsa65::SEED_SIZE)};
    seed.resize(mldsa65::SEED_SIZE);
    mldsa65::PublicKey public_key;
    mldsa65::SecretKeyBytes secret_key;
    assert(mldsa65::KeyGen(seed, public_key, secret_key));

    mldsa65::Randomness randomness{};
    const std::vector<uint8_t> randomness_bytes{provider.ConsumeBytes<uint8_t>(randomness.size())};
    std::copy(randomness_bytes.begin(), randomness_bytes.end(), randomness.begin());
    const std::vector<uint8_t> context{
        provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, mldsa65::MAX_CONTEXT_SIZE))};
    const std::vector<uint8_t> message{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 1024))};

    mldsa65::Signature signature;
    assert(mldsa65::Sign(secret_key, message, context, randomness, signature));
    assert(mldsa65::Verify(public_key, message, context, signature));

    const Span<const uint8_t> truncated{
        Span<const uint8_t>{signature}.first(provider.ConsumeIntegralInRange<size_t>(0, signature.size() - 1))};
    assert(!mldsa65::Verify(public_key, message, context, truncated));

    mldsa65::PublicKey patched_public_key{public_key};
    mldsa65::Signature patched_signature{signature};
    LIMITED_WHILE(provider.remaining_bytes() > 0, 8)
    {
        if (provider.ConsumeBool()) {
            Patch(provider, patched_public_key);
        } else {
            Patch(provider, patched_signature);
        }
    }
    // A patch may be another valid signature, so only the unchanged case has a known answer
    const bool valid{mldsa65::Verify(patched_public_key, message, context, patched_signature)};
    assert(valid || patched_public_key != public_key || patched_signature != signature);
}
