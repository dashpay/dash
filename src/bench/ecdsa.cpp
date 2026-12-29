// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <key.h>

static void ECDSASign(benchmark::Bench& bench)
{
    ECC_Context ecc_context{};

    std::vector<CKey> keys;
    std::vector<uint256> hashes;
    for (size_t i = 0; i < 100; i++) {
        CKey k;
        k.MakeNewKey(false);
        keys.emplace_back(k);
        hashes.emplace_back(::SerializeHash((int)i));
    }

    size_t i = 0;
    bench.run([&] {
        std::vector<unsigned char> sig;
        keys[i].Sign(hashes[i], sig);
        i = (i + 1) % keys.size();
    });
}

struct ECDSAVerifyFixture {
    ECC_Context ecc_context;
    std::vector<CPubKey> keys;
    std::vector<uint256> hashes;
    std::vector<std::vector<unsigned char>> sigs;

    explicit ECDSAVerifyFixture(size_t count)
    {
        for (size_t i = 0; i < count; ++i) {
            CKey key;
            key.MakeNewKey(false);
            keys.emplace_back(key.GetPubKey());
            hashes.emplace_back(::SerializeHash(static_cast<int>(i)));
            key.Sign(hashes.back(), sigs.emplace_back());
        }
    }
};

static void ECDSAVerify(benchmark::Bench& bench)
{
    const ECDSAVerifyFixture data{100};
    size_t i = 0;
    bench.run([&] {
        data.keys[i].Verify(data.hashes[i], data.sigs[i]);
        i = (i + 1) % data.keys.size();
    });
}

static void ECDSAVerify_LargeBlock(benchmark::Bench& bench)
{
    const ECDSAVerifyFixture data{1000};
    bench.run([&] {
        for (size_t i = 0; i < data.keys.size(); ++i) {
            data.keys[i].Verify(data.hashes[i], data.sigs[i]);
        }
    });
}

BENCHMARK(ECDSASign, benchmark::PriorityLevel::HIGH)
BENCHMARK(ECDSAVerify, benchmark::PriorityLevel::HIGH)
BENCHMARK(ECDSAVerify_LargeBlock, benchmark::PriorityLevel::HIGH)
