// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <bls/bls_batchverifier.h>
#include <bls/bls_worker.h>
#include <llmq/options_args.h>

#include <bls/bls.h>
#include <random.h>
#include <span.h>
#include <uint256.h>
#include <util/time.h>

#include <array>
#include <assert.h>
#include <atomic>
#include <future>
#include <iostream>
#include <list>
#include <set>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

static void BuildTestVectors(size_t count, size_t invalidCount,
                             std::vector<CBLSPublicKey>& pubKeys, std::vector<CBLSSecretKey>& secKeys, std::vector<CBLSSignature>& sigs,
                             std::vector<uint256>& msgHashes,
                             std::vector<bool>& invalid)
{
    secKeys.resize(count);
    pubKeys.resize(count);
    sigs.resize(count);
    msgHashes.resize(count);

    invalid.resize(count);
    for (size_t i = 0; i < invalidCount; i++) {
        invalid[i] = true;
    }
    Shuffle(invalid.begin(), invalid.end(), FastRandomContext());

    for (size_t i = 0; i < count; i++) {
        secKeys[i].MakeNewKey();
        pubKeys[i] = secKeys[i].GetPublicKey();
        msgHashes[i] = GetRandHash();
        sigs[i] = secKeys[i].Sign(msgHashes[i]);

        if (invalid[i]) {
            CBLSSecretKey s;
            s.MakeNewKey();
            sigs[i] = s.Sign(msgHashes[i]);
        }
    }
}

static void BLS_PubKeyAggregate_Normal(benchmark::Bench& bench)
{
    CBLSSecretKey secKey1, secKey2;
    secKey1.MakeNewKey();
    secKey2.MakeNewKey();
    CBLSPublicKey pubKey1 = secKey1.GetPublicKey();
    CBLSPublicKey pubKey2 = secKey2.GetPublicKey();

    // Benchmark.
    bench.minEpochIterations(bench.output() ? 100 : 1).run([&] {
        pubKey1.AggregateInsecure(pubKey2);
    });
}

static void BLS_SecKeyAggregate_Normal(benchmark::Bench& bench)
{
    CBLSSecretKey secKey1, secKey2;
    secKey1.MakeNewKey();
    secKey2.MakeNewKey();

    // Benchmark.
    bench.run([&] {
        secKey1.AggregateInsecure(secKey2);
    });
}

static void BLS_SignatureAggregate_Normal(benchmark::Bench& bench)
{
    uint256 hash = GetRandHash();
    CBLSSecretKey secKey1, secKey2;
    secKey1.MakeNewKey();
    secKey2.MakeNewKey();
    CBLSSignature sig1 = secKey1.Sign(hash);
    CBLSSignature sig2 = secKey2.Sign(hash);

    // Benchmark.
    bench.run([&] {
        sig1.AggregateInsecure(sig2);
    });
}

static void BLS_Sign_Normal(benchmark::Bench& bench)
{
    CBLSSecretKey secKey;
    secKey.MakeNewKey();
    CBLSSignature sig;

    // Benchmark.
    bench.minEpochIterations(100).run([&] {
        uint256 hash = GetRandHash();
        sig = secKey.Sign(hash);
    });
}

static void BLS_Verify_Normal(benchmark::Bench& bench)
{
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSecretKey> secKeys;
    std::vector<CBLSSignature> sigs;
    std::vector<uint256> msgHashes;
    std::vector<bool> invalid;
    BuildTestVectors(1000, 10, pubKeys, secKeys, sigs, msgHashes, invalid);

    // Benchmark.
    size_t i = 0;
    bench.minEpochIterations(20).run([&] {
        bool valid = sigs[i].VerifyInsecure(pubKeys[i], msgHashes[i]);
        if (valid && invalid[i]) {
            std::cout << "expected invalid but it is valid" << std::endl;
            assert(false);
        } else if (!valid && !invalid[i]) {
            std::cout << "expected valid but it is invalid" << std::endl;
            assert(false);
        }
        i = (i + 1) % pubKeys.size();
    });
}


static void BLS_Verify_LargeBlock(size_t txCount, benchmark::Bench& bench, uint32_t epoch_iters)
{
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSecretKey> secKeys;
    std::vector<CBLSSignature> sigs;
    std::vector<uint256> msgHashes;
    std::vector<bool> invalid;
    BuildTestVectors(bench.output() ? txCount : 1, 0, pubKeys, secKeys, sigs, msgHashes, invalid);

    // Benchmark.
    bench.minEpochIterations(bench.output() ? epoch_iters : 1).run([&] {
        for (size_t i = 0; i < pubKeys.size(); i++) {
            bool ok = sigs[i].VerifyInsecure(pubKeys[i], msgHashes[i]);
            assert(ok);
        }
    });
}

static void BLS_Verify_LargeBlock100(benchmark::Bench& bench)
{
    BLS_Verify_LargeBlock(100, bench, 10);
}

static void BLS_Verify_LargeBlock1000(benchmark::Bench& bench)
{
    BLS_Verify_LargeBlock(1000, bench, 1);
}

static void BLS_Verify_LargeBlockSelfAggregated(size_t txCount, benchmark::Bench& bench, uint32_t epoch_iters)
{
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSecretKey> secKeys;
    std::vector<CBLSSignature> sigs;
    std::vector<uint256> msgHashes;
    std::vector<bool> invalid;
    BuildTestVectors(bench.output() ? txCount : 1, 0, pubKeys, secKeys, sigs, msgHashes, invalid);

    // Benchmark.
    bench.minEpochIterations(bench.output() ? epoch_iters : 1).run([&] {
        CBLSSignature aggSig = CBLSSignature::AggregateInsecure(sigs);
        bool ok = aggSig.VerifyInsecureAggregated(pubKeys, msgHashes);
        assert(ok);
    });
}

static void BLS_Verify_LargeBlockSelfAggregated100(benchmark::Bench& bench)
{
    BLS_Verify_LargeBlockSelfAggregated(100, bench, 10);
}

static void BLS_Verify_LargeBlockSelfAggregated1000(benchmark::Bench& bench)
{
    BLS_Verify_LargeBlockSelfAggregated(1000, bench, 2);
}

static void BLS_Verify_LargeAggregatedBlock(size_t txCount, benchmark::Bench& bench, uint32_t epoch_iters)
{
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSecretKey> secKeys;
    std::vector<CBLSSignature> sigs;
    std::vector<uint256> msgHashes;
    std::vector<bool> invalid;
    BuildTestVectors(bench.output() ? txCount : 1, 0, pubKeys, secKeys, sigs, msgHashes, invalid);

    CBLSSignature aggSig = CBLSSignature::AggregateInsecure(sigs);

    // Benchmark.
    bench.minEpochIterations(bench.output() ? epoch_iters : 1).run([&] {
        bool ok = aggSig.VerifyInsecureAggregated(pubKeys, msgHashes);
        assert(ok);
    });
}

static void BLS_Verify_LargeAggregatedBlock100(benchmark::Bench& bench)
{
    BLS_Verify_LargeAggregatedBlock(100, bench, 10);
}

static void BLS_Verify_LargeAggregatedBlock1000(benchmark::Bench& bench)
{
    BLS_Verify_LargeAggregatedBlock(1000, bench, 1);
}

static void BLS_Verify_LargeAggregatedBlock1000PreVerified(benchmark::Bench& bench)
{
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSecretKey> secKeys;
    std::vector<CBLSSignature> sigs;
    std::vector<uint256> msgHashes;
    std::vector<bool> invalid;
    BuildTestVectors(1000, 0, pubKeys, secKeys, sigs, msgHashes, invalid);

    CBLSSignature aggSig = CBLSSignature::AggregateInsecure(sigs);

    std::set<size_t> prevalidated;

    while (prevalidated.size() < 900) {
        size_t idx = GetRand<size_t>(pubKeys.size());
        if (prevalidated.count(idx)) {
            continue;
        }
        prevalidated.emplace(idx);
    }

    // Benchmark.
    bench.minEpochIterations(bench.output() ? 10 : 1).run([&] {
        std::vector<CBLSPublicKey> nonvalidatedPubKeys;
        std::vector<uint256> nonvalidatedHashes;
        nonvalidatedPubKeys.reserve(pubKeys.size());
        nonvalidatedHashes.reserve(msgHashes.size());

        for (size_t i = 0; i < sigs.size(); i++) {
            if (prevalidated.count(i)) {
                continue;
            }
            nonvalidatedPubKeys.emplace_back(pubKeys[i]);
            nonvalidatedHashes.emplace_back(msgHashes[i]);
        }

        CBLSSignature aggSigCopy = aggSig;
        for (auto idx : prevalidated) {
            aggSigCopy.SubInsecure(sigs[idx]);
        }

        bool valid = aggSigCopy.VerifyInsecureAggregated(nonvalidatedPubKeys, nonvalidatedHashes);
        assert(valid);
    });
}

static void BLS_Verify_Batched(benchmark::Bench& bench)
{
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSecretKey> secKeys;
    std::vector<CBLSSignature> sigs;
    std::vector<uint256> msgHashes;
    std::vector<bool> invalid;
    BuildTestVectors(bench.output() ? 1000 : 1, bench.output() ? 10 : 1, pubKeys, secKeys, sigs, msgHashes, invalid);

    // Benchmark.
    size_t i = 0;
    size_t j = 0;
    size_t batchSize = 16;
    bench.minEpochIterations(bench.output() ? 1000 : 1).run([&] {
        j++;
        if ((j % batchSize) != 0) {
            return;
        }

        std::vector<CBLSPublicKey> testPubKeys;
        std::vector<CBLSSignature> testSigs;
        std::vector<uint256> testMsgHashes;
        testPubKeys.reserve(batchSize);
        testSigs.reserve(batchSize);
        testMsgHashes.reserve(batchSize);
        size_t startI = i;
        for (size_t k = 0; k < batchSize; k++) {
            testPubKeys.emplace_back(pubKeys[i]);
            testSigs.emplace_back(sigs[i]);
            testMsgHashes.emplace_back(msgHashes[i]);
            i = (i + 1) % pubKeys.size();
        }

        CBLSSignature batchSig = CBLSSignature::AggregateInsecure(testSigs);
        bool batchValid = batchSig.VerifyInsecureAggregated(testPubKeys, testMsgHashes);
        std::vector<bool> valid;
        if (batchValid) {
            valid.assign(batchSize, true);
        } else {
            for (size_t k = 0; k < batchSize; k++) {
                bool valid1 = testSigs[k].VerifyInsecure(testPubKeys[k], testMsgHashes[k]);
                valid.emplace_back(valid1);
            }
        }
        for (size_t k = 0; k < batchSize; k++) {
            if (valid[k] && invalid[(startI + k) % pubKeys.size()]) {
                std::cout << "expected invalid but it is valid" << std::endl;
                assert(false);
            } else if (!valid[k] && !invalid[(startI + k) % pubKeys.size()]) {
                std::cout << "expected valid but it is invalid" << std::endl;
                assert(false);
            }
        }
    });
}

static void BLS_Verify_BatchedParallel(benchmark::Bench& bench)
{
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSecretKey> secKeys;
    std::vector<CBLSSignature> sigs;
    std::vector<uint256> msgHashes;
    std::vector<bool> invalid;
    BuildTestVectors(bench.output() ? 1000 : 1, bench.output() ? 10 : 1, pubKeys, secKeys, sigs, msgHashes, invalid);

    std::list<std::pair<size_t, std::future<bool>>> futures;

    std::atomic<bool> cancel{false};
    auto cancelCond = [&]() -> bool {
        return cancel.load();
    };

    CBLSWorker blsWorker;
    blsWorker.Start(llmq::DEFAULT_WORKER_COUNT);

    // Benchmark.
    size_t i = 0;
    bench.minEpochIterations(bench.output() ? 1000 : 1).run([&] {
        if (futures.size() < 100) {
            while (futures.size() < 10000) {
                auto f = blsWorker.AsyncVerifySig(sigs[i], pubKeys[i], msgHashes[i], cancelCond);
                futures.emplace_back(i, std::move(f));
                i = (i + 1) % pubKeys.size();
            }
        }

        auto fp = std::move(futures.front());
        futures.pop_front();

        size_t j = fp.first;
        bool valid = fp.second.get();

        if (valid && invalid[j]) {
            std::cout << "expected invalid but it is valid" << std::endl;
            assert(false);
        } else if (!valid && !invalid[j]) {
            std::cout << "expected valid but it is invalid" << std::endl;
            assert(false);
        }
    });

    cancel.store(true);
    while (blsWorker.IsAsyncVerifyInProgress())
    {
        UninterruptibleSleep(std::chrono::milliseconds{100});
    }

    blsWorker.Stop();
}

template <typename T>
static void SetBytes(benchmark::Bench& bench, const T& obj)
{
    const auto bytes{obj.ToBytes()};
    T decoded;
    bench.run([&] {
        decoded.SetBytes(bytes);
        assert(decoded.IsValid());
    });
}

template <typename T>
static void ToBytes(benchmark::Bench& bench, const T& obj)
{
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(obj.ToBytes()); });
}

static CBLSSecretKey NewSecretKey()
{
    CBLSSecretKey secKey;
    secKey.MakeNewKey();
    return secKey;
}

static void BLS_SecKey_ToBytes(benchmark::Bench& bench) { ToBytes(bench, NewSecretKey()); }
static void BLS_PubKey_ToBytes(benchmark::Bench& bench) { ToBytes(bench, NewSecretKey().GetPublicKey()); }
static void BLS_Signature_ToBytes(benchmark::Bench& bench) { ToBytes(bench, NewSecretKey().Sign(GetRandHash())); }
static void BLS_PubKey_SetBytes(benchmark::Bench& bench) { SetBytes(bench, NewSecretKey().GetPublicKey()); }
static void BLS_Signature_SetBytes(benchmark::Bench& bench) { SetBytes(bench, NewSecretKey().Sign(GetRandHash())); }

static void BLS_SignatureAggregate_1000(benchmark::Bench& bench)
{
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSecretKey> secKeys;
    std::vector<CBLSSignature> sigs;
    std::vector<uint256> msgHashes;
    std::vector<bool> invalid;
    BuildTestVectors(bench.output() ? 1000 : 1, 0, pubKeys, secKeys, sigs, msgHashes, invalid);

    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(CBLSSignature::AggregateInsecure(sigs)); });
}

//! A batch of signatures as CSigSharesManager verifies them: the shares of many members for a few messages
static void BLS_BatchVerifier_100(benchmark::Bench& bench)
{
    const size_t count{bench.output() ? size_t{100} : size_t{2}};
    const std::array<uint256, 4> messages{GetRandHash(), GetRandHash(), GetRandHash(), GetRandHash()};
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSignature> sigs;
    std::vector<uint256> msgHashes;
    for (size_t i = 0; i < count; i++) {
        const CBLSSecretKey sk{NewSecretKey()};
        pubKeys.push_back(sk.GetPublicKey());
        msgHashes.push_back(messages[i % messages.size()]);
        sigs.push_back(sk.Sign(msgHashes.back()));
    }

    bench.run([&] {
        CBLSBatchVerifier<int, size_t> verifier{/*_secureVerification=*/false, /*_perMessageFallback=*/true};
        for (size_t i = 0; i < sigs.size(); i++) {
            verifier.PushMessage(/*sourceId=*/i % 8, /*msgId=*/i, msgHashes[i], sigs[i], pubKeys[i]);
        }
        verifier.Verify();
        assert(verifier.badSources.empty());
    });
}

//! A batch of signatures as InstantSend verifies them: many messages signed by a few quorums
static void BLS_BatchVerifier_SamePubKey_64(benchmark::Bench& bench)
{
    const size_t count{bench.output() ? size_t{64} : size_t{2}};
    const std::array<CBLSSecretKey, 2> quorumKeys{NewSecretKey(), NewSecretKey()};
    const std::array<CBLSPublicKey, 2> quorumPubKeys{quorumKeys[0].GetPublicKey(), quorumKeys[1].GetPublicKey()};
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSignature> sigs;
    std::vector<uint256> msgHashes;
    for (size_t i = 0; i < count; i++) {
        const size_t q{i % quorumKeys.size()};
        pubKeys.push_back(quorumPubKeys[q]);
        msgHashes.push_back(GetRandHash());
        sigs.push_back(quorumKeys[q].Sign(msgHashes.back()));
    }

    bench.run([&] {
        CBLSBatchVerifier<int, size_t> verifier{/*_secureVerification=*/false, /*_perMessageFallback=*/true};
        for (size_t i = 0; i < sigs.size(); i++) {
            verifier.PushMessage(/*sourceId=*/i % 8, /*msgId=*/i, msgHashes[i], sigs[i], pubKeys[i]);
        }
        verifier.Verify();
        assert(verifier.badSources.empty());
    });
}

//! A batch of signatures as the DKG verifies the messages of a phase: one message of each of many members
static void BLS_VerifyWeightedBatchInsecure_100(benchmark::Bench& bench)
{
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSecretKey> secKeys;
    std::vector<CBLSSignature> sigs;
    std::vector<uint256> msgHashes;
    std::vector<bool> invalid;
    BuildTestVectors(bench.output() ? 100 : 2, 0, pubKeys, secKeys, sigs, msgHashes, invalid);

    FastRandomContext rng;
    bench.run([&] {
        const bool valid{VerifyWeightedBatchInsecure(sigs, pubKeys, msgHashes, rng)};
        assert(valid);
    });
}

//! The recovery of a threshold signature from the shares of as many members as it takes
static void BLS_Recover(benchmark::Bench& bench, size_t threshold)
{
    if (!bench.output()) threshold = 2;
    std::vector<CBLSSecretKey> coefficients(threshold);
    for (auto& coefficient : coefficients) {
        coefficient.MakeNewKey();
    }
    const uint256 hash{GetRandHash()};
    std::vector<CBLSId> ids;
    std::vector<CBLSSignature> shares;
    for (size_t i = 0; i < threshold; i++) {
        CBLSSecretKey share;
        const bool shared{share.SecretKeyShare(coefficients, ids.emplace_back(GetRandHash()))};
        assert(shared);
        shares.push_back(share.Sign(hash));
    }

    CBLSSignature sig;
    bench.run([&] {
        const bool recovered{sig.Recover(shares, ids)};
        assert(recovered);
    });
    assert(sig.VerifyInsecure(coefficients[0].GetPublicKey(), hash));
}

static void BLS_Recover_45(benchmark::Bench& bench) { BLS_Recover(bench, 45); }
static void BLS_Recover_240(benchmark::Bench& bench) { BLS_Recover(bench, 240); }

//! The signature of all members of a quorum under its final commitment
static void BLS_SecureAggregate(benchmark::Bench& bench, size_t count, bool verify)
{
    if (!bench.output()) count = 2;
    const uint256 hash{GetRandHash()};
    std::vector<CBLSPublicKey> pubKeys;
    std::vector<CBLSSignature> sigs;
    for (size_t i = 0; i < count; i++) {
        const CBLSSecretKey sk{NewSecretKey()};
        pubKeys.push_back(sk.GetPublicKey());
        sigs.push_back(sk.Sign(hash));
    }

    CBLSSignature sig{CBLSSignature::AggregateSecure(sigs, pubKeys, hash)};
    if (verify) {
        bench.run([&] {
            const bool valid{sig.VerifySecureAggregated(pubKeys, hash)};
            assert(valid);
        });
    } else {
        bench.run([&] { sig = CBLSSignature::AggregateSecure(sigs, pubKeys, hash); });
        assert(sig.VerifySecureAggregated(pubKeys, hash));
    }
}

static void BLS_AggregateSecure_400(benchmark::Bench& bench) { BLS_SecureAggregate(bench, 400, /*verify=*/false); }
static void BLS_VerifySecureAggregated_100(benchmark::Bench& bench)
{
    BLS_SecureAggregate(bench, 100, /*verify=*/true);
}
static void BLS_VerifySecureAggregated_400(benchmark::Bench& bench)
{
    BLS_SecureAggregate(bench, 400, /*verify=*/true);
}

BENCHMARK(BLS_PubKeyAggregate_Normal, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_SecKeyAggregate_Normal, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_SignatureAggregate_Normal, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Sign_Normal, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Verify_Normal, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Verify_LargeBlock100, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Verify_LargeBlock1000, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Verify_LargeBlockSelfAggregated100, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Verify_LargeBlockSelfAggregated1000, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Verify_LargeAggregatedBlock100, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Verify_LargeAggregatedBlock1000, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Verify_LargeAggregatedBlock1000PreVerified, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Verify_Batched, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Verify_BatchedParallel, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_SecKey_ToBytes, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_PubKey_ToBytes, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Signature_ToBytes, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_PubKey_SetBytes, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Signature_SetBytes, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_SignatureAggregate_1000, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_BatchVerifier_100, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_BatchVerifier_SamePubKey_64, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_VerifyWeightedBatchInsecure_100, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Recover_45, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_Recover_240, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_AggregateSecure_400, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_VerifySecureAggregated_100, benchmark::PriorityLevel::HIGH)
BENCHMARK(BLS_VerifySecureAggregated_400, benchmark::PriorityLevel::HIGH)
