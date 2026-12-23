// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainlock/clsig.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <spork.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util_dash.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <cassert>
#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

namespace {

const BasicTestingSetup* g_setup;

void initialize_chainlock_dash()
{
    static const auto testing_setup = MakeNoLogFileContext<>(ChainType::MAIN);
    g_setup = testing_setup.get();
}

} // namespace

FUZZ_TARGET(chainlock_state_machine, .init = initialize_chainlock_dash)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    // Build a deterministic 2-branch block tree: main chain [0..15] + fork off height 5 [6..15]
    constexpr int CHAIN_LEN = 16;
    constexpr int FORK_POINT = 5;
    std::vector<uint256> main_hashes(CHAIN_LEN);
    std::vector<CBlockIndex> main_chain(CHAIN_LEN);
    for (int h = 0; h < CHAIN_LEN; ++h) {
        main_hashes[h] = HashFromTag(1000ULL + static_cast<uint64_t>(h));
        main_chain[h].phashBlock = &main_hashes[h];
        main_chain[h].nHeight = h;
        main_chain[h].pprev = (h > 0) ? &main_chain[h - 1] : nullptr;
        main_chain[h].BuildSkip();
    }

    std::vector<uint256> fork_hashes(CHAIN_LEN);
    std::vector<CBlockIndex> fork_chain(CHAIN_LEN);
    for (int h = FORK_POINT + 1; h < CHAIN_LEN; ++h) {
        fork_hashes[h] = HashFromTag(2000ULL + static_cast<uint64_t>(h));
        fork_chain[h].phashBlock = &fork_hashes[h];
        fork_chain[h].nHeight = h;
        fork_chain[h].pprev = (h == FORK_POINT + 1) ? &main_chain[FORK_POINT] : &fork_chain[h - 1];
        fork_chain[h].BuildSkip();
    }

    const auto pick_block = [&]() -> const CBlockIndex* {
        if (fuzzed_data_provider.ConsumeBool()) {
            const int h = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, CHAIN_LEN - 1);
            return &main_chain[h];
        }
        const int h = fuzzed_data_provider.ConsumeIntegralInRange<int>(FORK_POINT + 1, CHAIN_LEN - 1);
        return &fork_chain[h];
    };

    chainlock::Chainlocks chainlocks(*g_setup->m_node.sporkman);

    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 48)
    {
        switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 6)) {
        case 0: {
            // UpdateBestChainlock with either a known CBlockIndex or nullptr (header not yet seen)
            const CBlockIndex* target = pick_block();
            const int32_t height = fuzzed_data_provider.ConsumeBool()
                                       ? target->nHeight
                                       : fuzzed_data_provider.ConsumeIntegralInRange<int32_t>(-1, CHAIN_LEN + 5);
            const uint256 block_hash = fuzzed_data_provider.ConsumeBool()
                                           ? target->GetBlockHash()
                                           : HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 3000));
            const CBLSSecretKey sk = MakeDeterministicBLSSecretKey(
                fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 8));
            const CBLSSignature sig = sk.Sign(block_hash);
            const chainlock::ChainLockSig clsig(height, block_hash, sig);
            const uint256 cl_hash = ::SerializeHash(clsig);
            const CBlockIndex* pindex_arg = (fuzzed_data_provider.ConsumeBool() &&
                                             block_hash == target->GetBlockHash() && height == target->nHeight)
                                                ? target
                                                : nullptr;

            const int32_t prev_height = chainlocks.GetBestChainLockHeight();
            const bool updated = chainlocks.UpdateBestChainlock(cl_hash, clsig, pindex_arg);
            if (updated) {
                assert(chainlocks.GetBestChainLockHeight() >= prev_height);
                chainlock::ChainLockSig fetched;
                assert(chainlocks.GetChainLockByHash(cl_hash, fetched));
                assert(fetched.getHeight() == height && fetched.getBlockHash() == block_hash);
            }
            break;
        }
        case 1: {
            // Notify AcceptedBlockHeader on any node in either branch
            const CBlockIndex* b = pick_block();
            chainlocks.AcceptedBlockHeader(b);
            break;
        }
        case 2: {
            // Check consistency between HasChainLock, HasConflictingChainLock, ConflictsWithBestChainLock, and CanBuildOn
            const CBlockIndex* b = pick_block();
            const bool has = chainlocks.HasChainLock(b->nHeight, b->GetBlockHash());
            const bool conflict_exact = chainlocks.HasConflictingChainLock(b->nHeight, b->GetBlockHash());
            const bool conflict_best = chainlocks.ConflictsWithBestChainLock(*b);
            const bool can_build = chainlocks.CanBuildOn(*b);
            // A block cannot simultaneously hold the ChainLock and conflict with it
            assert(!(has && conflict_exact));
            assert(!(has && conflict_best));
            // CanBuildOn is false whenever the tip conflicts with the best ChainLock
            // and bestChainLock matches bestChainLockWithKnownBlock
            if (conflict_best) {
                const auto [best_known, best_pindex] = chainlocks.GetBestChainlockWithPindex();
                if (best_pindex != nullptr && chainlocks.GetBestChainLockHeight() == best_pindex->nHeight) {
                    assert(!can_build);
                }
            }
            break;
        }
        case 3: {
            // Query GetBestChainLock and GetBestChainlockWithPindex consistency
            const auto best = chainlocks.GetBestChainLock();
            const auto [best_known, best_pindex] = chainlocks.GetBestChainlockWithPindex();
            assert(best.getHeight() == chainlocks.GetBestChainLockHeight());
            if (best_pindex != nullptr) {
                assert(!best_known.IsNull());
                assert(best_pindex->nHeight == best_known.getHeight());
                assert(best_pindex->GetBlockHash() == best_known.getBlockHash());
                if (chainlocks.IsEnabled()) {
                    assert(chainlocks.HasChainLock(best_pindex->nHeight, best_pindex->GetBlockHash()));
                    assert(!chainlocks.ConflictsWithBestChainLock(*best_pindex));
                    if (best.getHeight() == best_pindex->nHeight) {
                        assert(chainlocks.CanBuildOn(*best_pindex));
                    } else if (best.getHeight() > best_pindex->nHeight) {
                        assert(!chainlocks.CanBuildOn(*best_pindex));
                    }
                }
            }
            break;
        }
        case 4: {
            // Query GenSigRequestId on arbitrary heights
            const int32_t h = fuzzed_data_provider.ConsumeIntegral<int32_t>();
            (void)chainlock::GenSigRequestId(h);
            break;
        }
        case 5: {
            (void)chainlocks.IsEnabled();
            (void)chainlocks.IsSigningEnabled();
            break;
        }
        case 6: {
            chainlocks.ResetChainlock();
            assert(chainlocks.GetBestChainLock().IsNull());
            assert(chainlocks.GetBestChainLockHeight() == -1);
            break;
        }
        }
    }
}
