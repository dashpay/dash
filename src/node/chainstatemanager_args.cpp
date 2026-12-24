// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/chainstatemanager_args.h>

#include <arith_uint256.h>
#include <common/args.h>
#include <common/system.h>
#include <llmq/options_args.h>
#include <logging.h>
#include <node/coins_view_args.h>
#include <node/database_args.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>

#include <algorithm>
#include <chrono>
#include <optional>
#include <string>

namespace node {
std::optional<bilingual_str> ApplyArgsManOptions(const ArgsManager& args, ChainstateManager::Options& opts)
{
    if (auto value{args.GetIntArg("-checkblockindex")}) {
        // Interpret bare -checkblockindex argument as 1 instead of 0.
        opts.check_block_index = args.GetArg("-checkblockindex")->empty() ? 1 : *value;
    }

    if (auto value{args.GetBoolArg("-checkpoints")}) opts.checkpoints_enabled = *value;

    if (auto value{args.GetArg("-minimumchainwork")}) {
        if (!IsHexNumber(*value)) {
            return strprintf(Untranslated("Invalid non-hex (%s) minimum chain work value specified"), *value);
        }
        opts.minimum_chain_work = UintToArith256(uint256S(*value));
    }

    if (auto value{args.GetArg("-assumevalid")}) opts.assumed_valid_block = uint256S(*value);

    if (auto value{args.GetIntArg("-maxtipage")}) opts.max_tip_age = std::chrono::seconds{*value};

    opts.masternode = args.IsArgSet("-masternodeblsprivkey") || args.GetBoolArg("-watchquorums", llmq::DEFAULT_WATCH_QUORUMS);

    ReadDatabaseArgs(args, opts.block_tree_db);
    ReadDatabaseArgs(args, opts.coins_db);
    ReadCoinsViewArgs(args, opts.coins_view);

    int script_threads = args.GetIntArg("-par", DEFAULT_SCRIPTCHECK_THREADS);
    if (script_threads <= 0) {
        // -par=0 means autodetect (number of cores - 1 script threads)
        // -par=-n means "leave n cores free" (number of cores - n - 1 script threads)
        script_threads += GetNumCores();
    }
    // Subtract 1 because the main thread counts towards the par threads.
    opts.worker_threads_num = std::clamp(script_threads - 1, 0, MAX_SCRIPTCHECK_THREADS);
    LogPrintf("Script verification uses %d additional threads\n", opts.worker_threads_num);

    int64_t bls_threads = args.GetIntArg("-parbls", llmq::DEFAULT_BLSCHECK_THREADS);
    if (bls_threads <= 0) {
        // -parbls=0 means autodetect (number of cores - 1 validator threads)
        // -parbls=-n means "leave n cores free" (number of cores - n - 1 validator threads)
        bls_threads += GetNumCores();
    }
    // Subtract 1 because the main thread counts towards the par threads
    opts.bls_check_threads_num = std::clamp<int64_t>(bls_threads, 1, int64_t{llmq::MAX_BLSCHECK_THREADS} + 1) - 1;
    LogPrintf("BLS verification uses %d additional threads\n", opts.bls_check_threads_num);

    return std::nullopt;
}
} // namespace node
