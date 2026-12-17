// Copyright (c) 2023 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/blockmanager_args.h>

#include <common/args.h>
#include <node/blockstorage.h>
#include <tinyformat.h>
#include <util/translation.h>
#include <validation.h>

#include <cstdint>
#include <optional>

namespace node {
std::optional<bilingual_str> ApplyArgsManOptions(const ArgsManager& args, BlockManager::Options& opts)
{
    // block pruning; get the amount of disk space (in MiB) to allot for block & undo files
    int64_t nPruneArg{args.GetIntArg("-prune", opts.prune_target)};
    if (nPruneArg < 0) {
        return _("Prune cannot be configured with a negative value.");
    }
    uint64_t nPruneTarget{uint64_t(nPruneArg) * 1024 * 1024};
    if (nPruneArg == 1) { // manual pruning: -prune=1
        nPruneTarget = BlockManager::PRUNE_TARGET_MANUAL;
    } else if (nPruneTarget) {
        if (args.GetBoolArg("-regtest", false)) {
            // we use 1MB blocks to test this on regtest
            if (nPruneTarget < 550 * 1024 * 1024) {
                return strprintf(_("Prune configured below the minimum of %d MiB.  Please use a higher number."), 550);
            }
        } else {
            if (nPruneTarget < MIN_DISK_SPACE_FOR_BLOCK_FILES) {
                return strprintf(_("Prune configured below the minimum of %d MiB.  Please use a higher number."), MIN_DISK_SPACE_FOR_BLOCK_FILES / 1024 / 1024);
            }
        }
    }
    opts.prune_target = nPruneTarget;

    if (auto value{args.GetBoolArg("-fastprune")}) opts.fast_prune = *value;
    if (auto value{args.GetBoolArg("-tinyblk")}) opts.tiny_blk = *value;
    if (auto value{args.GetIntArg("-blockcompression")}) opts.block_compression = *value;
    if (auto value{args.GetIntArg("-keepwitnesses")}) {
        if (*value != 0 && *value < kernel::MIN_KEEP_WITNESSES) {
            return strprintf(_("-keepwitnesses must be 0 or at least %d."), kernel::MIN_KEEP_WITNESSES);
        }
        opts.keep_witnesses = *value;
    }
    opts.masternode = args.IsArgSet("-masternodeblsprivkey");

    return std::nullopt;
}
} // namespace node
