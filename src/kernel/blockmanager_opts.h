// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_BLOCKMANAGER_OPTS_H
#define BITCOIN_KERNEL_BLOCKMANAGER_OPTS_H

#include <kernel/notifications_interface.h>
#include <util/fs.h>
#include <util/zstd.h>

#include <cstdint>

class CChainParams;

namespace kernel {

//! The witnesses of the last 288 blocks of the chain are always kept (dashpay/dips#203)
static constexpr int64_t MIN_KEEP_WITNESSES{288};

/**
 * An options struct for `BlockManager`, more ergonomically referred to as
 * `BlockManager::Options` due to the using-declaration in `BlockManager`.
 */
struct BlockManagerOpts {
    const CChainParams& chainparams;
    uint64_t prune_target{0};
    bool fast_prune{false};
    bool tiny_blk{false};
    //! zstd compression level for newly written block and undo records, 0 to store them uncompressed
    int block_compression{util::DefaultZstdLevel()};
    //! The last blocks of the chain whose witnesses are kept, at least MIN_KEEP_WITNESSES; 0 keeps all
    int64_t keep_witnesses{MIN_KEEP_WITNESSES};
    //! A masternode also keeps the witnesses above its retention point
    bool masternode{false};
    const fs::path blocks_dir;
    Notifications& notifications;
};

} // namespace kernel

#endif // BITCOIN_KERNEL_BLOCKMANAGER_OPTS_H
