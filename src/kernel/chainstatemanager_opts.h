// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_CHAINSTATEMANAGER_OPTS_H
#define BITCOIN_KERNEL_CHAINSTATEMANAGER_OPTS_H

#include <kernel/notifications_interface.h>

#include <arith_uint256.h>
#include <dbwrapper.h>
#include <txdb.h>
#include <uint256.h>
#include <util/time.h>

#include <cstdint>
#include <functional>
#include <optional>

class CChainParams;
class CDeterministicMNList;
class CDeterministicMNManager;
class ValidationSignals;
class CMasternodeSync;
class CTransaction;
struct SuperblockStatus;

static constexpr bool DEFAULT_CHECKPOINTS_ENABLED{true};
static constexpr auto DEFAULT_MAX_TIP_AGE{6h}; // ~144 blocks behind -> 2 x fork detection time, was 24h in bitcoin

namespace kernel {

/**
 * An options struct for `ChainstateManager`, more ergonomically referred to as
 * `ChainstateManager::Options` due to the using-declaration in
 * `ChainstateManager`.
 */
struct ChainstateManagerOpts {
    const CChainParams& chainparams;
    fs::path datadir;
    std::optional<int32_t> check_block_index{};
    bool checkpoints_enabled{DEFAULT_CHECKPOINTS_ENABLED};
    //! If set, it will override the minimum work we will assume exists on some valid chain.
    std::optional<arith_uint256> minimum_chain_work{};
    //! If set, it will override the block hash whose ancestors we will assume to have valid scripts without checking them.
    std::optional<uint256> assumed_valid_block{};
    //! If the tip is older than this, the node is considered to be in initial block download.
    std::chrono::seconds max_tip_age{DEFAULT_MAX_TIP_AGE};
    //! Dash: governance's superblock status for a block height, consulted by
    //! block validation and the miner. Unset means superblock validation is disabled.
    //! `mn_list` is the list of the block's parent. `signers` is given where the block's rules
    //! count a trigger and a vote only if the keys their masternode has in `mn_list` signed
    //! them (DEPLOYMENT_PQAI), and is where lattice keys are read from.
    std::function<SuperblockStatus(const CDeterministicMNList& mn_list, int nBlockHeight, CDeterministicMNManager* signers)> superblock_status{};
    //! Dash: sync state gating superblock enforcement; must stay valid while
    //! blocks are connected. Unset counts as not synced, so nothing is enforced.
    const CMasternodeSync* mn_sync{nullptr};
    //! Dash: whether an InstantSend quorum has committed to a transaction, which exempts it
    //! from the mempool's rolling minimum feerate. Unset means no transaction is exempt.
    std::function<bool(const CTransaction& tx)> instantsend_evidence{};
    DBOptions block_tree_db{};
    DBOptions coins_db{};
    CoinsViewOptions coins_view{};
    Notifications& notifications;
    ValidationSignals* signals{nullptr};
    //! Number of script check worker threads. Zero means no parallel verification.
    int worker_threads_num{0};
    //! Dash: the node runs as a masternode or watches quorums. Its masternode
    //! services stay bound to the Evo state of the chainstate active at
    //! startup, so it does not load UTXO snapshots.
    bool masternode{false};
};

} // namespace kernel

#endif // BITCOIN_KERNEL_CHAINSTATEMANAGER_OPTS_H
