// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_EVOCHAINSTATE_H
#define BITCOIN_EVO_EVOCHAINSTATE_H

#include <consensus/consensus.h>
#include <evo/snapshot_types.h>
#include <kernel/cs_main.h>
#include <threadsafety.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>

class uint256;

class CBLSWorker;
class CChain;
template <typename T>
class CCheckQueue;
class CDeterministicMNManager;
class CEvoDB;
class ChainstateManager;
class CMasternodeMetaMan;
class CSpecialTxProcessor;
namespace chainlock {
class Chainlocks;
} // namespace chainlock
namespace llmq {
namespace utils {
struct BlsCheck;
} // namespace utils
class CQuorumBlockProcessor;
class CQuorumManager;
class CQuorumSnapshotManager;
} // namespace llmq
namespace util {
struct DbWrapperParams;
} // namespace util

/**
 * The Evo state one chainstate derives from its chain: the EvoDB it is stored
 * in and every manager whose contents are a function of that chain. Services
 * that hold network or local state (P2P, signing, DKG, InstantSend, ChainLocks,
 * governance) stay outside and read the active chainstate's Evo state.
 */
class EvoChainState
{
public:
    //! Opens the EvoDB and the quorum database under `db_params.path`. The
    //! state of a snapshot chainstate starts at `snapshot_base`.
    EvoChainState(const util::DbWrapperParams& db_params, CMasternodeMetaMan& mn_metaman, ChainstateManager& chainman,
                  CBLSWorker& bls_worker, CCheckQueue<llmq::utils::BlsCheck>& bls_check_queue,
                  const chainlock::Chainlocks& chainlocks,
                  std::optional<uint256> snapshot_base) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    ~EvoChainState();

    //! Bind the managers that read the chain this state describes to it.
    void SetChain(const CChain& chain);

    evo::StateOrigin origin;
    const std::unique_ptr<CEvoDB> evodb;
    const std::unique_ptr<CDeterministicMNManager> dmnman;
    const std::unique_ptr<llmq::CQuorumSnapshotManager> qsnapman;
    const std::unique_ptr<llmq::CQuorumBlockProcessor> quorum_block_processor;
    const std::unique_ptr<llmq::CQuorumManager> qman;
    const std::unique_ptr<CSpecialTxProcessor> special_tx;

    //! GetBlockSizeLimit() of the block after the tip, but never below
    //! MAX_DIP0001_BLOCK_SIZE. Chainstate::UpdateBlockSizeLimit() keeps it, so
    //! that network code can read the limit without ::cs_main.
    std::atomic<uint64_t> next_block_size_limit{MAX_DIP0001_BLOCK_SIZE};
};

#endif // BITCOIN_EVO_EVOCHAINSTATE_H
