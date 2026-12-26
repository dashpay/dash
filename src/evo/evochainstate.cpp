// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/evochainstate.h>

#include <evo/deterministicmns.h>
#include <evo/evodb.h>
#include <evo/specialtxman.h>
#include <llmq/blockprocessor.h>
#include <llmq/quorumsman.h>
#include <llmq/snapshot.h>
#include <sync.h>
#include <uint256.h>
#include <validation.h>

#include <utility>

EvoChainState::EvoChainState(const util::DbWrapperParams& db_params, CMasternodeMetaMan& mn_metaman,
                             ChainstateManager& chainman, CBLSWorker& bls_worker,
                             CCheckQueue<llmq::utils::BlsCheck>& bls_check_queue,
                             const chainlock::Chainlocks& chainlocks,
                             std::optional<uint256> snapshot_base) :
    origin{std::move(snapshot_base)},
    evodb{std::make_unique<CEvoDB>(db_params)},
    dmnman{std::make_unique<CDeterministicMNManager>(*evodb, mn_metaman, chainman.GetConsensus(), origin)},
    qsnapman{std::make_unique<llmq::CQuorumSnapshotManager>(*evodb, origin)},
    quorum_block_processor{std::make_unique<llmq::CQuorumBlockProcessor>(chainman, *dmnman, *evodb, *qsnapman,
                                                                         bls_check_queue, origin)},
    qman{std::make_unique<llmq::CQuorumManager>(bls_worker, *dmnman, *quorum_block_processor, *qsnapman, chainman,
                                                db_params)},
    special_tx{std::make_unique<CSpecialTxProcessor>(*evodb, *dmnman, *quorum_block_processor, *qsnapman, chainman,
                                                     chainman.m_blockman, chainman.GetConsensus(),
                                                     chainman.GetParams().GetChainType(), chainman.GetNotifications(),
                                                     chainlocks, *qman, origin)}
{
    AssertLockHeld(::cs_main);
}

EvoChainState::~EvoChainState() = default;

void EvoChainState::SetChain(const CChain& chain) { qman->SetChain(&chain); }
