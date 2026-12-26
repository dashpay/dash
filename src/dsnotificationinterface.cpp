// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dsnotificationinterface.h>

#include <coinjoin/coinjoin.h>
#include <evo/deterministicmns.h>
#include <evo/evochainstate.h>
#include <evo/mnauth.h>
#include <governance/governance.h>
#include <gsl/pointers.h>
#include <instantsend/instantsend.h>
#include <kernel/chain.h>
#include <kernel/mempool_entry.h>
#include <masternode/sync.h>
#include <sync.h>
#include <validation.h>
#include <validationinterface.h>

#include <functional>
#include <memory>

CDSNotificationInterface::CDSNotificationInterface(CConnman& connman, CDSTXManager& dstxman, CMasternodeSync& mn_sync,
                                                   CGovernanceManager& govman, const ChainstateManager& chainman) :
    m_connman{connman},
    m_dstxman{dstxman},
    m_mn_sync{mn_sync},
    m_govman{govman},
    m_chainman{chainman}
{
}

CDSNotificationInterface::~CDSNotificationInterface() = default;

void CDSNotificationInterface::InitializeCurrentBlockTip(const CBlockIndex* tip, bool ibd)
{
    {
        // A snapshot activated since the caller read the tip has seeded its own
        // Evo state's tip; only the chainstate whose tip this still is takes it.
        LOCK(::cs_main);
        if (m_chainman.ActiveTip() == tip) {
            m_chainman.ActiveEvo().dmnman->UpdatedBlockTip(tip);
            if (const auto* isman = m_chainman.ActiveChainstate().m_isman) isman->CacheTipHeight(tip);
        }
    }
    UpdatedBlockTip(tip, nullptr, ibd);
}

void CDSNotificationInterface::InitializeSnapshotTip(const CBlockIndex* tip, bool ibd)
{
    UpdatedBlockTip(tip, nullptr, ibd);
}

void CDSNotificationInterface::AcceptedBlockHeader(const CBlockIndex *pindexNew)
{
    m_mn_sync.AcceptedBlockHeader(pindexNew);
}

void CDSNotificationInterface::NotifyHeaderTip(const CBlockIndex *pindexNew, bool fInitialDownload)
{
    m_mn_sync.NotifyHeaderTip(pindexNew, fInitialDownload);
}

void CDSNotificationInterface::SynchronousUpdatedBlockTip(const CBlockIndex *pindexNew, const CBlockIndex *pindexFork, bool fInitialDownload)
{
    if (pindexNew == pindexFork) // blocks were disconnected without any new ones
        return;

    m_chainman.ActiveEvo().dmnman->UpdatedBlockTip(pindexNew);
}

void CDSNotificationInterface::UpdatedBlockTip(const CBlockIndex *pindexNew, const CBlockIndex *pindexFork, bool fInitialDownload)
{
    m_govman.UpdateLatticeSignatures(pindexNew);

    if (pindexNew == pindexFork) // blocks were disconnected without any new ones
        return;

    // The sync state looks at the best header only outside the initial download, and reading it waits for cs_main
    m_mn_sync.UpdatedBlockTip(fInitialDownload ? nullptr : WITH_LOCK(::cs_main, return m_chainman.m_best_header),
                              pindexNew, fInitialDownload);

    if (fInitialDownload)
        return;

    if (m_mn_sync.IsBlockchainSynced()) {
        m_dstxman.UpdatedBlockTip(pindexNew);
    }

    if (m_govman.IsValid()) {
        m_govman.UpdatedBlockTip(pindexNew);
    }
}

void CDSNotificationInterface::TransactionAddedToMempool(const NewMempoolTransactionInfo& tx_info, int64_t nAcceptTime,
                                                         uint64_t mempool_sequence)
{
    m_dstxman.TransactionAddedToMempool(tx_info.info.m_tx);
}

void CDSNotificationInterface::BlockConnected(ChainstateRole role, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    // Only the active chainstate's blocks concern this subscriber.
    if (role == ChainstateRole::BACKGROUND) {
        return;
    }
    m_dstxman.BlockConnected(pblock, pindex);
}

void CDSNotificationInterface::BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected)
{
    m_dstxman.BlockDisconnected(pblock, pindexDisconnected);
}

void CDSNotificationInterface::NotifyMasternodeListChanged(bool undo, const CDeterministicMNList& oldMNList, const CDeterministicMNListDiff& diff)
{
    // Iterating the nodes takes m_nodes_mutex, which must not happen under cs_main and the mempool lock held by our caller
    if (m_chainman.m_options.signals) {
        m_chainman.m_options.signals->CallFunctionInValidationInterfaceQueue([undo, oldMNList, diff, &connman = m_connman] {
            CMNAuth::NotifyMasternodeListChanged(undo, oldMNList, diff, connman);
        });
    }
    if (m_govman.IsValid()) {
        m_govman.CheckAndRemove();
    }
}

void CDSNotificationInterface::NotifyChainLock(const CBlockIndex* pindex,
                                               const std::shared_ptr<const chainlock::ChainLockSig>& clsig)
{
    if (m_mn_sync.IsBlockchainSynced()) {
        m_dstxman.NotifyChainLock(pindex);
    }
}
