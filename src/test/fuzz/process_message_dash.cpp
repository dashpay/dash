// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <governance/collateral.h>
#include <governance/governance.h>
#include <governance/net_governance.h>
#include <instantsend/net_instantsend.h>
#include <llmq/context.h>
#include <llmq/net_dkg.h>
#include <llmq/net_quorum.h>
#include <llmq/net_signing.h>
#include <llmq/options_args.h>
#include <masternode/meta.h>
#include <masternode/sync.h>
#include <net.h>
#include <net_processing.h>
#include <netfulfilledman.h>
#include <node/sync_manager.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/script.h>
#include <sync.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util/net.h>
#include <test/util/mining.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <util/check.h>
#include <util/time.h>
#include <validationinterface.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <functional>
#include <ios>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

struct FuzzCollateralSource final : public governance::CollateralSource {
    std::atomic<bool> synced{true};

    bool IsCollateralSynced() const override { return synced; }
    std::optional<governance::CollateralInfo> FindCollateral(const uint256&) const override { return std::nullopt; }
};

struct DashMessageTestingSetup : public TestingSetup {
    FuzzCollateralSource m_collateral;

    DashMessageTestingSetup(const ChainType chain_type, const std::vector<const char*>& extra_args) :
        TestingSetup{chain_type, extra_args}
    {
        Assert(m_node.mn_metaman->LoadCache(/*load_cache=*/false));
        Assert(m_node.netfulfilledman->LoadCache(/*load_cache=*/false));
        m_node.govman = std::make_unique<CGovernanceManager>(m_args.GetDataDirNet(), *m_node.mn_metaman, *m_node.chainman,
                                                             *m_node.sbman, *m_node.mn_sync, &m_collateral);
        Assert(m_node.govman->LoadCache(/*load_cache=*/false));

        // Register Dash ExtraHandlers (matching src/init.cpp) so PeerManagerImpl dispatches
        // governance, InstantSend, signing, sync, and non-masternode DKG/quorum rejection paths.
        // Masternode-role DKG and quorum payload parsing are covered by dedicated targets
        // (llmq_messages.cpp, dkg_message_framing.cpp, deserialize_dash.cpp).
        m_node.peerman->AddExtraHandler(std::make_unique<NetInstantSend>(m_node.peerman.get(), *m_node.isman,
                                                                         /*signer=*/nullptr, *m_node.llmq_ctx->sigman,
                                                                         *m_node.chainlocks, *m_node.chainman,
                                                                         *m_node.mempool, *m_node.mn_sync));
        m_node.peerman->AddExtraHandler(
            std::make_unique<llmq::NetSigning>(m_node.peerman.get(), m_node.validation_signals.get(), *m_node.chainman,
                                               *m_node.llmq_ctx->sigman,
                                               /*shares_manager=*/nullptr, *m_node.sporkman));
        m_node.peerman->AddExtraHandler(
            std::make_unique<llmq::NetQuorum>(m_node.peerman.get(), *m_node.llmq_ctx->bls_worker, *m_node.connman,
                                              *m_node.chainman, *m_node.mn_sync, *m_node.sporkman,
                                              /*quorum_role=*/nullptr, /*nodeman=*/nullptr, llmq::DEFAULT_WORKER_COUNT,
                                              llmq::QvvecSyncModeMap{}, /*quorums_recovery=*/false));
        m_node.peerman->AddExtraHandler(std::make_unique<llmq::NetDKGStub>(m_node.peerman.get()));
        m_node.peerman->AddExtraHandler(std::make_unique<NetGovernance>(m_node.peerman.get(), *m_node.govman, *m_node.mn_sync,
                                                                        *m_node.netfulfilledman, *m_node.connman));
        m_node.peerman->AddExtraHandler(
            std::make_unique<SyncManager>(m_node.peerman.get(), *m_node.govman, *m_node.mn_sync, *m_node.connman,
                                          *m_node.netfulfilledman, *Assert(m_node.shutdown)));
    }

    ~DashMessageTestingSetup()
    {
        m_node.peerman->RemoveHandlers();
        m_node.govman.reset();
    }
};

const DashMessageTestingSetup* g_setup;
std::string_view LIMIT_TO_MESSAGE_TYPE{};

// Dash P2P message types dispatched by PeerManagerImpl and the registered extra handlers below.
// CoinJoin session/queue messages and active-masternode signing-share messages are fuzzed by their
// dedicated subsystem targets (coinjoin.cpp, llmq_signing_db.cpp, deserialize_dash.cpp).
constexpr std::array<const char*, 29> DASH_MESSAGE_TYPES{
    NetMsgType::SPORK,
    NetMsgType::GETSPORKS,
    NetMsgType::DSTX,
    NetMsgType::SENDDSQUEUE,
    NetMsgType::SYNCSTATUSCOUNT,
    NetMsgType::MNGOVERNANCESYNC,
    NetMsgType::MNGOVERNANCEOBJECT,
    NetMsgType::MNGOVERNANCEOBJECTVOTE,
    NetMsgType::GETMNLISTDIFF,
    NetMsgType::MNLISTDIFF,
    NetMsgType::QSENDRECSIGS,
    NetMsgType::QFCOMMITMENT,
    NetMsgType::QCONTRIB,
    NetMsgType::QCOMPLAINT,
    NetMsgType::QJUSTIFICATION,
    NetMsgType::QPCOMMITMENT,
    NetMsgType::QWATCH,
    NetMsgType::QSIGREC,
    NetMsgType::QGETDATA,
    NetMsgType::QDATA,
    NetMsgType::CLSIG,
    NetMsgType::ISDLOCK,
    NetMsgType::MNAUTH,
    NetMsgType::GETHEADERS2,
    NetMsgType::SENDHEADERS2,
    NetMsgType::HEADERS2,
    NetMsgType::GETQUORUMROTATIONINFO,
    NetMsgType::QUORUMROTATIONINFO,
    NetMsgType::PLATFORMBAN,
};

void initialize_process_message_dash()
{
    if (const auto val{std::getenv("LIMIT_TO_MESSAGE_TYPE")}) {
        LIMIT_TO_MESSAGE_TYPE = val;
        Assert(std::count(DASH_MESSAGE_TYPES.begin(), DASH_MESSAGE_TYPES.end(), LIMIT_TO_MESSAGE_TYPE));
    }

    static const auto testing_setup = MakeNoLogFileContext<const DashMessageTestingSetup>(ChainType::REGTEST,
                                                                                          {"-txreconciliation"});
    g_setup = testing_setup.get();

    for (int i = 0; i < 4; ++i) {
        MineBlock(g_setup->m_node, CScript() << OP_TRUE);
    }
    g_setup->m_node.validation_signals->SyncWithValidationInterfaceQueue();
}

} // namespace

FUZZ_TARGET(process_message_dash, .init = initialize_process_message_dash)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    ConnmanTestMsg& connman = *static_cast<ConnmanTestMsg*>(g_setup->m_node.connman.get());
    auto& chainman = static_cast<TestChainstateManager&>(*g_setup->m_node.chainman);
    SetMockTime(1610000000);
    chainman.ResetIbd();

    // Exercise both partially synced (GOVERNANCE, needed for SYNCSTATUSCOUNT) and fully synced
    // (FINISHED, required before MNGOVERNANCESYNC parses proposal hashes / Bloom filters).
    g_setup->m_node.mn_sync->Reset(/*fForce=*/true);
    g_setup->m_node.mn_sync->SwitchToNextAsset();
    if (fuzzed_data_provider.ConsumeBool()) {
        g_setup->m_node.mn_sync->SwitchToNextAsset();
    }

    LOCK(NetEventsInterface::g_msgproc_mutex);

    CNode& p2p_node = *ConsumeNodeAsUniquePtr(fuzzed_data_provider).release();
    connman.AddTestNode(p2p_node);
    FillNode(fuzzed_data_provider, connman, p2p_node);
    SetMockTime(ConsumeTime(fuzzed_data_provider));

    CSerializedNetMsg net_msg;
    net_msg.m_type = fuzzed_data_provider.PickValueInArray(DASH_MESSAGE_TYPES);
    if (!LIMIT_TO_MESSAGE_TYPE.empty() && net_msg.m_type != LIMIT_TO_MESSAGE_TYPE) {
        g_setup->m_node.connman->StopNodes();
        return;
    }
    net_msg.data = ConsumeRandomLengthByteVector(fuzzed_data_provider, MaxProtocolMessageLength(p2p_node.GetCommonVersion()));

    connman.FlushSendBuffer(p2p_node);
    (void)connman.ReceiveMsgFrom(p2p_node, std::move(net_msg));

    bool more_work{true};
    LIMITED_WHILE(more_work, 100)
    {
        p2p_node.fPauseSend = false;
        try {
            more_work = connman.ProcessMessagesOnce(p2p_node);
        } catch (const std::ios_base::failure&) {
            more_work = false;
        }
        g_setup->m_node.peerman->SendMessages(&p2p_node);
    }
    g_setup->m_node.validation_signals->SyncWithValidationInterfaceQueue();
    g_setup->m_node.connman->StopNodes();
}
