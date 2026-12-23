// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls/bls_ies.h>
#include <chainparams.h>
#include <llmq/commitment.h>
#include <llmq/context.h>
#include <llmq/dkgmessages.h>
#include <llmq/net_dkg.h>
#include <llmq/net_quorum.h>
#include <llmq/options_args.h>
#include <llmq/params.h>
#include <masternode/meta.h>
#include <net.h>
#include <net_processing.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/script.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util/net.h>
#include <test/fuzz/util_dash.h>
#include <test/util/mining.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <uint256.h>
#include <univalue.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <validationinterface.h>

#include <array>
#include <cstdint>
#include <functional>
#include <ios>
#include <memory>
#include <optional>
#include <stddef.h>
#include <utility>
#include <vector>

namespace {

const TestingSetup* g_setup;

constexpr std::array<const char*, 8> LLMQ_MESSAGE_TYPES{
    NetMsgType::QFCOMMITMENT, NetMsgType::QCONTRIB, NetMsgType::QCOMPLAINT, NetMsgType::QJUSTIFICATION,
    NetMsgType::QPCOMMITMENT, NetMsgType::QWATCH,   NetMsgType::QGETDATA,   NetMsgType::QDATA,
};

constexpr std::array<Consensus::LLMQType, 5> ALL_LLMQ_TYPES{
    Consensus::LLMQType::LLMQ_TEST,          Consensus::LLMQType::LLMQ_TEST_INSTANTSEND,
    Consensus::LLMQType::LLMQ_TEST_V17,      Consensus::LLMQType::LLMQ_TEST_DIP0024,
    Consensus::LLMQType::LLMQ_TEST_PLATFORM,
};

void initialize_llmq_messages()
{
    static const auto testing_setup = MakeNoLogFileContext<const TestingSetup>(ChainType::REGTEST,
                                                                               {"-txreconciliation"});
    g_setup = testing_setup.get();
    Assert(g_setup->m_node.mn_metaman->LoadCache(/*load_cache=*/false));
    g_setup->m_node.peerman->AddExtraHandler(std::make_unique<llmq::NetDKGStub>(g_setup->m_node.peerman.get()));
    g_setup->m_node.peerman->AddExtraHandler(std::make_unique<llmq::NetQuorum>(
        g_setup->m_node.peerman.get(), *g_setup->m_node.llmq_ctx->bls_worker, *g_setup->m_node.connman,
        *g_setup->m_node.chainman, *g_setup->m_node.mn_sync, *g_setup->m_node.sporkman, /*quorum_role=*/nullptr,
        /*nodeman=*/nullptr, llmq::DEFAULT_WORKER_COUNT, llmq::QvvecSyncModeMap{}, /*quorums_recovery=*/false));
    for (int i = 0; i < 4; ++i) {
        MineBlock(g_setup->m_node, CScript() << OP_TRUE);
    }
    g_setup->m_node.validation_signals->SyncWithValidationInterfaceQueue();
}

void initialize_llmq_commitment() { SelectParams(ChainType::REGTEST); }

std::vector<unsigned char> BuildTypedDKGPayload(std::string_view msg_type, FuzzedDataProvider& fuzzed_data_provider)
{
    DataStream ds{};
    const Consensus::LLMQType llmq_type = fuzzed_data_provider.PickValueInArray(ALL_LLMQ_TYPES);
    const uint256 quorum_hash = ConsumeUInt256(fuzzed_data_provider);
    const uint256 pro_tx_hash = ConsumeUInt256(fuzzed_data_provider);

    if (msg_type == NetMsgType::QCONTRIB) {
        llmq::CDKGContribution msg;
        msg.llmqType = llmq_type;
        msg.quorumHash = quorum_hash;
        msg.proTxHash = pro_tx_hash;
        const size_t n = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 4);
        msg.vvec = std::make_shared<std::vector<CBLSPublicKey>>();
        for (size_t i = 0; i < n; ++i) {
            msg.vvec->push_back(MakeDeterministicBLSSecretKey(i + 1).GetPublicKey());
        }
        msg.contributions = std::make_shared<CBLSIESMultiRecipientObjects<CBLSSecretKey>>();
        msg.contributions->InitEncrypt(n);
        ds << msg;
    } else if (msg_type == NetMsgType::QCOMPLAINT) {
        llmq::CDKGComplaint msg;
        msg.llmqType = llmq_type;
        msg.quorumHash = quorum_hash;
        msg.proTxHash = pro_tx_hash;
        const size_t n = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 8);
        msg.badMembers.resize(n);
        msg.complainForMembers.resize(n);
        for (size_t i = 0; i < n; ++i) {
            msg.badMembers[i] = fuzzed_data_provider.ConsumeBool();
            msg.complainForMembers[i] = fuzzed_data_provider.ConsumeBool();
        }
        ds << msg;
    } else if (msg_type == NetMsgType::QJUSTIFICATION) {
        llmq::CDKGJustification msg;
        msg.llmqType = llmq_type;
        msg.quorumHash = quorum_hash;
        msg.proTxHash = pro_tx_hash;
        const size_t n = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 4);
        for (size_t i = 0; i < n; ++i) {
            msg.contributions.emplace_back(static_cast<uint32_t>(i), MakeDeterministicBLSSecretKey(i + 10));
        }
        ds << msg;
    } else if (msg_type == NetMsgType::QPCOMMITMENT) {
        llmq::CDKGPrematureCommitment msg;
        msg.llmqType = llmq_type;
        msg.quorumHash = quorum_hash;
        msg.proTxHash = pro_tx_hash;
        const size_t n = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 8);
        msg.validMembers.resize(n);
        for (size_t i = 0; i < n; ++i) {
            msg.validMembers[i] = fuzzed_data_provider.ConsumeBool();
        }
        msg.quorumPublicKey = MakeDeterministicBLSSecretKey(42).GetPublicKey();
        msg.quorumVvecHash = ConsumeUInt256(fuzzed_data_provider);
        ds << msg;
    } else {
        return ConsumeRandomLengthByteVector(fuzzed_data_provider, 4096);
    }
    return {UCharCast(ds.data()), UCharCast(ds.data()) + ds.size()};
}

} // namespace

FUZZ_TARGET(llmq_messages, .init = initialize_llmq_messages)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    ConnmanTestMsg& connman = *static_cast<ConnmanTestMsg*>(g_setup->m_node.connman.get());
    auto& chainman = static_cast<TestChainstateManager&>(*g_setup->m_node.chainman);
    SetMockTime(1610000000);
    chainman.ResetIbd();

    LOCK(NetEventsInterface::g_msgproc_mutex);

    CNode& p2p_node = *ConsumeNodeAsUniquePtr(fuzzed_data_provider).release();
    connman.AddTestNode(p2p_node);
    FillNode(fuzzed_data_provider, connman, p2p_node);
    if (fuzzed_data_provider.ConsumeBool()) {
        const uint256 pro_tx_hash = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 16));
        const uint256 pubkey_hash = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(100, 116));
        (void)connman.TryMarkVerified(p2p_node.GetId(), pro_tx_hash, pubkey_hash);
    }
    SetMockTime(ConsumeTime(fuzzed_data_provider));

    CSerializedNetMsg net_msg;
    net_msg.m_type = fuzzed_data_provider.PickValueInArray(LLMQ_MESSAGE_TYPES);
    if (fuzzed_data_provider.ConsumeBool()) {
        net_msg.data = BuildTypedDKGPayload(net_msg.m_type, fuzzed_data_provider);
    } else {
        net_msg.data = ConsumeRandomLengthByteVector(fuzzed_data_provider, 16384);
    }

    // Exercise DKG wire-framing and typed structural checks directly alongside P2P handler dispatch
    if (net_msg.m_type == NetMsgType::QCONTRIB || net_msg.m_type == NetMsgType::QCOMPLAINT ||
        net_msg.m_type == NetMsgType::QJUSTIFICATION || net_msg.m_type == NetMsgType::QPCOMMITMENT) {
        const Consensus::LLMQType check_type = fuzzed_data_provider.PickValueInArray(ALL_LLMQ_TYPES);
        if (const auto params_opt = Params().GetLLMQ(check_type)) {
            DataStream wire_ds{net_msg.data};
            (void)llmq::CheckDKGMessageWireStructure(net_msg.m_type, wire_ds, *params_opt);
            DataStream typed_ds{net_msg.data};
            try {
                if (net_msg.m_type == NetMsgType::QCONTRIB) {
                    llmq::CDKGContribution msg;
                    typed_ds >> msg;
                    (void)llmq::CheckDKGMessageStructure(msg, *params_opt);
                } else if (net_msg.m_type == NetMsgType::QCOMPLAINT) {
                    llmq::CDKGComplaint msg;
                    typed_ds >> msg;
                    (void)llmq::CheckDKGMessageStructure(msg, *params_opt);
                } else if (net_msg.m_type == NetMsgType::QJUSTIFICATION) {
                    llmq::CDKGJustification msg;
                    typed_ds >> msg;
                    (void)llmq::CheckDKGMessageStructure(msg, *params_opt);
                } else if (net_msg.m_type == NetMsgType::QPCOMMITMENT) {
                    llmq::CDKGPrematureCommitment msg;
                    typed_ds >> msg;
                    (void)llmq::CheckDKGMessageStructure(msg, *params_opt);
                }
            } catch (const std::ios_base::failure&) {
            }
        }
    }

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

FUZZ_TARGET(llmq_commitment_verify, .init = initialize_llmq_commitment)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    llmq::CFinalCommitment qc;
    if (fuzzed_data_provider.ConsumeBool()) {
        DataStream ds{ConsumeRandomLengthByteVector(fuzzed_data_provider, 2048)};
        try {
            ds >> qc;
        } catch (const std::ios_base::failure&) {
            return;
        }
    } else {
        const Consensus::LLMQType llmq_type = fuzzed_data_provider.PickValueInArray(ALL_LLMQ_TYPES);
        const auto params_opt = Params().GetLLMQ(llmq_type);
        if (!params_opt.has_value()) return;
        qc = llmq::CFinalCommitment(*params_opt, ConsumeUInt256(fuzzed_data_provider));
        qc.nVersion = fuzzed_data_provider.ConsumeIntegralInRange<uint16_t>(0, 5);
        qc.quorumIndex = fuzzed_data_provider.ConsumeIntegralInRange<int16_t>(-2, 16);
        const size_t n_signers =
            fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, static_cast<size_t>(params_opt->size) + 2);
        qc.signers.resize(n_signers);
        for (size_t i = 0; i < n_signers; ++i)
            qc.signers[i] = fuzzed_data_provider.ConsumeBool();
        const size_t n_valid = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, static_cast<size_t>(params_opt->size) +
                                                                                          2);
        qc.validMembers.resize(n_valid);
        for (size_t i = 0; i < n_valid; ++i)
            qc.validMembers[i] = fuzzed_data_provider.ConsumeBool();
        if (fuzzed_data_provider.ConsumeBool()) {
            const CBLSSecretKey sk = MakeDeterministicBLSSecretKey(
                fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 16));
            qc.quorumPublicKey = sk.GetPublicKey();
            qc.quorumVvecHash = ConsumeUInt256(fuzzed_data_provider);
            qc.quorumSig = sk.Sign(qc.quorumHash);
            qc.membersSig = sk.Sign(qc.quorumVvecHash);
        }
    }

    (void)qc.CountSigners();
    (void)qc.CountValidMembers();
    (void)qc.GetBLSScheme();
    (void)qc.IsNull();
    for (const auto type : ALL_LLMQ_TYPES) {
        if (const auto params_opt = Params().GetLLMQ(type)) {
            (void)qc.VerifyNull(*params_opt);
            (void)qc.VerifySizes(*params_opt);
        }
    }
    (void)qc.ToJson();
}
