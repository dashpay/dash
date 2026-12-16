// Copyright (c) 2023-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/ehf_signals.h>

#include <bls/bls.h>
#include <bls/scheme.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <evo/mnhftx.h>
#include <gsl/pointers.h>
#include <index/txindex.h> // g_txindex
#include <llmq/commitment.h>
#include <llmq/params.h>
#include <llmq/quorums.h>
#include <llmq/quorumsman.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <logging.h>
#include <primitives/transaction.h>
#include <sync.h>
#include <uint256.h>
#include <validation.h>

#include <algorithm>
#include <map>
#include <memory>
#include <optional>
#include <stdint.h>
#include <string>
#include <unordered_map>
#include <utility>
#include <variant>

namespace llmq {
CEHFSignalsHandler::CEHFSignalsHandler(ChainstateManager& chainman, CMNHFManager& mnhfman, CSigningManager& sigman,
                                       CSigSharesManager& shareman, const CQuorumManager& qman) :
    m_chainman(chainman),
    m_mnhfman(mnhfman),
    sigman(sigman),
    shareman(shareman),
    qman(qman)
{
    sigman.RegisterRecoveredSigsListener(this);
}

CEHFSignalsHandler::~CEHFSignalsHandler()
{
    sigman.UnregisterRecoveredSigsListener(this);
}

static bool IsSignalWindowOpen(const Consensus::BIP9Deployment& deployment, int64_t time_past)
{
    return deployment.nStartTime != Consensus::BIP9Deployment::NEVER_ACTIVE && deployment.nStartTime <= time_past &&
           time_past <= deployment.nTimeout;
}

void CEHFSignalsHandler::UpdatedBlockTip(const CBlockIndex* const pindexNew)
{
    if (!DeploymentActiveAfter(pindexNew, Params().GetConsensus(), Consensus::DEPLOYMENT_V20)) return;

    const auto ehfSignals = m_mnhfman.GetSignalsStage(pindexNew);
    const int64_t time_past = pindexNew->GetMedianTimePast();
    for (int i = 0; i < Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++i) {
        const auto pos{static_cast<Consensus::DeploymentPos>(i)};
        const auto& deployment{Params().GetConsensus().vDeployments[pos]};
        // Skip deployments that do not use dip0023
        if (!deployment.useEHF) continue;
        // v24 follows evo_shares without signing it; a later release signs it once Platform supports
        // EvoNode shares and payouts
        if (pos == Consensus::DEPLOYMENT_EVO_SHARES) continue;
        // ecdsa_freeze is followed without being signed; a later release signs it if ECDSA has to be retired
        if (pos == Consensus::DEPLOYMENT_ECDSA_FREEZE) continue;
        // IsValidMNActivation() is permissive for validation (it accepts bits of NEVER_ACTIVE deployments
        // and bits outside of any window), so only sign inside the deployment's own start/timeout window
        if (!IsSignalWindowOpen(deployment, time_past)) continue;
        // Try to sign only activable deployments that haven't been mined yet
        if (ehfSignals.find(deployment.bit) == ehfSignals.end() &&
            IsValidMNActivation(m_chainman.GetConsensus(), deployment.bit, time_past)) {
            trySignEHFSignal(deployment.bit, pindexNew);
        }
    }
}

void CEHFSignalsHandler::trySignEHFSignal(int bit, const CBlockIndex* const pindex)
{
    MNHFTxPayload mnhfPayload;
    mnhfPayload.signal.versionBit = bit;
    const uint256 requestId = mnhfPayload.GetRequestId();

    const Consensus::LLMQType& llmqType = Params().GetConsensus().llmqTypeMnhf;
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    if (!llmq_params_opt.has_value()) {
        return;
    }
    // Once DEPLOYMENT_PQAI is active a signal is valid only while its quorum is among the keepOldConnections
    // newest; a signal that missed that deadline is signed again. pindex may lag the chain the replacement
    // quorum is selected from, so the stored signal is judged at the current tip.
    const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_chainman.ActiveTip())};
    CRecoveredSig stored;
    const bool stale{DeploymentActiveAfter(tip, m_chainman, Consensus::DEPLOYMENT_PQAI) &&
                     sigman.GetRecoveredSigForId(llmqType, requestId, stored) &&
                     std::ranges::none_of(qman.ScanQuorums(llmqType, tip, llmq_params_opt->keepOldConnections),
                                          [&](const auto& q) { return q->qc->quorumHash == stored.getQuorumHash(); })};
    if (!stale && sigman.HasRecoveredSigForId(llmqType, requestId)) {
        WITH_LOCK(cs, ids.insert(requestId));

        LogPrint(BCLog::EHF, "CEHFSignalsHandler::trySignEHFSignal: already signed bit=%d at height=%d id=%s\n", bit, pindex->nHeight, requestId.ToString());
        // no need to sign same message one more time
        return;
    }
    if (stale) {
        LogPrint(BCLog::EHF, "CEHFSignalsHandler::trySignEHFSignal: signal of bit=%d by quorum %s is no longer valid, signing again at height=%d\n",
                 bit, stored.getQuorumHash().ToString(), tip->nHeight);
        sigman.TruncateRecoveredSig(llmqType, requestId);
    }

    const CChain& active_chain = *WITH_LOCK(::cs_main, return &m_chainman.ActiveChain());
    const auto quorum = llmq::SelectQuorumForSigning(llmq_params_opt.value(), active_chain, qman, requestId);
    if (!quorum) {
        LogPrintf("CEHFSignalsHandler::trySignEHFSignal no quorum for id=%s\n", requestId.ToString());
        return;
    }

    LogPrint(BCLog::EHF, "CEHFSignalsHandler::trySignEHFSignal: bit=%d at height=%d id=%s\n", bit, pindex->nHeight, requestId.ToString());
    mnhfPayload.signal.quorumHash = quorum->qc->quorumHash;
    const uint256 msgHash = mnhfPayload.PrepareTx().GetHash();

    WITH_LOCK(cs, ids.insert(requestId));
    shareman.AsyncSignIfMember(llmqType, requestId, msgHash, quorum->qc->quorumHash, false, true);
}

RecoveredSigResult CEHFSignalsHandler::HandleNewRecoveredSig(const CRecoveredSig& recoveredSig)
{
    // A quorum on BLS24-509 signs for no role yet
    if (Consensus::LLMQCurve(recoveredSig.getLlmqType()) == BLSCurve::Bls24_509) {
        return std::monostate{};
    }
    if (g_txindex) {
        g_txindex->BlockUntilSyncedToCurrentChain();
    }

    if (WITH_LOCK(cs, return ids.find(recoveredSig.getId()) == ids.end())) {
        // Do nothing, it's not for this handler
        return std::monostate{};
    }

    const auto ehfSignals = m_mnhfman.GetSignalsStage(WITH_LOCK(::cs_main, return m_chainman.ActiveTip()));
    MNHFTxPayload mnhfPayload;
    for (const auto& deployment : Params().GetConsensus().vDeployments) {
        // skip deployments that do not use dip0023 or that have already been mined
        if (!deployment.useEHF || ehfSignals.find(deployment.bit) != ehfSignals.end()) continue;

        mnhfPayload.signal.versionBit = deployment.bit;
        const uint256 expectedId = mnhfPayload.GetRequestId();
        LogPrint(BCLog::EHF, "CEHFSignalsHandler::HandleNewRecoveredSig expecting ID=%s received=%s\n", expectedId.ToString(), recoveredSig.getId().ToString());
        if (recoveredSig.getId() != expectedId) {
            // wrong deployment! Check the next one
            continue;
        }

        mnhfPayload.signal.quorumHash = recoveredSig.getQuorumHash();
        mnhfPayload.signal.sig = recoveredSig.sig.Get();

        CMutableTransaction tx = mnhfPayload.PrepareTx();

        CTransactionRef tx_to_sent = MakeTransactionRef(std::move(tx));
        LogPrintf("CEHFSignalsHandler::HandleNewRecoveredSig Special EHF TX is created hash=%s\n",
                  tx_to_sent->GetHash().ToString());
        LOCK(::cs_main);
        const MempoolAcceptResult result = m_chainman.ProcessTransaction(tx_to_sent);
        if (result.m_result_type == MempoolAcceptResult::ResultType::VALID) {
            return tx_to_sent;
        }
        LogPrintf("CEHFSignalsHandler::HandleNewRecoveredSig -- AcceptToMemoryPool failed: %s\n",
                  result.m_state.ToString());
        return std::monostate{};
    }
    return std::monostate{};
}
} // namespace llmq
