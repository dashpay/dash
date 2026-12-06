// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/commitment.h>

#include <evo/deterministicmns.h>
#include <llmq/utils.h>
#include <util/helpers.h>
#include <util/std23.h>

#include <chainparams.h>
#include <checkqueue.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <logging.h>
#include <validation.h>

#include <algorithm>
#include <ranges>

namespace llmq
{

CFinalCommitment::CFinalCommitment(const Consensus::LLMQParams& params, const uint256& _quorumHash) :
        llmqType(params.type),
        quorumHash(_quorumHash),
        signers(params.size),
        validMembers(params.size)
{
}

bool CFinalCommitment::VerifySignatureAsync(const llmq::UtilParameters& util_params,
                                            CCheckQueueControl<utils::BlsCheck>* queue_control,
                                            const BLSScheme block_scheme) const
{
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    if (!llmq_params_opt.has_value()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid llmqType=%d\n", quorumHash.ToString(),
                 std23::to_underlying(llmqType));
        return false;
    }
    const auto& llmq_params = llmq_params_opt.value();
    // A quorum on BLS24-509 has one scheme, whatever the block's scheme of BLS12-381 is. Its members
    // sign with their operator keys of that curve.
    const BLSScheme scheme{llmq_params.bls24 ? BLSScheme::Bls24 : block_scheme};

    // Reachable directly from CQuorumBlockProcessor::ProcessBlock(), not only via Verify(), so
    // repeat its parentless-base check here.
    if (util_params.m_base_index->pprev == nullptr) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] parentless quorum base block\n", quorumHash.ToString());
        return false;
    }

    auto members = utils::GetAllQuorumMembers(llmqType, util_params);
    if (llmq_params.is_single_member() && members.empty()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] no quorum members\n", quorumHash.ToString());
        return false;
    }

    uint256 commitmentHash = BuildCommitmentHash(llmq_params.type, quorumHash, validMembers, quorumPublicKey,
                                                 quorumVvecHash, scheme);
    if (LogAcceptDebug(BCLog::LLMQ)) {
        std::stringstream ss3;
        for (const auto& mn : members) {
            ss3 << mn->proTxHash.ToString().substr(0, 4) << " | ";
        }
        LogPrint(BCLog::LLMQ, "CFinalCommitment::%s members[%s] quorumPublicKey[%s] commitmentHash[%s]\n", __func__,
                 ss3.str(), quorumPublicKey.ToString(), commitmentHash.ToString());
    }
    std::string qsig_id_string{strprintf("CFinalCommitment -- q[%s] invalid quorum signature", quorumHash.ToString())};
    if (queue_control) {
        std::vector<utils::BlsCheck> vChecks;
        std::vector<CBLSPublicKey> public_keys;
        public_keys.push_back(quorumPublicKey);
        vChecks.emplace_back(quorumSig, public_keys, commitmentHash, qsig_id_string, scheme);
        queue_control->Add(std::move(vChecks));
    } else {
        // The quorum's signature, then the members'
        if (!quorumSig.VerifyInsecure(quorumPublicKey, commitmentHash, scheme)) {
            LogPrint(BCLog::LLMQ, "%s\n", qsig_id_string);
            return false;
        }
    }
    if (llmq_params.is_single_member()) {
        LogPrintf("pubkey operator: %s\n", members[0]->pdmnState->OperatorKey().ToString());
        if (!membersSig.VerifyInsecure(members[0]->pdmnState->QuorumOperatorKey(llmq_params.bls24), commitmentHash, scheme)) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid member signature\n", quorumHash.ToString());
            return false;
        }
    } else {
        std::vector<CBLSPublicKey> memberPubKeys;
        for (const auto i : util::irange(members.size())) {
            if (!signers[i]) {
                continue;
            }
            memberPubKeys.emplace_back(members[i]->pdmnState->QuorumOperatorKey(llmq_params.bls24));
        }
        std::string members_id_string{
            strprintf("CFinalCommitment -- q[%s] invalid aggregated members signature", quorumHash.ToString())};
        if (queue_control) {
            std::vector<utils::BlsCheck> vChecks;
            vChecks.emplace_back(membersSig, memberPubKeys, commitmentHash, members_id_string, scheme);
            queue_control->Add(std::move(vChecks));
        } else {
            if (!utils::VerifyMembersSig(membersSig, memberPubKeys, commitmentHash, scheme)) {
                LogPrint(BCLog::LLMQ, "%s\n", members_id_string);
                return false;
            }
        }
    }
    return true;
}


bool CFinalCommitment::Verify(const llmq::UtilParameters& util_params, const std::optional<BLSScheme> sig_scheme) const
{
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    if (!llmq_params_opt.has_value()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid llmqType=%d\n", quorumHash.ToString(), std23::to_underlying(llmqType));
        return false;
    }
    const auto& llmq_params = llmq_params_opt.value();

    // A quorum base block must have a parent; genesis can never host a quorum. quorumHash is
    // attacker-supplied (a mined commitment or an unsolicited qfcommit), and the members lookup
    // below dereferences m_base_index->pprev, so reject it explicitly here.
    if (util_params.m_base_index->pprev == nullptr) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] parentless quorum base block\n", quorumHash.ToString());
        return false;
    }

    const uint16_t expected_nversion{
        CFinalCommitment::GetVersion(llmq_params, IsQuorumRotationEnabled(llmq_params, util_params.m_base_index),
                                     DeploymentActiveAfter(util_params.m_base_index, util_params.m_chainman.GetConsensus(),
                                                           Consensus::DEPLOYMENT_V19))};
    if (nVersion == 0 || nVersion != expected_nversion) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid nVersion=%d expected=%d\n", quorumHash.ToString(), nVersion, expected_nversion);
        return false;
    }

    if (util_params.m_base_index->GetBlockHash() != quorumHash) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid quorumHash\n", quorumHash.ToString());
        return false;
    }

    if ((util_params.m_base_index->nHeight % llmq_params.dkgInterval) != quorumIndex) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid quorumIndex=%d\n", quorumHash.ToString(), quorumIndex);
        return false;
    }

    if (!VerifySizes(llmq_params)) {
        return false;
    }

    if (CountValidMembers() < llmq_params.minSize) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid validMembers count. validMembersCount=%d\n", quorumHash.ToString(), CountValidMembers());
        return false;
    }
    if (CountSigners() < llmq_params.minSize) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid signers count. signersCount=%d\n", quorumHash.ToString(), CountSigners());
        return false;
    }
    if (!quorumPublicKey.IsValid()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid quorumPublicKey\n", quorumHash.ToString());
        return false;
    }
    if (!llmq_params.is_single_member() && quorumVvecHash.IsNull()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid quorumVvecHash\n", quorumHash.ToString());
        return false;
    }
    if (!membersSig.IsValid()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid membersSig\n", quorumHash.ToString());
        return false;
    }
    if (!quorumSig.IsValid()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid vvecSig\n", quorumHash.ToString());
        return false;
    }
    auto members = utils::GetAllQuorumMembers(llmqType, util_params);
    if (LogAcceptDebug(BCLog::LLMQ)) {
        std::stringstream ss;
        std::stringstream ss2;
        for (const auto i : util::irange(llmq_params.size)) {
            ss << "v[" << i << "]=" << validMembers[i];
            ss2 << "s[" << i << "]=" << signers[i];
        }
        LogPrint(BCLog::LLMQ, "CFinalCommitment::%s mns[%d] validMembers[%s] signers[%s]\n", __func__, members.size(), ss.str(), ss2.str());
    }

    for (const auto i : std::views::iota(members.size(), static_cast<size_t>(llmq_params.size))) {
        if (validMembers[i]) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid validMembers bitset. bit %d should not be set\n", quorumHash.ToString(), i);
            return false;
        }
        if (signers[i]) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid signers bitset. bit %d should not be set\n", quorumHash.ToString(), i);
            return false;
        }
    }

    if (sig_scheme && !VerifySignatureAsync(util_params, /*queue_control=*/nullptr, *sig_scheme)) {
        return false;
    }

    LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] VALID QUORUM\n", quorumHash.ToString());

    return true;
}

bool CFinalCommitment::VerifyNull() const
{
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    if (!llmq_params_opt.has_value()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s]invalid llmqType=%d\n", quorumHash.ToString(), std23::to_underlying(llmqType));
        return false;
    }

    if (!IsNull() || !VerifySizes(llmq_params_opt.value())) {
        return false;
    }

    return true;
}

bool CFinalCommitment::VerifySizes(const Consensus::LLMQParams& params) const
{
    if (signers.size() != static_cast<size_t>(params.size)) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid signers.size=%d\n", quorumHash.ToString(), signers.size());
        return false;
    }
    if (validMembers.size() != static_cast<size_t>(params.size)) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid validMembers.size=%d\n", quorumHash.ToString(),
                 validMembers.size());
        return false;
    }
    return true;
}

bool CheckLLMQCommitment(const llmq::UtilParameters& util_params, const CFinalCommitmentTxPayload& qcTx, TxValidationState& state)
{
    const auto& llmq_params_opt = Params().GetLLMQ(qcTx.commitment.llmqType);
    if (!llmq_params_opt.has_value()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] GetLLMQ failed for llmqType[%d]\n",
                 util_params.m_base_index->nHeight, std23::to_underlying(qcTx.commitment.llmqType));
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-commitment-type");
    }

    if (LogAcceptDebug(BCLog::LLMQ)) {
        // Clamp to validMembers.size() because the wire-format DYNBITSET may be smaller than
        // llmq_params.size for malformed payloads; VerifySizes() below catches the mismatch.
        std::stringstream ss;
        const auto log_size = std::min<size_t>(llmq_params_opt->size, qcTx.commitment.validMembers.size());
        for (const auto i : util::irange(log_size)) {
            ss << "v[" << i << "]=" << qcTx.commitment.validMembers[i];
        }
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- %s llmqType[%d] validMembers[%s] signers[]\n", __func__,
                                 int(qcTx.commitment.llmqType), ss.str());
    }

    if (qcTx.nVersion == 0 || qcTx.nVersion > CFinalCommitmentTxPayload::CURRENT_VERSION) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] invalid qcTx.nVersion[%d]\n",
                 util_params.m_base_index->nHeight, qcTx.nVersion);
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-version");
    }

    if (qcTx.nHeight != static_cast<uint32_t>(util_params.m_base_index->nHeight + 1)) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] invalid qcTx.nHeight[%d]\n", util_params.m_base_index->nHeight,
                 qcTx.nHeight);
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-height");
    }

    // Quorum types come and go with pqai2. From its activation a type that is not enabled at a block has
    // no place in it, a null commitment included; a type on BLS24-509 has none before either, and a commitment of one
    // is of a version of its curve. Otherwise a block with a null commitment of a type that is not enabled stays as
    // valid as it has been, at any version
    const auto& consensus{util_params.m_chainman.GetConsensus()};
    if (DeploymentEnabled(consensus, Consensus::DEPLOYMENT_PQAI2)) {
        const bool active{
            DeploymentActiveAfter(util_params.m_base_index, util_params.m_chainman, Consensus::DEPLOYMENT_PQAI2)};
        if ((active || llmq_params_opt->bls24) &&
            !util_params.m_chainman.IsQuorumTypeEnabled(qcTx.commitment.llmqType, util_params.m_base_index)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-type-not-enabled");
        }
        if (qcTx.commitment.IsBls24Version() != llmq_params_opt->bls24) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-version");
        }
    }

    const CBlockIndex* pQuorumBaseBlockIndex =
        WITH_LOCK(::cs_main, return util_params.m_chainman.m_blockman.LookupBlockIndex(qcTx.commitment.quorumHash));
    if (pQuorumBaseBlockIndex == nullptr) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-quorum-hash");
    }

    if (pQuorumBaseBlockIndex != util_params.m_base_index->GetAncestor(pQuorumBaseBlockIndex->nHeight)) {
        // not part of active chain
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-quorum-hash");
    }

    if (qcTx.commitment.IsNull()) {
        if (!qcTx.commitment.VerifyNull()) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] invalid qcTx.commitment[%s] VerifyNull failed\n",
                     util_params.m_base_index->nHeight, qcTx.commitment.quorumHash.ToString());
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-invalid-null");
        }
        return true;
    }

    if (!qcTx.commitment.Verify(util_params.replace_index(pQuorumBaseBlockIndex), std::nullopt)) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] invalid qcTx.commitment[%s] Verify failed\n",
                 util_params.m_base_index->nHeight, qcTx.commitment.quorumHash.ToString());
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-invalid");
    }

    LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] CheckLLMQCommitment VALID\n", util_params.m_base_index->nHeight);

    return true;
}

uint256 BuildCommitmentHash(Consensus::LLMQType llmqType, const uint256& blockHash,
                            const std::vector<bool>& validMembers, const CBLSPublicKey& pubKey, const uint256& vvecHash,
                            const BLSScheme pubkey_scheme)
{
    HashWriter hw{};
    hw << llmqType;
    hw << blockHash;
    hw << DYNBITSET(validMembers);
    pubKey.Serialize(hw, pubkey_scheme);
    hw << vvecHash;
    return hw.GetHash();
}

} // namespace llmq
