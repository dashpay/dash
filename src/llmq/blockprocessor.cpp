// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/blockprocessor.h>

#include <evo/deterministicmns.h>
#include <evo/evodb.h>
#include <evo/specialtx.h>
#include <llmq/commitment.h>
#include <llmq/utils.h>
#include <util/check.h>
#include <util/helpers.h>
#include <util/std23.h>

#include <bls/bls24_enabled.h>
#include <chain.h>
#include <chainparams.h>
#include <checkqueue.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <net.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <saltedhasher.h>
#include <streams.h>
#include <sync.h>
#include <validation.h>

#include <algorithm>
#include <map>
#include <ranges>
#include <set>
#include <utility>

static void PreComputeQuorumMembers(CDeterministicMNManager& dmnman, llmq::CQuorumSnapshotManager& qsnapman,
                                    const ChainstateManager& chainman, const CBlockIndex* pindex, bool reset_cache)
{
    for (const Consensus::LLMQParams& params : llmq::GetEnabledQuorumParams(chainman, pindex->pprev)) {
        if (llmq::IsQuorumRotationEnabled(params, pindex) && (pindex->nHeight % params.dkgInterval == 0)) {
            llmq::utils::GetAllQuorumMembers(params.type, {dmnman, qsnapman, chainman, pindex}, reset_cache);
        }
    }
}

namespace llmq
{
static const std::string DB_MINED_COMMITMENT = "q_mc";
static const std::string DB_MINED_COMMITMENT_BY_INVERSED_HEIGHT = "q_mcih";
static const std::string DB_MINED_COMMITMENT_BY_INVERSED_HEIGHT_Q_INDEXED = "q_mcihi";

// Written only into a snapshot chainstate's EvoDB.
static const std::string DB_SCAN_COVERAGE = "q_scov";

template <typename T>
static bool SerializedEqual(const T& lhs, const T& rhs)
{
    DataStream lhs_stream{};
    DataStream rhs_stream{};
    lhs_stream << lhs;
    rhs_stream << rhs;
    return lhs_stream.size() == rhs_stream.size() &&
           std::equal(lhs_stream.begin(), lhs_stream.end(), rhs_stream.begin());
}

CQuorumBlockProcessor::CQuorumBlockProcessor(ChainstateManager& chainman, CDeterministicMNManager& dmnman, CEvoDB& evoDb,
                                             CQuorumSnapshotManager& qsnapman,
                                             CCheckQueue<utils::BlsCheck>& bls_queue,
                                             const evo::StateOrigin& origin) :
    m_chainman{chainman},
    m_dmnman{dmnman},
    m_evoDb{evoDb},
    m_qsnapman{qsnapman},
    m_origin{origin},
    m_bls_queue{bls_queue}
{
    mapMinedCommitmentBlockCache.Init(m_chainman.GetConsensus());
}

CQuorumBlockProcessor::~CQuorumBlockProcessor() = default;

MessageProcessingResult CQuorumBlockProcessor::ProcessMessage(const CNode& peer, std::string_view msg_type,
                                                              DataStream& vRecv,
                                                              const ConsumeRequestFn& consume_request)
{
    if (msg_type != NetMsgType::QFCOMMITMENT) {
        return {};
    }
    //! For the log lines of the lambdas below, in which __func__ names the lambda
    const auto& func{__func__};

    // A commitment of a quorum type on BLS24-509 costs 36 M instructions to decode, against 1.5 M on BLS12-381,
    // and a peer is not scored for one that is merely of no use (an unknown block, a quorum that is mined or too
    // old). So for such a type nothing is decoded before every check that needs no key has passed. What follows
    // is what follows on BLS12-381: the two signatures are verified, at a cost that hardly grows with the number
    // of signers (utils::VerifyMembersSig), and a commitment that fails ends the connection it came on
    // (PeerManagerImpl::MaybeDiscourageAndDisconnect).
    // Only where the deployment is active. Until then a node does with a message that names such a type what a
    // node of a network without the curve does (below).
    const bool bls24_type{
        bls24::Enabled() && vRecv.size() > 2 &&
        Consensus::IsBls24LLMQ(static_cast<Consensus::LLMQType>(std::to_integer<uint8_t>(vRecv.data()[2])))};
    const bool bls24_message{bls24_type &&
                             GetBls24State(m_chainman, WITH_LOCK(::cs_main, return m_chainman.ActiveTip())).enabled};
    const auto unrequested = [&] {
        LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s -- unrequested commitment from peer=%d\n", func,
                 peer.GetId());
        return MessageProcessingResult{
            MisbehavingError{UNREQUESTED_OBJECT_MISBEHAVIOR_SCORE, "unrequested quorum commitment"}};
    };

    // Note: no m_to_erase, the request is consumed by the solicitation check.
    MessageProcessingResult ret;
    if (bls24_type && !bls24_message) {
        // Without the curve the type is not known and the two versions of its commitments are unknown ones, whose
        // key and signatures are read as those of BLS12-381. The message is read so, which throws where it throws
        // there; the hash that is asked for is that of what was read; and what was asked for is of a type that
        // does not exist. Nothing of it reaches the curve.
        const bls24::WithoutCurve as_without_the_curve;
        CFinalCommitment unknown;
        vRecv >> unknown;
        if (!consume_request(CInv{MSG_QUORUM_FINAL_COMMITMENT, ::SerializeHash(unknown)})) return unrequested();
        LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s -- invalid commitment type %d from peer=%d\n", __func__,
                 std23::to_underlying(unknown.llmqType), peer.GetId());
        ret.m_error = MisbehavingError{100};
        return ret;
    }
    const CBlockIndex* pQuorumBaseBlockIndex{nullptr};
    //! Everything that asks for no key and no signature of the commitment. With `shallow` the
    //! commitment has only what stands before its keys. True if the message is dealt with.
    const auto checked_without_keys = [&](const CFinalCommitment& c, bool shallow) {
        if (!shallow && c.IsNull()) {
            LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s -- null commitment from peer=%d\n", func, peer.GetId());
            ret.m_error = MisbehavingError{100};
            return true;
        }

        const auto& llmq_params_opt = m_chainman.GetParams().GetLLMQ(c.llmqType);
        if (!llmq_params_opt.has_value()) {
            LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s -- invalid commitment type %d from peer=%d\n", func,
                     std23::to_underlying(c.llmqType), peer.GetId());
            ret.m_error = MisbehavingError{100};
            return true;
        }
        const auto type = c.llmqType;

        // Verify that quorumHash is part of the active chain and that it's the first block in the DKG interval
        {
            LOCK(::cs_main);
            const auto& active_chainstate = m_chainman.ActiveChainstate();
            pQuorumBaseBlockIndex = active_chainstate.m_blockman.LookupBlockIndex(c.quorumHash);
            if (pQuorumBaseBlockIndex == nullptr) {
                LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s -- unknown block %s in commitment, peer=%d\n",
                         func, c.quorumHash.ToString(), peer.GetId());
                // can't really punish the node here, as we might simply be the one that is on the wrong chain or not
                // fully synced
                return true;
            }
            if (active_chainstate.m_chain.Tip()->GetAncestor(pQuorumBaseBlockIndex->nHeight) != pQuorumBaseBlockIndex) {
                LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s -- block %s not in active chain, peer=%d\n", func,
                         c.quorumHash.ToString(), peer.GetId());
                // same, can't punish
                return true;
            }
            if (int quorumHeight = pQuorumBaseBlockIndex->nHeight -
                                   (pQuorumBaseBlockIndex->nHeight % llmq_params_opt->dkgInterval) + int{c.quorumIndex};
                quorumHeight != pQuorumBaseBlockIndex->nHeight) {
                LogPrint(BCLog::LLMQ,
                         "CQuorumBlockProcessor::%s -- block %s is not the first block in the DKG interval, peer=%d\n",
                         func, c.quorumHash.ToString(), peer.GetId());
                ret.m_error = MisbehavingError{100};
                return true;
            }
            if (pQuorumBaseBlockIndex->nHeight < (active_chainstate.m_chain.Height() - llmq_params_opt->dkgInterval)) {
                LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s -- block %s is too old, peer=%d\n", func,
                         c.quorumHash.ToString(), peer.GetId());
                // NOTE: do not punish here, a peer that is still catching up relays commitments that are
                // recent at its own tip
                return true;
            }
            if (!DeploymentActiveAfter(pQuorumBaseBlockIndex, m_chainman.GetConsensus(), Consensus::DEPLOYMENT_V19)) {
                return true;
            }
            // No block takes a commitment of a type that is not enabled, so none is worth its verification. Without
            // a score, as for a quorum that is too old.
            // Where the deployment is active: until then every type is dealt with as without the curve.
            if (m_chainman.GetConsensus().HasBls24Quorums() &&
                GetBls24State(m_chainman, active_chainstate.m_chain.Tip()).enabled &&
                !m_chainman.IsQuorumTypeEnabled(type, active_chainstate.m_chain.Tip())) {
                LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s -- commitment of type %d, which is not enabled, peer=%d\n",
                         func, std23::to_underlying(type), peer.GetId());
                return true;
            }
            if (HasMinedCommitment(type, c.quorumHash)) {
                LogPrint(BCLog::LLMQ,
                         "CQuorumBlockProcessor::%s -- commitment for quorum hash[%s], type[%d], quorumIndex[%d] is "
                         "already mined, peer=%d\n",
                         func, c.quorumHash.ToString(), std23::to_underlying(type), c.quorumIndex, peer.GetId());
                // NOTE: do not punish here
                return true;
            }
        }

        {
            // Check if we already got a better one locally
            // We do this before verifying the commitment to avoid DoS
            LOCK(minableCommitmentsCs);
            auto k = std::make_pair(type, c.quorumHash);
            auto it = minableCommitmentsByQuorum.find(k);
            if (it != minableCommitmentsByQuorum.end()) {
                auto jt = minableCommitments.find(it->second);
                if (jt != minableCommitments.end() && jt->second.CountSigners() >= c.CountSigners()) {
                    return true;
                }
            }
        }

        return false;
    };

    CFinalCommitment qc;
    uint256 raw_hash;
    if (bls24_message) {
        // The hash that was announced is that of the bytes: asked before anything is decoded
        raw_hash = Hash(MakeUCharSpan(vRecv));
        if (!consume_request(CInv{MSG_QUORUM_FINAL_COMMITMENT, raw_hash})) return unrequested();
        CFinalCommitment before_keys;
        bool read_before_keys{false};
        size_t keys_size{0};
        try {
            SpanReader reader{MakeUCharSpan(vRecv)};
            reader >> before_keys.nVersion >> before_keys.llmqType >> before_keys.quorumHash;
            if (before_keys.IsIndexed()) reader >> before_keys.quorumIndex;
            reader >> DYNBITSET(before_keys.signers) >> DYNBITSET(before_keys.validMembers);
            keys_size = reader.size();
            read_before_keys = true;
        } catch (const std::ios_base::failure&) {
            // Read in full below, which fails the same way
        }
        if (read_before_keys && checked_without_keys(before_keys, /*shallow=*/true)) return ret;
        // What is left is the quorum's key, the hash of its verification vector and the two signatures, to the
        // byte. A message that ends inside them would be decoded up to there and end in an exception that scores
        // nothing, as often as a peer sends one.
        if (const BLSScheme scheme{before_keys.GetBLSScheme()};
            read_before_keys &&
            keys_size != CBLSPublicKey::SizeFor(scheme) + uint256::size() + 2 * CBLSSignature::SizeFor(scheme)) {
            LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s -- commitment of %d bytes after its members, peer=%d\n",
                     __func__, keys_size, peer.GetId());
            ret.m_error = MisbehavingError{100, "malformed quorum commitment"};
            return ret;
        }
    }

    vRecv >> qc;

    if (bls24_message) {
        if (::SerializeHash(qc) != raw_hash) return unrequested();
    } else if (!consume_request(CInv{MSG_QUORUM_FINAL_COMMITMENT, ::SerializeHash(qc)})) {
        // A QFCOMMITMENT is only ever sent in reply to a GETDATA (see ProcessGetData), so one we never
        // asked this peer for was pushed at us. Drop it up front: most of the checks below reject
        // without scoring the peer -- deliberately, since we may just be lagging behind -- so an
        // unsolicited peer could otherwise repeat the block lookups and map probes indefinitely. A bare
        // announcement deliberately does not qualify: it would let the peer authorise its own payload by
        // sending INV first.
        return unrequested();
    }

    if (checked_without_keys(qc, /*shallow=*/false)) return ret;

    if (!qc.Verify({m_dmnman, m_qsnapman, m_chainman, pQuorumBaseBlockIndex}, BLSScheme::Basic)) {
        LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s -- commitment for quorum %s:%d is not valid quorumIndex[%d] nversion[%d], peer=%d\n",
                 __func__, qc.quorumHash.ToString(),
                 std23::to_underlying(qc.llmqType), qc.quorumIndex, qc.nVersion, peer.GetId());
        if (bls24_message) RememberRefusedCommitment(raw_hash);
        ret.m_error = MisbehavingError{100};
        return ret;
    }

    LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s -- received commitment for quorum %s:%d, validMembers=%d, signers=%d, peer=%d\n", __func__,
             qc.quorumHash.ToString(), std23::to_underlying(qc.llmqType), qc.CountValidMembers(), qc.CountSigners(), peer.GetId());

    if (auto inv_opt = AddMineableCommitment(qc)) {
        ret.m_inventory.emplace_back(inv_opt.value());
    }
    return ret;
}

bool CQuorumBlockProcessor::ProcessBlock(Chainstate& chainstate, const CBlock& block, gsl::not_null<const CBlockIndex*> pindex, BlockValidationState& state, bool fJustCheck, bool fBLSChecks)
{
    AssertLockHeld(::cs_main);

    const auto blockHash = pindex->GetBlockHash();

    if (!DeploymentActiveAt(*pindex, m_chainman.GetConsensus(), Consensus::DEPLOYMENT_DIP0003)) {
        return true;
    }

    PreComputeQuorumMembers(m_dmnman, m_qsnapman, m_chainman, pindex, /*reset_cache=*/false);

    std::multimap<Consensus::LLMQType, CFinalCommitment> qcs;
    if (!GetCommitmentsFromBlock(block, pindex, qcs, state)) {
        return false;
    }

    // The following checks make sure that there is always a (possibly null) commitment while in the mining phase
    // until the first non-null commitment has been mined. After the non-null commitment, no other commitments are
    // allowed, including null commitments.
    // Note: must only check quorums that were enabled at the _previous_ block height to match mining logic
    for (const Consensus::LLMQParams& params : GetEnabledQuorumParams(m_chainman, pindex->pprev)) {
        // skip these checks when replaying blocks after the crash
        if (chainstate.m_chain.Tip() == nullptr) {
            break;
        }

        const size_t numCommitmentsRequired = GetNumCommitmentsRequired(params, chainstate.m_chain, pindex->nHeight);
        const auto numCommitmentsInNewBlock = qcs.count(params.type);

        if (numCommitmentsRequired < numCommitmentsInNewBlock) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-not-allowed");
        }

        if (numCommitmentsRequired > numCommitmentsInNewBlock) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-missing");
        }
        if (IsQuorumRotationEnabled(params, pindex)) {
            LogPrintf("[ProcessBlock] h[%d] numCommitmentsRequired[%d] numCommitmentsInNewBlock[%d]\n", pindex->nHeight, numCommitmentsRequired, numCommitmentsInNewBlock);
        }
    }

    // ProcessCommitment accepts a commitment identical to the stored one, so
    // rotation's multiple commitments per type need an explicit per-block check.
    // It runs before the signature checks, so a duplicate is rejected cheaply.
    // Null commitments stay exempt: they were never subject to bad-qc-dup.
    std::set<std::pair<Consensus::LLMQType, uint256>> seen_quorums;
    for (const auto& [_, qc] : qcs) {
        if (!qc.IsNull() && !seen_quorums.emplace(qc.llmqType, qc.quorumHash).second) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-dup");
        }
    }

    if (fBLSChecks) {
        const BLSScheme bls_scheme{BLSSchemeAfter(pindex->pprev, m_chainman.GetConsensus())};
        CCheckQueueControl<utils::BlsCheck> queue_control(&m_bls_queue);
        for (const auto& [_, qc] : qcs) {
            if (qc.IsNull()) continue;
            const auto* pQuorumBaseBlockIndex = chainstate.m_blockman.LookupBlockIndex(qc.quorumHash);
            if (pQuorumBaseBlockIndex == nullptr) {
                LogPrint(BCLog::LLMQ, "[ProcessBlock] h[%d] unexpectedly failed due to no known pindex for hash[%s]\n",
                         pindex->nHeight, qc.quorumHash.ToString());
                return false;
            }
            qc.VerifySignatureAsync({m_dmnman, m_qsnapman, m_chainman, pQuorumBaseBlockIndex}, &queue_control,
                                    bls_scheme);
        }

        if (!queue_control.Wait()) {
            // at least one check failed
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-invalid");
        }
    }
    for (const auto& [_, qc] : qcs) {
        if (!ProcessCommitment(chainstate, pindex->nHeight, blockHash, qc, state, fJustCheck)) {
            LogPrintf("[ProcessBlock] failed h[%d] llmqType[%d] version[%d] quorumIndex[%d] quorumHash[%s]\n", pindex->nHeight, std23::to_underlying(qc.llmqType), qc.nVersion, qc.quorumIndex, qc.quorumHash.ToString());
            return false;
        }
    }

    if (!fJustCheck) {
        std::vector<MinedCommitmentRef> mined;
        for (const auto& [_, qc] : qcs) {
            if (qc.IsNull()) continue;
            // ProcessCommitment rejected the block if a quorum base block is unknown
            mined.push_back({qc.llmqType, int{qc.quorumIndex},
                             Assert(chainstate.m_blockman.LookupBlockIndex(qc.quorumHash))});
        }
        LOCK(m_qc_hashes_cache_mutex);
        m_recent_mined.emplace_back(blockHash, std::move(mined));
        if (m_recent_mined.size() > 8) m_recent_mined.pop_front();
    }

    return true;
}

// We store a mapping from minedHeight->quorumHeight in the DB
// minedHeight is inversed so that entries are traversable in reversed order
static std::tuple<std::string, Consensus::LLMQType, uint32_t> BuildInversedHeightKey(Consensus::LLMQType llmqType, int nMinedHeight)
{
    // nMinedHeight must be converted to big endian to make it comparable when serialized
    return std::make_tuple(DB_MINED_COMMITMENT_BY_INVERSED_HEIGHT, llmqType, htobe32_internal(std::numeric_limits<uint32_t>::max() - nMinedHeight));
}

static std::tuple<std::string, Consensus::LLMQType, int, uint32_t> BuildInversedHeightKeyIndexed(Consensus::LLMQType llmqType, int nMinedHeight, int quorumIndex)
{
    // nMinedHeight must be converted to big endian to make it comparable when serialized
    return std::make_tuple(DB_MINED_COMMITMENT_BY_INVERSED_HEIGHT_Q_INDEXED, llmqType, quorumIndex, htobe32_internal(std::numeric_limits<uint32_t>::max() - nMinedHeight));
}

static bool IsMiningPhase(const Consensus::LLMQParams& llmqParams, const CChain& active_chain, int nHeight)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);

    // Note: This function can be called for new blocks
    assert(nHeight <= active_chain.Height() + 1);

    int quorumCycleStartHeight = nHeight - (nHeight % llmqParams.dkgInterval);
    int quorumCycleMiningStartHeight = quorumCycleStartHeight + llmqParams.dkgMiningWindowStart;
    int quorumCycleMiningEndHeight = quorumCycleStartHeight + llmqParams.dkgMiningWindowEnd;

    return nHeight >= quorumCycleMiningStartHeight && nHeight <= quorumCycleMiningEndHeight;
}

bool CQuorumBlockProcessor::ProcessCommitment(Chainstate& chainstate, int nHeight, const uint256& blockHash, const CFinalCommitment& qc,
                                              BlockValidationState& state, bool fJustCheck)
{
    AssertLockHeld(::cs_main);

    const auto& llmq_params_opt = m_chainman.GetParams().GetLLMQ(qc.llmqType);
    if (!llmq_params_opt.has_value()) {
        LogPrint(BCLog::LLMQ, "%s -- invalid commitment type %d\n", __func__, std23::to_underlying(qc.llmqType));
        return false;
    }
    const auto& llmq_params = llmq_params_opt.value();

    uint256 quorumHash = GetQuorumBlockHash(llmq_params, chainstate.m_chain, nHeight, qc.quorumIndex);

    LogPrint(BCLog::LLMQ,
             "%s -- processing commitment for block height=%d, type=%d, quorumIndex=%d, quorumHash=%s, signers=%s, "
             "validMembers=%d, quorumPublicKey=%s "
             "fJustCheck[%d] processing commitment from block.\n",
             __func__, nHeight, std23::to_underlying(qc.llmqType), qc.quorumIndex, quorumHash.ToString(), qc.CountSigners(),
             qc.CountValidMembers(), qc.quorumPublicKey.ToString(), fJustCheck);

    // skip `bad-qc-block` checks below when replaying blocks after the crash
    if (chainstate.m_chain.Tip() == nullptr) {
        quorumHash = qc.quorumHash;
    }

    if (quorumHash.IsNull()) {
        LogPrint(BCLog::LLMQ,
                 "%s -- height=%d, type=%d, quorumIndex=%d, quorumHash=%s, signers=%s, validMembers=%d, "
                 "quorumPublicKey=%s quorumHash is null.\n",
                 __func__, nHeight, std23::to_underlying(qc.llmqType), qc.quorumIndex, quorumHash.ToString(), qc.CountSigners(),
                 qc.CountValidMembers(), qc.quorumPublicKey.ToString());
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-block");
    }
    if (quorumHash != qc.quorumHash) {
        LogPrint(BCLog::LLMQ,
                 "%s -- height=%d, type=%d, quorumIndex=%d, quorumHash=%s, qc.quorumHash=%s signers=%s, "
                 "validMembers=%d, quorumPublicKey=%s non equal quorumHash.\n",
                 __func__, nHeight, std23::to_underlying(qc.llmqType), qc.quorumIndex, quorumHash.ToString(),
                 qc.quorumHash.ToString(), qc.CountSigners(), qc.CountValidMembers(), qc.quorumPublicKey.ToString());
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-block");
    }

    if (qc.IsNull()) {
        if (!qc.VerifyNull()) {
            LogPrint(BCLog::LLMQ,
                     "%s -- height=%d, type=%d, quorumIndex=%d, quorumHash=%s, signers=%s, validMembers=%dqc "
                     "verifynull failed.\n",
                     __func__, nHeight, std23::to_underlying(qc.llmqType), qc.quorumIndex, quorumHash.ToString(),
                     qc.CountSigners(), qc.CountValidMembers());
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-invalid-null");
        }
        return true;
    }

    const auto stored_commitment = GetMinedCommitment(llmq_params.type, quorumHash);
    if (!stored_commitment.first.IsNull() &&
        !SerializedEqual(stored_commitment, std::make_pair(qc, blockHash))) {
        // Preserve the existing duplicate-commitment result while allowing an
        // exact block re-derivation to proceed through all validation below.
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-dup");
    }

    if (!IsMiningPhase(llmq_params, chainstate.m_chain, nHeight)) {
        // should not happen as it's already handled in ProcessBlock
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-height");
    }

    const auto* pQuorumBaseBlockIndex = chainstate.m_blockman.LookupBlockIndex(qc.quorumHash);
    if (pQuorumBaseBlockIndex == nullptr) {
        LogPrint(BCLog::LLMQ, "%s -- unexpectedly failed due to no known pindex for hash[%s]\n", __func__,
                 qc.quorumHash.ToString());
        return false;
    }

    // we don't validate signatures here; they already validated on previous step
    if (!qc.Verify({m_dmnman, m_qsnapman, m_chainman, pQuorumBaseBlockIndex}, std::nullopt)) {
        LogPrint(BCLog::LLMQ,
                 "%s -- height=%d, type=%d, quorumIndex=%d, quorumHash=%s, signers=%s, validMembers=%d, "
                 "quorumPublicKey=%s qc verify failed.\n",
                 __func__, nHeight, std23::to_underlying(qc.llmqType), qc.quorumIndex, quorumHash.ToString(), qc.CountSigners(),
                 qc.CountValidMembers(), qc.quorumPublicKey.ToString());
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-invalid");
    }

    if (fJustCheck) {
        return true;
    }

    bool rotation_enabled = IsQuorumRotationEnabled(llmq_params, pQuorumBaseBlockIndex);

    if (rotation_enabled) {
        LogPrint(BCLog::LLMQ, "%s -- height[%d] pQuorumBaseBlockIndex[%d] quorumIndex[%d] qversion[%d] Built\n",
                 __func__, nHeight, pQuorumBaseBlockIndex->nHeight, qc.quorumIndex, qc.nVersion);
    }

    // Store commitment in DB. A WriteDerived mismatch is local EvoDB
    // corruption, not a statement about the block: abort the node instead of
    // marking the block consensus-invalid and punishing the relaying peer.
    auto cacheKey = std::make_pair(llmq_params.type, quorumHash);
    if (!m_evoDb.WriteDerived(std::make_pair(DB_MINED_COMMITMENT, cacheKey), std::make_pair(qc, blockHash))) {
        return FatalError(m_chainman.GetNotifications(), state, strprintf("CQuorumBlockProcessor::%s -- EvoDB quorum commitment mismatch for quorum %s",
                                          __func__, quorumHash.ToString()));
    }

    if (rotation_enabled) {
        m_evoDb.Write(BuildInversedHeightKeyIndexed(llmq_params.type, nHeight, int{qc.quorumIndex}), pQuorumBaseBlockIndex->nHeight);
    } else {
        m_evoDb.Write(BuildInversedHeightKey(llmq_params.type, nHeight), pQuorumBaseBlockIndex->nHeight);
    }

    // Only once this commitment's state change is complete, so the caches can never be
    // repopulated from a half-updated view. Callers all hold cs_main today, but the
    // invalidation should not depend on that.
    DropQcHashesCache(llmq_params.type, quorumHash);

    WITH_LOCK(minableCommitmentsCs, mapMinedCommitmentBlockCache.erase(qc.llmqType, qc.quorumHash));

    LogPrint(BCLog::LLMQ, "%s -- processed commitment from block. type=%d, quorumIndex=%d, quorumHash=%s\n", __func__,
             std23::to_underlying(qc.llmqType), qc.quorumIndex, quorumHash.ToString());

    return true;
}

void CQuorumBlockProcessor::DropQcHashesCache(Consensus::LLMQType llmqType, const uint256& quorumHash)
{
    LOCK(m_qc_hashes_cache_mutex);
    m_quorums_cached.clear();
    m_qc_hashes_cached.clear();
    m_qc_indexed_hashes_cached.clear();
    m_qc_hashes_lru.erase(llmqType, quorumHash);
}

std::optional<std::pair<QcHashMap, QcIndexedHashMap>> CQuorumBlockProcessor::GetQcHashes(const CBlockIndex* pindexPrev) const
{
    auto quorums = GetActiveCommitmentsCached(pindexPrev);

    LOCK(m_qc_hashes_cache_mutex);
    if (quorums == m_quorums_cached) {
        return std::make_pair(m_qc_hashes_cached, m_qc_indexed_hashes_cached);
    }

    // Quorums set is different, reset cached values
    m_quorums_cached.clear();
    m_qc_hashes_cached.clear();
    m_qc_indexed_hashes_cached.clear();
    if (!m_qc_hashes_lru.IsInitialized()) {
        m_qc_hashes_lru.Init(m_chainman.GetConsensus());
    }

    for (const auto& [llmqType, vecBlockIndexes] : quorums) {
        const auto& llmq_params_opt = m_chainman.GetParams().GetLLMQ(llmqType);
        assert(llmq_params_opt.has_value());
        bool rotation_enabled = IsQuorumRotationEnabled(llmq_params_opt.value(), pindexPrev);
        auto& vec_hashes = m_qc_hashes_cached[llmqType];
        vec_hashes.reserve(vecBlockIndexes.size());
        auto& map_indexed_hashes = m_qc_indexed_hashes_cached[llmqType];
        for (const auto& blockIndex : vecBlockIndexes) {
            uint256 block_hash{blockIndex->GetBlockHash()};

            std::pair<uint256, int> qc_hash;
            if (!m_qc_hashes_lru.get(llmqType, block_hash, qc_hash)) {
                auto [pqc, dummy_hash] = GetMinedCommitment(llmqType, block_hash);
                if (dummy_hash == uint256::ZERO) {
                    // this should never happen
                    return std::nullopt;
                }
                qc_hash.first = ::SerializeHash(pqc);
                qc_hash.second = rotation_enabled ? pqc.quorumIndex : 0;
                m_qc_hashes_lru.insert(llmqType, block_hash, qc_hash);
            }
            if (rotation_enabled) {
                map_indexed_hashes[qc_hash.second] = qc_hash.first;
            } else {
                vec_hashes.emplace_back(qc_hash.first);
            }
        }
    }
    std::swap(m_quorums_cached, quorums);
    return std::make_pair(m_qc_hashes_cached, m_qc_indexed_hashes_cached);
}

bool CQuorumBlockProcessor::UndoBlock(const Chainstate& chainstate, const CBlock& block, gsl::not_null<const CBlockIndex*> pindex)
{
    AssertLockHeld(::cs_main);

    PreComputeQuorumMembers(m_dmnman, m_qsnapman, m_chainman, pindex, /*reset_cache=*/true);

    {
        LOCK(m_qc_hashes_cache_mutex);
        m_active_quorums_block.SetNull();
        m_active_quorums.clear();
        m_recent_mined.clear();
    }

    std::multimap<Consensus::LLMQType, CFinalCommitment> qcs;
    if (BlockValidationState dummy; !GetCommitmentsFromBlock(block, pindex, qcs, dummy)) {
        return false;
    }

    for (auto& [_, qc2] : qcs) {
        auto& qc = qc2; // cannot capture structured binding into lambda
        if (qc.IsNull()) {
            continue;
        }

        m_evoDb.Erase(std::make_pair(DB_MINED_COMMITMENT, std::make_pair(qc.llmqType, qc.quorumHash)));

        const auto& llmq_params_opt = m_chainman.GetParams().GetLLMQ(qc.llmqType);
        assert(llmq_params_opt.has_value());

        if (IsQuorumRotationEnabled(llmq_params_opt.value(), pindex)) {
            m_evoDb.Erase(BuildInversedHeightKeyIndexed(qc.llmqType, pindex->nHeight, int{qc.quorumIndex}));
        } else {
            m_evoDb.Erase(BuildInversedHeightKey(qc.llmqType, pindex->nHeight));
        }

        // Only once this commitment's state change is complete; see ProcessCommitment.
        DropQcHashesCache(qc.llmqType, qc.quorumHash);

        WITH_LOCK(minableCommitmentsCs, mapMinedCommitmentBlockCache.erase(qc.llmqType, qc.quorumHash));

        // if a reorg happened, we should allow to mine this commitment later
        AddMineableCommitment(qc);
    }

    return true;
}

void CQuorumBlockProcessor::RemoveMineableCommitmentsForBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindex)
{
    AssertLockHeld(::cs_main);

    // Below DIP0003 a transaction's type means nothing, and one typed as a commitment has no payload
    if (!DeploymentActiveAt(*pindex, m_chainman.GetConsensus(), Consensus::DEPLOYMENT_DIP0003)) return;

    std::multimap<Consensus::LLMQType, CFinalCommitment> qcs;
    if (BlockValidationState dummy; !Assume(GetCommitmentsFromBlock(block, pindex, qcs, dummy))) {
        return;
    }

    LOCK(minableCommitmentsCs);
    for (const auto& [_, qc] : qcs) {
        if (qc.IsNull()) continue;
        minableCommitmentsByQuorum.erase(std::make_pair(qc.llmqType, qc.quorumHash));
        minableCommitments.erase(::SerializeHash(qc));
    }
}

std::shared_ptr<const CFinalCommitmentTxPayload> CQuorumBlockProcessor::GetCommitmentTxPayload(const CTransaction& tx) const
{
    const uint256& tx_hash{tx.GetHash()};
    {
        LOCK(m_commitment_payload_mutex);
        if (std::shared_ptr<const CFinalCommitmentTxPayload> cached; m_commitment_payload_cache.get(tx_hash, cached)) {
            return cached;
        }
    }
    auto opt_qc = GetTxPayload<CFinalCommitmentTxPayload>(tx);
    if (!opt_qc) {
        return nullptr;
    }
    auto payload = std::make_shared<const CFinalCommitmentTxPayload>(std::move(*opt_qc));
    LOCK(m_commitment_payload_mutex);
    m_commitment_payload_cache.insert(tx_hash, payload);
    return payload;
}

bool CQuorumBlockProcessor::GetCommitmentsFromBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindex, std::multimap<Consensus::LLMQType, CFinalCommitment>& ret, BlockValidationState& state) const
{
    AssertLockHeld(::cs_main);

    const auto& consensus = m_chainman.GetConsensus();

    ret.clear();

    for (const auto& tx : block.vtx) {
        if (tx->nType == TRANSACTION_QUORUM_COMMITMENT) {
            const auto opt_qc = GetCommitmentTxPayload(*tx);
            if (!opt_qc) {
                // should not happen as it was verified before processing the block
                LogPrint(BCLog::LLMQ, "CQuorumBlockProcessor::%s height=%d GetTxPayload fails\n", __func__, pindex->nHeight);
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-payload");
            }
            const auto& qc = *opt_qc;

            const auto& llmq_params_opt = m_chainman.GetParams().GetLLMQ(qc.commitment.llmqType);
            if (!llmq_params_opt.has_value()) {
                // should not happen as it was verified before processing the block
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-commitment-type");
            }

            // only allow one commitment per type and per block (This was changed with rotation)
            if (!IsQuorumRotationEnabled(llmq_params_opt.value(), pindex)) {
                if (ret.count(qc.commitment.llmqType) != 0) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-dup");
                }
            }

            ret.emplace(qc.commitment.llmqType, qc.commitment);
        }
    }

    if (!DeploymentActiveAt(*pindex, consensus, Consensus::DEPLOYMENT_DIP0003) && !ret.empty()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-premature");
    }

    return true;
}

size_t CQuorumBlockProcessor::GetNumCommitmentsRequired(const Consensus::LLMQParams& llmqParams, const CChain& chain, int nHeight) const
{
    AssertLockHeld(::cs_main);

    if (!IsMiningPhase(llmqParams, chain, nHeight)) return 0;

    // Note: This function can be called for new blocks
    assert(nHeight <= chain.Height() + 1);
    const auto* const pindex = chain.Height() < nHeight ? chain.Tip() : chain.Tip()->GetAncestor(nHeight);

    bool rotation_enabled = IsQuorumRotationEnabled(llmqParams, pindex);
    size_t quorums_num = rotation_enabled ? llmqParams.signingActiveQuorumCount : 1;
    size_t ret{0};

    for (const auto quorumIndex : util::irange(quorums_num)) {
        uint256 quorumHash = GetQuorumBlockHash(llmqParams, chain, nHeight, quorumIndex);
        if (!quorumHash.IsNull() && !HasMinedCommitment(llmqParams.type, quorumHash, chain)) ++ret;
    }

    return ret;
}

// WARNING: This method returns uint256() on the first block of the DKG interval (because the block hash is not known yet)
uint256 CQuorumBlockProcessor::GetQuorumBlockHash(const Consensus::LLMQParams& llmqParams, const CChain& active_chain, int nHeight, int quorumIndex)
{
    AssertLockHeld(::cs_main);

    int quorumStartHeight = nHeight - (nHeight % llmqParams.dkgInterval) + quorumIndex;

    const CBlockIndex* pindex = active_chain[quorumStartHeight];
    if (pindex == nullptr) {
        LogPrint(BCLog::LLMQ, "[GetQuorumBlockHash] llmqType[%d] h[%d] qi[%d] quorumStartHeight[%d] quorumHash[EMPTY]\n", std23::to_underlying(llmqParams.type), nHeight, quorumIndex, quorumStartHeight);
        return {};
    }

    return pindex->GetBlockHash();
}

bool CQuorumBlockProcessor::LacksQuorumHistory() const
{
    // A snapshot chainstate holds the commitments mined above its base and
    // only the carried ones at or below it, where DIP3 may already have let
    // quorums be mined.
    return m_origin.FromSnapshot() && m_origin.SnapshotBaseHeight() >= m_chainman.GetConsensus().DIP0003Height;
}

ScanSequenceEnd CQuorumBlockProcessor::SequenceEnd(Consensus::LLMQType llmqType, bool indexed, size_t sequence) const
{
    AssertLockNotHeld(m_evoDb.cs);
    // Full history, or a snapshot base no quorum can precede, holds every
    // commitment mined on its chain.
    if (!LacksQuorumHistory()) return ScanSequenceEnd::END;
    const auto llmq_params{m_chainman.GetParams().GetLLMQ(llmqType)};
    if (!llmq_params) return ScanSequenceEnd::UNKNOWN;
    // A family the type never writes is empty: a type is indexed exactly when
    // it rotates, and a rotating type is enabled exactly when rotation is
    // (both follow DIP0024 at the cycle base).
    if (llmq_params->useRotation != indexed) return ScanSequenceEnd::END;
    const auto coverage{GetScanCoverage(llmqType)};
    return coverage ? coverage->End(sequence) : ScanSequenceEnd::UNKNOWN;
}

bool CQuorumBlockProcessor::ShortScanIsComplete(Consensus::LLMQType llmqType, bool indexed, size_t sequence,
                                                const CBlockIndex* pindex) const
{
    const auto& consensus{m_chainman.GetConsensus()};
    // A scan from below DIP3, or from genesis, is complete: no commitment can
    // be mined there.
    const int first_minable_height{std::max(1, consensus.DIP0003Height)};
    if (pindex->nHeight < first_minable_height) return true;
    // The missing history holds a commitment of `llmqType` only if one may
    // have been mined at a height up to both `pindex` and the base. A
    // deployment-gated type stays enabled once enabled, and the types DIP0024
    // retires are enabled from DIP3 on, so a type enabled at neither end of
    // that range has none in it. Callers release the EvoDB lock first:
    // deployment state may read EvoDB.
    if (LacksQuorumHistory()) {
        const int last_missing_height{std::min(pindex->nHeight, m_origin.SnapshotBaseHeight())};
        if (last_missing_height < first_minable_height) return true;
        const CBlockIndex* last_missing{pindex->GetAncestor(last_missing_height)};
        if (!m_chainman.IsQuorumTypeEnabled(llmqType, last_missing->pprev) &&
            !m_chainman.IsQuorumTypeEnabled(llmqType, pindex->GetAncestor(first_minable_height)->pprev)) {
            return true;
        }
    }
    // A scan running out where its sequence ends has found everything mined;
    // anywhere else it would need history this chainstate lacks, so its
    // result is unknown, not short.
    return SequenceEnd(llmqType, indexed, sequence) == ScanSequenceEnd::END;
}

void CQuorumBlockProcessor::RequireSatisfiedScan(Consensus::LLMQType llmqType, bool indexed, size_t sequence,
                                                 const CBlockIndex* pindex, const char* func) const
{
    if (ShortScanIsComplete(llmqType, indexed, sequence, pindex)) return;
    throw BlockDataUnavailableError(
        strprintf("%s: commitments of LLMQ type %d at or below the snapshot base are not available", func,
                  std23::to_underlying(llmqType)));
}

bool CQuorumBlockProcessor::HasMinedCommitment(Consensus::LLMQType llmqType, const uint256& quorumHash) const
{
    LOCK(::cs_main);
    return HasMinedCommitment(llmqType, quorumHash, m_chainman.ActiveChain());
}

bool CQuorumBlockProcessor::HasMinedCommitment(Consensus::LLMQType llmqType, const uint256& quorumHash,
                                                const CChain& chain) const
{
    AssertLockHeld(::cs_main);

    uint256 mined_block_hash;
    bool cached;
    {
        LOCK(minableCommitmentsCs);
        cached = mapMinedCommitmentBlockCache.get(llmqType, quorumHash, mined_block_hash);
    }
    if (!cached) {
        mined_block_hash = GetMinedCommitment(llmqType, quorumHash).second;
        // Do not negatively cache. Snapshot activation seeds EvoDB directly,
        // outside ProcessCommitment's normal cache-invalidation path.
        if (!mined_block_hash.IsNull()) {
            LOCK(minableCommitmentsCs);
            mapMinedCommitmentBlockCache.insert(llmqType, quorumHash, mined_block_hash);
        } else if (LacksQuorumHistory()) {
            // A snapshot chainstate holds every commitment for a quorum above
            // its base, but of the history at or below it only the newest: a
            // miss there means "never mined" only where that can be proven.
            const CBlockIndex* quorum_base{m_chainman.m_blockman.LookupBlockIndex(quorumHash)};
            if (quorum_base != nullptr && m_origin.IsCarried(quorum_base->nHeight) &&
                !ProvenNeverMined(llmqType, quorum_base)) {
                throw BlockDataUnavailableError(
                    strprintf("%s: commitment for quorum %s at or below the snapshot base is not available", __func__,
                              quorumHash.ToString()));
            }
        }
    }

    const CBlockIndex* mined_block = m_chainman.m_blockman.LookupBlockIndex(mined_block_hash);
    return mined_block != nullptr && chain.Contains(mined_block);
}

bool CQuorumBlockProcessor::ProvenNeverMined(Consensus::LLMQType llmqType,
                                             gsl::not_null<const CBlockIndex*> quorum_index) const
{
    AssertLockHeld(::cs_main);
    const auto llmq_params_opt{m_chainman.GetParams().GetLLMQ(llmqType)};
    if (!llmq_params_opt) return true;
    const auto& llmq_params{*llmq_params_opt};
    // Only the base's chain can have mined it, only at a quorum height of an
    // enabled type.
    const CBlockIndex* base{m_chainman.m_blockman.LookupBlockIndex(*Assert(m_origin.SnapshotBase()))};
    if (base == nullptr) return false;
    if (base->GetAncestor(quorum_index->nHeight) != quorum_index) return true;
    const int offset{quorum_index->nHeight % llmq_params.dkgInterval};
    const bool rotation{IsQuorumRotationEnabled(llmq_params, quorum_index)};
    if (offset >= (rotation ? llmq_params.signingActiveQuorumCount : 1) ||
        !m_chainman.IsQuorumTypeEnabled(llmqType, quorum_index->pprev)) {
        return true;
    }
    // The carried commitments are the newest of their sequence, so a quorum no
    // older than the oldest of them would be among them, and a sequence that
    // ends proves there is nothing older either. A family the scans do not
    // read is not carried at all.
    if (rotation != llmq_params.useRotation) return false;
    const size_t sequence{rotation ? static_cast<size_t>(offset) : 0};
    if (SequenceEnd(llmqType, rotation, sequence) == ScanSequenceEnd::END) return true;
    const auto carried{rotation ? GetMinedCommitmentsByQuorumIndexUntilBlock(llmqType, base, offset, 2)
                                : GetMinedCommitmentsUntilBlock(llmqType, base,
                                                                std::max(llmq_params.signingActiveQuorumCount + 1,
                                                                         llmq_params.keepOldConnections))};
    return !carried.empty() && quorum_index->nHeight >= carried.back()->nHeight;
}

bool CQuorumBlockProcessor::SeedMinedCommitment(Consensus::LLMQType llmqType, const uint256& quorum_hash,
                                                const CFinalCommitment& commitment, const uint256& mined_block_hash)
{
    AssertLockHeld(::cs_main);
    if (!Assume(m_evoDb.HasActiveTransaction())) return false;
    const auto llmq_params{m_chainman.GetParams().GetLLMQ(llmqType)};
    const CBlockIndex* mined_index{m_chainman.m_blockman.LookupBlockIndex(mined_block_hash)};
    const CBlockIndex* quorum_base_index{m_chainman.m_blockman.LookupBlockIndex(quorum_hash)};
    if (!llmq_params || mined_index == nullptr || quorum_base_index == nullptr) return false;
    m_evoDb.Write(std::make_pair(DB_MINED_COMMITMENT, std::make_pair(llmqType, quorum_hash)),
                  std::make_pair(commitment, mined_block_hash));
    // Replay ProcessCommitment's height index exactly: it drives the scans and
    // the first post-base CbTx quorum merkle root.
    if (IsQuorumRotationEnabled(*llmq_params, quorum_base_index)) {
        m_evoDb.Write(BuildInversedHeightKeyIndexed(llmqType, mined_index->nHeight, int{commitment.quorumIndex}),
                      quorum_base_index->nHeight);
    } else {
        m_evoDb.Write(BuildInversedHeightKey(llmqType, mined_index->nHeight), quorum_base_index->nHeight);
    }
    DropQcHashesCache(llmqType, quorum_hash);
    WITH_LOCK(m_qc_hashes_cache_mutex, m_active_quorums_block.SetNull());
    WITH_LOCK(minableCommitmentsCs, mapMinedCommitmentBlockCache.erase(llmqType, quorum_hash));
    return true;
}

bool CQuorumBlockProcessor::SeedScanCoverage(Consensus::LLMQType llmqType, const ScanCoverageRecord& coverage)
{
    if (!Assume(m_evoDb.HasActiveTransaction())) return false;
    m_evoDb.Write(std::make_pair(DB_SCAN_COVERAGE, llmqType), coverage);
    return true;
}

std::optional<ScanCoverageRecord> CQuorumBlockProcessor::GetScanCoverage(Consensus::LLMQType llmqType) const
{
    ScanCoverageRecord coverage;
    if (!m_evoDb.Read(std::make_pair(DB_SCAN_COVERAGE, llmqType), coverage) ||
        coverage.schema_version != ScanCoverageRecord::SCHEMA_VERSION) {
        return std::nullopt;
    }
    return coverage;
}

std::pair<CFinalCommitment, uint256> CQuorumBlockProcessor::GetMinedCommitment(Consensus::LLMQType llmqType,
                                                                               const uint256& quorumHash) const
{
    auto key = std::make_pair(DB_MINED_COMMITMENT, std::make_pair(llmqType, quorumHash));
    std::pair<CFinalCommitment, uint256> ret;
    if (!m_evoDb.Read(key, ret)) {
        return {CFinalCommitment{}, uint256::ZERO};
    }
    return ret;
}

// The returned quorums are in reversed order, so the most recent one is at index 0
std::vector<const CBlockIndex*> CQuorumBlockProcessor::GetMinedCommitmentsUntilBlock(
    Consensus::LLMQType llmqType, gsl::not_null<const CBlockIndex*> pindex, size_t maxCount, bool* unreadable) const
{
    AssertLockNotHeld(m_evoDb.cs);
    WAIT_LOCK(m_evoDb.cs, evodb_lock);

    auto dbIt = m_evoDb.GetCurTransaction().NewIteratorUniquePtr();

    auto firstKey = BuildInversedHeightKey(llmqType, pindex->nHeight);
    auto lastKey = BuildInversedHeightKey(llmqType, 0);

    dbIt->Seek(firstKey);

    std::vector<const CBlockIndex*> ret;
    ret.reserve(maxCount);

    bool read_failed{false};
    while (dbIt->Valid() && ret.size() < maxCount) {
        decltype(firstKey) curKey;
        int quorumHeight;
        if (!dbIt->GetKey(curKey) || curKey >= lastKey) {
            break;
        }
        if (std::get<0>(curKey) != DB_MINED_COMMITMENT_BY_INVERSED_HEIGHT || std::get<1>(curKey) != llmqType) {
            break;
        }

        if (uint32_t nMinedHeight = std::numeric_limits<uint32_t>::max() - be32toh_internal(std::get<2>(curKey));
                nMinedHeight > static_cast<uint32_t>(pindex->nHeight)) {
            break;
        }

        if (!dbIt->GetValue(quorumHeight)) {
            read_failed = true;
            break;
        }

        const auto* pQuorumBaseBlockIndex = pindex->GetAncestor(quorumHeight);
        assert(pQuorumBaseBlockIndex);
        ret.emplace_back(pQuorumBaseBlockIndex);

        dbIt->Next();
    }

    if (unreadable && (read_failed || dbIt->HasError())) {
        *unreadable = true;
        return ret;
    }
    if (ret.size() < maxCount) {
        dbIt.reset();
        REVERSE_LOCK(evodb_lock);
        RequireSatisfiedScan(llmqType, /*indexed=*/false, /*sequence=*/0, pindex, __func__);
    }
    return ret;
}

std::optional<const CBlockIndex*> CQuorumBlockProcessor::GetLastMinedCommitmentsByQuorumIndexUntilBlock(
    Consensus::LLMQType llmqType, const CBlockIndex* pindex, int quorumIndex, size_t cycle, bool* unreadable) const
{
    AssertLockNotHeld(m_evoDb.cs);
    WAIT_LOCK(m_evoDb.cs, evodb_lock);

    auto dbIt = m_evoDb.GetCurTransaction().NewIteratorUniquePtr();
    const auto not_found{[&](bool read_failed = false) -> std::optional<const CBlockIndex*> {
        if (unreadable && (read_failed || dbIt->HasError())) {
            *unreadable = true;
            return std::nullopt;
        }
        dbIt.reset();
        REVERSE_LOCK(evodb_lock);
        RequireSatisfiedScan(llmqType, /*indexed=*/true, static_cast<size_t>(quorumIndex), pindex,
                             "GetLastMinedCommitmentsByQuorumIndexUntilBlock");
        return std::nullopt;
    }};

    auto firstKey = BuildInversedHeightKeyIndexed(llmqType, pindex->nHeight, quorumIndex);
    auto lastKey = BuildInversedHeightKeyIndexed(llmqType, 0, quorumIndex);

    size_t currentCycle = 0;

    dbIt->Seek(firstKey);

    while (dbIt->Valid()) {
        decltype(firstKey) curKey;
        int quorumHeight;
        if (!dbIt->GetKey(curKey) || curKey >= lastKey) {
            return not_found();
        }
        if (std::get<0>(curKey) != DB_MINED_COMMITMENT_BY_INVERSED_HEIGHT_Q_INDEXED || std::get<1>(curKey) != llmqType) {
            return not_found();
        }

        if (uint32_t nMinedHeight = std::numeric_limits<uint32_t>::max() - be32toh_internal(std::get<3>(curKey));
                nMinedHeight > static_cast<uint32_t>(pindex->nHeight)) {
            return not_found();
        }

        if (!dbIt->GetValue(quorumHeight)) {
            return not_found(/*read_failed=*/true);
        }

        const auto* pQuorumBaseBlockIndex = pindex->GetAncestor(quorumHeight);
        assert(pQuorumBaseBlockIndex);

        if (currentCycle == cycle) {
            if (unreadable && dbIt->HasError()) *unreadable = true;
            return std::make_optional(pQuorumBaseBlockIndex);
        }

        currentCycle++;

        dbIt->Next();
    }

    return not_found();
}

std::vector<const CBlockIndex*> CQuorumBlockProcessor::GetMinedCommitmentsByQuorumIndexUntilBlock(
    Consensus::LLMQType llmqType, const CBlockIndex* pindex, int quorumIndex, size_t maxCount, bool* unreadable) const
{
    AssertLockNotHeld(m_evoDb.cs);
    LOCK(m_evoDb.cs);

    auto dbIt = m_evoDb.GetCurTransaction().NewIteratorUniquePtr();
    auto firstKey = BuildInversedHeightKeyIndexed(llmqType, pindex->nHeight, quorumIndex);
    auto lastKey = BuildInversedHeightKeyIndexed(llmqType, 0, quorumIndex);
    dbIt->Seek(firstKey);

    std::vector<const CBlockIndex*> ret;
    while (dbIt->Valid() && ret.size() < maxCount) {
        decltype(firstKey) curKey;
        int quorumHeight;
        if (!dbIt->GetKey(curKey) || curKey >= lastKey ||
            std::get<0>(curKey) != DB_MINED_COMMITMENT_BY_INVERSED_HEIGHT_Q_INDEXED ||
            std::get<1>(curKey) != llmqType || std::get<2>(curKey) != quorumIndex) {
            break;
        }
        if (std::numeric_limits<uint32_t>::max() - be32toh_internal(std::get<3>(curKey)) >
            static_cast<uint32_t>(pindex->nHeight)) {
            break;
        }
        if (!dbIt->GetValue(quorumHeight)) {
            if (unreadable) *unreadable = true;
            break;
        }
        ret.emplace_back(Assert(pindex->GetAncestor(quorumHeight)));
        dbIt->Next();
    }
    if (unreadable && dbIt->HasError()) *unreadable = true;
    return ret;
}

std::vector<const CBlockIndex*> CQuorumBlockProcessor::GetLastMinedCommitmentsPerQuorumIndexUntilBlock(
    Consensus::LLMQType llmqType, const CBlockIndex* pindex, size_t cycle, bool* unreadable) const
{
    const auto& llmq_params_opt = m_chainman.GetParams().GetLLMQ(llmqType);
    assert(llmq_params_opt.has_value());
    std::vector<const CBlockIndex*> ret;

    for (const auto quorumIndex : util::irange(llmq_params_opt->signingActiveQuorumCount)) {
        std::optional<const CBlockIndex*> q = GetLastMinedCommitmentsByQuorumIndexUntilBlock(llmqType, pindex, quorumIndex,
                                                                                             cycle, unreadable);
        if (q.has_value()) {
            ret.emplace_back(q.value());
        }
    }

    return ret;
}

std::vector<const CBlockIndex*> CQuorumBlockProcessor::GetMinedCommitmentsIndexedUntilBlock(Consensus::LLMQType llmqType, const CBlockIndex* pindex, size_t maxCount) const
{
    std::vector<const CBlockIndex*> ret;

    size_t cycle = 0;

    while (ret.size() < maxCount) {
        std::vector<const CBlockIndex*> cycleRet = GetLastMinedCommitmentsPerQuorumIndexUntilBlock(llmqType, pindex, cycle);

        if (cycleRet.empty()) {
            return ret;
        }

        size_t needToCopy = maxCount - ret.size();
        std::copy_n(cycleRet.begin(), std::min(needToCopy, cycleRet.size()), std::back_inserter(ret));
        cycle++;
    }

    return ret;
}

std::shared_ptr<const CQuorumBlockProcessor::ValidMemberSigners> CQuorumBlockProcessor::GetValidMemberSigners(
    const CFinalCommitment& qc, gsl::not_null<const CBlockIndex*> pQuorumBaseBlockIndex) const
{
    const uint256 qc_hash{::SerializeHash(qc)};
    if (auto it = m_valid_member_signers_cache.find(qc_hash); it != m_valid_member_signers_cache.end()) {
        return it->second.second;
    }

    const auto members = utils::GetAllQuorumMembers(qc.llmqType, {m_dmnman, m_qsnapman, m_chainman, pQuorumBaseBlockIndex});
    if (members.size() > qc.validMembers.size() || members.size() > qc.signers.size()) {
        return nullptr;
    }
    auto signers = std::make_shared<ValidMemberSigners>();
    for (size_t i = 0; i < members.size(); ++i) {
        if (qc.validMembers[i]) {
            signers->emplace_back(members[i]->proTxHash, qc.signers[i]);
        }
    }
    m_valid_member_signers_cache.try_emplace(qc_hash, pQuorumBaseBlockIndex->nHeight, signers);
    return signers;
}

std::shared_ptr<const SigningRecords> CQuorumBlockProcessor::GetSigningRecords(gsl::not_null<const CBlockIndex*> pindex,
                                                                                int window) const
{
    // Held throughout, so that DKG sessions starting at the same block gather the records only once
    LOCK(m_signing_records_mutex);
    const uint256 cache_key{::SerializeHash(std::make_pair(pindex->GetBlockHash(), window))};

    const int min_height{pindex->nHeight - window};
    std::vector<std::pair<Consensus::LLMQType, std::vector<const CBlockIndex*>>> quorums_by_type;
    {
        // While pindex is on the active chain, the mined commitments until pindex are those of its chain.
        // The check gates a cache hit too: a result cached while pindex was active must not be returned
        // once a reorg has disconnected pindex, or a vote would be cast from a block off the active chain.
        LOCK(::cs_main);
        if (!m_chainman.ActiveChain().Contains(pindex)) {
            return nullptr;
        }
        if (std::shared_ptr<const SigningRecords> cached; m_signing_records_cache.get(cache_key, cached)) {
            return cached;
        }
        for (const auto& params : m_chainman.GetConsensus().llmqs) {
            if (params.is_single_member()) {
                continue;
            }
            const bool rotation{IsQuorumRotationEnabled(params, pindex)};
            const size_t max_count{static_cast<size_t>(window / params.dkgInterval + 1) *
                                   static_cast<size_t>(rotation ? params.signingActiveQuorumCount : 1)};
            quorums_by_type.emplace_back(params.type,
                                         rotation ? GetMinedCommitmentsIndexedUntilBlock(params.type, pindex, max_count)
                                                  : GetMinedCommitmentsUntilBlock(params.type, pindex, max_count));
        }
    }

    auto ret = std::make_shared<SigningRecords>();
    std::vector<uint256> mined_block_hashes;
    for (const auto& [type, quorums] : quorums_by_type) {
        // Oldest first, so that the member lists of the active quorums stay in the shared caches
        for (const auto* pQuorumBaseBlockIndex : quorums | std::views::reverse) {
            if (pQuorumBaseBlockIndex->nHeight <= min_height) {
                continue;
            }
            const auto [qc, mined_block_hash] = GetMinedCommitment(type, pQuorumBaseBlockIndex->GetBlockHash());
            if (qc.IsNull()) {
                return nullptr;
            }
            const auto signers = GetValidMemberSigners(qc, pQuorumBaseBlockIndex);
            if (!signers) {
                return nullptr;
            }
            mined_block_hashes.emplace_back(mined_block_hash);
            for (const auto& [proTxHash, signed_commitment] : *signers) {
                (*ret)[proTxHash].push_back({pQuorumBaseBlockIndex->nHeight, signed_commitment});
            }
        }
    }

    {
        // The commitments were read without cs_main, so a reorg may have replaced some of them since
        LOCK(::cs_main);
        for (const auto& hash : mined_block_hashes) {
            const auto* mined_block = m_chainman.m_blockman.LookupBlockIndex(hash);
            if (mined_block == nullptr || pindex->GetAncestor(mined_block->nHeight) != mined_block) {
                return nullptr;
            }
        }
    }

    // Sessions of types with a longer DKG interval gather at an older block
    std::erase_if(m_valid_member_signers_cache,
                  [&](const auto& entry) { return entry.second.first <= min_height - window; });
    m_signing_records_cache.insert(cache_key, ret);
    return ret;
}

CQuorumBlockProcessor::ActiveQuorums CQuorumBlockProcessor::WalkActiveQuorums(gsl::not_null<const CBlockIndex*> pindex) const
{
    ActiveQuorums ret;

    for (const auto& params : m_chainman.GetConsensus().llmqs) {
        auto& commitments = ret[params.type];
        if (IsQuorumRotationEnabled(params, pindex)) {
            for (const auto quorumIndex : util::irange(params.signingActiveQuorumCount)) {
                if (const auto q = GetLastMinedCommitmentsByQuorumIndexUntilBlock(params.type, pindex, quorumIndex, 0)) {
                    commitments.emplace_back(quorumIndex, *q);
                }
            }
        } else {
            for (const auto* base : GetMinedCommitmentsUntilBlock(params.type, pindex, params.signingActiveQuorumCount)) {
                commitments.emplace_back(0, base);
            }
        }
    }

    return ret;
}

std::optional<CQuorumBlockProcessor::ActiveQuorums> CQuorumBlockProcessor::DeriveActiveQuorums(gsl::not_null<const CBlockIndex*> pindex) const
{
    AssertLockHeld(m_qc_hashes_cache_mutex);

    if (pindex->pprev == nullptr || m_active_quorums_block != pindex->pprev->GetBlockHash()) {
        return std::nullopt;
    }
    const uint256 block_hash{pindex->GetBlockHash()};
    const auto it_mined = std::find_if(m_recent_mined.begin(), m_recent_mined.end(),
                                       [&block_hash](const auto& entry) { return entry.first == block_hash; });
    if (it_mined == m_recent_mined.end()) {
        return std::nullopt;
    }

    ActiveQuorums ret{m_active_quorums};
    for (const auto& params : m_chainman.GetConsensus().llmqs) {
        const bool rotation = IsQuorumRotationEnabled(params, pindex);
        if (rotation != IsQuorumRotationEnabled(params, pindex->pprev)) {
            return std::nullopt;
        }
        auto& commitments = ret[params.type];
        for (const auto& mined : it_mined->second) {
            if (mined.type != params.type) continue;
            if (rotation) {
                // Same order as the walk: ascending quorum index, one entry per index
                auto pos = std::lower_bound(commitments.begin(), commitments.end(), mined.quorumIndex,
                                            [](const auto& entry, int index) { return entry.first < index; });
                if (pos != commitments.end() && pos->first == mined.quorumIndex) {
                    pos->second = mined.base;
                } else {
                    commitments.emplace(pos, mined.quorumIndex, mined.base);
                }
            } else {
                // Same order as the walk: most recently mined first, at most signingActiveQuorumCount
                commitments.emplace(commitments.begin(), 0, mined.base);
                if (commitments.size() > static_cast<size_t>(params.signingActiveQuorumCount)) {
                    commitments.pop_back();
                }
            }
        }
    }
    return ret;
}

static std::map<Consensus::LLMQType, std::vector<const CBlockIndex*>> ToQuorumBases(
    const std::map<Consensus::LLMQType, std::vector<std::pair<int, const CBlockIndex*>>>& active)
{
    std::map<Consensus::LLMQType, std::vector<const CBlockIndex*>> ret;
    for (const auto& [type, commitments] : active) {
        auto& bases = ret[type];
        bases.reserve(commitments.size());
        for (const auto& [_, base] : commitments) {
            bases.push_back(base);
        }
    }
    return ret;
}

// The returned quorums are in reversed order, so the most recent one is at index 0
std::map<Consensus::LLMQType, std::vector<const CBlockIndex*>> CQuorumBlockProcessor::GetMinedAndActiveCommitmentsUntilBlock(gsl::not_null<const CBlockIndex*> pindex) const
{
    return ToQuorumBases(WalkActiveQuorums(pindex));
}

std::map<Consensus::LLMQType, std::vector<const CBlockIndex*>> CQuorumBlockProcessor::GetActiveCommitmentsCached(
    gsl::not_null<const CBlockIndex*> pindex) const
{
    LOCK(m_qc_hashes_cache_mutex);

    if (m_active_quorums_block != pindex->GetBlockHash()) {
        if (auto derived = DeriveActiveQuorums(pindex)) {
            m_active_quorums = std::move(*derived);
        } else {
            m_active_quorums = WalkActiveQuorums(pindex);
        }
        m_active_quorums_block = pindex->GetBlockHash();
    }
    return ToQuorumBases(m_active_quorums);
}

std::optional<std::vector<const CBlockIndex*>> TraverseScanSequences(bool indexed,
                                                                     const std::vector<ScanSequence>& sequences,
                                                                     size_t count)
{
    std::vector<const CBlockIndex*> ret;
    if (!indexed) {
        if (sequences.empty()) return ret;
        const auto& sequence{sequences.front()};
        if (sequence.records.size() >= count)
            return std::vector<const CBlockIndex*>{sequence.records.begin(), sequence.records.begin() + count};
        if (sequence.end == ScanSequenceEnd::UNKNOWN) return std::nullopt;
        return sequence.records;
    }
    // GetMinedCommitmentsIndexedUntilBlock: rank by rank, each quorum index in
    // ascending order, skipping exhausted indexes, until `count` or a rank at
    // which every index is exhausted.
    bool any{true};
    for (size_t rank{0}; any; ++rank) {
        any = false;
        for (const auto& sequence : sequences) {
            if (ret.size() == count) return ret;
            if (rank < sequence.records.size()) {
                any = true;
                ret.push_back(sequence.records[rank]);
            } else if (sequence.end == ScanSequenceEnd::UNKNOWN) {
                return std::nullopt;
            }
        }
    }
    return ret;
}

bool CQuorumBlockProcessor::HasMineableCommitment(const uint256& hash) const
{
    LOCK(minableCommitmentsCs);
    return minableCommitments.count(hash) != 0;
}

bool CQuorumBlockProcessor::IsRefusedCommitment(const uint256& hash) const
{
    LOCK(minableCommitmentsCs);
    return m_refused_commitments.count(hash) != 0;
}

void CQuorumBlockProcessor::RememberRefusedCommitment(const uint256& hash)
{
    LOCK(minableCommitmentsCs);
    if (!m_refused_commitments.insert(hash).second) return;
    m_refused_commitments_order.push_back(hash);
    if (m_refused_commitments_order.size() > MAX_REFUSED_COMMITMENTS) {
        m_refused_commitments.erase(m_refused_commitments_order.front());
        m_refused_commitments_order.pop_front();
    }
}

std::optional<CInv> CQuorumBlockProcessor::AddMineableCommitment(const CFinalCommitment& fqc)
{
    const uint256 commitmentHash = ::SerializeHash(fqc);

    const bool relay = [&]() {
        LOCK(minableCommitmentsCs);

        auto k = std::make_pair(fqc.llmqType, fqc.quorumHash);
        auto [itInserted, successfullyInserted] = minableCommitmentsByQuorum.try_emplace(k, commitmentHash);
        if (successfullyInserted) {
            minableCommitments.try_emplace(commitmentHash, fqc);
            return true;
        } else {
            auto& insertedQuorumHash = itInserted->second;
            const auto& oldFqc = minableCommitments.at(insertedQuorumHash);
            if (fqc.CountSigners() > oldFqc.CountSigners()) {
                // new commitment has more signers, so override the known one
                minableCommitments.erase(insertedQuorumHash);
                insertedQuorumHash = commitmentHash;
                minableCommitments.try_emplace(commitmentHash, fqc);
                return true;
            }
        }
        return false;
    }();

    return relay ? std::make_optional(CInv{MSG_QUORUM_FINAL_COMMITMENT, commitmentHash}) : std::nullopt;
}

bool CQuorumBlockProcessor::GetMineableCommitmentByHash(const uint256& commitmentHash, llmq::CFinalCommitment& ret) const
{
    LOCK(minableCommitmentsCs);
    auto it = minableCommitments.find(commitmentHash);
    if (it == minableCommitments.end()) {
        return false;
    }
    ret = it->second;
    return true;
}

// Will return nullopt if no commitment should be mined
// Will return a null commitment if no mineable commitment is known and none was mined yet
std::optional<std::vector<CFinalCommitment>> CQuorumBlockProcessor::GetMineableCommitments(const Consensus::LLMQParams& llmqParams, int nHeight) const
{
    AssertLockHeld(::cs_main);

    std::vector<CFinalCommitment> ret;
    const auto& active_chain = m_chainman.ActiveChain();

    if (GetNumCommitmentsRequired(llmqParams, active_chain, nHeight) == 0) {
        // no commitment required
        return std::nullopt;
    }

    // Note: This function can be called for new blocks
    assert(nHeight <= active_chain.Height() + 1);
    const auto* const pindex = active_chain.Height() < nHeight ? active_chain.Tip() : active_chain.Tip()->GetAncestor(nHeight);

    bool rotation_enabled = IsQuorumRotationEnabled(llmqParams, pindex);
    bool basic_bls_enabled{DeploymentActiveAfter(pindex, m_chainman.GetConsensus(), Consensus::DEPLOYMENT_V19)};
    size_t quorums_num = rotation_enabled ? llmqParams.signingActiveQuorumCount : 1;

    std::stringstream ss;
    for (const auto quorumIndex : util::irange(quorums_num)) {
        CFinalCommitment cf;

        uint256 quorumHash = GetQuorumBlockHash(llmqParams, active_chain, nHeight, quorumIndex);
        if (quorumHash.IsNull()) {
            break;
        }

        if (HasMinedCommitment(llmqParams.type, quorumHash)) continue;

        LOCK(minableCommitmentsCs);

        auto k = std::make_pair(llmqParams.type, quorumHash);
        if (auto it = minableCommitmentsByQuorum.find(k); it == minableCommitmentsByQuorum.end()) {
            // null commitment required
            cf = CFinalCommitment(llmqParams, quorumHash);
            cf.quorumIndex = static_cast<int16_t>(quorumIndex);
            cf.nVersion = CFinalCommitment::GetVersion(llmqParams, rotation_enabled, basic_bls_enabled);
            ss << "{ created nversion[" << cf.nVersion << "] quorumIndex[" << cf.quorumIndex << "] }";
        } else {
            cf = minableCommitments.at(it->second);
            ss << "{ cached nversion[" << cf.nVersion << "] quorumIndex[" << cf.quorumIndex << "] }";
        }

        ret.push_back(std::move(cf));
    }

    LogPrint(BCLog::LLMQ, "GetMineableCommitments cf height[%d] content: %s\n", nHeight, ss.str());

    if (ret.empty()) {
        return std::nullopt;
    }
    return std::make_optional(ret);
}

bool CQuorumBlockProcessor::GetMineableCommitmentsTx(const Consensus::LLMQParams& llmqParams, int nHeight, std::vector<CTransactionRef>& ret) const
{
    AssertLockHeld(::cs_main);
    std::optional<std::vector<CFinalCommitment>> qcs = GetMineableCommitments(llmqParams, nHeight);
    if (!qcs.has_value()) {
        return false;
    }

    for (const auto& f : qcs.value()) {
        CFinalCommitmentTxPayload qc;
        qc.nHeight = nHeight;
        qc.commitment = f;
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = TRANSACTION_QUORUM_COMMITMENT;
        SetTxPayload(tx, qc);
        ret.push_back(MakeTransactionRef(tx));
    }

    return true;
}

} // namespace llmq
