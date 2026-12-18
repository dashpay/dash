// Copyright (c) 2021-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <evo/evodb.h>
#include <evo/mnhftx.h>
#include <evo/snapshot_types.h>
#include <evo/specialtx.h>
#include <kernel/notifications_interface.h>
#include <llmq/quorumsman.h>
#include <llmq/signhash.h>
#include <node/blockstorage.h>
#include <util/std23.h>
#include <util/translation.h>

#include <bls/bls.h>
#include <chain.h>
#include <consensus/params.h>
#include <deploymentinfo.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <llmq/commitment.h>
#include <llmq/params.h>
#include <llmq/quorums.h>
#include <llmq/types.h>
#include <logging.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <unordered_lru_cache.h>
#include <util/check.h>
#include <versionbits.h>

#include <algorithm>
#include <exception>
#include <map>
#include <memory>
#include <ranges>
#include <stack>
#include <stdexcept>
#include <string>
#include <vector>

static const std::string MNEHF_REQUESTID_PREFIX = "mnhf";
static const std::string DB_SIGNALS = "mnhf_s";
static const std::string DB_SIGNALS_v2 = "mnhf_s2";

uint256 MNHFTxPayload::GetRequestId() const
{
    return ::SerializeHash(std::make_pair(MNEHF_REQUESTID_PREFIX, int64_t{signal.versionBit}));
}

CMutableTransaction MNHFTxPayload::PrepareTx() const
{
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = SPECIALTX_TYPE;
    SetTxPayload(tx, *this);

    return tx;
}

CMNHFManager::CMNHFManager(CEvoDB& evoDb, const node::BlockManager& blockman, const Consensus::Params& consensus_params,
                           kernel::Notifications& notifications, const evo::StateOrigin& origin) :
    m_evoDb(evoDb),
    m_blockman{blockman},
    m_consensus_params{consensus_params},
    m_notifications{notifications},
    m_origin{origin}
{
    // Each chainstate has one, and ChainstateManager routes lookups to them;
    // a manager used without one serves them itself.
    if (globalInstance == nullptr) globalInstance = this;
}

CMNHFManager::~CMNHFManager()
{
    if (globalInstance == this) globalInstance = nullptr;
}

CMNHFManager::Signals CMNHFManager::GetSignalsStage(const CBlockIndex* const pindexPrev)
{
    if (!DeploymentActiveAfter(pindexPrev, m_consensus_params, Consensus::DEPLOYMENT_V20)) return {};

    Signals signals_tmp = GetRecord(pindexPrev, /*derive_requested=*/true);

    if (pindexPrev == nullptr) return {};
    const int height = pindexPrev->nHeight + 1;

    Signals signals_ret;

    for (auto signal : signals_tmp) {
        bool expired{false};
        const auto signal_pindex = pindexPrev->GetAncestor(signal.second);
        assert(signal_pindex != nullptr);
        const int64_t signal_time = signal_pindex->GetMedianTimePast();
        for (int index = 0; index < Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++index) {
            const auto& deployment = m_consensus_params.vDeployments[index];
            if (deployment.bit != signal.first) continue;
            if (signal_time < deployment.nStartTime) {
                // new deployment is using the same bit as the old one
                LogPrintf("CMNHFManager::GetSignalsStage: mnhf signal bit=%d height:%d is expired at height=%d\n",
                          signal.first, signal.second, height);
                expired = true;
            }
        }
        if (!expired) {
            signals_ret.insert(signal);
        }
    }
    return signals_ret;
}

bool CMNHFManager::HasSignalsStage(const CBlockIndex* const pindexPrev)
{
    if (!DeploymentActiveAfter(pindexPrev, m_consensus_params, Consensus::DEPLOYMENT_V20)) return true;
    return FindRecord(pindexPrev, /*derive_requested=*/true).has_value();
}

bool MNHFTxPayload::IsTriviallyValid(TxValidationState& state) const
{
    if (nVersion == 0 || nVersion > CURRENT_VERSION) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-mnhf-version");
    }
    if (signal.versionBit >= VERSIONBITS_NUM_BITS) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-mnhf-nbit-out-of-bounds");
    }

    return true;
}

bool IsValidMNActivation(const Consensus::Params& consensus, int nBit, int64_t timePast)
{
    if (nBit < 0 || nBit >= VERSIONBITS_NUM_BITS) return false;

    for (int index = 0; index < Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++index) {
        if (consensus.vDeployments[index].bit == nBit) {
            auto& deployment = consensus.vDeployments[index];
            if (timePast > deployment.nTimeout || timePast < deployment.nStartTime) {
                LogPrintf("%s: activation by bit=%d deployment='%s' is out of time range start=%lld timeout=%lld\n", __func__, nBit, VersionBitsDeploymentInfo[Consensus::DeploymentPos(index)].name, deployment.nStartTime, deployment.nTimeout);
                continue;
            }
            if (!deployment.useEHF) {
                LogPrintf("%s: trying to set MnEHF for non-masternode activation fork bit=%d\n", __func__, nBit);
                return false;
            }
            LogPrintf("%s: set MnEHF for bit=%d is valid\n", __func__, nBit);
            return true;
        }
    }
    LogPrintf("%s: WARNING: unknown MnEHF fork bit=%d\n", __func__, nBit);
    return true;
}

template <typename GetQuorum, typename ScanQuorums>
static bool CheckMNHFTxImpl(const node::BlockManager& blockman, const Consensus::Params& consensus_params,
                            GetQuorum&& get_quorum, ScanQuorums&& scan_quorums, const CTransaction& tx,
                            const CBlockIndex* pindexPrev, bool recent_quorum_only, TxValidationState& state)
{
    if (!tx.IsSpecialTxVersion() || tx.nType != TRANSACTION_MNHF_SIGNAL) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-mnhf-type");
    }

    const auto opt_mnhfTx = GetTxPayload<MNHFTxPayload>(tx);
    if (!opt_mnhfTx) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-mnhf-payload");
    }
    const auto& mnhfTx = *opt_mnhfTx;

    if (!mnhfTx.IsTriviallyValid(state)) {
        return false;
    }

    if (!IsValidMNActivation(consensus_params, mnhfTx.signal.versionBit, pindexPrev->GetMedianTimePast())) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-mnhf-non-ehf");
    }

    const CBlockIndex* pindexQuorum = WITH_LOCK(::cs_main, return blockman.LookupBlockIndex(mnhfTx.signal.quorumHash));
    if (!pindexQuorum) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-mnhf-quorum-hash");
    }

    if (pindexQuorum != pindexPrev->GetAncestor(pindexQuorum->nHeight)) {
        // not part of active chain
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-mnhf-quorum-hash");
    }

    // Copy transaction except `sig` field to calculate the hash signed by the quorum
    CMutableTransaction tx_copy(tx);
    auto payload_copy = mnhfTx;
    payload_copy.signal.sig = CBLSSignature();
    SetTxPayload(tx_copy, payload_copy);
    const uint256 msgHash = tx_copy.GetHash();

    const Consensus::LLMQType llmqType = consensus_params.llmqTypeMnhf;
    llmq::CQuorumCPtr quorum;
    if (recent_quorum_only) {
        const auto& llmq_params_opt = consensus_params.GetLLMQ(llmqType);
        assert(llmq_params_opt.has_value());
        const auto recent = scan_quorums(llmqType, pindexPrev, llmq_params_opt->keepOldConnections);
        const auto it = std::ranges::find_if(recent, [&](const auto& q) {
            return q->qc->quorumHash == mnhfTx.signal.quorumHash;
        });
        // Whether a quorum is recent depends on the tip, so a peer relaying the signal from an earlier one is not punished
        if (it == recent.end()) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-mnhf-inactive-quorum");
        }
        quorum = *it;
    } else {
        quorum = get_quorum(llmqType, mnhfTx.signal.quorumHash);
        if (!quorum) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-mnhf-missing-quorum");
        }
    }

    const llmq::SignHash signHash{llmqType, quorum->qc->quorumHash, mnhfTx.GetRequestId(), msgHash};
    if (!mnhfTx.signal.sig.VerifyInsecure(quorum->qc->quorumPublicKey, signHash.Get())) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-mnhf-invalid");
    }

    return true;
}

bool CheckMNHFTx(const node::BlockManager& blockman, const llmq::CQuorumManager& qman,
                 const CTransaction& tx, const CBlockIndex* pindexPrev, bool recent_quorum_only, TxValidationState& state)
{
    return CheckMNHFTxImpl(blockman, qman.GetConsensus(), [&](Consensus::LLMQType llmq_type, const uint256& quorum_hash) {
        return qman.GetQuorum(llmq_type, quorum_hash);
    }, [&](Consensus::LLMQType llmq_type, const CBlockIndex* pindex, size_t count) {
        return qman.ScanQuorums(llmq_type, pindex, count);
    }, tx, pindexPrev, recent_quorum_only, state);
}

bool CheckMNHFTx(const node::BlockManager& blockman, const llmq::CQuorumManager& qman, const CChain& chain,
                 const CTransaction& tx, const CBlockIndex* pindexPrev, bool recent_quorum_only, TxValidationState& state)
{
    AssertLockHeld(::cs_main);
    return CheckMNHFTxImpl(blockman, qman.GetConsensus(), [&](Consensus::LLMQType llmq_type, const uint256& quorum_hash) NO_THREAD_SAFETY_ANALYSIS {
        return qman.GetQuorum(llmq_type, quorum_hash, chain);
    }, [&](Consensus::LLMQType llmq_type, const CBlockIndex* pindex, size_t count) NO_THREAD_SAFETY_ANALYSIS {
        return qman.ScanQuorums(llmq_type, pindex, count, chain);
    }, tx, pindexPrev, recent_quorum_only, state);
}

std::optional<uint8_t> extractEHFSignal(const CTransaction& tx)
{
    if (!tx.IsSpecialTxVersion() || tx.nType != TRANSACTION_MNHF_SIGNAL) {
        // only interested in special TXs 'TRANSACTION_MNHF_SIGNAL'
        return std::nullopt;
    }

    const auto opt_mnhfTx = GetTxPayload<MNHFTxPayload>(tx);
    if (!opt_mnhfTx) {
        return std::nullopt;
    }
    return opt_mnhfTx->signal.versionBit;
}

static bool extractSignals(const CBlock& block, std::vector<uint8_t>& new_signals, BlockValidationState& state)
{
    // Each signal's payload and signature were already validated by CheckMNHFTx during
    // block processing, so here we only collect the version bits without re-validating.
    // we skip the coinbase
    for (size_t i = 1; i < block.vtx.size(); ++i) {
        const std::optional<uint8_t> bit = extractEHFSignal(*block.vtx[i]);
        if (!bit.has_value()) {
            // only interested in special TXs 'TRANSACTION_MNHF_SIGNAL'
            continue;
        }
        if (std23::ranges::contains(new_signals, *bit)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-mnhf-duplicates-in-block");
        }
        new_signals.push_back(*bit);
    }

    return true;
}

std::optional<CMNHFManager::Signals> CMNHFManager::ProcessBlock(const CBlock& block, const CBlockIndex* const pindex, bool fJustCheck, BlockValidationState& state)
{
    try {
        std::vector<uint8_t> new_signals;
        if (!extractSignals(block, new_signals, state)) {
            // state is set inside extractSignals
            return std::nullopt;
        }
        Signals signals = GetSignalsStage(pindex->pprev);
        if (new_signals.empty()) {
            if (!fJustCheck) {
                AddToCache(signals, pindex);
            }
            LogPrint(BCLog::EHF, "CMNHFManager::ProcessBlock: no new signals; number of known signals: %d\n", signals.size());
            return signals;
        }

        const int mined_height = pindex->nHeight;

        // Extra validation of signals to be sure that it can succeed
        for (const auto& versionBit : new_signals) {
            LogPrintf("CMNHFManager::ProcessBlock: add mnhf bit=%d block:%s number of known signals:%lld\n", versionBit, pindex->GetBlockHash().ToString(), signals.size());
            if (signals.find(versionBit) != signals.end()) {
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-mnhf-duplicate");
                return std::nullopt;
            }

            if (!IsValidMNActivation(m_consensus_params, versionBit, pindex->GetMedianTimePast())) {
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-mnhf-non-mn-fork");
                return std::nullopt;
            }
        }
        if (fJustCheck) {
            // We are done, no need actually update any params
            return signals;
        }
        for (const auto& versionBit : new_signals) {
            signals.insert({versionBit, mined_height});
        }

        AddToCache(signals, pindex);
        return signals;
    } catch (const EvoDbInconsistencyError& e) {
        // Local EvoDB inconsistency (missing or mismatched state): fail with
        // M_ERROR so the block is not marked invalid.
        state.Error(e.what());
        return std::nullopt;
    } catch (const std::exception& e) {
        LogPrintf("CMNHFManager::ProcessBlock -- failed: %s\n", e.what());
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "failed-proc-mnhf-inblock");
        return std::nullopt;
    }
}

bool CMNHFManager::UndoBlock(const CBlock& block, const CBlockIndex* const pindex)
{
    std::vector<uint8_t> excluded_signals;
    BlockValidationState state;
    if (!extractSignals(block, excluded_signals, state)) {
        LogPrintf("CMNHFManager::%s: failed to extract signals\n", __func__);
        return false;
    }
    if (excluded_signals.empty()) {
        return true;
    }

    const Signals signals = GetForBlock(pindex);
    for (const auto& versionBit : excluded_signals) {
        LogPrintf("%s: exclude mnhf bit=%d block:%s number of known signals:%lld\n", __func__, versionBit, pindex->GetBlockHash().ToString(), signals.size());
        assert(signals.find(versionBit) != signals.end());
    }

    return true;
}

CMNHFManager::Signals CMNHFManager::GetForBlock(const CBlockIndex* pindex)
{
    return GetRecord(pindex, /*derive_requested=*/false);
}

std::optional<std::pair<const CBlockIndex*, CMNHFManager::Signals>> CMNHFManager::SeededBase()
{
    // Not looked up under cs_main: versionbits calls this holding its cache mutex.
    const CBlockIndex* const base{m_origin.SnapshotBaseIndex()};
    if (base == nullptr) return std::nullopt;
    auto record{GetFromCache(base)};
    if (!record) return std::nullopt;
    return std::make_pair(base, std::move(*record));
}

std::optional<CMNHFManager::Signals> CMNHFManager::FindRecord(const CBlockIndex* pindex, bool derive_requested)
{
    if (auto signals = GetFromCache(pindex)) return signals;
    // A derived record is exact once filtered, so it may only answer a stage,
    // never stand in for a raw record. Off the base's chain the base record
    // says nothing.
    if (derive_requested && m_origin.FromSnapshot() && m_origin.IsCarried(pindex->nHeight)) {
        if (const auto base{SeededBase()}; base && base->first->GetAncestor(pindex->nHeight) == pindex) {
            Signals derived;
            for (const auto& [bit, height] : base->second) {
                if (height <= pindex->nHeight) derived.emplace(bit, height);
            }
            return derived;
        }
    }
    return std::nullopt;
}

CMNHFManager::Signals CMNHFManager::GetRecord(const CBlockIndex* pindex, bool derive_requested)
{
    if (auto signals = FindRecord(pindex, derive_requested)) return *signals;
    // A snapshot chainstate holds only what its snapshot carried and what it
    // connected: what else it lacks is unavailable to it, never a statement
    // about the block.
    if (m_origin.FromSnapshot()) {
        throw BlockDataUnavailableError(strprintf("MNHF signals unavailable for block %s in a snapshot chainstate",
                                                  pindex->GetBlockHash().ToString()));
    }
    throw EvoDbMissingStateError(strprintf("MNHF signals unavailable for block %s", pindex->GetBlockHash().ToString()));
}

bool CMNHFManager::SeedSignals(const CBlockIndex* pindex, const Signals& signals)
{
    if (!Assume(pindex != nullptr) || !Assume(m_evoDb.HasActiveTransaction())) return false;
    // Seeding may precede the chain checks, which refuse such a record.
    if (std::ranges::any_of(signals, [&](const auto& signal) { return signal.second < 0 || signal.second > pindex->nHeight; })) {
        return false;
    }
    m_evoDb.Write(std::make_pair(DB_SIGNALS_v2, pindex->GetBlockHash()), signals);
    LOCK(cs_cache);
    mnhfCache.erase(pindex->GetBlockHash());
    return true;
}

void CMNHFManager::RebuildSignals(const CBlockIndex* pindex)
{
    AssertLockHeld(::cs_main);

    std::stack<const CBlockIndex *> to_calculate;

    std::optional<CMNHFManager::Signals> signalsTmp;
    while (!(signalsTmp = GetFromCache(pindex)).has_value()) {
        // Only the level counts: a block that was connected and later invalidated did pass validation.
        if ((pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_SCRIPTS) {
            throw std::runtime_error("failed-getehfforblock-unvalidated");
        }
        to_calculate.push(pindex);
        pindex = pindex->pprev;
    }

    while (!to_calculate.empty()) {
        const CBlockIndex* pindex_top{to_calculate.top()};
        if (pindex_top->nHeight % 1000 == 0) {
            LogPrintf("re-index EHF signals at block %d\n", pindex_top->nHeight);
        }
        // A body this node does not have (pruned, or below an unvalidated
        // snapshot base), or has but cannot read, is a local state error,
        // never the block's fault.
        if (!(pindex_top->nStatus & BLOCK_HAVE_DATA)) {
            throw BlockDataUnavailableError("failed-getehfforblock-read");
        }
        CBlock block;
        if (m_blockman.ReadBlockFromDisk(block, pindex_top->GetBlockPos()) != pindex_top->GetBlockHash()) {
            throw BlockDataReadError("failed-getehfforblock-read");
        }
        BlockValidationState state;
        signalsTmp = ProcessBlock(block, pindex_top, false, state);
        if (!signalsTmp.has_value()) {
            LogPrintf("%s: process block failed due to %s\n", __func__, state.ToString());
            if (state.IsError()) {
                // Preserve the EvoDB-inconsistency classification so callers'
                // typed catches do not misreport this as a consensus failure.
                throw EvoDbInconsistencyError(state.ToString());
            }
            throw std::runtime_error("failed-getehfforblock-construct");
        }

        to_calculate.pop();
    }
}

std::optional<CMNHFManager::Signals> CMNHFManager::GetFromCache(const CBlockIndex* const pindex)
{
    Signals signals{};
    // The genesis block is never connected, so nothing is stored for it even when V20 is active from height 0.
    if (pindex == nullptr || pindex->pprev == nullptr) return signals;

    // TODO: remove this check of phashBlock to nullptr
    // This check is needed only because unit test 'versionbits_tests.cpp'
    // lets `phashBlock` to be nullptr
    if (pindex->phashBlock == nullptr) return signals;


    const uint256& blockHash = pindex->GetBlockHash();
    {
        LOCK(cs_cache);
        if (mnhfCache.get(blockHash, signals)) {
            return signals;
        }
    }
    {
        LOCK(cs_cache);
        if (!DeploymentActiveAt(*pindex, m_consensus_params, Consensus::DEPLOYMENT_V20)) {
            mnhfCache.insert(blockHash, signals);
            return signals;
        }
    }
    if (m_evoDb.Read(std::make_pair(DB_SIGNALS_v2, blockHash), signals)) {
        LOCK(cs_cache);
        mnhfCache.insert(blockHash, signals);
        return signals;
    }
    if (!DeploymentActiveAt(*pindex, m_consensus_params, Consensus::DEPLOYMENT_MN_RR)) {
        // before mn_rr activation we are safe
        if (m_evoDb.Read(std::make_pair(DB_SIGNALS, blockHash), signals)) {
            LOCK(cs_cache);
            mnhfCache.insert(blockHash, signals);
            return signals;
        }
    }
    return std::nullopt;
}

void CMNHFManager::AddToCache(const Signals& signals, const CBlockIndex* const pindex)
{
    assert(pindex != nullptr);
    const uint256& blockHash = pindex->GetBlockHash();
    // A snapshot chainstate's only record at or below its base is the carried
    // one.
    if (DeploymentActiveAt(*pindex, m_consensus_params, Consensus::DEPLOYMENT_V20) && Assume(m_evoDb.HasActiveTransaction()) &&
        !m_origin.IsCarried(pindex->nHeight) &&
        !m_evoDb.WriteDerived(std::make_pair(DB_SIGNALS_v2, blockHash), signals)) {
        // A mismatch is local EvoDB corruption, not a statement about the
        // block. Abort here: some callers (miner, RPC) never pass through a
        // validation-state catch, and the block-connect catches must not
        // translate this into a consensus rejection.
        const std::string msg = strprintf("CMNHFManager::%s -- EvoDB MNHF state mismatch for block %s",
                                          __func__, blockHash.ToString());
        m_notifications.fatalError(Untranslated(msg));
        throw EvoDbInconsistencyError(msg);
    }
    {
        LOCK(cs_cache);
        mnhfCache.insert(blockHash, signals);
    }
}

bool CMNHFManager::ForceSignalDBUpdate(const CBlockIndex* tip)
{
    // force ehf signals db update
    auto dbTx = m_evoDb.BeginTransaction();

    RebuildSignals(tip);

    dbTx->Commit();
    // flush it to disk
    if (!m_evoDb.CommitRootTransaction()) {
        LogPrintf("CMNHFManager::%s -- failed to commit to evoDB\n", __func__);
        return false;
    }
    return true;
}

std::string MNHFTx::ToString() const
{
    return strprintf("MNHFTx(versionBit=%d, quorumHash=%s, sig=%s)",
                     versionBit, quorumHash.ToString(), sig.ToString());
}
std::string MNHFTxPayload::ToString() const
{
    return strprintf("MNHFTxPayload(nVersion=%d, signal=%s)",
                     nVersion, signal.ToString());
}
