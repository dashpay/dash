// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/net_instantsend.h>

#include <bls/bls.h>
#include <bls/bls_batchverifier.h>
#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <cxxtimer.hpp>
#include <evo/evochainstate.h>
#include <evo/snapshot_types.h>
#include <evo/specialtxman.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <indirectmap.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <instantsend/signing.h>
#include <kernel/chain.h>
#include <kernel/notifications_interface.h>
#include <llmq/commitment.h>
#include <llmq/params.h>
#include <llmq/quorums.h>
#include <llmq/quorumsman.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <llmq/types.h>
#include <logging.h>
#include <masternode/sync.h>
#include <net.h>
#include <net_processing.h>
#include <net_types.h>
#include <node/blockstorage.h>
#include <node/interface_ui.h>
#include <pqmn/deployment.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/signalinterrupt.h>
#include <util/thread.h>
#include <util/threadinterrupt.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>

#include <assert.h>
#include <chrono>
#include <compare>
#include <set>
#include <stddef.h>
#include <unordered_map>
#include <utility>

// Forward declaration to break dependency over node/transaction.h
namespace node {
CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool,
                               const uint256& hash, uint256& hashBlock, const BlockManager& blockman);
} // namespace node

using node::GetTransaction;
namespace {
constexpr int INVALID_ISLOCK_MISBEHAVIOR_SCORE{100};
constexpr int UNKNOWN_CYCLE_HASH_MISBEHAVIOR_SCORE{1};
constexpr int OLD_ACTIVE_SET_FAILURE_MISBEHAVIOR_SCORE{20};
constexpr auto WORK_THREAD_SLEEP_INTERVAL{std::chrono::milliseconds{100}};
} // namespace

static std::optional<int> GetBlockHeight(llmq::CInstantSendManager& is_manager, const Chainstate& chainstate,
                                         const uint256& hash)
{
    if (hash.IsNull()) {
        return std::nullopt;
    }
    auto ret = is_manager.GetCachedHeight(hash);
    if (ret) return ret;

    const CBlockIndex* pindex = WITH_LOCK(::cs_main, return chainstate.m_blockman.LookupBlockIndex(hash));
    if (pindex == nullptr) {
        return std::nullopt;
    }
    is_manager.CacheBlockHeight(pindex);
    return pindex->nHeight;
}

struct NetInstantSend::BatchVerificationData {
    CBLSBatchVerifier<NodeId, uint256> batchVerifier{false, true};
    Uint256HashMap<llmq::CRecoveredSig> recSigs;
    //! Locks whose own signature was checked, by the batch verifier or against a stored recovered signature.
    //! Any other lock of the batch is dropped.
    Uint256HashSet checked;
    size_t verifyCount{0};
    size_t alreadyVerified{0};
};

bool NetInstantSend::ValidateIncomingISLock(const instantsend::InstantSendLock& islock, NodeId node_id)
{
    if (!islock.TriviallyValid()) {
        m_peer_manager->PeerMisbehaving(node_id, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
        return false;
    }

    return true;
}

std::optional<int> NetInstantSend::ResolveCycleHeight(const uint256& cycle_hash)
{
    auto cycle_height = GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), cycle_hash);
    if (cycle_height) {
        return cycle_height;
    }

    const auto block_index = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(cycle_hash));
    if (block_index == nullptr) {
        return std::nullopt;
    }

    m_is_manager.CacheBlockHeight(block_index);
    return block_index->nHeight;
}

bool NetInstantSend::ValidateDeterministicCycleHeight(
    int cycle_height,
    const Consensus::LLMQParams& llmq_params,
    NodeId node_id)
{
    // Deterministic islocks MUST use rotation based llmq
    if (cycle_height % llmq_params.dkgInterval == 0) {
        return true;
    }

    m_peer_manager->PeerMisbehaving(node_id, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
    return false;
}

std::vector<llmq::CQuorumCPtr> NetInstantSend::NewestChainLockedQuorums(const Chainstate& chainstate,
                                                                        const Consensus::LLMQParams& llmq_params)
{
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    if (tip == nullptr) return {};
    if (m_coinbase_locked.tip != tip) {
        try {
            const CoinbaseChainlock clsig{chainstate.Evo().special_tx->GetCoinbaseChainlock(tip)};
            const bool certified{clsig.status == CoinbaseChainlock::Status::CERTIFIED};
            m_coinbase_locked = {tip, certified ? tip->GetAncestor(tip->nHeight - static_cast<int>(clsig.height_diff) - 1)
                                                : nullptr};
        } catch (const evo::LocalStateError&) {
            // The block cannot be read: what the last tip read locks still counts, and the next batch tries again.
        }
    }
    const CBlockIndex* locked{
        WITH_LOCK(::cs_main, return m_chainlocks.FindLockedBlock(chainstate.m_chain, m_coinbase_locked.block))};
    try {
        // Masternodes have to have upgraded for pqai to activate, and from then on they sign again the locks whose
        // quorum is replaced: the locked block is final, so every node at the same one gives the same answer
        if (locked == nullptr || !DeploymentActiveAfter(locked, m_chainman, Consensus::DEPLOYMENT_PQAI)) return {};
        return chainstate.Evo().qman->ScanQuorums(llmq_params.type, locked, llmq_params.keepOldConnections);
    } catch (const evo::LocalStateError&) {
        // This is an extra filter: when the node cannot tell, it takes the lock as before.
        return {};
    }
}

std::unique_ptr<NetInstantSend::BatchVerificationData> NetInstantSend::BuildVerificationBatch(
    const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    auto data = std::make_unique<BatchVerificationData>();

    // The start block and the quorum manager come from one chainstate, also if a
    // snapshot activation switches the active one while the batch is built.
    const auto dkgInterval = llmq_params.dkgInterval;

    std::vector<std::optional<int>> cycle_heights(pend.size());
    for (size_t i = 0; i < pend.size(); ++i) {
        const auto& cycle_hash = pend[i].islock->cycleHash;
        if (!cycle_hash.IsNull()) {
            cycle_heights[i] = m_is_manager.GetCachedHeight(cycle_hash);
        }
    }

    const Chainstate* chainstate{nullptr};
    std::vector<const CBlockIndex*> start_blocks(pend.size(), nullptr);
    std::vector<const CBlockIndex*> uncached_blocks;
    {
        // The chainstate, any uncached cycle block heights, the cutoff, and the signing start
        // blocks must come from one view of the chain: with a tip height that trails the chain,
        // a lock of the previous cycle would be checked against the quorums that replaced its own.
        LOCK(::cs_main);
        chainstate = &m_chainman.ActiveChainstate();
        const CChain& active_chain{chainstate->m_chain};
        const int active_height = active_chain.Height();
        std::optional<int> last_cycle_height;
        const CBlockIndex* last_start_block{nullptr};
        for (size_t i = 0; i < pend.size(); ++i) {
            const auto& cycle_hash = pend[i].islock->cycleHash;
            if (!cycle_heights[i] && !cycle_hash.IsNull()) {
                if (const CBlockIndex* pindex = chainstate->m_blockman.LookupBlockIndex(cycle_hash)) {
                    cycle_heights[i] = pindex->nHeight;
                    uncached_blocks.push_back(pindex);
                }
            }
            if (!cycle_heights[i] || !llmq_params.useRotation) continue;
            if (last_cycle_height == cycle_heights[i]) {
                start_blocks[i] = last_start_block;
                continue;
            }
            const int next_cycle_height = *cycle_heights[i] + dkgInterval;
            const int sign_height = next_cycle_height < active_height ? next_cycle_height - 1 : active_height;
            const int start_height = sign_height - signOffset;
            last_cycle_height = cycle_heights[i];
            last_start_block = (start_height >= 0 && start_height <= active_height) ? active_chain[start_height] : nullptr;
            start_blocks[i] = last_start_block;
        }
    }
    for (const CBlockIndex* pindex : uncached_blocks) {
        m_is_manager.CacheBlockHeight(pindex);
    }

    const llmq::CQuorumManager& qman{*chainstate->Evo().qman};
    // The banning pass only decides whether to score the peer, so retirement does not apply to it.
    const auto newest_quorums{ban ? std::vector<llmq::CQuorumCPtr>{} : NewestChainLockedQuorums(*chainstate, llmq_params)};

    for (size_t i = 0; i < pend.size(); ++i) {
        const auto& pending = pend[i];
        const auto& hash = pending.islock_hash;
        auto nodeId = pending.node_id;
        const auto& islock = pending.islock;

        CBLSSignature sig = islock->sig.Get();
        if (!sig.IsValid()) {
            data->batchVerifier.badSources.emplace(nodeId);
            continue;
        }

        auto id = islock->GetRequestId();

        if (!cycle_heights[i]) {
            data->batchVerifier.badSources.emplace(nodeId);
            continue;
        }

        // For RegTest non-rotating quorum cycleHash has directly quorum hash
        llmq::CQuorumCPtr quorum;
        try {
            quorum = llmq_params.useRotation ? llmq::SelectQuorumForSigning(llmq_params, qman, id, start_blocks[i])
                                             : qman.GetQuorum(llmq_params.type, islock->cycleHash);
        } catch (const evo::LocalStateError& e) {
            // A snapshot chainstate lacks the quorums of a cycle far below its base: that says nothing about
            // the lock or the peer, so the lock is dropped without a score.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: cannot select a quorum: %s\n",
                     __func__, islock->txid.ToString(), hash.ToString(), e.what());
            continue;
        }

        if (!quorum) {
            // Different cycle hashes can select different quorums within the same batch.
            data->batchVerifier.badMessages.emplace(hash);
            continue;
        }
        // The banning pass selects from the previous active set, which never belongs to the lock's cycle.
        if (llmq_params.useRotation && !ban &&
            instantsend::GetCycleHash(*quorum->m_quorum_base_block_index, dkgInterval) != islock->cycleHash) {
            // Left unchecked, so it is dropped without a score or a retry: peers that predate this check accept
            // and relay such locks.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: noncanonical cycleHash, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            continue;
        }
        // A lock that was taken while it waited for its transaction keeps binding.
        if (!pending.verified && llmq::IsQuorumReplaced(*quorum, newest_quorums)) {
            // Not scored: peers that predate this check accept and relay such locks.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: quorum retired, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            continue;
        }
        llmq::CRecoveredSig recovered_sig;
        if (m_sigman.GetRecoveredSig(llmq_params.type, id, islock->txid, recovered_sig) &&
            recovered_sig.getQuorumHash() == quorum->qc->quorumHash && recovered_sig.sig.Get() == sig) {
            data->alreadyVerified++;
            data->checked.emplace(hash);
            continue;
        }

        uint256 signHash = llmq::SignHash{llmq_params.type, quorum->qc->quorumHash, id, islock->txid}.Get();
        data->batchVerifier.PushMessage(nodeId, hash, signHash, sig, quorum->qc->quorumPublicKey);
        data->verifyCount++;
        data->checked.emplace(hash);

        // We can reconstruct the CRecoveredSig objects from the islock and pass it to the signing manager, which
        // avoids unnecessary double-verification of the signature. We however only do this when verification here
        // turns out to be good (which is checked further down)
        const bool scoring_only{ban && llmq_params.useRotation};
        if (!scoring_only && !m_sigman.HasRecoveredSigForId(llmq_params.type, id)) {
            data->recSigs.try_emplace(hash, llmq::CRecoveredSig(llmq_params.type, quorum->qc->quorumHash, id, islock->txid,
                                                                islock->sig));
        }
    }

    return data;
}

Uint256HashSet NetInstantSend::ApplyVerificationResults(
    const Consensus::LLMQParams& llmq_params,
    bool ban,
    BatchVerificationData& data,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    Uint256HashSet badISLocks;
    std::set<NodeId> penalized;

    for (const auto& pending : pend) {
        // The node is stopping, possibly because resolving a block conflict failed
        if (m_chainman.m_interrupt) break;

        const auto& hash = pending.islock_hash;
        auto nodeId = pending.node_id;
        const auto& islock = pending.islock;

        const bool source_bad = data.batchVerifier.badSources.count(nodeId);
        const bool message_bad = data.batchVerifier.badMessages.count(hash);

        // A lock whose own signature was checked keeps its result when another lock from the same peer fails
        if (message_bad || !data.checked.count(hash)) {
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: verification failed, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            if (ban && source_bad && penalized.emplace(nodeId).second) {
                // Let's not be too harsh, as the peer might simply be unlucky and might have sent us
                // an old lock which does not validate anymore due to changed quorums
                m_peer_manager->PeerMisbehaving(nodeId, OLD_ACTIVE_SET_FAILURE_MISBEHAVIOR_SCORE);
            }
            if (message_bad) {
                badISLocks.emplace(hash);
            }
            continue;
        }
        if (ban && llmq_params.useRotation) {
            // A signature of the previous active set does not make the lock valid; it only spares the peer.
            continue;
        }

        ProcessInstantSendLock(nodeId, hash, islock);

        // Pass a reconstructed recovered sig to the signing manager to avoid double-verification of the sig.
        auto it = data.recSigs.find(hash);
        if (it != data.recSigs.end()) {
            auto recSig = std::make_shared<llmq::CRecoveredSig>(std::move(it->second));
            if (!m_sigman.HasRecoveredSigForId(llmq_params.type, recSig->getId())) {
                LogPrint(BCLog::INSTANTSEND,
                         "NetInstantSend::%s -- txid=%s, islock=%s: "
                         "passing reconstructed recSig to signing mgr, peer=%d\n",
                         __func__, islock->txid.ToString(), hash.ToString(), nodeId);
                m_sigman.PushReconstructedRecoveredSig(recSig);
            }
        }
    }

    return badISLocks;
}

namespace {
Uint256HashSet GetIdsFromLockable(const std::vector<COutPoint>& outpoints)
{
    Uint256HashSet ret{};
    ret.reserve(outpoints.size());
    for (const auto& outpoint : outpoints) {
        ret.emplace(instantsend::GenInputLockRequestId(outpoint));
    }
    return ret;
}
} // anonymous namespace

void NetInstantSend::ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv)
{
    if (msg_type != NetMsgType::ISDLOCK) {
        return;
    }

    if (!m_is_manager.IsInstantSendEnabled()) return;

    auto islock = std::make_shared<instantsend::InstantSendLock>();
    vRecv >> *islock;

    const NodeId from = pfrom.GetId();

    // Reject oversized locks before any O(n) work (hashing, dedup). A consensus-valid
    // transaction -- and therefore a valid islock -- can never exceed MAX_INPUTS inputs,
    // so this cannot drop a legitimate lock.
    if (islock->inputs.size() > instantsend::InstantSendLock::MAX_INPUTS) {
        m_peer_manager->PeerMisbehaving(from, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
        return;
    }

    uint256 hash = ::SerializeHash(*islock);

    WITH_LOCK(::cs_main, m_peer_manager->PeerEraseObjectRequest(from, CInv{MSG_ISDLOCK, hash}));

    if (islock->nVersion != instantsend::InstantSendLock::CURRENT_VERSION) {
        // Not scored: peers that predate this check accept and relay such locks.
        return;
    }

    if (!ValidateIncomingISLock(*islock, from)) {
        return;
    }

    auto cycle_height = ResolveCycleHeight(islock->cycleHash);
    if (!cycle_height) {
        // Maybe we don't have the block yet or maybe some peer spams invalid values for cycleHash
        m_peer_manager->PeerMisbehaving(from, UNKNOWN_CYCLE_HASH_MISBEHAVIOR_SCORE);
        return;
    }

    auto llmqType = Params().GetConsensus().llmqTypeDIP0024InstantSend;
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    assert(llmq_params_opt);
    if (!ValidateDeterministicCycleHeight(*cycle_height, *llmq_params_opt, from)) {
        return;
    }

    if (!m_is_manager.AlreadyHave(CInv{MSG_ISDLOCK, hash})) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend -- ISDLOCK txid=%s, islock=%s: received islock, peer=%d\n",
                 islock->txid.ToString(), hash.ToString(), from);

        if (m_is_manager.EnqueueInstantSendLock(from, hash, std::move(islock))) {
            // Enqueued locks count as AlreadyHave, no need to request them from anyone anymore.
            WITH_LOCK(::cs_main, m_peer_manager->PeerForgetObjectRequest(CInv{MSG_ISDLOCK, hash}));
        }
    }
}

void NetInstantSend::Start()
{
    // can't start new thread if we have one running already
    if (workThread.joinable()) {
        assert(false);
    }

    workThread = std::thread(&util::TraceThread, "isman", [this] { WorkThreadMain(); });
}

void NetInstantSend::Stop()
{
    // make sure to call Interrupt() first
    if (!workInterrupt) {
        assert(false);
    }

    if (workThread.joinable()) {
        workThread.join();
    }
}

Uint256HashSet NetInstantSend::ProcessPendingInstantSendLocks(
    const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    auto batch = BuildVerificationBatch(llmq_params, signOffset, ban, pend);
    if (!batch) return {};

    cxxtimer::Timer verifyTimer(true);
    batch->batchVerifier.Verify();
    verifyTimer.stop();

    LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- verified locks. count=%d, alreadyVerified=%d, vt=%d, nodes=%d\n",
             __func__, batch->verifyCount, batch->alreadyVerified,
             verifyTimer.count(), batch->batchVerifier.GetUniqueSourceCount());

    return ApplyVerificationResults(llmq_params, ban, *batch, pend);
}

void NetInstantSend::ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
{
    auto llmqType = Params().GetConsensus().llmqTypeDIP0024InstantSend;
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    assert(llmq_params_opt);
    const auto& llmq_params = llmq_params_opt.value();
    auto dkgInterval = llmq_params.dkgInterval;

    // First check against the current active set and don't ban
    auto bad_is_locks = ProcessPendingInstantSendLocks(llmq_params, /*signOffset=*/0, /*ban=*/false, locks_to_process);
    if (!bad_is_locks.empty()) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- doing verification on old active set\n", __func__);

        // filter out valid IS locks from "pend" - keep only bad ones
        std::vector<instantsend::PendingISLockEntry> still_pending;
        still_pending.reserve(bad_is_locks.size());
        for (auto& pending : locks_to_process) {
            if (bad_is_locks.contains(pending.islock_hash)) {
                still_pending.emplace_back(std::move(pending));
            }
        }
        // Now check against the previous active set, only to decide whether to ban: a lock that fails
        // here too has a forged signature, while one that passes is an altered copy of an older lock.
        // Without rotation there is no previous set: the same quorum is looked up again and may accept the lock
        ProcessPendingInstantSendLocks(llmq_params, dkgInterval, /*ban=*/true, still_pending);
    }
    uiInterface.NotifyInstantSendChanged();
}

void NetInstantSend::ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock)
{
    LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: processing islock, peer=%d\n", __func__,
             islock->txid.ToString(), hash.ToString(), from);

    if (m_signer) {
        m_signer->ClearLockFromQueue(islock);
    }
    // A lock of the same transaction signed again by a quorum of a newer cycle takes the place of the one held
    const auto held{m_is_manager.GetInstantSendLockByTxid(islock->txid)};
    const bool upgrades_held{held && held->inputs == islock->inputs && m_mempool.exists(islock->txid) &&
                             ResolveCycleHeight(islock->cycleHash) > ResolveCycleHeight(held->cycleHash)};
    if (!m_is_manager.PreVerifyIsLock(hash, islock, from, upgrades_held)) return;

    uint256 hashBlock{};
    auto tx = GetTransaction(nullptr, &m_mempool, islock->txid, hashBlock, m_chainman.m_blockman);
    const bool found_transaction{tx != nullptr};
    if (found_transaction && islock->inputs != instantsend::GetLockInputs(*tx)) {
        // A lock must pin exactly the transaction's lock inputs. For an asset unlock that is
        // the withdrawal's synthetic outpoint; anything else would poison conflict tracking of
        // unrelated coins. (Ordinary transactions can only fail this with a lock whose txid
        // does not match its inputs, which the signing quorum never produces.) A lock for a
        // transaction we do not have yet is parked and comes back through here once the
        // transaction arrives; until then its inputs are trusted like any quorum-signed lock's.
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: lock inputs do not match the transaction, peer=%d\n",
                  __func__, islock->txid.ToString(), hash.ToString(), from);
        return;
    }
    // we ignore failure here as we must be able to propagate the lock even if we don't have the TX locally
    const auto minedHeight = GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), hashBlock);
    // Let's see if the TX that was locked by this islock is already mined in a ChainLocked block. If yes,
    // we can simply ignore the islock, as the ChainLock implies locking of all TXs in that chain
    if (found_transaction && minedHeight.has_value() && m_chainlocks.HasChainLock(*minedHeight, hashBlock)) {
        LogPrint(BCLog::INSTANTSEND,
                 "NetInstantSend::%s -- txlock=%s, islock=%s: dropping islock as it already got a "
                 "ChainLock in block %s, peer=%d\n",
                 __func__, islock->txid.ToString(), hash.ToString(), hashBlock.ToString(), from);
        return;
    }
    // Decided before the lock is stored and its transaction pinned
    const auto address_blocks{WithdrawalAddressConflicts(from, hash, islock, hashBlock)};
    if (!address_blocks) return;
    bool left_mempool{false};
    bool stored{true};
    if (found_transaction) {
        LOCK(m_mempool.cs);
        // A block mining the transaction leaves the mempool before the held lock is recorded as mined
        if (upgrades_held && !m_mempool.exists(islock->txid)) return;
        m_mempool.PinInstantSendLocked(islock->txid);
        m_is_manager.WriteNewISLock(hash, islock, minedHeight);
        left_mempool = hashBlock.IsNull() && !m_mempool.exists(islock->txid);
    } else {
        stored = m_is_manager.AddPendingISLock(hash, islock, from);
        // The transaction may have arrived since it was looked up, too early to find this lock.
        // The lock then comes back through here, this time with its transaction.
        if (const auto arrived{m_mempool.get(islock->txid)}; arrived && m_is_manager.AttachISLockToTx(arrived)) return;
    }

    // This will also add children TXs to pendingRetryTxs
    m_is_manager.RemoveNonLockedTx(islock->txid, true);
    // We don't need the recovered sigs for the inputs anymore. This prevents unnecessary propagation of these sigs.
    // We only need the ISLOCK from now on to detect conflicts
    TruncateRecoveredSigsForInputs(*islock);
    // The blocks that set a withdrawal address come from the masternode lists, which no block notification has
    // to catch up with. A block connected before the lock was stored was checked against no lock: read again.
    std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> address_conflicts;
    if (stored) {
        auto address_blocks_now{*address_blocks};
        if (WITH_LOCK(::cs_main, return m_chainman.ActiveTip()) != address_blocks->tip) {
            if (auto again{ReadWithdrawalAddressBlocks(*islock, hashBlock)}) address_blocks_now = std::move(*again);
        }
        if (!AddWithdrawalAddressConflicts(hash, *islock, address_blocks_now, address_conflicts)) return;
    }
    // A check deferred when this lock was processed before (without its transaction) is superseded by this one
    std::erase_if(m_deferred_conflict_checks,
                  [&](const DeferredConflictCheck& check) { return check.islock_hash == hash; });
    // Read the tip only now that the lock is stored: ConnectBlock rejects later conflicting blocks. A dropped
    // lock is not deferred, so its resubmissions can't grow the deferred checks past the pending queue's bound.
    if (const auto* tip = WITH_LOCK(::cs_main, return m_chainman.ActiveTip()); stored && tip != m_notified_tip) {
        if (!ResolveConflictingBlocks(hash, *islock, address_conflicts)) return;
        m_deferred_conflict_checks.push_back({tip, hash});
    } else {
        auto conflicts{m_is_manager.RetrieveISConflicts(hash, *islock)};
        conflicts.merge(address_conflicts);
        if (!ResolveConflictingBlocks(hash, *islock, conflicts)) return;
    }

    if (found_transaction && !upgrades_held) {
        RemoveMempoolConflictsForLock(hash, *islock);
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- notify about lock %s for tx %s\n", __func__,
                 hash.ToString(), tx->GetHash().ToString());
        if (m_chainman.m_options.signals) {
            m_chainman.m_options.signals->NotifyTransactionLock(tx, islock);
        }
        // bump m_mempool counter to make sure newly locked txes are picked up by getblocktemplate
        m_mempool.AddTransactionsUpdated(1);
    }

    CInv inv(MSG_ISDLOCK, hash);
    if (upgrades_held) {
        // Masternodes that missed the recovered signature are not announced isdlocks otherwise
        m_peer_manager->PeerRelayInv(inv);
    } else if (found_transaction) {
        m_peer_manager->PeerRelayInvFiltered(inv, *tx);
    } else {
        m_peer_manager->PeerRelayInvFiltered(inv, islock->txid);
    }
    if (!found_transaction || left_mempool) m_peer_manager->PeerAskPeersForTransaction(islock->txid);
}

void NetInstantSend::WorkThreadMain()
{
    while (!workInterrupt) {
        bool fMoreWork = [&]() -> bool {
            if (!m_is_manager.IsInstantSendEnabled()) return false;

            auto [more_work, locks] = m_is_manager.FetchPendingLocks();
            if (!locks.empty()) {
                ProcessPendingISLocks(std::move(locks));
            }
            ResolveDeferredBlockConflicts();
            if (m_signer) {
                m_signer->ProcessPendingRetryLockTxs(m_is_manager.PrepareTxToRetry());
            }
            return more_work;
        }();

        if (!fMoreWork && !workInterrupt.sleep_for(WORK_THREAD_SLEEP_INTERVAL)) {
            return;
        }
    }
}

void NetInstantSend::TransactionAddedToMempool(const NewMempoolTransactionInfo& tx_info, int64_t, uint64_t mempool_sequence)
{
    const CTransactionRef& tx = tx_info.info.m_tx;
    if (!m_is_manager.IsInstantSendEnabled() || !m_mn_sync.IsBlockchainSynced() || !instantsend::HasLockInputs(*tx)) {
        return;
    }

    instantsend::InstantSendLockPtr islock = m_is_manager.AttachISLockToTx(tx);
    if (islock == nullptr) {
        if (m_signer) {
            m_signer->ProcessTx(*tx, false, Params().GetConsensus());
        }
        // TX is not locked, so make sure it is tracked
        m_is_manager.AddNonLockedTx(tx, nullptr);
    } else {
        RemoveMempoolConflictsForLock(::SerializeHash(*islock), *islock);
    }
}

void NetInstantSend::ClearConflicting(const Uint256HashMap<CTransactionRef>& to_delete)
{
    for (const auto& [_, tx] : to_delete) {
        m_is_manager.RemoveNonLockedTx(tx->GetHash(), false);
        if (m_signer) {
            m_signer->ClearInputsFromQueue(GetIdsFromLockable(instantsend::GetLockInputs(*tx)));
        }
    }
}

void NetInstantSend::RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock)
{
    Uint256HashMap<CTransactionRef> toDelete;

    {
        LOCK(m_mempool.cs);

        for (const auto& in : islock.inputs) {
            auto it = m_mempool.mapNextTx.find(in);
            if (it == m_mempool.mapNextTx.end()) {
                continue;
            }
            if (it->second->GetHash() != islock.txid) {
                toDelete.emplace(it->second->GetHash(), m_mempool.get(it->second->GetHash()));

                LogPrintf("%s -- txid=%s, mempool TX %s with input %s conflicts with islock=%s\n", __func__,
                          islock.txid.ToString(), it->second->GetHash().ToString(), in.ToStringShort(), hash.ToString());
            }
        }

        for (const auto& p : toDelete) {
            m_mempool.removeRecursive(*p.second, MemPoolRemovalReason::CONFLICT);
        }
        // Asset unlocks have no inputs, so mapNextTx cannot reveal another instance of the
        // locked withdrawal; the mempool tracks them by index instead.
        if (const auto locked_tx = m_mempool.get(islock.txid)) {
            m_mempool.removeAssetUnlockConflicts(*locked_tx);
        }
        m_mempool.removeWithdrawalAddressClaims(islock.inputs, islock.txid);
    }
    ClearConflicting(toDelete);
}

bool NetInstantSend::AlreadyHave(const CInv& inv)
{
    return inv.type == MSG_ISDLOCK && m_is_manager.AlreadyHave(inv);
}

void NetInstantSend::SynchronousUpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork,
                                                bool fInitialDownload)
{
    m_is_manager.CacheTipHeight(pindexNew);
}

void NetInstantSend::UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
{
    if (m_signer && !fInitialDownload) {
        m_signer->ResignLocks(pindexNew);
    }

    bool fDIP0008Active = pindexNew->pprev && pindexNew->pprev->nHeight >= Params().GetConsensus().DIP0008Height;

    if (m_chainlocks.IsEnabled() && fDIP0008Active) {
        // Nothing to do here. We should keep all islocks and let chainlocks handle them.
        return;
    }

    int nConfirmedHeight = pindexNew->nHeight - Params().GetConsensus().nInstantSendKeepLock;
    const CBlockIndex* pindex = pindexNew->GetAncestor(nConfirmedHeight);

    if (pindex) {
        HandleFullyConfirmedBlock(pindex);
    }
}

void NetInstantSend::TransactionRemovedFromMempool(const CTransactionRef& tx, MemPoolRemovalReason reason,
                                                   uint64_t mempool_sequence)
{
    m_is_manager.TransactionIsRemoved(tx);
}

void NetInstantSend::BlockConnected(ChainstateRole role, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    // Only the active chainstate's blocks concern this subscriber.
    if (role == ChainstateRole::BACKGROUND) {
        return;
    }
    if (!m_is_manager.IsInstantSendEnabled()) {
        m_notified_tip = pindex;
        return;
    }

    m_is_manager.CacheTipHeight(pindex);
    m_is_manager.RetryDeferredISLocks();

    if (m_mn_sync.IsBlockchainSynced()) {
        const bool has_chainlock = m_chainlocks.HasChainLock(pindex->nHeight, pindex->GetBlockHash());
        for (const auto& tx : pblock->vtx) {
            if (!instantsend::HasLockInputs(*tx)) {
                continue;
            }

            if (!m_is_manager.IsLocked(tx->GetHash()) && !has_chainlock) {
                // A mined asset unlock is not locked retroactively: its lock exists to make
                // pending withdrawals spendable, and ChainLocks do not wait for it. It is still
                // tracked so a lock binding its withdrawal index to another txid is detected.
                if (m_signer && !tx->vin.empty()) {
                    m_signer->ProcessTx(*tx, true, Params().GetConsensus(), pindex->GetBlockHash());
                }
                // TX is not locked, so make sure it is tracked
                m_is_manager.AddNonLockedTx(tx, pindex);
            } else {
                // TX is locked, so make sure we don't track it anymore
                m_is_manager.RemoveNonLockedTx(tx->GetHash(), true);
            }
        }
        // The new tip may have moved a pending withdrawal into its height window or freed
        // enough of the credit pool limit for every pending withdrawal to fit
        m_is_manager.RetryUnminedAssetUnlocks();
        // Locked transactions it mined leave the mempool, so the feerate asked for a lock may fall
        if (m_signer && m_signer->LockFeeFloorFell()) {
            m_signer->RetryTxsPayingLockFee(m_is_manager.GetUnminedNonLockedTxs());
        }
    }
    m_is_manager.WriteBlockISLocks(pblock, pindex);
    m_notified_tip = pindex;
}

void NetInstantSend::BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected)
{
    m_is_manager.CacheDisconnectBlock(pindexDisconnected);
    m_is_manager.CacheTipHeight(pindexDisconnected->pprev);
    m_is_manager.RemoveBlockISLocks(pblock, pindexDisconnected);
    m_notified_tip = pindexDisconnected->pprev;
}

void NetInstantSend::NotifyChainLock(const CBlockIndex* pindex, const std::shared_ptr<const chainlock::ChainLockSig>& clsig)
{
    HandleFullyConfirmedBlock(pindex);
}

std::optional<NetInstantSend::WithdrawalAddressBlocksOfLock> NetInstantSend::ReadWithdrawalAddressBlocks(
    const instantsend::InstantSendLock& islock, const uint256& mined_in)
{
    WithdrawalAddressBlocksOfLock blocks;
    blocks.tip = WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip());
    if (!WITH_LOCK(::cs_main, return IsPqmnActiveAfter(blocks.tip, m_chainman))) return blocks;
    // The transaction stops being valid with every unmined transaction that it spends from
    std::vector<COutPoint> inherited;
    {
        LOCK(m_mempool.cs);
        if (const auto it{m_mempool.GetIter(islock.txid)}) {
            for (const auto& ancestor :
                 m_mempool.AssumeCalculateMemPoolAncestors(__func__, **it, CTxMemPool::Limits::NoLimits(),
                                                           /*fSearchForParents=*/false)) {
                for (const auto& in : ancestor->GetTx().vin) {
                    inherited.push_back(in.prevout);
                }
            }
        }
    }
    auto spent{instantsend::WithdrawalAddressBlocks(m_chainman, m_is_manager, islock.txid, islock.inputs, mined_in)};
    auto inherited_blocks{
        inherited.empty() ? std::make_optional<std::vector<const CBlockIndex*>>()
                          : instantsend::WithdrawalAddressBlocks(m_chainman, m_is_manager, islock.txid, inherited, mined_in)};
    if (!spent || !inherited_blocks) return std::nullopt;
    blocks.spent = std::move(*spent);
    blocks.inherited = std::move(*inherited_blocks);
    return blocks;
}

std::optional<NetInstantSend::WithdrawalAddressBlocksOfLock> NetInstantSend::WithdrawalAddressConflicts(
    NodeId from, const uint256& islockHash, const instantsend::InstantSendLockPtr& islock, const uint256& mined_in)
{
    auto blocks{ReadWithdrawalAddressBlocks(*islock, mined_in)};
    if (!blocks) {
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: masternode list not available, not taking the lock\n",
                  __func__, islock->txid.ToString(), islockHash.ToString());
        return std::nullopt;
    }
    if (blocks->spent.empty() && blocks->inherited.empty()) return blocks;

    auto& chainstate{m_chainman.ActiveChainstate()};
    LOCK(::cs_main);
    const gsl::not_null<const CBlockIndex*> tip{m_chainman.ActiveChain().Tip()};
    const bool unvalidated_snapshot{m_chainman.IsSnapshotActiveAndUnvalidated()};
    const auto binds_no_lock{[&](const CBlockIndex* pindex) {
        return unvalidated_snapshot || chainstate.m_special_tx.IsFinalForInstantSend(gsl::not_null{pindex}, tip);
    }};
    if (const auto it{std::ranges::find_if(blocks->spent, binds_no_lock)}; it != blocks->spent.end()) {
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: block %s, which gave a withdrawal address to a collateral "
                  "that the transaction spends, %s: dropping the lock\n",
                  __func__, islock->txid.ToString(), islockHash.ToString(), (*it)->GetBlockHash().ToString(),
                  unvalidated_snapshot ? "is kept before snapshot validation completes" : "is final for InstantSend");
        // A held lock of the same transaction, which a lock signed again by a newer quorum would replace
        if (const auto held{m_is_manager.GetInstantSendLockByTxid(islock->txid)}) {
            chainstate.DropInstantSendLock(::SerializeHash(*held), *held);
        }
        chainstate.DropInstantSendLock(islockHash, *islock);
        return std::nullopt;
    }
    // The transaction it spends from may still be mined, which makes the lock bind
    if (const auto it{std::ranges::find_if(blocks->inherited, binds_no_lock)}; it != blocks->inherited.end()) {
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: block %s gave a withdrawal address to a collateral that "
                  "an unmined transaction it spends from spends: judging the lock again after the next block\n",
                  __func__, islock->txid.ToString(), islockHash.ToString(), (*it)->GetBlockHash().ToString());
        m_is_manager.DeferISLock(islockHash, islock, from);
        // A block connected since the mempool was read may have mined that transaction, and its retry has passed
        if (tip.get() != blocks->tip) m_is_manager.RetryDeferredISLocks();
        return std::nullopt;
    }
    return blocks;
}

bool NetInstantSend::AddWithdrawalAddressConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock,
                                                   const WithdrawalAddressBlocksOfLock& address_blocks,
                                                   std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>>& conflicts)
{
    if (address_blocks.spent.empty() && address_blocks.inherited.empty()) return true;
    auto& chainstate{m_chainman.ActiveChainstate()};
    LOCK(::cs_main);
    const CChain& chain{m_chainman.ActiveChain()};
    const gsl::not_null<const CBlockIndex*> tip{chain.Tip()};
    // For a check that waited for the block notifications to reach the tip, a block may have become final or left
    // the active chain since the blocks were read
    for (const CBlockIndex* pindex : address_blocks.spent) {
        if (!chain.Contains(pindex)) continue;
        if (!chainstate.m_special_tx.IsFinalForInstantSend(gsl::not_null{pindex}, tip)) {
            conflicts.try_emplace(pindex);
            continue;
        }
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: block %s, which gave a withdrawal address to a collateral "
                  "that the transaction spends, is final for InstantSend: dropping the lock\n",
                  __func__, islock.txid.ToString(), islockHash.ToString(), pindex->GetBlockHash().ToString());
        chainstate.DropInstantSendLock(islockHash, islock);
        return false;
    }
    // A final block is kept: the lock binds only if the transaction it spends from is mined before the address binds
    for (const CBlockIndex* pindex : address_blocks.inherited) {
        if (chain.Contains(pindex) && !chainstate.m_special_tx.IsFinalForInstantSend(gsl::not_null{pindex}, tip)) {
            conflicts.try_emplace(pindex);
        }
    }
    return true;
}

bool NetInstantSend::ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock)
{
    return ResolveConflictingBlocks(islockHash, islock, m_is_manager.RetrieveISConflicts(islockHash, islock));
}

bool NetInstantSend::ResolveConflictingBlocks(
    const uint256& islockHash, const instantsend::InstantSendLock& islock,
    const std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>>& conflicts)
{
    if (conflicts.empty()) return true;

    // Until a snapshot chainstate is validated in the background, it does not
    // move away from blocks it cannot fully check: the chain wins and the lock
    // is discarded, stored or still waiting for its transaction, so it is
    // neither applied, announced nor relayed. A peer that asked for it since
    // it was stored may still have been sent it. This holds for a ChainLocked
    // conflict too.
    if (m_chainman.IsSnapshotActiveAndUnvalidated()) {
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: conflicting blocks are kept before snapshot "
                  "validation completes, discarding the lock\n",
                  __func__, islock.txid.ToString(), islockHash.ToString());
        m_chainman.ActiveChainstate().DropInstantSendLock(islockHash, islock);
        return false;
    }

    // Lets see if any of the conflicts was already mined into a ChainLocked block
    bool hasChainLockedConflict = false;
    for (const auto& p : conflicts) {
        const auto* pindex = p.first;
        if (m_chainlocks.HasChainLock(pindex->nHeight, pindex->GetBlockHash())) {
            hasChainLockedConflict = true;
            break;
        }
    }

    // If a conflict was mined into a ChainLocked block, then we have no other choice and must prune the ISLOCK and all
    // chained ISLOCKs that build on top of this one. The probability of this is practically zero and can only happen
    // when large parts of the masternode network are controlled by an attacker. In this case we must still find
    // consensus and its better to sacrifice individual ISLOCKs then to sacrifice whole ChainLocks.
    if (hasChainLockedConflict) {
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: at least one conflicted TX already got a ChainLock\n",
                  __func__, islock.txid.ToString(), islockHash.ToString());
        m_chainman.ActiveChainstate().DropInstantSendLock(islockHash, islock);
        return false;
    }

    // A pruned node that cannot undo a block because block data it needs was
    // pruned stalls instead of moving away from it: the lock stays, and its
    // conflicts are given up on. A node that cannot read a block is shutting
    // down. Any other failure stops the node through a fatal error.
    const auto give_up{[&](const BlockValidationState& state) {
        if (IsLocalEvoStateError(state)) return true;
        if (m_chainman.m_interrupt) return false;
        m_chainman.GetNotifications().fatalError(
            Untranslated(strprintf("NetInstantSend::ResolveBlockConflicts -- resolving a block conflict failed: %s", state.ToString())));
        return false;
    }};

    bool hasTxForLock = m_is_manager.HasTxForLock(islockHash);

    bool activateBestChain = false;
    for (const auto& p : conflicts) {
        const auto* pindex = p.first;
        ClearConflicting(p.second);

        LogPrintf("NetInstantSend::%s -- invalidating block %s\n", __func__, pindex->GetBlockHash().ToString());

        BlockValidationState state;
        // need non-const pointer
        auto pindex2 = WITH_LOCK(::cs_main, return m_chainman.ActiveChainstate().m_blockman.LookupBlockIndex(pindex->GetBlockHash()));
        const bool invalidated{m_chainman.ActiveChainstate().InvalidateBlock(state, pindex2)};
        if (!hasTxForLock) {
            // Without the locked transaction the invalidation is only temporary,
            // also when it stopped partway.
            LogPrintf("NetInstantSend::%s -- resetting block %s\n", __func__, pindex2->GetBlockHash().ToString());
            LOCK(::cs_main);
            m_chainman.ActiveChainstate().ResetBlockFailureFlags(pindex2);
        }
        if (!invalidated) {
            LogPrintf("NetInstantSend::%s -- InvalidateBlock failed: %s\n", __func__, state.ToString());
            return give_up(state);
        }
        if (hasTxForLock) activateBestChain = true;
    }

    if (activateBestChain) {
        BlockValidationState state;
        if (!m_chainman.ActiveChainstate().ActivateBestChain(state)) {
            LogPrintf("NetInstantSend::%s -- ActivateBestChain failed: %s\n", __func__, state.ToString());
            return give_up(state);
        }
    }
    return true;
}

void NetInstantSend::ResolveDeferredBlockConflicts()
{
    const CBlockIndex* const notified_tip{m_notified_tip};
    if (m_deferred_conflict_checks.empty() || notified_tip == nullptr) return;

    std::vector<DeferredConflictCheck> ready;
    {
        LOCK(::cs_main);
        const CChain& active_chain = m_chainman.ActiveChain();
        std::erase_if(m_deferred_conflict_checks, [&](const DeferredConflictCheck& check) {
            // After a reorg only the blocks still active matter, so wait for the notifications up to the fork
            const CBlockIndex* const fork{active_chain.FindFork(check.tip)};
            if (fork != nullptr && notified_tip->GetAncestor(fork->nHeight) != fork) return false;
            ready.push_back(check);
            return true;
        });
    }
    for (const auto& check : ready) {
        // Skip a lock dropped meanwhile, or one queued for verification again once its transaction was
        // announced, which resolves its conflicts when processed. The lock was already processed, so a lock
        // discarded here or a shutdown leaves nothing more to stop.
        if (const auto islock = m_is_manager.GetProcessedInstantSendLock(check.islock_hash)) {
            (void)ResolveBlockConflicts(check.islock_hash, *islock);
        }
    }
}

void NetInstantSend::TruncateRecoveredSigsForInputs(const instantsend::InstantSendLock& islock)
{
    auto ids = GetIdsFromLockable(islock.inputs);
    if (m_signer) {
        m_signer->ClearInputsFromQueue(ids);
    }
    for (const auto& id : ids) {
        m_sigman.TruncateRecoveredSig(Params().GetConsensus().llmqTypeDIP0024InstantSend, id);
    }
}

void NetInstantSend::HandleFullyConfirmedBlock(const CBlockIndex* pindex)
{
    if (!m_is_manager.IsInstantSendEnabled()) {
        return;
    }

    auto removeISLocks = m_is_manager.RemoveConfirmedInstantSendLocks(pindex);
    for (const auto& [islockHash, islock] : removeISLocks) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: removed islock as it got fully confirmed\n",
                 __func__, islock->txid.ToString(), islockHash.ToString());

        // And we don't need the recovered sig for the ISLOCK anymore, as the block in which it got mined is considered
        // fully confirmed now
        m_sigman.TruncateRecoveredSig(Params().GetConsensus().llmqTypeDIP0024InstantSend, islock->GetRequestId());
        if (m_signer) {
            m_signer->ClearLockFromQueue(islock);
        }

        // No need to keep recovered sigs for fully confirmed IS locks, as there is no chance for conflicts
        // from now on. All inputs are spent now and can't be spend in any other TX.
        TruncateRecoveredSigsForInputs(*islock);
    }
}
