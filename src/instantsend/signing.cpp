// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/signing.h>

#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <evo/assetlocktx.h>
#include <evo/creditpool.h>
#include <evo/evodb.h>
#include <evo/snapshot_types.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <evo/evodb.h>
#include <index/txindex.h>
#include <instantsend/collateral_rule.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <llmq/quorumsman.h>
#include <llmq/signing_shares.h>
#include <llmq/utils.h>
#include <logging.h>
#include <masternode/sync.h>
#include <pqmn/deployment.h>
#include <pqsig/retirement.h>
#include <spork.h>
#include <txmempool.h>
#include <util/check.h>
#include <util/helpers.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <ranges>
#include <tuple>
#include <utility>

// Forward declaration to break dependency over node/transaction.h
namespace node {
class BlockManager;
CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool,
                               const uint256& hash, uint256& hashBlock, const BlockManager& blockman);
} // namespace node

using node::GetTransaction;

namespace instantsend {
const OwnInputVote* OwnVoteBarring(const std::vector<OwnInputVote>& own, const uint256& txid, uint32_t epoch, const LockRules& rules)
{
    for (const auto& vote : own) {
        if (vote.txid != txid && vote.epoch != epoch && rules.EpochLive(vote.epoch)) return &vote;
    }
    return nullptr;
}

bool HasInstantSendEvidence(const llmq::CInstantSendManager& isman, const llmq::CSigningManager& sigman,
                            const Consensus::Params& params, const CTransaction& tx)
{
    if (!isman.IsInstantSendEnabled()) return false;
    const uint256& txid{tx.GetHash()};
    if (isman.IsLocked(txid) || isman.IsWaitingForTx(txid)) return true;
    if (params.llmqTypeDIP0024InstantSend == Consensus::LLMQType::LLMQ_NONE || !HasLockInputs(tx)) return false;
    // Of the quorums of either curve that sign locks
    std::vector<Consensus::LLMQType> types{params.llmqTypeDIP0024InstantSend};
    if (const auto bls24{params.InstantSendType(/*bls24_signing=*/true)}; bls24 != Consensus::LLMQType::LLMQ_NONE && bls24 != types.front()) {
        types.push_back(bls24);
    }
    const auto epochs{isman.Rules().LiveEpochs()};
    return std::ranges::any_of(GetLockInputs(tx), [&](const COutPoint& outpoint) {
        return std::ranges::any_of(epochs, [&](uint32_t epoch) {
            return std::ranges::any_of(types, [&](Consensus::LLMQType type) {
                return sigman.HasRecoveredSig(type, GenInputLockRequestId(outpoint, epoch), txid);
            });
        });
    });
}

InstantSendSigner::InstantSendSigner(const ChainstateManager& chainman, const chainlock::Chainlocks& chainlocks,
                                     llmq::CInstantSendManager& isman, llmq::CSigningManager& sigman,
                                     llmq::CSigSharesManager& shareman, llmq::CQuorumManager& qman,
                                     CSporkManager& sporkman, CTxMemPool& mempool, const CMasternodeSync& mn_sync) :
    m_chainman{chainman},
    m_chainlocks{chainlocks},
    m_isman{isman},
    m_sigman{sigman},
    m_shareman{shareman},
    m_qman{qman},
    m_sporkman{sporkman},
    m_mempool{mempool},
    m_mn_sync{mn_sync}
{
}

InstantSendSigner::~InstantSendSigner() = default;

void InstantSendSigner::RegisterRecoveryInterface()
{
    m_sigman.RegisterRecoveredSigsListener(this);
}

void InstantSendSigner::UnregisterRecoveryInterface()
{
    m_sigman.UnregisterRecoveredSigsListener(this);
}

void InstantSendSigner::ClearInputsFromQueue(const Uint256HashSet& ids)
{
    LOCK(cs_input_requests);
    for (const auto& id : ids) {
        inputRequestIds.erase(id);
    }
}

void InstantSendSigner::ClearInputsOfTx(const CTransaction& tx)
{
    const bool epochs_possible{m_isman.Rules().EpochsPossible()};
    const auto epochs{epochs_possible ? m_isman.Rules().LiveEpochs() : std::vector<uint32_t>{EPOCH_DEVELOP}};
    const auto inputs{GetLockInputs(tx)};
    std::vector<std::vector<OwnInputVote>> own(inputs.size());
    if (epochs_possible) {
        for (size_t i{0}; i < inputs.size(); ++i) own[i] = m_isman.GetOwnInputVotes(inputs[i]);
    }
    LOCK(cs_input_requests);
    for (size_t i{0}; i < inputs.size(); ++i) {
        for (const uint32_t epoch : epochs) {
            inputRequestIds.erase(GenInputLockRequestId(inputs[i], epoch));
        }
        // (and the epochs this masternode voted on it in, which a rule may not list)
        for (const auto& vote : own[i]) inputRequestIds.erase(GenInputLockRequestId(inputs[i], vote.epoch));
    }
}

std::optional<EpochCandidate> InstantSendSigner::ChooseEpoch(const CTransaction& tx, Consensus::LLMQType llmqType) const
{
    const auto candidates{WITH_LOCK(::cs_main, return m_isman.Rules().SignEpochs(tx, m_chainman.ActiveChain().Tip()))};
    for (const auto& candidate : candidates) {
        InstantSendLock probe;
        probe.inputs = GetLockInputs(tx);
        probe.epoch = candidate.epoch;
        if (QuorumFor(probe.GetRequestId(), candidate, llmqType) == nullptr) continue;
        if (std::ranges::all_of(probe.inputs, [&](const COutPoint& outpoint) {
                return QuorumFor(GenInputLockRequestId(outpoint, candidate.epoch), candidate, llmqType) != nullptr;
            })) {
            return candidate;
        }
    }
    return std::nullopt;
}

std::optional<EpochCandidate> InstantSendSigner::RecoveredEpochOf(const CTransaction& tx, Consensus::LLMQType llmqType) const
{
    const auto inputs{GetLockInputs(tx)};
    for (const auto& candidate : WITH_LOCK(::cs_main, return m_isman.Rules().SignEpochs(tx, m_chainman.ActiveChain().Tip()))) {
        if (std::ranges::all_of(inputs, [&](const COutPoint& outpoint) {
                return m_sigman.HasRecoveredSig(llmqType, GenInputLockRequestId(outpoint, candidate.epoch), tx.GetHash());
            })) {
            return candidate;
        }
    }
    return std::nullopt;
}

llmq::CQuorumCPtr InstantSendSigner::QuorumFor(const uint256& id, const EpochCandidate& candidate,
                                                Consensus::LLMQType llmqType) const
{
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    assert(llmq_params_opt);
    const CChain& active_chain = *WITH_LOCK(::cs_main, return &m_chainman.ActiveChain());
    auto quorum{llmq::SelectQuorumForSigning(llmq_params_opt.value(), active_chain, m_qman, id)};
    if (quorum == nullptr || (candidate.quorum_ok && !candidate.quorum_ok(*quorum))) return nullptr;
    return quorum;
}

void InstantSendSigner::ClearLockFromQueue(const InstantSendLockPtr& islock)
{
    LOCK(cs_creating);
    creatingInstantSendLocks.erase(islock->GetRequestId());
    txToCreatingInstantSendLocks.erase(islock->txid);
}

llmq::RecoveredSigResult InstantSendSigner::HandleNewRecoveredSig(const llmq::CRecoveredSig& recoveredSig)
{
    if (!m_isman.IsInstantSendEnabled()) {
        return std::monostate{};
    }

    if (!Params().GetConsensus().IsInstantSendType(recoveredSig.getLlmqType())) {
        return std::monostate{};
    }

    uint256 txid;
    if (LOCK(cs_input_requests); inputRequestIds.count(recoveredSig.getId())) {
        txid = recoveredSig.getMsgHash();
    }
    if (!txid.IsNull()) {
        HandleNewInputLockRecoveredSig(recoveredSig, txid);
    } else if (/*isInstantSendLock=*/WITH_LOCK(cs_creating, return creatingInstantSendLocks.count(recoveredSig.getId()))) {
        HandleNewInstantSendLockRecoveredSig(recoveredSig);
    }
    return std::monostate{};
}

bool InstantSendSigner::IsInstantSendMempoolSigningEnabled() const
{
    return !m_chainman.m_blockman.LoadingBlocks() && m_sporkman.GetSporkValue(SPORK_2_INSTANTSEND_ENABLED) == 0;
}

void InstantSendSigner::HandleNewInputLockRecoveredSig(const llmq::CRecoveredSig& recoveredSig, const uint256& txid)
{
    if (g_txindex) {
        g_txindex->BlockUntilSyncedToCurrentChain();
    }

    uint256 _hashBlock{};
    const auto tx = GetTransaction(nullptr, &m_mempool, txid, _hashBlock, m_chainman.m_blockman);
    if (!tx) {
        return;
    }

    if (LogAcceptDebug(BCLog::INSTANTSEND)) {
        const auto epochs{m_isman.Rules().LiveEpochs()};
        for (const auto& outpoint : GetLockInputs(*tx)) {
            if (std::ranges::any_of(epochs, [&](uint32_t epoch) { return GenInputLockRequestId(outpoint, epoch) == recoveredSig.getId(); })) {
                LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: got recovered sig for input %s\n", __func__,
                         txid.ToString(), outpoint.ToStringShort());
                break;
            }
        }
    }

    const Consensus::LLMQType llmqType{
        llmq::GetInstantSendType(m_chainman, WITH_LOCK(::cs_main, return m_chainman.ActiveTip()))};
    if (llmqType != Consensus::LLMQType::LLMQ_NONE) TrySignInstantSendLock(*tx, llmqType);
}

void InstantSendSigner::ProcessPendingRetryLockTxs(const std::vector<CTransactionRef>& retryTxs, bool retroactive)
{
    if (!m_isman.IsInstantSendEnabled()) {
        return;
    }

    int retryCount = 0;
    for (const auto& tx : retryTxs) {
        {
            if (LOCK(cs_creating); txToCreatingInstantSendLocks.count(tx->GetHash())) {
                // we're already in the middle of locking this one
                continue;
            }
            if (m_isman.CountsAsLocked(tx->GetHash())) {
                continue;
            }
            if (m_isman.GetConflictingLock(*tx) != nullptr) {
                // should not really happen as we have already filtered these out
                continue;
            }
        }

        // CheckCanLock is already called by ProcessTx, so we should avoid calling it twice. But we also shouldn't spam
        // the logs when retrying TXs that are not ready yet.
        if (LogAcceptDebug(BCLog::INSTANTSEND)) {
            if (!CheckCanLock(*tx, false, Params().GetConsensus())) {
                continue;
            }
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: retrying to lock\n", __func__, tx->GetHash().ToString());
        }

        ProcessTx(*tx, retroactive, Params().GetConsensus());
        retryCount++;
    }

    if (retryCount != 0) {
        LogPrint(BCLog::INSTANTSEND, "%s -- retried %d TXs.\n", __func__, retryCount);
    }
}

bool InstantSendSigner::IsLostToEcdsaRetirement(const CTransaction& tx) const
{
    if (!pqsig::IsInstantSendCutoffAtTip()) return false;
    {
        LOCK(m_mempool.cs);
        if (m_mempool.exists(tx.GetHash())) return m_mempool.LeavesAtEcdsaRetirement(tx.GetHash());
    }
    // A lock made now for a transaction in a block outlives the block if it leaves the chain,
    // and could then bind against a block for which ECDSA is retired: none is made, until the
    // best ChainLock covers the block before the retirement. Every block above it that is not
    // ChainLocked has ECDSA retired, and so does every transaction in one.
    const CBlockIndex* const chainlocked{m_chainlocks.GetBestChainlockWithPindex().second};
    LOCK(::cs_main);
    const CBlockIndex* const tip{m_chainman.ActiveChain().Tip()};
    if (chainlocked == nullptr || tip == nullptr || !m_chainman.ActiveChain().Contains(chainlocked)) return true;
    try {
        const auto state{GetPQRetirementState(tip, m_chainman)};
        return !state.retirement_height || chainlocked->nHeight < *state.retirement_height - 1;
    } catch (const evo::LocalStateError&) {
        return true;
    } catch (const EvoDbMissingStateError&) {
        return true;
    }
}

bool InstantSendSigner::ParentLockBindsOnceRetired(const uint256& parent) const
{
    if (!pqsig::IsInstantSendCutoffAtTip()) return true;
    // With a retirement foreseen, a lock that binds nothing once ECDSA is retired lets a block
    // from then on spend what it names otherwise, and the child with it
    const auto locks{m_isman.GetInstantSendLocksByTxid(parent)};
    LOCK(::cs_main);
    const CBlockIndex* const tip{m_chainman.ActiveChain().Tip()};
    return std::ranges::any_of(locks, [&](const auto& lock) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return ISLockBindsOnceRetired(*lock, tip, m_chainman);
    });
}

std::pair<CTransactionRef, const CBlockIndex*> InstantSendSigner::FindInBlocksAbove(const uint256& txid, const CChain& chain,
                                                                                   int final_height) const
{
    AssertLockHeld(::cs_main);
    const CBlockIndex* const tip{chain.Tip()};
    for (const CBlockIndex* pindex{tip}; pindex != nullptr && pindex->nHeight > final_height &&
                                         tip->nHeight - pindex->nHeight < MAX_UNSETTLED_BLOCKS_READ;
         pindex = pindex->pprev) {
        CBlock block;
        if (!m_chainman.m_blockman.ReadBlockFromDisk(block, *pindex)) continue;
        for (const auto& tx : block.vtx) {
            if (tx->GetHash() == txid) return {tx, pindex};
        }
    }
    return {nullptr, nullptr};
}

bool InstantSendSigner::SpendsCollateralThroughUnsettledAncestor(const CTransaction& tx, Chainstate& chainstate,
                                                                 int final_height) const
{
    AssertLockHeld(::cs_main);
    const CChain& chain{chainstate.m_chain};
    CDeterministicMNManager& dmnman{chainstate.m_special_tx.DeterministicMNManager()};
    const auto tip_list{dmnman.GetListForBlock(chain.Tip())};

    // (a transaction with more unsettled ancestors than this is not locked)
    constexpr size_t MAX_ANCESTORS{1000};
    std::vector<COutPoint> todo;
    todo.reserve(tx.vin.size());
    for (const auto& in : tx.vin) todo.push_back(in.prevout);
    Uint256HashSet seen;
    LOCK(m_mempool.cs);
    while (!todo.empty()) {
        if (seen.size() > MAX_ANCESTORS) return true;
        const COutPoint outpoint{todo.back()};
        todo.pop_back();
        // (a coin the chain holds from a final block needs no lookup of its transaction)
        if (const Coin& coin{chainstate.CoinsTip().AccessCoin(outpoint)}; !coin.IsSpent() && static_cast<int>(coin.nHeight) <= final_height) {
            continue;
        }
        const uint256& txid{outpoint.hash};
        if (!seen.insert(txid).second) continue;
        uint256 block_hash;
        auto parent{GetTransaction(nullptr, &m_mempool, txid, block_hash, m_chainman.m_blockman)};
        const CBlockIndex* mined_in{nullptr};
        if (parent == nullptr) {
            // The transaction index follows a block it has not reached yet: the blocks that are
            // not final are few, and are read
            std::tie(parent, mined_in) = FindInBlocksAbove(txid, chain, final_height);
            if (parent == nullptr) continue;
        } else if (!block_hash.IsNull()) {
            mined_in = m_chainman.m_blockman.LookupBlockIndex(block_hash);
            if (mined_in == nullptr || !chain.Contains(mined_in) || mined_in->nHeight <= final_height) continue;
        }
        CDeterministicMNList list;
        try {
            list = mined_in != nullptr ? dmnman.GetListForBlock(mined_in->pprev) : tip_list;
        } catch (const evo::LocalStateError&) {
            // (a block at the base of a snapshot chainstate: no list to tell, so no lock)
            return true;
        } catch (const EvoDbMissingStateError&) {
            return true;
        }
        for (const auto& in : parent->vin) {
            if (list.GetMNByCollateral(in.prevout) != nullptr) return true;
            todo.push_back(in.prevout);
        }
    }
    return false;
}

bool InstantSendSigner::CheckCanLock(const CTransaction& tx, bool printDebug, const Consensus::Params& params) const
{
    // A lock tells the recipient that the payment is final. Once a retirement of ECDSA is
    // foreseen that is not true of a transaction the retirement makes invalid, nor of one that
    // spends from such a transaction in the mempool: if no block takes them before then, none
    // ever can.
    if (IsLostToEcdsaRetirement(tx)) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: not locked, a retirement of ECDSA-only spending is foreseen\n", __func__,
                     tx.GetHash().ToString());
        }
        return false;
    }
    if (tx.IsPlatformTransfer()) {
        return CheckCanLockAssetUnlock(tx, printDebug);
    }
    if (IsProviderTx(tx)) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: provider txs are not locked\n", __func__,
                     tx.GetHash().ToString());
        }
        return false;
    }
    if (tx.vin.empty()) {
        // can't lock TXs without inputs (e.g. quorum commitments)
        return false;
    }
    if (params.PqmnCanActivate()) {
        // No lock for a spend of a masternode collateral that has a withdrawal address in the
        // tip's list: a lock made before the address is set binds only until the address takes
        // effect, and none is made from then on. (A spend that is mined has taken its masternode
        // out of the list: a lock on it is one on a mined transaction.)
        // (the ChainLock first, then cs_main)
        const bool chainlocks_enabled{m_chainlocks.IsEnabled()};
        const CBlockIndex* best_chainlocked{m_chainlocks.GetBestChainlockWithPindex().second};
        LOCK(::cs_main);
        Chainstate& chainstate{m_chainman.ActiveChainstate()};
        const CBlockIndex* const tip{chainstate.m_chain.Tip()};
        if (tip != nullptr && IsPqmnActiveAfter(tip, m_chainman)) {
            const auto list{chainstate.m_special_tx.DeterministicMNManager().GetListForBlock(tip)};
            if (std::ranges::any_of(tx.vin, [&](const auto& in) {
                    const auto dmn{list.GetMNByCollateral(in.prevout)};
                    return dmn != nullptr && dmn->pdmnState->pq.IsLocked();
                })) {
                if (printDebug) {
                    LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: spends a masternode collateral that has a predefined "
                             "withdrawal address\n", __func__, tx.GetHash().ToString());
                }
                return false;
            }
            // No lock for a spend of a listed collateral with any other input: a lock that may come to
            // bind nothing holds no other coin, so every lock that conflicts with it spends the
            // collateral too and develop's vote check settles which is made
            if (tx.vin.size() > 1 &&
                std::ranges::any_of(tx.vin, [&](const auto& in) { return list.GetMNByCollateral(in.prevout) != nullptr; })) {
                if (printDebug) {
                    LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: spends a masternode collateral together with another input\n",
                             __func__, tx.GetHash().ToString());
                }
                return false;
            }
            // No lock for a transaction that builds on a spend of a masternode collateral that is
            // unconfirmed or in a block that is not final: the lock of that spend may come to bind
            // nothing once the collateral has an address, and one that builds on it would bind on by
            // its own inputs
            if (best_chainlocked != nullptr && !chainstate.m_chain.Contains(best_chainlocked)) best_chainlocked = nullptr;
            const bool chainlocks_on{chainlocks_enabled && tip->pprev != nullptr && tip->pprev->nHeight >= params.DIP0008Height};
            const CBlockIndex* const final_block{
                instantsend::FinalBlock(tip, best_chainlocked, chainlocks_on, params.nInstantSendKeepLock)};
            // (with no ChainLocked block yet, the blocks as deep as InstantSend keeps the locks of mined transactions)
            const int final_height{final_block != nullptr ? final_block->nHeight : tip->nHeight - params.nInstantSendKeepLock};
            if (SpendsCollateralThroughUnsettledAncestor(tx, chainstate, final_height)) {
                if (printDebug) {
                    LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: an ancestor not yet final spends a masternode collateral\n",
                             __func__, tx.GetHash().ToString());
                }
                return false;
            }
        }
    }

    return std::ranges::all_of(tx.vin, [&](const auto& in) {
        return CheckCanLock(in.prevout, printDebug, tx.GetHash(), params);
    });
}

bool InstantSendSigner::CheckCanLockAssetUnlock(const CTransaction& tx, bool printDebug) const
{
    const auto log_refusal = [&](std::string_view reason) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "CheckCanLockAssetUnlock -- txid=%s: asset unlock not lockable: %s\n",
                     tx.GetHash().ToString(), reason);
        }
        return false;
    };
    // Version 1 instances change txid when Platform re-signs them, so a lock on one would not
    // survive a re-sign; only stable-txid instances are locked
    if (!IsAssetUnlockWithStableTxid(tx)) return log_refusal("version 1");
    const auto opt_payload = GetTxPayload<CAssetUnlockPayload>(tx);
    if (!opt_payload) return log_refusal("bad payload");

    LOCK2(::cs_main, m_mempool.cs);
    if (!m_mempool.exists(tx.GetHash())) return log_refusal("not in mempool");
    // A withdrawal signed as version 1 before v24 activation may be re-signed as version 2 after
    // it; both instances then claim the index under different txids. Locking the version 2
    // instance while the version 1 one is minable risks the lock losing to a ChainLock.
    if (m_mempool.GetAssetUnlockTxidsByIndex(opt_payload->getIndex()).size() != 1) {
        return log_refusal("another instance of this withdrawal index is in the mempool");
    }

    Chainstate& chainstate = m_chainman.ActiveChainstate();
    const CBlockIndex* tip = chainstate.m_chain.Tip();
    // Minable in the next block: inside its height window and signed by a recent quorum
    try {
        TxValidationState state;
        if (!chainstate.m_special_tx.CheckSpecialTx(tx, tip, GetSpecialTxRules(tip, m_chainman),
                                                    chainstate.CoinsTip(), /*check_sigs=*/true, state)) {
            return log_refusal(state.ToString());
        }
    } catch (const evo::LocalStateError& e) {
        return log_refusal(e.what());
    }
    // Fits the withdrawal limit alongside every other pending withdrawal: the limit is enforced
    // only when a block is connected, so an over-limit unlock is otherwise indistinguishable from
    // a minable one in the mempool. Platform pools withdrawals under the same daily limit, so
    // the pending total exceeding it means something is wrong and nothing is locked until the
    // window clears rather than guessing which withdrawals miners will pick.
    // The pool is reconstructed from disk on a cold cache; a local failure there (block read,
    // inconsistent pool, EvoDB) refuses this lock rather than escaping into the worker thread.
    CAmount limit{0};
    try {
        limit = chainstate.m_special_tx.m_cpoolman->GetCreditPool(tip).currentLimit;
    } catch (const std::exception& e) {
        LogPrintf("%s -- txid=%s: GetCreditPool failed: %s\n", __func__, tx.GetHash().ToString(), e.what());
        return false;
    } catch (const evo::LocalStateError& e) {
        LogPrintf("%s -- txid=%s: GetCreditPool failed: %s\n", __func__, tx.GetHash().ToString(), e.what());
        return false;
    }
    if (const CAmount pending{m_mempool.GetPendingAssetUnlockAmount()}; pending > limit) {
        return log_refusal(strprintf("pending withdrawals %d exceed the credit pool limit %d", pending, limit));
    }
    return true;
}

bool InstantSendSigner::CheckCanLock(const COutPoint& outpoint, bool printDebug, const uint256& txHash,
                                     const Consensus::Params& params) const
{
    int nInstantSendConfirmationsRequired = params.nInstantSendConfirmationsRequired;

    if (m_isman.CountsAsLocked(outpoint.hash) && ParentLockBindsOnceRetired(outpoint.hash)) {
        // if prevout was ix locked, allow locking of descendants (no matter if prevout is in mempool or already mined)
        return true;
    }

    auto mempoolTx = m_mempool.get(outpoint.hash);
    if (mempoolTx) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: parent mempool TX %s is not locked\n", __func__,
                     txHash.ToString(), outpoint.hash.ToString());
        }
        return false;
    }

    uint256 hashBlock{};
    const auto tx = GetTransaction(nullptr, &m_mempool, outpoint.hash, hashBlock, m_chainman.m_blockman);
    // this relies on enabled txindex and won't work if we ever try to remove the requirement for txindex for masternodes
    if (!tx || hashBlock.IsNull()) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: failed to find parent TX %s in mined block\n", __func__, txHash.ToString(),
                     outpoint.hash.ToString());
        }
        return false;
    }

    int blockHeight{0};
    if (auto ret = m_isman.GetCachedHeight(hashBlock)) {
        blockHeight = *ret;
    } else {
        const CBlockIndex* pindex = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(hashBlock));
        if (pindex == nullptr) {
            if (printDebug) {
                LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: failed to determine mined height for parent TX %s\n",
                         __func__, txHash.ToString(), outpoint.hash.ToString());
            }
            return false;
        }
        m_isman.CacheBlockHeight(pindex);
        blockHeight = pindex->nHeight;
    }

    const int tipHeight = m_isman.GetTipHeight();

    if (tipHeight < blockHeight) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: cached tip height %d is below block height %d for parent TX %s\n",
                     __func__, txHash.ToString(), tipHeight, blockHeight, outpoint.hash.ToString());
        }
        return false;
    }

    const int nTxAge = tipHeight - blockHeight + 1;

    if (nTxAge < nInstantSendConfirmationsRequired && !m_chainlocks.HasChainLock(blockHeight, hashBlock)) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: outpoint %s too new and not ChainLocked. nTxAge=%d, nInstantSendConfirmationsRequired=%d\n", __func__,
                     txHash.ToString(), outpoint.ToStringShort(), nTxAge, nInstantSendConfirmationsRequired);
        }
        return false;
    }

    return true;
}

void InstantSendSigner::HandleNewInstantSendLockRecoveredSig(const llmq::CRecoveredSig& recoveredSig)
{
    InstantSendLockPtr islock;

    {
        LOCK(cs_creating);
        auto it = creatingInstantSendLocks.find(recoveredSig.getId());
        // A lock that was begun on one curve is made of a signature of that curve alone
        if (it == creatingInstantSendLocks.end() ||
            it->second.nVersion != InstantSendLock::VersionFor(recoveredSig.getLlmqType(), it->second.epoch)) {
            return;
        }

        islock = std::make_shared<InstantSendLock>(std::move(it->second));
        creatingInstantSendLocks.erase(it);
        txToCreatingInstantSendLocks.erase(islock->txid);
    }

    if (islock->txid != recoveredSig.getMsgHash()) {
        LogPrintf("%s -- txid=%s: islock conflicts with %s, dropping own version\n", __func__, islock->txid.ToString(),
                  recoveredSig.getMsgHash().ToString());
        return;
    }

    const auto& llmq_params = Params().GetLLMQ(recoveredSig.getLlmqType());
    const uint256& quorum_hash = recoveredSig.getQuorumHash();
    const CBlockIndex* quorum_base = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(quorum_hash));
    if (!Assume(llmq_params && quorum_base)) {
        return;
    }
    // Near a rotation the quorum that signed can be of another cycle than the one selected at this node's tip.
    islock->cycleHash = GetCycleHash(*quorum_base, llmq_params->dkgInterval);
    islock->sig = recoveredSig.sig;
    m_isman.TryEmplacePendingLock(/*hash=*/::SerializeHash(*islock), /*id=*/-1, islock);
}

std::optional<CFeeRate> InstantSendSigner::GetLockFeeFloor() const
{
    // A locked transaction is never evicted from the mempool, so no more are locked there once
    // they take up half of it. The rest are locked when they are mined. A mempool larger than
    // the default does not raise the limit: the other nodes have to hold these transactions too.
    const uint64_t max_pinned_usage{
        static_cast<uint64_t>(std::min<int64_t>(m_mempool.m_max_size_bytes, DEFAULT_MAX_MEMPOOL_SIZE_MB * 1'000'000)) / 2};
    LOCK(m_mempool.cs);
    if (m_mempool.GetPinnedUsage() > max_pinned_usage) return std::nullopt;
    return m_mempool.GetInstantSendMinFee();
}

static bool MeetsLockFee(const TxMempoolInfo& info, const CFeeRate& lock_fee)
{
    // The fee of an asset unlock is set by Platform, and the credit pool limit bounds how many there are
    if (info.tx->IsPlatformTransfer()) return true;
    return CFeeRate{info.fee + info.nFeeDelta, static_cast<uint32_t>(info.vsize)} >= lock_fee;
}

bool InstantSendSigner::PaysLockFee(const CTransaction& tx, const CFeeRate& lock_fee) const
{
    const TxMempoolInfo info{m_mempool.info(tx.GetHash())};
    // A mined transaction takes up none of the mempool. One that already left it unmined, e.g.
    // evicted before we got to it, must not be locked back into it.
    if (!info.tx) return m_isman.IsMinedNonLocked(tx.GetHash());
    return MeetsLockFee(info, lock_fee);
}

void InstantSendSigner::RecordSkippedLockFee(CAmount lock_fee)
{
    CAmount skipped{m_skipped_lock_fee.load()};
    while (skipped < lock_fee && !m_skipped_lock_fee.compare_exchange_weak(skipped, lock_fee)) {
    }
}

bool InstantSendSigner::LockFeeFloorFell()
{
    const CAmount lock_fee{GetLockFeeFloor().value_or(CFeeRate{MAX_MONEY}).GetFeePerK()};
    const CAmount skipped{m_skipped_lock_fee.exchange(0)};
    if (lock_fee < skipped) return true;
    RecordSkippedLockFee(skipped);
    return false;
}

void InstantSendSigner::RetryTxsPayingLockFee(const std::vector<CTransactionRef>& txs)
{
    const auto lock_fee{GetLockFeeFloor()};
    if (!lock_fee) {
        RecordSkippedLockFee(MAX_MONEY);
        return;
    }
    std::vector<CTransactionRef> paying;
    bool left_out{false};
    {
        LOCK(m_mempool.cs);
        for (const auto& tx : txs) {
            const TxMempoolInfo info{m_mempool.info(tx->GetHash())};
            if (info.tx && MeetsLockFee(info, *lock_fee)) {
                paying.push_back(tx);
            } else {
                left_out = true;
            }
        }
    }
    // Those still left out are offered again when the feerate falls further
    if (left_out) RecordSkippedLockFee(lock_fee->GetFeePerK());
    for (const auto& tx : paying) {
        ProcessTx(*tx, false, Params().GetConsensus());
    }
}

void InstantSendSigner::ProcessTx(const CTransaction& tx, bool fRetroactive, const Consensus::Params& params)
{
    if (!m_isman.IsInstantSendEnabled() || !m_mn_sync.IsBlockchainSynced()) {
        return;
    }

    if (params.llmqTypeDIP0024InstantSend == Consensus::LLMQType::LLMQ_NONE) {
        return;
    }

    if (!CheckCanLock(tx, true, params)) {
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: CheckCanLock returned false\n", __func__, tx.GetHash().ToString());
        return;
    }

    auto conflictingLock = m_isman.GetConflictingLock(tx);
    if (conflictingLock != nullptr) {
        auto conflictingLockHash = ::SerializeHash(*conflictingLock);
        LogPrintf("%s -- txid=%s: conflicts with islock %s, txid=%s\n", __func__, tx.GetHash().ToString(),
                  conflictingLockHash.ToString(), conflictingLock->txid.ToString());
        return;
    }

    // Only sign for inlocks or islocks if mempool IS signing is enabled.
    // However, if we are processing a tx because it was included in a block we should
    // sign even if mempool IS signing is disabled. This allows a ChainLock to happen on this
    // block after we retroactively locked all transactions.
    if (!IsInstantSendMempoolSigningEnabled() && !fRetroactive) return;

    const Consensus::LLMQType llmqType{
        llmq::GetInstantSendType(m_chainman, WITH_LOCK(::cs_main, return m_chainman.ActiveTip()))};
    if (llmqType == Consensus::LLMQType::LLMQ_NONE) {
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: no lock is signed in the blocks before the switch to BLS24-509\n",
                 __func__, tx.GetHash().ToString());
        return;
    }

    // A mined transaction takes up none of the mempool and is always locked. One whose lock had
    // to wait for its parent's is retried without fRetroactive.
    const bool mined{!m_mempool.exists(tx.GetHash()) && m_isman.IsMinedNonLocked(tx.GetHash())};
    if (!fRetroactive && !mined) {
        const auto lock_fee{GetLockFeeFloor()};
        // A transaction left out here is offered again once the feerate asked falls (see
        // LockFeeFloorFell), so it need not be retried until then
        if (!lock_fee) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: not signing, locked transactions take up half of the mempool\n",
                     __func__, tx.GetHash().ToString());
            RecordSkippedLockFee(MAX_MONEY);
            m_isman.RemovePendingRetry(tx.GetHash());
            return;
        }
        if (!PaysLockFee(tx, *lock_fee)) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: not signing, pays less than %s\n", __func__,
                     tx.GetHash().ToString(), lock_fee->ToString());
            RecordSkippedLockFee(lock_fee->GetFeePerK());
            m_isman.RemovePendingRetry(tx.GetHash());
            return;
        }
    }

    if (!TrySignInputLocks(tx, fRetroactive, llmqType, params)) {
        return;
    }

    // We might have received all input locks before we got the corresponding TX. In this case, we have to sign the
    // islock now instead of waiting for the input locks.
    TrySignInstantSendLock(tx, llmqType);
}

bool InstantSendSigner::TrySignInputLocks(const CTransaction& tx, bool fRetroactive, Consensus::LLMQType llmqType,
                                          const Consensus::Params& params)
{
    const std::vector<COutPoint> inputs{GetLockInputs(tx)};
    std::vector<uint256> ids;
    ids.reserve(inputs.size());

    // Where locks have epochs, the transaction is signed under one, by quorums the rules let sign
    // it, and this masternode votes on no input in it while it holds a vote on that input in
    // another epoch whose votes count. The check and the votes are one step.
    const bool epochs{m_isman.Rules().EpochsPossible()};
    const auto choice{epochs ? ChooseEpoch(tx, llmqType) : EpochCandidate{}};
    if (!choice) {
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: no quorum may sign it now\n", __func__, tx.GetHash().ToString());
        return false;
    }
    const uint32_t epoch{choice->epoch};
    std::vector<uint32_t> listed_epochs;
    if (epochs) std::ranges::copy_if(m_isman.Rules().LiveEpochs(), std::back_inserter(listed_epochs), [&](uint32_t e) { return e != epoch; });
    std::vector<uint256> quorum_hashes(inputs.size());
    std::vector<bool> own_vote_new(inputs.size(), false);
    std::vector<bool> member(inputs.size(), false);
    LOCK(cs_vote);

    size_t alreadyVotedCount = 0;
    for (const auto i : util::irange(inputs.size())) {
        const auto& outpoint = inputs[i];
        auto id = GenInputLockRequestId(outpoint, epoch);
        ids.emplace_back(id);

        uint256 otherTxHash;
        if (m_sigman.GetVoteForId(llmqType, id, otherTxHash)) {
            if (otherTxHash != tx.GetHash()) {
                LogPrintf("%s -- txid=%s: input %s is conflicting with previous vote for tx %s\n", __func__,
                          tx.GetHash().ToString(), outpoint.ToStringShort(), otherTxHash.ToString());
                return false;
            }
            alreadyVotedCount++;
        }
        if (epochs) {
            // The epochs a view lists, by the votes themselves (votes cast before this node kept
            // its own index count as well), and every other, by that index
            for (const uint32_t other : listed_epochs) {
                const uint256 other_id{GenInputLockRequestId(outpoint, other)};
                // (by the quorums of either curve: one lock per input across the switch)
                const auto voted_other = [&](Consensus::LLMQType type) {
                    return m_sigman.GetVoteForId(type, other_id, otherTxHash) && otherTxHash != tx.GetHash();
                };
                if (voted_other(llmqType) || (params.llmqTypeDIP0024InstantSend != llmqType && voted_other(params.llmqTypeDIP0024InstantSend))) {
                    LogPrintf("%s -- txid=%s: input %s is conflicting with a vote of epoch %u for tx %s\n", __func__,
                              tx.GetHash().ToString(), outpoint.ToStringShort(), other, otherTxHash.ToString());
                    return false;
                }
            }
            const auto own{m_isman.GetOwnInputVotes(outpoint)};
            if (const auto* barring{OwnVoteBarring(own, tx.GetHash(), epoch, m_isman.Rules())}) {
                LogPrintf("%s -- txid=%s: input %s is conflicting with a vote of epoch %u for tx %s\n", __func__,
                          tx.GetHash().ToString(), outpoint.ToStringShort(), barring->epoch, barring->txid.ToString());
                return false;
            }
            own_vote_new[i] = std::ranges::none_of(own, [&](const auto& vote) { return vote.epoch == epoch; });
            const auto quorum{QuorumFor(id, *choice, llmqType)};
            if (quorum == nullptr) {
                LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: no quorum may sign input %s now\n", __func__,
                         tx.GetHash().ToString(), outpoint.ToStringShort());
                return false;
            }
            quorum_hashes[i] = quorum->m_quorum_base_block_index->GetBlockHash();
            member[i] = m_shareman.IsValidMember(*quorum);
        }

        // don't even try the actual signing if any input is conflicting
        if (m_sigman.IsConflicting(llmqType, id, tx.GetHash())) {
            LogPrintf("%s -- txid=%s: m_sigman.IsConflicting returned true. id=%s\n", __func__, tx.GetHash().ToString(),
                      id.ToString());
            return false;
        }

        // An input that the quorums of BLS12-381 voted or locked for another transaction is not voted for again
        // by those of BLS24-509: one lock per input, across the switch
        if (const Consensus::LLMQType before{params.llmqTypeDIP0024InstantSend}; before != llmqType) {
            if ((m_sigman.GetVoteForId(before, id, otherTxHash) && otherTxHash != tx.GetHash()) ||
                m_sigman.IsConflicting(before, id, tx.GetHash())) {
                LogPrintf("%s -- txid=%s: input %s is conflicting with a vote or lock of the quorum type that signed before\n",
                          __func__, tx.GetHash().ToString(), outpoint.ToStringShort());
                return false;
            }
        }
    }
    if (!fRetroactive && alreadyVotedCount == ids.size()) {
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: already voted on all inputs, bailing out\n", __func__,
                 tx.GetHash().ToString());
        return true;
    }

    LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: trying to vote on %d inputs\n", __func__, tx.GetHash().ToString(),
             inputs.size());

    for (const auto i : util::irange(inputs.size())) {
        const auto& outpoint = inputs[i];
        auto& id = ids[i];
        WITH_LOCK(cs_input_requests, inputRequestIds.emplace(id));
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: trying to vote on input %s with id %s. fRetroactive=%d\n",
                 __func__, tx.GetHash().ToString(), outpoint.ToStringShort(), id.ToString(), fRetroactive);
        // (recorded before a member casts the vote, so that no vote goes unrecorded; removed if none was)
        const bool record{epochs && member[i] && own_vote_new[i]};
        const OwnInputVote own_vote{epoch, tx.GetHash(), GetTime<std::chrono::seconds>().count()};
        if (record) m_isman.WriteOwnInputVote(outpoint, own_vote);
        if (m_shareman.AsyncSignIfMember(llmqType, id, tx.GetHash(), quorum_hashes[i], fRetroactive)) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: voted on input %s with id %s\n", __func__,
                     tx.GetHash().ToString(), outpoint.ToStringShort(), id.ToString());
        } else if (record) {
            m_isman.EraseOwnInputVote(outpoint, own_vote);
        }
    }

    return true;
}

void InstantSendSigner::TrySignInstantSendLock(const CTransaction& tx, Consensus::LLMQType llmqType)
{
    if (IsProviderTx(tx)) return;

    InstantSendLock islock;
    islock.txid = tx.GetHash();
    islock.inputs = GetLockInputs(tx);

    // Where locks have epochs, the lock is of the epoch its inputs were signed under, and is
    // signed by a quorum that the candidate of that epoch lets sign it now
    EpochCandidate candidate;
    if (m_isman.Rules().EpochsPossible()) {
        const auto recovered{RecoveredEpochOf(tx, llmqType)};
        if (!recovered) return;
        candidate = *recovered;
        islock.epoch = candidate.epoch;
    } else {
        for (const auto& outpoint : islock.inputs) {
            auto id = GenInputLockRequestId(outpoint);
            if (!m_sigman.HasRecoveredSig(llmqType, id, tx.GetHash())) {
                return;
            }
        }
    }

    islock.nVersion = InstantSendLock::VersionFor(llmqType, islock.epoch);

    // The signatures for the inputs may have been asked for before the block that made a
    // retirement foreseeable. The lock is not signed after it.
    if (IsLostToEcdsaRetirement(tx)) return;

    LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: got all recovered sigs, creating InstantSendLock\n", __func__,
             tx.GetHash().ToString());

    auto id = islock.GetRequestId();

    const auto quorum{QuorumFor(id, candidate, llmqType)};

    if (!quorum) {
        LogPrint(BCLog::INSTANTSEND, "%s -- failed to select quorum. islock id=%s, txid=%s\n", __func__, id.ToString(),
                 tx.GetHash().ToString());
        return;
    }

    {
        LOCK(cs_creating);
        auto [it, inserted] = creatingInstantSendLocks.try_emplace(id, islock);
        if (!inserted) {
            if (it->second.nVersion == islock.nVersion) return;
            // Begun on the curve that signed before the switch, whose quorums sign no more
            txToCreatingInstantSendLocks.erase(it->second.txid);
            it->second = std::move(islock);
        }
        txToCreatingInstantSendLocks.insert_or_assign(tx.GetHash(), &it->second);
    }

    if (llmq::CRecoveredSig recovered_sig; m_sigman.GetRecoveredSigForId(llmqType, id, recovered_sig)) {
        HandleNewInstantSendLockRecoveredSig(recovered_sig);
        return;
    }

    m_shareman.AsyncSignIfMember(llmqType, id, tx.GetHash(), quorum->m_quorum_base_block_index->GetBlockHash());
}
} // namespace instantsend
