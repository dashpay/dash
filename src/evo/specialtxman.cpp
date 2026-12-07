// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/specialtxman.h>

#include <chainlock/chainlock.h>
#include <chainlock/clsig.h>
#include <evo/assetlocktx.h>
#include <evo/cbtx.h>
#include <evo/creditpool.h>
#include <evo/deterministicmns.h>
#include <evo/evodb.h>
#include <evo/mnhftx.h>
#include <evo/netinfo.h>
#include <evo/sharedcollateral.h>
#include <evo/simplifiedmns.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <llmq/quorumsman.h>
#include <llmq/utils.h>
#include <messagesigner.h>
#include <pqmn/deployment.h>
#include <pqmn/keys.h>

#include <chainparams.h>
#include <coins.h>
#include <common/system.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <streams.h>
#include <util/time.h>

#include <algorithm>

CSpecialTxProcessor::CSpecialTxProcessor(CEvoDB& evodb, CDeterministicMNManager& dmnman,
                                         llmq::CQuorumBlockProcessor& qblockman, llmq::CQuorumSnapshotManager& qsnapman,
                                         const ChainstateManager& chainman, const node::BlockManager& blockman,
                                         const Consensus::Params& consensus_params, kernel::Notifications& notifications,
                                         const chainlock::Chainlocks& chainlocks, const llmq::CQuorumManager& qman,
                                         const evo::StateOrigin& origin) :
    m_cpoolman{std::make_unique<CCreditPoolManager>(evodb, chainman, origin)},
    m_mnhfman{std::make_unique<CMNHFManager>(evodb, blockman, consensus_params, notifications, origin)},
    m_evodb{evodb},
    m_origin{origin},
    m_dmnman{dmnman},
    m_qblockman{qblockman},
    m_qsnapman{qsnapman},
    m_chainman(chainman),
    m_blockman{blockman},
    m_consensus_params{consensus_params},
    m_notifications{notifications},
    m_chainlocks{chainlocks},
    m_qman{qman}
{
}

CSpecialTxProcessor::~CSpecialTxProcessor() = default;

// The coinbase of an assumeutxo snapshot base, carried by the snapshot and
// proven against the base header. Written only into a snapshot chainstate's
// EvoDB.
static const std::string DB_BASE_COINBASE{"cb_S"};

CoinbaseChainlock CSpecialTxProcessor::GetCoinbaseChainlock(const CBlockIndex* pindex) const
{
    CoinbaseChainlock result;
    // There's no CL in CbTx before v20 activation
    if (pindex == nullptr || !DeploymentActiveAt(*pindex, m_consensus_params, Consensus::DEPLOYMENT_V20)) return result;
    const auto from_coinbase = [&](const CTransaction& coinbase) {
        const auto cbtx{DecodeCbTxPayload(coinbase)};
        if (cbtx && cbtx->nVersion >= CCbTx::Version::CLSIG_AND_BALANCE && cbtx->nHeight == pindex->nHeight &&
            cbtx->bestCLSignature.Get().IsValid() && cbtx->bestCLHeightDiff < static_cast<uint32_t>(pindex->nHeight)) {
            result = {CoinbaseChainlock::Status::CERTIFIED, cbtx->bestCLSignature.Get(), cbtx->bestCLHeightDiff};
        }
        return result;
    };
    if (pindex->nHeight == m_origin.SnapshotBaseHeight()) {
        CMutableTransaction carried;
        if (m_evodb.Read(std::make_pair(DB_BASE_COINBASE, pindex->GetBlockHash()), carried)) {
            return from_coinbase(CTransaction{carried});
        }
    }
    const auto [have_data, block_pos]{WITH_LOCK(::cs_main, return std::make_pair(
        (pindex->nStatus & BLOCK_HAVE_DATA) != 0, pindex->GetBlockPos()))};
    if (!have_data) {
        if (m_origin.FromSnapshot()) result.status = CoinbaseChainlock::Status::UNAVAILABLE;
        return result;
    }
    CBlock block;
    if (m_blockman.ReadBlockFromDisk(block, block_pos) != pindex->GetBlockHash()) {
        throw BlockDataReadError(strprintf("coinbase of block %s cannot be read", pindex->GetBlockHash().ToString()));
    }
    if (block.vtx.empty()) return result;
    return from_coinbase(*block.vtx[0]);
}

std::optional<CSpecialTxProcessor::BlockSizeCommitment> CSpecialTxProcessor::GetBlockSizeCommitment(gsl::not_null<const CBlockIndex*> pindex) const
{
    std::optional<BlockSizeCommitment> commitment;
    if (LOCK(m_block_size_commitments_mutex); m_block_size_commitments.get(pindex->GetBlockHash(), commitment)) {
        return commitment;
    }
    const auto from_coinbase = [&](const CTransaction& coinbase) {
        const auto cbtx{DecodeCbTxPayload(coinbase)};
        // A connected block has a payload that can be read. One that cannot is of another layout
        // (a chain made by another build) or damage: not a block without a state.
        if (!cbtx && coinbase.IsSpecialTxVersion() && coinbase.nType == TRANSACTION_COINBASE) {
            throw BlockDataReadError(
                strprintf("coinbase payload of block %s cannot be read", pindex->GetBlockHash().ToString()));
        }
        if (cbtx && cbtx->HasBlockSizeState()) {
            commitment = BlockSizeCommitment{{cbtx->blockSizeControl, cbtx->blockSizeBuffer}, cbtx->blockSizeCounted};
            // No block is connected with such a state, so the stored coinbase is not the block's
            if (!Consensus::IsBlockSizeStateInRange(m_consensus_params.adaptive_blocksize, commitment->state)) {
                throw BlockDataReadError(
                    strprintf("block size state of block %s is out of range", pindex->GetBlockHash().ToString()));
            }
        }
        LOCK(m_block_size_commitments_mutex);
        m_block_size_commitments.insert(pindex->GetBlockHash(), commitment);
        return commitment;
    };
    if (pindex->nHeight == m_origin.SnapshotBaseHeight()) {
        CMutableTransaction carried;
        if (m_evodb.Read(std::make_pair(DB_BASE_COINBASE, pindex->GetBlockHash()), carried)) {
            return from_coinbase(CTransaction{carried});
        }
    }
    const auto [have_data, block_pos]{WITH_LOCK(::cs_main, return std::make_pair(
        (pindex->nStatus & BLOCK_HAVE_DATA) != 0, pindex->GetBlockPos()))};
    if (!have_data) {
        throw BlockDataUnavailableError(
            strprintf("block size state of block %s is not available", pindex->GetBlockHash().ToString()));
    }
    CBlock block;
    // The state decides the validity of the next block, so the coinbase read back has to be the
    // one the header commits to
    if (m_blockman.ReadBlockFromDisk(block, block_pos) != pindex->GetBlockHash() || block.vtx.empty() ||
        BlockMerkleRoot(block) != block.hashMerkleRoot) {
        throw BlockDataReadError(strprintf("coinbase of block %s cannot be read", pindex->GetBlockHash().ToString()));
    }
    return from_coinbase(*block.vtx[0]);
}

std::optional<Consensus::BlockSizeState> CSpecialTxProcessor::GetBlockSizeState(const CBlockIndex* pindexPrev,
                                                                                const SpecialTxRules& rules) const
{
    if (!rules.adaptive_blocksize) return std::nullopt;
    const Consensus::AdaptiveBlockSizeParams& params{m_consensus_params.adaptive_blocksize};
    const std::optional<BlockSizeCommitment> parent{pindexPrev == nullptr ? std::nullopt : GetBlockSizeCommitment(pindexPrev)};
    if (!parent) return Consensus::InitialBlockSizeState(params);
    return Consensus::NextBlockSizeState(params, parent->state, parent->counted);
}

std::optional<uint64_t> CSpecialTxProcessor::CheckBlockSize(const CBlock& block, gsl::not_null<const CBlockIndex*> pindex,
                                                            const SpecialTxRules& rules, bool fJustCheck,
                                                            BlockValidationState& state) const
{
    const auto expected{GetBlockSizeState(pindex->pprev, rules)};
    if (!expected) return std::nullopt;

    const auto cbtx{block.vtx.empty() ? std::nullopt : DecodeCbTxPayload(*block.vtx[0])};
    if (!cbtx) {
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-payload");
        return std::nullopt;
    }
    if (!cbtx->HasBlockSizeState()) {
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-version");
        return std::nullopt;
    }
    if (Consensus::BlockSizeState{cbtx->blockSizeControl, cbtx->blockSizeBuffer} != *expected) {
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-blocksize-state",
                      strprintf("control %d buffer %d, expected control %d buffer %d", cbtx->blockSizeControl,
                                cbtx->blockSizeBuffer, expected->control, expected->buffer));
        return std::nullopt;
    }
    const uint64_t counted{CalcBlockSizeCounted(block)};
    if (cbtx->blockSizeCounted != counted) {
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-blocksize-counted",
                      strprintf("counted %d, expected %d", cbtx->blockSizeCounted, counted));
        return std::nullopt;
    }
    const uint64_t size_limit{Consensus::BlockSizeLimit(*expected)};
    if (static_cast<uint64_t>(GetBlockVirtualSize(block)) > size_limit) {
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-length",
                      strprintf("size limits failed: limit %d", size_limit));
        return std::nullopt;
    }
    if (!fJustCheck) {
        LOCK(m_block_size_commitments_mutex);
        m_block_size_commitments.insert(pindex->GetBlockHash(), BlockSizeCommitment{*expected, cbtx->blockSizeCounted});
    }
    return size_limit;
}

bool CSpecialTxProcessor::SeedBaseCoinbase(const CBlockIndex* base, const CTransaction& coinbase)
{
    if (!Assume(base != nullptr) || !Assume(m_evodb.HasActiveTransaction())) return false;
    m_evodb.Write(std::make_pair(DB_BASE_COINBASE, base->GetBlockHash()), CMutableTransaction{coinbase});
    // The block that decided the switch may be below the base, where this chainstate connects nothing
    if (const auto cbtx{DecodeCbTxPayload(coinbase)}; cbtx && cbtx->nVersion >= CCbTx::Version::CLSIG_SCHEME) {
        return llmq::RecordBls24Decision(m_chainman, *base, static_cast<int>(cbtx->bls24SwitchHeight));
    }
    return true;
}

CSpecialTxProcessor::Bls24SwitchStatus CSpecialTxProcessor::GetBls24SwitchStatus(gsl::not_null<const CBlockIndex*> pindexPrev) const
{
    Bls24SwitchStatus status;
    status.switch_height = llmq::GetBls24SwitchHeight(m_chainman, pindexPrev);

    const int window{m_consensus_params.nBls24SwitchWindow};
    const int active_since{llmq::GetBls24ActiveSince(m_chainman, pindexPrev)};
    const int earliest{std::max(pindexPrev->nHeight + 1, active_since + m_consensus_params.nBls24SwitchDelay)};
    status.next_decision_height = (earliest + window - 1) / window * window;

    const bool count_evo{m_consensus_params.llmqTypePlatformBls24 != Consensus::LLMQType::LLMQ_NONE};
    status.withdrawals_ready = !count_evo || llmq::CanSwitchPlatformToBls24(m_chainman, pindexPrev);
    m_dmnman.GetListForBlock(pindexPrev).ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) {
        if (!dmn.pdmnState->IsQuorumSelectable()) return;
        const bool has_key{dmn.pdmnState->HasBls24OperatorKey()};
        ++status.valid;
        if (has_key) ++status.registered;
        if (count_evo && dmn.nType == MnType::Evo) {
            ++status.valid_evo;
            if (has_key) ++status.registered_evo;
        }
    });
    const auto required = [&](size_t valid) {
        // No masternode at all is not a share of them
        return std::max<size_t>(1, (valid * m_consensus_params.nBls24MinKeyPercent + 99) / 100);
    };
    status.required = required(status.valid);
    if (count_evo) status.required_evo = required(status.valid_evo);

    for (const auto type : {m_consensus_params.llmqTypeChainLocksBls24, m_consensus_params.llmqTypeDIP0024InstantSendBls24,
                            m_consensus_params.llmqTypePlatformBls24, m_consensus_params.llmqTypeMnhfBls24}) {
        if (type == Consensus::LLMQType::LLMQ_NONE ||
            std::ranges::any_of(status.quorums, [&](const auto& q) { return q.type == type; })) {
            continue;
        }
        const auto llmq_params{*Assert(Params().GetLLMQ(type))};
        const auto needed{static_cast<size_t>(llmq_params.signingActiveQuorumCount)};
        bool unreadable{false};
        const auto mined{llmq_params.useRotation
                             ? m_qblockman.GetLastMinedCommitmentsPerQuorumIndexUntilBlock(type, pindexPrev, 0, &unreadable)
                             : m_qblockman.GetMinedCommitmentsUntilBlock(type, pindexPrev, needed, &unreadable)};
        // The quorums the role would sign with, and how many of their members took part in the DKG
        size_t seats{0}, valid_seats{0};
        for (const CBlockIndex* quorum_base : mined) {
            if (unreadable) break;
            const auto commitment{m_qblockman.GetMinedCommitment(type, quorum_base->GetBlockHash()).first};
            if (commitment.IsNull()) {
                unreadable = true;
                break;
            }
            // A quorum drawn from fewer masternodes than its size has that many members
            seats += llmq::utils::GetAllQuorumMembers(type, {m_dmnman, m_qsnapman, m_chainman, quorum_base}).size();
            valid_seats += commitment.CountValidMembers();
        }
        if (unreadable) {
            throw BlockDataUnavailableError(
                strprintf("mined commitments of llmqType=%d below block %s are not available", static_cast<int>(type),
                          pindexPrev->GetBlockHash().ToString()));
        }
        status.quorums.push_back({type, mined.size(), needed, seats, valid_seats});
        status.seats += seats;
        status.valid_seats += valid_seats;
        if (count_evo && type == m_consensus_params.llmqTypePlatformBls24) {
            status.seats_evo += seats;
            status.valid_seats_evo += valid_seats;
        }
    }
    return status;
}

int CSpecialTxProcessor::ExpectedBls24SwitchHeight(gsl::not_null<const CBlockIndex*> pindexPrev) const
{
    if (const int decided{llmq::GetBls24SwitchHeight(m_chainman, pindexPrev)}; decided != 0) return decided;
    const int height{pindexPrev->nHeight + 1};
    const int active_since{llmq::GetBls24ActiveSince(m_chainman, pindexPrev)};
    if (!m_consensus_params.IsBls24DecisionHeight(height, active_since)) return 0;
    return GetBls24SwitchStatus(pindexPrev).Ready() ? height + m_consensus_params.nBls24SwitchWindow : 0;
}

static bool AddNetInfoEntries(const std::shared_ptr<NetInfoInterface>& net_info, NetInfoPurpose purpose,
                              const NetInfoList& entries, BlockValidationState& state)
{
    for (const auto& entry : entries) {
        if (const auto ret{net_info->AddEntry(purpose, entry.ToStringAddrPort())}; ret != NetInfoStatus::Success) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-netinfo-version");
        }
    }
    return true;
}

static bool PqAuthMatchesState(const pqmn::CAuth& auth, pqmn::Role role, const uint256& key_id);

//! The owner's ECDSA key is of secp256k1, which an adversary that BLS24-509 is a defence against can forge too. Once
//! pqai2 is active, its bootstrap names the masternode's key on BLS24-509 again, if it has one: it could take any
//! masternode's key away otherwise, or put its own in its place, and with it the masternode's seats in the quorums on
//! that curve, which form before they sign.
static bool KeepsBls24OperatorKey(const CProUpPqTx& ptx, const CDeterministicMNState& mn_state, bool bls24_active)
{
    if (!bls24_active || !mn_state.HasBls24OperatorKey()) return true;
    const pqmn::CKeyEntry* const entry{pqmn::FindKeyEntry(ptx.keys, pqmn::Role::BLS24_OPERATOR)};
    return entry != nullptr && entry->pubKey == mn_state.pq.bls24OperatorKey;
}

/** The masternode's lattice keys once `proTx` is applied to `pq`. False for an entry of a role
 *  the state has no key of. */
static bool ApplyPqKeys(pqmn::CMnState& pq, const CProUpPqTx& proTx, int height)
{
    if (proTx.nAuth == CProUpPqTx::AUTH_ECDSA_OWNER) {
        // The owner's first lattice key states the masternode's keys anew. Operator keys set
        // before it rest on the BLS key alone: the owner names them here, with their proofs, or
        // the masternode has none.
        pq.ClearOperatorKey();
    }
    for (const auto& key : proTx.keys) {
        if (key.GetRole() == pqmn::Role::BLS24_OPERATOR) {
            pq.bls24OperatorKey = key.pubKey;
        } else if (!pq.SetKeyId(key.GetRole(), key.GetKeyId(), height)) {
            return false;
        }
    }
    return true;
}

/** Is this operator lattice key held by another record than `self`? One such key is one
 *  masternode's, of any state (valid, banned, not selected): what counts one seat per key, and
 *  a signer that keeps its state per key, must find one holder. Every rule that gives a
 *  masternode an operator lattice key asks here, against the list of the previous block and
 *  against the list the block has built so far.
 *
 *  Interface for the branch that also has the ChainLock certificates, where a record has a seat
 *  key next to its operator key. The set this function must then answer for is every
 *  operatorKeyId and every seat key, of listed masternodes and of departed attesters (records
 *  that left the list and keep their seat). A listed masternode's seat key differs from its
 *  operatorKeyId once an elliptic curve key has changed the operator key after the seats were
 *  fixed, and the seat stayed with the key before: that key is still held. Seat keys are not
 *  in this branch. Their lookup is added in this function and nowhere else, with `self`
 *  exempt for its own seat key as for its own operator key. */
static bool IsOperatorPqKeyHeld(const CDeterministicMNList& mn_list, const uint256& key_id, const uint256& self)
{
    const auto holder{mn_list.GetUniquePropertyMN(PqOperatorKeySlot{key_id})};
    return holder != nullptr && holder->proTxHash != self;
}
//! The same for the operator keys that key entries bring: its lattice key and its key on
//! BLS24-509 (their identifiers never coincide: the algorithm is part of one)
static bool IsAnOperatorKeyHeld(const CDeterministicMNList& mn_list, const std::vector<pqmn::CKeyEntry>& keys, const uint256& self)
{
    return std::ranges::any_of(keys, [&](const pqmn::CKeyEntry& key) {
        return (key.GetRole() == pqmn::Role::OPERATOR || key.GetRole() == pqmn::Role::BLS24_OPERATOR) &&
               IsOperatorPqKeyHeld(mn_list, key.GetKeyId(), self);
    });
}
static CDeterministicMNCPtr FindMovedMasternode(const CTransaction& tx, const CDeterministicMNList& mn_list, bool& ok);

// Raising a masternode's state version out of the legacy BLS scheme re-encodes its operator key and
// moves it to a new scheme-dependent unique-property slot; the collision guards key off this.
static bool IsSchemeMigration(int old_version, int new_version)
{
    return old_version == ProTxVersion::LegacyBLS && new_version > ProTxVersion::LegacyBLS;
}

static bool SetStateVersion(CDeterministicMNState& state_mn, uint16_t nVersion, MnType nType,
                            BlockValidationState& state)
{
    const bool needs_extended = nVersion >= ProTxVersion::ExtAddr;
    // Before the early-return: ProUpServ pre-sets nVersion, so migrate scriptPayout into the ExtAddr
    // payout list here or it would be skipped.
    if (needs_extended && state_mn.payouts.empty() && !state_mn.scriptPayout.empty()) {
        state_mn.payouts = LegacyPayoutAsList(state_mn.scriptPayout);
        state_mn.scriptPayout.clear();
    }

    if (state_mn.nVersion == nVersion && state_mn.netInfo->CanStorePlatform() == needs_extended) {
        return true;
    }

    auto converted_netinfo{NetInfoInterface::MakeNetInfo(nVersion)};
    if (needs_extended) {
        if (!AddNetInfoEntries(converted_netinfo, NetInfoPurpose::CORE_P2P,
                               state_mn.netInfo->GetEntries(NetInfoPurpose::CORE_P2P), state)) {
            return false;
        }
        if (state_mn.netInfo->CanStorePlatform()) {
            if (!AddNetInfoEntries(converted_netinfo, NetInfoPurpose::PLATFORM_P2P,
                                   state_mn.netInfo->GetEntries(NetInfoPurpose::PLATFORM_P2P), state) ||
                !AddNetInfoEntries(converted_netinfo, NetInfoPurpose::PLATFORM_HTTPS,
                                   state_mn.netInfo->GetEntries(NetInfoPurpose::PLATFORM_HTTPS), state)) {
                return false;
            }
        } else if (nType == MnType::Evo && !state_mn.netInfo->IsEmpty()) {
            // The scalar Platform ports are not carried over: an EvoNode is raised to ExtAddr by a
            // ProUpServTx that spells out its Platform entries
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-netinfo-version");
        }
        state_mn.platformP2PPort = 0;
        state_mn.platformHTTPPort = 0;
    } else if (!AddNetInfoEntries(converted_netinfo, NetInfoPurpose::CORE_P2P,
                                  state_mn.netInfo->GetEntries(NetInfoPurpose::CORE_P2P), state)) {
        return false;
    }

    state_mn.nVersion = nVersion;
    state_mn.netInfo = std::move(converted_netinfo);
    return true;
}

// Shared by BuildNewListFromBlock and CheckProUpServTx so that a service update whose state-version
// migration fails is rejected on entry to the mempool rather than aborting block assembly.
static bool ApplyProUpServTx(CDeterministicMNState& state_mn, const CProUpServTx& proTx, bool is_v24_active,
                             BlockValidationState& state)
{
    const uint16_t current_version{static_cast<uint16_t>(state_mn.nVersion)};
    const uint16_t target_version{is_v24_active ? std::max<uint16_t>(current_version, proTx.nVersion) : current_version};
    if (is_v24_active) {
        // Extended addresses support in v24 means that the version can be updated
        state_mn.nVersion = proTx.nVersion;
    }
    state_mn.netInfo = proTx.netInfo;
    state_mn.scriptOperatorPayout = proTx.scriptOperatorPayout;
    if (proTx.nType == MnType::Evo) {
        state_mn.platformNodeID = proTx.platformNodeID;
        if (proTx.nVersion < ProTxVersion::ExtAddr) {
            state_mn.platformP2PPort = proTx.platformP2PPort;
            state_mn.platformHTTPPort = proTx.platformHTTPPort;
        } else {
            // From ExtAddr onwards the Platform ports are stored in netInfo. Clear the
            // legacy scalar fields (which a legacy registration may have left set) so the
            // in-memory state matches its serialized form, which omits them for ExtAddr
            // (see CDeterministicMNState serialization). Otherwise a stale value would
            // survive in diff-reconstructed lists but vanish through a snapshot round-trip.
            state_mn.platformP2PPort = 0;
            state_mn.platformHTTPPort = 0;
        }
    }
    return !is_v24_active || SetStateVersion(state_mn, target_version, proTx.nType, state);
}

bool CheckCbTxBestChainlock(const CCbTx& cbTx, const CBlockIndex* pindex, const Consensus::Params& consensus_params,
                            const CChain& chain, const llmq::CQuorumManager& qman, const chainlock::Chainlocks& chainlocks,
                            const CSpecialTxProcessor& special_tx, BlockValidationState& state)
{
    if (cbTx.nVersion < CCbTx::Version::CLSIG_AND_BALANCE) {
        return true;
    }
    const CBLSSignature& cbtx_sig{cbTx.bestCLSignature.Get()};

    const auto remember = [&](bool verified_here) {
        LOCK(special_tx.m_checked_cbtx_chainlock_mutex);
        special_tx.m_checked_cbtx_chainlock.emplace(pindex, cbtx_sig, cbTx.bestCLHeightDiff, verified_here);
    };

    auto best_clsig = chainlocks.GetBestChainLock();
    if (best_clsig.getHeight() == pindex->nHeight - 1 && cbTx.bestCLHeightDiff == 0 &&
        cbtx_sig == best_clsig.getSig()) {
        // matches our best clsig which still hold values for the previous block
        remember(/*verified_here=*/false);
        return true;
    }

    std::optional<std::pair<CBLSSignature, uint32_t>> prevBlockCoinbaseChainlock{std::nullopt};
    bool prev_verified_here{false};
    if (LOCK(special_tx.m_checked_cbtx_chainlock_mutex);
        special_tx.m_checked_cbtx_chainlock && special_tx.m_checked_cbtx_chainlock->pindex == pindex->pprev) {
        const auto& checked{*special_tx.m_checked_cbtx_chainlock};
        prevBlockCoinbaseChainlock = std::make_pair(checked.sig, checked.height_diff);
        prev_verified_here = checked.verified_here;
    }
    if (!prevBlockCoinbaseChainlock.has_value()) {
        const CoinbaseChainlock previous{special_tx.GetCoinbaseChainlock(pindex->pprev)};
        if (previous.status == CoinbaseChainlock::Status::UNAVAILABLE) {
            throw BlockDataUnavailableError(
                strprintf("coinbase ChainLock of block %s is not available", pindex->pprev->GetBlockHash().ToString()));
        }
        if (previous.status == CoinbaseChainlock::Status::CERTIFIED) {
            prevBlockCoinbaseChainlock = std::make_pair(previous.signature, previous.height_diff);
        }
    }
    // If std::optional prevBlockCoinbaseChainlock is empty, then up to the previous block, coinbase Chainlock is null.
    if (prevBlockCoinbaseChainlock.has_value()) {
        // Previous block Coinbase has a non-null Chainlock: current block's Chainlock must be non-null and at least as new as the previous one
        if (!cbtx_sig.IsValid()) {
            // IsNull() doesn't exist for CBLSSignature: we assume that a non valid BLS sig is null
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-null-clsig");
        }
        if (cbTx.bestCLHeightDiff > prevBlockCoinbaseChainlock.value().second + 1) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-older-clsig");
        }
    }

    // IsNull() doesn't exist for CBLSSignature: we assume that a valid BLS sig is non-null
    if (cbtx_sig.IsValid()) {
        // Reject out-of-range bestCLHeightDiff that would yield a pre-genesis ancestor height.
        if (cbTx.bestCLHeightDiff >= static_cast<uint32_t>(pindex->nHeight)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-cldiff");
        }
        int curBlockCoinbaseCLHeight = pindex->nHeight - static_cast<int>(cbTx.bestCLHeightDiff) - 1;
        if (best_clsig.getHeight() == curBlockCoinbaseCLHeight && best_clsig.getSig() == cbtx_sig) {
            // matches our best (but outdated) clsig, no need to verify it again
            remember(/*verified_here=*/false);
            return true;
        }
        // The previous block's coinbase chainlock was verified by this process; carried into this
        // block with the offset grown by one it names the same height, block and signature.
        if (prev_verified_here && prevBlockCoinbaseChainlock.has_value() &&
            cbTx.bestCLHeightDiff == prevBlockCoinbaseChainlock->second + 1 &&
            cbtx_sig == prevBlockCoinbaseChainlock->first) {
            remember(/*verified_here=*/true);
            return true;
        }
        const CBlockIndex* pAncestor = pindex->GetAncestor(curBlockCoinbaseCLHeight);
        if (pAncestor == nullptr) {
            // Defense-in-depth: the range check above keeps curBlockCoinbaseCLHeight in
            // [0, pindex->nHeight - 1], so GetAncestor() should never return nullptr here.
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-cldiff-ancestor");
        }
        uint256 curBlockCoinbaseCLBlockHash = pAncestor->GetBlockHash();
        chainlock::ChainLockSig clsig{curBlockCoinbaseCLHeight, curBlockCoinbaseCLBlockHash, cbtx_sig};
        llmq::VerifyRecSigStatus ret = chainlock::VerifyChainLock(
            llmq::GetChainLockQuorumType(special_tx.Chainman(), pindex, curBlockCoinbaseCLHeight), chain, qman, clsig);
        if (ret != llmq::VerifyRecSigStatus::Valid) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-invalid-clsig");
        }
        remember(/*verified_here=*/true);
    } else if (cbTx.bestCLHeightDiff != 0) {
        // Null bestCLSignature is allowed only with bestCLHeightDiff = 0
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-cldiff");
    }

    return true;
}

bool CSpecialTxProcessor::CheckSpecialTxInner(const CChain* chain, const CTransaction& tx,
                                              const CBlockIndex* pindexPrev, const SpecialTxRules& rules,
                                              const CCoinsViewCache& view, const std::optional<CRangesSet>& indexes,
                                              bool check_sigs, TxValidationState& state, bool check_pops)
{
    AssertLockHeld(::cs_main);

    if (!tx.HasExtraPayloadField())
        return true;

    if (!DeploymentActiveAfter(pindexPrev, m_consensus_params, Consensus::DEPLOYMENT_DIP0003)) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-tx-type-dip3-inactive");
    }

    try {
        switch (tx.nType) {
        case TRANSACTION_PROVIDER_REGISTER:
            return CheckProRegTx(tx, pindexPrev, m_dmnman, view, m_consensus_params, rules, state, check_sigs, check_pops);
        case TRANSACTION_PROVIDER_UPDATE_SERVICE:
        case TRANSACTION_PROVIDER_UPDATE_REVOKE:
            // Under the ECDSA freeze or from the switch to BLS24-509, only an operator with a
            // lattice key authorises these (AuthorisesAfterFreeze)
            if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REVOKE) {
                return CheckProUpRevTx(tx, pindexPrev, m_dmnman, m_consensus_params, rules, state, check_sigs);
            }
            return CheckProUpServTx(tx, pindexPrev, m_dmnman, m_consensus_params, rules, state, check_sigs);
        case TRANSACTION_PROVIDER_UPDATE_REGISTRAR:
            return CheckProUpRegTx(tx, pindexPrev, m_dmnman, view, m_consensus_params, rules, state, check_sigs);
        case TRANSACTION_PROVIDER_DISSOLVE:
        case TRANSACTION_PROVIDER_UPDATE_SHARE:
        case TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR:
            // The share owners authorise all three with ECDSA signatures and nothing else
            if (rules.ecdsa_frozen) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-ecdsa-retired");
            }
            if (tx.nType == TRANSACTION_PROVIDER_DISSOLVE) {
                return CheckProDisTx(tx, pindexPrev, m_dmnman, m_consensus_params, rules.v24, state, check_sigs);
            }
            if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARE) {
                return CheckProUpShareTx(tx, pindexPrev, m_dmnman, m_consensus_params, rules.v24, state, check_sigs);
            }
            return CheckProUpSharedRegTx(tx, pindexPrev, m_dmnman, m_consensus_params, rules.v24, state, check_sigs,
                                         rules.bls24_signing);
        case TRANSACTION_PROVIDER_UPDATE_PQ:
            // Without the deployment this is an unknown type
            if (!rules.pqmn) break;
            return CheckProUpPqTx(tx, pindexPrev, m_dmnman, view, m_consensus_params, rules, state, check_sigs, check_pops);
        case TRANSACTION_COINBASE: {
            if (!tx.IsCoinBase()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-invalid");
            }
            if (const auto opt_cbTx = GetTxPayload<CCbTx>(tx)) {
                return CheckCbTx(*opt_cbTx, pindexPrev, rules.v24, rules.adaptive_blocksize, state, rules.bls24);
            } else {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cbtx-payload");
            }
        }
        case TRANSACTION_QUORUM_COMMITMENT: {
            const auto opt_qc = m_qblockman.GetCommitmentTxPayload(tx);
            if (!opt_qc) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-payload");
            }
            return llmq::CheckLLMQCommitment({m_dmnman, m_qsnapman, m_chainman, pindexPrev}, *opt_qc, state);
        }
        case TRANSACTION_MNHF_SIGNAL:
            return chain ? CheckMNHFTx(m_blockman, m_qman, *chain, tx, pindexPrev, rules.ehf_recent_quorum, state,
                                             rules.bls24_signing) :
                           CheckMNHFTx(m_blockman, m_qman, tx, pindexPrev, rules.ehf_recent_quorum, state,
                                             rules.bls24_signing);
        case TRANSACTION_ASSET_LOCK:
            return CheckAssetLockTx(tx, state, rules.v24);
        case TRANSACTION_ASSET_UNLOCK:
            return chain ? CheckAssetUnlockTx(m_blockman, m_qman, *chain, tx, pindexPrev, indexes, rules.v24, state,
                                              check_sigs, rules.bls24_signing, rules.bls24)
                         : CheckAssetUnlockTx(m_blockman, m_qman, tx, pindexPrev, indexes, rules.v24, state, check_sigs,
                                              rules.bls24_signing, rules.bls24);
        }
    } catch (const EvoDbInconsistencyError& e) {
        // Local EvoDB inconsistency, not a property of the transaction. In a block (chain is set),
        // ProcessSpecialTxsInBlock() reports it as an error, so the block isn't marked invalid.
        if (chain != nullptr) throw;
        return state.Error(e.what());
    } catch (const std::exception& e) {
        LogPrintf("%s -- failed: %s\n", __func__, e.what());
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "failed-check-special-tx");
    }

    return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-tx-type-check");
}

bool CSpecialTxProcessor::CheckSpecialTx(const CTransaction& tx, const CBlockIndex* pindexPrev, const SpecialTxRules& rules,
                                         const CCoinsViewCache& view, bool check_sigs, TxValidationState& state,
                                         bool check_pops)
{
    AssertLockHeld(::cs_main);
    return CheckSpecialTxInner(nullptr, tx, pindexPrev, rules, view, std::nullopt, check_sigs, state, check_pops);
}

//! The list whose withdrawal addresses in force exempt collaterals from the ECDSA freeze in the block
//! after pindexPrev, where pqai is active. A collateral whose address is in force can only go there
//! (CheckCollateralLockSpends), which its owner's lattice key chose. Consensus and the wallet both ask
//! through here.
static std::optional<CDeterministicMNList> FreezeExemptionList(const ChainstateManager& chainman, CDeterministicMNManager& dmnman,
                                                               gsl::not_null<const CBlockIndex*> pindexPrev)
{
    if (!IsPqmnActiveAfter(pindexPrev, chainman)) return std::nullopt;
    return dmnman.GetListForBlock(pindexPrev);
}

std::function<bool(const COutPoint&)> CSpecialTxProcessor::EcdsaFreezeExemptFilter(gsl::not_null<const CBlockIndex*> pindexPrev) const
{
    const auto list{FreezeExemptionList(m_chainman, m_dmnman, pindexPrev)};
    if (!list) return {};
    return LockedCollateralFilterFor(*list);
}

std::optional<CScript> CSpecialTxProcessor::EcdsaFreezeWithdrawalScript(gsl::not_null<const CBlockIndex*> pindexPrev,
                                                                        const COutPoint& outpoint) const
{
    const auto list{FreezeExemptionList(m_chainman, m_dmnman, pindexPrev)};
    if (!list || !LockedCollateralFilterFor(*list)(outpoint)) return std::nullopt;
    return Assert(list->GetMNByCollateral(outpoint))->pdmnState->pq.scriptLock;
}

static void HandleQuorumCommitment(const llmq::CFinalCommitment& qc, const std::vector<CDeterministicMNCPtr>& members,
                                   bool debugLogs, CDeterministicMNList& mnList)
{
    for (size_t i = 0; i < members.size(); i++) {
        if (!mnList.HasMN(members[i]->proTxHash)) {
            continue;
        }
        if (!qc.validMembers[i]) {
            // punish MN for failed DKG participation
            // The idea is to immediately ban a MN when it fails 2 DKG sessions with only a few blocks in-between
            // If there were enough blocks between failures, the MN has a chance to recover as he reduces his penalty by 1 for every block
            // If it however fails 3 times in the timespan of a single payment cycle, it should definitely get banned
            mnList.PoSePunish(members[i]->proTxHash, mnList.CalcPenalty(66), debugLogs);
        }
    }
}

bool CSpecialTxProcessor::BuildNewListFromBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindexPrev,
                                                bool is_v24_active, const CCoinsViewCache& view, bool debugLogs,
                                                BlockValidationState& state, CDeterministicMNList& mnListRet)
{
    AssertLockHeld(cs_main);
    CDeterministicMNList oldList = m_dmnman.GetListForBlock(pindexPrev);
    return RebuildListFromBlock(block, pindexPrev, is_v24_active, oldList, view, debugLogs, state, mnListRet);
}

CDeterministicMNList CSpecialTxProcessor::BeginListForBlock(gsl::not_null<const CBlockIndex*> pindexPrev,
                                                            const CDeterministicMNList& prevList) const
{
    // Verify that prevList either represents an empty/initial state (default-constructed),
    // or it matches the previous block's hash.
    // cppcheck-suppress assertWithSideEffect
    assert(prevList == CDeterministicMNList() || prevList.GetBlockHash() == pindexPrev->GetBlockHash());

    int nHeight = pindexPrev->nHeight + 1;

    CDeterministicMNList newList = prevList;
    newList.SetBlockHash(uint256()); // we can't know the final block hash, so better not return a (invalid) block hash
    newList.SetHeight(nHeight);

    // we iterate the prevList here and update the newList
    // this is only valid as long these have not diverged at this point, which is the case as long as we don't add
    // code above this loop that modifies newList
    prevList.ForEachUnconfirmedMN([&pindexPrev, &newList, this](const auto& dmn) {
        // this works on the previous block, so confirmation will happen one block after nMasternodeMinimumConfirmations
        // has been reached, but the block hash will then point to the block at nMasternodeMinimumConfirmations
        int nConfirmations = pindexPrev->nHeight - dmn.pdmnState->nRegisteredHeight;
        if (nConfirmations >= this->m_consensus_params.nMasternodeMinimumConfirmations) {
            auto newState = std::make_shared<CDeterministicMNState>(*dmn.pdmnState);
            newState->UpdateConfirmedHash(dmn.proTxHash, pindexPrev->GetBlockHash());
            newList.UpdateMN(dmn.proTxHash, newState);
        }
    });

    newList.DecreaseScores();

    // The deadline for lattice keys: every masternode without its keys is banned in this block,
    // before the block's own transactions are looked at
    const auto pqmn_schedule{PqmnScheduleAfter(pindexPrev, m_chainman)};
    if (pqmn_schedule && pqmn_schedule->IsDeadline(nHeight)) {
        std::vector<uint256> without_keys;
        newList.ForEachMN(/*onlyValid=*/true, [&](const CDeterministicMN& dmn) {
            if (!dmn.pdmnState->pq.HasFullSet(dmn.pdmnState->IsShared())) without_keys.push_back(dmn.proTxHash);
        });
        for (const uint256& proTxHash : without_keys) {
            // held across the update, which reads the entry it replaces
            const CDeterministicMNCPtr dmn{newList.GetMN(proTxHash)};
            auto newState = std::make_shared<CDeterministicMNState>(*dmn->pdmnState);
            newState->BanIfNotBanned(nHeight);
            newList.UpdateMN(*dmn, newState);
        }
    }

    return newList;
}

bool CSpecialTxProcessor::ApplyTxToList(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                                        bool is_v24_active, const CCoinsViewCache& view, bool debugLogs,
                                        CDeterministicMNList& newList, BlockValidationState& state) const
{
    const int nHeight = pindexPrev->nHeight + 1;

    if (!tx.IsSpecialTxVersion()) {
        // only interested in special TXs
        return true;
    }

    if (tx.nType == TRANSACTION_PROVIDER_REGISTER) {
        const auto opt_proTx = GetTxPayload<CProRegTx>(tx);
        if (!opt_proTx) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-payload");
        }
        auto& proTx = *opt_proTx;

        auto dmn = std::make_shared<CDeterministicMN>(newList.GetTotalRegisteredCount(), proTx.nType);
        dmn->proTxHash = tx.GetHash();

        // collateralOutpoint is either pointing to an external collateral or to the ProRegTx itself
        if (proTx.collateralOutpoint.hash.IsNull()) {
            dmn->collateralOutpoint = COutPoint(tx.GetHash(), proTx.collateralOutpoint.n);
        } else {
            dmn->collateralOutpoint = proTx.collateralOutpoint;
        }

        // Complain about spent collaterals only when we process the tip.
        // This is safe because blocks below the tip were verified
        // when they were connected initially.
        if (!view.GetBestBlock().IsNull()) {
            Coin coin;
            CAmount expectedCollateral = GetMnType(proTx.nType).collat_amount;
            if (!proTx.collateralOutpoint.hash.IsNull() && (!view.GetCoin(dmn->collateralOutpoint, coin) ||
                                                            coin.IsSpent() || coin.out.nValue != expectedCollateral)) {
                // should actually never get to this point as CheckProRegTx should have handled this case.
                // We do this additional check nevertheless to be 100% sure
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-collateral");
            }
        }

        // Before a move takes its masternode out of the list: the record a move ends keeps its
        // operator lattice key, and the new one brings its own
        if (IsAnOperatorKeyHeld(newList, proTx.pqKeys, /*self=*/uint256())) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-key");
        }

        if (!proTx.pqMoveAuth.IsNull()) {
            // The registration takes over the collateral of a masternode, whose lattice owner
            // key signed for it against the list of the previous block. The key that signed
            // must still be that masternode's; the masternode then leaves the list here, with
            // the transaction that spends its collateral, and frees what it holds.
            bool ok{false};
            const auto moved{FindMovedMasternode(tx, newList, ok)};
            if (!ok || !PqAuthMatchesState(proTx.pqMoveAuth, pqmn::Role::OWNER, moved->pdmnState->pq.ownerKeyId)) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-pq-move");
            }
            newList.RemoveMN(moved->proTxHash);
            if (debugLogs) {
                LogPrintf("%s -- MN %s removed from list because its collateral moved into ProRegTx %s. nHeight=%d\n",
                          __func__, moved->proTxHash.ToString(), tx.GetHash().ToString(), nHeight);
            }
        }

        auto replacedDmn = newList.GetMNByCollateral(dmn->collateralOutpoint);
        if (replacedDmn != nullptr && replacedDmn->pdmnState->pq.IsLocked()) {
            // A transaction earlier in this block gave the masternode a withdrawal address
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-pq-owned");
        }
        if (replacedDmn != nullptr) {
            // This might only happen with a ProRegTx that refers an external collateral
            // In that case the new ProRegTx will replace the old one. This means the old one is removed
            // and the new one is added like a completely fresh one, which is also at the bottom of the payment list
            newList.RemoveMN(replacedDmn->proTxHash);
            if (debugLogs) {
                LogPrintf("%s -- MN %s removed from list because collateral was used for "
                          "a new ProRegTx. collateralOutpoint=%s, nHeight=%d, mapCurMNs.allMNsCount=%d\n",
                          __func__, replacedDmn->proTxHash.ToString(), dmn->collateralOutpoint.ToStringShort(),
                          nHeight, newList.GetCounts().total());
            }
        }

        for (const auto& entry : proTx.netInfo->GetEntries()) {
            if (const auto service_opt{entry.GetAddrPort()}) {
                if (newList.HasUniqueProperty(*service_opt)) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-netinfo-entry");
                }
            } else if (const auto domain_opt{entry.GetDomainPort()}) {
                if (newList.HasUniqueProperty(*domain_opt)) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-netinfo-entry");
                }
            } else {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-netinfo-entry");
            }
        }
        if (proTx.IsShared()) {
            for (const auto& share : proTx.shares) {
                if (newList.HasUniqueProperty(share.keyIDOwner)) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-key");
                }
            }
            if (newList.HasUniqueProperty(proTx.OperatorKey())) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-key");
            }
        } else if (newList.HasUniqueProperty(proTx.keyIDOwner) || newList.HasUniqueProperty(proTx.OperatorKey())) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-key");
        }

        dmn->nOperatorReward = proTx.nOperatorReward;

        auto dmnState = std::make_shared<CDeterministicMNState>(proTx);
        dmnState->nRegisteredHeight = nHeight;
        if (dmnState->pq.HasOwnerKey() || dmnState->pq.HasPqOperatorKey()) {
            // the keys of a new masternode rest on the keys that registered it
            dmnState->pq.classicalAuthHeight = nHeight;
        }
        if (dmnState->pq.HasOperatorKey()) dmnState->pq.operatorKeyHeight = nHeight;
        if (proTx.netInfo->IsEmpty()) {
            // start in banned pdmnState as we need to wait for a ProUpServTx
            dmnState->BanIfNotBanned(nHeight);
        }
        dmn->pdmnState = dmnState;

        // CheckProRegTx ran against pindexPrev, so transactions in this same block are invisible
        // to each other and two of them could claim one operator key under different encodings.
        // Re-probe the list as rebuilt so far. AddMN() reports a duplicate by throwing, which
        // would escape block assembly, so reject cleanly here instead.
        if (is_v24_active &&
            newList.HasOperatorKeyUnderAnyScheme(dmn->pdmnState->pubKeyOperator.Get(), /*self=*/uint256())) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-key");
        }

        newList.AddMN(dmn);

        if (debugLogs) {
            LogPrintf("%s -- MN %s added at height %d: %s\n", __func__, tx.GetHash().ToString(), nHeight,
                      proTx.ToString());
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SERVICE) {
        const auto opt_proTx = GetTxPayload<CProUpServTx>(tx);
        if (!opt_proTx) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-payload");
        }
        if (!IsValidMnType(opt_proTx->nType)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-type");
        }

        for (const auto& entry : opt_proTx->netInfo->GetEntries()) {
            if (const auto service_opt{entry.GetAddrPort()}) {
                if (newList.HasUniqueProperty(*service_opt) &&
                    newList.GetUniquePropertyMN(*service_opt)->proTxHash != opt_proTx->proTxHash) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-netinfo-entry");
                }
            } else if (const auto domain_opt{entry.GetDomainPort()}) {
                if (newList.HasUniqueProperty(*domain_opt) &&
                    newList.GetUniquePropertyMN(*domain_opt)->proTxHash != opt_proTx->proTxHash) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-netinfo-entry");
                }
            } else {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-netinfo-entry");
            }
        }

        auto dmn = newList.GetMN(opt_proTx->proTxHash);
        if (!dmn) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-hash");
        }
        if (opt_proTx->nType != dmn->nType) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-type-mismatch");
        }
        // The operator's lattice key may have been set, replaced or cleared earlier in this block
        if (!PqAuthMatchesState(opt_proTx->pqAuth, pqmn::Role::OPERATOR, dmn->pdmnState->pq.operatorKeyId)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-pq-auth");
        }

        auto newState = std::make_shared<CDeterministicMNState>(*dmn->pdmnState);
        const uint16_t current_version{static_cast<uint16_t>(newState->nVersion)};
        const uint16_t target_version{is_v24_active ? std::max<uint16_t>(current_version, opt_proTx->nVersion)
                                                    : current_version};
        if (!ApplyProUpServTx(*newState, *opt_proTx, is_v24_active, state)) {
            return false;
        }
        if (newState->IsBanned()) {
            // only revive when all keys are set (a shared masternode has a null keyIDOwner;
            // its share owner keys are immutable and always set)
            if (newState->pubKeyOperator != CBLSLazyPublicKey() && !newState->keyIDVoting.IsNull() &&
                (newState->IsShared() || !newState->keyIDOwner.IsNull()) &&
                // from the deadline for lattice keys on, also only with those
                (newState->pq.HasFullSet(newState->IsShared()) || !PqmnDeadlinePassed(pindexPrev))) {
                newState->Revive(nHeight);
                if (debugLogs) {
                    LogPrintf("%s -- MN %s revived at height %d\n", __func__, opt_proTx->proTxHash.ToString(), nHeight);
                }
            }
        }

        // Migrating a legacy masternode to the basic scheme stores its operator key under the
        // basic-scheme slot. Per-transaction checks ran against pindexPrev, so re-check against
        // the list as rebuilt so far: if another masternode holds this key under either encoding,
        // the re-key in UpdateMN() would throw out of block assembly.
        if (is_v24_active && IsSchemeMigration(current_version, target_version) &&
            newList.HasOperatorKeyUnderAnyScheme(dmn->pdmnState->pubKeyOperator.Get(),
                                                 /*self=*/opt_proTx->proTxHash)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-key");
        }

        newList.UpdateMN(opt_proTx->proTxHash, newState);
        if (debugLogs) {
            LogPrintf("%s -- MN %s updated at height %d: %s\n", __func__, opt_proTx->proTxHash.ToString(), nHeight,
                      opt_proTx->ToString());
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REGISTRAR) {
        const auto opt_proTx = GetTxPayload<CProUpRegTx>(tx);
        if (!opt_proTx) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-payload");
        }

        auto dmn = newList.GetMN(opt_proTx->proTxHash);
        if (!dmn) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-hash");
        }
        if (dmn->pdmnState->IsShared()) {
            // shared masternodes are updated via ProUpShareTx / ProUpSharedRegTx exclusively
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-shared-mn");
        }
        // The masternode may have been given a lattice owner key, or another one, earlier in
        // this block: then the key this update was signed with signs for it no more
        if (!PqAuthMatchesState(opt_proTx->pqAuth, pqmn::Role::OWNER, dmn->pdmnState->pq.ownerKeyId)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-pq-auth");
        }
        auto newState = std::make_shared<CDeterministicMNState>(*dmn->pdmnState);
        const uint16_t old_version{static_cast<uint16_t>(newState->nVersion)};
        const bool operator_changed{newState->pubKeyOperator != opt_proTx->pubKeyOperator};
        // The per-transaction check ran against pindexPrev, where a key registered earlier in
        // this block is not to be seen
        if (operator_changed && newState->HasBls24OperatorKey() && llmq::GetBls24State(m_chainman, pindexPrev).signing) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-bls24-operator-bound");
        }
        const uint16_t target_version{is_v24_active ? std::max<uint16_t>(old_version, opt_proTx->nVersion)
                                                    : (operator_changed ? opt_proTx->nVersion : old_version)};

        // Per-transaction checks ran against pindexPrev, so an earlier transaction in this same
        // block is invisible to them. Re-evaluate against the list as rebuilt so far: this update
        // moves the operator key to a new unique-property slot if it rotates the key or crosses
        // the legacy->basic boundary (the key is then stored under the new scheme), and if that
        // slot is held by another masternode the re-key in UpdateMN() would throw out of block
        // assembly. Reject cleanly. Scoped to those two cases so a pre-existing cross-scheme
        // pair's non-migrating routine update is not blocked.
        {
            const bool migrating{IsSchemeMigration(old_version, target_version)};
            if (is_v24_active && (operator_changed || migrating) &&
                newList.HasOperatorKeyUnderAnyScheme(opt_proTx->pubKeyOperator.Get(),
                                                     /*self=*/opt_proTx->proTxHash)) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-key");
            }
        }

        if (operator_changed) {
            // reset all operator related fields and put MN into PoSe-banned state in case the operator key changes
            if (newState->pq.HasPqOperatorKey() && !newState->pq.HasOwnerKey()) {
                // an ECDSA owner key alone takes the operator's post-quantum keys away
                newState->pq.classicalAuthHeight = nHeight;
            }
            newState->ResetOperatorFields();
            newState->BanIfNotBanned(nHeight);
            newState->pubKeyOperator = opt_proTx->pubKeyOperator;
        }
        newState->keyIDVoting = opt_proTx->keyIDVoting;
        // The state version selects the operator key's encoding, so the stored key
        // stays consistent with its version whether it was carried in this payload (possibly
        // under a different version's encoding) or kept while the version changes.
        if (!SetStateVersion(*newState, target_version, dmn->nType, state)) {
            return false;
        }
        if (target_version >= ProTxVersion::ExtAddr) {
            newState->payouts = opt_proTx->nVersion >= ProTxVersion::ExtAddr
                ? opt_proTx->payouts
                : LegacyPayoutAsList(opt_proTx->scriptPayout);
            newState->scriptPayout.clear();
        } else {
            newState->scriptPayout = opt_proTx->scriptPayout;
            newState->payouts.clear();
        }

        newList.UpdateMN(opt_proTx->proTxHash, newState);

        if (debugLogs) {
            LogPrintf("%s -- MN %s updated at height %d: %s\n", __func__, opt_proTx->proTxHash.ToString(), nHeight,
                      opt_proTx->ToString());
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_REVOKE) {
        const auto opt_proTx = GetTxPayload<CProUpRevTx>(tx);
        if (!opt_proTx) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-payload");
        }

        auto dmn = newList.GetMN(opt_proTx->proTxHash);
        if (!dmn) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-hash");
        }
        if (!PqAuthMatchesState(opt_proTx->pqAuth, pqmn::Role::OPERATOR, dmn->pdmnState->pq.operatorKeyId)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-pq-auth");
        }
        auto newState = std::make_shared<CDeterministicMNState>(*dmn->pdmnState);
        const uint16_t old_version{static_cast<uint16_t>(newState->nVersion)};
        // ResetOperatorFields() drops nVersion back to LegacyBLS. Post-v24 the state version must be
        // preserved (never silently downgraded), so pick the target the same max-based way the registrar
        // path does and restore it below. Pre-v24 keep the historical reset-to-legacy behaviour.
        uint16_t target_version{ProTxVersion::LegacyBLS};
        if (is_v24_active) {
            target_version = std::max<uint16_t>(old_version, opt_proTx->nVersion);
        }
        if (newState->pq.HasBls24OperatorKey() && !newState->pq.HasOperatorKey()) {
            // the BLS operator key alone takes the operator's key on BLS24-509 away
            newState->pq.classicalAuthHeight = nHeight;
        }
        newState->ResetOperatorFields();
        if (target_version >= ProTxVersion::BasicBLS && !SetStateVersion(*newState, target_version, dmn->nType, state)) {
            return false;
        }
        newState->BanIfNotBanned(nHeight);
        newState->nRevocationReason = opt_proTx->nReason;

        newList.UpdateMN(opt_proTx->proTxHash, newState);

        if (debugLogs) {
            LogPrintf("%s -- MN %s revoked operator key at height %d: %s\n", __func__,
                      opt_proTx->proTxHash.ToString(), nHeight, opt_proTx->ToString());
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARE) {
        const auto opt_proTx = GetTxPayload<CProUpShareTx>(tx);
        if (!opt_proTx) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-payload");
        }

        auto dmn = newList.GetMN(opt_proTx->proTxHash);
        if (!dmn) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-hash");
        }
        if (!dmn->pdmnState->IsShared() || opt_proTx->shareIndex >= dmn->pdmnState->shares.size()) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-proupshare-index");
        }

        auto newState = std::make_shared<CDeterministicMNState>(*dmn->pdmnState);
        newState->shares[opt_proTx->shareIndex].scriptReward = opt_proTx->scriptReward;

        // CheckProUpShareTx ran against pindexPrev, so a shared registrar update earlier in
        // this block is invisible to it and could have moved the voting key onto this share's
        // scripts. Recheck the separation rule against the state as rebuilt so far.
        if (!IsShareListVotingKeySafe(newState->shares, newState->keyIDVoting)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-proupshare-payee-reuse");
        }

        newList.UpdateMN(opt_proTx->proTxHash, newState);

        if (debugLogs) {
            LogPrintf("%s -- MN %s updated share at height %d: %s\n", __func__, opt_proTx->proTxHash.ToString(),
                      nHeight, opt_proTx->ToString());
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR) {
        const auto opt_proTx = GetTxPayload<CProUpSharedRegTx>(tx);
        if (!opt_proTx) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-payload");
        }

        auto dmn = newList.GetMN(opt_proTx->proTxHash);
        if (!dmn) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-hash");
        }
        if (!dmn->pdmnState->IsShared()) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-proupsharedreg-not-shared");
        }

        auto newState = std::make_shared<CDeterministicMNState>(*dmn->pdmnState);
        const uint16_t old_version{static_cast<uint16_t>(newState->nVersion)};
        const bool operator_changed{newState->pubKeyOperator != opt_proTx->pubKeyOperator};
        if (operator_changed && newState->HasBls24OperatorKey() && llmq::GetBls24State(m_chainman, pindexPrev).signing) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-bls24-operator-bound");
        }
        if (operator_changed) {
            // Operator-key change semantics match ProUpRegTx: reset all operator related
            // fields and put the MN into PoSe-banned state until a new ProUpServTx arrives
            if (newState->pq.HasPqOperatorKey()) {
                // the share owners' ECDSA keys take the operator's post-quantum keys away
                newState->pq.classicalAuthHeight = nHeight;
            }
            newState->ResetOperatorFields();
            newState->BanIfNotBanned(nHeight);
            newState->pubKeyOperator = opt_proTx->pubKeyOperator;
        }
        newState->keyIDVoting = opt_proTx->keyIDVoting;
        // Shared masternodes are always ExtAddr or later; restore the state version that
        // ResetOperatorFields() cleared
        if (!SetStateVersion(*newState, old_version, dmn->nType, state)) {
            return false;
        }
        // CheckProUpSharedRegTx ran against pindexPrev, so transactions earlier in this same
        // block are invisible to it. Re-evaluate against the list as rebuilt so far: another
        // update may have taken the operator key (under either encoding; the re-key in
        // UpdateMN() would throw out of block assembly), and a share reward update may have
        // moved a share script onto the new voting key.
        if (operator_changed && newList.HasOperatorKeyUnderAnyScheme(opt_proTx->pubKeyOperator.Get(),
                                                                     /*self=*/opt_proTx->proTxHash)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-key");
        }
        if (!IsShareListVotingKeySafe(newState->shares, newState->keyIDVoting)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-proupsharedreg-payee-reuse");
        }

        newList.UpdateMN(opt_proTx->proTxHash, newState);

        if (debugLogs) {
            LogPrintf("%s -- MN %s updated shared registrar at height %d: %s\n", __func__,
                      opt_proTx->proTxHash.ToString(), nHeight, opt_proTx->ToString());
        }
    } else if (tx.nType == TRANSACTION_PROVIDER_UPDATE_PQ) {
        const auto opt_proTx = GetTxPayload<CProUpPqTx>(tx);
        if (!opt_proTx) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-payload");
        }
        const CProUpPqTx& proTx{*opt_proTx};

        auto dmn = newList.GetMN(proTx.proTxHash);
        if (!dmn) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-hash");
        }
        // CheckProUpPqTx ran against pindexPrev, so transactions earlier in this same block are
        // invisible to it. Whoever authorised this one must still be who can: a masternode is
        // given its first lattice owner key once, a lattice key that signed must still be the
        // masternode's, and an operator must still be the operator.
        const pqmn::CMnState& pq{dmn->pdmnState->pq};
        const bool sets_owner_key{pqmn::FindKeyEntry(proTx.keys, pqmn::Role::OWNER) != nullptr};
        bool authorised{false};
        switch (proTx.nAuth) {
        case CProUpPqTx::AUTH_ECDSA_OWNER:
            authorised = !pq.HasOwnerKey() && !dmn->pdmnState->IsShared() && sets_owner_key;
            // As in CheckProUpPqTx, and after the same conditions, by the key on BLS24-509 the masternode has by
            // now: an operator's ProUpPqTx earlier in the block may have set it
            if (authorised &&
                !KeepsBls24OperatorKey(proTx, *dmn->pdmnState, llmq::GetBls24State(m_chainman, pindexPrev).enabled)) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-bls24-auth-key-set");
            }
            break;
        case CProUpPqTx::AUTH_PQ_OWNER:
            authorised = pq.HasOwnerKey() && PqAuthMatchesState(proTx.pqAuth, pqmn::Role::OWNER, pq.ownerKeyId);
            break;
        case CProUpPqTx::AUTH_OPERATOR:
            // The BLS signature was checked against the operator of the previous block. The
            // operator the block has by now must be who signed, and must have no key besides
            // its BLS12-381 key yet: checked against the list being built.
            authorised = !pq.HasPqOperatorKey() &&
                         VerifyOperatorBlsSig(*dmn->pdmnState, llmq::GetBls24State(m_chainman, pindexPrev).signing,
                                              ::SerializeSigHash(proTx), proTx.vchSig,
                                              BLSSchemeAfter(pindexPrev, m_consensus_params));
            break;
        }
        if (!authorised) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-pq-auth");
        }

        auto newState = std::make_shared<CDeterministicMNState>(*dmn->pdmnState);
        // The bootstrap by the ECDSA owner key, and the operator's first keys by its BLS key
        if (proTx.nAuth != CProUpPqTx::AUTH_PQ_OWNER) {
            newState->pq.classicalAuthHeight = nHeight;
        }
        if (!ApplyPqKeys(newState->pq, proTx, nHeight)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-pq-key");
        }
        if (newState->pq.OwnerKeyIsOperatorKey()) {
            // an earlier transaction of this block gave the other role this key
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-pq-key-reuse");
        }
        if (pq.HasOperatorKey() && newState->pq.operatorKeyId == pq.operatorKeyId) {
            // the key the operator had is named again: it is as old as it was
            newState->pq.operatorKeyHeight = pq.operatorKeyHeight;
        }
        switch (static_cast<pqmn::LockOp>(proTx.lockOp)) {
        case pqmn::LockOp::NONE:
            break;
        case pqmn::LockOp::SET:
            if (!newState->pq.HasOwnerKey()) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-pq-withdrawal");
            }
            // (CheckProUpPqTx verified the consent of the collateral's key to this address)
            if (!newState->pq.IsLocked()) newState->pq.lockSetHeight = nHeight;
            newState->pq.scriptLock = proTx.scriptLock;
            break;
        }

        // (a transaction earlier in this block may have given the key to another masternode)
        if (IsAnOperatorKeyHeld(newList, proTx.keys, proTx.proTxHash)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-dup-key");
        }

        newList.UpdateMN(proTx.proTxHash, newState);

        if (debugLogs) {
            LogPrintf("%s -- MN %s lattice keys or predefined withdrawal address updated at height %d: %s\n", __func__,
                      proTx.proTxHash.ToString(), nHeight, proTx.ToString());
        }
    } else if (tx.nType == TRANSACTION_QUORUM_COMMITMENT) {
        const auto opt_qc = m_qblockman.GetCommitmentTxPayload(tx);
        if (!opt_qc) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-payload");
        }
        if (!opt_qc->commitment.IsNull()) {
            const auto& llmq_params_opt = Params().GetLLMQ(opt_qc->commitment.llmqType);
            if (!llmq_params_opt.has_value()) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-commitment-type");
            }
            int qcnHeight = static_cast<int>(opt_qc->nHeight);
            int quorumHeight = qcnHeight - (qcnHeight % llmq_params_opt->dkgInterval) +
                               int{opt_qc->commitment.quorumIndex};
            auto pQuorumBaseBlockIndex = pindexPrev->GetAncestor(quorumHeight);
            if (!pQuorumBaseBlockIndex || pQuorumBaseBlockIndex->GetBlockHash() != opt_qc->commitment.quorumHash) {
                // we should actually never get into this case as validation should have caught it...but let's be sure
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-qc-quorum-hash");
            }

            // The commitment has already been validated at this point, so it's safe to use members of it

            const auto members = llmq::utils::GetAllQuorumMembers(opt_qc->commitment.llmqType,
                                                                  {m_dmnman, m_qsnapman, m_chainman,
                                                                   pQuorumBaseBlockIndex});
            if (llmq::CommitmentPenalisesMembers(m_consensus_params, *llmq_params_opt,
                                                 llmq::GetBls24State(m_chainman, pindexPrev).signing,
                                                 pindexPrev->nHeight + 1,
                                                 llmq::GetBls24SwitchHeight(m_chainman, pindexPrev))) {
                HandleQuorumCommitment(opt_qc->commitment, members, debugLogs, newList);
            }
        }
    }

    return true;
}

bool CSpecialTxProcessor::FinishListForBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindexPrev,
                                             const CDeterministicMNList& prevList, const CDeterministicMNCPtr& payee,
                                             bool debugLogs, CDeterministicMNList newList, BlockValidationState& state,
                                             CDeterministicMNList& mnListRet) const
{
    const int nHeight = pindexPrev->nHeight + 1;
    const bool isMNRewardReallocation{DeploymentActiveAfter(pindexPrev, m_consensus_params, Consensus::DEPLOYMENT_MN_RR)};

    // we skip the coinbase
    for (int i = 1; i < static_cast<int>(block.vtx.size()); i++) {
        const CTransaction& tx = *block.vtx[i];

        // check if any existing MN collateral is spent by this transaction
        for (const auto& in : tx.vin) {
            auto dmn = newList.GetMNByCollateral(in.prevout);
            if (dmn && dmn->collateralOutpoint == in.prevout) {
                if (dmn->pdmnState->IsShared() && tx.nType != TRANSACTION_PROVIDER_DISSOLVE) {
                    // Shared collateral may only be spent by a ProDisTx. Any other spender is
                    // invalid (the ProDisTx that spends it was already validated in the loop above).
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-shared-collateral-spend");
                }
                // A shared masternode's dissolution takes effect here, in the same collateral-spend
                // phase as every other masternode removal, so its timing does not depend on where
                // the ProDisTx sits among the block's other provider transactions.
                newList.RemoveMN(dmn->proTxHash);

                if (debugLogs) {
                    LogPrintf("%s -- MN %s removed from list because collateral was spent. "
                              "collateralOutpoint=%s, nHeight=%d, mapCurMNs.allMNsCount=%d\n",
                              __func__, dmn->proTxHash.ToString(), dmn->collateralOutpoint.ToStringShort(), nHeight,
                              newList.GetCounts().total());
                }
            }
        }
    }

    // The payee for the current block was determined by the previous block's list, but it might have disappeared in the
    // current block. We still pay that MN one last time, however.
    if (auto dmn = payee ? newList.GetMN(payee->proTxHash) : nullptr) {
        auto newState = std::make_shared<CDeterministicMNState>(*dmn->pdmnState);
        newState->nLastPaidHeight = nHeight;
        // Starting from v19 and until MNRewardReallocation, EvoNodes will be paid 4 blocks in a row
        // No need to check if v19 is active, since EvoNode ProRegTxes are allowed only after v19 activation
        // Note: If the payee wasn't found in the current block that's fine
        if (dmn->nType == MnType::Evo && !isMNRewardReallocation) {
            ++newState->nConsecutivePayments;
            if (debugLogs) {
                LogPrint(BCLog::MNPAYMENTS, "%s -- MN %s is an EvoNode, bumping nConsecutivePayments to %d\n", __func__,
                         dmn->proTxHash.ToString(), newState->nConsecutivePayments);
            }
        }
        newList.UpdateMN(payee->proTxHash, newState);
    }

    // reset nConsecutivePayments on non-paid EvoNodes
    for (const auto& dmn : newList.GetConsecutivelyPaidMNs()) {
        if (dmn->nType != MnType::Evo) continue;
        if (payee != nullptr && dmn->proTxHash == payee->proTxHash && !isMNRewardReallocation) continue;
        if (debugLogs) {
            LogPrint(BCLog::MNPAYMENTS, "FinishListForBlock -- MN %s, reset nConsecutivePayments %d->0\n",
                     dmn->proTxHash.ToString(), dmn->pdmnState->nConsecutivePayments);
        }
        auto newState = std::make_shared<CDeterministicMNState>(*dmn->pdmnState);
        newState->nConsecutivePayments = 0;
        newList.UpdateMN(dmn->proTxHash, newState);
    }

    // From the selection height on a masternode that lacks a lattice key it needs at the
    // deadline is selected for no new quorum, so that when the deadline bans it, it is in no
    // quorum that still signs. The flag follows the keys block by block.
    if (const auto pqmn_schedule{PqmnScheduleAfter(pindexPrev, m_chainman)};
        pqmn_schedule && pqmn_schedule->KeysRequiredAt(nHeight)) {
        std::vector<uint256> changed;
        newList.ForEachMN(/*onlyValid=*/false, [&](const CDeterministicMN& dmn) {
            const pqmn::CMnState& pq{dmn.pdmnState->pq};
            if (pq.quorumExcluded == pq.HasFullSet(dmn.pdmnState->IsShared())) changed.push_back(dmn.proTxHash);
        });
        for (const uint256& proTxHash : changed) {
            // held across the update, which reads the entry it replaces
            const CDeterministicMNCPtr dmn{newList.GetMN(proTxHash)};
            auto newState = std::make_shared<CDeterministicMNState>(*dmn->pdmnState);
            newState->pq.quorumExcluded = !newState->pq.quorumExcluded;
            newList.UpdateMN(*dmn, newState);
        }
    }

    mnListRet = newList;

    return true;
}

bool CSpecialTxProcessor::RebuildListFromBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindexPrev,
                                               bool is_v24_active, const CDeterministicMNList& prevList,
                                               const CCoinsViewCache& view, bool debugLogs, BlockValidationState& state,
                                               CDeterministicMNList& mnListRet, CDeterministicMNCPtr* payeeRet)
{
    CDeterministicMNList newList = BeginListForBlock(pindexPrev, prevList);
    const CDeterministicMNCPtr payee{prevList.GetMNPayee(pindexPrev)};
    if (payeeRet != nullptr) {
        *payeeRet = payee;
    }

    // we skip the coinbase
    for (int i = 1; i < static_cast<int>(block.vtx.size()); i++) {
        if (!ApplyTxToList(*block.vtx[i], pindexPrev, is_v24_active, view, debugLogs, newList, state)) {
            return false;
        }
    }

    return FinishListForBlock(block, pindexPrev, prevList, payee, debugLogs, newList, state, mnListRet);
}

CMNListBuilder::CMNListBuilder(const CSpecialTxProcessor& processor, const CDeterministicMNList& prevList,
                               gsl::not_null<const CBlockIndex*> pindexPrev, bool is_v24_active,
                               const CCoinsViewCache& view, bool debugLogs) :
    m_processor{&processor},
    m_prev_list{prevList},
    m_pindex_prev{pindexPrev},
    m_is_v24_active{is_v24_active},
    m_view{&view},
    m_debug_logs{debugLogs},
    m_payee{prevList.GetMNPayee(pindexPrev)},
    m_list{processor.BeginListForBlock(pindexPrev, prevList)}
{
}

CMNListBuilder::CMNListBuilder(const CSpecialTxProcessor& processor, gsl::not_null<const CBlockIndex*> pindexPrev,
                               bool is_v24_active, const CCoinsViewCache& view, bool debugLogs) :
    CMNListBuilder(processor, processor.m_dmnman.GetListForBlock(pindexPrev), pindexPrev, is_v24_active, view,
                   debugLogs)
{
    AssertLockHeld(::cs_main);
}

bool CMNListBuilder::ApplyTx(const CTransaction& tx, BlockValidationState& state)
{
    return m_processor->ApplyTxToList(tx, m_pindex_prev, m_is_v24_active, *m_view, m_debug_logs, m_list, state);
}

bool CMNListBuilder::Finish(const CBlock& block, BlockValidationState& state, CDeterministicMNList& mnListRet) const
{
    return m_processor->FinishListForBlock(block, m_pindex_prev, m_prev_list, m_payee, m_debug_logs, m_list, state,
                                           mnListRet);
}

bool CSpecialTxProcessor::PqmnDeadlinePassed(gsl::not_null<const CBlockIndex*> pindexPrev) const
{
    const auto schedule{PqmnScheduleAfter(pindexPrev, m_chainman)};
    return schedule && schedule->DeadlinePassedAt(pindexPrev->nHeight + 1);
}

bool CSpecialTxProcessor::CheckCollateralLockSpends(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                                                    TxValidationState& state) const
{
    return ::CheckCollateralLockSpends(tx, m_dmnman.GetListForBlock(pindexPrev), state);
}

std::function<bool(const COutPoint&)> CSpecialTxProcessor::LockBindsNothingFilter(const CBlockIndex* pindexPrev) const
{
    if (pindexPrev == nullptr || !IsPqmnActiveAfter(pindexPrev, m_chainman)) return {};
    return [in_force = LockedCollateralFilterFor(m_dmnman.GetListForBlock(pindexPrev)), &dmnman = m_dmnman,
            pindexPrev](const COutPoint& outpoint) {
        return in_force(outpoint) || dmnman.LockEndedInForce(outpoint, pindexPrev);
    };
}

bool CSpecialTxProcessor::SpendsLockedCollateral(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev) const
{
    return ::SpendsLockedCollateral(tx, m_dmnman.GetListForBlock(pindexPrev));
}

void CSpecialTxProcessor::UpdatedMNListTip(gsl::not_null<const CBlockIndex*> pindex) { m_dmnman.UpdatedBlockTip(pindex); }

void CSpecialTxProcessor::RebuildMNHFSignals(const CBlockIndex* pindex) { m_mnhfman->RebuildSignals(pindex); }

void CSpecialTxProcessor::ResetPlatformBans(const CBlock& block, const CBlockIndex& index)
{
    AssertLockHeld(::cs_main);
    m_dmnman.ResetPlatformBans(block, index);
    // From the switch a ban is one a quorum on BLS24-509 signed. Those taken before it rest on
    // BLS12-381 and would keep their masternodes out of the DKGs on BLS24-509.
    if (bls24::Enabled() && llmq::GetBls24SwitchHeight(m_chainman, &index) == index.nHeight) {
        m_dmnman.ResetAllPlatformBans(index.nHeight);
    }
}

void CSpecialTxProcessor::DiscardDeterministicMNBlock(const uint256& block_hash) { m_dmnman.DiscardBlock(block_hash); }

bool CSpecialTxProcessor::ProcessSpecialTxsInBlock(Chainstate& chainstate, const CChain& chain, const CBlock& block,
                                                   const CBlockIndex* pindex, const SpecialTxRules& rules,
                                                   const CCoinsViewCache& view, CAmount blockSubsidy, bool fJustCheck,
                                                   bool fCheckCbTxMerkleRoots, BlockValidationState& state,
                                                   MNListUpdates& updatesRet)
{
    AssertLockHeld(::cs_main);

    const llmq::utils::EvoDbCorruptionThrowScope throw_on_corruption;
    try {
        static SteadyClock::duration nTimeLoop{};
        static SteadyClock::duration nTimeQuorum{};
        static SteadyClock::duration nTimeDMN{};
        static SteadyClock::duration nTimeMnehf{};
        static SteadyClock::duration nTimePayload{};
        static SteadyClock::duration nTimeCreditPool{};

        const auto nTime1{SteadyClock::now()};

        std::optional<CCbTx> opt_cbTx{std::nullopt};
        if (fCheckCbTxMerkleRoots && block.vtx.size() > 0 && block.vtx[0]->nType == TRANSACTION_COINBASE) {
            const auto& tx = block.vtx[0];
            if (!tx->IsCoinBase()) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-invalid");
            }
            if (opt_cbTx = GetTxPayload<CCbTx>(*tx); opt_cbTx) {
                TxValidationState tx_state;
                if (!CheckCbTx(*opt_cbTx, pindex->pprev, rules.v24, rules.adaptive_blocksize, tx_state, rules.bls24)) {
                    assert(tx_state.GetResult() == TxValidationResult::TX_CONSENSUS ||
                           tx_state.GetResult() == TxValidationResult::TX_BAD_SPECIAL);
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, tx_state.GetRejectReason(),
                                         strprintf("Special Transaction check failed (tx hash %s) %s",
                                                   tx->GetHash().ToString(), tx_state.GetDebugMessage()));
                }
            } else {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-payload");
            }
        }
        if (fCheckCbTxMerkleRoots) {
            // To ensure that opt_cbTx is not missing when it's supposed to be
            if (DeploymentActiveAt(*pindex, m_consensus_params, Consensus::DEPLOYMENT_DIP0003) && !opt_cbTx.has_value()) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-version");
            }
        }

        // The checks of lattice and BLS24-509 keys the block asks for, against their budget,
        // before any of them is made
        if (rules.pqmn) {
            int64_t key_check_cost{0};
            for (const auto& tx : block.vtx) {
                key_check_cost += PqKeyCheckCost(*tx);
            }
            if (key_check_cost > pqmn::MAX_BLOCK_KEY_CHECK_COST) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-pq-key-checks",
                                     strprintf("cost %d > %d", key_check_cost, pqmn::MAX_BLOCK_KEY_CHECK_COST));
            }
        }

        const auto nTime2{SteadyClock::now()};
        nTimePayload += nTime2 - nTime1;
        LogPrint(BCLog::BENCHMARK, "      - GetTxPayload: %.2fms [%.2fs]\n", Ticks<MillisecondsDouble>(nTime2 - nTime1),
                 Ticks<SecondsDouble>(nTimePayload));

        CRangesSet indexes;
        if (DeploymentActiveAt(*pindex, m_consensus_params, Consensus::DEPLOYMENT_V20)) {
            CCreditPool creditPool{m_cpoolman->GetCreditPool(pindex->pprev)};
            LogPrint(BCLog::CREDITPOOL, "CSpecialTxProcessor::%s -- CCreditPool is %s\n", __func__, creditPool.ToString());
            indexes = std::move(creditPool.indexes);
        }

        for (size_t i = 0; i < block.vtx.size(); ++i) {
            // The shared-collateral creation rule applies to every transaction, including the
            // coinbase and non-special transactions, which CheckSpecialTxInner never sees
            if (rules.v24) {
                if (TxValidationState tx_state; !CheckSharedCollateralTemplateOutputs(*block.vtx[i], tx_state)) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, tx_state.GetRejectReason(),
                                         strprintf("Shared collateral check failed (tx hash %s) %s",
                                                   block.vtx[i]->GetHash().ToString(), tx_state.GetDebugMessage()));
                }
            }

            // we validated CCbTx above, starts from the 2nd transaction
            if (i == 0 && block.vtx[i]->nType == TRANSACTION_COINBASE) continue;

            const auto ptr_tx = block.vtx[i];
            TxValidationState tx_state;
            // At this moment CheckSpecialTx() may fail by 2 possible ways:
            // consensus failures and "TX_BAD_SPECIAL"
            if (!CheckSpecialTxInner(&chain, *ptr_tx, pindex->pprev, rules, view, indexes, fCheckCbTxMerkleRoots, tx_state)) {
                assert(tx_state.GetResult() == TxValidationResult::TX_CONSENSUS || tx_state.GetResult() == TxValidationResult::TX_BAD_SPECIAL);
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, tx_state.GetRejectReason(),
                                 strprintf("Special Transaction check failed (tx hash %s) %s", ptr_tx->GetHash().ToString(), tx_state.GetDebugMessage()));
            }
        }

        const auto nTime3{SteadyClock::now()};
        nTimeLoop += nTime3 - nTime2;
        LogPrint(BCLog::BENCHMARK, "      - Loop: %.2fms [%.2fs]\n", Ticks<MillisecondsDouble>(nTime3 - nTime2), Ticks<SecondsDouble>(nTimeLoop));

        if (opt_cbTx.has_value()) {
            if (!CheckCreditPoolDiffForBlock(block, pindex, *opt_cbTx, blockSubsidy, state)) {
                LogError("CSpecialTxProcessor: CheckCreditPoolDiffForBlock for block %s failed with %s\n",
                         pindex->GetBlockHash().ToString(), state.ToString());
                return false;
            }
        }

        if (!fJustCheck && DeploymentActiveAt(*pindex, m_consensus_params, Consensus::DEPLOYMENT_V20)) {
            m_cpoolman->CacheBlockData(block, pindex);
        }

        const auto nTime4{SteadyClock::now()};
        nTimeCreditPool += nTime4 - nTime3;
        LogPrint(BCLog::BENCHMARK, "      - CheckCreditPoolDiffForBlock: %.2fms [%.2fs]\n", Ticks<MillisecondsDouble>(nTime4 - nTime3),
                 Ticks<SecondsDouble>(nTimeCreditPool));

        if (!m_qblockman.ProcessBlock(chainstate, block, pindex, state, fJustCheck, fCheckCbTxMerkleRoots)) {
            // pass the state returned by the function above
            return false;
        }

        const auto nTime5{SteadyClock::now()};
        nTimeQuorum += nTime5 - nTime4;
        LogPrint(BCLog::BENCHMARK, "      - m_qblockman.ProcessBlock: %.2fms [%.2fs]\n", Ticks<MillisecondsDouble>(nTime5 - nTime4),
                 Ticks<SecondsDouble>(nTimeQuorum));

        CDeterministicMNList mn_list;
        if (DeploymentActiveAt(*pindex, m_consensus_params, Consensus::DEPLOYMENT_DIP0003)) {
            // ConnectBlock validates masternode payments against the list at the
            // previous block, also under fJustCheck where ProcessBlock is skipped.
            updatesRet.old_list = m_dmnman.GetListForBlock(pindex->pprev);
            if (rules.pqmn) {
                // A locked collateral goes to the destination its masternode's entry committed
                // in the list of the previous block, which is the list the mempool judged by
                for (const auto& ptr_tx : block.vtx) {
                    if (TxValidationState tx_state; !::CheckCollateralLockSpends(*ptr_tx, updatesRet.old_list, tx_state)) {
                        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, tx_state.GetRejectReason(),
                                             strprintf("Predefined withdrawal address check failed (tx hash %s) %s",
                                                       ptr_tx->GetHash().ToString(), tx_state.GetDebugMessage()));
                    }
                }
            }
            if (!RebuildListFromBlock(block, pindex->pprev, rules.v24, updatesRet.old_list, view, true, state, mn_list,
                                      &updatesRet.payee)) {
                // pass the state returned by the function above
                return false;
            }
            if (rules.pqmn && !fJustCheck) {
                // The list holds identifiers. The keys of this block go where votes and
                // connections, which carry no key, find them.
                for (const auto& ptr_tx : block.vtx) {
                    m_dmnman.StorePqKeys(*ptr_tx);
                }
            }
            mn_list.SetBlockHash(pindex->GetBlockHash());

            if (!fJustCheck && !m_dmnman.ProcessBlock(pindex, state, updatesRet.old_list, mn_list, updatesRet, m_notifications)) {
                // pass the state returned by the function above
                return false;
            }
        }

        const auto nTime6{SteadyClock::now()};
        nTimeDMN += nTime6 - nTime5;
        LogPrint(BCLog::BENCHMARK, "      - m_dmnman.ProcessBlock: %.2fms [%.2fs]\n", Ticks<MillisecondsDouble>(nTime6 - nTime5),
                 Ticks<SecondsDouble>(nTimeDMN));

        if (opt_cbTx.has_value()) {
            static SteadyClock::duration nTimeMerkleMNL{};
            static SteadyClock::duration nTimeMerkleQuorums{};
            static SteadyClock::duration nTimeCbTxCL{};

            uint256 calculatedMerkleRootMNL;
            if (!CalcCbTxMerkleRootMNList(calculatedMerkleRootMNL, mn_list.to_sml(), state)) {
                // pass the state returned by the function above
                return false;
            }
            if (calculatedMerkleRootMNL != opt_cbTx->merkleRootMNList) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-mnmerkleroot");
            }

            const auto nTime6_1{SteadyClock::now()};
            nTimeMerkleMNL += nTime6_1 - nTime6;
            LogPrint(BCLog::BENCHMARK, "      - CalcCbTxMerkleRootMNList: %.2fms [%.2fs]\n",
                     Ticks<MillisecondsDouble>(nTime6_1 - nTime6), Ticks<SecondsDouble>(nTimeMerkleMNL));

            if (opt_cbTx->nVersion >= CCbTx::Version::MERKLE_ROOT_QUORUMS) {
                uint256 calculatedMerkleRootQuorums;
                if (!CalcCbTxMerkleRootQuorums(block, pindex->pprev, m_qblockman, calculatedMerkleRootQuorums, state)) {
                    // pass the state returned by the function above
                    return false;
                }
                if (calculatedMerkleRootQuorums != opt_cbTx->merkleRootQuorums) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-quorummerkleroot");
                }
            }

            const auto nTime6_2{SteadyClock::now()};
            nTimeMerkleQuorums += nTime6_2 - nTime6_1;

            LogPrint(BCLog::BENCHMARK, "      - CalcCbTxMerkleRootQuorums: %.2fms [%.2fs]\n",
                     Ticks<MillisecondsDouble>(nTime6_2 - nTime6_1), Ticks<SecondsDouble>(nTimeMerkleQuorums));

            if (!CheckCbTxBestChainlock(*opt_cbTx, pindex, m_consensus_params, chain, m_qman, m_chainlocks, *this, state)) {
                // pass the state returned by the function above
                return false;
            }

            if (opt_cbTx->nVersion >= CCbTx::Version::CLSIG_SCHEME &&
                opt_cbTx->bls24SwitchHeight != static_cast<uint32_t>(ExpectedBls24SwitchHeight(pindex->pprev))) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-bls24-switch");
            }

            const auto nTime6_3{SteadyClock::now()};
            nTimeCbTxCL += nTime6_3 - nTime6_2;
            LogPrint(BCLog::BENCHMARK, "      - CheckCbTxBestChainlock: %.2fms [%.2fs]\n",
                     Ticks<MillisecondsDouble>(nTime6_3 - nTime6_2), Ticks<SecondsDouble>(nTimeCbTxCL));
        }

        const auto nTime7{SteadyClock::now()};

        if (!m_mnhfman->ProcessBlock(block, pindex, fJustCheck, state)) {
            // pass the state returned by the function above
            return false;
        }

        const auto nTime8{SteadyClock::now()};
        nTimeMnehf += nTime8 - nTime7;
        LogPrint(BCLog::BENCHMARK, "      - m_mnhfman->ProcessBlock: %.2fms [%.2fs]\n", Ticks<MillisecondsDouble>(nTime8 - nTime7),
                 Ticks<SecondsDouble>(nTimeMnehf));
    } catch (const EvoDbInconsistencyError& e) {
        // Local EvoDB inconsistency detected below (missing or mismatched
        // state): fail with M_ERROR so the block is not marked invalid.
        return state.Error(e.what());
    } catch (const std::exception& e) {
        LogPrintf("CSpecialTxProcessor::%s -- FAILURE! %s\n", __func__, e.what());
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "failed-procspectxsinblock");
    }

    return true;
}

bool CSpecialTxProcessor::UndoSpecialTxsInBlock(const Chainstate& chainstate, const CBlock& block, const CBlockIndex* pindex, MNListUpdates& updatesRet)
{
    AssertLockHeld(::cs_main);

    try {
        if (!m_mnhfman->UndoBlock(block, pindex)) {
            return false;
        }

        if (!m_dmnman.UndoBlock(pindex, updatesRet)) {
            return false;
        }

        if (!m_qblockman.UndoBlock(chainstate, block, pindex)) {
            return false;
        }
    } catch (const std::exception& e) {
        LogError("CSpecialTxProcessor::%s -- FAILURE! %s\n", __func__, e.what());
        return false;
    }

    return true;
}

void CSpecialTxProcessor::RemoveMineableCommitmentsForBlock(const CBlock& block, gsl::not_null<const CBlockIndex*> pindex)
{
    m_qblockman.RemoveMineableCommitmentsForBlock(block, pindex);
}

bool CSpecialTxProcessor::CheckCreditPoolDiffForBlock(const CBlock& block, const CBlockIndex* pindex, const CCbTx& cbTx,
                                                      CAmount blockSubsidy, BlockValidationState& state)
{
    AssertLockHeld(::cs_main);

    if (!DeploymentActiveAt(*pindex, m_consensus_params, Consensus::DEPLOYMENT_DIP0008)) return true;
    if (!DeploymentActiveAt(*pindex, m_consensus_params, Consensus::DEPLOYMENT_V20)) return true;

    try {
        const auto creditPoolDiff = GetCreditPoolDiffForBlock(*m_cpoolman, block,
                                                              pindex->pprev, m_consensus_params, blockSubsidy, state);
        if (!creditPoolDiff.has_value()) return false;

        const CAmount target_balance{cbTx.creditPoolBalance};
        // But it maybe not included yet in previous block yet; in this case value must be 0
        const CAmount locked_calculated{creditPoolDiff->GetTotalLocked()};
        if (target_balance != locked_calculated) {
            LogPrintf("CSpecialTxProcessor::%s -- mismatched locked amount in CbTx: %lld against re-calculated: %lld\n", __func__, target_balance, locked_calculated);
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cbtx-assetlocked-amount");
        }

    } catch (const EvoDbInconsistencyError& e) {
        // Local EvoDB inconsistency detected below (missing or mismatched
        // state): fail with M_ERROR so the block is not marked invalid.
        return state.Error(e.what());
    } catch (const std::exception& e) {
        LogPrintf("CSpecialTxProcessor::%s -- FAILURE! %s\n", __func__, e.what());
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "failed-checkcreditpooldiff");
    }

    return true;
}

template <typename ProTx>
static bool CheckHashSig(const ProTx& proTx, const PKHash& pkhash, TxValidationState& state)
{
    if (std::string strError; !CHashSigner::VerifyHash(::SerializeSigHash(proTx), ToKeyID(pkhash), proTx.vchSig, strError)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-sig");
    }
    return true;
}

template <typename ProTx>
static bool CheckStringSig(const ProTx& proTx, const PKHash& pkhash, TxValidationState& state)
{
    if (std::string strError;
        !CMessageSigner::VerifyMessage(ToKeyID(pkhash), proTx.vchSig, proTx.MakeSignString(), strError)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-sig");
    }
    return true;
}

const CBLSPublicKey& OperatorBlsKeyFor(const CDeterministicMNState& mn_state, bool bls24_signing)
{
    static const CBLSPublicKey none;
    return bls24_signing ? none : mn_state.pubKeyOperator.Get();
}

bool VerifyOperatorBlsSig(const CDeterministicMNState& mn_state, bool bls24_signing, const uint256& hash,
                          Span<const uint8_t> sig_bytes, BLSScheme scheme)
{
    const CBLSPublicKey& key{OperatorBlsKeyFor(mn_state, bls24_signing)};
    CBLSSignature sig;
    sig.SetBytes(sig_bytes, scheme);
    return key.IsValid() && sig.IsValid() && sig.VerifyInsecure(key, hash, scheme);
}

template <typename ProTx>
static bool CheckHashSig(const ProTx& proTx, const CBLSPublicKey& pubKey, const BLSScheme scheme,
                         TxValidationState& state)
{
    if (!proTx.sig.VerifyInsecure(pubKey, ::SerializeSigHash(proTx), scheme)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-sig");
    }
    return true;
}

//! Whether a payload is encoded exactly as it reads back, an empty BLS signature as its zero bytes
//! and not as an encoding of the other scheme that also reads as empty
template <typename ProTx>
static bool IsEncodedAsRead(const CTransaction& tx, const ProTx& proTx)
{
    DataStream ds{};
    ds << proTx;
    return std::ranges::equal(MakeUCharSpan(ds), tx.vExtraPayload);
}

//! The operator's BLS signature on a provider transaction, by OperatorBlsKeyFor(). From the switch
//! there is no such key: the operator's lattice key alone authorises (AuthorisesAfterFreeze,
//! CheckOperatorPqAuth) and the BLS signature is empty. Which of the two a transaction needs is a
//! matter of the tip, which a peer one block away may see otherwise.
template <typename ProTx>
static bool CheckOperatorSig(const CTransaction& tx, const ProTx& proTx, const CDeterministicMNState& mn_state,
                             const SpecialTxRules& rules, TxValidationState& state, bool check_sigs)
{
    if (rules.bls24_signing) {
        if (proTx.sig.IsValid()) return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-bls-sig-retired");
        if (!IsEncodedAsRead(tx, proTx)) return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-sig");
        return true;
    }
    if (rules.bls24 && !proTx.sig.IsValid()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-sig-before-switch");
    }
    const CBLSPublicKey& key{OperatorBlsKeyFor(mn_state, rules.bls24_signing)};
    if (!key.IsValid()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-no-operator-key");
    }
    return !check_sigs || CheckHashSig(proTx, key, rules.bls_scheme, state);
}

//! Whether a payload ends in a section that exists only with DEPLOYMENT_PQAI
template <typename ProTx>
static bool HasPqSection(const ProTx& ptx)
{
    if constexpr (requires { ptx.HasPqSection(); }) {
        return ptx.HasPqSection();
    } else if constexpr (requires { ptx.pqAuth; }) {
        return !ptx.pqAuth.IsNull();
    } else {
        return false;
    }
}

template <typename ProTx>
std::optional<ProTx> GetValidatedPayload(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                                         const Consensus::Params& consensus_params, bool is_v24_active,
                                         TxValidationState& state, bool is_pqmn_active)
{
    if (tx.nType != ProTx::SPECIALTX_TYPE) {
        state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-type");
        return std::nullopt;
    }

    auto opt_ptx = GetTxPayload<ProTx>(tx);
    // Without the deployment a payload ends where it always ended: bytes after that are a
    // payload that does not parse
    if (!opt_ptx || (!is_pqmn_active && HasPqSection(*opt_ptx))) {
        state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-payload");
        return std::nullopt;
    }
    const bool is_v19_active{DeploymentActiveAfter(pindexPrev, consensus_params, Consensus::DEPLOYMENT_V19)};
    if (opt_ptx->nVersion > ProTxVersion::GetMax(is_v19_active, is_v24_active)) {
        state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-version");
        return std::nullopt;
    }
    if (!opt_ptx->IsTriviallyValid(state)) {
        // pass the state returned by the function above
        return std::nullopt;
    }
    return opt_ptx;
}

/**
 * Validates potential changes to masternode state version by ProTx transaction version
 * @param[in]  state_version Current masternode state version
 * @param[in]  tx_version    Proposed transaction version
 * @param[in]  is_v24_active Whether DEPLOYMENT_V24 is active for the block being validated
 * @param[out] state         This may be set to an Error state if any error occurred processing them
 * @returns                  true if version change is valid or DEPLOYMENT_V24 is not active
 */
static bool IsVersionChangeValid(const uint16_t state_version, const uint16_t tx_version, bool is_v24_active,
                                 TxValidationState& state)
{
    if (!is_v24_active) {
        // New restrictions only apply after v24 deployment
        return true;
    }

    if (state_version >= ProTxVersion::BasicBLS && tx_version == ProTxVersion::LegacyBLS) {
        // Don't allow legacy scheme versioned transactions after upgrading to basic scheme
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-version-downgrade");
    }

    return true;
}

/** The lattice signature a provider transaction carries for a masternode that has a lattice key
 *  of `role`: the key that signs is the one the state names, and its signature is over the
 *  payload as every other signature of the transaction is. */
template <typename ProTx>
static bool CheckPqAuth(const pqmn::CAuth& auth, const ProTx& ptx, const uint256& pro_tx_hash, pqmn::Role role,
                        const uint256& key_id, const Consensus::Params& consensus_params, bool check_sigs,
                        TxValidationState& state)
{
    if (key_id.IsNull() || auth.pubKey.size() != pqmn::RolePubKeySize(role) ||
        auth.sig.size() != pqmn::RoleSigSize(role) || pqmn::KeyId(role, auth.pubKey) != key_id) {
        // Which key a masternode has is a matter of the list at the tip: a peer one block ahead
        // or behind relays in good faith what the key of its own tip signed
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-auth");
    }
    if (check_sigs &&
        !pqmn::Verify(role, auth.pubKey,
                      pqmn::ProTxMessage(pqmn::ChainId(consensus_params), role, ProTx::SPECIALTX_TYPE, pro_tx_hash,
                                         ::SerializeSigHash(ptx)),
                      auth.sig)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-sig");
    }
    return true;
}

/**
 * Once the ECDSA freeze is active, an authorising signature on a provider transaction must be
 * post-quantum: ECDSA keys and BLS keys on BLS12-381 are taken as broken, the BLS keys from the
 * switch to BLS24-509 on if that comes first. Whether the masternode
 * has the lattice key of `role` that its check then requires to sign: the operator key (role 3)
 * for what the operator authorises, the owner key (role 1) for what the owner authorises. A
 * masternode without it has no authorisation under the freeze: its BLS12-381 operator signature
 * is refused for bad-protx-bls-retired, its ECDSA owner signature for bad-protx-ecdsa-retired. A
 * type 19 transaction says by nAuth which key signs and is held to the same rule in
 * CheckProUpPqTx. Every caller asks before any signature is checked, so that the mempool drops
 * such a transaction when the freeze activates (UpdateMempoolForPQRules).
 */
static bool AuthorisesAfterFreeze(const CDeterministicMN& dmn, pqmn::Role role, const SpecialTxRules& rules,
                                  TxValidationState& state)
{
    const pqmn::CMnState& pq{dmn.pdmnState->pq};
    switch (role) {
    case pqmn::Role::OPERATOR:
        // From the switch to BLS24-509 as well, whichever comes first: no BLS12-381 key authorises
        // a provider transaction from then on (OperatorBlsKeyFor). Role 3 only: the operator's key
        // on BLS24-509 (role 4) is a quorum key and signs no provider transaction. The full set
        // the deadline asks for has the role 3 key.
        if (!(rules.ecdsa_frozen || rules.bls24_signing) || pq.HasOperatorKey()) return true;
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-bls-retired");
    case pqmn::Role::OWNER:
        if (!rules.ecdsa_frozen || pq.HasOwnerKey()) return true;
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-ecdsa-retired");
    default:
        if (!rules.ecdsa_frozen) return true;
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-ecdsa-retired");
    }
}

/** What the operator of a masternode signs alone needs its lattice key next to its BLS key
 *  once the masternode has one. Without one a lattice signature has no place. */
template <typename ProTx>
static bool CheckOperatorPqAuth(const ProTx& ptx, const CDeterministicMN& dmn, const Consensus::Params& consensus_params,
                                bool check_sigs, TxValidationState& state)
{
    const pqmn::CMnState& pq{dmn.pdmnState->pq};
    if (!pq.HasOperatorKey()) {
        if (!ptx.pqAuth.IsNull()) return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-auth");
        return true;
    }
    return CheckPqAuth(ptx.pqAuth, ptx, dmn.proTxHash, pqmn::Role::OPERATOR, pq.operatorKeyId, consensus_params,
                       check_sigs, state);
}

/** The same question against the list a block has built so far, for which a transaction's
 *  signatures were not checked: whether the key that signed is still the masternode's. */
static bool PqAuthMatchesState(const pqmn::CAuth& auth, pqmn::Role role, const uint256& key_id)
{
    if (key_id.IsNull()) return auth.IsNull();
    return auth.pubKey.size() == pqmn::RolePubKeySize(role) && pqmn::KeyId(role, auth.pubKey) == key_id;
}

/** The masternode whose collateral a registration takes over, if the registration says so
 *  (CProRegTx::pqMoveAuth): the one masternode with a lattice owner key that has its collateral
 *  among the inputs. nullptr with `ok` false when there is not exactly one. */
static CDeterministicMNCPtr FindMovedMasternode(const CTransaction& tx, const CDeterministicMNList& mn_list, bool& ok)
{
    CDeterministicMNCPtr moved;
    ok = true;
    for (const auto& in : tx.vin) {
        const auto dmn{mn_list.GetMNByCollateral(in.prevout)};
        if (!dmn || !dmn->pdmnState->pq.HasOwnerKey()) continue;
        if (moved) {
            ok = false;
            return nullptr;
        }
        moved = dmn;
    }
    ok = moved != nullptr;
    return moved;
}

/** The anchor a registration's lattice keys are proven for: what the registration names of the
 *  masternode before it exists. */
static uint256 RegistrationAnchorOf(const CProRegTx& ptx)
{
    return pqmn::RegistrationAnchor(ptx.keyIDOwner, ptx.pubKeyOperator.Get().ToBytes(BLSScheme::Basic), ptx.keyIDVoting);
}

/** The proofs of possession of key entries: the most costly check of a provider transaction,
 *  so the last, behind everything that can fail without a score. */
static bool CheckPops(const std::vector<pqmn::CKeyEntry>& keys, pqmn::Anchor anchor_type, const uint256& anchor,
                      const Consensus::Params& consensus_params, TxValidationState& state)
{
    const uint256 chain_id{pqmn::ChainId(consensus_params)};
    for (const auto& key : keys) {
        if (!key.VerifyPop(chain_id, anchor_type, anchor)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-pop");
        }
    }
    return true;
}

/** A lattice signature, by the level of its key, which its size tells; one of no known size at the highest cost */
static int64_t AuthCheckCost(const pqmn::CAuth& auth)
{
    if (auth.IsNull()) return 0;
    const auto role{pqmn::LatticeRoleOfPubKeySize(auth.pubKey.size())};
    return *pqmn::KeyCheckCost(role.value_or(pqmn::Role::OWNER));
}

static int64_t EntriesCheckCost(const std::vector<pqmn::CKeyEntry>& keys)
{
    int64_t cost{0};
    for (const auto& key : keys) {
        cost += pqmn::KeyCheckCost(key.GetRole()).value_or(pqmn::KEY_CHECK_COST_BLS24_POP);
    }
    return cost;
}

int64_t PqKeyCheckCost(const CTransaction& tx)
{
    switch (tx.nType) {
    case TRANSACTION_PROVIDER_REGISTER:
        if (const auto ptx{GetTxPayload<CProRegTx>(tx)}) return EntriesCheckCost(ptx->pqKeys) + AuthCheckCost(ptx->pqMoveAuth);
        break;
    case TRANSACTION_PROVIDER_UPDATE_SERVICE:
        if (const auto ptx{GetTxPayload<CProUpServTx>(tx)}) return AuthCheckCost(ptx->pqAuth);
        break;
    case TRANSACTION_PROVIDER_UPDATE_REGISTRAR:
        if (const auto ptx{GetTxPayload<CProUpRegTx>(tx)}) return AuthCheckCost(ptx->pqAuth);
        break;
    case TRANSACTION_PROVIDER_UPDATE_REVOKE:
        if (const auto ptx{GetTxPayload<CProUpRevTx>(tx)}) return AuthCheckCost(ptx->pqAuth);
        break;
    case TRANSACTION_PROVIDER_UPDATE_PQ:
        if (const auto ptx{GetTxPayload<CProUpPqTx>(tx)}) return EntriesCheckCost(ptx->keys) + AuthCheckCost(ptx->pqAuth);
        break;
    }
    return 0;
}

bool CheckPqProofs(const CTransaction& tx, const Consensus::Params& consensus_params, TxValidationState& state)
{
    if (tx.nType == TRANSACTION_PROVIDER_REGISTER) {
        const auto ptx{GetTxPayload<CProRegTx>(tx)};
        return !ptx || CheckPops(ptx->pqKeys, pqmn::Anchor::REGISTRATION, RegistrationAnchorOf(*ptx), consensus_params, state);
    }
    if (tx.nType == TRANSACTION_PROVIDER_UPDATE_PQ) {
        const auto ptx{GetTxPayload<CProUpPqTx>(tx)};
        return !ptx || CheckPops(ptx->keys, pqmn::Anchor::PROTX, ptx->proTxHash, consensus_params, state);
    }
    return true;
}

bool CheckProRegTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                   const CCoinsViewCache& view, const Consensus::Params& consensus_params, const SpecialTxRules& rules,
                   TxValidationState& state, bool check_sigs, bool check_pops)
{
    const auto opt_ptx = GetValidatedPayload<CProRegTx>(tx, pindexPrev, consensus_params, rules.v24, state, rules.pqmn);
    if (!opt_ptx) {
        // pass the state returned by the function above
        return false;
    }

    // No longer allow legacy scheme masternode registration
    if (rules.v24 && opt_ptx->nVersion < ProTxVersion::BasicBLS) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-version-disallowed");
    }

    if (!rules.pq_mn_payouts && HasPostQuantumPayout(GetOwnerPayouts(*opt_ptx))) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-payee");
    }

    if (opt_ptx->nType == MnType::Evo && !rules.evo_shares) {
        if (opt_ptx->IsShared()) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-shares-evo");
        }
        if (GetOwnerPayouts(*opt_ptx).size() > 1) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-payouts-evo");
        }
    }

    // It's allowed to set addr to 0, which will put the MN into PoSe-banned state and require a ProUpServTx to be
    // issues later. If any of both is set, it must be valid however
    if (!CheckProviderNetworkFields(opt_ptx->netInfo, opt_ptx->nType, opt_ptx->nVersion, &opt_ptx->platformNodeID,
                                    opt_ptx->platformP2PPort, opt_ptx->platformHTTPPort, /*allow_empty=*/true,
                                    rules.ipv4_optional, state)) {
        return false;
    }

    CTxDestination collateralTxDest;
    const PKHash* keyForPayloadSig = nullptr;
    COutPoint collateralOutpoint;

    CAmount expectedCollateral = GetMnType(opt_ptx->nType).collat_amount;

    if (!opt_ptx->collateralOutpoint.hash.IsNull()) {
        Coin coin;
        if (!view.GetCoin(opt_ptx->collateralOutpoint, coin) || coin.IsSpent() || coin.out.nValue != expectedCollateral) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-collateral");
        }

        if (!ExtractLegacyDestination(coin.out.scriptPubKey, collateralTxDest)) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-collateral-dest");
        }

        // Extract key from collateral. This only works for P2PK and P2PKH collaterals and will fail for P2SH.
        // Issuer of this ProRegTx must prove ownership with this key by signing the ProRegTx
        keyForPayloadSig = std::get_if<PKHash>(&collateralTxDest);
        if (!keyForPayloadSig) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-collateral-pkh");
        }
        // The proof of ownership is an ECDSA signature by the collateral key and nothing else.
        // Once ECDSA is frozen, a collateral must come in with the registration, which the
        // scripts of its inputs authorise.
        if (rules.ecdsa_frozen) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-ecdsa-retired");
        }

        collateralOutpoint = opt_ptx->collateralOutpoint;
    } else {
        if (opt_ptx->collateralOutpoint.n >= tx.vout.size()) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-collateral-index");
        }
        if (tx.vout[opt_ptx->collateralOutpoint.n].nValue != expectedCollateral) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-collateral");
        }

        if (opt_ptx->IsShared()) {
            // The share owners join by ECDSA signatures alone, and only a dissolution, which they
            // also sign so, spends the collateral: once ECDSA is frozen it would be trapped
            if (rules.ecdsa_frozen) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-ecdsa-retired");
            }
            // Shared collateral must use exactly the template script; there is no destination to extract
            if (!IsSharedCollateralScript(tx.vout[opt_ptx->collateralOutpoint.n].scriptPubKey)) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-shares-collateral-script");
            }
        } else if (const CScript& collateral_script{tx.vout[opt_ptx->collateralOutpoint.n].scriptPubKey};
                   !ExtractLegacyDestination(collateral_script, collateralTxDest) &&
                   !(rules.pq_mn_payouts && collateral_script.IsPayToMerkleRoot() &&
                     ExtractDestination(collateral_script, collateralTxDest))) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-collateral-dest");
        }

        collateralOutpoint = COutPoint(tx.GetHash(), opt_ptx->collateralOutpoint.n);
    }

    // don't allow reuse of collateral key for other keys (don't allow people to put the collateral key onto an online server)
    // this check applies to internal and external collateral, but internal collaterals are not necessarily a P2PKH
    // (shared collateral has no destination at all; refund/reward key reuse is checked in IsShareListTriviallyValid)
    if (!opt_ptx->IsShared() &&
        !IsPayoutListKeySafe(GetOwnerPayouts(*opt_ptx),
                             collateralTxDest, opt_ptx->keyIDOwner, opt_ptx->keyIDVoting,
                             opt_ptx->nVersion >= ProTxVersion::ExtAddr, state)) return false;

    if (rules.pqmn) {
        // CheckTransaction() allowed for the lattice section; what is in front of it has the
        // limit it always had
        const size_t section_size{opt_ptx->HasPqSection()
                                      ? ::GetSerializeSize(CProRegTx::PqSection{opt_ptx->pqKeys, opt_ptx->pqMoveAuth})
                                      : 0};
        if (tx.vExtraPayload.size() - section_size > MAX_TX_EXTRA_PAYLOAD) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-payload-oversize");
        }
        // Each entry well formed, and of a role the masternode's state has a key of
        pqmn::CMnState keys;
        bool held{pqmn::AreKeyEntriesWellFormed(opt_ptx->pqKeys)};
        for (const auto& key : opt_ptx->pqKeys) {
            held = held && (key.GetRole() == pqmn::Role::BLS24_OPERATOR || keys.SetKeyId(key.GetRole(), key.GetKeyId(), /*height=*/0));
        }
        if (!held) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-key");
        }
        if (keys.OwnerKeyIsOperatorKey()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-key-reuse");
        }
        // A shared masternode has no owner key of any kind, and its voting key is set by its
        // share owners: the operator's keys are the ones it can have
        if (opt_ptx->IsShared() && std::ranges::any_of(opt_ptx->pqKeys, [](const pqmn::CKeyEntry& key) {
                return key.GetRole() != pqmn::Role::OPERATOR && key.GetRole() != pqmn::Role::BLS24_OPERATOR;
            })) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-shared");
        }
        if (rules.pqmn_keys_required) {
            if (!keys.HasFullSet(opt_ptx->IsShared())) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-keys-required");
            }
        }
    }

    // With lattice keys the key of a collateral is not the root of its masternode
    CDeterministicMNCPtr moved;
    if (pindexPrev) {
        auto mnList = dmnman.GetListForBlock(pindexPrev);

        if (rules.pqmn) {
            // A masternode whose collateral has a withdrawal address is not replaced by a
            // registration that names its collateral, whoever signs it: the key of the coins
            // consented to that when it let the address be set. Without an address the coins'
            // key replaces the registration as it always could, lattice owner key or not: it
            // can spend the coins, and what an owner key does must never bind it unasked.
            if (const auto replaced{mnList.GetMNByCollateral(collateralOutpoint)};
                replaced && replaced->pdmnState->pq.IsLocked()) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-owned");
            }
            if (!opt_ptx->pqMoveAuth.IsNull()) {
                // The move of a collateral into this registration: its own collateral, taken
                // from one masternode, whose lattice owner key signs for it
                bool ok{false};
                moved = FindMovedMasternode(tx, mnList, ok);
                // The new masternode has a lattice owner key of its own: without one its ECDSA
                // owner key, which may be the one the old masternode retired, would sign for it
                if (!ok || !opt_ptx->collateralOutpoint.hash.IsNull() || opt_ptx->IsShared() ||
                    pqmn::FindKeyEntry(opt_ptx->pqKeys, pqmn::Role::OWNER) == nullptr) {
                    return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-move");
                }
                // (its signature is verified at the end, with the proofs)
                if (!CheckPqAuth(opt_ptx->pqMoveAuth, *opt_ptx, moved->proTxHash, pqmn::Role::OWNER,
                                 moved->pdmnState->pq.ownerKeyId, consensus_params, /*check_sigs=*/false, state)) {
                    return false;
                }
            } else if (SpendsLockedCollateral(tx, mnList)) {
                // Whoever holds only the key of a locked collateral can send it to the
                // destination its owner committed, and cannot register a masternode on it
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-move-auth");
            }
        }
        // The masternode a registration takes over leaves the list with the same transaction:
        // what it holds is free for the registration
        const auto held_by_other = [&](const auto& property) {
            if (!mnList.HasUniqueProperty(property)) return false;
            return !moved || mnList.GetUniquePropertyMN(property)->proTxHash != moved->proTxHash;
        };

        // only allow reusing of addresses when it's for the same collateral (which replaces the old MN)
        for (const auto& entry : opt_ptx->netInfo->GetEntries()) {
            if (const auto service_opt{entry.GetAddrPort()}) {
                if (held_by_other(*service_opt) &&
                    mnList.GetUniquePropertyMN(*service_opt)->collateralOutpoint != collateralOutpoint) {
                    return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-netinfo-entry");
                }
            } else if (const auto domain_opt{entry.GetDomainPort()}) {
                if (held_by_other(*domain_opt) &&
                    mnList.GetUniquePropertyMN(*domain_opt)->collateralOutpoint != collateralOutpoint) {
                    return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-netinfo-entry");
                }
            } else {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-netinfo-entry");
            }
        }

        // never allow duplicate keys, even if this ProTx would replace an existing MN. Share owner
        // keys live in the same uniqueness namespace as keyIDOwner, so reuse is blocked in both
        // directions between shared and non-shared masternodes.
        if (opt_ptx->IsShared()) {
            for (const auto& share : opt_ptx->shares) {
                if (mnList.HasUniqueProperty(share.keyIDOwner)) {
                    return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-key");
                }
            }
            if (mnList.HasUniqueProperty(opt_ptx->OperatorKey())) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-key");
            }
        } else if (held_by_other(opt_ptx->keyIDOwner) || held_by_other(opt_ptx->OperatorKey())) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-key");
        }

        // One operator lattice key is one masternode's. Nothing is excluded here either: a move
        // does not take the key of the masternode it ends.
        if (IsAnOperatorKeyHeld(mnList, opt_ptx->pqKeys, /*self=*/uint256())) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-key");
        }

        // The check above only sees the operator key under the encoding this payload happens to use,
        // so it misses a key an existing masternode holds under the other one. A ProRegTx never
        // proves ownership of the operator key, so that gap lets anyone claim a masternode's key.
        // Nothing is excluded here: a duplicate key is never allowed, even for a ProTx replacing an
        // existing masternode.
        if (rules.v24 && mnList.HasOperatorKeyUnderAnyScheme(opt_ptx->pubKeyOperator.Get(),
                                                             /*self=*/moved ? moved->proTxHash : uint256())) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-key");
        }

        // never allow duplicate platformNodeIds for EvoNodes
        if (opt_ptx->nType == MnType::Evo) {
            if (held_by_other(opt_ptx->platformNodeID)) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-platformnodeid");
            }
        }

        if (!DeploymentDIP0003Enforced(pindexPrev->nHeight, Params().GetConsensus())) {
            if (opt_ptx->keyIDOwner != opt_ptx->keyIDVoting) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-key-not-same");
            }
        }
    }

    if (!CheckInputsHash(tx, *opt_ptx, state)) {
        // pass the state returned by the function above
        return false;
    }

    if (keyForPayloadSig) {
        // collateral is not part of this ProRegTx, so we must verify ownership of the collateral
        if (check_sigs && !CheckStringSig(*opt_ptx, *keyForPayloadSig, state)) {
            // pass the state returned by the function above
            return false;
        }
    } else {
        // collateral is part of this ProRegTx, so we know the collateral is owned by the issuer
        if (!opt_ptx->vchSig.empty()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-sig");
        }
        if (opt_ptx->IsShared() && check_sigs) {
            // every participant must consent to the exact funding inputs, outputs, share table,
            // penalty terms and registrar configuration
            const uint256 consent_hash = opt_ptx->MakeSharedRegConsentHash(tx);
            for (size_t i = 0; i < opt_ptx->shares.size(); i++) {
                if (std::string strError;
                    !CHashSigner::VerifyHashCanonical(consent_hash, opt_ptx->shares[i].keyIDOwner,
                                                      opt_ptx->vchJoinSigs[i], strError)) {
                    return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-shares-sig");
                }
            }
        }
    }

    // The lattice signatures last: none before every check that needs none, and none before the
    // payload signature, which costs less and scores whoever relays a forgery
    if (check_sigs && moved &&
        !CheckPqAuth(opt_ptx->pqMoveAuth, *opt_ptx, moved->proTxHash, pqmn::Role::OWNER,
                     moved->pdmnState->pq.ownerKeyId, consensus_params, /*check_sigs=*/true, state)) {
        return false;
    }
    if (check_sigs && check_pops &&
        !CheckPops(opt_ptx->pqKeys, pqmn::Anchor::REGISTRATION, RegistrationAnchorOf(*opt_ptx), consensus_params, state)) {
        return false;
    }

    return true;
}

bool CheckProUpServTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                      CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params, const SpecialTxRules& rules,
                      TxValidationState& state, bool check_sigs)
{
    const auto opt_ptx = GetValidatedPayload<CProUpServTx>(tx, pindexPrev, consensus_params, rules.v24, state, rules.pqmn);
    if (!opt_ptx) {
        // pass the state returned by the function above
        return false;
    }

    if (!CheckProviderNetworkFields(opt_ptx->netInfo, opt_ptx->nType, opt_ptx->nVersion, &opt_ptx->platformNodeID,
                                    opt_ptx->platformP2PPort, opt_ptx->platformHTTPPort, /*allow_empty=*/false,
                                    rules.ipv4_optional, state)) {
        return false;
    }

    auto mnList = dmnman.GetListForBlock(pindexPrev);
    auto dmn = mnList.GetMN(opt_ptx->proTxHash);
    if (!dmn) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-hash");
    }

    // Mirror BuildNewListFromBlock: nType must match the registered MN. Without this check a
    // mempool-accepted ProUpServTx can make CreateNewBlock fail. An out-of-range nType is already
    // rejected by IsTriviallyValid, and dmn->nType is always in range, so no separate
    // IsValidMnType check is reachable here.
    if (opt_ptx->nType != dmn->nType) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-type-mismatch");
    }

    if (!AuthorisesAfterFreeze(*dmn, pqmn::Role::OPERATOR, rules, state)) {
        return false;
    }

    if (!IsVersionChangeValid(dmn->pdmnState->nVersion, opt_ptx->nVersion, rules.v24, state)) {
        // pass the state returned by the function above
        return false;
    }

    // From ExtAddr on the Platform ports live in netInfo and are never derived from the scalar fields,
    // so an EvoNode service update has to spell them out
    if (rules.v24 && opt_ptx->nType == MnType::Evo && opt_ptx->nVersion < ProTxVersion::ExtAddr) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-version-disallowed");
    }

    if (rules.v24) {
        CDeterministicMNState new_state{*dmn->pdmnState};
        BlockValidationState migration_state;
        if (!ApplyProUpServTx(new_state, *opt_ptx, rules.v24, migration_state)) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, migration_state.GetRejectReason());
        }
    }

    // A service update carries no operator key, but raising a legacy masternode to the basic scheme
    // re-encodes its stored key, moving it to the basic-scheme unique-property slot. If another
    // masternode already holds that key under either encoding, the re-key in UpdateMN() would throw
    // out of block assembly, so reject the migration cleanly here.
    if (rules.v24 && IsSchemeMigration(dmn->pdmnState->nVersion, opt_ptx->nVersion) &&
        mnList.HasOperatorKeyUnderAnyScheme(dmn->pdmnState->pubKeyOperator.Get(), /*self=*/opt_ptx->proTxHash)) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-key");
    }

    // don't allow updating to addresses already used by other MNs
    for (const auto& entry : opt_ptx->netInfo->GetEntries()) {
        if (const auto service_opt{entry.GetAddrPort()}) {
            if (mnList.HasUniqueProperty(*service_opt) &&
                mnList.GetUniquePropertyMN(*service_opt)->proTxHash != opt_ptx->proTxHash) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-netinfo-entry");
            }
        } else if (const auto domain_opt{entry.GetDomainPort()}) {
            if (mnList.HasUniqueProperty(*domain_opt) &&
                mnList.GetUniquePropertyMN(*domain_opt)->proTxHash != opt_ptx->proTxHash) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-netinfo-entry");
            }
        } else {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-netinfo-entry");
        }
    }

    // don't allow updating to platformNodeIds already used by other EvoNodes
    if (opt_ptx->nType == MnType::Evo) {
        if (mnList.HasUniqueProperty(opt_ptx->platformNodeID) &&
            mnList.GetUniquePropertyMN(opt_ptx->platformNodeID)->proTxHash != opt_ptx->proTxHash) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-platformnodeid");
        }
    }

    if (opt_ptx->scriptOperatorPayout != CScript()) {
        if (dmn->nOperatorReward == 0) {
            // don't allow setting operator reward payee in case no operatorReward was set
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-operator-payee");
        }
        if (!opt_ptx->scriptOperatorPayout.IsPayToPublicKeyHash() && !opt_ptx->scriptOperatorPayout.IsPayToScriptHash() &&
            !(rules.pq_mn_payouts && opt_ptx->scriptOperatorPayout.IsPayToMerkleRoot())) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-operator-payee");
        }
    }

    // we can only check the signature if pindexPrev != nullptr and the MN is known
    if (!CheckInputsHash(tx, *opt_ptx, state)) {
        // pass the state returned by the function above
        return false;
    }
    if (!CheckOperatorSig(tx, *opt_ptx, *dmn->pdmnState, rules, state, check_sigs)) {
        // pass the state returned by the function above
        return false;
    }
    if (!CheckOperatorPqAuth(*opt_ptx, *dmn, consensus_params, check_sigs, state)) {
        // pass the state returned by the function above
        return false;
    }

    return true;
}

bool CheckProUpRegTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                     const CCoinsViewCache& view, const Consensus::Params& consensus_params, const SpecialTxRules& rules,
                     TxValidationState& state, bool check_sigs)
{
    const auto opt_ptx = GetValidatedPayload<CProUpRegTx>(tx, pindexPrev, consensus_params, rules.v24, state, rules.pqmn);
    if (!opt_ptx) {
        // pass the state returned by the function above
        return false;
    }

    auto mnList = dmnman.GetListForBlock(pindexPrev);
    auto dmn = mnList.GetMN(opt_ptx->proTxHash);
    if (!dmn) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-hash");
    }

    // Shared masternodes have no registrar owner key; they are updated via ProUpShareTx and
    // ProUpSharedRegTx exclusively
    if (dmn->pdmnState->IsShared()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-shared-mn");
    }

    if (!rules.pq_mn_payouts && HasPostQuantumPayout(GetOwnerPayouts(*opt_ptx))) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-payee");
    }
    // The owner signs with its ECDSA key, or with its lattice key once the masternode has one
    if (!AuthorisesAfterFreeze(*dmn, pqmn::Role::OWNER, rules, state)) {
        return false;
    }

    if (!IsVersionChangeValid(dmn->pdmnState->nVersion, opt_ptx->nVersion, rules.v24, state)) {
        // pass the state returned by the function above
        return false;
    }

    // The owners' keys are of secp256k1, which an adversary that BLS24-509 is a defence against
    // can forge too. Once the quorums on that curve sign, they no longer take a masternode with a
    // key on it from its operator: each such change would strip the key and ban the masternode,
    // and a forger could repeat it for every masternode. A lattice owner key replaces its keys
    // (ProUpPqTx); the operator steps down once its lattice key authorises a revocation.
    if (rules.bls24_signing && dmn->pdmnState->HasBls24OperatorKey() &&
        dmn->pdmnState->pubKeyOperator != opt_ptx->pubKeyOperator) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-bls24-operator-bound");
    }

    // This update moves the masternode's operator key to a new unique-property slot when it either
    // rotates the key or crosses the legacy->basic scheme boundary (which re-encodes the key). Reject
    // if that target slot is already held by another masternode -- under either encoding -- so the
    // re-key in UpdateMN() cannot collide and throw out of block assembly. Scoped to those two cases
    // so a pre-existing cross-scheme pair's non-migrating routine update is not blocked.
    if (rules.v24) {
        const bool key_changed{!(opt_ptx->pubKeyOperator == dmn->pdmnState->pubKeyOperator)};
        const bool migrating{IsSchemeMigration(dmn->pdmnState->nVersion, opt_ptx->nVersion)};
        if ((key_changed || migrating) &&
            mnList.HasOperatorKeyUnderAnyScheme(opt_ptx->pubKeyOperator.Get(), /*self=*/opt_ptx->proTxHash)) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-key");
        }

        // A key change clears the stored addresses, leaving nothing to migrate. Otherwise the
        // existing addresses are carried into the target version's format, which must succeed or
        // BuildNewListFromBlock would reject the block this transaction is placed in.
        if (!key_changed) {
            CDeterministicMNState new_state{*dmn->pdmnState};
            BlockValidationState migration_state;
            if (!SetStateVersion(new_state, std::max<uint16_t>(dmn->pdmnState->nVersion, opt_ptx->nVersion), dmn->nType,
                                 migration_state)) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, migration_state.GetRejectReason());
            }
        }
    }

    const auto owner_payouts = GetOwnerPayouts(*opt_ptx);
    if (!IsPayoutListTriviallyValid(owner_payouts, dmn->pdmnState->keyIDOwner, opt_ptx->keyIDVoting, state)) return false;
    if (dmn->nType == MnType::Evo && !rules.evo_shares && owner_payouts.size() > 1) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-payouts-evo");
    }

    Coin coin;
    if (!view.GetCoin(dmn->collateralOutpoint, coin) || coin.IsSpent()) {
        // this should never happen (there would be no dmn otherwise)
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-collateral");
    }

    // don't allow reuse of collateral key for other keys (don't allow people to put the collateral key onto an online server)
    CTxDestination collateralTxDest;
    if (!ExtractLegacyDestination(coin.out.scriptPubKey, collateralTxDest) &&
        !(coin.out.scriptPubKey.IsPayToMerkleRoot() && ExtractDestination(coin.out.scriptPubKey, collateralTxDest))) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-collateral-dest");
    }
    const bool check_payout_collateral_reuse{
        std::max<uint16_t>(dmn->pdmnState->nVersion, opt_ptx->nVersion) >= ProTxVersion::ExtAddr};
    if (!IsPayoutListKeySafe(owner_payouts, collateralTxDest, dmn->pdmnState->keyIDOwner, opt_ptx->keyIDVoting,
                             check_payout_collateral_reuse, state)) return false;

    if (mnList.HasUniqueProperty(opt_ptx->OperatorKey())) {
        auto otherDmn = mnList.GetUniquePropertyMN(opt_ptx->OperatorKey());
        if (opt_ptx->proTxHash != otherDmn->proTxHash) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-key");
        }
    }
    // Cross-scheme duplicates for this update are rejected earlier (see the collision guard after the
    // version-change check), which also covers the key-less migration case.

    if (!DeploymentDIP0003Enforced(pindexPrev->nHeight, Params().GetConsensus())) {
        if (dmn->pdmnState->keyIDOwner != opt_ptx->keyIDVoting) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-key-not-same");
        }
    }

    if (!CheckInputsHash(tx, *opt_ptx, state)) {
        // pass the state returned by the function above
        return false;
    }
    if (dmn->pdmnState->pq.HasOwnerKey()) {
        // The owner of this masternode signs with its lattice key, and its ECDSA key signs for
        // the masternode no more
        if (!opt_ptx->vchSig.empty()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-ecdsa-retired");
        }
        if (!CheckPqAuth(opt_ptx->pqAuth, *opt_ptx, dmn->proTxHash, pqmn::Role::OWNER, dmn->pdmnState->pq.ownerKeyId,
                         consensus_params, check_sigs, state)) {
            // pass the state returned by the function above
            return false;
        }
        return true;
    }
    if (!opt_ptx->pqAuth.IsNull()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-auth");
    }
    if (check_sigs && !CheckHashSig(*opt_ptx, PKHash(dmn->pdmnState->keyIDOwner), state)) {
        // pass the state returned by the function above
        return false;
    }

    return true;
}

bool CheckProUpRevTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                     CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params, const SpecialTxRules& rules,
                     TxValidationState& state, bool check_sigs)
{
    const auto opt_ptx = GetValidatedPayload<CProUpRevTx>(tx, pindexPrev, consensus_params, rules.v24, state, rules.pqmn);
    if (!opt_ptx) {
        // pass the state returned by the function above
        return false;
    }

    auto mnList = dmnman.GetListForBlock(pindexPrev);
    auto dmn = mnList.GetMN(opt_ptx->proTxHash);
    if (!dmn) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-hash");
    }

    if (!AuthorisesAfterFreeze(*dmn, pqmn::Role::OPERATOR, rules, state)) {
        return false;
    }

    if (!IsVersionChangeValid(dmn->pdmnState->nVersion, opt_ptx->nVersion, rules.v24, state)) {
        // pass the state returned by the function above
        return false;
    }

    if (!CheckInputsHash(tx, *opt_ptx, state)) {
        // pass the state returned by the function above
        return false;
    }
    if (!CheckOperatorSig(tx, *opt_ptx, *dmn->pdmnState, rules, state, check_sigs)) {
        // pass the state returned by the function above
        return false;
    }
    if (!CheckOperatorPqAuth(*opt_ptx, *dmn, consensus_params, check_sigs, state)) {
        // pass the state returned by the function above
        return false;
    }

    return true;
}

bool CheckProUpPqTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                    const CCoinsViewCache& view, const Consensus::Params& consensus_params, const SpecialTxRules& rules,
                    TxValidationState& state, bool check_sigs, bool check_pops)
{
    const auto opt_ptx = GetValidatedPayload<CProUpPqTx>(tx, pindexPrev, consensus_params, rules.v24, state, rules.pqmn);
    if (!opt_ptx) {
        // pass the state returned by the function above
        return false;
    }
    const CProUpPqTx& ptx{*opt_ptx};

    const auto mnList = dmnman.GetListForBlock(pindexPrev);
    const auto dmn = mnList.GetMN(ptx.proTxHash);
    if (!dmn) {
        // A peer one block ahead relays an update for a masternode this node does not list yet
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-hash");
    }
    const CDeterministicMNState& mn_state{*dmn->pdmnState};
    const pqmn::CMnState& pq{mn_state.pq};
    const bool sets_owner_key{pqmn::FindKeyEntry(ptx.keys, pqmn::Role::OWNER) != nullptr};

    // Under the ECDSA freeze only the lattice owner key authorises one (AuthorisesAfterFreeze):
    // neither the ECDSA owner key nor the BLS12-381 operator key
    if (rules.ecdsa_frozen && ptx.nAuth != CProUpPqTx::AUTH_PQ_OWNER) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-auth-retired");
    }

    switch (ptx.nAuth) {
    case CProUpPqTx::AUTH_ECDSA_OWNER:
        // The one thing the ECDSA owner key can still do for a masternode: give it its first
        // lattice owner key, and with that end its own authority
        if (mn_state.IsShared() || pq.HasOwnerKey()) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-auth");
        }
        if (!sets_owner_key) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-bootstrap");
        }
        if (!KeepsBls24OperatorKey(ptx, mn_state, rules.bls24)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-bls24-auth-key-set");
        }
        break;
    case CProUpPqTx::AUTH_PQ_OWNER:
        // Whether the key that signed is the one the entry names is asked here, before any
        // signature or proof is verified: the answer depends on the tip and scores nobody, so
        // nothing that costs a verification may come before it
        if (!pq.HasOwnerKey() || !PqAuthMatchesState(ptx.pqAuth, pqmn::Role::OWNER, pq.ownerKeyId)) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-auth");
        }
        break;
    case CProUpPqTx::AUTH_OPERATOR:
        // The operator's BLS12-381 key sets its other keys while it has none: once one is set,
        // only the owner sets, replaces or clears them. An operator that was revoked or replaced
        // and not appointed anew has no key to sign with. Its BLS signature is of the basic
        // scheme: there are no lattice keys before v19.
        if (rules.bls_scheme != BLSScheme::Basic || !OperatorBlsKeyFor(mn_state, rules.bls24_signing).IsValid() ||
            pq.HasPqOperatorKey()) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-auth");
        }
        break;
    default:
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-auth");
    }

    std::optional<CKeyID> consent_key;
    switch (static_cast<pqmn::LockOp>(ptx.lockOp)) {
    case pqmn::LockOp::NONE:
        break;
    case pqmn::LockOp::SET: {
        // IsTriviallyValid() left this to the owner. A lock is the lattice owner key's, so the
        // masternode has one or gets one here.
        if (mn_state.IsShared() || !(pq.HasOwnerKey() || sets_owner_key)) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-withdrawal");
        }
        Coin coin;
        if (!view.GetCoin(dmn->collateralOutpoint, coin) || coin.IsSpent()) {
            // this should never happen (there would be no dmn otherwise)
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-collateral");
        }
        // A collateral locked to its own script would be locked to the key the lock is there
        // to take out of the picture; a post-quantum address waits for the block from which a
        // masternode's entry may name post-quantum scripts
        if (coin.out.scriptPubKey == ptx.scriptLock ||
            (ptx.scriptLock.IsPayToMerkleRoot() && !rules.pq_mn_payouts)) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-withdrawal-address");
        }
        // Where a collateral may be paid is restricted with the consent of the key that
        // controls the coins, to this address: every transaction that sets one carries that
        // key's signature over a text that begins with the address. The lattice owner key
        // signs the transaction as well, so a forger of the collateral's key gains nothing by
        // a consent. (The signature itself is verified below, behind the cheaper checks.)
        CTxDestination collateral_dest;
        const PKHash* collateral_key{ExtractDestination(coin.out.scriptPubKey, collateral_dest)
                                         ? std::get_if<PKHash>(&collateral_dest)
                                         : nullptr};
        if (collateral_key == nullptr) {
            // only one key that the coins name can consent
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-withdrawal-collateral");
        }
        consent_key = ToKeyID(*collateral_key);
        break;
    }
    }

    if (!CheckInputsHash(tx, ptx, state)) {
        // pass the state returned by the function above
        return false;
    }

    // One operator lattice key is one masternode's; the masternode may be given the key it has
    if (IsAnOperatorKeyHeld(mnList, ptx.keys, ptx.proTxHash)) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-key");
    }

    // One key is not the owner's and the operator's: neither one this transaction names, nor one
    // it names for a role and the masternode has for the other
    pqmn::CMnState keys{pq};
    if (!ApplyPqKeys(keys, ptx, pindexPrev->nHeight + 1)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-key");
    }
    if (keys.OwnerKeyIsOperatorKey()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-pq-key-reuse");
    }

    // Signatures, the cheapest first, and none before every check that needs none has passed
    if (std::string error; consent_key && check_sigs &&
                           !CMessageSigner::VerifyMessage(*consent_key, ptx.vchCollateralSig,
                                                          pqmn::WithdrawalConsentMessage(Params().GetChainTypeString(), ptx.proTxHash,
                                                                                         dmn->collateralOutpoint, ptx.scriptLock),
                                                          error)) {
        // The text names the masternode, its collateral and the address, and the key is the
        // collateral's: nothing here depends on the tip beyond the masternode being known. A
        // consent that does not verify here verifies nowhere, and whoever relays it is scored.
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-withdrawal-consent");
    }

    switch (ptx.nAuth) {
    case CProUpPqTx::AUTH_ECDSA_OWNER:
        if (check_sigs && !CheckHashSig(ptx, PKHash(mn_state.keyIDOwner), state)) {
            // pass the state returned by the function above
            return false;
        }
        break;
    case CProUpPqTx::AUTH_PQ_OWNER:
        if (!CheckPqAuth(ptx.pqAuth, ptx, ptx.proTxHash, pqmn::Role::OWNER, pq.ownerKeyId, consensus_params, check_sigs,
                         state)) {
            // pass the state returned by the function above
            return false;
        }
        break;
    case CProUpPqTx::AUTH_OPERATOR:
        if (check_sigs && !VerifyOperatorBlsSig(mn_state, rules.bls24_signing, ::SerializeSigHash(ptx), ptx.vchSig, rules.bls_scheme)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-sig");
        }
        break;
    }

    // The proofs of possession last: they cost the most, and the signature above scores whoever
    // relays a forgery before any of them is checked
    if (check_sigs && check_pops && !CheckPops(ptx.keys, pqmn::Anchor::PROTX, ptx.proTxHash, consensus_params, state)) {
        return false;
    }

    return true;
}

bool CheckProUpShareTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                       CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params, bool is_v24_active,
                       TxValidationState& state, bool check_sigs)
{
    const auto opt_ptx = GetValidatedPayload<CProUpShareTx>(tx, pindexPrev, consensus_params, is_v24_active, state);
    if (!opt_ptx) {
        // pass the state returned by the function above
        return false;
    }
    if (!is_v24_active) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-proupshare-too-early");
    }

    const auto mnList = dmnman.GetListForBlock(pindexPrev);
    const auto dmn = mnList.GetMN(opt_ptx->proTxHash);
    if (!dmn) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupshare-hash");
    }
    const auto& mnState = *dmn->pdmnState;
    if (!mnState.IsShared()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupshare-not-shared");
    }
    if (opt_ptx->shareIndex >= mnState.shares.size()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupshare-index");
    }

    // The new reward script is subject to the same payee-reuse restrictions as at registration
    CTxDestination dest;
    if (!ExtractDestination(opt_ptx->scriptReward, dest)) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupshare-payee-dest");
    }
    if (dest == CTxDestination(PKHash(mnState.keyIDVoting))) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupshare-payee-reuse");
    }
    for (const auto& share : mnState.shares) {
        if (dest == CTxDestination(PKHash(share.keyIDOwner))) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupshare-payee-reuse");
        }
    }

    if (!CheckInputsHash(tx, *opt_ptx, state)) {
        // pass the state returned by the function above
        return false;
    }
    if (check_sigs) {
        if (std::string strError;
            !CHashSigner::VerifyHashCanonical(::SerializeSigHash(*opt_ptx),
                                              mnState.shares[opt_ptx->shareIndex].keyIDOwner, opt_ptx->vchSig,
                                              strError)) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupshare-sig");
        }
    }

    return true;
}

bool CheckProUpSharedRegTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                           CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params,
                           bool is_v24_active, TxValidationState& state, bool check_sigs, bool bls24_signing)
{
    const auto opt_ptx = GetValidatedPayload<CProUpSharedRegTx>(tx, pindexPrev, consensus_params, is_v24_active,
                                                                state);
    if (!opt_ptx) {
        // pass the state returned by the function above
        return false;
    }
    if (!is_v24_active) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-proupsharedreg-too-early");
    }

    const auto mnList = dmnman.GetListForBlock(pindexPrev);
    const auto dmn = mnList.GetMN(opt_ptx->proTxHash);
    if (!dmn) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupsharedreg-hash");
    }
    const auto& mnState = *dmn->pdmnState;
    if (!mnState.IsShared()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupsharedreg-not-shared");
    }
    if (bls24_signing && mnState.HasBls24OperatorKey() && mnState.pubKeyOperator != opt_ptx->pubKeyOperator) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-bls24-operator-bound");
    }

    // A shared registrar update requires unanimity: one signature per share, in share order
    if (opt_ptx->vchSigs.size() != mnState.shares.size()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupsharedreg-sig-count");
    }

    // Same rule as the ordinary registrar path: the legacy and basic encodings of one BLS key
    // occupy different unique-property slots, so probe both
    if (mnList.HasOperatorKeyUnderAnyScheme(opt_ptx->pubKeyOperator.Get(), /*self=*/opt_ptx->proTxHash)) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-dup-key");
    }

    // The new voting key is subject to the same payee-separation rule as at registration
    if (!IsShareListVotingKeySafe(mnState.shares, opt_ptx->keyIDVoting)) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupsharedreg-payee-reuse");
    }

    if (!CheckInputsHash(tx, *opt_ptx, state)) {
        // pass the state returned by the function above
        return false;
    }
    if (check_sigs) {
        const uint256 payload_hash = ::SerializeSigHash(*opt_ptx);
        for (size_t i = 0; i < mnState.shares.size(); i++) {
            if (std::string strError; !CHashSigner::VerifyHashCanonical(payload_hash, mnState.shares[i].keyIDOwner,
                                                                        opt_ptx->vchSigs[i], strError)) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupsharedreg-sig");
            }
        }
    }

    return true;
}

bool CheckProDisTxForList(const CTransaction& tx, const CProDisTx& ptx, const CDeterministicMNList& mnList,
                          int nSpendHeight, TxValidationState& state, bool check_sigs)
{
    const auto dmn = mnList.GetMN(ptx.proTxHash);
    if (!dmn) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-hash");
    }
    const auto& mnState = *dmn->pdmnState;
    if (!mnState.IsShared()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-not-shared");
    }
    const auto& shares = mnState.shares;

    // Exactly one input: the masternode's collateral outpoint, with an empty scriptSig (the
    // empty-scriptSig rule keeps the txid non-malleable; the template script needs no witness)
    if (tx.vin.size() != 1 || tx.vin[0].prevout != dmn->collateralOutpoint || !tx.vin[0].scriptSig.empty()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-input");
    }
    if (ptx.actorIndex >= shares.size()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-actor");
    }

    // The signature count defines the mode: exactly one (unilateral, by the actor) or exactly one
    // per share in share order (unanimous). shares.size() >= 2, so the two cannot coincide.
    if (ptx.vchSigs.size() != 1 && ptx.vchSigs.size() != shares.size()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-sig-count");
    }
    const bool unanimous{ptx.vchSigs.size() == shares.size()};

    // requiredPenalty is non-increasing in nSpendHeight, which makes ProDisTx validity monotone:
    // once valid, always valid (see the DIP's "Output rules" section)
    const bool early{nSpendHeight - mnState.nRegisteredHeight < static_cast<int64_t>(mnState.nEarlyPeriodBlocks)};
    const CAmount required_penalty{(unanimous || !early) ? 0 : mnState.nEarlyPenalty};

    // One output per non-actor share, paying its refund script, in share order, plus optionally
    // one final actor output. A zero-value actor output must be omitted. No other outputs.
    const size_t non_actor_count{shares.size() - 1};
    if (tx.vout.size() != non_actor_count && tx.vout.size() != non_actor_count + 1) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-payee-count");
    }

    CAmount non_actor_total{0};
    for (size_t i = 0; i < shares.size(); i++) {
        if (i != ptx.actorIndex) non_actor_total += shares[i].amount;
    }

    size_t out_idx{0};
    CAmount bonus_total{0};
    for (size_t i = 0; i < shares.size(); i++) {
        if (i == ptx.actorIndex) continue;
        const auto& out = tx.vout[out_idx++];
        if (out.scriptPubKey != shares[i].scriptRefund) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-payee");
        }
        // Minimum-based rules: bonus[i] >= floor(P * amount[i] / W). The floor is element-wise
        // monotone in P, which is what preserves monotone validity; overpaying is always valid.
        const CAmount bonus{out.nValue - shares[i].amount};
        if (bonus < ProRataFloor(required_penalty, shares[i].amount, non_actor_total)) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-penalty-floor");
        }
        bonus_total += bonus;
    }
    if (tx.vout.size() == non_actor_count + 1) {
        const auto& actor_out = tx.vout.back();
        if (actor_out.scriptPubKey != shares[ptx.actorIndex].scriptRefund) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-payee");
        }
        if (actor_out.nValue == 0) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-actor-output-zero");
        }
    }
    // The per-recipient floors discard sub-duff remainders; the bonus sum rule forces the
    // remainder onto some non-actor output
    if (bonus_total < required_penalty) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-penalty-sum");
    }
    // Everything not paid to the outputs is fee, which by value conservation comes from the
    // actor's share. The fee ceiling (both modes) and the unilateral bonus ceiling close the two
    // paths by which a stolen share owner key could drain the actor's principal beyond the
    // consented penalty; both ceilings are height-independent, so validity stays monotone. A
    // unanimous dissolution carries every owner's signature over the exact outputs, so bonuses
    // beyond the configured penalty are consented and remain valid.
    CAmount out_total{0};
    for (const auto& out : tx.vout) {
        out_total += out.nValue;
    }
    if (non_actor_total + shares[ptx.actorIndex].amount - out_total > CProDisTx::MAX_FEE) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-fee");
    }
    if (!unanimous && bonus_total > mnState.nEarlyPenalty) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-bonus");
    }

    if (check_sigs) {
        const uint256 sign_hash{ptx.MakeSignHash(tx, static_cast<uint8_t>(ptx.vchSigs.size()))};
        if (unanimous) {
            for (size_t i = 0; i < shares.size(); i++) {
                if (std::string strError; !CHashSigner::VerifyHashCanonical(sign_hash, shares[i].keyIDOwner,
                                                                            ptx.vchSigs[i], strError)) {
                    return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-sig");
                }
            }
        } else {
            if (std::string strError; !CHashSigner::VerifyHashCanonical(sign_hash, shares[ptx.actorIndex].keyIDOwner,
                                                                        ptx.vchSigs[0], strError)) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-sig");
            }
        }
    }

    return true;
}

bool CheckProDisTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                   CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params, bool is_v24_active,
                   TxValidationState& state, bool check_sigs)
{
    const auto opt_ptx = GetValidatedPayload<CProDisTx>(tx, pindexPrev, consensus_params, is_v24_active, state);
    if (!opt_ptx) {
        // pass the state returned by the function above
        return false;
    }
    if (!is_v24_active) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-prodis-too-early");
    }

    // The masternode must exist at the previous block: registering and dissolving a shared
    // masternode in the same block is deliberately invalid (as is any same-block
    // ProUpShareTx/ProUpSharedRegTx for a just-registered masternode). Everything a dissolution
    // is validated against (refund scripts, amounts, registration height) is immutable after
    // registration, so this pindexPrev-based check is complete and blocks need no re-validation
    // against the evolving list.
    const auto mnList = dmnman.GetListForBlock(pindexPrev);
    if (!mnList.GetMN(opt_ptx->proTxHash)) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-prodis-hash");
    }
    return CheckProDisTxForList(tx, *opt_ptx, mnList, pindexPrev->nHeight + 1, state, check_sigs);
}

bool CheckSharedCollateralSpends(const CTransaction& tx, const CCoinsViewCache& view, TxValidationState& state)
{
    if (tx.IsCoinBase()) return true;
    for (const auto& in : tx.vin) {
        // The template is anyone-can-spend at the script layer, so this consensus-level rule is
        // the only thing restricting spends: only a ProDisTx may consume a template output. The
        // ProDisTx's own validation then ties the outpoint to its masternode. Pre-activation
        // template outputs belong to no masternode and are permanently frozen by this rule.
        const Coin& coin = view.AccessCoin(in.prevout);
        if (!coin.IsSpent() && IsSharedCollateralScript(coin.out.scriptPubKey)) {
            if (!tx.IsSpecialTxVersion() || tx.nType != TRANSACTION_PROVIDER_DISSOLVE) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-shared-collateral-spend");
            }
        }
    }
    return true;
}

bool CheckSharedCollateralTemplateOutputs(const CTransaction& tx, TxValidationState& state)
{
    for (uint32_t i = 0; i < tx.vout.size(); i++) {
        if (!IsSharedCollateralScript(tx.vout[i].scriptPubKey)) continue;
        // An output paying the template script is only valid as the collateral output of a shared
        // registration. Anywhere else it would either escape the spend covenant or freeze funds.
        if (!tx.IsSpecialTxVersion() || tx.nType != TRANSACTION_PROVIDER_REGISTER) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-shared-collateral-create");
        }
        const auto opt_ptx = GetTxPayload<CProRegTx>(tx);
        if (!opt_ptx || !opt_ptx->IsShared() || !opt_ptx->collateralOutpoint.hash.IsNull() ||
            opt_ptx->collateralOutpoint.n != i) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-shared-collateral-create");
        }
    }
    return true;
}

bool IsStandardSpecialTx(const CTransaction& tx, std::string& reason)
{
    if (!tx.IsSpecialTxVersion()) return true;

    if (tx.nType != TRANSACTION_ASSET_LOCK) return true;

    // Each input is referenced by Platform's funding state transition; beyond this
    // many inputs that state transition exceeds Platform's ~20 kB size limit.
    static constexpr size_t MAX_STANDARD_ASSET_LOCK_INPUTS{100};
    if (tx.vin.size() > MAX_STANDARD_ASSET_LOCK_INPUTS) {
        reason = "assetlocktx-too-many-inputs";
        return false;
    }

    constexpr int max_tx_size_for_platform = 20480;
    // Platform is given the transaction without its witnesses
    if (tx.GetBaseSize() > max_tx_size_for_platform) {
        reason = "assetlocktx-too-big";
        return false;
    }

    if (const auto opt_assetLockTx = GetTxPayload<CAssetLockPayload>(tx);
        opt_assetLockTx.has_value() && opt_assetLockTx->getVersion() >= 2) {
        reason = "assetlocktx-version-2";
        return false;
    }

    return true;
}
