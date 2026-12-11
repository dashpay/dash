// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/snapshot.h>

#include <clientversion.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <evo/cbtx.h>
#include <evo/mnhftx.h>
#include <evo/simplifiedmns.h>
#include <hash.h>
#include <streams.h>
#include <tinyformat.h>
#include <util/check.h>
#include <util/overflow.h>

#include <algorithm>
#include <ios>
#include <map>
#include <set>
#include <stdexcept>

namespace evo {
namespace {

void ValidateCommitments(const QuorumSnapshotData& data, const std::vector<MinedQuorumCommitment>& commitments,
                         std::set<uint256>& quorum_hashes, bool require_canonical_order)
{
    if (require_canonical_order && !IsCanonicallySorted(commitments)) {
        throw std::ios_base::failure("noncanonical evo quorum commitments");
    }
    std::set<int16_t> quorum_indexes;
    const auto& params{SnapshotLLMQParams(data.llmq_type)};
    for (const auto& entry : commitments) {
        const bool known_version{
            entry.commitment.nVersion == llmq::CFinalCommitment::LEGACY_BLS_NON_INDEXED_QUORUM_VERSION ||
            entry.commitment.nVersion == llmq::CFinalCommitment::LEGACY_BLS_INDEXED_QUORUM_VERSION ||
            entry.commitment.nVersion == llmq::CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION ||
            entry.commitment.nVersion == llmq::CFinalCommitment::BASIC_BLS_INDEXED_QUORUM_VERSION};
        const bool indexed{entry.commitment.nVersion == llmq::CFinalCommitment::LEGACY_BLS_INDEXED_QUORUM_VERSION ||
                           entry.commitment.nVersion == llmq::CFinalCommitment::BASIC_BLS_INDEXED_QUORUM_VERSION};
        // The effective quorum size is runtime-configurable, so this layer
        // enforces only internal consistency and the format ceiling; the
        // chain-aware validation checks exact sizes against effective params.
        if (entry.commitment.signers.size() != entry.commitment.validMembers.size() ||
            entry.commitment.signers.empty() ||
            entry.commitment.signers.size() > EVO_SNAPSHOT_MAX_QUORUM_SIZE) {
            throw std::ios_base::failure("invalid evo quorum commitment sizes");
        }
        if (!known_version) throw std::ios_base::failure("unknown evo quorum commitment version");
        if (entry.quorum_base_block_hash.IsNull() || entry.work_block_hash.IsNull() || entry.mined_block_hash.IsNull()) {
            throw std::ios_base::failure("null evo quorum commitment block hash");
        }
        if (entry.commitment.llmqType != data.llmq_type) {
            throw std::ios_base::failure("mismatched evo quorum commitment type");
        }
        if (entry.commitment.quorumHash != entry.quorum_base_block_hash) {
            throw std::ios_base::failure("mismatched evo quorum commitment base hash");
        }
        if (indexed != data.rotation_enabled) throw std::ios_base::failure("mismatched evo quorum rotation version");
        if (indexed && (entry.commitment.quorumIndex < 0 ||
                        entry.commitment.quorumIndex >= params.signingActiveQuorumCount)) {
            throw std::ios_base::failure("invalid evo quorum index");
        }
        if (!quorum_hashes.insert(entry.quorum_base_block_hash).second) {
            throw std::ios_base::failure("duplicate evo quorum base hash");
        }
        if (indexed && !quorum_indexes.insert(entry.commitment.quorumIndex).second) {
            throw std::ios_base::failure("duplicate evo quorum index");
        }
    }
}

// Sorting keeps the run detection adversary-proof: a hash-keyed counter could
// itself be driven into collision buckets by the same crafted prefixes.
void ValidateHashPrefixRuns(std::vector<uint64_t>& prefixes)
{
    std::sort(prefixes.begin(), prefixes.end());
    size_t run{0};
    for (size_t i{0}; i < prefixes.size(); ++i) {
        run = (i != 0 && prefixes[i] == prefixes[i - 1]) ? run + 1 : 1;
        if (run > EVO_SNAPSHOT_MAX_HASH_PREFIX_RUN) {
            throw std::ios_base::failure("canonical MN-list hash-prefix run exceeds collision bound");
        }
    }
}

template <typename T>
void ValidateMNEncoding(const T& obj)
{
    // Use the decoder's actual accounting, including version-dependent fields,
    // rather than maintaining a second size formula.
    DataStream encoded{};
    encoded << obj;
    SnapshotBoundedInput bounded{encoded, EVO_SNAPSHOT_MAX_MN_COMPACT_ITEMS};
    const T decoded{deserialize, bounded};
    bounded.CheckCanonicalEncoding(decoded);
}

void ValidateCanonicalMNInvariants(const CDeterministicMNList& list)
{
    if (list.GetHeightForSnapshotCodec() < 0) throw std::ios_base::failure("negative canonical MN-list height");
    const size_t count{list.GetCounts().total()};
    if (count > EVO_SNAPSHOT_MAX_MNS) throw std::ios_base::failure("oversized canonical MN list");
    uint64_t max_internal_id{0};
    std::vector<uint64_t> prefixes;
    prefixes.reserve(count);
    list.ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) {
        max_internal_id = std::max(max_internal_id, dmn.GetInternalId());
        prefixes.push_back(ReadLE64(dmn.proTxHash.begin()));
        if (dmn.pdmnState->payouts.size() > EVO_SNAPSHOT_MAX_PAYOUT_SHARES ||
            (!dmn.pdmnState->netInfo->IsEmpty() && dmn.pdmnState->netInfo->Validate() != NetInfoStatus::Success)) {
            throw std::ios_base::failure("invalid canonical MN nested collection");
        }
    });
    ValidateHashPrefixRuns(prefixes);
    if (count != 0 && max_internal_id >= list.GetTotalRegisteredCount()) {
        throw std::ios_base::failure("canonical MN-list internalId exceeds registration counter");
    }
}

} // namespace

uint256 CanonicalMNListHash(const CDeterministicMNList& list)
{
    HashWriter writer{};
    writer << list.GetBlockHash() << list.GetHeightForSnapshotCodec();
    std::vector<CDeterministicMNCPtr> mns;
    mns.reserve(list.GetCounts().total());
    list.ForEachMNShared(/*onlyValid=*/false, [&](const auto& dmn) { mns.emplace_back(dmn); });
    std::sort(mns.begin(), mns.end(), [](const auto& a, const auto& b) { return a->proTxHash < b->proTxHash; });
    WriteCompactSize(writer, mns.size());
    for (const auto& dmn : mns) dmn->SerializeWithoutInternalId(writer);
    return writer.GetHash();
}

std::map<uint256, uint64_t> CanonicalMNIds(const std::vector<const CDeterministicMNList*>& lists)
{
    std::map<uint256, uint64_t> ids;
    for (const auto* list : lists) {
        list->ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) { ids.emplace(dmn.proTxHash, 0); });
    }
    uint64_t rank{0};
    for (auto& [_, id] : ids) id = rank++;
    return ids;
}

bool ReconstructHistoricalMNLists(const EvoSnapshot& snapshot, std::map<uint256, CDeterministicMNList>& lists,
                                  std::string& error, size_t max_records)
{
    lists.clear();
    error.clear();
    CDeterministicMNList current{snapshot.mn_list};
    uint256 previous_hash{snapshot.base_block_hash};
    int previous_height{current.GetHeightForSnapshotCodec()};
    try {
        size_t records_processed{0};
        const auto history{CanonicallySortedCopy(snapshot.historical_mn_list_diffs)};
        for (const auto& entry : history) {
            // The chain is replayed newest first, so every target must be a
            // block not yet seen (neither the base nor an earlier target) and
            // the registration counter, which only grows on-chain, must not.
            if (entry.previous_block_hash != previous_hash || entry.block_hash.IsNull() ||
                entry.block_hash == snapshot.base_block_hash || lists.contains(entry.block_hash) || entry.height < 0 ||
                entry.height >= previous_height || entry.total_registered_count > current.GetTotalRegisteredCount() ||
                entry.canonical_list_hash.IsNull()) {
                throw std::ios_base::failure("broken historical MN-list diff chain");
            }
            // Each entry traverses, sorts, and canonically hashes the whole
            // reconstructed list, so the per-diff operation budget alone lets
            // zero-operation entries multiply a maximum-size list across the
            // history horizon. Charge the cumulative record count up front.
            records_processed += current.GetCounts().total() + entry.diff.addedMNs.size();
            if (records_processed > max_records) {
                throw std::ios_base::failure("historical MN-list reconstruction record budget exceeded");
            }
            // Bound the collision groups the additions would create before the
            // HAMT performs the inserts; the post-apply invariant check would
            // run only after the quadratic work it exists to prevent.
            std::vector<uint64_t> merged_prefixes;
            merged_prefixes.reserve(current.GetCounts().total() + entry.diff.addedMNs.size());
            current.ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) {
                merged_prefixes.push_back(ReadLE64(dmn.proTxHash.begin()));
            });
            for (const auto& dmn : entry.diff.addedMNs) {
                merged_prefixes.push_back(ReadLE64(dmn->proTxHash.begin()));
            }
            ValidateHashPrefixRuns(merged_prefixes);
            for (const auto& dmn : entry.diff.addedMNs) ValidateMNEncoding(*dmn);
            for (const auto& [_, state_diff] : entry.diff.updatedMNs) ValidateMNEncoding(state_diff);
            current.ApplyDiffForSnapshot(entry.block_hash, entry.height, entry.total_registered_count, entry.diff);
            ValidateCanonicalMNInvariants(current);
            // Unchanged MNs retain their checked encoding. A state update may
            // combine individually bounded fields into an oversized full MN.
            for (const auto& [internal_id, _] : entry.diff.updatedMNs) {
                ValidateMNEncoding(*Assert(current.GetMNByInternalId(internal_id)));
            }
            if (CanonicalMNListHash(current) != entry.canonical_list_hash) {
                throw std::ios_base::failure("historical MN-list diff hash mismatch");
            }
            Assume(lists.emplace(entry.block_hash, current).second);
            previous_hash = entry.block_hash;
            previous_height = entry.height;
        }
    } catch (const std::exception& e) {
        error = e.what();
        lists.clear();
        return false;
    }
    return true;
}

std::map<uint256, pqmn::Role> LatticeKeyIdsOf(const CDeterministicMNList& list)
{
    std::map<uint256, pqmn::Role> ids;
    list.ForEachMN(/*onlyValid=*/false, [&](const CDeterministicMN& dmn) {
        const pqmn::CMnState& pq{dmn.pdmnState->pq};
        for (const auto& [id, role] :
             {std::pair{pq.ownerKeyId, pqmn::Role::OWNER}, std::pair{pq.votingKeyId, pqmn::Role::VOTING},
              std::pair{pq.operatorKeyId, pqmn::Role::OPERATOR}}) {
            if (id.IsNull()) continue;
            // A key that is named for two roles is listed once, as the lower one, whatever the
            // order of the list
            const auto [it, inserted]{ids.emplace(id, role)};
            if (!inserted && role < it->second) it->second = role;
        }
    });
    return ids;
}

void EvoSnapshot::Validate(bool require_canonical_order) const
{
    if (version != WireVersion()) throw std::ios_base::failure("unsupported evo snapshot version");
    // The keys are those the base list names, all of them and no other: a list that names a
    // key the section does not bring would leave a node unable to judge what the key signs.
    // An identifier is the hash of its key and the key's algorithm, so the list is the check.
    {
        const std::map<uint256, pqmn::Role> named{LatticeKeyIdsOf(mn_list)};
        std::set<uint256> carried;
        for (const LatticeKey& key : lattice_keys) {
            if (!key.IsWellFormed()) throw std::ios_base::failure("malformed evo snapshot lattice key");
            const uint256 key_id{key.GetKeyId()};
            const auto it{named.find(key_id)};
            if (it == named.end() || static_cast<uint8_t>(it->second) != key.role || !carried.insert(key_id).second) {
                throw std::ios_base::failure("evo snapshot lattice key that the masternode list does not name");
            }
        }
        if (carried.size() != named.size()) {
            throw std::ios_base::failure("evo snapshot without a lattice key that its masternode list names");
        }
    }
    if (base_block_hash.IsNull() || mn_list.GetBlockHash() != base_block_hash) {
        throw std::ios_base::failure("evo snapshot base block mismatch");
    }
    ValidateCanonicalMNInvariants(mn_list);
    mn_list.ForEachMN(/*onlyValid=*/false, [](const auto& dmn) { ValidateMNEncoding(dmn); });
    if (base_coinbase) {
        const CTransaction& coinbase{*base_coinbase};
        // A 64-byte transaction could pass for an inner merkle node.
        if (!coinbase.IsCoinBase() || coinbase.nType != TRANSACTION_COINBASE ||
            coinbase.vExtraPayload.size() > MAX_TX_EXTRA_PAYLOAD || ::GetSerializeSize(coinbase) <= 64 ||
            ::GetSerializeSize(coinbase) > EVO_SNAPSHOT_MAX_COINBASE_BYTES) {
            throw std::ios_base::failure("invalid evo snapshot base coinbase");
        }
        // The CbTx header precedes its scheme-dependent fields, so the height
        // is readable without knowing the base's BLS scheme.
        DataStream payload{coinbase.vExtraPayload};
        uint16_t cbtx_version;
        int32_t cbtx_height;
        payload >> cbtx_version >> cbtx_height;
        if (cbtx_height != mn_list.GetHeightForSnapshotCodec()) {
            throw std::ios_base::failure("evo snapshot base coinbase height mismatch");
        }
        if (base_coinbase_branch.size() > EVO_SNAPSHOT_MAX_COINBASE_BRANCH) {
            throw std::ios_base::failure("oversized evo snapshot base coinbase branch");
        }
    } else if (!base_coinbase_branch.empty() || mn_list.GetCounts().total() != 0 || !quorums.empty()) {
        // Without a CbTx at the base there can be no MN or quorum state.
        throw std::ios_base::failure("evo snapshot state without a base coinbase");
    }
    if (quorums.size() > Consensus::available_llmqs.size() ||
        historical_mn_list_diffs.size() > EvoSnapshotMaxHistoricalMNLists() ||
        quorum_modifiers.size() > EVO_SNAPSHOT_MAX_MODIFIERS ||
        mnhf_signals.size() > VERSIONBITS_NUM_BITS) {
        throw std::ios_base::failure("oversized evo snapshot collection");
    }
    // Unserialize() charges the same amounts against the cumulative decode
    // budget while streaming, so without this a snapshot could validate - and
    // therefore be hashed and dumped - yet fail to decode from its own bytes.
    if (EvoSnapshotHistoricalMNOperations(historical_mn_list_diffs) > EvoSnapshotMaxHistoricalMNOperations()) {
        throw std::ios_base::failure("historical MN-diff operation budget exceeded");
    }
    // ConstructCreditPool guarantees 0 <= currentLimit <= locked in every
    // deployment branch, and all three amounts are money-range window sums.
    if (!MoneyRange(credit_pool.locked) || !MoneyRange(credit_pool.currentLimit) ||
        !MoneyRange(credit_pool.latelyUnlocked) || credit_pool.currentLimit > credit_pool.locked) {
        throw std::ios_base::failure("invalid evo snapshot credit pool amounts");
    }
    if (credit_pool.indexes.RangeCount() > EVO_SNAPSHOT_MAX_RANGES) {
        throw std::ios_base::failure("oversized CRangesSet range count");
    }
    // The window entries sum to the pool's lately unlocked amount and end at
    // the base, whose recorded balance is the pool's.
    if (credit_history.size() > EVO_SNAPSHOT_MAX_CREDIT_HISTORY) {
        throw std::ios_base::failure("oversized evo snapshot credit history");
    }
    CAmount window_unlocked{0};
    for (const auto& entry : credit_history) {
        const auto sum{CheckedAdd(window_unlocked, entry.unlocked)};
        if (!MoneyRange(entry.credit_pool) || !MoneyRange(entry.unlocked) || !sum || !MoneyRange(*sum)) {
            throw std::ios_base::failure("invalid evo snapshot credit history amount");
        }
        window_unlocked = *sum;
    }
    if (window_unlocked != credit_pool.latelyUnlocked ||
        (!credit_history.empty() && credit_history.back().credit_pool != credit_pool.locked)) {
        throw std::ios_base::failure("evo snapshot credit history disagrees with the credit pool");
    }
    // Consensus admits MNHF signals only for bits below VERSIONBITS_NUM_BITS
    // and records the mined height, which cannot exceed the base height.
    for (const auto& [bit, height] : mnhf_signals) {
        if (bit >= VERSIONBITS_NUM_BITS || height < 0 || height > mn_list.GetHeightForSnapshotCodec()) {
            throw std::ios_base::failure("invalid evo snapshot MNHF signal");
        }
    }
    if (require_canonical_order && (!IsCanonicallySorted(quorums) || !IsCanonicallySorted(historical_mn_list_diffs) ||
                                    !IsCanonicallySorted(quorum_modifiers))) {
        throw std::ios_base::failure("noncanonical evo snapshot top-level order");
    }

    std::map<uint256, CDeterministicMNList> reconstructed;
    std::string reconstruction_error;
    if (!ReconstructHistoricalMNLists(*this, reconstructed, reconstruction_error)) {
        throw std::ios_base::failure(reconstruction_error);
    }
    std::set<uint256> historical_hashes;
    for (const auto& [hash, _] : reconstructed) historical_hashes.insert(hash);

    std::set<std::pair<Consensus::LLMQType, uint256>> required_modifiers;
    std::set<uint256> required_work_hashes;

    std::set<Consensus::LLMQType> quorum_types;
    for (const auto& data : quorums) {
        const auto& params{SnapshotLLMQParams(data.llmq_type)};
        if (!quorum_types.insert(data.llmq_type).second || (data.rotation_enabled && !params.useRotation)) {
            throw std::ios_base::failure("invalid evo quorum type");
        }
        const size_t active_count{static_cast<size_t>(params.signingActiveQuorumCount)};
        const size_t total_count{SnapshotCommitmentCount(params, data.rotation_enabled)};
        // Parameter-derived counts are maxima here. The chain-aware validation
        // requires the exact sets the dependency planner derives.
        if (data.active_commitments.size() > active_count || data.safety_commitments.size() > total_count - active_count ||
            data.rotation_snapshots.size() > (data.rotation_enabled ? EvoSnapshotMaxRotationSnapshots(params) : size_t{0}) ||
            data.bootstrap_work.size() > EVO_SNAPSHOT_MAX_BOOTSTRAP_WORK) {
            throw std::ios_base::failure("invalid params-derived evo per-type quorum counts");
        }
        std::set<uint256> quorum_hashes;
        ValidateCommitments(data, data.active_commitments, quorum_hashes, require_canonical_order);
        ValidateCommitments(data, data.safety_commitments, quorum_hashes, require_canonical_order);
        for (const auto* commitments : {&data.active_commitments, &data.safety_commitments}) {
            for (const auto& entry : *commitments) {
                required_work_hashes.insert(entry.work_block_hash);
                required_modifiers.emplace(data.llmq_type, entry.work_block_hash);
            }
        }
        if (require_canonical_order && !IsCanonicallySorted(data.rotation_snapshots)) {
            throw std::ios_base::failure("noncanonical evo quorum rotation snapshots");
        }
        std::set<uint256> cycle_hashes;
        for (const auto& entry : data.rotation_snapshots) {
            if (entry.cycle_base_block_hash.IsNull() || entry.work_block_hash.IsNull() ||
                !cycle_hashes.insert(entry.cycle_base_block_hash).second ||
                (!historical_hashes.contains(entry.work_block_hash) && entry.work_block_hash != base_block_hash) ||
                entry.snapshot.mnSkipListMode < SnapshotSkipMode::MODE_NO_SKIPPING ||
                entry.snapshot.mnSkipListMode > SnapshotSkipMode::MODE_SHORT_QUARTERS ||
                entry.snapshot.activeQuorumMembers.size() > EVO_SNAPSHOT_MAX_MNS ||
                entry.snapshot.mnSkipList.size() > EVO_SNAPSHOT_MAX_SKIPLIST_ENTRIES ||
                // Only the first entry is absolute. In the legacy modes later entries
                // are positions relative to it and legitimately go negative once the
                // build wraps the combined MN list; MODE_SHORT_QUARTERS stores walk
                // steps, so its later entries are strictly positive deltas. Semantic
                // validity is established by quorum reconstruction against chain
                // state, not here.
                (!entry.snapshot.mnSkipList.empty() && entry.snapshot.mnSkipList.front() < 0) ||
                (entry.snapshot.mnSkipListMode == SnapshotSkipMode::MODE_SHORT_QUARTERS &&
                 entry.snapshot.mnSkipList.size() > 1 &&
                 std::any_of(std::next(entry.snapshot.mnSkipList.begin()), entry.snapshot.mnSkipList.end(),
                             [](int delta) { return delta <= 0; }))) {
                throw std::ios_base::failure("invalid evo quorum rotation snapshot");
            }
            required_work_hashes.insert(entry.work_block_hash);
            required_modifiers.emplace(data.llmq_type, entry.work_block_hash);
        }
        if (require_canonical_order && !IsCanonicallySorted(data.bootstrap_work)) {
            throw std::ios_base::failure("noncanonical evo bootstrap work order");
        }
        std::set<int32_t> bootstrap_heights;
        for (const auto& entry : data.bootstrap_work) {
            if (entry.cycle_base_height < 0 || entry.work_block_hash.IsNull() ||
                !bootstrap_heights.insert(entry.cycle_base_height).second) {
                throw std::ios_base::failure("invalid evo bootstrap work entry");
            }
            required_work_hashes.insert(entry.work_block_hash);
            required_modifiers.emplace(data.llmq_type, entry.work_block_hash);
        }
    }
    // The base list is the work list for a work block equal to the base, so
    // it has no historical diff of its own.
    required_work_hashes.erase(base_block_hash);
    if (historical_hashes != required_work_hashes) {
        throw std::ios_base::failure("missing or extra historical MN-list diff target");
    }
    std::set<std::pair<Consensus::LLMQType, uint256>> actual_modifiers;
    for (const auto& entry : quorum_modifiers) {
        SnapshotLLMQParams(entry.llmq_type);
        if (entry.work_block_hash.IsNull() || entry.modifier.IsNull() ||
            !actual_modifiers.emplace(entry.llmq_type, entry.work_block_hash).second) {
            throw std::ios_base::failure("invalid or duplicate evo quorum modifier");
        }
    }
    if (actual_modifiers != required_modifiers) {
        throw std::ios_base::failure("missing or extra evo quorum modifier");
    }
}

uint256 GetEvoSnapshotHash(const EvoSnapshot& snapshot)
{
    snapshot.Validate();
    DataStream stream{};
    stream << snapshot;
    uint256 hash;
    CSHA256().Write(UCharCast(stream.data()), stream.size()).Finalize(hash.begin());
    return hash;
}

uint256 ComputeMerkleRootFromBranch(const uint256& leaf, const std::vector<uint256>& branch, uint32_t index)
{
    uint256 hash{leaf};
    for (const uint256& node : branch) {
        hash = (index & 1) ? Hash(node, hash) : Hash(hash, node);
        index >>= 1;
    }
    return hash;
}

bool VerifyEvoSnapshotCbTx(const EvoSnapshot& snapshot, const CCbTx& cbtx, std::string& error)
{
    error.clear();
    try {
        snapshot.Validate();
    } catch (const std::exception& e) {
        error = e.what();
        return false;
    }
    if (cbtx.nHeight != snapshot.mn_list.GetHeightForSnapshotCodec()) {
        error = "evo snapshot coinbase height mismatch";
        return false;
    }
    bool mutated{false};
    const uint256 mn_root{snapshot.mn_list.to_sml()->CalcMerkleRoot(&mutated)};
    if (mutated || mn_root != cbtx.merkleRootMNList) {
        error = "evo snapshot masternode merkle root mismatch";
        return false;
    }
    if (cbtx.nVersion >= CCbTx::Version::MERKLE_ROOT_QUORUMS) {
        std::vector<uint256> hashes;
        for (const auto& data : snapshot.quorums) {
            for (const auto& entry : data.active_commitments) hashes.emplace_back(SerializeHash(entry.commitment));
        }
        std::sort(hashes.begin(), hashes.end());
        const uint256 quorum_root{ComputeMerkleRoot(hashes, &mutated)};
        if (mutated || quorum_root != cbtx.merkleRootQuorums) {
            error = "evo snapshot quorum merkle root mismatch";
            return false;
        }
    }
    if (cbtx.nVersion >= CCbTx::Version::CLSIG_AND_BALANCE && snapshot.credit_pool.locked != cbtx.creditPoolBalance) {
        error = "evo snapshot credit pool balance mismatch";
        return false;
    }
    return true;
}

} // namespace evo
