// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <evo/cbtx.h>
#include <evo/creditpool.h>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/simplifiedmns.h>
#include <evo/snapshot.h>
#include <evo/specialtx.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <llmq/params.h>
#include <llmq/snapshot.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util_dash.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/ranges_set.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

void initialize_evo_snapshot() { SelectParams(ChainType::REGTEST); }

struct SnapshotSyntheticBlockIndex {
    uint256 m_hash;
    CBlockIndex m_index;
    SnapshotSyntheticBlockIndex(int height, const uint256& hash) :
        m_hash(hash)
    {
        m_index.nHeight = height;
        m_index.phashBlock = &m_hash;
    }
};

llmq::CFinalCommitment MakeSnapshotCommitment(const Consensus::LLMQParams& params, const uint64_t tag, const bool basic_bls)
{
    llmq::CFinalCommitment qc(params, HashFromTag(tag));
    qc.nVersion = basic_bls ? (params.useRotation ? llmq::CFinalCommitment::BASIC_BLS_INDEXED_QUORUM_VERSION
                                                  : llmq::CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION)
                            : (params.useRotation ? llmq::CFinalCommitment::LEGACY_BLS_INDEXED_QUORUM_VERSION
                                                  : llmq::CFinalCommitment::LEGACY_BLS_NON_INDEXED_QUORUM_VERSION);
    qc.quorumIndex = 0;
    const size_t qsize = static_cast<size_t>(params.size);
    qc.signers.assign(qsize, true);
    qc.validMembers.assign(qsize, true);
    const CBLSSecretKey sk = MakeDeterministicBLSSecretKey(tag ^ 0x42424242ULL);
    qc.quorumPublicKey = sk.GetPublicKey();
    qc.quorumVvecHash = HashFromTag(tag ^ 0x51515151ULL);
    qc.quorumSig = sk.Sign(qc.quorumHash);
    qc.membersSig = sk.Sign(qc.quorumVvecHash);
    return qc;
}

} // namespace

FUZZ_TARGET(evo_snapshot_decode, .init = initialize_evo_snapshot)
{
    DataStream ds{buffer};
    evo::EvoSnapshot snap;
    try {
        ds >> snap;
    } catch (const std::exception&) {
        return;
    }

    // Decoded snapshot must satisfy canonical validation and roundtrip identically
    snap.Validate(/*require_canonical_order=*/true);
    const uint256 h1 = evo::GetEvoSnapshotHash(snap);

    DataStream reencoded{};
    reencoded << snap;
    evo::EvoSnapshot snap2;
    reencoded >> snap2;
    const uint256 h2 = evo::GetEvoSnapshotHash(snap2);
    assert(h1 == h2);

    // Exercise historical MN list reconstruction (bounded work)
    std::map<uint256, CDeterministicMNList> reconstructed;
    std::string err;
    (void)evo::ReconstructHistoricalMNLists(snap, reconstructed, err, /*max_records=*/10'000);

    // Exercise CbTx verification if base_coinbase has a CCbTx payload
    if (snap.base_coinbase) {
        if (const auto cbtx = GetTxPayload<CCbTx>(*snap.base_coinbase)) {
            (void)evo::VerifyEvoSnapshotCbTx(snap, *cbtx, err);
        }
        (void)evo::ComputeMerkleRootFromBranch(snap.base_coinbase->GetHash(), snap.base_coinbase_branch, 0);
    }

    for (const auto& params : Consensus::available_llmqs) {
        (void)evo::EvoSnapshotScanCoverage(snap, params);
    }
}

FUZZ_TARGET(evo_snapshot_structured, .init = initialize_evo_snapshot)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    const int base_height = fuzzed_data_provider.ConsumeIntegralInRange<int>(100, 10000);
    const uint256 base_hash = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 50));

    // 1. Build base and 1..2 historical MN lists with canonical IDs
    CDeterministicMNList raw_base(base_hash, base_height, 0);
    uint64_t next_id = 1;
    uint64_t next_tag = 1;
    const size_t base_mns = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 6);
    for (size_t i = 0; i < base_mns; ++i) {
        const MnType type = fuzzed_data_provider.ConsumeBool() ? MnType::Evo : MnType::Regular;
        raw_base.AddMN(MakeMasternode(next_id++, next_tag++, base_height - 50, type), /*fBumpTotalCount=*/true);
    }

    CDeterministicMNList raw_prev(raw_base);
    const int prev_height = base_height - 10;
    const uint256 prev_hash = HashFromTag(1000ULL + fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 50));
    raw_prev.SetHeight(prev_height);
    raw_prev.SetBlockHash(prev_hash);
    if (fuzzed_data_provider.ConsumeBool()) {
        raw_prev.AddMN(MakeMasternode(next_id++, next_tag++, prev_height - 5, MnType::Regular), /*fBumpTotalCount=*/true);
    } else {
        const auto hashes = GetProTxHashes(raw_prev);
        if (!hashes.empty()) {
            raw_prev.RemoveMN(hashes[0]);
        }
    }

    const auto id_map = evo::CanonicalMNIds({&raw_base, &raw_prev});
    const uint32_t total_reg = static_cast<uint32_t>(id_map.size());
    const auto renum_fn = [&](const CDeterministicMN& dmn) { return id_map.at(dmn.proTxHash); };
    const CDeterministicMNList canon_base = raw_base.Renumbered(renum_fn, total_reg);
    const CDeterministicMNList canon_prev = raw_prev.Renumbered(renum_fn, total_reg);

    // 2. Build valid EvoSnapshot
    evo::EvoSnapshot snap;
    snap.version = evo::EVO_SNAPSHOT_VERSION;
    snap.base_block_hash = base_hash;
    snap.mn_list = canon_base;

    // Add optional quorum snapshot data + modifier (always accompanied by the historical diff for prev_hash)
    const bool add_quorum = fuzzed_data_provider.ConsumeBool();
    const bool add_hdiff = add_quorum || fuzzed_data_provider.ConsumeBool();
    if (add_hdiff) {
        evo::HistoricalMNListDiff hdiff;
        hdiff.previous_block_hash = base_hash;
        hdiff.block_hash = prev_hash;
        hdiff.height = prev_height;
        hdiff.total_registered_count = total_reg;
        hdiff.canonical_list_hash = evo::CanonicalMNListHash(canon_prev);
        hdiff.diff = canon_base.BuildDiff(canon_prev);
        snap.historical_mn_list_diffs.push_back(std::move(hdiff));
    }

    if (add_quorum) {
        const auto& qparams = Consensus::available_llmqs[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(
            0, Consensus::available_llmqs.size() - 1)];
        evo::QuorumSnapshotData qdata;
        qdata.llmq_type = qparams.type;
        qdata.rotation_enabled = qparams.useRotation && fuzzed_data_provider.ConsumeBool();
        evo::MinedQuorumCommitment mc;
        mc.quorum_base_block_hash = HashFromTag(2001ULL);
        mc.work_block_hash = prev_hash;
        mc.commitment = MakeSnapshotCommitment(qparams, 2001ULL, qdata.rotation_enabled);
        mc.mined_block_hash = base_hash;
        qdata.active_commitments.push_back(std::move(mc));
        if (qdata.rotation_enabled) {
            evo::QuorumSnapshotEntry rse;
            rse.cycle_base_block_hash = HashFromTag(2002ULL);
            rse.work_block_hash = prev_hash;
            rse.snapshot.activeQuorumMembers.assign(std::max<size_t>(1, canon_prev.GetAllMNsCount()), true);
            rse.snapshot.mnSkipListMode = SnapshotSkipMode::MODE_NO_SKIPPING;
            qdata.rotation_snapshots.push_back(std::move(rse));
        }
        snap.quorums.push_back(std::move(qdata));

        evo::QuorumModifier mod;
        mod.llmq_type = qparams.type;
        mod.work_block_hash = prev_hash;
        mod.modifier = HashFromTag(2003ULL);
        snap.quorum_modifiers.push_back(std::move(mod));
    }

    // Credit pool + credit history (ensure history unlocked sum matches latelyUnlocked for a valid baseline)
    snap.credit_pool.locked = fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(0, 10000 * COIN);
    snap.credit_pool.currentLimit = fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(0, snap.credit_pool.locked);
    snap.credit_pool.latelyUnlocked = fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(0, snap.credit_pool.currentLimit);
    if (fuzzed_data_provider.ConsumeBool()) {
        (void)snap.credit_pool.indexes.Add(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(0, 100));
    }
    if (snap.credit_pool.latelyUnlocked > 0 || fuzzed_data_provider.ConsumeBool()) {
        CreditHistoryEntry che;
        che.credit_pool = snap.credit_pool.locked;
        che.unlocked = snap.credit_pool.latelyUnlocked;
        snap.credit_history.push_back(che);
    }

    // MNHF signals
    if (fuzzed_data_provider.ConsumeBool()) {
        snap.mnhf_signals.emplace(fuzzed_data_provider.ConsumeIntegralInRange<uint8_t>(0, 28), base_height - 20);
    }

    // Base coinbase matching MN list, quorum, and credit pool commitments (required when MN/quorum state is non-empty)
    SnapshotSyntheticBlockIndex base_block(base_height, base_hash);
    if (canon_base.GetAllMNsCount() > 0 || !snap.quorums.empty() || fuzzed_data_provider.ConsumeBool()) {
        CMutableTransaction cb;
        cb.nVersion = 3;
        cb.nType = TRANSACTION_COINBASE;
        cb.vin.resize(1);
        cb.vin[0].scriptSig = CScript() << base_height;
        cb.vout.emplace_back(500 * COIN, CScript() << OP_TRUE);
        CCbTx cbtx;
        cbtx.nVersion = CCbTx::Version::CLSIG_AND_BALANCE;
        cbtx.nHeight = base_height;
        cbtx.merkleRootMNList = canon_base.to_sml()->CalcMerkleRoot();
        std::vector<uint256> q_hashes;
        for (const auto& qdata : snap.quorums) {
            for (const auto& entry : qdata.active_commitments) {
                q_hashes.emplace_back(SerializeHash(entry.commitment));
            }
        }
        std::sort(q_hashes.begin(), q_hashes.end());
        cbtx.merkleRootQuorums = ComputeMerkleRoot(q_hashes);
        cbtx.creditPoolBalance = snap.credit_pool.locked;
        SetTxPayload(cb, cbtx);
        snap.base_coinbase = MakeTransactionRef(std::move(cb));
        base_block.m_index.hashMerkleRoot = snap.base_coinbase->GetHash();
    }

    // 3. Serialize -> Deserialize into a reused non-empty EvoSnapshot -> Verify
    try {
        snap.Validate(/*require_canonical_order=*/true);
    } catch (const std::exception&) {
        return;
    }

    // Once snap.Validate() succeeded, roundtrip serialization, in-place reuse, historical
    // reconstruction, and base-block verification must all succeed without throwing.
    DataStream ds{};
    ds << snap;
    const uint256 orig_hash = evo::GetEvoSnapshotHash(snap);

    evo::EvoSnapshot reused = snap;
    ds >> reused;
    assert(evo::GetEvoSnapshotHash(reused) == orig_hash);

    std::map<uint256, CDeterministicMNList> lists;
    std::string err;
    const bool ok_rec = evo::ReconstructHistoricalMNLists(reused, lists, err);
    assert(ok_rec);
    assert(lists.size() == reused.historical_mn_list_diffs.size());
    if (!reused.historical_mn_list_diffs.empty()) {
        assert(lists.count(prev_hash) == 1);
        assert(evo::CanonicalMNListHash(lists.at(prev_hash)) == evo::CanonicalMNListHash(canon_prev));
    }
    if (reused.base_coinbase) {
        assert(evo::VerifyEvoSnapshotBaseBlock(reused, base_block.m_index, err));
    }

    // 4. Targeted mutations on serialized bytes and object fields
    evo::EvoSnapshot mutated = snap;
    bool expect_invalid{false};
    const int mut_kind = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 8);
    switch (mut_kind) {
    case 0:
        mutated.version = fuzzed_data_provider.ConsumeIntegral<uint16_t>();
        expect_invalid = mutated.version != evo::EVO_SNAPSHOT_VERSION;
        break;
    case 1:
        mutated.base_block_hash = HashFromTag(99999ULL);
        expect_invalid = (mutated.base_block_hash != base_hash) &&
                         (!mutated.historical_mn_list_diffs.empty() || mutated.base_coinbase != nullptr);
        break;
    case 2:
        if (!mutated.historical_mn_list_diffs.empty()) {
            mutated.historical_mn_list_diffs[0].canonical_list_hash = HashFromTag(88888ULL);
            expect_invalid = true;
        }
        break;
    case 3:
        if (!mutated.historical_mn_list_diffs.empty()) {
            mutated.historical_mn_list_diffs[0].height = base_height + 5;
            expect_invalid = true;
        }
        break;
    case 4:
        mutated.credit_pool.locked = -1;
        expect_invalid = true;
        break;
    case 5:
        mutated.credit_pool.currentLimit = mutated.credit_pool.locked + 1;
        expect_invalid = true;
        break;
    case 6:
        if (!mutated.quorums.empty()) {
            mutated.quorums.push_back(mutated.quorums[0]); // duplicate quorum type
            expect_invalid = true;
        }
        break;
    case 7:
        if (!mutated.quorum_modifiers.empty()) {
            mutated.quorum_modifiers.push_back(mutated.quorum_modifiers[0]); // duplicate modifier
            expect_invalid = true;
        }
        break;
    case 8: {
        DataStream ds_mut{};
        ds_mut << mutated;
        auto bytes = std::vector<uint8_t>(ds_mut.size());
        if (!bytes.empty()) {
            std::memcpy(bytes.data(), ds_mut.data(), bytes.size());
            const size_t pos = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, bytes.size() - 1);
            bytes[pos] ^= fuzzed_data_provider.ConsumeIntegralInRange<uint8_t>(1, 255);
            DataStream ds_bad{bytes};
            evo::EvoSnapshot bad_snap;
            try {
                ds_bad >> bad_snap;
            } catch (const std::exception&) {
            }
        }
        return;
    }
    }
    bool rejected{false};
    try {
        mutated.Validate(/*require_canonical_order=*/fuzzed_data_provider.ConsumeBool());
        std::map<uint256, CDeterministicMNList> mut_lists;
        std::string mut_err;
        if (!evo::ReconstructHistoricalMNLists(mutated, mut_lists, mut_err, /*max_records=*/10'000)) {
            rejected = true;
        }
        if (mutated.base_coinbase && !evo::VerifyEvoSnapshotBaseBlock(mutated, base_block.m_index, mut_err)) {
            rejected = true;
        }
    } catch (const std::exception&) {
        rejected = true;
    }
    if (expect_invalid) {
        assert(rejected);
    }
}
