// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/netinfo.h>
#include <evo/types.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <pubkey.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util_dash.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <univalue.h>

#include <cassert>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <stddef.h>
#include <string>
#include <vector>

namespace {

const TestingSetup* g_setup;

bool DiffHasRequiredPointers(const CDeterministicMNListDiff& diff)
{
    for (const auto& dmn : diff.addedMNs) {
        if (!dmn || !dmn->pdmnState || !dmn->pdmnState->netInfo) {
            return false;
        }
    }
    return true;
}

struct SyntheticBlockIndex {
    CBlockIndex m_index{};
    uint256 m_hash;

    SyntheticBlockIndex(const int height, const uint256& hash) :
        m_hash(hash)
    {
        m_index.nHeight = height;
        m_index.phashBlock = &m_hash;
    }
};

void initialize_deterministic_mn_list_diff()
{
    static const auto testing_setup = MakeNoLogFileContext<const TestingSetup>(ChainType::REGTEST);
    g_setup = testing_setup.get();
}

} // namespace

FUZZ_TARGET(deterministic_mn_list_diff, .init = initialize_deterministic_mn_list_diff)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    const int source_height = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 10000);
    const uint256 source_hash = ConsumeUInt256(fuzzed_data_provider);
    CDeterministicMNList list_from(source_hash, source_height, 0);

    uint64_t next_internal_id = 1;
    uint64_t next_unique_tag = 1;
    const size_t initial_mn_count = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 8);
    for (size_t i = 0; i < initial_mn_count; ++i) {
        const MnType mn_type = fuzzed_data_provider.ConsumeBool() ? MnType::Evo : MnType::Regular;
        list_from.AddMN(MakeMasternode(next_internal_id++, next_unique_tag++, source_height, mn_type),
                        /*fBumpTotalCount=*/true);
    }

    CDeterministicMNList list_to(list_from);
    const size_t operation_count = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 24);
    for (size_t i = 0; i < operation_count; ++i) {
        const uint8_t op = fuzzed_data_provider.ConsumeIntegralInRange<uint8_t>(0, 2);
        if (op == 0) {
            const MnType mn_type = fuzzed_data_provider.ConsumeBool() ? MnType::Evo : MnType::Regular;
            list_to.AddMN(MakeMasternode(next_internal_id++, next_unique_tag++, source_height, mn_type),
                          /*fBumpTotalCount=*/true);
            continue;
        }

        const auto hashes = GetProTxHashes(list_to);
        if (hashes.empty()) continue;
        const auto index = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, hashes.size() - 1);

        if (op == 1) {
            list_to.RemoveMN(hashes[index]);
            continue;
        }

        const auto old_mn = list_to.GetMN(hashes[index]);
        if (!old_mn) continue;
        auto new_state = std::make_shared<CDeterministicMNState>(*old_mn->pdmnState);
        switch (fuzzed_data_provider.ConsumeIntegralInRange<uint8_t>(0, 11)) {
        case 0:
            new_state->nPoSePenalty = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 1000);
            break;
        case 1:
            new_state->nConsecutivePayments = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 1000);
            break;
        case 2:
            new_state->nLastPaidHeight = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 100000);
            break;
        case 3:
            new_state->confirmedHash = HashFromTag(next_unique_tag++ ^ 0x33333333ULL);
            break;
        case 4: {
            const CBLSSecretKey sk = MakeDeterministicBLSSecretKey(next_unique_tag++ ^ 0x04040404ULL);
            new_state->nVersion = ProTxVersion::BasicBLS;
            new_state->pubKeyOperator.Set(sk.GetPublicKey());
            break;
        }
        case 5:
            new_state->keyIDVoting = CKeyID(Uint160FromTag(next_unique_tag++ ^ 0x55555555ULL));
            break;
        case 6:
            new_state->BanIfNotBanned(fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 100000));
            break;
        case 7:
            new_state->Revive(fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 100000));
            break;
        case 8:
            new_state->nRevocationReason = fuzzed_data_provider.ConsumeIntegralInRange<uint16_t>(0, 5);
            break;
        case 9:
            if (old_mn->nType == MnType::Evo) {
                new_state->platformNodeID = Uint160FromTag(next_unique_tag++ ^ 0x77777777ULL);
                new_state->platformP2PPort = fuzzed_data_provider.ConsumeIntegralInRange<uint16_t>(1024, 65000);
                new_state->platformHTTPPort = fuzzed_data_provider.ConsumeIntegralInRange<uint16_t>(1024, 65000);
            }
            break;
        case 10: {
            const auto updated_net = NetInfoInterface::MakeNetInfo(new_state->nVersion);
            if (updated_net && updated_net->AddEntry(NetInfoPurpose::CORE_P2P, AddressFromTag(next_unique_tag++)) ==
                                   NetInfoStatus::Success) {
                new_state->netInfo = updated_net;
            }
            break;
        }
        case 11:
            new_state->nRegisteredHeight = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 10000);
            break;
        }
        list_to.UpdateMN(*old_mn, new_state);
    }

    const int target_height = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 100000);
    const uint256 target_hash = ConsumeUInt256(fuzzed_data_provider);
    list_to.SetHeight(target_height);
    list_to.SetBlockHash(target_hash);

    // 1. BuildDiff -> Serialize -> Deserialize -> ApplyDiff roundtrip
    const CDeterministicMNListDiff diff = list_from.BuildDiff(list_to);
    DataStream ds{};
    ds << diff;
    CDeterministicMNListDiff decoded_diff;
    ds >> decoded_diff;

    SyntheticBlockIndex target_block(target_height, target_hash);
    CDeterministicMNList applied = list_from;
    applied.ApplyDiff(&target_block.m_index, decoded_diff);
    assert(applied.GetAllMNsCount() == list_to.GetAllMNsCount());
    const auto applied_counts = applied.GetCounts();
    const auto target_counts = list_to.GetCounts();
    assert(applied_counts.m_valid_mn == target_counts.m_valid_mn);
    assert(applied_counts.m_valid_evo == target_counts.m_valid_evo);
    assert(applied.GetBlockHash() == target_hash);
    assert(applied.GetHeight() == target_height);
    list_to.ForEachMN(/*onlyValid=*/false, [&](const auto& expected) {
        const auto actual = applied.GetMN(expected.proTxHash);
        assert(actual != nullptr);
        assert(::SerializeHash(*actual->pdmnState) == ::SerializeHash(*expected.pdmnState));
    });

    // 2. Also exercise PoSe scoring, payment queries, lookups, renumbering, and JSON serialization
    (void)applied.GetMNPayee(&target_block.m_index, Params().GetConsensus());
    (void)applied.GetProjectedMNPayees(&target_block.m_index, Params().GetConsensus(), 4);
    (void)applied.CalcMaxPoSePenalty();
    (void)applied.CalcPenalty(66);
    (void)applied.GetConsecutivelyPaidMNs();
    const auto applied_hashes = GetProTxHashes(applied);
    if (!applied_hashes.empty()) {
        const auto dmn0 = applied.GetMN(applied_hashes[0]);
        if (dmn0) {
            (void)applied.GetMNByOperatorKey(dmn0->pdmnState->pubKeyOperator.Get());
            (void)applied.GetMNByCollateral(dmn0->collateralOutpoint);
            (void)applied.GetValidMNByCollateral(dmn0->collateralOutpoint);
            (void)applied.IsCollateralAlias(dmn0->collateralOutpoint);
            (void)applied.IsMNValid(dmn0->proTxHash);
            (void)applied.IsMNPoSeBanned(dmn0->proTxHash);
            (void)dmn0->ToJson(Coin{});
            (void)dmn0->ToString();
            applied.PoSePunish(dmn0->proTxHash, applied.CalcPenalty(34), /*debugLogs=*/false);
            applied.DecreaseScores();
        }
    }
    CDeterministicMNList snap_applied = list_from;
    snap_applied.ApplyDiffForSnapshot(target_hash, target_height, list_to.GetTotalRegisteredCount(), decoded_diff);
    assert(snap_applied.GetAllMNsCount() == list_to.GetAllMNsCount());
    assert(snap_applied.GetBlockHash() == target_hash);
    assert(snap_applied.GetHeight() == target_height);
    assert(snap_applied.GetTotalRegisteredCount() == list_to.GetTotalRegisteredCount());
    list_to.ForEachMN(/*onlyValid=*/false, [&](const auto& expected) {
        const auto actual = snap_applied.GetMN(expected.proTxHash);
        assert(actual != nullptr);
        assert(::SerializeHash(*actual->pdmnState) == ::SerializeHash(*expected.pdmnState));
    });

    // 3. Untrusted raw diff deserialization + ApplyDiff error paths
    if (fuzzed_data_provider.remaining_bytes() > 0) {
        DataStream raw_ds{fuzzed_data_provider.ConsumeRemainingBytes<uint8_t>()};
        try {
            CDeterministicMNListDiff raw_diff;
            raw_ds >> raw_diff;
            if (DiffHasRequiredPointers(raw_diff)) {
                CDeterministicMNList raw_applied = list_from;
                raw_applied.ApplyDiff(&target_block.m_index, raw_diff);
            }
        } catch (const std::exception&) {
        }
    }
}
