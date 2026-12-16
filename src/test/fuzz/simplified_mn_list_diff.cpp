// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/simplifiedmns.h>
#include <evo/smldiff.h>
#include <gsl/pointers.h>
#include <node/protocol_version.h>
#include <protocol_ser_params.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util_dash.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <ios>
#include <map>
#include <memory>
#include <utility>
#include <vector>

namespace {

const TestingSetup* g_setup;

void initialize_simplified_mn_list_diff()
{
    static const auto testing_setup = MakeNoLogFileContext<const TestingSetup>(ChainType::REGTEST);
    g_setup = testing_setup.get();
}

} // namespace

FUZZ_TARGET(simplified_mn_list_diff, .init = initialize_simplified_mn_list_diff)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    const int base_height = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 10000);
    const uint256 base_hash = HashFromTag(fuzzed_data_provider.ConsumeIntegralInRange<uint64_t>(1, 100));
    CDeterministicMNList dmn_base(base_hash, base_height, 0);

    uint64_t next_id = 1;
    uint64_t next_tag = 1;
    const size_t init_count = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 8);
    for (size_t i = 0; i < init_count; ++i) {
        const MnType mn_type = fuzzed_data_provider.ConsumeBool() ? MnType::Evo : MnType::Regular;
        dmn_base.AddMN(MakeMasternode(next_id++, next_tag++, base_height, mn_type), /*fBumpTotalCount=*/true);
    }

    const auto sml_base = dmn_base.to_sml();
    const uint256 base_merkle = sml_base->CalcMerkleRoot();
    assert(sml_base->mnList.size() == dmn_base.GetAllMNsCount());

    // Build a mutated target DMN list and convert to CSimplifiedMNListDiff
    CDeterministicMNList dmn_target(dmn_base);
    const size_t ops = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 12);
    for (size_t i = 0; i < ops; ++i) {
        const auto op = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 2);
        if (op == 0) {
            const MnType mn_type = fuzzed_data_provider.ConsumeBool() ? MnType::Evo : MnType::Regular;
            dmn_target.AddMN(MakeMasternode(next_id++, next_tag++, base_height + 1, mn_type), /*fBumpTotalCount=*/true);
        } else {
            const auto hashes = GetProTxHashes(dmn_target);
            if (hashes.empty()) continue;
            const uint256 h = hashes[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, hashes.size() - 1)];
            if (op == 1) {
                dmn_target.RemoveMN(h);
            } else if (const auto mn = dmn_target.GetMN(h)) {
                auto st = std::make_shared<CDeterministicMNState>(*mn->pdmnState);
                if (fuzzed_data_provider.ConsumeBool()) {
                    st->BanIfNotBanned(base_height + 1);
                } else {
                    st->Revive(base_height + 1);
                }
                dmn_target.UpdateMN(*mn, st);
            }
        }
    }

    const auto sml_target = dmn_target.to_sml();
    const uint256 target_merkle = sml_target->CalcMerkleRoot();
    (void)base_merkle;
    (void)target_merkle;

    // Build CSimplifiedMNListDiff from base -> target via production BuildSimplifiedDiff
    const bool extended = fuzzed_data_provider.ConsumeBool();
    CSimplifiedMNListDiff sml_diff = BuildSimplifiedDiff(dmn_base, dmn_target, extended);
    sml_diff.baseBlockHash = base_hash;
    sml_diff.blockHash = HashFromTag(999ULL);
    sml_diff.nVersion = fuzzed_data_provider.ConsumeIntegralInRange<uint16_t>(1, 2);

    constexpr std::array<int, 5> PROTO_VERSIONS{
        DMN_TYPE_PROTO_VERSION, BLS_SCHEME_PROTO_VERSION, MNLISTDIFF_VERSION_ORDER, MNLISTDIFF_CHAINLOCKS_PROTO_VERSION,
        PROTOCOL_VERSION,
    };
    const int proto_ver = fuzzed_data_provider.PickValueInArray(PROTO_VERSIONS);
    const ProtocolSerParams ser_params = ProtocolSerParams::Network(proto_ver);
    DataStream ds{};
    ds << ser_params(sml_diff);
    const std::vector<std::byte> encoded(ds.begin(), ds.end());
    CSimplifiedMNListDiff decoded;
    try {
        ds >> ser_params(decoded);
        if (proto_ver == PROTOCOL_VERSION) {
            DataStream ds2{};
            ds2 << ser_params(decoded);
            assert(MakeByteSpan(encoded) == MakeByteSpan(ds2));
            // Applying decoded deletions and updates to sml_base must reproduce target_merkle
            std::map<uint256, CSimplifiedMNListEntry> entries;
            for (const auto& e : sml_base->mnList) {
                entries.emplace(e->proRegTxHash, *e);
            }
            for (const auto& del : decoded.deletedMNs) {
                entries.erase(del);
            }
            for (const auto& up : decoded.mnList) {
                entries.insert_or_assign(up.proRegTxHash, up);
            }
            std::vector<std::unique_ptr<CSimplifiedMNListEntry>> merged_entries;
            merged_entries.reserve(entries.size());
            for (const auto& [_, entry] : entries) {
                merged_entries.push_back(std::make_unique<CSimplifiedMNListEntry>(entry));
            }
            const CSimplifiedMNList reconstructed(std::move(merged_entries));
            assert(reconstructed.CalcMerkleRoot() == target_merkle);
        }
        (void)decoded.ToJson(/*extended=*/extended);
    } catch (const std::ios_base::failure&) {
        assert(proto_ver != PROTOCOL_VERSION);
    }
}
