// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <evo/netinfo.h>
#include <evo/types.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <tinyformat.h>
#include <univalue.h>
#include <util/chaintype.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace {

void initialize_netinfo_dash() { SelectParams(ChainType::REGTEST); }

constexpr std::array<NetInfoPurpose, 3> ALL_PURPOSES{
    NetInfoPurpose::CORE_P2P,
    NetInfoPurpose::PLATFORM_P2P,
    NetInfoPurpose::PLATFORM_HTTPS,
};

} // namespace

FUZZ_TARGET(dash_netinfo_validate, .init = initialize_netinfo_dash)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    // 1. Direct DomainPort validation on arbitrary strings and ports
    {
        DomainPort dp;
        const std::string domain_str = fuzzed_data_provider.ConsumeRandomLengthString(300);
        const uint16_t port = fuzzed_data_provider.ConsumeIntegral<uint16_t>();
        const DomainPort::Status st = dp.Set(domain_str, port);
        (void)DomainPort::StatusToString(st);
        (void)dp.Validate();
        (void)dp.IsValid();
    }

    // 2. Stateful MnNetInfo vs ExtNetInfo operations + serialization roundtrip
    const uint16_t version = fuzzed_data_provider.ConsumeBool()
                                 ? static_cast<uint16_t>(ProTxVersion::ExtAddr)
                                 : fuzzed_data_provider.ConsumeIntegralInRange<uint16_t>(1, 5);
    auto net_info = NetInfoInterface::MakeNetInfo(version);
    if (!net_info) {
        return;
    }

    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 20)
    {
        const NetInfoPurpose purpose = fuzzed_data_provider.PickValueInArray(ALL_PURPOSES);
        switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 4)) {
        case 0: {
            const std::string input = fuzzed_data_provider.ConsumeRandomLengthString(300);
            const NetInfoStatus st = net_info->AddEntry(purpose, input);
            (void)NISToString(st);
            break;
        }
        case 1: {
            // Structured IPv4:port / IPv6:port / domain:port candidates
            const uint8_t a = fuzzed_data_provider.ConsumeIntegral<uint8_t>();
            const uint8_t b = fuzzed_data_provider.ConsumeIntegral<uint8_t>();
            const uint8_t c = fuzzed_data_provider.ConsumeIntegral<uint8_t>();
            const uint8_t d = fuzzed_data_provider.ConsumeIntegral<uint8_t>();
            const uint16_t port = fuzzed_data_provider.ConsumeIntegral<uint16_t>();
            const std::string addr = strprintf("%u.%u.%u.%u:%u", a, b, c, d, port);
            (void)net_info->AddEntry(purpose, addr);
            break;
        }
        case 2: {
            const NetInfoStatus st = net_info->Validate();
            (void)NISToString(st);
            (void)net_info->IsEmpty();
            (void)net_info->GetPrimary();
            (void)net_info->GetEntries();
            break;
        }
        case 3: {
            (void)net_info->ToJson();
            (void)net_info->ToString();
            break;
        }
        case 4: {
            if (fuzzed_data_provider.ConsumeBool()) {
                net_info->Clear();
                assert(net_info->IsEmpty());
            } else {
                // Serialize and deserialize back via concrete type
                DataStream ds{};
                if (const auto* ext = dynamic_cast<const ExtNetInfo*>(net_info.get())) {
                    ds << *ext;
                    ExtNetInfo decoded;
                    ds >> decoded;
                    assert(decoded == *ext);
                } else if (const auto* mn = dynamic_cast<const MnNetInfo*>(net_info.get())) {
                    ds << *mn;
                    MnNetInfo decoded;
                    ds >> decoded;
                    assert(decoded == *mn);
                }
            }
            break;
        }
        }
    }
}
