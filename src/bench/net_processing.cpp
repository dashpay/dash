// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <bench/bench.h>
#include <net.h>
#include <net_processing.h>
#include <protocol.h>
#include <streams.h>
#include <sync.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <uint256.h>
#include <util/time.h>

#include <atomic>
#include <memory>
#include <stdint.h>
#include <string>
#include <vector>

using namespace std::literals;

static void InventoryBatch(benchmark::Bench& bench, uint32_t count)
{
    const auto setup = MakeNoLogFileContext<TestingSetup>(ChainType::REGTEST);
    auto& chainman = static_cast<TestChainstateManager&>(*setup->m_node.chainman);
    chainman.JumpOutOfIbd();
    auto& peerman = *setup->m_node.peerman;
    const auto& connman = *static_cast<ConnmanTestMsg*>(setup->m_node.connman.get());
    auto peer{MakeTestPeer(/*id=*/0)};
    peerman.InitializeNode(*peer, NODE_NETWORK);

    std::vector<CInv> invs;
    invs.reserve(count);
    for (uint32_t i = 1; i <= count; ++i) {
        invs.emplace_back(MSG_SPORK, ArithToUint256(arith_uint256{i}));
    }
    DataStream inventory{};
    inventory << invs;
    const std::atomic<bool> interrupt{false};
    SetMockTime(1'700'000'000s);
    const auto now{GetTime<std::chrono::microseconds>()};

    bench.batch(count).unit("inventory").run([&] {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        auto announcements = inventory;
        peerman.ProcessMessage(*peer, NetMsgType::INV, announcements, now, interrupt);
        peerman.SendMessages(peer.get());
        connman.FlushSendBuffer(*peer);
        auto notfound = inventory;
        peerman.ProcessMessage(*peer, NetMsgType::NOTFOUND, notfound, now, interrupt);
    });

    peerman.FinalizeNode(*peer);
    chainman.ResetIbd();
    SetMockTime(0s);
}

static void InventoryBatch100(benchmark::Bench& bench) { InventoryBatch(bench, 100); }

static void InventoryBatch50000(benchmark::Bench& bench) { InventoryBatch(bench, 50'000); }

BENCHMARK(InventoryBatch100, benchmark::PriorityLevel::HIGH);
BENCHMARK(InventoryBatch50000, benchmark::PriorityLevel::HIGH);
