// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <blockencodings.h>
#include <chain.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <net.h>
#include <net_processing.h>
#include <node/protocol_version.h>
#include <pqsig/pqscript.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <streams.h>
#include <sync.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util/net.h>
#include <test/util/mining.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <txmempool.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <validation.h>
#include <validationinterface.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <ios>
#include <string>
#include <vector>

// The messages that the handling of witnesses touches, given to a node on whose chain
// post-quantum outputs are active, by a peer from before witnesses or from after them. Beside
// messages of any bytes the peer sends what a fuzzer does not find by itself: a valid spend
// of a post-quantum coin (whole, without its witnesses, or with a byte changed), and requests
// for it and for a block that holds such a spend, by every type there is.

namespace {
const TestingSetup* g_setup;
pqsig::LeafSpend g_leaf;
std::vector<COutPoint> g_coins;
CAmount g_coin_value;
uint256 g_witness_block;

constexpr std::array MESSAGE_TYPES{
    NetMsgType::TX, NetMsgType::BLOCK, NetMsgType::CMPCTBLOCK, NetMsgType::BLOCKTXN,
    NetMsgType::GETDATA, NetMsgType::GETBLOCKTXN, NetMsgType::INV, NetMsgType::NOTFOUND,
    NetMsgType::MEMPOOL, NetMsgType::HEADERS, NetMsgType::FILTERLOAD, NetMsgType::SENDCMPCT};
constexpr std::array<uint32_t, 10> REQUEST_TYPES{
    MSG_TX, MSG_WITNESS_TX, MSG_DSTX, MSG_DSTX | MSG_WITNESS_FLAG, MSG_BLOCK, MSG_WITNESS_BLOCK,
    MSG_CMPCT_BLOCK, MSG_CMPCT_BLOCK | MSG_WITNESS_FLAG, MSG_FILTERED_BLOCK, MSG_FILTERED_BLOCK | MSG_WITNESS_FLAG};

CMutableTransaction SpendOf(size_t coin, uint8_t less)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(g_coins.at(coin));
    tx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(g_leaf.script.begin(), g_leaf.script.end()), g_leaf.control};
    tx.vin[0].scriptSig = WitnessCommitmentScript(tx.vin[0].scriptWitness);
    tx.vout.emplace_back(g_coin_value - 100000 - less, GetScriptForDestination(PKHash{uint160{}}));
    return tx;
}

template <typename T>
std::vector<unsigned char> Bytes(const T& obj)
{
    DataStream stream{};
    stream << obj;
    return {UCharCast(stream.data()), UCharCast(stream.data()) + stream.size()};
}

void initialize_process_message_witness()
{
    static const auto testing_setup = MakeNoLogFileContext<const TestingSetup>(
        /*chain_type=*/ChainType::REGTEST,
        /*extra_args=*/{"-txreconciliation", "-vbparams=pqai2:0:9999999999:0:10:8:8:5:0"});
    g_setup = testing_setup.get();
    const node::NodeContext& node{g_setup->m_node};
    ChainstateManager& chainman{*Assert(node.chainman)};

    const auto tree{*Assert(pqsig::BuildScriptTree({CScript{} << OP_TRUE}))};
    g_leaf = tree.leaves.at(0);
    const CScript to_anyone{CScript{} << OP_TRUE};
    // Blocks whose miners signal, until post-quantum outputs are active
    for (int i = 0; i < 40; ++i) MineBlock(node, to_anyone);
    Assert(WITH_LOCK(::cs_main, return GetWitnessRule(chainman.ActiveChain().Tip(), chainman)) == WitnessRule::ACTIVE);
    // Coins at an output that anyone can spend with a witness, and the blocks that let them be spent
    for (int i = 0; i < 16; ++i) g_coins.push_back(MineBlock(node, pqsig::ScriptForMerkleRoot(tree.root)));
    for (int i = 0; i < COINBASE_MATURITY; ++i) MineBlock(node, to_anyone);
    g_coin_value = WITH_LOCK(::cs_main, return chainman.ActiveChainstate().CoinsTip().AccessCoin(g_coins.at(0)).out.nValue);
    Assert(g_coin_value > 200000);
    // A block with a spend of the first of them
    const auto result{WITH_LOCK(::cs_main, return chainman.ProcessTransaction(MakeTransactionRef(SpendOf(0, 0))))};
    Assert(result.m_result_type == MempoolAcceptResult::ResultType::VALID);
    MineBlock(node, to_anyone);
    {
        LOCK(::cs_main);
        g_witness_block = chainman.ActiveChain().Tip()->GetBlockHash();
        CBlock stored;
        Assert(chainman.m_blockman.ReadBlockFromDisk(stored, *chainman.ActiveChain().Tip()));
        Assert(stored.vtx.size() == 2 && stored.vtx[1]->HasWitness());
    }
    SyncWithValidationInterfaceQueue();
}
} // namespace

FUZZ_TARGET(process_message_witness, .init = initialize_process_message_witness)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    ConnmanTestMsg& connman = *static_cast<ConnmanTestMsg*>(g_setup->m_node.connman.get());
    auto& chainman = static_cast<TestChainstateManager&>(*g_setup->m_node.chainman);
    SetMockTime(1610000000);
    chainman.ResetIbd();

    LOCK(NetEventsInterface::g_msgproc_mutex);

    CNode& p2p_node = *ConsumeNodeAsUniquePtr(fuzzed_data_provider).release();
    connman.AddTestNode(p2p_node);
    const bool takes_witnesses{fuzzed_data_provider.ConsumeBool()};
    connman.Handshake(p2p_node,
                      /*successfully_connected=*/true,
                      /*remote_services=*/ServiceFlags(NODE_NETWORK | NODE_BLOOM),
                      /*local_services=*/ServiceFlags(NODE_NETWORK | NODE_BLOOM),
                      /*version=*/takes_witnesses ? PROTOCOL_VERSION : WITNESS_VERSION - 1,
                      /*relay_txs=*/true);

    uint256 last_txid;
    LIMITED_WHILE(fuzzed_data_provider.ConsumeBool(), 12)
    {
        CSerializedNetMsg net_msg;
        CallOneOf(
            fuzzed_data_provider,
            [&] {
                net_msg.m_type = PickValue(fuzzed_data_provider, MESSAGE_TYPES);
                net_msg.data = ConsumeRandomLengthByteVector(fuzzed_data_provider, 16384);
            },
            [&] {
                const CMutableTransaction tx{SpendOf(fuzzed_data_provider.ConsumeIntegralInRange<size_t>(1, g_coins.size() - 1),
                                                     fuzzed_data_provider.ConsumeIntegral<uint8_t>())};
                last_txid = tx.GetHash();
                net_msg.m_type = NetMsgType::TX;
                net_msg.data = fuzzed_data_provider.ConsumeBool() ? Bytes(TX_WITH_WITNESS(tx)) : Bytes(TX_NO_WITNESS(tx));
                if (fuzzed_data_provider.ConsumeBool()) {
                    net_msg.data[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, net_msg.data.size() - 1)] ^= fuzzed_data_provider.ConsumeIntegral<uint8_t>();
                }
            },
            [&] {
                std::vector<CInv> invs;
                LIMITED_WHILE(fuzzed_data_provider.ConsumeBool(), 4)
                {
                    invs.emplace_back(PickValue(fuzzed_data_provider, REQUEST_TYPES), fuzzed_data_provider.ConsumeBool() ? last_txid : g_witness_block);
                }
                net_msg.m_type = fuzzed_data_provider.ConsumeBool() ? NetMsgType::GETDATA : NetMsgType::INV;
                net_msg.data = Bytes(invs);
            },
            [&] {
                BlockTransactionsRequest request;
                request.blockhash = g_witness_block;
                for (uint16_t index = 0; index < 4; ++index) {
                    if (fuzzed_data_provider.ConsumeBool()) request.indexes.push_back(index);
                }
                net_msg.m_type = NetMsgType::GETBLOCKTXN;
                net_msg.data = Bytes(request);
            },
            [&] {
                net_msg.m_type = NetMsgType::MEMPOOL;
            });

        connman.FlushSendBuffer(p2p_node);
        (void)connman.ReceiveMsgFrom(p2p_node, std::move(net_msg));

        bool more_work{true};
        while (more_work) {
            p2p_node.fPauseSend = false;
            try {
                more_work = connman.ProcessMessagesOnce(p2p_node);
            } catch (const std::ios_base::failure&) {
            }
            g_setup->m_node.peerman->SendMessages(&p2p_node);
        }
        SetMockTime(GetMockTime() + std::chrono::seconds{fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 120)});
    }
    SyncWithValidationInterfaceQueue();
    g_setup->m_node.connman->StopNodes();
    // The next input meets the pool as this one met it: a spend that stayed would refuse
    // every later spend of its coin
    CTxMemPool& pool{*Assert(g_setup->m_node.mempool)};
    for (const TxMempoolInfo& info : pool.infoAll()) {
        LOCK2(::cs_main, pool.cs);
        pool.removeRecursive(*info.tx, MemPoolRemovalReason::MANUAL);
    }
}
