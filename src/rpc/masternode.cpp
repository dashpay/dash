// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <active/context.h>
#include <active/dkgsession.h>
#include <active/masternode.h>
#include <evo/assetlocktx.h>
#include <evo/deterministicmns.h>
#include <evo/evochainstate.h>
#include <governance/superblock.h>
#include <llmq/blockprocessor.h>
#include <masternode/payments.h>
#include <rpc/json_help.h>

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <core_io.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <evo/types.h>
#include <key_io.h>
#include <logging.h>
#include <net.h>
#include <netaddress.h>
#include <netbase.h>
#include <node/blockstorage.h>
#include <node/context.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <script/script.h>
#include <span.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <undo.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/rpc/util.h>

#ifdef ENABLE_WALLET
#include <wallet/coinselection.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>
#endif // ENABLE_WALLET

#include <gsl/pointers.h>
#include <univalue.h>

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <stddef.h>
#include <stdint.h>
#include <vector>

using node::NodeContext;
#ifdef ENABLE_WALLET
using wallet::CCoinControl;
using wallet::CoinType;
using wallet::CWallet;
using wallet::GetWalletForJSONRPCRequest;
#endif // ENABLE_WALLET

static RPCHelpMan masternode_connect()
{
    return RPCHelpMan{"masternode connect",
        "Connect to given masternode\n",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The address of the masternode to connect"},
            {"v2transport", RPCArg::Type::BOOL, RPCArg::DefaultHint{"set by -v2transport"}, "Attempt to connect using BIP324 v2 transport protocol",
             RPCArgOptions{.skip_type_check = true}},
        },
        RPCResult{
            RPCResult::Type::STR, "status", "Returns 'successfully connected' if successful"
        },
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::string strAddress = request.params[0].get_str();

    std::optional<CService> addr{Lookup(strAddress, 0, false)};
    if (!addr.has_value()) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, strprintf("Incorrect masternode address %s", strAddress));
    }

    const NodeContext& node = EnsureAnyNodeContext(request.context);
    CConnman& connman = EnsureConnman(node);

    bool node_v2transport = connman.GetLocalServices() & NODE_P2P_V2;
    bool use_v2transport = request.params[1].isNull() ? node_v2transport : ParseBoolV(request.params[1], "v2transport");

    if (use_v2transport && !node_v2transport) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Error: Adding v2transport connections requires -v2transport init flag to be set.");
    }

    connman.OpenMasternodeConnection(CAddress(addr.value(), NODE_NETWORK), use_v2transport,
                                     CConnman::MasternodeProbeConn::IsNotConnection);
    if (!connman.IsConnected(CAddress(addr.value(), NODE_NETWORK), CConnman::AllNodes)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, strprintf("Couldn't connect to masternode %s", strAddress));
    }

    return "successfully connected";
},
    };
}

static RPCHelpMan masternode_count()
{
    return RPCHelpMan{"masternode count",
        "Get information about number of masternodes.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "total", "Total number of Masternodes"},
                {RPCResult::Type::NUM, "enabled", "Number of enabled Masternodes"},
                {RPCResult::Type::OBJ, "detailed", "Breakdown of masternodes by type",
                    {
                        {RPCResult::Type::OBJ, "regular", "Details for regular masternodes",
                            {
                                {RPCResult::Type::NUM, "total", "Total number of regular Masternodes"},
                                {RPCResult::Type::NUM, "enabled", "Number of enabled regular Masternodes"}
                        }},
                        {RPCResult::Type::OBJ, "evo", "Details for Evo nodes",
                            {
                                {RPCResult::Type::NUM, "total", "Total number of Evo nodes"},
                                {RPCResult::Type::NUM, "enabled", "Number of enabled Evo nodes"}
                        }},
                    }}
            }
        },
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);

    const auto counts{EnsureActiveEvo(node).dmnman->GetListAtChainTip().GetCounts()};

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("total", counts.total());
    obj.pushKV("enabled", counts.enabled());

    UniValue evoObj(UniValue::VOBJ);
    evoObj.pushKV("total", counts.m_total_evo);
    evoObj.pushKV("enabled", counts.m_valid_evo);

    UniValue regularObj(UniValue::VOBJ);
    regularObj.pushKV("total", counts.m_total_mn);
    regularObj.pushKV("enabled", counts.m_valid_mn);

    UniValue detailedObj(UniValue::VOBJ);
    detailedObj.pushKV("regular", regularObj);
    detailedObj.pushKV("evo", evoObj);
    obj.pushKV("detailed", detailedObj);

    return obj;
},
    };
}

#ifdef ENABLE_WALLET
static RPCHelpMan masternode_outputs()
{
    return RPCHelpMan{"masternode outputs",
        "Print masternode compatible outputs\n",
        {},
        RPCResult {
            RPCResult::Type::ARR, "", "A list of outpoints that can be/are used as masternode collaterals",
            {
                {RPCResult::Type::STR, "", "A (potential) masternode collateral"},
            }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> wallet = GetWalletForJSONRPCRequest(request);
    if (!wallet) return UniValue::VNULL;

    // Find possible candidates
    CCoinControl coin_control(CoinType::ONLY_MASTERNODE_COLLATERAL);

    UniValue outputsArr(UniValue::VARR);
    for (const auto& out : WITH_LOCK(wallet->cs_wallet, return AvailableCoinsListUnspent(*wallet, &coin_control).All())) {
        outputsArr.push_back(out.outpoint.ToStringShort());
    }

    return outputsArr;
},
    };
}

#endif // ENABLE_WALLET

static RPCHelpMan masternode_status()
{
    return RPCHelpMan{"masternode status",
        "Print masternode status information\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                GetRpcResult("outpoint"),
                {RPCResult::Type::STR, "service", "IP address and port of this masternode"},
                GetRpcResult("proTxHash", /*optional=*/true),
                GetRpcResult("type_str", /*optional=*/true, /*override_name=*/"type"),
                GetRpcResult("collateralHash", /*optional=*/true),
                GetRpcResult("collateralIndex", /*optional=*/true),
                CDeterministicMNState::GetJsonHelp(/*key=*/"dmnState", /*optional=*/true),
                {RPCResult::Type::STR, "state", "Masternode state (human-readable string)"},
                {RPCResult::Type::STR, "status", "Masternode status (human-readable string, based on current state)"},
                {RPCResult::Type::OBJ, "signingHistory", /*optional=*/true, "Final commitments of recent quorums this masternode was a valid member of. "
                    "An estimate: each DKG session gathers the history at its own block, and counts it since the registration or revival "
                    "known at its quorum base block. Absent unless the masternode state is READY, e.g. while it is PoSe-banned, "
                    "or if the history could not be gathered, e.g. during a reorg",
                {
                    {RPCResult::Type::NUM, "gatheringHeight", "Height the history was gathered at"},
                    {RPCResult::Type::NUM, "window", "Number of blocks before the gathering height the history covers"},
                    {RPCResult::Type::NUM, "countedSince", "Only quorums based after this height count: the registration or last revival, as in the masternode list at the tip"},
                    {RPCResult::Type::NUM, "validCommitments", "Commitments this masternode was a valid member of"},
                    {RPCResult::Type::NUM, "signedCommitments", "Of those, the ones it signed"},
                    {RPCResult::Type::NUM, "recentUnsigned", "Valid commitments of quorums based after the most recent signed one"},
                    {RPCResult::Type::BOOL, "oneMissAway", "Whether one more unsigned commitment would get it voted bad, now or as the history leaves the window over the next day"},
                    {RPCResult::Type::BOOL, "expiringSoon", "Whether the history leaving the window over the next day alone would get it voted bad"},
                    {RPCResult::Type::BOOL, "atRisk", "Whether it is heading towards being voted bad for not signing. "
                        "Several unsigned commitments mined within an hour can still get it voted bad without this being set first"},
                    {RPCResult::Type::BOOL, "votedBad", "Whether this history is enough to be voted bad for not signing. "
                        "A DKG session does not cast such votes when they would leave it with too few members"},
                }},
            }
        },
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);

    if (!node.active_ctx) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "This node does not run an active masternode.");
    }
    const auto& mn_activeman{*node.active_ctx->nodeman};

    UniValue mnObj(UniValue::VOBJ);
    // keep compatibility with legacy status for now (TODO: get deprecated/removed later)
    mnObj.pushKV("outpoint", mn_activeman.GetOutPoint().ToStringShort());
    mnObj.pushKV("service", mn_activeman.GetService().ToStringAddrPort());
    const auto& evo = EnsureActiveEvo(node);
    const auto tip_mn_list = evo.dmnman->GetListAtChainTip();
    auto dmn = tip_mn_list.GetMN(mn_activeman.GetProTxHash());
    if (dmn) {
        mnObj.pushKV("proTxHash", dmn->proTxHash.ToString());
        mnObj.pushKV("type", std::string(GetMnType(dmn->nType).description));
        mnObj.pushKV("collateralHash", dmn->collateralOutpoint.hash.ToString());
        mnObj.pushKV("collateralIndex", dmn->collateralOutpoint.n);
        mnObj.pushKV("dmnState", dmn->pdmnState->ToJson(dmn->nType));
    }
    mnObj.pushKV("state", mn_activeman.GetStateString());
    mnObj.pushKV("status", mn_activeman.GetStatus());

    if (dmn) {
        const ChainstateManager& chainman = EnsureChainman(node);
        // Gather at the block hourly DKG sessions gather at, so that the result is shared with them and cached
        constexpr int GATHER_INTERVAL{24};
        const CBlockIndex* pindex = WITH_LOCK(::cs_main, {
            const int tip_height{chainman.ActiveChain().Height()};
            return chainman.ActiveChain()[tip_height - tip_height % GATHER_INTERVAL];
        });
        if (pindex) {
            if (const auto records = evo.quorum_block_processor->GetSigningRecords(pindex, llmq::SIGNING_HISTORY_WINDOW)) {
                const auto summary = llmq::SummarizeSigningHistory(*records, tip_mn_list, dmn->proTxHash,
                                                                   llmq::SigningHistoryExpiringUntil(pindex->nHeight));
                UniValue history(UniValue::VOBJ);
                history.pushKV("gatheringHeight", pindex->nHeight);
                history.pushKV("window", llmq::SIGNING_HISTORY_WINDOW);
                history.pushKV("countedSince", summary.cutoff_height);
                history.pushKV("validCommitments", summary.valid);
                history.pushKV("signedCommitments", summary.signed_count);
                history.pushKV("recentUnsigned", summary.recent_unsigned);
                history.pushKV("oneMissAway", summary.one_miss_from_voted_bad);
                history.pushKV("expiringSoon", summary.voted_bad_after_expiry);
                history.pushKV("atRisk", llmq::IsSigningHistoryAtRisk(summary));
                history.pushKV("votedBad", summary.voted_bad);
                mnObj.pushKV("signingHistory", history);
            }
        }
    }

    return mnObj;
},
    };
}

static std::string GetRequiredPaymentsString(governance::SuperblockManager& superblocks,
                                             const CDeterministicMNList& tip_mn_list, int nBlockHeight,
                                             const CDeterministicMNCPtr& payee)
{
    std::string strPayments = "Unknown";
    if (payee) {
        strPayments.clear();
        for (const auto& script : payee->pdmnState->GetOwnerRewardScripts()) {
            CTxDestination dest;
            if (!ExtractDestination(script, dest)) {
                NONFATAL_UNREACHABLE();
            }
            if (!strPayments.empty()) strPayments += ", ";
            strPayments += EncodeDestination(dest);
        }
        if (payee->nOperatorReward != 0 && payee->pdmnState->scriptOperatorPayout != CScript()) {
            CTxDestination dest;
            if (!ExtractDestination(payee->pdmnState->scriptOperatorPayout, dest)) {
                NONFATAL_UNREACHABLE();
            }
            strPayments += ", " + EncodeDestination(dest);
        }
    }
    if (const SuperblockStatus superblock{superblocks.GetStatus(tip_mn_list, nBlockHeight)}; superblock.state == SuperblockStatus::State::Triggered) {
        std::string strSBPayees = "Unknown";
        for (const auto& txout : superblock.payments) {
            CTxDestination dest;
            ExtractDestination(txout.scriptPubKey, dest);
            if (strSBPayees != "Unknown") {
                strSBPayees += ", " + EncodeDestination(dest);
            } else {
                strSBPayees = EncodeDestination(dest);
            }
        }
        strPayments += ", " + strSBPayees;
    }
    return strPayments;
}

static std::string GetOwnerPayoutsString(const CDeterministicMNState& state)
{
    std::string str_payees;
    for (const auto& script : state.GetOwnerRewardScripts()) {
        CTxDestination dest;
        if (!ExtractDestination(script, dest)) {
            NONFATAL_UNREACHABLE();
        }
        if (!str_payees.empty()) str_payees += ", ";
        str_payees += EncodeDestination(dest);
    }
    return str_payees.empty() ? "UNKNOWN" : str_payees;
}

static RPCHelpMan masternode_winners()
{
    return RPCHelpMan{"masternode winners",
        "Print list of masternode winners\n",
        {
            {"count", RPCArg::Type::NUM, RPCArg::Default{10}, "number of last winners to return"},
            {"filter", RPCArg::Type::STR, RPCArg::Default{""}, "filter for returned winners"},
        },
        RPCResult{
            RPCResult::Type::OBJ_DYN, "", "Keys are block heights (as strings); values describe the payees for that height",
            {
                {RPCResult::Type::STR, "payee", "Payee for the height"}
            }
        },
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const ChainstateManager& chainman = EnsureChainman(node);
    const CBlockIndex* pindexTip{nullptr};
    {
        LOCK(::cs_main);
        pindexTip = chainman.ActiveChain().Tip();
        if (!pindexTip) return UniValue::VNULL;
    }

    int nCount = 10;
    std::string strFilter;

    if (!request.params[0].isNull()) {
        nCount = request.params[0].getInt<int>();
        if (nCount < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative count");
        }
    }

    if (!request.params[1].isNull()) {
        strFilter = request.params[1].get_str();
    }

    UniValue obj(UniValue::VOBJ);

    int nChainTipHeight = pindexTip->nHeight;
    int nStartHeight = std::max(nChainTipHeight - nCount, 1);

    CDeterministicMNManager& dmnman{*EnsureActiveEvo(node).dmnman};
    const auto tip_mn_list = dmnman.GetListAtChainTip();
    for (int h = nStartHeight; h <= nChainTipHeight; h++) {
        node.rpc_interruption_point();
        const CBlockIndex* pIndex = pindexTip->GetAncestor(h - 1);
        auto payee = dmnman.GetListForBlock(pIndex).GetMNPayee(pIndex, chainman.GetConsensus());
        if (payee) {
            std::string strPayments = GetRequiredPaymentsString(*CHECK_NONFATAL(node.sbman),
                                                                tip_mn_list, h, payee);
            if (!strFilter.empty() && strPayments.find(strFilter) == std::string::npos) continue;
            obj.pushKV(strprintf("%d", h), strPayments);
        }
    }

    auto projection = dmnman.GetListForBlock(pindexTip).GetProjectedMNPayees(pindexTip, chainman.GetConsensus(),
                                                                             /*nCount=*/20);
    for (size_t i = 0; i < projection.size(); i++) {
        int h = nChainTipHeight + 1 + i;
        std::string strPayments = GetRequiredPaymentsString(*node.sbman, tip_mn_list, h, projection[i]);
        if (!strFilter.empty() && strPayments.find(strFilter) == std::string::npos) continue;
        obj.pushKV(strprintf("%d", h), strPayments);
    }

    return obj;
},
    };
}

static RPCHelpMan masternode_payments()
{
    return RPCHelpMan{"masternode payments",
        "\nReturns an array of deterministic masternodes and their payments for the specified block\n",
        {
            {"blockhash", RPCArg::Type::STR_HEX, RPCArg::DefaultHint{"tip"}, "The hash of the starting block"},
            {"count", RPCArg::Type::NUM, RPCArg::Default{1}, "The number of blocks to return. Will return <count> previous blocks if <count> is negative. Both 1 and -1 correspond to the chain tip."},
        },
        RPCResult {
            RPCResult::Type::ARR, "", "Blocks",
            {
                {RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::NUM, "height", "The height of the block"},
                    {RPCResult::Type::STR_HEX, "blockhash", "The hash of the block"},
                    {RPCResult::Type::NUM, "amount", "Amount received in this block by all masternodes"},
                    {RPCResult::Type::ARR, "masternodes", "Masternodes that received payments in this block",
                    {
                        {RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::STR_HEX, "proTxHash", "The hash of the corresponding ProRegTx"},
                            {RPCResult::Type::NUM, "amount", "Amount received by this masternode"},
                            {RPCResult::Type::ARR, "payees", "Payees who received a share of this payment",
                            {
                                {RPCResult::Type::OBJ, "", "",
                                {
                                    {RPCResult::Type::STR, "address", "Payee address"},
                                    {RPCResult::Type::STR_HEX, "script", "Payee scriptPubKey"},
                                    {RPCResult::Type::NUM, "amount", "Amount received by this payee"},
                                }},
                            }},
                        }},
                    }},
                }},
            },
        },
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const ChainstateManager& chainman = EnsureChainman(node);

    const CBlockIndex* pindex{nullptr};

    if (request.params[0].isNull()) {
        LOCK(::cs_main);
        pindex = chainman.ActiveChain().Tip();
    } else {
        LOCK(::cs_main);
        uint256 blockHash(ParseHashV(request.params[0], "blockhash"));
        pindex = chainman.m_blockman.LookupBlockIndex(blockHash);
        if (pindex == nullptr) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }
        // Payees come from the previous block's list, which an unconnected block may not have yet
        if (!chainman.ActiveChain().Contains(pindex)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Block is not in main chain");
        }
    }

    const int64_t nCount = request.params[1].isNull() ? 1 : request.params[1].getInt<int64_t>();
    const uint64_t nAbsCount = nCount < 0 ? ~static_cast<uint64_t>(nCount) + 1 : static_cast<uint64_t>(nCount);

    // A temporary vector which is used to sort results properly (there is no "reverse" in/for UniValue)
    std::vector<UniValue> vecPayments;

    CDeterministicMNManager& dmnman{*EnsureActiveEvo(node).dmnman};
    // Payees are selected from the previous block's list, so the genesis block has none
    while (vecPayments.size() < nAbsCount && pindex != nullptr && pindex->pprev != nullptr) {
        node.rpc_interruption_point();
        CBlock block;
        if (!chainman.m_blockman.ReadBlockFromDisk(block, *pindex)) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Can't read block from disk");
        }

        // Note: we have to actually calculate block reward from scratch instead of simply querying coinbase vout
        // because miners might collect less coins than they potentially could and this would break our calculations.
        CAmount nBlockFees{0};
        std::optional<CBlockUndo> block_undo;
        for (size_t i = 0; i < block.vtx.size(); ++i) {
            const auto& tx = block.vtx[i];
            if (tx->IsCoinBase()) {
                continue;
            }
            if (tx->IsPlatformTransfer()) {
                auto payload = GetTxPayload<CAssetUnlockPayload>(*tx);
                CHECK_NONFATAL(payload);
                nBlockFees += payload->getFee();
                continue;
            }
            if (tx->vin.empty()) {
                nBlockFees -= tx->GetValueOut();
                continue;
            }
            if (!block_undo) {
                block_undo.emplace();
                if (!chainman.m_blockman.UndoReadFromDisk(*block_undo, *pindex)) {
                    throw JSONRPCError(RPC_MISC_ERROR, "Can't read undo data from disk");
                }
                if (block_undo->vtxundo.size() + 1 != block.vtx.size()) {
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Block and undo data inconsistent");
                }
            }
            CHECK_NONFATAL(i > 0);
            const CTxUndo& txundo = block_undo->vtxundo[i - 1];
            if (txundo.vprevout.size() != tx->vin.size()) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Block and undo data inconsistent");
            }

            CAmount nValueIn{0};
            for (const Coin& coin : txundo.vprevout) {
                nValueIn += coin.out.nValue;
            }
            nBlockFees += nValueIn - tx->GetValueOut();
        }

        std::vector<CTxOut> voutMasternodePayments;
        CAmount blockSubsidy = GetBlockSubsidy(pindex, Params().GetConsensus());
        const MnRewardEra mn_reward_era{GetMnRewardEraAfter(pindex->pprev, chainman)};
        const CDeterministicMNList mn_list{dmnman.GetListForBlock(pindex->pprev)};
        if (!GetMasternodePayments(mn_list, pindex->pprev, mn_list.GetMNPayee(pindex->pprev, chainman.GetConsensus()),
                                   blockSubsidy, nBlockFees, mn_reward_era, chainman.GetConsensus(),
                                   voutMasternodePayments)) {
            LogPrint(BCLog::MNPAYMENTS, "%s -- No masternode to pay (MN list probably empty)\n", self.m_name);
        }

        UniValue blockObj(UniValue::VOBJ);
        CAmount payedPerBlock{0};

        UniValue masternodeArr(UniValue::VARR);
        UniValue protxObj(UniValue::VOBJ);
        UniValue payeesArr(UniValue::VARR);
        CAmount payedPerMasternode{0};

        for (const auto& txout : voutMasternodePayments) {
            UniValue obj(UniValue::VOBJ);
            CTxDestination dest;
            ExtractDestination(txout.scriptPubKey, dest);
            obj.pushKV("address", EncodeDestination(dest));
            obj.pushKV("script", HexStr(txout.scriptPubKey));
            obj.pushKV("amount", txout.nValue);
            payedPerMasternode += txout.nValue;
            payeesArr.push_back(obj);
        }

        // NOTE: we use _previous_ block to find a payee for the current one
        const auto dmnPayee = dmnman.GetListForBlock(pindex->pprev).GetMNPayee(pindex->pprev, chainman.GetConsensus());
        protxObj.pushKV("proTxHash", dmnPayee == nullptr ? "" : dmnPayee->proTxHash.ToString());
        protxObj.pushKV("amount", payedPerMasternode);
        protxObj.pushKV("payees", payeesArr);
        payedPerBlock += payedPerMasternode;
        masternodeArr.push_back(protxObj);

        blockObj.pushKV("height", pindex->nHeight);
        blockObj.pushKV("blockhash", pindex->GetBlockHash().ToString());
        blockObj.pushKV("amount", payedPerBlock);
        blockObj.pushKV("masternodes", masternodeArr);
        vecPayments.push_back(blockObj);

        if (nCount > 0) {
            LOCK(::cs_main);
            pindex = chainman.ActiveChain().Next(pindex);
        } else {
            pindex = pindex->pprev;
        }
    }

    if (nCount < 0) {
        std::reverse(vecPayments.begin(), vecPayments.end());
    }

    UniValue paymentsArr(UniValue::VARR);
    for (const auto& payment : vecPayments) {
        paymentsArr.push_back(payment);
    }

    return paymentsArr;
},
    };
}

static RPCHelpMan masternode_help()
{
    return RPCHelpMan{"masternode",
        "Set of commands to execute masternode related actions\n"
        "\nAvailable commands:\n"
        "  count        - Get information about number of masternodes\n"
        "  current      - DEPRECATED Print info on current masternode winner to be paid the next block (calculated locally)\n"
#ifdef ENABLE_WALLET
        "  outputs      - Print masternode compatible outputs\n"
#endif // ENABLE_WALLET
        "  status       - Print masternode status information\n"
        "  list         - Print list of all known masternodes (see masternodelist for more info)\n"
        "  payments     - Return information about masternode payments in a mined block\n"
        "  winner       - DEPRECATED Print info on next masternode winner to vote for\n"
        "  winners      - Print list of masternode winners\n",
        {
            {"command", RPCArg::Type::STR, RPCArg::Optional::NO, "The command to execute"},
        },
        RPCResult{RPCResult::Type::NONE, "", ""},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    throw JSONRPCError(RPC_INVALID_PARAMETER, "Must be a valid command");
},
    };
}

static std::string GetOwnerAddressesString(const CDeterministicMNState& state)
{
    if (!state.IsShared()) return EncodeDestination(PKHash(state.keyIDOwner));

    std::string owners;
    for (const auto& share : state.shares) {
        if (!owners.empty()) owners += ", ";
        owners += EncodeDestination(PKHash(share.keyIDOwner));
    }
    return owners;
}

static RPCHelpMan masternodelist_helper(bool is_composite)
{
    // We need both composite and non-composite options because we support
    // both options 'masternodelist' and 'masternode list'
    return RPCHelpMan{is_composite ? "masternode list" : "masternodelist",
        "Get a list of masternodes in different modes. This call is identical to 'masternode list' call.\n"
        "Available modes:\n"
        "  addr           - Print ip address associated with a masternode (can be additionally filtered, partial match)\n"
        "  recent         - Print info in JSON format for active and recently banned masternodes (can be additionally filtered, partial match)\n"
        "  evo            - Print info in JSON format for EvoNodes only\n"
        "  full           - Print info in format 'status payee lastpaidtime lastpaidblock IP'\n"
        "                   (can be additionally filtered, partial match)\n"
        "  info           - Print info in format 'status payee IP'\n"
        "                   (can be additionally filtered, partial match)\n"
        "  json           - Print info in JSON format (can be additionally filtered, partial match)\n"
        "  lastpaidblock  - Print the last block height a node was paid on the network\n"
        "  lastpaidtime   - Print the last time a node was paid on the network\n"
        "  owneraddress   - Print the masternode owner Dash address (comma-separated share owners for shared masternodes)\n"
        "  payee          - Print the masternode payout Dash address (can be additionally filtered,\n"
        "                   partial match)\n"
        "  pubKeyOperator - Print the masternode operator public key\n"
        "  status         - Print masternode status: ENABLED / POSE_BANNED\n"
        "                   (can be additionally filtered, partial match)\n"
        "  votingaddress  - Print the masternode voting Dash address\n",
        {
            {"mode", RPCArg::Type::STR, RPCArg::DefaultHint{"json"}, "The mode to run list in"},
            {"filter", RPCArg::Type::STR, RPCArg::Default{""}, "Filter results. Partial match by outpoint by default in all modes, additional matches in some modes are also available"},
        },
        {
            RPCResult{"for mode = addr", RPCResult::Type::OBJ_DYN, "", "json object with masternode outpoint as keys",
                {{RPCResult::Type::STR, "<outpoint>", "Flattened list of all addresses registered to masternode"}}},
            RPCResult{"for mode = full", RPCResult::Type::OBJ_DYN, "", "json object with masternode outpoint as keys",
                {{RPCResult::Type::STR, "<outpoint>", "Flattened list of a masternode's status, payee address, last paid block's timestamp, height and service addresses"}}},
            RPCResult{"for mode = info", RPCResult::Type::OBJ_DYN, "", "json object with masternode outpoint as keys",
                {{RPCResult::Type::STR, "<outpoint>", "Flattened list of a masternode's status, payee address and service addresses"}}},
            RPCResult{"for mode = evo, json or recent", RPCResult::Type::OBJ_DYN, "", "json object with masternode outpoint as keys",
                {{RPCResult::Type::OBJ, "<outpoint>", "", {
                    GetRpcResult("proTxHash"),
                    GetRpcResult("service", /*optional=*/true, /*override_name=*/"address"),
                    GetRpcResult("addresses"),
                    GetRpcResult("payoutAddress", /*optional=*/false, /*override_name=*/"payee"),
                    {RPCResult::Type::STR, "status", "Masternode status (human-readable string)"},
                    GetRpcResult("type_str", /*optional=*/false, /*override_name=*/"type"),
                    GetRpcResult("platformNodeID", /*optional=*/true),
                    GetRpcResult("platformP2PPort", /*optional=*/true),
                    GetRpcResult("platformHTTPPort", /*optional=*/true),
                    GetRpcResult("PoSePenalty", /*optional=*/false, /*override_name=*/"pospenaltyscore"),
                    GetRpcResult("consecutivePayments"),
                    {RPCResult::Type::NUM, "lastpaidtime", "Timestamp of block the masternode was last paid"},
                    GetRpcResult("lastPaidHeight", /*optional=*/false, /*override_name=*/"lastpaidblock"),
                    {RPCResult::Type::STR, "owneraddress", "Owner Dash address, or comma-separated share owner addresses for shared masternodes"},
                    GetRpcResult("votingAddress", /*optional=*/false, /*override_name=*/"votingaddress"),
                    GetRpcResult("collateralAddress", /*optional=*/false, /*override_name=*/"collateraladdress"),
                    GetRpcResult("pubKeyOperator", /*optional=*/false, /*override_name=*/"pubkeyoperator"),
                }}}},
            RPCResult{"for mode = lastpaidblock", RPCResult::Type::OBJ_DYN, "", "json object with masternode outpoint as keys",
                {{RPCResult::Type::NUM, "<outpoint>", "Height masternode was last paid"}}},
            RPCResult{"for mode = lastpaidtime", RPCResult::Type::OBJ_DYN, "", "json object with masternode outpoint as keys",
                {{RPCResult::Type::NUM, "<outpoint>", "Timestamp of block the masternode was last paid"}}},
            RPCResult{"for mode = payee", RPCResult::Type::OBJ_DYN, "", "json object with masternode outpoint as keys",
                {{RPCResult::Type::STR, "<outpoint>", "Dash address used for masternode reward payments"}}},
            RPCResult{"for mode = owneraddress", RPCResult::Type::OBJ_DYN, "", "json object with masternode outpoint as keys",
                {{RPCResult::Type::STR, "<outpoint>", "Owner Dash address, or comma-separated share owner addresses for shared masternodes"}}},
            RPCResult{"for mode = pubkeyoperator", RPCResult::Type::OBJ_DYN, "", "json object with masternode outpoint as keys",
                {{RPCResult::Type::STR, "<outpoint>", "BLS public key used for operator signing"}}},
            RPCResult{"for mode = status", RPCResult::Type::OBJ_DYN, "", "json object with masternode outpoint as keys",
                {{RPCResult::Type::STR, "<outpoint>", "Masternode status (human-readable string)"}}},
            RPCResult{"for mode = votingaddress", RPCResult::Type::OBJ_DYN, "", "json object with masternode outpoint as keys",
                {{RPCResult::Type::STR, "<outpoint>", "Dash address used for voting"}}},
        },
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::string strMode = "json";
    std::string strFilter;

    if (!request.params[0].isNull()) strMode = request.params[0].get_str();
    if (!request.params[1].isNull()) strFilter = request.params[1].get_str();

    strMode = ToLower(strMode);

    if (
                strMode != "addr" && strMode != "full" && strMode != "info" && strMode != "json" &&
                strMode != "owneraddress" && strMode != "votingaddress" &&
                strMode != "lastpaidtime" && strMode != "lastpaidblock" &&
                strMode != "payee" && strMode != "pubkeyoperator" &&
                strMode != "status" && strMode != "recent" && strMode != "evo")
    {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("strMode %s not found", strMode));
    }

    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const ChainstateManager& chainman = EnsureChainman(node);

    UniValue obj(UniValue::VOBJ);

    const auto mnList = EnsureActiveEvo(node).dmnman->GetListAtChainTip();
    const auto dmnToStatus = [&](const auto& dmn) {
        if (dmn.pdmnState->IsBanned()) {
            return "POSE_BANNED";
        }
        return "ENABLED";
    };
    const auto dmnToLastPaidTime = [&](const auto& dmn) {
        if (dmn.pdmnState->nLastPaidHeight == 0) {
            return 0;
        }

        LOCK(::cs_main);
        const CBlockIndex* pindex = chainman.ActiveChain()[dmn.pdmnState->nLastPaidHeight];
        return static_cast<int>(pindex->nTime);
    };

    const bool showRecentMnsOnly = strMode == "recent";
    const bool showEvoOnly = strMode == "evo";
    const bool showJson = strMode == "json" || showRecentMnsOnly || showEvoOnly;
    const bool needPayee = showJson || strMode == "full" || strMode == "info" || strMode == "payee";
    const bool needAddress = (showJson && !strFilter.empty()) || strMode == "full" || strMode == "info" ||
                             strMode == "addr";
    const int tipHeight = showRecentMnsOnly ? WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()->nHeight) : 0;
    mnList.ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) {
        if (showRecentMnsOnly && dmn.pdmnState->IsBanned()) {
            if (tipHeight - dmn.pdmnState->GetBannedHeight() > Params().GetConsensus().nSuperblockCycle) {
                return;
            }
        }
        if (showEvoOnly && dmn.nType != MnType::Evo) {
            return;
        }

        // AddMN() rejects duplicate collaterals, so no key repeats and pushKVEnd() is safe.
        std::string strOutpoint = dmn.collateralOutpoint.ToStringShort();
        const std::string payeeStr = needPayee ? GetOwnerPayoutsString(*dmn.pdmnState) : "";

        std::string strAddress{};
        if (needAddress) {
            for (const auto& entry : dmn.pdmnState->netInfo->GetEntries()) {
                strAddress += entry.ToStringAddrPort() + " ";
            }
            if (!strAddress.empty()) strAddress.pop_back(); // Remove trailing space
        }

        if (strMode == "addr") {
            if (!strFilter.empty() && strAddress.find(strFilter) == std::string::npos &&
                strOutpoint.find(strFilter) == std::string::npos)
                return;
            obj.pushKVEnd(strOutpoint, strAddress);
        } else if (strMode == "full") {
            std::string strFull = strprintf("%s %d %s %s %s %s",
                                    PadString(dmnToStatus(dmn), 18),
                                    dmn.pdmnState->nPoSePenalty,
                                    payeeStr,
                                    PadString(ToString(dmnToLastPaidTime(dmn)), 10),
                                    PadString(ToString(dmn.pdmnState->nLastPaidHeight), 6),
                                    strAddress);
            if (!strFilter.empty() && strFull.find(strFilter) == std::string::npos &&
                strOutpoint.find(strFilter) == std::string::npos)
                return;
            obj.pushKVEnd(strOutpoint, strFull);
        } else if (strMode == "info") {
            std::string strInfo = strprintf("%s %d %s %s",
                                    PadString(dmnToStatus(dmn), 18),
                                    dmn.pdmnState->nPoSePenalty,
                                    payeeStr,
                                    strAddress);
            if (!strFilter.empty() && strInfo.find(strFilter) == std::string::npos &&
                strOutpoint.find(strFilter) == std::string::npos)
                return;
            obj.pushKVEnd(strOutpoint, strInfo);
        } else if (showJson) {
            Coin coin;
            std::string collateralAddressStr = "UNKNOWN";
            if (GetUTXOCoin(chainman.ActiveChainstate(), dmn.collateralOutpoint, coin)) {
                CTxDestination collateralDest;
                if (ExtractLegacyDestination(coin.out.scriptPubKey, collateralDest)) {
                    collateralAddressStr = EncodeDestination(collateralDest);
                }
            }
            const std::string ownerStr = GetOwnerAddressesString(*dmn.pdmnState);
            if (!strFilter.empty() && strOutpoint.find(strFilter) == std::string::npos) {
                const std::string strInfo = strprintf("%s %s %s %s %d %d %d %s %s %s %s", dmn.proTxHash.ToString(),
                                                      strAddress, payeeStr, dmnToStatus(dmn), dmn.pdmnState->nPoSePenalty,
                                                      dmnToLastPaidTime(dmn), dmn.pdmnState->nLastPaidHeight, ownerStr,
                                                      EncodeDestination(PKHash(dmn.pdmnState->keyIDVoting)),
                                                      collateralAddressStr, dmn.pdmnState->OperatorKey().ToString());
                if (strInfo.find(strFilter) == std::string::npos) return;
            }
            UniValue objMN(UniValue::VOBJ);
            objMN.pushKV("proTxHash", dmn.proTxHash.ToString());
            if (IsDeprecatedRPCEnabled("service")) {
                objMN.pushKV("address", dmn.pdmnState->netInfo->GetPrimary().ToStringAddrPort());
            }
            objMN.pushKV("addresses", GetNetInfoWithLegacyFields(*dmn.pdmnState, dmn.nType));
            objMN.pushKV("payee", payeeStr);
            objMN.pushKV("status", dmnToStatus(dmn));
            objMN.pushKV("type", std::string(GetMnType(dmn.nType).description));
            if (dmn.nType == MnType::Evo) {
                objMN.pushKV("platformNodeID", dmn.pdmnState->platformNodeID.ToString());
                if (IsDeprecatedRPCEnabled("service")) {
                    objMN.pushKV("platformP2PPort", GetPlatformPort</*is_p2p=*/true>(*dmn.pdmnState));
                    objMN.pushKV("platformHTTPPort", GetPlatformPort</*is_p2p=*/false>(*dmn.pdmnState));
                }
            }
            objMN.pushKV("pospenaltyscore", dmn.pdmnState->nPoSePenalty);
            objMN.pushKV("consecutivePayments", dmn.pdmnState->nConsecutivePayments);
            objMN.pushKV("lastpaidtime", dmnToLastPaidTime(dmn));
            objMN.pushKV("lastpaidblock", dmn.pdmnState->nLastPaidHeight);
            objMN.pushKV("owneraddress", ownerStr);
            objMN.pushKV("votingaddress", EncodeDestination(PKHash(dmn.pdmnState->keyIDVoting)));
            objMN.pushKV("collateraladdress", collateralAddressStr);
            objMN.pushKV("pubkeyoperator", dmn.pdmnState->OperatorKey().ToString());
            obj.pushKVEnd(strOutpoint, std::move(objMN));
        } else if (strMode == "lastpaidblock") {
            if (!strFilter.empty() && strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKVEnd(strOutpoint, dmn.pdmnState->nLastPaidHeight);
        } else if (strMode == "lastpaidtime") {
            if (!strFilter.empty() && strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKVEnd(strOutpoint, dmnToLastPaidTime(dmn));
        } else if (strMode == "payee") {
            if (!strFilter.empty() && payeeStr.find(strFilter) == std::string::npos &&
                strOutpoint.find(strFilter) == std::string::npos)
                return;
            obj.pushKVEnd(strOutpoint, payeeStr);
        } else if (strMode == "owneraddress") {
            if (!strFilter.empty() && strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKVEnd(strOutpoint, GetOwnerAddressesString(*dmn.pdmnState));
        } else if (strMode == "pubkeyoperator") {
            if (!strFilter.empty() && strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKVEnd(strOutpoint, dmn.pdmnState->OperatorKey().ToString());
        } else if (strMode == "status") {
            std::string strStatus = dmnToStatus(dmn);
            if (!strFilter.empty() && strStatus.find(strFilter) == std::string::npos &&
                strOutpoint.find(strFilter) == std::string::npos)
                return;
            obj.pushKVEnd(strOutpoint, strStatus);
        } else if (strMode == "votingaddress") {
            if (!strFilter.empty() && strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKVEnd(strOutpoint, EncodeDestination(PKHash(dmn.pdmnState->keyIDVoting)));
        }
    });

    return obj;
},
    };
}

static RPCHelpMan masternodelist()
{
    return masternodelist_helper(false);
}

static RPCHelpMan masternodelist_composite()
{
    return masternodelist_helper(true);
}

#ifdef ENABLE_WALLET
Span<const CRPCCommand> GetWalletMasternodeRPCCommands()
{
    static const CRPCCommand commands[]{
        {"dash", &masternode_outputs},
    };
    return commands;
}
#endif // ENABLE_WALLET

void RegisterMasternodeRPCCommands(CRPCTable &t)
{
    static const CRPCCommand commands[]{
        {"dash", &masternode_help},
        {"dash", &masternodelist_composite},
        {"dash", &masternodelist},
        {"dash", &masternode_connect},
        {"dash", &masternode_count},
        {"dash", &masternode_status},
        {"dash", &masternode_payments},
        {"dash", &masternode_winners},
    };
    for (const auto& command : commands) {
        t.appendCommand(command.name, &command);
    }
}
