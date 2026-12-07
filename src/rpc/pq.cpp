// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <core_io.h>
#include <deploymentstatus.h>
#include <evo/specialtxman.h>
#include <policy/policy.h>
#include <pqsig/pqsig.h>
#include <pqsig/rules.h>
#include <rpc/blockchain.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <script/script.h>
#include <validation.h>
#include <versionbits.h>

#include <univalue.h>

using node::NodeContext;

static RPCHelpMan getpqinfo()
{
    return RPCHelpMan{"getpqinfo",
        "\nReturns the state of post-quantum outputs and of the ECDSA freeze, as it applies to the\n"
        "block after the given one.\n",
        {
            {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Default{"hash of current chain tip"}, "The block to report the state after"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "hash", "The block the state is reported after"},
                {RPCResult::Type::NUM, "height", "Its height"},
                {RPCResult::Type::BOOL, "active", "Whether post-quantum outputs are active for the next block"},
                {RPCResult::Type::OBJ, "ecdsa_freeze", "The ECDSA freeze (deployment ecdsa_freeze)",
                {
                    {RPCResult::Type::BOOL, "locked_in", "Whether it is locked in or active: masternodes sign no InstantSend lock for a transaction it makes invalid"},
                    {RPCResult::Type::BOOL, "active", "Whether a spend of more than threshold that rests on ECDSA alone is invalid in the next block"},
                    {RPCResult::Type::STR_AMOUNT, "threshold", "An input that spends more than this is frozen if it rests on ECDSA alone"},
                }},
                {RPCResult::Type::BOOL, "masternode_payouts", "Whether masternode payout and collateral scripts may be post-quantum outputs in the next block"},
                {RPCResult::Type::OBJ, "limits", "",
                {
                    {RPCResult::Type::NUM, "max_element_size", "Largest stack element a spend may supply"},
                    {RPCResult::Type::NUM, "max_witness_size", "Largest serialized witness of a spend, by consensus"},
                    {RPCResult::Type::NUM, "max_standard_witness_size", "Largest serialized witness of a spend that is relayed"},
                    {RPCResult::Type::NUM, "leaf_version", "The leaf version whose scripts are executed"},
                }},
            }},
        RPCExamples{HelpExampleCli("getpqinfo", "") + HelpExampleRpc("getpqinfo", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);
    LOCK(cs_main);

    const CBlockIndex* blockindex;
    if (request.params[0].isNull()) {
        blockindex = chainman.ActiveChain().Tip();
        CHECK_NONFATAL(blockindex);
    } else {
        blockindex = chainman.m_blockman.LookupBlockIndex(ParseHashV(request.params[0], "blockhash"));
        if (!blockindex) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        // (the state after a block that is not valid says nothing)
        if (blockindex->pprev && !blockindex->IsValid(BLOCK_VALID_SCRIPTS)) {
            throw JSONRPCError(RPC_MISC_ERROR, "State unavailable for an invalid or unvalidated block");
        }
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("hash", blockindex->GetBlockHash().ToString());
    result.pushKV("height", blockindex->nHeight);
    const pqsig::PQState state{GetPQState(blockindex, chainman)};
    result.pushKV("active", state.pq_active);
    UniValue freeze(UniValue::VOBJ);
    freeze.pushKV("locked_in", state.freeze_locked_in);
    freeze.pushKV("active", state.freeze_active);
    freeze.pushKV("threshold", ValueFromAmount(pqsig::ECDSA_FREEZE_MIN_EXCLUSIVE));
    result.pushKV("ecdsa_freeze", freeze);
    result.pushKV("masternode_payouts", GetSpecialTxRules(blockindex, chainman).pq_mn_payouts);

    UniValue limits(UniValue::VOBJ);
    limits.pushKV("max_element_size", MAX_PQ_SCRIPT_ELEMENT_SIZE);
    limits.pushKV("max_witness_size", MAX_PQ_WITNESS_SIZE);
    limits.pushKV("max_standard_witness_size", MAX_STANDARD_PQ_WITNESS_SIZE);
    limits.pushKV("leaf_version", PQ_LEAF_VERSION);
    result.pushKV("limits", limits);
    return result;
},
    };
}

void RegisterPQRPCCommands(CRPCTable& t)
{
    static const CRPCCommand commands[]{
        {"blockchain", &getpqinfo},
    };
    for (const auto& c : commands) {
        t.appendCommand(c.name, &c);
    }
}
