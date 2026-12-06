// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <deploymentstatus.h>
#include <evo/specialtxman.h>
#include <key_io.h>
#include <policy/policy.h>
#include <pqsig/pqsig.h>
#include <pqsig/retirement.h>
#include <rpc/blockchain.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <script/script.h>
#include <util/strencodings.h>
#include <validation.h>
#include <versionbits.h>

#include <univalue.h>

using node::NodeContext;

UniValue PQRetirementToJSON(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    AssertLockHeld(::cs_main);
    const pqsig::RetirementState state{GetPQRetirementState(pindexPrev, chainman)};
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("active", state.pq_active);
    obj.pushKV("grace", chainman.GetConsensus().nPQRetirementGrace);
    if (state.tripwire_height) obj.pushKV("tripwire_height", *state.tripwire_height);
    if (state.retirement_height) obj.pushKV("retirement_height", *state.retirement_height);
    obj.pushKV("ecdsa_retired", state.ecdsa_retired);
    return obj;
}

static RPCHelpMan getpqinfo()
{
    return RPCHelpMan{"getpqinfo",
        "\nReturns the state of post-quantum outputs and of the retirement of ECDSA-only spending,\n"
        "as it applies to the block after the given one.\n",
        {
            {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Default{"hash of current chain tip"}, "The block to report the state after"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "hash", "The block the state is reported after"},
                {RPCResult::Type::NUM, "height", "Its height"},
                {RPCResult::Type::BOOL, "active", "Whether post-quantum outputs are active for the next block"},
                {RPCResult::Type::NUM, "grace", "Blocks between the start of the retirement of ECDSA and its effect"},
                {RPCResult::Type::NUM, "tripwire_height", /*optional=*/true, "Height of the first block of this chain holding a tripwire proof"},
                {RPCResult::Type::NUM, "retirement_height", /*optional=*/true, "First height at which a spend resting on ECDSA alone is invalid"},
                {RPCResult::Type::BOOL, "ecdsa_retired", "Whether a spend resting on ECDSA alone is invalid in the next block"},
                {RPCResult::Type::BOOL, "instantsend_cutoff", "Whether a retirement is foreseen or here, so that masternodes sign no InstantSend lock for a transaction the retirement makes invalid"},
                {RPCResult::Type::BOOL, "masternode_payouts", "Whether masternode payout and collateral scripts may be post-quantum outputs in the next block"},
                {RPCResult::Type::OBJ, "tripwire", "The key whose signature proves that ECDSA can be forged",
                {
                    {RPCResult::Type::STR, "derivation", "What the key is derived from"},
                    {RPCResult::Type::STR_HEX, "pubkey", "The key"},
                    {RPCResult::Type::BOOL, "test_key", "Whether this chain replaced the key with one given at startup"},
                    {RPCResult::Type::STR_HEX, "p2pk_script", "Pay-to-pubkey script of the key"},
                    {RPCResult::Type::STR_HEX, "p2pkh_script", "Pay-to-pubkey-hash script of the key"},
                    {RPCResult::Type::STR, "address", "Address of the key. Coins sent to it are the bounty for the proof"},
                }},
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
        // The tripwire mark of a block is set when it is connected
        if (blockindex->pprev && !blockindex->IsValid(BLOCK_VALID_SCRIPTS)) {
            throw JSONRPCError(RPC_MISC_ERROR, "State unavailable for an invalid or unvalidated block");
        }
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("hash", blockindex->GetBlockHash().ToString());
    result.pushKV("height", blockindex->nHeight);
    result.pushKVs(PQRetirementToJSON(blockindex, chainman));
    result.pushKV("instantsend_cutoff", GetPQRetirementState(blockindex, chainman).retirement_foreseen);
    result.pushKV("masternode_payouts", GetSpecialTxRules(blockindex, chainman).pq_mn_payouts);

    UniValue tripwire(UniValue::VOBJ);
    tripwire.pushKV("derivation", "0x02 || SHA256(\"" + pqsig::TRIPWIRE_TAG + "\" || counter), smallest 32-bit big-endian counter giving a curve point. Replaced on this chain if test_key is true");
    const CPubKey tripwire_key{pqsig::TripwirePubKeyFor(chainman.GetConsensus())};
    const bool test_key{tripwire_key != pqsig::TripwirePubKey()};
    tripwire.pushKV("pubkey", HexStr(tripwire_key));
    tripwire.pushKV("test_key", test_key);
    tripwire.pushKV("p2pk_script", HexStr(pqsig::TripwireP2PK(tripwire_key)));
    tripwire.pushKV("p2pkh_script", HexStr(pqsig::TripwireP2PKH(tripwire_key)));
    tripwire.pushKV("address", EncodeDestination(PKHash(tripwire_key)));
    result.pushKV("tripwire", tripwire);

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
