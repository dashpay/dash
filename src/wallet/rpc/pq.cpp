// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/args.h>
#include <core_io.h>
#include <key_io.h>
#include <rpc/util.h>
#include <util/translation.h>
#include <wallet/pqscriptpubkeyman.h>
#include <wallet/rpc/util.h>
#include <wallet/wallet.h>

#include <univalue.h>

#include <algorithm>

namespace wallet {
namespace {
PQScriptPubKeyMan& EnsurePQScriptPubKeyMan(CWallet& wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    PQScriptPubKeyMan* man{wallet.GetPQScriptPubKeyMan()};
    if (!man) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Post-quantum addresses need a descriptor wallet with private keys");
    }
    return *man;
}

PQAddressType ParseTypeParam(const UniValue& value)
{
    if (value.isNull()) return PQAddressType::SHRINCS;
    const auto type = ParsePQAddressType(value.get_str());
    if (!type) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Unknown post-quantum address type '%s'", value.get_str()));
    }
    return *type;
}

const std::string TYPE_HELP{
    "\"shrincs\": a SHRINCS key. \"slhdsa\": an SLH-DSA-SHA2-128s key. \"hybrid\": a secp256k1 key and a SHRINCS key, "
    "which both sign every spend. \"fallback\": a secp256k1 key that signs alone until the ECDSA freeze is "
    "locked in, and a SHRINCS key that signs alone from then on. \"shrincs-slhdsa\": a SHRINCS key that signs alone, or an "
    "SLH-DSA-SHA2-128s key that signs alone. \"mldsa\": an ML-DSA-65 key. \"mldsa-slhdsa\": an ML-DSA-65 key that signs "
    "alone, and an SLH-DSA-SHA2-128s key that signs alone if the wallet is told to avoid the first (-pqavoidmldsa)"};
} // namespace

RPCHelpMan pqgetnewaddress()
{
    return RPCHelpMan{"pqgetnewaddress",
        "\nReturns a new post-quantum Dash address for receiving payments.\n"
        "Its keys are derived from the wallet seed. Making one needs the wallet unlocked unless an unused\n"
        "address of that type is ready (see pqkeypoolrefill).\n"
        "Fails while post-quantum outputs are not active on the chain, as anyone could spend such an output.\n",
        {
            {"label", RPCArg::Type::STR, RPCArg::Default{""}, "The label for the address"},
            {"address_type", RPCArg::Type::STR, RPCArg::Default{"shrincs"}, TYPE_HELP},
        },
        RPCResult{RPCResult::Type::STR, "address", "The new post-quantum Dash address: DIP-18 Bech32m, dash1x... on mainnet and tdash1x... on the test networks"},
        RPCExamples{HelpExampleCli("pqgetnewaddress", "") + HelpExampleCli("pqgetnewaddress", "\"\" hybrid")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);
    const std::string label{LabelFromValue(request.params[0])};
    const PQAddressType type{ParseTypeParam(request.params[1])};
    PQScriptPubKeyMan& man{EnsurePQScriptPubKeyMan(*pwallet)};
    pwallet->RefreshPQChainState();
    if (!pwallet->GetPQChainState().active) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Post-quantum outputs are not active on this chain");
    }
    const auto dest = man.GetNewPQDestination(type);
    if (!dest) throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(dest).original);
    pwallet->SetAddressBook(*dest, label, AddressPurpose::RECEIVE);
    return EncodeDestination(*dest);
},
    };
}

RPCHelpMan pqkeypoolrefill()
{
    return RPCHelpMan{"pqkeypoolrefill",
        "\nMakes post-quantum addresses of one type ready ahead of their use. Needs the wallet unlocked.\n"
        "A wallet restored from its seed finds its earlier post-quantum addresses this way: refill each\n"
        "type that was in use with at least as many addresses as were handed out, then rescan.\n",
        {
            {"address_type", RPCArg::Type::STR, RPCArg::Default{"shrincs"}, TYPE_HELP},
            {"count", RPCArg::Type::NUM, RPCArg::Default{DEFAULT_PQ_KEYPOOL_SIZE}, "How many unused addresses to have ready"},
        },
        RPCResult{RPCResult::Type::NONE, "", ""},
        RPCExamples{HelpExampleCli("pqkeypoolrefill", "shrincs 20")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);
    const PQAddressType type{ParseTypeParam(request.params[0])};
    const int64_t count{request.params[1].isNull() ? DEFAULT_PQ_KEYPOOL_SIZE : request.params[1].getInt<int64_t>()};
    if (count < 1 || count > 10000) throw JSONRPCError(RPC_INVALID_PARAMETER, "count must be between 1 and 10000");
    EnsureWalletIsUnlocked(*pwallet);
    bilingual_str error;
    PQScriptPubKeyMan& man{EnsurePQScriptPubKeyMan(*pwallet)};
    pwallet->RefreshPQChainState();
    // (no key is made, and so none is named to the node, where there is nothing to pay to it)
    if (!pwallet->GetPQChainState().active) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Post-quantum outputs are not active on this chain");
    }
    // A wallet whose keys this version does not derive, or whose seed it does not hold, is told so also when none is missing
    if (!man.TopUpType(type, static_cast<unsigned int>(count), error) || !man.MayMakeAddresses(error)) {
        throw JSONRPCError(RPC_WALLET_ERROR, error.empty() ? "Failed to generate post-quantum keys" : error.original);
    }
    return UniValue::VNULL;
},
    };
}

RPCHelpMan pqgetwalletinfo()
{
    return RPCHelpMan{"pqgetwalletinfo",
        "\nReturns the state of this wallet's post-quantum addresses.\n",
        {
            {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "List every address"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "supported", "Whether this wallet can have post-quantum addresses: it has some, or holds its mnemonic (see warnings)"},
                {RPCResult::Type::BOOL, "active", /*optional=*/true, "Whether post-quantum outputs are active on the chain"},
                {RPCResult::Type::BOOL, "freeze_locked_in", /*optional=*/true, "Whether the ECDSA freeze is locked in or active: the wallet sends no more than 100 DASH to an output whose spend rests on ECDSA alone"},
                {RPCResult::Type::BOOL, "freeze_active", /*optional=*/true, "Whether spends of more than 100 DASH that rest on ECDSA alone are invalid"},
                {RPCResult::Type::NUM, "key_scheme", /*optional=*/true, "The version of the derivation of this wallet's post-quantum keys from its seed, also one that this version does not derive by (see warnings)"},
                {RPCResult::Type::STR, "cannot_sign", /*optional=*/true, "If this version cannot sign for the coins at this wallet's post-quantum addresses: why. They are not spendable and are not chosen for a payment"},
                {RPCResult::Type::BOOL, "key_scheme_makes_addresses", /*optional=*/true, "Whether this version makes and hands out addresses in this wallet. Not for a derivation it does not derive by, and not when the wallet's seed was replaced since its post-quantum addresses were made"},
                {RPCResult::Type::ARR, "warnings", /*optional=*/true, "What needs attention", {{RPCResult::Type::STR, "", ""}}},
                {RPCResult::Type::BOOL, "change_is_post_quantum", /*optional=*/true, "Whether change goes to a post-quantum address"},
                {RPCResult::Type::OBJ_DYN, "types", /*optional=*/true, "Per address type",
                {
                    {RPCResult::Type::OBJ, "type", "",
                    {
                        {RPCResult::Type::NUM, "handed_out", "Addresses handed out"},
                        {RPCResult::Type::NUM, "ready", "Unused addresses ready"},
                    }},
                }},
                {RPCResult::Type::ARR, "addresses", /*optional=*/true, "With verbose",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "address", ""},
                        {RPCResult::Type::STR, "type", ""},
                        {RPCResult::Type::NUM, "index", ""},
                        {RPCResult::Type::BOOL, "handed_out", ""},
                    }},
                }},
            }},
        RPCExamples{HelpExampleCli("pqgetwalletinfo", "") + HelpExampleCli("pqgetwalletinfo", "true")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);
    UniValue result(UniValue::VOBJ);
    const PQScriptPubKeyMan* man{pwallet->GetPQScriptPubKeyMan()};
    // (a wallet that holds no mnemonic can have post-quantum addresses only if it has them already)
    result.pushKV("supported", man != nullptr && (man->RecordedSchemeNumber() || pwallet->HoldsMnemonicSeed()));
    if (!man) return result;

    pwallet->RefreshPQChainState();
    const PQChainState chain_state{pwallet->GetPQChainState()};
    result.pushKV("active", chain_state.active);
    result.pushKV("freeze_locked_in", chain_state.freeze_locked_in);
    result.pushKV("freeze_active", chain_state.freeze_active);
    const auto cannot_sign{man->CannotSignReason()};
    result.pushKV("key_scheme", static_cast<int>(man->RecordedSchemeNumber().value_or(static_cast<uint8_t>(PQ_KEY_SCHEME_CURRENT))));
    bilingual_str why_not;
    result.pushKV("key_scheme_makes_addresses", man->MayMakeAddresses(why_not));
    if (cannot_sign) result.pushKV("cannot_sign", *cannot_sign);
    UniValue warnings(UniValue::VARR);
    for (const std::string& warning : man->Warnings()) warnings.push_back(warning);
    result.pushKV("warnings", warnings);
    result.pushKV("change_is_post_quantum", pwallet->WantsPQChange());

    const auto addresses = man->ListAddresses();
    UniValue types(UniValue::VOBJ);
    for (const PQAddressType type : PQ_ADDRESS_TYPES) {
        int64_t handed_out{0}, ready{0};
        for (const auto& info : addresses) {
            if (info.type != type) continue;
            (info.handed_out ? handed_out : ready) += 1;
        }
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("handed_out", handed_out);
        entry.pushKV("ready", ready);
        types.pushKV(FormatPQAddressType(type), entry);
    }
    result.pushKV("types", types);

    if (!request.params[0].isNull() && request.params[0].get_bool()) {
        UniValue list(UniValue::VARR);
        for (const auto& info : addresses) {
            UniValue entry(UniValue::VOBJ);
            CTxDestination dest;
            ExtractDestination(info.script, dest);
            entry.pushKV("address", EncodeDestination(dest));
            entry.pushKV("type", FormatPQAddressType(info.type));
            entry.pushKV("index", info.index);
            entry.pushKV("handed_out", info.handed_out);
            list.push_back(entry);
        }
        result.pushKV("addresses", list);
    }
    return result;
},
    };
}

} // namespace wallet
