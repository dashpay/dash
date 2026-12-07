// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls24/bls24.h>
#include <chainparams.h>
#include <common/args.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <deploymentstatus.h>
#include <evo/deterministicmns.h>
#include <evo/dmn_types.h>
#include <evo/evochainstate.h>
#include <evo/providertx.h>
#include <evo/providertx_service.h>
#include <evo/smldiff.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <index/txindex.h>
#include <interfaces/wallet.h>
#include <llmq/context.h>
#include <masternode/meta.h>
#include <node/context.h>
#include <node/transaction.h>
#include <random.h>
#include <pqmn/deployment.h>
#include <pqmn/keys.h>
#include <pqsig/rules.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <support/cleanse.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>
#include <wallet/rpc/util.h>
#include <walletinitinterface.h>

#include <algorithm>
#include <array>
#include <limits>
#include <optional>
#include <set>
#include <string_view>

#ifdef ENABLE_WALLET
#include <wallet/wallet.h>
#endif // ENABLE_WALLET

#ifndef ENABLE_WALLET
namespace wallet {
class CWallet;
} // namespace wallet
#endif // ENABLE_WALLET

using node::GetTransaction;
using node::NodeContext;
using wallet::CWallet;
#ifdef ENABLE_WALLET
using wallet::DEFAULT_DISABLE_WALLET;
using wallet::GetWalletForJSONRPCRequest;
using wallet::HELP_REQUIRING_PASSPHRASE;
using wallet::isminetype;
using wallet::PlatformKeyStatus;
#endif // ENABLE_WALLET

// Defined here rather than with the other ToJson() in evo/core_write.cpp: dash-tx never prints
// a masternode entry, and the g_txindex lookup below needs libbitcoin_node anyway. Hosting it
// in evo/deterministicmns.cpp instead would create four new circular dependencies.
UniValue CDeterministicMN::ToJson() const
{
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("type", std::string(GetMnType(nType).description));
    obj.pushKV("proTxHash", proTxHash.ToString());
    obj.pushKV("collateralHash", collateralOutpoint.hash.ToString());
    obj.pushKV("collateralIndex", collateralOutpoint.n);

    if (g_txindex) {
        CTransactionRef collateralTx;
        uint256 nBlockHash;
        g_txindex->FindTx(collateralOutpoint.hash, nBlockHash, collateralTx);
        if (collateralTx) {
            CTxDestination dest;
            const CScript& collateral_script{collateralTx->vout[collateralOutpoint.n].scriptPubKey};
            if (ExtractLegacyDestination(collateral_script, dest)) {
                obj.pushKV("collateralAddress", EncodeDestination(dest));
            } else if (collateral_script.IsPayToMerkleRoot() && ExtractDestination(collateral_script, dest)) {
                // (holds whatever address type the script has)
                obj.pushKV("collateralAddress", EncodeDestination(dest));
                obj.pushKV("pqCollateralAddress", EncodeDestination(dest));
            }
        }
    }

    obj.pushKV("operatorReward", static_cast<double>(nOperatorReward) / 100);
    obj.pushKV("state", pdmnState->ToJson(nType));
    return obj;
}

static RPCArg GetRpcArg(const std::string& strParamName)
{
    static const std::map<std::string, RPCArg> mapParamHelp = {
        {"collateralAddress",
            {"collateralAddress", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The Dash address to send the collateral to."}
        },
        {"collateralHash",
            {"collateralHash", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The collateral transaction hash."}
        },
        {"collateralIndex",
            {"collateralIndex", RPCArg::Type::NUM, RPCArg::Optional::NO,
                "The collateral transaction output index."}
        },
        {"pqOwnerSeed",
            {"pqOwnerSeed", RPCArg::Type::STR_HEX, RPCArg::Default{""},
                "The seed of the masternode's lattice owner key. Needed for a masternode that has one:\n"
                "its owner then signs with that key and with nothing else."}
        },
        {"pqOperatorSeed",
            {"pqOperatorSeed", RPCArg::Type::STR_HEX, RPCArg::Default{""},
                "The seed of the operator's lattice key. Needed for a masternode that has one:\n"
                "its operator then signs with that key as well as with the BLS key, and from the switch\n"
                "to BLS24-509 with that key alone."}
        },
        {"feeSourceAddress",
            {"feeSourceAddress", RPCArg::Type::STR, RPCArg::Default{""},
                "If specified wallet will only use coins from this address to fund ProTx.\n"
                "If not specified, payoutAddress is the one that is going to be used.\n"
                "The private key belonging to this address must be known in your wallet."}
        },
        {"fundAddress",
            {"fundAddress", RPCArg::Type::STR, RPCArg::Default{""},
                "If specified wallet will only use coins from this address to fund ProTx.\n"
                "If not specified, payoutAddress is the one that is going to be used.\n"
                "The private key belonging to this address must be known in your wallet."}
        },
        {"coreP2PAddrs",
            {"coreP2PAddrs", RPCArg::Type::ARR, RPCArg::Optional::NO,
                "Array of addresses in the form \"ADDR:PORT\". Must be unique on the network.\n"
                "A legacy ProTx can only store a single entry; storing multiple entries\n"
                "requires upgrading to a version 3 ProTx.\n"
                "The first entry must be IPv4 where masternodes require IPv4 (mainnet and, by default, regtest).\n"
                "On mainnet, the first entry must use port 9999.\n"
                "Can be set to an empty string, which will require a ProUpServTx afterwards.",
                {
                    {"address", RPCArg::Type::STR, RPCArg::Optional::NO, ""},
                },
                RPCArgOptions{.skip_type_check = true}}
        },
        {"coreP2PAddrs_update",
            {"coreP2PAddrs", RPCArg::Type::ARR, RPCArg::Optional::NO,
                "Array of addresses in the form \"ADDR:PORT\". Must be unique on the network.\n"
                "A legacy ProTx can only store a single entry; storing multiple entries\n"
                "requires upgrading to a version 3 ProTx.\n"
                "The first entry must be IPv4 where masternodes require IPv4 (mainnet and, by default, regtest).\n"
                "On mainnet, the first entry must use port 9999.",
                {
                    {"address", RPCArg::Type::STR, RPCArg::Optional::NO, ""},
                },
                RPCArgOptions{.skip_type_check = true}}
        },
        {"operatorKey",
            {"operatorKey", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The operator BLS private key associated with the\n"
                "registered operator public key."}
        },
        {"operatorPayoutAddress",
            {"operatorPayoutAddress", RPCArg::Type::STR, RPCArg::Default{""},
                "The address used for operator reward payments.\n"
                "Only allowed when the ProRegTx had a non-zero operatorReward value.\n"
                "If set to an empty string, the currently active payout address is reused."}
        },
        {"operatorPubKey_register",
            {"operatorPubKey", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The operator BLS public key. The BLS private key does not have to be known.\n"
                "It has to match the BLS private key which is later used when operating the masternode."}
        },
        {"operatorPubKey_register_legacy",
            {"operatorPubKey", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The operator BLS public key in legacy scheme. The BLS private key does not have to be known.\n"
                "It has to match the BLS private key which is later used when operating the masternode.\n"}
        },
        {"operatorPubKey_update",
            {"operatorPubKey", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The operator BLS public key. The BLS private key does not have to be known.\n"
                "It has to match the BLS private key which is later used when operating the masternode.\n"
                "If set to an empty string, the currently active operator BLS public key is reused."}
        },
        {"operatorPubKey_update_legacy",
            {"operatorPubKey", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The operator BLS public key in legacy scheme. The BLS private key does not have to be known.\n"
                "It has to match the BLS private key which is later used when operating the masternode.\n"
                "If set to an empty string, the currently active operator BLS public key is reused."}
        },
        {"operatorReward",
            {"operatorReward", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The fraction in % to share with the operator.\n"
                "The value must be between 0 and 100.",
                RPCArgOptions{.skip_type_check = true}}
        },
        {"ownerAddress",
            {"ownerAddress", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The Dash address to use for payee updates and proposal voting.\n"
                "The corresponding private key does not have to be known by your wallet.\n"
                "The address must be unused and must differ from the collateralAddress."}
        },
        {"payoutAddress_register",
            {"payoutAddress", RPCArg::Type::ARR, RPCArg::Optional::NO,
                "The Dash address to use for masternode reward payments, or after v24 activation, "
                "an array of payout shares. Not compatible with legacy bls operator key.",
                {
                    {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                        {
                            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The Dash payout address."},
                            {"reward", RPCArg::Type::NUM, RPCArg::Optional::NO, "The payout share in basis points."},
                        }},
                },
                RPCArgOptions{
                    .skip_type_check = true,
                    .oneline_description={"payoutAddress | [{\"address\",\"reward\"},...] (string or array)"},
                    .type_str={"string or array", "string or array"},
                }}
        },
        {"payoutAddress_update",
            {"payoutAddress", RPCArg::Type::ARR, RPCArg::Optional::NO,
                "The Dash address to use for masternode reward payments, or after v24 activation, "
                "an array of payout shares. Not compatible with legacy bls operator key.\n"
                "If set to an empty string, the currently active payout address is reused.",
                {
                    {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                        {
                            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The Dash payout address."},
                            {"reward", RPCArg::Type::NUM, RPCArg::Optional::NO, "The payout share in basis points."},
                        }},
                },
                RPCArgOptions{
                    .skip_type_check = true,
                    .oneline_description={"payoutAddress | [{\"address\",\"reward\"},...] (string or array)"},
                    .type_str={"string or array", "string or array"},
                }}
        },
        {"proTxHash",
            {"proTxHash", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The hash of the initial ProRegTx."}
        },
        {"reason",
            {"reason", RPCArg::Type::NUM, RPCArg::DefaultHint{"Reason is not specified"},
                "The reason for masternode service revocation."}
        },
        {"submit",
            {"submit", RPCArg::Type::BOOL, RPCArg::Default{true},
                "If true, the resulting transaction is sent to the network.",
                RPCArgOptions{.skip_type_check = true}}
        },
        {"votingAddress_register",
            {"votingAddress", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The voting key address. The private key does not have to be known by your wallet.\n"
                "It has to match the private key which is later used when voting on proposals.\n"
                "If set to an empty string, ownerAddress will be used."}
        },
        {"votingAddress_update",
            {"votingAddress", RPCArg::Type::STR, RPCArg::Optional::NO,
                "The voting key address. The private key does not have to be known by your wallet.\n"
                "It has to match the private key which is later used when voting on proposals.\n"
                "If set to an empty string, the currently active voting key address is reused."}
        },
        {"platformNodeID",
            {"platformNodeID", RPCArg::Type::STR, RPCArg::Optional::NO,
                "Platform P2P node ID, derived from P2P public key."}
        },
        {"platformP2PAddrs",
            {"platformP2PAddrs", RPCArg::Type::ARR, RPCArg::Optional::NO,
                "Array of addresses in the form \"ADDR:PORT\" used by Platform for peer-to-peer connection.\n"
                "For a legacy ProTx, pass a bare port number instead (e.g. 26656);\n"
                "the \"ADDR:PORT\" / address-array form requires upgrading to a version 3 ProTx.\n"
                "Where masternodes require IPv4 (mainnet and, by default, regtest), the first entry must use the\n"
                "first coreP2PAddrs address.\n"
                "On mainnet, the first entry must use port 26656.\n"
                "Must be unique on the network. Can be set to an empty string, which will require a ProUpServTx afterwards.",
                {
                    {"address", RPCArg::Type::STR, RPCArg::Optional::NO, ""},
                },
                RPCArgOptions{.skip_type_check = true}}
        },
        {"platformP2PAddrs_update",
            {"platformP2PAddrs", RPCArg::Type::ARR, RPCArg::Optional::NO,
                "Array of addresses in the form \"ADDR:PORT\" used by Platform for peer-to-peer connection.\n"
                "For a legacy ProTx, pass a bare port number instead (e.g. 26656);\n"
                "the \"ADDR:PORT\" / address-array form requires upgrading to a version 3 ProTx.\n"
                "Where masternodes require IPv4 (mainnet and, by default, regtest), the first entry must use the\n"
                "first coreP2PAddrs address.\n"
                "On mainnet, the first entry must use port 26656.\n"
                "Must be unique on the network.",
                {
                    {"address", RPCArg::Type::STR, RPCArg::Optional::NO, ""},
                },
                RPCArgOptions{.skip_type_check = true}}
        },
        {"platformHTTPSAddrs",
            {"platformHTTPSAddrs", RPCArg::Type::ARR, RPCArg::Optional::NO,
                "Array of addresses in the form \"ADDR:PORT\" used by Platform for their HTTPS API.\n"
                "For a legacy ProTx, pass a bare port number instead (e.g. 443);\n"
                "the \"ADDR:PORT\" / address-array form requires upgrading to a version 3 ProTx.\n"
                "Where masternodes require IPv4 (mainnet and, by default, regtest), the first entry must use the\n"
                "first coreP2PAddrs address.\n"
                "On mainnet, the first entry must use port 443.\n"
                "Must be unique on the network. Can be set to an empty string, which will require a ProUpServTx afterwards.",
                {
                    {"address", RPCArg::Type::STR, RPCArg::Optional::NO, ""},
                },
                RPCArgOptions{.skip_type_check = true}}
        },
        {"platformHTTPSAddrs_update",
            {"platformHTTPSAddrs", RPCArg::Type::ARR, RPCArg::Optional::NO,
                "Array of addresses in the form \"ADDR:PORT\" used by Platform for their HTTPS API.\n"
                "For a legacy ProTx, pass a bare port number instead (e.g. 443);\n"
                "the \"ADDR:PORT\" / address-array form requires upgrading to a version 3 ProTx.\n"
                "Where masternodes require IPv4 (mainnet and, by default, regtest), the first entry must use the\n"
                "first coreP2PAddrs address.\n"
                "On mainnet, the first entry must use port 443.\n"
                "Must be unique on the network.",
                {
                    {"address", RPCArg::Type::STR, RPCArg::Optional::NO, ""},
                },
                RPCArgOptions{.skip_type_check = true}}
        },
    };

    auto it = mapParamHelp.find(strParamName);
    if (it == mapParamHelp.end())
        throw std::runtime_error(strprintf("FIXME: WRONG PARAM NAME %s!", strParamName));

    return it->second;
}

#ifdef ENABLE_WALLET
static RPCArg PqKeysArg();
static std::vector<pqmn::CKeyEntry> ParsePqKeys(const UniValue& value, pqmn::Anchor anchor_type, const uint256& anchor);
#endif // ENABLE_WALLET
static std::optional<pqmn::CSecretKey> ParseOptionalPqSeed(const UniValue& value, pqmn::Role role, const std::string& name);

static CBLSSecretKey ParseBLSSecretKey(const std::string& hexKey, const std::string& paramName)
{
    CBLSSecretKey secKey;

    if (!secKey.SetHexStr(hexKey)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s must be a valid BLS secret key", paramName));
    }
    return secKey;
}

static CBLSSecretKey ParseBls24SecretKey(const std::string& hexKey, const std::string& paramName)
{
    CBLSSecretKey secKey;

    if (!secKey.SetHexStr(hexKey, BLSCurve::Bls24_509)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s must be a valid secret key of BLS24-509", paramName));
    }
    return secKey;
}

static UniValue Bls24KeyToJson(const CBLSSecretKey& sk)
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("secret", sk.ToString());
    ret.pushKV("public", sk.GetPublicKey().ToString());
    ret.pushKV("scheme", "bls24-509");
    return ret;
}

static std::vector<RPCResult> Bls24KeyHelp()
{
    return {{RPCResult::Type::STR_HEX, "secret", "Secret key on BLS24-509 (52 bytes)"},
            {RPCResult::Type::STR_HEX, "public", "Public key on BLS24-509 (256 bytes)"},
            {RPCResult::Type::STR, "scheme", "Always \"bls24-509\""}};
}

static CBLSSecretKey Bls24KeyOfSeed(Span<const uint8_t> seed)
{
    std::array<uint8_t, CBLSSecretKey::SizeFor(BLSCurve::Bls24_509)> secret;
    if (!bls24::KeyGen(secret.data(), {seed.data(), seed.size()})) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("seed must be at least %d bytes", bls24::SEED_MIN_SIZE));
    }
    CBLSSecretKey sk;
    sk.SetBytes(secret, BLSCurve::Bls24_509);
    memory_cleanse(secret.data(), secret.size());
    CHECK_NONFATAL(sk.IsValid());
    return sk;
}

static UniValue Bls24SeedToJson(Span<const uint8_t> seed)
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("seed", HexStr(seed));
    ret.pushKVs(Bls24KeyToJson(Bls24KeyOfSeed(seed)));
    return ret;
}

static std::vector<RPCResult> Bls24SeedHelp()
{
    std::vector<RPCResult> help{{RPCResult::Type::STR_HEX, "seed", "The seed that KeyGen made the secret key of"}};
    for (auto& result : Bls24KeyHelp()) {
        help.push_back(std::move(result));
    }
    return help;
}

static RPCHelpMan bls24_generate()
{
    return RPCHelpMan{
        "bls24 generate",
        "\nDraws a 32-byte seed and returns it with the secret/public key pair on BLS24-509 that KeyGen makes of it,\n"
        "the curve of the quorum types named *_bls24.\n",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "", Bls24SeedHelp()},
        RPCExamples{HelpExampleCli("bls24 generate", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::array<uint8_t, bls24::SEED_MIN_SIZE> seed;
            GetStrongRandBytes(seed);
            UniValue ret{Bls24SeedToJson(seed)};
            memory_cleanse(seed.data(), seed.size());
            return ret;
        },
    };
}

static RPCHelpMan bls24_fromseed()
{
    return RPCHelpMan{
        "bls24 fromseed",
        "\nReturns the secret/public key pair on BLS24-509 that KeyGen makes of a seed.\n",
        {
            {"seed", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The seed, of at least 32 bytes"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", Bls24SeedHelp()},
        RPCExamples{HelpExampleCli("bls24 fromseed", "<64 hex characters>")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::vector<uint8_t> seed{ParseHexV(request.params[0], "seed")};
            return Bls24SeedToJson(seed);
        },
    };
}

static RPCHelpMan bls24_fromsecret()
{
    return RPCHelpMan{
        "bls24 fromsecret",
        "\nParses a secret key on BLS24-509 and returns the secret/public key pair.\n",
        {
            {"secret", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The secret key on BLS24-509"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", Bls24KeyHelp()},
        RPCExamples{HelpExampleCli("bls24 fromsecret", "<104 hex characters>")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            return Bls24KeyToJson(ParseBls24SecretKey(request.params[0].get_str(), "secret"));
        },
    };
}

static RPCHelpMan bls24_help()
{
    return RPCHelpMan{"bls24",
        "Set of commands for keys on BLS24-509.\n"
        "To get help on individual commands, use \"help bls24 command\".\n"
        "\nAvailable commands:\n"
        "  generate          - Create a seed and its secret/public key pair on BLS24-509\n"
        "  fromseed          - Return the secret/public key pair on BLS24-509 of a seed\n"
        "  fromsecret        - Parse a secret key on BLS24-509 and return the secret/public key pair\n",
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

#ifdef ENABLE_WALLET
// The shared-masternode helpers and RPCs below all feed into wallet-gated signing (protx
// shared_sign / shared_dissolve), so they are only compiled with wallet support.

static std::vector<interfaces::SharedShareSpec> ParseShares(const UniValue& value, const std::string& paramName)
{
    if (!value.isArray()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s must be an array", paramName));
    }
    const auto& arr = value.get_array();
    if (arr.size() < CProRegTx::MIN_SHARES || arr.size() > CProRegTx::MAX_SHARES) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           strprintf("%s must contain between %d and %d entries", paramName, CProRegTx::MIN_SHARES,
                                     CProRegTx::MAX_SHARES));
    }
    std::vector<interfaces::SharedShareSpec> shares;
    for (size_t i = 0; i < arr.size(); ++i) {
        const UniValue& entry = arr[i];
        if (!entry.isObject()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s entries must be objects", paramName));
        }
        const UniValue& amount_value = entry.find_value("amount");
        const UniValue& refund_value = entry.find_value("refundAddress");
        const UniValue& reward_value = entry.find_value("rewardAddress");
        const UniValue& owner_value = entry.find_value("ownerAddress");
        if (!amount_value.isNum() || !refund_value.isStr() || !owner_value.isStr()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                               strprintf("%s entries must include numeric amount, refundAddress and ownerAddress", paramName));
        }
        interfaces::SharedShareSpec share;
        share.amount = amount_value.getInt<int64_t>();
        share.refund = DecodeDestination(refund_value.get_str());
        if (!IsValidDestination(share.refund)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid refund address: %s", refund_value.get_str()));
        }
        if (reward_value.isStr() && !reward_value.get_str().empty()) {
            share.reward = DecodeDestination(reward_value.get_str());
            if (!IsValidDestination(*share.reward)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid reward address: %s", reward_value.get_str()));
            }
        }
        CTxDestination owner_dest = DecodeDestination(owner_value.get_str());
        const PKHash* owner_pkhash = std::get_if<PKHash>(&owner_dest);
        if (!owner_pkhash) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid share owner address: %s", owner_value.get_str()));
        }
        share.owner = ToKeyID(*owner_pkhash);
        shares.push_back(std::move(share));
    }
    return shares;
}

//! Parse a required index parameter that must fit a uint16_t, as every share and actor index does
static uint16_t ParseShareIndex(const UniValue& value, const std::string& paramName)
{
    const int index{value.getInt<int>()};
    if (index < 0 || index > std::numeric_limits<uint16_t>::max()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s out of range", paramName));
    }
    return static_cast<uint16_t>(index);
}

//! Parse an address a fee is paid from, which the shared masternode RPCs require
static CTxDestination ParseRequiredFeeSource(const UniValue& value)
{
    CTxDestination fee_source{DecodeDestination(value.get_str())};
    if (!IsValidDestination(fee_source)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Dash address: ") + value.get_str());
    }
    return fee_source;
}

static CKeyID ParsePubKeyIDFromAddress(const std::string& strAddress, const std::string& paramName)
{
    CTxDestination dest = DecodeDestination(strAddress);
    const PKHash *pkhash = std::get_if<PKHash>(&dest);
    if (!pkhash) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s must be a valid P2PKH address, not %s", paramName, strAddress));
    }
    return ToKeyID(*pkhash);
}

static CBLSPublicKey ParseBLSPubKey(const std::string& hexKey, const std::string& paramName, bool specific_legacy_bls_scheme)
{
    CBLSPublicKey pubKey;
    // NOLINTNEXTLINE(bls-legacy-scheme)
    if (!pubKey.SetHexStr(hexKey, specific_legacy_bls_scheme ? BLSScheme::Legacy : BLSScheme::Basic)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s must be a valid BLS public key, not %s", paramName, hexKey));
    }
    return pubKey;
}

static std::vector<interfaces::ProviderPayout> ParsePayouts(const UniValue& value, const std::string& paramName)
{
    std::vector<interfaces::ProviderPayout> payouts;
    if (value.isArray()) {
        const auto& arr = value.get_array();
        if (arr.empty()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s must contain at least one entry", paramName));
        }
        if (arr.size() > 8) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s must not contain more than 8 entries", paramName));
        }
        for (size_t i = 0; i < arr.size(); ++i) {
            const UniValue& entry = arr[i];
            if (!entry.isObject()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s entries must be objects", paramName));
            }
            const UniValue& address_value = entry.find_value("address");
            const UniValue& reward_value = entry.find_value("reward");
            if (!address_value.isStr() || !reward_value.isNum()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s entries must include address and numeric reward", paramName));
            }
            CTxDestination dest = DecodeDestination(address_value.get_str());
            if (!IsValidDestination(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid payout address: %s", address_value.get_str()));
            }
            const int64_t reward = reward_value.getInt<int64_t>();
            if (reward < 0 || reward > std::numeric_limits<uint16_t>::max()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "payout reward out of range");
            }
            payouts.push_back({dest, static_cast<uint16_t>(reward)});
        }
    } else {
        CTxDestination destination{DecodeDestination(value.get_str())};
        if (!IsValidDestination(destination)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid payout address: %s", value.get_str()));
        }
        payouts.push_back({destination, MasternodePayoutShare::MAX_REWARD});
    }
    return payouts;
}

static std::unique_ptr<interfaces::Wallet> MakeWalletInterface(const NodeContext& node,
                                                               const std::shared_ptr<CWallet>& wallet)
{
    auto* wallet_loader{CHECK_NONFATAL(node.wallet_loader)};
    return interfaces::MakeWallet(*CHECK_NONFATAL(wallet_loader->context()), wallet);
}

[[noreturn]] static void ThrowProviderTxError(const interfaces::ProviderTxError& provider_error)
{
    using interfaces::ProviderTxErrorCode;
    switch (provider_error.code) {
    case ProviderTxErrorCode::INVALID_PARAMETER:
        throw JSONRPCError(RPC_INVALID_PARAMETER, provider_error.message.original);
    case ProviderTxErrorCode::INVALID_ADDRESS_OR_KEY:
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, provider_error.message.original);
    case ProviderTxErrorCode::FUNDING_ERROR:
        // Preserve the historical protx RPC error code while exposing a useful typed category.
        throw JSONRPCError(RPC_INTERNAL_ERROR, provider_error.message.original);
    case ProviderTxErrorCode::WALLET_ERROR:
        throw JSONRPCError(RPC_WALLET_ERROR, provider_error.message.original);
    case ProviderTxErrorCode::WALLET_UNLOCK_NEEDED:
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, provider_error.message.original);
    case ProviderTxErrorCode::INTERNAL_ERROR:
        throw JSONRPCError(RPC_INTERNAL_ERROR, provider_error.message.original);
    case ProviderTxErrorCode::VERIFY_ERROR:
        throw JSONRPCError(RPC_VERIFY_ERROR, provider_error.message.original);
    case ProviderTxErrorCode::CONSENSUS_REJECTED:
        throw std::runtime_error(provider_error.message.original);
    case ProviderTxErrorCode::BROADCAST_ERROR:
        throw JSONRPCTransactionError(*CHECK_NONFATAL(provider_error.transaction_error), provider_error.message.original);
    }
    NONFATAL_UNREACHABLE();
}

static std::string SubmissionToString(const interfaces::ProviderTxSubmission& submission)
{
    return submission.submitted ? submission.tx->GetHash().GetHex() : EncodeHexTx(*submission.tx);
}

template <typename T>
static T UnwrapOrThrow(interfaces::ProviderTxResult<T> result)
{
    if (const auto* error{std::get_if<interfaces::ProviderTxError>(&result)}) ThrowProviderTxError(*error);
    return std::get<T>(std::move(result));
}

static std::optional<CTxDestination> ParseFeeSource(const UniValue& param)
{
    if (param.isNull()) return std::nullopt;
    CTxDestination fee_source{DecodeDestination(param.get_str())};
    if (!IsValidDestination(fee_source)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Dash address: ") + param.get_str());
    }
    return fee_source;
}

static std::vector<std::string> ParseCoreNetInfo(const UniValue& input, bool optional)
{
    if (input.isStr()) {
        if (input.get_str().empty()) {
            if (!optional) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid param for coreP2PAddrs[0], cannot be empty");
            }
            return {};
        }
        return {input.get_str()};
    }
    if (!input.isArray()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid param for coreP2PAddrs, must be string or array");
    }
    const auto& entries{input.get_array()};
    if (!optional && entries.empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid param for coreP2PAddrs, cannot be empty");
    }
    std::vector<std::string> result;
    result.reserve(entries.size());
    for (size_t index{0}; index < entries.size(); ++index) {
        if (!entries[index].isStr()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                               strprintf("Invalid param for coreP2PAddrs[%zu], must be string", index));
        }
        result.push_back(entries[index].get_str());
    }
    return result;
}

static interfaces::ProviderPlatformEndpoints ParsePlatformNetInfo(const UniValue& input, std::string_view field_name,
                                                                  bool extended_addresses)
{
    if (!input.isArray() && !input.isNum() && !input.isStr()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           strprintf("Invalid param for %s, must be array, number or string", field_name));
    }
    if (input.isArray()) {
        std::vector<std::string> result;
        const auto& entries{input.get_array()};
        if (!entries.empty() && !extended_addresses) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                               strprintf("Invalid param for %s, this ProTx version only accepts a bare port number; "
                                         "the "
                                         "\"ADDR:PORT\" / address-array form requires upgrading to a version 3 ProTx",
                                         field_name));
        }
        result.reserve(entries.size());
        for (size_t index{0}; index < entries.size(); ++index) {
            if (!entries[index].isStr() || entries[index].get_str().find_first_not_of("0123456789") == std::string::npos) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("Invalid param for %s[%zu], must be string", field_name, index));
            }
            result.push_back(entries[index].get_str());
        }
        return result;
    }
    const std::string& value{input.getValStr()};
    if (value.empty()) return std::monostate{};
    int32_t port{0};
    if (ParseInt32(value, &port) && port >= 1 && port <= std::numeric_limits<uint16_t>::max()) {
        return static_cast<uint16_t>(port);
    }
    if (input.isStr() && value.find_first_not_of("0123456789") != std::string::npos)
        return std::vector<std::string>{value};
    throw JSONRPCError(RPC_INVALID_PARAMETER,
                       strprintf("Invalid param for %s, must be a valid port [1-65535]", field_name));
}

static uint160 ParsePlatformNodeID(const UniValue& value)
{
    if (!IsHex(value.get_str())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "platformNodeID must be hexadecimal string");
    }
    uint160 platform_node_id;
    platform_node_id.SetHex(value.get_str());
    return platform_node_id;
}

// forward declaration
namespace {
enum class ProTxRegisterAction
{
    External,
    Fund,
    Prepare,
};
} // anonymous namespace

static UniValue protx_register_common_wrapper(const JSONRPCRequest& request,
                                              const bool specific_legacy_bls_scheme,
                                              ProTxRegisterAction action,
                                              const MnType mnType);

static UniValue protx_update_service_common_wrapper(const JSONRPCRequest& request, const MnType mnType);


static RPCHelpMan protx_register_fund_wrapper(const bool legacy)
{
    std::string rpc_name = legacy ? "register_fund_legacy" : "register_fund";
    std::string rpc_full_name = std::string("protx ").append(rpc_name);
    std::string pubkey_operator = legacy ? "\"0532646990082f4fd639f90387b1551f2c7c39d37392cb9055a06a7e85c1d23692db8f87f827886310bccc1e29db9aee\"" : "\"8532646990082f4fd639f90387b1551f2c7c39d37392cb9055a06a7e85c1d23692db8f87f827886310bccc1e29db9aee\"";
    std::string rpc_example = rpc_name.append(" \"" + EXAMPLE_ADDRESS[0] + "\" \"1.2.3.4:1234\" \"" + EXAMPLE_ADDRESS[1] + "\" ").append(pubkey_operator).append(" \"" + EXAMPLE_ADDRESS[1] + "\" 0 \"" + EXAMPLE_ADDRESS[0] + "\"");
    return RPCHelpMan{rpc_full_name,
        "\nCreates, funds and sends a ProTx to the network. The resulting transaction will move 1000 Dash\n"
        "to the address specified by collateralAddress and will then function as the collateral of your\n"
        "masternode.\n"
        "A few of the limitations you see in the arguments are temporary and might be lifted after DIP3\n"
        "is fully deployed.\n"
        + std::string(legacy ? "\nDEPRECATED: May be removed in a future version, pass config option -deprecatedrpc=legacy_mn to use RPC\n" : "")
        + HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("collateralAddress"),
            GetRpcArg("coreP2PAddrs"),
            GetRpcArg("ownerAddress"),
            legacy ? GetRpcArg("operatorPubKey_register_legacy") : GetRpcArg("operatorPubKey_register"),
            GetRpcArg("votingAddress_register"),
            GetRpcArg("operatorReward"),
            GetRpcArg("payoutAddress_register"),
            GetRpcArg("fundAddress"),
            GetRpcArg("submit"),
            PqKeysArg(),
        },
        {
            RPCResult{"if \"submit\" is not set or set to true",
                RPCResult::Type::STR_HEX, "txid", "The transaction id"},
            RPCResult{"if \"submit\" is set to false",
                RPCResult::Type::STR_HEX, "hex", "The serialized signed ProTx in hex format"},
        },
        RPCExamples{
            HelpExampleCli("protx",  rpc_example)
        },
        [legacy](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    if (legacy && !IsDeprecatedRPCEnabled("legacy_mn")) {
        throw std::runtime_error("DEPRECATED: Pass config option -deprecatedrpc=legacy_mn to enable this RPC");
    }
    return protx_register_common_wrapper(request, self.m_name == "protx register_fund_legacy", ProTxRegisterAction::Fund, MnType::Regular);
},
    };
}

static RPCHelpMan protx_register_fund() {
    return protx_register_fund_wrapper(false);
}

static RPCHelpMan protx_register_fund_legacy() {
    return protx_register_fund_wrapper(true);
}

static RPCHelpMan protx_register_wrapper(bool legacy)
{
    std::string rpc_name = legacy ? "register_legacy" : "register";
    std::string rpc_full_name = std::string("protx ").append(rpc_name);
    std::string pubkey_operator = legacy ? "\"0532646990082f4fd639f90387b1551f2c7c39d37392cb9055a06a7e85c1d23692db8f87f827886310bccc1e29db9aee\"" : "\"8532646990082f4fd639f90387b1551f2c7c39d37392cb9055a06a7e85c1d23692db8f87f827886310bccc1e29db9aee\"";
    std::string rpc_example = rpc_name.append(" \"0123456701234567012345670123456701234567012345670123456701234567\" 0 \"1.2.3.4:1234\" \"" + EXAMPLE_ADDRESS[1] + "\" ").append(pubkey_operator).append(" \"" + EXAMPLE_ADDRESS[1] + "\" 0 \"" + EXAMPLE_ADDRESS[0] + "\"");
    return RPCHelpMan{rpc_full_name,
        "\nSame as \"protx register_fund\", but with an externally referenced collateral.\n"
        "The collateral is specified through \"collateralHash\" and \"collateralIndex\" and must be an unspent\n"
        "transaction output spendable by this wallet. It must also not be used by any other masternode.\n"
        + std::string(legacy ? "\nDEPRECATED: May be removed in a future version, pass config option -deprecatedrpc=legacy_mn to use RPC\n" : "")
        + HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("collateralHash"),
            GetRpcArg("collateralIndex"),
            GetRpcArg("coreP2PAddrs"),
            GetRpcArg("ownerAddress"),
            legacy ? GetRpcArg("operatorPubKey_register_legacy") : GetRpcArg("operatorPubKey_register"),
            GetRpcArg("votingAddress_register"),
            GetRpcArg("operatorReward"),
            GetRpcArg("payoutAddress_register"),
            GetRpcArg("feeSourceAddress"),
            GetRpcArg("submit"),
            PqKeysArg(),
        },
        {
            RPCResult{"if \"submit\" is not set or set to true",
                RPCResult::Type::STR_HEX, "txid", "The transaction id"},
            RPCResult{"if \"submit\" is set to false",
                RPCResult::Type::STR_HEX, "hex", "The serialized signed ProTx in hex format"},
        },
        RPCExamples{
            HelpExampleCli("protx", rpc_example),
        },
        [legacy](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    if (legacy && !IsDeprecatedRPCEnabled("legacy_mn")) {
        throw std::runtime_error("DEPRECATED: Pass config option -deprecatedrpc=legacy_mn to enable this RPC");
    }
    return protx_register_common_wrapper(request, self.m_name == "protx register_legacy", ProTxRegisterAction::External, MnType::Regular);
},
    };
}

static RPCHelpMan protx_register()
{
    return protx_register_wrapper(false);
}

static RPCHelpMan protx_register_legacy()
{
    return protx_register_wrapper(true);
}

static RPCHelpMan protx_register_prepare_wrapper(const bool legacy)
{
    std::string rpc_name = legacy ? "register_prepare_legacy" : "register_prepare";
    std::string rpc_full_name = std::string("protx ").append(rpc_name);
    std::string pubkey_operator = legacy ? "\"0532646990082f4fd639f90387b1551f2c7c39d37392cb9055a06a7e85c1d23692db8f87f827886310bccc1e29db9aee\"" : "\"8532646990082f4fd639f90387b1551f2c7c39d37392cb9055a06a7e85c1d23692db8f87f827886310bccc1e29db9aee\"";
    std::string rpc_example = rpc_name.append(" \"0123456701234567012345670123456701234567012345670123456701234567\" 0 \"1.2.3.4:1234\" \"" + EXAMPLE_ADDRESS[1] + "\" ").append(pubkey_operator).append(" \"" + EXAMPLE_ADDRESS[1] + "\" 0 \"" + EXAMPLE_ADDRESS[0] + "\"");
    return RPCHelpMan{rpc_full_name,
        "\nCreates an unsigned ProTx and a message that must be signed externally\n"
        "with the private key that corresponds to collateralAddress to prove collateral ownership.\n"
        "The prepared transaction will also contain inputs and outputs to cover fees.\n"
        + std::string(legacy ? "\nDEPRECATED: May be removed in a future version, pass config option -deprecatedrpc=legacy_mn to use RPC\n" : ""),
        {
            GetRpcArg("collateralHash"),
            GetRpcArg("collateralIndex"),
            GetRpcArg("coreP2PAddrs"),
            GetRpcArg("ownerAddress"),
            legacy ? GetRpcArg("operatorPubKey_register_legacy") : GetRpcArg("operatorPubKey_register"),
            GetRpcArg("votingAddress_register"),
            GetRpcArg("operatorReward"),
            GetRpcArg("payoutAddress_register"),
            GetRpcArg("feeSourceAddress"),
            PqKeysArg(),
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "tx", "The serialized unsigned ProTx in hex format"},
                {RPCResult::Type::STR_HEX, "collateralAddress", "The collateral address"},
                {RPCResult::Type::STR_HEX, "signMessage", "The string message that needs to be signed with the collateral key"},
            }},
        RPCExamples{
            HelpExampleCli("protx", rpc_example)
        },
        [legacy](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    if (legacy && !IsDeprecatedRPCEnabled("legacy_mn")) {
        throw std::runtime_error("DEPRECATED: Pass config option -deprecatedrpc=legacy_mn to enable this RPC");
    }
    return protx_register_common_wrapper(request, self.m_name == "protx register_prepare_legacy", ProTxRegisterAction::Prepare, MnType::Regular);
},
    };
}

static RPCHelpMan protx_register_prepare()
{
    return protx_register_prepare_wrapper(false);
}

static RPCHelpMan protx_register_prepare_legacy()
{
    return protx_register_prepare_wrapper(true);
}

static RPCHelpMan protx_register_fund_evo()
{
    const std::string command_name{"protx register_fund_evo"};
    return RPCHelpMan{
        command_name,
        "\nCreates, funds and sends a ProTx to the network. The resulting transaction will move 4000 Dash\n"
        "to the address specified by collateralAddress and will then function as the collateral of your\n"
        "EvoNode.\n"
        "A few of the limitations you see in the arguments are temporary and might be lifted after DIP3\n"
        "is fully deployed.\n" +
            HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("collateralAddress"),
            GetRpcArg("coreP2PAddrs"),
            GetRpcArg("ownerAddress"),
            GetRpcArg("operatorPubKey_register"),
            GetRpcArg("votingAddress_register"),
            GetRpcArg("operatorReward"),
            GetRpcArg("payoutAddress_register"),
            GetRpcArg("platformNodeID"),
            GetRpcArg("platformP2PAddrs"),
            GetRpcArg("platformHTTPSAddrs"),
            GetRpcArg("fundAddress"),
            GetRpcArg("submit"),
            PqKeysArg(),
        },
        {
            RPCResult{"if \"submit\" is not set or set to true",
                RPCResult::Type::STR_HEX, "txid", "The transaction id"},
            RPCResult{"if \"submit\" is set to false",
                RPCResult::Type::STR_HEX, "hex", "The serialized signed ProTx in hex format"},
        },
        RPCExamples{
            HelpExampleCli("protx", "register_fund_evo \"" + EXAMPLE_ADDRESS[0] + "\" \"1.2.3.4:1234\" \"" + EXAMPLE_ADDRESS[1] + "\" \"93746e8731c57f87f79b3620a7982924e2931717d49540a85864bd543de11c43fb868fd63e501a1db37e19ed59ae6db4\" \"" + EXAMPLE_ADDRESS[1] + "\" 0 \"" + EXAMPLE_ADDRESS[0] + "\" \"f2dbd9b0a1f541a7c44d34a58674d0262f5feca5\" 22821 22822")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    return protx_register_common_wrapper(request, false, ProTxRegisterAction::Fund, MnType::Evo);
},
    };
}

static RPCHelpMan protx_register_evo()
{
    const std::string command_name{"protx register_evo"};
    return RPCHelpMan{
        command_name,
        "\nSame as \"protx register_fund_evo\", but with an externally referenced collateral.\n"
        "The collateral is specified through \"collateralHash\" and \"collateralIndex\" and must be an unspent\n"
        "transaction output spendable by this wallet. It must also not be used by any other masternode.\n" +
            HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("collateralHash"),
            GetRpcArg("collateralIndex"),
            GetRpcArg("coreP2PAddrs"),
            GetRpcArg("ownerAddress"),
            GetRpcArg("operatorPubKey_register"),
            GetRpcArg("votingAddress_register"),
            GetRpcArg("operatorReward"),
            GetRpcArg("payoutAddress_register"),
            GetRpcArg("platformNodeID"),
            GetRpcArg("platformP2PAddrs"),
            GetRpcArg("platformHTTPSAddrs"),
            GetRpcArg("feeSourceAddress"),
            GetRpcArg("submit"),
            PqKeysArg(),
        },
        {
            RPCResult{"if \"submit\" is not set or set to true",
                RPCResult::Type::STR_HEX, "txid", "The transaction id"},
            RPCResult{"if \"submit\" is set to false",
                RPCResult::Type::STR_HEX, "hex", "The serialized signed ProTx in hex format"},
        },
        RPCExamples{
            HelpExampleCli("protx", "register_evo \"0123456701234567012345670123456701234567012345670123456701234567\" 0 \"1.2.3.4:1234\" \"" + EXAMPLE_ADDRESS[1] + "\" \"93746e8731c57f87f79b3620a7982924e2931717d49540a85864bd543de11c43fb868fd63e501a1db37e19ed59ae6db4\" \"" + EXAMPLE_ADDRESS[1] + "\" 0 \"" + EXAMPLE_ADDRESS[0] + "\" \"f2dbd9b0a1f541a7c44d34a58674d0262f5feca5\" 22821 22822")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    return protx_register_common_wrapper(request, false, ProTxRegisterAction::External, MnType::Evo);
},
    };
}

static RPCHelpMan protx_register_prepare_evo()
{
    const std::string command_name{"protx register_prepare_evo"};
    return RPCHelpMan{
        command_name,
        "\nCreates an unsigned ProTx and a message that must be signed externally\n"
        "with the private key that corresponds to collateralAddress to prove collateral ownership.\n"
        "The prepared transaction will also contain inputs and outputs to cover fees.\n",
        {
            GetRpcArg("collateralHash"),
            GetRpcArg("collateralIndex"),
            GetRpcArg("coreP2PAddrs"),
            GetRpcArg("ownerAddress"),
            GetRpcArg("operatorPubKey_register"),
            GetRpcArg("votingAddress_register"),
            GetRpcArg("operatorReward"),
            GetRpcArg("payoutAddress_register"),
            GetRpcArg("platformNodeID"),
            GetRpcArg("platformP2PAddrs"),
            GetRpcArg("platformHTTPSAddrs"),
            GetRpcArg("feeSourceAddress"),
            PqKeysArg(),
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                                              {RPCResult::Type::STR_HEX, "tx", "The serialized unsigned ProTx in hex format"},
                                              {RPCResult::Type::STR_HEX, "collateralAddress", "The collateral address"},
                                              {RPCResult::Type::STR_HEX, "signMessage", "The string message that needs to be signed with the collateral key"},
                                          }},
        RPCExamples{HelpExampleCli("protx", "register_prepare_evo \"0123456701234567012345670123456701234567012345670123456701234567\" 0 \"1.2.3.4:1234\" \"" + EXAMPLE_ADDRESS[1] + "\" \"93746e8731c57f87f79b3620a7982924e2931717d49540a85864bd543de11c43fb868fd63e501a1db37e19ed59ae6db4\" \"" + EXAMPLE_ADDRESS[1] + "\" 0 \"" + EXAMPLE_ADDRESS[0] + "\" \"f2dbd9b0a1f541a7c44d34a58674d0262f5feca5\" 22821 22822")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    return protx_register_common_wrapper(request, false, ProTxRegisterAction::Prepare, MnType::Evo);
},
    };
}

static UniValue protx_register_common_wrapper(const JSONRPCRequest& request,
                                              const bool specific_legacy_bls_scheme,
                                              const ProTxRegisterAction action,
                                              const MnType mnType)
{
    NodeContext& node{EnsureAnyNodeContext(request.context)};
    std::shared_ptr<CWallet> const pwallet{GetWalletForJSONRPCRequest(request)};
    if (!pwallet) return UniValue::VNULL;
    EnsureWalletIsUnlocked(*pwallet);

    interfaces::ProviderRegistrationRequest typed_request;
    typed_request.type = mnType;
    typed_request.use_legacy_bls_scheme = specific_legacy_bls_scheme;
    size_t paramIdx{0};
    if (action == ProTxRegisterAction::Fund) {
        CTxDestination collateral_destination{DecodeDestination(request.params[paramIdx].get_str())};
        if (!IsValidDestination(collateral_destination)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                               strprintf("invalid collateral address: %s", request.params[paramIdx].get_str()));
        }
        typed_request.collateral = interfaces::FundProviderCollateral{collateral_destination};
        paramIdx++;
    } else {
        const uint256 collateral_hash{ParseHashV(request.params[paramIdx], "collateralHash")};
        const int32_t collateral_index{request.params[paramIdx + 1].getInt<int>()};
        if (collateral_hash.IsNull() || collateral_index < 0) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                               strprintf("invalid hash or index: %s-%d", collateral_hash.ToString(), collateral_index));
        }
        typed_request.collateral = interfaces::ExistingProviderCollateral{
            COutPoint{collateral_hash, static_cast<uint32_t>(collateral_index)}};
        paramIdx += 2;
    }

    typed_request.net_info.core_p2p = ParseCoreNetInfo(request.params[paramIdx], /*optional=*/true);
    typed_request.owner_key = ParsePubKeyIDFromAddress(request.params[paramIdx + 1].get_str(), "owner address");
    typed_request.operator_key = ParseBLSPubKey(request.params[paramIdx + 2].get_str(), "operator BLS address",
                                                specific_legacy_bls_scheme);
    typed_request.voting_key = typed_request.owner_key;
    if (!request.params[paramIdx + 3].get_str().empty()) {
        typed_request.voting_key = ParsePubKeyIDFromAddress(request.params[paramIdx + 3].get_str(), "voting address");
    }

    int64_t operatorReward;
    if (!ParseFixedPoint(request.params[paramIdx + 4].getValStr(), 2, &operatorReward)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "operatorReward must be a number");
    }
    if (operatorReward < 0 || operatorReward > 10000) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "operatorReward must be between 0 and 100");
    }
    typed_request.operator_reward = static_cast<uint16_t>(operatorReward);
    const auto capabilities{evo::provider::GetCapabilities(node, /*basic_override=*/!specific_legacy_bls_scheme)};
    typed_request.uses_extended_payouts = request.params[paramIdx + 5].isArray();
    if (typed_request.uses_extended_payouts && !capabilities.extended_addresses) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "payouts array requires provider transaction version 3");
    }
    typed_request.payouts = ParsePayouts(request.params[paramIdx + 5], "payouts");

    if (mnType == MnType::Evo) {
        typed_request.platform_node_id = ParsePlatformNodeID(request.params[paramIdx + 6]);
        typed_request.net_info.platform_p2p = ParsePlatformNetInfo(request.params[paramIdx + 7], "platformP2PAddrs",
                                                                   capabilities.extended_addresses);
        typed_request.net_info.platform_https = ParsePlatformNetInfo(request.params[paramIdx + 8], "platformHTTPSAddrs",
                                                                     capabilities.extended_addresses);
        paramIdx += 3;
    }

    typed_request.fee_source = ParseFeeSource(request.params[paramIdx + 6]);
    if ((action == ProTxRegisterAction::External || action == ProTxRegisterAction::Fund) &&
        !request.params[paramIdx + 7].isNull()) {
        typed_request.submit = ParseBoolV(request.params[paramIdx + 7], "submit");
    }
    // Lattice keys follow the arguments the command always had
    if (const size_t pq_idx{paramIdx + (action == ProTxRegisterAction::Prepare ? 7 : 8)}; request.params.size() > pq_idx) {
        typed_request.pq_keys = ParsePqKeys(request.params[pq_idx], pqmn::Anchor::REGISTRATION,
                                            pqmn::RegistrationAnchor(typed_request.owner_key,
                                                                     typed_request.operator_key.ToBytes(BLSScheme::Basic),
                                                                     typed_request.voting_key));
    }

    auto wallet_interface{MakeWalletInterface(node, pwallet)};
    if (action == ProTxRegisterAction::Prepare) {
        const auto prepared{UnwrapOrThrow(evo::provider::PrepareRegistration(node, *wallet_interface, typed_request))};
        UniValue response{UniValue::VOBJ};
        response.pushKV("tx", EncodeHexTx(*prepared.tx));
        response.pushKV("collateralAddress", EncodeDestination(prepared.collateral_address));
        response.pushKV("signMessage", prepared.sign_message);
        return response;
    }
    return SubmissionToString(UnwrapOrThrow(evo::provider::Register(node, *wallet_interface, typed_request)));
}

static RPCHelpMan protx_register_submit()
{
    return RPCHelpMan{
        "protx register_submit",
        "\nCombines the unsigned ProTx and a signature of the signMessage, signs all inputs\n"
        "which were added to cover fees and submits the resulting transaction to the network.\n"
        "Note: See \"help protx register_prepare\" for more info about creating a ProTx and a message to sign.\n" +
            HELP_REQUIRING_PASSPHRASE,
        {
            {"tx", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The serialized unsigned ProTx in hex format."},
            {"sig", RPCArg::Type::STR, RPCArg::Optional::NO,
             "The signature signed with the collateral key. Must be in base64 format."},
        },
        RPCResult{RPCResult::Type::STR_HEX, "txid", "The transaction id"},
        RPCExamples{HelpExampleCli("protx", "register_submit \"tx\" \"sig\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            NodeContext& node{EnsureAnyNodeContext(request.context)};
            const std::shared_ptr<CWallet> wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return UniValue::VNULL;
            EnsureWalletIsUnlocked(*wallet);

            CMutableTransaction tx;
            if (!DecodeHexTx(tx, request.params[0].get_str())) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "transaction not deserializable");
            }
            auto opt_vchSig{DecodeBase64(request.params[1].get_str())};
            if (!opt_vchSig.has_value()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "malformed base64 encoding");
            }

            auto wallet_interface{MakeWalletInterface(node, wallet)};
            return SubmissionToString(UnwrapOrThrow(evo::provider::SubmitRegistration(
                node, *wallet_interface, MakeTransactionRef(std::move(tx)), *opt_vchSig)));
        },
    };
}

static RPCHelpMan protx_update_service()
{
    return RPCHelpMan{"protx update_service",
        "\nCreates and sends a ProUpServTx to the network. This will update the IP address\n"
        "of a masternode.\n"
        "If this is done for a masternode that got PoSe-banned, the ProUpServTx will also revive this masternode.\n"
        + HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("proTxHash"),
            GetRpcArg("coreP2PAddrs_update"),
            GetRpcArg("operatorKey"),
            GetRpcArg("operatorPayoutAddress"),
            GetRpcArg("feeSourceAddress"),
            GetRpcArg("submit"),
            GetRpcArg("pqOperatorSeed"),
        },
        {
            RPCResult{"if \"submit\" is not set or set to true",
                RPCResult::Type::STR_HEX, "txid", "The transaction id"},
            RPCResult{"if \"submit\" is set to false",
                RPCResult::Type::STR_HEX, "hex", "The serialized signed ProTx in hex format"},
        },
        RPCExamples{
            HelpExampleCli("protx", "update_service \"0123456701234567012345670123456701234567012345670123456701234567\" \"1.2.3.4:1234\" 5a2e15982e62f1e0b7cf9783c64cf7e3af3f90a52d6c40f6f95d624c0b1621cd")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    return protx_update_service_common_wrapper(request, MnType::Regular);
},
    };
}

static RPCHelpMan protx_update_service_evo()
{
    const std::string command_name{"protx update_service_evo"};
    return RPCHelpMan{
        command_name,
        "\nCreates and sends a ProUpServTx to the network. This will update the IP address and the Platform fields\n"
        "of an EvoNode.\n"
        "If this is done for an EvoNode that got PoSe-banned, the ProUpServTx will also revive this EvoNode.\n" +
            HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("proTxHash"),
            GetRpcArg("coreP2PAddrs_update"),
            GetRpcArg("operatorKey"),
            GetRpcArg("platformNodeID"),
            GetRpcArg("platformP2PAddrs_update"),
            GetRpcArg("platformHTTPSAddrs_update"),
            GetRpcArg("operatorPayoutAddress"),
            GetRpcArg("feeSourceAddress"),
            GetRpcArg("submit"),
            GetRpcArg("pqOperatorSeed"),
        },
        {
            RPCResult{"if \"submit\" is not set or set to true",
                RPCResult::Type::STR_HEX, "txid", "The transaction id"},
            RPCResult{"if \"submit\" is set to false",
                RPCResult::Type::STR_HEX, "hex", "The serialized signed ProTx in hex format"},
        },
        RPCExamples{
            HelpExampleCli("protx", "update_service_evo \"0123456701234567012345670123456701234567012345670123456701234567\" \"1.2.3.4:1234\" \"5a2e15982e62f1e0b7cf9783c64cf7e3af3f90a52d6c40f6f95d624c0b1621cd\" \"f2dbd9b0a1f541a7c44d34a58674d0262f5feca5\" 22821 22822")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    return protx_update_service_common_wrapper(request, MnType::Evo);
},
    };
}

static UniValue protx_update_service_common_wrapper(const JSONRPCRequest& request, const MnType mnType)
{
    NodeContext& node{EnsureAnyNodeContext(request.context)};
    std::shared_ptr<CWallet> const wallet{GetWalletForJSONRPCRequest(request)};
    if (!wallet) return UniValue::VNULL;
    EnsureWalletIsUnlocked(*wallet);

    interfaces::ProviderUpdateServiceRequest typed_request;
    typed_request.type = mnType;
    typed_request.pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
    typed_request.net_info.core_p2p = ParseCoreNetInfo(request.params[1], /*optional=*/false);
    typed_request.operator_key = ParseBLSSecretKey(request.params[2].get_str(), "operatorKey");

    size_t paramIdx{3};
    if (mnType == MnType::Evo) {
        const auto capabilities{evo::provider::GetCapabilities(node)};
        typed_request.platform_node_id = ParsePlatformNodeID(request.params[paramIdx]);
        typed_request.net_info.platform_p2p = ParsePlatformNetInfo(request.params[paramIdx + 1], "platformP2PAddrs",
                                                                   capabilities.extended_addresses);
        typed_request.net_info.platform_https = ParsePlatformNetInfo(request.params[paramIdx + 2], "platformHTTPSAddrs",
                                                                     capabilities.extended_addresses);
        paramIdx += 3;
    }

    if (!request.params[paramIdx].isNull() && !request.params[paramIdx].get_str().empty()) {
        CTxDestination payout_destination{DecodeDestination(request.params[paramIdx].get_str())};
        if (!IsValidDestination(payout_destination)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                               strprintf("invalid operator payout address: %s", request.params[paramIdx].get_str()));
        }
        typed_request.operator_payout = payout_destination;
    }
    typed_request.fee_source = ParseFeeSource(request.params[paramIdx + 1]);
    if (!request.params[paramIdx + 2].isNull()) {
        typed_request.submit = ParseBoolV(request.params[paramIdx + 2], "submit");
    }
    typed_request.pq_operator_key = ParseOptionalPqSeed(request.params[paramIdx + 3], pqmn::Role::OPERATOR, "pqOperatorSeed");

    auto wallet_interface{MakeWalletInterface(node, wallet)};
    return SubmissionToString(UnwrapOrThrow(evo::provider::UpdateService(node, *wallet_interface, typed_request)));
}

static RPCHelpMan protx_update_registrar_wrapper(const bool specific_legacy_bls_scheme)
{
    std::string rpc_name = specific_legacy_bls_scheme ? "update_registrar_legacy" : "update_registrar";
    std::string rpc_full_name = std::string("protx ").append(rpc_name);
    std::string pubkey_operator = specific_legacy_bls_scheme ? "\"0532646990082f4fd639f90387b1551f2c7c39d37392cb9055a06a7e85c1d23692db8f87f827886310bccc1e29db9aee\"" : "\"8532646990082f4fd639f90387b1551f2c7c39d37392cb9055a06a7e85c1d23692db8f87f827886310bccc1e29db9aee\"";
    std::string rpc_example = rpc_name.append(" \"0123456701234567012345670123456701234567012345670123456701234567\" ").append(pubkey_operator).append(" \"" + EXAMPLE_ADDRESS[1] + "\"");
    return RPCHelpMan{
        rpc_full_name,
        "\nCreates and sends a ProUpRegTx to the network. This will update the operator key, voting key and payout\n"
        "address of the masternode specified by \"proTxHash\".\n"
        "The owner key of the masternode must be known to your wallet.\n" +
            std::string(specific_legacy_bls_scheme ? "\nDEPRECATED: May be removed in a future version, pass config "
                                                     "option -deprecatedrpc=legacy_mn to use RPC\n"
                                                   : "") +
            HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("proTxHash"),
            specific_legacy_bls_scheme ? GetRpcArg("operatorPubKey_update_legacy") : GetRpcArg("operatorPubKey_update"),
            GetRpcArg("votingAddress_update"),
            GetRpcArg("payoutAddress_update"),
            GetRpcArg("feeSourceAddress"),
            GetRpcArg("submit"),
            GetRpcArg("pqOwnerSeed"),
        },
        {
            RPCResult{"if \"submit\" is not set or set to true", RPCResult::Type::STR_HEX, "txid", "The transaction id"},
            RPCResult{"if \"submit\" is set to false", RPCResult::Type::STR_HEX, "hex",
                      "The serialized signed ProTx in hex format"},
        },
        RPCExamples{HelpExampleCli("protx", rpc_example)},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const bool use_legacy{self.m_name == "protx update_registrar_legacy"};
            if (use_legacy && !IsDeprecatedRPCEnabled("legacy_mn")) {
                throw std::runtime_error("DEPRECATED: Pass config option -deprecatedrpc=legacy_mn to enable this RPC");
            }

            NodeContext& node{EnsureAnyNodeContext(request.context)};
            std::shared_ptr<CWallet> const wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return UniValue::VNULL;
            EnsureWalletIsUnlocked(*wallet);

            interfaces::ProviderUpdateRegistrarRequest typed_request;
            typed_request.pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
            typed_request.use_legacy_bls_scheme = use_legacy;
            if (!request.params[1].get_str().empty()) {
                typed_request.operator_key = ParseBLSPubKey(request.params[1].get_str(), "operator BLS address",
                                                            use_legacy);
            }
            if (!request.params[2].get_str().empty()) {
                typed_request.voting_key = ParsePubKeyIDFromAddress(request.params[2].get_str(), "voting address");
            }
            if (request.params[3].isArray() || !request.params[3].get_str().empty()) {
                typed_request.uses_extended_payouts = request.params[3].isArray();
                if (typed_request.uses_extended_payouts &&
                    !evo::provider::GetCapabilities(node, /*basic_override=*/!use_legacy).extended_addresses) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "payouts array requires provider transaction version 3");
                }
                typed_request.payouts = ParsePayouts(request.params[3], "payouts");
            }
            typed_request.fee_source = ParseFeeSource(request.params[4]);
            if (!request.params[5].isNull()) {
                typed_request.submit = ParseBoolV(request.params[5], "submit");
            }
            typed_request.pq_owner_key = ParseOptionalPqSeed(request.params[6], pqmn::Role::OWNER, "pqOwnerSeed");

            auto wallet_interface{MakeWalletInterface(node, wallet)};
            return SubmissionToString(
                UnwrapOrThrow(evo::provider::UpdateRegistrar(node, *wallet_interface, typed_request)));
        },
    };
}

static RPCHelpMan protx_update_registrar()
{
    return protx_update_registrar_wrapper(false);
}

static RPCHelpMan protx_update_registrar_legacy()
{
    return protx_update_registrar_wrapper(true);
}

static RPCHelpMan protx_revoke()
{
    return RPCHelpMan{
        "protx revoke",
        "\nCreates and sends a ProUpRevTx to the network. This will revoke the operator key of the masternode and\n"
        "put it into the PoSe-banned state. It will also set the service field of the masternode\n"
        "to zero. Use this in case your operator key got compromised or you want to stop providing your service\n"
        "to the masternode owner.\n" +
            HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("proTxHash"),
            GetRpcArg("operatorKey"),
            GetRpcArg("reason"),
            GetRpcArg("feeSourceAddress"),
            GetRpcArg("submit"),
            GetRpcArg("pqOperatorSeed"),
        },
        {
            RPCResult{"if \"submit\" is not set or set to true", RPCResult::Type::STR_HEX, "txid", "The transaction id"},
            RPCResult{"if \"submit\" is set to false", RPCResult::Type::STR_HEX, "hex",
                      "The serialized signed ProTx in hex format"},
        },
        RPCExamples{HelpExampleCli("protx",
                                   "revoke \"0123456701234567012345670123456701234567012345670123456701234567\" "
                                   "\"072f36a77261cdd5d64c32d97bac417540eddca1d5612f416feb07ff75a8e240\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            NodeContext& node{EnsureAnyNodeContext(request.context)};
            std::shared_ptr<CWallet> const pwallet{GetWalletForJSONRPCRequest(request)};
            if (!pwallet) return UniValue::VNULL;
            EnsureWalletIsUnlocked(*pwallet);

            interfaces::ProviderRevokeRequest typed_request;
            typed_request.pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
            typed_request.operator_key = ParseBLSSecretKey(request.params[1].get_str(), "operatorKey");
            if (!request.params[2].isNull()) {
                const int32_t nReason{request.params[2].getInt<int>()};
                if (nReason < 0 || nReason > CProUpRevTx::REASON_LAST) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("invalid reason %d, must be between 0 and %d",
                                                                        nReason, CProUpRevTx::REASON_LAST));
                }
                typed_request.reason = static_cast<uint16_t>(nReason);
            }
            typed_request.fee_source = ParseFeeSource(request.params[3]);
            if (!request.params[4].isNull()) {
                typed_request.submit = ParseBoolV(request.params[4], "submit");
            }
            typed_request.pq_operator_key = ParseOptionalPqSeed(request.params[5], pqmn::Role::OPERATOR, "pqOperatorSeed");

            auto wallet_interface{MakeWalletInterface(node, pwallet)};
            return SubmissionToString(UnwrapOrThrow(evo::provider::Revoke(node, *wallet_interface, typed_request)));
        },
    };
}

static RPCHelpMan protx_shared_sign()
{
    return RPCHelpMan{"protx shared_sign",
        "\nSigns a shared masternode transaction (shared ProRegTx, unanimous ProDisTx or ProUpSharedRegTx)\n"
        "with every share owner key this wallet holds and returns the produced signatures. The transaction\n"
        "itself is not modified; pass the signatures to \"protx shared_combine\".\n"
        "Only the multi-party flows pass through here: a unilateral dissolution is built, signed and\n"
        "submitted in one step by \"protx shared_dissolve\" and never needs shared_sign.\n"
        "A dissolution is signed only when it returns every share's principal to its refund address, less\n"
        "the fee from the actor's share, as \"protx shared_dissolve_prepare\" builds it.\n"
        + HELP_REQUIRING_PASSPHRASE,
        {
            {"tx", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The serialized transaction in hex format."},
            {"allowTimeLocks", RPCArg::Type::BOOL, RPCArg::Default{false}, "Sign a registration or dissolution carrying an unsatisfied lock time or a relative (BIP68) input lock. The signed digest commits to these fields, so a lock a co-signer failed to notice delays when the transaction can confirm.",
             RPCArgOptions{.skip_type_check = true}},
        },
        RPCResult{RPCResult::Type::OBJ, "", "",
        {
            {RPCResult::Type::STR, "type", "What is being signed: \"registration\", \"dissolution\" or \"registrarUpdate\""},
            {RPCResult::Type::OBJ, "terms", "The decoded payload being consented to (see the matching special transaction JSON)", {}, /*skip_type_check=*/true},
            {RPCResult::Type::STR, "warning", /*optional=*/true, "Present for a registration whose earlyPenalty is zero: any participant can force an early exit at no cost beyond the transaction fee"},
            {RPCResult::Type::ARR, "signatures", "One entry per share owner key this wallet holds",
            {
                {RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::NUM, "shareIndex", "Index into the share table"},
                    {RPCResult::Type::STR, "signature", "Base64-encoded signature by this share's owner key"},
                }},
            }},
        }},
        RPCExamples{HelpExampleCli("protx", "shared_sign \"tx\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);

    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;
    EnsureWalletIsUnlocked(*pwallet);

    CMutableTransaction tx;
    if (!DecodeHexTx(tx, request.params[0].get_str())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "transaction not deserializable");
    }
    interfaces::SharedSignRequest typed_request;
    typed_request.tx = MakeTransactionRef(std::move(tx));
    typed_request.allow_time_locks = request.params[1].isNull() ? false
                                                                : ParseBoolV(request.params[1], "allowTimeLocks");

    auto wallet_interface{MakeWalletInterface(node, pwallet)};
    const auto signed_result{UnwrapOrThrow(evo::provider::SignShared(node, *wallet_interface, typed_request))};

    // A readable summary of the terms, so a co-signer can review what the signature commits to
    const CTransaction& signed_tx{*typed_request.tx};
    UniValue ret(UniValue::VOBJ);
    switch (signed_result.kind) {
    case interfaces::SharedSignResult::Kind::Registration:
        ret.pushKV("type", "registration");
        ret.pushKV("terms", CHECK_NONFATAL(GetTxPayload<CProRegTx>(signed_tx))->ToJson());
        break;
    case interfaces::SharedSignResult::Kind::Dissolution: {
        ret.pushKV("type", "dissolution");
        // The digest covers the outputs directly, so show them with the payload
        UniValue terms{CHECK_NONFATAL(GetTxPayload<CProDisTx>(signed_tx))->ToJson()};
        UniValue outputs(UniValue::VARR);
        for (const auto& out : signed_tx.vout) {
            UniValue o(UniValue::VOBJ);
            CTxDestination dest;
            o.pushKV("address", ExtractDestination(out.scriptPubKey, dest) ? EncodeDestination(dest) : HexStr(out.scriptPubKey));
            o.pushKV("amount", ValueFromAmount(out.nValue));
            outputs.push_back(o);
        }
        terms.pushKV("outputs", outputs);
        ret.pushKV("terms", terms);
        break;
    }
    case interfaces::SharedSignResult::Kind::RegistrarUpdate:
        ret.pushKV("type", "registrarUpdate");
        ret.pushKV("terms", CHECK_NONFATAL(GetTxPayload<CProUpSharedRegTx>(signed_tx))->ToJson());
        break;
    }
    if (signed_result.warning) {
        ret.pushKV("warning", *signed_result.warning);
    }

    UniValue signatures(UniValue::VARR);
    for (const auto& signature : signed_result.signatures) {
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("shareIndex", static_cast<uint64_t>(signature.share_index));
        entry.pushKV("signature", EncodeBase64(signature.signature));
        signatures.push_back(entry);
    }
    ret.pushKV("signatures", signatures);
    return ret;
},
    };
}

static RPCHelpMan protx_shared_dissolve()
{
    return RPCHelpMan{"protx shared_dissolve",
        "\nCreates, signs and optionally submits a unilateral ProDisTx that dissolves a shared masternode,\n"
        "refunding every participant's principal to its immutable refund script. During the early period a\n"
        "unilateral dissolution pays the configured penalty, redistributed pro-rata to the other shares.\n"
        "The wallet must hold the actor share's owner key. With submit=false the signed transaction hex is\n"
        "returned instead, which can be stored offline as a standby dissolution: ProDisTx validity is\n"
        "monotone, so a transaction that is valid now stays valid forever.\n"
        + HELP_REQUIRING_PASSPHRASE,
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hash of the initial ProRegTx."},
            {"actorIndex", RPCArg::Type::NUM, RPCArg::Optional::NO, "Index into the share table of the dissolving participant."},
            {"fee", RPCArg::Type::NUM, RPCArg::Default{100000}, "Transaction fee in duffs, paid from the actor's share. At most 1000000 duffs (consensus ceiling)."},
            {"submit", RPCArg::Type::BOOL, RPCArg::Default{true}, "Submit the transaction to the network.",
             RPCArgOptions{.skip_type_check = true}},
            {"payPenalty", RPCArg::Type::BOOL, RPCArg::DefaultHint{"determined by the current height"}, "Pay the early-period penalty. Pass true to build a standby valid at any height, false for one valid only after the early period ends.",
             RPCArgOptions{.skip_type_check = true}},
        },
        RPCResult{RPCResult::Type::STR_HEX, "result", "The transaction id if submitted, otherwise the signed transaction hex"},
        RPCExamples{HelpExampleCli("protx", "shared_dissolve \"proTxHash\" 0")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);

    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;
    EnsureWalletIsUnlocked(*pwallet);

    interfaces::SharedDissolveRequest typed_request;
    typed_request.pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
    typed_request.actor_index = ParseShareIndex(request.params[1], "actorIndex");
    typed_request.fee = request.params[2].isNull() ? 100000 : request.params[2].getInt<int64_t>();
    typed_request.submit = request.params[3].isNull() ? true : ParseBoolV(request.params[3], "submit");
    if (!request.params[4].isNull()) {
        typed_request.pay_penalty = ParseBoolV(request.params[4], "payPenalty");
    }

    auto wallet_interface{MakeWalletInterface(node, pwallet)};
    return SubmissionToString(UnwrapOrThrow(evo::provider::DissolveShared(node, *wallet_interface, typed_request)));
},
    };
}

static RPCHelpMan protx_shared_update_share()
{
    return RPCHelpMan{"protx shared_update_share",
        "\nCreates and sends a ProUpShareTx updating one collateral share's reward script. Only the share's\n"
        "owner key (which this wallet must hold) can update it; all other share fields are immutable.\n"
        + HELP_REQUIRING_PASSPHRASE,
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hash of the initial ProRegTx."},
            {"shareIndex", RPCArg::Type::NUM, RPCArg::Optional::NO, "Index into the share table of the share to update."},
            {"rewardAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "The new reward address. To reset rewards, provide the share's refund address."},
            {"feeSourceAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "Wallet address to pay the transaction fee from."},
            {"submit", RPCArg::Type::BOOL, RPCArg::Default{true}, "Submit the transaction to the network.",
             RPCArgOptions{.skip_type_check = true}},
        },
        {
            RPCResult{"if \"submit\" is not set or set to true",
                RPCResult::Type::STR_HEX, "txid", "The transaction id"},
            RPCResult{"if \"submit\" is set to false",
                RPCResult::Type::STR_HEX, "hex", "The serialized signed ProUpShareTx in hex format"},
        },
        RPCExamples{HelpExampleCli("protx", "shared_update_share \"proTxHash\" 0 \"" + EXAMPLE_ADDRESS[1] + "\" \"" + EXAMPLE_ADDRESS[0] + "\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);

    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;
    EnsureWalletIsUnlocked(*pwallet);

    interfaces::SharedUpdateShareRequest typed_request;
    typed_request.pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
    typed_request.share_index = ParseShareIndex(request.params[1], "shareIndex");
    typed_request.reward = DecodeDestination(request.params[2].get_str());
    if (!IsValidDestination(typed_request.reward)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid reward address: %s", request.params[2].get_str()));
    }
    typed_request.fee_source = ParseRequiredFeeSource(request.params[3]);
    if (!request.params[4].isNull()) {
        typed_request.submit = ParseBoolV(request.params[4], "submit");
    }

    auto wallet_interface{MakeWalletInterface(node, pwallet)};
    return SubmissionToString(UnwrapOrThrow(evo::provider::UpdateShare(node, *wallet_interface, typed_request)));
},
    };
}

static RPCHelpMan protx_shared_update_registrar_prepare()
{
    return RPCHelpMan{"protx shared_update_registrar_prepare",
        "\nCreates an unsigned ProUpSharedRegTx updating a shared masternode's operator key and/or voting\n"
        "key. Fee inputs from this wallet are added and signed. Every share owner must then sign the\n"
        "returned transaction with \"protx shared_sign\"; combine the signatures with \"protx shared_combine\"\n"
        "on this same wallet (combining invalidates the fee-input signatures, which only this wallet can\n"
        "re-sign).\n"
        + HELP_REQUIRING_PASSPHRASE,
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hash of the initial ProRegTx."},
            {"operatorPubKey", RPCArg::Type::STR, RPCArg::Optional::NO, "The new operator BLS public key, or an empty string to keep the current key."},
            {"votingAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "The new voting address, or an empty string to keep the current address."},
            {"feeSourceAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "Wallet address to pay the transaction fee from."},
        },
        RPCResult{RPCResult::Type::OBJ, "", "",
        {
            {RPCResult::Type::STR_HEX, "tx", "The serialized unsigned ProUpSharedRegTx"},
            {RPCResult::Type::STR_HEX, "signHash", "The payload hash every share owner must sign"},
        }},
        RPCExamples{HelpExampleCli("protx", "shared_update_registrar_prepare \"proTxHash\" \"operatorPubKey\" \"\" \"" + EXAMPLE_ADDRESS[0] + "\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);

    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;
    EnsureWalletIsUnlocked(*pwallet);

    interfaces::SharedRegistrarUpdatePrepareRequest typed_request;
    typed_request.pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
    if (!request.params[1].get_str().empty()) {
        typed_request.operator_key = ParseBLSPubKey(request.params[1].get_str(), "operator BLS address",
                                                    /*specific_legacy_bls_scheme=*/false);
    }
    if (!request.params[2].get_str().empty()) {
        typed_request.voting_key = ParsePubKeyIDFromAddress(request.params[2].get_str(), "voting address");
    }
    typed_request.fee_source = ParseRequiredFeeSource(request.params[3]);

    auto wallet_interface{MakeWalletInterface(node, pwallet)};
    const auto prepared{
        UnwrapOrThrow(evo::provider::PrepareSharedRegistrarUpdate(node, *wallet_interface, typed_request))};
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("tx", EncodeHexTx(*prepared.tx));
    ret.pushKV("signHash", prepared.sign_hash.ToString());
    return ret;
},
    };
}

static RPCHelpMan protx_shared_combine()
{
    return RPCHelpMan{"protx shared_combine",
        "\nCombines share owner signatures produced by \"protx shared_sign\" into a shared masternode\n"
        "transaction. For a shared ProRegTx the completed transaction hex is returned and the funding\n"
        "inputs still have to be signed (e.g. by passing the result around signrawtransactionwithwallet).\n"
        "For a ProDisTx or ProUpSharedRegTx the transaction can be submitted directly. Submit a\n"
        "ProUpSharedRegTx from the wallet that ran \"protx shared_update_registrar_prepare\": combining\n"
        "re-signs its fee inputs, and is refused unless they are unlocked coins of a single address of\n"
        "this wallet, any change returns to that address, and the fee is within -maxtxfee.\n",
        {
            {"tx", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The serialized transaction in hex format."},
            {"signatures", RPCArg::Type::ARR, RPCArg::Optional::NO, "Signature entries collected from \"protx shared_sign\".",
            {
                {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                {
                    {"shareIndex", RPCArg::Type::NUM, RPCArg::Optional::NO, "Index into the share table"},
                    {"signature", RPCArg::Type::STR, RPCArg::Optional::NO, "Base64-encoded signature"},
                }},
            }},
            {"submit", RPCArg::Type::BOOL, RPCArg::Default{false}, "Submit the transaction to the network (not available for registrations, whose funding inputs still need signing).",
             RPCArgOptions{.skip_type_check = true}},
        },
        RPCResult{RPCResult::Type::STR_HEX, "result", "The transaction id if submitted, otherwise the combined transaction hex"},
        RPCExamples{HelpExampleCli("protx", "shared_combine \"tx\" \"[{\\\"shareIndex\\\":0,\\\"signature\\\":\\\"...\\\"}]\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);

    CMutableTransaction tx;
    if (!DecodeHexTx(tx, request.params[0].get_str())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "transaction not deserializable");
    }

    // Collect (shareIndex, signature) pairs
    interfaces::SharedCombineRequest typed_request;
    std::set<size_t> share_indexes;
    for (const auto& entry : request.params[1].get_array().getValues()) {
        const int64_t index{entry.find_value("shareIndex").getInt<int64_t>()};
        auto opt_sig = DecodeBase64(entry.find_value("signature").get_str());
        if (index < 0 || !opt_sig.has_value() || opt_sig->size() != CPubKey::COMPACT_SIGNATURE_SIZE) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "invalid signature entry");
        }
        if (!share_indexes.insert(static_cast<size_t>(index)).second) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "duplicate shareIndex");
        }
        typed_request.signatures.push_back({static_cast<size_t>(index), std::move(*opt_sig)});
    }

    typed_request.submit = request.params[2].isNull() ? false : ParseBoolV(request.params[2], "submit");

    std::unique_ptr<interfaces::Wallet> wallet_interface;
    if (tx.nType == TRANSACTION_PROVIDER_UPDATE_SHARED_REGISTRAR) {
        std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
        if (!pwallet) return UniValue::VNULL;
        EnsureWalletIsUnlocked(*pwallet);
        wallet_interface = MakeWalletInterface(node, pwallet);
    }
    typed_request.tx = MakeTransactionRef(std::move(tx));
    return SubmissionToString(
        UnwrapOrThrow(evo::provider::CombineShared(node, wallet_interface.get(), typed_request)));
},
    };
}

#endif//ENABLE_WALLET

#ifdef ENABLE_WALLET
static bool CheckWalletOwnsScript(const CWallet* const pwallet, const CScript& script) {
    if (!pwallet) {
        return false;
    }
    return WITH_LOCK(pwallet->cs_wallet, return pwallet->IsMine(script)) == isminetype::ISMINE_SPENDABLE;
}

static bool CheckWalletOwnsAnyPayout(const CWallet* const pwallet, const CDeterministicMNState& state)
{
    for (const auto& script : state.GetOwnerRewardScripts()) {
        if (CheckWalletOwnsScript(pwallet, script)) return true;
    }
    return false;
}

static bool CheckWalletOwnsKey(const CWallet* const pwallet, const CKeyID& keyID) {
    return CheckWalletOwnsScript(pwallet, GetScriptForDestination(PKHash(keyID)));
}

static bool CheckWalletOwnsAnyOwnerKey(const CWallet* const pwallet, const CDeterministicMNState& state)
{
    // A shared masternode has a null keyIDOwner; the share owner keys take its place
    if (state.IsShared()) {
        for (const auto& share : state.shares) {
            if (CheckWalletOwnsKey(pwallet, share.keyIDOwner)) return true;
        }
        return false;
    }
    return CheckWalletOwnsKey(pwallet, state.keyIDOwner);
}

static bool CheckWalletOwnsAnyShareRefund(const CWallet* const pwallet, const CDeterministicMNState& state)
{
    // A dissolution returns each share's collateral to its refund script. The non-shared
    // equivalent (the collateral UTXO) is matched via ListProTxCoins, which cannot see the
    // shared covenant output, so match the refund destinations directly.
    for (const auto& share : state.shares) {
        if (CheckWalletOwnsScript(pwallet, share.scriptRefund)) return true;
    }
    return false;
}
#endif

static UniValue BuildDMNListEntry(const CWallet* const pwallet, const CDeterministicMN& dmn, const CMasternodeMetaMan& mn_metaman, bool detailed, const ChainstateManager& chainman, const CBlockIndex* pindex = nullptr)
{
    if (!detailed) {
        return dmn.proTxHash.ToString();
    }

    UniValue o = dmn.ToJson();

    CTransactionRef collateralTx{nullptr};
    int confirmations = GetUTXOConfirmations(chainman.ActiveChainstate(), dmn.collateralOutpoint);

    if (pindex != nullptr) {
        if (confirmations > -1) {
            confirmations -= WITH_LOCK(::cs_main, return chainman.ActiveChain().Height()) - pindex->nHeight;
        } else {
            uint256 minedBlockHash;
            collateralTx = GetTransaction(/* pindex */ nullptr, /* mempool */ nullptr, dmn.collateralOutpoint.hash, minedBlockHash, chainman.m_blockman);
            const CBlockIndex* const pindexMined = WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(minedBlockHash));
            CHECK_NONFATAL(pindexMined != nullptr);
            CHECK_NONFATAL(pindex->GetAncestor(pindexMined->nHeight) == pindexMined);
            confirmations = pindex->nHeight - pindexMined->nHeight + 1;
        }
    }
    o.pushKV("confirmations", confirmations);

#ifdef ENABLE_WALLET
    bool hasOwnerKey = CheckWalletOwnsAnyOwnerKey(pwallet, *dmn.pdmnState);
    bool hasVotingKey = CheckWalletOwnsKey(pwallet, dmn.pdmnState->keyIDVoting);

    bool ownsCollateral = false;
    if (Coin coin; GetUTXOCoin(chainman.ActiveChainstate(), dmn.collateralOutpoint, coin)) {
        ownsCollateral = CheckWalletOwnsScript(pwallet, coin.out.scriptPubKey);
    } else if (collateralTx != nullptr) {
        ownsCollateral = CheckWalletOwnsScript(pwallet, collateralTx->vout[dmn.collateralOutpoint.n].scriptPubKey);
    }

    if (pwallet) {
        UniValue walletObj(UniValue::VOBJ);
        walletObj.pushKV("hasOwnerKey", hasOwnerKey);
        walletObj.pushKV("hasOperatorKey", false);
        walletObj.pushKV("hasVotingKey", hasVotingKey);
        walletObj.pushKV("ownsCollateral", ownsCollateral);
        walletObj.pushKV("ownsPayeeScript", CheckWalletOwnsAnyPayout(pwallet, *dmn.pdmnState));
        walletObj.pushKV("ownsOperatorRewardScript", CheckWalletOwnsScript(pwallet, dmn.pdmnState->scriptOperatorPayout));
        o.pushKV("wallet", walletObj);
    }
#endif

    o.pushKV("metaInfo", mn_metaman.GetInfo(dmn.proTxHash).ToJson());

    return o;
}

static RPCHelpMan protx_list()
{
    return RPCHelpMan{"protx list",
        "\nLists all ProTxs in your wallet or on-chain, depending on the given type.\n",
        {
            {"type", RPCArg::Type::STR, RPCArg::Default{"registered"},
                "\nAvailable types:\n"
                "  registered   - List all ProTx which are registered at the given chain height.\n"
                "                 This will also include ProTx which failed PoSe verification.\n"
                "  valid        - List only ProTx which are active/valid at the given chain height.\n"
                "  evo          - List only ProTx corresponding to EvoNodes at the given chain height.\n"
#ifdef ENABLE_WALLET
                "  wallet       - List only ProTx which are found in your wallet at the given chain height.\n"
                "                 This will also include ProTx which failed PoSe verification.\n"
#endif
            },
            {"detailed", RPCArg::Type::BOOL, RPCArg::Default{false}, "If not specified, only the hashes of the ProTx will be returned.",
             RPCArgOptions{.skip_type_check = true}},
            {"height", RPCArg::Type::NUM, RPCArg::DefaultHint{"current chain-tip"}, ""},
        },
        RPCResult{
            RPCResult::Type::ARR, "", "List of masternodes",
            {
                // Array elements are matched against this doc by index, so the two shapes
                // cannot be listed as alternatives here - the first entry would be applied
                // to element 0 only and the second to every element after it.
                // TODO: document fields of the detailed entry
                {RPCResult::Type::ANY, "", "The ProTx hash when detailed=false, otherwise an object describing the masternode"},
            }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const ChainstateManager& chainman = EnsureChainman(node);

    CDeterministicMNManager& dmnman = *EnsureActiveEvo(node).dmnman;
    const CMasternodeMetaMan& mn_metaman = *CHECK_NONFATAL(node.mn_metaman);

    std::shared_ptr<CWallet> wallet{nullptr};
#ifdef ENABLE_WALLET
    try {
        wallet = GetWalletForJSONRPCRequest(request);
    } catch (...) {
    }
#endif

    std::string type = "registered";
    if (!request.params[0].isNull()) {
        type = request.params[0].get_str();
    }

    UniValue ret(UniValue::VARR);

    if (g_txindex) {
        g_txindex->BlockUntilSyncedToCurrentChain();
    }

    if (type == "wallet") {
        if (!wallet) {
            throw std::runtime_error("\"protx list wallet\" not supported when wallet is disabled");
        }
#ifdef ENABLE_WALLET

        if (request.params.size() > 4) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Too many arguments");
        }

        bool detailed = !request.params[1].isNull() ? ParseBoolV(request.params[1], "detailed") : false;

        LOCK2(wallet->cs_wallet, ::cs_main);
        int height = !request.params[2].isNull() ? request.params[2].getInt<int>() : chainman.ActiveChain().Height();
        if (height < 1 || height > chainman.ActiveChain().Height()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "invalid height specified");
        }
        if (!request.params[2].isNull()) {
            EnsureEvoHistoryAvailable(chainman, "A masternode list at or below the snapshot base", height);
        }

        std::set<COutPoint> setOutpts;
        for (const auto& outpt : wallet->ListProTxCoins()) {
            setOutpts.emplace(outpt);
        }

        CDeterministicMNList mnList = dmnman.GetListForBlock(chainman.ActiveChain()[height]);
        mnList.ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) {
            if (setOutpts.count(dmn.collateralOutpoint) ||
                CheckWalletOwnsAnyOwnerKey(wallet.get(), *dmn.pdmnState) ||
                CheckWalletOwnsKey(wallet.get(), dmn.pdmnState->keyIDVoting) ||
                CheckWalletOwnsAnyPayout(wallet.get(), *dmn.pdmnState) ||
                CheckWalletOwnsAnyShareRefund(wallet.get(), *dmn.pdmnState) ||
                CheckWalletOwnsScript(wallet.get(), dmn.pdmnState->scriptOperatorPayout)) {
                ret.push_back(BuildDMNListEntry(wallet.get(), dmn, mn_metaman, detailed, chainman));
            }
        });
#endif
    } else if (type == "valid" || type == "registered" || type == "evo") {
        if (request.params.size() > 3) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Too many arguments");
        }

        bool detailed = !request.params[1].isNull() ? ParseBoolV(request.params[1], "detailed") : false;

#ifdef ENABLE_WALLET
        LOCK2(wallet ? wallet->cs_wallet : ::cs_main, ::cs_main);
#else
        LOCK(::cs_main);
#endif
        int height = !request.params[2].isNull() ? request.params[2].getInt<int>() : chainman.ActiveChain().Height();
        if (height < 1 || height > chainman.ActiveChain().Height()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "invalid height specified");
        }
        if (!request.params[2].isNull()) {
            EnsureEvoHistoryAvailable(chainman, "A masternode list at or below the snapshot base", height);
        }

        CDeterministicMNList mnList = dmnman.GetListForBlock(chainman.ActiveChain()[height]);
        bool onlyValid = type == "valid";
        bool onlyEvoNodes = type == "evo";
        mnList.ForEachMN(onlyValid, [&](const auto& dmn) {
            if (onlyEvoNodes && dmn.nType != MnType::Evo) return;
            ret.push_back(BuildDMNListEntry(wallet.get(), dmn, mn_metaman, detailed, chainman));
        });
    } else {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "invalid type specified");
    }

    return ret;
},
    };
}

static RPCHelpMan protx_info()
{
    return RPCHelpMan{"protx info",
        "\nReturns detailed information about a deterministic masternode.\n",
        {
            GetRpcArg("proTxHash"),
            {"blockHash", RPCArg::Type::STR_HEX, RPCArg::DefaultHint{"(chain tip)"}, "The hash of the block to get deterministic masternode state at"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "Details about a specific deterministic masternode",
            {
                // TODO: implement proper doc for protx info
                {RPCResult::Type::ELISION, "", ""}
            }
        },
        RPCExamples{
            HelpExampleCli("protx", "info \"0123456701234567012345670123456701234567012345670123456701234567\"")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const ChainstateManager& chainman = EnsureChainman(node);

    CDeterministicMNManager& dmnman = *EnsureActiveEvo(node).dmnman;
    const CMasternodeMetaMan& mn_metaman = *CHECK_NONFATAL(node.mn_metaman);

    std::shared_ptr<CWallet> wallet{nullptr};
#ifdef ENABLE_WALLET
    try {
        wallet = GetWalletForJSONRPCRequest(request);
    } catch (...) {
    }
#endif

    if (g_txindex) {
        g_txindex->BlockUntilSyncedToCurrentChain();
    }

    const CBlockIndex* pindex{nullptr};

    uint256 proTxHash(ParseHashV(request.params[0], "proTxHash"));

    if (request.params[1].isNull()) {
        LOCK(::cs_main);
        pindex = chainman.ActiveChain().Tip();
    } else {
        LOCK(::cs_main);
        uint256 blockHash(ParseHashV(request.params[1], "blockHash"));
        pindex = chainman.m_blockman.LookupBlockIndex(blockHash);
        if (pindex == nullptr) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }
        // A block that was never connected has no list to read yet
        if (!chainman.ActiveChain().Contains(pindex)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Block is not in main chain");
        }
        EnsureEvoHistoryAvailable(chainman, "Masternode state at or below the snapshot base", pindex->nHeight);
    }

    auto mnList = dmnman.GetListForBlock(pindex);
    auto dmn = mnList.GetMN(proTxHash);
    if (!dmn) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s not found", proTxHash.ToString()));
    }
    return BuildDMNListEntry(wallet.get(), *dmn, mn_metaman, true, chainman, pindex);
},
    };
}

static uint256 ParseBlock(const UniValue& v, const ChainstateManager& chainman, const std::string& strName) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);

    try {
        return ParseHashV(v, strName);
    } catch (...) {
        bool fail{false}; int32_t h{0};
        if (v.isNum()) {
            h = v.getInt<int>();
        } else if (!ParseInt32(v.get_str(), &h)) {
            fail = true;
        }
        if (fail || h < 1 || h > chainman.ActiveChain().Height()) {
            throw std::runtime_error(strprintf("%s must be a block hash or chain height and not %s", strName, v.getValStr()));
        }
        return *chainman.ActiveChain()[h]->phashBlock;
    }
}

static const CBlockIndex* ParseBlockIndex(const UniValue& v, const ChainstateManager& chainman, const std::string& strName) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);

    try {
        const auto hash{ParseBlock(v, chainman, strName)};
        const CBlockIndex* pindex = chainman.m_blockman.LookupBlockIndex(hash);
        if (!pindex) {
            throw std::runtime_error(strprintf("Block %s with hash %s not found", strName, v.getValStr()));
        }
        return pindex;
    } catch (...) {
        // Same phrasing as ParseBlock() as it can parse heights
        throw std::runtime_error(strprintf("%s must be a block hash or chain height and not %s", strName, v.getValStr()));
    }
}

static RPCHelpMan protx_diff()
{
    return RPCHelpMan{"protx diff",
        "\nCalculates a diff between two deterministic masternode lists. The result also contains proof data.\n",
        {
            {"baseBlock", RPCArg::Type::STR, RPCArg::Optional::NO, "The starting block hash or height.",
             RPCArgOptions{.skip_type_check = true}},
            {"block", RPCArg::Type::STR, RPCArg::Optional::NO, "The ending block hash or height.",
             RPCArgOptions{.skip_type_check = true}},
            {"extended", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "Show additional fields.",
             RPCArgOptions{.skip_type_check = true}},
        },
        CSimplifiedMNListDiff::GetJsonHelp(/*key=*/"", /*optional=*/false),
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const ChainstateManager& chainman = EnsureChainman(node);

    CDeterministicMNManager& dmnman = *EnsureActiveEvo(node).dmnman;

    LOCK(::cs_main);
    uint256 baseBlockHash = ParseBlock(request.params[0], chainman, "baseBlock");
    uint256 blockHash = ParseBlock(request.params[1], chainman, "block");
    bool extended = false;
    if (!request.params[2].isNull()) {
        extended = ParseBoolV(request.params[2], "extended");
    }

    CSimplifiedMNListDiff mnListDiff;
    std::string strError;

    if (!BuildSimplifiedMNListDiff(dmnman, chainman, *EnsureActiveEvo(node).quorum_block_processor, *EnsureActiveEvo(node).qman, baseBlockHash,
                                   blockHash, mnListDiff, strError, extended))
    {
        throw std::runtime_error(strError);
    }

    return mnListDiff.ToJson(extended);
},
    };
}

static RPCHelpMan protx_listdiff()
{
    return RPCHelpMan{"protx listdiff",
               "\nCalculate a full MN list diff between two masternode lists.\n",
               {
                       {"baseBlock", RPCArg::Type::STR, RPCArg::Optional::NO, "The starting block hash or height.",
                        RPCArgOptions{.skip_type_check = true}},
                       {"block", RPCArg::Type::STR, RPCArg::Optional::NO, "The ending block hash or height.",
                        RPCArgOptions{.skip_type_check = true}},
               },
                RPCResult {
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::NUM, "baseHeight", "Height of base (starting) block"},
                        {RPCResult::Type::NUM, "blockHeight", "Height of target (ending) block"},
                        {RPCResult::Type::ARR, "addedMNs", "Added masternodes",
                            {CDeterministicMN::GetJsonHelp(/*key=*/"", /*optional=*/false)}},
                        {RPCResult::Type::ARR, "removedMNs", "Removed masternodes",
                            {{RPCResult::Type::STR_HEX, "protx", "ProTx of removed masternode"}}},
                        {RPCResult::Type::ARR, "updatedMNs", "Updated masternodes",
                            {{RPCResult::Type::OBJ_DYN, "", "json object with ProTx hash as keys",
                                {CDeterministicMNStateDiff::GetJsonHelp(/*key=*/"<protx_hash>", /*optional=*/false)}}}},
                    },
                },
                RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const ChainstateManager& chainman = EnsureChainman(node);

    CDeterministicMNManager& dmnman = *EnsureActiveEvo(node).dmnman;

    LOCK(::cs_main);
    UniValue ret(UniValue::VOBJ);

    const CBlockIndex* pBaseBlockIndex = ParseBlockIndex(request.params[0], chainman, "baseBlock");
    const CBlockIndex* pTargetBlockIndex = ParseBlockIndex(request.params[1], chainman, "block");
    if (!chainman.ActiveChain().Contains(pBaseBlockIndex) || !chainman.ActiveChain().Contains(pTargetBlockIndex)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Block is not in main chain");
    }

    ret.pushKV("baseHeight", pBaseBlockIndex->nHeight);
    ret.pushKV("blockHeight", pTargetBlockIndex->nHeight);

    auto baseBlockMNList = dmnman.GetListForBlock(pBaseBlockIndex);
    auto blockMNList = dmnman.GetListForBlock(pTargetBlockIndex);

    auto mnDiff = baseBlockMNList.BuildDiff(blockMNList);

    UniValue jaddedMNs(UniValue::VARR);
    for(const auto& mn : mnDiff.addedMNs) {
        jaddedMNs.push_back(mn->ToJson());
    }
    ret.pushKV("addedMNs", jaddedMNs);

    UniValue jremovedMNs(UniValue::VARR);
    for(const auto& internal_id : mnDiff.removedMns) {
        auto dmn = baseBlockMNList.GetMNByInternalId(internal_id);
        // BuildDiff will construct itself with MNs that we already have knowledge
        // of, meaning that fetch operations should never fail.
        CHECK_NONFATAL(dmn);
        jremovedMNs.push_back(dmn->proTxHash.ToString());
    }
    ret.pushKV("removedMNs", jremovedMNs);

    UniValue jupdatedMNs(UniValue::VARR);
    for(const auto& [internal_id, stateDiff] : mnDiff.updatedMNs) {
        auto dmn = blockMNList.GetMNByInternalId(internal_id);
        // BuildDiff will construct itself with MNs that we already have knowledge
        // of, meaning that fetch operations should never fail.
        CHECK_NONFATAL(dmn);
        UniValue diff_json{stateDiff.ToJson(dmn->nType)};
        if ((stateDiff.fields & CDeterministicMNStateDiff::Field_netInfo) && !dmn->pdmnState->netInfo->IsEmpty()) {
            // A legacy EvoNode's Platform addresses pair its core P2P address with the Platform ports,
            // which the diff doesn't carry unless they changed too
            diff_json.pushKV("addresses", GetNetInfoWithLegacyFields(*dmn->pdmnState, dmn->nType));
        }
        UniValue obj(UniValue::VOBJ);
        obj.pushKV(dmn->proTxHash.ToString(), diff_json);
        jupdatedMNs.push_back(obj);
    }
    ret.pushKV("updatedMNs", jupdatedMNs);

    return ret;
},
    };
}

// Helper function for evodb verify/repair commands
static UniValue evodb_verify_or_repair_impl(const JSONRPCRequest& request, bool repair)
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);
    const EvoChainState& evo{EnsureActiveEvo(node)};
    if (evo.origin.FromSnapshot()) {
        // As at startup: the state holds no list below the snapshot base to verify or repair from.
        throw JSONRPCError(RPC_MISC_ERROR, "Masternode list diffs of a snapshot chainstate cannot be verified or repaired");
    }
    CDeterministicMNManager& dmnman = *evo.dmnman;
    CSpecialTxProcessor& special_tx = *evo.special_tx;

    const CBlockIndex* start_index;
    const CBlockIndex* stop_index;

    {
        LOCK(::cs_main);
        // Default to DIP0003 activation height if startBlock not specified
        if (request.params[0].isNull()) {
            const auto& consensus_params = Params().GetConsensus();
            start_index = chainman.ActiveChain()[consensus_params.DIP0003Height];
            if (!start_index) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Cannot find DIP0003 activation block");
            }
        } else {
            uint256 start_block_hash = ParseBlock(request.params[0], chainman, "startBlock");
            start_index = chainman.m_blockman.LookupBlockIndex(start_block_hash);
            if (!start_index || !chainman.ActiveChain().Contains(start_index)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Start block not found in active chain");
            }
        }

        // Default to chain tip if stopBlock not specified
        if (request.params[1].isNull()) {
            stop_index = chainman.ActiveChain().Tip();
            if (!stop_index) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Cannot find chain tip");
            }
        } else {
            uint256 stop_block_hash = ParseBlock(request.params[1], chainman, "stopBlock");
            stop_index = chainman.m_blockman.LookupBlockIndex(stop_block_hash);
            if (!stop_index || !chainman.ActiveChain().Contains(stop_index)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Stop block not found in active chain");
            }
        }
    }

    int start_height = start_index->nHeight;
    int stop_height = stop_index->nHeight;

    // Validation
    if (stop_height < start_height) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "stopBlock must be >= startBlock");
    }

    // Create a callback that wraps CSpecialTxProcessor::RebuildListFromBlock
    auto build_list_func = [&special_tx, &chainman](const CBlock& block, const CBlockIndex* const pindexPrev,
                                                      const CDeterministicMNList& prevList, const CCoinsViewCache& view,
                                                      bool debugLogs, BlockValidationState& state,
                                                      CDeterministicMNList& mnListRet) -> bool {
        const bool is_v24_active{DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_V24)};
        return special_tx.RebuildListFromBlock(block, pindexPrev, is_v24_active, prevList, view,
                                                             debugLogs, state, mnListRet);
    };

    // Call the dmnman method to do the work
    auto recalc_result = dmnman.RecalculateAndRepairDiffs(chainman.m_blockman, start_index, stop_index, build_list_func, repair);

    // Convert result to UniValue
    UniValue result(UniValue::VOBJ);
    UniValue verification_errors(UniValue::VARR);

    for (const auto& verification_error : recalc_result.verification_errors) {
        verification_errors.push_back(verification_error);
    }

    result.pushKV("startHeight", recalc_result.start_height);
    result.pushKV("stopHeight", recalc_result.stop_height);
    result.pushKV("diffsRecalculated", recalc_result.diffs_recalculated);
    result.pushKV("snapshotsVerified", recalc_result.snapshots_verified);
    result.pushKV("verificationErrors", verification_errors);

    // Only include repair errors if we're in repair mode
    if (repair) {
        UniValue repair_errors(UniValue::VARR);
        for (const auto& repair_error : recalc_result.repair_errors) {
            repair_errors.push_back(repair_error);
        }
        result.pushKV("repairErrors", repair_errors);
    }

    return result;
}

static RPCHelpMan evodb_verify()
{
    return RPCHelpMan{"evodb verify",
        "\nVerifies evodb diff records between specified block heights.\n"
        "Checks that all diffs applied between snapshots in the range match the saved snapshots in evodb.\n"
        "This is a read-only operation that does not modify the database.\n"
        "If no heights are specified, defaults to the full range from DIP0003 activation to chain tip.\n",
        {
            {"startBlock", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The starting block hash or height (defaults to DIP0003 activation height).",
             RPCArgOptions{.skip_type_check = true}},
            {"stopBlock", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The ending block hash or height (defaults to current chain tip).",
             RPCArgOptions{.skip_type_check = true}},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "startHeight", "Actual starting block height (may differ from input if clamped to DIP0003 activation)"},
                {RPCResult::Type::NUM, "stopHeight", "Ending block height"},
                {RPCResult::Type::NUM, "diffsRecalculated", "Number of diffs recalculated (always 0 for verify-only mode)"},
                {RPCResult::Type::NUM, "snapshotsVerified", "Number of snapshot pairs that passed verification"},
                {RPCResult::Type::ARR, "verificationErrors", "List of verification errors (empty if verification passed)",
                    {
                        {RPCResult::Type::STR, "", "Error message"},
                    }
                },
            }
        },
        RPCExamples{
            HelpExampleCli("evodb verify", "")
            + HelpExampleCli("evodb verify", "1000 2000")
            + HelpExampleRpc("evodb", "\"verify\"")
            + HelpExampleRpc("evodb", "\"verify\", 1000, 2000")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    return evodb_verify_or_repair_impl(request, false);
},
    };
}

static RPCHelpMan evodb_repair()
{
    return RPCHelpMan{"evodb repair",
        "\nRepairs corrupted evodb diff records between specified block heights.\n"
        "First verifies all diffs applied between snapshots in the range.\n"
        "If verification fails, recalculates diffs from blockchain data and replaces corrupted records.\n"
        "If no heights are specified, defaults to the full range from DIP0003 activation to chain tip.\n",
        {
            {"startBlock", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The starting block hash or height (defaults to DIP0003 activation height).",
             RPCArgOptions{.skip_type_check = true}},
            {"stopBlock", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The ending block hash or height (defaults to current chain tip).",
             RPCArgOptions{.skip_type_check = true}},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "startHeight", "Actual starting block height (may differ from input if clamped to DIP0003 activation)"},
                {RPCResult::Type::NUM, "stopHeight", "Ending block height"},
                {RPCResult::Type::NUM, "diffsRecalculated", "Number of diffs successfully recalculated and written to database"},
                {RPCResult::Type::NUM, "snapshotsVerified", "Number of snapshot pairs that passed verification"},
                {RPCResult::Type::ARR, "verificationErrors", "Errors encountered during verification phase (empty if verification passed)",
                    {
                        {RPCResult::Type::STR, "", "Error message"},
                    }
                },
                {RPCResult::Type::ARR, "repairErrors", "Critical errors encountered during repair phase (non-empty means full reindex required)",
                    {
                        {RPCResult::Type::STR, "", "Error message"},
                    }
                },
            }
        },
        RPCExamples{
            HelpExampleCli("evodb repair", "")
            + HelpExampleCli("evodb repair", "1000 2000")
            + HelpExampleRpc("evodb", "\"repair\"")
            + HelpExampleRpc("evodb", "\"repair\", 1000, 2000")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    return evodb_verify_or_repair_impl(request, true);
},
    };
}

#ifdef ENABLE_WALLET
static RPCHelpMan protx_shared_register_prepare_wrapper(const MnType mn_type)
{
    const bool evo{mn_type == MnType::Evo};
    std::vector<RPCArg> args{
            {"fundingTx", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The serialized funding transaction with all participants' inputs and change outputs."},
            {"shares", RPCArg::Type::ARR, RPCArg::Optional::NO, "The collateral share table, in consensus-significant order. Amounts must sum to the collateral.",
            {
                {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                {
                    {"amount", RPCArg::Type::NUM, RPCArg::Optional::NO, "Collateral contribution in duffs (at least 100 DASH)"},
                    {"refundAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "Immutable address the principal is refunded to at dissolution"},
                    {"rewardAddress", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Address this share's owner rewards are paid to (defaults to the refund address)"},
                    {"ownerAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "P2PKH address of the immutable share owner key"},
                }},
            }},
            {"coreP2PAddrs", RPCArg::Type::STR, RPCArg::Optional::NO, "IP address and port of the masternode, leave empty to bank on a later ProUpServTx.",
             RPCArgOptions{.skip_type_check = true}},
            {"operatorPubKey", RPCArg::Type::STR, RPCArg::Optional::NO, "The operator BLS public key."},
            {"votingAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "The voting key address."},
            {"operatorReward", RPCArg::Type::STR, RPCArg::Optional::NO, "The fraction in % to share with the operator (0.00 to 100.00).",
             RPCArgOptions{.skip_type_check = true}},
            {"earlyPeriodBlocks", RPCArg::Type::NUM, RPCArg::Optional::NO, "Length in blocks of the early period during which unilateral dissolution is penalized (up to 420480)."},
            {"earlyPenalty", RPCArg::Type::NUM, RPCArg::Optional::NO, "Penalty in duffs for unilateral dissolution during the early period (must be below the smallest share, and zero when earlyPeriodBlocks is zero)."},
    };
    if (evo) {
        args.push_back(GetRpcArg("platformNodeID"));
        args.push_back({"platformP2PAddrs", RPCArg::Type::ARR, RPCArg::Optional::NO,
            "Array of addresses in the form \"ADDR:PORT\" used by Platform for peer-to-peer connection.\n"
            "Must be unique on the network. Can be set to an empty string, which will require a ProUpServTx afterwards.",
            {
                {"address", RPCArg::Type::STR, RPCArg::Optional::NO, ""},
            },
            RPCArgOptions{.skip_type_check = true}});
        args.push_back({"platformHTTPSAddrs", RPCArg::Type::ARR, RPCArg::Optional::NO,
            "Array of addresses in the form \"ADDR:PORT\" used by Platform for their HTTPS API.\n"
            "Must be unique on the network. Can be set to an empty string, which will require a ProUpServTx afterwards.",
            {
                {"address", RPCArg::Type::STR, RPCArg::Optional::NO, ""},
            },
            RPCArgOptions{.skip_type_check = true}});
    }
    const std::string example_args{"\"fundingTx\" \"[...]\" \"1.2.3.4:1234\" \"operatorPubKey\" \"" + EXAMPLE_ADDRESS[1] +
                                   "\" 0 10000 5000000000"};
    return RPCHelpMan{evo ? "protx shared_register_prepare_evo" : "protx shared_register_prepare",
        std::string{evo ? "\nSame as \"protx shared_register_prepare\", but for an EvoNode. EvoNodes can only register with\n"
                          "shared collateral once the evo_shares deployment is active.\n" : ""} +
        "\nCreates an unsigned shared masternode registration (a version 3 ProRegTx with a collateral share\n"
        "table) by appending the shared-collateral output and payload to a caller-supplied funding\n"
        "transaction. The funding transaction must already contain every participant's contribution inputs\n"
        "and any change outputs; the consent digest binds all of them. Every share owner must sign the\n"
        "returned consent hash via \"protx shared_sign\"; combine with \"protx shared_combine\", then have the\n"
        "funding inputs signed (signrawtransactionwithwallet) and broadcast with sendrawtransaction.\n"
        "\nIMPORTANT: consent is required from each share in the table, not from each funding input; an input\n"
        "is not tied to any share. Before signing its funding inputs, each participant should check the\n"
        "share table (\"proRegTx\" in decoderawtransaction, or \"terms\" from shared_sign) for its own share,\n"
        "with its own amount and addresses. Signing inputs into a table without that share gives the\n"
        "contribution to the other shares.\n"
        "\nIMPORTANT: once the registration confirms, every participant should create a zero-penalty\n"
        "standby dissolution (\"protx shared_dissolve <proTxHash> <shareIndex> <fee> false false\") and store\n"
        "the returned hex with their refund-key backup, separately from the share owner key. It becomes\n"
        "valid when the early period ends (or immediately when no early period applies), then never expires;\n"
        "broadcasting it after that point recovers the participant's principal without cooperation.\n",
        args,
        RPCResult{RPCResult::Type::OBJ, "", "",
        {
            {RPCResult::Type::STR_HEX, "tx", "The serialized unsigned shared ProRegTx"},
            {RPCResult::Type::NUM, "collateralIndex", "Output index of the shared collateral"},
            {RPCResult::Type::STR_HEX, "consentHash", "The consent digest every share owner must sign"},
            CProRegTx::GetJsonHelp("terms", /*optional=*/false),
            {RPCResult::Type::STR, "warning", /*optional=*/true, "Present when earlyPenalty is zero: any participant can force an early exit at no cost beyond the transaction fee"},
        }},
        RPCExamples{evo ? HelpExampleCli("protx", "shared_register_prepare_evo " + example_args + " \"f2dbd9b0a1f541a7c44d34a58674d0262f5feca5\" \"[\\\"1.2.3.4:22821\\\"]\" \"[\\\"1.2.3.4:22822\\\"]\"")
                        : HelpExampleCli("protx", "shared_register_prepare " + example_args)},
        [mn_type](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);

    interfaces::SharedRegistrationRequest typed_request;
    typed_request.type = mn_type;
    if (!DecodeHexTx(typed_request.funding_tx, request.params[0].get_str())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "funding transaction not deserializable");
    }
    if (!evo::provider::GetCapabilities(node).extended_addresses) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "shared masternode registration requires provider transaction version 3");
    }
    // Its share owners join by ECDSA signatures, and so would sign its dissolution, which the freeze refuses
    if (pqsig::IsFreezeLockedInAtTip()) {
        throw JSONRPCError(RPC_INVALID_REQUEST, "The ECDSA freeze is locked in: a shared masternode registered now could not be dissolved once it is active");
    }

    typed_request.shares = ParseShares(request.params[1], "shares");
    typed_request.net_info.core_p2p = ParseCoreNetInfo(request.params[2], /*optional=*/true);
    typed_request.operator_key = ParseBLSPubKey(request.params[3].get_str(), "operator BLS address",
                                                /*specific_legacy_bls_scheme=*/false);
    typed_request.voting_key = ParsePubKeyIDFromAddress(request.params[4].get_str(), "voting address");

    int64_t operatorReward;
    if (!ParseFixedPoint(request.params[5].getValStr(), 2, &operatorReward)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "operatorReward must be a number");
    }
    if (operatorReward < 0 || operatorReward > 10000) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "operatorReward must be between 0 and 100");
    }
    typed_request.operator_reward = static_cast<uint16_t>(operatorReward);

    const int64_t earlyPeriodBlocks{request.params[6].getInt<int64_t>()};
    if (earlyPeriodBlocks < 0 || earlyPeriodBlocks > CProRegTx::MAX_EARLY_PERIOD_BLOCKS) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "earlyPeriodBlocks out of range");
    }
    typed_request.early_period_blocks = static_cast<uint32_t>(earlyPeriodBlocks);
    typed_request.early_penalty = request.params[7].getInt<int64_t>();

    if (mn_type == MnType::Evo) {
        typed_request.platform_node_id = ParsePlatformNodeID(request.params[8]);
        typed_request.net_info.platform_p2p = ParsePlatformNetInfo(request.params[9], "platformP2PAddrs",
                                                                   /*extended_addresses=*/true);
        typed_request.net_info.platform_https = ParsePlatformNetInfo(request.params[10], "platformHTTPSAddrs",
                                                                     /*extended_addresses=*/true);
    }

    const auto prepared{UnwrapOrThrow(evo::provider::PrepareSharedRegistration(node, typed_request))};
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("tx", EncodeHexTx(*prepared.tx));
    ret.pushKV("collateralIndex", static_cast<uint64_t>(prepared.collateral_index));
    ret.pushKV("consentHash", prepared.consent_hash.ToString());
    ret.pushKV("terms", CHECK_NONFATAL(GetTxPayload<CProRegTx>(*prepared.tx))->ToJson());
    if (prepared.warning) {
        ret.pushKV("warning", *prepared.warning);
    }
    return ret;
},
    };
}

static RPCHelpMan protx_shared_register_prepare()
{
    return protx_shared_register_prepare_wrapper(MnType::Regular);
}

static RPCHelpMan protx_shared_register_prepare_evo()
{
    return protx_shared_register_prepare_wrapper(MnType::Evo);
}

static RPCHelpMan protx_shared_dissolve_prepare()
{
    return RPCHelpMan{"protx shared_dissolve_prepare",
        "\nCreates an unsigned unanimous ProDisTx dissolving a shared masternode without penalty at any\n"
        "height. Every share owner must sign it via \"protx shared_sign\"; combine and submit the result\n"
        "with \"protx shared_combine\". For a unilateral dissolution use \"protx shared_dissolve\" instead.\n",
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hash of the initial ProRegTx."},
            {"actorIndex", RPCArg::Type::NUM, RPCArg::Optional::NO, "Index into the share table of the participant paying the transaction fee."},
            {"fee", RPCArg::Type::NUM, RPCArg::Default{100000}, "Transaction fee in duffs, paid from the actor's share. At most 1000000 duffs (consensus ceiling)."},
        },
        RPCResult{RPCResult::Type::OBJ, "", "",
        {
            {RPCResult::Type::STR_HEX, "tx", "The serialized unsigned ProDisTx"},
            {RPCResult::Type::STR_HEX, "signHash", "The digest every share owner must sign"},
        }},
        RPCExamples{HelpExampleCli("protx", "shared_dissolve_prepare \"proTxHash\" 0")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);

    interfaces::SharedDissolvePrepareRequest typed_request;
    typed_request.pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
    typed_request.actor_index = ParseShareIndex(request.params[1], "actorIndex");
    typed_request.fee = request.params[2].isNull() ? 100000 : request.params[2].getInt<int64_t>();

    const auto prepared{UnwrapOrThrow(evo::provider::PrepareSharedDissolution(node, typed_request))};
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("tx", EncodeHexTx(*prepared.tx));
    ret.pushKV("signHash", prepared.sign_hash.ToString());
    return ret;
},
    };
}
#endif // ENABLE_WALLET

// ---- Lattice (ML-DSA) masternode keys and the predefined withdrawal address (DEPLOYMENT_PQAI) ----

//! `with_bls24`: whether the operator's key on BLS24-509 is one of the roles asked for
static pqmn::Role ParsePqRole(const UniValue& value, bool with_bls24 = false)
{
    const auto role{pqmn::RoleFromName(value.get_str())};
    if (!role || (!pqmn::RoleAlgorithm(*role) && !(with_bls24 && *role == pqmn::Role::BLS24_OPERATOR))) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           with_bls24 ? "role must be one of owner, voting, operator, operatorBls24"
                                      : "role must be one of owner, voting, operator");
    }
    return *role;
}

static pqmn::CSecretKey ParsePqSeed(const UniValue& value, pqmn::Role role, const std::string& name)
{
    const auto key{pqmn::SecretKeyFromHex(role, value.get_str())};
    if (!key) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s: a 32-byte seed in hex is expected", name));
    return *key;
}

static std::optional<pqmn::CSecretKey> ParseOptionalPqSeed(const UniValue& value, pqmn::Role role, const std::string& name)
{
    if (value.isNull() || value.get_str().empty()) return std::nullopt;
    return ParsePqSeed(value, role, name);
}

static UniValue PqKeyToJson(const pqmn::CSecretKey& key, bool with_seed)
{
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("role", std::string{pqmn::RoleName(key.GetRole())});
    const auto algorithm{pqmn::RoleAlgorithm(key.GetRole())};
    obj.pushKV("algorithm", algorithm ? std::string{pqmn::MlDsaName(*algorithm)} : std::string{"BLS24-509"});
    if (with_seed) obj.pushKV("seed", HexStr(key.Seed()));
    obj.pushKV("publicKey", HexStr(key.PubKey()));
    obj.pushKV("keyId", key.GetKeyId().ToString());
    return obj;
}

#ifdef ENABLE_WALLET
//! Keys to register, by role: for each either the seed, from which the key and its proof of
//! possession are made here, or the public key with a proof made elsewhere
static std::vector<pqmn::CKeyEntry> ParsePqKeys(const UniValue& value, pqmn::Anchor anchor_type, const uint256& anchor)
{
    std::vector<pqmn::CKeyEntry> keys;
    if (value.isNull()) return keys;
    if (!value.isObject()) throw JSONRPCError(RPC_INVALID_PARAMETER, "pqKeys must be an object");
    const uint256 chain_id{pqmn::ChainId(Params().GetConsensus())};
    for (const std::string& name : value.getKeys()) {
        const auto role{pqmn::RoleFromName(name)};
        if (!role) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("unknown key role %s", name));
        const UniValue& spec{value[name]};
        pqmn::CKeyEntry entry;
        if (spec.isStr()) {
            entry = pqmn::MakeKeyEntry(ParsePqSeed(spec, *role, name), chain_id, anchor_type, anchor);
        } else if (spec.isObject()) {
            entry.role = static_cast<uint8_t>(*role);
            entry.pubKey = ParseHexV(spec["publicKey"], "publicKey");
            entry.pop = ParseHexV(spec["pop"], "pop");
        } else {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s must be a seed or an object with publicKey and pop", name));
        }
        if (!entry.IsWellFormed()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s: key or proof of possession has the wrong size", name));
        }
        if (!entry.VerifyPop(chain_id, anchor_type, anchor)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s: the proof of possession is not valid for this masternode", name));
        }
        keys.push_back(std::move(entry));
    }
    std::ranges::sort(keys, {}, &pqmn::CKeyEntry::role);
    return keys;
}

static RPCArg PqKeysArg()
{
    return {"pqKeys", RPCArg::Type::OBJ, RPCArg::Default{UniValue::VOBJ},
            "Keys to register, by role: \"owner\", \"voting\", \"operator\" (lattice keys) and \"operatorBls24\" (the\n"
            "operator's key on BLS24-509), each either the 32-byte seed in hex or an object with \"publicKey\" and\n"
            "\"pop\" (see \"protx pq_pop\").",
            {
                {"owner", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "ML-DSA-65 owner key"},
                {"voting", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "ML-DSA-44 voting key"},
                {"operator", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "ML-DSA-65 operator key"},
                {"operatorBls24", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The operator's key on BLS24-509"},
            },
            RPCArgOptions{.skip_type_check = true}};
}
#endif // ENABLE_WALLET

static RPCResult PqKeyResult(bool with_seed)
{
    std::vector<RPCResult> fields{
        {RPCResult::Type::STR, "role", "owner, voting, operator or operatorBls24"},
        {RPCResult::Type::STR, "algorithm", "The ML-DSA parameter set of the role, or BLS24-509"},
    };
    if (with_seed) {
        fields.emplace_back(RPCResult::Type::STR_HEX, "seed", /*optional=*/true,
                            "The 32-byte secret a new key is made from. Back it up. Absent for a seed that was given.");
    }
    fields.emplace_back(RPCResult::Type::STR_HEX, "publicKey", "The public key");
    fields.emplace_back(RPCResult::Type::STR_HEX, "keyId", "The identifier the masternode list names the key by");
    return {RPCResult::Type::OBJ, "", "", fields};
}

static RPCHelpMan protx_pq_keygen()
{
    return RPCHelpMan{
        "protx pq_keygen",
        "\nMakes a masternode key for a role (ML-DSA, or BLS24-509 for operatorBls24): from 32 fresh random bytes,\n"
        "which are returned as the seed, or from the given seed, which is not returned. The seed is the secret;\n"
        "nothing is stored.\n",
        {
            {"role", RPCArg::Type::STR, RPCArg::Optional::NO, "owner (ML-DSA-65), voting (ML-DSA-44), operator (ML-DSA-65) or operatorBls24 (BLS24-509)"},
            {"seed", RPCArg::Type::STR_HEX, RPCArg::Default{""},
             "A 32-byte seed in hex, to learn its public key. Random if empty."},
        },
        PqKeyResult(/*with_seed=*/true),
        RPCExamples{HelpExampleCli("protx", "pq_keygen owner")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const pqmn::Role role{ParsePqRole(request.params[0], /*with_bls24=*/true)};
            const auto given{ParseOptionalPqSeed(request.params[1], role, "seed")};
            return given ? PqKeyToJson(*given, /*with_seed=*/false)
                         : PqKeyToJson(pqmn::CSecretKey::Generate(role), /*with_seed=*/true);
        },
    };
}

static RPCHelpMan protx_pq_sign()
{
    return RPCHelpMan{
        "protx pq_sign",
        "\nSigns one of the messages a lattice masternode key signs, for tools that build provider transactions,\n"
        "votes or proofs themselves. The message is made here from the fields given, for this network and the\n"
        "key's role, and the result says what was signed: a seed never signs bytes it is handed.\n",
        {
            {"role", RPCArg::Type::STR, RPCArg::Optional::NO, "owner, voting, operator or operatorBls24 (which signs only \"pop\")"},
            {"seed", RPCArg::Type::STR, RPCArg::Optional::NO,
             "The key's 32-byte seed in hex"},
            {"purpose", RPCArg::Type::STR, RPCArg::Optional::NO,
             "What is signed: \"protx\" (a provider transaction), \"pop\" (a proof of possession), \"vote\" (a "
             "governance vote),\n"
             "\"gobject\" (a governance object) or \"mnauth\" (the authentication of a masternode connection)"},
            {"fields",
             RPCArg::Type::OBJ,
             RPCArg::Optional::NO,
             "The fields of the message",
             {
                 {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "The masternode (protx, vote, gobject, mnauth)"},
                 {"txType", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "The special transaction type (protx)"},
                 {"sigHash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED,
                  "The hash of what the transaction, vote, object or connection signs (protx, vote, gobject, mnauth)"},
                 {"anchorType", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "1: a masternode, 2: a registration (pop)"},
                 {"anchor", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "The ProTx hash or the registration anchor (pop)"},
             }},
        },
        RPCResult{
            RPCResult::Type::OBJ,
            "",
            "",
            {
                {RPCResult::Type::STR, "purpose", "What was signed"},
                {RPCResult::Type::STR, "role", "The role of the key"},
                {RPCResult::Type::STR_HEX, "keyId", "The identifier of the key"},
                {RPCResult::Type::STR_HEX, "chainId", "The network the signature is for"},
                {RPCResult::Type::OBJ_DYN, "fields", "The fields, as they were understood", {{RPCResult::Type::ANY, "", ""}}},
                {RPCResult::Type::STR_HEX, "message", "The 32-byte message that was signed, as the hash is serialized"},
                {RPCResult::Type::STR_HEX, "signature", "The signature"},
            }},
        RPCExamples{HelpExampleCli("protx",
                                   "pq_sign operator \"seed\" mnauth '{\"proTxHash\":\"hash\",\"sigHash\":\"hash\"}'")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const pqmn::Role role{ParsePqRole(request.params[0], /*with_bls24=*/true)};
            const pqmn::CSecretKey key{ParsePqSeed(request.params[1], role, "seed")};
            const std::string purpose{request.params[2].get_str()};
            if (role == pqmn::Role::BLS24_OPERATOR && purpose != "pop") {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "the operator's key on BLS24-509 signs only its proof of possession");
            }
            const UniValue& fields{request.params[3].get_obj()};
            const uint256 chain_id{pqmn::ChainId(Params().GetConsensus())};
            UniValue understood(UniValue::VOBJ);
            const auto hash_field = [&](const std::string& name) {
                const uint256 value{ParseHashV(fields.find_value(name), name)};
                understood.pushKV(name, value.ToString());
                return value;
            };
            const auto int_field = [&](const std::string& name) {
                const int value{fields.find_value(name).getInt<int>()};
                understood.pushKV(name, value);
                return value;
            };
            uint256 message;
            if (purpose == "protx") {
                const int tx_type{int_field("txType")};
                if (tx_type < 0 || tx_type > std::numeric_limits<uint16_t>::max())
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "txType out of range");
                const uint256 pro_tx_hash{hash_field("proTxHash")};
                message = pqmn::ProTxMessage(chain_id, role, static_cast<uint16_t>(tx_type), pro_tx_hash,
                                             hash_field("sigHash"));
            } else if (purpose == "pop") {
                const int anchor_type{int_field("anchorType")};
                if (anchor_type != 1 && anchor_type != 2)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "anchorType must be 1 or 2");
                message = pqmn::PopMessage(chain_id, role, static_cast<pqmn::Anchor>(anchor_type), hash_field("anchor"),
                                           key.GetKeyId());
            } else if (purpose == "vote") {
                const uint256 pro_tx_hash{hash_field("proTxHash")};
                message = pqmn::VoteMessage(chain_id, role, pro_tx_hash, hash_field("sigHash"));
            } else if (purpose == "gobject" || purpose == "mnauth") {
                if (role != pqmn::Role::OPERATOR)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "only the operator's key signs this");
                const uint256 pro_tx_hash{hash_field("proTxHash")};
                const uint256 sig_hash{hash_field("sigHash")};
                message = purpose == "gobject" ? pqmn::GovernanceObjectMessage(chain_id, pro_tx_hash, sig_hash)
                                               : pqmn::MnAuthMessage(chain_id, pro_tx_hash, sig_hash);
            } else {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "purpose must be protx, pop, vote, gobject or mnauth");
            }
            std::vector<uint8_t> sig;
            if (role == pqmn::Role::BLS24_OPERATOR) {
                sig = pqmn::Bls24ProvePossession(key.SecretKey(), message);
                if (sig.empty()) throw JSONRPCError(RPC_INTERNAL_ERROR, "signing failed");
            } else if (!key.Sign(message, sig)) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, "signing failed");
            }
            UniValue result(UniValue::VOBJ);
            result.pushKV("purpose", purpose);
            result.pushKV("role", std::string{pqmn::RoleName(role)});
            result.pushKV("keyId", key.GetKeyId().ToString());
            result.pushKV("chainId", chain_id.ToString());
            result.pushKV("fields", understood);
            result.pushKV("message", HexStr(message));
            result.pushKV("signature", HexStr(sig));
            return result;
        },
    };
}

static UniValue PqPopToJson(const pqmn::CSecretKey& key, pqmn::Anchor anchor_type, const uint256& anchor)
{
    const pqmn::CKeyEntry entry{pqmn::MakeKeyEntry(key, pqmn::ChainId(Params().GetConsensus()), anchor_type, anchor)};
    if (entry.pop.empty()) throw JSONRPCError(RPC_INTERNAL_ERROR, "signing failed");
    UniValue obj{PqKeyToJson(key, /*with_seed=*/false)};
    obj.pushKV("pop", HexStr(entry.pop));
    return obj;
}

static RPCResult PqPopResult()
{
    return {RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "role", "owner, voting, operator or operatorBls24"},
                {RPCResult::Type::STR, "algorithm", "The ML-DSA parameter set of the role, or BLS24-509"},
                {RPCResult::Type::STR_HEX, "publicKey", "The public key"},
                {RPCResult::Type::STR_HEX, "keyId", "The identifier of the key"},
                {RPCResult::Type::STR_HEX, "pop", "The proof of possession"},
            }};
}

static RPCHelpMan protx_pq_pop()
{
    return RPCHelpMan{
        "protx pq_pop",
        "\nMakes the proof of possession that registers a key for an existing masternode. Its result,\n"
        "without the seed, is what the holder of the key hands to whoever sends the transaction.\n",
        {
            {"role", RPCArg::Type::STR, RPCArg::Optional::NO, "owner, voting, operator or operatorBls24"},
            {"seed", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The key's 32-byte seed in hex"},
            GetRpcArg("proTxHash"),
        },
        PqPopResult(),
        RPCExamples{HelpExampleCli("protx", "pq_pop operator \"seed\" \"proTxHash\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const pqmn::Role role{ParsePqRole(request.params[0], /*with_bls24=*/true)};
            return PqPopToJson(ParsePqSeed(request.params[1], role, "seed"), pqmn::Anchor::PROTX,
                               ParseHashV(request.params[2], "proTxHash"));
        },
    };
}

static CKeyID ParseKeyIDFromAddress(const std::string& address, const std::string& name)
{
    const CTxDestination dest{DecodeDestination(address)};
    const PKHash* pkhash{std::get_if<PKHash>(&dest)};
    if (!pkhash) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("%s must be a valid P2PKH address, not %s", name, address));
    }
    return ToKeyID(*pkhash);
}

static uint256 ParseRegistrationAnchor(const UniValue& owner, const UniValue& operator_key, const UniValue& voting)
{
    const CKeyID owner_id{ParseKeyIDFromAddress(owner.get_str(), "owner address")};
    const CKeyID voting_id{voting.get_str().empty() ? owner_id : ParseKeyIDFromAddress(voting.get_str(), "voting address")};
    CBLSPublicKey bls_key;
    if (!bls_key.SetHexStr(operator_key.get_str(), BLSScheme::Basic) || !bls_key.IsValid()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "operator BLS address must be a valid BLS public key");
    }
    return pqmn::RegistrationAnchor(owner_id, bls_key.ToBytes(BLSScheme::Basic), voting_id);
}

static RPCHelpMan protx_pq_pop_registration()
{
    return RPCHelpMan{
        "protx pq_pop_registration",
        "\nMakes the proof of possession that registers a key in a new registration (a ProRegTx), which\n"
        "is named by its owner address, its operator BLS key and its voting address.\n",
        {
            {"role", RPCArg::Type::STR, RPCArg::Optional::NO, "owner, voting, operator or operatorBls24"},
            {"seed", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The key's 32-byte seed in hex"},
            GetRpcArg("ownerAddress"),
            GetRpcArg("operatorPubKey_register"),
            GetRpcArg("votingAddress_register"),
        },
        PqPopResult(),
        RPCExamples{HelpExampleCli("protx", "pq_pop_registration operator \"seed\" \"ownerAddress\" \"operatorPubKey\" \"votingAddress\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const pqmn::Role role{ParsePqRole(request.params[0], /*with_bls24=*/true)};
            return PqPopToJson(ParsePqSeed(request.params[1], role, "seed"), pqmn::Anchor::REGISTRATION,
                               ParseRegistrationAnchor(request.params[2], request.params[3], request.params[4]));
        },
    };
}

static RPCHelpMan protx_pq_key()
{
    return RPCHelpMan{
        "protx pq_key",
        "\nReturns the lattice masternode key with the given identifier, from the node's table of the keys that\n"
        "the transactions of its chain registered.\n",
        {
            {"keyId", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The identifier of the key"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "",
                  {
                      {RPCResult::Type::STR_HEX, "keyId", "The identifier"},
                      {RPCResult::Type::STR_HEX, "publicKey", "The public key"},
                      {RPCResult::Type::NUM, "size", "Its size in bytes"},
                  }},
        RPCExamples{HelpExampleCli("protx", "pq_key \"keyId\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const uint256 key_id{ParseHashV(request.params[0], "keyId")};
            const auto key{EnsureActiveEvo(node).dmnman->GetPqKey(key_id)};
            if (!key) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "the node has no key with this identifier");
            UniValue obj(UniValue::VOBJ);
            obj.pushKV("keyId", key_id.ToString());
            obj.pushKV("publicKey", HexStr(*key));
            obj.pushKV("size", key->size());
            return obj;
        },
    };
}

static RPCHelpMan protx_pq_status()
{
    return RPCHelpMan{
        "protx pq_status",
        "\nReturns how far the masternodes of the list at the chain tip have registered lattice keys and set a\n"
        "predefined withdrawal address, and the heights of the rules where pqai is active.\n",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "",
                  {
                      {RPCResult::Type::BOOL, "active", "Whether lattice masternode keys can be registered in the next block (pqai is active)"},
                      {RPCResult::Type::NUM, "height", "The height of the chain tip"},
                      {RPCResult::Type::NUM, "activationHeight", "The height pqai activated at (-1: not active)"},
                      {RPCResult::Type::NUM, "selectionHeight",
                       "From this height a registration must carry lattice keys and a masternode without them is selected for no\n"
                       "new quorum (-1: pqai not active)"},
                      {RPCResult::Type::NUM, "deadlineHeight", "At this height masternodes without lattice keys are banned (-1: pqai not active)"},
                      {RPCResult::Type::NUM, "total", "Masternodes in the list"},
                      {RPCResult::Type::NUM, "valid", "Of those, not banned"},
                      {RPCResult::Type::NUM, "validEvo",
                       "Of the valid, Evo masternodes. The share of a type that has every key (validFullSetEvo of validEvo,\n"
                       "validFullSetRegular of the rest) is what the selection height is chosen by: at a low share the\n"
                       "masternodes that registered early are a larger part of every new quorum"},
                      {RPCResult::Type::NUM, "ownerKey", "With a lattice owner key"},
                      {RPCResult::Type::NUM, "votingKey", "With a lattice voting key"},
                      {RPCResult::Type::NUM, "operatorKey", "With a lattice operator key"},
                      {RPCResult::Type::NUM, "fullSet", "With every key they need at the deadline"},
                      {RPCResult::Type::NUM, "withWithdrawalAddress", "With a predefined withdrawal address"},
                      {RPCResult::Type::NUM, "validFullSet", "Not banned and with every key: the masternodes that stay valid at the deadline"},
                      {RPCResult::Type::NUM, "validFullSetRegular", "Of those, regular masternodes"},
                      {RPCResult::Type::NUM, "validFullSetEvo", "Of those, Evo masternodes (Platform's validator quorums need 100 on mainnet)"},
                  }},
        RPCExamples{HelpExampleCli("protx", "pq_status")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const ChainstateManager& chainman{EnsureChainman(node)};
            const CBlockIndex* tip{WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
            const CDeterministicMNList mn_list{EnsureActiveEvo(node).dmnman->GetListAtChainTip()};
            int total{0}, valid{0}, valid_evo{0}, owner{0}, voting{0}, op{0}, full{0}, locked{0}, valid_full{0},
                valid_full_regular{0}, valid_full_evo{0};
            mn_list.ForEachMN(/*onlyValid=*/false, [&](const CDeterministicMN& dmn) {
                const CDeterministicMNState& state{*dmn.pdmnState};
                const bool is_full{state.pq.HasFullSet(state.IsShared())};
                ++total;
                if (!state.IsBanned()) ++valid;
                if (!state.IsBanned() && dmn.nType == MnType::Evo) ++valid_evo;
                if (state.pq.HasOwnerKey()) ++owner;
                if (state.pq.HasVotingKey()) ++voting;
                if (state.pq.HasOperatorKey()) ++op;
                if (is_full) ++full;
                if (state.pq.IsLocked()) ++locked;
                if (is_full && !state.IsBanned()) {
                    ++valid_full;
                    ++(dmn.nType == MnType::Evo ? valid_full_evo : valid_full_regular);
                }
            });
            const auto schedule{WITH_LOCK(::cs_main, return PqmnScheduleAfter(tip, chainman))};
            UniValue obj(UniValue::VOBJ);
            obj.pushKV("active", schedule.has_value());
            obj.pushKV("height", tip ? tip->nHeight : -1);
            obj.pushKV("activationHeight", schedule ? schedule->activation : -1);
            obj.pushKV("selectionHeight", schedule ? schedule->selection : -1);
            obj.pushKV("deadlineHeight", schedule ? schedule->deadline : -1);
            obj.pushKV("total", total);
            obj.pushKV("valid", valid);
            obj.pushKV("validEvo", valid_evo);
            obj.pushKV("ownerKey", owner);
            obj.pushKV("votingKey", voting);
            obj.pushKV("operatorKey", op);
            obj.pushKV("fullSet", full);
            obj.pushKV("withWithdrawalAddress", locked);
            obj.pushKV("validFullSet", valid_full);
            obj.pushKV("validFullSetRegular", valid_full_regular);
            obj.pushKV("validFullSetEvo", valid_full_evo);
            return obj;
        },
    };
}

#ifdef ENABLE_WALLET
static RPCArg PqCollateralSigArg()
{
    return {"collateralSig", RPCArg::Type::STR, RPCArg::Default{""},
            "The consent to the withdrawal address: the signature of the collateral's key over the message of\n"
            "\"protx pq_withdrawal_consent\" for that address, as \"signmessage\" or a hardware wallet returns it.\n"
            "Without it the wallet signs, if it has the key and the seed of the masternode's lattice owner key\n"
            "was given in this call."};
}

static std::vector<unsigned char> ParsePqCollateralSig(const UniValue& value)
{
    if (value.isNull() || value.get_str().empty()) return {};
    auto decoded{DecodeBase64(value.get_str())};
    if (!decoded || decoded->size() != CPubKey::COMPACT_SIGNATURE_SIZE) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "collateralSig must be a message signature in base64");
    }
    return *decoded;
}

static RPCHelpMan protx_pq_withdrawal_consent()
{
    return RPCHelpMan{
        "protx pq_withdrawal_consent",
        "\nReturns the message that the key of a masternode's collateral signs to consent to a predefined withdrawal\n"
        "address, and the address whose key signs it. The message begins with the withdrawal address: whoever signs\n"
        "checks, on the device that signs, that it is the address they chose. Every transaction that sets an address\n"
        "carries the consent to that address. An address is replaced by another and is never removed.\n"
        "Refused for a masternode that has a lattice owner key whose seed is not given: that key would be the one\n"
        "to use the consent.\n",
        {
            GetRpcArg("proTxHash"),
            {"withdrawalAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "The withdrawal address to consent to"},
            {"ownerSeed", RPCArg::Type::STR_HEX, RPCArg::Default{""},
             "The seed of the masternode's lattice owner key, if it has one"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR, "collateralAddress", "The address whose key signs"},
                      {RPCResult::Type::STR, "signMessage", "The message to sign"},
                      {RPCResult::Type::STR_HEX, "signMessageSha256",
                       "SHA-256 of the message, which some devices show instead of a long text"},
                  }},
        RPCExamples{HelpExampleCli("protx", "pq_withdrawal_consent \"proTxHash\" \"withdrawalAddress\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            NodeContext& node{EnsureAnyNodeContext(request.context)};
            const CTxDestination withdrawal_destination{DecodeDestination(request.params[1].get_str())};
            if (!IsValidDestination(withdrawal_destination)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid withdrawal address");
            }
            const auto consent{UnwrapOrThrow(evo::provider::GetWithdrawalConsent(
                node, ParseHashV(request.params[0], "proTxHash"), withdrawal_destination,
                ParseOptionalPqSeed(request.params[2], pqmn::Role::OWNER, "ownerSeed")))};
            UniValue result(UniValue::VOBJ);
            result.pushKV("collateralAddress", EncodeDestination(consent.collateral_address));
            result.pushKV("signMessage", consent.sign_message);
            result.pushKV("signMessageSha256", consent.sign_message_sha256);
            return result;
        },
    };
}

static RPCResult PqSubmitResult()
{
    return RPCResult{RPCResult::Type::STR_HEX, "txid|hex", "The transaction id, or with \"submit\" false the serialized signed transaction"};
}

static RPCHelpMan protx_pq_register()
{
    return RPCHelpMan{
        "protx pq_register",
        "\nCreates and sends a ProUpPqTx that sets or replaces lattice keys of the masternode specified by "
        "\"proTxHash\"\n"
        "and can set its predefined withdrawal address.\n"
        "For a masternode without a lattice owner key, the keys must include an owner key and the transaction is\n"
        "signed with the masternode's ECDSA owner key, which must be known to your wallet and which signs nothing\n"
        "for the masternode afterwards. For a masternode with one, \"ownerSeed\" is the seed of that key.\n" +
            HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("proTxHash"),
            PqKeysArg(),
            {"withdrawalAddress", RPCArg::Type::STR, RPCArg::Default{""},
             "If set, the predefined withdrawal address of the masternode: the one address its collateral can be\n"
             "sent to from then on. A spend of the collateral must pay its full value there.\n"
             "Use an address whose key has never been published."},
            {"ownerSeed", RPCArg::Type::STR_HEX, RPCArg::Default{""},
             "The seed of the masternode's lattice owner key, if it has one"},
            GetRpcArg("feeSourceAddress"),
            GetRpcArg("submit"),
            PqCollateralSigArg(),
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR_HEX, "txid", /*optional=*/true, "The transaction id"},
                      {RPCResult::Type::STR_HEX, "hex", /*optional=*/true,
                       "With \"submit\" false, the serialized signed transaction instead"},
                      {RPCResult::Type::ARR,
                       "warnings",
                       "What the masternode still rests on an elliptic curve key for once this is mined",
                       {{RPCResult::Type::STR, "", ""}}},
                  }},
        RPCExamples{HelpExampleCli("protx", "pq_register \"proTxHash\" '{\"owner\":\"seed\",\"voting\":\"seed\"}' "
                                            "\"withdrawalAddress\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            NodeContext& node{EnsureAnyNodeContext(request.context)};
            std::shared_ptr<CWallet> const wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return UniValue::VNULL;
            EnsureWalletIsUnlocked(*wallet);

            interfaces::ProviderPqUpdateRequest typed_request;
            typed_request.pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
            typed_request.keys = ParsePqKeys(request.params[1], pqmn::Anchor::PROTX, typed_request.pro_tx_hash);
            if (!request.params[2].isNull() && !request.params[2].get_str().empty()) {
                typed_request.lock_destination = DecodeDestination(request.params[2].get_str());
                if (!IsValidDestination(*typed_request.lock_destination)) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid withdrawal address");
                }
            }
            typed_request.owner_key = ParseOptionalPqSeed(request.params[3], pqmn::Role::OWNER, "ownerSeed");
            typed_request.fee_source = request.params[4].isNull() || request.params[4].get_str().empty()
                                           ? std::nullopt
                                           : ParseFeeSource(request.params[4]);
            if (!request.params[5].isNull()) typed_request.submit = ParseBoolV(request.params[5], "submit");
            typed_request.collateral_sig = ParsePqCollateralSig(request.params[6]);
            // The owner key the masternode will have: named here by its seed, or by somebody else's public key?
            const UniValue& new_owner{request.params[1].isObject() ? request.params[1].find_value("owner") : NullUniValue};
            typed_request.wallet_may_consent = new_owner.isNull() ? typed_request.owner_key.has_value() : new_owner.isStr();

            auto wallet_interface{MakeWalletInterface(node, wallet)};
            const auto submission{UnwrapOrThrow(evo::provider::UpdatePq(node, *wallet_interface, typed_request))};
            UniValue result(UniValue::VOBJ);
            result.pushKV(submission.submitted ? "txid" : "hex", SubmissionToString(submission));
            UniValue warnings(UniValue::VARR);
            for (const std::string& warning : submission.warnings)
                warnings.push_back(warning);
            result.pushKV("warnings", warnings);
            return result;
        },
    };
}

static RPCHelpMan protx_pq_register_operator()
{
    return RPCHelpMan{
        "protx pq_register_operator",
        "\nCreates and sends a ProUpPqTx with which the operator of the masternode specified by \"proTxHash\" sets its\n"
        "lattice key and its key on BLS24-509, signed with its BLS key. The operator can do this once, while the\n"
        "masternode has neither key: afterwards only the owner sets, replaces or adds them (on a shared masternode,\n"
        "nobody until the share owners appoint an operator again or the operator revokes, which clears both).\n"
        "Set both here.\n" +
            HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("proTxHash"),
            GetRpcArg("operatorKey"),
            {"seed", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
             "The 32-byte seed of the lattice operator key to register, or \"\" to register none (then only the\n"
             "owner can add one later)"},
            {"bls24Seed", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
             "The 32-byte seed of the operator's key on BLS24-509 to register, or \"\" to register none (then only\n"
             "the owner can add one later)"},
            GetRpcArg("feeSourceAddress"),
            GetRpcArg("submit"),
        },
        PqSubmitResult(),
        RPCExamples{HelpExampleCli("protx", "pq_register_operator \"proTxHash\" \"operatorKey\" \"seed\" \"bls24Seed\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            NodeContext& node{EnsureAnyNodeContext(request.context)};
            std::shared_ptr<CWallet> const wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return UniValue::VNULL;
            EnsureWalletIsUnlocked(*wallet);

            interfaces::ProviderPqUpdateRequest typed_request;
            typed_request.pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
            typed_request.operator_bls_key = ParseBLSSecretKey(request.params[1].get_str(), "operatorKey");
            UniValue by_role(UniValue::VOBJ);
            if (!request.params[2].get_str().empty()) by_role.pushKV("operator", request.params[2]);
            if (!request.params[3].get_str().empty()) by_role.pushKV("operatorBls24", request.params[3]);
            if (by_role.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "seed and bls24Seed are both empty: nothing to register");
            typed_request.keys = ParsePqKeys(by_role, pqmn::Anchor::PROTX, typed_request.pro_tx_hash);
            typed_request.fee_source = request.params[4].isNull() || request.params[4].get_str().empty()
                                           ? std::nullopt
                                           : ParseFeeSource(request.params[4]);
            if (!request.params[5].isNull()) typed_request.submit = ParseBoolV(request.params[5], "submit");

            auto wallet_interface{MakeWalletInterface(node, wallet)};
            return SubmissionToString(UnwrapOrThrow(evo::provider::UpdatePq(node, *wallet_interface, typed_request)));
        },
    };
}

static RPCHelpMan protx_pq_set_withdrawal_address()
{
    return RPCHelpMan{
        "protx pq_set_withdrawal_address",
        "\nCreates and sends a ProUpPqTx that sets the predefined withdrawal address of the masternode specified by\n"
        "\"proTxHash\", or replaces the one it has. A collateral that has an address has one until it is spent: an\n"
        "address can be replaced, and cannot be removed.\n" +
            HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("proTxHash"),
            {"ownerSeed", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The seed of the masternode's lattice owner key"},
            {"withdrawalAddress", RPCArg::Type::STR, RPCArg::Optional::NO,
             "The one address the collateral can be sent to from then on: a spend of it must pay its full\n"
             "value there. Use an address whose key has never been published."},
            GetRpcArg("feeSourceAddress"),
            GetRpcArg("submit"),
            PqCollateralSigArg(),
        },
        PqSubmitResult(),
        RPCExamples{HelpExampleCli("protx", "pq_set_withdrawal_address \"proTxHash\" \"ownerSeed\" \"withdrawalAddress\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            NodeContext& node{EnsureAnyNodeContext(request.context)};
            std::shared_ptr<CWallet> const wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return UniValue::VNULL;
            EnsureWalletIsUnlocked(*wallet);

            interfaces::ProviderPqUpdateRequest typed_request;
            typed_request.pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
            typed_request.owner_key = ParsePqSeed(request.params[1], pqmn::Role::OWNER, "ownerSeed");
            typed_request.lock_destination = DecodeDestination(request.params[2].get_str());
            if (!IsValidDestination(*typed_request.lock_destination)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid withdrawal address");
            }
            typed_request.fee_source = request.params[3].isNull() || request.params[3].get_str().empty()
                                           ? std::nullopt
                                           : ParseFeeSource(request.params[3]);
            if (!request.params[4].isNull()) typed_request.submit = ParseBoolV(request.params[4], "submit");
            typed_request.collateral_sig = ParsePqCollateralSig(request.params[5]);
            typed_request.wallet_may_consent = true;

            auto wallet_interface{MakeWalletInterface(node, wallet)};
            return SubmissionToString(UnwrapOrThrow(evo::provider::UpdatePq(node, *wallet_interface, typed_request)));
        },
    };
}

static RPCHelpMan protx_pq_move()
{
    return RPCHelpMan{
        "protx pq_move",
        "\nCreates a ProTx that spends the collateral of the masternode specified by \"proTxHash\" into its own\n"
        "collateral output: the masternode is registered anew on the same coins at another address, and the key\n"
        "of that address signs nothing. For a masternode with a predefined withdrawal address,\n"
        "\"collateralAddress\" must be that address. The new registration may keep the addresses and keys of the old one, which leaves the list\n"
        "with this transaction. The old masternode's lattice owner key signs for the move.\n"
        "If the wallet does not hold the key of the old collateral, use \"submit\" false: the result is the\n"
        "transaction with the fee inputs signed, to be completed where that key is.\n" +
            HELP_REQUIRING_PASSPHRASE,
        {
            GetRpcArg("proTxHash"),
            {"ownerSeed", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The seed of the old masternode's lattice owner key"},
            GetRpcArg("collateralAddress"),
            GetRpcArg("coreP2PAddrs"),
            GetRpcArg("ownerAddress"),
            GetRpcArg("operatorPubKey_register"),
            GetRpcArg("votingAddress_register"),
            GetRpcArg("operatorReward"),
            GetRpcArg("payoutAddress_register"),
            PqKeysArg(),
            GetRpcArg("fundAddress"),
            GetRpcArg("submit"),
        },
        PqSubmitResult(),
        RPCExamples{HelpExampleCli("protx", "pq_move \"proTxHash\" \"ownerSeed\" \"collateralAddress\" '[\"1.2.3.4:1234\"]' "
                                            "\"ownerAddress\" \"operatorPubKey\" \"votingAddress\" 0 \"payoutAddress\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            NodeContext& node{EnsureAnyNodeContext(request.context)};
            std::shared_ptr<CWallet> const wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return UniValue::VNULL;
            EnsureWalletIsUnlocked(*wallet);

            interfaces::ProviderRegistrationRequest typed_request;
            typed_request.pq_move = interfaces::ProviderPqMove{ParseHashV(request.params[0], "proTxHash"),
                                                               ParsePqSeed(request.params[1], pqmn::Role::OWNER, "ownerSeed")};
            const CDeterministicMNCPtr old_dmn{
                EnsureActiveEvo(node).dmnman->GetListAtChainTip().GetMN(typed_request.pq_move->pro_tx_hash)};
            if (!old_dmn) throw JSONRPCError(RPC_INVALID_PARAMETER, "masternode not found");
            if (old_dmn->nType != MnType::Regular) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "protx pq_move builds the move of a regular masternode only");
            }
            typed_request.type = MnType::Regular;
            const CTxDestination collateral_destination{DecodeDestination(request.params[2].get_str())};
            if (!IsValidDestination(collateral_destination)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "invalid collateral address");
            }
            typed_request.collateral = interfaces::FundProviderCollateral{collateral_destination};
            typed_request.net_info.core_p2p = ParseCoreNetInfo(request.params[3], /*optional=*/true);
            typed_request.owner_key = ParsePubKeyIDFromAddress(request.params[4].get_str(), "owner address");
            typed_request.operator_key = ParseBLSPubKey(request.params[5].get_str(), "operator BLS address",
                                                        /*specific_legacy_bls_scheme=*/false);
            typed_request.voting_key = request.params[6].get_str().empty()
                                           ? typed_request.owner_key
                                           : ParsePubKeyIDFromAddress(request.params[6].get_str(), "voting address");
            int64_t operator_reward;
            if (!ParseFixedPoint(request.params[7].getValStr(), 2, &operator_reward) || operator_reward < 0 ||
                operator_reward > 10000) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "operatorReward must be between 0 and 100");
            }
            typed_request.operator_reward = static_cast<uint16_t>(operator_reward);
            typed_request.uses_extended_payouts = request.params[8].isArray();
            typed_request.payouts = ParsePayouts(request.params[8], "payouts");
            typed_request.pq_keys = ParsePqKeys(request.params[9], pqmn::Anchor::REGISTRATION,
                                                pqmn::RegistrationAnchor(typed_request.owner_key,
                                                                         typed_request.operator_key.ToBytes(BLSScheme::Basic),
                                                                         typed_request.voting_key));
            if (pqmn::FindKeyEntry(typed_request.pq_keys, pqmn::Role::OWNER) == nullptr) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "the new masternode needs a lattice owner key of its own "
                                                          "(pqKeys.owner): without one "
                                                          "its ECDSA owner key would sign for it");
            }
            typed_request.fee_source = request.params[10].isNull() || request.params[10].get_str().empty()
                                           ? std::nullopt
                                           : ParseFeeSource(request.params[10]);
            if (!request.params[11].isNull()) typed_request.submit = ParseBoolV(request.params[11], "submit");

            auto wallet_interface{MakeWalletInterface(node, wallet)};
            return SubmissionToString(UnwrapOrThrow(evo::provider::Register(node, *wallet_interface, typed_request)));
        },
    };
}
#endif // ENABLE_WALLET

static RPCHelpMan protx_help()
{
    return RPCHelpMan{
        "protx",
        "Set of commands to execute ProTx related actions.\n"
        "To get help on individual commands, use \"help protx command\".\n"
        "\nAvailable commands:\n"
#ifdef ENABLE_WALLET
        "  register                 - Create and send ProTx to network\n"
        "  register_fund            - Fund, create and send ProTx to network\n"
        "  register_prepare         - Create an unsigned ProTx\n"
        "  register_evo             - Create and send ProTx to network for an EvoNode\n"
        "  register_fund_evo        - Fund, create and send ProTx to network for an EvoNode\n"
        "  register_prepare_evo     - Create an unsigned ProTx for an EvoNode\n"
        "  register_legacy          - (DEPRECATED) Create a ProTx by parsing BLS using the legacy scheme and send it to network\n"
        "  register_fund_legacy     - (DEPRECATED) Fund and create a ProTx by parsing BLS using the legacy scheme, then send it to network\n"
        "  register_prepare_legacy  - (DEPRECATED) Create an unsigned ProTx by parsing BLS using the legacy scheme\n"
        "  register_submit          - Sign and submit a ProTx\n"
#endif
        "  list                     - List ProTxs\n"
        "  info                     - Return information about a ProTx\n"
#ifdef ENABLE_WALLET
        "  update_service           - Create and send ProUpServTx to network\n"
        "  update_service_evo       - Create and send ProUpServTx to network for an EvoNode\n"
        "  update_registrar         - Create and send ProUpRegTx to network\n"
        "  update_registrar_legacy  - (DEPRECATED) Create ProUpRegTx by parsing BLS using the legacy scheme, then send it to network\n"
        "  revoke                   - Create and send ProUpRevTx to network\n"
        "  shared_register_prepare         - Create an unsigned shared masternode ProTx\n"
        "  shared_register_prepare_evo     - Create an unsigned shared masternode ProTx for an EvoNode\n"
        "  shared_sign                     - Sign a shared masternode transaction with this wallet's share owner keys\n"
        "  shared_combine                  - Combine share owner signatures into a shared masternode transaction\n"
        "  shared_dissolve                 - Create, sign and send a unilateral ProDisTx\n"
        "  shared_dissolve_prepare         - Create an unsigned unanimous ProDisTx\n"
        "  shared_update_share             - Create and send a ProUpShareTx updating one share's reward address\n"
        "  shared_update_registrar_prepare - Create an unsigned ProUpSharedRegTx\n"
#endif
        "  diff                     - Calculate a diff and a proof between two masternode lists\n"
        "  listdiff                 - Calculate a full MN list diff between two masternode lists\n"
        "  pq_keygen                - Make a lattice (ML-DSA) masternode key\n"
        "  pq_pop                   - Make the proof of possession of a lattice key for a masternode\n"
        "  pq_pop_registration      - Make the proof of possession of a lattice key for a new registration\n"
        "  pq_sign                  - Sign a 32-byte message with a lattice key\n"
        "  pq_key                   - Return a registered lattice key by its identifier\n"
        "  pq_status                - Count the masternodes with lattice keys and a predefined withdrawal address\n"
#ifdef ENABLE_WALLET
        "  pq_register              - Create and send a ProUpPqTx: set lattice keys and the predefined withdrawal address\n"
        "  pq_register_operator     - Create and send a ProUpPqTx with which an operator sets its lattice key\n"
        "  pq_set_withdrawal_address - Create and send a ProUpPqTx that sets or replaces the predefined withdrawal address\n"
        "  pq_move                  - Create a ProTx that moves a collateral into a new registration\n"
#endif
        ,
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

static RPCHelpMan bls_generate()
{
    return RPCHelpMan{
        "bls generate",
        "\nReturns a BLS secret/public key pair.\n",
        {
            {"legacy", RPCArg::Type::BOOL, RPCArg::Default{false}, "(DEPRECATED, can be set if -deprecatedrpc=legacy_mn is passed) Set true to use legacy BLS scheme",
             RPCArgOptions{.skip_type_check = true}},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {{RPCResult::Type::STR_HEX, "secret", "BLS secret key"},
                   {RPCResult::Type::STR_HEX, "public", "BLS public key"},
                   {RPCResult::Type::STR_HEX, "scheme", "BLS scheme (valid schemes: legacy, basic)"}}},
        RPCExamples{HelpExampleCli("bls generate", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            CBLSSecretKey sk;
            sk.MakeNewKey();
            bool legacy{false};
            if (!request.params[0].isNull()) {
                if (!IsDeprecatedRPCEnabled("legacy_mn")) {
                    throw std::runtime_error("DEPRECATED: Pass config option -deprecatedrpc=legacy_mn to set this argument");
                }
                legacy = ParseBoolV(request.params[0], "legacy");
            }
            UniValue ret(UniValue::VOBJ);
            ret.pushKV("secret", sk.ToString());
            // NOLINTNEXTLINE(bls-legacy-scheme)
            ret.pushKV("public", sk.GetPublicKey().ToString(legacy ? BLSScheme::Legacy : BLSScheme::Basic));
            std::string bls_scheme_str = legacy ? "legacy" : "basic";
            ret.pushKV("scheme", bls_scheme_str);
            return ret;
        },
    };
}

static RPCHelpMan bls_fromsecret()
{
    return RPCHelpMan{
        "bls fromsecret",
        "\nParses a BLS secret key and returns the secret/public key pair.\n",
        {
            {"secret", RPCArg::Type::STR, RPCArg::Optional::NO, "The BLS secret key"},
            {"legacy", RPCArg::Type::BOOL, RPCArg::Default{false}, "Pass true if you need in legacy scheme",
             RPCArgOptions{.skip_type_check = true}},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR_HEX, "secret", "BLS secret key"},
                      {RPCResult::Type::STR_HEX, "public", "BLS public key"},
                      {RPCResult::Type::STR_HEX, "scheme", "BLS scheme (valid schemes: legacy, basic)"},
                  }},
        RPCExamples{
            HelpExampleCli("bls fromsecret", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            bool legacy{false};
            if (!request.params[1].isNull()) {
                legacy = ParseBoolV(request.params[1], "legacy");
            }
            CBLSSecretKey sk = ParseBLSSecretKey(request.params[0].get_str(), "secretKey");
            UniValue ret(UniValue::VOBJ);
            ret.pushKV("secret", sk.ToString());
            // NOLINTNEXTLINE(bls-legacy-scheme)
            ret.pushKV("public", sk.GetPublicKey().ToString(legacy ? BLSScheme::Legacy : BLSScheme::Basic));
            std::string bls_scheme_str = legacy ? "legacy" : "basic";
            ret.pushKV("scheme", bls_scheme_str);
            return ret;
        },
    };
}

#ifdef ENABLE_WALLET
[[noreturn]] static void ThrowOperatorKeyError(PlatformKeyStatus status, uint32_t index)
{
    switch (status) {
    case PlatformKeyStatus::WALLET_LOCKED:
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED,
                           "Error: Please enter the wallet passphrase with walletpassphrase first.");
    case PlatformKeyStatus::NOT_SUPPORTED:
        throw JSONRPCError(RPC_WALLET_ERROR, "Operator keys need a descriptor wallet with private keys and a mnemonic");
    case PlatformKeyStatus::AMBIGUOUS_SOURCE:
        throw JSONRPCError(RPC_WALLET_ERROR, "Active descriptors of this wallet come from different root keys");
    case PlatformKeyStatus::INVALID_SOURCE:
        throw JSONRPCError(RPC_WALLET_ERROR, "Wallet mnemonic does not match the descriptor root key");
    case PlatformKeyStatus::INVALID_ARGUMENT:
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("operator key %d has not been issued by this wallet", index));
    case PlatformKeyStatus::DATABASE_ERROR:
        throw JSONRPCError(RPC_WALLET_ERROR, "Operator key records could not be read or written");
    case PlatformKeyStatus::DERIVATION_ERROR:
        throw JSONRPCError(RPC_WALLET_ERROR, "Operator key derivation failed");
    case PlatformKeyStatus::SUCCESS:
    case PlatformKeyStatus::IMPORT_ERROR:
        break;
    }
    NONFATAL_UNREACHABLE();
}

static RPCResult OperatorKeyResult()
{
    return RPCResult{RPCResult::Type::OBJ,
                     "",
                     "",
                     {
                         {RPCResult::Type::NUM, "index", "Derivation index of the key"},
                         {RPCResult::Type::STR_HEX, "secret", "BLS secret key"},
                         {RPCResult::Type::STR_HEX, "public", "BLS public key"},
                         {RPCResult::Type::STR, "scheme", "BLS scheme, always basic (use bls fromsecret for legacy)"},
                         {RPCResult::Type::ARR,
                          "warnings",
                          /*optional=*/true,
                          "Why the key may have been used before",
                          {
                              {RPCResult::Type::STR, "", ""},
                          }},
                     }};
}

static UniValue OperatorKeyToJSON(uint32_t index, const CBLSSecretKey& secret)
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("index", index);
    ret.pushKV("secret", secret.ToString());
    ret.pushKV("public", secret.GetPublicKey().ToString());
    ret.pushKV("scheme", "basic");
    return ret;
}

static RPCHelpMan getnewoperatorkey()
{
    return RPCHelpMan{
        "getnewoperatorkey",
        "\nIssues the next masternode operator key of this wallet. Unlike bls generate, the key is not random: it is\n"
        "derived from the wallet mnemonic and the wallet records that it was issued.\n"
        "Keys follow m/9'/coin'/3'/3'/index with the BLS HD scheme of the DashPay mobile wallets, so restoring\n"
        "the mnemonic anywhere reproduces the same keys in the same order. Indexes whose key is in the masternode\n"
        "list at the chain tip are skipped. A key that was assigned and rotated away is skipped only if a rescan\n"
        "has seen it: run rescanblockchain first in a wallet restored from a mnemonic that was used before.\n"
        "Use getoperatorkey to read a key issued earlier.\n" +
            HELP_REQUIRING_PASSPHRASE,
        {},
        OperatorKeyResult(),
        RPCExamples{HelpExampleCli("getnewoperatorkey", "") + HelpExampleRpc("getnewoperatorkey", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<CWallet> const wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return UniValue::VNULL;
            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            wallet->BlockUntilSyncedToCurrentChain();
            EnsureWalletIsUnlocked(*wallet);

            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const auto mn_list{EnsureActiveEvo(node).dmnman->GetListAtChainTip()};
            uint32_t index{0};
            CBLSSecretKey secret;
            PlatformKeyStatus status;
            {
                LOCK(wallet->cs_wallet);
                // A rescan in progress may not have reached the assignment of the key this call would issue.
                if (wallet->IsScanning()) {
                    throw JSONRPCError(RPC_WALLET_ERROR,
                                       "Wallet is currently rescanning. Abort existing rescan or wait.");
                }
                status = wallet->IssueOperatorKey(
                    [&mn_list](const CBLSPublicKey& pubkey) {
                        return mn_list.HasOperatorKeyUnderAnyScheme(pubkey, /*self=*/uint256{});
                    },
                    index, secret);
            }
            if (status != PlatformKeyStatus::SUCCESS) ThrowOperatorKeyError(status, index);

            UniValue ret{OperatorKeyToJSON(index, secret)};
            if (wallet->chain().havePruned()) {
                UniValue warnings(UniValue::VARR);
                warnings.push_back(
                    "This node is pruned, so provider transactions in pruned blocks were not scanned: a key "
                    "rotated away before this wallet was restored may be issued again. Issue the key on a "
                    "node with full blocks or rotate the operator key after registering.");
                PushWarnings(warnings, ret);
            }
            return ret;
        },
    };
}

static RPCHelpMan getoperatorkey()
{
    return RPCHelpMan{
        "getoperatorkey",
        "\nReturns a masternode operator key that getnewoperatorkey issued from this wallet earlier.\n" +
            HELP_REQUIRING_PASSPHRASE,
        {
            {"index", RPCArg::Type::NUM, RPCArg::Optional::NO, "Derivation index of the key"},
        },
        OperatorKeyResult(),
        RPCExamples{HelpExampleCli("getoperatorkey", "0") + HelpExampleRpc("getoperatorkey", "0")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<CWallet> const wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return UniValue::VNULL;
            EnsureWalletIsUnlocked(*wallet);

            const int64_t requested{request.params[0].getInt<int64_t>()};
            if (requested < 0 || requested >> 31) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator key index out of range");
            }
            const auto index{static_cast<uint32_t>(requested)};
            CBLSSecretKey secret;
            const auto status{WITH_LOCK(wallet->cs_wallet, return wallet->GetOperatorKey(index, secret))};
            if (status != PlatformKeyStatus::SUCCESS) ThrowOperatorKeyError(status, index);
            return OperatorKeyToJSON(index, secret);
        },
    };
}
#endif // ENABLE_WALLET

static RPCHelpMan bls_help()
{
    return RPCHelpMan{"bls",
        "Set of commands to execute BLS related actions.\n"
        "To get help on individual commands, use \"help bls command\".\n"
        "\nAvailable commands:\n"
        "  generate          - Create a BLS secret/public key pair\n"
        "  fromsecret        - Parse a BLS secret key and return the secret/public key pair\n",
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

#ifdef ENABLE_WALLET
Span<const CRPCCommand> GetWalletEvoRPCCommands()
{
    static const CRPCCommand commands[]{
        {"evo", &protx_list},
        {"evo", &protx_info},
        {"evo", &protx_register},
        {"evo", &protx_register_evo},
        {"evo", &protx_register_fund},
        {"evo", &protx_register_fund_evo},
        {"evo", &protx_register_prepare},
        {"evo", &protx_register_prepare_evo},
        {"evo", &protx_update_service},
        {"evo", &protx_update_service_evo},
        {"evo", &protx_register_submit},
        {"evo", &protx_update_registrar},
        {"evo", &protx_revoke},
        {"evo", &protx_shared_register_prepare},
        {"evo", &protx_shared_register_prepare_evo},
        {"evo", &protx_shared_sign},
        {"evo", &protx_shared_combine},
        {"evo", &protx_shared_dissolve},
        {"evo", &protx_shared_dissolve_prepare},
        {"evo", &protx_shared_update_share},
        {"evo", &protx_shared_update_registrar_prepare},
        {"evo", &protx_pq_withdrawal_consent},
        {"evo", &protx_pq_register},
        {"evo", &protx_pq_register_operator},
        {"evo", &protx_pq_set_withdrawal_address},
        {"evo", &protx_pq_move},
        {"wallet", &getnewoperatorkey},
        {"wallet", &getoperatorkey},
        {"hidden", &protx_register_legacy},
        {"hidden", &protx_register_fund_legacy},
        {"hidden", &protx_register_prepare_legacy},
        {"hidden", &protx_update_registrar_legacy},
    };
    return commands;
}
#endif // ENABLE_WALLET

void RegisterEvoRPCCommands(CRPCTable& t)
{
    static const CRPCCommand commands[]{
        {"evo", &bls_help},
        {"evo", &bls_generate},
        {"evo", &bls_fromsecret},
        {"evo", &bls24_help},
        {"evo", &bls24_generate},
        {"evo", &bls24_fromseed},
        {"evo", &bls24_fromsecret},
        {"evo", &protx_help},
        {"evo", &protx_diff},
        {"evo", &protx_listdiff},
        {"evo", &protx_pq_keygen},
        {"evo", &protx_pq_pop},
        {"evo", &protx_pq_pop_registration},
        {"evo", &protx_pq_sign},
        {"evo", &protx_pq_key},
        {"evo", &protx_pq_status},
        {"hidden", &evodb_verify},
        {"hidden", &evodb_repair},
    };
    static const CRPCCommand commands_wallet[]{
        {"evo", &protx_list},
        {"evo", &protx_info},
    };
    for (const auto& command : commands) {
        t.appendCommand(command.name, &command);
    }
    // If we aren't compiling with wallet support, we still need to register RPCs that are
    // capable of working without wallet support. We have to do this even if wallet support
    // is compiled in but is disabled at runtime because runtime disablement prohibits
    // registering wallet RPCs. We still want the reduced functionality RPC to be registered.
    // TODO: Spin off these hybrid RPCs into dedicated wallet-only and/or wallet-free RPCs
    //       and get rid of this workaround.
    if (!g_wallet_init_interface.HasWalletSupport()
#ifdef ENABLE_WALLET
        || gArgs.GetBoolArg("-disablewallet", DEFAULT_DISABLE_WALLET)
#endif // ENABLE_WALLET
    ) {
        for (const auto& command : commands_wallet) {
            t.appendCommand(command.name, &command);
        }
    }
}
