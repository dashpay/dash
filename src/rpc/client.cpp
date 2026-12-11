// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <common/args.h>
#include <rpc/client.h>
#include <tinyformat.h>

#include <map>
#include <string>
#include <string_view>

class CRPCConvertParam
{
public:
    std::string methodName;   //!< method whose params want conversion
    int paramIdx;             //!< 0-based idx of param to convert
    std::string paramName;    //!< parameter name
    bool preserve_str{false}; //!< only parse if array or object
};

// clang-format off
/**
 * Specify a (method, idx, name) here if the argument is a non-string RPC
 * argument and needs to be converted from JSON.
 *
 * @note Parameter indexes start from 0.
 */
static const CRPCConvertParam vRPCConvertParams[] =
{
    { "setmocktime", 0, "timestamp" },
    { "mockscheduler", 0, "delta_time" },
    { "utxoupdatepsbt", 1, "descriptors" },
#ifdef ENABLE_MINER
    { "generatetoaddress", 0, "nblocks" },
    { "generatetoaddress", 2, "maxtries" },
    { "generatetodescriptor", 0, "num_blocks" },
    { "generatetodescriptor", 2, "maxtries" },
    { "generateblock", 1, "transactions" },
    { "generateblock", 2, "submit" },
#endif // ENABLE_MINER
    { "getnetworkhashps", 0, "nblocks" },
    { "getnetworkhashps", 1, "height" },
    { "sendtoaddress", 1, "amount" },
    { "sendtoaddress", 4, "subtractfeefromamount" },
    { "sendtoaddress", 5, "use_is" },
    { "sendtoaddress", 6, "use_cj" },
    { "sendtoaddress", 7, "conf_target" },
    { "sendtoaddress", 9, "avoid_reuse" },
    { "sendtoaddress", 10, "fee_rate"},
    { "sendtoaddress", 11, "verbose"},
    { "settxfee", 0, "amount" },
    { "sethdseed", 0, "newkeypool" },
    { "getreceivedbyaddress", 1, "minconf" },
    { "getreceivedbyaddress", 2, "addlocked" },
    { "getreceivedbyaddress", 3, "include_immature_coinbase" },
    { "getreceivedbylabel", 1, "minconf" },
    { "getreceivedbylabel", 2, "addlocked" },
    { "getreceivedbylabel", 3, "include_immature_coinbase" },
    { "listaddressbalances", 0, "minamount" },
    { "listreceivedbyaddress", 0, "minconf" },
    { "listreceivedbyaddress", 1, "addlocked" },
    { "listreceivedbyaddress", 2, "include_empty" },
    { "listreceivedbyaddress", 3, "include_watchonly" },
    { "listreceivedbyaddress", 5, "include_immature_coinbase" },
    { "listreceivedbylabel", 0, "minconf" },
    { "listreceivedbylabel", 1, "addlocked" },
    { "listreceivedbylabel", 2, "include_empty" },
    { "listreceivedbylabel", 3, "include_watchonly" },
    { "listreceivedbylabel", 4, "include_immature_coinbase" },
    { "getassetunlockstatuses", 0, "indexes" },
    { "getassetunlockstatuses", 1, "height" },
    { "getcreditpoolinfo", 0, "height" },
    { "getbalance", 1, "minconf" },
    { "getbalance", 2, "addlocked" },
    { "getbalance", 3, "include_watchonly" },
    { "getbalance", 4, "avoid_reuse" },
    { "getblockfrompeer", 1, "peer_id" },
    { "getchaintips", 0, "count" },
    { "getchaintips", 1, "branchlen" },
    { "getblockhash", 0, "height" },
    { "getsuperblockbudget", 0, "index" },
    { "waitforblockheight", 0, "height" },
    { "waitforblockheight", 1, "timeout" },
    { "waitforblock", 1, "timeout" },
    { "reconsiderblock", 1, "ignore_chainlocks" },
    { "waitfornewblock", 0, "timeout" },
    { "listtransactions", 1, "count" },
    { "listtransactions", 2, "skip" },
    { "listtransactions", 3, "include_watchonly" },
    { "walletpassphrase", 1, "timeout" },
    { "walletpassphrase", 2, "mixingonly" },
    { "getblocktemplate", 0, "template_request" },
    { "listsinceblock", 1, "target_confirmations" },
    { "listsinceblock", 2, "include_watchonly" },
    { "listsinceblock", 3, "include_removed" },
    { "listsinceblock", 4, "include_change" },
    { "sendmany", 1, "amounts" },
    { "sendmany", 2, "minconf" },
    { "sendmany", 3, "addlocked" },
    { "sendmany", 5, "subtractfeefrom" },
    { "sendmany", 6, "use_is" },
    { "sendmany", 7, "use_cj" },
    { "sendmany", 8, "conf_target" },
    { "sendmany", 10, "fee_rate" },
    { "sendmany", 11, "verbose" },
    { "deriveaddresses", 1, "range" },
    { "scanblocks", 1, "scanobjects" },
    { "scanblocks", 2, "start_height" },
    { "scanblocks", 3, "stop_height" },
    { "scanblocks", 5, "options" },
    { "scanblocks", 5, "filter_false_positives" },
    { "scantxoutset", 1, "scanobjects" },
    { "addmultisigaddress", 0, "nrequired" },
    { "addmultisigaddress", 1, "keys" },
    { "createmultisig", 0, "nrequired" },
    { "createmultisig", 1, "keys" },
    { "listunspent", 0, "minconf" },
    { "listunspent", 1, "maxconf" },
    { "listunspent", 2, "addresses" },
    { "listunspent", 3, "include_unsafe" },
    { "listunspent", 4, "query_options" },
    { "listunspent", 4, "minimumAmount" },
    { "listunspent", 4, "maximumAmount" },
    { "listunspent", 4, "maximumCount" },
    { "listunspent", 4, "minimumSumAmount" },
    { "listunspent", 4, "include_immature_coinbase" },
    { "listunspent", 4, "coinType" },
    { "getblock", 1, "verbosity" },
    { "getblock", 1, "verbose" },
    { "getblockheader", 1, "verbose" },
    { "getblockheaders", 1, "count" },
    { "getblockheaders", 2, "verbose" },
    { "getchaintxstats", 0, "nblocks" },
    { "getmerkleblocks", 2, "count" },
    { "gettransaction", 1, "include_watchonly" },
    { "gettransaction", 2, "verbose" },
    { "getrawtransaction", 1, "verbosity" },
    { "getrawtransaction", 1, "verbose" },
    { "getislocks", 0, "txids" },
    { "getrawtransactionmulti", 0, "transactions" },
    { "getrawtransactionmulti", 1, "verbosity" },
    { "getrawtransactionmulti", 1, "verbose" },
    { "gettxchainlocks", 0, "txids" },
    { "createrawtransaction", 0, "inputs" },
    { "createrawtransaction", 1, "outputs" },
    { "createrawtransaction", 2, "locktime" },
    { "signrawtransactionwithkey", 1, "privkeys" },
    { "signrawtransactionwithkey", 2, "prevtxs" },
    { "signrawtransactionwithwallet", 1, "prevtxs" },
    { "sendrawtransaction", 1, "maxfeerate" },
    { "sendrawtransaction", 2, "instantsend" },
    { "sendrawtransaction", 3, "bypasslimits" },
    { "sendrawtransaction", 4, "maxburnamount" },
    { "testmempoolaccept", 0, "rawtxs" },
    { "testmempoolaccept", 1, "maxfeerate" },
    { "submitpackage", 0, "package" },
    { "combinerawtransaction", 0, "txs" },
    { "fundrawtransaction", 1, "options" },
    { "fundrawtransaction", 1, "add_inputs"},
    { "fundrawtransaction", 1, "include_unsafe"},
    { "fundrawtransaction", 1, "minconf"},
    { "fundrawtransaction", 1, "maxconf"},
    { "fundrawtransaction", 1, "changePosition"},
    { "fundrawtransaction", 1, "includeWatching"},
    { "fundrawtransaction", 1, "lockUnspents"},
    { "fundrawtransaction", 1, "fee_rate"},
    { "fundrawtransaction", 1, "feeRate"},
    { "fundrawtransaction", 1, "subtractFeeFromOutputs"},
    { "fundrawtransaction", 1, "input_sizes"},
    { "fundrawtransaction", 1, "conf_target"},
    { "fundrawtransaction", 1, "solving_data"},
    { "fundrawtransaction", 1, "use_cj"},
    { "walletcreatefundedpsbt", 0, "inputs" },
    { "walletcreatefundedpsbt", 1, "outputs" },
    { "walletcreatefundedpsbt", 2, "locktime" },
    { "walletcreatefundedpsbt", 3, "options" },
    { "walletcreatefundedpsbt", 3, "add_inputs"},
    { "walletcreatefundedpsbt", 3, "include_unsafe"},
    { "walletcreatefundedpsbt", 3, "minconf"},
    { "walletcreatefundedpsbt", 3, "maxconf"},
    { "walletcreatefundedpsbt", 3, "changePosition"},
    { "walletcreatefundedpsbt", 3, "includeWatching"},
    { "walletcreatefundedpsbt", 3, "lockUnspents"},
    { "walletcreatefundedpsbt", 3, "fee_rate"},
    { "walletcreatefundedpsbt", 3, "feeRate"},
    { "walletcreatefundedpsbt", 3, "subtractFeeFromOutputs"},
    { "walletcreatefundedpsbt", 3, "conf_target"},
    { "walletcreatefundedpsbt", 3, "solving_data"},
    { "walletcreatefundedpsbt", 3, "use_cj"},
    { "walletcreatefundedpsbt", 4, "bip32derivs" },
    { "walletprocesspsbt", 1, "sign" },
    { "walletprocesspsbt", 3, "bip32derivs" },
    { "walletprocesspsbt", 4, "finalize" },
    { "descriptorprocesspsbt", 1, "descriptors"},
    { "descriptorprocesspsbt", 3, "bip32derivs" },
    { "descriptorprocesspsbt", 4, "finalize" },
    { "createpsbt", 0, "inputs" },
    { "createpsbt", 1, "outputs" },
    { "createpsbt", 2, "locktime" },
    { "combinepsbt", 0, "txs"},
    { "joinpsbts", 0, "txs"},
    { "finalizepsbt", 1, "extract"},
    { "converttopsbt", 1, "permitsigdata"},
    { "gettxout", 1, "n" },
    { "gettxout", 2, "include_mempool" },
    { "gettxoutproof", 0, "txids" },
    { "gettxoutsetinfo", 1, "hash_or_height" },
    { "gettxoutsetinfo", 2, "use_index"},
    { "lockunspent", 0, "unlock" },
    { "lockunspent", 1, "transactions" },
    { "lockunspent", 2, "persistent" },
    { "send", 0, "outputs" },
    { "send", 1, "conf_target" },
    { "send", 3, "fee_rate"},
    { "send", 4, "options" },
    { "send", 4, "add_inputs"},
    { "send", 4, "include_unsafe"},
    { "send", 4, "minconf"},
    { "send", 4, "maxconf"},
    { "send", 4, "add_to_wallet"},
    { "send", 4, "change_position"},
    { "send", 4, "fee_rate"},
    { "send", 4, "include_watching"},
    { "send", 4, "inputs"},
    { "send", 4, "locktime"},
    { "send", 4, "lock_unspents"},
    { "send", 4, "psbt"},
    { "send", 4, "subtract_fee_from_outputs"},
    { "send", 4, "conf_target"},
    { "send", 4, "solving_data"},
    { "send", 4, "use_cj"},
    { "sendall", 0, "recipients" },
    { "sendall", 1, "conf_target" },
    { "sendall", 3, "fee_rate"},
    { "sendall", 4, "options" },
    { "sendall", 4, "add_to_wallet"},
    { "sendall", 4, "fee_rate"},
    { "sendall", 4, "include_watching"},
    { "sendall", 4, "inputs"},
    { "sendall", 4, "locktime"},
    { "sendall", 4, "lock_unspents"},
    { "sendall", 4, "psbt"},
    { "sendall", 4, "send_max"},
    { "sendall", 4, "minconf"},
    { "sendall", 4, "maxconf"},
    { "sendall", 4, "conf_target"},
    { "sendall", 4, "solving_data"},
    { "sendall", 4, "use_cj"},
    { "simulaterawtransaction", 0, "rawtxs" },
    { "simulaterawtransaction", 1, "options" },
    { "simulaterawtransaction", 1, "include_watchonly"},
    { "importprivkey", 2, "rescan" },
    { "importelectrumwallet", 1, "index" },
    { "importaddress", 2, "rescan" },
    { "importaddress", 3, "p2sh" },
    { "importpubkey", 2, "rescan" },
    { "importmempool", 1, "options" },
    { "importmempool", 1, "apply_fee_delta_priority" },
    { "importmempool", 1, "use_current_time" },
    { "importmempool", 1, "apply_unbroadcast_set" },
    { "importmulti", 0, "requests" },
    { "importmulti", 1, "options" },
    { "importmulti", 1, "rescan" },
    { "importdescriptors", 0, "requests" },
    { "listdescriptors", 0, "private" },
    { "verifychain", 0, "checklevel" },
    { "verifychain", 1, "nblocks" },
    { "getblockstats", 0, "hash_or_height" },
    { "getblockstats", 1, "stats" },
    { "pruneblockchain", 0, "height" },
    { "keypoolrefill", 0, "newsize" },
    { "getrawmempool", 0, "verbose" },
    { "getrawmempool", 1, "mempool_sequence" },
    { "estimatesmartfee", 0, "conf_target" },
    { "estimaterawfee", 0, "conf_target" },
    { "estimaterawfee", 1, "threshold" },
    { "prioritisetransaction", 1, "fee_delta" },
    { "setban", 2, "bantime" },
    { "setban", 3, "absolute" },
    { "setinstantsendworkeractive", 0, "state" },
    { "setmnthreadactive", 0, "state" },
    { "setnetworkactive", 0, "state" },
    { "setcoinjoinrounds", 0, "rounds" },
    { "setcoinjoinamount", 0, "amount" },
    { "setwalletflag", 1, "value" },
    { "getmempoolancestors", 1, "verbose" },
    { "getmempooldescendants", 1, "verbose" },
    { "gettxspendingprevout", 0, "outputs" },
    { "logging", 0, "include" },
    { "logging", 1, "exclude" },
    { "sporkupdate", 1, "value" },
    { "voteraw", 1, "mn-collateral-tx-index" },
    { "voteraw", 5, "time" },
    { "getblockhashes", 0, "high"},
    { "getblockhashes", 1, "low" },
    { "getspentinfo", 0, "request" },
    { "getaddresstxids", 0, "addresses" },
    { "getaddressbalance", 0, "addresses" },
    { "getaddressdeltas", 0, "addresses" },
    { "getaddressutxos", 0, "addresses" },
    { "getaddressmempool", 0, "addresses" },
    { "getspecialtxes", 1, "type" },
    { "getspecialtxes", 2, "count" },
    { "getspecialtxes", 3, "skip" },
    { "getspecialtxes", 4, "verbosity" },
    { "disconnectnode", 1, "nodeid" },
    { "upgradewallet", 0, "version" },
    // Echo with conversion (For testing only)
    { "echojson", 0, "arg0" },
    { "echojson", 1, "arg1" },
    { "echojson", 2, "arg2" },
    { "echojson", 3, "arg3" },
    { "echojson", 4, "arg4" },
    { "echojson", 5, "arg5" },
    { "echojson", 6, "arg6" },
    { "echojson", 7, "arg7" },
    { "echojson", 8, "arg8" },
    { "echojson", 9, "arg9" },
    { "rescanblockchain", 0, "start_height"},
    { "rescanblockchain", 1, "stop_height"},
    { "wipewallettxes", 0, "keep_confirmed"},
    { "createwallet", 1, "disable_private_keys"},
    { "createwallet", 2, "blank"},
    { "createwallet", 4, "avoid_reuse"},
    { "createwallet", 5, "descriptors"},
    { "createwallet", 6, "load_on_startup"},
    { "createwallet", 7, "external_signer"},
    { "restorewallet", 2, "load_on_startup"},
    { "loadwallet", 1, "load_on_startup"},
    { "unloadwallet", 1, "load_on_startup"},
    { "upgradetohd", 3, "rescan"},
    { "getnodeaddresses", 0, "count"},
    { "addpeeraddress", 1, "port"},
    { "addpeeraddress", 2, "tried"},
    { "sendmsgtopeer", 0, "peer_id" },
    { "stop", 0, "wait" },
    { "addnode", 2, "v2transport" },
    { "addconnection", 2, "v2transport" },
    { "verifychainlock", 2, "blockHeight" },
    { "verifyislock", 3, "maxHeight" },
    { "submitchainlock", 2, "blockHeight" },
    { "mnauth", 0, "nodeId" },
    { "getoperatorkey", 0, "index" },
    // Compound RPCs (note: index position is offset by one to account for subcommand)
    { "bls generate", 1, "legacy" },
    { "bls fromsecret", 2, "legacy" },
    { "coinjoinsalt generate", 1, "overwrite" },
    { "coinjoinsalt set", 2, "overwrite" },
    { "gobject list-prepared", 1, "count" },
    { "gobject prepare", 2, "revision" },
    { "gobject prepare", 3, "time" },
    { "gobject prepare", 7, "outputIndex" },
    { "gobject submit", 2, "revision" },
    { "gobject submit", 3, "time" },
    { "masternode connect", 2, "v2transport" },
    { "masternode payments", 2, "count" },
    { "masternode winners", 1, "count" },
    { "protx diff", 3, "extended" },
    { "protx list", 2, "detailed" },
    { "protx list", 3, "height" },
    { "protx register", 2, "collateralIndex" },
    { "protx register", 3, "coreP2PAddrs", true },
    { "protx register", 8, "payoutAddress", true },
    { "protx register", 10, "submit" },
    { "protx register_legacy", 2, "collateralIndex" },
    { "protx register_legacy", 3, "coreP2PAddrs", true },
    { "protx register_legacy", 8, "payoutAddress", true },
    { "protx register_legacy", 10, "submit" },
    { "protx register_legacy", 11, "pqKeys" },
    { "protx register_evo", 2, "collateralIndex" },
    { "protx register_evo", 3, "coreP2PAddrs", true },
    { "protx register_evo", 8, "payoutAddress", true },
    { "protx register_evo", 10, "platformP2PAddrs", true },
    { "protx register_evo", 11, "platformHTTPSAddrs", true },
    { "protx register_evo", 13, "submit" },
    { "protx register_fund", 2, "coreP2PAddrs", true },
    { "protx register_fund", 7, "payoutAddress", true },
    { "protx register_fund", 9, "submit" },
    { "protx register_fund_legacy", 2, "coreP2PAddrs", true },
    { "protx register_fund_legacy", 7, "payoutAddress", true },
    { "protx register_fund_legacy", 9, "submit" },
    { "protx register_fund_legacy", 10, "pqKeys" },
    { "protx register_fund_evo", 2, "coreP2PAddrs", true },
    { "protx register_fund_evo", 7, "payoutAddress", true },
    { "protx register_fund_evo", 9, "platformP2PAddrs", true },
    { "protx register_fund_evo", 10, "platformHTTPSAddrs", true },
    { "protx register_fund_evo", 12, "submit" },
    { "protx register_prepare", 2, "collateralIndex" },
    { "protx register_prepare", 3, "coreP2PAddrs", true },
    { "protx register_prepare", 8, "payoutAddress", true },
    { "protx register_prepare_legacy", 2, "collateralIndex" },
    { "protx register_prepare_legacy", 3, "coreP2PAddrs", true },
    { "protx register_prepare_legacy", 8, "payoutAddress", true },
    { "protx register_prepare_legacy", 10, "pqKeys" },
    { "protx register_prepare_evo", 2, "collateralIndex" },
    { "protx register_prepare_evo", 3, "coreP2PAddrs", true },
    { "protx register_prepare_evo", 8, "payoutAddress", true },
    { "protx register_prepare_evo", 10, "platformP2PAddrs", true },
    { "protx register_prepare_evo", 11, "platformHTTPSAddrs", true },
    { "protx shared_register_prepare", 2, "shares" },
    { "protx shared_register_prepare", 3, "coreP2PAddrs", true },
    { "protx shared_register_prepare", 7, "earlyPeriodBlocks" },
    { "protx shared_register_prepare", 8, "earlyPenalty" },
    { "protx shared_register_prepare", 9, "pqKeys", true },
    { "protx shared_register_prepare_evo", 2, "shares" },
    { "protx shared_register_prepare_evo", 3, "coreP2PAddrs", true },
    { "protx shared_register_prepare_evo", 7, "earlyPeriodBlocks" },
    { "protx shared_register_prepare_evo", 8, "earlyPenalty" },
    { "protx shared_register_prepare_evo", 10, "platformP2PAddrs", true },
    { "protx shared_register_prepare_evo", 11, "platformHTTPSAddrs", true },
    { "protx shared_register_prepare_evo", 12, "pqKeys", true },
    { "protx register", 11, "pqKeys" },
    { "protx register_evo", 14, "pqKeys" },
    { "protx register_fund", 10, "pqKeys" },
    { "protx register_fund_evo", 13, "pqKeys" },
    { "protx register_prepare", 10, "pqKeys" },
    { "protx register_prepare_evo", 13, "pqKeys" },
    { "protx pq_register", 2, "pqKeys" },
    { "protx pq_register", 5, "submit" },
    { "protx pq_sign", 4, "fields" },
    { "protx pq_register_operator", 5, "submit" },
    { "protx pq_set_withdrawal_address", 5, "submit" },
    { "protx pq_move", 4, "coreP2PAddrs", true },
    { "protx pq_move", 9, "payoutAddress", true },
    { "protx pq_move", 10, "pqKeys" },
    { "protx pq_move", 12, "submit" },
    { "protx revoke", 3, "reason" },
    { "protx revoke", 5, "submit" },
    { "protx shared_combine", 2, "signatures" },
    { "protx shared_combine", 3, "submit" },
    { "protx shared_dissolve", 2, "actorIndex" },
    { "protx shared_dissolve", 3, "fee" },
    { "protx shared_dissolve", 4, "submit" },
    { "protx shared_dissolve", 5, "payPenalty" },
    { "protx shared_dissolve_prepare", 2, "actorIndex" },
    { "protx shared_dissolve_prepare", 3, "fee" },
    { "protx shared_sign", 2, "allowTimeLocks" },
    { "protx shared_update_share", 2, "shareIndex" },
    { "protx shared_update_share", 5, "submit" },
    { "protx update_registrar", 4, "payoutAddress", true },
    { "protx update_registrar", 6, "submit" },
    { "protx update_registrar_legacy", 4, "payoutAddress", true },
    { "protx update_registrar_legacy", 6, "submit" },
    { "protx update_service", 2, "coreP2PAddrs", true },
    { "protx update_service", 6, "submit" },
    { "protx update_service_evo", 2, "coreP2PAddrs", true },
    { "protx update_service_evo", 5, "platformP2PAddrs", true },
    { "protx update_service_evo", 6, "platformHTTPSAddrs", true },
    { "protx update_service_evo", 9, "submit" },
    { "getchainlockbyheight", 0, "height" },
    { "getquorumproofchain", 1, "height" },
    { "getquorumproofchain", 3, "llmq_type" },
    { "getquorumproofchain", 4, "node_count" },
    { "quorum dkgsimerror", 2, "rate" },
    { "quorum dkgstatus", 1, "detail_level" },
    { "quorum getdata", 1, "nodeId" },
    { "quorum getdata", 2, "llmqType" },
    { "quorum getdata", 4, "dataMask" },
    { "quorum getrecsig", 1, "llmqType" },
    { "quorum hasrecsig", 1, "llmqType" },
    { "quorum info", 1, "llmqType" },
    { "quorum info", 3, "includeSkShare" },
    { "quorum isconflicting", 1, "llmqType" },
    { "quorum listextended", 1, "height" },
    { "quorum list", 1, "count" },
    { "quorum memberof", 2, "scanQuorumsCount" },
    { "quorum platformsign", 4, "submit" },
    { "quorum rotationinfo", 2, "extraShare" },
    { "quorum rotationinfo", 3, "baseBlockHashes" },
    { "quorum selectquorum", 1, "llmqType" },
    { "quorum sign", 1, "llmqType" },
    { "quorum sign", 5, "submit" },
    { "quorum verify", 1, "llmqType" },
    { "quorum verify", 6, "signHeight" },
    { "verifyquorumproofchain", 0, "checkpoint" },
    { "verifyquorumproofchain", 2, "minimum_height" },
};
// clang-format on

/** Parse string to UniValue or throw runtime_error if string contains invalid JSON */
static UniValue Parse(std::string_view raw)
{
    UniValue parsed;
    if (!parsed.read(raw)) throw std::runtime_error(tfm::format("Error parsing JSON: %s", raw));
    return parsed;
}

class CRPCConvertTable
{
private:
    std::map<std::pair<std::string, int>, bool> members;
    std::map<std::pair<std::string, std::string>, bool> membersByName;

    std::string_view MaybeUnquoteString(std::string_view arg_value)
    {
        if (arg_value.size() >= 2 && ((arg_value.front() == '\'' && arg_value.back() == '\'') || (arg_value.front() == '\"' && arg_value.back() == '\"'))) {
            return arg_value.substr(1, arg_value.size() - 2);
        }
        return arg_value;
    }

    bool LikelyJSONType(std::string_view arg_value)
    {
        arg_value = MaybeUnquoteString(arg_value);
        return arg_value.size() >= 2 && ((arg_value.front() == '[' && arg_value.back() == ']') || (arg_value.front() == '{' && arg_value.back() == '}'));
    }

public:
    CRPCConvertTable();

    /** Return arg_value as UniValue, and first parse it if it is a non-string parameter */
    UniValue ArgToUniValue(std::string_view arg_value, const std::string& method, int param_idx)
    {
        if (const auto it = members.find({method, param_idx}); it != members.end() && (!it->second || (it->second && LikelyJSONType(arg_value)))) {
            return Parse(MaybeUnquoteString(arg_value));
        }
        return arg_value;
    }

    /** Return arg_value as UniValue, and first parse it if it is a non-string parameter */
    UniValue ArgToUniValue(std::string_view arg_value, const std::string& method, const std::string& param_name)
    {
        if (const auto it = membersByName.find({method, param_name}); it != membersByName.end() && (!it->second || (it->second && LikelyJSONType(arg_value)))) {
            return Parse(MaybeUnquoteString(arg_value));
        }
        return arg_value;
    }

    /** Check if we have any conversion rules for this method */
    bool IsDefined(const std::string& method, bool named) const
    {
        return named ?
                  std::find_if(membersByName.begin(), membersByName.end(), [&method](const auto& kv) { return kv.first.first == method; }) != membersByName.end()
                : std::find_if(members.begin(), members.end(), [&method](const auto& kv) { return kv.first.first == method; }) != members.end();
    }
};

CRPCConvertTable::CRPCConvertTable()
{
    for (const auto& cp : vRPCConvertParams) {
        members.try_emplace({cp.methodName, cp.paramIdx}, cp.preserve_str);
        membersByName.try_emplace({cp.methodName, cp.paramName}, cp.preserve_str);
    }
}

static CRPCConvertTable rpcCvtTable;

UniValue RPCConvertValues(std::string strMethod, const std::vector<std::string> &strParams)
{
    UniValue params(UniValue::VARR);

    // If we are using a subcommand that is in the table, update the method name
    strMethod = [&strMethod, &strParams]() {
        if (!strParams.empty() && strMethod.find(' ') == std::string::npos) {
            std::string candidate{strMethod + " " + strParams[0]};
            return rpcCvtTable.IsDefined(candidate, /*named=*/false) ? candidate : strMethod;
        }
        return strMethod;
    }();

    for (unsigned int idx = 0; idx < strParams.size(); idx++) {
        std::string_view value{strParams[idx]};
        params.push_back(rpcCvtTable.ArgToUniValue(value, strMethod, idx));
    }

    return params;
}

UniValue RPCConvertNamedValues(std::string strMethod, const std::vector<std::string> &strParams)
{
    UniValue params(UniValue::VOBJ);
    UniValue positional_args{UniValue::VARR};

    // If we are using a subcommand that is in the table, update the method name
    strMethod = [&strMethod, &strParams]() {
        if (strMethod.find(' ') == std::string::npos && !strParams.empty() && strParams[0].find('=') == std::string::npos) {
            std::string candidate{strMethod + " " + strParams[0]};
            return rpcCvtTable.IsDefined(candidate, /*named=*/true) ? candidate : strMethod;
        }
        return strMethod;
    }();

    for (std::string_view s: strParams) {
        size_t pos = s.find('=');
        if (pos == std::string::npos) {
            positional_args.push_back(rpcCvtTable.ArgToUniValue(s, strMethod, positional_args.size()));
            continue;
        }

        std::string name{s.substr(0, pos)};
        std::string_view value{s.substr(pos+1)};

        // Intentionally overwrite earlier named values with later ones as a
        // convenience for scripts and command line users that want to merge
        // options.
        params.pushKV(name, rpcCvtTable.ArgToUniValue(value, strMethod, name));
    }

    if (!positional_args.empty()) {
        // Use pushKVEnd instead of pushKV to avoid overwriting an explicit
        // "args" value with an implicit one. Let the RPC server handle the
        // request as given.
        params.pushKVEnd("args", std::move(positional_args));
    }

    return params;
}
