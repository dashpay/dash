// Copyright (c) 2012-present The Bitcoin Core developers
// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_PROTOCOL_VERSION_H
#define BITCOIN_NODE_PROTOCOL_VERSION_H

/**
 * network protocol versioning
 */

static const int PROTOCOL_VERSION = 70300;

//! initial proto version, to be increased after version/verack negotiation
static const int INIT_PROTO_VERSION = 209;

//! disconnect from peers older than this proto version
static const int MIN_PEER_PROTO_VERSION = 70221;

//! minimum proto version of masternode to accept in DKGs
static const int MIN_MASTERNODE_PROTO_VERSION = 70243;

//! ADDRV2 was introduced in this version
static const int ADDRV2_PROTO_VERSION = 70223;

//! BLS scheme was introduced in this version
static const int BLS_SCHEME_PROTO_VERSION = 70225;

//! Masternode type was introduced in this version
static const int DMN_TYPE_PROTO_VERSION = 70227;

//! Versioned Simplified Masternode List Entries were introduced in this version
static const int SMNLE_VERSIONED_PROTO_VERSION = 70228;

//! Versioned Simplified Masternode List Entries were introduced in this version
static const int MNLISTDIFF_VERSION_ORDER = 70229;

//! Masternode type was introduced in this version
static const int MNLISTDIFF_CHAINLOCKS_PROTO_VERSION = 70230;

//! Legacy ISLOCK messages and a corresponding INV were dropped in this version
static const int NO_LEGACY_ISLOCK_PROTO_VERSION = 70231;

//! Inventory type for DSQ messages added
static const int DSQ_INV_VERSION = 70234;

//! Maximum header count for HEADRES2 message was increased from 2000 to 8000 in this version
static const int INCREASE_MAX_HEADERS2_VERSION = 70235;

//! BIP324 v2 transport with Dash short IDs (128-167) introduced
static const int BIP324_DASH_BASELINE_VERSION = 70235;

//! Behavior of QRINFO is changed in this protocol version
static const int EFFICIENT_QRINFO_VERSION = 70236;

//! cycleHash in isdlock message switched to using quorum's base block in this version
static const int ISDLOCK_CYCLEHASH_UPDATE_VERSION = 70237;

//! Introduced new p2p message platform pose BAN
static const int PLATFORM_BAN_VERSION = 70238;

//! PLATFORMBAN added to v2 short IDs (short ID 168)
static const int PLATFORMBAN_V2_SHORT_ID_VERSION = 70240;

//! CoinJoin denomination promotion/demotion (rebalance) sessions introduced in this version;
//! dsa messages gained a version-gated flags field and only peers at or above this version
//! may join rebalance-capable mixing sessions
static const int COINJOIN_REBALANCE_VERSION = 70241;

//! MSG_ASSET_UNLOCK inventory type added: version 2 asset unlocks are announced by instance hash
//! so that re-signed instances of one withdrawal (sharing its txid) propagate
static const int ASSET_UNLOCK_INV_VERSION = 70242;

//! Maximum length of a protocol message was increased from 3 MiB to 9 MiB in this version
static const int INCREASE_MAX_MESSAGE_LENGTH_VERSION = 70243;

//! Transactions are sent with their witnesses to a peer that asks for them with MSG_WITNESS_FLAG, and getwtxids, wtxids,
//! getwitnesses and witnesses give the witnesses of a block, which is sent without them (dashpay/dips#203)
//! Versions 70244 to 70299 are left to the releases before the one that activates pqai
static const int WITNESS_VERSION = 70300;

//! "wtxidrelay" command for wtxid-based relay starts with this version
static const int WTXID_RELAY_VERSION = 70300;

//! Entries of the simplified masternode list have the identifiers of post-quantum keys (dashpay/dips#200)
static const int SMNLE_PQ_KEYS_PROTO_VERSION = 70300;

#endif // BITCOIN_NODE_PROTOCOL_VERSION_H
