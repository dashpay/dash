#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Until pqai2 is active a node is what it was before BLS24-509, save for the differences listed.

Every message type, payload version and signature size that came with the curve is sent to a node
of a plain regtest network, in the mempool, in a block and over P2P, and what the node does is
written down: the reject reason, whether the peer is scored or dropped, what the log says, what
the RPCs show, which threads run. That record has to equal EXPECTED, which is the record of a
dashd built from the commit the curve was added on top of (develop 342df2f4418), taken by running
this same test against that binary:

    DASHD=/path/to/develop/dashd test/functional/feature_bls24_dormant.py --write-observed=observed.json

The InstantSend lock entries of versions 2 and 3, sent in their layouts once version 2 became the lock epochs'
(an epoch, then the signature), were recorded the same way with develop 32d1e35ac54, which reads them as 342df2f4418
does.

A difference is a place where the dormant code can be told from the code without it.
"""

import importlib.util
import json
import os
import re
import struct

from test_framework.messages import (
    CBlock,
    CInv,
    COutPoint,
    from_hex,
    hash256,
    msg_inv,
    ser_compact_size,
    ser_string,
    ser_uint256,
    tx_from_hex,
    uint256_from_str,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

SIG_BLS12_381 = 96
SIG_BLS24_509 = 64
PUBKEY_BLS24_509 = 256
LLMQ_TEST = 100
LLMQ_TEST_INSTANTSEND = 104
LLMQ_TEST_BLS24 = 110
MSG_GOVERNANCE_OBJECT = 17
MSG_QUORUM_FINAL_COMMITMENT = 21

EXPECTED = json.loads(r"""
{
 "block": {
  "assetunlock_v3": "testBlockValidity failed: bad-assetunlocktx-payload",
  "assetunlock_v3_unsigned": "testBlockValidity failed: bad-assetunlocktx-payload",
  "mnhf_v2_sig64": "testBlockValidity failed: bad-mnhf-payload",
  "mnhf_v2_sig96": "testBlockValidity failed: bad-mnhf-payload",
  "revoke_sig64": "testBlockValidity failed: bad-protx-payload",
  "type17": "testBlockValidity failed: bad-txns-type"
 },
 "coinbase": {
  "v5_bare": "bad-cbtx-payload",
  "v5_with_fields": "bad-cbtx-payload",
  "v5_with_proof": "bad-cbtx-payload"
 },
 "masternode_llmq_threads": [
  "d-llmq-100-0",
  "d-llmq-102-0",
  "d-llmq-103-0",
  "d-llmq-103-1",
  "d-llmq-104-0",
  "d-llmq-106-0"
 ],
 "mempool": {
  "assetunlock_v3": {
   "allowed": false,
   "reject-reason": "bad-assetunlocktx-payload",
   "txid_is_hash_of_transaction": true
  },
  "assetunlock_v3_unsigned": {
   "allowed": false,
   "reject-reason": "bad-assetunlocktx-payload",
   "txid_is_hash_of_transaction": true
  },
  "mnhf_v2_sig64": {
   "allowed": false,
   "reject-reason": "bad-mnhf-payload",
   "txid_is_hash_of_transaction": true
  },
  "mnhf_v2_sig96": {
   "allowed": false,
   "reject-reason": "bad-mnhf-payload",
   "txid_is_hash_of_transaction": true
  },
  "revoke_sig64": {
   "allowed": false,
   "reject-reason": "bad-protx-payload",
   "txid_is_hash_of_transaction": true
  },
  "type17": {
   "allowed": false,
   "reject-reason": "bad-txns-type",
   "txid_is_hash_of_transaction": true
  }
 },
 "p2p": {
  "clsigbls24": {
   "accounted_as": "*other*",
   "connected": true,
   "misbehaving": [],
   "parse_exception": false,
   "unknown_command": true
  },
  "govobj_trigger_sig64": {
   "asked": true,
   "connected": true,
   "misbehaving": [
    [
     0,
     20,
     ""
    ]
   ]
  },
  "govobjvote_64": {
   "accounted_as": null,
   "connected": false,
   "misbehaving": [
    [
     0,
     100,
     "malformed governance vote"
    ]
   ],
   "parse_exception": false,
   "unknown_command": false
  },
  "isdlock_v2": {
   "accounted_as": "isdlock",
   "connected": true,
   "misbehaving": [],
   "parse_exception": true,
   "unknown_command": false
  },
  "isdlock_v2_sig96": {
   "accounted_as": "isdlock",
   "connected": true,
   "misbehaving": [],
   "parse_exception": false,
   "unknown_command": false
  },
  "isdlock_v3": {
   "accounted_as": "isdlock",
   "connected": true,
   "misbehaving": [],
   "parse_exception": true,
   "unknown_command": false
  },
  "isdlock_v3_sig96": {
   "accounted_as": "isdlock",
   "connected": true,
   "misbehaving": [],
   "parse_exception": false,
   "unknown_command": false
  },
  "mnauth_two_sigs": {
   "accounted_as": "mnauth",
   "connected": true,
   "misbehaving": [],
   "parse_exception": true,
   "unknown_command": false
  },
  "platformban_64": {
   "accounted_as": "platformban",
   "connected": true,
   "misbehaving": [],
   "parse_exception": true,
   "unknown_command": false
  },
  "qbsigs24": {
   "accounted_as": "*other*",
   "connected": true,
   "misbehaving": [],
   "parse_exception": false,
   "unknown_command": true
  },
  "qcomplaint_type110": {
   "accounted_as": "qcomplaint",
   "connected": true,
   "misbehaving": [
    [
     0,
     10,
     "DKG message from non-verified peer"
    ]
   ],
   "parse_exception": false,
   "unknown_command": false
  },
  "qcontrib_type110": {
   "accounted_as": "qcontrib",
   "connected": true,
   "misbehaving": [
    [
     0,
     10,
     "DKG message from non-verified peer"
    ]
   ],
   "parse_exception": false,
   "unknown_command": false
  },
  "qfcommit_type_not_enabled": {
   "asked": true,
   "connected": false,
   "misbehaving": [
    [
     0,
     100,
     ""
    ]
   ]
  },
  "qfcommit_v5_bls12": {
   "accounted_as": "qfcommit",
   "connected": true,
   "misbehaving": [],
   "parse_exception": true,
   "unknown_command": false
  },
  "qfcommit_v5_bls24": {
   "accounted_as": "qfcommit",
   "connected": true,
   "misbehaving": [],
   "parse_exception": true,
   "unknown_command": false
  },
  "qfcommit_v5_bls24_points": {
   "accounted_as": "qfcommit",
   "connected": true,
   "misbehaving": [],
   "parse_exception": true,
   "unknown_command": false
  },
  "qfcommit_v5_bls24_points_asked": {
   "asked": true,
   "connected": true,
   "misbehaving": []
  },
  "qfcommit_v5_bls24_truncated": {
   "accounted_as": "qfcommit",
   "connected": true,
   "misbehaving": [],
   "parse_exception": true,
   "unknown_command": false
  },
  "qfcommit_v5_type110_as_bls12": {
   "accounted_as": "qfcommit",
   "connected": true,
   "misbehaving": [
    [
     0,
     10,
     "unrequested quorum commitment"
    ]
   ],
   "parse_exception": false,
   "unknown_command": false
  },
  "qfcommit_v5_type110_as_bls12_asked": {
   "asked": true,
   "connected": false,
   "misbehaving": [
    [
     0,
     100,
     ""
    ]
   ]
  },
  "qfcommit_v6_bls12": {
   "accounted_as": "qfcommit",
   "connected": true,
   "misbehaving": [],
   "parse_exception": true,
   "unknown_command": false
  },
  "qfcommit_v6_bls24": {
   "accounted_as": "qfcommit",
   "connected": true,
   "misbehaving": [],
   "parse_exception": true,
   "unknown_command": false
  },
  "qjustify_type110": {
   "accounted_as": "qjustify",
   "connected": true,
   "misbehaving": [
    [
     0,
     10,
     "DKG message from non-verified peer"
    ]
   ],
   "parse_exception": false,
   "unknown_command": false
  },
  "qpcommit_type110": {
   "accounted_as": "qpcommit",
   "connected": true,
   "misbehaving": [
    [
     0,
     10,
     "DKG message from non-verified peer"
    ]
   ],
   "parse_exception": false,
   "unknown_command": false
  },
  "qsigrec_type110": {
   "accounted_as": "qsigrec",
   "connected": true,
   "misbehaving": [],
   "parse_exception": true,
   "unknown_command": false
  }
 },
 "rpc": {
  "coinbase_payload": [
   "bestCLHeightDiff",
   "bestCLSignature",
   "creditPoolBalance",
   "height",
   "merkleRootMNList",
   "merkleRootQuorums",
   "version"
  ],
  "deployments": [
   "bip147",
   "bip34",
   "bip65",
   "bip66",
   "csv",
   "dip0001",
   "dip0003",
   "dip0008",
   "dip0020",
   "dip0024",
   "evo_shares",
   "mn_rr",
   "realloc",
   "testdummy",
   "v19",
   "v20",
   "v24",
   "withdrawals"
  ],
  "getbestchainlock": [
   "blockhash",
   "height",
   "hex",
   "known_block",
   "signature"
  ],
  "masternode_state": [
   "PoSeBanHeight",
   "PoSePenalty",
   "PoSeRevivedHeight",
   "addresses",
   "consecutivePayments",
   "lastPaidHeight",
   "ownerAddress",
   "payoutAddress",
   "pubKeyOperator",
   "registeredHeight",
   "revocationReason",
   "version",
   "votingAddress"
  ],
  "quorum_types": [
   "llmq_test",
   "llmq_test_dip0024",
   "llmq_test_platform"
  ]
 }
}
""")


# Where a node of a network with the quorum types on BLS24-509, where pqai2 is not active, differs from EXPECTED.
# It is this and nothing else: no verdict on a block, a transaction or a message, no reject reason,
# no score and no dropped peer.
CONFIGURED_DIFFERENCES = {
    # pqai, which develop added after the record was taken, and pqai2 (relay_fee is not listed: regtest never starts it)
    "/rpc/deployments": sorted(EXPECTED["rpc"]["deployments"] + ["pqai", "pqai2"]),
    # A masternode has the threads of the DKG sessions of the quorum types on BLS24-509, which run no DKG
    "/masternode_llmq_threads": sorted(EXPECTED["masternode_llmq_threads"] + ["d-llmq-110-0", "d-llmq-112-0", "d-llmq-112-1", "d-llmq-113-0"]),
    # The two messages of the curve are counted under their names in getpeerinfo. Both are unknown
    # commands all the same.
    "/p2p/clsigbls24/accounted_as": "clsigbls24",
    "/p2p/qbsigs24/accounted_as": "qbsigs24",
    # The txid of an asset unlock of version 3 leaves its proof out, as that of version 2 does
    # from the release that carries v24. What reads a transaction's bytes has no chain to ask, so
    # this cannot wait for the activation. The transaction is refused for the reason it is
    # refused for without the curve.
    "/mempool/assetunlock_v3/txid_is_hash_of_transaction": False,
    "/mempool/assetunlock_v3_unsigned/txid_is_hash_of_transaction": False,
    # Where a rule can give InstantSend locks epochs, as pqai's here, a lock of version 2 that is too short to read is
    # dropped as one of an unknown version is, not taken for a parse error (InstantSend's lock epochs); a network where
    # none can, as mainnet, reads it as develop does
    "/p2p/isdlock_v2/parse_exception": False,
}


class msg_raw:
    """Any bytes under any message type"""
    def __init__(self, msgtype, payload):
        self.msgtype = msgtype
        self.payload = payload

    def serialize(self):
        return self.payload

    def __repr__(self):
        return f"msg_raw({self.msgtype}, {len(self.payload)} bytes)"


class AnnouncingPeer(P2PInterface):
    """Announces one object and sends it when the node asks for it"""
    def __init__(self, inv_hash, message):
        super().__init__()
        self.inv_hash = inv_hash
        self.message = message
        self.asked = False

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.hash == self.inv_hash and not self.asked:
                self.send_message(self.message)
                self.asked = True


class Bls24DormantTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--write-observed", dest="write_observed", default=None,
                            help="Write what the node did to this file, as the JSON that EXPECTED holds, and compare nothing")

    def set_test_params(self):
        # Regtest has the quorum types on BLS24-509, pqai and pqai2, which do not start here: the state every upgraded
        # node of a network is in until pqai2 is active
        self.set_dash_test_params(4, 3, [["-vbparams=pqai:4070908800:999999999999", "-vbparams=pqai2:4070908800:999999999999"]] * 4)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def log_since(self, node, offset):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            log.seek(offset)
            return log.read()

    def p2p_probe(self, node, msgtype, payload):
        """What the node does with a message from a peer: what it logs about it, whether it scores
        the peer, whether it keeps the connection, and how it accounts the bytes"""
        offset = os.path.getsize(node.debug_log_path)
        peer = node.add_p2p_connection(P2PInterface())
        peer.send_message(msg_raw(msgtype, payload))
        try:
            peer.sync_with_ping(timeout=10)
        except Exception:
            pass
        self.bump_mocktime(1)
        connected = peer.is_connected
        accounted = None
        if connected:
            info = [p for p in node.getpeerinfo() if p["subver"] == peer.strSubVer][-1]
            name = msgtype.decode()
            accounted = name if name in info["bytesrecv_per_msg"] else "*other*" if "*other*" in info["bytesrecv_per_msg"] else None
        log = self.log_since(node, offset)
        scores = re.findall(r"Misbehaving: peer=\d+ \((\d+) -> (\d+)\)[^:\n]*:? ?([^\n]*)", log)
        result = {
            "connected": connected,
            "accounted_as": accounted,
            "unknown_command": f'Unknown command "{msgtype.decode()}"' in log,
            "parse_exception": bool(re.search(r"ProcessMessages\(" + re.escape(msgtype.decode()) + r", \d+ bytes\): Exception", log)),
            "misbehaving": [[int(a), int(b), reason.strip()] for a, b, reason in scores],
        }
        node.disconnect_p2ps()
        return result

    def announced_probe(self, node, inv_type, inv_hash, msgtype, payload):
        """What the node does with an object that a peer announces and sends when it is asked for it"""
        offset = os.path.getsize(node.debug_log_path)
        peer = node.add_p2p_connection(AnnouncingPeer(inv_hash, msg_raw(msgtype, payload)))
        peer.send_message(msg_inv([CInv(inv_type, inv_hash)]))
        try:
            peer.wait_until(lambda: peer.asked, timeout=10)
            # The object is on its way when the node is seen to have asked: two rounds, so that it has been dealt with
            peer.sync_with_ping(timeout=10)
            peer.sync_with_ping(timeout=10)
        except Exception:
            pass
        self.bump_mocktime(1)
        connected = peer.is_connected
        log = self.log_since(node, offset)
        scores = re.findall(r"Misbehaving: peer=\d+ \((\d+) -> (\d+)\)[^:\n]*:? ?([^\n]*)", log)
        result = {
            "asked": peer.asked,
            "connected": connected,
            "misbehaving": [[int(a), int(b), reason.strip()] for a, b, reason in scores],
        }
        node.disconnect_p2ps()
        return result

    def reference(self):
        """src/bls24/reference/reference.py as a module"""
        if getattr(self, "reference_module", None) is None:
            path = os.path.join(self.config["environment"]["SRCDIR"], "src", "bls24", "reference", "reference.py")
            spec = importlib.util.spec_from_file_location("bls24_reference", path)
            self.reference_module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.reference_module)
        return self.reference_module

    def mempool_probe(self, node, raw):
        result = node.testmempoolaccept([raw])[0]
        tx = tx_from_hex(raw)
        tx.rehash()
        # The txid is the hash of the whole transaction: no payload of the curve is told apart
        return {"allowed": result["allowed"], "reject-reason": result.get("reject-reason"),
                "txid_is_hash_of_transaction": result["txid"] == tx.hash == node.decoderawtransaction(raw)["txid"]}

    def block_probe(self, node, raw):
        try:
            self.generateblock(node, node.getnewaddress(), [raw])
            return "accepted"
        except Exception as e:
            return str(getattr(e, "error", {}).get("message", e))

    def special_tx(self, node, tx_type, payload, with_input=True, with_output=True):
        """A transaction of the type with the payload. Its input, if any, is one of the wallet's:
        the signature is not looked at before the type and the payload are."""
        if with_input:
            utxo = next(u for u in node.listunspent() if u["amount"] > 1)
            raw = node.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}], {node.getnewaddress(): 1})
            tx = tx_from_hex(node.signrawtransactionwithwallet(raw)["hex"])
        else:
            tx = tx_from_hex(node.createrawtransaction([], {node.getnewaddress(): 1}))
        if not with_output:
            tx.vout = []
        tx.nVersion = 3
        tx.nType = tx_type
        tx.vExtraPayload = payload
        return tx.serialize().hex()

    def block_with_coinbase_payload(self, node, mutate):
        """The next block of the node with its coinbase payload changed"""
        block_hash = self.generate(node, 1, sync_fun=self.no_op)[0]
        block = from_hex(CBlock(), node.getblock(block_hash, 0))
        node.invalidateblock(block_hash)
        block.vtx[0].vExtraPayload = mutate(block.vtx[0].vExtraPayload)
        block.vtx[0].rehash()
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        result = node.submitblock(block.serialize().hex())
        node.reconsiderblock(block_hash)
        assert_equal(node.getbestblockhash(), block_hash)
        return result

    def run_test(self):
        node = self.nodes[0]
        mn = self.mninfo[0]
        mn_node = mn.get_node(self)
        # What pays for the transactions made below: what the registration left at the address of
        # the masternode's funds depends on the choices the framework draws at random
        fee_source = node.getnewaddress()
        node.sendtoaddress(fee_source, 1)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.wait_for_sporks_same()
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["bip9"]["status"], "defined")
        quorum_hash = self.mine_quorum()
        tip = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        self.wait_for_chainlocked_block_all_nodes(tip)
        for i in range(1, len(self.nodes)):
            self.disconnect_nodes(0, i)
        height = node.getblockcount()
        tip_bytes = ser_uint256(int(tip, 16))
        quorum_bytes = ser_uint256(int(quorum_hash, 16))
        observed = {}

        self.log.info("RPC output and threads")
        observed["rpc"] = {
            "getbestchainlock": sorted(node.getbestchainlock()),
            "deployments": sorted(node.getdeploymentinfo()["deployments"]),
            "quorum_types": sorted(node.quorum("list")),
            "coinbase_payload": sorted(node.getblock(tip, 2)["tx"][0]["cbTx"]),
            "masternode_state": sorted(node.protx("info", mn.proTxHash)["state"]),
        }
        tasks = f"/proc/{mn_node.process.pid}/task"
        names = set()
        for task in os.listdir(tasks):
            with open(f"{tasks}/{task}/comm", encoding="utf-8") as comm:
                names.add(comm.read().strip())
        observed["masternode_llmq_threads"] = sorted(name for name in names if re.search(r"llmq-\d+", name))

        self.log.info("Messages from a peer")
        sig24 = b"\x81" + b"\x11" * (SIG_BLS24_509 - 1)
        key24 = b"\x82" + b"\x22" * (PUBKEY_BLS24_509 - 1)
        outpoint = COutPoint(int("33" * 32, 16), 0).serialize()
        commitment_bls24 = quorum_bytes + ser_compact_size(3) + b"\x07" + ser_compact_size(3) + b"\x07" + key24 + b"\x44" * 32 + sig24 + sig24
        commitment_bls12 = quorum_bytes + ser_compact_size(3) + b"\x07" + ser_compact_size(3) + b"\x07" + b"\x99" * 48 + b"\x44" * 32 + b"\x98" * 96 + b"\x97" * 96
        messages = {
            # The ChainLock of BLS24-509: height, block, scheme 1, a proof of 64 bytes
            "clsigbls24": (b"clsigbls24", struct.pack("<i", height) + tip_bytes + b"\x01" + ser_compact_size(SIG_BLS24_509) + sig24),
            # The batch of signature shares of BLS24-509
            "qbsigs24": (b"qbsigs24", ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(1) + struct.pack("<H", 0) + sig24),
            # Commitments of the two versions of BLS24-509, in the layout of that curve, for a type of it
            "qfcommit_v5_bls24": (b"qfcommit", struct.pack("<HB", 5, LLMQ_TEST_BLS24) + commitment_bls24),
            "qfcommit_v6_bls24": (b"qfcommit", struct.pack("<HB", 6, LLMQ_TEST_BLS24) + quorum_bytes + struct.pack("<h", 0) + commitment_bls24[32:]),
            # The same versions in the layout of BLS12-381, for the type that exists
            "qfcommit_v5_bls12": (b"qfcommit", struct.pack("<HB", 5, LLMQ_TEST) + commitment_bls12),
            "qfcommit_v6_bls12": (b"qfcommit", struct.pack("<HB", 6, LLMQ_TEST) + commitment_bls12),
            # An InstantSend lock of version 2, which is a lock of an epoch other than 0 (InstantSend's lock epochs):
            # with a signature of 64 bytes after the epoch, and with one of BLS12-381
            "isdlock_v2": (b"isdlock", b"\x02" + ser_compact_size(1) + outpoint + b"\x55" * 32 + tip_bytes + struct.pack("<I", 1) + sig24),
            "isdlock_v2_sig96": (b"isdlock", b"\x02" + ser_compact_size(1) + outpoint + b"\x55" * 32 + tip_bytes + struct.pack("<I", 1) + b"\x98" * SIG_BLS12_381),
            # An InstantSend lock of version 3, the version of BLS24-509: its epoch, then a signature of 64 bytes; and the
            # same version with a signature of BLS12-381 and no epoch, which is what develop reads whatever the version says
            "isdlock_v3": (b"isdlock", b"\x03" + ser_compact_size(1) + outpoint + b"\x55" * 32 + tip_bytes + struct.pack("<I", 0) + sig24),
            "isdlock_v3_sig96": (b"isdlock", b"\x03" + ser_compact_size(1) + outpoint + b"\x55" * 32 + tip_bytes + b"\x98" * SIG_BLS12_381),
            # A Platform ban with a signature of 64 bytes
            "platformban_64": (b"platformban", ser_uint256(int(mn.proTxHash, 16)) + struct.pack("<i", height) + quorum_bytes + sig24),
            # MNAUTH with a second signature
            "mnauth_two_sigs": (b"mnauth", ser_uint256(int(mn.proTxHash, 16)) + b"\x98" * SIG_BLS12_381 + sig24),
            # A recovered signature and DKG messages for a quorum type of BLS24-509
            "qsigrec_type110": (b"qsigrec", struct.pack("<B", LLMQ_TEST_BLS24) + quorum_bytes + b"\x66" * 32 + b"\x77" * 32 + sig24),
            "qcontrib_type110": (b"qcontrib", struct.pack("<B", LLMQ_TEST_BLS24) + quorum_bytes + ser_uint256(int(mn.proTxHash, 16)) +
                                 ser_compact_size(2) + key24 + key24 + key24 + ser_compact_size(0) + sig24),
            "qpcommit_type110": (b"qpcommit", struct.pack("<B", LLMQ_TEST_BLS24) + quorum_bytes + ser_uint256(int(mn.proTxHash, 16)) +
                                 ser_compact_size(3) + b"\x07" + key24 + b"\x44" * 32 + sig24 + sig24),
            "qcomplaint_type110": (b"qcomplaint", struct.pack("<B", LLMQ_TEST_BLS24) + quorum_bytes + ser_uint256(int(mn.proTxHash, 16)) +
                                   ser_compact_size(3) + b"\x00" + ser_compact_size(3) + b"\x07" + sig24),
            "qjustify_type110": (b"qjustify", struct.pack("<B", LLMQ_TEST_BLS24) + quorum_bytes + ser_uint256(int(mn.proTxHash, 16)) +
                                 ser_compact_size(1) + struct.pack("<I", 0) + b"\x01" * 32 + sig24),
            # A commitment that ends after the type of BLS24-509 it names
            "qfcommit_v5_bls24_truncated": (b"qfcommit", struct.pack("<HB", 5, LLMQ_TEST_BLS24)),
            # A governance vote with a signature of 64 bytes
            "govobjvote_64": (b"govobjvote", outpoint + b"\x55" * 32 + struct.pack("<iiq", 1, 1, self.mocktime) + ser_compact_size(SIG_BLS24_509) + sig24),
        }
        observed["p2p"] = {name: self.p2p_probe(mn_node, msgtype, payload) for name, (msgtype, payload) in messages.items()}
        # The commitment of the quorum that was mined, under the type that locked transactions before the rotating
        # one, which is not enabled at the tip: announced, and sent when the node asks for it
        mined = node.getblock(node.quorum("info", LLMQ_TEST, quorum_hash)["minedBlock"], 2)
        [qc] = [tx["qcTx"]["commitment"] for tx in mined["tx"] if tx["type"] == 6 and tx["qcTx"]["commitment"]["llmqType"] == LLMQ_TEST and
                tx["qcTx"]["commitment"]["quorumHash"] == quorum_hash]
        not_enabled = (struct.pack("<HB", qc["version"], LLMQ_TEST_INSTANTSEND) + quorum_bytes +
                       ser_compact_size(3) + bytes.fromhex(qc["signers"]) + ser_compact_size(3) + bytes.fromhex(qc["validMembers"]) +
                       bytes.fromhex(qc["quorumPublicKey"]) + ser_uint256(int(qc["quorumVvecHash"], 16)) +
                       bytes.fromhex(qc["quorumSig"]) + bytes.fromhex(qc["membersSig"]))
        observed["p2p"]["qfcommit_type_not_enabled"] = self.announced_probe(
            mn_node, MSG_QUORUM_FINAL_COMMITMENT, uint256_from_str(hash256(not_enabled)), b"qfcommit", not_enabled)
        # Commitments that name a type on BLS24-509 and are well formed, sent unasked and sent when asked for.
        # In the layout of that curve, with a key and signatures that are points of it: without the curve the first
        # 48 bytes of the key are read as a key of BLS12-381, which they are not
        reference = self.reference()
        on_curve = (struct.pack("<HB", 5, LLMQ_TEST_BLS24) + quorum_bytes + ser_compact_size(3) + b"\x07" + ser_compact_size(3) + b"\x07" +
                    reference.encode(reference.public_key(0x24509), PUBKEY_BLS24_509) + b"\x44" * 32 +
                    reference.encode(reference.sign(0x24509, b"\x24" * 32), SIG_BLS24_509) * 2)
        observed["p2p"]["qfcommit_v5_bls24_points"] = self.p2p_probe(mn_node, b"qfcommit", on_curve)
        observed["p2p"]["qfcommit_v5_bls24_points_asked"] = self.announced_probe(
            mn_node, MSG_QUORUM_FINAL_COMMITMENT, uint256_from_str(hash256(on_curve)), b"qfcommit", on_curve)
        # In the layout of BLS12-381, with the key and the signatures of the commitment that was mined: without the
        # curve this is read, and is a commitment of a type that does not exist
        as_bls12 = struct.pack("<HB", 5, LLMQ_TEST_BLS24) + not_enabled[3:]
        observed["p2p"]["qfcommit_v5_type110_as_bls12"] = self.p2p_probe(mn_node, b"qfcommit", as_bls12)
        observed["p2p"]["qfcommit_v5_type110_as_bls12_asked"] = self.announced_probe(
            mn_node, MSG_QUORUM_FINAL_COMMITMENT, uint256_from_str(hash256(as_bls12)), b"qfcommit", as_bls12)
        # A governance object (a trigger) that names the masternode and carries a signature of 64 bytes: announced,
        # and sent when the node asks for it, as a node takes none that it has not asked for
        collateral = COutPoint(int(mn.collateral_txid, 16), mn.collateral_vout).serialize()
        data = json.dumps({"event_block_height": height + 20, "payment_addresses": node.getnewaddress(), "payment_amounts": "1",
                           "proposal_hashes": "66" * 32, "type": 2}).encode()
        object_time = self.mocktime
        object_hash = uint256_from_str(hash256(ser_uint256(0) + struct.pack("<iq", 1, object_time) + ser_string(data.hex().encode()) +
                                               collateral + b"\x00" + struct.pack("<I", 0xffffffff) + ser_string(sig24)))
        observed["p2p"]["govobj_trigger_sig64"] = self.announced_probe(
            mn_node, MSG_GOVERNANCE_OBJECT, object_hash, b"govobj",
            ser_uint256(0) + struct.pack("<iq", 1, object_time) + ser_uint256(0) + ser_string(data) + struct.pack("<i", 2) + collateral +
            ser_string(sig24))

        self.log.info("Transactions, in the mempool and in a block")
        revoke = tx_from_hex(node.protx("revoke", mn.proTxHash, mn.keyOperator, 1, fee_source, False))
        assert_equal(len(revoke.vExtraPayload), 2 + 32 + 2 + 32 + SIG_BLS12_381)
        revoke.vExtraPayload = revoke.vExtraPayload[:-SIG_BLS12_381] + sig24
        unlock_v3 = b"\x03" + struct.pack("<QII", 1, 1000, height) + quorum_bytes + b"\x01" + ser_compact_size(SIG_BLS24_509) + sig24
        transactions = {
            # The transaction that sets an operator key on BLS24-509
            "type17": self.special_tx(node, 17, b"\x01\x00" + ser_uint256(int(mn.proTxHash, 16)) + b"\x02" + key24 + sig24 + b"\x00" * 32 +
                                      ser_compact_size(65) + b"\x01" * 65),
            # A revocation signed with 64 bytes
            "revoke_sig64": revoke.serialize().hex(),
            # An asset unlock of version 3: scheme and proof, with a proof and without
            "assetunlock_v3": self.special_tx(node, 9, unlock_v3, with_input=False),
            "assetunlock_v3_unsigned": self.special_tx(node, 9, unlock_v3[:-SIG_BLS24_509 - 1] + b"\x00", with_input=False),
            # An EHF signal of version 2, with a signature of 64 bytes and with one of 96
            "mnhf_v2_sig64": self.special_tx(node, 7, b"\x02\x1c" + quorum_bytes + sig24, with_input=False, with_output=False),
            "mnhf_v2_sig96": self.special_tx(node, 7, b"\x02\x1c" + quorum_bytes + b"\x98" * SIG_BLS12_381, with_input=False, with_output=False),
        }
        observed["mempool"] = {name: self.mempool_probe(node, raw) for name, raw in transactions.items()}
        observed["block"] = {name: self.block_probe(node, raw) for name, raw in transactions.items()}

        self.log.info("Coinbase payloads of version 5, which carried the fields of the curve before they moved to version 6")
        observed["coinbase"] = {
            # the fields of the curve after those of the version the block has
            "v5_with_fields": self.block_with_coinbase_payload(node, lambda p: b"\x05\x00" + p[2:] + b"\x00\x00" + b"\x00" * 4),
            "v5_with_proof": self.block_with_coinbase_payload(
                node, lambda p: b"\x05\x00" + p[2:] + b"\x01" + ser_compact_size(SIG_BLS24_509) + sig24 + b"\x00" * 4),
            # the version number alone
            "v5_bare": self.block_with_coinbase_payload(node, lambda p: b"\x05\x00" + p[2:]),
        }

        assert_equal(node.getbestblockhash(), node.getblockhash(node.getblockcount()))
        for n in (node, mn_node):
            assert n.getblockcount() >= height

        if self.options.write_observed:
            with open(self.options.write_observed, "w", encoding="utf-8") as out:
                out.write(json.dumps(observed, indent=1, sort_keys=True) + "\n")
            self.log.info(f"Written to {self.options.write_observed}")
            return
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["bip9"]["status"], "defined")
        differences = list(self.differences(observed, EXPECTED))
        for path, got, expected in differences:
            self.log.error(f"{path}: {got!r}, where the node without the curve has {expected!r}")
        assert_equal({path: got for path, got, _ in differences}, CONFIGURED_DIFFERENCES)

    def differences(self, got, expected, path=""):
        if isinstance(got, dict) and isinstance(expected, dict):
            for key in sorted(set(got) | set(expected)):
                yield from self.differences(got.get(key), expected.get(key), f"{path}/{key}")
        elif got != expected:
            yield path, got, expected


if __name__ == '__main__':
    Bls24DormantTest().main()
