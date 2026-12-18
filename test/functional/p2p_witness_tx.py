#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test transactions with witnesses between peers (dashpay/dips#203, Policy and Peer-to-peer).

No output is spent through a witness yet: once pqai2 is in force a transaction with a witness fails its
script, and the mempool takes none. The test sees what a node makes of the copies that peers send it:

- a transaction is asked of a peer of version 70244 with MSG_WITNESS_FLAG, and of an older peer without; a
  notfound for a flagged request answers it;
- a copy with a witness before pqai2 is in force for the next block is refused (no-witness-yet) and its
  sender kept; the copy is not looked at again, and the transaction is still asked of the next peer that
  announced it;
- once it is in force, a copy whose witness fails its script costs its sender the connection, as a
  transaction that is invalid by consensus does; nothing is remembered under the txid, and the transaction
  is taken from another peer;
- where no witness changes the refusal, as for inputs that are not standard, the txid is remembered as well;
- a witness above the relay limit is refused (bad-witness-nonstandard) and its sender kept, an item above
  the limit of the network (bad-witness-size) costs the connection;
- a copy of a transaction that is in the mempool is dropped, whatever its witness, and its sender kept;
- a tx message with more than 1,600,000 bytes of witnesses does not decode.
"""

import os

from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    CInv,
    MSG_TX,
    MSG_WITNESS_FLAG,
    msg_inv,
    msg_notfound,
    msg_tx,
    msg_witness_tx,
)
from test_framework.p2p import P2PInterface
from test_framework.script import CScript, OP_RETURN, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

IN_FORCE_HEIGHT = 150
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
    f"-vbparams=pqai:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
    f"-vbparams=pqai2:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
]
SCRIPT_FAILURE = "mandatory-script-verify-flag-failed (Witness provided for non-witness script)"
# the largest item of a witness
ITEM = 16225


class OlderPeer(P2PInterface):
    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        self.on_connection_send_msg.nVersion = 70243


class WitnessTxP2PTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [COMMON_ARGS]

    def with_witness(self, tx, stack):
        copy = tx.__class__(tx)
        copy.wit = [stack]
        copy.rehash()
        return copy

    def refused(self, copy, log, kept=True):
        """A peer sends the copy unasked: the node refuses it with `log`, and keeps the peer or not"""
        peer = self.nodes[0].add_p2p_connection(P2PInterface())
        with self.nodes[0].assert_debug_log([log]):
            peer.send_message(msg_witness_tx(copy))
            if kept:
                peer.sync_with_ping()
            else:
                peer.wait_for_disconnect()
        assert copy.hash not in self.nodes[0].getrawmempool()
        return peer

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 120)
        assert not node.getdeploymentinfo()["deployments"]["pqai2"]["active"]

        self.log.info("A transaction is asked of a peer that reads witnesses with the flag")
        tx = wallet.create_self_transfer()["tx"]
        early = self.with_witness(tx, [b"\x01"])
        first, second = node.add_p2p_connection(P2PInterface()), node.add_p2p_connection(P2PInterface())
        first.send_and_ping(msg_inv([CInv(MSG_TX, tx.sha256)]))
        # past the delay of a request to an inbound peer
        self.bump_mocktime(10)
        first.wait_for_getdata([tx.sha256])
        assert_equal(first.last_message["getdata"].inv[0].type, MSG_TX | MSG_WITNESS_FLAG)
        second.send_and_ping(msg_inv([CInv(MSG_TX, tx.sha256)]))

        self.log.info("A caller's hex is read with its witness")
        assert_equal(node.decoderawtransaction(early.serialize_with_witness().hex())["vin"][0]["txinwitness"], ["01"])
        assert_equal(node.testmempoolaccept([early.serialize_with_witness().hex()])[0]["reject-reason"], "no-witness-yet")
        assert "txinwitness" not in node.decoderawtransaction(tx.serialize().hex())["vin"][0]
        # converttopsbt refuses a witness unless it is told to drop signature data
        unsigned = self.with_witness(tx, [b"\x01"])
        unsigned.vin[0].scriptSig = CScript()
        assert_raises_rpc_error(-22, "Inputs must not have scriptSigs or witnesses", node.converttopsbt,
                                unsigned.serialize_with_witness().hex())
        assert_equal(node.converttopsbt(early.serialize_with_witness().hex(), True), node.converttopsbt(tx.serialize().hex(), True))

        self.log.info("A combiner takes a witness only from copies of the same unsigned transaction, the first that has one")
        later = self.with_witness(tx, [b"\x03"])
        elsewhere = CTransaction(early)
        elsewhere.vout[0].nValue -= 1
        elsewhere.wit = [[b"\x02"]]
        combined = node.combinerawtransaction([tx.serialize().hex(), elsewhere.serialize_with_witness().hex(),
                                               early.serialize_with_witness().hex(), later.serialize_with_witness().hex()])
        assert_equal(combined, early.serialize_with_witness().hex())
        # where the witnesses it puts together would take more bytes than a transaction may have, it fails
        pair = wallet.create_self_transfer_multi(utxos_to_spend=[wallet.get_utxo(), wallet.get_utxo()])["tx"]
        halves = [CTransaction(pair), CTransaction(pair)]
        for n, half in enumerate(halves):
            half.wit = [[], []]
            half.wit[n] = [b"\x11" * ITEM] * 50
        assert_raises_rpc_error(-25, "take more bytes than a transaction may have", node.combinerawtransaction,
                                [half.serialize_with_witness().hex() for half in halves])
        # copies signed apart differ in their scriptSigs: a scriptSig input signed in one and a witness in the other
        # combine to the same transaction in either order
        signed = CTransaction(pair)
        signed.vin[1].scriptSig = CScript()
        witnessed = CTransaction(pair)
        witnessed.vin[0].scriptSig = CScript()
        witnessed.vin[1].scriptSig = CScript()
        witnessed.wit = [[], [b"\x04"]]
        both = node.combinerawtransaction([signed.serialize().hex(), witnessed.serialize_with_witness().hex()])
        assert_equal(both, node.combinerawtransaction([witnessed.serialize_with_witness().hex(), signed.serialize().hex()]))
        decoded = node.decoderawtransaction(both)
        assert_equal(decoded["vin"][0]["scriptSig"]["hex"], pair.vin[0].scriptSig.hex())
        assert_equal(decoded["vin"][1]["txinwitness"], ["04"])

        self.log.info("Before pqai2 is in force, a copy with a witness is refused, and nobody is held to it")
        with node.assert_debug_log(["no-witness-yet"]):
            first.send_and_ping(msg_witness_tx(early))
        with node.assert_debug_log([], unexpected_msgs=["no-witness-yet"]):
            first.send_and_ping(msg_witness_tx(early))
        self.log.info("The request for the txid stands: the transaction is asked of the next peer that announced it")
        self.bump_mocktime(10)
        second.wait_for_getdata([tx.sha256])
        second.send_and_ping(msg_tx(tx))
        assert_equal(node.getrawmempool(), [tx.hash])
        assert first.is_connected

        self.log.info("A notfound for a flagged request answers it: the transaction is asked of the next peer at once")
        tx = wallet.create_self_transfer()["tx"]
        first, second = node.add_p2p_connection(P2PInterface()), node.add_p2p_connection(P2PInterface())
        first.send_and_ping(msg_inv([CInv(MSG_TX, tx.sha256)]))
        self.bump_mocktime(10)
        first.wait_for_getdata([tx.sha256])
        second.send_and_ping(msg_inv([CInv(MSG_TX, tx.sha256)]))
        first.send_and_ping(msg_notfound(vec=[CInv(MSG_TX | MSG_WITNESS_FLAG, tx.sha256)]))
        # well before the request to the first peer would expire
        self.bump_mocktime(10)
        second.wait_for_getdata([tx.sha256])
        second.send_and_ping(msg_tx(tx))

        self.log.info("An older peer is asked without the flag")
        tx = wallet.create_self_transfer()["tx"]
        older = node.add_p2p_connection(OlderPeer())
        older.send_and_ping(msg_inv([CInv(MSG_TX, tx.sha256)]))
        self.bump_mocktime(10)
        older.wait_for_getdata([tx.sha256])
        assert_equal(older.last_message["getdata"].inv[0].type, MSG_TX)
        older.send_and_ping(msg_tx(tx))
        assert tx.hash in node.getrawmempool()
        # its wtxid is its txid
        assert_equal(node.getmempoolentry(tx.hash)["wtxid"], tx.hash)

        self.log.info("Once it is in force, a copy whose witness fails its script costs its sender the connection")
        self.generate(node, IN_FORCE_HEIGHT - node.getblockcount())
        assert node.getdeploymentinfo()["deployments"]["pqai2"]["active"]
        tx = wallet.create_self_transfer()["tx"]
        self.refused(self.with_witness(tx, [os.urandom(64)]), SCRIPT_FAILURE, kept=False)
        self.refused(self.with_witness(tx, [os.urandom(64)]), SCRIPT_FAILURE, kept=False)
        self.log.info("Nothing is remembered under its txid: the transaction is taken from another peer")
        node.add_p2p_connection(P2PInterface()).send_and_ping(msg_tx(tx))
        assert tx.hash in node.getrawmempool()

        self.log.info("Where no witness changes the refusal, the txid is remembered too: the transaction is not taken from another peer")
        funding = wallet.create_self_transfer()["tx"]
        funding.vout[0].scriptPubKey = CScript([OP_TRUE])
        self.generateblock(node, "raw(51)", [funding.serialize().hex()])
        spend = CTransaction()
        spend.vin = [CTxIn(COutPoint(int(funding.rehash(), 16), 0))]
        spend.vout = [CTxOut(0, CScript([OP_RETURN, b"\x00" * 20]))]
        spend.rehash()
        self.refused(self.with_witness(spend, [b"\x01"]), "bad-txns-nonstandard-inputs")
        with node.assert_debug_log([], unexpected_msgs=["bad-txns-nonstandard-inputs"]):
            node.add_p2p_connection(P2PInterface()).send_and_ping(msg_tx(spend))

        self.log.info("A copy of a transaction in the mempool is dropped, whatever its witness, and its sender kept")
        sender = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log([], unexpected_msgs=["was not accepted"]):
            sender.send_and_ping(msg_witness_tx(self.with_witness(tx, [b"\x11" * (ITEM + 1)])))
            sender.send_and_ping(msg_witness_tx(self.with_witness(tx, [os.urandom(64)])))
        assert sender.is_connected

        self.log.info("A witness above the relay limit is refused without penalty, an item above the limit of the network with one")
        tx = wallet.create_self_transfer()["tx"]
        self.refused(self.with_witness(tx, [b"\x11" * ITEM] * 2), "bad-witness-nonstandard")
        self.refused(self.with_witness(tx, [b"\x11" * (ITEM + 1)]), "bad-witness-size", kept=False)

        self.log.info("A tx message with more witness bytes than a transaction may have does not decode")
        # 100 items of 16,003 bytes, with their lengths, come to 1,600,300 bytes; 99 to 1,584,297, which decode
        self.refused(self.with_witness(tx, [b"\x11" * 16000] * 99), "bad-witness-nonstandard")
        self.refused(self.with_witness(tx, [b"\x11" * 16000] * 100), "Witness size limit exceeded")


if __name__ == '__main__':
    WitnessTxP2PTest().main()
