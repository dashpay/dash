#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test transactions with witnesses between peers (dashpay/dips#203, Policy and Peer-to-peer).

The test sees what a node makes of the copies of a transaction that peers send it. Most of them have a witness on
an input that is not spent through one, which fails its script once pqai is active:

- a transaction is asked of a peer of version 70300 with MSG_WITNESS_FLAG, and of an older peer without; a
  notfound for a flagged request answers it;
- a copy with a witness before pqai is active for the next block is refused (no-witness-yet) and its
  sender kept; the copy is not looked at again, and the transaction is still asked of the next peer that
  announced it;
- once it is active, a copy whose witness fails its script costs its sender the connection, as a
  transaction that is invalid by consensus does; nothing is remembered under the txid, and the transaction
  is taken from another peer;
- where no witness changes the refusal, as for inputs that are not standard, the txid is remembered as well;
- a copy that lacks the witness of an input spent through one is refused (bad-witness-missing), its sender kept,
  and nothing is remembered of it: an orphan that spends it is kept and its parent asked for by txid;
- a witness above the relay limit is refused (bad-witness-nonstandard) and its sender kept, an item above
  the limit of the network (bad-witness-size) costs the connection;
- a copy of a transaction that is in the mempool is refused, whatever its witness, and its sender kept;
- a tx message with more than 1,600,000 bytes of witnesses does not decode;
- a peer that sent wtxidrelay before verack is announced transactions as MSG_WTX and asked for them so, without
  MSG_WITNESS_FLAG, and any other peer as MSG_TX; an announcement of the other type is ignored;
- a wtxid that was refused, or that the orphanage or the mempool holds, is not asked for again, while another copy of
  the transaction is; a transaction announced both by txid and by wtxid is asked for once;
- a valid spend of a post-quantum output, connected in a block and disconnected again, returns to the mempool with
  its witness; while its block is the newest, a peer is given it with its witness, and an older peer is not.
"""

import os
import urllib.parse
import urllib.request

from test_framework.blocksize import block_from_template
from test_framework.key import ECKey
from test_framework.messages import (
    CAssetLockTx,
    CInv,
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    MSG_TX,
    MSG_WITNESS_FLAG,
    MSG_WTX,
    msg_getdata,
    msg_inv,
    msg_notfound,
    msg_tx,
    msg_witness_tx,
    msg_wtxidrelay,
)
from test_framework.p2p import P2PInterface, P2PWitnessServer
from test_framework.script import (
    CScript,
    KEY_VERSION_ECDSA,
    LEAF_VERSION,
    OP_2,
    OP_CHECKSIG,
    OP_RETURN,
    OP_TRUE,
    SIGHASH_ALL,
    leaf_hash,
    leaf_signature_hash,
    merkle_root_script,
)
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

IN_FORCE_HEIGHT = 150
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
    f"-vbparams=pqai:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
]
SCRIPT_FAILURE = "mandatory-script-verify-flag-failed (Witness provided for non-witness script)"
# the largest item of a witness
ITEM = 16225


class OlderPeer(P2PInterface):
    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        self.on_connection_send_msg.nVersion = 70243


class InvRecorder(P2PInterface):
    """Remembers the entries of the inv and getdata messages that it receives, and answers none of them"""
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.announced = []
        self.requested = []

    def on_inv(self, message):
        self.announced += message.inv

    def on_getdata(self, message):
        self.requested += message.inv


class WitnessTxP2PTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [COMMON_ARGS + ["-txindex", "-rest"]]

    def with_witness(self, tx, stack):
        copy = tx.__class__(tx)
        copy.wit = [stack]
        copy.rehash()
        return copy

    def refused(self, copy, log, kept=True, held=False):
        """A peer sends the copy unasked: the node refuses it with `log`, and keeps the peer or not. The mempool has a
        transaction with its txid only if `held`."""
        peer = self.nodes[0].add_p2p_connection(P2PInterface())
        with self.nodes[0].assert_debug_log([log]):
            peer.send_message(msg_witness_tx(copy))
            if kept:
                peer.sync_with_ping()
            else:
                peer.wait_for_disconnect()
        assert_equal(copy.hash in self.nodes[0].getrawmempool(), held)
        return peer

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 120)
        assert not node.getdeploymentinfo()["deployments"]["pqai"]["active"]

        self.log.info("A transaction is asked of a peer that reads witnesses with the flag")
        tx = wallet.create_self_transfer()["tx"]
        early = self.with_witness(tx, [b"\x01"])
        first, second = [node.add_p2p_connection(P2PInterface(wtxidrelay=False)) for _ in range(2)]
        first.send_and_ping(msg_inv([CInv(MSG_TX, tx.sha256)]))
        # past the delay of a request to an inbound peer
        self.bump_mocktime(10)
        first.wait_for_getdata([tx.sha256])
        assert_equal(first.last_message["getdata"].inv[0].type, MSG_TX | MSG_WITNESS_FLAG)
        second.send_and_ping(msg_inv([CInv(MSG_TX, tx.sha256)]))

        self.log.info("RPC reads a transaction with its witness")
        assert_equal(node.decoderawtransaction(early.serialize_with_witness().hex())["vin"][0]["txinwitness"], ["01"])
        assert "txinwitness" not in node.decoderawtransaction(tx.serialize().hex())["vin"][0]
        result, = node.testmempoolaccept([early.serialize_with_witness().hex()])
        assert_equal(result["reject-reason"], "no-witness-yet")
        assert_equal(result["wtxid"], early.wtxid_bytes()[::-1].hex())
        unsigned = self.with_witness(tx, [b"\x01"])
        unsigned.vin[0].scriptSig = CScript()
        assert_raises_rpc_error(-22, "Inputs must not have scriptSigs and scriptWitnesses", node.converttopsbt,
                                unsigned.serialize_with_witness().hex())
        assert_equal(node.converttopsbt(early.serialize_with_witness().hex(), True), node.converttopsbt(tx.serialize().hex(), True))

        self.log.info("Before pqai is active, a copy with a witness is refused, and nobody is held to it")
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
        first, second = [node.add_p2p_connection(P2PInterface(wtxidrelay=False)) for _ in range(2)]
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

        self.log.info("Once it is active, a copy whose witness fails its script costs its sender the connection")
        self.generate(node, IN_FORCE_HEIGHT - node.getblockcount())
        assert node.getdeploymentinfo()["deployments"]["pqai"]["active"]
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

        self.log.info("A copy that lacks the witness of an input spent through one is refused, and nothing is remembered of it")
        funding = wallet.create_self_transfer()["tx"]
        funding.vout[0].scriptPubKey = CScript([OP_2, b"\x07" * 32])
        self.generateblock(node, "raw(51)", [funding.serialize().hex()])
        stripped = CTransaction()
        stripped.vin = [CTxIn(COutPoint(int(funding.rehash(), 16), 0))]
        stripped.vout = [CTxOut(funding.vout[0].nValue - 10000, wallet.get_scriptPubKey())]
        stripped.rehash()
        sender = self.refused(stripped, "bad-witness-missing")
        assert sender.is_connected
        child = CTransaction()
        child.vin = [CTxIn(COutPoint(stripped.sha256, 0))]
        child.vout = [CTxOut(stripped.vout[0].nValue - 10000, wallet.get_scriptPubKey())]
        child.rehash()
        with node.assert_debug_log([], unexpected_msgs=["not keeping orphan with rejected parents"]):
            sender.send_and_ping(msg_tx(child))
        self.bump_mocktime(10)
        sender.wait_for_getdata([stripped.sha256])

        self.log.info("A copy of a transaction in the mempool is refused, whatever its witness, and its sender kept")
        self.refused(self.with_witness(tx, [b"\x11" * (ITEM + 1)]), "txn-same-nonwitness-data-in-mempool", held=True)
        self.refused(self.with_witness(tx, [os.urandom(64)]), "txn-same-nonwitness-data-in-mempool", held=True)

        self.log.info("A witness above the relay limit is refused without penalty, an item above the limit of the network with one")
        tx = wallet.create_self_transfer()["tx"]
        self.refused(self.with_witness(tx, [b"\x11" * ITEM] * 2), "bad-witness-nonstandard")
        self.refused(self.with_witness(tx, [b"\x11" * (ITEM + 1)]), "bad-witness-size", kept=False)

        self.log.info("A tx message with more witness bytes than a transaction may have does not decode")
        # 100 items of 16,003 bytes, with their lengths, come to 1,600,300 bytes; 99 to 1,584,297, which decode
        self.refused(self.with_witness(tx, [b"\x11" * 16000] * 99), "bad-witness-nonstandard")
        self.refused(self.with_witness(tx, [b"\x11" * 16000] * 100), "Witness size limit exceeded")

        self.relay_by_wtxid(wallet)
        self.valid_spend_through_a_witness(wallet)

    def relay_by_wtxid(self, wallet):
        node = self.nodes[0]
        self.log.info("wtxidrelay after verack costs a peer the connection")
        late = node.add_p2p_connection(P2PInterface(wtxidrelay=False))
        with node.assert_debug_log(["wtxidrelay received after verack"]):
            late.send_message(msg_wtxidrelay())
            late.wait_for_disconnect()

        self.log.info("A transaction is announced by wtxid to a peer that sent wtxidrelay, and by txid to another one")
        by_wtxid = node.add_p2p_connection(InvRecorder())
        by_txid = node.add_p2p_connection(InvRecorder(wtxidrelay=False))
        held = wallet.send_self_transfer(from_node=node)["tx"]
        self.bump_mocktime(60)
        by_wtxid.wait_until(lambda: by_wtxid.announced)
        by_txid.wait_until(lambda: by_txid.announced)
        assert_equal(by_wtxid.announced, [CInv(MSG_WTX, held.wtxid_int)])
        assert_equal(by_txid.announced, [CInv(MSG_TX, held.sha256)])

        self.log.info("An announcement of the type that was not negotiated is ignored")
        ignored, asked = wallet.create_self_transfer()["tx"], wallet.create_self_transfer()["tx"]
        by_wtxid.send_message(msg_inv([CInv(MSG_TX, ignored.sha256), CInv(MSG_WTX, asked.wtxid_int)]))
        by_txid.send_message(msg_inv([CInv(MSG_WTX, ignored.wtxid_int)]))
        by_txid.sync_with_ping()
        by_wtxid.sync_with_ping()
        # past every delay of a request
        self.bump_mocktime(10)
        by_wtxid.wait_until(lambda: by_wtxid.requested)
        by_txid.sync_with_ping()
        assert_equal(by_wtxid.requested, [CInv(MSG_WTX, asked.wtxid_int)])
        assert_equal(by_txid.requested, [])
        by_wtxid.send_and_ping(msg_tx(asked))
        assert asked.hash in node.getrawmempool()

        self.log.info("A copy that was refused, or that is held, is not asked for again; another copy of it is")
        tx = wallet.create_self_transfer()["tx"]
        refused = self.with_witness(tx, [b"\x11" * ITEM] * 2)
        parent = wallet.create_self_transfer()
        orphan = self.with_witness(wallet.create_self_transfer(utxo_to_spend=parent["new_utxo"])["tx"], [b"\x01"])
        unpaid = wallet.create_self_transfer(fee_rate=0)
        child_of_refused = self.with_witness(wallet.create_self_transfer(utxo_to_spend=unpaid["new_utxo"])["tx"], [b"\x01"])
        copy_of_held = self.with_witness(held, [b"\x01"])
        with node.assert_debug_log(["bad-witness-nonstandard", "stored orphan tx", "not keeping orphan with rejected parents", "txn-same-nonwitness-data-in-mempool"]):
            for message in (msg_witness_tx(refused), msg_witness_tx(orphan), msg_tx(unpaid["tx"]), msg_witness_tx(child_of_refused), msg_witness_tx(copy_of_held)):
                by_wtxid.send_and_ping(message)
        second = node.add_p2p_connection(InvRecorder())
        second.send_and_ping(msg_inv([CInv(MSG_WTX, copy.wtxid_int) for copy in (refused, orphan, child_of_refused, copy_of_held, held, tx)]))
        self.bump_mocktime(10)
        second.wait_until(lambda: second.requested)
        assert_equal(second.requested, [CInv(MSG_WTX, tx.wtxid_int)])

        self.log.info("A transaction announced by txid and by wtxid is asked for by wtxid first, and once")
        tx = wallet.create_self_transfer()["tx"]
        by_txid.send_and_ping(msg_inv([CInv(MSG_TX, tx.sha256)]))
        second.requested.clear()
        second.send_and_ping(msg_inv([CInv(MSG_WTX, tx.wtxid_int)]))
        # past the delay of a request to an inbound peer, within the one of a request by txid
        self.bump_mocktime(3)
        second.wait_until(lambda: second.requested)
        second.send_and_ping(msg_tx(tx))
        self.bump_mocktime(10)
        by_txid.sync_with_ping()
        assert_equal(by_txid.requested, [])
        node.disconnect_p2ps()

    def valid_spend_through_a_witness(self, wallet):
        node = self.nodes[0]
        self.log.info("A valid spend through a witness, its block disconnected, returns to the mempool with the witness")
        # the block below is built from a template of an empty mempool
        self.generate(node, 1)
        key = ECKey()
        key.set(bytes([7] * 32), compressed=True)
        leaf = CScript([key.get_pubkey().get_bytes(), OP_CHECKSIG])
        payment = wallet.create_self_transfer()["tx"]
        payment.vout[0].scriptPubKey = merkle_root_script(leaf_hash(leaf))
        payment.rehash()
        self.generateblock(node, "raw(51)", [payment.serialize().hex()])
        # an asset lock, as an example of a special transaction
        spend = CTransaction()
        spend.nVersion = 3
        spend.nType = 8
        spend.vExtraPayload = CAssetLockTx(1, [CTxOut(COIN, key_to_p2pkh_script(key.get_pubkey().get_bytes()))]).serialize()
        spend.vin = [CTxIn(COutPoint(payment.sha256, 0))]
        spend.vout = [
            CTxOut(payment.vout[0].nValue - COIN - 20000, wallet.get_scriptPubKey()),
            CTxOut(COIN, CScript([OP_RETURN, b""])),
        ]
        message = leaf_signature_hash(spend, 0, [payment.vout[0]], SIGHASH_ALL, leaf, KEY_VERSION_ECDSA)
        spend.wit = [[key.sign_ecdsa(message) + bytes([SIGHASH_ALL]), bytes(leaf), bytes([LEAF_VERSION | 1])]]
        spend.rehash()

        def lock_amount(cbtx):
            cbtx.assetLockedAmount += COIN

        block = block_from_template(node, [spend], change_cbtx=lock_amount)
        node.submitblock(block.serialize().hex())
        node.add_p2p_connection(P2PWitnessServer()).serve(block)
        self.wait_until(lambda: node.getbestblockhash() == block.hash)

        self.log.info("A transaction of the newest block is given with its witness, which came apart from the block")
        node.syncwithvalidationinterfacequeue()
        peer = node.add_p2p_connection(P2PInterface())
        peer.send_and_ping(msg_getdata([CInv(MSG_TX | MSG_WITNESS_FLAG, spend.sha256)]))
        assert_equal(peer.last_message["tx"].tx.serialize_with_witness(), spend.serialize_with_witness())
        older = node.add_p2p_connection(OlderPeer())
        older.send_and_ping(msg_getdata([CInv(MSG_TX, spend.sha256)]))
        assert_equal(older.last_message["notfound"].vec[0].hash, spend.sha256)

        self.log.info("RPC and REST find it through -txindex with its witness, and its block has a fee rate per virtual byte")
        self.wait_until(lambda: node.getindexinfo()["txindex"]["synced"])
        assert_equal(node.getrawtransaction(spend.hash), spend.serialize_with_witness().hex())
        assert_equal(node.getrawtransactionmulti({"0": [spend.hash]})[spend.hash], spend.serialize_with_witness().hex())
        assert_equal(node.getspecialtxes(block.hash, 8, 1, 0, 1), [spend.serialize_with_witness().hex()])
        special_tx, = node.getspecialtxes(block.hash, 8, 1, 0, 2)
        assert_equal(special_tx["vin"][0]["txinwitness"], [item.hex() for item in spend.wit[0]])
        rest = urllib.parse.urlparse(node.url)
        with urllib.request.urlopen(f"http://{rest.hostname}:{rest.port}/rest/tx/{spend.hash}.hex") as reply:
            assert_equal(reply.read().decode().strip(), spend.serialize_with_witness().hex())
        size = sum(len(tx.serialize_with_witness()) for tx in block.vtx[1:])
        weight = size + 15 * sum(len(tx.serialize()) for tx in block.vtx[1:])
        assert_equal(node.getblockstats(block.hash, ["total_size", "avgfeerate"]), {"total_size": size, "avgfeerate": 20000 * 16 // weight})

        self.log.info("It is given by its wtxid as well, which is not asked for again")
        peer.last_message.clear()
        peer.send_and_ping(msg_getdata([CInv(MSG_WTX, spend.sha256)]))
        assert_equal(peer.last_message["notfound"].vec, [CInv(MSG_WTX, spend.sha256)])
        peer.send_and_ping(msg_getdata([CInv(MSG_WTX, spend.wtxid_int)]))
        assert_equal(peer.last_message["tx"].tx.serialize_with_witness(), spend.serialize_with_witness())
        unknown = wallet.create_self_transfer()["tx"]
        recorder = node.add_p2p_connection(InvRecorder())
        recorder.send_and_ping(msg_inv([CInv(MSG_WTX, spend.wtxid_int), CInv(MSG_WTX, unknown.wtxid_int)]))
        self.bump_mocktime(10)
        recorder.wait_until(lambda: recorder.requested)
        assert_equal(recorder.requested, [CInv(MSG_WTX, unknown.wtxid_int)])

        node.invalidateblock(block.hash)
        assert_equal(node.getrawmempool(), [spend.hash])
        assert_equal(node.getmempoolentry(spend.hash)["wtxid"], spend.wtxid_bytes()[::-1].hex())
        assert_equal(node.getmempoolentry(spend.hash)["vsize"], spend.get_vsize())


if __name__ == '__main__':
    WitnessTxP2PTest().main()
