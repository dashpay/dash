#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test transactions with witnesses between peers (dashpay/dips#203, Policy and Peer-to-peer).

The scripts of a transaction are not checked with the rule of post-quantum outputs yet: once pqai is active a
transaction with a witness fails its script, and the mempool takes none. The test sees what a node makes of the
copies that peers send it:

- a transaction is asked of a peer of version 70244 with MSG_WITNESS_FLAG, and of an older peer without; a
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
- a copy of a transaction that is in the mempool is dropped, whatever its witness, and its sender kept;
- a tx message with more than 1,600,000 bytes of witnesses does not decode;
- a valid spend of a post-quantum output, connected in a block and disconnected again, returns to the mempool with
  its witness.
"""

import os
import urllib.parse
import urllib.request

from test_framework.address import address_to_scriptpubkey
from test_framework.blocksize import block_from_template
from test_framework.key import ECKey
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


class WitnessTxP2PTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [COMMON_ARGS + ["-txindex", "-rest"]]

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
        assert not node.getdeploymentinfo()["deployments"]["pqai"]["active"]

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

        self.log.info("A combiner takes the witness of an input spending a post-quantum output only from copies of the same unsigned transaction, the first that has one")
        funding = wallet.create_self_transfer_multi(num_outputs=4)["tx"]
        for txout in funding.vout:
            txout.scriptPubKey = merkle_root_script(b"\x07" * 32)
        funding.rehash()
        self.generateblock(node, "raw(51)", [funding.serialize().hex()])

        def spending(*outputs):
            spend = CTransaction()
            spend.vin = [CTxIn(COutPoint(funding.sha256, n)) for n in outputs]
            spend.vout = [CTxOut(1000, CScript([OP_TRUE]))]
            spend.rehash()
            return spend
        pq = spending(0)
        first_copy, later_copy = self.with_witness(pq, [b"\x01"]), self.with_witness(pq, [b"\x03"])
        elsewhere = self.with_witness(pq, [b"\x02"])
        elsewhere.vout[0].nValue -= 1
        combined = node.combinerawtransaction([pq.serialize().hex(), elsewhere.serialize_with_witness().hex(),
                                               first_copy.serialize_with_witness().hex(), later_copy.serialize_with_witness().hex()])
        assert_equal(combined, first_copy.serialize_with_witness().hex())
        # where the witnesses it puts together would take more bytes than a transaction may have, it fails
        pair = spending(1, 2)
        halves = [CTransaction(pair), CTransaction(pair)]
        for n, half in enumerate(halves):
            half.wit = [[], []]
            half.wit[n] = [b"\x11" * ITEM] * 50
        assert_raises_rpc_error(-25, "take more bytes than a transaction may have", node.combinerawtransaction,
                                [half.serialize_with_witness().hex() for half in halves])
        # copies signed apart differ in their scriptSigs: a scriptSig input signed in one and a witness in the other
        # combine to the same transaction in either order
        mixed = wallet.create_self_transfer()["tx"]
        mixed.vin.append(CTxIn(COutPoint(funding.sha256, 3)))
        signed = CTransaction(mixed)
        witnessed = CTransaction(mixed)
        witnessed.vin[0].scriptSig = CScript()
        witnessed.wit = [[], [b"\x04"]]
        both = node.combinerawtransaction([signed.serialize().hex(), witnessed.serialize_with_witness().hex()])
        assert_equal(both, node.combinerawtransaction([witnessed.serialize_with_witness().hex(), signed.serialize().hex()]))
        decoded = node.decoderawtransaction(both)
        assert_equal(decoded["vin"][0]["scriptSig"]["hex"], mixed.vin[0].scriptSig.hex())
        assert_equal(decoded["vin"][1]["txinwitness"], ["04"])
        # an input whose output takes no witness gets none, and its signatures are merged
        stray = CTransaction(witnessed)
        stray.wit = [[b"\x05"], [b"\x04"]]
        assert_equal(node.combinerawtransaction([stray.serialize_with_witness().hex(), signed.serialize().hex()]), both)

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

        self.valid_spend_through_a_witness(wallet)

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
        spend = CTransaction()
        spend.vin = [CTxIn(COutPoint(payment.sha256, 0))]
        payee = wallet.get_scriptPubKey()
        if self.options.descriptors is not None:
            node.createwallet("payee")
            payee = address_to_scriptpubkey(node.getnewaddress())
        spend.vout = [CTxOut(payment.vout[0].nValue - 20000, payee)]
        message = leaf_signature_hash(spend, 0, [payment.vout[0]], SIGHASH_ALL, leaf, KEY_VERSION_ECDSA)
        spend.wit = [[key.sign_ecdsa(message) + bytes([SIGHASH_ALL]), bytes(leaf), bytes([LEAF_VERSION | 1])]]
        spend.rehash()
        block = block_from_template(node, [spend])
        server = node.add_p2p_connection(P2PWitnessServer())
        node.submitblock(block.serialize().hex())
        server.serve(block)
        self.wait_until(lambda: node.getbestblockhash() == block.hash)
        self.log.info("Found by its txid alone through -txindex, the spend comes with its witness over RPC and REST")
        self.wait_until(lambda: node.getindexinfo()["txindex"]["synced"])
        assert_equal(node.getrawtransaction(spend.hash), spend.serialize_with_witness().hex())
        rest = urllib.parse.urlparse(node.url)
        with urllib.request.urlopen(f"http://{rest.hostname}:{rest.port}/rest/tx/{spend.hash}.hex") as reply:
            assert_equal(reply.read().decode().strip(), spend.serialize_with_witness().hex())
        if self.options.descriptors is not None:
            self.log.info("The wallet stores the spend with its witness; imported from a proof it is stored without, and a rescan completes it")
            node.syncwithvalidationinterfacequeue()
            assert_equal(node.gettransaction(spend.hash)["hex"], spend.serialize_with_witness().hex())
            node.removeprunedfunds(spend.hash)
            node.importprunedfunds(spend.serialize_with_witness().hex(), node.gettxoutproof([spend.hash], block.hash))
            assert_equal(node.gettransaction(spend.hash)["hex"], spend.serialize().hex())
            node.rescanblockchain(node.getblockcount())
            assert_equal(node.gettransaction(spend.hash)["hex"], spend.serialize_with_witness().hex())
        # a copy without the witness would be bad-witness-missing
        with node.assert_debug_log([], unexpected_msgs=["bad-witness-missing"]):
            node.invalidateblock(block.hash)
        assert spend.hash in node.getrawmempool()


if __name__ == '__main__':
    WitnessTxP2PTest().main()
