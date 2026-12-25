#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test announcing and requesting transactions by wtxid (BIP 339, dashpay/dips#203, Peer-to-peer).

- a node sends wtxidrelay to a peer of 70244 between version and verack, and none to an older peer; a wtxidrelay
  after verack costs the peer the connection;
- two peers that both sent it announce transactions to each other as MSG_WTX with the wtxid, and request them so,
  without MSG_WITNESS_FLAG; the answer is the transaction with its witnesses;
- from such a peer an announcement as MSG_TX is ignored, and from any other peer one as MSG_WTX; both inventory
  types stay in use, each with its peers, and a getdata by txid is still answered to a peer that relays by wtxid;
- a wtxid that was refused, or that the orphanage or the mempool holds, is not asked for again, nor an orphan whose
  parent was refused, while another copy of the transaction is asked for by its own wtxid;
- two nodes relay a transaction to each other by wtxid.
"""

from test_framework.messages import (
    CInv,
    MSG_TX,
    MSG_WITNESS_FLAG,
    MSG_WTX,
    msg_getdata,
    msg_inv,
    msg_tx,
    msg_witness_tx,
    msg_wtxidrelay,
    hash256,
    uint256_from_str,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

IN_FORCE_HEIGHT = 150
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
    f"-vbparams=pqai:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
]


def wtxid(tx):
    return uint256_from_str(hash256(tx.serialize_with_witness()))


class OlderPeer(P2PInterface):
    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        self.on_connection_send_msg.nVersion = 70243


class WtxidRelayTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [COMMON_ARGS] * 2

    def setup_network(self):
        self.setup_nodes()

    def announced(self, peer, tx):
        """The inventory entries of the transaction that the node announced to the peer"""
        self.bump_mocktime(60)
        peer.sync_with_ping()
        return [inv for message in peer.invs for inv in message.inv if inv.hash in (tx.sha256, wtxid(tx))]

    def with_witness(self, tx, stack):
        copy = tx.__class__(tx)
        copy.wit = [stack]
        copy.rehash()
        return copy

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, IN_FORCE_HEIGHT, sync_fun=self.no_op)

        self.log.info("wtxidrelay is sent to a peer of 70244 before verack, and not to an older one")
        relaying = node.add_p2p_connection(InvRecorder(wtxidrelay=True))
        by_txid = node.add_p2p_connection(InvRecorder())
        older = node.add_p2p_connection(OlderPeer())
        assert_equal(relaying.message_count["wtxidrelay"], 1)
        assert_equal(by_txid.message_count["wtxidrelay"], 1)
        assert_equal(older.message_count["wtxidrelay"], 0)
        late = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(["wtxidrelay received after verack"]):
            late.send_message(msg_wtxidrelay())
            late.wait_for_disconnect()

        self.log.info("A transaction is announced as MSG_WTX to a peer that relays by wtxid, as MSG_TX to the others")
        # no witness passes its script yet: the wtxid of a transaction in the mempool is its txid
        held = wallet.send_self_transfer(from_node=node)["tx"]
        assert_equal([(inv.type, inv.hash) for inv in self.announced(relaying, held)], [(MSG_WTX, wtxid(held))])
        assert_equal([(inv.type, inv.hash) for inv in self.announced(by_txid, held)], [(MSG_TX, held.sha256)])

        self.log.info("It is sent by wtxid to a peer that relays by wtxid only, and by txid to every peer")
        relaying.send_and_ping(msg_getdata([CInv(MSG_WTX, wtxid(held))]))
        assert_equal(relaying.last_message["tx"].tx.rehash(), held.hash)
        by_txid.send_and_ping(msg_getdata([CInv(MSG_WTX, wtxid(held))]))
        assert_equal(by_txid.last_message["notfound"].vec[0].type, MSG_WTX)
        relaying.send_and_ping(msg_getdata([CInv(MSG_TX | MSG_WITNESS_FLAG, held.sha256)]))
        assert_equal(relaying.message_count["tx"], 2)

        self.log.info("From a peer that relays by wtxid, MSG_WTX is requested without the flag, and MSG_TX is ignored")
        tx = wallet.create_self_transfer()["tx"]
        relaying.send_and_ping(msg_inv([CInv(MSG_TX, tx.sha256)]))
        by_txid.send_and_ping(msg_inv([CInv(MSG_WTX, wtxid(tx))]))
        self.bump_mocktime(10)
        relaying.sync_with_ping()
        by_txid.sync_with_ping()
        assert "getdata" not in relaying.last_message
        assert all(inv.hash != tx.sha256 for message in by_txid.getdata for inv in message.inv)
        relaying.send_and_ping(msg_inv([CInv(MSG_WTX, wtxid(tx))]))
        self.bump_mocktime(10)
        relaying.wait_until(lambda: "getdata" in relaying.last_message)
        assert_equal(relaying.last_message["getdata"].inv[0].type, MSG_WTX)
        relaying.send_and_ping(msg_tx(tx))
        assert tx.hash in node.getrawmempool()

        self.log.info("A wtxid refused, or held in the orphanage or the mempool, is not asked for again; another copy is")
        tx = wallet.create_self_transfer()["tx"]
        # a witness above the relay limit, refused without a penalty
        copy = self.with_witness(tx, [b"\x11" * 16225] * 2)
        relaying.send_and_ping(msg_witness_tx(copy))
        assert tx.hash not in node.getrawmempool()
        parent = wallet.create_self_transfer()
        orphan = self.with_witness(wallet.create_self_transfer(utxo_to_spend=parent["new_utxo"])["tx"], [b"\x01"])
        relaying.send_and_ping(msg_witness_tx(orphan))
        assert orphan.hash not in node.getrawmempool()
        # an orphan whose parent was refused is refused by its wtxid as well
        unpaid = wallet.create_self_transfer(fee_rate=0)
        relaying.send_and_ping(msg_tx(unpaid["tx"]))
        abandoned = self.with_witness(wallet.create_self_transfer(utxo_to_spend=unpaid["new_utxo"])["tx"], [b"\x01"])
        with node.assert_debug_log(["not keeping orphan with rejected parents"]):
            relaying.send_and_ping(msg_witness_tx(abandoned))
        # a copy of a transaction in the mempool with other witnesses is refused by its wtxid
        held_copy = self.with_witness(held, [b"\x01"])
        relaying.send_and_ping(msg_witness_tx(held_copy))
        second = node.add_p2p_connection(InvRecorder(wtxidrelay=True))
        second.send_and_ping(msg_inv([CInv(MSG_WTX, h) for h in (wtxid(copy), wtxid(orphan), wtxid(abandoned), wtxid(held), wtxid(held_copy), wtxid(tx))]))
        self.bump_mocktime(10)
        second.wait_until(lambda: "getdata" in second.last_message)
        second.sync_with_ping()
        assert_equal([(inv.type, inv.hash) for message in second.getdata for inv in message.inv], [(MSG_WTX, wtxid(tx))])

        self.log.info("A transaction announced by txid and by wtxid is asked for by wtxid first, and once")
        tx = wallet.create_self_transfer()["tx"]
        older_announcer = node.add_p2p_connection(OlderInvRecorder())
        newer_announcer = node.add_p2p_connection(InvRecorder(wtxidrelay=True))
        older_announcer.send_and_ping(msg_inv([CInv(MSG_TX, tx.sha256)]))
        newer_announcer.send_and_ping(msg_inv([CInv(MSG_WTX, wtxid(tx))]))
        # past the delay of a request to an inbound peer, within that of a request by txid
        self.bump_mocktime(3)
        newer_announcer.wait_until(lambda: newer_announcer.getdata)
        older_announcer.sync_with_ping()
        assert_equal(older_announcer.getdata, [])
        newer_announcer.send_and_ping(msg_tx(tx))
        self.bump_mocktime(10)
        older_announcer.sync_with_ping()
        assert_equal(older_announcer.getdata, [])

        self.log.info("Two nodes relay a transaction to each other by wtxid")
        self.connect_nodes(0, 1)
        self.sync_blocks()
        tx = wallet.send_self_transfer(from_node=node)["tx"]
        with self.nodes[1].assert_debug_log([f"got inv: wtx {wtxid(tx):064x}"]):
            def relayed():
                # past the trickle of announcements and the delay of a request
                self.bump_mocktime(5)
                return tx.hash in self.nodes[1].getrawmempool()
            self.wait_until(relayed)


class InvRecorder(P2PInterface):
    def __init__(self, wtxidrelay=False):
        super().__init__(wtxidrelay=wtxidrelay)
        self.invs = []
        self.getdata = []

    def on_inv(self, message):
        self.invs.append(message)

    def on_getdata(self, message):
        self.getdata.append(message)


class OlderInvRecorder(OlderPeer, InvRecorder):
    pass


if __name__ == '__main__':
    WtxidRelayTest().main()
