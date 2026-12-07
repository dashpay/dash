#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

'''
feature_llmq_is_retired_quorum.py

An InstantSend lock of a quorum retired below the ChainLocked chain is refused in every state a node can be in:
with the ChainLocked block connected, with a newer ChainLock whose block (or even header) the node has not received,
and right after a restart, before any ChainLock arrives. The last case needs ChainLocks in coinbases (v20).
'''

from io import BytesIO

from test_framework.messages import CBlockHeader, CInv, from_hex, hash256, msg_clsig, msg_headers, msg_inv, tx_from_hex, uint256_from_str
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync


class ClsigPeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.clsigs = {}

    def send_clsig(self, clsig):
        clsig_hash = uint256_from_str(hash256(clsig.serialize()))
        self.clsigs[clsig_hash] = clsig
        self.send_message(msg_inv([CInv(29, clsig_hash)]))

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.hash in self.clsigs:
                self.send_message(self.clsigs[inv.hash])


class RetiredQuorumISLockTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(5, 4)
        self.set_dash_llmq_test_params(4, 4)
        self.supports_cli = False

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def unsent_lock(self, node):
        rawtx = self.create_raw_tx(node, node, 1, 1, 100)['hex']
        tx = tx_from_hex(rawtx)
        node.lockunspent(False, [{"txid": f"{txin.prevout.hash:064x}", "vout": txin.prevout.n} for txin in tx.vin])
        return rawtx, tx.rehash(), self.create_isdlock(rawtx)

    def refused(self, node, peer, rawtx, txid, lock):
        with node.assert_debug_log([f"txid={txid}", "quorum retired"], unexpected_msgs=["Misbehaving"], timeout=20):
            node.sendrawtransaction(rawtx)
            peer.send_and_ping(lock)
        assert not node.getrawtransaction(txid, True)['instantlock']

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_cycle_quorum()
        self.generate(node, 1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())

        connected_raw, connected_txid, connected_lock = self.unsent_lock(node)
        window_raw, window_txid, window_lock = self.unsent_lock(node)
        header_raw, header_txid, header_lock = self.unsent_lock(node)
        restart_raw, restart_txid, restart_lock = self.unsent_lock(node)
        self.mine_cycle_quorum()
        self.mine_cycle_quorum()
        # Blocks mined one ChainLock at a time, so that the tip's coinbase carries a ChainLock of its parent
        for _ in range(3):
            self.generate(node, 1)
            self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())

        self.isolate_node(0)
        node.disconnect_p2ps()
        node.setnetworkactive(True)
        peer = node.add_p2p_connection(ClsigPeer())

        self.log.info("With its ChainLocked block connected, a node refuses a lock of a retired quorum")
        self.refused(node, peer, connected_raw, connected_txid, connected_lock)

        self.log.info("A newer ChainLock whose block the node has not received does not switch the rule off")
        tip = self.generate(self.nodes[1], 1, sync_fun=self.no_op)[0]
        for n in self.nodes[1:]:
            self.wait_for_chainlocked_block(n, tip)
        clsig = msg_clsig()
        clsig.deserialize(BytesIO(bytes.fromhex(self.nodes[1].getbestchainlock()['hex'])))
        peer.send_clsig(clsig)
        self.wait_until(lambda: node.getbestchainlock()['blockhash'] == tip)
        assert_equal(node.getbestchainlock()['known_block'], False)
        self.refused(node, peer, window_raw, window_txid, window_lock)

        self.log.info("The same with the ChainLocked block's header known but its block not connected")
        tip2 = self.generate(self.nodes[1], 1, sync_fun=self.no_op)[0]
        for n in self.nodes[1:]:
            self.wait_for_chainlocked_block(n, tip2)
        peer.send_and_ping(msg_headers([from_hex(CBlockHeader(), self.nodes[1].getblockheader(h, False)) for h in (tip, tip2)]))
        clsig = msg_clsig()
        clsig.deserialize(BytesIO(bytes.fromhex(self.nodes[1].getbestchainlock()['hex'])))
        peer.send_clsig(clsig)
        self.wait_until(lambda: node.getbestchainlock()['blockhash'] == tip2)
        assert_equal(node.getbestchainlock()['known_block'], True)
        assert node.getbestblockhash() not in (tip, tip2)
        self.refused(node, peer, header_raw, header_txid, header_lock)

        self.log.info("A node that holds the same ChainLock and its block gives the same answer")
        other = self.nodes[1].add_p2p_connection(P2PInterface())
        with self.nodes[1].assert_debug_log([f"txid={window_txid}", "quorum retired"], timeout=20):
            other.send_and_ping(window_lock)
        self.nodes[1].disconnect_p2ps()

        self.log.info("After a restart, before any ChainLock arrives, the tip's coinbase ChainLock holds the rule")
        node.disconnect_p2ps()
        self.restart_node(0, extra_args=self.extra_args[0] + ["-connect=0"])
        force_finish_mnsync(node)
        assert_equal(node.getconnectioncount(), 0)
        assert_equal(node.getblock(node.getbestblockhash(), 2)['cbTx']['bestCLHeightDiff'], 0)
        self.refused(node, node.add_p2p_connection(P2PInterface()), restart_raw, restart_txid, restart_lock)

        node.disconnect_p2ps()
        self.restart_node(0)
        for i in range(1, self.num_nodes):
            self.connect_nodes(0, i)
        self.sync_blocks()


if __name__ == '__main__':
    RetiredQuorumISLockTest().main()
