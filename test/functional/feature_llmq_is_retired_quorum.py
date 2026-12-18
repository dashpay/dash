#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

'''
feature_llmq_is_retired_quorum.py

With pqai active, an InstantSend lock of a quorum retired below the ChainLocked chain is refused in every state a node
can be in: with the ChainLocked block connected, with a newer ChainLock whose block (or even header) the node has not
received, right after a restart before any ChainLock arrives, and while catching up on blocks whose coinbases are its
only ChainLocks. The last two cases need ChainLocks in coinbases (v20). A node that starts after the masternodes
signed a lock again refuses the retired lock and takes the newer one.
'''

from io import BytesIO

from test_framework.messages import COIN, CBlockHeader, CInv, from_hex, hash256, msg_clsig, msg_headers, msg_inv, msg_isdlock, tx_from_hex, uint256_from_str
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, softfork_active

PQAI_HEIGHT = 200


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
        # Node 1 is a plain node that falls behind and catches up; the masternodes are nodes 2 to 5
        self.set_dash_test_params(6, 4, extra_args=[[f"-vbparams=pqai:0:999999999999:{PQAI_HEIGHT}:10:8:6:5:0"]] * 6)
        self.set_dash_llmq_test_params(4, 4)
        self.supports_cli = False

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def unsent_lock(self, node):
        rawtx = self.create_raw_tx(node, node, 1, 1, 100)['hex']
        tx = tx_from_hex(rawtx)
        node.lockunspent(False, [{"txid": f"{txin.prevout.hash:064x}", "vout": txin.prevout.n} for txin in tx.vin])
        return rawtx, tx.rehash(), self.create_isdlock(rawtx)

    def taken(self, node, peer, rawtx, txid, lock):
        node.sendrawtransaction(rawtx)
        peer.send_and_ping(lock)
        self.wait_until(lambda: node.getrawtransaction(txid, True)['instantlock'])

    def chainlocked_block(self):
        others = [n for n in self.nodes if n is not self.nodes[1]]
        tip = self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(others))[0]
        for n in others:
            self.wait_for_chainlocked_block(n, tip)
        return tip, self.nodes[0].getbestchainlock()['hex']

    def refused(self, node, peer, rawtx, txid, lock):
        with node.assert_debug_log([f"txid={txid}", "quorum retired"], unexpected_msgs=["Misbehaving"], timeout=20):
            node.sendrawtransaction(rawtx)
            peer.send_and_ping(lock)
        assert not node.getrawtransaction(txid, True)['instantlock']

    def run_test(self):
        node = self.nodes[0]
        late = self.nodes[1]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_cycle_quorum()
        self.generate(node, 1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        assert softfork_active(node, 'pqai')

        connected_raw, connected_txid, connected_lock = self.unsent_lock(node)
        window_raw, window_txid, window_lock = self.unsent_lock(node)
        header_raw, header_txid, header_lock = self.unsent_lock(node)
        restart_raw, restart_txid, restart_lock = self.unsent_lock(node)
        catchup_raw, catchup_txid, catchup_lock = self.unsent_lock(node)
        kept_raw, kept_txid, kept_lock = self.unsent_lock(node)
        with node.assert_debug_log([f"ProcessInstantSendLock -- txid={kept_txid}"], timeout=10):
            node.add_p2p_connection(P2PInterface()).send_and_ping(kept_lock)
        node.disconnect_p2ps()
        self.mine_cycle_quorum()
        self.generate(node, 1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        probe_raw, probe_txid, probe_lock = self.unsent_lock(node)

        # No ChainLock is signed while the last replacement cycle is mined, so none covers its commitments
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 1)
        self.wait_for_sporks_same()
        self.mine_cycle_quorum()
        self.sync_blocks()
        replaced = node.getbestblockhash()
        commitment_height = max(node.getblockheader(node.quorum('info', 103, h)['minedBlock'])['height']
                                for h in node.quorum('list')['llmq_test_dip0024'])
        # Node 1 misses the ChainLocks that follow
        self.isolate_node(1)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_until(lambda: all(n.spork('show') == node.spork('show') for n in self.nodes[2:]))
        self.bump_mocktime(10 * 60 + 1)
        # Blocks mined one ChainLock at a time, so that the tip's coinbase carries a ChainLock of its parent
        first, first_clsig = self.chainlocked_block()
        later = [self.chainlocked_block()[0] for _ in range(2)]

        def blocks_between(low, high):
            low_height, high_height = (node.getblockheader(h)['height'] for h in (low, high))
            return [node.getblockhash(h) for h in range(low_height + 1, high_height + 1)]

        self.log.info("A ChainLock whose block header is known but whose block is not connected raises the floor")
        assert_equal(late.getbestblockhash(), replaced)
        assert late.getbestchainlock()['height'] < commitment_height
        late.setnetworkactive(True)
        peer = late.add_p2p_connection(ClsigPeer())
        peer.send_and_ping(msg_headers([from_hex(CBlockHeader(), node.getblockheader(h, False))
                                        for h in blocks_between(replaced, first)]))
        clsig = msg_clsig()
        clsig.deserialize(BytesIO(bytes.fromhex(first_clsig)))
        peer.send_clsig(clsig)
        self.wait_until(lambda: late.getbestchainlock()['blockhash'] == first)
        assert_equal(late.getbestchainlock()['known_block'], True)
        assert_equal(late.getbestblockhash(), replaced)
        self.refused(late, peer, header_raw, header_txid, header_lock)

        self.log.info("A node catching up raises the floor from the coinbases of the blocks it connects")
        late.disconnect_p2ps()
        self.restart_node(1, extra_args=self.extra_args[1] + ["-connect=0"])
        # The ChainLock handler does not take coinbase ChainLocks before the masternode sync has the blockchain
        assert not late.mnsync('status')['IsBlockchainSynced']
        assert_equal(late.getbestblockhash(), replaced)
        peer = late.add_p2p_connection(P2PInterface())
        self.taken(late, peer, probe_raw, probe_txid, probe_lock)
        for block in blocks_between(replaced, later[-1]):
            late.submitblock(node.getblock(block, 0))
        assert_equal(late.getbestblockhash(), later[-1])
        assert not late.mnsync('status')['IsBlockchainSynced']
        self.refused(late, peer, catchup_raw, catchup_txid, catchup_lock)
        late.disconnect_p2ps()
        self.restart_node(1)

        self.isolate_node(0)
        node.disconnect_p2ps()
        node.setnetworkactive(True)
        peer = node.add_p2p_connection(ClsigPeer())

        self.log.info("With its ChainLocked block connected, a node refuses a lock of a retired quorum")
        self.refused(node, peer, connected_raw, connected_txid, connected_lock)

        self.log.info("A lock verified while it waited for its transaction keeps binding")
        node.sendrawtransaction(kept_raw)
        self.wait_until(lambda: node.getrawtransaction(kept_txid, True)['instantlock'])

        self.log.info("A newer ChainLock whose block the node has not received does not switch the rule off")
        tip = self.generate(self.nodes[2], 1, sync_fun=self.no_op)[0]
        for n in self.nodes[2:]:
            self.wait_for_chainlocked_block(n, tip)
        clsig = msg_clsig()
        clsig.deserialize(BytesIO(bytes.fromhex(self.nodes[2].getbestchainlock()['hex'])))
        peer.send_clsig(clsig)
        self.wait_until(lambda: node.getbestchainlock()['blockhash'] == tip)
        assert_equal(node.getbestchainlock()['known_block'], False)
        self.refused(node, peer, window_raw, window_txid, window_lock)

        self.log.info("A node that holds the same ChainLock and its block gives the same answer")
        other = self.nodes[2].add_p2p_connection(P2PInterface())
        with self.nodes[2].assert_debug_log([f"txid={window_txid}", "quorum retired"], timeout=20):
            other.send_and_ping(window_lock)
        self.nodes[2].disconnect_p2ps()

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

        self.test_signed_again_while_away()

    def test_signed_again_while_away(self):
        node = self.nodes[0]
        late = self.nodes[1]
        online = [n for n in self.nodes if n is not late]
        self.log.info("A node that starts after its lock was signed again refuses the retired lock and takes the newer one")
        # Mine what the scenarios above left in node 0's mempool. Masternodes ChainLock a block whose transactions
        # they did not see locked once those are ten minutes old to them.
        for _ in range(2):
            self.bump_mocktime(601)
            self.generate(node, 1, sync_fun=self.sync_blocks)
        self.bump_mocktime(601)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.isolate_node(1)
        raw = self.create_raw_tx(node, node, 1, 1, 100)['hex']
        txid = node.sendrawtransaction(raw)
        node.prioritisetransaction(txid, -COIN)
        self.wait_for_instantlock(txid, nodes=online)
        retired = node.getislocks([txid])[0]
        held = retired
        for _ in range(2):
            self.mine_cycle_quorum()
            self.wait_until(lambda: all(n.getislocks([txid])[0]['cycleHash'] != held['cycleHash'] for n in online))
            held = node.getislocks([txid])[0]
            tip = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(online))[0]
            for n in online:
                self.wait_for_chainlocked_block(n, tip)
        assert txid not in late.getrawmempool()
        assert txid in node.getrawmempool()
        self.reconnect_isolated_node(1, 0)
        self.sync_blocks()
        # A ChainLock reaches the node with the next block
        self.wait_for_chainlocked_block_all_nodes(self.generate(node, 1, sync_fun=self.sync_blocks)[0])
        late.disconnect_p2ps()
        peer = late.add_p2p_connection(P2PInterface())
        self.refused(late, peer, raw, txid, from_hex(msg_isdlock(), retired['hex']))
        peer.send_and_ping(from_hex(msg_isdlock(), held['hex']))
        self.wait_until(lambda: late.getrawtransaction(txid, True)['instantlock'])
        assert_equal(late.getislocks([txid])[0]['hex'], held['hex'])


if __name__ == '__main__':
    RetiredQuorumISLockTest().main()
