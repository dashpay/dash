#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a node does with a ChainLock of BLS12-381 for a block that its release gives.

A release made after the switch has a checkpoint above blocks that ChainLocks of BLS12-381 once bound, and a node
that syncs through them years later is where a forger of that curve would send one. The rule: a ChainLock of
BLS12-381 at or below the last checkpoint is left aside. Nobody here can forge: genuine ChainLocks stand in for
forged ones, offered to nodes that are kept apart with a checkpoint (-testcheckpoint) and without one.
"""

from test_framework.authproxy import JSONRPCException
from test_framework.messages import msg_clsig
from test_framework.util import assert_equal, assert_greater_than, force_finish_mnsync

from feature_bls24_quorums import (
    ACTIVATION_HEIGHT,
    Bls24QuorumsTest,
    ChainLockPeer,
    LLMQ_TEST_BLS24,
    LLMQ_TEST_DIP0024_BLS24,
)


class Bls24CheckpointTest(Bls24QuorumsTest):
    def set_test_params(self):
        super().set_test_params()

    def mine_chainlocked(self):
        """A block of the network and its ChainLock"""
        node = self.nodes[0]
        self.bump_mocktime(1)
        block_hash = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(self.connected))[0]
        for n in self.connected:
            self.wait_for_chainlocked_block(n, block_hash, timeout=120)
        best = node.getbestchainlock()
        assert_equal(best["blockhash"], block_hash)
        # Below the switch: a ChainLock of BLS12-381
        assert_equal(len(best["signature"]), 2 * 96)
        return msg_clsig(best["height"], int(best["blockhash"], 16), bytes.fromhex(best["signature"]))

    @staticmethod
    def chainlock_height(n):
        try:
            return n.getbestchainlock()["height"]
        except JSONRPCException:
            return -1

    def restart_with_checkpoint(self, n, height):
        index = self.nodes.index(n)
        self.restart_node(index, self.extra_args[0] + [f"-testcheckpoint={height}:{self.nodes[0].getblockhash(height)}"])
        force_finish_mnsync(n)

    def offer_chainlock(self, n, clsig):
        peer = n.add_p2p_connection(ChainLockPeer())
        force_finish_mnsync(n)
        peer.announce_clsig(clsig)
        peer.sync_with_ping()
        self.bump_mocktime(1)
        peer.sync_with_ping()
        n.disconnect_p2ps()

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.test_before_activation()
        self.activate_by_name("pqai2", expected_activation_height=ACTIVATION_HEIGHT)
        self.test_key_registration()
        self.test_dkg_on_bls24()
        self.test_chainlocks_before_switch()
        self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        self.connected = list(self.nodes)
        self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24", llmq_type=LLMQ_TEST_DIP0024_BLS24)
        # The checkpoint and the block after it
        C = node.getblockcount() + 1

        self.log.info(f"Below block {C}: two nodes are set apart, and blocks {C} and {C + 1} get their ChainLocks of BLS12-381")
        without_rule, below = (self.node_apart() for _ in range(2))
        clsig_at = self.mine_chainlocked()
        assert_equal(node.getblockcount(), C)
        clsig_above = self.mine_chainlocked()

        self.log.info(f"With the checkpoint at {C}: a ChainLock of BLS12-381 at the checkpoint is left aside, one above it is taken")
        self.restart_with_checkpoint(below, C)
        assert_greater_than(C, below.getblockcount())
        with below.assert_debug_log(["CLSIG of BLS12-381 at or below the last checkpoint"]):
            self.offer_chainlock(below, clsig_at)
        assert_equal(self.chainlock_height(below), -1)
        self.offer_chainlock(below, clsig_above)
        self.wait_until(lambda: self.chainlock_height(below) == C + 1)

        self.log.info("Without a checkpoint the ChainLock at that block is taken")
        self.offer_chainlock(without_rule, clsig_at)
        self.wait_until(lambda: self.chainlock_height(without_rule) == C)


if __name__ == '__main__':
    Bls24CheckpointTest().main()
