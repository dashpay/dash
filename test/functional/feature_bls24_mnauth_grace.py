#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The mnauth grace of a key on BLS24-509: once pqai2 is active every operator registers one in one block, half the
masternodes restart with theirs and half stay on their key of BLS12-381. Until the grace ends every masternode stays
verified to every other, ChainLocks go on and a payment is locked; from then on a masternode without the secret of
its key is not taken for the masternode."""

from test_framework.pqmn import pqai_args, NoClockJumpInFlight, mnauth_required_height
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, p2p_port

DKG_INTERVAL = 24
PQAI_HEIGHT = 150
ACTIVATION_HEIGHT = 7 * DKG_INTERVAL
MNAUTH_GRACE = 48  # regtest's


class Bls24MnauthGraceTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(5, 4, [[pqai_args(PQAI_HEIGHT), f"-testactivationheight=pqai2@{ACTIVATION_HEIGHT}"]] * 5)
        # ChainLocks by two of the four; InstantSend by three of the four of each rotating quorum
        self.set_dash_llmq_test_params(4, 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    @staticmethod
    def verified_at(node):
        """The masternodes that a node knows as such"""
        return {p.get("verified_proregtx_hash") for p in node.getpeerinfo()} - {None}

    def verified_by(self, mn):
        return self.verified_at(mn.get_node(self))

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        while node.getblockcount() < ACTIVATION_HEIGHT:
            self.bump_mocktime(1)
            self.generate(node, 1)
        assert node.getdeploymentinfo()["deployments"]["pqai2"]["active"]

        self.log.info("Rotating quorums, ChainLocks and a locked payment before any key on BLS24-509")
        self.mine_cycle_quorum()
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.wait_for_chainlocked_block_all_nodes(self.generate(node, 1)[0])
        self.wait_for_instantlock(node.sendtoaddress(node.getnewaddress(), 1))
        everyone = {mn.proTxHash for mn in self.mninfo}
        self.wait_until(lambda: self.verified_at(node) == everyone)

        self.log.info("Every operator registers a key on BLS24-509 in one block, and no masternode is dropped for it")
        fees = [node.getnewaddress() for _ in self.mninfo]
        node.sendmany("", {fee: 1 for fee in fees})
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        keys = {mn.proTxHash: self.register_bls24_key(node, mn, fee)[0] for mn, fee in zip(self.mninfo, fees)}
        self.sync_mempools()
        self.bump_mocktime(10 * 60 + 1)
        with node.assert_debug_log([], unexpected_msgs=["due to key changed/removed"]):
            self.generate(node, 1)
        registered_at = node.getblockcount()
        for mn in self.mninfo:
            assert_equal(self.bls24_operator_key(node, mn.proTxHash), keys[mn.proTxHash]["public"])
        assert_equal(self.verified_at(node), everyone)

        self.log.info("Half the masternodes restart with their keys; the other half authenticates by its key of BLS12-381")
        keyed, bls12_alone = self.mninfo[:2], self.mninfo[2:]
        for mn in keyed:
            self.restart_node(mn.nodeIdx, extra_args=self._masternode_start_args(mn, [f"-masternodebls24privkey={keys[mn.proTxHash]['secret']}"]))
            force_finish_mnsync(mn.get_node(self))
            self.connect_nodes(mn.nodeIdx, 0)
        reconnected = bls12_alone[0]
        with reconnected.get_node(self).assert_debug_log(["Sending MNAUTH by the key of BLS12-381 alone"]):
            self.disconnect_nodes(reconnected.nodeIdx, 0)
            self.connect_nodes(reconnected.nodeIdx, 0)

        def meshed():
            for i, a in enumerate(self.mninfo):
                for b in self.mninfo[i + 1:]:
                    self.nodes[a.nodeIdx].addnode(f"127.0.0.1:{p2p_port(b.nodeIdx)}", "onetry")
            return all(self.verified_by(mn) == everyone - {mn.proTxHash} for mn in self.mninfo)
        self.wait_until(meshed, timeout=60, sleep=1)
        self.wait_until(lambda: reconnected.proTxHash in self.verified_at(node))
        # The registrations are not locked: a block is signed once they are ten minutes old, which the restarted nodes
        # count from the block's time
        self.bump_mocktime(10 * 60 + 1)
        self.wait_for_chainlocked_block_all_nodes(self.generate(node, 1)[0], timeout=30)

        self.log.info("A payment is locked inside the grace")
        self.wait_for_instantlock(node.sendtoaddress(node.getnewaddress(), 1), timeout=30)
        assert node.getblockcount() < mnauth_required_height(registered_at, MNAUTH_GRACE)

        self.log.info("From the end of the grace a masternode is known by its key on BLS24-509 alone")
        while node.getblockcount() < mnauth_required_height(registered_at, MNAUTH_GRACE):
            self.bump_mocktime(1)
            self.generate(node, 1)

        def known_to_controller():
            node.mockscheduler(5)
            return self.verified_at(node)
        self.wait_until(lambda: not known_to_controller() & {mn.proTxHash for mn in bls12_alone})
        assert {mn.proTxHash for mn in keyed} <= known_to_controller()
        with reconnected.get_node(self).assert_debug_log(["not sending MNAUTH: the entry's operator key is not this node's"]):
            self.disconnect_nodes(reconnected.nodeIdx, 0)
            self.connect_nodes(reconnected.nodeIdx, 0)
        assert reconnected.proTxHash not in known_to_controller()


if __name__ == '__main__':
    Bls24MnauthGraceTest().main()
