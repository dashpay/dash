#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend inside the mnauth grace: every operator registers a lattice key in one block, half
the masternodes restart with theirs and half stay on their BLS key alone. Every masternode stays
verified to every other, ChainLocks go on, and a payment is locked by the rotating quorums of
which both halves are members."""

import time

from test_framework.pqmn import pqai_args, PqKey, ROLE_OPERATOR, NoClockJumpInFlight, mnauth_required_height
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, p2p_port

PQMN_HEIGHT = 150
MNAUTH_GRACE = 48  # regtest's


class PqmnIsLockGraceTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(5, 4, [[pqai_args(PQMN_HEIGHT)]] * 5)
        # ChainLocks by two of the four; InstantSend by three of the four of each rotating quorum
        self.set_dash_llmq_test_params(4, 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def verified_by(self, mn):
        """The masternodes that a masternode's node knows as such"""
        return {p.get("verified_proregtx_hash") for p in mn.get_node(self).getpeerinfo()} - {None}

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        while node.getblockcount() < PQMN_HEIGHT:
            self.bump_mocktime(1)
            self.generate(node, 1)

        self.log.info("Rotating quorums, ChainLocks and a locked payment before any lattice key")
        self.mine_cycle_quorum()
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.wait_for_chainlocked_block_all_nodes(self.generate(node, 1)[0])
        self.wait_for_instantlock(node.sendtoaddress(node.getnewaddress(), 1))

        self.log.info("Every operator registers a lattice key in one block")
        fees = [node.getnewaddress() for _ in self.mninfo]
        node.sendmany("", {fee: 1 for fee in fees})
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        keys = {}
        for mn, fee in zip(self.mninfo, fees):
            keys[mn.proTxHash] = PqKey(node, ROLE_OPERATOR)
            node.protx("pq_register_operator", mn.proTxHash, mn.keyOperator, keys[mn.proTxHash].seed, "", fee)
        # (a provider transaction is not locked: for a ChainLock of its block every node has seen it long enough)
        self.sync_mempools()
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        registered_at = node.getblockcount()

        self.log.info("Half the masternodes restart with their keys; the other half stays on its BLS key")
        keyed, bls_only = self.mninfo[:2], self.mninfo[2:]
        for mn in keyed:
            self.restart_node(mn.nodeIdx, extra_args=self._masternode_start_args(mn, [f"-masternodepqkey={keys[mn.proTxHash].seed}"]))
            force_finish_mnsync(mn.get_node(self))
            self.connect_nodes(mn.nodeIdx, 0)
        everyone = {mn.proTxHash for mn in self.mninfo}

        def meshed():
            for i, a in enumerate(self.mninfo):
                for b in self.mninfo[i + 1:]:
                    self.nodes[a.nodeIdx].addnode(f"127.0.0.1:{p2p_port(b.nodeIdx)}", "onetry")
            time.sleep(1)
            return all(self.verified_by(mn) == everyone - {mn.proTxHash} for mn in self.mninfo)
        self.wait_until(meshed, timeout=60, sleep=1)
        assert all(keys[mn.proTxHash].key_id_hex == mn.get_node(self).masternode("status")["pqOperatorKey"]["registeredKeyId"]
                   for mn in self.mninfo)
        assert_equal([mn.get_node(self).masternode("status")["pqOperatorKey"]["missing"] for mn in keyed + bls_only],
                     [False, False, True, True])
        # (a restarted node ages the unlocked provider transactions by block time: they are old enough
        # for its ChainLock signature once a block is ten minutes past them)
        self.bump_mocktime(10 * 60 + 1)
        self.wait_for_chainlocked_block_all_nodes(self.generate(node, 1)[0], timeout=30)

        self.log.info("A payment is locked inside the grace")
        self.wait_for_instantlock(node.sendtoaddress(node.getnewaddress(), 1), timeout=30)
        assert node.getblockcount() < mnauth_required_height(registered_at, MNAUTH_GRACE)


if __name__ == '__main__':
    PqmnIsLockGraceTest().main()
