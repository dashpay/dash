#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Masternodes whose entries name operator lattice keys that their nodes do not have yet.

Every operator registered its key in one block and none restarted its node with
-masternodepqkey. For the mnauth grace after the registration (48 blocks on regtest) peers accept
the BLS key alone and keep those connections however far the clock moves, so that the quorums
keep their connections: ChainLocks go on, the masternodes stay verified members of their quorums
and none is punished in the next DKG. `masternode status` and the log tell an operator what is
missing and from which height it counts."""

from contextlib import ExitStack
import time

from test_framework.pqmn import pqai_args, PqKey, ROLE_OPERATOR, NoClockJumpInFlight, mnauth_required_height
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync

PQMN_HEIGHT = 150
MNAUTH_GRACE = 48  # regtest's
DKG_INTERVAL = 24
DROPPED = "that authenticated without the lattice key its entry names"


class PqmnDkgGraceTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(6, 5, [["-testactivationheight=dip0024@9999", pqai_args(PQMN_HEIGHT), "-debug=net"]] * 6)
        self.set_dash_llmq_test_params(5, 3)
        self.delay_v20_and_mn_rr(height=9999)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_23_QUORUM_POSE", 0)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        while node.getblockcount() < PQMN_HEIGHT:
            self.bump_mocktime(1)
            self.generate(node, 1)
        fees = [node.getnewaddress() for _ in self.mninfo]
        node.sendmany("", {fee: 1 for fee in fees})
        self.bump_mocktime(1)
        self.generate(node, 1)

        self.log.info("A quorum with all five, before anything changes, and ChainLocks")
        self.mine_quorum()
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.wait_for_chainlocked_block_all_nodes(self.generate(node, 1)[0])

        self.log.info("Every operator registers a lattice key in one block, a few blocks before the next DKG, and no node gets its key")
        # (the DKG and what follows end well inside the grace)
        while node.getblockcount() % DKG_INTERVAL != DKG_INTERVAL - 4:
            self.bump_mocktime(1)
            self.generate(node, 1)
        mn = self.mninfo[0]
        key = PqKey(node, ROLE_OPERATOR)
        registration = node.protx("pq_register_operator", mn.proTxHash, mn.keyOperator, key.seed, fees[0])
        for other, fee in zip(self.mninfo[1:], fees[1:]):
            node.protx("pq_register_operator", other.proTxHash, other.keyOperator, PqKey(node, ROLE_OPERATOR).seed, fee)
        self.bump_mocktime(1)
        registered_in = node.getblock(self.generate(node, 1)[0])["tx"]
        assert registration in registered_in and len(registered_in) == 1 + len(self.mninfo)
        registered_at = node.getblockcount()
        dropped_logs = ExitStack()
        for n in self.nodes:
            dropped_logs.enter_context(n.assert_debug_log([], unexpected_msgs=[DROPPED]))
        before = node.protx("info", mn.proTxHash)["state"]["PoSePenalty"]
        # its node restarts (any restart, or any new quorum connection, has the same effect)
        self.restart_node(mn.nodeIdx, extra_args=self._masternode_start_args(mn))
        force_finish_mnsync(self.nodes[mn.nodeIdx])
        # (its quorum connections are opened from both sides as well: whichever comes first stays)
        others = [m for m in self.mninfo if m is not mn]
        for other in others:
            self.connect_nodes(mn.nodeIdx, other.nodeIdx, wait_for_connect=False)
        self.connect_nodes(mn.nodeIdx, 0)
        self.wait_until(lambda: all(any(f"(testnode{other.nodeIdx})" in p["subver"] for p in self.nodes[mn.nodeIdx].getpeerinfo())
                                    for other in others))

        self.log.info("The clock moves past an hour, and every connection stays, and ChainLocks go on")
        time.sleep(6)  # (the node looks every few seconds)
        for _ in range(2):  # (the scheduler moves an hour at most at a time)
            self.bump_mocktime(1801)
            time.sleep(6)
        self.wait_for_chainlocked_block_all_nodes(self.generate(node, 1)[0])

        self.log.info("The next DKG goes by blocks and time alone, and the masternodes take part as verified members")
        skip = DKG_INTERVAL - (node.getblockcount() % DKG_INTERVAL)
        self.bump_mocktime(skip)
        self.generate(node, skip)
        for _ in range(12):
            time.sleep(4)
            self.bump_mocktime(1)
            self.generate(node, 1)
        for _ in range(10):
            time.sleep(2)
            self.bump_mocktime(1)
            self.generate(node, 1)
            if node.protx("info", mn.proTxHash)["state"]["PoSePenalty"] > before:
                break
        mn_node = self.nodes[mn.nodeIdx]
        assert_equal(sum(open(m.get_node(self).debug_log_path, encoding="utf-8").read().count("DKG message from non-verified peer")
                         for m in others), 0)
        assert_equal(node.protx("info", mn.proTxHash)["state"]["PoSePenalty"], before)
        newest = node.quorum("list", 1)["llmq_test"][0]
        assert_equal([m["valid"] for m in node.quorum("info", 100, newest)["members"]], [True] * 5)
        for m in others:
            assert any(p.get("verified_proregtx_hash") == mn.proTxHash for p in m.get_node(self).getpeerinfo())
        self.wait_for_chainlocked_block_all_nodes(self.generate(node, 1)[0])
        assert node.getblockcount() < mnauth_required_height(registered_at, MNAUTH_GRACE)
        dropped_logs.close()

        self.log.info("The masternode says what is missing and from when it counts")
        status = mn_node.masternode("status")["pqOperatorKey"]
        assert_equal((status["registeredKeyId"], status["missing"], status["requiredFromHeight"]),
                     (key.key_id_hex, True, mnauth_required_height(registered_at, MNAUTH_GRACE)))
        assert status["status"].startswith("MISSING")
        with mn_node.assert_debug_log(["WARNING: operator lattice key MISSING"]):
            self.bump_mocktime(1)
            self.generate(node, 1)


if __name__ == '__main__':
    PqmnDkgGraceTest().main()
