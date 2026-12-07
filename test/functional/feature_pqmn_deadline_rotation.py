#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The two heights of the deadline for lattice keys, for a quorum type with rotation.

A rotated quorum is four quarters, selected in four consecutive cycles. A node builds the new
quarter of a cycle from the masternode list and reads the three older ones back from the
snapshots their cycles left. A masternode without its lattice keys is not selected from the
selection height on, and whatever leaves it out must leave it out the same way where a quarter is
built and where it is read back: here, with a third of the masternodes unregistered and so
few with keys that the rotation has to take members again, every quarter that is built is
found again, unchanged, in the three cycles after it, before the selection height, between the
two heights and after the deadline, and a node that starts again computes the same members.
(The last check and the layout of six masternodes with four registered are those of the round 2
reviewer's run, rv5a2_deadline_rotation.py, whose results this test asserts.)"""

from test_framework.pqmn import PqKey, ROLE_OPERATOR, ROLE_OWNER, ROLE_VOTING, NoClockJumpInFlight, pqai_args, reconnect_all
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync

QUORUM_LIFE = 144  # of regtest: this type, 24 blocks a cycle, four cycles in use and two more
LLMQ_TYPE = 103  # llmq_test_dip0024, which signs InstantSend locks on regtest
CYCLE = 24
WORK_DIFF_DEPTH = 8


class PqmnDeadlineRotationTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(7, 6, extra_args=[["-vbparams=testdummy:999999999999:999999999999"]] * 7)
        self.allow_pqai = True
        self.set_dash_llmq_test_params(4, 4)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine_to(self, height):
        while self.nodes[0].getblockcount() < height:
            self.bump_mocktime(1)
            self.generate(self.nodes[0], min(10, height - self.nodes[0].getblockcount()))

    def next_cycle(self):
        """The height at which the cycle begins that mine_cycle_quorum would mine now"""
        height = self.nodes[0].getblockcount()
        return height + CYCLE - height % CYCLE

    def cycle(self):
        """Mines a cycle. Records the two quorums' members, oldest quarter first, and holds them
        against the cycle before: three of the four quarters are the same, one place further."""
        node = self.nodes[0]
        quorums = [[member["proTxHash"] for member in info["members"]] for info in self.mine_cycle_quorum()]
        self.cycle_height = node.getblockcount() - node.getblockcount() % CYCLE
        if self.history and self.history[-1][0] == self.cycle_height - CYCLE:
            for index, members in enumerate(quorums):
                assert_equal(members[:3], self.history[-1][1][index][1:])
        self.history.append((self.cycle_height, quorums))
        self.log.info(f"   cycle at {self.cycle_height}: new quarters {[members[3][:8] for members in quorums]}, "
                      f"seats of unregistered masternodes {self.unregistered_seats()}")
        return quorums

    def unregistered_seats(self):
        return sum(member in self.unregistered for members in self.history[-1][1] for member in members)

    def lock_works(self):
        node = self.nodes[0]
        self.wait_for_instantlock(node.sendtoaddress(node.getnewaddress(), 1))

    def run_test(self):
        node = self.nodes[0]
        self.history = []
        for spork in ("SPORK_17_QUORUM_DKG_ENABLED", "SPORK_2_INSTANTSEND_ENABLED"):
            node.sporkupdate(spork, 0)
        self.wait_for_sporks_same()
        # The four that register are as many as a quorum has members: from the selection height
        # the rotation finds no masternode that sat in none of the last three quarters, and
        # takes from those that did. The two without keys are among those for three cycles.
        registered = self.mninfo[:4]
        self.unregistered = {mn.proTxHash for mn in self.mninfo[4:]}

        self.log.info("Six masternodes; the network gets the lattice key rules; four will register, two will not")
        fees = [node.getnewaddress() for _ in registered]
        node.sendmany("", {address: 1 for address in fees})
        self.bump_mocktime(1)
        self.generate(node, 1)
        for mn in registered:
            mn.pq_keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        # Regtest's deadline is 1,000 blocks after pqai's activation, and the selection height one
        # quorum life before it. A cycle's new quarter is selected from the list of the block
        # WORK_DIFF_DEPTH below its first block: with the activation on a multiple of 120 (pqai's
        # window of 10 here, and the cycle of 24) the selection height is such a block, its list is
        # the first with the flag, and the cycle that begins eight blocks later is the first that
        # selects without them.
        activation = node.getblockcount() + 30
        activation += -activation % 120
        deadline = activation + 1000
        selection = deadline - QUORUM_LIFE
        assert_equal(selection % CYCLE, CYCLE - WORK_DIFF_DEPTH)
        heights = [pqai_args(activation)]
        node_args = []
        for i in range(len(self.nodes)):
            args = self.extra_args[i] + heights
            mn = next((mn for mn in self.mninfo if mn.nodeIdx == i), None)
            if mn is not None:
                args = [f"-masternodeblsprivkey={mn.keyOperator}"] + args
                if mn in registered:
                    args.append(f"-masternodepqkey={mn.pq_keys['operator'].seed}")
            node_args.append(args)
            self.restart_node(i, extra_args=args)
            force_finish_mnsync(self.nodes[i])
        for i in range(1, len(self.nodes)):
            for j in range(i):
                self.connect_nodes(i, j)
        self.bump_mocktime(1)
        self.sync_blocks()
        self.mine_to(activation)
        assert_equal(node.protx("pq_status")["selectionHeight"], selection)
        for mn, fee in zip(registered, fees):
            node.protx("pq_register", mn.proTxHash, {role: key.seed for role, key in mn.pq_keys.items()}, "", "", fee)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        status = node.protx("pq_status")
        assert_equal((status["total"], status["fullSet"]), (6, 4))
        reconnect_all(self)

        self.log.info("Before the selection height: quarters from all six, each found again in the next three cycles")
        while self.next_cycle() < selection:
            self.cycle()
        assert len(self.history) >= 5 and self.unregistered_seats() > 0
        assert any(members[3] in self.unregistered for _, quorums in self.history for members in quorums)
        self.lock_works()

        self.log.info("From the selection height no new quarter has a masternode without keys; the older quarters keep theirs")
        self.mine_to(selection - 1)
        seats = []
        while self.next_cycle() < deadline:
            quorums = self.cycle()
            assert self.cycle_height - WORK_DIFF_DEPTH >= selection
            assert not any(members[3] in self.unregistered for members in quorums)
            seats.append(self.unregistered_seats())
        assert_equal(len(seats), QUORUM_LIFE // CYCLE)
        assert seats == sorted(seats, reverse=True)
        assert_equal(seats[3:], [0] * len(seats[3:]))
        self.lock_works()

        self.log.info("At the deadline the two are banned, and no rotated quorum that signs has one of them")
        self.mine_to(deadline)
        # (the block of the deadline came while the last of those cycles was being mined)
        assert self.history[-1][0] < deadline <= node.getblockcount()
        for _ in range(4):
            self.cycle()
            assert_equal(self.unregistered_seats(), 0)
            for mn in self.mninfo:
                assert_equal(node.protx("info", mn.proTxHash)["state"]["PoSeBanHeight"], deadline if mn.proTxHash in self.unregistered else -1)
        self.lock_works()
        for n in self.nodes[1:3]:
            assert_equal(n.quorum("list")["llmq_test_dip0024"], node.quorum("list")["llmq_test_dip0024"])

        self.log.info("A node that starts again computes the same members of every rotated quorum, from the lists and the snapshots")

        def members():
            return {quorum: [member["proTxHash"] for member in node.quorum("info", LLMQ_TYPE, quorum)["members"]]
                    for quorum in node.quorum("list")["llmq_test_dip0024"]}

        before_restart = members()
        assert len(before_restart) >= 2
        self.restart_node(0, extra_args=node_args[0])
        force_finish_mnsync(node)
        assert_equal(members(), before_restart)


if __name__ == '__main__':
    PqmnDeadlineRotationTest().main()
