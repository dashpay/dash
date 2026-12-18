#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The deadline for lattice keys with a third of the masternodes unregistered.

A masternode without every key is banned at the deadline. If that were all, the ban would take
signers out of quorums that are still signing, and a share of unregistered masternodes that the
network can otherwise live with would stop ChainLocks, InstantSend and Platform's quorums at one
height. So the deadline is two heights: from the selection height, one life of the longest-lived
quorum earlier, such a masternode is no longer selected for new quorums, and when the ban comes
the quorums formed since then have it as no member."""

import random

from test_framework.pqmn import PqKey, ROLE_OPERATOR, ROLE_OWNER, ROLE_VOTING, NoClockJumpInFlight, pqai_args, reconnect_all
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync

QUORUM_LIFE = 144  # of regtest: the rotated type, 24 blocks a cycle, four cycles in use and two to spare
CYCLE = 24
WORK_DIFF_DEPTH = 8
QUORUM_TYPES = {"llmq_test": 100, "llmq_test_instantsend": 104, "llmq_test_platform": 106}


class PqmnDeadlineTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(3, 2, [["-llmqtestinstantsenddip0024=llmq_test_instantsend"]] * 3, evo_count=4)
        self.mn_rr_height = 320

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, count=1):
        self.bump_mocktime(1)
        self.generate(self.nodes[0], count)

    def mine_to(self, height):
        while self.nodes[0].getblockcount() < height:
            self.mine(min(10, height - self.nodes[0].getblockcount()))

    def services_work(self, when):
        """A ChainLock on the tip, an InstantSend lock, and a signature of Platform's quorum type"""
        node = self.nodes[0]
        self.log.info(f"   {when} (height {node.getblockcount()}): ChainLock, InstantSend lock, Platform signature")
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        self.mine()
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=60)
        request_id, message = (f"{random.getrandbits(256):064x}" for _ in range(2))
        signers = [mn.get_node(self) for mn in self.registered if mn.evo]
        for signer in signers:
            signer.quorum("sign", 106, request_id, message)
        # the signature exists when a member has recovered it; how fast it reaches the others is not the point
        self.wait_until(lambda: any(s.quorum("hasrecsig", 106, request_id, message) for s in signers), timeout=60)

    def unregistered_members(self):
        """Per quorum type, how many seats of the quorums that sign an unregistered masternode has"""
        node = self.nodes[0]
        unregistered = {mn.proTxHash for mn in self.unregistered}
        active = node.quorum("list")
        return {name: sum(member["proTxHash"] in unregistered
                          for quorum_hash in active[name] for member in node.quorum("info", llmq_type, quorum_hash)["members"])
                for name, llmq_type in QUORUM_TYPES.items()}

    def mine_quorums(self, **kwargs):
        """A DKG cycle in which every type has its session. Returns the new quorums by type."""
        before = {name: set(self.nodes[0].quorum("list")[name]) for name in QUORUM_TYPES}
        self.mine_quorum(llmq_type_name="llmq_test", llmq_type=100, **kwargs)
        self.mine(8)
        new = {name: set(self.nodes[0].quorum("list")[name]) - before[name] for name in QUORUM_TYPES}
        for name, llmq_type in QUORUM_TYPES.items():
            if not new[name]:
                # its session fell behind the one the blocks were paced for: a cycle of its own
                self.mine_quorum(llmq_type_name=name, llmq_type=llmq_type, **kwargs)
                self.mine(8)
                new[name] = set(self.nodes[0].quorum("list")[name]) - before[name]
            assert new[name], f"no new {name} quorum"
        return new

    def run_test(self):
        node = self.nodes[0]
        for spork in ("SPORK_17_QUORUM_DKG_ENABLED", "SPORK_19_CHAINLOCKS_ENABLED", "SPORK_2_INSTANTSEND_ENABLED"):
            node.sporkupdate(spork, 0)
        self.wait_for_sporks_same()
        for _ in range(self.evo_count):
            evo = self.dynamically_add_masternode(evo=True)
            self.generate(node, 8)
            self.dynamically_evo_update_service(evo)
        regular, evos = [mn for mn in self.mninfo if not mn.evo], [mn for mn in self.mninfo if mn.evo]
        assert_equal((len(regular), len(evos)), (2, 4))
        self.unregistered = [regular[1], evos[3]]
        self.registered = [mn for mn in self.mninfo if mn not in self.unregistered]

        self.log.info("Six masternodes, four of them of Platform. The network gets the lattice key rules; four masternodes will register, two will not")
        fees = [node.getnewaddress() for _ in self.registered]
        node.sendmany("", {address: 1 for address in fees})
        self.mine()
        for mn in self.registered:
            mn.pq_keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        # Regtest's deadline is 1,000 blocks after pqai's activation, and the selection height one
        # quorum life before it. A quorum's members are selected from the list of the block
        # WORK_DIFF_DEPTH below the first block of its cycle: with the activation on a multiple of
        # 120 (pqai's window of 10 here, and the cycle of 24) the selection height is such a block,
        # so that the cycle that begins eight blocks later is the first without them.
        activation = node.getblockcount() + 30
        activation += -activation % 120
        deadline = activation + 1000
        selection = deadline - QUORUM_LIFE
        assert_equal(selection % CYCLE, CYCLE - WORK_DIFF_DEPTH)
        heights = [pqai_args(activation)]
        for i in range(len(self.nodes)):
            args = self.extra_args[0] + heights
            mn = next((mn for mn in self.mninfo if mn.nodeIdx == i), None)
            if mn is not None:
                args = [f"-masternodeblsprivkey={mn.keyOperator}"] + args
                if mn in self.registered:
                    args.append(f"-masternodepqkey={mn.pq_keys['operator'].seed}")
            self.restart_node(i, extra_args=args)
            force_finish_mnsync(self.nodes[i])
        for i in range(1, len(self.nodes)):
            for j in range(i):
                self.connect_nodes(i, j)
        self.bump_mocktime(1)
        self.sync_blocks()

        self.mine_to(activation)
        assert_equal(node.protx("pq_status")["selectionHeight"], selection)
        for mn, fee in zip(self.registered, fees):
            node.protx("pq_register", mn.proTxHash, {role: key.seed for role, key in mn.pq_keys.items()}, "", fee)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        status = node.protx("pq_status")
        counts = ("total", "fullSet", "valid", "validEvo", "validFullSet", "validFullSetRegular", "validFullSetEvo")
        assert_equal(tuple(status[c] for c in counts), (6, 4, 6, 4, 4, 1, 3))
        reconnect_all(self)

        self.log.info("Before the selection height quorums are formed from all six")
        self.mine_quorums()
        self.mine_quorums()
        assert node.getblockcount() < selection
        assert sum(self.unregistered_members().values()) > 0
        self.services_work("before the selection height")

        self.log.info("From the selection height the two without keys are valid masternodes that no new quorum takes")
        self.mine_to(selection)
        for mn in self.unregistered:
            state = node.protx("info", mn.proTxHash)["state"]
            assert_equal((state["PoSeBanHeight"], state["pq"]["quorumExcluded"] if "pq" in state else None), (-1, True))
        self.services_work("at the selection height")
        # Every masternode is online, so the blocks are paced for the sessions of all three
        # types (mine_quorum waits for one type only when it is told that some are offline)
        after_selection = dict(mninfos_valid=self.registered, mninfos_online=self.mninfo, expected_members=3,
                               expected_contributions=3, expected_commitments=3, expected_connections=2)
        unregistered = {mn.proTxHash for mn in self.unregistered}
        while sum(self.unregistered_members().values()) > 0:
            assert node.getblockcount() + 60 < deadline
            for name, quorum_hashes in self.mine_quorums(**after_selection).items():
                for quorum_hash in quorum_hashes:
                    members = {member["proTxHash"] for member in node.quorum("info", QUORUM_TYPES[name], quorum_hash)["members"]}
                    assert not members & unregistered, f"a {name} quorum formed after the selection height has an unregistered member"
        self.log.info(f"   at height {node.getblockcount()} no quorum that signs has one of them as a member; the deadline is {deadline}")
        self.services_work("between the two heights")

        self.log.info("At the deadline they are banned, and nothing that signs loses a signer")
        self.mine_to(deadline - 2)
        self.services_work("the block before the deadline")
        assert_equal(node.getblockcount(), deadline - 1)
        self.services_work("the deadline block")
        assert_equal(node.getblockcount(), deadline)
        for mn in self.mninfo:
            assert_equal(node.protx("info", mn.proTxHash)["state"]["PoSeBanHeight"], deadline if mn in self.unregistered else -1)
        status = node.protx("pq_status")
        assert_equal(tuple(status[c] for c in counts), (6, 4, 4, 3, 4, 1, 3))
        self.services_work("the block after the deadline")
        self.mine_quorums(**after_selection)
        assert_equal(self.unregistered_members(), {name: 0 for name in QUORUM_TYPES})
        self.services_work("a DKG cycle after the deadline")


if __name__ == '__main__':
    PqmnDeadlineTest().main()
