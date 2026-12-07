#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The switch to the quorums on BLS24-509 waits for the keys and the quorums, by a rule of the chain.

A block at a decision height decides the switch if, for its parent, enough of the valid masternodes
hold an operator key on BLS24-509 and every role that moves has the quorums it signs with. It names
the switch height in its coinbase and every later block repeats it. Until then every role stays
with BLS12-381 and nothing stalls: with too few keys no quorum on BLS24-509 forms at all, ChainLocks
are those of BLS12-381 and decision heights pass. Once enough masternodes register, the quorums form
and the next decision height decides. A block that names another height than the rule gives is
invalid. A competing branch decides for itself, a restarted node remembers and a new node agrees.

--seats runs one part alone: with one key more than the switch asks for, it is the members that the quorums in
use leave out that decide. With one left out of each of the two quorums the decision height passes, and with one
left out of one of them the next decision height decides.
"""

import struct

from test_framework.messages import CBlock, from_hex
from test_framework.pqmn import pqai_args
from test_framework.test_framework import DashTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import (
    append_config,
    assert_equal,
    assert_greater_than,
    initialize_datadir,
)

DKG_INTERVAL = 24
V24_HEIGHT = 250
ACTIVATION_HEIGHT = 15 * DKG_INTERVAL
PQAI_HEIGHT = 300
SWITCH_DELAY = 5 * DKG_INTERVAL  # the default of regtest
SWITCH_WINDOW = 24

LLMQ_TEST_BLS24 = 110
SCHEME_BLS12_381 = 0
SCHEME_BLS24_509 = 1


class Bls24SwitchTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--seats", action="store_true",
                            help="Run the part on the seats of the quorums in use, with a key more than the switch asks for")

    def set_test_params(self):
        args = [
            f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0",
            # Masternodes register their keys on BLS24-509 as role 4 of their key entries, which pqai brings
            pqai_args(PQAI_HEIGHT),
            f"-testactivationheight=pqai2@{ACTIVATION_HEIGHT}",
            # ChainLocks and EHF signals move, to llmq_test_bls24: the other roles stay
            "-llmqinstantsenddip0024bls24=none",
            "-llmqplatformbls24=none",
        ]
        self.set_dash_test_params(6, 5, [args] * 6)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def switch_info(self, node=None):
        return (node or self.nodes[0]).getdeploymentinfo()["deployments"]["pqai2"]

    def coinbase_payload(self, node, block_hash=None):
        return node.getblock(block_hash or node.getbestblockhash(), 2)["tx"][0]["cbTx"]

    def mine_to(self, height):
        node = self.nodes[0]
        while node.getblockcount() < height:
            self.bump_mocktime(1)
            self.generate(node, min(10, height - node.getblockcount()), sync_fun=self.sync_blocks)

    def register(self, masternodes):
        """The masternodes register a key each, by their operator key of BLS12-381, and are given its secret"""
        node = self.nodes[0]
        addresses = [node.getnewaddress() for _ in masternodes]
        node.sendmany("", {address: 1 for address in addresses})
        self.sync_mempools()
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        for mn, address in zip(masternodes, addresses):
            self.bls24_keys[mn.proTxHash], _ = self.register_bls24_key(node, mn, address)
        self.mine_bls24_key_changes(masternodes)
        for mn in masternodes:
            assert_equal(self.bls24_operator_key(node, mn.proTxHash), self.bls24_keys[mn.proTxHash]["public"])
        for mn in masternodes:
            append_config(mn.get_node(self).datadir_path, [f"masternodebls24privkey={self.bls24_keys[mn.proTxHash]['secret']}"])
            self.stop_node(mn.nodeIdx)
            self.start_masternode(mn)
            self.connect_nodes(mn.nodeIdx, 0)
        self.sync_blocks()
        for mn in masternodes:
            self.wait_until(lambda: mn.get_node(self).masternode("status")["state"] == "READY")

    def with_switch_height(self, block_hash, switch_height):
        """The block with another switch height in its coinbase, which is the last field of the payload"""
        block = from_hex(CBlock(), self.nodes[0].getblock(block_hash, 0))
        payload = block.vtx[0].vExtraPayload
        assert_equal(struct.unpack("<I", payload[-4:])[0], self.coinbase_payload(self.nodes[0], block_hash)["bls24SwitchHeight"])
        block.vtx[0].vExtraPayload = payload[:-4] + struct.pack("<I", switch_height)
        block.vtx[0].rehash()
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        self.bls24_keys = {}
        if not self.options.seats:
            self.test_keys_before_activation()
        self.activate_by_name("pqai2", expected_activation_height=ACTIVATION_HEIGHT)

        if self.options.seats:
            self.test_seats()
            return
        self.test_too_few_keys()
        self.test_decision()
        self.test_wrong_switch_heights()
        self.test_switch()
        self.test_restart_and_fresh_node()
        self.test_competing_branch()

    def test_keys_before_activation(self):
        """Under pqai, before pqai2: the masternodes register keys, and an owner's first lattice key, signed with
        its key of secp256k1, can still leave its masternode's key out"""
        node = self.nodes[0]
        self.mine_to(PQAI_HEIGHT)
        self.register(self.mninfo[:3])
        mn = self.mninfo[2]
        self.owner_fees = [node.getnewaddress() for _ in range(2)]
        node.sendmany("", {address: 1 for address in self.owner_fees})
        self.sync_mempools()
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        self.owner_seed = node.protx("pq_keygen", "owner", "")["seed"]
        bootstrap = node.protx("pq_register", mn.proTxHash, {"owner": self.owner_seed}, "", "", self.owner_fees[0])
        assert any("removes the operator's key on BLS24-509" in warning for warning in bootstrap["warnings"])
        self.mine_bls24_key_changes([mn])
        assert self.bls24_operator_key(node, mn.proTxHash) is None
        assert_greater_than(ACTIVATION_HEIGHT - 2, node.getblockcount())

    def test_too_few_keys(self):
        node = self.nodes[0]
        self.log.info("The owner's first lattice key cleared the key the operator registered: it does not count")
        mn = self.mninfo[2]
        status = self.switch_info()["bls24_switch"]
        assert_equal(status["next_decision_height"], ACTIVATION_HEIGHT + SWITCH_DELAY)
        assert_equal((status["masternodes_valid"], status["masternodes_registered"], status["masternodes_required"]), (5, 2, 4))
        assert_equal(status["ready"], False)

        self.log.info("Three of five masternodes hold a key: no quorum on BLS24-509 forms, no block decides, nothing stalls")
        # The owner names it again with its lattice key, and the key of the seed: the masternode holds that secret already
        node.protx("pq_register", mn.proTxHash, {"operatorBls24": self.bls24_keys[mn.proTxHash]["seed"]}, "", self.owner_seed,
                   self.owner_fees[1])
        self.mine_bls24_key_changes([mn])
        assert_equal(self.bls24_operator_key(node, mn.proTxHash), self.bls24_keys[mn.proTxHash]["public"])
        assert_equal(self.switch_info()["bls24_switch"]["masternodes_registered"], 3)

        # Past two decision heights and three DKG cycles. Three members would make a quorum of
        # llmq_test_bls24, were its members not held back until the share of the switch has registered.
        self.mine_to(ACTIVATION_HEIGHT + SWITCH_DELAY + SWITCH_WINDOW + 3)
        info = self.switch_info()
        assert "signing_height" not in info
        status = info["bls24_switch"]
        assert_equal(status["next_decision_height"], ACTIVATION_HEIGHT + SWITCH_DELAY + 2 * SWITCH_WINDOW)
        assert_equal(status["quorums"], {"llmq_test_bls24": {"mined": 0, "needed": 2, "members": 0, "members_valid": 0}})
        assert "llmq_test_bls24" not in node.quorum("list") or node.quorum("list")["llmq_test_bls24"] == []
        for height in (ACTIVATION_HEIGHT + SWITCH_DELAY, ACTIVATION_HEIGHT + SWITCH_DELAY + SWITCH_WINDOW):
            assert_equal(self.coinbase_payload(node, node.getblockhash(height))["bls24SwitchHeight"], 0)
        # The quorums of BLS12-381 go on: their DKGs, and ChainLocks by them
        before = len(node.quorum("list")["llmq_test"])
        self.mine_quorum()
        assert_greater_than(len(node.quorum("list", 10)["llmq_test"]), before - 1)
        tip = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        self.wait_for_chainlocked_block_all_nodes(tip)
        assert_equal(node.getbestchainlock()["scheme"], SCHEME_BLS12_381)

    def members_of_next_dkg(self):
        """The masternodes that will be the members of the next quorum on BLS24-509, known eight blocks below its base"""
        node = self.nodes[0]
        ahead = DKG_INTERVAL - node.getblockcount() % DKG_INTERVAL
        if ahead > 8:
            self.mine_to(node.getblockcount() + ahead - 8)
        base = node.getblockcount() + DKG_INTERVAL - node.getblockcount() % DKG_INTERVAL
        predictions = self.get_upcoming_dkg_predictions(self.mninfo[1].get_node(self), LLMQ_TEST_BLS24)
        members = [mn for mn in self.mninfo
                   if any(dkg["quorumHeight"] == base and dkg["known"] and dkg["isMember"] for dkg in predictions[mn.proTxHash])]
        assert len(members) == 3, f"at {node.getblockcount()} for the base {base}: {predictions}"
        return members

    def test_seats(self):
        node = self.nodes[0]
        self.log.info("All five masternodes hold a key, and four are asked for")
        self.generate(node, 1, sync_fun=self.sync_blocks)
        self.register(self.mninfo)
        status = self.switch_info()["bls24_switch"]
        assert_equal((status["masternodes_valid"], status["masternodes_registered"], status["masternodes_required"]), (5, 5, 4))
        self.mine_to(node.getblockcount() - node.getblockcount() % DKG_INTERVAL + DKG_INTERVAL + 1)
        # The restarts of the registration left PoSe scores of the DKGs on BLS12-381 that ran meanwhile: no DKG
        # until they are gone, so that the masternodes left out below are scored for that once and no more
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.mine_to(node.getblockcount() + 3 * DKG_INTERVAL)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_to(node.getblockcount() - node.getblockcount() % DKG_INTERVAL + DKG_INTERVAL + 1)

        def taking_part(status):
            """A key counts for a masternode that takes part: of those with a key, as many as there are valid seats
            among the seats of the quorums in use"""
            seats = sum(quorum["members"] for quorum in status["quorums"].values())
            valid = sum(quorum["members_valid"] for quorum in status["quorums"].values())
            taking = status["masternodes_registered"] if seats == 0 else status["masternodes_registered"] * valid // seats
            assert_equal(status["masternodes_taking_part"], taking)
            assert_equal(status["ready"], taking >= status["masternodes_required"] and
                         all(quorum["mined"] >= quorum["needed"] for quorum in status["quorums"].values()))
            return taking

        # The simulated fault is that of the quorum on BLS12-381 of the round too, which penalises until the
        # switch: a masternode is left out once, and the framework is told which ones carry a score
        left_out = []

        def mine_quorum(leave_one_out):
            absent = None
            if leave_one_out:
                absent = next(mn for mn in self.members_of_next_dkg() if mn not in left_out)
                left_out.append(absent)
                absent.get_node(self).quorum("dkgsimerror", "contribution-omit", 100)
            self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24,
                             expected_contributions=2 if leave_one_out else 3,
                             mninfos_valid=[mn for mn in self.mninfo if mn not in left_out])
            if absent is not None:
                absent.get_node(self).quorum("dkgsimerror", "contribution-omit", 0)
            return self.switch_info()["bls24_switch"]

        def at_decision_height():
            decision_height = self.switch_info()["bls24_switch"]["next_decision_height"]
            self.mine_to(decision_height - 1)
            status = self.switch_info()["bls24_switch"]
            taking_part(status)
            self.mine_to(decision_height)
            assert_equal(self.coinbase_payload(node)["bls24SwitchHeight"] != 0, status["ready"])
            return status["ready"]

        self.log.info("One member left out of each of the two quorums in use: four of six seats, three of five take part")
        mine_quorum(leave_one_out=True)
        status = mine_quorum(leave_one_out=True)
        assert_equal(status["quorums"], {"llmq_test_bls24": {"mined": 2, "needed": 2, "members": 6, "members_valid": 4}})
        assert_equal(taking_part(status), 3)
        assert not at_decision_height()
        assert "signing_height" not in self.switch_info()

        self.log.info("One left out of one of them: five of six seats, four of five take part, and the switch is decided")
        status = mine_quorum(leave_one_out=False)
        assert_equal(status["quorums"], {"llmq_test_bls24": {"mined": 2, "needed": 2, "members": 6, "members_valid": 5}})
        assert_equal(taking_part(status), 4)
        assert at_decision_height()
        switch_height = self.coinbase_payload(node)["bls24SwitchHeight"]
        assert_equal(switch_height, node.getblockcount() + SWITCH_WINDOW)
        self.generate(node, 2, sync_fun=self.sync_blocks)
        for n in self.nodes:
            assert_equal(self.switch_info(n)["signing_height"], switch_height)
        for mn in self.mninfo:
            assert_equal(node.protx("info", mn.proTxHash)["state"]["PoSeBanHeight"], -1)

    def test_decision(self):
        node = self.nodes[0]
        self.log.info("A fourth masternode registers: the quorums form, and a key counts for the switch for a masternode that takes part")
        self.register(self.mninfo[3:4])
        status = self.switch_info()["bls24_switch"]
        assert_equal((status["masternodes_registered"], status["masternodes_taking_part"], status["masternodes_required"]), (4, 4, 4))
        assert_equal(status["ready"], False)
        # The members of a quorum are those of the list eight blocks below its base: past the
        # start of the cycle that is under way, so that the next one sees the fourth key
        self.mine_to(node.getblockcount() - node.getblockcount() % DKG_INTERVAL + DKG_INTERVAL + 1)
        assert_equal(self.switch_info()["bls24_switch"]["quorums"],
                     {"llmq_test_bls24": {"mined": 0, "needed": 2, "members": 0, "members_valid": 0}})
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        assert_equal(self.switch_info()["bls24_switch"]["quorums"],
                     {"llmq_test_bls24": {"mined": 1, "needed": 2, "members": 3, "members_valid": 3}})
        # Its members are drawn from the masternodes whose key on BLS24-509 is role 4 of their key entries
        for member in node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)["members"]:
            assert_equal(self.bls24_operator_key(node, member["proTxHash"]), self.bls24_keys[member["proTxHash"]]["public"])

        # A member of the second quorum sends no contribution: the quorum forms with two valid members of three,
        # which is what a quorum takes. Until the sixth review that was the two quorums the switch asks for, with
        # four keys of the four it asks for, and the next decision height decided.
        absent = self.members_of_next_dkg()[0]
        absent.get_node(self).quorum("dkgsimerror", "contribution-omit", 100)
        self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24, expected_contributions=2,
                         mninfos_valid=[mn for mn in self.mninfo if mn != absent])
        absent.get_node(self).quorum("dkgsimerror", "contribution-omit", 0)
        status = self.switch_info()["bls24_switch"]
        assert_equal(status["quorums"], {"llmq_test_bls24": {"mined": 2, "needed": 2, "members": 6, "members_valid": 5}})
        # Four masternodes have a key and five of six seats are valid: three take part, and four are asked for
        assert_equal((status["masternodes_registered"], status["masternodes_taking_part"], status["masternodes_required"]), (4, 3, 4))
        assert_equal(status["ready"], False)
        undecided = status["next_decision_height"]
        self.mine_to(undecided)
        assert_equal(self.coinbase_payload(node)["bls24SwitchHeight"], 0)
        assert "signing_height" not in self.switch_info()
        # The simulated fault is that of the quorum on BLS12-381 of the round too, which penalises once at most
        assert_equal(node.protx("info", absent.proTxHash)["state"]["PoSeBanHeight"], -1)

        self.log.info("When the quorums in use have every member again, the next decision height decides")
        for count in (1, 2):
            # (Its score from the quorum on BLS12-381 of that round is not checked here: it falls by one a block.)
            self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24,
                             mninfos_valid=[mn for mn in self.mninfo if mn != absent])
            status = self.switch_info()["bls24_switch"]
            assert_equal(status["quorums"], {"llmq_test_bls24": {"mined": 2, "needed": 2, "members": 6, "members_valid": 4 + count}})
            assert_equal(status["ready"], count == 2)
        assert_equal(status["masternodes_taking_part"], 4)
        # No member of the two quorums is the masternode without a key
        outsider = self.mninfo[4].proTxHash
        for quorum_hash in node.quorum("list")["llmq_test_bls24"]:
            assert outsider not in [member["proTxHash"] for member in node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)["members"]]

        self.decision_height = status["next_decision_height"]
        assert_equal(self.decision_height % SWITCH_WINDOW, 0)
        # A block below the decision height decides nothing, whatever holds for it
        self.mine_to(self.decision_height - 1)
        assert_equal(self.coinbase_payload(node)["bls24SwitchHeight"], 0)
        assert "signing_height" not in self.switch_info()
        self.switch_height = self.decide_bls24_switch(node)
        assert_equal(self.switch_height, self.decision_height + SWITCH_WINDOW)
        assert_equal(node.getblockcount(), self.decision_height)
        for n in self.nodes:
            assert_equal(self.switch_info(n)["signing_height"], self.switch_height)
        # Decided, and still every role is with BLS12-381 until that height
        tip = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        assert_equal(self.coinbase_payload(node, tip)["bls24SwitchHeight"], self.switch_height)
        self.wait_for_chainlocked_block_all_nodes(tip)
        assert_equal(node.getbestchainlock()["scheme"], SCHEME_BLS12_381)

    def test_wrong_switch_heights(self):
        node = self.nodes[0]
        self.log.info("A block that names another switch height than the rule gives is invalid")
        cases = [
            # a block that decides nothing names a height
            (self.decision_height - 1, self.decision_height + SWITCH_WINDOW),
            # the block that decides names none, an earlier one, a later one
            (self.decision_height, 0),
            (self.decision_height, self.decision_height + 1),
            (self.decision_height, self.switch_height + SWITCH_WINDOW),
            # a block after it names none, another
            (self.decision_height + 1, 0),
            (self.decision_height + 1, self.switch_height + 1),
        ]
        tip = node.getbestblockhash()
        for i in range(1, len(self.nodes)):
            self.disconnect_nodes(0, i)
        # A ChainLock keeps its chain: let go of them on the node that is rewound
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        for height, wrong in cases:
            block_hash = node.getblockhash(height)
            block = self.with_switch_height(block_hash, wrong)
            node.invalidateblock(block_hash)
            assert_equal(node.getblockcount(), height - 1)
            assert_equal(node.submitblock(block.serialize().hex()), "bad-cbtx-bls24-switch")
            assert_equal(node.getblockcount(), height - 1)
            node.reconsiderblock(block_hash)
            assert_equal(node.getbestblockhash(), tip)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        for i in range(1, len(self.nodes)):
            self.connect_nodes(i, 0)
        self.wait_for_sporks_same()

    def test_switch(self):
        node = self.nodes[0]
        self.log.info("From the block before the switch height ChainLocks are those of the quorums on BLS24-509")
        self.mine_to(self.switch_height - 2)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        assert_equal(node.getbestchainlock()["scheme"], SCHEME_BLS12_381)
        tip = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        self.wait_for_chainlocked_block_all_nodes(tip)
        for n in self.nodes:
            assert_equal(n.getbestchainlock()["scheme"], SCHEME_BLS24_509)
        self.mine_to(self.switch_height + 3)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        assert_equal(self.coinbase_payload(node)["bls24SwitchHeight"], self.switch_height)

    def test_restart_and_fresh_node(self):
        node = self.nodes[0]
        self.log.info("A restarted node remembers the decision, a new node and a reindexed one arrive at it")
        index = self.mninfo[4].nodeIdx
        self.stop_node(index)
        self.start_masternode(self.mninfo[4])
        # Before it hears of any block
        assert_equal(self.switch_info(self.nodes[index])["signing_height"], self.switch_height)
        self.connect_nodes(index, 0)
        self.sync_blocks()

        fresh_index = len(self.nodes)
        datadir = initialize_datadir(self.options.tmpdir, fresh_index, self.chain, self.disable_autoconnect)
        self.append_dip3_config(datadir)
        self.add_dynamically_node(self.extra_args[0])
        self.start_node(fresh_index)
        fresh = self.nodes[fresh_index]
        self.connect_nodes(fresh_index, 0)
        self.sync_blocks([node, fresh])
        assert_equal(self.switch_info(fresh), self.switch_info(node))
        new_tip = self.generate(node, 1, sync_fun=lambda: self.sync_blocks([node, fresh]))[0]
        self.wait_for_chainlocked_block(fresh, new_tip)
        assert_equal(fresh.getbestchainlock()["scheme"], SCHEME_BLS24_509)

        self.restart_node(fresh_index, extra_args=self.extra_args[0] + ["-reindex"])
        self.connect_nodes(fresh_index, 0)
        self.sync_blocks([node, fresh])
        assert_equal(self.switch_info(fresh), self.switch_info(node))
        self.sync_blocks()

        self.log.info("A node that cannot keep or read the record of the decision stops, and does not take the chain for one that has not decided")
        self.stop_node(fresh_index)
        # The record is lost: the coinbase of the tip names a switch that the node knows nothing of
        fresh.assert_start_raises_init_error(
            self.extra_args[0] + ["-bls24testfault=lost"],
            "The record of the switch to BLS24-509 does not match the block chain. You need to rebuild the database using -reindex.",
            match=ErrorMatch.PARTIAL_REGEX)
        # The record is there and cannot be read
        fresh.assert_start_raises_init_error(self.extra_args[0] + ["-bls24testfault=unreadable"],
                                             "Error loading block database", match=ErrorMatch.PARTIAL_REGEX)
        # The record cannot be written: the node stops at the block that decides, which it has
        # not connected, and connects it when its disk takes the record
        fresh.start(self.extra_args[0] + ["-reindex", "-bls24testfault=write"])
        fresh.wait_until_stopped(expected_ret_code=1, expected_stderr=(
            "Error: Failed to write the record of the switch to BLS24-509. Check the disk and its free space.\n"
            "Error: A fatal internal error occurred, see debug.log for details"))
        self.start_node(fresh_index)
        self.wait_until(lambda: fresh.getblockcount() >= self.decision_height)
        assert_equal(self.switch_info(fresh)["signing_height"], self.switch_height)
        self.connect_nodes(fresh_index, 0)
        self.sync_blocks()
        assert_equal(self.switch_info(fresh), self.switch_info(node))

    def test_competing_branch(self):
        node = self.nodes[0]
        self.log.info("A branch on which a masternode gave up its key before the decision height does not switch")
        tip = node.getbestblockhash()
        height = node.getblockcount()
        for i in range(1, len(self.nodes)):
            self.disconnect_nodes(0, i)
        # A ChainLock keeps its chain: let go of them on the node that is rewound
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)

        # Back to three blocks below the decision height: decided on the branch that is left
        branch_point = node.getblockhash(self.decision_height - 2)
        node.invalidateblock(branch_point)
        assert_equal(node.getblockcount(), self.decision_height - 3)
        info = self.switch_info()
        assert "signing_height" not in info
        assert_equal(info["bls24_switch"]["ready"], True)
        # One of the four steps down, with its key of BLS12-381, which signs provider transactions until the
        # switch: three of the four that remain valid
        mn = self.mninfo[3]
        fee_source = node.getnewaddress()
        node.sendtoaddress(fee_source, 1)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1, sync_fun=self.no_op)
        node.protx("revoke", mn.proTxHash, mn.keyOperator, 1, fee_source)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), self.decision_height - 1)
        assert self.bls24_operator_key(node, mn.proTxHash) is None
        status = self.switch_info()["bls24_switch"]
        assert_equal((status["masternodes_valid"], status["masternodes_registered"], status["masternodes_required"]), (4, 3, 4))
        assert_equal(status["ready"], False)
        while node.getblockcount() < self.switch_height + 2:
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.no_op)
        info = self.switch_info()
        assert "signing_height" not in info
        assert_equal(info["bls24_switch"]["next_decision_height"], self.switch_height + SWITCH_WINDOW)
        assert_equal(self.coinbase_payload(node, node.getblockhash(self.decision_height))["bls24SwitchHeight"], 0)
        assert_equal(self.coinbase_payload(node)["bls24SwitchHeight"], 0)

        self.log.info("Back on the branch that decided, the switch is where it was")
        assert_greater_than(height, node.getblockcount())
        node.reconsiderblock(branch_point)
        self.wait_until(lambda: node.getbestblockhash() == tip, timeout=60)
        assert_equal(self.switch_info()["signing_height"], self.switch_height)
        assert_equal(self.coinbase_payload(node)["bls24SwitchHeight"], self.switch_height)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        for i in range(1, len(self.nodes)):
            self.connect_nodes(i, 0)
        self.wait_for_sporks_same()
        self.sync_blocks()


if __name__ == '__main__':
    Bls24SwitchTest().main()
