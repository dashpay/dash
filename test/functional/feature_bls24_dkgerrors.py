#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The faults a member of a DKG can simulate, on a quorum type of BLS24-509 whose commitments PoSe-penalise.

One member of the next quorum misbehaves in each of the ways `quorum dkgsimerror` knows, as
feature_llmq_dkgerrors.py has them for BLS12-381. The commitment that is mined leaves the member out where
its fault is one that the others can hold against it, and the penalty of that commitment falls on it alone:
no member that did what the protocol asks is penalised, in any of them.

One curve penalises at a time. Until the switch the DKGs of both curves run side by side, a member that fails
simulates the same fault in each, and the commitment of each leaves it out: the one on BLS12-381 penalises it,
as on a network without the other curve, and the one on BLS24-509 does not, whatever height the network names
for its type. From the switch the quorum types of BLS12-381 run no DKG, and the commitments on BLS24-509
penalise.
"""

from test_framework.pqmn import pqai_args
from test_framework.util import assert_equal, assert_greater_than, initialize_datadir

from feature_bls24_quorums import (
    ACTIVATION_HEIGHT,
    Bls24QuorumsTest,
    DKG_INTERVAL,
    LLMQ_TEST,
    LLMQ_TEST_BLS24,
    LLMQ_TEST_DIP0024_BLS24,
    LLMQ_TEST_PLATFORM_BLS24,
    PQAI_HEIGHT,
    V24_HEIGHT,
)

BLS24_TYPES = {LLMQ_TEST_BLS24, LLMQ_TEST_DIP0024_BLS24, LLMQ_TEST_PLATFORM_BLS24}
# What a commitment adds to the score of a member it leaves out: two thirds of the score that bans
PENALTY = 66


class Bls24DkgErrorsTest(Bls24QuorumsTest):
    def set_test_params(self):
        args = [
            f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0",
            pqai_args(PQAI_HEIGHT),
            f"-testactivationheight=pqai2@{ACTIVATION_HEIGHT}",
            "-llmqplatformbls24=none",
            # A member that sends a message which the others refuse outright (a complaint that names too many) is
            # scored 100 by each of them and disconnected. Every quorum type runs its DKG in the same blocks, so
            # what that member sent for the other types in the same phase arrives or does not by which came
            # first. A whitelist keeps such a connection at the node that accepted it and not at the one that made
            # it, so it does not keep them all: the DKG with that fault is one in which the framework waits for the
            # messages of its own type alone (`own_type_only` in faulty_dkg).
            "-whitelist=noban@127.0.0.1",
        ]
        self.set_dash_test_params(6, 5, [args] * 6)

    def penalty(self, mn, block_hash):
        return self.nodes[0].protx("info", mn.proTxHash, block_hash)["state"]["PoSePenalty"]

    def left_out_by(self, mn, height):
        """How many commitments mined in the block at this height leave the masternode out: on BLS12-381, on BLS24-509"""
        node = self.nodes[0]
        counts = [0, 0]
        for tx in node.getblock(node.getblockhash(height), 2)["tx"]:
            if tx["type"] != 6 or tx["qcTx"]["commitment"]["validMembersCount"] == 0:
                continue
            qc = tx["qcTx"]["commitment"]
            valid = {m["proTxHash"]: m["valid"] for m in node.quorum("info", qc["llmqType"], qc["quorumHash"])["members"]}
            if valid.get(mn.proTxHash) is False:
                counts[qc["llmqType"] in BLS24_TYPES] += 1
        return counts

    def test_fault_before_switch(self):
        """A member that fails one round of the DKGs of both curves is penalised by the commitments of one"""
        node = self.nodes[0]
        predictor = self.mninfo[1].get_node(self)

        def decided():
            return node.getdeploymentinfo()["deployments"]["pqai2"].get("signing_height")
        # A member of the next quorum on BLS24-509 that is in none of the type on BLS12-381 whose DKG runs beside
        # it, and in as few of the others as can be: two commitments of that curve ban by themselves, as on develop
        for _ in range(5):
            members = self.members_of_next_dkg()
            base = node.getblockcount() + DKG_INTERVAL - node.getblockcount() % DKG_INTERVAL
            upcoming = {mn.proTxHash: [dkg for dkg in predictor.quorum("dkginfo", mn.proTxHash)["upcoming_dkgs"]
                                       if dkg["llmqType"] not in BLS24_TYPES and dkg["quorumHeight"] in (base, base + 1)
                                       and dkg.get("isMember", True)]
                        for mn in members}
            in_bls12 = {mn.proTxHash: len(upcoming[mn.proTxHash]) for mn in members}
            beside = [mn for mn in members if not any(dkg["llmqType"] == LLMQ_TEST for dkg in upcoming[mn.proTxHash])]
            if beside:
                faulty = min(beside, key=lambda mn: in_bls12[mn.proTxHash])
                break
            self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        else:
            raise AssertionError("no round in which a member of the quorum on BLS24-509 is in none on BLS12-381 beside it")
        assert decided() is None or base + DKG_INTERVAL <= decided()
        self.log.info(f"Before the switch: a member of {in_bls12[faulty.proTxHash]} quorum(s) on BLS12-381 of the round omits its contribution in every DKG")
        assert_equal(self.penalty(faulty, node.getbestblockhash()), 0)
        faulty.get_node(self).quorum("dkgsimerror", "contribution-omit", 100)
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24, expected_contributions=2,
                                       mninfos_valid=[mn for mn in self.mninfo if mn != faulty])
        faulty.get_node(self).quorum("dkgsimerror", "contribution-omit", 0)
        # Every block of the round is below the switch
        assert decided() is None or node.getblockcount() < decided()
        score, by_bls12, by_bls24 = 0, 0, 0
        for height in range(base, node.getblockcount() + 1):
            on_bls12, on_bls24 = self.left_out_by(faulty, height)
            # The score falls by one with each block; only the commitments on BLS12-381 add to it
            score = max(0, score - 1) + PENALTY * on_bls12
            assert_equal(self.penalty(faulty, node.getblockhash(height)), score)
            by_bls12 += on_bls12
            by_bls24 += on_bls24
        self.log.info(f"Left out by {by_bls12} commitment(s) on BLS12-381 and {by_bls24} on BLS24-509: score {score}")
        valid = {m["proTxHash"]: m["valid"] for m in node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)["members"]}
        assert_equal(valid[faulty.proTxHash], False)
        assert_greater_than(by_bls24, 0)
        assert_greater_than(2, by_bls12)
        assert_equal(node.protx("info", faulty.proTxHash)["state"]["PoSeBanHeight"], -1)

    def members_of_next_dkg(self):
        """The masternodes that will be the members of the next quorum of the type, known eight blocks below its base"""
        node = self.nodes[0]
        ahead = DKG_INTERVAL - node.getblockcount() % DKG_INTERVAL
        if ahead > 8:
            self.bump_mocktime(1)
            self.generate(node, ahead - 8, sync_fun=self.sync_blocks)
        base = node.getblockcount() + DKG_INTERVAL - node.getblockcount() % DKG_INTERVAL
        # The prediction is of the node's own tip: the predicting node has the controller's
        predictor = self.mninfo[1].get_node(self)
        self.wait_until(lambda: predictor.getbestblockhash() == node.getbestblockhash())
        predictions = self.get_upcoming_dkg_predictions(predictor, LLMQ_TEST_BLS24)
        members = [mn for mn in self.mninfo
                   if any(dkg["quorumHeight"] == base and dkg["known"] and dkg["isMember"] for dkg in predictions[mn.proTxHash])]
        # From the selection height of the lattice key deadline (pqai's activation, its delay, less a quorum's life) no
        # masternode of this test, which has no lattice keys, is a member: the test has to end its DKGs before it
        assert len(members) == 3, f"{len(members)} members of the DKG at {base}: past the lattice key deadline's selection height?"
        return members

    def faulty_dkg(self, errors, left_out, own_type_only=None, **expected):
        """A DKG in which one member simulates these errors. Returns after the commitment is mined.

        own_type_only: the fault is one for which the other members end their connections to the faulty one, in
        the middle of the DKGs of the other quorum types that run in the same blocks. The framework waits for
        every message of every type when it is told that all masternodes are there, so it is told of all but one
        that is no member of this DKG, and waits for what the members of this type send and receive. What the
        others refuse they count as nothing received, so the complaint phase lasts until each of them has logged
        this text; from then the faulty member may be cut off from them, and is not waited for."""
        node = self.nodes[0]
        # A penalty falls by one with each block: the DKG starts with none left of the one before
        while any(node.protx("info", mn.proTxHash)["state"]["PoSePenalty"] > 0 for mn in self.mninfo):
            self.bump_mocktime(1)
            self.generate(node, 10, sync_fun=self.sync_blocks)
        members = self.members_of_next_dkg()
        faulty, honest = members[0], members[1:]
        self.honest_of_last_dkg = honest
        self.log.info(f"{' and '.join(errors)}: the member is {'left out' if left_out else 'kept'}")
        for error in errors:
            faulty.get_node(self).quorum("dkgsimerror", error, 100)
        if own_type_only:
            spare = next(mn for mn in self.mninfo if mn not in members)
            expected["mninfos_online"] = [mn for mn in self.mninfo if mn != spare]
            log_sizes = {mn.proTxHash: mn.get_node(self).debug_log_size() for mn in honest}
            framework_wait = self.wait_for_quorum_phase

            def refused(mn):
                with open(mn.get_node(self).debug_log_path, encoding="utf-8", errors="replace") as log:
                    log.seek(log_sizes[mn.proTxHash])
                    return own_type_only in log.read()

            def wait_for_quorum_phase(quorum_hash, phase, expected_member_count, check_received_messages,
                                      check_received_messages_count, mninfos, **kwargs):
                if phase > 3:
                    expected_member_count -= 1
                    mninfos = [mn for mn in mninfos if mn != faulty]
                framework_wait(quorum_hash, phase, expected_member_count, check_received_messages,
                               check_received_messages_count, mninfos, **kwargs)
                if phase == 3:
                    self.wait_until(lambda: all(refused(mn) for mn in honest), timeout=30)
            self.wait_for_quorum_phase = wait_for_quorum_phase
        try:
            quorum_hash = self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24,
                                           mninfos_valid=[mn for mn in self.mninfo if mn != faulty], **expected)
        finally:
            if own_type_only:
                del self.wait_for_quorum_phase
        for error in errors:
            faulty.get_node(self).quorum("dkgsimerror", error, 0)
        self.sync_blocks()
        quorum = node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)
        valid = {m["proTxHash"]: m["valid"] for m in quorum["members"]}
        assert_equal(set(valid), {mn.proTxHash for mn in members})
        assert_equal(valid[faulty.proTxHash], not left_out)
        mined = quorum["minedBlock"]
        before = node.getblockheader(mined)["previousblockhash"]
        for mn in honest:
            assert valid[mn.proTxHash]
            # The score falls by one with each block, and the block of the commitment adds nothing to it
            assert_greater_than(self.penalty(mn, before) + 1, self.penalty(mn, mined))
            assert_equal(node.protx("info", mn.proTxHash, mined)["state"]["PoSeBanHeight"], -1)
        if left_out:
            assert_greater_than(self.penalty(faulty, mined), self.penalty(faulty, before))
            self.penalising_heights.append(node.getblock(mined)["height"])
        else:
            assert_greater_than(self.penalty(faulty, before) + 1, self.penalty(faulty, mined))
        # No masternode that was no member is touched either
        for mn in self.mninfo:
            if mn not in members:
                assert_greater_than(self.penalty(mn, before) + 1, self.penalty(mn, mined))
        return quorum_hash

    def commitment_of(self, quorum_hash):
        node = self.nodes[0]
        mined = node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)["minedBlock"]
        return [tx["qcTx"]["commitment"] for tx in node.getblock(mined, 2)["tx"]
                if tx["type"] == 6 and tx["qcTx"]["commitment"]["llmqType"] == LLMQ_TEST_BLS24 and
                tx["qcTx"]["commitment"]["quorumHash"] == quorum_hash][0]

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.wait_for_sporks_same()
        self.test_before_activation()
        self.activate_by_name("pqai2", expected_activation_height=ACTIVATION_HEIGHT)
        self.test_key_registration()
        # The default of the regtest types: on from the first block, which is from the switch
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["dkg_pose"]["llmq_test_bls24"], 0)
        self.test_dkg_on_bls24()
        self.test_fault_before_switch()
        # To the switch: a cycle of the rotating type beside the quorums of the type that locks the chain
        self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24", llmq_type=LLMQ_TEST_DIP0024_BLS24)

        def switch_height():
            return node.getdeploymentinfo()["deployments"]["pqai2"].get("signing_height")
        while switch_height() is None or node.getblockcount() < switch_height():
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.sync_blocks)

        self.penalising_heights = []
        self.log.info("A quorum that every member takes part in: nobody is left out and nobody is penalised")
        self.faulty_dkg([], left_out=False)
        self.faulty_dkg(["contribution-omit"], left_out=True, expected_contributions=2)
        self.faulty_dkg(["contribution-lie"], left_out=False, expected_contributions=3, expected_complaints=2, expected_justifications=1)
        self.faulty_dkg(["contribution-lie", "contribution-invalid"], left_out=False, expected_contributions=3, expected_complaints=2,
                        expected_justifications=1)
        self.faulty_dkg(["contribution-lie", "justify-omit"], left_out=True, expected_contributions=3, expected_complaints=2)
        self.faulty_dkg(["contribution-lie", "justify-lie"], left_out=True, expected_contributions=3, expected_complaints=2,
                        expected_justifications=1)
        # A member that complains of members whose shares are right. Of one, which is as many as a quorum of three
        # has above its threshold of two: that member reveals the share and stays, and nobody can tell who lied
        self.faulty_dkg(["complain-lie-max"], left_out=False, expected_contributions=3, expected_complaints=1, expected_justifications=1)
        # Of both: more than the quorum has above its threshold. No member takes that complaint, so
        # nobody reveals a share for it and nobody checks one. The liar has thrown away the shares it was dealt
        # and signs no commitment; it is a member all the same
        log_sizes = {mn.proTxHash: mn.get_node(self).debug_log_size() for mn in self.mninfo}
        refusal = "complaint about more members than the quorum has above its threshold, rejecting"
        quorum_hash = self.faulty_dkg(["complain-lie"], left_out=False, own_type_only=refusal, expected_contributions=3,
                                      expected_complaints=0, expected_justifications=0, expected_commitments=2)
        assert_equal(self.commitment_of(quorum_hash)["signersCount"], 2)
        assert_equal(self.commitment_of(quorum_hash)["validMembersCount"], 3)
        for mn in self.honest_of_last_dkg:
            with open(mn.get_node(self).debug_log_path, encoding="utf-8", errors="replace") as log:
                log.seek(log_sizes[mn.proTxHash])
                text = log.read()
            assert refusal in text
            assert "justified for" not in text
            # The peer it came from is scored for it, and disconnected where this member made the connection
            assert "banning node due to failed preverification" in text
        self.faulty_dkg(["commit-omit"], left_out=False, expected_contributions=3, expected_complaints=0, expected_justifications=0,
                        expected_commitments=2)
        self.faulty_dkg(["commit-lie"], left_out=False, expected_contributions=3, expected_complaints=0, expected_justifications=0,
                        expected_commitments=2)
        for mn in self.mninfo:
            assert_equal(node.protx("info", mn.proTxHash)["state"]["PoSeBanHeight"], -1)

        self.log.info("A node that was started with another height for the penalty: it shows it, has other scores, and leaves the chain at the first ban")
        # The height is a parameter of the chain, as the quorum types are: nothing in the protocol carries it. A
        # node that has another one computes other PoSe scores from the first commitment that penalises, which no
        # block shows; the masternode list that blocks commit to differs once a score bans, and there the node
        # refuses the chain.
        # A commitment that leaves a member out adds two thirds of what bans to its score, and a block takes one
        # off. With fewer than a hundred masternodes that is 66 of 100: a member left out once is banned when the
        # next DKG leaves it out too (66 - 24 + 66). So the member that omitted in the last DKG omits again if it
        # is a member of this one; if not, another member starts anew. With five masternodes and quorums of three
        # the last one is a member of the next in about three DKGs of five. A member that kept its turn would be
        # banned only when drawn twice in a row, and the DKGs left before the lattice key deadline's selection
        # height (seven or so here) are too few for that.
        first = min(self.penalising_heights)
        faulty = None
        # (each that omitted keeps a penalty for a while: none of them is one that the framework finds unpunished)
        omitted = []
        for _ in range(12):
            members = self.members_of_next_dkg()
            if faulty not in members:
                faulty = members[0]
                omitted.append(faulty)
            faulty.get_node(self).quorum("dkgsimerror", "contribution-omit", 100)
            self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24, expected_contributions=2,
                             mninfos_valid=[mn for mn in self.mninfo if mn not in omitted])
            faulty.get_node(self).quorum("dkgsimerror", "contribution-omit", 0)
            ban_height = node.protx("info", faulty.proTxHash)["state"]["PoSeBanHeight"]
            if ban_height != -1:
                break
        assert_greater_than(ban_height, first)
        index = len(self.nodes)
        datadir = initialize_datadir(self.options.tmpdir, index, self.chain, self.disable_autoconnect)
        self.append_dip3_config(datadir)
        self.add_dynamically_node(self.extra_args[0] + ["-bls24dkgpose=llmq_test_bls24:-1"])
        self.start_node(index)
        other = self.nodes[index]
        with other.assert_debug_log(["bad-cbtx-mnmerkleroot"], timeout=240):
            self.connect_nodes(index, 0)
            self.wait_until(lambda: other.getblockcount() == ban_height - 1, timeout=240)
        assert_equal(other.getblockcount(), ban_height - 1)
        # Each shows the parameter it was started with once pqai2 is active at its tip
        assert_equal(other.getdeploymentinfo()["deployments"]["pqai2"]["dkg_pose"]["llmq_test_bls24"], -1)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["dkg_pose"]["llmq_test_bls24"], 0)
        # The block that bans is known and refused, whatever headers after it the node has seen
        assert_equal(other.submitblock(node.getblock(node.getblockhash(ban_height), 0)), "duplicate-invalid")
        # It took the block of the first penalty and every one up to the ban, with another score for the member
        penalising = node.getblockhash(first)
        assert_equal(other.getblockhash(first), penalising)
        assert_greater_than(sum(node.protx("info", mn.proTxHash, penalising)["state"]["PoSePenalty"] for mn in self.mninfo), 0)
        assert_equal(sum(other.protx("info", mn.proTxHash, penalising)["state"]["PoSePenalty"] for mn in self.mninfo), 0)
        self.disconnect_nodes(index, 0)


if __name__ == '__main__':
    Bls24DkgErrorsTest().main()
