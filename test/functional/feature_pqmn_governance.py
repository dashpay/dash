#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What the lattice keys of running masternodes sign: mnauth (both operator keys), votes on
the funding of a proposal (the voting key), triggers and their votes (both operator keys);
and what becomes of the votes of a key that is replaced."""

import base64
import json
import struct

from test_framework.governance import prepare_object
from test_framework.messages import hash256, uint256_to_string
from test_framework.pqmn import pqai_args, PqKey, ROLE_OPERATOR, ROLE_OWNER, ROLE_VOTING, hash_to_bytes, NoClockJumpInFlight
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, p2p_port, satoshi_round

PQMN_HEIGHT = 140
ARGS = ["-budgetparams=10:10:10", pqai_args(PQMN_HEIGHT)]
SB_CYCLE = 20
MNAUTH_GRACE = 48  # regtest's blocks for a masternode's node to get its operator's lattice key


class PqmnGovernanceTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(4, 3, [ARGS] * 4)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, count=1, nodes=None):
        nodes = nodes or self.nodes
        for _ in range(count):
            self.bump_mocktime(1)
            self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(nodes))
            for node in nodes:
                node.syncwithvalidationinterfacequeue()
            # A trigger made with this block is with every node before the next one, whose payee would make its own otherwise
            self.wait_until(lambda: len({self.coming_triggers(node) for node in nodes}) == 1)

    @staticmethod
    def coming_triggers(node):
        height = node.getblockcount()
        return frozenset(object_hash for object_hash, obj in node.gobject("list", "valid", "triggers").items()
                         if json.loads(obj["DataString"])["event_block_height"] > height)

    def restart_masternode(self, mn, pq_seed=None):
        """Start the masternode's node again, with or without its operator's lattice key"""
        pq_args = None if pq_seed is None else [f"-masternodepqkey={pq_seed}"]
        self.restart_node(mn.nodeIdx, extra_args=self._masternode_start_args(mn, extra_args=pq_args))
        force_finish_mnsync(self.nodes[mn.nodeIdx])

    def connect_masternodes(self):
        for mn in self.mninfo:
            self.connect_nodes(mn.nodeIdx, 0)
            for other in self.mninfo:
                if other.nodeIdx < mn.nodeIdx:
                    self.connect_nodes(mn.nodeIdx, other.nodeIdx)

    def operator_entry(self, mn):
        """The operator's key as its owner names it: the public key and the proof the operator made"""
        pop = self.nodes[0].protx("pq_pop", "operator", mn.pq_operator.seed, mn.proTxHash)
        return {"publicKey": pop["publicKey"], "pop": pop["pop"]}

    def verified_by_controller(self, mn):
        return any(peer.get("verified_proregtx_hash") == mn.proTxHash for peer in self.nodes[0].getpeerinfo())

    def yes_votes(self, node, object_hash):
        return node.gobject("get", object_hash)["FundingResult"]["YesCount"]

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.mine(max(0, PQMN_HEIGHT - node.getblockcount()))
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], True)

        self.log.info("A proposal, and coins for the transactions of the masternodes")
        payout_address = node.getnewaddress()
        proposal_time = self.mocktime
        prepared = prepare_object(node, 1, uint256_to_string(0), proposal_time, 1, "Proposal_pq", satoshi_round("1.1"), payout_address)
        self.mine(6)
        proposal = node.gobject("submit", "0", 1, proposal_time, prepared["hex"], prepared["collateralHash"])
        fees = [node.getnewaddress() for _ in range(13)]
        node.sendmany("", {address: 1 for address in fees})
        self.mine()
        fees = iter(fees)

        self.log.info("mnauth: the operator of a masternode whose entry names a lattice key authenticates with both keys")
        for mn in self.mninfo:
            assert self.verified_by_controller(mn)
            mn.pq_operator = PqKey(node, ROLE_OPERATOR)
            node.protx("pq_register_operator", mn.proTxHash, mn.keyOperator, mn.pq_operator.seed, next(fees))
        self.bump_mocktime(1)
        self.generate(node, 1, sync_fun=self.no_op)
        self.sync_blocks()
        # from the end of the grace the BLS key alone authenticates nobody (whole superblock cycles,
        # so that the steps below keep their places in the cycle)
        self.generate(node, MNAUTH_GRACE + -MNAUTH_GRACE % SB_CYCLE, sync_fun=self.no_op)
        first, second, third = self.mninfo
        with node.assert_debug_log(["mnauth without the lattice signature of the operator"], timeout=30):
            self.restart_masternode(first)
            self.connect_nodes(first.nodeIdx, 0)
        assert not self.verified_by_controller(first)
        for mn in self.mninfo:
            self.restart_masternode(mn, mn.pq_operator.seed)
        self.connect_masternodes()
        self.wait_until(lambda: all(self.verified_by_controller(mn) for mn in self.mninfo))
        self.sync_blocks()

        self.log.info("... and one that authenticated with a lattice key the entry no longer names is disconnected")
        rotated = PqKey(node, ROLE_OPERATOR)
        # (the operator's keys are set: the owner replaces them, here in its bootstrap)
        third.pq_owner = PqKey(node, ROLE_OWNER)
        node.protx("pq_register", third.proTxHash, {"owner": third.pq_owner.seed, "operator": rotated.seed}, "", next(fees))
        self.bump_mocktime(1)
        self.generate(node, 1, sync_fun=self.no_op)
        self.wait_until(lambda: not self.verified_by_controller(third))
        assert self.verified_by_controller(first) and self.verified_by_controller(second)
        third.pq_operator = rotated
        # it signs with the key its own tip names, so it has the block before it connects anew,
        # once it has seen the connection closed
        self.wait_until(lambda: all(p["addr"] != f"127.0.0.1:{p2p_port(0)}" for p in self.nodes[third.nodeIdx].getpeerinfo()))
        self.connect_nodes(third.nodeIdx, 0)
        self.sync_blocks()
        self.restart_masternode(third, rotated.seed)
        self.connect_masternodes()
        self.wait_until(lambda: all(self.verified_by_controller(mn) for mn in self.mninfo))
        self.sync_blocks()

        self.log.info("Funding votes: by the ECDSA voting key, and by the lattice voting key once the entry names one")
        first.pq_owner, first.pq_voting = PqKey(node, ROLE_OWNER), PqKey(node, ROLE_VOTING)
        node.protx("pq_register", first.proTxHash, {"owner": first.pq_owner.seed, "voting": first.pq_voting.seed,
                                                    "operator": self.operator_entry(first)}, "", next(fees))
        self.mine()
        result = node.gobject("vote-many", proposal, "funding", "yes")
        assert_equal(result["overall"], "Voted successfully 2 time(s) and failed 1 time(s).")
        assert "lattice voting key" in result["detail"][first.proTxHash]["errorMessage"]
        result = node.gobject("vote-alias", proposal, "funding", "yes", first.proTxHash, second.pq_operator.seed)
        assert "lattice voting key" in result["detail"][first.proTxHash]["errorMessage"]
        self.log.info("... which a wallet that does not hold the masternode's ECDSA voting key votes with as well")
        node.createwallet("no_voting_keys")
        other_wallet = node.get_wallet_rpc("no_voting_keys")
        result = other_wallet.gobject("vote-many", proposal, "funding", "yes")
        assert_equal(result["overall"], "Voted successfully 0 time(s) and failed 0 time(s).")
        result = other_wallet.gobject("vote-alias", proposal, "funding", "yes", first.proTxHash, first.pq_voting.seed)
        assert_equal(result["overall"], "Voted successfully 1 time(s) and failed 0 time(s).")
        node.unloadwallet("no_voting_keys")
        for n in self.nodes:
            self.wait_until(lambda n=n: self.yes_votes(n, proposal) == 3)

        self.log.info("A vote goes with the key that signed it: a lattice voting key that is replaced")
        new_voting = PqKey(node, ROLE_VOTING)
        node.protx("pq_register", first.proTxHash, {"voting": new_voting.seed}, first.pq_owner.seed, next(fees))
        self.mine()
        for n in self.nodes:
            self.wait_until(lambda n=n: self.yes_votes(n, proposal) == 2)
        self.log.info("... and an ECDSA voting key that a lattice voting key takes the place of")
        second.pq_owner, second.pq_voting = PqKey(node, ROLE_OWNER), PqKey(node, ROLE_VOTING)
        node.protx("pq_register", second.proTxHash, {"owner": second.pq_owner.seed, "voting": second.pq_voting.seed,
                                                     "operator": self.operator_entry(second)}, "", next(fees))
        self.mine()
        for n in self.nodes:
            self.wait_until(lambda n=n: self.yes_votes(n, proposal) == 1)
        self.bump_mocktime(60 * 60)
        self.bump_mocktime(1)
        result = node.gobject("vote-alias", proposal, "funding", "yes", first.proTxHash, new_voting.seed)
        assert_equal(result["overall"], "Voted successfully 1 time(s) and failed 0 time(s).")
        self.log.info("... also as a vote that was signed elsewhere and is handed to the node whole")
        outpoint = bytes.fromhex(second.collateral_txid)[::-1] + struct.pack("<I", second.collateral_vout)
        vote_hash = hash256(outpoint + bytes.fromhex(proposal)[::-1] + struct.pack("<iiq", 1, 1, self.mocktime))
        signature = second.pq_voting.sign_vote(node, hash_to_bytes(second.proTxHash), vote_hash)
        assert_equal(node.voteraw(second.collateral_txid, second.collateral_vout, proposal, "funding", "yes", self.mocktime,
                                  base64.b64encode(signature).decode()), "Voted successfully")
        for n in self.nodes:
            self.wait_until(lambda n=n: self.yes_votes(n, proposal) == 3)

        self.log.info("Triggers and their votes: signed with both operator keys; a masternode without its lattice key is not heard")
        self.restart_masternode(third)
        self.connect_nodes(third.nodeIdx, 0)
        # its operator's key was replaced: its peers drop it once the key is required, which the steps below may reach, so it is not synced
        heard = [n for i, n in enumerate(self.nodes) if i != third.nodeIdx]
        self.sync_blocks(heard)
        superblock_height = (node.getblockcount() // SB_CYCLE + 1) * SB_CYCLE
        if superblock_height - node.getblockcount() < 14:
            superblock_height += SB_CYCLE

        def trigger():
            for object_hash, obj in node.gobject("list", "valid", "triggers").items():
                if json.loads(obj["DataString"])["event_block_height"] == superblock_height:
                    return object_hash, obj
            return None, None

        def yes_count():
            obj = trigger()[1]
            return 0 if obj is None else obj["YesCount"]

        # A masternode makes the trigger when it is the payee, inside the maturity window, and the
        # others vote for it when they see it with a block
        while node.getblockcount() < superblock_height - 1 and yes_count() < 2:
            self.mine(nodes=heard)
            self.wait_until(lambda: yes_count() == 2, timeout=3, do_assert=False)
        assert_equal(yes_count(), 2)
        assert_equal(trigger()[1]["AbsoluteYesCount"], 2)
        self.mine(superblock_height - node.getblockcount(), nodes=heard)
        coinbase = node.getblock(node.getblockhash(superblock_height), 2)["tx"][0]
        paid = {out["scriptPubKey"].get("address"): out["value"] for out in coinbase["vout"]}
        assert_equal(paid.get(payout_address), satoshi_round("1.1"))

        self.log.info("A trigger keeps the standing it had when it was accepted: its superblock is paid although the masternode "
                      "that made it gets another operator key in the block before")
        self.restart_masternode(third, third.pq_operator.seed)
        self.connect_masternodes()
        self.wait_until(lambda: all(self.verified_by_controller(mn) for mn in self.mninfo))
        self.sync_blocks()
        superblock_height += SB_CYCLE

        def triggers():
            return {object_hash: obj for object_hash, obj in node.gobject("list", "valid", "triggers").items()
                    if json.loads(obj["DataString"])["event_block_height"] == superblock_height}

        def votes_for():
            return max([obj["YesCount"] for obj in triggers().values()], default=0)

        def maker_of(object_hash):
            maker, = (mn for mn in self.mninfo
                      if self.nodes[mn.nodeIdx].debug_log_path.read_text(encoding="utf-8").count(f"{object_hash} new, received from peer <local>"))
            return maker

        def superblock_pays():
            coinbase = node.getblock(node.getblockhash(superblock_height), 2)["tx"][0]
            return {out["scriptPubKey"].get("address"): out["value"] for out in coinbase["vout"]}.get(payout_address)

        while node.getblockcount() < superblock_height - 6 and votes_for() < 3:
            self.mine()
            self.wait_until(lambda: votes_for() == 3, timeout=3, do_assert=False)
        assert_equal(votes_for(), 3)
        standing, = triggers()
        self.mine(superblock_height - 2 - node.getblockcount())
        maker = maker_of(standing)
        maker.pq_operator = PqKey(node, ROLE_OPERATOR)
        # its node holds the key before the owner registers it
        self.restart_masternode(maker, maker.pq_operator.seed)
        self.connect_masternodes()
        self.sync_blocks()
        change = node.protx("pq_register", maker.proTxHash, {"operator": maker.pq_operator.seed}, maker.pq_owner.seed, next(fees))["txid"]
        self.mine()
        assert change in node.getblock(node.getblockhash(superblock_height - 1))["tx"]
        self.mine()
        # (the trigger it made is the only one: none was made in its place)
        assert_equal(set(triggers()), {standing})
        assert_equal(superblock_pays(), satoshi_round("1.1"))

        self.log.info("A masternode that voted for a trigger and gets another operator key votes for it again in the block "
                      "of the change, within the hour in which a masternode votes once")
        superblock_height += SB_CYCLE
        while node.getblockcount() < superblock_height - 6 and votes_for() < 3:
            self.mine()
            self.wait_until(lambda: votes_for() == 3, timeout=3, do_assert=False)
        assert_equal(votes_for(), 3)
        standing, = triggers()
        maker = maker_of(standing)
        voter = next(mn for mn in self.mninfo if mn is not maker)
        # its node holds the key before the owner registers it
        voter.pq_operator = PqKey(node, ROLE_OPERATOR)
        self.restart_masternode(voter, voter.pq_operator.seed)
        self.connect_masternodes()
        self.sync_blocks()
        node.protx("pq_register", voter.proTxHash, {"operator": voter.pq_operator.seed}, voter.pq_owner.seed, next(fees))
        with self.nodes[voter.nodeIdx].assert_debug_log([f"Voting YES-FUNDING for new trigger:{standing} success"]):
            self.mine()
        for n in (node, self.nodes[voter.nodeIdx]):
            self.wait_until(lambda n=n: self.yes_votes(n, standing) == 3)

        self.log.info("... and so it is when the masternode that made it leaves the list in the block before the superblock")
        superblock_height += SB_CYCLE
        while node.getblockcount() < superblock_height - 6 and votes_for() < 3:
            self.mine()
            self.wait_until(lambda: votes_for() == 3, timeout=3, do_assert=False)
        assert_equal(votes_for(), 3)
        standing, = triggers()
        self.mine(superblock_height - 2 - node.getblockcount())
        maker = maker_of(standing)
        info = node.protx("info", maker.proTxHash)
        outpoint = {"txid": info["collateralHash"], "vout": info["collateralIndex"]}
        collateral = node.gettxout(outpoint["txid"], outpoint["vout"])
        spend = node.createrawtransaction([outpoint], {node.getnewaddress(): collateral["value"] - satoshi_round("0.001")})
        spend_txid = node.sendrawtransaction(node.signrawtransactionwithwallet(spend)["hex"])
        # (its node is connected as a masternode only, so its peers drop it with the block)
        others = [n for i, n in enumerate(self.nodes) if i != maker.nodeIdx]
        self.mine(nodes=others)
        assert spend_txid in node.getblock(node.getblockhash(superblock_height - 1))["tx"]
        assert maker.proTxHash not in node.protx("list")
        self.mine(nodes=others)
        assert_equal(set(triggers()), {standing})
        assert_equal(superblock_pays(), satoshi_round("1.1"))


if __name__ == '__main__':
    PqmnGovernanceTest().main()
