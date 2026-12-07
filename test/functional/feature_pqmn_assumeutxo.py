#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node that starts from a UTXO snapshot judges what lattice keys sign as its peers do.

A snapshot's masternode list names lattice keys by their identifiers, and the transactions that
registered the keys are below the snapshot's base. A superblock is valid if it matches a trigger
the masternodes voted for, and triggers and votes of masternodes with lattice keys carry lattice
signatures: a snapshot node without the keys would judge a superblock differently from its
peers. So the keys travel in the snapshot's evo section, and a snapshot whose keys are not
exactly those its list names is refused.

Two bases, one on each side of the activation: a node that loads the base before it gets the
keys from the blocks its snapshot chainstate connects, a node that loads the base after it gets
them from the section. Both then follow the chain through funding votes signed with lattice
voting keys, a trigger signed with both operator keys, and the superblock those decide.

Skipped where the node has no `loadtxoutset`. Written against the AssumeUTXO series
(`dumptxoutset` with an evo section, `-assumeutxodata` on regtest, `getchainstates`): it has not
run past the skip, and whoever merges the second of the two series runs it first."""

import hashlib
import json

from test_framework.governance import prepare_object
from test_framework.messages import uint256_to_string
from test_framework.pqmn import pqai_args, NoClockJumpInFlight, PqKey, ROLE_OPERATOR, ROLE_OWNER, ROLE_VOTING
from test_framework.test_framework import DashTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync, initialize_datadir, satoshi_round

PQMN_HEIGHT = 140
ARGS = ["-budgetparams=10:10:10", pqai_args(PQMN_HEIGHT)]
SB_CYCLE = 20
EVO_MARKER = b"DASHEVO\x00"
EVO_VERSION_WITHOUT_KEYS = 4
EVO_VERSION_WITH_KEYS = 5


class PqmnAssumeutxoTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(4, 3, [ARGS] * 4)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, count=1):
        for _ in range(count):
            self.bump_mocktime(1)
            self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(self.nodes[:4]))

    def restart_masternode(self, mn):
        self.restart_node(mn.nodeIdx, extra_args=self._masternode_start_args(mn, extra_args=[f"-masternodepqkey={mn.pq_operator.seed}"]))
        force_finish_mnsync(self.nodes[mn.nodeIdx])

    def connect_masternodes(self):
        for mn in self.mninfo:
            self.connect_nodes(mn.nodeIdx, 0)
            for other in self.mninfo:
                if other.nodeIdx < mn.nodeIdx:
                    self.connect_nodes(mn.nodeIdx, other.nodeIdx)

    def dump(self, filename, evo_version):
        node = self.nodes[0]
        result = node.dumptxoutset(filename)
        assert_equal(result["base_height"], node.getblockcount())
        assert_equal(result["evo"]["version"], evo_version)
        data = (node.chain_path / filename).read_bytes()
        section = data[data.find(EVO_MARKER) + len(EVO_MARKER):]
        assert_equal(hashlib.sha256(section).digest()[::-1].hex(), result["evo"]["hash"])
        return result

    @staticmethod
    def pin(dump, evo_hash=None):
        return (f"-assumeutxodata={dump['base_height']}:{dump['txoutset_hash']}:{evo_hash or dump['evo']['hash']}:"
                f"{dump['nchaintx']}:{dump['base_hash']}")

    def add_cold_node(self, pins):
        """A node that knows only the headers and accepts the snapshots that are pinned"""
        idx = len(self.nodes)
        args = ARGS + pins
        initialize_datadir(self.options.tmpdir, idx, self.chain, self.disable_autoconnect)
        self.add_nodes(1, extra_args=[args])
        self.start_node(idx)
        importer = self.nodes[idx]
        importer.setmocktime(self.mocktime)
        node = self.nodes[0]
        for height in range(1, node.getblockcount() + 1):
            importer.submitheader(node.getblockheader(node.getblockhash(height), False))
        assert_equal(importer.getblockcount(), 0)
        force_finish_mnsync(importer)
        return importer, args

    def key_ids(self, n):
        """Every lattice key identifier the masternode list of `n` names"""
        ids = set()
        for entry in n.protx("list", "registered", True):
            pq = entry["state"].get("pq", {})
            ids.update(pq[name] for name in ("ownerKeyId", "votingKeyId", "operatorKeyId") if name in pq)
        return ids

    def has_every_key(self, n):
        expected = self.key_ids(self.nodes[0])
        assert_equal(self.key_ids(n), expected)
        assert len(expected) > 0
        for key_id in expected:
            assert_equal(n.protx("pq_key", key_id), self.nodes[0].protx("pq_key", key_id))

    def follows(self, importer, proposal, payout_address, superblock_height):
        """The snapshot node is on the controller's chain, counts the votes it counts, and has
        connected the superblock they decided"""
        node = self.nodes[0]
        self.wait_until(lambda: importer.getbestblockhash() == node.getbestblockhash(), timeout=120)
        self.has_every_key(importer)
        for mn in self.mninfo:
            assert_equal(importer.protx("info", mn.proTxHash)["state"], node.protx("info", mn.proTxHash)["state"])
        self.wait_until(lambda: importer.gobject("get", proposal)["FundingResult"] == node.gobject("get", proposal)["FundingResult"],
                        timeout=120)
        assert_equal(importer.gobject("get", proposal)["FundingResult"]["YesCount"], 3)
        coinbase = importer.getblock(importer.getblockhash(superblock_height), 2)["tx"][0]
        paid = {out["scriptPubKey"].get("address"): out["value"] for out in coinbase["vout"]}
        assert_equal(paid.get(payout_address), satoshi_round("1.1"))

    def run_test(self):
        node = self.nodes[0]
        if "loadtxoutset" not in node.help():
            raise SkipTest("this node has no loadtxoutset: the test waits for the AssumeUTXO series")
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.mine(max(0, PQMN_HEIGHT - 10 - node.getblockcount()))
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], False)

        self.log.info("A snapshot from before the activation: its list names no lattice key, and its evo section is as it always was")
        before = self.dump("before.dat", EVO_VERSION_WITHOUT_KEYS)
        self.mine(PQMN_HEIGHT - node.getblockcount())
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], True)

        self.log.info("Every masternode gets its three lattice keys, and a proposal waits for their votes")
        payout_address = node.getnewaddress()
        proposal_time = self.mocktime
        prepared = prepare_object(node, 1, uint256_to_string(0), proposal_time, 1, "Proposal_pq", satoshi_round("1.1"), payout_address)
        self.mine(6)
        proposal = node.gobject("submit", "0", 1, proposal_time, prepared["hex"], prepared["collateralHash"])
        fees = [node.getnewaddress() for _ in self.mninfo]
        node.sendmany("", {address: 1 for address in fees})
        self.mine()
        for mn, fee in zip(self.mninfo, fees):
            mn.pq_owner, mn.pq_voting, mn.pq_operator = PqKey(node, ROLE_OWNER), PqKey(node, ROLE_VOTING), PqKey(node, ROLE_OPERATOR)
            node.protx("pq_register", mn.proTxHash, {"owner": mn.pq_owner.seed, "voting": mn.pq_voting.seed,
                                                     "operator": mn.pq_operator.seed}, "", "", fee)
        self.mine()
        for mn in self.mninfo:
            self.restart_masternode(mn)
        self.connect_masternodes()
        self.sync_blocks(self.nodes[:4])
        assert_equal(len(self.key_ids(node)), 9)

        self.log.info("A snapshot from after it: the section carries the public key of every identifier the list names")
        after = self.dump("after.dat", EVO_VERSION_WITH_KEYS)
        data = (node.chain_path / "after.dat").read_bytes()
        section_start = data.find(EVO_MARKER) + len(EVO_MARKER)
        for mn in self.mninfo:
            for key in (mn.pq_owner, mn.pq_voting, mn.pq_operator):
                assert data.find(key.pubkey, section_start) > 0

        self.log.info("Above both bases: funding votes of the lattice voting keys, a trigger of the operators, and the superblock")
        self.mine()
        for mn in self.mninfo:
            result = node.gobject("vote-alias", proposal, "funding", "yes", mn.proTxHash, mn.pq_voting.seed)
            assert_equal(result["overall"], "Voted successfully 1 time(s) and failed 0 time(s).")
        superblock_height = (node.getblockcount() // SB_CYCLE + 1) * SB_CYCLE
        if superblock_height - node.getblockcount() < 14:
            superblock_height += SB_CYCLE

        def trigger_yes_count():
            for obj in node.gobject("list", "valid", "triggers").values():
                if json.loads(obj["DataString"])["event_block_height"] == superblock_height:
                    return obj["YesCount"]
            return 0

        while node.getblockcount() < superblock_height - 1 and trigger_yes_count() < 3:
            self.mine()
            self.wait_until(lambda: trigger_yes_count() == 3, timeout=3, do_assert=False)
        assert_equal(trigger_yes_count(), 3)
        self.mine(superblock_height + 2 - node.getblockcount())

        self.log.info("A snapshot whose keys are not those its list names is refused, also under a pin of its own hash")
        altered = bytearray(data)
        altered[data.find(self.mninfo[0].pq_voting.pubkey, section_start) + 100] ^= 1
        (node.chain_path / "altered.dat").write_bytes(altered)
        altered_hash = hashlib.sha256(bytes(altered[section_start:])).digest()[::-1].hex()
        refuser, _ = self.add_cold_node([self.pin(after, evo_hash=altered_hash)])
        assert_raises_rpc_error(-32603, "Unable to load UTXO snapshot", refuser.loadtxoutset, str(node.chain_path / "altered.dat"))
        assert_equal(len(refuser.getchainstates()["chainstates"]), 1)

        self.log.info("A node that loads the base after the activation has the keys from the section, before it has any block")
        from_after, from_after_args = self.add_cold_node([self.pin(after)])
        from_after.loadtxoutset(str(node.chain_path / "after.dat"))
        assert_equal(from_after.getblockcount(), after["base_height"])
        assert_equal(len(self.key_ids(from_after)), 9)
        for mn in self.mninfo:
            for key in (mn.pq_owner, mn.pq_voting, mn.pq_operator):
                assert_equal(from_after.protx("pq_key", key.key_id_hex)["publicKey"], key.pubkey.hex())
        self.log.info("... and judges the votes, the trigger and the superblock as the others do")
        self.connect_nodes(len(self.nodes) - 1, 0)
        self.follows(from_after, proposal, payout_address, superblock_height)
        self.log.info("... also after a restart")
        self.restart_node(len(self.nodes) - 1, extra_args=from_after_args)
        self.has_every_key(self.nodes[-1])

        self.log.info("A node that loads the base before the activation gets the keys from the blocks above its base")
        from_before, _ = self.add_cold_node([self.pin(before)])
        from_before.loadtxoutset(str(node.chain_path / "before.dat"))
        assert_equal(self.key_ids(from_before), set())
        self.connect_nodes(len(self.nodes) - 1, 0)
        self.follows(from_before, proposal, payout_address, superblock_height)

        self.log.info("Background validation completes on both, and the keys are the ones it found in the blocks")
        for importer in (self.nodes[-2], self.nodes[-1]):
            self.wait_until(lambda importer=importer: len(importer.getchainstates()["chainstates"]) == 1, timeout=240)
            self.has_every_key(importer)


if __name__ == '__main__':
    PqmnAssumeutxoTest().main()
