#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the witness rules for blocks that arrive before their parents where masternodes start the deployment.

Whether a deployment that an EHF signal starts is active for a block follows from a record a node
makes when it connects the block's parent. A node that is given a block before the blocks under it
answers from the headers and from the state after the last block it has connected, where they
decide, and otherwise does not know.

One node stops following the chain before the signal is mined, one once the deployment is started
and one once it is locked in. The chain goes on until witnesses are active. Each of them is then
given the headers and copies of blocks above its tip:

- the first knows nothing of blocks three windows above its tip: it holds a block that has a witness
  or a commitment to one to the rules with witnesses, keeps a copy that has its witnesses and holds
  no other against the block;
- the second knows that a deployment that is started is not active within two windows, and the
  third knows from the headers at which height witnesses are active: both answer on the two sides
  of that height as a node that has connected the chain does.

All then follow the chain to the tip of the others, and judge the copies they kept when they
connect the blocks under them.
"""

from test_framework.messages import (
    CBlock,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    from_hex,
)
from test_framework.script import CScript, OP_TRUE, witness_commitment_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_greater_than

WINDOW = 10
MAX_WITNESS_ITEM_SIZE = 16225
STACK = [b"\x11" * 300, bytes([0x21, 0x01]) + b"\x33" * 48 + b"\xac", b"\xd1"]


class WitnessEhfTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # The last field: the deployment starts with an EHF signal of the masternodes
        args = [f"-vbparams=pqai2:0:999999999999:0:{WINDOW}:8:8:5:1"]
        # One masternode is enough: the signal needs a recovered signature of any quorum
        self.set_dash_test_params(5, 1, extra_args=[args] * 5)
        self.set_dash_llmq_test_params(1, 1)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def sync_blocks(self, nodes=None, **kwargs):
        # The helpers that mine a quorum wait for every node: here, for the nodes that follow the chain
        super().sync_blocks(nodes if nodes is not None else getattr(self, "following", None), **kwargs)

    def sync_mempools(self, nodes=None, **kwargs):
        super().sync_mempools(nodes if nodes is not None else getattr(self, "following", None), **kwargs)

    def status_next(self, node):
        return node.getdeploymentinfo()["deployments"]["pqai2"]["bip9"]["status_next"]

    def leave(self, left):
        self.sync_blocks()
        self.following = [n for n in self.following if n is not left]
        for peer in self.nodes:
            if peer is not left:
                self.disconnect_nodes(left.index, peer.index)
        assert_equal(left.getpeerinfo(), [])

    def side_block(self, node, height, stack=STACK):
        """A sibling of the chain's block at this height with one more transaction, whose input commits to a witness."""
        return self.with_witness(from_hex(CBlock(), node.getblock(node.getblockhash(height), 0)), height, stack)

    def with_witness(self, block, height, stack=STACK):
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(height, 0), scriptSig=witness_commitment_script(stack)))
        tx.vout.append(CTxOut(1, CScript([OP_TRUE])))
        tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        tx.calc_sha256()
        block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block.serialize().hex(), block.serialize(with_witness=False).hex()

    def run_test(self):
        node = self.nodes[0]
        mn_node = self.mninfo[0].get_node(self)
        early, started, late = [n for n in self.nodes if n not in (node, mn_node)]
        self.following = list(self.nodes)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        # The copies of blocks that this test builds beside the chain would conflict with a ChainLock
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        self.wait_for_sporks_same()

        self.log.info("A node stops following the chain before the signal that starts the deployment")
        self.leave(early)
        early_tip = early.getblockcount()
        assert_equal(self.status_next(early), "defined")

        self.log.info("A quorum signs the signal, a block has it, and miners lock the deployment in")
        self.mine_quorum_single_member()
        self.wait_until(lambda: any(mn_node.getrawtransaction(txid, True).get("mnhfTx", {}).get("signal", {}).get("versionBit") == 17
                                    for txid in mn_node.getrawmempool()))
        self.sync_mempools()
        while self.status_next(node) != "started":
            self.generate(node, 1, sync_fun=self.sync_blocks)
        self.generate(node, 1, sync_fun=self.sync_blocks)

        self.log.info("Another node stops once the deployment is started")
        self.leave(started)
        started_tip = started.getblockcount()
        assert_equal(self.status_next(started), "started")

        while self.status_next(node) != "locked_in":
            self.generate(node, 1, sync_fun=self.sync_blocks)
        # Leave a few blocks of the window in which it is locked in above the second node's tip
        while node.getblockcount() % WINDOW not in (0, 1, 2):
            self.generate(node, 1, sync_fun=self.sync_blocks)

        self.log.info("And another once it is locked in")
        self.leave(late)
        late_tip = late.getblockcount()
        assert_equal(self.status_next(late), "locked_in")

        while self.status_next(node) != "active":
            self.generate(node, 1, sync_fun=self.sync_blocks)
        self.generate(node, WINDOW, sync_fun=self.sync_blocks)
        active_from = node.getdeploymentinfo()["deployments"]["pqai2"]["height"]
        tip = node.getbestblockhash()
        self.log.info(f"  the nodes stopped at heights {early_tip}, {started_tip} and {late_tip}; witnesses are active from height {active_from}")
        assert_greater_than(active_from, late_tip + 2)
        assert_greater_than(active_from // WINDOW, early_tip // WINDOW + 3)
        headers = [node.getblockheader(node.getblockhash(height), False) for height in range(early_tip + 1, node.getblockcount() + 1)]

        self.log.info("The first node does not know whether witnesses are active three windows above its tip")
        for header in headers:
            early.submitheader(header)
        unknown_from = (early_tip + 1) // WINDOW * WINDOW + 3 * WINDOW
        assert_greater_than(active_from - 2, unknown_from)
        # A block for which witnesses are not active, as it turns out, and one for which they are:
        # without the witness neither copy is the block if they are, and the whole copy is kept
        kept = []
        for height in (active_from - 2, active_from + 2):
            whole, stripped = self.side_block(node, height)
            assert_equal(early.submitblock(stripped), "bad-witness-missing")
            assert_equal(early.submitblock(whole), "inconclusive")
            kept.append(whole)
        # The chain's own block there has no witness and no commitment: it is the same block either way
        assert_equal(early.submitblock(node.getblock(node.getblockhash(active_from + 2), 0)), "inconclusive")
        # Two windows above its tip the deployment cannot be active
        whole, stripped = self.side_block(node, early_tip + WINDOW)
        assert_equal(early.submitblock(whole), "bad-witness-premature")
        assert_equal(early.submitblock(stripped), "inconclusive")
        assert_equal(early.getblockcount(), early_tip)
        assert "invalid" not in [chain_tip["status"] for chain_tip in early.getchaintips()]

        self.log.info("The other two know from the headers where witnesses are active, or are not yet")
        for left, left_tip in ((started, started_tip), (late, late_tip)):
            for header in headers[left_tip - early_tip:]:
                left.submitheader(header)

        def check_boundary(checked):
            whole, stripped = self.side_block(node, active_from - 1)
            assert_equal(checked.submitblock(whole), "bad-witness-premature")
            whole, stripped = self.side_block(node, active_from)
            # (once a node has connected the parent of the whole block it has, it has tried the
            # block and refused it: its transaction spends nothing that exists)
            assert_equal(checked.submitblock(stripped), "duplicate-invalid" if checked in has_whole and checked.getblockcount() >= active_from else "bad-witness-missing")
            return whole

        has_whole = []
        for left, left_tip in ((started, started_tip), (late, late_tip)):
            whole = check_boundary(left)
            # The whole block keeps the rules about witnesses and is taken; its parent is not connected
            assert_equal(left.submitblock(whole), "inconclusive")
            has_whole.append(left)
            assert_equal(left.getblockcount(), left_tip)
            assert "invalid" not in [chain_tip["status"] for chain_tip in left.getchaintips()]
        # A node that has connected the chain answers the same
        check_boundary(node)
        # A rule about witnesses that a block breaks is held against it only where they are known
        # to be active: the second node cannot tell yet
        oversized, _ = self.side_block(node, active_from + 1, [bytes(MAX_WITNESS_ITEM_SIZE + 1)])
        for left, known in ((started, False), (late, True)):
            assert_equal(left.submitblock(oversized), "bad-witness-size")
            assert_equal("invalid" in [chain_tip["status"] for chain_tip in left.getchaintips()], known)

        self.log.info("All follow the chain to the tip of the others")
        # The first node tries the blocks it kept when it connects their parents. Witnesses are
        # not active for the lower one, which no copy of that block can make valid.
        with early.assert_debug_log(["ConnectBlock: CheckTransactionWitness", "bad-witness-premature"]):
            for left in (early, started, late):
                self.connect_nodes(left.index, 0)
            self.following = list(self.nodes)
            self.sync_blocks()
        for left in (early, started, late):
            assert_equal(left.getbestblockhash(), tip)
            assert_equal(self.status_next(left), "active")
            check_boundary(left)
        # (the upper one keeps the rules about witnesses; its transaction spends nothing that exists)
        for whole in kept:
            assert_equal(early.submitblock(whole), "duplicate-invalid")

        self.log.info("Above a tip for which witnesses are active they are active for a block before its parent")
        self.leave(late)
        self.generate(node, WINDOW + 2, sync_fun=self.sync_blocks)
        for height in range(late.getblockcount() + 1, node.getblockcount() + 1):
            late.submitheader(node.getblockheader(node.getblockhash(height), False))
        oversized, _ = self.side_block(node, node.getblockcount(), [bytes(MAX_WITNESS_ITEM_SIZE + 1)])
        assert_equal(late.submitblock(oversized), "bad-witness-size")
        block = from_hex(CBlock(), oversized)
        block.rehash()
        assert_equal([chain_tip["status"] for chain_tip in late.getchaintips() if chain_tip["hash"] == block.hash], ["invalid"])

        self.log.info("And above a chain on which they are active, after the node has left it for one that forks below the signal")
        self.leave(early)
        left_height = early.getblockcount()
        fork = early.getblockhash(early_tip + 1)
        early.invalidateblock(fork)
        assert_equal(early.getblockcount(), early_tip)
        self.generate(early, left_height - early_tip + 1, sync_fun=self.no_op)
        early.reconsiderblock(fork)
        assert_equal(early.getblockcount(), left_height + 1)
        assert_equal(early.getblockheader(fork)["confirmations"], -1)
        self.generate(node, 2, sync_fun=self.sync_blocks)
        for height in range(left_height + 1, node.getblockcount() + 1):
            early.submitheader(node.getblockheader(node.getblockhash(height), False))
        oversized, _ = self.side_block(node, node.getblockcount(), [bytes(MAX_WITNESS_ITEM_SIZE + 1)])
        assert_equal(early.submitblock(oversized), "bad-witness-size")
        block = from_hex(CBlock(), oversized)
        block.rehash()
        assert_equal([chain_tip["status"] for chain_tip in early.getchaintips() if chain_tip["hash"] == block.hash], ["invalid"])

        self.log.info("And above a branch that a node has left, after it has rebuilt its chainstate")
        # The blocks of that branch keep the mark of blocks that were connected, and the records
        # of the signals after them are gone. The node answers from the block that the branch
        # and its chain share, for which witnesses are active.
        self.leave(started)
        left_height = started.getblockcount()
        fork = started.getblockhash(left_height - 1)
        started.invalidateblock(fork)
        self.generate(started, 3, sync_fun=self.no_op)
        started.reconsiderblock(fork)
        assert_equal(started.getblockheader(fork)["confirmations"], -1)
        args = self.extra_args[started.index]
        self.restart_node(started.index, extra_args=args + ["-reindex-chainstate"])
        self.wait_until(lambda: started.getblockcount() == left_height + 1)
        oversized, _ = self.side_block(node, left_height, [bytes(MAX_WITNESS_ITEM_SIZE + 1)])
        assert_equal(started.submitblock(oversized), "bad-witness-size")
        block = from_hex(CBlock(), oversized)
        block.rehash()
        assert_equal([chain_tip["status"] for chain_tip in started.getchaintips() if chain_tip["hash"] == block.hash], ["invalid"])

        self.log.info("A node that stored a block without its witnesses stops for it, at start and once it has rebuilt its chainstate")
        # A version that did not know witnesses stored such a copy as a block that failed: here,
        # a node for which they do not become active
        never_active = [arg for arg in args if "pqai2" not in arg] + [f"-vbparams=pqai2:0:999999999999:1000000:{WINDOW}:8:8:5:1"]
        self.restart_node(started.index, extra_args=never_active)
        assert_equal(started.getdeploymentinfo()["deployments"]["pqai2"]["active"], False)
        on_tip = from_hex(CBlock(), self.generateblock(started, started.get_deterministic_priv_key().address, [], False, sync_fun=self.no_op)["hex"])
        _, stripped = self.with_witness(on_tip, started.getblockcount() + 1)
        assert_equal(started.submitblock(stripped), "bad-txns-inputs-missingorspent")
        self.stop_node(started.index)
        message = "Error: A stored block lacks a witness or has one that is not its own. Restart with -reindex to fetch the block again."
        started.assert_start_raises_init_error(args, message)
        # While the chainstate is rebuilt the node has no record of the signals for the block: it
        # looks again once it has connected the blocks it has
        started.start(extra_args=args + ["-reindex-chainstate"])
        started.wait_until_stopped(expect_error=True, expected_stderr=message)


if __name__ == '__main__':
    WitnessEhfTest().main()
