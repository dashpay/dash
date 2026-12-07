#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The post-quantum rules across versions of the software.

That a block was connected under the post-quantum rules is kept on the block
index. A version without those rules follows the same chain, records nothing
and checks none of the rules that come with post-quantum outputs and the ECDSA
freeze. A node that ran such a version for a while, in whatever order with this
one, connects the blocks of that time again when it is back, and so comes to
the state every other node has: with the freeze activating while it was away,
before it went, with the chain state rebuilt, on a pruned node that still has
those blocks, and on one that has not, which says how to get them. A node that
is killed before it wrote the block it connected connects it again like any
node. A node that is started with other parameters for the freeze connects its
blocks again as well, and refuses what they refuse.

--untracking-dashd names a dashd without the post-quantum rules to run in
between. With it the test also has a node follow a chain that only such a
version accepts. Without it this dashd runs with -pqtestuntracked, which
records nothing but checks every rule.
"""

from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_greater_than

WINDOW = 10
FREEZE_HEIGHT = 380
EARLY_FREEZE_HEIGHT = 350
FROZEN = "mandatory-script-verify-flag-failed (Spend of more than 100 DASH relies on ECDSA alone after the ECDSA freeze)"
LARGE = 150 * COIN

MINER, BETWEEN, BEFORE, REBUILT, PRUNED, KILLED, RIVAL = range(7)


def freeze_arg(height):
    return f"-vbparams=ecdsa_freeze:0:9999999999:{height}:{WINDOW}:8:8:5:0"


def p2pkh_spend(key, txid, vout, value, script_out):
    script = key_to_p2pkh_script(key.get_pubkey().get_bytes())
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin = [CTxIn(COutPoint(int(txid, 16), vout))]
    tx.vout = [CTxOut(value - 10000, script_out)]
    sighash, err = LegacySignatureHash(script, tx, 0, SIGHASH_ALL)
    assert err is None
    tx.vin[0].scriptSig = CScript([key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL]), key.get_pubkey().get_bytes()])
    return tx.serialize().hex()


class PQDowngradeTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)
        parser.add_argument("--untracking-dashd", dest="untracking_dashd", default=None,
                            help="A dashd without the post-quantum rules, to run between two runs of this one")

    def set_test_params(self):
        self.num_nodes = 7
        self.pq_args = [
            f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
            freeze_arg(FREEZE_HEIGHT),
        ]
        self.prune_args = ["-prune=1", "-fastprune"]
        self.extra_args = [self.pq_args] * 7
        self.extra_args[PRUNED] = self.pq_args + self.prune_args
        self.wallet_names = [self.default_wallet_name]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        for index in range(1, self.num_nodes):
            self.connect_nodes(MINER, index)
        self.sync_all()

    def tracking_args(self, index):
        return self.pq_args + (self.prune_args if index == PRUNED else [])

    def run_untracking(self, index):
        """Restart a node on a version that does not know the post-quantum rules."""
        node = self.nodes[index]
        self.stop_node(index)
        prune_args = self.prune_args if index == PRUNED else []
        if self.options.untracking_dashd:
            node.binary = self.options.untracking_dashd
            node.args[0] = self.options.untracking_dashd
            self.start_node(index, prune_args)
            assert "getpqinfo" not in node.help()
        else:
            self.start_node(index, self.tracking_args(index) + ["-pqtestuntracked"])
        self.connect_nodes(MINER, index)

    def run_tracking(self, index, extra_args=()):
        """Restart a node on this version."""
        node = self.nodes[index]
        self.stop_node(index)
        node.binary = self.own_binary
        node.args[0] = self.own_binary
        self.start_node(index, self.tracking_args(index) + list(extra_args))
        self.connect_nodes(MINER, index)

    def fund_script(self, script, amount):
        node = self.nodes[MINER]
        tx = CTransaction()
        tx.nVersion = 2
        tx.vout = [CTxOut(amount, script)]
        signed = node.signrawtransactionwithwallet(node.fundrawtransaction(tx.serialize().hex())["hex"])["hex"]
        txid = node.sendrawtransaction(signed)
        vout = next(o["n"] for o in node.decoderawtransaction(signed)["vout"] if o["scriptPubKey"]["hex"] == script.hex())
        return txid, vout

    def mine(self, count=1, nodes=None):
        nodes = self.connected if nodes is None else nodes
        return self.generate(self.nodes[MINER], count, sync_fun=lambda: self.sync_blocks([self.nodes[i] for i in nodes]))

    def mine_to(self, height):
        if self.nodes[MINER].getblockcount() < height:
            self.mine(height - self.nodes[MINER].getblockcount())

    def assert_as_miner(self, index):
        miner, node = self.nodes[MINER], self.nodes[index]
        self.sync_blocks([miner, node])
        assert_equal(node.getpqinfo(), miner.getpqinfo())

    def run_test(self):
        miner = self.nodes[MINER]
        rival = self.nodes[RIVAL]
        self.own_binary = miner.binary
        self.connected = list(range(self.num_nodes))
        sink = bytes.fromhex(miner.getaddressinfo(miner.getnewaddress())["scriptPubKey"])
        legacy_key = ECKey()
        legacy_key.generate()
        legacy_script = key_to_p2pkh_script(legacy_key.get_pubkey().get_bytes())

        # (before the freeze is locked in: from then on the wallet makes no such output)
        assert_equal(miner.getpqinfo()["ecdsa_freeze"]["locked_in"], False)
        legacy_coin = self.fund_script(legacy_script, LARGE)
        early_coin = self.fund_script(legacy_script, LARGE)
        self.mine(110)
        while not miner.getpqinfo()["active"]:
            self.mine()
        self.mine(2)
        assert_greater_than(EARLY_FREEZE_HEIGHT, miner.getblockcount())
        for index in self.connected:
            info = self.nodes[index].getpqinfo()
            assert_equal(info["active"], True)
            assert_equal(info["ecdsa_freeze"]["locked_in"], True)
            assert_equal(info["ecdsa_freeze"]["active"], False)

        self.log.info("Three nodes move to a version without the post-quantum rules, one loses its connection")
        self.disconnect_nodes(MINER, KILLED)
        self.connected = [MINER, BETWEEN, BEFORE, REBUILT, PRUNED, RIVAL]
        away = [BETWEEN, REBUILT, PRUNED]
        for index in away:
            self.run_untracking(index)
        self.mine()

        self.log.info("A spend that rests on ECDSA alone, in a block before the freeze, which a node with an earlier freeze refuses")
        self.mine_to(EARLY_FREEZE_HEIGHT)
        miner.sendrawtransaction(p2pkh_spend(legacy_key, *early_coin, LARGE, CScript(sink)))
        spend_block = self.mine()[0]
        spend_height = miner.getblockcount()
        assert_greater_than(FREEZE_HEIGHT, spend_height)

        self.log.info("The freeze activates while they are away")
        self.mine_to(FREEZE_HEIGHT)
        assert_equal(miner.getpqinfo()["ecdsa_freeze"]["active"], True)
        self.assert_as_miner(BEFORE)
        self.assert_as_miner(RIVAL)

        self.log.info("A node that is killed before it wrote the block it connected")
        killed = self.nodes[KILLED]
        self.connect_nodes(MINER, KILLED)
        self.wait_until(lambda: killed.getbestblockhash() == miner.getbestblockhash())
        killed.kill_process()
        self.start_node(KILLED, self.pq_args)
        # What it had connected was in memory only
        assert_greater_than(miner.getblockcount(), killed.getblockcount())
        self.connect_nodes(MINER, KILLED)
        self.connected.append(KILLED)
        self.assert_as_miner(KILLED)

        self.log.info("A node that saw the freeze activate and then runs the other version for a while")
        self.run_untracking(BEFORE)
        self.mine(2)
        self.run_tracking(BEFORE)
        self.assert_as_miner(BEFORE)

        self.log.info("A node that was away while the freeze activated")
        with self.nodes[BETWEEN].assert_debug_log(expected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.run_tracking(BETWEEN)
        self.assert_as_miner(BETWEEN)
        assert_equal(self.nodes[BETWEEN].getpqinfo()["ecdsa_freeze"]["active"], True)
        # Each block is connected again once: the next start finds nothing left to do
        with self.nodes[BETWEEN].assert_debug_log(expected_msgs=[], unexpected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(BETWEEN, self.pq_args)
        self.connect_nodes(MINER, BETWEEN)
        self.assert_as_miner(BETWEEN)

        self.log.info("The same, with the chain state built again on the way back")
        self.run_tracking(REBUILT, ["-reindex-chainstate"])
        self.wait_until(lambda: self.nodes[REBUILT].getblockcount() == miner.getblockcount())
        self.assert_as_miner(REBUILT)

        self.log.info("The same on a pruned node that still has what the blocks spent")
        self.run_tracking(PRUNED)
        self.assert_as_miner(PRUNED)

        self.log.info("A node that is started with an earlier freeze connects its blocks again under it")
        # With the freeze active from that height, the block with the spend is one this node
        # refuses. What it recorded of its blocks was recorded under the other parameters.
        self.connected.remove(RIVAL)
        earlier = [arg for arg in self.pq_args if not arg.startswith("-vbparams=ecdsa_freeze")] + [freeze_arg(EARLY_FREEZE_HEIGHT)]
        with rival.assert_debug_log(expected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(RIVAL, earlier)
            self.wait_until(lambda: rival.getblockcount() == spend_height - 1)
        assert_equal(rival.getpqinfo()["ecdsa_freeze"]["active"], True)
        assert_equal(rival.getblock(spend_block)["confirmations"], -1)
        # Under the parameters of the others it is their chain again
        with rival.assert_debug_log(expected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(RIVAL, self.pq_args)
        rival.reconsiderblock(spend_block)
        self.connect_nodes(MINER, RIVAL)
        self.connected.append(RIVAL)
        self.assert_as_miner(RIVAL)

        self.log.info("Every one of them refuses what the others refuse")
        legacy_spend = p2pkh_spend(legacy_key, *legacy_coin, LARGE, CScript(sink))
        for index in self.connected:
            node = self.nodes[index]
            assert_equal(node.getpqinfo()["ecdsa_freeze"]["active"], True)
            assert_equal(node.testmempoolaccept([legacy_spend])[0]["reject-reason"], FROZEN)
        self.mine()
        for index in self.connected:
            assert_equal(self.nodes[index].getbestblockhash(), miner.getbestblockhash())

        if self.options.untracking_dashd:
            self.log.info("A node that followed a chain this version refuses, while it ran the other one, leaves that chain")
            before = self.nodes[BEFORE]
            self.run_untracking(BEFORE)
            self.disconnect_nodes(MINER, BEFORE)
            # The other version knows nothing of the freeze: it takes a spend that rests on
            # ECDSA alone, and builds the longer chain on it
            before.sendrawtransaction(legacy_spend)
            refused_block = self.generate(before, 1, sync_fun=self.no_op)[0]
            assert legacy_spend[:20] in before.getblock(refused_block, 0)
            self.generate(before, 3, sync_fun=self.no_op)
            self.mine(2, nodes=[i for i in self.connected if i != BEFORE])
            assert_greater_than(before.getblockcount(), miner.getblockcount())
            self.run_tracking(BEFORE)
            self.sync_blocks([miner, before])
            self.assert_as_miner(BEFORE)
            assert_equal(before.getblock(refused_block)["confirmations"], -1)
            assert_equal([t["status"] for t in before.getchaintips() if t["height"] > miner.getblockcount()], ["invalid"])

        self.log.info("A pruned node that no longer has the blocks another version connected says how to get them back")
        pruned = self.nodes[PRUNED]
        self.run_untracking(PRUNED)
        self.mine(3)
        unlooked = miner.getblockcount()
        self.mine(600)
        pruned_to = pruned.pruneblockchain(miner.getblockcount() - 288)
        assert_greater_than(pruned_to, unlooked)
        self.stop_node(PRUNED)
        pruned.binary = self.own_binary
        pruned.args[0] = self.own_binary
        pruned.assert_start_raises_init_error(
            self.tracking_args(PRUNED),
            r"was connected by a version without these post-quantum rules.*no longer on disk. Restart with -reindex \(-reindex-chainstate cannot be used on a pruned node\)",
            match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(PRUNED, self.tracking_args(PRUNED) + ["-reindex"])
        self.connect_nodes(MINER, PRUNED)
        self.assert_as_miner(PRUNED)
        assert_equal(pruned.getpqinfo()["ecdsa_freeze"]["active"], True)
        self.restart_node(PRUNED, self.tracking_args(PRUNED))
        self.connect_nodes(MINER, PRUNED)
        self.assert_as_miner(PRUNED)


if __name__ == '__main__':
    PQDowngradeTest().main()
