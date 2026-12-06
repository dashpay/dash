#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The tripwire across versions of the software.

Which block holds a tripwire proof is kept on the block index. A version that
does not know the tripwire follows the same chain, records nothing and checks
none of the rules that come with post-quantum outputs. A node that ran such a
version for a while, in whatever order with this one, connects the blocks of
that time again when it is back, and so comes to the state every other node
has: with the proof spent while it was away, before it went, on a chain it
left again while it was away, with the chain state rebuilt, on a pruned node
that still has those blocks, and on one that has not, which says how to get
them. A node that is killed before it wrote the block it connected connects
it again like any node. A node that is started with other parameters for the
retirement connects its blocks again as well, and refuses what they refuse.

--untracking-dashd names a dashd without the tripwire code to run in between.
With it the test also has a node follow a chain that only such a version
accepts. Without it this dashd runs with -pqtestuntracked, which records
nothing but checks every rule.
"""

from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_greater_than

WINDOW = 10
GRACE = 12
RETIRED = "mandatory-script-verify-flag-failed (Spend relies on ECDSA alone after ECDSA was retired)"

MINER, BETWEEN, BEFORE, REBUILT, PRUNED, KILLED, RIVAL = range(7)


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
                            help="A dashd without the tripwire code, to run between two runs of this one")

    def set_test_params(self):
        self.num_nodes = 7
        self.tripwire_key = ECKey()
        self.tripwire_key.generate()
        self.pq_args = [
            f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
            f"-pqretirementgrace={GRACE}",
            f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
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
        """Restart a node on a version that does not know the tripwire."""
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

    def assert_as_miner(self, index):
        miner, node = self.nodes[MINER], self.nodes[index]
        self.sync_blocks([miner, node])
        assert_equal(node.getpqinfo(), miner.getpqinfo())

    def run_test(self):
        miner = self.nodes[MINER]
        rival = self.nodes[RIVAL]
        self.own_binary = miner.binary
        self.connected = list(range(self.num_nodes))
        key = self.tripwire_key
        tripwire_script = key_to_p2pkh_script(key.get_pubkey().get_bytes())
        sink = bytes.fromhex(miner.getaddressinfo(miner.getnewaddress())["scriptPubKey"])
        legacy_key = ECKey()
        legacy_key.generate()
        legacy_script = key_to_p2pkh_script(legacy_key.get_pubkey().get_bytes())

        self.mine(110)
        while not miner.getpqinfo()["active"]:
            self.mine()
        bounty = self.fund_script(tripwire_script, 5 * COIN)
        legacy_coin = self.fund_script(legacy_script, 3 * COIN)
        early_coin = self.fund_script(legacy_script, 2 * COIN)
        self.mine(2)
        for index in self.connected:
            assert_equal(self.nodes[index].getpqinfo()["active"], True)
            assert "tripwire_height" not in self.nodes[index].getpqinfo()

        self.log.info("Three nodes move to a version without the tripwire code, one loses its connection")
        self.disconnect_nodes(MINER, RIVAL)
        self.disconnect_nodes(MINER, KILLED)
        self.connected = [MINER, BETWEEN, BEFORE, REBUILT, PRUNED]
        away = [BETWEEN, REBUILT, PRUNED]
        for index in away:
            self.run_untracking(index)
        self.mine()

        self.log.info("The tripwire is spent on a chain that a longer one without the spend replaces")
        proof = p2pkh_spend(key, *bounty, 5 * COIN, CScript(sink))
        proof_txid = miner.sendrawtransaction(proof)
        left_block = self.mine()[0]
        assert_equal(miner.getpqinfo()["tripwire_height"], miner.getblockcount())
        self.generate(rival, 4, sync_fun=self.no_op)
        self.connect_nodes(MINER, RIVAL)
        self.connected.append(RIVAL)
        self.sync_blocks([self.nodes[i] for i in self.connected])
        assert_equal(miner.getbestblockhash(), rival.getbestblockhash())
        assert left_block not in [miner.getblockhash(h) for h in range(miner.getblockcount() - 5, miner.getblockcount() + 1)]
        assert "tripwire_height" not in miner.getpqinfo()

        self.log.info("It is spent again on the chain that won")
        if proof_txid not in miner.getrawmempool():
            miner.sendrawtransaction(proof)
        self.mine()
        tripwire_height = miner.getblockcount()
        assert_equal(miner.getpqinfo()["tripwire_height"], tripwire_height)
        assert_equal(miner.getpqinfo()["retirement_height"], tripwire_height + GRACE)
        self.assert_as_miner(BEFORE)
        self.assert_as_miner(RIVAL)

        self.log.info("A node that is killed before it wrote the block it connected")
        killed = self.nodes[KILLED]
        self.connect_nodes(MINER, KILLED)
        self.wait_until(lambda: killed.getbestblockhash() == miner.getbestblockhash())
        killed.kill_process()
        self.start_node(KILLED, self.pq_args)
        # What it had connected was in memory only
        assert_greater_than(tripwire_height, killed.getblockcount())
        self.connect_nodes(MINER, KILLED)
        self.connected.append(KILLED)
        self.assert_as_miner(KILLED)

        self.log.info("A node that saw the spend and then runs the other version for a while")
        self.run_untracking(BEFORE)
        self.mine(2)
        self.run_tracking(BEFORE)
        self.assert_as_miner(BEFORE)

        self.log.info("A node that was away while the tripwire was spent, left again and spent again")
        with self.nodes[BETWEEN].assert_debug_log(expected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.run_tracking(BETWEEN)
        self.assert_as_miner(BETWEEN)
        assert_equal(self.nodes[BETWEEN].getpqinfo()["tripwire_height"], tripwire_height)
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
        assert_equal(self.nodes[PRUNED].getpqinfo()["tripwire_height"], tripwire_height)

        self.log.info("A node that is started with another grace period connects its blocks again under it")
        # A spend that rests on ECDSA alone, in a block of the grace period
        miner.sendrawtransaction(p2pkh_spend(legacy_key, *early_coin, 2 * COIN, CScript(sink)))
        spend_block = self.mine()[0]
        spend_height = miner.getblockcount()
        assert_greater_than(tripwire_height + GRACE, spend_height)
        self.mine()
        # With a grace period that ended at that block, the block is one this node refuses.
        # What it recorded of its blocks was recorded under the other grace period.
        self.connected.remove(RIVAL)
        shorter = [arg for arg in self.pq_args if not arg.startswith("-pqretirementgrace")] + [f"-pqretirementgrace={spend_height - tripwire_height}"]
        with rival.assert_debug_log(expected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(RIVAL, shorter)
            self.wait_until(lambda: rival.getblockcount() == spend_height - 1)
        assert_equal(rival.getpqinfo()["retirement_height"], spend_height)
        assert_equal(rival.getblock(spend_block)["confirmations"], -1)
        # Under the grace period of the others it is their chain again
        with rival.assert_debug_log(expected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(RIVAL, self.pq_args)
        rival.reconsiderblock(spend_block)
        self.connect_nodes(MINER, RIVAL)
        self.connected.append(RIVAL)
        self.assert_as_miner(RIVAL)

        self.log.info("After the grace period every one of them refuses what the others refuse")
        self.mine(GRACE)
        legacy_spend = p2pkh_spend(legacy_key, *legacy_coin, 3 * COIN, CScript(sink))
        for index in self.connected:
            node = self.nodes[index]
            assert_equal(node.getpqinfo()["ecdsa_retired"], True)
            assert_equal(node.testmempoolaccept([legacy_spend])[0]["reject-reason"], RETIRED)
        self.mine()
        for index in self.connected:
            assert_equal(self.nodes[index].getbestblockhash(), miner.getbestblockhash())

        if self.options.untracking_dashd:
            self.log.info("A node that followed a chain this version refuses, while it ran the other one, leaves that chain")
            before = self.nodes[BEFORE]
            self.run_untracking(BEFORE)
            self.disconnect_nodes(MINER, BEFORE)
            # The other version knows nothing of the retirement: it takes a spend that rests on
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
            r"was connected by a version that does not track the post-quantum tripwire.*no longer on disk. Restart with -reindex \(-reindex-chainstate cannot be used on a pruned node\)",
            match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(PRUNED, self.tracking_args(PRUNED) + ["-reindex"])
        self.connect_nodes(MINER, PRUNED)
        self.assert_as_miner(PRUNED)
        assert_equal(pruned.getpqinfo()["tripwire_height"], tripwire_height)
        assert_equal(pruned.getpqinfo()["ecdsa_retired"], True)
        self.restart_node(PRUNED, self.tracking_args(PRUNED))
        self.connect_nodes(MINER, PRUNED)
        self.assert_as_miner(PRUNED)


if __name__ == '__main__':
    PQDowngradeTest().main()
