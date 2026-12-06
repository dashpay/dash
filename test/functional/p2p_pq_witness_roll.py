#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A network takes the schedule of post-quantum outputs up one node at a time.

Three nodes in a line, the first of which mines, start without the deployment and are
restarted with it one after the other, as a devnet or a testnet is that rolls an option. A
node that has the schedule and a node that does not speak the same protocol version, and
until witnesses are active there is nothing with a witness to ask for: transactions and
blocks go both ways between them at every step of the roll. A request for witnesses is one
that a node without the schedule does not know and leaves unanswered, so none is sent
before the activation.

Once every node has the schedule the miner's blocks signal, the deployment activates, and a
spend of a post-quantum output crosses the network with its witness.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than

WINDOW = 10
PQ_ARGS = [f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0"]
# A node without the schedule: on this chain the deployment never starts
NO_SCHEDULE = ["-vbparams=pqai2:-2:0"]


class PQWitnessRollTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 3
        self.extra_args = [NO_SCHEDULE] * 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_line()

    def connect_line(self):
        self.connect_nodes(1, 0)
        self.connect_nodes(2, 1)

    def crosses(self, sender, label):
        """A payment made on one end reaches the pool of every node, and a block with it every node."""
        txid = sender.sendtoaddress(sender.getnewaddress(), Decimal("0.1"))
        self.sync_mempools(timeout=60)
        assert all(txid in node.getrawmempool() for node in self.nodes)
        block = self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(timeout=60))[0]
        assert all(node.getbestblockhash() == block for node in self.nodes)
        self.log.info(f"  {label}: a payment and its block reached every node")

    def run_test(self):
        miner, middle, far = self.nodes
        # Coins at both ends
        miner.sendtoaddress(far.getnewaddress(), 10)
        self.generate(miner, 1, sync_fun=self.sync_all)

        self.log.info("No node has the schedule")
        self.crosses(miner, "from the miner")
        self.crosses(far, "to the miner")

        for index, name in ((1, "the node in the middle"), (2, "the node at the far end"), (0, "the miner")):
            self.log.info(f"{name} is restarted with the schedule")
            self.restart_node(index, extra_args=PQ_ARGS)
            self.connect_line()
            assert_equal(self.nodes[index].getpqinfo()["active"], False)
            self.crosses(miner, "from the miner")
            self.crosses(far, "to the miner")

        self.log.info("Every node has it: the miner's blocks signal, and the deployment activates")
        blocks = 0
        while not miner.getpqinfo()["active"]:
            self.generate(miner, 1, sync_fun=self.sync_blocks)
            blocks += 1
            assert blocks <= 4 * WINDOW
        assert all(node.getpqinfo()["active"] for node in self.nodes)
        self.crosses(far, "an ordinary payment")

        self.log.info("A spend of a post-quantum output crosses the network with its witness")
        address = far.pqgetnewaddress()
        paid = far.sendtoaddress(address, 2)
        self.sync_mempools(timeout=60)
        self.generate(miner, 1, sync_fun=self.sync_blocks)
        vout = next(o["n"] for o in far.gettransaction(paid, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == address)
        raw = far.createrawtransaction([{"txid": paid, "vout": vout}], {far.getnewaddress(): Decimal("1.999")})
        signed = far.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        spend = far.sendrawtransaction(signed["hex"])
        self.sync_mempools(timeout=60)
        with_witness = miner.getrawtransaction(spend, True)
        assert "txinwitness" in with_witness["vin"][0]
        block = self.generate(miner, 1, sync_fun=self.sync_blocks)[0]
        stored = far.getblock(block, 1)
        assert_greater_than(stored["size"], stored["strippedsize"])
        assert spend in stored["tx"]


if __name__ == '__main__':
    PQWitnessRollTest().main()
