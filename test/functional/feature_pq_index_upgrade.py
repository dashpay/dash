#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Keep or refuse an address or spent index written by a node that files no post-quantum addresses."""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

ADDRESS = "tdash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7w4yukl"
INDEXES = ["-addressindex", "-spentindex"]
# Without the schedule a node files no post-quantum addresses, as a release that does not schedule
# the outputs. Its blocks signal the deployment, so that with the schedule the outputs are active
# from height 125.
UNSCHEDULED = ["-vbparams=pqai2:-2:0", f"-blockversion={0x20000000 | (1 << 17)}"]
SCHEDULED = ["-vbparams=pqai2:0:999999999999:125:1:1:1:5:0"]


class PqIndexUpgradeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [INDEXES + UNSCHEDULED]

    def wait_for_indexes(self, height):
        node = self.nodes[0]
        self.wait_until(lambda: all(node.getindexinfo()[flag[1:]] == {"synced": True, "best_block_height": height}
                                    for flag in INDEXES))

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)

        self.log.info("An index that ends before activation is kept")
        self.generate(wallet, 120)
        self.wait_for_indexes(120)
        balance = node.getaddressbalance(wallet.get_address())
        self.restart_node(0, INDEXES + SCHEDULED)
        self.wait_for_indexes(120)
        assert_equal(node.getaddressbalance(wallet.get_address()), balance)
        self.generate(node, 5)
        assert node.getdeploymentinfo()["deployments"]["pqai2"]["active"]
        paid = self.generatetoaddress(node, 1, ADDRESS)[0]
        self.wait_for_indexes(126)
        coinbase = node.getblock(paid)["tx"][0]
        assert_equal(node.getaddresstxids(ADDRESS), [coinbase])
        self.restart_node(0, INDEXES + SCHEDULED)
        self.wait_for_indexes(126)
        assert_equal(node.getaddresstxids(ADDRESS), [coinbase])

        self.log.info("An index that a node without the schedule advanced past activation is refused")
        self.restart_node(0, INDEXES + UNSCHEDULED + ["-reindex"])
        self.wait_for_indexes(126)
        self.stop_node(0)
        for flag in INDEXES:
            node.assert_start_raises_init_error(
                [flag] + SCHEDULED,
                f"Error: {flag[1:]}: this index lacks the post-quantum addresses of blocks it holds. "
                "Please restart with -reindex to rebuild it.",
                match=ErrorMatch.FULL_TEXT)
        self.start_node(0, INDEXES + SCHEDULED + ["-reindex"])
        self.wait_for_indexes(126)
        assert_equal(node.getaddresstxids(ADDRESS), [coinbase])


if __name__ == '__main__':
    PqIndexUpgradeTest().main()
