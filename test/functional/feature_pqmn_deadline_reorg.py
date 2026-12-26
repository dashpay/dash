#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The ban at the deadline and quorumExcluded across reorganisations: a branch on which a masternode
gets its last key at T - 1 does not ban it at T, switching between the branches bans and un-bans it
with identical lists, and a reindex gives the same list."""

from test_framework.pqmn import NoClockJumpInFlight, PqKey, PqMasternode, ROLE_OPERATOR, ROLE_OWNER, ROLE_VOTING, pqai_args, setup_wallets
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

ACTIVATION_HEIGHT = 140
DEADLINE_HEIGHT = ACTIVATION_HEIGHT + 1000
SELECTION_HEIGHT = DEADLINE_HEIGHT - 144


class PqmnDeadlineReorgTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[pqai_args(ACTIVATION_HEIGHT)]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine_to(self, height):
        node = self.nodes[0]
        self.generate(node, height - node.getblockcount(), sync_fun=self.no_op)

    def listing(self, n):
        return {e["proTxHash"]: e["state"] for e in n.protx("list", "registered", True)}

    def run_test(self):
        node = self.nodes[0]
        bank, wallet = setup_wallets(self, node)
        late = PqMasternode(self, bank, wallet, 21001)
        self.mine_to(ACTIVATION_HEIGHT + 1)
        keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}

        self.mine_to(SELECTION_HEIGHT)
        assert_equal(late.state(node)["pq"]["quorumExcluded"] if "pq" in late.state(node) else None, True)
        self.mine_to(DEADLINE_HEIGHT - 2)
        fork_point = node.getbestblockhash()
        self.mine_to(DEADLINE_HEIGHT + 1)
        assert_equal(late.state(node)["PoSeBanHeight"], DEADLINE_HEIGHT)
        self.sync_blocks()
        banned_listing = self.listing(node)
        old_t1 = node.getblockhash(DEADLINE_HEIGHT - 1)

        self.log.info("Reorg: a branch where the masternode gets its full set at T-1 is not banned at T")
        node.invalidateblock(old_t1)
        assert_equal(node.getblockcount(), DEADLINE_HEIGHT - 2)
        assert_equal(node.getbestblockhash(), fork_point)
        assert_equal(late.state(node)["PoSeBanHeight"], -1)
        txid = late.pq_register({role: key.seed for role, key in keys.items()})
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1, sync_fun=self.no_op)
        assert txid in node.getblock(node.getbestblockhash())["tx"]
        assert "quorumExcluded" not in late.state(node)["pq"]
        self.generate(node, 3, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), DEADLINE_HEIGHT + 2)
        assert_equal(late.state(node)["PoSeBanHeight"], -1)
        self.sync_blocks()
        assert_equal(self.listing(self.nodes[1]), self.listing(node))
        new_listing = self.listing(node)

        self.log.info("Back to the old branch: banned at T again, quorumExcluded again")
        new_t1 = node.getblockhash(DEADLINE_HEIGHT - 1)
        node.invalidateblock(new_t1)
        node.reconsiderblock(old_t1)
        assert_equal(node.getblockcount(), DEADLINE_HEIGHT + 1)
        assert_equal(late.state(node)["PoSeBanHeight"], DEADLINE_HEIGHT)
        assert_equal(self.listing(node), banned_listing)
        self.log.info("... and forward again")
        node.reconsiderblock(new_t1)
        assert_equal(node.getblockcount(), DEADLINE_HEIGHT + 2)
        assert_equal(self.listing(node), new_listing)

        self.log.info("Restart and reindex give the same list")
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(self.listing(self.nodes[1]), new_listing)


if __name__ == '__main__':
    PqmnDeadlineReorgTest().main()
