#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that pqai2 is in force only where pqai is active too.

pqai2 (bit 17) is in force for a block only where pqai (bit 16) is active for it too. Here bit 17
becomes active first and bit 16 later: the top-level "active" and "height" of pqai2 in
getdeploymentinfo and the rules of getblocktemplate follow the later one, while "bip9" reports the
deployment's own state.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal

PQAI2_HEIGHT = 150
PQAI_HEIGHT = 170
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
]
ARGS = COMMON_ARGS + [
    f"-vbparams=pqai:0:999999999999:{PQAI_HEIGHT}:10:8:6:5:0",
    f"-vbparams=pqai2:0:999999999999:{PQAI2_HEIGHT}:10:8:6:5:0",
]


class Pqai2InForceTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [ARGS]

    def check_deployments(self, node):
        """What getdeploymentinfo and getblocktemplate say of pqai2 for the block after the tip"""
        height = node.getblockcount() + 1
        own_active = height >= PQAI2_HEIGHT
        in_force = height >= PQAI_HEIGHT
        deployments = node.getdeploymentinfo()["deployments"]
        pqai2 = deployments["pqai2"]
        assert_equal(pqai2["bip9"]["status_next"] == "active", own_active)
        assert_equal(pqai2["bip9"].get("since") == PQAI2_HEIGHT, own_active and node.getblockcount() >= PQAI2_HEIGHT)
        assert_equal(pqai2["active"], in_force)
        assert_equal(pqai2.get("height"), PQAI_HEIGHT if in_force else None)
        assert_equal(deployments["pqai"]["active"], in_force)
        tmpl = node.getblocktemplate()
        assert_equal("pqai2" in tmpl["rules"], in_force)
        assert_equal("pqai" in tmpl["rules"], in_force)
        if own_active:
            assert "pqai2" not in tmpl["vbavailable"]

    def check_history(self, node):
        """getdeploymentinfo at a given block reports pqai2 for the block after it"""
        for height in range(PQAI_HEIGHT - 3, PQAI_HEIGHT + 2):
            pqai2 = node.getdeploymentinfo(node.getblockhash(height - 1))["deployments"]["pqai2"]
            assert_equal(pqai2["bip9"]["status_next"], "active")
            assert_equal(pqai2["active"], height >= PQAI_HEIGHT)
            assert_equal(pqai2.get("height"), PQAI_HEIGHT if height >= PQAI_HEIGHT else None)

    def run_test(self):
        node = self.nodes[0]
        self.log.info("A node refuses to start where pqai2 is scheduled and pqai is never active")
        self.stop_node(0)
        node.assert_start_raises_init_error(
            extra_args=COMMON_ARGS + ["-vbparams=pqai:-2:999999999999"],
            expected_msg="Error: The pqai2 deployment is scheduled and pqai is never active",
            match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0)

        self.log.info("Bit 17 activates alone; pqai2 is in force from the block for which bit 16 is active too")
        self.generate(node, PQAI2_HEIGHT - 5)
        while node.getblockcount() < PQAI_HEIGHT + 3:
            self.check_deployments(node)
            self.generate(node, 1)
        self.check_deployments(node)
        self.check_history(node)
        tip = node.getbestblockhash()

        self.log.info("A reorganisation across the first block for which pqai2 is in force, and back")
        fork = node.getblockhash(PQAI_HEIGHT - 1)
        node.invalidateblock(fork)
        while node.getblockcount() < PQAI_HEIGHT + 1:
            self.check_deployments(node)
            self.generatetodescriptor(node, 1, "raw(51)")
        self.check_deployments(node)
        self.check_history(node)
        node.reconsiderblock(fork)
        assert_equal(node.getbestblockhash(), tip)
        self.check_deployments(node)

        self.log.info("A restart gives the same answers")
        self.restart_node(0)
        assert_equal(node.getbestblockhash(), tip)
        self.check_deployments(node)
        self.check_history(node)


if __name__ == '__main__':
    Pqai2InForceTest().main()
