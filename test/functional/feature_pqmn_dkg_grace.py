#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A masternode whose entry names an operator lattice key that its node does not have yet.

Its operator registered the key and has not restarted the node with -masternodepqkey. For a time
after the registration (the mnauth grace, 48 blocks on regtest) its peers accept its BLS key alone, so that it
stays a verified member of its quorums and is not punished in the next DKG, and `masternode
status` and its log tell the operator what is missing and from which height it counts."""

import time

from test_framework.pqmn import pqai_args, PqKey, ROLE_OPERATOR, NoClockJumpInFlight, mnauth_required_height
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, p2p_port

PQMN_HEIGHT = 150
MNAUTH_GRACE = 48  # regtest's


class PqmnDkgGraceTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(6, 5, [["-testactivationheight=dip0024@9999", pqai_args(PQMN_HEIGHT), "-debug=net"]] * 6)
        self.set_dash_llmq_test_params(5, 3)
        self.delay_v20_and_mn_rr(height=9999)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_23_QUORUM_POSE", 0)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        while node.getblockcount() < PQMN_HEIGHT:
            self.bump_mocktime(1)
            self.generate(node, 1)
        fee = node.getnewaddress()
        node.sendtoaddress(fee, 1)
        self.bump_mocktime(1)
        self.generate(node, 1)

        self.log.info("A quorum with all five, before anything changes")
        self.mine_quorum()

        mn = self.mninfo[0]
        key = PqKey(node, ROLE_OPERATOR)
        registration = node.protx("pq_register_operator", mn.proTxHash, mn.keyOperator, key.seed, "", fee)
        self.bump_mocktime(1)
        self.generate(node, 1)
        self.log.info("An operator lattice key is registered and the masternode's node runs on without -masternodepqkey")
        before = node.protx("info", mn.proTxHash)["state"]["PoSePenalty"]
        # its node restarts (any restart, or any new quorum connection, has the same effect)
        self.restart_node(mn.nodeIdx, extra_args=self._masternode_start_args(mn))
        force_finish_mnsync(self.nodes[mn.nodeIdx])
        for other in self.mninfo:
            if other is not mn:
                self.connect_nodes(mn.nodeIdx, other.nodeIdx)
        self.connect_nodes(mn.nodeIdx, 0)

        self.log.info("The next DKG goes by blocks and time alone, and the masternode takes part as a verified member")
        skip = 24 - (node.getblockcount() % 24)
        self.bump_mocktime(skip)
        self.generate(node, skip)
        for _ in range(12):
            time.sleep(4)
            self.bump_mocktime(1)
            self.generate(node, 1)
        for _ in range(10):
            time.sleep(2)
            self.bump_mocktime(1)
            self.generate(node, 1)
            if node.protx("info", mn.proTxHash)["state"]["PoSePenalty"] > before:
                break
        mn_node = self.nodes[mn.nodeIdx]
        others = [m for m in self.mninfo if m is not mn]
        assert_equal(sum(open(m.get_node(self).debug_log_path, encoding="utf-8").read().count("DKG message from non-verified peer")
                         for m in others), 0)
        assert_equal(node.protx("info", mn.proTxHash)["state"]["PoSePenalty"], before)
        newest = node.quorum("list", 1)["llmq_test"][0]
        assert_equal([m["valid"] for m in node.quorum("info", 100, newest)["members"]], [True] * 5)
        # (in the grace a peer drops it at a random time; it is then connected again and authenticated anew)
        for m in others:
            def verified_by(m=m):
                m_node = m.get_node(self)
                if any(p.get("verified_proregtx_hash") == mn.proTxHash for p in m_node.getpeerinfo()):
                    return True
                m_addr, mn_addr = f"127.0.0.1:{p2p_port(m.nodeIdx)}", f"127.0.0.1:{p2p_port(mn.nodeIdx)}"
                if not any(p["addr"] == m_addr for p in mn_node.getpeerinfo()) and \
                        not any(p["addr"] == mn_addr for p in m_node.getpeerinfo()):
                    mn_node.addnode(m_addr, "onetry")
                return False
            self.wait_until(verified_by)

        self.log.info("The masternode says what is missing and from when it counts")
        status = mn_node.masternode("status")["pqOperatorKey"]
        registered_at = node.getblockcount() - node.getrawtransaction(registration, 1)["confirmations"] + 1
        assert_equal((status["registeredKeyId"], status["missing"], status["requiredFromHeight"]),
                     (key.key_id_hex, True, mnauth_required_height(registered_at, MNAUTH_GRACE)))
        assert status["status"].startswith("MISSING")
        with mn_node.assert_debug_log(["WARNING: operator lattice key MISSING"]):
            self.bump_mocktime(1)
            self.generate(node, 1)


if __name__ == '__main__':
    PqmnDkgGraceTest().main()
