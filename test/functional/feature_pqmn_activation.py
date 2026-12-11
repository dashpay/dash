#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The activation of lattice masternode keys: before the activation height nothing of them is
valid, also after a reorganisation back across it; from it on they are."""

from test_framework.pqmn import (
    NoClockJumpInFlight,
    PqKey,
    PqMasternode,
    ROLE_OPERATOR,
    ROLE_OWNER,
    ROLE_VOTING,
    assert_rejected,
    owner_update_raw,
    pqai_args,
    registration_with_keys,
    setup_wallets,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ACTIVATION_HEIGHT = 140


class PqmnActivationTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[pqai_args(ACTIVATION_HEIGHT)]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def bury(self, txid):
        self.bury_tx(self.nodes[0], txid)

    def mine_to(self, height):
        node = self.nodes[0]
        assert node.getblockcount() <= height
        self.generate(node, height - node.getblockcount())

    def run_test(self):
        node = self.nodes[0]
        bank, wallet = setup_wallets(self, node)
        owner_key, voting_key, operator_key = (PqKey(node, role) for role in (ROLE_OWNER, ROLE_VOTING, ROLE_OPERATOR))

        self.log.info("Before the activation height: no ProUpPqTx, no registration with keys, in the mempool or in a block")
        info = node.getdeploymentinfo()["deployments"]["pqai"]
        assert_equal((info["type"], info["active"]), ("bip9", False))
        status = node.protx("pq_status")
        assert_equal((status["active"], status["activationHeight"]), (False, -1))
        early = PqMasternode(self, bank, wallet, 21001)
        plain = PqMasternode(self, bank, wallet, 21002)
        assert node.getblockcount() < ACTIVATION_HEIGHT - 4
        assert_rejected(node, owner_update_raw(node, bank, early, owner_key, fee=100000), "bad-txns-type")
        assert_rejected(node, registration_with_keys(node, bank, [voting_key]), "bad-protx-payload")
        assert_rejected(node, registration_with_keys(node, bank, [owner_key, voting_key, operator_key]), "bad-txns-payload-oversize")
        assert_raises_rpc_error(None, "bad-tx-type-check", early.pq_register, {"owner": owner_key.seed})

        self.log.info("The block at the activation height is the first that can have them")
        self.mine_to(ACTIVATION_HEIGHT - 2)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], False)
        assert_raises_rpc_error(None, "bad-tx-type-check", early.pq_register, {"owner": owner_key.seed})
        self.mine_to(ACTIVATION_HEIGHT - 1)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], True)
        bootstrap = early.pq_register({"owner": owner_key.seed, "voting": voting_key.seed})
        raw_bootstrap = node.getrawtransaction(bootstrap)
        self.bury(bootstrap)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT)
        assert_equal(early.state(node)["pq"]["ownerKeyId"], owner_key.key_id_hex)

        self.log.info("A reorganisation back across the activation height takes them out of the mempool again")
        before_activation = node.getblockhash(ACTIVATION_HEIGHT - 1)
        node.invalidateblock(before_activation)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 2)
        assert bootstrap not in node.getrawmempool()
        assert "pq" not in early.state(node)
        # (before the activation no payload is larger than it ever was: two key entries are)
        assert_raises_rpc_error(-26, "bad-txns-payload-oversize", node.sendrawtransaction, raw_bootstrap)
        node.reconsiderblock(before_activation)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT)
        assert_equal(early.state(node)["pq"]["ownerKeyId"], owner_key.key_id_hex)
        self.sync_all()
        status = node.protx("pq_status")
        assert_equal((status["active"], status["activationHeight"]), (True, ACTIVATION_HEIGHT))

        self.log.info("A registration carries keys from then on; the operator's key is not the owner's or the voting key")
        reused = PqKey(node, ROLE_OPERATOR)
        assert_rejected(node, registration_with_keys(node, bank, [PqKey(node, ROLE_OWNER, reused.seed), voting_key, reused]),
                        "bad-protx-pq-key-reuse")
        assert_rejected(node, registration_with_keys(node, bank, [owner_key, PqKey(node, ROLE_VOTING, reused.seed), reused]),
                        "bad-protx-pq-key-reuse")
        keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        complete = PqMasternode(self, bank, wallet, 21004, {role: key.seed for role, key in keys.items()})
        assert_equal([complete.state(node)["pq"][f"{role}KeyId"] for role in keys], [key.key_id_hex for key in keys.values()])
        assert "pq" not in plain.state(node)

        self.log.info("A node that validates the chain anew has the same list")

        def listing(n):
            return {entry["proTxHash"]: entry["state"] for entry in n.protx("list", "registered", True)}

        self.sync_all()
        expected = listing(node)
        assert_equal(listing(self.nodes[1]), expected)
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(listing(self.nodes[1]), expected)


if __name__ == '__main__':
    PqmnActivationTest().main()
