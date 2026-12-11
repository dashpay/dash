#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The heights of the pqmn deployment: before the activation height nothing of it is valid,
also after a reorganisation back across it; from the selection height a registration
carries the keys; at the deadline masternodes without them are banned until they have them.
A node on which the deployment is active from the genesis block starts and mines."""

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
from test_framework.util import assert_equal, assert_raises_rpc_error, initialize_datadir

ACTIVATION_HEIGHT = 140
# Regtest: the deadline 1,000 blocks after pqai's activation. Its longest-lived quorum type
# (rotation, 24 blocks a cycle) lives 144 blocks: from that many blocks before the deadline a
# registration carries the keys and a masternode without them is selected for no new quorum
DEADLINE_HEIGHT = ACTIVATION_HEIGHT + 1000
QUORUM_LIFE = 144
SELECTION_HEIGHT = DEADLINE_HEIGHT - QUORUM_LIFE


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
        assert_equal((status["active"], status["activationHeight"], status["selectionHeight"], status["deadlineHeight"]),
                     (False, -1, -1, -1))
        early = PqMasternode(self, bank, wallet, 21001)
        plain = PqMasternode(self, bank, wallet, 21002)
        assert node.getblockcount() < ACTIVATION_HEIGHT - 4
        early_address = bank.getnewaddress()
        assert_rejected(node, owner_update_raw(node, bank, early, owner_key, lock_address=early_address, fee=100000,
                                               consent=early.sign_consent(early_address)), "bad-txns-type")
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
        assert_equal((status["active"], status["activationHeight"], status["selectionHeight"], status["deadlineHeight"]),
                     (True, ACTIVATION_HEIGHT, SELECTION_HEIGHT, DEADLINE_HEIGHT))

        late = PqMasternode(self, bank, wallet, 21003)
        assert "pq" not in late.state(node)
        keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        complete = PqMasternode(self, bank, wallet, 21004, {role: key.seed for role, key in keys.items()})
        self.bury(early.pq_register({"operator": operator_key.seed}, owner_key.seed))
        self.log.info("Until the selection height a registration needs no keys; from it, all three")
        self.mine_to(SELECTION_HEIGHT - 2)
        assert_equal(node.testmempoolaccept([registration_with_keys(node, bank, [])])[0]["allowed"], True)
        self.mine_to(SELECTION_HEIGHT - 1)
        assert_rejected(node, registration_with_keys(node, bank, []), "bad-protx-pq-keys-required")
        assert_rejected(node, registration_with_keys(node, bank, [owner_key, voting_key]), "bad-protx-pq-keys-required")
        reused = PqKey(node, ROLE_OPERATOR)
        assert_rejected(node, registration_with_keys(node, bank, [PqKey(node, ROLE_OWNER, reused.seed), voting_key, reused]),
                        "bad-protx-pq-key-reuse")
        assert_rejected(node, registration_with_keys(node, bank, [owner_key, PqKey(node, ROLE_VOTING, reused.seed), reused]),
                        "bad-protx-pq-key-reuse")

        self.log.info("From the selection height a masternode without every key is valid, and is not selected for new quorums: "
                      "the simplified list has it as not valid")
        status = node.protx("pq_status")
        assert_equal((status["total"], status["valid"], status["fullSet"], status["validFullSet"], status["validFullSetRegular"]),
                     (4, 4, 2, 2, 2))

        def simplified(height):
            diff = node.protx("diff", 1, height)
            return {entry["proRegTxHash"]: entry["isValid"] for entry in diff["mnList"]}

        self.mine_to(SELECTION_HEIGHT - 1)
        for mn in (early, plain, late, complete):
            assert "quorumExcluded" not in mn.state(node).get("pq", {})
        assert all(simplified(SELECTION_HEIGHT - 1)[mn.pro_tx_hash] for mn in (early, plain, late, complete))
        self.mine_to(SELECTION_HEIGHT)
        for mn, excluded in ((early, False), (complete, False), (plain, True), (late, True)):
            assert_equal(mn.state(node)["PoSeBanHeight"], -1)
            assert_equal(mn.state(node).get("pq", {}).get("quorumExcluded", False), excluded)
            assert_equal(simplified(SELECTION_HEIGHT)[mn.pro_tx_hash], not excluded)
        assert_equal(node.masternode("count")["enabled"], 4)
        # (registering mines blocks: the steps at the height before the selection height are done)
        keyless = PqMasternode.__new__(PqMasternode)
        assert_raises_rpc_error(None, "bad-protx-pq-keys-required", PqMasternode.__init__, keyless, self, bank, wallet, 21009)
        self.log.info("... until it has its keys, from the block that gives it the last one")
        late_keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        self.bury(late.pq_register({"owner": late_keys["owner"].seed, "voting": late_keys["voting"].seed}))
        assert_equal(late.state(node)["pq"]["quorumExcluded"], True)
        txid = late.pq_register({"operator": late_keys["operator"].seed}, late_keys["owner"].seed)
        self.bury(txid)
        assert "quorumExcluded" not in late.state(node)["pq"]
        assert_equal(simplified(node.getblockcount())[late.pro_tx_hash], True)
        self.log.info("... and again if it loses one: the owner appoints another operator")
        late.bls = wallet.bls("generate")
        self.bury(wallet.protx("update_registrar", late.pro_tx_hash, late.bls["public"], "", "", late.fee_address, True,
                               late_keys["owner"].seed))
        assert_equal(late.state(node)["pq"]["quorumExcluded"], True)

        self.log.info("At the deadline a masternode without every key is banned; with every key it is not")
        self.mine_to(DEADLINE_HEIGHT - 1)
        for mn in (early, plain, complete):
            assert_equal(mn.state(node)["PoSeBanHeight"], -1)
        self.mine_to(DEADLINE_HEIGHT)
        for mn in (early, complete):
            assert_equal(mn.state(node)["PoSeBanHeight"], -1)
        assert_equal(plain.state(node)["PoSeBanHeight"], DEADLINE_HEIGHT)
        # `late` was banned when its operator was replaced, as a masternode always is
        assert late.state(node)["PoSeBanHeight"] < DEADLINE_HEIGHT
        status = node.protx("pq_status")
        assert_equal((status["total"], status["valid"], status["fullSet"], status["validFullSet"]), (4, 2, 2, 2))

        self.log.info("An update of the service does not revive it while a key is missing")
        self.bury(wallet.protx("update_service", plain.pro_tx_hash, [plain.service], plain.bls["secret"], "", plain.fee_address))
        assert_equal(plain.state(node)["PoSeBanHeight"], DEADLINE_HEIGHT)
        plain_keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        self.bury(plain.pq_register({"owner": plain_keys["owner"].seed, "voting": plain_keys["voting"].seed}))
        self.bury(wallet.protx("update_service", plain.pro_tx_hash, [plain.service], plain.bls["secret"], "", plain.fee_address))
        assert_equal(plain.state(node)["PoSeBanHeight"], DEADLINE_HEIGHT)
        self.log.info("... and does with all of them")
        self.bury(plain.pq_register({"operator": plain_keys["operator"].seed}, plain_keys["owner"].seed))
        assert_equal(plain.state(node)["PoSeBanHeight"], DEADLINE_HEIGHT)
        self.bury(wallet.protx("update_service", plain.pro_tx_hash, [plain.service], plain.bls["secret"], "", plain.fee_address,
                               True, plain_keys["operator"].seed))
        assert_equal(plain.state(node)["PoSeBanHeight"], -1)
        assert_equal(plain.state(node)["PoSeRevivedHeight"], node.getblockcount())
        assert late.state(node)["PoSeBanHeight"] < DEADLINE_HEIGHT

        self.log.info("A node that validates the chain anew bans and revives the same masternodes")

        def listing(n):
            return {entry["proTxHash"]: entry["state"] for entry in n.protx("list", "registered", True)}

        self.sync_all()
        expected = listing(node)
        assert_equal(listing(self.nodes[1]), expected)
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(listing(self.nodes[1]), expected)

        self.log.info("A node on which pqai is active from the genesis block starts, reports its heights and mines")
        index = len(self.nodes)
        initialize_datadir(self.options.tmpdir, index, self.chain)
        self.add_nodes(1, extra_args=[["-vbparams=pqai:-1:999999999999"]])
        self.start_node(index)
        genesis_active = self.nodes[index]
        status = genesis_active.protx("pq_status")
        assert_equal((status["active"], status["activationHeight"], status["deadlineHeight"]), (True, 0, 1000))
        self.generate(genesis_active, 1, sync_fun=self.no_op)
        assert_equal(genesis_active.getblockcount(), 1)

if __name__ == '__main__':
    PqmnActivationTest().main()
