#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Provider transactions under the ECDSA freeze on a chain where masternodes have lattice keys.

Once the freeze is active only lattice keys authorise a provider transaction: the operator's
lattice key its service update and revocation, the owner's lattice key its registrar update,
its key registrations and its withdrawal address. Neither the ECDSA owner key nor the BLS12-381
operator key authorises anything, so neither hands a masternode, or its collateral through the
freeze exemption of a withdrawal address in force, to whoever forges it.
"""

from decimal import Decimal

from test_framework.address import script_to_p2sh
from test_framework.asset_locks import AssetLocksMixin
from test_framework.blocktools import TIME_GENESIS_BLOCK
from test_framework.pqmn import PqKey, PqMasternode, ROLE_OPERATOR, ROLE_OWNER, ROLE_VOTING, pqai_args
from test_framework.script import CScript, OP_EQUAL, OP_HASH160, hash160
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

WINDOW = 10
PQMN_HEIGHT = 400
FREEZE_START = TIME_GENESIS_BLOCK + 2_000_000
FROZEN = "mandatory-script-verify-flag-failed (Spend of more than 100 DASH relies on ECDSA alone after the ECDSA freeze)"


class EcdsaFreezeProTxTest(AssetLocksMixin, DashTestFramework):
    def set_test_params(self):
        self.set_asset_locks_test_params([
            f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
            f"-vbparams=ecdsa_freeze:{FREEZE_START}:9999999999:0:{WINDOW}:8:8:5:0",
            pqai_args(PQMN_HEIGHT),
        ])

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        self.set_sporks()
        for _ in range(2):
            self.dynamically_add_masternode(evo=True)
        while not node.getdeploymentinfo()["deployments"]["pqai"]["active"]:
            self.generate(node, 1)

        self.log.info("Masternodes with all their lattice keys, with an owner key alone, and with none")
        full = PqMasternode(self, node, node, 22001)
        full.owner_key = PqKey(node, ROLE_OWNER)
        full.operator_key = PqKey(node, ROLE_OPERATOR)
        self.bury_tx(node, full.pq_register({"owner": full.owner_key.seed, "voting": PqKey(node, ROLE_VOTING).seed,
                                             "operator": full.operator_key.seed}))
        owner_only = PqMasternode(self, node, node, 22002)
        owner_only.owner_key = PqKey(node, ROLE_OWNER)
        self.bury_tx(node, owner_only.pq_register({"owner": owner_only.owner_key.seed}))
        bare = PqMasternode(self, node, node, 22003)
        waiting_mn = PqMasternode(self, node, node, 22004)

        pq_fee = node.pqgetnewaddress()
        bare_fees = [node.pqgetnewaddress() for _ in range(2)]
        withdrawal_fee = node.getnewaddress()
        node.sendmany("", {pq_fee: 5, bare_fees[0]: 1, bare_fees[1]: 1, withdrawal_fee: 5})
        self.generate(node, 1)
        withdrawal_fee_coin = next(u for u in node.listunspent() if u["address"] == withdrawal_fee)
        node.lockunspent(False, [{"txid": withdrawal_fee_coin["txid"], "vout": withdrawal_fee_coin["vout"]}])

        self.log.info("An ECDSA owner's key registration waiting in the mempool when the freeze activates leaves it")
        waiting = waiting_mn.pq_register({"owner": PqKey(node, ROLE_OWNER).seed})
        self.sync_mempools()
        self.bump_mocktime(FREEZE_START - self.mocktime, update_schedulers=False)
        while not node.getpqinfo()["ecdsa_freeze"]["active"]:
            self.bump_mocktime(1)
            self.generateblock(node, node.getnewaddress(), [])
        self.sync_blocks()
        assert waiting not in node.getrawmempool()
        assert "pq" not in waiting_mn.state(node)

        self.log.info("The lattice keys alone authorise service updates, registrar updates and revocations")
        node.protx("update_service", full.pro_tx_hash, ["127.0.0.1:22999"], full.bls["secret"], "", pq_fee, True,
                   full.operator_key.seed)
        self.generate(node, 1)
        node.protx("update_registrar", full.pro_tx_hash, "", "", node.getnewaddress(), pq_fee, True, full.owner_key.seed)
        self.generate(node, 1)

        self.log.info("Without them the BLS12-381 operator key and the ECDSA owner key authorise nothing")
        assert_raises_rpc_error(None, "bad-protx-bls-retired", node.protx, "update_service", bare.pro_tx_hash,
                                ["127.0.0.1:22998"], bare.bls["secret"], "", pq_fee)
        assert_raises_rpc_error(None, "bad-protx-bls-retired", node.protx, "revoke", bare.pro_tx_hash,
                                bare.bls["secret"], 1, pq_fee)
        assert_raises_rpc_error(None, "bad-protx-ecdsa-retired", node.protx, "update_registrar", bare.pro_tx_hash,
                                "", "", node.getnewaddress(), pq_fee)

        self.log.info("A forger of the ECDSA owner key cannot give the masternode an owner and a withdrawal address of its own")
        direct = self.withdrawal(bare, node.pqgetnewaddress(), node.listunspent(query_options={"maximumAmount": 5})[0])
        assert_equal(node.testmempoolaccept([direct])[0]["reject-reason"], FROZEN)
        hash_lock = script_to_p2sh(CScript([OP_HASH160, hash160(b"attacker-p2sh-hashlock-secret-32"), OP_EQUAL]))
        assert_raises_rpc_error(None, "bad-protx-pq-auth-retired", bare.pq_register, {"owner": PqKey(node, ROLE_OWNER).seed},
                                lock_address=hash_lock, fee_address=bare_fees[0], consent=bare.sign_consent(hash_lock))

        self.log.info("Nor can a forger of the BLS12-381 operator key give it a lattice operator key")
        assert_raises_rpc_error(None, "bad-protx-pq-auth-retired", bare.pq_register_operator, PqKey(node, ROLE_OPERATOR).seed,
                                fee_address=bare_fees[1])
        assert "pq" not in bare.state(node)

        self.log.info("The lattice owner key sets a withdrawal address, which exempts the collateral once it is in force")
        withdrawal_address = node.getnewaddress()
        set_address = owner_only.pq_set_withdrawal_address(owner_only.owner_key.seed, withdrawal_address,
                                                           owner_only.sign_consent(withdrawal_address), fee_address=pq_fee)
        self.bury_tx(node, node.sendrawtransaction(set_address))
        withdrawal = self.withdrawal(owner_only, withdrawal_address, withdrawal_fee_coin)
        effective = owner_only.state(node)["pq"]["withdrawalAddressEffectiveHeight"]
        if node.getblockcount() < effective - 2:
            self.generate(node, effective - 2 - node.getblockcount())
        assert_equal(node.testmempoolaccept([withdrawal])[0]["reject-reason"], FROZEN)
        owner_only.until_address_binds(node)
        withdrawn = node.sendrawtransaction(withdrawal)
        self.bury_tx(node, withdrawn)

        self.log.info("The operator's lattice key revokes")
        node.protx("revoke", full.pro_tx_hash, full.bls["secret"], 1, pq_fee, True, full.operator_key.seed)
        self.generate(node, 1)
        assert_equal(full.state(node)["revocationReason"], 1)

    def withdrawal(self, mn, address, fee_coin):
        """The collateral of `mn` paid in full to `address`, with a fee from `fee_coin`"""
        node = self.nodes[0]
        raw = node.createrawtransaction(
            [{"txid": mn.collateral_txid, "vout": mn.collateral_vout}, {"txid": fee_coin["txid"], "vout": fee_coin["vout"]}],
            {address: 1000, node.pqgetnewaddress(): fee_coin["amount"] - Decimal("0.001")})
        raw = node.signrawtransactionwithkey(raw, [mn.collateral_wif])["hex"]
        return node.signrawtransactionwithwallet(raw)["hex"]


if __name__ == "__main__":
    EcdsaFreezeProTxTest().main()
