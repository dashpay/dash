#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The operator's key on BLS24-509, role 4 of a key entry: who sets it, that it is one masternode's,
and that the owner's decisions remove what the operator's BLS12-381 key set."""

from test_framework.script import hash160
from test_framework.pqmn import (
    pqai_args,
    ANCHOR_PROTX,
    ANCHOR_REGISTRATION,
    NoClockJumpInFlight,
    PqKey,
    PqMasternode,
    ROLE_BLS24_OPERATOR,
    ROLE_OPERATOR,
    ROLE_OWNER,
    assert_rejected,
    block_with,
    fund_fee_addresses,
    hash_to_bytes,
    registration_anchor,
    setup_wallets,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

V24_ACTIVATION_THRESHOLD = 200
PQMN_HEIGHT = 300


class PqmnBls24OperatorKeyTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        args = [f"-vbparams=v24:{self.mocktime}:999999999999:{V24_ACTIVATION_THRESHOLD}:10:8:6:5:0",
                pqai_args(PQMN_HEIGHT)]
        self.set_dash_test_params(1, 0, extra_args=[args])

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def bury(self, txid):
        self.bury_tx(self.nodes[0], txid)

    def operator_keys(self, mn):
        pq = mn.state(self.nodes[0]).get("pq", {})
        return pq.get("operatorKeyId"), pq.get("pubKeyOperatorBls24")

    def run_test(self):
        node = self.nodes[0]
        bank, wallet = setup_wallets(self, node)
        self.activate_by_name("v24")
        if node.getblockcount() < PQMN_HEIGHT:
            self.generate(node, PQMN_HEIGHT - node.getblockcount())
        fees = fund_fee_addresses(self, bank, wallet, 8)
        mn = PqMasternode(self, bank, wallet, 25001)
        other = PqMasternode(self, bank, wallet, 25002)
        bls24_a, bls24_b, bls24_c = (PqKey(node, ROLE_BLS24_OPERATOR) for _ in range(3))
        operator_a, operator_b = (PqKey(node, ROLE_OPERATOR) for _ in range(2))
        anchor = hash_to_bytes(mn.pro_tx_hash)

        self.log.info("The operator sets both its keys with its BLS12-381 key while it has neither, in one transaction; "
                      "what the mempool takes is mined")
        both = mn.pq_register_operator(operator_a.seed, bls24_a.seed, fee_address=fees[0])
        alone_later = mn.pq_register_operator(operator_b.seed, fee_address=fees[1])
        assert_raises_rpc_error(-8, "seed and bls24Seed are both empty", mn.pq_register_operator, "")
        self.bury(node.sendrawtransaction(both))
        assert_equal(self.operator_keys(mn), (operator_a.key_id_hex, bls24_a.pubkey.hex()))

        self.log.info("... and nothing more with it: once one is set only the owner sets, replaces or clears them")
        assert_rejected(node, alone_later, "bad-protx-pq-auth")
        assert_raises_rpc_error(-8, "the operator's keys are set already", mn.pq_register_operator, operator_b.seed)

        self.log.info("A key on BLS24-509 is one masternode's")
        assert_raises_rpc_error(None, "bad-protx-dup-key", other.pq_register_operator, "", bls24_a.seed)
        self.log.info("... and a proof is of one key for one masternode")
        assert_raises_rpc_error(-8, "proof of possession is not valid", other.pq_register,
                                {"owner": PqKey(node, ROLE_OWNER).seed, "operatorBls24": bls24_b.entry(node, ANCHOR_PROTX, anchor).to_json()})

        self.log.info("The operator may set one of its keys alone; it then cannot add the other itself")
        self.bury(other.pq_register_operator("", bls24_b.seed))
        assert_equal(self.operator_keys(other), (None, bls24_b.pubkey.hex()))
        assert_raises_rpc_error(-8, "the operator's keys are set already", other.pq_register_operator, operator_b.seed)

        self.log.info("The owner's first lattice key clears what the operator's BLS12-381 key set, unless it names it again")
        owner_key = PqKey(node, ROLE_OWNER)
        txid = mn.pq_register({"owner": owner_key.seed})
        assert any("removes the operator's key on BLS24-509" in warning for warning in mn.warnings)
        assert any("removes the operator lattice key" in warning for warning in mn.warnings)
        self.bury(txid)
        assert_equal(self.operator_keys(mn), (None, None))
        other_owner_key = PqKey(node, ROLE_OWNER)
        self.bury(other.pq_register({"owner": other_owner_key.seed,
                                     "operatorBls24": bls24_b.seed}))
        assert_equal(self.operator_keys(other), (None, bls24_b.pubkey.hex()))

        self.log.info("The owner sets and replaces them with its lattice owner key; the freed key is anybody's again")
        self.bury(mn.pq_register({"operator": operator_a.seed, "operatorBls24": bls24_c.seed}, "", owner_key.seed))
        assert_equal(self.operator_keys(mn), (operator_a.key_id_hex, bls24_c.pubkey.hex()))
        self.bury(mn.pq_register({"operatorBls24": bls24_a.entry(node, ANCHOR_PROTX, anchor).to_json()}, "", owner_key.seed))
        assert_equal(self.operator_keys(mn), (operator_a.key_id_hex, bls24_a.pubkey.hex()))
        self.bury(other.pq_register({"operatorBls24": bls24_c.seed}, "", other_owner_key.seed))
        assert_equal(self.operator_keys(other), (None, bls24_c.pubkey.hex()))

        self.log.info("Appointing another operator clears both")
        mn.bls = wallet.bls("generate")
        self.bury(wallet.protx("update_registrar", mn.pro_tx_hash, mn.bls["public"], "", "", fees[2], True, owner_key.seed))
        assert_equal(self.operator_keys(mn), (None, None))
        self.log.info("... and an operator transaction behind the owner's in the same block is refused: the owner's set a key first")
        owner_names_operator = mn.pq_register({"operator": operator_a.seed}, "", owner_key.seed, fee_address=fees[3])
        by_operator = mn.pq_register_operator(operator_b.seed, bls24_b.seed, fee_address=fees[4])
        assert_equal(node.submitblock(block_with(node, owner_names_operator, by_operator)), "bad-protx-pq-auth")
        self.log.info("... and the new operator sets its first keys with its new BLS12-381 key")
        self.bury(node.sendrawtransaction(by_operator))
        assert_equal(self.operator_keys(mn), (operator_b.key_id_hex, bls24_b.pubkey.hex()))

        self.log.info("A revocation by the BLS12-381 key clears the key on BLS24-509, and is recorded as a decision without a lattice key")
        self.bury(wallet.protx("revoke", other.pro_tx_hash, other.bls["secret"], 1, fees[5]))
        assert_equal(self.operator_keys(other), (None, None))
        assert_equal(other.state(node)["pq"]["classicalAuthHeight"], node.getblockcount())

        self.log.info("A registration may carry the key on BLS24-509, alone: the collateral's holder decides")
        owner_address, voting_address = wallet.getnewaddress(), wallet.getnewaddress()
        operator_bls = wallet.bls("generate")
        registration = registration_anchor(self.key_id(wallet, owner_address), bytes.fromhex(operator_bls["public"]),
                                           self.key_id(wallet, voting_address))
        bls24_d = PqKey(node, ROLE_BLS24_OPERATOR)
        registered = PqMasternode(self, bank, wallet, 25003,
                                  {"operatorBls24": bls24_d.entry(node, ANCHOR_REGISTRATION, registration).to_json()},
                                  owner_address=owner_address, voting_address=voting_address, bls=operator_bls)
        assert_equal(self.operator_keys(registered), (None, bls24_d.pubkey.hex()))

    @staticmethod
    def key_id(wallet, address):
        return hash160(bytes.fromhex(wallet.getaddressinfo(address)["pubkey"]))


if __name__ == '__main__':
    PqmnBls24OperatorKeyTest().main()
