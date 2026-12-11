#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Lattice owner, voting and operator keys of a masternode: how they are set, what they
sign from then on, what the keys they stand next to still sign, and what a node keeps of them."""


from test_framework.messages import tx_from_hex
from test_framework.pqmn import (
    pqai_args,
    NoClockJumpInFlight,
    ANCHOR_PROTX,
    AUTH_PQ_OWNER,
    CProUpPqTx,
    PQ_AUTH_SIZE,
    PqKey,
    PqMasternode,
    ROLE_OPERATOR,
    ROLE_OWNER,
    ROLE_VOTING,
    TX_TYPE_PROUPPQ,
    assert_rejected,
    block_with,
    flip_last_byte,
    fund_fee_addresses,
    hash_to_bytes,
    height_of,
    inputs_hash,
    make_special_tx,
    owner_update_raw,
    rewrite_payload,
    ser_pq_auth,
    setup_wallets,
    without_heights,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

V24_ACTIVATION_THRESHOLD = 200
PQMN_HEIGHT = 300


def without_payments(state):
    """A masternode's state without what every block that pays it changes"""
    return {k: v for k, v in state.items() if k not in ("lastPaidHeight", "consecutivePayments")}


class NamedTwice(dict):
    """A JSON object that has a name twice, which a dict cannot have"""

    def __init__(self, pairs):
        super().__init__(pairs)
        self.pairs = pairs

    def items(self):
        return self.pairs


class PqmnKeysTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[
            f"-vbparams=v24:{self.mocktime}:999999999999:{V24_ACTIVATION_THRESHOLD}:10:8:6:5:0",
            pqai_args(PQMN_HEIGHT),
        ]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def bury(self, txid):
        self.bury_tx(self.nodes[0], txid)

    def run_test(self):
        node = self.nodes[0]
        bank, wallet = setup_wallets(self, node)
        self.activate_by_name("v24")
        assert node.getblockcount() < PQMN_HEIGHT - 20

        self.log.info("Before the deployment is active nothing of it is valid")
        info = node.getdeploymentinfo()["deployments"]["pqai"]
        assert_equal((info["type"], info["active"]), ("bip9", False))
        mn = PqMasternode(self, bank, wallet, 21001)
        fees = fund_fee_addresses(self, bank, wallet, 16)
        owner_key = PqKey(node, ROLE_OWNER)
        voting_key = PqKey(node, ROLE_VOTING)
        operator_key = PqKey(node, ROLE_OPERATOR)
        assert_raises_rpc_error(None, "bad-tx-type-check", mn.pq_register, {"owner": owner_key.seed})

        self.log.info("A seed is given in hex; no command gives back a seed it did not make")
        assert "seed" in node.protx("pq_keygen", "owner")
        derived = node.protx("pq_keygen", "owner", owner_key.seed)
        assert_equal((derived["publicKey"], derived["keyId"], "seed" in derived), (owner_key.pubkey.hex(), owner_key.key_id_hex, False))
        for wrong in ("file:owner.seed", owner_key.seed[1:], owner_key.seed + "00"):
            assert_raises_rpc_error(-8, "a 32-byte seed in hex is expected", node.protx, "pq_pop", "owner", wrong, mn.pro_tx_hash)
        assert_equal(node.protx("pq_pop", "owner", owner_key.seed, mn.pro_tx_hash)["publicKey"], owner_key.pubkey.hex())

        early = PqMasternode.__new__(PqMasternode)
        assert_raises_rpc_error(-8, "lattice keys cannot be registered before the pqai deployment is active",
                                PqMasternode.__init__, early, self, bank, wallet, 21009, {"owner": owner_key.seed})
        assert_equal(node.protx("pq_status")["active"], False)
        assert_raises_rpc_error(-8, "a withdrawal address cannot be set before the pqai deployment is active", wallet.protx,
                                "pq_withdrawal_consent", mn.pro_tx_hash, wallet.getnewaddress())

        self.generate(node, PQMN_HEIGHT - node.getblockcount() - 2)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], False)
        self.generate(node, 1)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], True)
        state_before = mn.state(node)
        assert "pq" not in state_before

        self.log.info("What the keys the masternode always had sign today, kept for later")
        new_voting_address = wallet.getnewaddress()
        stale_registrar = wallet.protx("update_registrar", mn.pro_tx_hash, "", new_voting_address, "", fees[0], False)
        stale_service = wallet.protx("update_service", mn.pro_tx_hash, ["127.0.0.1:21011"], mn.bls["secret"], "", fees[1], False)
        other_owner_key = PqKey(node, ROLE_OWNER)
        stale_bootstrap = mn.pq_register({"owner": other_owner_key.seed}, fee_address=fees[2])
        stale_operator_key = mn.pq_register_operator(PqKey(node, ROLE_OPERATOR).seed, fee_address=fees[10])

        self.log.info("The first lattice owner key: the one thing the ECDSA owner key does about lattice keys")
        assert_raises_rpc_error(None, "bad-protx-pq-bootstrap", mn.pq_register, {"voting": voting_key.seed})
        unowned_address = wallet.getnewaddress()
        assert_raises_rpc_error(None, "bad-protx-pq-bootstrap", mn.pq_register, {"voting": voting_key.seed}, fee_address=fees[3],
                                lock_address=unowned_address, consent=mn.consent(unowned_address))
        bootstrap = mn.pq_register({"owner": owner_key.seed, "voting": voting_key.seed})
        self.bury(bootstrap)
        state = mn.state(node)
        assert_equal(state["pq"]["ownerKeyId"], owner_key.key_id_hex)
        assert_equal(state["pq"]["votingKeyId"], voting_key.key_id_hex)
        assert "operatorKeyId" not in state["pq"]
        assert_equal(state["pq"]["withdrawalAddressSet"], False)
        assert_equal(state["pq"]["classicalAuthHeight"], height_of(node, bootstrap))
        self.log.info("... and nothing the masternode had is different for it")
        state.pop("pq")
        assert_equal(without_payments(state), without_payments(state_before))
        self.sync_all()
        for n in self.nodes:
            assert_equal(n.protx("pq_key", owner_key.key_id_hex)["publicKey"], owner_key.pubkey.hex())
            assert_equal(n.protx("pq_key", voting_key.key_id_hex)["publicKey"], voting_key.pubkey.hex())
        raw = node.getrawtransaction(bootstrap, 1)
        assert_equal(raw["type"], 19)
        assert_equal([k["keyId"] for k in raw["proUpPqTx"]["pqKeys"]], [owner_key.key_id_hex, voting_key.key_id_hex])

        self.log.info("From that block the ECDSA owner key signs nothing for the masternode")
        assert_rejected(node, stale_registrar, "bad-protx-pq-ecdsa-retired")
        assert_rejected(node, stale_bootstrap, "bad-protx-pq-auth")
        assert_raises_rpc_error(-8, "its seed is needed to sign", wallet.protx, "update_registrar", mn.pro_tx_hash, "",
                                new_voting_address, "", fees[3])
        assert_raises_rpc_error(-8, f"has the lattice owner key {owner_key.key_id_hex}, and its seed was not given", mn.pq_register,
                                {"owner": other_owner_key.seed})

        self.log.info("The lattice owner key signs what the owner signs")
        signed = wallet.protx("update_registrar", mn.pro_tx_hash, "", new_voting_address, "", fees[3], False, owner_key.seed)
        size = PQ_AUTH_SIZE[ROLE_OWNER]
        assert_rejected(node, rewrite_payload(wallet, signed, lambda p: p[:-size]), "bad-protx-pq-auth")
        assert_rejected(node, rewrite_payload(wallet, signed, flip_last_byte), "bad-protx-pq-sig")
        another_key = lambda p: p[:-size + 3] + flip_last_byte(p[-size + 3:-size + 4]) + p[-size + 4:]  # noqa: E731
        assert_rejected(node, rewrite_payload(wallet, signed, another_key), "bad-protx-pq-auth")
        self.bury(node.sendrawtransaction(signed))
        assert_equal(mn.state(node)["votingAddress"], new_voting_address)
        assert_equal(mn.state(node)["pq"]["votingKeyId"], voting_key.key_id_hex)

        self.log.info("... and replaces itself; the key it replaced signs nothing more")
        by_old_key = mn.pq_register({"voting": PqKey(node, ROLE_VOTING).seed}, owner_key.seed, fee_address=fees[4])
        new_owner_key = PqKey(node, ROLE_OWNER)
        self.bury(mn.pq_register({"owner": new_owner_key.seed}, owner_key.seed))
        assert_equal(mn.state(node)["pq"]["ownerKeyId"], new_owner_key.key_id_hex)
        assert_rejected(node, by_old_key, "bad-protx-pq-auth")
        assert_raises_rpc_error(-8, "does not belong to the registered key id", mn.pq_register,
                                {"voting": voting_key.seed}, owner_key.seed)
        owner_key = new_owner_key

        self.log.info("The operator's first keys: the owner can always set them; the operator's BLS key only while there are none")
        operator_pop = node.protx("pq_pop", "operator", operator_key.seed, mn.pro_tx_hash)
        assert_equal(operator_pop["publicKey"], operator_key.pubkey.hex())
        assert_raises_rpc_error(-8, "pqKeys names a role more than once", mn.pq_register,
                                NamedTwice([("operator", operator_key.seed), ("operator", PqKey(node, ROLE_OPERATOR).seed)]),
                                owner_key.seed)
        self.bury(mn.pq_register({"operator": {"publicKey": operator_pop["publicKey"], "pop": operator_pop["pop"]}}, owner_key.seed))
        assert_equal(mn.state(node)["pq"]["operatorKeyId"], operator_key.key_id_hex)
        assert_rejected(node, stale_operator_key, "bad-protx-pq-auth")
        assert_raises_rpc_error(-8, "the operator's keys are set already", mn.pq_register_operator, PqKey(node, ROLE_OPERATOR).seed)
        # set by a lattice key: the last change by an elliptic curve key is still the bootstrap
        assert_equal(mn.state(node)["pq"]["classicalAuthHeight"], height_of(node, bootstrap))
        self.log.info("From then on the operator signs with both its keys")
        assert_rejected(node, stale_service, "bad-protx-pq-auth")
        assert_raises_rpc_error(-8, "its seed is needed to sign", wallet.protx, "update_service", mn.pro_tx_hash,
                                ["127.0.0.1:21011"], mn.bls["secret"], "", fees[5])
        signed = wallet.protx("update_service", mn.pro_tx_hash, ["127.0.0.1:21011"], mn.bls["secret"], "", fees[5], False,
                              operator_key.seed)
        size = PQ_AUTH_SIZE[ROLE_OPERATOR]
        assert_rejected(node, rewrite_payload(wallet, signed, lambda p: p[:-size]), "bad-protx-pq-auth")
        assert_rejected(node, rewrite_payload(wallet, signed, flip_last_byte), "bad-protx-pq-sig")
        self.bury(node.sendrawtransaction(signed))
        assert_equal(mn.state(node)["addresses"]["core_p2p"], ["127.0.0.1:21011"])

        self.log.info("The owner replaces the operator's key, and the key it replaces signs nothing behind that in the same block")
        owner_set_key = PqKey(node, ROLE_OPERATOR)
        replace = mn.pq_register({"operator": owner_set_key.seed}, owner_key.seed, fee_address=fees[14])
        by_replaced = wallet.protx("update_service", mn.pro_tx_hash, ["127.0.0.1:21015"], mn.bls["secret"], "", fees[15], False,
                                   operator_key.seed)
        assert_equal(node.submitblock(block_with(node, replace, by_replaced)), "bad-protx-pq-auth")
        revoked_by_replaced = wallet.protx("revoke", mn.pro_tx_hash, mn.bls["secret"], 1, fees[15], False, operator_key.seed)
        assert_equal(node.submitblock(block_with(node, replace, revoked_by_replaced)), "bad-protx-pq-auth")
        self.bury(node.sendrawtransaction(replace))
        assert_equal(mn.state(node)["pq"]["operatorKeyId"], owner_set_key.key_id_hex)
        operator_key = owner_set_key

        self.log.info("The owner's key, kept cold, is not the key of the operator, which lives on its server")
        as_owner = PqKey(node, ROLE_OWNER, operator_key.seed)
        assert_equal(as_owner.key_id, operator_key.key_id)

        def taking_operator_key(fee=0):
            locked = wallet.listlockunspent()
            raw = owner_update_raw(node, wallet, mn, owner_key, [as_owner.entry(node, ANCHOR_PROTX, hash_to_bytes(mn.pro_tx_hash))], fee=fee)
            wallet.lockunspent(True, [c for c in wallet.listlockunspent() if c not in locked])
            return raw

        assert_rejected(node, taking_operator_key(fee=100000), "bad-protx-pq-key-reuse")

        self.log.info("A revocation is signed with both keys and takes the operator's lattice key with it")
        assert_raises_rpc_error(-8, "its seed is needed to sign", wallet.protx, "revoke", mn.pro_tx_hash, mn.bls["secret"], 1, fees[6])
        self.bury(wallet.protx("revoke", mn.pro_tx_hash, mn.bls["secret"], 1, fees[6], True, operator_key.seed))
        assert "operatorKeyId" not in mn.state(node)["pq"]
        assert_equal(mn.state(node)["pq"]["ownerKeyId"], owner_key.key_id_hex)
        assert mn.state(node)["PoSeBanHeight"] > 0

        self.log.info("The operator the owner appoints next starts without one")
        mn.bls = wallet.bls("generate")
        self.bury(wallet.protx("update_registrar", mn.pro_tx_hash, mn.bls["public"], "", "", fees[7], True, owner_key.seed))
        assert "operatorKeyId" not in mn.state(node)["pq"]
        self.log.info("... and its BLS key signs alone: a lattice signature has no place next to it")
        service = wallet.protx("update_service", mn.pro_tx_hash, ["127.0.0.1:21012"], mn.bls["secret"], "", fees[8], False)
        with_lattice_signature = lambda p: p + ser_pq_auth(operator_key.pubkey, bytes(PQ_AUTH_SIZE[ROLE_OPERATOR] - 6 - len(operator_key.pubkey)))  # noqa: E731
        assert_equal(node.submitblock(block_with(node, rewrite_payload(wallet, service, with_lattice_signature))), "bad-protx-pq-auth")
        self.bury(node.sendrawtransaction(service))
        assert_equal(mn.state(node)["PoSeBanHeight"], -1)
        self.log.info("... and sets its first key with its BLS key, though the masternode has a lattice owner key")
        by_operator = mn.pq_register_operator(operator_key.seed, fee_address=fees[9])
        self.log.info("... which an owner transaction behind it in the same block cannot take as its own")
        assert_equal(node.submitblock(block_with(node, by_operator, taking_operator_key())), "bad-protx-pq-key-reuse")
        self.bury(node.sendrawtransaction(by_operator))
        assert_equal(mn.state(node)["pq"]["operatorKeyId"], operator_key.key_id_hex)
        self.log.info("... and an operator the owner replaces loses the key it had")
        mn.bls = wallet.bls("generate")
        self.bury(wallet.protx("update_registrar", mn.pro_tx_hash, mn.bls["public"], "", "", fees[7], True, owner_key.seed))
        assert "operatorKeyId" not in mn.state(node)["pq"]
        self.log.info("... and what an operator's BLS key signed for the list before a block counts for nothing behind its "
                      "replacement in that block, with or without a lattice key")
        replaced_bls, mn.bls = mn.bls, wallet.bls("generate")
        replace = wallet.protx("update_registrar", mn.pro_tx_hash, mn.bls["public"], "", "", fees[12], False, owner_key.seed)
        by_replaced = wallet.protx("update_service", mn.pro_tx_hash, ["127.0.0.1:21014"], replaced_bls["secret"], "", fees[13], False)
        assert_equal(node.submitblock(block_with(node, replace, by_replaced)), "bad-protx-sig")
        revoked_by_replaced = wallet.protx("revoke", mn.pro_tx_hash, replaced_bls["secret"], 1, fees[13], False)
        assert_equal(node.submitblock(block_with(node, replace, revoked_by_replaced)), "bad-protx-sig")
        self.bury(node.sendrawtransaction(replace))
        assert_raises_rpc_error(-26, "bad-protx-sig", node.sendrawtransaction, by_replaced)

        self.log.info("While a masternode has no lattice owner key, its operator sets its first lattice key with its BLS key")
        legacy = PqMasternode(self, bank, wallet, 21004)
        legacy_operator_key = PqKey(node, ROLE_OPERATOR)
        by_operator = legacy.pq_register_operator(legacy_operator_key.seed, fee_address=fees[11])
        legacy_owner_key = PqKey(node, ROLE_OWNER)
        by_owner = legacy.pq_register({"owner": legacy_owner_key.seed}, fee_address=fees[10])
        self.log.info("... and the mempool holds one such transaction for a masternode at a time: what the owner sends takes "
                      "the place of what the operator sent, if it pays for both, and not the other way round")
        by_operator_txid = node.sendrawtransaction(by_operator)
        assert_raises_rpc_error(-26, "protx-replacement-fee", node.sendrawtransaction, by_owner)
        assert by_operator_txid in node.getrawmempool()
        node.prioritisetransaction(tx_from_hex(by_owner).rehash(), 20000)
        by_owner_txid = node.sendrawtransaction(by_owner)
        assert_equal(node.getrawmempool(), [by_owner_txid])
        assert_raises_rpc_error(-26, "protx-dup", node.sendrawtransaction, by_operator)
        self.bury(by_owner_txid)
        assert_equal(without_heights(legacy.state(node)["pq"]), {"ownerKeyId": legacy_owner_key.key_id_hex, "withdrawalAddressSet": False})
        # what the operator sent is valid again once the owner's transaction is mined: the operator has no key yet
        self.bury(node.sendrawtransaction(by_operator))
        assert_equal(legacy.state(node)["pq"]["operatorKeyId"], legacy_operator_key.key_id_hex)

        self.log.info("An operator's first key by its BLS key ...")
        second = PqMasternode(self, bank, wallet, 21007)
        first_operator_key = PqKey(node, ROLE_OPERATOR)
        second_txid = second.pq_register_operator(first_operator_key.seed)
        self.bury(second_txid)
        operator_height = height_of(node, second_txid)
        assert_equal(second.state(node)["pq"], {"operatorKeyId": first_operator_key.key_id_hex, "withdrawalAddressSet": False,
                                                "operatorKeyHeight": operator_height, "classicalAuthHeight": operator_height})
        assert_raises_rpc_error(-8, "the operator's keys are set already", second.pq_register_operator, PqKey(node, ROLE_OPERATOR).seed)
        self.log.info("... is removed by its owner's first lattice key if that does not name it: a key that the BLS key alone "
                      "registered is the owner's to vouch for")
        second_owner_key = PqKey(node, ROLE_OWNER)
        second_bootstrap = second.pq_register({"owner": second_owner_key.seed})
        assert any("removes the operator lattice key" in warning for warning in second.warnings)
        assert any("ECDSA voting key still votes" in warning for warning in second.warnings)
        self.bury(second_bootstrap)
        assert "operatorKeyId" not in second.state(node)["pq"]
        assert_equal(second.state(node)["pq"]["classicalAuthHeight"], height_of(node, second_bootstrap))
        self.log.info("... and stays if the owner names it, with the proof the operator made")
        named = PqMasternode(self, bank, wallet, 21008)
        self.bury(named.pq_register_operator(first_operator_key.seed))
        operator_pop = node.protx("pq_pop", "operator", first_operator_key.seed, named.pro_tx_hash)
        named_voting_key = PqKey(node, ROLE_VOTING)
        self.bury(named.pq_register({"owner": second_owner_key.seed, "voting": named_voting_key.seed,
                                     "operator": {"publicKey": operator_pop["publicKey"], "pop": operator_pop["pop"]}}))
        assert_equal(named.state(node)["pq"]["operatorKeyId"], first_operator_key.key_id_hex)
        assert_equal(named.warnings, ["the masternode has no predefined withdrawal address: the key of its collateral alone "
                                      "spends the collateral and replaces the registration"])

        self.log.info("A registration can carry the keys: then no ECDSA owner key ever signs for the masternode")
        keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        born = PqMasternode(self, bank, wallet, 21002, {role: key.seed for role, key in keys.items()})
        born_state = born.state(node)
        assert_equal([born_state["pq"][f"{role}KeyId"] for role in keys], [key.key_id_hex for key in keys.values()])
        raw = node.getrawtransaction(born.pro_tx_hash, 1)
        assert_equal([k["keyId"] for k in raw["proRegTx"]["pqKeys"]], [key.key_id_hex for key in keys.values()])
        assert_raises_rpc_error(-8, "its seed is needed to sign", wallet.protx, "update_registrar", born.pro_tx_hash, "",
                                new_voting_address, "", born.fee_address)
        assert_raises_rpc_error(-8, "its seed is needed to sign", wallet.protx, "update_service", born.pro_tx_hash,
                                ["127.0.0.1:21013"], born.bls["secret"], "", born.fee_address)
        self.bury(wallet.protx("update_service", born.pro_tx_hash, ["127.0.0.1:21013"], born.bls["secret"], "", born.fee_address,
                               True, keys["operator"].seed))

        self.log.info("A proof of possession is for one masternode")
        other = PqMasternode.__new__(PqMasternode)
        assert_raises_rpc_error(-8, "the proof of possession is not valid for this masternode", PqMasternode.__init__, other,
                                self, bank, wallet, 21003,
                                {"owner": {"publicKey": keys["owner"].pubkey.hex(),
                                           "pop": node.protx("pq_pop", "owner", keys["owner"].seed, born.pro_tx_hash)["pop"]}})
        for anchor, reason in ((born.pro_tx_hash, "bad-protx-pq-pop"), (mn.pro_tx_hash, None)):
            payload = CProUpPqTx(mn.pro_tx_hash, AUTH_PQ_OWNER, keys=[voting_key.entry(node, ANCHOR_PROTX, hash_to_bytes(anchor))])

            def signed_payload(tx, payload=payload):
                payload.inputsHash = inputs_hash(tx)
                payload.sign_pq(node, owner_key)
                return payload.serialize()

            raw = make_special_tx(bank, TX_TYPE_PROUPPQ, signed_payload)
            if reason:
                assert_rejected(node, raw, reason)
            else:
                assert_equal(node.testmempoolaccept([raw])[0]["allowed"], True)
        status = node.protx("pq_status")
        # the deadline 1,000 blocks after the activation on regtest, the selection one quorum life (144) before it
        assert_equal(status, {"active": True, "height": node.getblockcount(), "activationHeight": PQMN_HEIGHT,
                              "selectionHeight": PQMN_HEIGHT + 856, "deadlineHeight": PQMN_HEIGHT + 1000, "total": 5,
                              "valid": status["valid"], "validEvo": 0, "ownerKey": 5, "votingKey": 3, "operatorKey": 3,
                              "fullSet": 2, "withWithdrawalAddress": 0, "validFullSet": status["validFullSet"],
                              "validFullSetRegular": status["validFullSet"], "validFullSetEvo": 0})

        self.log.info("A block that is disconnected takes its keys with it; connected again it brings them back")
        tip_state = mn.state(node)
        bootstrap_block = node.getrawtransaction(bootstrap, 1)["blockhash"]
        node.invalidateblock(bootstrap_block)
        assert "pq" not in mn.state(node)
        assert_equal(without_payments(mn.state(node)), without_payments(state_before))
        assert not born.listed(node)
        node.reconsiderblock(bootstrap_block)
        assert_equal(mn.state(node), tip_state)
        assert_equal(born.state(node), node.protx("info", born.pro_tx_hash)["state"])

        self.log.info("A node has the same list and keys after a restart, and when it validates the chain anew")
        self.sync_all()

        def listing(n):
            return {entry["proTxHash"]: entry["state"] for entry in n.protx("list", "registered", True)}

        expected = listing(node)
        assert_equal(sorted(expected), sorted([mn.pro_tx_hash, born.pro_tx_hash, legacy.pro_tx_hash, second.pro_tx_hash, named.pro_tx_hash]))
        assert_equal(listing(self.nodes[1]), expected)
        self.restart_node(0)
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        for n in self.nodes:
            assert_equal(listing(n), expected)
            for key in list(keys.values()) + [owner_key, voting_key, legacy_operator_key, legacy_owner_key, second_owner_key, named_voting_key]:
                assert_equal(n.protx("pq_key", key.key_id_hex)["publicKey"], key.pubkey.hex())


if __name__ == '__main__':
    PqmnKeysTest().main()
