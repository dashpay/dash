#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What somebody who holds only the key of a masternode's collateral can do to a masternode
that has a lattice owner key, and to one that has a predefined withdrawal address as well:
replace it, spend its collateral, eject it."""

from base64 import b64decode
from decimal import Decimal

from test_framework.messages import COIN, CProRegTx, CTxOut, tx_from_hex
from test_framework.pqmn import (
    pqai_args,
    NoClockJumpInFlight,
    ANCHOR_REGISTRATION,
    AUTH_PQ_OWNER,
    CProUpPqTx,
    LOCK_SET,
    PqKey,
    PqMasternode,
    ROLE_OWNER,
    TX_TYPE_PROREG,
    TX_TYPE_PROUPPQ,
    block_with,
    hash_to_bytes,
    inputs_hash,
    make_special_tx,
    register_external,
    registration_anchor,
    setup_wallets,
    ser_proregtx_pq_section,
    sig_hash_proregtx,
    spend_collaterals,
    take_coin,
)
from test_framework.address import address_to_scriptpubkey
from test_framework.script import hash160
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PQMN_HEIGHT = 130


class PqmnAttackerTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[pqai_args(PQMN_HEIGHT)]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def attacker_registration(self, mn):
        """A registration that names the collateral of `mn` and is signed with its key"""
        bank = self.bank
        fee_address = bank.getnewaddress()
        self.bury_tx(self.nodes[0], bank.sendtoaddress(fee_address, 1))
        return (mn.collateral_txid, mn.collateral_vout, mn.collateral_wif, mn.service, bank.getnewaddress(),
                bank.bls("generate")["public"], bank.getnewaddress(), bank.getnewaddress(), fee_address)

    def registration_on_collateral(self, mn, destination, sign_move=None, owner_key=None):
        """A registration that spends the collateral of `mn` into its own collateral output at
        `destination`. sign_move(sig_hash) returns the move authorisation (key, signature);
        `owner_key` is the lattice owner key of the masternode that is registered."""
        node = self.bank
        coin = take_coin(node)
        inputs = [{"txid": mn.collateral_txid, "vout": mn.collateral_vout}, {"txid": coin["txid"], "vout": coin["vout"]}]
        tx = tx_from_hex(node.createrawtransaction(inputs, {destination: 1000}))
        tx.vout.append(CTxOut(int(coin["amount"] * COIN) - 100000, address_to_scriptpubkey(node.getrawchangeaddress())))
        payload = CProRegTx(collateralIndex=0, port=int(mn.service.split(":")[1]) + 1000,
                            keyIDOwner=hash160(bytes.fromhex(node.getaddressinfo(node.getnewaddress())["pubkey"])),
                            pubKeyOperator=bytes.fromhex(node.bls("generate")["public"]),
                            keyIDVoting=hash160(bytes.fromhex(node.getaddressinfo(node.getnewaddress())["pubkey"])),
                            scriptPayout=address_to_scriptpubkey(node.getnewaddress()))
        payload.set_inputs_hash(tx)
        tx.nVersion = 3
        tx.nType = TX_TYPE_PROREG
        tx.vExtraPayload = payload.serialize()
        keys = None
        if owner_key is not None:
            anchor = registration_anchor(payload.keyIDOwner, payload.pubKeyOperator, payload.keyIDVoting)
            keys = [owner_key.entry(self.nodes[0], ANCHOR_REGISTRATION, anchor)]
        if sign_move is not None:
            tx.vExtraPayload += ser_proregtx_pq_section(keys, *sign_move(sig_hash_proregtx(payload, keys)))
        raw = node.signrawtransactionwithkey(tx.serialize().hex(), [mn.collateral_wif])["hex"]
        signed = node.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        return signed["hex"]

    def run_test(self):
        node = self.nodes[0]
        self.bank, wallet = setup_wallets(self, node)
        bank = self.bank
        self.generate(node, PQMN_HEIGHT - node.getblockcount() + 1)
        info = node.getdeploymentinfo()["deployments"]["pqai"]
        assert_equal((info["type"], info["height"], info["active"]), ("bip9", PQMN_HEIGHT, True))
        status = node.protx("pq_status")
        assert_equal((status["activationHeight"], status["deadlineHeight"]), (PQMN_HEIGHT, PQMN_HEIGHT + 1000))

        self.log.info("Three masternodes: with the keys it always had, with a lattice owner key, and with a predefined withdrawal address as well")
        plain = PqMasternode(self, bank, wallet, 21001)
        owned = PqMasternode(self, bank, wallet, 21002)
        locked = PqMasternode(self, bank, wallet, 21003)
        owned_too = PqMasternode(self, bank, wallet, 21004)
        owned_key = PqKey(node, ROLE_OWNER)
        locked_key = PqKey(node, ROLE_OWNER)
        lock_address = wallet.getnewaddress()
        self.bury_tx(node, owned.pq_register({"owner": owned_key.seed}))
        self.bury_tx(node, owned_too.pq_register({"owner": owned_key.seed}))
        self.bury_tx(node, locked.pq_register({"owner": locked_key.seed}, lock_address, consent=locked.sign_consent(lock_address)))
        assert "pq" not in plain.state(node)
        assert_equal(owned.state(node)["pq"]["ownerKeyId"], owned_key.key_id_hex)
        assert_equal(owned.state(node)["pq"]["withdrawalAddressSet"], False)
        assert_equal(locked.state(node)["pq"]["ownerKeyId"], locked_key.key_id_hex)
        assert_equal(locked.state(node)["pq"]["withdrawalAddress"], lock_address)
        self.sync_all()
        assert_equal(self.nodes[1].protx("info", locked.pro_tx_hash)["state"], locked.state(node))

        self.log.info("Replace: a registration that names the collateral and is signed with its key")
        assert_raises_rpc_error(None, "bad-protx-pq-owned", register_external, bank, *self.attacker_registration(locked))
        assert locked.listed(node)
        self.log.info("... which is how a masternode without a withdrawal address is taken over, as it always was: the key "
                      "of coins that may be sent anywhere decides about them, lattice owner key or not")
        for mn in (plain, owned_too):
            taken = register_external(bank, *self.attacker_registration(mn))
            self.bury_tx(node, taken)
            assert not mn.listed(node)
            assert_equal(node.protx("info", taken)["collateralHash"], mn.collateral_txid)

        self.log.info("Spend: the collateral goes to the withdrawal address its owner predefined, or nowhere")
        locked.until_address_binds(node)
        attacker_address = bank.getnewaddress()
        for outputs, fee_input in (
            ({attacker_address: Decimal("999.999")}, False),
            ({attacker_address: 1000}, True),
            ({lock_address: Decimal("999.999")}, False),
            ({lock_address: Decimal("999.9"), attacker_address: Decimal("0.1")}, True),
        ):
            raw = spend_collaterals(bank, [locked], outputs, fee_input)
            assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", node.sendrawtransaction, raw)
            assert_equal(node.submitblock(block_with(node, raw)), "bad-collateral-withdrawal-address")
        assert locked.listed(node)

        self.log.info("Eject: a masternode of the attacker on the same coins, at the predefined withdrawal address or not")
        attacker_key = PqKey(node, ROLE_OWNER)

        def by_attacker(sig_hash):
            return attacker_key.pubkey, attacker_key.sign_protx(node, TX_TYPE_PROREG, hash_to_bytes(locked.pro_tx_hash), sig_hash)

        raw = self.registration_on_collateral(locked, lock_address)
        assert_raises_rpc_error(-26, "bad-protx-pq-move-auth", node.sendrawtransaction, raw)
        assert_equal(node.submitblock(block_with(node, raw)), "bad-protx-pq-move-auth")
        raw = self.registration_on_collateral(locked, lock_address, by_attacker, attacker_key)
        assert_raises_rpc_error(-26, "bad-protx-pq-auth", node.sendrawtransaction, raw)
        assert_equal(node.submitblock(block_with(node, raw)), "bad-protx-pq-auth")
        self.log.info("... which would have to bring a lattice owner key of its own in any case")
        raw = self.registration_on_collateral(locked, lock_address, by_attacker)
        assert_raises_rpc_error(-26, "bad-protx-pq-move", node.sendrawtransaction, raw)
        assert_equal(node.submitblock(block_with(node, raw)), "bad-protx-pq-move")
        raw = self.registration_on_collateral(locked, attacker_address, by_attacker, attacker_key)
        assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", node.sendrawtransaction, raw)
        assert locked.listed(node)

        self.log.info("Keys and withdrawal address of the masternode are not the attacker's to change: with a lattice key of its own ...")
        # The attacker has the collateral's key, so it signs the consent to an address of its own:
        # a consent is used by the masternode's lattice owner key and by nobody else
        payload = CProUpPqTx(locked.pro_tx_hash, AUTH_PQ_OWNER, lock_op=LOCK_SET, script_lock=address_to_scriptpubkey(attacker_address))
        payload.collateralSig = b64decode(locked.sign_consent(attacker_address))

        def signed_payload(tx):
            payload.inputsHash = inputs_hash(tx)
            payload.sign_pq(node, attacker_key)
            return payload.serialize()

        raw = make_special_tx(bank, TX_TYPE_PROUPPQ, signed_payload)
        assert_raises_rpc_error(-26, "bad-protx-pq-auth", node.sendrawtransaction, raw)
        assert_equal(node.submitblock(block_with(node, raw)), "bad-protx-pq-auth")
        self.log.info("... or, having the owner's wallet with the ECDSA owner key as well, without the lattice key")
        attacker_consent = locked.sign_consent(attacker_address)
        assert_raises_rpc_error(-8, f"has the lattice owner key {locked_key.key_id_hex}, and its seed was not given", locked.pq_register,
                                {"owner": attacker_key.seed}, attacker_address, consent=attacker_consent)
        assert_raises_rpc_error(-8, "does not belong to the registered key id", locked.pq_set_withdrawal_address, attacker_key.seed,
                                attacker_address, attacker_consent)
        assert_equal(locked.state(node)["pq"]["withdrawalAddress"], lock_address)

        self.log.info("What is left to the attacker: the coins of a masternode without a predefined withdrawal address, as it always was ...")
        self.bury_tx(node, node.sendrawtransaction(spend_collaterals(bank, [owned], {attacker_address: 1000})))
        assert not owned.listed(node)

        self.log.info("... and to send the collateral whole to the withdrawal address its owner predefined, which ends the masternode")
        txid = node.sendrawtransaction(spend_collaterals(bank, [locked], {lock_address: 1000}))
        self.bury_tx(node, txid)
        assert not locked.listed(node)
        assert_equal(node.gettxout(txid, 0)["scriptPubKey"]["address"], lock_address)
        assert_equal(node.gettxout(txid, 0)["value"], 1000)
        self.sync_all()
        assert_equal(self.nodes[1].getbestblockhash(), node.getbestblockhash())


if __name__ == '__main__':
    PqmnAttackerTest().main()
