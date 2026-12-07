#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The operator's key on BLS24-509, role 4 of a key entry: who sets it, that it is one masternode's,
and that the owner's decisions remove what the operator's BLS12-381 key set."""

import base64

from test_framework.address import address_to_scriptpubkey, key_to_p2pkh
from test_framework.key import ECKey
from test_framework.messages import COIN, CProRegTx, CTxOut, ser_string, tx_from_hex
from test_framework.script import hash160
from test_framework.wallet_util import bytes_to_wif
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
    TX_TYPE_PROREG,
    assert_rejected,
    block_with,
    fund_fee_addresses,
    hash_to_bytes,
    registration_anchor,
    ser_proregtx_pq_section,
    setup_wallets,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

V24_ACTIVATION_THRESHOLD = 200
PQMN_HEIGHT = 300
# The block's budget for key checks, in proofs of possession of BLS24-509 keys
BLOCK_ROLE4_PROOFS = 100
# A registration's section with one key entry, of role 4: count, entry (role, key, proof), no move
SECTION_ROLE4_ONLY = 1 + (1 + 3 + 256 + 1 + 64) + 2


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
        # (first, while no masternode is paid from the block's fees)
        self.block_budget_of_key_checks(bank, wallet)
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

        self.proofs_come_last(bank, mn)

    def registration_with_proof(self, bank, coin, operator_pubkey, port, broken_proof, sign=True):
        """A registration of a new collateral with a key on BLS24-509 and its proof, which may be broken"""
        owner, voting, payout, collateral, change = (bank.getnewaddress() for _ in range(5))
        key_id_owner = hash160(bytes.fromhex(bank.getaddressinfo(owner)["pubkey"]))
        key_id_voting = hash160(bytes.fromhex(bank.getaddressinfo(voting)["pubkey"]))
        entry = PqKey(self.nodes[0], ROLE_BLS24_OPERATOR).entry(
            self.nodes[0], ANCHOR_REGISTRATION, registration_anchor(key_id_owner, operator_pubkey, key_id_voting))
        tx = tx_from_hex(bank.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {collateral: 1000}))
        tx.vout.append(CTxOut(int(coin["amount"] * COIN) - 1000 * COIN - 100000, address_to_scriptpubkey(change)))
        payload = CProRegTx(collateralIndex=0, port=port, keyIDOwner=key_id_owner, pubKeyOperator=operator_pubkey,
                            keyIDVoting=key_id_voting, scriptPayout=address_to_scriptpubkey(payout))
        payload.set_inputs_hash(tx)
        tx.nVersion = 3
        tx.nType = TX_TYPE_PROREG
        section = ser_proregtx_pq_section([entry])
        if broken_proof:
            section = section[:-3] + bytes([section[-3] ^ 1]) + section[-2:]
        tx.vExtraPayload = payload.serialize() + section
        if not sign:
            return tx.serialize().hex()
        signed = bank.signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"]
        return signed["hex"]

    def proofs_come_last(self, bank, listed):
        self.log.info("A proof of possession is checked last: a registration that fails another check, or whose inputs "
                      "are not signed, is refused for that, and its proof is not looked at")
        node = self.nodes[0]
        address = bank.getnewaddress()
        funding = bank.sendtoaddress(address, 1001.1)
        self.bury(funding)
        out = next(o for o in node.getrawtransaction(funding, 1)["vout"] if o["scriptPubKey"].get("address") == address)
        coin = {"txid": funding, "vout": out["n"], "amount": out["value"]}
        taken_operator = bytes.fromhex(listed.bls["public"])
        free_operator = bytes.fromhex(bank.bls("generate")["public"])
        for raw, reason in (
            (self.registration_with_proof(bank, coin, taken_operator, 26001, broken_proof=True), "bad-protx-dup-key"),
            (self.registration_with_proof(bank, coin, free_operator, 26002, broken_proof=True, sign=False),
             "mandatory-script-verify-flag-failed"),
            (self.registration_with_proof(bank, coin, free_operator, 26003, broken_proof=True), "bad-protx-pq-pop"),
        ):
            assert node.testmempoolaccept([raw])[0]["reject-reason"].startswith(reason)

    def role4_registrations(self, wallet, collateral, collateral_wif, fee_addresses):
        """Registrations of one external collateral, each with a key on BLS24-509 alone, as a miner
        may put them in one block: each replaces the one before it"""
        node = self.nodes[0]
        raws = []
        for fee in fee_addresses:
            prepared = wallet.protx("register_prepare", collateral[0], collateral[1], [], wallet.getnewaddress(),
                                    wallet.bls("generate")["public"], wallet.getnewaddress(), 0, wallet.getnewaddress(),
                                    fee, {"operatorBls24": PqKey(node, ROLE_BLS24_OPERATOR).seed})
            sig = base64.b64decode(wallet.signmessagewithprivkey(collateral_wif, prepared["signMessage"]))
            tx = tx_from_hex(prepared["tx"])
            payload = tx.vExtraPayload
            split = len(payload) - SECTION_ROLE4_ONLY
            assert_equal(payload[split - 1], 0)  # (the empty payload signature)
            tx.vExtraPayload = payload[:split - 1] + ser_string(sig) + payload[split:]
            for txin in tx.vin:
                txin.scriptSig = b""
            signed = wallet.signrawtransactionwithwallet(tx.serialize().hex())
            assert signed["complete"]
            raws.append(signed["hex"])
        return raws

    def block_budget_of_key_checks(self, bank, wallet):
        self.log.info("A block asks for key checks up to its budget, as many as 100 proofs of BLS24-509 keys; one more "
                      "makes it invalid")
        node = self.nodes[0]
        key = ECKey()
        key.generate()
        fees = [wallet.getnewaddress() for _ in range(BLOCK_ROLE4_PROOFS + 1)]
        outputs = {address: 1 for address in fees}
        outputs[key_to_p2pkh(key.get_pubkey().get_bytes())] = 1000
        funding = bank.sendmany("", outputs)
        self.bury(funding)
        collateral = (funding, next(o["n"] for o in node.getrawtransaction(funding, 1)["vout"] if o["value"] == 1000))
        raws = self.role4_registrations(wallet, collateral, bytes_to_wif(key.get_bytes()), fees)
        # (the template then has the list the block of them all ends with, the last one's)
        node.sendrawtransaction(raws[-1])
        self.bump_mocktime(10 * 60 + 1)
        tip = node.getbestblockhash()
        assert_equal(node.submitblock(block_with(node, *raws)), "bad-blk-pq-key-checks")
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.submitblock(block_with(node, *raws[1:])), None)
        assert node.getbestblockhash() != tip
        listed = [mn for mn in node.protx("list", "registered", True) if mn["collateralHash"] == collateral[0]]
        assert_equal([mn["proTxHash"] for mn in listed], [tx_from_hex(raws[-1]).rehash()])

    @staticmethod
    def key_id(wallet, address):
        return hash160(bytes.fromhex(wallet.getaddressinfo(address)["pubkey"]))


if __name__ == '__main__':
    PqmnBls24OperatorKeyTest().main()
