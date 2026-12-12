#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The operator's BLS24-509 key, role 4 of a key entry: who sets it and what clears it, that it is one
masternode's, that a registration may carry it alone, and that the list and its JSON follow it through a
reorganisation."""

from test_framework.messages import COIN, CProRegTx, CTxOut, tx_from_hex
from test_framework.address import address_to_scriptpubkey
from test_framework.pqmn import (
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
    owner_update_raw,
    pqai_args,
    registration_anchor,
    ser_proregtx_pq_section,
    setup_wallets,
)
from test_framework.script import hash160
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PQMN_HEIGHT = 130


class PqmnBls24OperatorKeyTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[pqai_args(PQMN_HEIGHT)]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self):
        """A provider transaction has no InstantSend lock, so a miner takes it after ten minutes"""
        self.bump_mocktime(10 * 60 + 1)
        self.generate(self.nodes[0], 1)

    def operator_keys(self, mn, node=None):
        pq = mn.state(node or self.nodes[0]).get("pq", {})
        return pq.get("operatorKeyId"), pq.get("pubKeyOperatorBls24")

    def run_test(self):
        node = self.nodes[0]
        bank, wallet = setup_wallets(self, node)
        self.generate(node, PQMN_HEIGHT - node.getblockcount() + 1)
        mn, other = (PqMasternode(self, bank, wallet, 25001 + i) for i in range(2))
        fees = fund_fee_addresses(self, bank, wallet, 8)
        bls24_a, bls24_b, bls24_c, bls24_d, bls24_e = (PqKey(node, ROLE_BLS24_OPERATOR) for _ in range(5))
        operator_a, operator_b = (PqKey(node, ROLE_OPERATOR) for _ in range(2))
        anchor = hash_to_bytes(mn.pro_tx_hash)

        self.log.info("A BLS24-509 key is made from a seed and signs nothing but its proof of possession")
        made = node.protx("pq_keygen", "operatorBls24", bls24_a.seed)
        assert_equal((made["role"], made["algorithm"], made["publicKey"]), ("operatorBls24", "BLS24-509", bls24_a.pubkey.hex()))
        assert_raises_rpc_error(-8, "signs only its proof of possession", node.protx, "pq_sign", "operatorBls24",
                                bls24_a.seed, "protx", {"txType": 19, "proTxHash": mn.pro_tx_hash, "sigHash": mn.pro_tx_hash})

        self.log.info("The operator sets both its keys with its BLS12-381 key while it has neither, in one transaction")
        both = mn.pq_register_operator(operator_a.seed, fees[0], bls24_a.seed)
        alone_later = mn.pq_register_operator("", fees[1], bls24_b.seed)
        assert_raises_rpc_error(-8, "seed and bls24Seed are both empty", mn.pq_register_operator, "")
        node.sendrawtransaction(both)
        self.mine()
        assert_equal(self.operator_keys(mn), (operator_a.key_id_hex, bls24_a.pubkey.hex()))
        assert_equal(mn.state(node)["pq"]["classicalAuthHeight"], node.getblockcount())
        listed = next(e for e in node.protx("list", "registered", True) if e["proTxHash"] == mn.pro_tx_hash)
        assert_equal(listed["state"]["pq"]["pubKeyOperatorBls24"], bls24_a.pubkey.hex())

        self.log.info("... and nothing more with it: once one is set only the owner sets, replaces or clears them")
        assert_rejected(node, alone_later, "bad-protx-pq-auth")
        assert_raises_rpc_error(-8, "the operator's keys are set already", mn.pq_register_operator, "", None, bls24_c.seed)

        self.log.info("A BLS24-509 key is one masternode's, and a proof is of one key for one masternode")
        assert_raises_rpc_error(None, "bad-protx-dup-key", other.pq_register_operator, "", None, bls24_a.seed)
        assert_raises_rpc_error(-8, "proof of possession is not valid", other.pq_register,
                                {"owner": PqKey(node, ROLE_OWNER).seed, "operatorBls24": bls24_b.entry(node, ANCHOR_PROTX, anchor).to_json()})

        self.log.info("The operator may set its BLS24-509 key alone; it then cannot add the lattice key itself")
        other_lattice_later = other.pq_register_operator(operator_b.seed, fees[6])
        other.pq_register_operator("", None, bls24_b.seed)
        self.mine()
        assert_equal(self.operator_keys(other), (None, bls24_b.pubkey.hex()))
        assert_rejected(node, other_lattice_later, "bad-protx-pq-auth")
        assert_raises_rpc_error(-8, "the operator's keys are set already", other.pq_register_operator, operator_b.seed)
        self.log.info("... and the masternode list holds the key itself, not in the table of lattice keys")
        assert_raises_rpc_error(-5, "the node has no key with this identifier", node.protx, "pq_key", bls24_b.key_id_hex)

        self.log.info("The owner's first lattice key clears what the operator's BLS12-381 key set, unless it names it again")
        owner_key = PqKey(node, ROLE_OWNER)
        txid = mn.pq_register({"owner": owner_key.seed})
        assert any("removes the operator's BLS24-509 key" in warning for warning in mn.warnings), mn.warnings
        assert any("removes the operator lattice key" in warning for warning in mn.warnings), mn.warnings
        self.bury_tx(node, txid)
        assert_equal(self.operator_keys(mn), (None, None))
        other_owner_key = PqKey(node, ROLE_OWNER)
        self.bury_tx(node, other.pq_register({"owner": other_owner_key.seed, "operatorBls24": bls24_b.seed}))
        assert_equal(self.operator_keys(other), (None, bls24_b.pubkey.hex()))

        self.log.info("The owner sets and replaces them with its lattice owner key; the freed key is anybody's again")
        self.bury_tx(node, mn.pq_register({"operator": operator_a.seed, "operatorBls24": bls24_c.seed}, owner_key.seed))
        assert_equal(self.operator_keys(mn), (operator_a.key_id_hex, bls24_c.pubkey.hex()))
        self.bury_tx(node, mn.pq_register({"operatorBls24": bls24_a.entry(node, ANCHOR_PROTX, anchor).to_json()}, owner_key.seed))
        assert_equal(self.operator_keys(mn), (operator_a.key_id_hex, bls24_a.pubkey.hex()))
        self.bury_tx(node, other.pq_register({"operatorBls24": bls24_c.seed}, other_owner_key.seed))
        assert_equal(self.operator_keys(other), (None, bls24_c.pubkey.hex()))

        self.log.info("In a block a key is given to one masternode only, and a key it frees is free from the next block on")
        mn.owner_key, other.owner_key = owner_key, other_owner_key

        def by_owner(target, key, fee=0):
            """Without a fee, for a block on a template"""
            return owner_update_raw(node, bank, target, target.owner_key,
                                    [key.entry(node, ANCHOR_PROTX, hash_to_bytes(target.pro_tx_hash))], fee=fee)

        frees = by_owner(mn, bls24_d)
        takes = by_owner(other, bls24_a)
        assert_rejected(node, by_owner(other, bls24_a, fee=30000), "bad-protx-dup-key")
        assert_equal(node.submitblock(block_with(node, frees, takes, time_offset=1)), "bad-protx-dup-key")
        same_key_twice = (by_owner(mn, bls24_e), by_owner(other, bls24_e))
        assert_equal(node.submitblock(block_with(node, *same_key_twice, time_offset=2)), "bad-protx-dup-key")
        before = node.getbestblockhash()
        assert_equal(node.submitblock(block_with(node, frees, time_offset=3)), None)
        freed = node.getbestblockhash()
        assert_equal(node.submitblock(block_with(node, takes)), None)
        assert_equal((self.operator_keys(mn), self.operator_keys(other)),
                     ((operator_a.key_id_hex, bls24_d.pubkey.hex()), (None, bls24_a.pubkey.hex())))
        self.sync_blocks()
        diff = node.protx("listdiff", node.getblockcount() - 2, node.getblockcount())
        changed = {pro_tx_hash: state_diff for e in diff["updatedMNs"] for pro_tx_hash, state_diff in e.items()}
        assert_equal(changed[mn.pro_tx_hash]["pq"]["pubKeyOperatorBls24"], bls24_d.pubkey.hex())
        assert_equal(changed[other.pro_tx_hash]["pq"]["pubKeyOperatorBls24"], bls24_a.pubkey.hex())

        self.log.info("A reorganisation takes the keys back, and the key is held again by the masternode it was with")
        tip = node.getbestblockhash()
        for n in self.nodes:
            n.invalidateblock(freed)
        assert_equal(node.getbestblockhash(), before)
        assert_equal((self.operator_keys(mn), self.operator_keys(other)),
                     ((operator_a.key_id_hex, bls24_a.pubkey.hex()), (None, bls24_c.pubkey.hex())))
        assert_raises_rpc_error(-26, "bad-protx-dup-key", node.sendrawtransaction, by_owner(other, bls24_a, fee=30000))
        for n in self.nodes:
            n.reconsiderblock(freed)
        self.wait_until(lambda: all(n.getbestblockhash() == tip for n in self.nodes))
        assert_equal(self.operator_keys(other, self.nodes[1]), (None, bls24_a.pubkey.hex()))
        self.sync_mempools()

        self.log.info("Appointing another operator clears both")
        mn.bls = wallet.bls("generate")
        self.bury_tx(node, wallet.protx("update_registrar", mn.pro_tx_hash, mn.bls["public"], "", "", fees[2], True, owner_key.seed))
        assert_equal(self.operator_keys(mn), (None, None))
        self.log.info("... and an operator transaction behind the owner's in the same block is refused: the owner's set a key first")
        owner_names_operator = mn.pq_register({"operatorBls24": bls24_e.seed}, owner_key.seed, fee_address=fees[3])
        by_operator = mn.pq_register_operator(operator_b.seed, fees[4], bls24_d.seed)
        assert_equal(node.submitblock(block_with(node, owner_names_operator, by_operator)), "bad-protx-pq-auth")
        self.log.info("... and the new operator sets its first keys with its new BLS12-381 key")
        self.bury_tx(node, node.sendrawtransaction(by_operator))
        assert_equal(self.operator_keys(mn), (operator_b.key_id_hex, bls24_d.pubkey.hex()))

        self.log.info("A revocation by the BLS12-381 key clears the BLS24-509 key, and is recorded as a decision without a lattice key")
        self.bury_tx(node, wallet.protx("revoke", other.pro_tx_hash, other.bls["secret"], 1, fees[5]))
        assert_equal(self.operator_keys(other), (None, None))
        assert_equal(other.state(node)["pq"]["classicalAuthHeight"], node.getblockcount())

        self.log.info("A registration may carry the BLS24-509 key alone")
        owner_address, voting_address = wallet.getnewaddress(), wallet.getnewaddress()
        operator_bls = wallet.bls("generate")
        registration = registration_anchor(self.key_id(wallet, owner_address), bytes.fromhex(operator_bls["public"]),
                                           self.key_id(wallet, voting_address))
        bls24_f = PqKey(node, ROLE_BLS24_OPERATOR)
        pop = node.protx("pq_pop_registration", "operatorBls24", bls24_f.seed, owner_address, operator_bls["public"], voting_address)
        assert_equal(pop["pop"], bls24_f.entry(node, ANCHOR_REGISTRATION, registration).pop.hex())
        registered = PqMasternode(self, bank, wallet, 25003, {"operatorBls24": {"publicKey": pop["publicKey"], "pop": pop["pop"]}},
                                  owner_address=owner_address, voting_address=voting_address, bls=operator_bls)
        assert_equal(self.operator_keys(registered), (None, bls24_f.pubkey.hex()))
        assert_equal(registered.state(node)["pq"]["classicalAuthHeight"], registered.state(node)["registeredHeight"])
        self.sync_blocks()
        assert_equal(registered.state(self.nodes[1]), registered.state(node))
        self.log.info("... which its ECDSA owner key takes away with the operator, as a decision without a lattice key")
        registered.bls = wallet.bls("generate")
        self.bury_tx(node, wallet.protx("update_registrar", registered.pro_tx_hash, registered.bls["public"], "", "", fees[7]))
        assert_equal(self.operator_keys(registered), (None, None))
        assert_equal(registered.state(node)["pq"]["classicalAuthHeight"], node.getblockcount())

        self.log.info("The mempool holds no two transactions that would give one key to two masternodes")
        bls24_g = PqKey(node, ROLE_BLS24_OPERATOR)
        node.sendrawtransaction(by_owner(mn, bls24_g, fee=30000))
        assert_raises_rpc_error(-26, "protx-dup", node.sendrawtransaction, by_owner(other, bls24_g, fee=30000))

        self.proofs_come_last(bank, registered)

    def registration_with_proof(self, bank, coin, operator_pubkey, port, broken_proof, sign=True):
        """A registration of a new collateral with a BLS24-509 key and its proof, which may be broken"""
        owner, voting, payout, collateral, change = (bank.getnewaddress() for _ in range(5))
        key_id_owner = self.key_id(bank, owner)
        key_id_voting = self.key_id(bank, voting)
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
        self.bury_tx(node, funding)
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
            result = node.testmempoolaccept([raw])[0]
            assert result["reject-reason"].startswith(reason), result

    @staticmethod
    def key_id(wallet, address):
        return hash160(bytes.fromhex(wallet.getaddressinfo(address)["pubkey"]))


if __name__ == '__main__':
    PqmnBls24OperatorKeyTest().main()
