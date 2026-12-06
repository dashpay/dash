#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The predefined withdrawal address of a masternode with a lattice owner key: the one address
its collateral can be sent to, what a spend of the collateral must pay, a change of the address next to a spend in the
mempool, in one block and across a reorganisation, and the move of a collateral into a new
registration at the address."""

from decimal import Decimal

from test_framework.messages import tx_from_hex
from test_framework.pqmn import (
    pqai_args,
    NoClockJumpInFlight,
    ANCHOR_PROTX,
    LOCK_UNKNOWN,
    PQ_AUTH_SIZE,
    PqKey,
    PqMasternode,
    ROLE_OPERATOR,
    ROLE_OWNER,
    ROLE_VOTING,
    assert_rejected,
    block_with,
    fund_fee_addresses,
    hash_to_bytes,
    height_of,
    owner_update_raw,
    setup_wallets,
    spend_collaterals,
    without_heights,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PQMN_HEIGHT = 130


def txid_of(raw_tx):
    return tx_from_hex(raw_tx).rehash()


class PqmnWithdrawalAddressTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[pqai_args(PQMN_HEIGHT)]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def bury(self, txid):
        self.bury_tx(self.nodes[0], txid)

    def mine_only(self, raw_tx, waiting):
        """A block with this transaction, which pays no fee, and without those that wait in the mempool"""
        node = self.nodes[0]
        for txid in waiting:
            node.prioritisetransaction(txid, -100000000)
        self.bump_mocktime(10 * 60 + 1)
        assert_equal(node.submitblock(block_with(node, raw_tx)), None)
        self.sync_blocks()

    def new_masternode(self, port, lock_address=""):
        """A masternode with a lattice owner key"""
        mn = PqMasternode(self, self.bank, self.wallet, port)
        mn.owner_key = PqKey(self.nodes[0], ROLE_OWNER)
        self.bury(mn.pq_register({"owner": mn.owner_key.seed}, lock_address,
                                 consent=mn.sign_consent(lock_address) if lock_address else ""))
        return mn

    def run_test(self):
        node = self.nodes[0]
        self.bank, self.wallet = setup_wallets(self, node)
        bank, wallet = self.bank, self.wallet
        self.generate(node, PQMN_HEIGHT - node.getblockcount())
        fees = fund_fee_addresses(self, bank, wallet, 12)
        anywhere = bank.getnewaddress()
        d1, d2, d3 = (wallet.getnewaddress() for _ in range(3))

        self.log.info("The predefined withdrawal address is set and replaced by the lattice owner key, with the consent of the collateral's key")
        mn = self.new_masternode(21001)
        assert_equal(without_heights(mn.state(node)["pq"]), {"ownerKeyId": mn.owner_key.key_id_hex, "withdrawalAddressSet": False})
        assert_equal(node.testmempoolaccept([spend_collaterals(bank, [mn], {anywhere: 1000})])[0].get("reject-reason", "allowed"), "allowed")
        assert_raises_rpc_error(-8, "other than the collateral's own", mn.pq_set_withdrawal_address, mn.owner_key.seed,
                                mn.collateral_address, mn.sign_consent(mn.collateral_address))
        assert_rejected(node, owner_update_raw(node, bank, mn, mn.owner_key, lock_address=mn.collateral_address, fee=100000,
                                               consent=mn.sign_consent(mn.collateral_address)), "bad-protx-pq-withdrawal-address")
        self.bury(mn.pq_set_withdrawal_address(mn.owner_key.seed, d1, mn.sign_consent(d1)))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], d1)
        assert_equal(mn.state(node)["pq"]["withdrawalScript"], wallet.getaddressinfo(d1)["scriptPubKey"])
        assert_equal(node.protx("pq_status")["withWithdrawalAddress"], 1)
        self.bury(mn.pq_set_withdrawal_address(mn.owner_key.seed, d2, mn.sign_consent(d2)))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], d2)
        self.log.info("... and binds a spend from K blocks after the block that set the first")
        effective = mn.state(node)["pq"]["withdrawalAddressEffectiveHeight"]
        assert_equal(effective - mn.state(node)["pq"]["withdrawalAddressSetHeight"], 8)
        mn.until_address_binds(node)
        assert_equal(node.getblockcount(), effective - 1)
        assert_rejected(node, spend_collaterals(bank, [mn], {d1: 1000}), "bad-collateral-withdrawal-address")
        self.log.info("... and is not removed: a collateral that has an address has one until it is spent")
        assert_raises_rpc_error(-1, None, wallet.protx, "pq_clear_withdrawal_address", mn.pro_tx_hash, mn.owner_key.seed)
        assert_rejected(node, owner_update_raw(node, bank, mn, mn.owner_key, fee=100000, lock_op=LOCK_UNKNOWN), "bad-protx-pq-withdrawal")
        assert_equal(node.submitblock(block_with(node, owner_update_raw(node, bank, mn, mn.owner_key, lock_op=LOCK_UNKNOWN))),
                     "bad-protx-pq-withdrawal")
        self.bury(mn.pq_set_withdrawal_address(mn.owner_key.seed, d1, mn.sign_consent(d1)))

        self.log.info("A spend pays the withdrawal address the collateral's value: in one output or several, next to anything else")
        for outputs, fee_input, allowed in (
            ({d1: Decimal("999.9999")}, False, False),
            ({d1: 1000}, True, True),
            ({d1: Decimal("1000.5"), anywhere: Decimal("0.4")}, True, True),
            ({d1: 999, d2: 1}, True, False),
        ):
            raw = spend_collaterals(bank, [mn], outputs, fee_input)
            if allowed:
                assert_equal(node.testmempoolaccept([raw])[0].get("reject-reason", "allowed"), "allowed")
            else:
                assert_rejected(node, raw, "bad-collateral-withdrawal-address")
        self.log.info("... and each collateral with a withdrawal address among the inputs is owed for")
        same = self.new_masternode(21002, d1)
        other = self.new_masternode(21003, d2)
        other.until_address_binds(node)
        for masternodes, outputs, allowed in (
            ([mn, same], {d1: 1000, anywhere: 1000}, False),
            ([mn, same], {d1: 2000}, True),
            ([mn, other], {d1: 2000}, False),
            ([mn, other], {d1: 1000, d2: 1000}, True),
        ):
            raw = spend_collaterals(bank, masternodes, outputs)
            if allowed:
                assert_equal(node.testmempoolaccept([raw])[0].get("reject-reason", "allowed"), "allowed")
            else:
                assert_rejected(node, raw, "bad-collateral-withdrawal-address")

        self.log.info("A commitment counts from the block after the one it is in")
        to_d2 = spend_collaterals(bank, [mn], {d2: 1000})
        change_to_d2 = owner_update_raw(node, bank, mn, mn.owner_key, lock_address=d2, consent=mn.sign_consent(d2))
        assert_equal(node.submitblock(block_with(node, change_to_d2, to_d2)), "bad-collateral-withdrawal-address")
        self.log.info("... so a spend to the destination before it is valid next to the change, whichever comes first in the block")
        same_spend = node.sendrawtransaction(spend_collaterals(bank, [same], {d1: 1000}))
        same_change = same.pq_set_withdrawal_address(same.owner_key.seed, d2, same.sign_consent(d2), fee_address=fees[4])
        node.sendrawtransaction(same_change)
        self.bury(same_spend)
        assert_equal(node.getrawmempool(), [])
        assert not same.listed(node)
        assert_equal(node.gettxout(same_spend, 0)["scriptPubKey"]["address"], d1)
        assert_equal(node.getrawtransaction(txid_of(same_change), 1)["confirmations"], 1)

        self.log.info("A spend that waits in the mempool leaves it when a block changes the destination")
        to_d1 = spend_collaterals(bank, [mn], {d1: 1000})
        node.sendrawtransaction(to_d1)
        self.sync_mempools()
        self.mine_only(change_to_d2, [txid_of(to_d1)])
        for n in self.nodes:
            assert txid_of(to_d1) not in n.getrawmempool()
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], d2)
        assert_rejected(node, to_d1, "bad-collateral-withdrawal-address")

        self.log.info("A reorganisation that takes the change back takes the spend it allowed out of the mempool")
        change_block = node.getbestblockhash()
        spend_txid = node.sendrawtransaction(to_d2)
        self.bury(spend_txid)
        assert not mn.listed(node)
        node.invalidateblock(change_block)
        assert mn.listed(node)
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], d1)
        mempool = node.getrawmempool()
        assert spend_txid not in mempool
        assert txid_of(change_to_d2) in mempool
        assert_rejected(node, to_d2, "bad-collateral-withdrawal-address")
        node.reconsiderblock(change_block)
        assert not mn.listed(node)
        assert_equal(node.gettxout(spend_txid, 0)["scriptPubKey"]["address"], d2)
        self.sync_all()

        self.log.info("The collateral moves into a new registration at the withdrawal address: its own key signs its input, no more")
        moved = self.new_masternode(21004, d3)
        moved.until_address_binds(node)
        new_keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        move_args = [[moved.service], moved.owner_address, moved.bls["public"], moved.voting_address, 0, moved.payout_address,
                     {role: key.seed for role, key in new_keys.items()}, fees[1], False]
        assert_raises_rpc_error(-8, "the new collateral address must be that address", wallet.protx, "pq_move",
                                moved.pro_tx_hash, moved.owner_key.seed, d2, *move_args)
        assert_raises_rpc_error(-8, "does not belong to the registered key id", wallet.protx, "pq_move", moved.pro_tx_hash,
                                new_keys["owner"].seed, d3, *move_args)
        partial = wallet.protx("pq_move", moved.pro_tx_hash, moved.owner_key.seed, d3, *move_args)
        assert_raises_rpc_error(-26, "mandatory-script-verify-flag-failed", node.sendrawtransaction, partial)
        signed = bank.signrawtransactionwithkey(partial, [moved.collateral_wif])
        assert signed["complete"]
        self.log.info("... and gives the new masternode a lattice owner key: its ECDSA owner key, which may be the retired one, signs nothing for it")
        ownerless = dict(move_args[6])
        del ownerless["owner"]
        assert_raises_rpc_error(-8, "needs a lattice owner key of its own", wallet.protx, "pq_move", moved.pro_tx_hash,
                                moved.owner_key.seed, d3, *move_args[:6], ownerless, *move_args[7:])

        def without_owner_key(payload):
            section_size = 1 + sum(1 + PQ_AUTH_SIZE[role] for role in (ROLE_OWNER, ROLE_VOTING, ROLE_OPERATOR)) + PQ_AUTH_SIZE[ROLE_OWNER]
            section = payload[-section_size:]
            assert_equal((section[0], section[1]), (3, ROLE_OWNER))
            return payload[:-section_size] + bytes([2]) + section[2 + PQ_AUTH_SIZE[ROLE_OWNER]:]

        stripped = tx_from_hex(partial)
        stripped.vExtraPayload = without_owner_key(stripped.vExtraPayload)
        for txin in stripped.vin:
            txin.scriptSig = b""
        stripped = bank.signrawtransactionwithkey(wallet.signrawtransactionwithwallet(stripped.serialize().hex())["hex"], [moved.collateral_wif])
        assert stripped["complete"]
        assert_rejected(node, stripped["hex"], "bad-protx-pq-move")
        self.log.info("... and is not in the mempool together with another transaction of the masternode it ends")
        pending = wallet.protx("update_registrar", moved.pro_tx_hash, "", wallet.getnewaddress(), "", fees[5], True, moved.owner_key.seed)
        assert_raises_rpc_error(-26, "protx-dup", node.sendrawtransaction, signed["hex"])
        self.bury(pending)
        move_txid = node.sendrawtransaction(signed["hex"])
        assert_raises_rpc_error(None, "protx-dup", wallet.protx, "update_registrar", moved.pro_tx_hash, "", wallet.getnewaddress(),
                                "", fees[6], True, moved.owner_key.seed)
        self.bury(move_txid)
        assert not moved.listed(node)
        info = node.protx("info", move_txid)
        assert_equal((info["collateralHash"], info["collateralAddress"]), (move_txid, d3))
        assert_equal(node.gettxout(move_txid, info["collateralIndex"])["value"], 1000)
        state = info["state"]
        assert_equal((state["ownerAddress"], state["votingAddress"], state["pubKeyOperator"]),
                     (moved.owner_address, moved.voting_address, moved.bls["public"]))
        assert_equal(state["service"] if "service" in state else state["addresses"]["core_p2p"][0], moved.service)
        assert_equal(state["pq"], {"ownerKeyId": new_keys["owner"].key_id_hex, "votingKeyId": new_keys["voting"].key_id_hex,
                                   "operatorKeyId": new_keys["operator"].key_id_hex, "withdrawalAddressSet": False,
                                   "operatorKeyHeight": height_of(node, move_txid), "classicalAuthHeight": height_of(node, move_txid)})
        raw = node.getrawtransaction(move_txid, 1)
        assert_equal(raw["proRegTx"]["pqMoveAuthKeyId"], moved.owner_key.key_id_hex)

        self.log.info("An update of the service and a change of operator wait together, and a block has them in the order that is valid")
        operator_key = PqKey(node, ROLE_OPERATOR)
        self.bury(other.pq_register({"operator": operator_key.seed}, "", other.owner_key.seed))
        service = wallet.protx("update_service", other.pro_tx_hash, ["127.0.0.1:21013"], other.bls["secret"], "", fees[7], True,
                               operator_key.seed)
        new_bls = wallet.bls("generate")
        registrar = wallet.protx("update_registrar", other.pro_tx_hash, new_bls["public"], "", "", fees[8], True, other.owner_key.seed)
        self.bury(registrar)
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.getrawtransaction(service, 1)["blockhash"], node.getrawtransaction(registrar, 1)["blockhash"])
        assert_equal(other.state(node)["pubKeyOperator"], new_bls["public"])
        assert "operatorKeyId" not in other.state(node)["pq"]

        self.log.info("A ProUpPqTx is alone in the mempool for its masternode")
        first = other.pq_register({"voting": PqKey(node, ROLE_VOTING).seed}, "", other.owner_key.seed, fee_address=fees[9])
        node.sendrawtransaction(first)
        assert_raises_rpc_error(None, "protx-dup", wallet.protx, "update_registrar", other.pro_tx_hash, "", wallet.getnewaddress(),
                                "", fees[10], True, other.owner_key.seed)
        assert_raises_rpc_error(None, "protx-dup", other.pq_set_withdrawal_address, other.owner_key.seed, d3, other.sign_consent(d3))
        self.bury(txid_of(first))

        self.log.info("A provider transaction that waits in the mempool leaves it when a block changes the keys it was signed for")
        waiting = wallet.protx("update_registrar", other.pro_tx_hash, "", wallet.getnewaddress(), "", fees[2], True, other.owner_key.seed)
        self.sync_mempools()
        new_owner_key = PqKey(node, ROLE_OWNER)
        assert_raises_rpc_error(-26, "protx-dup", node.sendrawtransaction,
                                other.pq_register({"owner": new_owner_key.seed}, "", other.owner_key.seed, fee_address=fees[3]))
        rotation = owner_update_raw(node, bank, other, other.owner_key, keys=[new_owner_key.entry(node, ANCHOR_PROTX, hash_to_bytes(other.pro_tx_hash))])
        self.mine_only(rotation, [waiting])
        for n in self.nodes:
            assert waiting not in n.getrawmempool()
        assert_equal(other.state(node)["pq"]["ownerKeyId"], new_owner_key.key_id_hex)

        self.log.info("Both nodes agree, and a node that validates the chain anew arrives at the same list")

        def listing(n):
            return {entry["proTxHash"]: entry["state"] for entry in n.protx("list", "registered", True)}

        expected = listing(node)
        assert_equal(sorted(expected), sorted([other.pro_tx_hash, move_txid]))
        assert_equal(listing(self.nodes[1]), expected)
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(listing(self.nodes[1]), expected)


if __name__ == '__main__':
    PqmnWithdrawalAddressTest().main()
