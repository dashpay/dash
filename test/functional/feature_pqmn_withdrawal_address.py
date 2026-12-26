#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The predefined withdrawal address of a masternode with a lattice owner key: the one address
its collateral can be sent to, the height from which it binds, what a spend of the collateral
must pay, a change of the address next to a spend in the mempool, in one block and across a
reorganisation, and the move of a collateral into a new registration at the address."""

from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.messages import COIN, CTxOut, msg_tx, tx_from_hex
from test_framework.p2p import P2PInterface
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
    flip_last_byte,
    fund_fee_addresses,
    hash_to_bytes,
    height_of,
    owner_update_raw,
    register_external,
    setup_wallets,
    spend_collaterals,
    take_coin,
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
        """A block with this transaction, which pays no fee, or with none, and without those that
        wait in the mempool"""
        node = self.nodes[0]
        for txid in waiting:
            node.prioritisetransaction(txid, -100000000)
        self.bump_mocktime(10 * 60 + 1)
        assert_equal(node.submitblock(block_with(node, *([raw_tx] if raw_tx else []))), None)
        self.sync_blocks()

    def split_spend(self, mn, address, amounts):
        """A spend of the collateral that pays `address` in several outputs"""
        bank = self.bank
        coin = take_coin(bank)
        change = 1000 + coin["amount"] - sum(amounts) - Decimal("0.001")
        tx = tx_from_hex(bank.createrawtransaction(
            [{"txid": mn.collateral_txid, "vout": mn.collateral_vout}, {"txid": coin["txid"], "vout": coin["vout"]}],
            [{address: 1}, {bank.getrawchangeaddress(): change}]))
        script = tx.vout[0].scriptPubKey
        tx.vout[0:1] = [CTxOut(int(amount * COIN), script) for amount in amounts]
        signed = bank.signrawtransactionwithwallet(bank.signrawtransactionwithkey(tx.serialize().hex(), [mn.collateral_wif])["hex"])
        assert signed["complete"]
        return signed["hex"]

    def fee_of(self, raw_tx):
        node = self.nodes[0]
        tx = node.decoderawtransaction(raw_tx)
        return sum(node.gettxout(txin["txid"], txin["vout"])["value"] for txin in tx["vin"]) - sum(out["value"] for out in tx["vout"])

    def registration_on(self, mn, pq_keys=None, service=None):
        """The arguments of a registration that names the collateral of `mn`, as its key signs it"""
        bank = self.bank
        fee_address = bank.getnewaddress()
        self.bury(bank.sendtoaddress(fee_address, 1))
        return (bank, mn.collateral_txid, mn.collateral_vout, mn.collateral_wif, service or mn.service, bank.getnewaddress(),
                bank.bls("generate")["public"], bank.getnewaddress(), bank.getnewaddress(), fee_address, pq_keys)

    def new_masternode(self, port, lock_address=""):
        """A masternode with a lattice owner key"""
        mn = PqMasternode(self, self.bank, self.wallet, port)
        mn.owner_key = PqKey(self.nodes[0], ROLE_OWNER)
        self.bury(mn.pq_register({"owner": mn.owner_key.seed}, lock_address=lock_address,
                                 consent=mn.sign_consent(lock_address) if lock_address else ""))
        return mn

    def run_test(self):
        node = self.nodes[0]
        self.bank, self.wallet = setup_wallets(self, node)
        bank, wallet = self.bank, self.wallet
        self.generate(node, PQMN_HEIGHT - node.getblockcount())
        fees = fund_fee_addresses(self, bank, wallet, 17)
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
        first_set = mn.pq_set_withdrawal_address(mn.owner_key.seed, d1, mn.sign_consent(d1))
        self.bury(first_set)
        set_height = height_of(node, first_set)
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], d1)
        assert_equal(mn.state(node)["pq"]["withdrawalScript"], wallet.getaddressinfo(d1)["scriptPubKey"])
        assert_equal(node.protx("pq_status")["withWithdrawalAddress"], 1)
        self.bury(mn.pq_set_withdrawal_address(mn.owner_key.seed, d2, mn.sign_consent(d2)))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], d2)
        self.log.info("... and binds a spend from K blocks after the block that set the first, whatever replaced it since")
        effective = set_height + 8
        assert_equal((mn.state(node)["pq"]["withdrawalAddressSetHeight"], mn.state(node)["pq"]["withdrawalAddressEffectiveHeight"]),
                     (set_height, effective))
        self.generate(node, effective - 2 - node.getblockcount())
        elsewhere = spend_collaterals(bank, [mn], {anywhere: 1000})
        elsewhere_txid = node.sendrawtransaction(elsewhere)
        self.sync_mempools()
        self.log.info("... and a spend elsewhere that waits leaves the mempool with the last block that could have had it")
        self.mine_only(None, [elsewhere_txid])
        assert_equal(node.getblockcount(), effective - 1)
        for n in self.nodes:
            assert elsewhere_txid not in n.getrawmempool()
        assert_rejected(node, elsewhere, "bad-collateral-withdrawal-address")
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
        assert_equal(node.testmempoolaccept([self.split_spend(mn, d1, [Decimal(600), Decimal(400)])])[0].get("reject-reason", "allowed"),
                     "allowed")
        assert_rejected(node, self.split_spend(mn, d1, [Decimal(600), Decimal("399.9999")]), "bad-collateral-withdrawal-address")
        self.log.info("... and each collateral with a withdrawal address among the inputs is owed for")
        same = self.new_masternode(21002, d1)
        twin = self.new_masternode(21007, d1)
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
        self.log.info("... so a spend to the destination before it is valid next to the change, whichever comes first in the block "
                      "(a mempool holds only the first of the two: InstantSend counts the change as a spend of the collateral)")
        for masternode, fee_address, spend_first in ((same, fees[4], True), (twin, fees[14], False)):
            spend_raw = spend_collaterals(bank, [masternode], {d1: 1000})
            spend = node.sendrawtransaction(spend_raw)
            assert_raises_rpc_error(-26, "protx-dup", node.sendrawtransaction, masternode.pq_set_withdrawal_address(
                masternode.owner_key.seed, d2, masternode.sign_consent(d2), fee_address=fee_address))
            change_raw = owner_update_raw(node, bank, masternode, masternode.owner_key, lock_address=d2,
                                          consent=masternode.sign_consent(d2))
            change = txid_of(change_raw)
            self.bump_mocktime(10 * 60 + 1)  # (the template, whose coinbase the block takes, has the spend once it is old enough)
            assert_equal(node.submitblock(block_with(node, *([spend_raw, change_raw] if spend_first else [change_raw, spend_raw]))),
                         None)
            self.sync_blocks()
            assert_equal(node.getrawmempool(), [])
            in_block = node.getblock(node.getbestblockhash())["tx"]
            assert_equal(in_block.index(spend) < in_block.index(change), spend_first)
            assert not masternode.listed(node)
            assert_equal(node.gettxout(spend, 0)["scriptPubKey"]["address"], d1)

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
        # (blocks are undone one at a time: the spend came back first, valid behind the change, and
        # held the collateral when the change came back, which the mempool then refused)
        assert txid_of(change_to_d2) not in mempool
        assert_rejected(node, to_d2, "bad-collateral-withdrawal-address")
        node.reconsiderblock(change_block)
        assert not mn.listed(node)
        assert_equal(node.gettxout(spend_txid, 0)["scriptPubKey"]["address"], d2)
        self.sync_all()

        self.log.info("The collateral moves into a new registration at the withdrawal address: its own key signs its input, no more")
        rich, spare = wallet.getnewaddress(), wallet.getnewaddress()
        self.bury(bank.sendmany("", {rich: 1001, spare: 2}))
        moved = self.new_masternode(21004, d3)
        new_keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        move_args = [[moved.service], moved.owner_address, moved.bls["public"], moved.voting_address, 0, moved.payout_address,
                     {role: key.seed for role, key in new_keys.items()}, fees[1], False]
        self.log.info("... as the output it names as its collateral, not as another one next to it: such a move waits until the address binds")
        beside = tx_from_hex(wallet.protx("pq_move", moved.pro_tx_hash, moved.owner_key.seed, d3, *move_args[:7], rich, False))
        change = next(out for out in beside.vout[:-1] if out.nValue > 1000 * COIN)
        change.scriptPubKey, beside.vout[-1].scriptPubKey = beside.vout[-1].scriptPubKey, change.scriptPubKey
        for txin in beside.vin:
            txin.scriptSig = b""
        beside = bank.signrawtransactionwithkey(wallet.signrawtransactionwithwallet(beside.serialize().hex())["hex"], [moved.collateral_wif])
        assert beside["complete"]
        beside_txid = node.sendrawtransaction(beside["hex"])
        self.sync_mempools()
        node.prioritisetransaction(beside_txid, -100000000)
        while node.getblockcount() < moved.state(node)["pq"]["withdrawalAddressEffectiveHeight"] - 1:
            assert beside_txid in node.getrawmempool()
            self.mine_only(None, [])
        for n in self.nodes:
            assert beside_txid not in n.getrawmempool()
        node.prioritisetransaction(beside_txid, 100000000)
        assert_rejected(node, beside["hex"], "bad-protx-pq-move")

        assert_raises_rpc_error(-8, "the new collateral address must be that address", wallet.protx, "pq_move",
                                moved.pro_tx_hash, moved.owner_key.seed, d2, *move_args)
        assert_raises_rpc_error(-8, "does not belong to the registered key id", wallet.protx, "pq_move", moved.pro_tx_hash,
                                new_keys["owner"].seed, d3, *move_args)
        partial = wallet.protx("pq_move", moved.pro_tx_hash, moved.owner_key.seed, d3, *move_args)
        assert_raises_rpc_error(-26, "mandatory-script-verify-flag-failed", node.sendrawtransaction, partial)
        signed = bank.signrawtransactionwithkey(partial, [moved.collateral_wif])
        assert signed["complete"]
        self.log.info("... and the lattice owner key's signature is looked at once the inputs are signed, and its failure is no proof of bad faith")
        forged = tx_from_hex(partial)
        forged.vExtraPayload = flip_last_byte(forged.vExtraPayload)
        assert_raises_rpc_error(-26, "mandatory-script-verify-flag-failed", node.sendrawtransaction, forged.serialize().hex())
        for txin in forged.vin:
            txin.scriptSig = b""
        forged = bank.signrawtransactionwithkey(wallet.signrawtransactionwithwallet(forged.serialize().hex())["hex"], [moved.collateral_wif])
        assert forged["complete"]
        assert_rejected(node, forged["hex"], "bad-protx-pq-sig")
        self.log.info("... and the fee covers the collateral's bytes, from a fee coin that is not confirmed yet as from one that is")
        coin = next(unspent for unspent in wallet.listunspent(1) if unspent["address"] == spare)
        young = wallet.getnewaddress()
        node.sendrawtransaction(wallet.signrawtransactionwithwallet(
            wallet.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {young: Decimal("1.999")}))["hex"])
        from_young = wallet.protx("pq_move", moved.pro_tx_hash, moved.owner_key.seed, d3, *move_args[:7], young, False)
        assert_equal(self.fee_of(from_young), self.fee_of(partial))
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
        self.bury(other.pq_register({"operator": operator_key.seed}, other.owner_key.seed))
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
        first = other.pq_register({"voting": PqKey(node, ROLE_VOTING).seed}, other.owner_key.seed, fee_address=fees[9])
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
                                other.pq_register({"owner": new_owner_key.seed}, other.owner_key.seed, fee_address=fees[3]))
        rotation = owner_update_raw(node, bank, other, other.owner_key, keys=[new_owner_key.entry(node, ANCHOR_PROTX, hash_to_bytes(other.pro_tx_hash))])
        self.mine_only(rotation, [waiting])
        for n in self.nodes:
            assert waiting not in n.getrawmempool()
        assert_equal(other.state(node)["pq"]["ownerKeyId"], new_owner_key.key_id_hex)

        self.log.info("A registration that names a collateral leaves the mempool when a block gives the collateral an address")
        late = self.new_masternode(21005)
        named = register_external(*self.registration_on(late))
        self.sync_mempools()
        assert_raises_rpc_error(-26, "protx-dup", node.sendrawtransaction,
                                late.pq_set_withdrawal_address(late.owner_key.seed, d3, late.sign_consent(d3), fee_address=fees[11]))
        self.mine_only(owner_update_raw(node, bank, late, late.owner_key, lock_address=d3, consent=late.sign_consent(d3)), [named])
        for n in self.nodes:
            assert named not in n.getrawmempool()
        self.log.info("... and no longer stands in the way of the masternode's next transaction")
        self.bury(node.sendrawtransaction(late.pq_set_withdrawal_address(late.owner_key.seed, d2, late.sign_consent(d2), fee_address=fees[12])))
        assert_equal(late.state(node)["pq"]["withdrawalAddress"], d2)

        self.log.info("A move is signed for one masternode: not for the one that replaces it on the collateral, with the same lattice owner key")
        plain = self.new_masternode(21006)
        partial = wallet.protx("pq_move", plain.pro_tx_hash, plain.owner_key.seed, wallet.getnewaddress(), [plain.service], plain.owner_address,
                               plain.bls["public"], plain.voting_address, 0, plain.payout_address, {"owner": PqKey(node, ROLE_OWNER).seed},
                               fees[13], False)
        move = bank.signrawtransactionwithkey(partial, [plain.collateral_wif])
        assert move["complete"]
        # (with nothing else in common with the move, which would send the move away for that)
        replacement = self.registration_on(plain, {"owner": plain.owner_key.seed}, "127.0.0.1:21016")
        self.sync_all()
        behind = self.nodes[1]
        self.disconnect_nodes(0, 1)
        replacing = register_external(*replacement)
        replacing_raw = node.getrawtransaction(replacing)
        assert_equal(node.submitblock(block_with(node, replacing_raw, move["hex"])), "bad-protx-pq-move")
        self.log.info("... and leaves the mempool with the block that replaces the masternode")
        behind.sendrawtransaction(move["hex"])
        replaced_at = self.bury_tx(node, replacing, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(behind.getrawmempool(), [])
        assert_equal(node.protx("info", replacing)["state"]["pq"]["ownerKeyId"], plain.owner_key.key_id_hex)
        self.log.info("... and whoever relays it then, a block behind, is not scored for it")
        peer = behind.add_p2p_connection(P2PInterface())
        with behind.assert_debug_log(["bad-protx-pq-sig"], unexpected_msgs=["Misbehaving"]):
            peer.send_message(msg_tx(tx_from_hex(move["hex"])))
            peer.sync_with_ping()
        assert peer.is_connected
        peer.peer_disconnect()
        assert_equal(node.submitblock(block_with(node, move["hex"])), "bad-protx-pq-sig")
        self.log.info("... as does one that was signed for the replacement, when the block that made it is taken back")
        later = bank.signrawtransactionwithkey(
            wallet.protx("pq_move", replacing, plain.owner_key.seed, wallet.getnewaddress(), ["127.0.0.1:21017"], wallet.getnewaddress(),
                         wallet.bls("generate")["public"], wallet.getnewaddress(), 0, wallet.getnewaddress(),
                         {"owner": PqKey(node, ROLE_OWNER).seed}, fees[0], False), [plain.collateral_wif])
        assert later["complete"]
        later_txid = node.sendrawtransaction(later["hex"])
        node.invalidateblock(replaced_at)
        assert plain.listed(node)
        assert later_txid not in node.getrawmempool()
        node.reconsiderblock(replaced_at)
        assert_equal(node.getbestblockhash(), replaced_at)
        # (a wallet sends a transaction of its own again when it pleases: this one is mined here)
        try:
            node.sendrawtransaction(later["hex"])
        except JSONRPCException as e:
            assert "already" in e.error["message"], e.error
        self.bury(later_txid)
        assert_equal(node.protx("info", later_txid)["state"]["pq"]["withdrawalAddressSet"], False)

        self.log.info("... nor for another masternode among its inputs that the same block gives the same key, while the one it was "
                      "signed for is replaced")
        first = self.new_masternode(21018)
        held = wallet.getnewaddress()
        held_txid = bank.sendtoaddress(held, 1000)
        self.bury(held_txid)
        held_vout = next(o["n"] for o in node.getrawtransaction(held_txid, 1)["vout"] if o["value"] == 1000)
        prepared = wallet.protx("register_prepare", held_txid, held_vout, ["127.0.0.1:21019"], wallet.getnewaddress(),
                                wallet.bls("generate")["public"], wallet.getnewaddress(), 0, wallet.getnewaddress(), fees[15], {})
        second = wallet.protx("register_submit", prepared["tx"], wallet.signmessage(held, prepared["signMessage"]))
        self.bury(second)
        if {"txid": held_txid, "vout": held_vout} in wallet.listlockunspent():
            wallet.lockunspent(True, [{"txid": held_txid, "vout": held_vout}])
        # (the second masternode's collateral pays the fee of the move of the first one's)
        both = bank.signrawtransactionwithkey(
            wallet.protx("pq_move", first.pro_tx_hash, first.owner_key.seed, wallet.getnewaddress(), [first.service], first.owner_address,
                         first.bls["public"], first.voting_address, 0, first.payout_address, {"owner": PqKey(node, ROLE_OWNER).seed},
                         held, False), [first.collateral_wif])
        assert both["complete"]
        assert_equal(sorted((txin["txid"], txin["vout"]) for txin in node.decoderawtransaction(both["hex"])["vin"]),
                     sorted([(first.collateral_txid, first.collateral_vout), (held_txid, held_vout)]))
        same_key = wallet.protx("pq_register", second, {"owner": first.owner_key.seed}, "", fees[16], False)["hex"]
        unkeyed = register_external(*self.registration_on(first, None, "127.0.0.1:21020"))
        assert_equal(node.submitblock(block_with(node, node.getrawtransaction(unkeyed), same_key, both["hex"])), "bad-protx-pq-move")
        self.bury(unkeyed)
        assert not first.listed(node)

        self.log.info("Both nodes agree, and a node that validates the chain anew arrives at the same list")

        def listing(n):
            return {entry["proTxHash"]: entry["state"] for entry in n.protx("list", "registered", True)}

        expected = listing(node)
        assert_equal(sorted(expected), sorted([other.pro_tx_hash, move_txid, late.pro_tx_hash, later_txid, second, unkeyed]))
        assert_equal(listing(self.nodes[1]), expected)
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(listing(self.nodes[1]), expected)


if __name__ == '__main__':
    PqmnWithdrawalAddressTest().main()
