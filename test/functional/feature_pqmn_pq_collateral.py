#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Post-quantum collaterals and post-quantum withdrawal addresses of masternodes, across the
ECDSA freeze: a registration that brings its collateral may hold it in a post-quantum output of
any kind, a registration on a collateral that exists may not, a withdrawal address may be a
post-quantum output once masternode payouts may be (here from the lock-in of the freeze, with no
masternode payout height set), and what a withdrawal pays to such an address
stays spendable once the freeze is active, while what one pays to a key-hash address is frozen. A
collateral moves into a new registration at its post-quantum address also under the freeze."""

from base64 import b64decode, b64encode
from decimal import Decimal
import struct
from types import SimpleNamespace

from test_framework.blocktools import TIME_GENESIS_BLOCK
from test_framework.pqmn import (
    AUTH_PQ_OWNER,
    LOCK_SET,
    TX_TYPE_PROUPPQ,
    CProUpPqTx,
    NoClockJumpInFlight,
    PqKey,
    PqMasternode,
    ROLE_OPERATOR,
    ROLE_OWNER,
    ROLE_VOTING,
    assert_rejected,
    fund_fee_addresses,
    inputs_hash,
    make_special_tx,
    owner_update_raw,
    pqai_args,
    rewrite_payload,
    setup_wallets,
    spend_collaterals,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PQMN_HEIGHT = 130
WINDOW = 10
FREEZE_START = TIME_GENESIS_BLOCK + 2_000_000
FREEZE_HEIGHT = 330  # (active from here, a while after the lock-in)
PQ_TYPES = ("shrincs", "slhdsa", "hybrid", "fallback", "shrincs-slhdsa")
FROZEN = "mandatory-script-verify-flag-failed (Spend of more than 100 DASH relies on ECDSA alone after the ECDSA freeze)"


class PqmnPqCollateralTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        args = [
            pqai_args(PQMN_HEIGHT),
            f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
            f"-vbparams=ecdsa_freeze:{FREEZE_START}:9999999999:{FREEZE_HEIGHT}:{WINDOW}:8:8:5:0",
            "-pqmnpayoutswithfreeze=1",
        ]
        self.set_dash_test_params(2, 0, extra_args=[args] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def new_masternode(self, port):
        """A masternode with an ECDSA collateral and a lattice owner key"""
        mn = PqMasternode(self, self.bank, self.wallet, port)
        mn.owner_key = PqKey(self.nodes[0], ROLE_OWNER)
        self.bury_tx(self.nodes[0], mn.pq_register({"owner": mn.owner_key.seed}))
        return mn

    def set_address_raw(self, mn, address, consent, utxo):
        """The lattice owner key's ProUpPqTx that sets `address`, of any kind, made here and paid for by `utxo` of the wallet"""
        payload = CProUpPqTx(mn.pro_tx_hash, AUTH_PQ_OWNER, None, LOCK_SET, bytes.fromhex(self.wallet.getaddressinfo(address)["scriptPubKey"]))
        payload.collateralSig = b64decode(consent)

        def signed_payload(tx):
            payload.inputsHash = inputs_hash(tx)
            payload.sign_pq(self.nodes[0], mn.owner_key)
            return payload.serialize()

        return make_special_tx(self.wallet, TX_TYPE_PROUPPQ, signed_payload, fee=100000, utxo=utxo)

    def verdict(self, raw_tx):
        result = self.nodes[0].testmempoolaccept([raw_tx])[0]
        return "allowed" if result["allowed"] else result["reject-reason"]

    def spend_output(self, txid, address):
        """The output of `txid` at `address`, in full less a fee, to a new post-quantum address"""
        wallet = self.wallet
        out = next(o for o in wallet.getrawtransaction(txid, 1)["vout"] if o["scriptPubKey"].get("address") == address)
        if {"txid": txid, "vout": out["n"]} in wallet.listlockunspent():
            wallet.lockunspent(True, [{"txid": txid, "vout": out["n"]}])
        raw = wallet.createrawtransaction([{"txid": txid, "vout": out["n"]}],
                                          {wallet.pqgetnewaddress(): out["value"] - Decimal("0.001")})
        signed = wallet.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        return signed["hex"]

    def run_test(self):
        node = self.nodes[0]
        self.bank, self.wallet = setup_wallets(self, node)
        bank, wallet = self.bank, self.wallet
        self.generate(node, PQMN_HEIGHT - node.getblockcount())
        fees = fund_fee_addresses(self, bank, wallet, 6)
        # (coins that pay the fees of transactions made here, take_coin's, and one kept aside)
        self.bury_tx(node, bank.sendmany("", {wallet.getnewaddress(): 5 for _ in range(4)}))
        aside = wallet.getnewaddress()
        aside_txid = bank.sendtoaddress(aside, 5)
        self.bury_tx(node, aside_txid)
        aside_coin = next(u for u in wallet.listunspent() if u["txid"] == aside_txid and u["address"] == aside)
        wallet.lockunspent(False, [{"txid": aside_coin["txid"], "vout": aside_coin["vout"]}])

        self.log.info("Before the freeze is locked in, with no masternode payout height, no withdrawal address is a post-quantum output")
        # (what needs an output of more than 100 DASH that rests on ECDSA comes first: from the lock-in no wallet makes one)
        mn_pq, mn_legacy, mn_late, mn_move = (self.new_masternode(port) for port in range(22001, 22005))
        legacy_withdrawal = wallet.getnewaddress()
        self.bury_tx(node, mn_legacy.pq_set_withdrawal_address(mn_legacy.owner_key.seed, legacy_withdrawal,
                                                               mn_legacy.sign_consent(legacy_withdrawal)))
        assert_equal(mn_legacy.state(node)["pq"]["withdrawalAddress"], legacy_withdrawal)
        assert "pqWithdrawalAddress" not in mn_legacy.state(node)["pq"]
        funds = {pq_type: wallet.getnewaddress() for pq_type in PQ_TYPES}
        self.bury_tx(node, bank.sendmany("", {address: 1001 for address in funds.values()}))
        legacy_coin = bank.sendtoaddress(wallet.getnewaddress(), 1000)
        self.bury_tx(node, legacy_coin)
        pq_withdrawal = wallet.pqgetnewaddress()
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        assert_raises_rpc_error(None, "bad-protx-pq-withdrawal-address", mn_pq.pq_set_withdrawal_address,
                                mn_pq.owner_key.seed, pq_withdrawal, mn_pq.sign_consent(pq_withdrawal))
        assert_rejected(node, self.set_address_raw(mn_pq, pq_withdrawal, mn_pq.sign_consent(pq_withdrawal), aside_coin),
                        "bad-protx-pq-withdrawal-address")

        self.log.info("From the lock-in one is, set on an ECDSA collateral with the consent of its key")
        assert self.mocktime < FREEZE_START
        self.bump_mocktime(FREEZE_START - self.mocktime, update_schedulers=False)
        while not node.getpqinfo()["ecdsa_freeze"]["locked_in"]:
            self.bump_mocktime(1)
            self.generate(node, 1)
        assert_equal(node.getpqinfo()["masternode_payouts"], True)
        locked_in_at = node.getbestblockhash()
        set_txid = mn_pq.pq_set_withdrawal_address(mn_pq.owner_key.seed, pq_withdrawal, mn_pq.sign_consent(pq_withdrawal))
        decoded = node.getrawtransaction(set_txid, 1)["proUpPqTx"]
        assert_equal((decoded["withdrawalAddress"], decoded["pqWithdrawalAddress"]), (pq_withdrawal, pq_withdrawal))
        self.log.info("... and a reorganisation to before the lock-in takes it out of the mempool")
        set_hex = node.getrawtransaction(set_txid)
        assert set_txid in node.getrawmempool()
        for n in self.nodes:
            n.invalidateblock(locked_in_at)
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        assert set_txid not in node.getrawmempool()
        for n in self.nodes:
            n.reconsiderblock(locked_in_at)
            assert_equal(n.getbestblockhash(), locked_in_at)
        node.sendrawtransaction(set_hex)
        self.bury_tx(node, set_txid)
        pq_state = mn_pq.state(node)["pq"]
        assert_equal((pq_state["withdrawalAddress"], pq_state["pqWithdrawalAddress"]), (pq_withdrawal, pq_withdrawal))
        assert_equal(pq_state["withdrawalScript"], wallet.getaddressinfo(pq_withdrawal)["scriptPubKey"])
        # One withdrawn only once the freeze is active, and one that moves then
        late_withdrawal = wallet.pqgetnewaddress("", "slhdsa")
        self.bury_tx(node, mn_late.pq_set_withdrawal_address(mn_late.owner_key.seed, late_withdrawal,
                                                             mn_late.sign_consent(late_withdrawal)))
        move_withdrawal = wallet.pqgetnewaddress("", "shrincs-slhdsa")
        self.bury_tx(node, mn_move.pq_set_withdrawal_address(mn_move.owner_key.seed, move_withdrawal,
                                                             mn_move.sign_consent(move_withdrawal)))

        self.log.info("A registration that brings its collateral may hold it in a post-quantum output of any kind")
        registered = {}
        registrations = {}
        for port, pq_type in enumerate(PQ_TYPES, start=22100):
            collateral = wallet.pqgetnewaddress("", pq_type)
            bls = wallet.bls("generate")
            owner = wallet.getnewaddress()
            pro_tx_hash = wallet.protx("register_fund", collateral, [f"127.0.0.1:{port}"], owner, bls["public"], owner, 0,
                                       wallet.getnewaddress(), funds[pq_type])
            registered[pq_type] = (pro_tx_hash, collateral)
            registrations[pro_tx_hash] = {"service": f"127.0.0.1:{port}", "owner": owner, "operator": bls["public"]}
        self.bump_mocktime(10 * 60 + 1)  # (no InstantSend here: a transaction is mined once it is ten minutes old)
        self.generate(node, 1)
        for pro_tx_hash, collateral in registered.values():
            info = node.protx("info", pro_tx_hash)
            assert_equal(info["pqCollateralAddress"], collateral)
            assert_equal(info["collateralAddress"], collateral)
        self.log.info("... and its owner updates it as any other")
        pro_tx_hash = registered["shrincs"][0]
        new_payout = wallet.pqgetnewaddress()
        self.bury_tx(node, wallet.protx("update_registrar", pro_tx_hash, "", "", new_payout, fees.pop()))
        assert_equal(node.protx("info", pro_tx_hash)["state"]["pqPayoutAddress"], new_payout)
        self.log.info("... and gets no withdrawal address: no ECDSA key controls it to consent")
        pro_tx_hash = registered["slhdsa"][0]
        pq_owner = PqKey(node, ROLE_OWNER)
        self.bury_tx(node, wallet.protx("pq_register", pro_tx_hash, {"owner": pq_owner.seed}, "", "", fees.pop(), True, "")["txid"])
        assert_rejected(node, owner_update_raw(node, wallet, SimpleNamespace(pro_tx_hash=pro_tx_hash), pq_owner,
                                               lock_address=wallet.getnewaddress(), fee=100000,
                                               consent=b64encode(bytes([31]) + (1).to_bytes(32, "big") * 2).decode()),
                        "bad-protx-pq-withdrawal-collateral")

        self.log.info("A registration on a collateral that exists may not name a post-quantum output")
        external = wallet.pqgetnewaddress()
        external_txid = bank.sendtoaddress(external, 1000)
        self.bury_tx(node, external_txid)
        external_vout = next(o["n"] for o in node.getrawtransaction(external_txid, 1)["vout"]
                             if o["scriptPubKey"].get("address") == external)
        bls = wallet.bls("generate")
        owner = wallet.getnewaddress()
        fee_address = fees.pop()
        assert_raises_rpc_error(-5, "collateral type not supported", wallet.protx, "register_prepare", external_txid, external_vout,
                                ["127.0.0.1:22200"], owner, bls["public"], owner, 0, wallet.getnewaddress(), fee_address)
        # ... nor does a node take one that names it: a registration prepared on a key-hash coin, its collateral swapped
        legacy_vout = next(o["n"] for o in node.getrawtransaction(legacy_coin, 1)["vout"] if o["value"] == 1000)
        prepared = wallet.protx("register_prepare", legacy_coin, legacy_vout, ["127.0.0.1:22200"], owner, bls["public"], owner, 0,
                                wallet.getnewaddress(), fee_address)
        pq_outpoint = bytes.fromhex(external_txid)[::-1] + struct.pack("<I", external_vout)
        assert_rejected(node, rewrite_payload(wallet, prepared["tx"], lambda payload: payload[:6] + pq_outpoint + payload[42:]),
                        "bad-protx-collateral-dest")

        self.log.info("Withdrawals while the freeze is locked in: to the post-quantum address and to the key-hash address")
        for mn in (mn_pq, mn_legacy, mn_late, mn_move):
            mn.until_address_binds(node)
        pq_paid = node.sendrawtransaction(spend_collaterals(wallet, [mn_pq], {pq_withdrawal: 1000}))
        legacy_paid = node.sendrawtransaction(spend_collaterals(wallet, [mn_legacy], {legacy_withdrawal: 1000}))
        self.bury_tx(node, pq_paid)
        assert node.getrawtransaction(legacy_paid, 1)["confirmations"] > 0
        assert_equal(node.getpqinfo()["ecdsa_freeze"]["active"], False)

        self.log.info("The freeze is active")
        self.generate(node, FREEZE_HEIGHT - WINDOW - node.getblockcount())
        while not node.getpqinfo()["ecdsa_freeze"]["active"]:
            self.bump_mocktime(1)
            self.generate(node, 1)

        self.log.info("What a withdrawal paid to a post-quantum address is spendable, what one paid to a key-hash address is frozen")
        assert_equal(self.verdict(self.spend_output(legacy_paid, legacy_withdrawal)), FROZEN)
        pq_spend = self.spend_output(pq_paid, pq_withdrawal)
        assert_equal(self.verdict(pq_spend), "allowed")
        self.bury_tx(node, node.sendrawtransaction(pq_spend))

        self.log.info("A collateral withdrawn once the freeze is active goes to its post-quantum address on its ECDSA signature, and on from there")
        late_paid = node.sendrawtransaction(spend_collaterals(wallet, [mn_late], {late_withdrawal: 1000}))
        self.bury_tx(node, late_paid)
        late_spend = self.spend_output(late_paid, late_withdrawal)
        assert_equal(self.verdict(late_spend), "allowed")
        self.bury_tx(node, node.sendrawtransaction(late_spend))

        self.log.info("... or moves into a new registration that holds it at that address")
        new_keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        partial = wallet.protx("pq_move", mn_move.pro_tx_hash, mn_move.owner_key.seed, move_withdrawal, [mn_move.service],
                               mn_move.owner_address, mn_move.bls["public"], mn_move.voting_address, 0, wallet.pqgetnewaddress(),
                               {role: key.seed for role, key in new_keys.items()}, fees.pop(), False)
        signed = wallet.signrawtransactionwithkey(partial, [mn_move.collateral_wif])
        assert signed["complete"]
        moved = node.sendrawtransaction(signed["hex"])
        self.bury_tx(node, moved)
        assert_equal(node.protx("info", moved)["pqCollateralAddress"], move_withdrawal)
        assert mn_move.pro_tx_hash not in node.protx("list", "registered")

        self.log.info("A post-quantum collateral moves into a new registration too, its input paid for, here an SLH-DSA one")
        pro_tx_hash, _ = registered["slhdsa"]
        moved_to = wallet.pqgetnewaddress("", "slhdsa")
        regs = registrations[pro_tx_hash]
        new_keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        moved = wallet.protx("pq_move", pro_tx_hash, pq_owner.seed, moved_to, [regs["service"]], regs["owner"], regs["operator"],
                             regs["owner"], 0, wallet.pqgetnewaddress(), {role: key.seed for role, key in new_keys.items()},
                             fees.pop(), True)
        self.bury_tx(node, moved)
        assert_equal(node.protx("info", moved)["pqCollateralAddress"], moved_to)
        registered["slhdsa"] = (moved, moved_to)

        self.log.info("A post-quantum collateral of each kind is spent once the freeze is active")
        for pq_type, (pro_tx_hash, collateral) in registered.items():
            info = node.protx("info", pro_tx_hash)
            spend = self.spend_output(info["collateralHash"], collateral)
            assert_equal((pq_type, self.verdict(spend)), (pq_type, "allowed"))
            node.sendrawtransaction(spend)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        assert all(pro_tx_hash not in node.protx("list", "registered") for pro_tx_hash, _ in registered.values())


if __name__ == '__main__':
    PqmnPqCollateralTest().main()
