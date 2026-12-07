#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The ECDSA freeze.

From the first block in which ecdsa_freeze is active, an input that spends an
output of more than 100 DASH is invalid if its scripts checked an ECDSA
signature and no post-quantum one. Miners activate the deployment here; no
masternode signs it in this version.

- The rule is per input: an output of exactly 100 DASH is spent as before, and
  other inputs of the transaction do not help one that is frozen. P2PKH, P2PK,
  bare and P2SH multisig are frozen; a hybrid post-quantum leaf that checks both
  kinds of signature and a script that checks no signature are not.
- From the lock-in masternodes sign no InstantSend lock for a transaction in
  the mempool that the freeze makes invalid, nor for one that spends from such
  a transaction there. A small payment and a post-quantum one are locked as
  before, and a transaction that a block takes gets its lock after it is mined.
- At the activation such transactions leave the mempool; a reorganisation to
  before the activation brings them back, and the chain coming back takes them
  away again.
- Provider transactions that an ECDSA owner key alone authorises are refused.
- With the masternode collateral rules (where the build has them), a
  collateral whose withdrawal address is in force is exempt: it can go to that
  address only. A reorganisation to before the address binds takes the
  exemption away, and the withdrawal, once mined, is locked.
"""

import importlib.util
from decimal import Decimal

from test_framework.asset_locks import AssetLocksMixin
from test_framework.blocktools import TIME_GENESIS_BLOCK
from test_framework.descriptors import descsum_create
from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript, LegacySignatureHash, OP_0, OP_1, OP_CHECKMULTISIG, OP_TRUE, SIGHASH_ALL
from test_framework.script_util import key_to_p2pk_script, key_to_p2pkh_script, script_to_p2sh_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

WINDOW = 10
HAVE_PQMN = importlib.util.find_spec("test_framework.pqmn") is not None
# The masternode collateral rules, where this build has them, are active before the freeze is locked in
PQMN_HEIGHT = 400
# The freeze starts once the clock is moved past its start time
FREEZE_START = TIME_GENESIS_BLOCK + 2_000_000
FROZEN = "mandatory-script-verify-flag-failed (Spend of more than 100 DASH relies on ECDSA alone after the ECDSA freeze)"
NOT_LOCKED = "not locked, the ECDSA freeze is locked in and makes it invalid"
LARGE = 150 * COIN
LIMIT = 100 * COIN
FEE = 10000


class EcdsaFreezeTest(AssetLocksMixin, DashTestFramework):
    def set_test_params(self):
        extra_args = [
            f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
            f"-vbparams=ecdsa_freeze:{FREEZE_START}:9999999999:0:{WINDOW}:8:8:5:0",
        ]
        if HAVE_PQMN:
            from test_framework.pqmn import pqai_args
            extra_args.append(pqai_args(PQMN_HEIGHT))
        self.set_asset_locks_test_params(extra_args)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def masternodes(self):
        return [mn.get_node(self) for mn in self.mninfo]

    def logged(self, n, txid, text):
        return any(f"txid={txid}" in line and text in line for line in n.debug_log_path.read_text(encoding="utf-8").splitlines())

    def has_lock(self, n, txid):
        return n.getislocks([txid])[0] != "None"

    def fund(self, scripts_and_values):
        """Outputs of the given scripts and values, in one transaction of the wallet's coins built by hand: from
        the lock-in the wallet makes no large output that rests on ECDSA, and some scripts it makes for nobody."""
        node = self.nodes[0]
        need = sum(value for _, value in scripts_and_values) + COIN
        coins, total = [], 0
        for coin in sorted(node.listunspent(), key=lambda c: -c["amount"]):
            if coin["scriptPubKey"].startswith("5220") or not coin["spendable"]:
                continue
            coins.append(coin)
            total += int(coin["amount"] * COIN)
            if total >= need:
                break
        assert total >= need
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(c["txid"], 16), c["vout"])) for c in coins]
        tx.vout = [CTxOut(value, script) for script, value in scripts_and_values]
        tx.vout.append(CTxOut(total - need + COIN - FEE, bytes.fromhex(node.getaddressinfo(node.pqgetnewaddress())["scriptPubKey"])))
        signed = node.signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"], signed
        txid = node.sendrawtransaction(signed["hex"])
        return [(txid, n, value, script) for n, (script, value) in enumerate(scripts_and_values)]

    def spend(self, coins, outputs):
        """A transaction that spends coins of self.key, each a (txid, vout, value, script, kind) of a kind this
        test signs for, to the given (script, value) outputs."""
        key = self.key
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), vout)) for txid, vout, *_ in coins]
        tx.vout = [CTxOut(value, script) for script, value in outputs]
        for i, (_, _, _, script, kind) in enumerate(coins):
            if kind == "pq":
                continue
            signed_script = self.redeem if kind in ("p2sh-multisig", "p2sh-true") else script
            sighash, err = LegacySignatureHash(signed_script, tx, i, SIGHASH_ALL)
            assert err is None
            sig = key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])
            pub = key.get_pubkey().get_bytes()
            tx.vin[i].scriptSig = {
                "p2pkh": CScript([sig, pub]),
                "p2pk": CScript([sig]),
                "multisig": CScript([OP_0, sig]),
                "p2sh-multisig": CScript([OP_0, sig, bytes(self.redeem)]),
                "p2sh-true": CScript([bytes(self.true_redeem)]),
            }[kind]
        return tx

    def sink(self):
        node = self.nodes[0]
        return bytes.fromhex(node.getaddressinfo(node.pqgetnewaddress())["scriptPubKey"])

    def assert_not_locked(self, txid):
        """Every masternode said why it signs no lock for the transaction, and no node has one."""
        self.wait_until(lambda: all(self.logged(mn, txid, NOT_LOCKED) for mn in self.masternodes()))
        self.bump_mocktime(30)
        assert not any(self.has_lock(n, txid) for n in self.nodes)

    def run_test(self):
        node = self.nodes[0]
        self.set_sporks()
        for _ in range(2):
            self.dynamically_add_masternode(evo=True)
        while not node.getpqinfo()["active"]:
            self.generate(node, 1)
        self.key = ECKey()
        self.key.generate()
        pub = self.key.get_pubkey().get_bytes()
        p2pkh = key_to_p2pkh_script(pub)
        multisig = CScript([OP_1, pub, OP_1, OP_CHECKMULTISIG])
        self.redeem = multisig
        self.true_redeem = CScript([OP_TRUE])
        hybrid_address = node.pqgetnewaddress("", "hybrid")

        assert self.mocktime < FREEZE_START
        assert_equal(node.getpqinfo()["ecdsa_freeze"], {"locked_in": False, "active": False, "threshold": Decimal("100.00000000")})

        self.log.info("Coins of every kind, the quorums that lock payments")
        kinds = {
            "p2pkh": p2pkh, "p2pk": key_to_p2pk_script(pub), "multisig": multisig,
            "p2sh-multisig": script_to_p2sh_script(multisig), "p2sh-true": script_to_p2sh_script(self.true_redeem),
        }
        coins = {}
        for kind, script in kinds.items():
            coins[kind] = [c + (kind,) for c in self.fund([(script, LARGE)] * 4)]
        at_limit = [c + ("p2pkh",) for c in self.fund([(p2pkh, LIMIT)] * 3)]
        above = [c + ("p2pkh",) for c in self.fund([(p2pkh, LIMIT + 1)])]
        # (for a payment of the wallet's that spends a large coin that rests on ECDSA, and a small post-quantum one)
        held_addresses = {node.getnewaddress(): 150, node.pqgetnewaddress(): 50}
        held_funding = node.sendmany("", held_addresses)
        held_inputs = [{"txid": held_funding, "vout": o["n"]} for o in node.getrawtransaction(held_funding, True)["vout"]
                       if o["scriptPubKey"].get("address") in held_addresses]
        assert_equal(len(held_inputs), 2)
        node.lockunspent(False, held_inputs)
        # (the hybrid coins are the wallet's: it signs them)
        hybrid_txids = [node.sendtoaddress(hybrid_address, Decimal(150)) for _ in range(2)]
        pq_address = node.pqgetnewaddress()
        pq_txids = [node.sendtoaddress(pq_address, 3) for _ in range(3)]
        self.generate(node, 3)
        self.mine_quorum_2_nodes()
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.wait_for_sporks_same()
        if HAVE_PQMN:
            # (before the lock-in: from then on the wallet makes no collateral that rests on ECDSA)
            self.collateral_mn = self.collateral_masternode()

        self.log.info("Before the lock-in a large payment that rests on ECDSA is locked")
        before = self.spend([coins["p2pkh"].pop()], [(self.sink(), LARGE - FEE)])
        self.wait_for_instantlock(node.sendrawtransaction(before.serialize().hex()))

        self.log.info("A lock made before the lock-in binds as ever, also a payment that no block takes before the activation")
        node.lockunspent(True, held_inputs)
        held_txid = node.sendrawtransaction(node.signrawtransactionwithwallet(
            node.createrawtransaction(held_inputs, {node.pqgetnewaddress(): Decimal("199.999")}))["hex"])
        self.wait_for_instantlock(held_txid)
        # (a miner that leaves it out)
        node.prioritisetransaction(held_txid, -COIN)

        self.log.info("Miners lock the freeze in")
        self.bump_mocktime(FREEZE_START - self.mocktime, update_schedulers=False)
        while not node.getpqinfo()["ecdsa_freeze"]["locked_in"]:
            self.bump_mocktime(1)
            self.generate(node, 1)
        # (locked in from the next block, the first of a window; active from the first of the next)
        activation_height = node.getblockcount() + 1 + WINDOW
        assert_equal(node.getpqinfo()["ecdsa_freeze"]["active"], False)

        self.log.info("From the lock-in masternodes lock no payment from the mempool that the freeze makes invalid")
        large = self.spend([coins["p2pkh"].pop()], [(self.sink(), LARGE - FEE)])
        large_txid = node.sendrawtransaction(large.serialize().hex())
        self.sync_mempools()
        self.assert_not_locked(large_txid)
        # nor one that spends from such a payment while it waits there
        parent = self.spend([coins["p2pk"].pop()], [(p2pkh, 50 * COIN), (self.sink(), LARGE - 50 * COIN - FEE)])
        parent_txid = node.sendrawtransaction(parent.serialize().hex())
        child = self.spend([(parent_txid, 0, 50 * COIN, p2pkh, "p2pkh")], [(self.sink(), 50 * COIN - FEE)])
        child_txid = node.sendrawtransaction(child.serialize().hex())
        self.sync_mempools()
        self.assert_not_locked(parent_txid)
        self.assert_not_locked(child_txid)

        self.log.info("A payment of 100 DASH, a post-quantum one and a hybrid one are locked as before")
        small = self.spend([at_limit.pop()], [(self.sink(), LIMIT - FEE)])
        small_txid = node.sendrawtransaction(small.serialize().hex())
        pq_coin = next(u for u in node.listunspent(1, 9999999, [pq_address]) if u["txid"] in pq_txids)
        pq_txid = node.sendrawtransaction(node.signrawtransactionwithwallet(node.createrawtransaction(
            [{"txid": pq_coin["txid"], "vout": pq_coin["vout"]}], {node.pqgetnewaddress(): Decimal(3) - Decimal("0.0001")}))["hex"])
        hybrid_coin = next(u for u in node.listunspent(1, 9999999, [hybrid_address]) if u["txid"] in hybrid_txids)
        hybrid_txid = node.sendrawtransaction(node.signrawtransactionwithwallet(node.createrawtransaction(
            [{"txid": hybrid_coin["txid"], "vout": hybrid_coin["vout"]}], {node.pqgetnewaddress(): Decimal(150) - Decimal("0.0001")}))["hex"])
        self.wait_for_instantlock(small_txid, pq_txid, hybrid_txid)

        self.log.info("A payment that a block takes is locked after it is mined")
        # (a miner takes a transaction without a lock once it has waited in the mempool long enough)
        self.bump_mocktime(10 * 60 + 1)
        mined = node.getblock(self.generate(node, 1)[0])["tx"]
        assert all(txid in mined for txid in (large_txid, parent_txid, child_txid))
        for txid in (large_txid, parent_txid, child_txid):
            self.wait_until(lambda txid=txid: all(self.has_lock(n, txid) for n in self.nodes))

        self.log.info("At the activation, payments that the freeze makes invalid leave the mempool")
        assert_greater_than(activation_height - 2, node.getblockcount())
        while node.getblockcount() < activation_height - 2:
            self.generate(node, 1)
        frozen_spend = self.spend([coins["p2pkh"].pop()], [(self.sink(), LARGE - FEE)])
        frozen_txid = node.sendrawtransaction(frozen_spend.serialize().hex())
        kept = self.spend([at_limit.pop()], [(self.sink(), LIMIT - FEE)])
        kept_txid = node.sendrawtransaction(kept.serialize().hex())
        self.sync_mempools()
        self.generateblock(node, node.getnewaddress(), [])
        assert_equal(node.getblockcount(), activation_height - 1)
        for n in self.nodes:
            assert_equal(n.getpqinfo()["ecdsa_freeze"]["active"], True)
            assert frozen_txid not in n.getrawmempool()
            assert kept_txid in n.getrawmempool()

        self.log.info("The wallet keeps a payment whose lock still binds its inputs, and does not offer them again")
        assert held_txid not in node.getrawmempool()
        assert self.has_lock(node, held_txid)
        assert_equal(node.gettransaction(held_txid)["details"][0]["abandoned"], False)
        assert all({"txid": u["txid"], "vout": u["vout"]} not in held_inputs for u in node.listunspent(0))

        self.log.info("The rule is per input, from more than 100 DASH, for each kind of script")
        boundary = node.getbestblockhash()

        def verdict(tx):
            result = node.testmempoolaccept([tx.serialize().hex()])[0]
            return "allowed" if result["allowed"] else result["reject-reason"]
        assert_equal(verdict(self.spend([at_limit.pop()], [(self.sink(), LIMIT - FEE)])), "allowed")
        assert_equal(verdict(self.spend([above.pop()], [(self.sink(), LIMIT + 1 - FEE)])), FROZEN)
        # (a consensus rule: the reason is the one a block gets, which feature_ecdsa_freeze_wallet.py shows)
        for kind in ("p2pkh", "p2pk", "multisig", "p2sh-multisig"):
            assert_equal(verdict(self.spend([coins[kind][-1]], [(self.sink(), LARGE - FEE)])), FROZEN)
        # A script that checks no signature was never protected by ECDSA: a block takes its spend
        no_signature = self.spend([coins["p2sh-true"].pop()], [(self.sink(), LARGE - FEE)])
        no_signature_txid = node.sendrawtransaction(no_signature.serialize().hex())
        self.bump_mocktime(10 * 60 + 1)
        assert no_signature_txid in node.getblock(self.generate(node, 1)[0])["tx"]
        # Another input, post-quantum, does not help a frozen one
        mixed = self.spend([coins["p2sh-multisig"][-1], (pq_txid, 0, 0, None, "pq")], [(self.sink(), LARGE - FEE)])
        assert_equal(node.testmempoolaccept([node.signrawtransactionwithwallet(mixed.serialize().hex())["hex"]])[0]["reject-reason"], FROZEN)
        # and a hybrid leaf, which checks a post-quantum signature as well, is spent as before
        hybrid_coin = next(u for u in node.listunspent(1, 9999999, [hybrid_address]) if u["txid"] in hybrid_txids)
        hybrid_spend = node.signrawtransactionwithwallet(node.createrawtransaction(
            [{"txid": hybrid_coin["txid"], "vout": hybrid_coin["vout"]}], {node.pqgetnewaddress(): Decimal(150) - Decimal("0.0001")}))["hex"]
        assert_equal(node.testmempoolaccept([hybrid_spend])[0]["allowed"], True)

        self.log.info("A reorganisation to before the activation brings them back until the chain returns")
        tip = node.getbestblockhash()
        node.invalidateblock(boundary)
        assert_equal(node.getpqinfo()["ecdsa_freeze"]["active"], False)
        node.sendrawtransaction(frozen_spend.serialize().hex())
        assert frozen_txid in node.getrawmempool()
        node.reconsiderblock(boundary)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getpqinfo()["ecdsa_freeze"]["active"], True)
        assert frozen_txid not in node.getrawmempool()
        self.sync_blocks()

        self.log.info("A provider transaction that an ECDSA owner key alone authorises is refused")
        fee_source = node.pqgetnewaddress()
        node.sendtoaddress(fee_source, 1)
        self.generate(node, 1)
        mn = self.mninfo[0]
        assert_raises_rpc_error(-1, "bad-protx-ecdsa-retired", node.protx, "update_registrar", mn.proTxHash, "", "",
                                node.pqgetnewaddress(), fee_source)

        if not HAVE_PQMN:
            self.log.info("The collateral exemption needs the masternode collateral rules, which this build does not have")
            return
        self.collateral_exemption()

    def collateral_masternode(self):
        """A masternode with a lattice owner key, on a collateral of 1000 DASH whose key signs with ECDSA"""
        from test_framework.pqmn import PqKey, PqMasternode, ROLE_OWNER
        node = self.nodes[0]
        while not node.getdeploymentinfo()["deployments"]["pqai"]["active"]:
            self.generate(node, 1)
        mn = PqMasternode(self, node, node, 21001)
        mn.owner_key = PqKey(node, ROLE_OWNER)
        self.bury_tx(node, mn.pq_register({"owner": mn.owner_key.seed}))
        return mn

    def collateral_exemption(self):
        node = self.nodes[0]
        mn = self.collateral_mn
        withdrawal, elsewhere = node.pqgetnewaddress(), node.getnewaddress()
        # (the fee comes from a coin of no more than 100 DASH, which the freeze does not apply to)
        # (and not the masternode's own, which pays for its provider transactions)
        fee_coin = next(u for u in node.listunspent() if 1 < u["amount"] <= 100 and u["spendable"] and u["address"] != mn.fee_address)
        node.lockunspent(False, [{"txid": fee_coin["txid"], "vout": fee_coin["vout"]}])

        def pay(address):
            """The whole collateral to `address`, signed with the collateral's key"""
            raw = node.createrawtransaction(
                [{"txid": mn.collateral_txid, "vout": mn.collateral_vout}, {"txid": fee_coin["txid"], "vout": fee_coin["vout"]}],
                {address: 1000, node.pqgetnewaddress(): fee_coin["amount"] - Decimal("0.001")})
            raw = node.signrawtransactionwithkey(raw, [mn.collateral_wif])["hex"]
            signed = node.signrawtransactionwithwallet(raw)
            assert signed["complete"]
            return signed["hex"]

        def verdict(raw_tx):
            result = node.testmempoolaccept([raw_tx])[0]
            return "allowed" if result["allowed"] else result["reject-reason"]

        self.log.info("A collateral is frozen as any coin until its withdrawal address binds")
        assert_equal(verdict(pay(withdrawal)), FROZEN)
        # (the lattice owner key sets the address: no ECDSA owner signature, which the freeze refuses)
        self.bury_tx(node, mn.pq_set_withdrawal_address(mn.owner_key.seed, withdrawal, mn.sign_consent(withdrawal)))
        assert_greater_than(mn.state(node)["pq"]["withdrawalAddressEffectiveHeight"] - 1, node.getblockcount())
        assert_equal(verdict(pay(withdrawal)), FROZEN)
        mn.until_address_binds(node)

        self.log.info("From then on it goes to that address, and only there, on its ECDSA signature")
        assert_equal(verdict(pay(elsewhere)), "bad-collateral-withdrawal-address")
        assert_equal(verdict(pay(withdrawal)), "allowed")

        self.log.info("A wallet that holds the collateral's key spends it so where it is chosen, and in no other way")
        assert all(r["success"] for r in node.importdescriptors([{"desc": descsum_create(f"pkh({mn.collateral_wif})"), "timestamp": 0}]))
        collateral = {"txid": mn.collateral_txid, "vout": mn.collateral_vout}
        # (the wallet keeps a masternode collateral out of every payment that does not choose it)
        assert collateral in node.listlockunspent()
        chosen = {"inputs": [collateral], "add_inputs": True, "add_to_wallet": False}
        for outputs in ({node.pqgetnewaddress(): 1000}, {withdrawal: 500, node.pqgetnewaddress(): 500}):
            assert_raises_rpc_error(None, "goes to its withdrawal address only", node.send, outputs=outputs, options=chosen)
        assert_raises_rpc_error(None, "goes to its withdrawal address only", node.sendall, [node.pqgetnewaddress()], options={"inputs": [collateral], "add_to_wallet": False})
        withdrawal_tx = node.send(outputs={withdrawal: 1000}, options=chosen)["hex"]
        assert_equal(verdict(withdrawal_tx), "allowed")
        withdrawal_txid = node.sendrawtransaction(withdrawal_tx)

        self.log.info("A reorganisation to below the height the address binds from takes the exemption away, also in the mempool")
        tip = node.getbestblockhash()
        node.invalidateblock(tip)
        assert withdrawal_txid not in node.getrawmempool()
        assert_equal(verdict(withdrawal_tx), FROZEN)
        node.reconsiderblock(tip)
        assert_equal(node.getbestblockhash(), tip)
        node.sendrawtransaction(withdrawal_tx)
        self.sync_mempools()

        self.log.info("Mined, the withdrawal is locked as any mined transaction is")
        self.bump_mocktime(10 * 60 + 1)
        assert withdrawal_txid in node.getblock(self.generate(node, 1)[0])["tx"]
        self.wait_until(lambda: all(self.has_lock(n, withdrawal_txid) for n in self.nodes))


if __name__ == '__main__':
    EcdsaFreezeTest().main()
