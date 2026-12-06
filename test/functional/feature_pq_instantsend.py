#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend and Platform withdrawals at the retirement of ECDSA-only spending.

An InstantSend lock tells the recipient that a payment is final. A payment
with an input that rests on ECDSA alone, which is not in a block when the
retirement comes, can never be in one. So from the block that makes a
retirement foreseeable masternodes lock no such payment and nothing that
spends from one, and wallets count none of them as final, their own
included. A payment of that kind that was locked before is put in the next
block by a miner, ahead of what pays more. If no miner does that for the
whole grace period, it leaves the mempools at the retirement, and from that
block its lock binds nothing, on any node: what it spent can be spent again,
the wallets put it aside, and nobody counts it as received. A withdrawal
from Platform that a quorum signed and that is still waiting leaves the same
way. Payments from post-quantum outputs are locked throughout. Where the
chain says so, a masternode may be paid at a post-quantum address from the
same block, whatever height was set for that.
"""

import time
from decimal import Decimal

from test_framework.asset_locks import AssetLocksMixin
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, hash256, msg_tx, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, p2p_port
from test_framework.wallet_util import generate_keypair

WINDOW = 10
GRACE = 12
RETIRED = "mandatory-script-verify-flag-failed (Spend relies on ECDSA alone after ECDSA was retired)"
QUORUM_RETIRED = "bad-assetunlocktx-retired"
NOT_LOCKED = "not locked, a retirement of ECDSA-only spending is foreseen"
NO_QUORUM = "no quorum may sign it now"


class PQInstantSendTest(AssetLocksMixin, DashTestFramework):
    def set_test_params(self):
        self.tripwire_key = ECKey()
        self.tripwire_key.generate()
        self.set_asset_locks_test_params([
            f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
            f"-pqretirementgrace={GRACE}",
            f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
        ])
        # Whoever listens to the first node's notifications is told of locked transactions
        self.zmq_address = f"tcp://127.0.0.1:{p2p_port(self.num_nodes + 8)}"
        self.extra_args[0] += [f"-zmqpub{topic}={self.zmq_address}" for topic in ("rawtxlock", "rawtxlocksig")]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def zmq_listener(self):
        """A socket that is sent the first node's notifications of locked transactions, where both sides can do that."""
        try:
            import zmq
        except ImportError:
            return None
        if not self.is_zmq_compiled():
            return None
        socket = zmq.Context().socket(zmq.SUB)
        socket.set(zmq.RCVTIMEO, 60000)
        socket.connect(self.zmq_address)
        for topic in (b"rawtxlock", b"rawtxlocksig"):
            socket.setsockopt(zmq.SUBSCRIBE, topic)
        # (a subscription takes a moment to reach the publisher)
        time.sleep(1)
        return socket

    def told_without_witnesses(self, listener, node, txid):
        """What a listener is sent of a locked payment with a witness is the transaction as every
        parser reads it, with the id it has; the lock follows it where the topic has one."""
        if listener is None:
            self.log.info("  (no ZMQ here: what a listener is sent was not looked at)")
            return
        whole = tx_from_hex(node.gettransaction(txid)["hex"])
        assert whole.has_witness()
        base = whole.serialize_without_witness()
        seen = {}
        while len(seen) < 2:
            topic, body, _ = listener.recv_multipart()
            if hash256(body[:len(base)])[::-1].hex() == txid:
                seen[topic] = body
        assert_equal(seen[b"rawtxlock"], base)
        assert_equal(seen[b"rawtxlocksig"][:len(base)], base)
        assert_equal(seen[b"rawtxlocksig"][len(base):].hex(), node.getislocks([txid])[0]["hex"])

    def mine_empty(self, count=1):
        """Blocks of a miner that takes nothing from the mempool."""
        node = self.nodes[0]
        for _ in range(count):
            self.bump_mocktime(1)
            self.generateblock(node, node.getnewaddress(), [], sync_fun=self.sync_blocks)

    def keep_out_of_blocks(self, *txids):
        """A miner that will not have them in its blocks: prioritisetransaction is how a miner says so."""
        for txid in txids:
            self.nodes[0].prioritisetransaction(txid, -COIN)

    def let_into_blocks(self, *txids):
        for txid in txids:
            self.nodes[0].prioritisetransaction(txid, COIN)

    def pay(self, coins, address, amount, wallet=None):
        """A payment from exactly these coins of a wallet, with change to the kind of address the wallet uses now."""
        wallet = wallet or self.nodes[0]
        sent = wallet.send(outputs={address: amount}, options={"inputs": coins, "add_inputs": False, "add_to_wallet": False})
        assert sent["complete"]
        return wallet.sendrawtransaction(sent["hex"])

    def spend_again(self, wallet, coin, address, amount, fee=Decimal("0.0001")):
        """Another spend of a coin, signed by the wallet whatever it thinks of the coin."""
        value = next(o["value"] for o in wallet.gettransaction(coin["txid"], True, True)["decoded"]["vout"] if o["n"] == coin["vout"])
        assert amount + fee <= value
        raw = wallet.createrawtransaction([coin], {address: amount, wallet.pqgetnewaddress(): value - amount - fee} if value > amount + fee else {address: amount})
        signed = wallet.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        return signed["hex"]

    def credit_pool(self):
        node = self.nodes[0]
        return node.getblock(node.getbestblockhash())["cbTx"]["creditPoolBalance"]

    def view(self, wallet, txid):
        tx = wallet.gettransaction(txid)
        return {key: tx[key] for key in ("confirmations", "instantlock", "trusted")}

    def masternodes(self):
        return [mn.get_node(self) for mn in self.mninfo]

    def logged(self, n, txid, text):
        return any(f"txid={txid}" in line and text in line for line in n.debug_log_path.read_text(encoding="utf-8").splitlines())

    def has_lock(self, n, txid):
        return n.getislocks([txid])[0] != "None"

    def change_of(self, wallet, txid, paid_to):
        decoded = wallet.gettransaction(txid, True, True)["decoded"]
        return {"txid": txid, "vout": next(o["n"] for o in decoded["vout"] if o["scriptPubKey"]["address"] != paid_to)}

    def run_test(self):
        node = self.nodes[0]
        self.set_sporks()
        for _ in range(2):
            self.dynamically_add_masternode(evo=True)
        while not node.getpqinfo()["active"]:
            self.generate(node, 1)

        self.log.info("Coins of both kinds, credits on Platform, a quorum that signs for it, a second wallet")
        receiver = self.nodes[1].get_wallet_rpc(self.default_wallet_name)
        self.nodes[1].createwallet(wallet_name="away", descriptors=True)
        away = self.nodes[1].get_wallet_rpc("away")
        away_legacy, away_pq = away.getnewaddress(), away.pqgetnewaddress()
        withdrawal_key, withdrawal_pubkey = generate_keypair(wif=True)
        node.importprivkey(withdrawal_key)
        pq_address = node.pqgetnewaddress()
        tripwire_script = key_to_p2pkh_script(self.tripwire_key.get_pubkey().get_bytes())
        funding = CTransaction()
        funding.nVersion = 2
        funding.vout = [CTxOut(5 * COIN, tripwire_script)]
        funded = node.signrawtransactionwithwallet(node.fundrawtransaction(funding.serialize().hex())["hex"])["hex"]
        bounty_txid = node.sendrawtransaction(funded)
        bounty_vout = next(o["n"] for o in node.decoderawtransaction(funded)["vout"] if o["scriptPubKey"]["hex"] == tripwire_script.hex())
        legacy_address = node.getnewaddress()
        # The coin for the asset lock is set aside before the payments below pick their inputs
        lock_coin = node.listunspent(query_options={"minimumAmount": 20})[0]
        node.lockunspent(False, [{"txid": lock_coin["txid"], "vout": lock_coin["vout"]}])
        pq_txids = [node.sendtoaddress(pq_address, 3) for _ in range(7)]
        legacy_txids = [node.sendtoaddress(legacy_address, 3) for _ in range(5)]
        away_txids = [node.sendtoaddress(away_legacy, 1) for _ in range(2)] + [node.sendtoaddress(away_pq, 2) for _ in range(3)]
        self.send_tx(self.create_assetlock(lock_coin, 15 * COIN, withdrawal_pubkey))
        owner_fees = node.getnewaddress()
        node.sendtoaddress(owner_fees, 1)
        self.generate(node, 3)
        self.mine_quorum_2_nodes()

        def coins_of(wallet, txids, address):
            return [{"txid": u["txid"], "vout": u["vout"]} for u in wallet.listunspent(1, 9999999, [address]) if u["txid"] in txids]
        pq_coins = coins_of(node, pq_txids, pq_address)
        legacy_coins = coins_of(node, legacy_txids, legacy_address)
        assert_equal((len(pq_coins), len(legacy_coins)), (7, 5))
        away_legacy_coins, away_pq_coins = coins_of(away, away_txids, away_legacy), coins_of(away, away_txids, away_pq)
        assert_equal((len(away_legacy_coins), len(away_pq_coins)), (2, 3))
        pool = self.credit_pool()
        assert pool >= 15
        # A copy of the wallet from before the payments, to be put back after the retirement
        payer_backup = str(self.nodes[1].datadir_path / "payer-before.dat")
        node.backupwallet(payer_backup)

        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.wait_for_sporks_same()

        self.log.info("No height was set from which masternodes may be paid at post-quantum addresses")
        mover = self.mninfo[0]
        pq_payout = node.pqgetnewaddress()
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        assert_equal(node.getpqinfo()["instantsend_cutoff"], False)
        assert_raises_rpc_error(-1, "bad-protx-payee", node.protx, "update_registrar", mover.proTxHash, "", "", pq_payout, owner_fees)

        self.log.info("While no retirement is foreseen, a payment that rests on ECDSA is locked and counts as final for both sides")
        receiver_address = receiver.getnewaddress()
        had = receiver.getbalances()["mine"]["trusted"]
        early = self.pay([legacy_coins.pop()], receiver_address, 1)
        mixed_pq_coin = pq_coins.pop()
        listener = self.zmq_listener()
        mixed = self.pay([legacy_coins.pop(), mixed_pq_coin], receiver_address, 4)
        self.wait_for_instantlock(early, mixed)
        self.told_without_witnesses(listener, node, mixed)
        # One that spends from such a payment, and a post-quantum coin of its own
        grandchild_pq_coin = pq_coins.pop()
        early_child = self.pay([self.change_of(node, early, receiver_address), grandchild_pq_coin], receiver_address, 3)
        self.wait_for_instantlock(early_child)
        for txid in (early, mixed, early_child):
            assert_equal(self.view(receiver, txid), {"confirmations": 0, "instantlock": True, "trusted": True})
            assert_equal(self.view(node, txid), {"confirmations": 0, "instantlock": True, "trusted": True})
        withdrawal = self.create_assetunlock(501, COIN, withdrawal_pubkey)
        withdrawal_txid = self.send_tx(withdrawal)
        assert_equal(node.getassetunlockstatuses(["501"])[0]["status"], "mempooled")
        # The second wallet makes one too
        away_locked = self.pay([away_legacy_coins.pop(), away_pq_coins.pop()], receiver_address, 2, wallet=away)
        self.sync_mempools()
        self.wait_for_instantlock(away_locked)
        locked_before = (early, mixed, early_child)
        raw = {txid: node.gettransaction(txid)["hex"] for txid in locked_before}
        # A post-quantum payment to itself, locked now, which no block takes until the retirement
        early_pq = self.pay([pq_coins.pop()], node.pqgetnewaddress(), 1)
        self.wait_for_instantlock(early_pq)
        self.keep_out_of_blocks(early, mixed, early_child, withdrawal_txid, away_locked, early_pq)

        self.log.info("The tripwire is spent: the retirement has its height, and no block has taken those payments")
        claim = CTransaction()
        claim.nVersion = 2
        claim.vin = [CTxIn(COutPoint(int(bounty_txid, 16), bounty_vout))]
        claim.vout = [CTxOut(5 * COIN - 10000, tripwire_script)]
        sighash, err = LegacySignatureHash(tripwire_script, claim, 0, SIGHASH_ALL)
        assert err is None
        claim.vin[0].scriptSig = CScript([self.tripwire_key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL]), self.tripwire_key.get_pubkey().get_bytes()])
        # A miner takes a transaction that is not locked only after it has waited a while
        self.wait_for_instantlock(node.sendrawtransaction(claim.serialize().hex()))
        self.generate(node, 1)
        retirement = node.getpqinfo()["retirement_height"]
        assert_equal(retirement, node.getblockcount() + GRACE)
        assert_equal(node.getpqinfo()["instantsend_cutoff"], True)
        for n in self.nodes:
            assert all(txid in n.getrawmempool() for txid in locked_before)

        self.log.info("From that block neither side counts them as final: each has the whole grace period to be kept out of the chain")
        for wallet in (receiver, node):
            wallet.syncwithvalidationinterfacequeue()
            for txid in locked_before:
                # The lock still keeps a conflicting spend out; it no longer says the payment will be mined
                assert_equal(self.view(wallet, txid), {"confirmations": 0, "instantlock": True, "trusted": False})
        assert_equal(receiver.getbalances()["mine"]["trusted"], had)
        # Whoever paid is offered none of the change as safe to spend, and it is in no balance
        change = [u for u in node.listunspent(0, 0) if u["txid"] in locked_before]
        assert len(change) >= 2
        assert_equal({u["safe"] for u in change}, {False})
        assert not any(u["txid"] in locked_before for u in node.listunspent(0, 0, [], False))

        self.log.info("From that block masternodes may be paid at post-quantum addresses: the grace period is when an owner moves the payouts")
        assert_equal(node.getpqinfo()["masternode_payouts"], True)
        node.protx("update_registrar", mover.proTxHash, "", "", pq_payout, owner_fees)
        # A miner takes a transaction that gets no lock after ten minutes
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        assert_equal(node.protx("info", mover.proTxHash)["state"]["pqPayoutAddress"], pq_payout)
        for n in self.nodes:
            assert all(txid in n.getrawmempool() for txid in locked_before)

        self.log.info("Masternodes lock no further payment with an input that rests on ECDSA, and a post-quantum one only once a quorum formed after the proof")
        # (no quorum forms within this grace period: every quorum is of a cycle that began before
        # the proof, and none signs under epoch 0 any more)
        signer = self.mninfo[0].get_node(self)
        with signer.assert_debug_log(expected_msgs=[NOT_LOCKED]):
            late = self.pay([legacy_coins.pop()], receiver_address, 1)
            late_mixed_pq_coin = pq_coins.pop()
            late_mixed = self.pay([legacy_coins.pop(), late_mixed_pq_coin], receiver_address, 4)
            late_pq = self.pay([pq_coins.pop()], receiver_address, 1)
            self.wait_until(lambda: any(self.logged(mn, late_pq, NO_QUORUM) for mn in self.masternodes()), timeout=30)
        # Nor a payment from a post-quantum output that only exists if a payment of that kind is mined
        with signer.assert_debug_log(expected_msgs=[NOT_LOCKED]):
            child = self.pay([self.change_of(node, late, receiver_address)], receiver_address, 1)
            later_pq = self.pay([pq_coins.pop()], receiver_address, 1)
            self.wait_until(lambda: any(self.logged(mn, later_pq, NO_QUORUM) for mn in self.masternodes()), timeout=30)
        # A wallet that is not there when the retirement comes: a payment of that kind, and one
        # that spends the change of its locked payment together with another coin
        away_tx = self.pay([away_legacy_coins.pop(), away_pq_coins.pop()], receiver_address, 2, wallet=away)
        away_change = self.change_of(away, away_locked, receiver_address)
        signed = away.signrawtransactionwithwallet(away.createrawtransaction([away_change, away_pq_coins.pop()], {receiver_address: Decimal("2.95")}))
        assert signed["complete"]
        away_child = away.sendrawtransaction(signed["hex"])
        self.sync_mempools()
        self.bump_mocktime(30)
        time.sleep(3)
        not_locked = (late, late_mixed, child, away_tx, away_child)
        for n in self.nodes:
            for txid in not_locked + (late_pq, later_pq):
                assert_equal(n.getrawtransaction(txid, True)["instantlock"], False)
        for txid in not_locked + (late_pq, later_pq):
            assert_equal(self.view(receiver, txid), {"confirmations": 0, "instantlock": False, "trusted": False})
        for txid in (late, late_mixed, child):
            assert_equal(self.view(node, txid)["trusted"], False)
        # Until the retirement they are as valid as ever, and a miner that takes them settles the matter
        assert_equal(node.testmempoolaccept([node.gettransaction(late)["hex"]])[0]["reject-reason"], "txn-already-in-mempool")
        self.nodes[1].unloadwallet("away")

        self.log.info("A miner puts a locked payment that the retirement will remove ahead of what pays more")
        # A miner that has said nothing about them has them first in its block template, before
        # one that pays a hundred times the fee. The miner that said it will not have them has none.
        # (A template has transactions with witnesses for a miner that names the rule.)
        knows_witnesses = {"rules": ["pqai2"]}
        assert not any(tx["hash"] in locked_before for tx in node.getblocktemplate(knows_witnesses)["transactions"])
        self.let_into_blocks(early, mixed, early_child, away_locked)
        rich = node.sendtoaddress(address=node.pqgetnewaddress(), amount=1, fee_rate=100)
        self.bump_mocktime(10 * 60 + 1)
        template = [tx["hash"] for tx in node.getblocktemplate(knows_witnesses)["transactions"]]
        first = template[:len(locked_before) + 1]
        assert_equal(sorted(first), sorted(locked_before + (away_locked,)))
        assert template.index(early) < template.index(early_child)
        assert rich in template[len(first):]
        rate = {txid: entry["fees"]["base"] / entry["vsize"] for txid, entry in ((txid, node.getmempoolentry(txid)) for txid in (rich, mixed))}
        assert rate[rich] > 10 * rate[mixed]
        self.keep_out_of_blocks(early, mixed, early_child, away_locked)

        self.log.info("If no miner does so until the retirement, what no block took leaves the mempools")
        self.mine_empty(retirement - 1 - node.getblockcount())
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        gone = locked_before + not_locked + (withdrawal_txid, away_locked)
        for n in self.nodes:
            self.wait_until(lambda: not any(txid in n.getrawmempool() for txid in gone))
            assert late_pq in n.getrawmempool() and later_pq in n.getrawmempool()
        for n in self.nodes:
            n.syncwithvalidationinterfacequeue()
        # Every lock here is of a quorum from before the retirement was set: from the retirement on it
        # binds no block, and a node forgets it once a ChainLock covers the retirement
        # (feature_pq_retired_locks.py; this test runs without ChainLocks). The post-quantum
        # payments stay valid and wait for a block: the two made in the grace period have no
        # lock, the one made before the proof has one that does not count.
        holders = [self.nodes[0], self.nodes[1], signer]
        for txid in (late_pq, later_pq):
            assert_equal(self.view(receiver, txid), {"confirmations": 0, "instantlock": False, "trusted": False})
        for txid in (late, late_mixed):
            assert_equal(node.testmempoolaccept([node.gettransaction(txid)["hex"]])[0]["reject-reason"], RETIRED)

        self.log.info("A node restarted here, before any ChainLock, holds the lock of a payment from before the proof and does not count it, from its start on")
        assert early_pq in node.getrawmempool()
        # (its fee as it is: a mempool loaded at start takes a transaction by its modified fee)
        self.let_into_blocks(early_pq)
        self.restart_node(0)
        for i in range(1, len(self.nodes)):
            self.connect_nodes(0, i)
        self.keep_out_of_blocks(early_pq)
        for txid in (early_pq,):
            assert node.getislocks([txid])[0] != "None"
            assert_equal(node.getmempoolentry(txid)["instantlock"], "false")
            assert_equal(node.getrawtransaction(txid, True)["instantlock"], False)

        self.log.info("What the wallets show: such a payment is put aside, with a lock or without, and is money received at no depth")
        for txid in locked_before + (late, late_mixed, child):
            assert_equal(self.view(receiver, txid), {"confirmations": 0, "instantlock": False, "trusted": False})
            assert_equal(self.view(node, txid), {"confirmations": 0, "instantlock": False, "trusted": False})
            assert_equal(node.gettransaction(txid)["details"][0]["abandoned"], True)
        balances = receiver.getbalances()["mine"]
        assert_equal(balances["trusted"], had)
        assert_equal(balances["untrusted_pending"], Decimal(2))
        # Not at zero confirmations either, where a payment that is on its way counts
        assert_equal(receiver.getreceivedbyaddress(receiver_address, 0), Decimal(2))
        assert_equal(receiver.getreceivedbyaddress(receiver_address, 0, True), Decimal(2))
        assert_equal(receiver.getreceivedbyaddress(receiver_address, 1), 0)
        assert_equal([entry["amount"] for entry in receiver.listreceivedbyaddress(0, True, False, False, receiver_address)], [Decimal(2)])
        receiver.rescanblockchain()
        assert_equal(self.view(receiver, mixed), {"confirmations": 0, "instantlock": False, "trusted": False})
        assert_equal(receiver.getreceivedbyaddress(receiver_address, 0), Decimal(2))
        # Whoever paid has every coin back that the payments spent, the post-quantum ones to spend
        spendable = {(u["txid"], u["vout"]): u for u in node.listunspent(0)}
        freed = (mixed_pq_coin, grandchild_pq_coin, late_mixed_pq_coin)
        for coin in freed:
            unspent = spendable[(coin["txid"], coin["vout"])]
            assert_equal((unspent["safe"], unspent["spendable"]), (True, True))
        assert not any(txid in gone for txid, _ in spendable)

        self.log.info("The post-quantum coin of a payment that had a lock is spent again: every node takes it, and a block with it")
        respend = self.spend_again(node, mixed_pq_coin, receiver_address, Decimal(2))
        for n in holders:
            assert_equal(n.testmempoolaccept([respend])[0]["allowed"], True)
        respent = node.sendrawtransaction(respend)
        self.sync_mempools()
        # Sending the old payments round again changes nothing: they are refused, and their old
        # locks, which the nodes still hold, keep nothing out of the mempool
        for n in (self.nodes[0], signer):
            peer = n.add_p2p_connection(P2PInterface())
            for txid in (mixed, early, early_child):
                peer.send_and_ping(msg_tx(tx_from_hex(raw[txid])))
            assert not any(txid in n.getrawmempool() for txid in locked_before)
            assert respent in n.getrawmempool()
            peer.peer_disconnect()
        # The coin that was in a locked payment is spent without a lock: the old lock still names
        # it. A coin of a payment that never had a lock is not locked either: from the retirement
        # on only a quorum formed after the proof signs a lock, and none has formed here. No quorum
        # from before signs one that would bind nothing.
        again = self.pay([late_mixed_pq_coin], receiver_address, 1)
        self.bump_mocktime(30)
        self.sync_mempools()
        self.wait_until(lambda: any(self.logged(mn, again, NO_QUORUM) for mn in self.masternodes()), timeout=30)
        for txid in (again, respent):
            assert_equal([n.getislocks([txid])[0] for n in holders], ["None"] * 3)
            assert_equal([n.getrawtransaction(txid, True)["instantlock"] for n in holders], [False] * 3)

        self.log.info("A wallet that was not there finds out when it is loaded, and has its post-quantum coins back")
        self.nodes[1].loadwallet("away")
        away = self.nodes[1].get_wallet_rpc("away")
        for txid in (away_tx, away_locked):
            self.wait_until(lambda: away.gettransaction(txid)["details"][0]["abandoned"])
        # What spends from one of them is refused for what it spends, which is not there
        assert_equal(self.nodes[1].testmempoolaccept([away.gettransaction(away_child)["hex"]])[0]["reject-reason"], "missing-inputs")
        self.wait_until(lambda: away.gettransaction(away_child)["details"][0]["abandoned"])
        assert_equal(self.view(away, away_locked), {"confirmations": 0, "instantlock": False, "trusted": False})
        back = [{"txid": u["txid"], "vout": u["vout"]} for u in away.listunspent(1, 9999999, [away_pq])]
        assert_equal(len(back), 3)
        returned = self.pay(back, receiver_address, 5, wallet=away)
        self.sync_mempools()
        self.nodes[1].unloadwallet("away")

        self.log.info("A copy of the paying wallet from before the payments, put back now, offers the same coins and can spend them")
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        for txid in (respent, again, late_pq, later_pq, returned):
            assert_equal(receiver.gettransaction(txid)["confirmations"], 1)
        self.nodes[1].restorewallet("restored", payer_backup)
        restored = self.nodes[1].get_wallet_rpc("restored")
        listed = {(u["txid"], u["vout"]): u for u in restored.listunspent(0)}
        # It knows of no payment that spent them, and there is none that counts
        untouched = pq_coins.pop()
        for coin in (untouched, self.change_of(node, respent, receiver_address)):
            unspent = listed[(coin["txid"], coin["vout"])]
            assert_equal((unspent["safe"], unspent["spendable"]), (True, True))
        assert (mixed_pq_coin["txid"], mixed_pq_coin["vout"]) not in listed
        sent = restored.send(outputs={receiver_address: 1}, options={"inputs": [untouched], "add_inputs": False})
        assert sent["complete"]
        self.sync_mempools()
        # (no quorum signs it, as above)
        self.bump_mocktime(30)
        self.wait_until(lambda: any(self.logged(mn, sent["txid"], NO_QUORUM) for mn in self.masternodes()), timeout=30)
        assert all(n.getislocks([sent["txid"]])[0] == "None" for n in holders)
        # (mined once it has waited like any payment without a lock)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        assert_equal(restored.gettransaction(sent["txid"])["confirmations"], 1)
        self.nodes[1].unloadwallet("restored")

        self.log.info("The withdrawal was not paid and cannot be: the credits stay where they are")
        assert_equal(node.getassetunlockstatuses(["501"])[0]["status"], "unknown")
        assert_equal(signer.testmempoolaccept([withdrawal.serialize().hex()])[0]["reject-reason"], QUORUM_RETIRED)
        self.generate(node, 2)
        # The pool grows with every block and was not paid out of
        assert self.credit_pool() > pool
        assert_equal(node.getassetunlockstatuses(["501"])[0]["status"], "unknown")
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), node.getbestblockhash())
            assert_equal(n.getpqinfo(), node.getpqinfo())

        self.log.info("The chain is reorganised from below the retirement: every node follows, and no block is refused for a lock")
        before = node.getblockcount()
        fork = node.getblockhash(retirement - 2)
        # (its miner no longer keeps the payments out that it kept out before)
        self.let_into_blocks(early, early_child)
        for n in self.nodes:
            n.invalidateblock(fork)
        assert_equal(node.getpqinfo()["ecdsa_retired"], False)
        # What the blocks held is back in the mempools, but for what conflicts with a lock: the old
        # locks that a node still holds bind again below the retirement. Mixed's lock keeps respent
        # out, and away_locked's keeps returned out; early and early_child keep theirs and are left
        # to the network, as every locked payment is. The wallet takes up again what it had put
        # aside for the retirement and has no lock on this chain.
        self.wait_until(lambda: again in node.getrawmempool())
        returned_hex = receiver.gettransaction(returned)["hex"]
        for n in self.nodes:
            for raw_tx in (respend, returned_hex):
                assert tx_from_hex(raw_tx).rehash() not in n.getrawmempool()
                assert_equal(n.testmempoolaccept([raw_tx])[0]["reject-reason"], "tx-txlock-conflict")
        revived = (late, child)
        self.wait_until(lambda: all(txid in node.getrawmempool() for txid in revived))
        for txid in revived:
            assert_equal(node.gettransaction(txid)["details"][0]["abandoned"], False)
        assert mixed not in node.getrawmempool() and late_mixed not in node.getrawmempool()
        for txid in (early, early_child):
            for n in self.nodes:
                assert n.getislocks([txid])[0] != "None"
        self.bump_mocktime(10 * 60 + 1)
        # (the wallets that sent respent and returned may send them again once past the retirement)
        self.generate(node, before - node.getblockcount() + 1, sync_fun=self.sync_blocks)
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        # A miner took them before the chain retired ECDSA anew
        for txid in revived:
            assert node.gettransaction(txid)["confirmations"] > 0
        # The locks that kept them out bind nothing again, and the coins are spent again. (A peer
        # that had them is not told of them again, as on develop: each node is given them.)
        for n in self.nodes:
            for raw_tx in (respend, returned_hex):
                try:
                    n.sendrawtransaction(raw_tx)
                except JSONRPCException as e:
                    assert_equal(e.error["message"], "Transaction already in block chain")
        self.bump_mocktime(10 * 60 + 1)
        self.sync_mempools()
        self.generate(node, 1)
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), node.getbestblockhash())
            assert_equal(n.getpqinfo(), node.getpqinfo())
            assert_equal([t["status"] for t in n.getchaintips() if t["status"] not in ("active", "invalid", "headers-only", "valid-fork", "valid-headers")], [])
        assert node.gettransaction(respent)["confirmations"] > 0
        assert receiver.gettransaction(returned)["confirmations"] > 0
        # The payment that had the lock is now one that conflicts with what a block holds
        assert node.gettransaction(mixed)["confirmations"] < 0

        self.log.info("A restart changes nothing")
        info = node.getpqinfo()
        self.restart_node(0)
        self.connect_nodes(0, 1)
        assert_equal(node.getpqinfo(), info)


if __name__ == '__main__':
    PQInstantSendTest().main()
