#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Which InstantSend locks bind once ECDSA-only spending is retired.

A lock binds a block for which ECDSA is not retired, as it always did. A
block for which it is retired is bound only by a lock of an epoch other than
0, signed by a quorum whose cycle began once the retirement was set: its
masternodes lock no transaction that the retirement makes invalid. Once the
proof is in the chain such a quorum signs under the retirement epoch, with
request ids of its own, and an older quorum signs under epoch 0 below the
retirement only. A lock of epoch 0 is kept until a ChainLock covers the
first block for which ECDSA is retired; then every one is forgotten, and one
that comes later is dropped before its signature is checked. Locks of the
two epochs are stored side by side, whatever came first: a payment an older
quorum locked is locked again by a newer one, and a lock that builds on one
of an older quorum stays when that one is forgotten.
"""

from decimal import Decimal

from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, from_hex, hash256, msg_isdlock, msg_tx, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

# Long enough for a quorum cycle to begin and form before the retirement
GRACE = 60
# A node that is not there when a lock is made, and does not ask for the others' mempools. It is
# no masternode: the quorums form without it.
LATE = 2
DROPPED = "forgotten, dropped"
RETIREMENT_EPOCH = 1


class PQRetiredLocksTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.tripwire_key = ECKey()
        self.tripwire_key.generate()
        pq_args = [
            "-vbparams=pqai2:0:9999999999:0:10:8:8:5:0",
            f"-pqretirementgrace={GRACE}",
            f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
            "-whitelist=127.0.0.1",
            "-rpcserialversion=1",
        ]
        args = [pq_args] * 7
        args[LATE] = pq_args + ["-syncmempool=0"]
        self.set_dash_test_params(7, 4, args)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def others(self):
        """Every node but the late one"""
        return [n for i, n in enumerate(self.nodes) if i != LATE]

    def set_chainlocks_spork(self, value):
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", value)
        self.wait_until(lambda: all(n.spork("show")["SPORK_19_CHAINLOCKS_ENABLED"] == value for n in self.others()))

    def has_lock(self, n, txid):
        return n.getislocks([txid])[0] != "None"

    def epoch_of(self, n, txid):
        """The epoch of the lock of the transaction that the node counts, None if it holds none"""
        lock = n.getislocks([txid])[0]
        return None if lock == "None" else lock.get("epoch", 0)

    def lock_hash(self, n, txid):
        return hash256(bytes.fromhex(n.getislocks([txid])[0]["hex"]))[::-1].hex()

    def count_logged(self, n, txid, text):
        return sum(1 for line in n.debug_log_path.read_text(encoding="utf-8").splitlines() if f"txid={txid}" in line and text in line)

    def logged(self, n, txid, text):
        return self.count_logged(n, txid, text) > 0

    def lock_processed(self, n, txid):
        return self.count_logged(n, txid, "processing islock")

    def cycle_height(self, txid):
        return self.nodes[0].getblock(self.nodes[0].getislocks([txid])[0]["cycleHash"])["height"]

    def mine(self, count=1):
        for _ in range(count):
            self.bump_mocktime(1)
            self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(self.others()))

    def spend_again(self, coin, fee=Decimal("0.0001")):
        """A spend of the coin. One that goes into a block made by generateblock pays no fee: the
        coinbase that generateblock makes pays the masternode as if the block had none."""
        node = self.nodes[0]
        raw = node.createrawtransaction([coin], {node.pqgetnewaddress(): Decimal(3) - fee})
        # (the coin is named: a spend of it in the mempool would hide it)
        out = node.gettransaction(coin["txid"], True, True)["decoded"]["vout"][coin["vout"]]
        signed = node.signrawtransactionwithwallet(raw, [{"txid": coin["txid"], "vout": coin["vout"], "scriptPubKey": out["scriptPubKey"]["hex"], "amount": out["value"]}])
        assert signed["complete"], signed.get("errors")
        return signed["hex"]

    def locked_payment(self, coin, holders):
        """A payment that the holders have locked and no miner takes, and another spend of its coin"""
        node = self.nodes[0]
        pay_hex, other_hex = self.spend_again(coin), self.spend_again(coin, fee=0)
        pay = node.sendrawtransaction(pay_hex)
        node.prioritisetransaction(pay, -COIN)
        self.wait_until(lambda: all(self.has_lock(n, pay) for n in holders), timeout=60)
        return pay, other_hex

    def race(self, coin):
        """Two spends of one coin sent at the same moment, the first to three masternodes and the
        second to the fourth: the winner and the loser"""
        masternodes = [mn.get_node(self) for mn in self.mninfo]
        spends = [tx_from_hex(self.spend_again(coin)), tx_from_hex(self.spend_again(coin, fee=Decimal("0.0002")))]
        # (the nodes that are no masternode have the first already: the race is the masternodes')
        for n in self.others():
            if n not in masternodes:
                n.sendrawtransaction(spends[0].serialize().hex())
        peers = [n.add_p2p_connection(P2PInterface()) for n in masternodes]
        for i, peer in enumerate(peers):
            peer.send_message(msg_tx(spends[1 if i == len(peers) - 1 else 0]))
        for peer in peers:
            peer.sync_with_ping()
        for n in masternodes:
            n.disconnect_p2ps()
        return [spend.rehash() for spend in spends]

    def loser_never_locked(self, pair):
        """No node holds a lock for the spend fewer masternodes saw first, of whichever epoch"""
        assert not any(self.has_lock(n, pair[1]) for n in self.others())

    def one_locked(self, pair):
        """The spend most masternodes saw first is locked on every node, the other on none"""
        self.wait_until(lambda: all(self.has_lock(n, pair[0]) for n in self.others()), timeout=60)
        self.loser_never_locked(pair)
        # (and no miner takes it: the lock of a transaction in a ChainLocked block is put aside)
        self.wait_until(lambda: pair[0] in self.nodes[0].getrawmempool())
        self.nodes[0].prioritisetransaction(pair[0], -COIN)

    def refused_for_a_lock(self, tx_hex, n=None):
        """A block that spends what a lock names for another transaction is refused for the lock"""
        n = n or self.nodes[0]
        txid = n.decoderawtransaction(tx_hex)["txid"]
        with n.assert_debug_log([f"transaction {txid} conflicts with transaction lock"]):
            assert_raises_rpc_error(-25, "", self.generateblock, n, n.getnewaddress(), [tx_hex], sync_fun=self.no_op)

    def send_lock(self, n, lock_hex, txid, text="processing islock"):
        """Gives the node the lock and waits until it has logged the text for it once more"""
        seen = self.count_logged(n, txid, text)
        peer = n.add_p2p_connection(P2PInterface())
        peer.send_and_ping(from_hex(msg_isdlock(), lock_hex))
        self.wait_until(lambda: self.count_logged(n, txid, text) > seen, timeout=30)
        n.disconnect_p2ps()

    def prepare(self):
        """Post-quantum outputs active, quorums for InstantSend and ChainLocks, a bounty at the
        tripwire key, and post-quantum coins, two of them at fallback addresses."""
        node = self.nodes[0]
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, 1)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        while not node.getpqinfo()["active"]:
            self.generate(node, 1)
        tripwire_script = key_to_p2pkh_script(self.tripwire_key.get_pubkey().get_bytes())
        funding = CTransaction()
        funding.nVersion = 2
        funding.vout = [CTxOut(5 * COIN, tripwire_script)]
        funded = node.signrawtransactionwithwallet(node.fundrawtransaction(funding.serialize().hex())["hex"])["hex"]
        bounty_txid = node.sendrawtransaction(funded)
        self.bounty = (bounty_txid, next(o["n"] for o in node.decoderawtransaction(funded)["vout"] if o["scriptPubKey"]["hex"] == tripwire_script.hex()))
        coins = []
        for kind in ["shrincs"] * 6 + ["fallback"] * 2:
            address = node.pqgetnewaddress("", kind)
            txid = node.sendtoaddress(address, 3)
            decoded = node.gettransaction(txid, True, True)["decoded"]
            coins.append({"txid": txid, "vout": next(o["n"] for o in decoded["vout"] if o["scriptPubKey"].get("address") == address)})
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        self.mine_cycle_quorum()
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=60)
        return coins[:6], coins[6:]

    def spend_tripwire(self):
        """A proof that ECDSA is broken: the tripwire's bounty spent with its key, locked. Its block sets the retirement."""
        tripwire_script = key_to_p2pkh_script(self.tripwire_key.get_pubkey().get_bytes())
        claim = CTransaction()
        claim.nVersion = 2
        claim.vin = [CTxIn(COutPoint(int(self.bounty[0], 16), self.bounty[1]))]
        claim.vout = [CTxOut(5 * COIN - 10000, tripwire_script)]
        sighash, err = LegacySignatureHash(tripwire_script, claim, 0, SIGHASH_ALL)
        assert err is None
        claim.vin[0].scriptSig = CScript([self.tripwire_key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL]), self.tripwire_key.get_pubkey().get_bytes()])
        claim_txid = self.nodes[0].sendrawtransaction(claim.serialize().hex())
        self.wait_until(lambda: all(self.has_lock(n, claim_txid) for n in self.others()), timeout=60)

    def run_test(self):
        node = self.nodes[0]
        coins, fallback_coins = self.prepare()
        late = self.nodes[LATE]
        masternodes = [mn.get_node(self) for mn in self.mninfo]

        self.log.info("Payments are locked under epoch 0 by a quorum of a cycle that began before any retirement")
        kept_out, other_of_kept_out = self.locked_payment(coins[0], self.nodes)
        swept, _ = self.locked_payment(coins[1], self.nodes)
        # (through the ECDSA leaf of fallback addresses: the retirement makes them invalid)
        ecdsa_only, _ = self.locked_payment(fallback_coins[0], self.nodes)
        ecdsa_only_too, _ = self.locked_payment(fallback_coins[1], self.nodes)
        assert_equal({self.epoch_of(node, txid) for txid in (kept_out, swept, ecdsa_only)}, {0})
        old_locks = {txid: self.lock_hash(node, txid) for txid in (kept_out, swept, ecdsa_only)}
        late.setnetworkactive(False)
        self.wait_until(lambda: late.getconnectioncount() == 0)
        late_paid, _ = self.locked_payment(coins[2], self.others())
        late_lock = node.getislocks([late_paid])[0]["hex"]
        assert not self.has_lock(late, late_paid)

        self.log.info("Two spends of one coin, sent to different masternodes as the tripwire proof comes: the one most saw first is locked everywhere, the other nowhere")
        early_pair = self.race(coins[4])
        self.spend_tripwire()
        self.one_locked(early_pair)
        self.mine()
        retirement = node.getpqinfo()["retirement_height"]
        assert_equal(retirement, node.getblockcount() + GRACE)
        for txid in (kept_out, swept, late_paid, ecdsa_only):
            assert self.cycle_height(txid) < retirement - GRACE

        self.log.info("With the retirement foreseen, masternodes lock nothing on top of a lock that will bind nothing")
        spent = node.getrawtransaction(swept, True)["vout"][0]
        child_raw = node.createrawtransaction([{"txid": swept, "vout": 0}], {node.pqgetnewaddress(): spent["value"] - Decimal("0.0001")})
        child = node.sendrawtransaction(node.signrawtransactionwithwallet(child_raw)["hex"])
        self.wait_until(lambda: any(self.logged(n, child, f"parent mempool TX {swept} is not locked") for n in masternodes), timeout=30)
        assert not any(self.has_lock(n, child) for n in self.others())

        self.log.info("A quorum forms whose cycle began once the retirement was set, and signs under the retirement epoch")
        self.mine_cycle_quorum()
        assert_greater_than(retirement - 2, node.getblockcount())
        late_pair = self.race(coins[5])
        self.one_locked(late_pair)
        assert_equal(self.epoch_of(node, late_pair[0]), RETIREMENT_EPOCH)
        assert self.cycle_height(late_pair[0]) >= retirement - GRACE

        self.log.info("Below the retirement height every lock binds: a block that spends the coin of an older one otherwise is refused")
        self.mine(retirement - 2 - node.getblockcount())
        self.refused_for_a_lock(other_of_kept_out)
        assert_equal(node.getmempoolentry(swept)["instantlock"], "true")
        self.mine()
        assert_equal(node.getblockcount(), retirement - 1)

        self.log.info("From then on an older lock binds nothing, and the newer quorum locks the same payments again, under the retirement epoch")
        relocked = (kept_out, swept, late_paid)
        for n in self.others():
            self.wait_until(lambda: all(self.epoch_of(n, txid) == RETIREMENT_EPOCH for txid in relocked), timeout=60)
            for txid in relocked:
                assert_equal(n.getmempoolentry(txid)["instantlock"], "true")
                assert_equal(n.getrawtransaction(txid, True)["instantlock"], True)
        for txid in relocked:
            assert self.cycle_height(txid) >= retirement - GRACE
        swept_relock = node.getislocks([swept])[0]["hex"]
        self.log.info("What builds on a payment so locked again is locked now as well")
        self.wait_until(lambda: all(self.epoch_of(n, child) == RETIREMENT_EPOCH for n in self.others()), timeout=60)

        self.log.info("What rests on ECDSA alone leaves the mempools; a spend of its coin through the post-quantum leaf is not locked while the old lock stands")
        self.wait_until(lambda: all(ecdsa_only not in n.getrawmempool() and ecdsa_only_too not in n.getrawmempool() for n in self.others()))
        replacement_hex = self.spend_again(fallback_coins[0])
        replacement = node.sendrawtransaction(replacement_hex)
        node.prioritisetransaction(replacement, -COIN)
        self.wait_until(lambda: any(self.logged(n, replacement, "conflicts with islock") for n in masternodes), timeout=30)
        assert not any(self.has_lock(n, replacement) for n in self.others())

        self.log.info("At the retirement height the older lock binds nothing: every node takes a block that spends its coin otherwise, with no ChainLock over it yet")
        # A payment locked again binds still: a block that spends its coin otherwise is refused
        self.refused_for_a_lock(other_of_kept_out)
        block = self.generateblock(node, node.getnewaddress(), [self.spend_again(fallback_coins[1], fee=0)], sync_fun=lambda: self.sync_blocks(self.others()))["hash"]
        self.sync_blocks(self.others())
        for n in self.others():
            assert_equal(n.getbestblockhash(), block)
            assert_equal([t for t in n.getchaintips() if t["status"] == "invalid"], [])
            assert self.has_lock(n, ecdsa_only_too)

        self.log.info("Until a ChainLock covers the retirement every node keeps the older locks: below the retirement they bind a chain that leaves this block")
        # (ChainLocks are off meanwhile: one over the block below would bring this one straight back)
        self.set_chainlocks_spork(4070908800)
        below = node.getblockhash(retirement - 1)
        node.invalidateblock(below)
        # What spends a coin of such a lock otherwise leaves the mempool
        assert replacement not in node.getrawmempool()
        self.refused_for_a_lock(self.spend_again(coins[0], fee=0))
        node.reconsiderblock(below)
        assert_equal(node.getbestblockhash(), block)
        # Above the retirement the lock binds nothing again, and the spend is taken again (with
        # its fee, then kept out of blocks as before)
        node.prioritisetransaction(replacement, COIN)
        node.sendrawtransaction(replacement_hex)
        node.prioritisetransaction(replacement, -COIN)
        self.set_chainlocks_spork(0)

        self.log.info("Once a ChainLock covers the retirement every node forgets the older locks, one by one: the payments keep their newer locks, and so does what builds on them")
        self.bump_mocktime(10 * 60 + 1)
        for n in self.others():
            self.wait_for_chainlocked_block(n, block, timeout=60)
        for n in self.others():
            self.wait_until(lambda: all(self.logged(n, txid, f"islock={old_locks[txid]}: forgotten") for txid in (kept_out, swept)))
            for txid in relocked + (child,):
                assert_equal(self.epoch_of(n, txid), RETIREMENT_EPOCH)
            assert swept in n.getrawmempool() and child in n.getrawmempool()
        assert node.getrawtransaction(swept, True)["instantlock"] is True

        self.log.info("The masternodes lock the spend through the post-quantum leaf now, by the new quorum, under the retirement epoch")
        self.wait_until(lambda: all(self.has_lock(n, replacement) for n in self.others()), timeout=60)
        assert_equal(self.epoch_of(node, replacement), RETIREMENT_EPOCH)
        assert self.cycle_height(replacement) >= retirement - GRACE
        new_lock = node.getislocks([replacement])[0]["hex"]

        self.log.info("A node restarted after that ChainLock holds no older lock, and counts the payments locked again as locked")
        self.restart_node(1)
        for i in range(len(self.nodes)):
            if i not in (1, LATE):
                self.connect_nodes(1, i)
        restarted = self.nodes[1]
        for txid in relocked + (child,):
            assert_equal(self.epoch_of(restarted, txid), RETIREMENT_EPOCH)
            assert_equal(restarted.getrawtransaction(txid, True)["instantlock"], True)
        assert not self.has_lock(restarted, ecdsa_only)
        for pair in (early_pair, late_pair):
            self.loser_never_locked(pair)

        self.log.info("A node that holds a payment's older lock takes its newer lock beside it as it comes, before any ChainLock over the retirement")
        for height in range(late.getblockcount() + 1, node.getblockcount() + 1):
            assert_equal(late.submitblock(node.getblock(node.getblockhash(height), 0)), None)
        assert_equal(late.getbestblockhash(), node.getbestblockhash())
        late.setnetworkactive(True)
        assert self.has_lock(late, swept)
        self.send_lock(late, swept_relock, swept)
        assert_equal(self.epoch_of(late, swept), RETIREMENT_EPOCH)
        assert_equal(late.getmempoolentry(swept)["instantlock"], "true")
        # and the newer lock of a payment whose older lock it holds for another one
        self.send_lock(late, new_lock, replacement)
        # (it is given the payment, which it does not ask its peers for: -syncmempool=0)
        late.sendrawtransaction(replacement_hex)
        self.wait_until(lambda: self.has_lock(late, replacement))
        for i in range(len(self.nodes)):
            if i != LATE:
                self.connect_nodes(LATE, i)
        # (a ChainLock of a later block covers the retirement as well)
        self.mine()
        self.sync_blocks()
        self.wait_for_chainlocked_block(late, node.getbestblockhash(), timeout=60)
        self.wait_until(lambda: self.logged(late, swept, f"islock={old_locks[swept]}: forgotten") and not self.has_lock(late, ecdsa_only))
        for txid in (swept, replacement):
            assert_equal(self.epoch_of(late, txid), RETIREMENT_EPOCH)
        self.log.info("Every node then refuses alike a block that spends the coin of a payment locked again")
        self.refused_for_a_lock(self.spend_again(coins[1], fee=0), n=late)
        self.refused_for_a_lock(self.spend_again(coins[1], fee=0))

        self.log.info("An older lock that comes later is dropped before its signature is checked, as often as it comes, and leaves nothing behind")
        processed = self.lock_processed(late, late_paid)
        for _ in range(3):
            self.send_lock(late, late_lock, late_paid, text=DROPPED)
        assert_equal(self.count_logged(late, late_paid, DROPPED), 3)
        assert_equal(self.lock_processed(late, late_paid), processed)
        assert not self.has_lock(late, late_paid)
        assert not any("recSig" in line and late_paid in line for line in late.debug_log_path.read_text(encoding="utf-8").splitlines())

        self.log.info("A payment that the new quorum locks binds: a block that spends its coin otherwise is refused")
        bound, other_of_bound = self.locked_payment(coins[3], self.nodes)
        assert_equal(self.epoch_of(node, bound), RETIREMENT_EPOCH)
        assert self.cycle_height(bound) >= retirement - GRACE
        self.refused_for_a_lock(other_of_bound)
        node.prioritisetransaction(bound, COIN)
        self.mine()
        assert_equal(node.gettransaction(bound)["confirmations"], 1)

        self.log.info("A payment mined before any masternode saw it is locked after the fact, under the retirement epoch: every block not ChainLocked is past the retirement")
        node.setnetworkactive(False)
        self.wait_until(lambda: node.getconnectioncount() == 0)
        out = node.getrawtransaction(bound, True)["vout"][0]
        unseen_raw = node.createrawtransaction([{"txid": bound, "vout": 0}], {node.pqgetnewaddress(): out["value"] - Decimal("0.001")})
        unseen = node.sendrawtransaction(node.signrawtransactionwithwallet(unseen_raw)["hex"])
        # (a miner takes a payment that has no lock once it has waited a while)
        self.bump_mocktime(10 * 60 + 1)
        mined_unseen = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert unseen in node.getblock(mined_unseen)["tx"]
        node.setnetworkactive(True)
        for i in range(1, len(self.nodes)):
            if i != LATE:
                self.connect_nodes(0, i)
        self.sync_blocks(self.others())
        self.wait_until(lambda: all(self.epoch_of(n, unseen) == RETIREMENT_EPOCH for n in self.others()), timeout=60)
        self.wait_for_chainlocked_block_all_nodes(mined_unseen, timeout=60)

        self.log.info("A node starts with the best ChainLock that the coinbase of its tip carries: before any peer tells it of one, an older lock is dropped as it comes")
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=60)
        self.mine()
        self.restart_node(1)
        self.send_lock(self.nodes[1], late_lock, late_paid, text=DROPPED)
        assert_equal(self.epoch_of(self.nodes[1], late_paid), RETIREMENT_EPOCH)


if __name__ == '__main__':
    PQRetiredLocksTest().main()
