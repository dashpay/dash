#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Which InstantSend locks bind once ECDSA-only spending is retired.

A lock binds a block for which ECDSA is not retired, as it always did. A
block for which it is retired is bound only by a lock of a quorum whose cycle
began once the retirement was set: its masternodes lock no transaction that
the retirement makes invalid. A lock of an older quorum is kept as before
until a ChainLock covers the first block for which ECDSA is retired; then
every such lock of a transaction in no block is forgotten, and one that comes
later is dropped when it comes. A lock of a newer quorum that names an input
of such a lock waits for that ChainLock, wherever it comes first, and the
masternodes lock what such a lock kept them from locking once it is gone.
"""

from decimal import Decimal

from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, from_hex, msg_isdlock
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
DROPPED = "binds nothing, dropped"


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

    def lock_processed(self, n, txid):
        return sum(1 for line in n.debug_log_path.read_text(encoding="utf-8").splitlines()
                   if f"ProcessInstantSendLock -- txid={txid}" in line and "processing islock" in line)

    def logged(self, n, txid, text):
        return any(f"txid={txid}" in line and text in line for line in n.debug_log_path.read_text(encoding="utf-8").splitlines())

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

    def refused_for_a_lock(self, tx_hex):
        """A block that spends what a lock names for another transaction is refused for the lock"""
        node = self.nodes[0]
        txid = node.decoderawtransaction(tx_hex)["txid"]
        with node.assert_debug_log([f"transaction {txid} conflicts with transaction lock"]):
            assert_raises_rpc_error(-25, "", self.generateblock, node, node.getnewaddress(), [tx_hex], sync_fun=self.no_op)

    def send_lock(self, n, lock_hex, txid):
        taken_up = self.lock_processed(n, txid)
        peer = n.add_p2p_connection(P2PInterface())
        peer.send_and_ping(from_hex(msg_isdlock(), lock_hex))
        self.wait_until(lambda: self.lock_processed(n, txid) > taken_up, timeout=30)
        n.disconnect_p2ps()

    def prepare(self):
        """Post-quantum outputs active, quorums for InstantSend and ChainLocks, a bounty at the
        tripwire key, and post-quantum coins."""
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
        for _ in range(4):
            address = node.pqgetnewaddress()
            txid = node.sendtoaddress(address, 3)
            decoded = node.gettransaction(txid, True, True)["decoded"]
            coins.append({"txid": txid, "vout": next(o["n"] for o in decoded["vout"] if o["scriptPubKey"].get("address") == address)})
        address = node.pqgetnewaddress("", "fallback")
        txid = node.sendtoaddress(address, 3)
        decoded = node.gettransaction(txid, True, True)["decoded"]
        fallback_coin = {"txid": txid, "vout": next(o["n"] for o in decoded["vout"] if o["scriptPubKey"].get("address") == address)}
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        self.mine_cycle_quorum()
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=60)
        return coins, fallback_coin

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
        coins, fallback_coin = self.prepare()
        late = self.nodes[LATE]
        masternodes = [mn.get_node(self) for mn in self.mninfo]

        self.log.info("Payments are locked by a quorum of a cycle that began before any retirement")
        kept_out, other_of_kept_out = self.locked_payment(coins[0], self.nodes)
        swept, _ = self.locked_payment(coins[1], self.nodes)
        # (through the ECDSA leaf of a fallback address: the retirement makes it invalid)
        ecdsa_only, _ = self.locked_payment(fallback_coin, self.nodes)
        late.setnetworkactive(False)
        self.wait_until(lambda: late.getconnectioncount() == 0)
        late_paid, _ = self.locked_payment(coins[2], self.others())
        late_lock = node.getislocks([late_paid])[0]["hex"]
        assert not self.has_lock(late, late_paid)

        self.spend_tripwire()
        self.mine()
        retirement = node.getpqinfo()["retirement_height"]
        assert_equal(retirement, node.getblockcount() + GRACE)
        for txid in (kept_out, swept, late_paid, ecdsa_only):
            assert self.cycle_height(txid) < retirement - GRACE

        self.log.info("With the retirement foreseen, masternodes lock nothing on top of such a lock: it will bind nothing")
        spent = node.getrawtransaction(swept, True)["vout"][0]
        child_raw = node.createrawtransaction([{"txid": swept, "vout": 0}], {node.pqgetnewaddress(): spent["value"] - Decimal("0.0001")})
        child = node.sendrawtransaction(node.signrawtransactionwithwallet(child_raw)["hex"])
        self.wait_until(lambda: any(self.logged(n, child, f"parent mempool TX {swept} is not locked") for n in masternodes), timeout=30)
        assert not any(self.has_lock(n, child) for n in self.others())

        self.log.info("A quorum forms whose cycle began once the retirement was set")
        self.mine_cycle_quorum()
        assert_greater_than(retirement - 2, node.getblockcount())

        self.log.info("Below the retirement height such a lock binds: a block that spends its coin otherwise is refused")
        self.mine(retirement - 2 - node.getblockcount())
        self.refused_for_a_lock(other_of_kept_out)
        assert_equal(node.getmempoolentry(swept)["instantlock"], "true")
        self.mine()
        assert_equal(node.getblockcount(), retirement - 1)
        self.log.info("From then on a lock that binds nothing counts as none, for the node's RPCs as for its wallet")
        for n in self.others():
            assert self.has_lock(n, swept)
            self.wait_until(lambda: n.getmempoolentry(swept)["instantlock"] == "false")
            assert_equal(n.getrawtransaction(swept, True)["instantlock"], False)

        self.log.info("What rests on ECDSA alone leaves the mempools; a spend of its coin through the post-quantum leaf is not locked while the old lock stands")
        self.wait_until(lambda: all(ecdsa_only not in n.getrawmempool() for n in self.others()))
        replacement_hex = self.spend_again(fallback_coin)
        replacement = node.sendrawtransaction(replacement_hex)
        node.prioritisetransaction(replacement, -COIN)
        self.wait_until(lambda: any(self.logged(n, replacement, "conflicts with islock") for n in masternodes), timeout=30)
        assert not any(self.has_lock(n, replacement) for n in self.others())

        self.log.info("At the retirement height it binds nothing: every node takes the block, with no ChainLock over it yet")
        block = self.generateblock(node, node.getnewaddress(), [other_of_kept_out], sync_fun=lambda: self.sync_blocks(self.others()))["hash"]
        self.sync_blocks(self.others())
        for n in self.others():
            assert_equal(n.getbestblockhash(), block)
            assert_equal([t for t in n.getchaintips() if t["status"] == "invalid"], [])
            assert self.has_lock(n, kept_out)

        self.log.info("Until a ChainLock covers the retirement every node keeps the lock: below the retirement it binds a chain that leaves this block")
        # (ChainLocks are off meanwhile: one over the block below would bring this one straight back)
        self.set_chainlocks_spork(4070908800)
        below = node.getblockhash(retirement - 1)
        node.invalidateblock(below)
        # What spends a coin of that lock otherwise leaves the mempool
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

        self.log.info("Once a ChainLock covers the retirement, the older locks of payments in no block are forgotten; the payments stay")
        self.bump_mocktime(10 * 60 + 1)
        for n in self.others():
            self.wait_for_chainlocked_block(n, block, timeout=60)
        for n in self.others():
            self.wait_until(lambda: not self.has_lock(n, swept) and not self.has_lock(n, late_paid) and not self.has_lock(n, kept_out))
            assert swept in n.getrawmempool()
        assert node.getrawtransaction(swept, True)["instantlock"] is False

        self.log.info("The masternodes lock the spend through the post-quantum leaf now, by the new quorum, whose lock binds")
        self.wait_until(lambda: all(self.has_lock(n, replacement) for n in self.others()), timeout=60)
        assert self.cycle_height(replacement) >= retirement - GRACE
        new_lock = node.getislocks([replacement])[0]["hex"]

        self.log.info("A node that still holds the old lock takes the new one once it sees that ChainLock, whichever comes first")
        for height in range(late.getblockcount() + 1, node.getblockcount() + 1):
            assert_equal(late.submitblock(node.getblock(node.getblockhash(height), 0)), None)
        assert_equal(late.getbestblockhash(), node.getbestblockhash())
        assert self.has_lock(late, ecdsa_only)
        late.setnetworkactive(True)
        self.send_lock(late, new_lock, replacement)
        # (it is given the payment, which it does not ask its peers for: -syncmempool=0)
        late.sendrawtransaction(replacement_hex)
        assert not self.has_lock(late, replacement)
        for i in range(len(self.nodes)):
            if i != LATE:
                self.connect_nodes(LATE, i)
        # (a ChainLock of a later block covers the retirement as well)
        self.mine()
        self.sync_blocks()
        self.wait_for_chainlocked_block(late, node.getbestblockhash(), timeout=60)
        self.wait_until(lambda: not self.has_lock(late, swept) and not self.has_lock(late, ecdsa_only))
        self.wait_until(lambda: self.has_lock(late, replacement), timeout=30)

        self.log.info("A node that was not there when an old lock was made drops it when it comes")
        self.send_lock(late, late_lock, late_paid)
        assert self.logged(late, late_paid, DROPPED)
        assert not self.has_lock(late, late_paid)

        self.log.info("A payment that the new quorum locks binds: a block that spends its coin otherwise is refused")
        bound, other_of_bound = self.locked_payment(coins[3], self.nodes)
        assert self.cycle_height(bound) >= retirement - GRACE
        self.refused_for_a_lock(other_of_bound)
        node.prioritisetransaction(bound, COIN)
        self.mine()
        assert_equal(node.gettransaction(bound)["confirmations"], 1)


if __name__ == '__main__':
    PQRetiredLocksTest().main()
