#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend locks under both rules of lock epochs: the retirement of ECDSA and the withdrawal
address of a masternode collateral.

A lock of a quorum whose cycle began before the retirement was set binds nothing from the
retirement height R on. A lock of a spend of a collateral made before the block S that gives the
collateral its address binds nothing from S + K on. A lock that is both binds nothing from the
first of the two heights, and binds again only on a chain that is below both: a reorganisation
to below one of the heights keeps it unbound while the chain is past the other. Each lock is
forgotten once a ChainLock is past where it binds nothing, and a node that is given it later
drops it.

The locks are seen through a coin each names besides the collateral: a block that spends it
otherwise is refused while the lock binds. (A collateral is a key's coin, which no block spends
from R on.)
    P1  spends collateral 1 and a post-quantum coin f1; S1 + K < R
    P2  spends collateral 2 and a post-quantum coin f2; R < S2 + K
    A   spends a coin of a fallback address through its ECDSA leaf, which no newer quorum locks
        again: its lock binds by the retirement rule alone
"""

from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, from_hex, msg_isdlock
from test_framework.p2p import P2PInterface
from test_framework.pqmn import NoClockJumpInFlight, PqKey, PqMasternode, ROLE_OWNER, owner_update_raw, pqai_args
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_greater_than

GRACE = 60
PQMN_HEIGHT = 150
K = 8
# Not a masternode, not there when the locks are made, and does not ask for the others' mempools
LATE = 2
DROPPED = "forgotten, dropped"
CHAINLOCKS_OFF = 4070908800


class PQCombinedLocksTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.tripwire_key = ECKey()
        self.tripwire_key.generate()
        args = [
            "-vbparams=pqai2:0:9999999999:0:10:8:8:5:0",
            pqai_args(PQMN_HEIGHT),
            f"-pqretirementgrace={GRACE}",
            f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
            "-whitelist=127.0.0.1",
            "-rpcserialversion=1",
        ]
        extra_args = [args] * 7
        extra_args[LATE] = args + ["-syncmempool=0"]
        self.set_dash_test_params(7, 4, extra_args)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def others(self):
        return [n for i, n in enumerate(self.nodes) if i != LATE]

    def has_lock(self, n, txid):
        return n.getislocks([txid])[0] != "None"

    def count_logged(self, n, txid, text):
        return sum(1 for line in n.debug_log_path.read_text(encoding="utf-8").splitlines() if f"txid={txid}" in line and text in line)

    def mine(self, count=1):
        for _ in range(count):
            self.bump_mocktime(1)
            self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(self.others()))

    def mine_to(self, height):
        """Mines until the tip is at `height`: the next block is height + 1"""
        assert_greater_than(height + 1, self.nodes[0].getblockcount())
        self.mine(height - self.nodes[0].getblockcount())

    def set_chainlocks(self, on):
        value = 0 if on else CHAINLOCKS_OFF
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", value)
        self.wait_until(lambda: all(n.spork("show")["SPORK_19_CHAINLOCKS_ENABLED"] == value for n in self.others()))

    def binds(self, raw):
        """Whether the next block may not spend what `raw` spends: a block with it is refused for
        a lock. Any other reason fails the test."""
        node = self.nodes[0]
        try:
            self.generateblock(node, node.getnewaddress(), [raw], submit=False, sync_fun=self.no_op)
            return False
        except JSONRPCException as e:
            assert "conflict-tx-lock" in e.error["message"], e.error
            return True

    def check(self, at, bound):
        """The coins `bound` names are bound for the block after the tip, the others are free"""
        assert_equal(self.nodes[0].getblockcount() + 1, at)
        for name, raw in self.spends_otherwise.items():
            assert_equal((name, self.binds(raw)), (name, name in bound))

    def pq_coin(self, kind="shrincs"):
        node = self.nodes[0]
        address = node.pqgetnewaddress("", kind)
        txid = node.sendtoaddress(address, 3)
        vout = next(o["n"] for o in node.gettransaction(txid, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == address)
        node.lockunspent(False, [{"txid": txid, "vout": vout}])
        return {"txid": txid, "vout": vout}

    def prevtx(self, coin):
        out = self.nodes[0].gettransaction(coin["txid"], True, True)["decoded"]["vout"][coin["vout"]]
        return {"txid": coin["txid"], "vout": coin["vout"], "scriptPubKey": out["scriptPubKey"]["hex"], "amount": out["value"]}

    def spend(self, coin, fee=Decimal("0.0001")):
        """A spend of the coin to a new post-quantum address. With no fee it goes into a block made
        by generateblock, whose coinbase pays as if the block had none."""
        node = self.nodes[0]
        raw = node.createrawtransaction([coin], {node.pqgetnewaddress(): Decimal(3) - fee})
        signed = node.signrawtransactionwithwallet(raw, [self.prevtx(coin)])
        assert signed["complete"], signed.get("errors")
        return signed["hex"]

    def collateral_payment(self, mn, coin):
        """A payment of the masternode's collateral and the coin to a merchant"""
        node = self.nodes[0]
        raw = node.createrawtransaction([{"txid": mn.collateral_txid, "vout": mn.collateral_vout}, coin],
                                        {self.merchant: 1000, node.getrawchangeaddress(): Decimal(3) - Decimal("0.001")})
        raw = node.signrawtransactionwithkey(raw, [mn.collateral_wif], [self.prevtx(coin)])["hex"]
        signed = node.signrawtransactionwithwallet(raw, [self.prevtx(coin)])
        assert signed["complete"], signed.get("errors")
        return signed["hex"]

    def locked_and_kept(self, raw):
        """Sends the transaction, waits until every node but the late one has its lock, and keeps
        it out of blocks"""
        node = self.nodes[0]
        txid = node.sendrawtransaction(raw)
        self.wait_until(lambda: all(self.has_lock(n, txid) for n in self.others()), timeout=60)
        node.prioritisetransaction(txid, -COIN)
        return txid, node.getislocks([txid])[0]

    def set_address(self, mn):
        """Mines the block S that gives the collateral an address; returns S"""
        node = self.nodes[0]
        withdrawal = node.getnewaddress()
        node.sendrawtransaction(owner_update_raw(node, node, mn, mn.owner_key, lock_address=withdrawal,
                                                 consent=mn.sign_consent(withdrawal), fee=100000))
        self.sync_mempools(self.others())
        self.bump_mocktime(10 * 60 + 1)  # (a provider transaction is never locked: mined once it is old enough)
        self.mine()
        pq = mn.state(node)["pq"]
        assert_equal(pq["withdrawalAddressSetHeight"], node.getblockcount())
        assert_equal(pq["withdrawalAddressEffectiveHeight"], node.getblockcount() + K)
        return node.getblockcount()

    def below(self, height, at, bound):
        """On the chain below the block at `height`, for the block after its tip: invalidated and
        then taken back"""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        block = node.getblockhash(height)
        node.invalidateblock(block)
        self.check(at, bound)
        node.reconsiderblock(block)
        assert_equal(node.getbestblockhash(), tip)

    def given_late(self, lock, txid):
        """The late node is given the lock: it drops it before its signature is checked"""
        late = self.nodes[LATE]
        seen = self.count_logged(late, txid, DROPPED)
        peer = late.add_p2p_connection(P2PInterface())
        peer.send_and_ping(from_hex(msg_isdlock(), lock["hex"]))
        self.wait_until(lambda: self.count_logged(late, txid, DROPPED) > seen, timeout=30)
        late.disconnect_p2ps()
        assert not self.has_lock(late, txid)

    def bring_late_node(self):
        late = self.nodes[LATE]
        late.setnetworkactive(True)
        for i in range(len(self.nodes)):
            if i != LATE:
                self.connect_nodes(LATE, i)
        self.mine()
        self.sync_blocks()
        self.wait_for_chainlocked_block(late, self.nodes[0].getbestblockhash(), timeout=60)

    def chainlock_tip(self):
        self.set_chainlocks(True)
        self.bump_mocktime(10 * 60 + 1)
        self.mine()
        for n in self.others():
            self.wait_for_chainlocked_block(n, self.nodes[0].getbestblockhash(), timeout=60)

    def prepare(self):
        """pqai and pqai2 active, quorums for InstantSend and ChainLocks, a bounty at the tripwire key"""
        node = self.nodes[0]
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, 1)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        while not node.getpqinfo()["active"] or node.getblockcount() < PQMN_HEIGHT:
            self.generate(node, 1)
        assert node.getdeploymentinfo()["deployments"]["pqai"]["active"]
        tripwire_script = key_to_p2pkh_script(self.tripwire_key.get_pubkey().get_bytes())
        funding = CTransaction()
        funding.nVersion = 2
        funding.vout = [CTxOut(5 * COIN, tripwire_script)]
        funded = node.signrawtransactionwithwallet(node.fundrawtransaction(funding.serialize().hex())["hex"])["hex"]
        bounty_txid = node.sendrawtransaction(funded)
        self.bounty = (bounty_txid, next(o["n"] for o in node.decoderawtransaction(funded)["vout"] if o["scriptPubKey"]["hex"] == tripwire_script.hex()))
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        self.mine_cycle_quorum()
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=60)

    def spend_tripwire(self):
        """The tripwire's bounty spent with its key: its block sets the retirement"""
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
        self.mine()
        assert "retirement_height" in self.nodes[0].getpqinfo()

    def run_test(self):
        node = self.nodes[0]
        late = self.nodes[LATE]
        self.prepare()
        self.merchant = self.nodes[1].getnewaddress()

        self.log.info("Two masternodes with lattice owner keys; payments of their collaterals and of a fallback coin, locked by a quorum that predates any retirement")
        masternodes = []
        for port in (23001, 23002):
            mn = PqMasternode(self, node, node, port)
            mn.owner_key = PqKey(node, ROLE_OWNER)
            self.bury_tx(node, mn.pq_register({"owner": mn.owner_key.seed}))
            masternodes.append(mn)
        f1, f2, a = self.pq_coin(), self.pq_coin(), self.pq_coin("fallback")
        self.bump_mocktime(10 * 60 + 1)
        self.mine(2)  # every input is old enough for a lock
        late.setnetworkactive(False)
        self.wait_until(lambda: late.getconnectioncount() == 0)
        p1, lock_p1 = self.locked_and_kept(self.collateral_payment(masternodes[0], f1))
        p2, lock_p2 = self.locked_and_kept(self.collateral_payment(masternodes[1], f2))
        pay_a, lock_a = self.locked_and_kept(self.spend(a))
        assert_equal(lock_a.get("epoch", 0), 0)
        for lock in (lock_p1, lock_p2):
            assert_greater_than(lock["epoch"], 0x7fffffff)  # the epoch of the collateral
        assert_equal(len({lock_p1["epoch"], lock_p2["epoch"]}), 2)
        self.spends_otherwise = {"f1": self.spend(f1, fee=0), "f2": self.spend(f2, fee=0)}
        # (ChainLocks off: a reorganisation below each height comes next)
        self.set_chainlocks(False)

        self.log.info("Collateral 1 gets its address at S1: below S1 + K every lock binds, from it on P1's binds nothing")
        s1 = self.set_address(masternodes[0])
        self.check(s1 + 1, {"f1", "f2"})
        self.mine_to(s1 + K - 2)
        self.check(s1 + K - 1, {"f1", "f2"})
        self.mine()
        self.check(s1 + K, {"f2"})
        self.log.info("... and binds again on a chain below S1 + K")
        self.mine()
        self.below(s1 + K - 1, s1 + K - 1, {"f1", "f2"})
        self.check(s1 + K + 1, {"f2"})

        self.log.info("Once a ChainLock is past S1 + K - 1 P1's lock is forgotten, and the late node drops it when it comes")
        self.chainlock_tip()
        self.wait_until(lambda: not any(self.has_lock(n, p1) for n in self.others()))
        assert all(self.has_lock(n, p2) and self.has_lock(n, pay_a) for n in self.others())
        self.bring_late_node()
        self.given_late(lock_p1, p1)
        self.set_chainlocks(False)

        self.log.info("The tripwire proof sets the retirement at R; collateral 2 gets its address at S2, with R < S2 + K")
        self.spend_tripwire()
        r = node.getpqinfo()["retirement_height"]
        assert_equal(r, node.getblockcount() + GRACE)
        self.spends_otherwise["a"] = self.spend(a, fee=0)  # (through the post-quantum leaf, the retirement being foreseen)
        self.mine_to(r - K + 2)
        s2 = self.set_address(masternodes[1])
        assert_equal(s2 + K, r + 3)
        self.mine_to(r - 2)
        self.check(r - 1, {"f2", "a"})

        self.log.info("From R the older quorum's locks bind nothing: A's, and P2's before S2 + K")
        self.mine()
        self.check(r, set())
        self.mine_to(s2 + K)
        self.check(s2 + K + 1, set())

        self.log.info("On a chain below S2 + K and past R, P2's lock still binds nothing, for the retirement")
        self.below(r + 1, r + 1, set())
        self.log.info("On a chain below R and past S1 + K, P2's and A's bind again, P1's still not, for its address")
        self.below(r - 1, r - 1, {"f2", "a"})
        self.check(s2 + K + 1, set())

        self.log.info("Once a ChainLock is past R and S2 + K - 1 the remaining locks are forgotten, and the late node drops each when it comes")
        self.chainlock_tip()
        self.wait_until(lambda: not any(self.has_lock(n, txid) for n in self.others() for txid in (p2, pay_a)))
        self.given_late(lock_p2, p2)
        self.given_late(lock_a, pay_a)
        assert_equal(late.getbestblockhash(), node.getbestblockhash())
        self.check(node.getblockcount() + 1, set())


if __name__ == '__main__':
    PQCombinedLocksTest().main()
