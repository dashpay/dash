#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend and the predefined withdrawal address of a masternode collateral.

The block S that first gives a collateral its address is never given up for a lock. The address
binds a spend of the collateral from S + K on (K = 8 on regtest), and so does the rule that only
the masternode's lattice owner key moves it: below that height a lock made before S binds as on
any coin, and from it on no lock decides anything about the collateral. No lock is made for a
spend of a collateral that has an address in the tip's list."""

from test_framework.pqmn import (
    pqai_args,
    NoClockJumpInFlight,
    PqKey,
    PqMasternode,
    ROLE_OWNER,
    block_with,
    owner_update_raw,
    setup_wallets,
    spend_collaterals,
)
from decimal import Decimal
from io import BytesIO

from test_framework.messages import CInv, COutPoint, hash256, msg_inv, msg_isdlock, tx_from_hex, uint256_from_str
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync

PQMN_HEIGHT = 200
MSG_ISDLOCK = 31


def txid_of(raw_tx):
    return tx_from_hex(raw_tx).rehash()


def collateral_epoch(mn, era=0):
    """The epoch of a spend of the masternode's collateral: an event epoch (bit 31) of rule 1 (bits 30-29)
    in an era (bit 28) whose low 28 bits are those of SHA256d(outpoint)"""
    outpoint = COutPoint(int(mn.collateral_txid, 16), mn.collateral_vout).serialize()
    return 0x80000000 | (1 << 29) | (era << 28) | (int.from_bytes(hash256(outpoint)[:4], "little") & 0x0fffffff)


class LockGiver(P2PInterface):
    """A peer that announces an InstantSend lock and gives it when asked"""

    def __init__(self, lock):
        super().__init__()
        self.lock = msg_isdlock()
        self.lock.deserialize(BytesIO(bytes.fromhex(lock["hex"])))
        self.lock_hash = uint256_from_str(hash256(self.lock.serialize()))

    def on_getdata(self, message):
        if any(inv.hash == self.lock_hash for inv in message.inv):
            self.send_message(self.lock)

    def announce(self):
        self.send_message(msg_inv([CInv(MSG_ISDLOCK, self.lock_hash)]))


class PqmnInstantSendTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # the last node is the masternode, which is the whole quorum
        self.set_dash_test_params(4, 1, [["-llmqtestinstantsenddip0024=llmq_test_instantsend",
                                          pqai_args(PQMN_HEIGHT)]] * 4)
        self.set_dash_llmq_test_params(1, 1)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def locked_on(self, n, txid):
        return n.getislocks([txid])[0] != "None"

    def refused_by_all(self, raw_tx, reason):
        """A block with the transaction, made for each node apart: none connects it"""
        for i, n in enumerate(self.nodes):
            assert_equal(n.submitblock(block_with(self.nodes[0], raw_tx, time_offset=1 + i)), reason)

    def deprioritise(self, txid, delta=-100000000):
        for n in self.nodes:
            n.prioritisetransaction(txid, delta)

    def new_masternode(self, port, withdrawal=""):
        """A masternode with a lattice owner key"""
        mn = PqMasternode(self, self.bank, self.wallet, port)
        mn.owner_key = PqKey(self.nodes[0], ROLE_OWNER)
        self.bury_tx(self.nodes[0], mn.pq_register({"owner": mn.owner_key.seed}, withdrawal,
                                                    consent=mn.sign_consent(withdrawal) if withdrawal else ""))
        return mn

    def address_heights(self, mn, n):
        pq = mn.state(n).get("pq", {})
        return pq.get("withdrawalAddressSetHeight"), pq.get("withdrawalAddressEffectiveHeight")

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum_single_member()
        self.bank, self.wallet = setup_wallets(self, node)
        bank, wallet = self.bank, self.wallet
        self.scheduled_pqai_locks_as_develop()
        self.generate(node, PQMN_HEIGHT - node.getblockcount())
        merchant = self.nodes[1].getnewaddress()
        withdrawal = wallet.getnewaddress()

        self.log.info("Payments locked before an address is set; the block that sets the addresses is taken by every node")
        mined_mn, late_mn = self.new_masternode(22001), self.new_masternode(22002)
        self.generate(node, 2)  # every input is old enough for a lock
        # node 2 learns of no payment and no lock
        lone, others = self.nodes[2], [n for i, n in enumerate(self.nodes) if i != 2]
        self.isolate_node(2)
        pays = {}
        for mn in (mined_mn, late_mn):
            raw = spend_collaterals(bank, [mn], {merchant: 1000})
            pays[mn] = (raw, node.sendrawtransaction(raw))
        for _, txid in pays.values():
            self.wait_for_instantlock(txid, nodes=others)
            self.deprioritise(txid)
        late_lock = node.getislocks([pays[late_mn][1]])[0]
        # node 1 keeps the locks and loses the payments: what follows holds for a node that has a
        # lock without its transaction as for those that drop the lock with the transaction
        keeper = self.nodes[1]
        self.restart_node(1, extra_args=self.extra_args[1] + ["-persistmempool=0"])
        keeper.setmocktime(self.mocktime)
        self.connect_nodes(1, 0)
        self.sync_blocks([node, keeper])
        assert_equal(keeper.getrawmempool(), [])
        setters = [owner_update_raw(node, bank, mn, mn.owner_key, lock_address=withdrawal, consent=mn.sign_consent(withdrawal))
                   for mn in (mined_mn, late_mn)]
        setting_block = block_with(node, *setters)
        for n in self.nodes:
            assert n.submitblock(setting_block) in (None, "duplicate")
        s = node.getblockcount()
        k = self.address_heights(late_mn, node)[1] - s
        assert_equal(k, 8)
        for n in self.nodes:
            assert_equal(n.getblockcount(), s)
            for mn in (mined_mn, late_mn):
                assert_equal(self.address_heights(mn, n), (s, s + k))
        for n in others:
            for _, txid in pays.values():
                assert self.locked_on(n, txid) and (txid in n.getrawmempool()) != (n is keeper)
        # (the payments are locked, unconfirmed: the merchant's wallet counts them with the locked)
        assert_equal(keeper.getreceivedbyaddress(merchant, 1, True), 2000)

        self.log.info("... below S + K the lock binds: another spend of the collateral conflicts with it, in the mempool and in a block")
        to_address = spend_collaterals(bank, [late_mn], {withdrawal: 1000})
        for n in others:
            assert_raises_rpc_error(-26, "tx-txlock-conflict", n.sendrawtransaction, to_address)
        lone.sendrawtransaction(to_address)
        self.bump_mocktime(10 * 60 + 1)  # a transaction without a lock is mined once it is old enough
        conflicting_block = self.generate(lone, 1, sync_fun=self.no_op)[0]
        assert txid_of(to_address) in lone.getblock(conflicting_block)["tx"]
        assert_equal(node.submitblock(lone.getblock(conflicting_block, 0)), "conflict-tx-lock")
        for n in others:
            # (the others may have it already, relayed before it was checked, and refused it)
            assert n.submitblock(lone.getblock(conflicting_block, 0)) in ("conflict-tx-lock", "duplicate-invalid")
            assert {"hash": conflicting_block, "status": "invalid"}.items() <= next(
                tip for tip in n.getchaintips() if tip["hash"] == conflicting_block).items()
        self.reconnect_isolated_node(2, 0)

        self.log.info("... and the locked payment is valid: mined at S + K - 1, it ends the masternode")
        self.bump_mocktime(1)
        self.generate(node, k - 2, sync_fun=lambda: self.sync_blocks(others))
        self.deprioritise(pays[mined_mn][1], 100000000)
        self.bump_mocktime(6)  # a block template is kept for five seconds
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(others))
        assert_equal(node.getblockcount(), s + k - 1)
        self.wait_until(lambda: lone.getbestblockhash() == node.getbestblockhash())
        for n in self.nodes:
            assert_equal(n.getrawtransaction(pays[mined_mn][1], 1)["confirmations"], 1)
            assert not mined_mn.listed(n)
        assert_equal(self.nodes[1].getreceivedbyaddress(merchant), 1000)
        # the lock of the payment that was not mined binds nothing from S + K: the wallet, which saw
        # it locked, asks again
        assert_equal(keeper.getreceivedbyaddress(merchant, 1, True), 1000)

        self.log.info("From S + K the address binds every spend, the lock decides nothing, and the payment that was not mined is out")
        late_pay, late_pay_txid = pays[late_mn]
        for n in others:
            assert late_pay_txid not in n.getrawmempool()
            assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", n.sendrawtransaction, late_pay)
        self.refused_by_all(late_pay, "bad-collateral-withdrawal-address")
        # once S + K - 1 is ChainLocked, the lock binds nothing on any chain a node can take: it is forgotten
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.wait_until(lambda: not any(self.locked_on(n, late_pay_txid) for n in self.nodes))
        to_address_txid = node.sendrawtransaction(to_address)
        spent_at = self.bury_tx(node, to_address_txid)
        for n in self.nodes:
            assert_equal(n.getrawtransaction(to_address_txid, 1)["confirmations"], 1)
            assert not late_mn.listed(n)
        self.log.info("... about any of its inputs: the coin that paid the payment's fee is free")
        fee_coin = tx_from_hex(late_pay).vin[-1].prevout
        fee_input = {"txid": f"{fee_coin.hash:064x}", "vout": fee_coin.n}
        value = node.gettxout(fee_input["txid"], fee_input["vout"])["value"]
        freed = bank.signrawtransactionwithwallet(bank.createrawtransaction([fee_input], {bank.getnewaddress(): value - Decimal("0.001")}))["hex"]
        self.bury_tx(node, node.sendrawtransaction(freed))
        self.log.info("No lock is made for a spend of a collateral that has an address in the tip's list, before S + K too")
        unlocked = self.new_masternode(22003, withdrawal)
        self.generate(node, 2)
        spend = spend_collaterals(bank, [unlocked], {merchant: 1000})
        with self.nodes[3].assert_debug_log([f"txid={txid_of(spend)}: spends a masternode collateral that has a predefined withdrawal address"]):
            spend_txid = node.sendrawtransaction(spend)
            self.sync_mempools()
            assert not self.wait_until(lambda: any(self.locked_on(n, spend_txid) for n in self.nodes), timeout=4, do_assert=False)
        self.bury_tx(node, spend_txid)
        assert not unlocked.listed(node)

        self.log.info("A replacement of the address keeps the height of the first; a reorganisation that takes the first away takes both")
        # (without ChainLocks, which would bring the chain back)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        replaced = self.new_masternode(22004, withdrawal)
        setting_block = node.getbestblockhash()
        s = node.getblockcount()
        second = wallet.getnewaddress()
        self.bury_tx(node, replaced.pq_set_withdrawal_address(replaced.owner_key.seed, second, replaced.sign_consent(second)))
        assert_equal(self.address_heights(replaced, node), (s, s + k))
        assert_equal(replaced.state(node)["pq"]["withdrawalAddress"], second)
        self.generate(node, k)
        to_merchant = spend_collaterals(bank, [replaced], {merchant: 1000})
        assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", node.sendrawtransaction, to_merchant)
        before = node.getblockheader(setting_block)["previousblockhash"]
        for n in self.nodes:
            n.invalidateblock(setting_block)
            assert_equal(n.getbestblockhash(), before)
            assert not replaced.state(n).get("pq", {}).get("withdrawalAddressSet", False)
            assert_equal(self.address_heights(replaced, n), (None, None))
        assert_equal(node.testmempoolaccept([to_merchant])[0]["allowed"], True)
        for n in self.nodes:
            n.reconsiderblock(setting_block)
        self.sync_blocks()
        for n in self.nodes:
            assert_equal(self.address_heights(replaced, n), (s, s + k))
            assert_equal(replaced.state(n)["pq"]["withdrawalAddress"], second)
        assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", node.sendrawtransaction, to_merchant)

        self.log.info("A node that validates the chain anew arrives at the same heights")
        tip = node.getbestblockhash()
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.nodes[1].setmocktime(self.mocktime)
        self.connect_nodes(1, 0)
        self.wait_until(lambda: self.nodes[1].getbestblockhash() == tip)
        assert_equal(self.address_heights(replaced, self.nodes[1]), (s, s + k))
        assert_equal(replaced.state(self.nodes[1]), replaced.state(node))


        self.log.info("A ChainLock is made on that chain")
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.bump_mocktime(10 * 60 + 1)  # a ChainLock signer counts a transaction's age from when it saw it
        self.generate(node, 1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.log.info("... and a node that learns the lock made before S only now drops it, and keeps that chain")
        assert late_pay_txid not in lone.getrawmempool()
        tip = node.getbestblockhash()
        giver = lone.add_p2p_connection(LockGiver(late_lock))
        with lone.assert_debug_log([f"txid={late_pay_txid}", "forgotten, dropped"], timeout=30):
            giver.announce()
            giver.sync_with_ping()
        giver.sync_with_ping()
        assert_equal(lone.getbestblockhash(), tip)
        assert lone.getblockheader(spent_at)["confirmations"] > 0
        giver.peer_disconnect()

        self.lock_beside_a_lock_that_will_bind_nothing(22005)
        self.late_lock_after_a_chainlocked_spend_is_dropped(22006)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.reorganisation_keeps_the_lock(22007)
        self.late_lock_after_a_restart_invalidates_nothing(22008)
        self.signer_waits_for_the_chainlock(22009)
        self.no_lock_builds_on_a_collateral_spend(22010)
        self.withdrawal_is_locked_once_mined(22011)

    def scheduled_pqai_locks_as_develop(self):
        self.log.info("While pqai is scheduled and not active, a spend of a collateral is locked as develop locks it, "
                      "and so is a transaction that builds on it")
        node = self.nodes[0]
        assert not node.protx("pq_status")["active"]
        mn = PqMasternode(self, self.bank, self.wallet, 21990)
        self.generate(node, 2)  # every input is old enough for a lock
        pay = spend_collaterals(self.bank, [mn], {self.bank.getnewaddress(): 1000})
        pay_txid = node.sendrawtransaction(pay)
        self.wait_for_instantlock(pay_txid)
        lock = node.getislocks([pay_txid])[0]
        assert "epoch" not in lock and bytes.fromhex(lock["hex"])[0] == 1
        out = next(o for o in node.decoderawtransaction(pay)["vout"] if o["value"] == 1000)
        child = self.bank.signrawtransactionwithwallet(
            self.bank.createrawtransaction([{"txid": pay_txid, "vout": out["n"]}], {self.bank.getnewaddress(): 999.999}),
            [{"txid": pay_txid, "vout": out["n"], "scriptPubKey": out["scriptPubKey"]["hex"], "amount": out["value"]}])["hex"]
        self.wait_for_instantlock(node.sendrawtransaction(child))
        self.bury_tx(node, txid_of(child))
        assert node.getblockcount() < PQMN_HEIGHT and not node.protx("pq_status")["active"]

    def locked_then_addressed(self, port, blocks_after_s):
        """A masternode whose collateral pays a payment locked by nodes 0, 1 and 3 while node 2 is
        away; then the block S that gives the collateral its address, and `blocks_after_s` more.
        Node 2 stays away. Returns the masternode, its address, the payment and its lock."""
        node, keeper, lone, mn_node = self.nodes
        withdrawal = self.wallet.getnewaddress()
        mn = self.new_masternode(port)
        self.generate(node, 2)  # every input is old enough for a lock
        self.isolate_node(2)
        others = [node, keeper, mn_node]
        pay = spend_collaterals(self.bank, [mn], {keeper.getnewaddress(): 1000})
        pay_txid = node.sendrawtransaction(pay)
        self.wait_for_instantlock(pay_txid, nodes=others)
        self.deprioritise(pay_txid)
        lock = node.getislocks([pay_txid])[0]
        node.sendrawtransaction(owner_update_raw(node, self.bank, mn, mn.owner_key, lock_address=withdrawal,
                                                 consent=mn.sign_consent(withdrawal), fee=100000))
        self.sync_mempools(others)
        self.bump_mocktime(10 * 60 + 1)  # (a provider transaction is never locked: mined once it is old enough)
        self.generate(node, 1 + blocks_after_s, sync_fun=lambda: self.sync_blocks(others))
        assert_equal(self.address_heights(mn, node)[1] - self.address_heights(mn, node)[0], 8)
        assert not self.locked_on(lone, pay_txid)
        return mn, withdrawal, pay, pay_txid, lock

    def spend_of_fee_coin(self, pay, to=None):
        """A transaction that spends the coin that paid the payment's fee, an input of its lock"""
        coin = tx_from_hex(pay).vin[-1].prevout
        coin_input = {"txid": f"{coin.hash:064x}", "vout": coin.n}
        value = self.nodes[0].gettxout(coin_input["txid"], coin_input["vout"], False)["value"]
        return self.bank.signrawtransactionwithwallet(
            self.bank.createrawtransaction([coin_input], {to or self.bank.getnewaddress(): value - Decimal("0.001")}))["hex"]

    def lock_beside_a_lock_that_will_bind_nothing(self, port):
        self.log.info("A node behind the network stores a lock on an input of a stored lock that will bind nothing "
                      "beside it, without its transaction, and has it alone once a ChainLock makes the stored lock forgotten")
        node, keeper, lone, mn_node = self.nodes
        mn, withdrawal, pay, pay_txid, _ = self.locked_then_addressed(port, blocks_after_s=6)  # tip S + K - 2
        self.isolate_node(1)
        self.bump_mocktime(1)
        self.generate(node, 2, sync_fun=lambda: self.sync_blocks([node, mn_node]))  # S + K
        self.wait_for_chainlocked_block(mn_node, node.getbestblockhash())
        spend = self.spend_of_fee_coin(pay)
        spend_txid = node.sendrawtransaction(spend)
        self.wait_for_instantlock(spend_txid, nodes=[node, mn_node])
        node.prioritisetransaction(spend_txid, -100000000)  # (the miner keeps it out of blocks for now)
        assert not self.locked_on(mn_node, pay_txid)
        spend_lock = node.getislocks([spend_txid])[0]
        # (the payment was signed in the epoch of its collateral, the spend of its other input in epoch 0)
        assert "epoch" not in spend_lock
        assert_equal(keeper.getislocks([pay_txid])[0]["epoch"], collateral_epoch(mn))
        keeper.setnetworkactive(True)  # (for the lock alone: no node is connected to it)
        giver = keeper.add_p2p_connection(LockGiver(spend_lock))
        with keeper.assert_debug_log([f"ProcessInstantSendLock -- txid={spend_txid}"], unexpected_msgs=["dropped"]):
            giver.announce()
            giver.sync_with_ping()
        # (stored beside the payment's lock, which still binds there, though its transaction is not here; the
        # transaction conflicts with that lock)
        self.wait_until(lambda: self.locked_on(keeper, spend_txid))
        assert self.locked_on(keeper, pay_txid)
        assert_raises_rpc_error(-26, "tx-txlock-conflict", keeper.sendrawtransaction, spend)
        giver.peer_disconnect()
        self.reconnect_isolated_node(1, 0)
        self.reconnect_isolated_node(2, 0)
        self.sync_blocks()
        keeper.sendrawtransaction(spend)  # (as the network relays it)
        self.bump_mocktime(1)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.wait_until(lambda: not self.locked_on(keeper, pay_txid))
        assert self.locked_on(keeper, spend_txid)
        self.log.info("... and a block that spends that input otherwise is refused by every node that has the lock")
        double = self.spend_of_fee_coin(pay, to=self.wallet.getnewaddress())
        for i, n in enumerate((node, keeper, mn_node)):
            assert_equal(n.submitblock(block_with(node, double, time_offset=1 + i)), "conflict-tx-lock")
        node.prioritisetransaction(spend_txid, 100000000)
        self.bury_tx(node, spend_txid, sync_fun=self.sync_blocks)

    def late_lock_after_a_chainlocked_spend_is_dropped(self, port):
        self.log.info("A ChainLock over the block that spent a collateral while its address was in force ends the locks "
                      "that name it: a node that learns one only now drops it, and invalidates no block for it")
        node, keeper, lone, mn_node = self.nodes
        mn, withdrawal, pay, pay_txid, lock = self.locked_then_addressed(port, blocks_after_s=7)  # tip S + K - 1
        self.reconnect_isolated_node(2, 0)
        self.sync_blocks()
        spent_at = self.bury_tx(node, node.sendrawtransaction(spend_collaterals(self.bank, [mn], {withdrawal: 1000})))
        self.wait_for_chainlocked_block_all_nodes(spent_at)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        tip = self.bury_tx(node, node.sendrawtransaction(self.spend_of_fee_coin(pay)))
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
        # a node that had it forgot it at that ChainLock
        self.wait_until(lambda: not self.locked_on(keeper, pay_txid))
        giver = lone.add_p2p_connection(LockGiver(lock))
        with lone.assert_debug_log([f"txid={pay_txid}", "forgotten, dropped"],
                                   unexpected_msgs=["invalidating block"], timeout=30):
            giver.announce()
            giver.sync_with_ping()
        giver.peer_disconnect()
        assert_equal(lone.getbestblockhash(), tip)
        assert not self.locked_on(lone, pay_txid)

    def reorganisation_keeps_the_lock(self, port):
        self.log.info("Without a ChainLock, no block removes a lock: a chain that leaves the block at S + K for one "
                      "whose block below it spends the collateral otherwise is refused for the lock")
        node, keeper, lone, mn_node = self.nodes
        mn, withdrawal, pay, pay_txid, _ = self.locked_then_addressed(port, blocks_after_s=7)  # tip S + K - 1
        self.reconnect_isolated_node(2, 0)
        self.sync_blocks()
        before_s_k = node.getbestblockhash()
        others = [node, keeper, mn_node]
        attack = spend_collaterals(self.bank, [mn], {self.wallet.getnewaddress(): 1000})
        self.isolate_node(2)
        self.bury_tx(node, node.sendrawtransaction(spend_collaterals(self.bank, [mn], {withdrawal: 1000})),
                     sync_fun=lambda: self.sync_blocks(others))
        for n in others:
            assert self.locked_on(n, pay_txid)
        # node 2, which has no lock, builds a longer chain from S + K - 2 that spends the collateral at S + K - 1
        lone.invalidateblock(before_s_k)
        lone.sendrawtransaction(attack)
        self.bump_mocktime(10 * 60 + 1)
        fork = self.generate(lone, 3, sync_fun=self.no_op)
        tip = node.getbestblockhash()
        with keeper.assert_debug_log(["conflicts with transaction lock"]):
            for block in fork:
                keeper.submitblock(lone.getblock(block, 0))
        for n in others:
            for block in fork:
                n.submitblock(lone.getblock(block, 0))
            assert_equal(n.getbestblockhash(), tip)
            # the chain is longer, and its block at S + K - 1 is refused for the lock
            assert {"hash": fork[-1], "status": "invalid"}.items() <= next(
                tip for tip in n.getchaintips() if tip["hash"] == fork[-1]).items()
        lone.invalidateblock(fork[0])
        lone.reconsiderblock(before_s_k)
        self.reconnect_isolated_node(2, 0)
        self.sync_blocks()
        self.log.info("... and on the chain that spent the collateral at S + K, a block that spends another input of the lock is taken")
        self.bury_tx(node, node.sendrawtransaction(self.spend_of_fee_coin(pay)))

    def late_lock_after_a_restart_invalidates_nothing(self, port):
        self.log.info("A node that learns the lock after a restart, once the collateral was spent at S + K and another "
                      "input of the lock after it, judges those blocks as the nodes that had the lock")
        node, keeper, lone, mn_node = self.nodes
        mn, withdrawal, pay, pay_txid, lock = self.locked_then_addressed(port, blocks_after_s=7)  # tip S + K - 1
        self.reconnect_isolated_node(2, 0)
        self.sync_blocks()
        self.bury_tx(node, node.sendrawtransaction(spend_collaterals(self.bank, [mn], {withdrawal: 1000})))
        # what node 2 saw of the block that spent the collateral goes with the restart
        self.restart_node(2)
        lone.setmocktime(self.mocktime)
        force_finish_mnsync(lone)
        self.connect_nodes(2, 0)
        self.sync_blocks()
        tip = self.bury_tx(node, node.sendrawtransaction(self.spend_of_fee_coin(pay)))
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
        assert self.locked_on(keeper, pay_txid)
        giver = lone.add_p2p_connection(LockGiver(lock))
        with lone.assert_debug_log([f"ProcessInstantSendLock -- txid={pay_txid}"], unexpected_msgs=["invalidating block"],
                                   timeout=30):
            giver.announce()
            giver.sync_with_ping()
        giver.peer_disconnect()
        assert_equal(lone.getbestblockhash(), tip)
        self.log.info("With ChainLocks off, a lock that binds nothing after the block InstantSend takes as final (six "
                      "deep on regtest) goes: at S + K + 5, where that block is S + K - 1")
        self.generate(node, 3, sync_fun=self.sync_blocks)
        for n in self.nodes:
            n.syncwithvalidationinterfacequeue()
        assert self.locked_on(keeper, pay_txid)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        self.wait_until(lambda: not self.locked_on(keeper, pay_txid))

    def signer_waits_for_the_chainlock(self, port):
        self.log.info("The masternodes lock no spend of an input of a lock that binds nothing until the lock is "
                      "forgotten with its epoch, and lock it then")
        node, keeper, lone, mn_node = self.nodes
        mn, withdrawal, pay, pay_txid, _ = self.locked_then_addressed(port, blocks_after_s=8)  # tip S + K
        self.reconnect_isolated_node(2, 0)
        self.sync_blocks()
        spend = self.spend_of_fee_coin(pay)
        with mn_node.assert_debug_log([f"txid={txid_of(spend)}: conflicts with islock"]):
            spend_txid = node.sendrawtransaction(spend)
            self.sync_mempools()
            mn_node.syncwithvalidationinterfacequeue()
        assert not self.locked_on(mn_node, spend_txid)
        self.log.info("... a chain that goes back below S + K takes out of the mempool the spend the lock binds again "
                      "there, and blocks are built on it")
        below_s_k = node.getblockheader(node.getbestblockhash())["previousblockhash"]
        node.invalidateblock(below_s_k)
        assert spend_txid not in node.getrawmempool()
        self.bump_mocktime(10 * 60 + 1)  # (old enough to be mined, were it in the mempool)
        node.getblocktemplate()
        node.reconsiderblock(below_s_k)
        node.sendrawtransaction(spend)
        node.prioritisetransaction(spend_txid, -100000000)  # (mined only once it is locked)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.bump_mocktime(1)
        self.generate(node, 1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.wait_for_instantlock(spend_txid)
        self.refused_by_all(self.spend_of_fee_coin(pay, to=self.wallet.getnewaddress()), "conflict-tx-lock")
        node.prioritisetransaction(spend_txid, 100000000)
        self.bury_tx(node, spend_txid)

    def no_lock_builds_on_a_collateral_spend(self, port):
        self.log.info("No lock is made for a transaction that builds on an unconfirmed spend of a collateral: the "
                      "spend's lock may come to bind nothing, and one on its child would go on binding")
        node, keeper, lone, mn_node = self.nodes
        mn = self.new_masternode(port)
        self.generate(node, 2)  # every input is old enough for a lock
        pay = spend_collaterals(self.bank, [mn], {self.bank.getnewaddress(): 1000})
        pay_txid = node.sendrawtransaction(pay)
        self.wait_for_instantlock(pay_txid)
        out = next(o for o in node.decoderawtransaction(pay)["vout"] if o["value"] == 1000)
        child = self.bank.signrawtransactionwithwallet(
            self.bank.createrawtransaction([{"txid": pay_txid, "vout": out["n"]}], {self.bank.getnewaddress(): 999.999}),
            [{"txid": pay_txid, "vout": out["n"], "scriptPubKey": out["scriptPubKey"]["hex"], "amount": out["value"]}])["hex"]
        refused = f"txid={txid_of(child)}: an ancestor not yet final spends a masternode collateral"
        with mn_node.assert_debug_log([refused]):
            child_txid = node.sendrawtransaction(child)
            self.sync_mempools()
            mn_node.syncwithvalidationinterfacequeue()
        assert not self.wait_until(lambda: any(self.locked_on(n, child_txid) for n in self.nodes), timeout=4,
                                   do_assert=False)
        self.log.info("... nor, once both are mined, while their block is not final (with ChainLocks off, so that "
                      "none makes it final first)")
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        with mn_node.assert_debug_log([refused]):
            self.bury_tx(node, child_txid, sync_fun=self.sync_blocks)
            mn_node.syncwithvalidationinterfacequeue()
        assert not self.locked_on(mn_node, child_txid)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.log.info("... nor for a spend of two masternode collaterals: its lock would be signed under the epoch of one")
        pair = [self.new_masternode(port + 50), self.new_masternode(port + 51)]
        self.generate(node, 2)
        both = spend_collaterals(self.bank, pair, {self.bank.getnewaddress(): 2000})
        with mn_node.assert_debug_log([f"txid={txid_of(both)}: spends more than one masternode collateral"]):
            both_txid = node.sendrawtransaction(both)
            self.sync_mempools()
            mn_node.syncwithvalidationinterfacequeue()
        self.bury_tx(node, both_txid)

    def withdrawal_is_locked_once_mined(self, port):
        self.log.info("A spend of a collateral whose address is in force is locked once mined, its lock is kept though "
                      "it binds nothing, and its block is ChainLocked at once")
        node, keeper, lone, mn_node = self.nodes
        withdrawal = self.wallet.getnewaddress()
        mn = self.new_masternode(port, withdrawal)
        s, s_k = self.address_heights(mn, node)
        self.generate(node, s_k - 1 - node.getblockcount(), sync_fun=self.sync_blocks)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        withdraw = spend_collaterals(self.bank, [mn], {withdrawal: 1000})
        withdraw_txid = node.sendrawtransaction(withdraw)
        self.sync_mempools()
        assert not self.locked_on(mn_node, withdraw_txid)
        with mn_node.assert_debug_log([f"ProcessInstantSendLock -- txid={withdraw_txid}"],
                                      unexpected_msgs=["forgotten, dropped"]):
            # (only the miner's clock lets it in: for the others the spend is new)
            node.setmocktime(self.mocktime + 10 * 60 + 1)
            spent_at = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
            node.setmocktime(self.mocktime)
            assert withdraw_txid in node.getblock(spent_at)["tx"]
            self.wait_for_chainlocked_block_all_nodes(spent_at, timeout=15)


if __name__ == '__main__':
    PqmnInstantSendTest().main()
