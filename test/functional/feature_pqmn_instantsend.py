#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend and the predefined withdrawal address of a masternode collateral.

From activation of pqai, masternodes lock no spend of a collateral that has a withdrawal address,
judged by the tip's list, or for a mined spend by the list of the block before its block. And a
ProUpPqTx that sets an address counts for InstantSend as a spend of the collateral of its
masternode: a lock on a spend of the collateral and that ProUpPqTx conflict as two spends of one
coin do, in the mempool, in a block, and when the lock comes after the block."""

from base64 import b64decode
from decimal import Decimal

from test_framework.address import address_to_scriptpubkey

from test_framework.messages import (
    CBlock,
    CInv,
    from_hex,
    hash256,
    msg_clsig,
    msg_inv,
    msg_isdlock,
    ser_compact_size,
    ser_string,
    tx_from_hex,
    uint256_from_str,
)
from test_framework.authproxy import JSONRPCException
from test_framework.p2p import P2PInterface
from test_framework.pqmn import (
    AUTH_PQ_OWNER,
    CProUpPqTx,
    LOCK_SET,
    TX_TYPE_PROUPPQ,
    inputs_hash,
    pqai_args,
    NoClockJumpInFlight,
    PqKey,
    PqMasternode,
    ROLE_OWNER,
    block_with,
    owner_update_raw,
    setup_wallets,
    spend_collaterals,
    take_coin,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync

PQMN_HEIGHT = 200
LLMQ_TEST = 100
LLMQ_TEST_INSTANTSEND = 104
DKG_INTERVAL = 24
MSG_CLSIG = 29
MSG_ISDLOCK = 31
PAID = Decimal("999.999")
REFUSED = "spends a collateral that has a withdrawal address"
FINAL = "is final for InstantSend: dropping the lock"
DEFERRED = "judging the lock again after the next block"
NEVER = 4070908800


def txid_of(raw_tx):
    return tx_from_hex(raw_tx).rehash()


def pay_from(bank, mn, address):
    """A spend of the masternode's collateral alone, which pays its fee from the collateral"""
    return spend_collaterals(bank, [mn], {address: PAID}, fee_input=False)


class Giver(P2PInterface):
    """A peer that announces InstantSend locks and ChainLocks and gives them when asked"""

    def __init__(self):
        super().__init__()
        self.held = {}

    def give(self, message, inv_type):
        hash = uint256_from_str(hash256(message.serialize()))
        self.held[hash] = message
        self.send_message(msg_inv([CInv(inv_type, hash)]))
        self.sync_with_ping()

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.hash in self.held:
                self.send_message(self.held[inv.hash])


class PqmnInstantSendTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # node 0 mines, node 1 is the merchant, the last node is the masternode, which is the whole quorum
        common = ["-llmqtestinstantsenddip0024=llmq_test_instantsend", pqai_args(PQMN_HEIGHT)]
        # (on the merchant one transaction that is held as a locked one doubles the fee asked for a lock)
        self.set_dash_test_params(4, 1, [common, common + ["-instantsendfeestart=1", "-instantsendfeestep=100000000"],
                                         common, common])
        self.set_dash_llmq_test_params(1, 1)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def bury_tx(self, node, txid, sync_fun=None):
        # (a ChainLock signer counts a transaction's age from when it handled the mempool's notice of it)
        self.sync_mempools()
        for n in self.nodes:
            n.syncwithvalidationinterfacequeue()
        return super().bury_tx(node, txid, sync_fun)

    def locked_on(self, n, txid):
        return n.getislocks([txid])[0] != "None"

    def deprioritise(self, txid, delta=-100000000):
        for n in self.nodes:
            n.prioritisetransaction(txid, delta)

    def new_masternode(self, port, withdrawal=""):
        """A masternode with a lattice owner key, and its withdrawal address if one is given"""
        mn = PqMasternode(self, self.bank, self.wallet, port)
        mn.owner_key = PqKey(self.nodes[0], ROLE_OWNER)
        self.bury_tx(self.nodes[0], mn.pq_register({"owner": mn.owner_key.seed}, lock_address=withdrawal,
                                                    consent=mn.sign_consent(withdrawal) if withdrawal else ""))
        self.settle()
        return mn

    def address_setter(self, mn, address, fee=100000):
        """A ProUpPqTx that sets the address; without a fee it goes into a block built on a template"""
        return owner_update_raw(self.nodes[0], self.bank, mn, mn.owner_key, lock_address=address,
                                consent=mn.sign_consent(address), fee=fee)

    def settle(self):
        """Blocks until every input is old enough for a lock"""
        self.generate(self.nodes[0], 2)

    def forge_lock(self, raw_tx):
        """The lock the quorum signs on request for a transaction, whatever its members' signers
        would do with it"""
        tx = tx_from_hex(raw_tx)
        tx.rehash()
        request_id = hash256(ser_string(b"islock") + ser_compact_size(len(tx.vin)) +
                             b"".join(txin.prevout.serialize() for txin in tx.vin))[::-1].hex()
        rec_sig = self.get_recovered_sig(request_id, tx.hash, llmq_type=LLMQ_TEST_INSTANTSEND)
        quorum_height = self.nodes[0].getblockheader(rec_sig["quorumHash"])["height"]
        cycle_hash = int(self.nodes[0].getblockhash(quorum_height - quorum_height % DKG_INTERVAL), 16)
        return msg_isdlock(1, [txin.prevout for txin in tx.vin], tx.sha256, cycle_hash, bytes.fromhex(rec_sig["sig"]))

    def forge_chainlock(self, block_hash, height):
        request_id = hash256(ser_string(b"clsig") + height.to_bytes(4, "little"))[::-1].hex()
        rec_sig = self.get_recovered_sig(request_id, block_hash, llmq_type=LLMQ_TEST)
        return msg_clsig(height, int(block_hash, 16), bytes.fromhex(rec_sig["sig"]))

    def logged(self, n, fragment):
        with open(n.debug_log_path, "rb") as f:
            return fragment.encode() in f.read()

    def give(self, n, message, inv_type):
        giver = n.add_p2p_connection(Giver())
        giver.give(message, inv_type)
        return giver

    def chainlocks(self, enabled, signing=True):
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", NEVER if not enabled else 0 if signing else 1)
        self.wait_for_sporks_same()

    def instantsend(self, enabled):
        self.nodes[0].sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0 if enabled else NEVER)
        self.wait_for_sporks_same()

    def restart(self, index, extra_args=()):
        self.restart_node(index, extra_args=self.extra_args[index] + list(extra_args))
        self.nodes[index].setmocktime(self.mocktime)
        self.connect_nodes(index, 0)
        force_finish_mnsync(self.nodes[index])
        self.sync_blocks()

    def setter_from_collateral(self, mn, address):
        """A ProUpPqTx that sets the address and pays its fee from the collateral"""
        payload = CProUpPqTx(mn.pro_tx_hash, AUTH_PQ_OWNER, None, LOCK_SET, address_to_scriptpubkey(address))
        payload.collateralSig = b64decode(mn.sign_consent(address))
        tx = tx_from_hex(self.bank.createrawtransaction([{"txid": mn.collateral_txid, "vout": mn.collateral_vout}],
                                                        {self.wallet.getnewaddress(): PAID}))
        tx.nVersion = 3
        tx.nType = TX_TYPE_PROUPPQ
        payload.inputsHash = inputs_hash(tx)
        payload.sign_pq(self.nodes[0], mn.owner_key)
        tx.vExtraPayload = payload.serialize()
        return self.bank.signrawtransactionwithkey(tx.serialize().hex(), [mn.collateral_wif])["hex"]

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum_single_member()
        self.bank, self.wallet = setup_wallets(self, node)
        assert node.getblockcount() < PQMN_HEIGHT - 20
        self.merchant = self.nodes[1].getnewaddress()

        self.activation_boundary()
        self.ten_minutes_for_a_spend_without_lock()
        self.lock_then_address()
        self.address_then_late_lock(chainlocked=True)
        self.late_lock_after_competing_spend()
        self.late_lock_after_final_block(chainlocks=True)
        self.child_lock_on_node_behind()
        self.replacement_and_mempool_order()
        self.late_lock_for_spend_in_stale_block()
        self.parked_lock_next_to_final_block()
        self.stored_lock_next_to_final_block()
        self.chainlocks(False)
        self.stored_lock_next_to_shallow_block()
        self.address_then_late_lock(chainlocked=False)
        self.spend_in_block_s()
        self.late_lock_after_mined_spend()
        self.late_lock_after_final_block(chainlocks=False)
        self.reorganisation_removes_s()

    def activation_boundary(self):
        node, merchant_node, _, mn_node = self.nodes
        bank = self.bank
        self.log.info("At tip A - 1 a spend of a collateral is locked as on develop")
        before, at_a = (PqMasternode(self, bank, self.wallet, port) for port in (23001, 23002))
        at_a.owner_key = PqKey(node, ROLE_OWNER)
        self.generate(node, PQMN_HEIGHT - 1 - node.getblockcount())
        assert not node.getdeploymentinfo(node.getblockhash(PQMN_HEIGHT - 2))["deployments"]["pqai"]["active"]
        assert node.getdeploymentinfo()["deployments"]["pqai"]["active"]
        early_txid = node.sendrawtransaction(pay_from(bank, before, self.merchant))
        self.wait_for_instantlock(early_txid)

        self.log.info("Block A, the first in which pqai is active, gives a collateral its address")
        withdrawal = self.wallet.getnewaddress()
        self.bury_tx(node, at_a.pq_register({"owner": at_a.owner_key.seed}, lock_address=withdrawal,
                                            consent=at_a.sign_consent(withdrawal)))
        assert_equal(node.getblockcount(), PQMN_HEIGHT)
        assert_equal(node.getrawtransaction(early_txid, 1)["confirmations"], 1)
        assert_equal(at_a.state(node)["pq"]["withdrawalAddressSetHeight"], PQMN_HEIGHT)

        self.log.info("At tip A no lock is made for a spend of a collateral that has an address, in the mempool ...")
        spend = pay_from(bank, at_a, self.merchant)
        with mn_node.assert_debug_log([f"txid={txid_of(spend)}: {REFUSED}"]):
            spend_txid = node.sendrawtransaction(spend)
            self.sync_mempools()
            mn_node.syncwithvalidationinterfacequeue()
        assert not self.wait_until(lambda: self.locked_on(mn_node, spend_txid), timeout=4, do_assert=False)
        # (the member voted on no input: the input has no recovered signature)
        input_id = hash256(ser_string(b"inlock") + tx_from_hex(spend).vin[0].prevout.serialize())[::-1].hex()
        assert not mn_node.quorum("hasrecsig", LLMQ_TEST_INSTANTSEND, input_id, spend_txid)
        assert not merchant_node.gettransaction(spend_txid)["instantlock"]
        assert_equal(merchant_node.getreceivedbyaddress(self.merchant, 1, True), PAID)
        assert not before.listed(node) and self.locked_on(mn_node, early_txid)

        self.log.info("... nor once mined in A + 1, whose parent's list has the address: the ChainLock confirms it")
        with mn_node.assert_debug_log([f"CheckCanLock -- txid={spend_txid}: {REFUSED}"]):
            mined_at = self.bury_tx(node, spend_txid)
            mn_node.syncwithvalidationinterfacequeue()
        self.wait_for_chainlocked_block_all_nodes(mined_at)
        assert not mn_node.quorum("hasrecsig", LLMQ_TEST_INSTANTSEND, input_id, spend_txid)
        for n in self.nodes:
            assert not n.getrawtransaction(spend_txid, 1)["instantlock_internal"]

    def ten_minutes_for_a_spend_without_lock(self):
        node, _, _, mn_node = self.nodes
        self.log.info("A spend of a collateral that has an address, first seen in a block: a ChainLock signer does not "
                      "sign that block before the spend is ten minutes old, and a miner does not take it before")
        mn = self.new_masternode(23110, self.wallet.getnewaddress())
        self.isolate_node(3)
        others = self.nodes[:3]
        spend_txid = node.sendrawtransaction(pay_from(self.bank, mn, self.merchant))
        self.sync_mempools(others)
        assert spend_txid not in node.getblock(self.generate(node, 1, sync_fun=lambda: self.sync_blocks(others))[0])["tx"]
        self.bump_mocktime(10 * 60 + 1)
        with mn_node.assert_debug_log([f"due to TX {spend_txid} not being islocked and not old enough"], timeout=30):
            mined_at = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(others))[0]
            assert spend_txid in node.getblock(mined_at)["tx"]
            self.reconnect_isolated_node(3, 0)
            self.sync_blocks()
        assert not node.getblock(mined_at)["chainlock"]
        self.bump_mocktime(10 * 60 + 1)
        # (a block on top makes the signer look at the spend's block again)
        self.generate(node, 1)
        self.wait_for_chainlocked_block_all_nodes(mined_at, timeout=60)

    def lock_then_address(self):
        node, merchant_node, _, mn_node = self.nodes
        self.log.info("A lock on a spend of the collateral, then the ProUpPqTx that sets an address: every node that "
                      "holds the lock refuses it, in the mempool and in a block")
        mn = self.new_masternode(23101)
        lock_fee = merchant_node.getmempoolinfo()["instantsendminfee"]
        pay = pay_from(self.bank, mn, self.merchant)
        pay_txid = node.sendrawtransaction(pay)
        self.wait_for_instantlock(pay_txid)
        child = merchant_node.signrawtransactionwithwallet(merchant_node.createrawtransaction(
            [{"txid": pay_txid, "vout": 0}], {merchant_node.getnewaddress(): PAID - Decimal("0.001")}))["hex"]
        child_txid = merchant_node.sendrawtransaction(child)
        self.wait_for_instantlock(child_txid)
        for txid in (pay_txid, child_txid):
            self.deprioritise(txid)
        withdrawal = self.wallet.getnewaddress()
        assert_raises_rpc_error(-26, "tx-txlock-conflict", mn.pq_set_withdrawal_address, mn.owner_key.seed, withdrawal,
                                mn.sign_consent(withdrawal))
        setter = self.address_setter(mn, withdrawal, fee=0)
        for n in self.nodes:
            assert_raises_rpc_error(-26, "tx-txlock-conflict", n.sendrawtransaction, setter)
        # (a node that holds the lock and not the spend: the lock alone keeps the ProUpPqTx out)
        self.restart_node(1, extra_args=self.extra_args[1] + ["-persistmempool=0", "-walletbroadcast=0"])
        merchant_node.setmocktime(self.mocktime)
        self.connect_nodes(1, 0)
        assert pay_txid not in merchant_node.getrawmempool() and self.locked_on(merchant_node, pay_txid)
        assert_raises_rpc_error(-26, "tx-txlock-conflict", merchant_node.sendrawtransaction, setter)
        for raw in (pay, child):
            merchant_node.sendrawtransaction(raw)
        merchant_node.prioritisetransaction(pay_txid, -100000000)
        merchant_node.prioritisetransaction(child_txid, -100000000)
        self.bump_mocktime(6)  # (a block template is kept for five seconds)
        s_block = block_with(node, setter)
        s_obj = from_hex(CBlock(), s_block)
        s_obj.rehash()
        s_hash = s_obj.hash
        tip = node.getbestblockhash()
        assert_equal(node.submitblock(s_block), "conflict-tx-lock")
        for n in self.nodes:
            # (relayed before it was checked, the others may have refused it already or be refusing it now)
            assert n.submitblock(s_block) in ("conflict-tx-lock", "duplicate-invalid", "duplicate")
            assert_equal(n.getbestblockhash(), tip)

        self.log.info("... until a ChainLock is made on that block: it removes the lock and the lock built on it, and "
                      "the mempool no longer holds the two as locked transactions")
        assert merchant_node.getmempoolinfo()["instantsendminfee"] > lock_fee
        clsig = self.forge_chainlock(s_hash, node.getblockcount() + 1)
        for n in self.nodes:
            self.give(n, clsig, MSG_CLSIG)
        for n in self.nodes:
            self.wait_until(lambda: n.getbestblockhash() == s_hash)
            assert not self.locked_on(n, pay_txid) and not self.locked_on(n, child_txid)
        assert_equal(merchant_node.getmempoolinfo()["instantsendminfee"], lock_fee)
        assert_equal(mn.state(node)["pq"]["withdrawalAddressSetHeight"], node.getblockcount())

        self.log.info("... and a lock that arrives now for a transaction that spends from the spend waits for the spend "
                      "to be mined")
        grandchild = merchant_node.signrawtransactionwithwallet(merchant_node.createrawtransaction(
            [{"txid": child_txid, "vout": 0}], {merchant_node.getnewaddress(): PAID - Decimal("0.002")}))["hex"]
        grandchild_txid = merchant_node.sendrawtransaction(grandchild)
        with merchant_node.assert_debug_log([f"txid={grandchild_txid}", DEFERRED], unexpected_msgs=[FINAL], timeout=30):
            self.give(merchant_node, self.forge_lock(grandchild), MSG_ISDLOCK)
        assert not self.locked_on(merchant_node, grandchild_txid)

        self.log.info("... and the spend, valid below S + K and no longer locked, ends the masternode once mined")
        for txid in (pay_txid, child_txid):
            self.deprioritise(txid, 100000000)
        assert not self.locked_on(mn_node, pay_txid)
        self.bury_tx(node, pay_txid)
        assert not mn.listed(node)
        for n in self.nodes:
            n.disconnect_p2ps()

    def address_then_late_lock(self, chainlocked):
        node, merchant_node, lone, mn_node = self.nodes
        self.log.info("The block S that sets an address, then a spend of the collateral, which gets no lock; "
                      + ("S is ChainLocked: a lock on the spend that arrives now is dropped, and S stays" if chainlocked else
                         "without ChainLocks a lock on the spend that arrives now invalidates S"))
        mn = self.new_masternode(23201 + chainlocked)
        withdrawal = self.wallet.getnewaddress()
        s_hash = self.bury_tx(node, mn.pq_set_withdrawal_address(mn.owner_key.seed, withdrawal, mn.sign_consent(withdrawal)))
        pay = pay_from(self.bank, mn, self.merchant)
        with mn_node.assert_debug_log([f"txid={txid_of(pay)}: {REFUSED}"]):
            pay_txid = node.sendrawtransaction(pay)
            self.sync_mempools()
            mn_node.syncwithvalidationinterfacequeue()
        self.deprioritise(pay_txid)
        if chainlocked:
            self.wait_for_chainlocked_block_all_nodes(s_hash)
        lock = self.forge_lock(pay)
        tip = node.getbestblockhash()
        lock_fee = merchant_node.getmempoolinfo()["instantsendminfee"]
        if chainlocked:
            with merchant_node.assert_debug_log([FINAL], unexpected_msgs=["invalidating block"], timeout=30):
                self.give(merchant_node, lock, MSG_ISDLOCK)
            assert_equal(merchant_node.getbestblockhash(), tip)
            assert not self.locked_on(merchant_node, pay_txid)
            # (nor is the spend held in the mempool as a locked transaction is)
            assert_equal(merchant_node.getmempoolinfo()["instantsendminfee"], lock_fee)
            merchant_node.disconnect_p2ps()
            self.deprioritise(pay_txid, 100000000)
            self.bury_tx(node, pay_txid)
            return
        parent = node.getblockheader(s_hash)["previousblockhash"]
        for n in self.nodes:
            # (given to each: relay waits for a clock that does not move here)
            self.give(n, lock, MSG_ISDLOCK)
            self.wait_until(lambda: n.getbestblockhash() == parent)
            assert self.logged(n, f"invalidating block {s_hash}")
            assert self.locked_on(n, pay_txid)
            n.disconnect_p2ps()
        assert_equal(merchant_node.getmempoolinfo()["instantsendminfee"], 2 * lock_fee)
        self.log.info("... and the locked spend is mined in its place, which ends the masternode")
        self.deprioritise(pay_txid, 100000000)
        assert pay_txid in node.getrawmempool()
        self.bump_mocktime(6)
        self.generate(node, 1)
        for n in self.nodes:
            assert_equal(n.getrawtransaction(pay_txid, 1)["confirmations"], 1)
        assert not mn.listed(node)

    def late_lock_after_competing_spend(self):
        node, _, lone, _ = self.nodes
        self.log.info("S is ChainLocked, and a later block that is not has mined a spend of the collateral, which took "
                      "the masternode out of the list: a lock on another spend of it is dropped for S, and no block is "
                      "given up")
        mn = self.new_masternode(23210)
        withdrawal = self.wallet.getnewaddress()
        s_hash = self.bury_tx(node, mn.pq_set_withdrawal_address(mn.owner_key.seed, withdrawal, mn.sign_consent(withdrawal)))
        self.wait_for_chainlocked_block_all_nodes(s_hash)
        self.chainlocks(True, signing=False)
        mined_at = self.bury_tx(node, node.sendrawtransaction(pay_from(self.bank, mn, self.merchant)))
        assert not mn.listed(node) and not lone.getblock(mined_at)["chainlock"]
        lock = self.forge_lock(pay_from(self.bank, mn, self.wallet.getnewaddress()))
        with lone.assert_debug_log([f"block {s_hash}, which gave a withdrawal address", FINAL],
                                   unexpected_msgs=["invalidating block"], timeout=30):
            self.give(lone, lock, MSG_ISDLOCK)
        assert_equal(lone.getbestblockhash(), mined_at)
        lone.disconnect_p2ps()
        self.chainlocks(True)

    def spend_in_block_s(self):
        node, merchant_node, lone, mn_node = self.nodes
        self.log.info("A block that sets an address and then carries the locked spend of the collateral itself does "
                      "not conflict with the lock: a node that has the lock takes the block, and a node that gets the "
                      "lock after the block keeps both")
        mn = self.new_masternode(23220)
        self.isolate_node(2)
        pay = pay_from(self.bank, mn, self.merchant)
        pay_txid = node.sendrawtransaction(pay)
        self.wait_for_instantlock(pay_txid, nodes=[node, merchant_node, mn_node])
        withdrawal = self.wallet.getnewaddress()
        self.bump_mocktime(6)
        setter = self.address_setter(mn, withdrawal, fee=0)
        # (a block with the ProUpPqTx and another spend of the collateral is judged by that spend)
        tip = node.getbestblockhash()
        assert_equal(node.submitblock(block_with(node, setter, pay_from(self.bank, mn, self.wallet.getnewaddress()))),
                     "conflict-tx-lock")
        assert_equal(node.getbestblockhash(), tip)
        s_block = block_with(node, setter, pay)
        assert_equal(node.submitblock(s_block), None)
        s_hash = node.getbestblockhash()
        self.sync_blocks([node, merchant_node, mn_node])
        assert_equal(lone.submitblock(s_block), None)
        lone.setnetworkactive(True)
        self.give(lone, self.forge_lock(pay), MSG_ISDLOCK)
        self.wait_until(lambda: self.locked_on(lone, pay_txid))
        lone.disconnect_p2ps()
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), s_hash)
            assert self.locked_on(n, pay_txid) and not self.logged(n, f"invalidating block {s_hash}")
        assert not mn.listed(node)
        self.connect_nodes(2, 0)

    def stored_lock_next_to(self, mn, without_lock=None):
        """A stored lock on a spend of the collateral, and the block S that sets an address, connected
        while InstantSend was off, so that no node compared it with the lock. The node without_lock
        has neither the spend nor the lock."""
        node = self.nodes[0]
        if without_lock is not None:
            self.isolate_node(without_lock)
        pay_txid = node.sendrawtransaction(pay_from(self.bank, mn, self.merchant))
        self.wait_for_instantlock(pay_txid, nodes=[n for n in self.nodes if n.index != without_lock])
        self.deprioritise(pay_txid)
        if without_lock is not None:
            self.reconnect_isolated_node(without_lock, 0)
        self.instantsend(False)
        withdrawal = self.wallet.getnewaddress()
        self.bump_mocktime(6)
        assert_equal(node.submitblock(block_with(node, self.address_setter(mn, withdrawal, fee=0))), None)
        s_hash = node.getbestblockhash()
        self.sync_blocks()
        return pay_txid, withdrawal, s_hash

    def empty_blocks_until(self, height):
        node = self.nodes[0]
        while node.getblockcount() < height:
            self.generateblock(node, node.get_deterministic_priv_key().address, [], sync_fun=self.sync_blocks)

    def block_from(self, n, raw_tx):
        """A block with raw_tx, which n has in its mempool, that any node can check: its coinbase
        is made for the list after raw_tx"""
        self.bump_mocktime(10 * 60 + 1)
        return block_with(n, raw_tx)

    def stored_lock_next_to_final_block(self):
        node, merchant_node, lone, _ = self.nodes
        self.log.info("A stored lock on a spend of the collateral next to a ChainLocked block S that sets an address "
                      "does not bind: a ProUpPqTx that replaces the address is refused only for the spend in the "
                      "mempool, and the lock is removed ...")
        mn = self.new_masternode(23260)
        pay_txid, withdrawal, s_hash = self.stored_lock_next_to(mn)
        self.wait_for_chainlocked_block_all_nodes(s_hash)
        self.instantsend(True)
        assert node.getblockheader(s_hash)["confirmations"] < 6
        assert_raises_rpc_error(-26, "protx-dup", merchant_node.sendrawtransaction,
                                self.address_setter(mn, self.wallet.getnewaddress()))
        assert not self.locked_on(merchant_node, pay_txid)

        self.log.info("... and the withdrawal enters the mempool once the spend has left it at S + K - 1")
        self.empty_blocks_until(mn.state(node)["pq"]["withdrawalAddressEffectiveHeight"] - 1)
        for n in self.nodes:
            assert pay_txid not in n.getrawmempool() and self.locked_on(n, pay_txid) == (n is not merchant_node)
        self.isolate_node(2)
        withdraw = spend_collaterals(self.bank, [mn], {withdrawal: 1000})
        node.sendrawtransaction(withdraw)
        assert not self.locked_on(node, pay_txid)
        assert node.getblockheader(s_hash)["confirmations"] > 0

        self.log.info("... and a node that still holds the lock takes a block that carries the withdrawal, which has "
                      "no ChainLock")
        assert self.locked_on(lone, pay_txid)
        block = from_hex(CBlock(), self.block_from(node, withdraw))
        block.rehash()
        assert_equal(lone.submitblock(block.serialize().hex()), None)
        assert_equal(lone.getbestblockhash(), block.hash)
        assert not lone.getblock(block.hash)["chainlock"] and not self.locked_on(lone, pay_txid)
        self.reconnect_isolated_node(2, 0)
        self.sync_blocks()
        assert not mn.listed(node)

    def stored_lock_next_to_shallow_block(self):
        node, _, lone, _ = self.nodes
        self.log.info("Without ChainLocks, the same lock binds while S is less than six blocks deep: a block with "
                      "another spend of the collateral is refused ...")
        mn = self.new_masternode(23261)
        pay_txid, _, s_hash = self.stored_lock_next_to(mn, without_lock=2)
        self.instantsend(True)
        other = pay_from(self.bank, mn, self.wallet.getnewaddress())
        s_height = node.getblockheader(s_hash)["height"]
        self.empty_blocks_until(s_height + 5)
        tip = node.getbestblockhash()
        assert_raises_rpc_error(-26, "tx-txlock-conflict", node.sendrawtransaction, other)
        # (made by a node that never had the lock)
        self.isolate_node(2)
        lone.sendrawtransaction(other)
        assert_equal(node.submitblock(self.block_from(lone, other)), "conflict-tx-lock")
        assert_equal(node.getbestblockhash(), tip)
        assert self.locked_on(node, pay_txid)

        self.log.info("... and taken once S is six blocks deep")
        self.reconnect_isolated_node(2, 0)
        self.empty_blocks_until(s_height + 6)
        self.isolate_node(2)
        assert_equal(node.submitblock(self.block_from(lone, other)), None)
        assert txid_of(other) in node.getblock(node.getbestblockhash())["tx"]
        assert not self.locked_on(node, pay_txid)
        self.reconnect_isolated_node(2, 0)
        self.sync_blocks()
        assert not mn.listed(node)

    def late_lock_for_spend_in_stale_block(self):
        node, _, lone, _ = self.nodes
        self.log.info("A lock on a spend that a node knows only from a block that left its chain removes the ProUpPqTx "
                      "that sets an address from its mempool, and its block template stays valid")
        mn = self.new_masternode(23270)
        pay = pay_from(self.bank, mn, self.merchant)
        self.isolate_node(2)
        pay_txid = lone.sendrawtransaction(pay)
        assert_equal(lone.submitblock(self.block_from(lone, pay)), None)
        stale = lone.getbestblockhash()
        for block_hash in self.generate(node, 2, sync_fun=lambda: self.sync_blocks([n for n in self.nodes if n is not lone])):
            lone.submitblock(node.getblock(block_hash, 0))
        assert_equal(lone.getblockheader(stale)["confirmations"], -1)
        self.restart(2, ["-persistmempool=0"])
        assert pay_txid not in lone.getrawmempool()
        assert_equal(lone.getrawtransaction(pay_txid, 1)["blockhash"], stale)
        withdrawal = self.wallet.getnewaddress()
        setter_txid = mn.pq_set_withdrawal_address(mn.owner_key.seed, withdrawal, mn.sign_consent(withdrawal))
        self.bump_mocktime(30)
        self.sync_mempools()
        lock = self.forge_lock(pay)
        with lone.assert_debug_log([f"ProcessInstantSendLock -- txid={pay_txid}"], timeout=30):
            self.give(lone, lock, MSG_ISDLOCK)
        self.wait_until(lambda: self.locked_on(lone, pay_txid) and setter_txid not in lone.getrawmempool())
        self.bump_mocktime(10 * 60 + 1)
        assert setter_txid not in [tx["hash"] for tx in lone.getblocktemplate()["transactions"]]
        # (the others park the lock without the spend, which removes the ProUpPqTx when the spend arrives; lone,
        # which holds the lock and knows the spend from its index, does not ask for it)
        for n in self.nodes:
            if n is not lone:
                self.give(n, lock, MSG_ISDLOCK)
                self.wait_until(lambda: self.logged(n, f"ProcessInstantSendLock -- txid={pay_txid}"))
            n.disconnect_p2ps()
        node.sendrawtransaction(pay)
        self.bump_mocktime(30)
        self.sync_mempools([n for n in self.nodes if n is not lone])
        assert all(setter_txid not in n.getrawmempool() for n in self.nodes)
        self.bump_mocktime(10 * 60 + 1)
        assert pay_txid in node.getblock(self.generate(node, 1, sync_fun=self.sync_blocks)[0])["tx"]
        assert not mn.listed(node)

    def parked_lock_next_to_final_block(self):
        node, merchant_node, _, _ = self.nodes
        self.log.info("Locks that wait for their transactions, spends of two collaterals, and then ChainLocked blocks "
                      "that set the addresses of both: below S + K a spend enters the mempool without the lock and is "
                      "not held as a locked one ...")
        first, second = self.new_masternode(23280), self.new_masternode(23281)
        pays = [pay_from(self.bank, mn, self.merchant) for mn in (first, second)]
        for pay in pays:
            with merchant_node.assert_debug_log([f"ProcessInstantSendLock -- txid={txid_of(pay)}"], timeout=30):
                self.give(merchant_node, self.forge_lock(pay), MSG_ISDLOCK)
        merchant_node.disconnect_p2ps()
        addresses = [self.wallet.getnewaddress() for _ in range(2)]
        for mn, address in zip((first, second), addresses):
            s_hash = self.bury_tx(node, mn.pq_set_withdrawal_address(mn.owner_key.seed, address, mn.sign_consent(address)))
        self.wait_for_chainlocked_block_all_nodes(s_hash)
        lock_fee = merchant_node.getmempoolinfo()["instantsendminfee"]
        late_txid = merchant_node.sendrawtransaction(pays[1])
        self.bump_mocktime(30)
        self.sync_mempools()
        self.deprioritise(late_txid)
        assert not self.locked_on(merchant_node, late_txid)
        assert_equal(merchant_node.getmempoolinfo()["instantsendminfee"], lock_fee)

        self.log.info("... and at S + K neither it nor a dry run of it removes the withdrawal from the mempool")
        first.until_address_binds(node)
        self.generate(node, 1)
        withdraw_txid = merchant_node.sendrawtransaction(spend_collaterals(self.bank, [first], {addresses[0]: 1000}))
        assert_equal(merchant_node.testmempoolaccept([pays[0]])[0]["reject-reason"], "txn-mempool-conflict")
        assert_raises_rpc_error(-26, "txn-mempool-conflict", merchant_node.sendrawtransaction, pays[0])
        assert withdraw_txid in merchant_node.getrawmempool()
        self.bury_tx(node, withdraw_txid)
        assert not first.listed(node)

    def late_lock_after_mined_spend(self):
        node, merchant_node, _, mn_node = self.nodes
        self.log.info("Without ChainLocks, a lock on a spend that a block after S mined is judged by the list before "
                      "that block: it invalidates S, and the spend is mined again on the other chain")
        mn = self.new_masternode(23250)
        # (a node without the transaction index knows the block of the spend from having connected it ...)
        self.restart(2, ["-txindex=0"])
        withdrawal = self.wallet.getnewaddress()
        s_hash = self.bury_tx(node, mn.pq_set_withdrawal_address(mn.owner_key.seed, withdrawal, mn.sign_consent(withdrawal)))
        pay = pay_from(self.bank, mn, self.merchant)
        pay_txid = node.sendrawtransaction(pay)
        mined_at = self.bury_tx(node, pay_txid)
        assert not mn.listed(node) and not self.locked_on(mn_node, pay_txid)
        # (... and a node that started after the block knows it from the transaction index)
        self.restart(1)
        lock = self.forge_lock(pay)
        parent = node.getblockheader(s_hash)["previousblockhash"]
        for n in self.nodes:
            self.give(n, lock, MSG_ISDLOCK)
            self.wait_until(lambda: n.getbestblockhash() == parent)
            assert self.logged(n, f"invalidating block {s_hash}")
            self.wait_until(lambda: self.locked_on(n, pay_txid))
            assert_equal(n.getblockheader(mined_at)["confirmations"], -1)
            n.disconnect_p2ps()
        self.bump_mocktime(6)
        tip = self.generate(node, 1)[0]
        for n in self.nodes:
            assert_equal(n.getrawtransaction(pay_txid, 1, tip)["confirmations"], 1)
        assert not mn.listed(node)
        self.restart(2)

    def late_lock_after_final_block(self, chainlocks):
        node, merchant_node, _, _ = self.nodes
        self.log.info("A block that sets an address and is final for InstantSend by its depth (six blocks), "
                      + ("ChainLocked or not" if chainlocks else "also without ChainLocks") +
                      ", is not given up for a lock that arrives after it: the lock is dropped")
        mn = self.new_masternode(23301 + chainlocks)
        if chainlocks:
            self.chainlocks(True, signing=False)
        withdrawal = self.wallet.getnewaddress()
        s_hash = self.bury_tx(node, mn.pq_set_withdrawal_address(mn.owner_key.seed, withdrawal, mn.sign_consent(withdrawal)))
        pay = pay_from(self.bank, mn, self.merchant)
        pay_txid = node.sendrawtransaction(pay)
        self.sync_mempools()
        self.deprioritise(pay_txid)
        self.generate(node, 6)
        lock = self.forge_lock(pay)
        tip = node.getbestblockhash()
        assert not node.getblock(s_hash)["chainlock"]
        with merchant_node.assert_debug_log([FINAL], unexpected_msgs=["invalidating block"], timeout=30):
            self.give(merchant_node, lock, MSG_ISDLOCK)
        assert_equal(merchant_node.getbestblockhash(), tip)
        assert_equal(node.getblockheader(s_hash)["confirmations"], 7)
        assert not self.locked_on(merchant_node, pay_txid)
        merchant_node.disconnect_p2ps()
        self.deprioritise(pay_txid, 100000000)
        if chainlocks:
            self.chainlocks(True)
        self.bury_tx(node, pay_txid)

    def child_lock_on_node_behind(self):
        node, merchant_node, behind, _ = self.nodes
        others = [n for n in self.nodes if n is not behind]
        self.log.info("S is ChainLocked, and a spend of the collateral that does not pay the address is mined in B. A "
                      "node that has not connected B yet drops a lock on the spend ...")
        mn = self.new_masternode(23310)
        withdrawal = self.wallet.getnewaddress()
        s_hash = self.bury_tx(node, mn.pq_set_withdrawal_address(mn.owner_key.seed, withdrawal, mn.sign_consent(withdrawal)))
        self.wait_for_chainlocked_block_all_nodes(s_hash)
        pay = pay_from(self.bank, mn, self.merchant)
        pay_txid = node.sendrawtransaction(pay)
        self.sync_mempools()
        for peer in behind.getpeerinfo():
            behind.disconnectnode(nodeid=peer["id"])
        self.wait_until(lambda: behind.getconnectioncount() == 0)
        self.bump_mocktime(10 * 60 + 1)
        b_hash = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(others))[0]
        assert pay_txid in node.getblock(b_hash)["tx"]
        for n in others:
            self.wait_for_chainlocked_block(n, b_hash)
        with behind.assert_debug_log([f"txid={pay_txid}", FINAL], timeout=30):
            self.give(behind, self.forge_lock(pay), MSG_ISDLOCK)
        assert not self.locked_on(behind, pay_txid)

        self.log.info("... and judges a lock on a child of the spend, which the masternodes made once B was ChainLocked, "
                      "again once it has connected B: it holds it, and refuses a block with another spend of the child's "
                      "input")
        child = merchant_node.signrawtransactionwithwallet(merchant_node.createrawtransaction(
            [{"txid": pay_txid, "vout": 0}], {merchant_node.getnewaddress(): PAID - Decimal("0.001")}))["hex"]
        child_txid = merchant_node.sendrawtransaction(child)
        self.wait_for_instantlock(child_txid, nodes=others)
        behind.sendrawtransaction(child)
        with behind.assert_debug_log([f"txid={child_txid}", DEFERRED], unexpected_msgs=[FINAL], timeout=30):
            self.give(behind, self.forge_lock(child), MSG_ISDLOCK)
        behind.disconnect_p2ps()
        assert pay_txid in behind.getrawmempool() and not self.locked_on(behind, child_txid)
        self.connect_nodes(behind.index, 0)
        self.sync_blocks()
        self.wait_until(lambda: self.locked_on(behind, child_txid), timeout=30)
        assert not self.locked_on(behind, pay_txid)
        other = merchant_node.signrawtransactionwithwallet(merchant_node.createrawtransaction(
            [{"txid": pay_txid, "vout": 0}], {merchant_node.getnewaddress(): PAID - Decimal("0.002")}))["hex"]
        self.bump_mocktime(6)  # (a block template is kept for five seconds)
        block = block_with(node, other)
        tip = node.getbestblockhash()
        assert_equal(behind.submitblock(block), "conflict-tx-lock")
        for n in self.nodes:
            assert n.submitblock(block) in ("conflict-tx-lock", "duplicate-invalid", "duplicate")
            assert_equal(n.getbestblockhash(), tip)
        self.bury_tx(node, child_txid)
        assert not mn.listed(node)

    def replacement_and_mempool_order(self):
        node, merchant_node, _, mn_node = self.nodes
        self.log.info("An address in force: a withdrawal is not locked, and a mempool that has it refuses the ProUpPqTx "
                      "that replaces the address; a block with that ProUpPqTx is taken")
        first, second = self.wallet.getnewaddress(), self.wallet.getnewaddress()
        mn = self.new_masternode(23401, first)
        mn.until_address_binds(node)
        self.sync_blocks()
        withdraw = spend_collaterals(self.bank, [mn], {first: 1000})
        with mn_node.assert_debug_log([f"txid={txid_of(withdraw)}: {REFUSED}"]):
            withdraw_txid = node.sendrawtransaction(withdraw)
            self.sync_mempools()
            mn_node.syncwithvalidationinterfacequeue()
        assert not self.locked_on(mn_node, withdraw_txid)
        for n in self.nodes:
            assert_raises_rpc_error(-26, "protx-dup", n.sendrawtransaction, self.address_setter(mn, second))
        self.deprioritise(withdraw_txid)
        self.bump_mocktime(6)
        assert_equal(node.submitblock(block_with(node, self.address_setter(mn, second, fee=0))), None)
        self.sync_blocks()
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], second)
        for n in self.nodes:
            assert withdraw_txid not in n.getrawmempool()

        self.log.info("A mempool that has the ProUpPqTx that sets an address refuses a spend of the collateral ...")
        mn = self.new_masternode(23402)
        setter = self.address_setter(mn, first)
        pay = pay_from(self.bank, mn, self.merchant)
        # (nor do the two go in together in one package)
        assert_equal(node.testmempoolaccept([setter, pay])[0]["package-error"], "package-protx-pq-not-alone")
        # (a ProUpPqTx that pays its fee from the collateral is not a second transaction that spends it)
        funded_by_collateral = self.setter_from_collateral(mn, first)
        coin = take_coin(self.wallet)
        other = self.wallet.signrawtransactionwithwallet(self.wallet.createrawtransaction(
            [{"txid": coin["txid"], "vout": coin["vout"]}],
            {self.wallet.getnewaddress(): coin["amount"] - Decimal("0.001")}))["hex"]
        assert_equal([result["allowed"] for result in node.testmempoolaccept([funded_by_collateral, other])], [True, True])
        setter_txid = node.sendrawtransaction(setter)
        self.sync_mempools()
        for n in self.nodes:
            assert_raises_rpc_error(-26, "txn-mempool-conflict", n.sendrawtransaction, pay)
        self.log.info("... until a lock on that spend arrives: the lock removes the ProUpPqTx")
        lock = self.forge_lock(pay)
        pay_txid = txid_of(pay)
        for n in self.nodes:
            # (given to each: relay waits for a clock that does not move here)
            self.give(n, lock, MSG_ISDLOCK)
            self.wait_until(lambda: self.logged(n, f"ProcessInstantSendLock -- txid={pay_txid}"))
            if n is node:
                assert setter_txid in n.getrawmempool()
            try:
                n.sendrawtransaction(pay)
            except JSONRPCException as e:
                assert "txn-already-in-mempool" in e.error["message"], e.error
            assert setter_txid not in n.getrawmempool()
            self.wait_until(lambda: self.locked_on(n, pay_txid))
            n.disconnect_p2ps()
        self.bury_tx(node, pay_txid)
        assert not mn.listed(node)

    def reorganisation_removes_s(self):
        node, merchant_node, _, mn_node = self.nodes
        self.log.info("A reorganisation that removes S: the ProUpPqTx does not come back next to the waiting spend, and "
                      "the spend is locked once mined, judged by a list without the address")
        mn = self.new_masternode(23501)
        withdrawal = self.wallet.getnewaddress()
        setter_txid = mn.pq_set_withdrawal_address(mn.owner_key.seed, withdrawal, mn.sign_consent(withdrawal))
        s_hash = self.bury_tx(node, setter_txid)
        pay_txid = node.sendrawtransaction(pay_from(self.bank, mn, self.merchant))
        self.sync_mempools()
        self.deprioritise(pay_txid)
        assert not self.locked_on(mn_node, pay_txid)
        for n in self.nodes:
            n.invalidateblock(s_hash)
        for n in self.nodes:
            assert setter_txid not in n.getrawmempool() and pay_txid in n.getrawmempool()
            assert not mn.state(n).get("pq", {}).get("withdrawalAddressSet", False)
        self.deprioritise(pay_txid, 100000000)
        self.bump_mocktime(10 * 60 + 1)  # (a miner takes a transaction without a lock once it is old enough)
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(pay_txid, 1)["confirmations"], 1)
        self.wait_until(lambda: self.locked_on(mn_node, pay_txid))
        for n in self.nodes:
            n.reconsiderblock(s_hash)
        self.sync_blocks()
        assert not mn.listed(node)


if __name__ == '__main__':
    PqmnInstantSendTest().main()
