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

from test_framework.messages import CInv, COutPoint, hash256, msg_inv, msg_isdlock, tx_from_hex, uint256_from_str
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PQMN_HEIGHT = 150
MSG_ISDLOCK = 31


def txid_of(raw_tx):
    return tx_from_hex(raw_tx).rehash()


class LockGiver(P2PInterface):
    """A peer that announces an InstantSend lock and gives it when asked"""

    def __init__(self, lock):
        super().__init__()
        self.lock = msg_isdlock(1, [COutPoint(int(i["txid"], 16), i["vout"]) for i in lock["inputs"]], int(lock["txid"], 16),
                                int(lock["cycleHash"], 16), bytes.fromhex(lock["signature"]))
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
        if node.getblockcount() < PQMN_HEIGHT:
            self.generate(node, PQMN_HEIGHT - node.getblockcount())
        self.bank, self.wallet = setup_wallets(self, node)
        bank, wallet = self.bank, self.wallet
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

        self.log.info("From S + K the address binds every spend, the lock decides nothing, and the payment that was not mined is out")
        late_pay, late_pay_txid = pays[late_mn]
        for n in others:
            assert late_pay_txid not in n.getrawmempool()
            assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", n.sendrawtransaction, late_pay)
        self.refused_by_all(late_pay, "bad-collateral-withdrawal-address")
        assert self.locked_on(keeper, late_pay_txid)
        with keeper.assert_debug_log([f"RemoveConflictingLock -- txid={late_pay_txid}"]):
            to_address_txid = node.sendrawtransaction(to_address)
            spent_at = self.bury_tx(node, to_address_txid)
        assert not self.locked_on(keeper, late_pay_txid)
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
        self.log.info("... and a node that learns the lock made before S only now keeps that chain, as for any lock it learns late")
        assert late_pay_txid not in lone.getrawmempool()
        tip = node.getbestblockhash()
        giver = lone.add_p2p_connection(LockGiver(late_lock))
        with lone.assert_debug_log([f"ProcessInstantSendLock -- txid={late_pay_txid}"], timeout=30):
            giver.announce()
            giver.sync_with_ping()
        giver.sync_with_ping()
        assert_equal(lone.getbestblockhash(), tip)
        assert lone.getblockheader(spent_at)["confirmations"] > 0
        giver.peer_disconnect()


if __name__ == '__main__':
    PqmnInstantSendTest().main()
