#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend lock epochs of collateral spends with a quorum of three: a masternode that voted on
a coin under a collateral's epoch votes on it for no other transaction while that collateral may
still have a lock that binds, also when it was registered and spent above the ChainLock."""

from decimal import Decimal

from test_framework.messages import tx_from_hex
from test_framework.pqmn import (
    NoClockJumpInFlight,
    PqMasternode,
    pqai_args,
    setup_wallets,
    spend_collaterals,
    take_coin,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

PQMN_HEIGHT = 150


def txid_of(raw_tx):
    return tx_from_hex(raw_tx).rehash()


class PqmnInstantSendQuorumTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # node 0 mines, node 1 watches, nodes 2 to 4 are the masternodes of a quorum of three, threshold two
        self.set_dash_test_params(5, 3, [["-llmqtestinstantsenddip0024=llmq_test_instantsend", pqai_args(PQMN_HEIGHT)]] * 5)
        self.set_dash_llmq_test_params(3, 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def locked_on(self, n, txid):
        return n.getislocks([txid])[0] != "None"

    def run_test(self):
        node, observer, mn0, mn1, mn2 = self.nodes
        for i in range(1, 5):
            self.connect_nodes(i, 0)
        self.connect_nodes(2, 3)
        self.connect_nodes(3, 4)
        self.connect_nodes(2, 4)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        for name, llmq_type in (("llmq_test_instantsend", 104), ("llmq_test", 100)):
            self.mine_quorum(llmq_type_name=name, expected_members=3, expected_connections=2, expected_contributions=3,
                             expected_commitments=3, llmq_type=llmq_type)
        if node.getblockcount() < PQMN_HEIGHT:
            self.generate(node, PQMN_HEIGHT - node.getblockcount())
        bank, wallet = setup_wallets(self, node)

        self.log.info("A collateral registered and spent above the ChainLock keeps its epoch's votes")
        # two masternodes whose collaterals one transaction spends: never locked, it keeps its block from a ChainLock
        pair = [PqMasternode(self, bank, wallet, 28101), PqMasternode(self, bank, wallet, 28102)]
        coin = take_coin(bank)
        collateral_address = wallet.getnewaddress()
        collateral_txid = bank.sendtoaddress(collateral_address, 1000)
        self.bury_tx(node, collateral_txid)
        collateral_vout = next(o["n"] for o in node.getrawtransaction(collateral_txid, True)["vout"] if o["value"] == 1000)
        fee_address = wallet.getnewaddress()
        self.bury_tx(node, bank.sendtoaddress(fee_address, 1))
        final = self.generate(node, 1)[0]
        self.wait_for_chainlocked_block_all_nodes(final)

        prepared = wallet.protx("register_prepare", collateral_txid, collateral_vout, ["127.0.0.1:28199"],
                                wallet.getnewaddress(), node.bls("generate")["public"], wallet.getnewaddress(), 0,
                                wallet.getnewaddress(), fee_address)
        pro_tx_hash = wallet.protx("register_submit", prepared["tx"], wallet.signmessage(collateral_address, prepared["signMessage"]))
        both = node.sendrawtransaction(spend_collaterals(bank, pair, {bank.getnewaddress(): 2000}))
        self.sync_mempools()
        node.setmocktime(self.mocktime + 10 * 60 + 1)  # (the miner's clock alone: for the others they are new)
        registered_at = self.generate(node, 1)[0]
        node.setmocktime(self.mocktime)
        assert pro_tx_hash in node.getblock(registered_at)["tx"] and both in node.getblock(registered_at)["tx"]
        assert_equal(node.getbestchainlock()["blockhash"], final)

        collateral = {"txid": collateral_txid, "vout": collateral_vout}
        coin_input = {"txid": coin["txid"], "vout": coin["vout"]}
        fee_coin = take_coin(bank)

        def signed(inputs, outputs):
            return bank.signrawtransactionwithwallet(wallet.signrawtransactionwithwallet(
                bank.createrawtransaction(inputs, outputs))["hex"])["hex"]

        pay = signed([collateral, coin_input], {observer.getnewaddress(): Decimal(1000) + coin["amount"] - Decimal("0.001")})
        spend = signed([collateral, {"txid": fee_coin["txid"], "vout": fee_coin["vout"]}],
                       {bank.getnewaddress(): Decimal(1000) + fee_coin["amount"] - Decimal("0.001")})
        other = signed([coin_input], {observer.getnewaddress(): coin["amount"] - Decimal("0.001")})

        # masternode 0 alone sees the payment: it votes on both inputs under the collateral's epoch,
        # and no lock is made without a second member
        self.isolate_node(2)
        self.isolate_node(4)
        with mn0.assert_debug_log([f"voted on input {coin['txid']}-{coin['vout']}"], timeout=30):
            mn0.sendrawtransaction(pay)
            mn0.syncwithvalidationinterfacequeue()
        assert not self.locked_on(mn0, txid_of(pay))

        # the others mine a spend of the collateral alone, above the ChainLock
        node.sendrawtransaction(spend)
        node.setmocktime(self.mocktime + 10 * 60 + 1)
        spent_at = self.generate(node, 1, sync_fun=lambda: self.sync_blocks([node, observer, mn1]))[0]
        node.setmocktime(self.mocktime)
        assert txid_of(spend) in node.getblock(spent_at)["tx"]
        self.reconnect_isolated_node(2, 0)
        self.connect_nodes(2, 3)
        self.sync_blocks([node, observer, mn0, mn1])
        assert_equal(mn0.getbestchainlock()["blockhash"], final)

        self.log.info("... so masternode 0 votes for no transaction that spends the payment's other coin while that block is not final")
        with mn0.assert_debug_log([f"input {coin['txid']}-{coin['vout']} is conflicting with a vote of epoch"], timeout=30):
            for n in (node, observer, mn0, mn1):
                n.sendrawtransaction(other)
            node.prioritisetransaction(txid_of(other), -100000000)  # (the miner keeps it out of blocks, locked or not)
        assert not self.wait_until(lambda: self.locked_on(observer, txid_of(other)), timeout=5, do_assert=False)

        self.log.info("... and votes on it once a ChainLock covers that block: the epoch's collateral is gone")
        # (masternode 1's vote of before is in a session that the jump of the clock ends: masternode 0's
        # vote is what is observed)
        with mn0.assert_debug_log([f"txid={txid_of(other)}: voted on input {coin['txid']}-{coin['vout']}"], timeout=60):
            self.bump_mocktime(10 * 60 + 1)  # (the two blocks' transactions are old enough for a ChainLock)
            tip = self.generate(node, 1, sync_fun=lambda: self.sync_blocks([node, observer, mn0, mn1]))[0]
            self.wait_for_chainlocked_block(observer, tip, timeout=60)
        self.reconnect_isolated_node(4, 0)
        self.sync_blocks()


if __name__ == '__main__':
    PqmnInstantSendQuorumTest().main()
