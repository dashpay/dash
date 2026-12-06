#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that the default minimum relay fee rises in the block that has the EHF signal of relay_fee."""
from decimal import Decimal

from test_framework.messages import COIN
from test_framework.test_framework import DashTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
    get_bip9_details,
)

RELAY_FEE_BIT = 15
BEFORE = Decimal("0.00001")
SIGNALLED = Decimal("0.001")
CONFIGURED = Decimal("0.0005")


class RelayFeeActivationTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # relay_fee is NEVER_ACTIVE on regtest, this opens its window: masternodes sign the signal once a quorum exists
        extra_args = [["-vbparams=relay_fee:0:999999999999:0:4:4:4:5:1"]] * 2
        self.set_dash_test_params(2, 1, extra_args=extra_args)
        self.set_dash_llmq_test_params(1, 1)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def check_fee_rates(self, node, min_relay_fee):
        assert_equal(node.getmempoolinfo()["minrelaytxfee"], min_relay_fee)
        assert_equal(node.getnetworkinfo()["relayfee"], min_relay_fee)
        # What coin age discounts the fee to, and what a masternode asks for a lock, stay where they are
        assert_equal(node.getmempoolinfo()["agedcoinrelayfee"], BEFORE)
        assert_equal(node.getmempoolinfo()["instantsendminfee"], BEFORE)

    def fresh_coin(self, node):
        """A coin of the node's wallet with one confirmation, too young for any discount."""
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        return next({"txid": txid, "vout": detail["vout"]} for detail in node.gettransaction(txid)["details"] if detail["category"] == "receive")

    def fee_rate_spending(self, node, coin):
        """Fee rate, in duffs per byte, the wallet pays on its own to spend the coin."""
        txid = node.send(outputs={node.getnewaddress(): 0.5}, options={"inputs": [coin]})["txid"]
        tx = node.gettransaction(txid=txid, verbose=True)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        return -tx["fee"] * COIN / tx["decoded"]["size"]

    def signals_in_mempool(self, node):
        return [txid for txid in node.getrawmempool()
                if node.getrawtransaction(txid, True).get("mnhfTx", {}).get("signal", {}).get("versionBit") == RELAY_FEE_BIT]

    def run_test(self):
        node = self.nodes[0]
        mn_node = self.mninfo[0].get_node(self)
        node.settxfee(BEFORE)

        self.log.info("Without the signal the default minimum relay fee is flat")
        self.check_fee_rates(node, BEFORE)
        self.check_fee_rates(mn_node, BEFORE)
        assert_greater_than(1.02, self.fee_rate_spending(node, self.fresh_coin(node)))

        self.log.info("A quorum signs the signal, and the fee rises on every node in the block that has it")
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        # A ChainLock would keep the block with the signal from being invalidated below
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.mine_quorum_single_member()
        self.wait_until(lambda: len(self.signals_in_mempool(mn_node)) == 1)
        signal_txid, = self.signals_in_mempool(mn_node)
        self.sync_blocks()
        self.check_fee_rates(node, BEFORE)
        self.check_fee_rates(mn_node, BEFORE)
        signal_block = self.generate(mn_node, 1, sync_fun=self.sync_blocks)[0]
        assert signal_txid in node.getblock(signal_block)["tx"]
        self.check_fee_rates(node, SIGNALLED)
        self.check_fee_rates(mn_node, SIGNALLED)

        self.log.info("After the signal the wallet pays the higher fee and the mempool rejects young 1 duff/B txs")
        coin = self.fresh_coin(node)
        assert_raises_rpc_error(-4, "is lower than the minimum fee rate setting", node.send,
                                outputs={node.getnewaddress(): 0.5}, options={"inputs": [coin], "fee_rate": 1})
        raw = node.createrawtransaction([coin], [{node.getnewaddress(): 0.5}])
        funded = node.fundrawtransaction(raw, {"fee_rate": 1})
        signed = node.signrawtransactionwithwallet(funded["hex"])["hex"]
        assert_equal(node.testmempoolaccept([signed])[0]["reject-reason"], "min relay fee not met")
        fee_rate = self.fee_rate_spending(node, coin)
        assert_greater_than(fee_rate, 99.99)
        assert_greater_than(101, fee_rate)

        self.log.info("The fee follows the chain: it is back without the block and stays after a restart")
        node.invalidateblock(signal_block)
        self.check_fee_rates(node, BEFORE)
        node.reconsiderblock(signal_block)
        self.check_fee_rates(node, SIGNALLED)
        self.restart_node(0)
        self.connect_nodes(0, 1)
        self.check_fee_rates(node, SIGNALLED)

        self.log.info("Miners signal the deployment afterwards, and its activation changes nothing")
        while get_bip9_details(node, "relay_fee")["status"] != "active":
            self.generate(node, 1, sync_fun=self.sync_blocks)
        self.check_fee_rates(node, SIGNALLED)

        self.log.info("A fee rate that is set applies whether or not the signal has been mined")
        self.restart_node(0, extra_args=self.extra_args[0] + [f"-minrelaytxfee={CONFIGURED}"])
        self.check_fee_rates(node, CONFIGURED)
        node.invalidateblock(signal_block)
        self.check_fee_rates(node, CONFIGURED)


if __name__ == '__main__':
    RelayFeeActivationTest().main()
