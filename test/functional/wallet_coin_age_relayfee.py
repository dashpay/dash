#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that the wallet pays the minimum relay fee the age of its coins asks for."""
from decimal import Decimal

from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
)
from test_framework.script import (
    CScript,
    OP_2,
    OP_3,
    OP_CHECKMULTISIG,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)

BLOCKS_PER_DAY = 576
# Blocks after which 1 DASH has earned about 10,000 duffs of credit, under half of what a payment needs
BLOCKS_PARTLY_AGED = 267


class WalletCoinAgeRelayFeeTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-minrelaytxfee=0.001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def fee_rate(self, txid):
        """Fee rate of a wallet transaction the mempool has accepted, in duffs per byte."""
        assert txid in self.nodes[0].getrawmempool()
        tx = self.nodes[0].gettransaction(txid=txid, verbose=True)
        return -tx["fee"] * COIN / tx["decoded"]["size"]

    def assert_lowest_rate(self, txid):
        assert_greater_than(1.02, self.fee_rate(txid))

    def assert_full_rate(self, txid):
        # The wallet counts no coin age for the last two blocks, and its size estimate can be a byte too long
        fee_rate = self.fee_rate(txid)
        assert_greater_than(fee_rate, 99.99)
        assert_greater_than(101, fee_rate)

    def run_test(self):
        node = self.nodes[0]
        address = node.getnewaddress()

        self.log.info("Coinbases a hundred blocks old are spent at the wallet's own fee rate")
        txid = node.sendmany("", {node.getnewaddress(): 1 for _ in range(6)})
        self.assert_lowest_rate(txid)
        self.generate(node, 1)
        coins = [{"txid": txid, "vout": coin["vout"]} for coin in node.listunspent() if coin["txid"] == txid and coin["amount"] == 1]
        assert_equal(len(coins), 6)

        self.log.info("A coin with one confirmation is spent at the full rate")
        self.assert_full_rate(node.send(outputs={address: 0.5}, options={"inputs": [coins[0]]})["txid"])
        self.assert_full_rate(node.sendall(recipients=[address], options={"inputs": [coins[1]]})["txid"])
        txid = node.send(outputs={address: 1}, options={"inputs": [coins[2]], "subtract_fee_from_outputs": [0]})["txid"]
        self.assert_full_rate(txid)

        self.log.info("Change that falls below the payment once the fee is taken from it is sorted before it")
        txid = node.send(outputs={address: Decimal("0.49995")}, options={"inputs": [coins[5]]})["txid"]
        values = [output["value"] for output in node.gettransaction(txid=txid, verbose=True)["decoded"]["vout"]]
        assert_equal(values, sorted(values))
        assert_greater_than(Decimal("0.49995"), values[0])

        self.log.info("A fee rate chosen for one transaction is not raised, the transaction fails instead")
        too_low = "is too low for the age of the selected coins, which need at least 100.000 duff/B"
        others = [{"txid": coin["txid"], "vout": coin["vout"]} for coin in node.listunspent()]
        others.remove(coins[3])
        node.lockunspent(False, others)
        assert_raises_rpc_error(-6, too_low, node.sendtoaddress, address=address, amount=0.5, fee_rate=50)
        self.assert_full_rate(node.sendtoaddress(address=address, amount=0.5, fee_rate=100))
        node.lockunspent(True)
        assert_raises_rpc_error(-8, too_low, node.sendall, recipients=[address], options={"inputs": [coins[4]], "fee_rate": 50})

        self.log.info("With too little change to take the full rate from, the wallet selects coins again to cover it")
        txid = node.send(outputs={address: Decimal("0.9999")}, options={"inputs": [coins[4]], "add_inputs": True})["txid"]
        assert_greater_than(len(node.gettransaction(txid=txid, verbose=True)["decoded"]["vin"]), 1)
        assert txid in node.getrawmempool()

        self.log.info("Two days later the same coins are spent at the wallet's own fee rate again")
        txid = node.sendmany("", {node.getnewaddress(): 1 for _ in range(6)})
        self.generate(node, 2 * BLOCKS_PER_DAY)
        coins = [{"txid": txid, "vout": coin["vout"]} for coin in node.listunspent() if coin["txid"] == txid and coin["amount"] == 1]
        self.assert_lowest_rate(node.send(outputs={address: 0.5}, options={"inputs": [coins[0]]})["txid"])
        self.assert_lowest_rate(node.sendall(recipients=[address], options={"inputs": [coins[1]]})["txid"])

        self.log.info("An output the fee is taken from is discounted for what the fee leaves of it")
        node.settxfee(Decimal("0.00001"))
        options = {"inputs": [coins[2]], "subtract_fee_from_outputs": [0], "fee_rate": 1}
        self.assert_lowest_rate(node.send(outputs={address: Decimal("0.0011")}, options=options)["txid"])
        recipients = [{address: Decimal("0.99897")}, node.getnewaddress()]
        self.assert_lowest_rate(node.sendall(recipients=recipients, options={"inputs": [coins[3]]})["txid"])

        self.log.info("An output that gets back what is overpaid is discounted for what it ends up with")
        outputs = {address: Decimal("0.000999"), node.getnewaddress(): Decimal("0.998996")}
        options = {"inputs": [coins[4]], "subtract_fee_from_outputs": [0], "fee_rate": 1}
        self.assert_lowest_rate(node.send(outputs=outputs, options=options)["txid"])
        recipients = [{address: Decimal("0.99808267")}, node.getnewaddress(), node.getnewaddress()]
        txid = node.sendall(recipients=recipients, options={"inputs": [coins[5]], "fee_rate": 2.145})["txid"]
        assert_greater_than(2.2, self.fee_rate(txid))

        self.log.info("Change too small to pay for its own output is left to the fee before coins are selected again")
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.generate(node, BLOCKS_PARTLY_AGED)
        coin = next({"txid": txid, "vout": coin["vout"]} for coin in node.listunspent() if coin["txid"] == txid and coin["amount"] == 1)
        tx = node.gettransaction(txid=node.send(outputs={address: Decimal("0.99989")}, options={"inputs": [coin]})["txid"], verbose=True)
        assert_equal(len(tx["decoded"]["vin"]), 1)
        assert_equal(len(tx["decoded"]["vout"]), 1)
        assert_equal(tx["fee"], Decimal("-0.00011"))
        assert tx["txid"] in node.getrawmempool()

        self.log.info("The fee covers the size the mempool counts for signature operations")
        pubkeys = [bytes.fromhex(node.getaddressinfo(node.getnewaddress())["pubkey"]) for _ in range(3)]
        coin = next(coin for coin in node.listunspent() if coin["amount"] > 2)
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"])))
        tx.vout.append(CTxOut(COIN, CScript([OP_2, *pubkeys, OP_3, OP_CHECKMULTISIG])))
        signed = node.signrawtransactionwithwallet(node.fundrawtransaction(tx.serialize().hex())["hex"])["hex"]
        accepted = node.testmempoolaccept([signed])[0]
        assert_equal(accepted["allowed"], True)
        assert_greater_than(accepted["vsize"], len(signed) // 2)
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.generate(node, 1)
        coin = next(coin for coin in node.listunspent() if coin["txid"] == txid and coin["amount"] == 1)
        tx.vin[0].prevout = COutPoint(int(txid, 16), coin["vout"])
        tx.vout[0].nValue = COIN - 30000
        assert_raises_rpc_error(-4, "The selected coins do not cover the minimum relay fee of this transaction",
                                node.fundrawtransaction, tx.serialize().hex())

        self.log.info("send_max leaves a coin behind that is worth less than the fee its age leaves to pay")
        node.createwallet(wallet_name="sweep")
        sweep = node.get_wallet_rpc("sweep")
        amounts = [Decimal("1"), Decimal("0.0002"), Decimal("0.00004")]
        for amount in amounts:
            node.get_wallet_rpc(self.default_wallet_name).sendtoaddress(sweep.getnewaddress(), amount)
        self.generate(node, 1)
        sweep.settxfee(Decimal("0.00001"))
        tx = sweep.gettransaction(txid=sweep.sendall(recipients=[address], options={"send_max": True})["txid"], verbose=True)
        assert_equal(len(tx["decoded"]["vin"]), 2)
        assert_equal([coin["amount"] for coin in sweep.listunspent()], amounts[2:])
        assert tx["txid"] in node.getrawmempool()

        self.log.info("A second selection counts every coin at the fee its own age leaves to pay")
        node.createwallet(wallet_name="near_balance")
        near_balance = node.get_wallet_rpc("near_balance")
        funding = node.get_wallet_rpc(self.default_wallet_name)
        txid = funding.sendtoaddress(near_balance.getnewaddress(), 1)
        self.generate(node, BLOCKS_PARTLY_AGED)
        funding.sendtoaddress(near_balance.getnewaddress(), Decimal("0.0002"))
        self.generate(node, 1)
        near_balance.settxfee(Decimal("0.00001"))
        coin = next({"txid": txid, "vout": coin["vout"]} for coin in near_balance.listunspent() if coin["txid"] == txid)
        txid = near_balance.send(outputs={address: Decimal("0.99992")}, options={"inputs": [coin], "add_inputs": True})["txid"]
        tx = near_balance.gettransaction(txid=txid, verbose=True)
        assert_equal(len(tx["decoded"]["vin"]), 2)
        assert_equal(len(tx["decoded"]["vout"]), 1)
        assert_equal(tx["fee"], Decimal("-0.00028"))
        assert txid in node.getrawmempool()


if __name__ == '__main__':
    WalletCoinAgeRelayFeeTest().main()
