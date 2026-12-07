#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the coin age discount on the minimum relay fee (-minrelaytxfee, -agedcoinrelayfee)."""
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
    OP_RETURN,
)
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_greater_than_or_equal,
)
from test_framework.wallet import (
    MiniWallet,
    MiniWalletMode,
)

MIN_RELAY_TX_FEE = 100000  # duffs/kB
COIN_AGE_RELAY_TX_FEE = 1000  # duffs/kB
COIN_AGE_CREDIT_BLOCKS = 2560000
COIN_AGE_FULL_OUTPUT_VALUE = COIN // 1000
BLOCKS_PER_DAY = 576
COINJOIN_COLLATERAL = 10000
DUST = 546


def fee_at(feerate, size):
    return -(-feerate * size // 1000)


def min_relay_fee(tx, credit):
    """What GetMinRelayFee() returns for tx."""
    size = len(tx.serialize())
    small_output_bytes = sum(len(out.serialize()) * (COIN_AGE_FULL_OUTPUT_VALUE - out.nValue)
                             for out in tx.vout if out.nValue < COIN_AGE_FULL_OUTPUT_VALUE)
    small_output_bytes = -(-small_output_bytes // COIN_AGE_FULL_OUTPUT_VALUE)
    max_discount = (fee_at(MIN_RELAY_TX_FEE, size) - fee_at(COIN_AGE_RELAY_TX_FEE, size)
                    - fee_at(MIN_RELAY_TX_FEE - COIN_AGE_RELAY_TX_FEE, small_output_bytes))
    return fee_at(MIN_RELAY_TX_FEE, size) - min(credit, max_discount)


class CoinAgeRelayFeeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        # node1 is a miner that leaves discounted transactions out of its blocks
        # (the CoinJoin collateral case funds itself through a P2PK output)
        self.extra_args = [
            ["-minrelaytxfee=0.001", "-allowcreatepubkeyoutputs=1"],
            ["-minrelaytxfee=0.001", "-blockmintxfee=0.001", "-allowcreatepubkeyoutputs=1"],
        ]

    def coin(self, tx, vout):
        return {"txid": tx.rehash(), "vout": vout, "value": tx.vout[vout].nValue, "height": 0}

    def credit(self, coins):
        height = self.nodes[0].getblockcount()
        return sum(coin["value"] * (height - coin["height"] + 1) // COIN_AGE_CREDIT_BLOCKS
                   for coin in coins if coin["height"])

    def create_tx(self, coins, values, fee):
        """Spend coins to outputs of the given values plus one more that takes what is left after the fee."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"])) for coin in coins]
        values = values + [sum(coin["value"] for coin in coins) - sum(values) - fee]
        assert_greater_than_or_equal(values[-1], COIN_AGE_FULL_OUTPUT_VALUE)
        tx.vout = [CTxOut(value, self.wallet.get_scriptPubKey()) for value in values]
        self.wallet.sign_tx(tx)
        return tx

    def check_min_fee(self, coins, values=None):
        """Check that spending coins needs the fee the formula gives, and not a duff less. Returns that fee."""
        values = values or []
        fee = min_relay_fee(self.create_tx(coins, values, fee=0), self.credit(coins))
        too_low = self.create_tx(coins, values, fee - 1)
        assert_equal(self.nodes[0].testmempoolaccept([too_low.serialize().hex()])[0]["reject-reason"], "min relay fee not met")
        enough = self.create_tx(coins, values, fee)
        assert_equal(self.nodes[0].testmempoolaccept([enough.serialize().hex()])[0]["allowed"], True)
        return fee, enough

    def fund(self, values, script=None):
        """Create one coin per value and confirm them. The fee is generous enough for any coin age."""
        script = script or self.wallet.get_scriptPubKey()
        funding = self.wallet.get_utxo()
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(funding["txid"], 16), funding["vout"]))]
        tx.vout = [CTxOut(value, script) for value in values]
        tx.vout.append(CTxOut(int(funding["value"] * COIN) - sum(values) - COIN // 10, self.wallet.get_scriptPubKey()))
        self.wallet.sign_tx(tx)
        self.nodes[0].sendrawtransaction(tx.serialize().hex(), maxfeerate=0)
        self.generate(self.nodes[0], 1)
        coins = [self.coin(tx, n) for n in range(len(values))]
        for coin in coins:
            coin["height"] = self.nodes[0].getblockcount()
        return coins

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)

        self.log.info("Both fee rates are reported")
        for info in (node.getmempoolinfo(), node.getnetworkinfo()):
            assert_equal(info["agedcoinrelayfee"], Decimal("0.00001"))
        # A masternode asks no more for a lock than the lowest fee a relayed transaction can pay
        assert_equal(node.getmempoolinfo()["instantsendminfee"], Decimal("0.00001"))
        assert_equal(node.getmempoolinfo()["minrelaytxfee"], Decimal("0.001"))
        assert_equal(node.getnetworkinfo()["relayfee"], Decimal("0.001"))

        whole = COIN
        coins = self.fund([whole] * 4 + [whole // 10, whole // 100] + [DUST] * 50)
        whole_coins, tenth_coin, hundredth_coin, dust_coins = coins[:4], coins[4], coins[5], coins[6:]

        self.log.info("A coin with one confirmation pays the full rate")
        fee, tx = self.check_min_fee([hundredth_coin])
        assert_equal(fee, 100 * len(tx.serialize()))

        self.log.info("A coin still in the mempool earns nothing")
        fee, parent = self.check_min_fee([whole_coins[0]])
        assert_equal(fee, 100 * len(parent.serialize()) - 39)
        node.sendrawtransaction(parent.serialize().hex(), maxfeerate=0)
        fee, child = self.check_min_fee([self.coin(parent, 0)])
        assert_equal(fee, 100 * len(child.serialize()))
        self.generate(node, 1)

        self.log.info("A day later a whole coin moves at the lowest rate, smaller ones are on their way there")
        self.generate(node, BLOCKS_PER_DAY)
        fee, cheap_tx = self.check_min_fee([whole_coins[1]])
        assert_equal(fee, len(cheap_tx.serialize()))
        for coin in (tenth_coin, hundredth_coin):
            fee, tx = self.check_min_fee([coin], [coin["value"] // 4] * 3)
            assert_greater_than(self.credit([coin]), coin["value"] // 5000)
            assert_equal(fee, 100 * len(tx.serialize()) - self.credit([coin]))

        self.log.info("No amount of coin age makes a fan-out to dust cheap")
        fee, tx = self.check_min_fee([whole_coins[2]], [DUST] * 200)
        assert_greater_than(fee, 98 * len(tx.serialize()))

        self.log.info("Dust earns nothing with age, so sweeping it is only as cheap as the other inputs make it")
        young_coin, = self.fund([whole])
        assert_equal(self.credit(dust_coins), 0)
        fee, tx = self.check_min_fee(dust_coins + [young_coin])
        assert_equal(fee, 100 * len(tx.serialize()) - 39)
        fee, tx = self.check_min_fee(dust_coins + [whole_coins[2]])
        assert_equal(fee, 100 * len(tx.serialize()) - self.credit([whole_coins[2]]))

        self.log.info("A discounted transaction is mined by default, but not by a miner that has opted out")
        txid = node.sendrawtransaction(cheap_tx.serialize().hex(), maxfeerate=0)
        self.sync_mempools()
        self.generate(self.nodes[1], 1)
        assert txid in node.getrawmempool()
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(txid, True)["confirmations"], 1)

        self.test_coinjoin_collateral()

    def test_coinjoin_collateral(self):
        self.log.info("A CoinJoin collateral is relayed for its fixed fee whatever the age of its input")
        node = self.nodes[0]
        p2pk_wallet = MiniWallet(node, mode=MiniWalletMode.RAW_P2PK)
        change_script = key_to_p2pkh_script(p2pk_wallet._priv_key.get_pubkey().get_bytes())
        max_collateral = 4 * COINJOIN_COLLATERAL
        coins = self.fund([max_collateral] * 3 + [max_collateral + 1, COINJOIN_COLLATERAL], script=p2pk_wallet.get_scriptPubKey())

        def collateral(coin, outputs):
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]))]
            tx.vout = outputs
            p2pk_wallet.sign_tx(tx)
            return node.testmempoolaccept([tx.serialize().hex()])[0]

        def change(fee, coin):
            return [CTxOut(coin["value"] - fee, change_script)]

        assert_equal(collateral(coins[0], change(COINJOIN_COLLATERAL, coins[0]))["allowed"], True)
        assert_equal(collateral(coins[4], [CTxOut(0, CScript([OP_RETURN]))])["allowed"], True)
        for coin, outputs in (
            (coins[1], change(COINJOIN_COLLATERAL - 1, coins[1])),
            (coins[2], [CTxOut(2 * COINJOIN_COLLATERAL, change_script), CTxOut(COINJOIN_COLLATERAL, change_script)]),
            (coins[2], [CTxOut(3 * COINJOIN_COLLATERAL, p2pk_wallet.get_scriptPubKey())]),
            (coins[3], change(COINJOIN_COLLATERAL, coins[3])),
        ):
            assert_equal(collateral(coin, outputs)["reject-reason"], "min relay fee not met")


if __name__ == '__main__':
    CoinAgeRelayFeeTest().main()
