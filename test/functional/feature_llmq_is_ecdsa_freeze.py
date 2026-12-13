#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that masternodes sign no InstantSend lock that the freeze will refuse (dashpay/dips#202, "InstantSend").

ecdsa_freeze is locked in by miners' signals at the start, pqai2 for the block at LOCK_IN_HEIGHT; both
activate only far above the chain of the test: the freeze is locked in from LOCK_IN_HEIGHT and never applies.

- A transaction that spends more than 100 DASH with ECDSA alone, whose input was signed for before the
  lock-in and recovered after it, gets no lock.
- Such a transaction is not locked in the mempool, while one sent after it whose inputs are of 100 DASH
  or less is locked. It is valid, and once mined it is locked after the fact.
"""
from contextlib import ExitStack
from decimal import Decimal

from test_framework.messages import COutPoint, hash256, ser_string
from test_framework.test_framework import DashTestFramework, throttled
from test_framework.util import assert_equal

LOCK_IN_HEIGHT = 240
LOCK_IN = [
    f"-vbparams=pqai2:0:999999999999:100000:{LOCK_IN_HEIGHT // 2}:1:1:5:0",
    "-vbparams=ecdsa_freeze:0:999999999999:100000:1:1:1:5:0",
]
LLMQ_TEST_DIP0024 = 103


def input_lock_request_id(txid, vout):
    return hash256(ser_string(b"inlock") + COutPoint(int(txid, 16), vout).serialize())[::-1].hex()


class LLMQ_IS_EcdsaFreeze(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(5, 4, [LOCK_IN] * 5)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def signed_spend(self, coin, amount):
        """A transaction that pays `amount` to a new address of node 0 from this coin alone, the rest as change"""
        node = self.nodes[0]
        outputs = {node.getnewaddress(): amount, node.getrawchangeaddress(): coin["amount"] - amount - Decimal("0.001")}
        tx = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], outputs)
        return node.signrawtransactionwithwallet(tx)["hex"]

    def spend(self, coin, amount):
        return self.nodes[0].sendrawtransaction(self.signed_spend(coin, amount))

    def large_coins(self):
        return [coin for coin in self.nodes[0].listunspent() if coin["amount"] > 100]

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_cycle_quorum()
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=30)

        self.test_inputs_recovered_after_lock_in()
        self.test_mined_spend_locked()
        self.test_mempool_spends()

    def test_inputs_recovered_after_lock_in(self):
        self.log.info("No lock is started for a spend whose input was signed for before the lock-in and recovered after it")
        node = self.nodes[0]
        assert node.getblockcount() <= LOCK_IN_HEIGHT - 2
        self.generate(node, LOCK_IN_HEIGHT - 2 - node.getblockcount())
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["bip9"]["status_next"], "started")

        coin = self.large_coins()[0]
        tx_hex = self.signed_spend(coin, 50)
        txid = node.decoderawtransaction(tx_hex)["txid"]
        request_id = input_lock_request_id(coin["txid"], coin["vout"])
        # Masternodes 1 and 2 sign for the input; 3 and 4 do not see the transaction, so it is not recovered.
        # Mock time stays put until the last share: members resend their shares to the members that recover
        # them as mock time passes, and would spend those attempts on the disconnected ones.
        self.isolate_node(3)
        self.isolate_node(4)
        with ExitStack() as signed:
            for masternode in self.nodes[1:3]:
                signed.enter_context(masternode.busy_wait_for_debug_log([f"id={request_id}, msgHash={txid}, llmqType=".encode()]))
            for n in self.nodes[:3]:
                n.sendrawtransaction(tx_hex)
        assert not self.nodes[1].quorum("hasrecsig", LLMQ_TEST_DIP0024, request_id, txid)

        for isolated in (3, 4):
            self.nodes[isolated].setnetworkactive(True)
            for peer in range(isolated):
                self.connect_nodes(isolated, peer)
        for masternode in self.nodes[1:]:
            self.wait_for_mnauth(masternode, 3)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        for n in self.nodes:
            assert_equal(n.getdeploymentinfo()["deployments"]["pqai2"]["bip9"]["status_next"], "locked_in")

        # A share for the input that arrives now completes its recovery
        with ExitStack() as refused:
            for masternode in self.nodes[1:3]:
                refused.enter_context(masternode.assert_debug_log(
                    expected_msgs=[f"TrySignInstantSendLock -- txid={txid}: the freeze is locked in"],
                    unexpected_msgs=[f"txid={txid}: got all recovered sigs, creating InstantSendLock"], timeout=30))
            assert self.nodes[3].quorum("sign", LLMQ_TEST_DIP0024, request_id, txid)
            bump = throttled(lambda: self.bump_mocktime(2))
            self.wait_until(lambda: bump() or all(mn.quorum("hasrecsig", LLMQ_TEST_DIP0024, request_id, txid) for mn in self.nodes[1:3]))
        for masternode in self.nodes[3:]:
            masternode.sendrawtransaction(tx_hex)

    def test_mined_spend_locked(self):
        self.log.info("A spend of more than 100 DASH that rests on ECDSA alone is locked once it is mined")
        node = self.nodes[0]
        funding_hex = self.signed_spend(self.large_coins()[0], 50)
        funding = node.decoderawtransaction(funding_hex)["txid"]
        with ExitStack() as masternodes_log:
            for masternode in self.nodes[1:]:
                masternodes_log.enter_context(masternode.busy_wait_for_debug_log([f"CheckCanLock -- txid={funding}: the freeze is locked in".encode()]))
            node.sendrawtransaction(funding_hex)
            self.sync_mempools()
        assert not any(n.getrawtransaction(funding, True)["instantlock_internal"] for n in self.nodes)
        # Without ChainLocks, or the block could be ChainLocked before the masternodes lock what it holds
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4000000000)
        self.wait_for_sporks_same()
        self.bump_mocktime(10 * 60 + 1)
        block = self.generate(node, 1)[0]
        assert_equal(node.getrawtransaction(funding, True)["blockhash"], block)
        self.wait_until(lambda: all(n.getrawtransaction(funding, True)["instantlock_internal"] for n in self.nodes))
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.wait_for_chainlocked_block_all_nodes(block)
        self.funding = funding

    def test_mempool_spends(self):
        self.log.info("A spend of 100 DASH or less is locked, one of more than 100 DASH sent before it is not")
        node = self.nodes[0]
        coin = self.large_coins()[0]
        frozen_hex = self.signed_spend(coin, 50)
        frozen = node.decoderawtransaction(frozen_hex)["txid"]
        request_id = input_lock_request_id(coin["txid"], coin["vout"])
        with ExitStack() as masternodes_log:
            for masternode in self.nodes[1:]:
                masternodes_log.enter_context(masternode.assert_debug_log(
                    expected_msgs=[f"CheckCanLock -- txid={frozen}: the freeze is locked in"],
                    unexpected_msgs=[f"id={request_id}, msgHash={frozen}, llmqType="], timeout=60))
            node.sendrawtransaction(frozen_hex)
            self.sync_mempools()
            small = next(coin for coin in node.listunspent() if coin["txid"] == self.funding and coin["amount"] == 50)
            self.wait_for_instantlock(self.spend(small, 10), nodes=self.nodes)
            assert not node.getrawtransaction(frozen, True)["instantlock"]


if __name__ == '__main__':
    LLMQ_IS_EcdsaFreeze().main()
