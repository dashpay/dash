#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend locks of collateral spends with a quorum of three: no masternode votes on a spend of
a listed collateral that has another input, so no coin is ever locked together with a collateral;
a spend of the collateral alone is locked as on develop."""

from contextlib import ExitStack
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
        node, observer, *masternodes = self.nodes
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum(llmq_type_name="llmq_test_instantsend", expected_members=3, expected_connections=2,
                         expected_contributions=3, expected_commitments=3, llmq_type=104)
        if node.getblockcount() < PQMN_HEIGHT:
            self.generate(node, PQMN_HEIGHT - node.getblockcount())
        bank, wallet = setup_wallets(self, node)
        mn = PqMasternode(self, bank, wallet, 28101)
        self.generate(node, 2)  # every input is old enough for a lock

        self.log.info("No masternode votes on a spend of a listed collateral together with another coin")
        coin = take_coin(bank)
        both = bank.signrawtransactionwithwallet(bank.signrawtransactionwithkey(bank.createrawtransaction(
            [{"txid": mn.collateral_txid, "vout": mn.collateral_vout}, {"txid": coin["txid"], "vout": coin["vout"]}],
            {observer.getnewaddress(): 500, bank.getnewaddress(): 500 + coin["amount"] - Decimal("0.001")}),
            [mn.collateral_wif])["hex"])["hex"]
        refused = f"txid={txid_of(both)}: spends a masternode collateral together with another input"
        with ExitStack() as logs:
            for mn_node in masternodes:
                logs.enter_context(mn_node.assert_debug_log([refused], unexpected_msgs=[f"txid={txid_of(both)}: voted on input"]))
            both_txid = node.sendrawtransaction(both)
            self.sync_mempools()
            for mn_node in masternodes:
                mn_node.syncwithvalidationinterfacequeue()
        assert not self.wait_until(lambda: self.locked_on(observer, both_txid), timeout=4, do_assert=False)
        assert not observer.getrawtransaction(both_txid, 1)["instantlock"]
        self.bury_tx(node, both_txid)

        self.log.info("... and a spend of a listed collateral alone, its fee paid from it, is locked")
        other = PqMasternode(self, bank, wallet, 28102)
        self.generate(node, 2)
        alone_txid = node.sendrawtransaction(spend_collaterals(bank, [other], {observer.getnewaddress(): Decimal("999.999")},
                                                               fee_input=False))
        self.wait_for_instantlock(alone_txid)


if __name__ == '__main__':
    PqmnInstantSendQuorumTest().main()
