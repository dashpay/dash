#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A spend of a collateral that does not pay its withdrawal address, sent while that spend is still
valid for the next block (S + K - 1), gets no InstantSend lock. Otherwise the lock would bind a
spend that no block can carry from S + K, and every node would refuse the withdrawal to the
address as a conflict with the lock: the collateral would be frozen."""

from decimal import Decimal

from test_framework.pqmn import (
    NoClockJumpInFlight,
    PqKey,
    PqMasternode,
    ROLE_OWNER,
    pqai_args,
    setup_wallets,
    spend_collaterals,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PQMN_HEIGHT = 200
PAID = Decimal("999.999")
COLLATERAL = Decimal("1000")
REFUSED = "spends a collateral that has a withdrawal address"


class PqmnInstantSendFreezeTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        common = ["-llmqtestinstantsenddip0024=llmq_test_instantsend", pqai_args(PQMN_HEIGHT)]
        self.set_dash_test_params(3, 1, [common] * 3)
        self.set_dash_llmq_test_params(1, 1)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node, mn_node = self.nodes[0], self.nodes[-1]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum_single_member()
        bank, wallet = setup_wallets(self, node)
        self.generate(node, PQMN_HEIGHT + 1 - node.getblockcount())
        assert node.getdeploymentinfo()["deployments"]["pqai"]["active"]

        mn = PqMasternode(self, bank, wallet, 23001)
        owner = PqKey(node, ROLE_OWNER)
        withdrawal = wallet.getnewaddress()
        self.bury_tx(node, mn.pq_register({"owner": owner.seed}, lock_address=withdrawal,
                                          consent=mn.sign_consent(withdrawal)))
        self.generate(node, 2)
        effective = mn.state(node)["pq"]["withdrawalAddressEffectiveHeight"]
        self.generate(node, effective - 2 - node.getblockcount())

        self.log.info("At tip S + K - 2 a spend that does not pay the address enters the mempool and gets no lock")
        spend = spend_collaterals(bank, [mn], {bank.getnewaddress(): PAID}, fee_input=False)
        with mn_node.assert_debug_log([REFUSED]):
            spend_txid = node.sendrawtransaction(spend)
            self.bump_mocktime(30)
            self.sync_mempools()
            mn_node.syncwithvalidationinterfacequeue()
        assert not self.wait_until(lambda: node.getislocks([spend_txid])[0] != "None", timeout=4, do_assert=False)

        self.log.info("Block S + K - 1 is mined without it")
        for n in self.nodes:
            n.prioritisetransaction(spend_txid, -100000000)
        self.generate(node, 1)
        assert_equal(node.getblockcount(), effective - 1)
        assert spend_txid not in node.getrawmempool()

        self.log.info("From S + K the spend is invalid, and the withdrawal to the address is taken and mined")
        assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", node.sendrawtransaction, spend)
        withdraw_txid = node.sendrawtransaction(spend_collaterals(bank, [mn], {withdrawal: COLLATERAL}))
        self.bury_tx(node, withdraw_txid)
        assert_equal(wallet.getreceivedbyaddress(withdrawal), COLLATERAL)


if __name__ == '__main__':
    PqmnInstantSendFreezeTest().main()
