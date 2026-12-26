#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The budget of a block for the checks of its masternode keys: what the key entries and lattice
signatures of its provider transactions cost, from their payloads alone, at most 100 proofs of
possession of role 4. A block over it is refused before any key is checked."""

import os

from test_framework.pqmn import (
    AUTH_PQ_OWNER,
    TX_TYPE_PROUPPQ,
    CProUpPqTx,
    PqKeyEntry,
    block_with,
    make_special_tx,
    pqai_args,
    setup_wallets,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

ACTIVATION_HEIGHT = 150
ROLE_4_SIZES = (256, 64)
BUDGET_REASON = "bad-blk-pq-key-checks"


def role_4_sized_entry(role=4):
    return PqKeyEntry(role, os.urandom(ROLE_4_SIZES[0]), os.urandom(ROLE_4_SIZES[1]))


class PqmnKeyCheckBudgetTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(1, 0, extra_args=[[pqai_args(ACTIVATION_HEIGHT)]])

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def update_with(self, bank, keys, pq_auth_sig=b""):
        """A type 19 of a masternode that does not exist, with these key entries"""
        payload = CProUpPqTx(os.urandom(32).hex(), AUTH_PQ_OWNER, keys)
        payload.pqAuthSig = pq_auth_sig
        return make_special_tx(bank, TX_TYPE_PROUPPQ, lambda _: payload.serialize())

    def submit(self, node, *raw_txs):
        """Each block of its own: a block that was refused is refused as a duplicate the next time"""
        self.blocks_made += 1
        return node.submitblock(block_with(node, *raw_txs, time_offset=self.blocks_made))

    def assert_judged_by_transactions(self, node, raw_txs):
        """The block is refused for what its first transaction is refused for alone"""
        alone = self.submit(node, raw_txs[0])
        assert alone not in (None, BUDGET_REASON), alone
        assert_equal(self.submit(node, *raw_txs), alone)

    def run_test(self):
        node = self.nodes[0]
        bank, _ = setup_wallets(self, node)
        self.blocks_made = 0
        assert node.getblockcount() < ACTIVATION_HEIGHT
        self.generate(node, ACTIVATION_HEIGHT - 1 - node.getblockcount())
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], True)

        self.log.info("100 entries of role 4, or of no known role, are the budget, not more")
        at_budget = [self.update_with(bank, [role_4_sized_entry()] * 4) for _ in range(24)]
        at_budget.append(self.update_with(bank, [role_4_sized_entry()] * 3 + [PqKeyEntry(200, b"", b"")]))
        self.assert_judged_by_transactions(node, at_budget)

        self.log.info("One more entry, of role 4 or of no known role, is over it")
        for role in (4, 9):
            over = self.update_with(bank, [role_4_sized_entry(role)])
            assert_equal(self.submit(node, *at_budget, over), BUDGET_REASON)

        self.log.info("So is one lattice signature more, of any size")
        signed = self.update_with(bank, [], pq_auth_sig=b"\x01")
        assert_equal(self.submit(node, *at_budget, signed), BUDGET_REASON)
        self.assert_judged_by_transactions(node, at_budget[:-1] + [self.update_with(bank, [role_4_sized_entry()] * 3)] + [signed])

        self.log.info("The node goes on")
        self.generate(node, 1)


if __name__ == '__main__':
    PqmnKeyCheckBudgetTest().main()
