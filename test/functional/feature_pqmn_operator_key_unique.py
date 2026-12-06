#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""One operator lattice key is one masternode's.

Whatever gives a masternode an operator lattice key (the operator's or the owner's ProUpPqTx, the
bootstrap, a registration, a move) is refused if another masternode of the list has that key:
against the list of the previous block, against the list the block has built so far, and in the
mempool, where two waiting transactions for one key could not be in one block. A masternode may
be given the key it has, and a key is free again when its masternode gives it up."""

from test_framework.pqmn import (
    pqai_args,
    NoClockJumpInFlight,
    ANCHOR_PROTX,
    PqKey,
    PqMasternode,
    ROLE_OPERATOR,
    ROLE_OWNER,
    assert_rejected,
    block_with,
    fund_fee_addresses,
    hash_to_bytes,
    owner_update_raw,
    setup_wallets,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PQMN_HEIGHT = 130


class PqmnOperatorKeyUniqueTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[pqai_args(PQMN_HEIGHT)]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self):
        """A provider transaction has no InstantSend lock, so a miner takes it after ten minutes"""
        self.bump_mocktime(10 * 60 + 1)
        self.generate(self.nodes[0], 1)

    def operator_key_of(self, mn, node=None):
        return mn.state(node or self.nodes[0]).get("pq", {}).get("operatorKeyId")

    def run_test(self):
        node = self.nodes[0]
        bank, wallet = setup_wallets(self, node)
        self.generate(node, PQMN_HEIGHT - node.getblockcount() + 1)
        first, second, third = (PqMasternode(self, bank, wallet, 24001 + i) for i in range(3))
        third.owner_key = PqKey(node, ROLE_OWNER)
        self.bury_tx(node, third.pq_register({"owner": third.owner_key.seed}))
        fees = fund_fee_addresses(self, bank, wallet, 10)
        key, key2, key3 = (PqKey(node, ROLE_OPERATOR) for _ in range(3))

        def by_owner(mn, operator_key, fee=0):
            """The lattice owner key of the masternode names its operator's lattice key"""
            return owner_update_raw(node, bank, mn, mn.owner_key, [operator_key.entry(node, ANCHOR_PROTX, hash_to_bytes(mn.pro_tx_hash))], fee=fee)

        self.log.info("The operator of one masternode registers a lattice key")
        first.pq_register_operator(key.seed)
        self.mine()
        first_key_height = first.state(node)["pq"]["operatorKeyHeight"]
        assert_equal(self.operator_key_of(first), key.key_id_hex)

        self.log.info("No transaction gives that key to another masternode: the operator's, the owner's bootstrap, a registration ...")
        assert_raises_rpc_error(None, "bad-protx-dup-key", second.pq_register_operator, key.seed, "", fees[0])
        assert_raises_rpc_error(None, "bad-protx-dup-key", second.pq_register,
                                {"owner": PqKey(node, ROLE_OWNER).seed, "operator": key.seed}, "", "", fees[1])
        assert_raises_rpc_error(None, "bad-protx-dup-key", PqMasternode, self, bank, wallet, 24004, {"operator": key.seed})
        self.log.info("... nor one made without the wallet's help, in the mempool or in a block")
        assert_rejected(node, by_owner(third, key, fee=30000), "bad-protx-dup-key")
        assert_equal((self.operator_key_of(second), self.operator_key_of(third)), (None, None))

        self.log.info("The masternode that has the key may be given it again: its owner names it with the first lattice owner key")
        first.owner_key = PqKey(node, ROLE_OWNER)
        first.pq_register({"owner": first.owner_key.seed, "operator": key.seed})
        self.mine()
        assert_equal((self.operator_key_of(first), first.state(node)["pq"]["operatorKeyHeight"]), (key.key_id_hex, first_key_height))

        self.log.info("Two transactions that give one free key to two masternodes: the second does not wait with the first ...")
        to_second = node.sendrawtransaction(second.pq_register_operator(key2.seed, "", fees[2]))
        assert_raises_rpc_error(-26, "protx-dup", node.sendrawtransaction, by_owner(first, key2, fee=30000))
        self.sync_mempools()
        self.log.info("... a block with two such transactions is refused at the second ...")
        assert_equal(node.submitblock(block_with(node, by_owner(first, key2), by_owner(third, key2))), "bad-protx-dup-key")
        assert_equal(node.submitblock(block_with(node, by_owner(third, key2), by_owner(first, key2), time_offset=1)), "bad-protx-dup-key")
        self.log.info("... and a block with the one that did not wait sends the other away, on every node")
        assert_equal(node.submitblock(block_with(node, by_owner(first, key2), time_offset=2)), None)
        self.sync_blocks()
        for n in self.nodes:
            self.wait_until(lambda n=n: to_second not in n.getrawmempool())
            assert_equal((self.operator_key_of(first, n), self.operator_key_of(second, n)), (key2.key_id_hex, None))
        # (a wallet sends a transaction of its own again once it is valid again, as this one is
        # when the key is free: it is given up here, so that it does not come back below)
        wallet.abandontransaction(to_second)

        self.log.info("A key is free when its masternode has given it up, and not before")
        assert_raises_rpc_error(None, "bad-protx-dup-key", second.pq_register_operator, key2.seed, "", fees[3])
        taking_freed_key = second.pq_register_operator(key.seed)
        self.mine()
        switch_block = node.getbestblockhash()
        assert_equal(node.getrawtransaction(taking_freed_key, 1)["confirmations"], 1)
        assert_equal(self.operator_key_of(second), key.key_id_hex)

        self.log.info("A reorganisation gives a key back to whoever has it on the other branch")
        node.invalidateblock(switch_block)
        assert_equal(self.operator_key_of(second), None)
        assert taking_freed_key in node.getrawmempool()
        # on this branch the first masternode takes the key back, in a block that leaves the waiting transaction out
        assert_raises_rpc_error(-26, "protx-dup", node.sendrawtransaction, by_owner(first, key, fee=30000))
        node.prioritisetransaction(taking_freed_key, -100000000)
        self.bump_mocktime(6)  # a block template is kept for five seconds
        assert_equal(node.submitblock(block_with(node, by_owner(first, key))), None)
        assert taking_freed_key not in node.getrawmempool()
        wallet.abandontransaction(taking_freed_key)
        assert_equal((self.operator_key_of(first), self.operator_key_of(second)), (key.key_id_hex, None))
        self.mine()  # the other node follows the longer branch
        for mn in (first, second, third):
            assert_equal(mn.state(self.nodes[1]), mn.state(node))
        assert_equal(self.nodes[1].getrawmempool(), [])
        assert_raises_rpc_error(None, "bad-protx-dup-key", second.pq_register_operator, key.seed, "", fees[4])
        assert_rejected(node, by_owner(third, key, fee=30000), "bad-protx-dup-key")

        self.log.info("A move ends a masternode and does not hand its operator lattice key to the new one")
        new_owner_key = PqKey(node, ROLE_OWNER)
        destination = wallet.getnewaddress()

        def move(operator_key):
            partial = wallet.protx("pq_move", first.pro_tx_hash, first.owner_key.seed, destination, [first.service], first.owner_address,
                                   first.bls["public"], first.voting_address, 0, first.payout_address,
                                   {"owner": new_owner_key.seed, "operator": operator_key.seed}, fees[5], False)
            signed = bank.signrawtransactionwithkey(partial, [first.collateral_wif])
            assert signed["complete"]
            return signed["hex"]

        assert_raises_rpc_error(None, "bad-protx-dup-key", move, key)
        moved_txid = node.sendrawtransaction(move(key3))
        self.mine()
        assert not first.listed(node)
        assert_equal(node.protx("info", moved_txid)["state"]["pq"]["operatorKeyId"], key3.key_id_hex)
        self.log.info("... whose key is free once the old record is gone (in a chain with ChainLock certificates the old record keeps it)")
        node.sendrawtransaction(second.pq_register_operator(key.seed, "", fees[6]))
        self.mine()
        for n in self.nodes:
            assert_equal(self.operator_key_of(second, n), key.key_id_hex)
            assert_equal(n.getrawmempool(), [])


if __name__ == '__main__':
    PqmnOperatorKeyUniqueTest().main()
