#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The final share of an InstantSend lock for a spend of a masternode collateral: a member that
voted on the spend's input before the block S that gives the collateral a withdrawal address,
and has the input's recovered signature only after S, signs no share of the lock. That holds
for a spend in its mempool, and for one that it knows only from a block that left the chain.
A block that left the chain does not count the other way either: a spend that the member knows
only from such a block, after another block of that branch set the address, is locked."""

from decimal import Decimal

from test_framework.messages import hash256, ser_compact_size, ser_string, tx_from_hex
from test_framework.pqmn import (
    NoClockJumpInFlight,
    PqKey,
    PqMasternode,
    ROLE_OWNER,
    block_with,
    owner_update_raw,
    pqai_args,
    setup_wallets,
    spend_collaterals,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

PQMN_HEIGHT = 150
LLMQ_TEST_INSTANTSEND = 104
# (pays the default relay fee, not that of the members that refuse it)
LOW_FEE = Decimal("0.00002")
HIGH_FEE = ["-minrelaytxfee=0.001", "-agedcoinrelayfee=0.001"]
REFUSED = "spends a collateral that has a withdrawal address"


def request_id(prefix, outpoints):
    return hash256(ser_string(prefix) + ser_compact_size(len(outpoints)) + b"".join(o.serialize() for o in outpoints))[::-1].hex()


class PqmnInstantSendSigningTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # node 0 mines; nodes 1 to 3 are the masternodes of a quorum of three, threshold two, and the
        # last two do not take a transaction that pays the default relay fee
        common = ["-llmqtestinstantsenddip0024=llmq_test_instantsend", pqai_args(PQMN_HEIGHT)]
        self.set_dash_test_params(4, 3, [common, common + ["-mempoolexpiry=1"], common + HIGH_FEE, common + HIGH_FEE])
        self.set_dash_llmq_test_params(3, 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def logged(self, n, fragment):
        with open(n.debug_log_path, "rb") as f:
            return fragment.encode() in f.read()

    def run_test(self):
        node, voter, *others = self.nodes
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum(llmq_type_name="llmq_test_instantsend", expected_members=3, expected_connections=2,
                         expected_contributions=3, expected_commitments=3, llmq_type=LLMQ_TEST_INSTANTSEND)
        if node.getblockcount() < PQMN_HEIGHT:
            self.generate(node, PQMN_HEIGHT - node.getblockcount())
        bank, wallet = setup_wallets(self, node)
        for w in (bank, wallet):
            w.settxfee(Decimal("0.01"))
        mn, second_mn, third_mn = (PqMasternode(self, bank, wallet, port) for port in (24001, 24002, 24003))
        for m in (mn, second_mn, third_mn):
            m.owner_key = PqKey(node, ROLE_OWNER)
            self.bury_tx(node, m.pq_register({"owner": m.owner_key.seed}))
        self.generate(node, 2)  # every input is old enough for a lock

        self.log.info("One member votes on the input of a spend of the collateral; the others do not have the spend")
        pay = spend_collaterals(bank, [mn], {bank.getnewaddress(): 1000 - LOW_FEE}, fee_input=False)
        tx = tx_from_hex(pay)
        pay_txid = tx.rehash()
        input_id = hash256(ser_string(b"inlock") + tx.vin[0].prevout.serialize())[::-1].hex()
        lock_id = request_id(b"islock", [tx.vin[0].prevout])
        node.sendrawtransaction(pay)
        self.bump_mocktime(30)  # (relayed after a random delay)
        self.wait_until(lambda: self.logged(voter, f"txid={pay_txid}: voted on input"))
        for n in others:
            assert pay_txid not in n.getrawmempool()
        assert not voter.quorum("hasrecsig", LLMQ_TEST_INSTANTSEND, input_id, pay_txid)

        self.log.info("The block S gives the collateral its address")
        node.prioritisetransaction(pay_txid, -100000000)
        self.bump_mocktime(6)  # (a block template is kept for five seconds)
        withdrawal = wallet.getnewaddress()
        setter = owner_update_raw(node, bank, mn, mn.owner_key, lock_address=withdrawal, consent=mn.sign_consent(withdrawal))
        assert_equal(node.submitblock(block_with(node, setter)), None)
        self.sync_blocks()
        s = node.getblockcount()
        assert_equal(mn.state(voter)["pq"]["withdrawalAddressSetHeight"], s)

        self.log.info("The input's recovered signature arrives after S: the member that voted signs no share of the lock")
        assert pay_txid in voter.getrawmempool()
        quorum_hash = voter.quorum("selectquorum", LLMQ_TEST_INSTANTSEND, input_id)["quorumHash"]
        for n in others:
            n.quorum("sign", LLMQ_TEST_INSTANTSEND, input_id, pay_txid, quorum_hash)
        self.wait_until(lambda: voter.quorum("hasrecsig", LLMQ_TEST_INSTANTSEND, input_id, pay_txid))
        self.wait_until(lambda: self.logged(voter, f"TrySignInstantSendLock -- txid={pay_txid}: {REFUSED}"))
        lock_quorum = voter.quorum("selectquorum", LLMQ_TEST_INSTANTSEND, lock_id)["quorumHash"]
        # (with the voter's share, this one share would make the lock)
        others[0].quorum("sign", LLMQ_TEST_INSTANTSEND, lock_id, pay_txid, lock_quorum)
        assert not self.wait_until(lambda: voter.quorum("hasrecsig", LLMQ_TEST_INSTANTSEND, lock_id, pay_txid),
                                   timeout=10, do_assert=False)
        assert not self.logged(voter, f"txid={pay_txid}: got all recovered sigs, creating InstantSendLock")
        for n in self.nodes:
            assert_equal(n.getislocks([pay_txid])[0], "None")

        self.log.info("The member votes on the input of a spend of another collateral and connects a block with the "
                      "spend, which the chain then leaves for one that gives the collateral its address")
        mn = second_mn
        voter.prioritisetransaction(pay_txid, -100000000)
        pay = spend_collaterals(bank, [mn], {bank.getnewaddress(): 1000 - LOW_FEE}, fee_input=False)
        tx = tx_from_hex(pay)
        pay_txid = tx.rehash()
        input_id = hash256(ser_string(b"inlock") + tx.vin[0].prevout.serialize())[::-1].hex()
        node.sendrawtransaction(pay)
        self.bump_mocktime(30)
        self.wait_until(lambda: self.logged(voter, f"txid={pay_txid}: voted on input"))
        node.prioritisetransaction(pay_txid, -100000000)
        self.isolate_node(1)
        self.bump_mocktime(10 * 60 + 1)  # (a miner takes a transaction without a lock once it is old enough)
        assert_equal(voter.submitblock(block_with(voter, pay)), None)
        left = voter.getbestblockhash()
        assert_equal(voter.getrawtransaction(pay_txid, 1)["blockhash"], left)
        withdrawal = wallet.getnewaddress()
        setter = owner_update_raw(node, bank, mn, mn.owner_key, lock_address=withdrawal, consent=mn.sign_consent(withdrawal))
        assert_equal(node.submitblock(block_with(node, setter)), None)
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks([node] + others))
        self.reconnect_isolated_node(1, 0)
        self.sync_blocks()
        assert_equal(voter.getblockheader(left)["confirmations"], -1)
        assert_equal(mn.state(voter)["pq"]["withdrawalAddressSetHeight"], node.getblockcount() - 1)

        self.log.info("The spend leaves the member's mempool. The transaction index still has it in the block that left "
                      "the chain: with the input's recovered signature the member signs no share of the lock")
        for _ in range(7):
            self.bump_mocktime(10 * 60)
        fresh = bank.sendtoaddress(bank.getnewaddress(), 1)
        self.bump_mocktime(30)
        self.wait_until(lambda: fresh in voter.getrawmempool())
        assert pay_txid not in voter.getrawmempool()
        assert_equal(voter.getrawtransaction(pay_txid, 1)["blockhash"], left)
        quorum_hash = voter.quorum("selectquorum", LLMQ_TEST_INSTANTSEND, input_id)["quorumHash"]
        # (a recovered signature is sent once, to the masternodes that are connected then)
        self.wait_until(lambda: sum(1 for peer in voter.getpeerinfo() if peer.get("verified_proregtx_hash")) >= len(others))
        for n in others:
            n.quorum("sign", LLMQ_TEST_INSTANTSEND, input_id, pay_txid, quorum_hash)
        self.wait_until(lambda: voter.quorum("hasrecsig", LLMQ_TEST_INSTANTSEND, input_id, pay_txid))
        self.wait_until(lambda: self.logged(voter, f"TrySignInstantSendLock -- txid={pay_txid}: {REFUSED}"))
        assert not self.logged(voter, f"txid={pay_txid}: got all recovered sigs, creating InstantSendLock")

        self.log.info("The member votes on the input of a spend of a third collateral, then connects a block that "
                      "gives the collateral its address and a block with the spend, which the chain then leaves")
        mn = third_mn
        # (the member's block template is to hold the spend alone)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        assert_equal(voter.getrawmempool(), [])
        pay = spend_collaterals(bank, [mn], {bank.getnewaddress(): 1000 - LOW_FEE}, fee_input=False)
        tx = tx_from_hex(pay)
        pay_txid = tx.rehash()
        input_id = hash256(ser_string(b"inlock") + tx.vin[0].prevout.serialize())[::-1].hex()
        node.sendrawtransaction(pay)
        self.bump_mocktime(30)
        self.wait_until(lambda: self.logged(voter, f"txid={pay_txid}: voted on input"))
        node.prioritisetransaction(pay_txid, -100000000)
        withdrawal = wallet.getnewaddress()
        setter = owner_update_raw(node, bank, mn, mn.owner_key, lock_address=withdrawal, consent=mn.sign_consent(withdrawal))
        self.isolate_node(1)
        assert_equal(voter.submitblock(block_with(voter, setter)), None)
        assert_equal(mn.state(voter)["pq"]["withdrawalAddressSetHeight"], voter.getblockcount())
        self.bump_mocktime(10 * 60 + 1)  # (a miner takes a transaction without a lock once it is old enough)
        assert_equal(voter.submitblock(block_with(voter, pay)), None)
        left = voter.getbestblockhash()
        self.generate(node, 3, sync_fun=lambda: self.sync_blocks([node] + others))
        self.reconnect_isolated_node(1, 0)
        self.sync_blocks()
        assert_equal(voter.getblockheader(left)["confirmations"], -1)
        assert "withdrawalAddress" not in mn.state(voter).get("pq", {})

        self.log.info("The spend leaves the member's mempool. With the input's recovered signature the member makes "
                      "the lock: the list of the block before the spend's block, which left the chain, does not count")
        for _ in range(7):
            self.bump_mocktime(10 * 60)
        fresh = bank.sendtoaddress(bank.getnewaddress(), 1)
        self.bump_mocktime(30)
        self.wait_until(lambda: fresh in voter.getrawmempool())
        assert pay_txid not in voter.getrawmempool()
        assert_equal(voter.getrawtransaction(pay_txid, 1)["blockhash"], left)
        quorum_hash = voter.quorum("selectquorum", LLMQ_TEST_INSTANTSEND, input_id)["quorumHash"]
        self.wait_until(lambda: sum(1 for peer in voter.getpeerinfo() if peer.get("verified_proregtx_hash")) >= len(others))
        with voter.assert_debug_log([f"txid={pay_txid}: got all recovered sigs, creating InstantSendLock"],
                                    unexpected_msgs=[f"TrySignInstantSendLock -- txid={pay_txid}: {REFUSED}"], timeout=30):
            for n in others:
                n.quorum("sign", LLMQ_TEST_INSTANTSEND, input_id, pay_txid, quorum_hash)
            self.wait_until(lambda: voter.quorum("hasrecsig", LLMQ_TEST_INSTANTSEND, input_id, pay_txid))


if __name__ == '__main__':
    PqmnInstantSendSigningTest().main()
