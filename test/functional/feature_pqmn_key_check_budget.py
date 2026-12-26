#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The budget of a block for the checks of its masternode keys: what the key entries and lattice
signatures of its provider transactions cost, from their payloads alone, at most 100 proofs of
possession of role 4. A block over it is refused before any key is checked, also by a node that
reads it again from disk and by one that checks no signature of it (-assumevalid). A miner's
template stays within it."""

import os
from decimal import Decimal

from test_framework.address import address_to_scriptpubkey
from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import CBlock, CBlockHeader, CProRegTx, from_hex, msg_block, msg_headers, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.pqmn import (
    ANCHOR_REGISTRATION,
    AUTH_PQ_OWNER,
    ROLE_BLS24_OPERATOR,
    TX_TYPE_PROREG,
    TX_TYPE_PROUPPQ,
    CProUpPqTx,
    PqKey,
    PqKeyEntry,
    block_with,
    make_special_tx,
    pqai_args,
    registration_anchor,
    ser_proregtx_pq_section,
    setup_wallets,
)
from test_framework.script import hash160
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, initialize_datadir

ACTIVATION_HEIGHT = 150
# Blocks above the one -assumevalid names: two weeks of work and more
ASSUMED_VALID_DEPTH = 8400
# 101 registrations, each a descendant of the one before it, wait in the mempool
MEMPOOL_LIMITS = ["-limitancestorcount=120", "-limitdescendantcount=120"]
ROLE_4_SIZES = (256, 64)
BUDGET_REASON = "bad-blk-pq-key-checks"


def role_4_sized_entry(role=4):
    return PqKeyEntry(role, os.urandom(ROLE_4_SIZES[0]), os.urandom(ROLE_4_SIZES[1]))


def hash160_of(wallet, address):
    return hash160(bytes.fromhex(wallet.getaddressinfo(address)["pubkey"]))


class PqmnKeyCheckBudgetTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(1, 0, extra_args=[[pqai_args(ACTIVATION_HEIGHT)] + MEMPOOL_LIMITS])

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

        self.real_proofs(node, bank)

    def role_4_chain(self, node, bank, count):
        """`count` registrations, each with a new collateral and a BLS24-509 key alone, each paid for with the
        collateral of the one before it, in the mempool: as many proofs of role 4 as registrations, on the coins of
        one collateral"""
        fee_txid = bank.sendmany("", {bank.getnewaddress(): 2 for _ in range(count)})
        self.bury_tx(node, fee_txid)
        fee_coins = [coin for coin in bank.listunspent() if coin["txid"] == fee_txid and coin["amount"] == 2]
        assert_equal(len(fee_coins), count)
        bank.lockunspent(False, [{"txid": coin["txid"], "vout": coin["vout"]} for coin in fee_coins])
        address = bank.getnewaddress()
        funding = bank.sendtoaddress(address, 1000.1)
        self.bury_tx(node, funding)
        out = next(o for o in node.getrawtransaction(funding, 1)["vout"] if o["scriptPubKey"].get("address") == address)
        previous = {"txid": funding, "vout": out["n"], "amount": out["value"]}
        raws = []
        for i, fee_coin in enumerate(fee_coins):
            owner, voting, payout, collateral, change = (bank.getnewaddress() for _ in range(5))
            key_id_owner, key_id_voting = hash160_of(bank, owner), hash160_of(bank, voting)
            operator = bytes.fromhex(bank.bls("generate")["public"])
            inputs = [{"txid": previous["txid"], "vout": previous["vout"]}, {"txid": fee_coin["txid"], "vout": fee_coin["vout"]}]
            left = previous["amount"] + fee_coin["amount"] - 1000 - Decimal("0.001")
            tx = tx_from_hex(bank.createrawtransaction(inputs, [{collateral: 1000}, {change: left}]))
            payload = CProRegTx(collateralIndex=0, port=30000 + i, keyIDOwner=key_id_owner, pubKeyOperator=operator,
                                keyIDVoting=key_id_voting, scriptPayout=address_to_scriptpubkey(payout))
            payload.set_inputs_hash(tx)
            key = PqKey(node, ROLE_BLS24_OPERATOR)
            tx.nVersion = 3
            tx.nType = TX_TYPE_PROREG
            tx.vExtraPayload = payload.serialize() + ser_proregtx_pq_section(
                [key.entry(node, ANCHOR_REGISTRATION, registration_anchor(key_id_owner, operator, key_id_voting))])
            signed = bank.signrawtransactionwithwallet(tx.serialize().hex())
            assert signed["complete"]
            raws.append(signed["hex"])
            previous = {"txid": node.sendrawtransaction(signed["hex"]), "vout": 0, "amount": Decimal(1000)}
        return raws

    def headers_on(self, block, count):
        """`block`'s header and `count` headers on top of it, as a peer that announces a chain with more work has them"""
        headers = [CBlockHeader(block)]
        prev, height, time = block.sha256, self.nodes[0].getblockcount() + 2, block.nTime
        for i in range(count):
            header = create_block(prev, create_coinbase(height + i), time + 1 + i // 2, version=block.nVersion)
            header.solve()
            headers.append(CBlockHeader(header))
            prev = header.sha256
        return headers

    def real_proofs(self, node, bank):
        self.log.info("101 registrations with a BLS24-509 key each wait in the mempool")
        raws = self.role_4_chain(node, bank, 101)
        assert_equal(len(node.getrawmempool()), 101)
        tip = node.getbestblockhash()

        self.log.info("A block with all of them is over the budget")
        over = from_hex(CBlock(), block_with(node, *raws))
        over.rehash()
        assert_equal(node.submitblock(over.serialize().hex()), BUDGET_REASON)

        self.log.info("... also when the blocks are read again from disk")
        with node.assert_debug_log([BUDGET_REASON], timeout=60):
            self.restart_node(0, extra_args=self.extra_args[0] + ["-reindex"])
            self.wait_until(lambda: node.getbestblockhash() == tip and not node.getblockchaininfo()["initialblockdownload"])
        force_finish_mnsync(node)
        bank = node.get_wallet_rpc(self.default_wallet_name)
        for raw in raws:
            if tx_from_hex(raw).rehash() not in node.getrawmempool():
                node.sendrawtransaction(raw)

        self.log.info("... and on a node that takes its signatures as valid (-assumevalid) and checks no proof")
        headers = self.headers_on(over, ASSUMED_VALID_DEPTH)
        initialize_datadir(self.options.tmpdir, 1, self.chain)
        self.add_nodes(1, extra_args=[self.extra_args[0]])
        headers[-1].rehash()
        self.start_node(1, extra_args=self.extra_args[0] + [f"-assumevalid={headers[-1].hash}"])
        force_finish_mnsync(self.nodes[1])
        self.connect_nodes(1, 0)
        self.wait_until(lambda: self.nodes[1].getbestblockhash() == tip)
        self.disconnect_nodes(1, 0)
        peer = self.nodes[1].add_p2p_connection(P2PInterface())
        for start in range(0, len(headers), 2000):
            peer.send_and_ping(msg_headers(headers[start:start + 2000]))
        with self.nodes[1].assert_debug_log([BUDGET_REASON]):
            peer.send_message(msg_block(over))
            peer.wait_for_disconnect()
        assert_equal(self.nodes[1].getbestblockhash(), tip)
        self.stop_node(1)

        self.log.info("A miner takes the 100 that fit, and the other transactions it has")
        plain = bank.sendtoaddress(bank.getnewaddress(), 1)
        self.bump_mocktime(10 * 60 + 1, nodes=[node])
        mined = node.getblock(self.generate(node, 1, sync_fun=self.no_op)[0])["tx"]
        assert plain in mined
        assert_equal([txid for txid in mined if txid in [tx_from_hex(raw).rehash() for raw in raws]],
                     [tx_from_hex(raw).rehash() for raw in raws[:100]])
        assert_equal(node.getrawmempool(), [tx_from_hex(raws[100]).rehash()])
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(node.getrawmempool(), [])


if __name__ == '__main__':
    PqmnKeyCheckBudgetTest().main()
