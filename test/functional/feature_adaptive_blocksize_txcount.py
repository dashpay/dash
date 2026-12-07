#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test blocks with more transactions than any 2 MB block can hold.

Compact blocks (BIP 152) index a block's transactions with 16 bits. Under a 2 MB limit no block
has more than 33,333 transactions. Under the adaptive limit a block can have more than 65,535:
such a block must be announced by header, served whole, and its transactions provable, and the
block with exactly 65,535 transactions must still travel as a compact block.
"""

from test_framework.blocksize import block_from_template, pad_tx_to, split_sizes
from test_framework.messages import (
    CBlockHeader,
    CInv,
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    MSG_CMPCT_BLOCK,
    from_hex,
    msg_getdata,
    msg_headers,
    msg_sendcmpct,
)
from test_framework.p2p import P2PDataStore, P2PInterface
from test_framework.script import CScript, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.wallet import MiniWallet, MiniWalletMode

ACTIVATION_HEIGHT = 110
CEILING = 8000000
COMPACT_BLOCK_MAX_TXS = 0xffff
FANOUT_OUTPUTS = 9000
FANOUT_VALUE = COIN // 2000

ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-vbparams=v24:0:999999999999:0:10:8:6:5:0",
    # The limit reaches the ceiling with the second full block
    f"-vbparams=pqai:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0",
    f"-adaptiveblocksizeparams={CEILING}:1:1",
    "-whitelist=noban@127.0.0.1",
]


class AdaptiveBlockSizeTxCountTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [ARGS, ARGS]
        self.rpc_timeout = 480
        # Transactions of this size do not fit a command line
        self.supports_cli = False

    def spend(self, prevout, value, outputs):
        tx = CTransaction()
        tx.vin = [CTxIn(prevout)]
        tx.vout = [CTxOut(value, CScript([OP_TRUE])) for _ in range(outputs)]
        tx.rehash()
        return tx

    def padding_txs(self, counted):
        """Transactions of `counted` bytes in all, spending the padding coin along a chain."""
        txs = []
        for size in split_sizes(counted):
            self.padding_value -= 1000
            tx = pad_tx_to(self.spend(self.padding_coin, self.padding_value, 1), size)
            self.padding_coin = COutPoint(tx.sha256, 0)
            txs.append(tx)
        return txs

    @staticmethod
    def announced_plainly(connection, block):
        """Whether the block was announced to the connection by header or by inventory."""
        headers = connection.last_message.get("headers")
        inv = connection.last_message.get("inv")
        return (headers is not None and any(header.rehash() == block.sha256 for header in headers.headers)) or \
               (inv is not None and any(item.hash == block.sha256 for item in inv.inv))

    def submit(self, block):
        self.submitter.send_blocks_and_test([block], self.nodes[0], success=True, timeout=240)

    def received(self, msgtype):
        """Bytes of this message type node 1 has received from node 0."""
        return sum(peer["bytesrecv_per_msg"].get(msgtype, 0) for peer in self.nodes[1].getpeerinfo())

    def run_test(self):
        node, peer = self.nodes
        wallet = MiniWallet(node, mode=MiniWalletMode.RAW_OP_TRUE)
        self.generate(wallet, ACTIVATION_HEIGHT - 2)
        assert_equal(node.getdeploymentinfo()["deployments"]["v24"]["active"], True)
        # The framework's version 2 transport is too slow for blocks of megabytes
        self.submitter = node.add_p2p_connection(P2PDataStore(), supports_v2_p2p=False)

        self.log.info("Create the coins: 72,000 anyone-can-spend outputs, in the last block before activation")
        coins = []
        fanouts = []
        for _ in range(8):
            utxo = wallet.get_utxo()
            tx = self.spend(COutPoint(int(utxo["txid"], 16), utxo["vout"]), FANOUT_VALUE, FANOUT_OUTPUTS)
            fanouts.append(tx)
            coins.extend((COutPoint(tx.sha256, n), FANOUT_VALUE) for n in range(FANOUT_OUTPUTS))
        utxo = wallet.get_utxo()
        self.padding_coin = COutPoint(int(utxo["txid"], 16), utxo["vout"])
        self.padding_value = int(utxo["value"] * COIN)
        self.submit(block_from_template(node, fanouts))
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 1)

        self.log.info("A peer that asked for compact block announcements gets one for an ordinary block")
        announced = node.add_p2p_connection(P2PInterface())
        announced.send_and_ping(msg_sendcmpct(announce=True, version=1))
        # The node announces a block this way to a peer that it knows to have the block's parent
        announced.send_and_ping(msg_headers([from_hex(CBlockHeader(), node.getblockheader(node.getbestblockhash(), False))]))
        ordinary = self.generate(node, 1)[0]
        announced.wait_until(lambda: "cmpctblock" in announced.last_message and
                             announced.last_message["cmpctblock"].header_and_shortids.header.rehash() == int(ordinary, 16))

        self.log.info("Two full blocks take the limit to the ceiling")
        for _ in range(2):
            limit = node.getblockchaininfo()["blocksizelimit"]
            self.submit(block_from_template(node, self.padding_txs(limit - 2000)))
        assert_equal(node.getblockchaininfo()["blocksizelimit"], CEILING)
        self.sync_blocks()

        self.log.info("A block of 65,537 transactions is accepted, announced by header and served whole")
        # The template may hold transactions of its own, such as quorum commitments
        own = len(block_from_template(node, []).vtx)
        txs = [self.spend(outpoint, value - 1000, 1) for outpoint, value in coins[:COMPACT_BLOCK_MAX_TXS + 2 - own]]
        assert_equal(len(txs[0].serialize()), 61)
        block = block_from_template(node, txs)
        assert_equal(len(block.vtx), COMPACT_BLOCK_MAX_TXS + 2)
        before = {msgtype: self.received(msgtype) for msgtype in ("block", "cmpctblock", "blocktxn")}
        self.submit(block)
        self.sync_blocks()
        assert_equal(peer.getblock(block.hash, 1)["nTx"], COMPACT_BLOCK_MAX_TXS + 2)
        assert_greater_than(self.received("block") - before["block"], len(block.serialize()) - 1)
        assert_equal(self.received("cmpctblock"), before["cmpctblock"])
        assert_equal(self.received("blocktxn"), before["blocktxn"])
        announced.sync_with_ping()
        assert announced.last_message["cmpctblock"].header_and_shortids.header.rehash() != block.sha256
        announced.wait_until(lambda: self.announced_plainly(announced, block))
        announced.send_and_ping(msg_getdata([CInv(MSG_CMPCT_BLOCK, block.sha256)]))
        announced.wait_until(lambda: "block" in announced.last_message and announced.last_message["block"].block.rehash() == block.sha256, timeout=120)
        assert announced.last_message["cmpctblock"].header_and_shortids.header.rehash() != block.sha256

        self.log.info("A transaction of that block can be proven in it")
        for tx in (txs[0], txs[-1]):
            proof = node.gettxoutproof([tx.hash], block.hash)
            assert_equal(peer.verifytxoutproof(proof), [tx.hash])

        self.log.info("A block of exactly 65,535 transactions still travels as a compact block")
        own = len(block_from_template(node, []).vtx)
        txs = [self.spend(COutPoint(tx.sha256, 0), tx.vout[0].nValue - 1000, 1) for tx in txs[:COMPACT_BLOCK_MAX_TXS - own]]
        block = block_from_template(node, txs)
        assert_equal(len(block.vtx), COMPACT_BLOCK_MAX_TXS)
        announced.send_and_ping(msg_headers([from_hex(CBlockHeader(), node.getblockheader(node.getbestblockhash(), False))]))
        before = {msgtype: self.received(msgtype) for msgtype in ("block", "cmpctblock", "blocktxn")}
        self.submit(block)
        self.sync_blocks()
        assert_equal(self.received("block"), before["block"])
        assert_greater_than(self.received("cmpctblock"), before["cmpctblock"])
        # None of its transactions was in a mempool, so all of them were requested by index
        assert_greater_than(self.received("blocktxn") - before["blocktxn"], 61 * len(txs))
        announced.wait_until(lambda: announced.last_message["cmpctblock"].header_and_shortids.header.rehash() == block.sha256)
        assert_equal(len(announced.last_message["cmpctblock"].header_and_shortids.shortids), COMPACT_BLOCK_MAX_TXS - 1)

        self.log.info("Both blocks survive a reindex")
        tip = node.getbestblockhash()
        self.restart_node(1, ARGS + ["-reindex"])
        self.wait_until(lambda: peer.getbestblockhash() == tip, timeout=240)
        assert_equal(peer.getblockchaininfo()["blocksizelimit"], CEILING)


if __name__ == '__main__':
    AdaptiveBlockSizeTxCountTest().main()
