#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the block size limit that follows demand (deployment pqai).

The limit is driven from the floor to the ceiling with real transactions through the mempool and
the miner, and falls back to the floor. On the way, blocks larger than every bound that assumed
2 MB are mined, relayed (compact and whole), served, stored, reindexed, synced by a node that
joins late, pruned and reorganised, and every node's limit is compared at every block with an
implementation of the algorithm in Python. A node without the rules runs beside the others until the
activation block: the latest release where previous releases are available, otherwise this build on
a chain where pqai is not active.
"""

from contextlib import nullcontext
from decimal import Decimal
import os
import re

from test_framework.blocksize import AdaptiveBlockSize, block_from_template, pad_tx_to, split_sizes
from test_framework.messages import (
    CBlock,
    CBlockHeader,
    CCbTx,
    CInv,
    COIN,
    CTxOut,
    MSG_BLOCK,
    MSG_FILTERED_BLOCK,
    MSG_TX,
    NODE_WITNESS,
    from_hex,
    msg_block,
    msg_getdata,
    msg_headers,
    msg_sendcmpct,
    ser_uint256,
)
from test_framework.p2p import P2P_SERVICES, P2PDataStore, P2PInterface
from test_framework.script import CScript, OP_CHECKSIG
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal, assert_greater_than, assert_greater_than_or_equal, assert_raises_rpc_error, initialize_datadir
from test_framework.wallet import MiniWallet, MiniWalletMode

ACTIVATION_HEIGHT = 150
CEILING = 8000000
FLOOR = 2000000
RATE = 10
# Block assembly keeps 1000 bytes for the coinbase and stops 1000 bytes short of the limit, and a
# block may have to hold quorum commitments
FILL_MARGIN = 5000

# Transactions pay this many duffs per byte
FEE_RATE = 2

BLOCK_INTERVAL = 150
# Between the reserve for new blocks at the start of an upload cycle at the floor (576 * 2 MB) and at the
# ceiling (576 * 8 MB)
UPLOAD_TARGET_ARGS = ["-maxuploadtarget=3000m"]

COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-acceptnonstdtxn=1",
    "-limitancestorsize=2000",
    "-limitdescendantsize=2000",
    "-debug=cmpctblock",
    "-whitelist=noban@127.0.0.1",
]
V24_ARGS = ["-testactivationheight=v24@1"]
# 24.0.6 has no height for v24, which is a version bits deployment there: always active, and not read from
# masternode signals, is the same as height 1
V24_ARGS_RELEASE = ["-vbparams=v24:-1:999999999999:0:10:8:6:5:0"]
ADAPTIVE_ARGS = COMMON_ARGS + V24_ARGS + [
    f"-vbparams=pqai:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0",
    f"-adaptiveblocksizeparams={CEILING}:{RATE}:{RATE}",
]


class CompactBlockPeer(P2PInterface):
    """A peer that asked for compact block announcements and remembers which blocks it was sent."""

    def __init__(self):
        super().__init__()
        self.compact_blocks = set()

    def on_cmpctblock(self, message):
        self.compact_blocks.add(message.header_and_shortids.header.rehash())


class TxAnnouncementPeer(P2PInterface):
    """A peer that counts the transactions announced to it and requests none of them."""

    def __init__(self):
        super().__init__()
        self.tx_announcements = 0

    def on_inv(self, message):
        self.tx_announcements += sum(1 for inv in message.inv if inv.type == MSG_TX)


class AdaptiveBlockSizeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        # Node 0 mines, node 1 follows it and node 2 does not have the rules. A fourth node joins late.
        self.num_nodes = 3
        self.extra_args = [ADAPTIVE_ARGS + UPLOAD_TARGET_ARGS, ADAPTIVE_ARGS + UPLOAD_TARGET_ARGS, COMMON_ARGS + V24_ARGS]
        self.rpc_timeout = 480
        # The hex of a transaction or block of this size is longer than one command-line argument may be
        self.supports_cli = False

    def setup_nodes(self):
        release = self.has_previous_releases()
        if release and not os.path.isdir(os.path.join(self.options.previous_releases_path, "v24.0.6")):
            self.log.warning("v24.0.6 is not among the previous releases (see test/get_previous_releases.py): "
                             "the node without the rules runs this build")
            release = False
        if release:
            self.extra_args[2] = COMMON_ARGS + V24_ARGS_RELEASE
        self.add_nodes(self.num_nodes, self.extra_args, versions=[None, None, 24000600 if release else None])
        self.start_nodes()

    # --- helpers ---

    def adaptive_nodes(self):
        return [node for node in self.nodes if node.index != 2 and node.running]

    def sync_adaptive(self, **kwargs):
        self.sync_blocks(self.adaptive_nodes(), **kwargs)

    def make_tx(self, size, *, sigops=0, compressible=False):
        """A transaction of exactly `size` bytes spending one of the pool's coins; its change is returned to the pool by the caller."""
        utxo = self.pool.pop(0)
        fee = Decimal(FEE_RATE * size) / COIN
        tx = self.wallet.create_self_transfer(utxo_to_spend=utxo, fee=fee)
        if sigops:
            tx["tx"].vout.append(CTxOut(0, CScript([OP_CHECKSIG] * sigops)))
        pad_tx_to(tx["tx"], size, compressible=compressible)
        tx["new_utxo"]["txid"] = tx["tx"].hash
        return tx["tx"], tx["new_utxo"]

    def make_txs(self, counted, **kwargs):
        """Transactions of `counted` bytes in all."""
        txs, change = [], []
        for size in split_sizes(counted):
            tx, utxo = self.make_tx(size, **kwargs)
            txs.append(tx)
            change.append(utxo)
        return txs, change

    def fill_mempool(self, node, counted):
        txs, change = self.make_txs(counted)
        for tx in txs:
            node.sendrawtransaction(hexstring=tx.serialize().hex(), maxfeerate=0)
        return txs, change

    def block_of_size(self, node, size, **kwargs):
        """A block on node's tip that serializes to exactly `size` bytes, and the coins it returns."""
        empty = block_from_template(node, [])
        # Blocks built here are of data that compresses, those from the mempool of data that does not
        txs, change = self.make_txs(size - len(empty.serialize()), compressible=True)
        assert len(txs) < 253
        block = block_from_template(node, txs, **kwargs)
        assert_equal(len(block.serialize()), size)
        return block, txs, change

    def return_coins(self, txs):
        """Put back the coins of transactions that will never be mined."""
        for tx in reversed(txs):
            prevout = tx.vin[0].prevout
            value = Decimal(tx.vout[0].nValue + FEE_RATE * len(tx.serialize())) / COIN
            self.pool.insert(0, {"txid": f"{prevout.hash:064x}", "vout": prevout.n, "value": value, "height": 0, "coinbase": False, "confirmations": 1})

    @staticmethod
    def is_stored(node, blockhash):
        try:
            node.getblock(blockhash, 0)
        except JSONRPCException:
            return False
        return True

    def arrival_peers(self, node):
        """A peer that sends node blocks, and one node announces blocks to as compact blocks.

        A peer of the test that carries blocks of megabytes speaks the version 1 transport whatever
        the nodes speak among themselves: the framework's version 2 transport is too slow for them."""
        sender = node.add_p2p_connection(P2PInterface(), supports_v2_p2p=False)
        announced = node.add_p2p_connection(CompactBlockPeer())
        announced.send_and_ping(msg_sendcmpct(announce=True, version=1))
        return sender, announced

    def refused_on_arrival(self, node, peers, block, reason):
        """A block on node's tip is refused when a peer sends it: before it is stored, before it is announced."""
        sender, announced = peers
        tip = node.getbestblockhash()
        # A node announces a block as a compact block to a peer that it knows to have the block's parent
        announced.send_and_ping(msg_headers([from_hex(CBlockHeader(), node.getblockheader(tip, False))]))
        with node.assert_debug_log([reason]):
            sender.send_and_ping(msg_block(block))
        assert_equal(node.getbestblockhash(), tip)
        assert not self.is_stored(node, block.hash)
        announced.sync_with_ping()
        assert block.sha256 not in announced.compact_blocks

    def refused_when_connected(self, node, sender, block, reason):
        """A block on node's tip that is over its own limit and within the ceiling is taken in when
        a peer sends it, and refused when the node connects it."""
        tip = node.getbestblockhash()
        with node.assert_debug_log([reason]):
            sender.send_and_ping(msg_block(block))
        assert_equal(node.getbestblockhash(), tip)
        assert self.is_stored(node, block.hash)
        assert_equal([t["status"] for t in node.getchaintips() if t["hash"] == block.hash], ["invalid"])

    def check_state(self, node, *, active=True):
        """node's view of the next block's limit equals the Python implementation's."""
        limit = node.getblockchaininfo()["blocksizelimit"]
        tmpl = node.getblocktemplate()
        assert_equal(tmpl["sizelimit"], limit)
        cbtx = from_hex(CCbTx(), tmpl["coinbase_payload"])
        if active:
            assert_equal(cbtx.nVersion, 5)
            assert_equal((cbtx.blockSizeControl, cbtx.blockSizeBuffer), self.state)
            assert_equal(limit, self.model.limit(self.state))
            assert_equal(tmpl["sigoplimit"], self.model.sigops_limit(self.state))
        else:
            assert_greater_than(5, cbtx.nVersion)
            assert_equal(limit, FLOOR)
            assert_equal(tmpl["sigoplimit"], FLOOR // 50)
        return limit

    def advance(self, node, blockhash, *, own_counted=None):
        """Check the coinbase of an accepted block against the model and step the model.

        The block counts `own_counted` bytes of the test's transactions and whatever the node
        had to put in the block itself, such as quorum commitments."""
        block = node.getblock(blockhash, 1)
        cbtx = block["cbTx"]
        assert_equal(cbtx["version"], 5)
        assert_equal((cbtx["blockSizeControl"], cbtx["blockSizeBuffer"]), self.state)
        if own_counted is not None:
            assert own_counted <= cbtx["blockSizeCounted"] <= own_counted + 2000
        assert block["size"] <= self.model.limit(self.state)
        # No transaction here has a witness, so the wtxid of each is its txid
        leaves = [ser_uint256(0)] + [ser_uint256(int(txid, 16)) for txid in block["tx"][1:]]
        assert_equal(cbtx["merkleRootWitnesses"], f"{CBlock.get_merkle_root(leaves):064x}")
        self.state = self.model.next(self.state, cbtx["blockSizeCounted"])
        return block

    def mine_from_mempool(self, counted):
        """Mine a block of `counted` bytes of transactions on node 0, relayed to node 1 as a compact block."""
        node = self.nodes[0]
        txs, change = self.fill_mempool(node, counted)
        self.sync_mempools(self.nodes[:2])
        blockhash = self.generate(node, 1, sync_fun=self.no_op)[0]
        self.sync_blocks(self.nodes[:2])
        assert_equal(node.getrawmempool(), [])
        self.pool.extend(change)
        return self.advance(node, blockhash, own_counted=counted)

    def check_tx_announcements(self, node, coins, expected, p2p_idx):
        """Queue a transaction for each coin, and count those node announces to an outbound peer in one interval."""
        # once pqai is active, an outbound peer has to give witnesses
        peer = node.add_outbound_p2p_connection(TxAnnouncementPeer(), p2p_idx=p2p_idx, services=P2P_SERVICES | NODE_WITNESS)
        peer.sync_with_ping()
        change = []
        for coin in coins:
            tx = self.wallet.create_self_transfer(utxo_to_spend=coin)
            node.sendrawtransaction(tx["hex"])
            change.append(tx["new_utxo"])
        peer.sync_with_ping()
        assert_equal(peer.tx_announcements, 0)
        # Mocktime stands still between bumps, so the bump lets exactly one interval pass. Other nodes
        # stay still, so that they do not rebroadcast transactions of their own to node meanwhile.
        self.bump_mocktime(600, nodes=[node])
        peer.wait_until(lambda: peer.tx_announcements > 0)
        peer.sync_with_ping()
        assert_equal(peer.tx_announcements, expected)
        peer.peer_disconnect()
        peer.wait_for_disconnect()
        return change

    def check_upload_reserve(self, node, limit):
        """node keeps one block of limit per block interval left in its upload cycle for new blocks: with the
        bytes left between the reserve at the floor and at the ceiling, it serves historical blocks only at the floor."""
        uploadtarget = node.getnettotals()["uploadtarget"]
        blocks_left = uploadtarget["time_left_in_cycle"] // BLOCK_INTERVAL
        assert_greater_than(uploadtarget["bytes_left_in_cycle"], blocks_left * FLOOR)
        assert_greater_than_or_equal(blocks_left * CEILING, uploadtarget["bytes_left_in_cycle"])
        assert_equal(uploadtarget["serve_historical_blocks"], limit == FLOOR)

    @staticmethod
    def check_filtered_block_refused(node):
        """A filtered block of any age is refused like a historical block."""
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(["historical block serving limit reached"]):
            peer.send_message(msg_getdata([CInv(MSG_FILTERED_BLOCK, int(node.getbestblockhash(), 16))]))
            peer.wait_for_disconnect()

    # --- the test ---

    def run_test(self):
        node, peer = self.nodes[0], self.nodes[1]
        self.model = AdaptiveBlockSize(ceiling=CEILING, gamma_reciprocal=RATE, theta_reciprocal=RATE)
        self.state = self.model.initial()

        self.wallet = MiniWallet(node, mode=MiniWalletMode.RAW_OP_TRUE)
        self.generate(self.wallet, 105, sync_fun=self.no_op)
        announce_coins = self.wallet.send_self_transfer_multi(from_node=node, utxos_to_spend=[self.wallet.get_utxo()], num_outputs=2400)["new_utxos"]
        announce_coins, tip_update_coins = announce_coins[:1200], announce_coins[1200:]
        # A block at the ceiling holds 81 transactions of the largest size a transaction may have
        self.pool = []
        for coinbase in [self.wallet.get_utxo() for _ in range(5)]:
            self.pool.extend(self.wallet.send_self_transfer_multi(from_node=node, utxos_to_spend=[coinbase], num_outputs=50)["new_utxos"])
        self.generate(self.wallet, 1, sync_fun=self.no_op)

        self.log.info("Before activation: 280 transactions are announced to a peer per interval, and 5 more for each 1,000 queued")
        announce_coins = self.check_tx_announcements(node, announce_coins, 285, p2p_idx=0)
        self.generate(self.wallet, ACTIVATION_HEIGHT - 5 - 106, sync_fun=self.no_op)
        self.sync_blocks(self.nodes[:3])
        assert_equal(node.getdeploymentinfo()["deployments"]["v24"]["active"], True)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], False)

        self.log.info("Before activation: today's limit, no state in the coinbase, and a node without the rules follows")
        self.check_state(node, active=False)
        for n in (node, peer):
            self.check_upload_reserve(n, FLOOR)
        txs, change = self.fill_mempool(node, FLOOR - FILL_MARGIN)
        blockhash = self.generate(node, 1, sync_fun=self.no_op)[0]
        self.pool.extend(change)
        block = node.getblock(blockhash, 1)
        assert_equal(block["cbTx"]["version"], 4)
        assert "blockSizeControl" not in block["cbTx"]
        assert_greater_than(block["size"], FLOOR - FILL_MARGIN)
        self.sync_blocks(self.nodes[:3])
        assert_equal(self.nodes[2].getbestblockhash(), blockhash)

        self.log.info("Before activation: a block over 2 MB or over 40,000 signature operations is refused on arrival, as a node without the rules refuses it")
        for n in (node, self.nodes[2]):
            peers = self.arrival_peers(n)
            block, txs, _ = self.block_of_size(node, FLOOR + 1)
            self.refused_on_arrival(n, peers, block, "bad-blk-length")
            self.return_coins(txs)
            tx, _ = self.make_tx(60000, sigops=40001)
            self.refused_on_arrival(n, peers, block_from_template(node, [tx]), "bad-blk-sigops")
            self.return_coins([tx])
            # The peer does hear of a block the node takes
            tip = self.generate(node, 1, sync_fun=self.no_op)[0]
            self.sync_blocks(self.nodes[:3])
            peers[1].wait_until(lambda: int(tip, 16) in peers[1].compact_blocks)
            for p in peers:
                p.peer_disconnect()
                p.wait_for_disconnect()

        self.log.info("Before activation: a block that carries the state is refused")
        block, txs, _ = self.block_of_size(node, FLOOR + 1)
        assert_equal(node.submitblock(block.serialize().hex()), "bad-blk-length")
        self.return_coins(txs)
        block = block_from_template(node, [], change_cbtx=lambda cbtx: setattr(cbtx, "nVersion", 5))
        assert_equal(node.submitblock(block.serialize().hex()), "bad-cbtx-version")
        while node.getblockcount() < ACTIVATION_HEIGHT - 2:
            self.generate(node, 1, sync_fun=self.no_op)
        block, txs, change = self.block_of_size(node, FLOOR)
        assert_equal(node.submitblock(block.serialize().hex()), None)
        self.pool.extend(change)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 1)
        self.sync_blocks(self.nodes[:3])

        self.log.info("Activation: the first block is mined under the initial state")
        assert_equal(self.check_state(node), FLOOR)
        # A block without the state is a valid block to the node without the rules, which must not see it
        self.disconnect_nodes(2, 1)
        block = block_from_template(node, [], change_cbtx=lambda cbtx: setattr(cbtx, "nVersion", 4))
        assert_equal(node.submitblock(block.serialize().hex()), "bad-cbtx-version")
        block, txs, _ = self.block_of_size(node, FLOOR + 1)
        assert_equal(node.submitblock(block.serialize().hex()), "bad-blk-length")
        self.return_coins(txs)
        self.connect_nodes(2, 1)
        self.mine_from_mempool(FLOOR - FILL_MARGIN)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], True)
        assert_greater_than(self.check_state(node), FLOOR + 400000)
        self.check_state(peer)

        self.log.info("The node without the rules refuses the activation block, stays on the block before it and is stopped")
        without = self.nodes[2]
        activation_hash = node.getblockhash(ACTIVATION_HEIGHT)
        self.wait_until(lambda: any(tip["hash"] == activation_hash and tip["status"] == "invalid" for tip in without.getchaintips()))
        assert without.is_node_stopped() is False
        assert_equal(without.getblockcount(), ACTIVATION_HEIGHT - 1)
        assert_equal(without.getbestblockhash(), node.getblockhash(ACTIVATION_HEIGHT - 1))
        self.stop_node(2)

        self.log.info("generateblock commits to the transactions it is given")
        tx, utxo = self.make_tx(50000)
        blockhash = self.generateblock(node, "raw(51)", [tx.serialize().hex()], sync_fun=self.no_op)["hash"]
        self.sync_blocks(self.nodes[:2])
        self.pool.append(utxo)
        self.advance(node, blockhash, own_counted=50000)

        self.log.info("Demand drives the limit to the ceiling; each block is relayed as a compact block")
        fetcher = peer.add_p2p_connection(P2PInterface(), supports_v2_p2p=False)
        submitter = node.add_p2p_connection(P2PDataStore(), supports_v2_p2p=False)
        checked_rules = False
        while self.model.limit(self.state) < CEILING:
            limit = self.check_state(node)
            if limit > 3600000 and not checked_rules:
                checked_rules = True
                self.check_whole_block_relay(node, peer, submitter, fetcher)
                self.check_rules_at(node, self.model.limit(self.state))
                self.sync_blocks(self.nodes[:2])
                self.check_order_of_arrival()
                continue
            with peer.assert_debug_log(["Successfully reconstructed block"], timeout=60) if limit > 3000000 else nullcontext():
                block = self.mine_from_mempool(limit - FILL_MARGIN)
            assert_greater_than(block["size"], limit - FILL_MARGIN)
            self.check_state(peer)
        assert checked_rules
        assert_equal(self.check_state(node), CEILING)
        self.log.info(f"The ceiling was reached at height {node.getblockcount()}")

        self.log.info("At the ceiling: a block of exactly 8 MB is accepted, one byte more is not, and the limit stays")
        block, txs, _ = self.block_of_size(node, CEILING + 1)
        assert_equal(node.submitblock(block.serialize().hex()), "bad-blk-length")
        self.return_coins(txs)
        block, txs, change = self.block_of_size(node, CEILING)
        assert_equal(node.submitblock(block.serialize().hex()), None)
        self.pool.extend(change)
        self.advance(node, block.hash)
        self.sync_blocks(self.nodes[:2])
        assert_equal(self.check_state(node), CEILING)
        # Enough of them to fill the first block file, which the pruning node will delete
        for _ in range(8):
            self.mine_from_mempool(CEILING - FILL_MARGIN)
        assert_equal(self.check_state(peer), CEILING)
        ceiling_tip = node.getbestblockhash()

        self.log.info("Stored and loaded: a reindex, a reindex of the chainstate and a restart keep the chain and the limit")
        # A noban peer may exceed the upload target, so one of the runs has none
        for args in (["-reindex"], ["-reindex-chainstate", "-nowhitelist"], []):
            self.restart_node(1, ADAPTIVE_ARGS + UPLOAD_TARGET_ARGS + args)
            self.wait_until(lambda: peer.getbestblockhash() == ceiling_tip, timeout=240)
            assert_equal(self.check_state(peer), CEILING)
            if "-nowhitelist" in args:
                self.check_filtered_block_refused(peer)

        self.log.info("At the ceiling, after a restart without a new block: the reserve for new blocks and the transactions announced per interval scale with the limit")
        self.check_upload_reserve(peer, CEILING)
        self.check_tx_announcements(peer, announce_coins, 1125, p2p_idx=1)
        self.connect_nodes(1, 0)

        initialize_datadir(self.options.tmpdir, 3, self.chain, self.disable_autoconnect)
        self.add_nodes(1, [ADAPTIVE_ARGS])
        late = self.nodes[3]
        self.log.info("The regtest-only parameters take exactly a ceiling and two reciprocals the algorithm can run with")
        for value in ("8000000:10", "8000000:10:10:10", "1999999:10:10", "8000000:0:10", "8000000:10:x"):
            late.assert_start_raises_init_error(
                extra_args=COMMON_ARGS + V24_ARGS + [f"-adaptiveblocksizeparams={value}"],
                expected_msg=re.escape(f"Invalid -adaptiveblocksizeparams=<ceiling>:<gammareciprocal>:<thetareciprocal> ({value})"),
                match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("A node that joins late syncs through the activation and the largest blocks")
        self.start_node(3)
        assert_equal(late.getblockcount(), 0)
        self.connect_nodes(3, 0)
        self.sync_adaptive(timeout=240)
        assert_equal(self.check_state(late), CEILING)

        self.log.info("At the ceiling, on a node that connected every block since it started: the reserve for new blocks and the transactions announced per interval scale with the limit")
        self.check_upload_reserve(node, CEILING)
        self.check_tx_announcements(node, tip_update_coins, 1125, p2p_idx=2)
        # Node 1 may not have relayed its transactions: each node mines its own
        for miner in (node, peer):
            blockhash = self.generate(miner, 1, sync_fun=self.no_op)[0]
            self.sync_adaptive()
            self.advance(node, blockhash)

        self.log.info("Without demand the limit falls back to the floor")
        blocks_down = 0
        while self.model.limit(self.state) > FLOOR:
            previous = self.model.limit(self.state)
            for blockhash in self.generate(node, 3, sync_fun=self.no_op):
                self.advance(node, blockhash, own_counted=0)
            blocks_down += 3
            assert self.model.limit(self.state) < previous
            self.check_state(node)
        self.sync_adaptive()
        assert_equal(self.state, self.model.initial())
        for n in self.adaptive_nodes():
            assert_equal(self.check_state(n), FLOOR)
        self.check_upload_reserve(node, FLOOR)
        self.log.info(f"The floor was reached after {blocks_down} empty blocks")

        self.reorganise_across_limit_change()
        self.reorganise_across_activation()
        self.prune()

    def check_rules_at(self, node, limit):
        self.log.info(f"At a limit of {limit}: the block's own limit and the commitment are enforced")
        peers = self.arrival_peers(node)
        block, txs, _ = self.block_of_size(node, limit + 1)
        assert_greater_than(CEILING, limit + 1)
        self.refused_when_connected(node, peers[0], block, "bad-blk-length")
        self.return_coins(txs)
        # Only the ceiling bounds a block when it arrives
        block, txs, _ = self.block_of_size(node, CEILING + 1)
        self.refused_on_arrival(node, peers, block, "bad-blk-length")
        self.return_coins(txs)
        for field, delta, reason in (("blockSizeControl", 1, "bad-cbtx-blocksize-state"), ("blockSizeBuffer", -1, "bad-cbtx-blocksize-state"),
                                     ("blockSizeCounted", 1, "bad-cbtx-blocksize-counted"), ("nVersion", 1, "bad-cbtx-version")):
            block = block_from_template(node, [], change_cbtx=lambda cbtx: setattr(cbtx, field, getattr(cbtx, field) + delta))
            assert_equal(node.submitblock(block.serialize().hex()), reason)
        # The 20 bytes of the state end the payload: neither fewer nor more
        for change_payload in (lambda payload: payload[:-1], lambda payload: payload + b"\x00"):
            block = block_from_template(node, [], change_payload=change_payload)
            assert_equal(node.submitblock(block.serialize().hex()), "bad-cbtx-payload")

        self.log.info("Signature operations follow the limit")
        sigops_limit = limit // 50
        assert_greater_than(sigops_limit, 40000 + 20000)
        tx, _ = self.make_tx(99000, sigops=sigops_limit + 1)
        self.refused_when_connected(node, peers[0], block_from_template(node, [tx]), "bad-blk-sigops")
        self.return_coins([tx])
        tx, utxo = self.make_tx(99000, sigops=sigops_limit)
        block = block_from_template(node, [tx])
        assert_equal(node.submitblock(block.serialize().hex()), None)
        self.pool.append(utxo)
        self.advance(node, block.hash, own_counted=99000)
        peers[1].wait_until(lambda: block.sha256 in peers[1].compact_blocks)
        for p in peers:
            p.peer_disconnect()
            p.wait_for_disconnect()

    def check_order_of_arrival(self):
        """A block over its limit and within the ceiling, on a parent the node has or has not connected yet.

        Either node takes the block in when it arrives and refuses it when it connects it: the one
        that has the parent at once, the one that knows only the parent's header when the parent
        arrives. Both end on the same tip with the child marked invalid."""
        first, second = self.nodes[0], self.nodes[1]
        self.log.info("A block over its limit is refused by a node whatever the order in which it and its parent arrive")
        self.disconnect_nodes(1, 0)
        parent = block_from_template(first, [])
        assert_equal(first.submitblock(parent.serialize().hex()), None)
        self.advance(first, parent.hash)
        limit = self.check_state(first)
        child, txs, _ = self.block_of_size(first, limit + 1)
        self.return_coins(txs)

        peers = self.arrival_peers(first)
        self.refused_when_connected(first, peers[0], child, "bad-blk-length")

        sender, announced = self.arrival_peers(second)
        announced.send_and_ping(msg_headers([from_hex(CBlockHeader(), second.getblockheader(second.getbestblockhash(), False))]))
        sender.send_and_ping(msg_headers([CBlockHeader(parent)]))
        sender.send_and_ping(msg_block(child))
        assert self.is_stored(second, child.hash)
        assert_equal(second.getbestblockhash(), f"{parent.hashPrevBlock:064x}")
        with second.assert_debug_log(["bad-blk-length"]):
            sender.send_and_ping(msg_block(parent))
            self.wait_until(lambda: second.getbestblockhash() == parent.hash)
        announced.sync_with_ping()
        assert child.sha256 not in announced.compact_blocks
        assert parent.sha256 in announced.compact_blocks

        for n in (first, second):
            assert_equal(n.getbestblockhash(), parent.hash)
            assert_equal([tip["status"] for tip in n.getchaintips() if tip["hash"] == child.hash], ["invalid"])
        for p in list(peers) + [sender, announced]:
            p.peer_disconnect()
            p.wait_for_disconnect()
        self.connect_nodes(1, 0)
        self.sync_blocks(self.nodes[:2])
        self.check_state(second)

    def check_whole_block_relay(self, node, peer, submitter, fetcher):
        limit = self.check_state(node)
        self.log.info(f"A block of {limit} bytes arrives whole over P2P and is served whole")
        block, txs, change = self.block_of_size(node, limit)
        submitter.send_blocks_and_test([block], node, success=True, timeout=120)
        self.pool.extend(change)
        self.advance(node, block.hash)
        # The peer has none of its transactions, so the compact block is completed by a request for them
        self.sync_blocks(self.nodes[:2])
        fetcher.send_and_ping(msg_getdata([CInv(MSG_BLOCK, block.sha256)]))
        fetcher.wait_until(lambda: "block" in fetcher.last_message and fetcher.last_message["block"].block.rehash() == block.sha256, timeout=120)
        assert_equal(len(fetcher.last_message["block"].block.serialize()), limit)

    def reorganise_across_limit_change(self):
        node, peer = self.nodes[0], self.nodes[1]
        self.log.info("A reorganisation from a chain whose limit rose to a longer one whose limit did not")
        self.disconnect_nodes(1, 0)
        self.disconnect_nodes(3, 0)
        self.connect_nodes(3, 1)
        fork_state = self.state
        for _ in range(3):
            txs, change = self.fill_mempool(node, self.model.limit(self.state) - FILL_MARGIN)
            self.advance(node, self.generate(node, 1, sync_fun=self.no_op)[0])
            self.pool.extend(change)
        risen_state, risen_tip = self.state, node.getbestblockhash()
        assert_greater_than(self.check_state(node), FLOOR + 800000)
        self.generate(peer, 5, sync_fun=lambda: self.sync_blocks([peer, self.nodes[3]]))
        quiet_first = peer.getblockhash(peer.getblockcount() - 4)
        self.connect_nodes(1, 0)
        self.sync_adaptive()
        self.state = fork_state
        for n in self.adaptive_nodes():
            assert_equal(self.check_state(n), FLOOR)

        self.log.info("The abandoned blocks' transactions are mined again, in blocks over the limit the other nodes' tip had")
        assert_greater_than(len(node.getrawmempool()), 5)
        while node.getrawmempool():
            self.advance(node, self.generate(node, 1, sync_fun=self.no_op)[0])
        long_state, long_tip = self.state, node.getbestblockhash()
        assert_greater_than(self.model.limit(self.state), FLOOR + 400000)
        self.sync_adaptive()
        for n in self.adaptive_nodes():
            self.check_state(n)
        self.recompute_from_chain(node)

        self.log.info("And back to the chain whose limit rose, and forth again")
        node.invalidateblock(quiet_first)
        assert_equal(node.getbestblockhash(), risen_tip)
        self.state = risen_state
        self.check_state(node)
        self.recompute_from_chain(node)
        node.reconsiderblock(quiet_first)
        assert_equal(node.getbestblockhash(), long_tip)
        self.state = long_state
        self.check_state(node)
        self.recompute_from_chain(node)

    def recompute_from_chain(self, node):
        """The state after node's tip, recomputed from every block since activation."""
        state = self.model.initial()
        for height in range(ACTIVATION_HEIGHT, node.getblockcount() + 1):
            block = node.getblock(node.getblockhash(height), 1)
            cbtx = block["cbTx"]
            assert_equal((cbtx["blockSizeControl"], cbtx["blockSizeBuffer"]), state)
            assert block["size"] <= self.model.limit(state)
            # The block is its header, its transaction count, its coinbase and what the coinbase counts
            assert_greater_than(block["size"], cbtx["blockSizeCounted"] + 80)
            state = self.model.next(state, cbtx["blockSizeCounted"])
        assert_equal(state, self.state)

    def reorganise_across_activation(self):
        node, late = self.nodes[0], self.nodes[3]
        self.log.info("A reorganisation across the activation height, and back")
        old_tip, old_state = node.getbestblockhash(), self.state
        self.disconnect_nodes(1, 0)
        last_before = node.getblockhash(ACTIVATION_HEIGHT - 1)
        node.invalidateblock(last_before)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 2)
        self.check_state(node, active=False)
        # Keep what the disconnected blocks returned to the mempool out of the new branch
        for txid in node.getrawmempool():
            node.prioritisetransaction(txid, -100 * COIN)
        self.generate(node, 1, sync_fun=self.no_op)
        self.state = self.model.initial()
        assert_equal(self.check_state(node), FLOOR)
        self.advance(node, self.generate(node, 1, sync_fun=self.no_op)[0], own_counted=0)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT)
        self.check_state(node)
        self.recompute_from_chain(node)
        node.reconsiderblock(last_before)
        assert_equal(node.getbestblockhash(), old_tip)
        self.state = old_state
        self.check_state(node)
        self.recompute_from_chain(node)
        assert_equal(node.getrawmempool(), [])
        self.connect_nodes(1, 0)
        self.sync_adaptive()
        self.check_state(late)

    def prune(self):
        node, late = self.nodes[0], self.nodes[3]
        self.log.info("A pruned node follows the limit without the blocks it came from")
        self.generate(node, 1300 - node.getblockcount(), sync_fun=self.no_op)
        self.sync_adaptive(timeout=240)
        self.state = self.model.initial()
        assert_equal(self.check_state(node), FLOOR)
        self.restart_node(3, ADAPTIVE_ARGS + ["-prune=1"])
        assert_greater_than(late.pruneblockchain(1000), ACTIVATION_HEIGHT + 5)
        assert_raises_rpc_error(-1, "Block not available (pruned data)", late.getblock, late.getblockhash(ACTIVATION_HEIGHT + 5))
        self.connect_nodes(3, 0)
        for _ in range(3):
            txs, change = self.fill_mempool(node, self.model.limit(self.state) - FILL_MARGIN)
            self.advance(node, self.generate(node, 1, sync_fun=self.no_op)[0])
            self.pool.extend(change)
        self.sync_adaptive(timeout=240)
        assert_greater_than(self.check_state(late), FLOOR + 800000)
        self.restart_node(3, ADAPTIVE_ARGS + ["-prune=1"])
        self.check_state(late)


if __name__ == '__main__':
    AdaptiveBlockSizeTest().main()
