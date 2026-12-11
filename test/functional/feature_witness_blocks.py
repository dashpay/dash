#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test blocks whose transactions have witnesses (deployment pqai2).

An input that has a witness commits to it with a scriptSig of OP_RETURN and a hash, which fails
every script: until an output type is spent through a witness, no transaction with a witness is
valid. So this test gives a chain with such a transaction to nodes that are told to assume it
valid (-assumevalid), which skip scripts below that block and nothing else:

- a node that checks scripts refuses the copies of the block as it should: a copy with a witness
  before witnesses are active, and without one or with another once they are, none of which is
  held against the block, and the block itself for its script;
- the nodes that assume the block valid ask a peer that sends witnesses for it with its witnesses
  and no other peer, do not take it without them, connect it, store it with its witnesses, keep it
  over a restart and a -reindex, find the transaction after the witness through the transaction
  index, serve the block with or without witnesses as a peer asks for it, and prune it;
- RPC and REST show the witnesses of the block's transactions decoded, and give the block and its
  transactions in hex without witnesses, or with them under -rpcserialversion=1, as the raw
  topics of ZMQ do under -zmqserialversion=1;
- a wallet that the transaction pays finds it by a rescan, stores it with its witnesses, keeps it
  over a restart and gives its hex as RPC does; a wallet on the pruning node imports it without
  its witness through importprunedfunds and takes it whole when it is given, as a legacy wallet
  does from the rescan of importwallet.
"""

from decimal import Decimal
import http.client
import json
import urllib.parse

from test_framework.blocktools import create_block, create_coinbase
from test_framework.descriptors import descsum_create
from test_framework.messages import (
    BlockTransactions,
    BlockTransactionsRequest,
    CBlock,
    CBlockHeader,
    CInv,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    CTxWitness,
    COIN,
    HeaderAndShortIDs,
    MSG_BLOCK,
    MSG_CMPCT_BLOCK,
    MSG_WITNESS_FLAG,
    from_hex,
    msg_block,
    msg_blocktxn,
    msg_cmpctblock,
    msg_getblocktxn,
    msg_getdata,
    msg_headers,
    msg_no_witness_block,
    ser_string,
)
from test_framework.p2p import P2PDataStore, P2PInterface, p2p_lock
from test_framework.script import CScript, OP_TRUE, witness_commitment_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, p2p_port, set_node_times
from test_framework.wallet_util import get_generate_key

# Witnesses are active from this height, by miners' signals
ACTIVATION_HEIGHT = 110
SIGNAL_VERSION = 0x20000000 | (1 << 17)
# -assumevalid skips scripts only below two weeks' worth of blocks
BURY = 8400
MAX_BLOCK_WITNESS_SIZE = 4000000
# The block size limit's ceiling of 8 MB and three quarters of the witness bytes a block may have
MAX_BLOCK_SERIALIZED_SIZE = 11000000
WALLET_FLAG_WITNESS_TXS = 1 << 48


class ChainPeer(P2PDataStore):
    """A peer that has the chain, sends its headers and remembers how each block was asked for."""

    def __init__(self, blocks, *, version=None, without_witnesses=False, quiet=False):
        super().__init__()
        self.version = version
        self.without_witnesses = without_witnesses
        # Whether it sends headers only when the test tells it to. The node drops a peer that
        # leaves witnesses out for its first block.
        self.quiet = quiet or without_witnesses
        self.requested = {}
        for block in blocks:
            self.block_store[block.sha256] = block
        self.last_block_hash = blocks[-1].sha256

    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        if self.version is not None:
            self.on_connection_send_msg.nVersion = self.version

    def on_getheaders(self, message):
        if not self.quiet:
            super().on_getheaders(message)

    def on_getheaders2(self, message):
        if not self.quiet:
            super().on_getheaders2(message)

    def on_getdata(self, message):
        for inv in message.inv:
            self.requested[inv.hash] = inv.type
            if inv.hash in self.block_store:
                send = msg_no_witness_block if self.without_witnesses else msg_block
                self.send_message(send(self.block_store[inv.hash]))

    def send_header_for_blocks(self, new_blocks):
        for start in range(0, len(new_blocks), 2000):
            headers_message = msg_headers()
            headers_message.headers = [CBlockHeader(b) for b in new_blocks[start:start + 2000]]
            self.send_message(headers_message)


class WitnessBlocksTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.common_args = [
            "-dip3params=9000:9000",
            "-testactivationheight=v20@9000",
            "-testactivationheight=mn_rr@9000",
            "-checkblockindex=0",
            f"-vbparams=pqai2:0:999999999999:{ACTIVATION_HEIGHT}:1:1:1:5:0",
        ]
        self.extra_args = [self.common_args] * 3
        self.rpc_timeout = 240

    def setup_network(self):
        self.add_nodes(3)
        # The other nodes are started once the block they are to assume valid exists
        self.start_node(0, extra_args=self.common_args)

    def next_block(self, txs=None):
        self.height += 1
        block = create_block(self.tip, create_coinbase(self.height), self.block_time, version=SIGNAL_VERSION, txlist=txs)
        block.solve()
        self.block_time += 1
        return block

    def extend(self, block):
        self.blocks.append(block)
        self.tip = block.sha256

    def spend(self, coinbase_block, stack, script_pubkey=None):
        """A transaction that spends the block's coinbase with this witness."""
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(coinbase_block.vtx[0].sha256, 0), scriptSig=witness_commitment_script(stack)))
        tx.vout.append(CTxOut(49 * 100000000, script_pubkey or CScript([OP_TRUE])))
        tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        tx.calc_sha256()
        return tx

    def rest(self, node, uri):
        url = urllib.parse.urlparse(node.url)
        connection = http.client.HTTPConnection(url.hostname, url.port)
        connection.request("GET", "/rest" + uri)
        response = connection.getresponse()
        assert_equal(response.status, 200)
        return response.read()

    def has_zmq(self):
        try:
            import zmq  # noqa
        except ImportError:
            return False
        return self.is_zmq_compiled()

    def subscribe_to_transactions(self, address):
        import zmq
        socket = zmq.Context.instance().socket(zmq.SUB)
        socket.setsockopt(zmq.RCVHWM, 0)
        socket.setsockopt(zmq.SUBSCRIBE, b"rawtx")
        socket.set(zmq.RCVTIMEO, 60000)
        monitor = socket.get_monitor_socket(zmq.EVENT_CONNECTED)
        socket.connect(address)
        assert monitor.poll(60000)
        socket.disable_monitor()
        return socket

    def published(self, socket, tx):
        """The transaction as the node published it when it connected the block."""
        while True:
            _, body, _ = socket.recv_multipart()
            if body in (tx.serialize_with_witness(), tx.serialize_without_witness()):
                return body

    def tip_status(self, node, block):
        return [tip["status"] for tip in node.getchaintips() if tip["hash"] == block.hash]

    def announce(self, coinbase_block, stack, version=None):
        """A peer announces a block on the tip with a compact block."""
        announced = self.next_block([self.spend(coinbase_block, stack)])
        self.height -= 1
        announcer = self.nodes[0].add_p2p_connection(ChainPeer([announced], version=version, quiet=True))
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(announced)
        announcer.send_and_ping(msg_cmpctblock(compact.to_p2p()))
        return announced, announcer

    def asked_for(self, peer, block):
        """Wait until the peer was asked for the block. A peer that then sends a block that is
        invalid is dropped for it, so this does not ask the peer whether it is still connected."""
        self.wait_until(lambda: block.sha256 in peer.requested)

    def answer(self, announcer, announced, tx):
        announcer.wait_until(lambda: "getblocktxn" in announcer.last_message)
        assert_equal(announcer.last_message["getblocktxn"].block_txn_request.blockhash, announced.sha256)
        reply = msg_blocktxn()
        reply.block_transactions = BlockTransactions(announced.sha256, [tx])
        announcer.send_message(reply)

    def test_compact_block_before_activation(self, stack):
        self.log.info("A peer that sends a witness for a compact block before witnesses are active is dropped")
        node = self.nodes[0]
        # (compact blocks are for a node whose tip is recent)
        node.setmocktime(self.block_time)
        announced, announcer = self.announce(self.blocks[10], stack)
        # (for the transactions it sends, and not for the block: it has none to send)
        del announcer.block_store[announced.sha256]
        self.answer(announcer, announced, announced.vtx[1])
        announcer.wait_for_disconnect()
        assert_equal(self.tip_status(node, announced), ["headers-only"])
        # A peer that prefills such a transaction has sent it with the compact block: nothing is
        # made of that copy, and the peer is asked for the block, which it sends as it is
        announcer = node.add_p2p_connection(ChainPeer([announced], without_witnesses=True))
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(announced, prefill_list=[0, 1])
        with node.assert_debug_log([], unexpected_msgs=["bad-witness-premature"]):
            announcer.send_message(msg_cmpctblock(compact.to_p2p()))
            self.asked_for(announcer, announced)
            assert_equal(announcer.requested, {announced.sha256: MSG_BLOCK})
            self.wait_until(lambda: self.tip_status(node, announced) == ["invalid"])
        set_node_times(self.nodes[:1], self.mocktime)

    def test_compact_blocks(self, block, stack):
        """The node has `block` as its most recent block: it failed its script after it was stored."""
        self.log.info("Transactions of a compact block travel with their witnesses between peers that send them")
        node = self.nodes[0]
        with_witness = block.vtx[1]
        request = msg_getblocktxn()
        request.block_txn_request = BlockTransactionsRequest(block.sha256, [1])
        peer = node.add_p2p_connection(P2PInterface())
        peer.send_and_ping(request)
        assert_equal([tx.serialize() for tx in peer.last_message["blocktxn"].block_transactions.transactions], [with_witness.serialize()])
        # A peer from before witnesses is answered as for a getdata for the block, which the node
        # does not serve: it failed
        old = node.add_p2p_connection(ChainPeer([block], version=70242, quiet=True))
        with node.assert_debug_log([f"ignoring request from peer={node.getpeerinfo()[-1]['id']} for old block that isn't in the main chain"]):
            old.send_and_ping(request)
        assert "blocktxn" not in old.last_message and "block" not in old.last_message

        # Other blocks at the height of `block`, for a node whose tip is recent
        self.height -= 1
        node.setmocktime(self.block_time)
        announced, announcer = self.announce(self.blocks[5], stack)
        self.answer(announcer, announced, announced.vtx[1])
        self.wait_until(lambda: self.tip_status(node, announced) == ["invalid"])
        assert "getdata" not in announcer.last_message

        self.log.info("A peer that leaves a witness out of them is asked for the block, and one that sends another is dropped")
        announced, announcer = self.announce(self.blocks[6], stack)
        left_out = CTransaction(announced.vtx[1])
        left_out.wit = CTxWitness()
        # (at once: the copy that lacks the witness is not given to validation first)
        with node.assert_debug_log([], unexpected_msgs=["bad-witness-missing"]):
            self.answer(announcer, announced, left_out)
            self.asked_for(announcer, announced)
        assert_equal(announcer.requested, {announced.sha256: MSG_BLOCK | MSG_WITNESS_FLAG})
        self.wait_until(lambda: self.tip_status(node, announced) == ["invalid"])

        announced, announcer = self.announce(self.blocks[7], stack)
        another = CTransaction(announced.vtx[1])
        another.wit.vtxinwit[0].scriptWitness.stack = stack[:2] + [b"\xd0"]
        self.answer(announcer, announced, another)
        announcer.wait_for_disconnect()
        assert_equal(self.tip_status(node, announced), ["headers-only"])

        # also where what it sends is not the block's transaction, so that the block cannot be put together
        announced, announcer = self.announce(self.blocks[13], stack)
        another = self.spend(self.blocks[14], stack)
        another.wit.vtxinwit[0].scriptWitness.stack = stack[:2] + [b"\xd0"]
        self.answer(announcer, announced, another)
        announcer.wait_for_disconnect()
        assert_equal(self.tip_status(node, announced), ["headers-only"])
        # A transaction that is whole and is not the block's is no fault of its sender: it is asked for the block
        announced, announcer = self.announce(self.blocks[15], stack)
        self.answer(announcer, announced, self.spend(self.blocks[16], stack))
        self.asked_for(announcer, announced)
        self.wait_until(lambda: self.tip_status(node, announced) == ["invalid"])

        # A witness that is not the transaction's in a transaction of the compact block itself
        # is judged with the block, which the peer is asked for
        announced = self.next_block([self.spend(self.blocks[21], stack)])
        self.height -= 1
        announcer = node.add_p2p_connection(ChainPeer([announced], quiet=True))
        another = from_hex(CBlock(), announced.serialize().hex())
        another.vtx[1].wit.vtxinwit[0].scriptWitness.stack = stack[:2] + [b"\xd0"]
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(another, prefill_list=[0, 1])
        announcer.send_message(msg_cmpctblock(compact.to_p2p()))
        self.asked_for(announcer, announced)
        self.wait_until(lambda: self.tip_status(node, announced) == ["invalid"])

        self.log.info("Transactions that were asked for are read up to the witness bytes a block may have")
        announced, announcer = self.announce(self.blocks[17], stack)
        over = CTransaction(announced.vtx[1])
        over.wit.vtxinwit[0].scriptWitness.stack = [bytes(MAX_BLOCK_WITNESS_SIZE + 1 - 6)]
        with node.assert_debug_log(["Witness size limit exceeded"]):
            self.answer(announcer, announced, over)
            announcer.sync_with_ping()
        assert_equal(self.tip_status(node, announced), ["headers-only"])
        self.answer(announcer, announced, announced.vtx[1])
        self.wait_until(lambda: self.tip_status(node, announced) == ["invalid"])
        # With exactly as many they are read and the block is judged: no item of a witness is that large
        announced, announcer = self.announce(self.blocks[22], [bytes(MAX_BLOCK_WITNESS_SIZE - 6)])
        assert_equal(len(announced.vtx[1].wit.serialize()), MAX_BLOCK_WITNESS_SIZE)
        with node.assert_debug_log(["Successfully reconstructed block", "bad-witness-size"], unexpected_msgs=["Witness size limit exceeded"]):
            self.answer(announcer, announced, announced.vtx[1])
            self.wait_until(lambda: self.tip_status(node, announced) == ["invalid"])

        self.log.info("Prefilled transactions that take more memory than a block takes in a message are not kept: the block is asked for")
        for inputs, payload, kept in ((150, 0, True), (500, 0, False), (150, 8000000, False)):
            # 1,000 items of one byte are 2,003 bytes of witness, and a vector each in memory: about
            # 56,000 bytes an input where a pointer takes 8 bytes, 28,000 where it takes 4. A payload
            # takes its bytes. The cases are on the same side of the limit for both.
            items = [b"\x01"] * 1000
            prefilled = CTransaction()
            if payload:
                prefilled.nVersion, prefilled.nType, prefilled.vExtraPayload = 3, 8, bytes(payload)
            for n in range(inputs):
                prefilled.vin.append(CTxIn(COutPoint(self.blocks[18].vtx[0].sha256, n), scriptSig=witness_commitment_script(items)))
                prefilled.wit.vtxinwit.append(CTxInWitness())
                prefilled.wit.vtxinwit[n].scriptWitness.stack = items
            prefilled.vout.append(CTxOut(1, CScript([OP_TRUE])))
            prefilled.calc_sha256()
            announced = self.next_block([prefilled, self.spend(self.blocks[19], stack)])
            self.height -= 1
            announcer = node.add_p2p_connection(ChainPeer([announced], quiet=True))
            compact = HeaderAndShortIDs()
            compact.initialize_from_block(announced, prefill_list=[0, 1])
            announcer.send_message(msg_cmpctblock(compact.to_p2p()))
            if kept:
                self.answer(announcer, announced, announced.vtx[2])
                assert_equal(announcer.requested, {})
            else:
                self.asked_for(announcer, announced)
                assert_equal(announcer.requested, {announced.sha256: MSG_BLOCK | MSG_WITNESS_FLAG})
                assert "getblocktxn" not in announcer.last_message
            if payload:
                # (no transaction is that large: the block that comes is refused before it is stored)
                announcer.wait_for_disconnect()
            else:
                self.wait_until(lambda: self.tip_status(node, announced) == ["invalid"])

        self.log.info("A compact block that lacks a witness leaves the block with the peer that is asked for it")
        announced = self.next_block([self.spend(self.blocks[20], stack)])
        self.height -= 1
        asked = node.add_p2p_connection(ChainPeer([announced], quiet=True))
        del asked.block_store[announced.sha256]
        asked.send_header_for_blocks([announced])
        asked.wait_until(lambda: announced.sha256 in asked.requested)
        # A peer that has as many blocks to send as a peer is asked for at a time
        branch, branch_tip = [], self.tip
        for n in range(16):
            branch.append(create_block(branch_tip, create_coinbase(self.height + 1 + n), self.block_time + 1 + n, version=SIGNAL_VERSION))
            branch[-1].solve()
            branch_tip = branch[-1].sha256
        busy = node.add_p2p_connection(ChainPeer(branch, quiet=True))
        busy.block_store.clear()
        busy.send_header_for_blocks(branch)
        busy.wait_until(lambda: len(busy.requested) == 16)
        # is not asked for transactions: the node puts the block together from a compact block if it can
        without = from_hex(CBlock(), announced.serialize(with_witness=False).hex())
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(without, prefill_list=[0, 1])
        with node.assert_debug_log([], unexpected_msgs=["bad-witness-missing"]):
            busy.send_and_ping(msg_cmpctblock(compact.to_p2p()))
        assert "getblocktxn" not in busy.last_message
        assert_equal(self.tip_status(node, announced), ["headers-only"])
        in_flight = {info["id"]: info["inflight"] for info in node.getpeerinfo()}
        assert_equal(in_flight[max(in_flight) - 1], [self.height + 1])
        # and does from one that has every witness
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(announced, prefill_list=[0, 1])
        busy.send_and_ping(msg_cmpctblock(compact.to_p2p()))
        self.wait_until(lambda: self.tip_status(node, announced) == ["invalid"])
        busy.peer_disconnect()
        asked.peer_disconnect()

        self.log.info("A peer from before witnesses is asked for neither the transactions nor the block")
        announced, announcer = self.announce(self.blocks[8], stack, version=70242)
        assert_equal(self.tip_status(node, announced), ["headers-only"])
        assert "getblocktxn" not in announcer.last_message
        assert_equal(announcer.requested, {})

        self.log.info("A block that a peer announces with its header is asked for with its witnesses, and not of a peer from before them")
        for version, coinbase_block in ((70242, self.blocks[11]), (None, self.blocks[12])):
            announced = self.next_block([self.spend(coinbase_block, stack)])
            self.height -= 1
            announcer = node.add_p2p_connection(ChainPeer([announced], version=version, quiet=True))
            announcer.send_header_for_blocks([announced])
            if version is None:
                self.asked_for(announcer, announced)
                assert_equal(announcer.requested, {announced.sha256: MSG_BLOCK | MSG_WITNESS_FLAG})
            else:
                self.wait_until(lambda: self.tip_status(node, announced) == ["headers-only"])
                announcer.sync_with_ping()
                assert_equal(announcer.requested, {})
        set_node_times(self.nodes[:1], self.mocktime)
        self.height += 1

    def test_witness_bytes_of_a_message(self):
        """No block has more witness bytes than MAX_BLOCK_WITNESS_SIZE, and no message is read past them."""
        self.log.info("A block, compact block or blocktxn with more witness bytes than a block may have is not decoded")
        node = self.nodes[0]

        def messages(witness_size):
            tx = CTransaction()
            tx.vin.append(CTxIn(COutPoint(self.blocks[9].vtx[0].sha256, 0)))
            tx.vout.append(CTxOut(1, CScript([OP_TRUE])))
            tx.wit.vtxinwit.append(CTxInWitness())
            # One item: the count, the five bytes of its length, its bytes
            tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(witness_size - 6)]
            assert_equal(len(tx.wit.serialize()), witness_size)
            tx.calc_sha256()
            block = self.next_block([tx])
            self.height -= 1
            compact = HeaderAndShortIDs()
            compact.initialize_from_block(block, prefill_list=[0, 1])
            transactions = msg_blocktxn()
            transactions.block_transactions = BlockTransactions(block.sha256, [tx])
            return msg_cmpctblock(compact.to_p2p()), transactions, msg_block(block)

        peer = node.add_p2p_connection(P2PInterface())
        over = messages(MAX_BLOCK_WITNESS_SIZE + 1)
        for message in (over[0], over[2]):
            with node.assert_debug_log(["Witness size limit exceeded"]):
                peer.send_and_ping(message)
        # (transactions that were not asked for are not read at all)
        with node.assert_debug_log(["sent us block transactions for block we weren't expecting"], unexpected_msgs=["Witness size limit exceeded"]):
            peer.send_and_ping(over[1])
        # One byte less and the message is read: the block is judged, and no input commits to this witness
        compact, transactions, block = messages(MAX_BLOCK_WITNESS_SIZE)
        with node.assert_debug_log(["sent us block transactions for block we weren't expecting", "block with witnesses that are not its own"],
                                   unexpected_msgs=["Witness size limit exceeded"]):
            peer.send_and_ping(compact)
            assert_equal(self.tip_status(node, block.block), ["headers-only"])
            peer.send_and_ping(transactions)
            peer.send_message(block)
            peer.wait_for_disconnect()

    def test_block_stored_without_witnesses(self, stack):
        """A version that did not know witnesses stored blocks without them, as blocks that failed their scripts."""
        self.log.info("A node that stored a block without its witnesses stops for it, and has none of it after -reindex")
        node = self.nodes[0]
        never_active = [arg for arg in self.common_args if "pqai2" not in arg] + [f"-vbparams=pqai2:0:999999999999:{100 * BURY}:1:1:1:5:0"]
        self.restart_node(0, extra_args=never_active)
        set_node_times(self.nodes[:1], self.mocktime)
        block = self.next_block([self.spend(self.blocks[3], stack)])
        self.height -= 1
        assert_equal(node.submitblock(block.serialize(with_witness=False).hex()), "block-validation-failed")
        # Another branch that the node holds as invalid has more work
        overpaid = create_block(self.tip, create_coinbase(self.height + 1), self.block_time, version=SIGNAL_VERSION)
        overpaid.vtx[0].vout[0].nValue += 1
        overpaid.vtx[0].rehash()
        overpaid.hashMerkleRoot = overpaid.calc_merkle_root()
        overpaid.solve()
        child = create_block(overpaid.sha256, create_coinbase(self.height + 2), self.block_time + 1, version=SIGNAL_VERSION)
        child.solve()
        node.submitheader(CBlockHeader(overpaid).serialize().hex())
        assert_equal(node.submitblock(child.serialize().hex()), "inconclusive")
        assert_equal(node.submitblock(overpaid.serialize().hex()), "bad-cb-amount")
        assert_equal(self.tip_status(node, child), ["invalid"])
        self.stop_node(0)
        # No other copy of a block that has failed is looked at. The copy the node has is not the
        # block, and it says so at each start: whatever it verifies then, and although the block
        # it would look at again is another
        for args in ([], ["-checklevel=2"], ["-checklevel=4", "-checkblocks=0"]):
            with node.assert_debug_log([f"The stored copy of block {block.hash} lacks a witness"]):
                node.assert_start_raises_init_error(self.common_args + args, "Error: A stored block lacks a witness or has one that is not its own. Restart with -reindex to fetch the block again.")

        self.start_node(0, extra_args=self.common_args + ["-reindex"])
        set_node_times(self.nodes[:1], self.mocktime)
        self.wait_until(lambda: node.getblockcount() == ACTIVATION_HEIGHT - 1)
        self.wait_until(lambda: self.tip_status(node, block) == ["headers-only"])
        # It can be told to fetch the block from a peer that sends witnesses, and from no other
        old = node.add_p2p_connection(ChainPeer([block], version=70242, quiet=True))
        assert_raises_rpc_error(-1, "Peer does not send witnesses", node.getblockfrompeer, block.hash, node.getpeerinfo()[-1]["id"])
        peer = node.add_p2p_connection(ChainPeer([block], quiet=True))
        node.getblockfrompeer(block.hash, node.getpeerinfo()[-1]["id"])
        self.wait_until(lambda: self.tip_status(node, block) == ["invalid"])
        assert_equal(peer.requested, {block.sha256: MSG_BLOCK | MSG_WITNESS_FLAG})
        assert_equal(old.requested, {})

        self.log.info("A stored block that commits to a witness without items is invalid, whatever the copy")
        self.restart_node(0, extra_args=never_active)
        set_node_times(self.nodes[:1], self.mocktime)
        no_items = CTransaction()
        no_items.vin.append(CTxIn(COutPoint(self.blocks[4].vtx[0].sha256, 0), scriptSig=witness_commitment_script([])))
        no_items.vout.append(CTxOut(49 * 100000000, CScript([OP_TRUE])))
        no_items.calc_sha256()
        unmet = self.next_block([no_items])
        self.height -= 1
        assert_equal(node.submitblock(unmet.serialize().hex()), "block-validation-failed")
        self.restart_node(0, extra_args=self.common_args)
        set_node_times(self.nodes[:1], self.mocktime)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["active"], True)
        with node.assert_debug_log(["bad-txns-witness-commitment-empty"]):
            node.reconsiderblock(unmet.hash)
        assert_equal(self.tip_status(node, unmet), ["invalid"])

    def test_block_given_over_rpc(self):
        """No block has more witness bytes than MAX_BLOCK_WITNESS_SIZE or is longer than MAX_BLOCK_SERIALIZED_SIZE."""
        self.log.info("A block with more witness bytes than a block may have, or longer than one can be, is not read from RPC")
        node = self.nodes[0]

        def with_witness_of(witness_size):
            tx = CTransaction()
            tx.vin.append(CTxIn(COutPoint(self.blocks[9].vtx[0].sha256, 0)))
            tx.vout.append(CTxOut(1, CScript([OP_TRUE])))
            tx.wit.vtxinwit.append(CTxInWitness())
            # One item: the count, the five bytes of its length, its bytes
            tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(witness_size - 6)]
            assert_equal(len(tx.wit.serialize()), witness_size)
            tx.calc_sha256()
            block = self.next_block([tx])
            self.height -= 1
            return block.serialize().hex()

        too_long = self.next_block()
        self.height -= 1
        too_long.vtx[0].vout.append(CTxOut(0, CScript(bytes(MAX_BLOCK_SERIALIZED_SIZE))))
        for block_hex in (with_witness_of(MAX_BLOCK_WITNESS_SIZE + 1), too_long.serialize().hex()):
            assert_raises_rpc_error(-22, "Block decode failed", node.submitblock, block_hex)
            assert_raises_rpc_error(-22, "Block decode failed", node.getblocktemplate, {"mode": "proposal", "data": block_hex})
        # One byte less and the block is read and judged: no input commits to this witness
        block_hex = with_witness_of(MAX_BLOCK_WITNESS_SIZE)
        assert_equal(node.getblocktemplate({"mode": "proposal", "data": block_hex}), "bad-witness-commitment")
        assert_equal(node.submitblock(block_hex), "bad-witness-commitment")

    def witness_txs_flag(self, node, wallet_name):
        """Whether an unloaded wallet has the flag that older versions refuse, or None where its file cannot be read here."""
        try:
            import sqlite3
        except ImportError:
            return None
        path = node.wallets_path / wallet_name / self.wallet_data_filename
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        (value,) = connection.execute("SELECT value FROM main WHERE key = ?", (ser_string(b"flags"),)).fetchone()
        connection.close()
        return bool(int.from_bytes(value, "little") & WALLET_FLAG_WITNESS_TXS)

    def check_flag(self, node, wallet_name, expected):
        node.unloadwallet(wallet_name)
        assert self.witness_txs_flag(node, wallet_name) in (None, expected)
        node.loadwallet(wallet_name)

    def test_wallet(self, indexed_args, block, tx, key, stack):
        indexed, pruned = self.nodes[1], self.nodes[2]
        whole, stripped = tx.serialize_with_witness().hex(), tx.serialize_without_witness().hex()
        descriptor = [{"desc": descsum_create(f"pkh({key.privkey})"), "timestamp": 0}]

        def check(wallet, hex_form, witness_missing=False):
            found = wallet.gettransaction(txid=tx.hash, verbose=True)
            assert_equal(found["hex"], hex_form)
            assert_equal(found["blockhash"], block.hash)
            if witness_missing:
                assert_equal(found["decoded"]["vin"][0]["witness_missing"], True)
                assert "txinwitness" not in found["decoded"]["vin"][0]
            else:
                assert_equal(found["decoded"]["vin"][0]["txinwitness"], [item.hex() for item in stack])
                assert "witness_missing" not in found["decoded"]["vin"][0]

        self.log.info("A wallet that a rescan finds the transaction for stores it with its witnesses")
        indexed.createwallet(wallet_name="witness", blank=True)
        self.check_flag(indexed, "witness", False)
        wallet = indexed.get_wallet_rpc("witness")
        assert_equal(wallet.importdescriptors(descriptor)[0]["success"], True)
        # Its hex follows -rpcserialversion, which is 1 on this node now
        check(wallet, whole)
        self.check_flag(indexed, "witness", True)
        # A transaction that spends the output is read with its witnesses
        spend = CTransaction()
        spend.vin.append(CTxIn(COutPoint(tx.sha256, 0), scriptSig=witness_commitment_script([b"\x01"])))
        spend.wit.vtxinwit = [CTxInWitness()]
        spend.wit.vtxinwit[0].scriptWitness.stack = [b"\x01"]
        spend.vout.append(CTxOut(48 * COIN, CScript([OP_TRUE])))
        simulated = wallet.simulaterawtransaction([spend.serialize_with_witness().hex()])
        assert_equal(simulated["balance_change"], -Decimal(tx.vout[0].nValue) / COIN)

        self.log.info("It keeps the witnesses over a restart, and gives the hex without them under -rpcserialversion=0")
        self.restart_node(1, extra_args=indexed_args)
        set_node_times(self.nodes[1:2], self.mocktime)
        indexed.loadwallet("witness")
        check(indexed.get_wallet_rpc("witness"), stripped)

        self.log.info("A pruning node's wallet imports the transaction without its witness and takes it whole when it is given")
        proof = indexed.gettxoutproof([tx.hash], block.hash)
        pruned.createwallet(wallet_name="pruned", blank=True)
        wallet = pruned.get_wallet_rpc("pruned")
        assert_equal(wallet.importdescriptors([dict(descriptor[0], timestamp="now")])[0]["success"], True)
        wallet.importprunedfunds(stripped, proof)
        check(wallet, stripped, witness_missing=True)
        self.check_flag(pruned, "pruned", False)
        other = CTransaction(tx)
        other.wit.vtxinwit[0].scriptWitness.stack = stack[:2] + [b"\xd0"]
        assert_raises_rpc_error(-22, "The witnesses do not match the transaction", wallet.importprunedfunds, other.serialize_with_witness().hex(), proof)
        check(wallet, stripped, witness_missing=True)
        wallet.importprunedfunds(whole, proof)
        check(wallet, stripped)
        self.check_flag(pruned, "pruned", True)
        check(wallet, stripped)

        if self.is_bdb_compiled():
            self.log.info("A legacy wallet that holds the transaction without its witness takes it whole from the rescan of importwallet")
            indexed.createwallet(wallet_name="legacy", descriptors=False, blank=True)
            wallet = indexed.get_wallet_rpc("legacy")
            wallet.importprivkey(key.privkey, "", False)
            wallet.importprunedfunds(stripped, proof)
            check(wallet, stripped, witness_missing=True)
            dump = self.options.tmpdir + "/legacy.dump"
            wallet.dumpwallet(dump)
            wallet.importwallet(dump)
            check(wallet, stripped)

    def run_test(self):
        node = self.nodes[0]
        self.tip = int(node.getbestblockhash(), 16)
        self.block_time = node.getblock(node.getbestblockhash())["time"] + 1
        self.height = 0
        self.blocks = []
        stack = [b"\x11" * 3000, bytes([0x21, 0x01]) + b"\x33" * 48 + b"\xac", b"\xd1"]

        self.log.info("Before witnesses are active a block with one is refused, and is judged as before without it")
        while self.height < ACTIVATION_HEIGHT - 2:
            self.extend(self.next_block())
        self.mocktime = self.block_time + BURY + 1000
        set_node_times(self.nodes[:1], self.mocktime)
        for block in self.blocks:
            assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 2)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["active"], False)

        early = self.next_block([self.spend(self.blocks[0], stack)])
        self.height -= 1
        assert early.serialize() != early.serialize(with_witness=False)
        assert_equal(node.submitblock(early.serialize().hex()), "bad-witness-premature")
        assert_equal(self.tip_status(node, early), ["headers-only"])
        # A peer that sends that copy is penalised, as for a block that does not match its header
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(["bad-witness-premature"]):
            peer.send_message(msg_block(early))
            peer.wait_for_disconnect()
        assert_equal(self.tip_status(node, early), ["headers-only"])
        assert_equal(node.submitblock(early.serialize(with_witness=False).hex()), "block-validation-failed")
        assert_equal(self.tip_status(node, early), ["invalid"])
        self.test_compact_block_before_activation(stack)
        template = node.getblocktemplate({"rules": ["pqai2"]})
        assert "weightlimit" not in template and "witnesslimit" not in template

        self.log.info("Once they are active a copy without the witness or with another is not the block")
        self.extend(self.next_block())
        assert_equal(node.submitblock(self.blocks[-1].serialize().hex()), None)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["active"], True)
        # A block template names the rule and the limit on weight, whether or not the client takes witnesses
        for request in ({"rules": ["pqai2"]}, {}):
            template = node.getblocktemplate(request)
            assert "pqai2" in template["rules"]
            assert_equal(template["weightlimit"], 4 * template["sizelimit"])
            assert_equal(template["witnesslimit"], min(2 * template["sizelimit"], MAX_BLOCK_WITNESS_SIZE))

        self.test_block_stored_without_witnesses(stack)

        key = get_generate_key()
        with_witness = self.spend(self.blocks[1], stack, bytes.fromhex(key.p2pkh_script))
        after_it = CTransaction()
        after_it.vin.append(CTxIn(COutPoint(self.blocks[2].vtx[0].sha256, 0)))
        after_it.vout.append(CTxOut(49 * 100000000, CScript([OP_TRUE])))
        after_it.calc_sha256()
        block = self.next_block([with_witness, after_it])
        whole = block.serialize()
        stripped = block.serialize(with_witness=False)
        assert_equal(len(whole) - len(stripped), 2 + len(with_witness.wit.serialize()))

        # A proposal is read and judged as a block that is submitted
        assert_equal(node.getblocktemplate({"mode": "proposal", "data": stripped.hex()}), "bad-witness-missing")
        assert_equal(node.getblocktemplate({"mode": "proposal", "data": whole.hex()}), "block-validation-failed")
        assert_equal(node.submitblock(stripped.hex()), "bad-witness-missing")
        assert_equal(self.tip_status(node, block), ["headers-only"])
        # A peer that sends witnesses and leaves them out of a block is penalised
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(["block without its witnesses"]):
            peer.send_message(msg_block(from_hex(CBlock(), stripped.hex())))
            peer.wait_for_disconnect()
        assert_equal(self.tip_status(node, block), ["headers-only"])
        with_witness.wit.vtxinwit[0].scriptWitness.stack = stack[:2] + [b"\xd0"]
        assert_equal(node.submitblock(block.serialize().hex()), "bad-witness-commitment")
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(["block with witnesses that are not its own"]):
            peer.send_message(msg_block(block))
            peer.wait_for_disconnect()
        assert_equal(self.tip_status(node, block), ["headers-only"])
        with_witness.wit.vtxinwit[0].scriptWitness.stack = stack
        assert_equal(block.serialize(), whole)

        self.test_block_given_over_rpc()
        self.test_witness_bytes_of_a_message()

        self.log.info("The block itself keeps the rules about witnesses and fails for its script")
        assert_equal(node.submitblock(whole.hex()), "block-validation-failed")
        assert_equal(self.tip_status(node, block), ["invalid"])
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 1)

        self.test_compact_blocks(block, stack)

        self.log.info(f"Bury the block under {BURY} blocks and give the chain to nodes that assume it valid")
        self.extend(block)
        for _ in range(BURY):
            self.extend(self.next_block())
        assume = [f"-assumevalid={block.hash}"]
        # Each publishes the transactions of the blocks it connects, the second with their witnesses
        addresses = [f"tcp://127.0.0.1:{p2p_port(self.num_nodes + n)}" for n in (1, 2)]
        publish = [[f"-zmqpubrawtx={address}", "-zmqpubrawtxhwm=0"] if self.has_zmq() else [] for address in addresses]
        # Uncompressed records, to look for the block's bytes in the block files
        indexed_args = self.common_args + assume + ["-txindex", "-blockcompression=0", "-rest"] + publish[0]
        pruned_args = self.common_args + assume + ["-prune=1", "-fastprune", "-rest", "-zmqserialversion=1"] + publish[1]
        self.start_node(1, extra_args=indexed_args)
        self.start_node(2, extra_args=pruned_args)
        set_node_times(self.nodes, self.mocktime)
        indexed, pruned = self.nodes[1], self.nodes[2]
        subscriptions = [self.subscribe_to_transactions(address) for address in addresses] if self.has_zmq() else []
        before = self.blocks[:ACTIVATION_HEIGHT - 1]

        self.log.info("A node asks a peer that sends witnesses for the block with them")
        peer = indexed.add_p2p_connection(ChainPeer(self.blocks))
        peer.send_header_for_blocks(self.blocks)
        self.wait_until(lambda: indexed.getbestblockhash() == self.blocks[-1].hash, timeout=960)
        # as for every block from activation on, and for none before
        assert_equal(peer.requested, {sent.sha256: MSG_BLOCK | (MSG_WITNESS_FLAG if sent not in before else 0) for sent in self.blocks})

        self.log.info("It asks no peer from before witnesses, and takes no copy without them")
        old = pruned.add_p2p_connection(ChainPeer(self.blocks, version=70242))
        old.send_header_for_blocks(self.blocks)
        self.wait_until(lambda: pruned.getblockcount() == ACTIVATION_HEIGHT - 1, timeout=240)
        old.sync_with_ping()
        assert_equal(old.requested, {sent.sha256: MSG_BLOCK for sent in before})
        # Such a peer has no other copy to send: the copy is not taken, and the peer is not penalised
        with pruned.assert_debug_log(["bad-witness-missing"]):
            old.send_and_ping(msg_no_witness_block(block))
        assert old.is_connected
        assert_equal(pruned.getblockcount(), ACTIVATION_HEIGHT - 1)
        assert_equal(self.tip_status(pruned, self.blocks[-1]), ["headers-only"])
        # A peer that sends witnesses and answers without them is penalised
        bad = pruned.add_p2p_connection(ChainPeer(self.blocks, without_witnesses=True))
        bad.send_header_for_blocks(self.blocks[-10:])
        bad.wait_for_disconnect(timeout=240)
        assert_equal(bad.requested[block.sha256], MSG_BLOCK | MSG_WITNESS_FLAG)
        assert_equal(pruned.getblockcount(), ACTIVATION_HEIGHT - 1)
        assert_equal(self.tip_status(pruned, self.blocks[-1]), ["headers-only"])

        self.log.info("It follows a node that has the block")
        self.connect_nodes(2, 1)
        self.sync_blocks([indexed, pruned], timeout=960)

        self.log.info("The raw topics of ZMQ give a transaction without its witnesses, or with them under -zmqserialversion=1")
        if subscriptions:
            assert_equal(self.published(subscriptions[0], with_witness), with_witness.serialize_without_witness())
            assert_equal(self.published(subscriptions[1], with_witness), with_witness.serialize_with_witness())
            for socket in subscriptions:
                socket.close(linger=0)

        tx_weight = 3 * len(with_witness.serialize_without_witness()) + len(with_witness.serialize_with_witness())

        def check_shown(shown, tx_form):
            """The transaction decoded: its witness is shown whatever the form of the hex."""
            assert_equal(shown["txid"], with_witness.hash)
            assert_equal(shown["hex"], tx_form.hex())
            assert_equal(shown["vin"][0]["txinwitness"], [item.hex() for item in stack])
            assert_equal([shown["size"], shown["vsize"], shown["weight"]], [len(with_witness.serialize_with_witness()), (tx_weight + 3) // 4, tx_weight])

        def check_block(checked, with_witnesses=False):
            block_form = whole if with_witnesses else stripped
            tx_form = with_witness.serialize_with_witness() if with_witnesses else with_witness.serialize_without_witness()
            assert_equal(checked.getbestblockhash(), self.blocks[-1].hash)
            shown = checked.getblock(block.hash)
            assert_equal(shown["tx"], [block.vtx[0].hash, with_witness.hash, after_it.hash])
            assert_equal([shown["strippedsize"], shown["size"], shown["weight"]], [len(stripped), len(whole), 3 * len(stripped) + len(whole)])
            # RPC and REST give the form without witnesses, or the one with them under -rpcserialversion=1
            assert_equal(checked.getblock(block.hash, 0), block_form.hex())
            assert_equal(self.rest(checked, f"/block/{block.hash}.bin"), block_form)
            assert_equal(self.rest(checked, f"/block/{block.hash}.hex").decode().strip(), block_form.hex())
            assert_equal(checked.getrawtransaction(with_witness.hash, 0, block.hash), tx_form.hex())
            check_shown(checked.getrawtransaction(with_witness.hash, 1, block.hash), tx_form)
            for verbosity in (2, 3):
                check_shown(checked.getblock(block.hash, verbosity)["tx"][1], tx_form)
            shown = json.loads(self.rest(checked, f"/block/{block.hash}.json"))
            assert_equal([shown["strippedsize"], shown["size"], shown["weight"]], [len(stripped), len(whole), 3 * len(stripped) + len(whole)])
            check_shown(shown["tx"][1], tx_form)
            shown = json.loads(self.rest(checked, f"/block/notxdetails/{block.hash}.json"))
            assert_equal([shown["strippedsize"], shown["size"], shown["weight"]], [len(stripped), len(whole), 3 * len(stripped) + len(whole)])
            assert_equal(shown["tx"], [block.vtx[0].hash, with_witness.hash, after_it.hash])
            # Fee rates are by virtual size. The two transactions pay the same fee
            stats = checked.getblockstats(block.hash)
            fee = stats["totalfee"] // 2
            assert_equal([stats["minfee"], stats["maxfee"]], [fee, fee])
            vsizes = [(tx_weight + 3) // 4, len(after_it.serialize())]
            assert_equal(stats["total_size"], len(with_witness.serialize_with_witness()) + len(after_it.serialize()))
            assert_equal([stats["minfeerate"], stats["maxfeerate"], stats["avgfeerate"]], [fee // max(vsizes), fee // min(vsizes), 2 * fee // sum(vsizes)])
            # and the percentiles are those of the block's virtual size
            rates = sorted((fee // vsize, vsize) for vsize in vsizes)
            percentiles, part = [], 0
            for rate, vsize in rates:
                part += vsize
                percentiles += [rate] * sum(1 for share in (0.1, 0.25, 0.5, 0.75, 0.9)[len(percentiles):] if part >= share * sum(vsizes))
            assert_equal(stats["feerate_percentiles"], percentiles)
            return tx_form

        def check_index(with_witnesses=False):
            tx_form = check_block(indexed, with_witnesses)
            self.wait_until(lambda: indexed.getindexinfo()["txindex"]["synced"])
            found = indexed.getrawtransaction(after_it.hash, True)
            assert_equal(found["blockhash"], block.hash)
            assert_equal(found["hex"], after_it.serialize().hex())
            assert "txinwitness" not in found["vin"][0]
            assert_equal(found["weight"], 4 * found["size"])
            assert_equal(indexed.getrawtransaction(with_witness.hash), tx_form.hex())
            assert_equal(self.rest(indexed, f"/tx/{with_witness.hash}.bin"), tx_form)
            assert_equal(self.rest(indexed, f"/tx/{with_witness.hash}.hex").decode().strip(), tx_form.hex())
            check_shown(json.loads(self.rest(indexed, f"/tx/{with_witness.hash}.json")), tx_form)

        self.log.info("The block is stored with its witnesses, found by the transaction index and served without them")
        check_index()
        assert any(whole in path.read_bytes() for path in indexed.blocks_path.glob("blk*.dat"))
        request = msg_getblocktxn()
        request.block_txn_request = BlockTransactionsRequest(block.sha256, [1])
        for version, sent in ((None, whole), (70242, stripped)):
            asking = indexed.add_p2p_connection(ChainPeer(self.blocks, version=version))
            # The flag means nothing from a peer that does not read witnesses
            asking.send_and_ping(msg_getdata([CInv(MSG_BLOCK | MSG_WITNESS_FLAG, block.sha256)]))
            assert_equal("block" in asking.last_message, version is None)
            if version is None:
                assert_equal(asking.last_message["block"].block.serialize(), whole)
            asking.send_and_ping(msg_getdata([CInv(MSG_BLOCK, block.sha256)]))
            assert_equal(asking.last_message["block"].block.serialize(), stripped)
            # A request for a compact block or for transactions of a block this deep is answered
            # with the block: with its witnesses for a peer that would have been sent the
            # transactions with theirs
            for deep in (msg_getdata([CInv(MSG_CMPCT_BLOCK, block.sha256)]), request):
                with p2p_lock:
                    del asking.last_message["block"]
                asking.send_and_ping(deep)
                assert_equal(asking.last_message["block"].block.serialize(), sent)

        self.log.info("It is there after a restart and after -reindex, and given with its witnesses under -rpcserialversion=1")
        self.stop_node(1)
        for option in ("-rpcserialversion", "-zmqserialversion"):
            for value in (2, -1):
                indexed.assert_start_raises_init_error(indexed_args + [f"{option}={value}"], f"Error: {option} must be 0 or 1.")
        self.start_node(1, extra_args=indexed_args)
        set_node_times(self.nodes[1:2], self.mocktime)
        check_index()
        self.restart_node(1, extra_args=indexed_args + ["-reindex", "-rpcserialversion=1"])
        set_node_times(self.nodes[1:2], self.mocktime)
        self.wait_until(lambda: indexed.getblockcount() == len(self.blocks), timeout=960)
        check_index(with_witnesses=True)

        self.log.info("A pruning node drops the block with its witnesses")
        check_block(pruned)
        pruned.pruneblockchain(ACTIVATION_HEIGHT + 1000)
        assert_raises_rpc_error(-1, "Block not available (pruned data)", pruned.getblock, block.hash)
        self.restart_node(2, extra_args=pruned_args)
        assert_equal(pruned.getbestblockhash(), self.blocks[-1].hash)

        if self.is_sqlite_compiled():
            self.test_wallet(indexed_args, block, with_witness, key, stack)


if __name__ == '__main__':
    WitnessBlocksTest().main()
