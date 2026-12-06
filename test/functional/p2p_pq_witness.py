#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Transactions with witnesses between peers: what a node asks for and with which flag, what it
answers, what it keeps while a parent is missing, and how much of a message it reads.

- A block that was valid before witnesses were scheduled is read as it was: a transaction
  without inputs of a type that needs none, below DIP0003, where the version is not asked.
- The parent of an orphan is asked for with its witnesses, and served with them. A copy
  without them from a peer that serves witnesses gets that peer asked for the whole one; when
  it is that peer's answer to such a request, the next peer is asked at once.
- A transaction that is waiting for its parent is bounded as a standard transaction is, by
  weight: a consolidation of post-quantum coins of more than 100,000 bytes is not lost.
- A witness of more items than a script's stack holds is not read. Only the messages that
  carry a block may be longer than 3 MiB, and none may before the handshake is complete.
"""

import struct

from test_framework.blocktools import create_block, create_coinbase
from test_framework.key import TaggedHash
from test_framework.messages import (
    BlockTransactionsRequest,
    CInv,
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    MAX_PROTOCOL_MESSAGE_LENGTH,
    MSG_BLOCK,
    MSG_DSTX,
    MSG_TX,
    MSG_WITNESS_FLAG,
    MSG_WITNESS_TX,
    msg_filterload,
    msg_getblocktxn,
    msg_getdata,
    msg_inv,
    msg_mempool,
    msg_tx,
    ser_compact_size,
    tx_from_hex,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

WINDOW = 10
PQ_ARGS = [f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0", "-acceptnonstdtxn=0"]

# A post-quantum output whose tree is one leaf that drops twelve items and leaves a one:
# anyone can spend it, with a witness of any size that a witness may have
DROP_LEAF = bytes([0x6d] * 6 + [0x51])
DROP_SCRIPT = bytes([0x52, 0x20]) + TaggedHash("DashPQ/leaf", bytes([0xd0, len(DROP_LEAF)]) + DROP_LEAF)
CONTROL = bytes([0xd1])
FEE = 200000

TRANSACTION_MNHF_SIGNAL = 7
TRANSACTION_ASSET_UNLOCK = 9


def drop_witness(item_size, first=0):
    """A witness for DROP_SCRIPT: twelve items of the given size, the leaf, the control block."""
    return [bytes([first]) * item_size] + [b"\x07" * item_size] * 11 + [DROP_LEAF, CONTROL]


def stripped(tx):
    """The same transaction without its witnesses."""
    return tx_from_hex(tx.serialize_without_witness().hex())


class Recorder(P2PInterface):
    """A peer that records what it is asked for and what it is sent, and asks for nothing by itself."""
    def __init__(self):
        super().__init__()
        self.requests = []
        self.txs = []
        self.announced = set()
        self.not_found = set()
        self.blocks = []
        self.blocktxns = []

    def on_getdata(self, message):
        self.requests.extend((inv.type, inv.hash) for inv in message.inv)

    def on_tx(self, message):
        self.txs.append(message.tx)

    def on_inv(self, message):
        self.announced.update(inv.hash for inv in message.inv)

    def on_notfound(self, message):
        self.not_found.update(inv.hash for inv in message.vec)

    def on_block(self, message):
        self.blocks.append(message.block)

    def on_blocktxn(self, message):
        self.blocktxns.append(message.block_transactions)

    def asked_for(self, tx):
        """The types with which the node asked this peer for the transaction."""
        return [inv_type for inv_type, inv_hash in list(self.requests) if inv_hash == tx.sha256]

    def answer_to(self, inv_type, tx):
        """What the node sends this peer for one request."""
        before = len(self.txs)
        self.send_and_ping(msg_getdata([CInv(inv_type, tx.sha256)]))
        self.wait_until(lambda: len(self.txs) == before + 1)
        return self.txs[-1]


class RecorderBeforeWitnesses(Recorder):
    """A peer that speaks the last protocol version without witnesses."""
    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        self.on_connection_send_msg.nVersion = 70242


class RawMessage:
    """A message of any type with any bytes."""
    def __init__(self, msgtype, payload):
        self.msgtype = msgtype
        self.payload = payload

    def serialize(self):
        return self.payload

    def __repr__(self):
        return f"RawMessage({self.msgtype}, {len(self.payload)} bytes)"


class PQWitnessRelayTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 2
        # The first node also speaks the encrypted transport, which learns the type of a
        # message after its length
        self.extra_args = [PQ_ARGS + ["-v2transport=1"], PQ_ARGS + ["-v2transport=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def drop_coins(self, count):
        """Outputs of one coin each that anyone can spend with a witness."""
        node = self.nodes[0]
        paying = CTransaction()
        paying.nVersion = 2
        paying.vout = [CTxOut(COIN, DROP_SCRIPT) for _ in range(count)]
        funded = node.signrawtransactionwithwallet(node.fundrawtransaction(paying.serialize().hex())["hex"])["hex"]
        txid = node.sendrawtransaction(funded)
        self.generate(node, 1)
        return [(int(txid, 16), n, COIN) for n, out in enumerate(tx_from_hex(funded).vout) if out.scriptPubKey == DROP_SCRIPT]

    def drop_spend(self, coins, *, outputs=0, item_size=500, salt=0):
        """Spend the coins with witnesses of twelve items: to that many outputs anyone can spend, or to the wallet."""
        tx = CTransaction()
        tx.nVersion = 2
        for txid, n, _ in coins:
            txin = CTxIn(COutPoint(txid, n))
            txin.set_witness(drop_witness(item_size, salt))
            tx.vin.append(txin)
        value = sum(coin[2] for coin in coins) - FEE
        if outputs:
            tx.vout = [CTxOut(value // outputs, DROP_SCRIPT) for _ in range(outputs)]
        else:
            tx.vout = [CTxOut(value, self.dest_script)]
        tx.rehash()
        return tx

    def outputs_of(self, tx):
        return [(tx.sha256, n, out.nValue) for n, out in enumerate(tx.vout)]

    def let_requests_go_out(self):
        # A transaction that a peer which connected to the node announced is asked for after two seconds
        self.bump_mocktime(3)

    def run_test(self):
        node, other = self.nodes
        self.dest_script = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])

        self.a_block_from_before_is_read_as_it_was()

        blocks = 0
        while not node.getpqinfo()["active"]:
            self.generate(node, 1)
            blocks += 1
            assert blocks <= 4 * WINDOW

        self.the_parent_of_an_orphan()
        self.a_copy_without_witnesses()
        self.orphans_as_large_as_standard_transactions()
        self.a_peer_from_before_witnesses()
        self.what_is_read_of_a_message()

    def a_block_from_before_is_read_as_it_was(self):
        node, other = self.nodes
        self.log.info("Below DIP0003 a transaction of a type that needs no inputs has none, whatever its version")
        assert_equal(node.getpqinfo()["active"], False)
        assert_equal(node.getdeploymentinfo()["deployments"]["dip0003"]["active"], False)

        def without_inputs(tx_type, outputs):
            tx = CTransaction()
            tx.nVersion = 2
            tx.nType = tx_type
            tx.vout = [CTxOut(0, b"\x51") for _ in range(outputs)]
            tx.rehash()
            return tx

        def block_with(txs):
            tip = node.getbestblockhash()
            block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), node.getblockheader(tip)["time"] + 1, txlist=txs)
            block.solve()
            return block

        # An asset unlock with one output begins, after its version, with the two bytes that
        # mark the extended serialization. The third type that needs no inputs, the quorum
        # commitment, is left to witness_tests: below DIP0003 a block with one stops a Debug
        # build at an Assume in RemoveMineableCommitmentsForBlock, with or without this branch
        txs = [without_inputs(TRANSACTION_ASSET_UNLOCK, 1), without_inputs(TRANSACTION_ASSET_UNLOCK, 2),
               without_inputs(TRANSACTION_MNHF_SIGNAL, 0), without_inputs(TRANSACTION_MNHF_SIGNAL, 1)]
        assert_equal(txs[0].serialize()[:6].hex(), "020009000001")
        block = block_with(txs)
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash)
        # and the other node reads it from its peer
        self.sync_blocks()
        assert_equal(len(other.getblock(block.hash)["tx"]), 1 + len(txs))
        assert_equal(node.decoderawtransaction(txs[0].serialize().hex())["vin"], [])

        # A transaction of an ordinary type needs inputs, as it always did
        # (its bytes are now those of a transaction with witnesses that ends early)
        plain = block_with([without_inputs(0, 1)])
        assert_raises_rpc_error(-22, "Block decode failed", node.submitblock, plain.serialize().hex())
        assert_equal(node.getbestblockhash(), block.hash)

    def the_parent_of_an_orphan(self):
        node, other = self.nodes
        self.log.info("The parent of an orphan is asked for with its witnesses, and sent with them")
        parent = self.drop_spend(self.drop_coins(1), outputs=1)
        child = self.drop_spend(self.outputs_of(parent), salt=1)

        first = other.add_p2p_connection(Recorder())
        first.send_and_ping(msg_tx(child))
        first.wait_until(lambda: first.asked_for(parent) != [])
        # The type that is answered with what CoinJoin says of the transaction if there is that, with the flag
        assert_equal(first.asked_for(parent), [MSG_DSTX | MSG_WITNESS_FLAG])

        self.log.info("An answer without the witnesses is no answer: the next peer that has the parent is asked at once")
        # Another peer says it has the parent. It is not asked while the first has not answered
        second = other.add_p2p_connection(Recorder())
        second.send_and_ping(msg_inv([CInv(MSG_DSTX, parent.sha256)]))
        self.let_requests_go_out()
        second.sync_with_ping()
        assert_equal(second.asked_for(parent), [])
        with other.assert_debug_log(["came without witnesses that it commits to"]):
            first.send_and_ping(msg_tx(stripped(parent)))
        assert_equal(other.getrawmempool(), [])
        second.wait_until(lambda: second.asked_for(parent) != [])
        assert_equal(second.asked_for(parent), [MSG_DSTX | MSG_WITNESS_FLAG])
        assert_equal(first.asked_for(parent), [MSG_DSTX | MSG_WITNESS_FLAG])
        second.send_and_ping(msg_tx(parent))
        self.wait_until(lambda: sorted(other.getrawmempool()) == sorted([parent.hash, child.hash]))

        # Both reach the other node, which answers a request for the parent with the whole
        # transaction, and the request of a peer from before witnesses with what that can read
        self.sync_mempools()
        asker = node.add_p2p_connection(Recorder())
        assert_equal(asker.answer_to(MSG_DSTX | MSG_WITNESS_FLAG, parent).serialize(), parent.serialize())
        assert_equal(asker.answer_to(MSG_WITNESS_TX, parent).serialize(), parent.serialize())
        assert_equal(asker.answer_to(MSG_DSTX, parent).serialize(), parent.serialize_without_witness())
        assert_equal(asker.answer_to(MSG_TX, parent).serialize(), parent.serialize_without_witness())
        self.generate(node, 1)

    def a_copy_without_witnesses(self):
        node, other = self.nodes
        self.log.info("A peer that sends a copy without witnesses unasked is asked for the whole transaction, if it serves witnesses")
        coins = self.drop_coins(2)
        lone = self.drop_spend(coins[:1])
        pusher = other.add_p2p_connection(Recorder())
        pusher.send_and_ping(msg_tx(stripped(lone)))
        self.let_requests_go_out()
        pusher.wait_until(lambda: pusher.asked_for(lone) != [])
        assert_equal(pusher.asked_for(lone), [MSG_WITNESS_TX])
        pusher.send_and_ping(msg_tx(lone))
        assert_equal(other.getrawmempool(), [lone.hash])
        # A peer from before witnesses has no more than it sent
        left = self.drop_spend(coins[1:])
        old = other.add_p2p_connection(RecorderBeforeWitnesses())
        old.send_and_ping(msg_tx(stripped(left)))
        self.let_requests_go_out()
        old.sync_with_ping()
        assert_equal(old.asked_for(left), [])
        # and the transaction is taken from whoever sends it whole
        pusher.send_and_ping(msg_tx(left))
        assert_equal(sorted(other.getrawmempool()), sorted([lone.hash, left.hash]))
        self.sync_mempools()
        self.generate(node, 1)

    def a_peer_from_before_witnesses(self):
        node = self.nodes[0]
        self.log.info("A peer from before witnesses is not told of a transaction with witnesses, and is not sent one")
        coins = self.drop_coins(1)
        old = node.add_p2p_connection(RecorderBeforeWitnesses())
        # One that has set a filter checks no scripts. This filter matches everything
        light = node.add_p2p_connection(RecorderBeforeWitnesses())
        light.send_and_ping(msg_filterload(data=b"\xff", nHashFuncs=1))
        new = node.add_p2p_connection(Recorder())
        peers = (old, light, new)

        plain = tx_from_hex(node.gettransaction(node.sendtoaddress(node.getnewaddress(), 1))["hex"])
        plain.rehash()
        spend = self.drop_spend(coins)
        node.sendrawtransaction(spend.serialize().hex())

        def announcements_went_out():
            self.bump_mocktime(30)
            for peer in peers:
                peer.sync_with_ping()
            return all(plain.sha256 in peer.announced for peer in peers) and all(spend.sha256 in peer.announced for peer in (light, new))

        self.wait_until(announcements_went_out)
        assert spend.sha256 not in old.announced
        # nor when it asks for all that the node has
        old.send_and_ping(msg_mempool())
        self.bump_mocktime(30)
        old.sync_with_ping()
        assert spend.sha256 not in old.announced
        # What it reads of the transaction has a hash where it looks for a signature: it would
        # take it for invalid, and whoever sent it for a peer to leave. It is told that there is none
        for inv_type in (MSG_TX, MSG_DSTX):
            old.not_found.clear()
            old.send_and_ping(msg_getdata([CInv(inv_type, spend.sha256)]))
            old.wait_until(lambda: spend.sha256 in old.not_found)
        assert_equal(old.txs, [])
        assert_equal(old.answer_to(MSG_TX, plain).serialize(), plain.serialize())
        assert_equal(light.answer_to(MSG_TX, spend).serialize(), spend.serialize_without_witness())
        assert_equal(new.answer_to(MSG_WITNESS_TX, spend).serialize(), spend.serialize())
        assert_equal(new.answer_to(MSG_TX, spend).serialize(), spend.serialize_without_witness())

        # A block is another matter: the peer asked for it by its hash, and is given all that
        # it can read of it
        block_hash = int(self.generate(node, 1)[0], 16)
        old.send_and_ping(msg_getdata([CInv(MSG_BLOCK, block_hash)]))
        old.wait_until(lambda: old.blocks != [])
        in_block = [n for n, tx in enumerate(old.blocks[-1].vtx) if tx.rehash() == spend.hash]
        assert_equal([old.blocks[-1].vtx[n].serialize() for n in in_block], [spend.serialize_without_witness()])
        # and so when it asks for that transaction of the block, as one does who was told of
        # the block in the compact form: the answer to that has witnesses, which it would misread
        request = msg_getblocktxn()
        request.block_txn_request = BlockTransactionsRequest(block_hash, in_block)
        old.send_and_ping(request)
        old.wait_until(lambda: len(old.blocks) == 2)
        assert_equal(old.blocks[1].serialize(), old.blocks[0].serialize())
        assert_equal(old.blocktxns, [])
        new.send_and_ping(request)
        new.wait_until(lambda: new.blocktxns != [])
        assert_equal([tx.serialize() for tx in new.blocktxns[-1].transactions], [spend.serialize()])
        for peer in peers:
            peer.peer_disconnect()

    def orphans_as_large_as_standard_transactions(self):
        node, other = self.nodes
        self.log.info("A transaction that waits for its parent may be as heavy as a standard one, whatever its size")
        coins = self.drop_coins(1)
        peer = other.add_p2p_connection(Recorder())
        # Five inputs with 24 kB of witness each: what a consolidation of post-quantum coins looks like
        parent = self.drop_spend(coins, outputs=5)
        child = self.drop_spend(self.outputs_of(parent), item_size=2000)
        size, base = len(child.serialize()), len(child.serialize_without_witness())
        assert_greater_than(size, 100000)
        assert_greater_than(400000, 3 * base + size)
        with other.assert_debug_log(["stored orphan tx"], unexpected_msgs=["ignoring large orphan tx"]):
            peer.send_and_ping(msg_tx(child))
        peer.send_and_ping(msg_tx(parent))
        self.wait_until(lambda: child.hash in other.getrawmempool())
        assert parent.hash in other.getrawmempool()
        # (A transaction above the weight of a standard one is above what any transaction may
        # weigh, and is refused before it is asked whether its parent is known.)
        self.sync_mempools()
        self.generate(node, 1)

    def what_is_read_of_a_message(self):
        node, other = self.nodes
        self.log.info("A witness of more items than a stack holds is not read")

        def tx_with_items(count):
            return (struct.pack("<I", 2) + b"\x00\x01" + b"\x01" + b"\x11" * 32 + struct.pack("<I", 0) + b"\x00" + b"\xff" * 4
                    + b"\x00" + ser_compact_size(count) + b"\x00" * count + struct.pack("<I", 0))

        peer = other.add_p2p_connection(P2PInterface())
        # One byte for an item, of which the node would hold 24: a message of 3 MiB is 72 MiB
        with other.assert_debug_log(["Witness has more items than a script stack may"]):
            peer.send_and_ping(RawMessage(b"tx", tx_with_items(MAX_PROTOCOL_MESSAGE_LENGTH - 100)))
        with other.assert_debug_log(["Witness has more items than a script stack may"]):
            peer.send_and_ping(RawMessage(b"tx", tx_with_items(1001)))
        # A thousand it reads, and finds a transaction that is not valid
        with other.assert_debug_log(["with witnesses that are not its own"], unexpected_msgs=["Witness has more items than a script stack may"]):
            peer.send_message(RawMessage(b"tx", tx_with_items(1000)))
            peer.wait_for_disconnect()

        self.log.info("Only a message that carries a block may be longer than 3 MiB, and only after the handshake")
        too_long = bytes(MAX_PROTOCOL_MESSAGE_LENGTH + 1)
        for msgtype in (b"tx", b"headers", b"inv", b"dstx", b"mnlistdiff"):
            peer = other.add_p2p_connection(P2PInterface())
            with other.assert_debug_log([f"Header error: Size too large ({msgtype.decode()}, {len(too_long)} bytes)"]):
                peer.send_message(RawMessage(msgtype, too_long))
                peer.wait_for_disconnect()
        for msgtype in (b"block", b"blocktxn", b"cmpctblock"):
            peer = other.add_p2p_connection(P2PInterface())
            with other.assert_debug_log([f"received: {msgtype.decode()} ({len(too_long)} bytes)"], unexpected_msgs=["Size too large"], timeout=60):
                peer.send_message(RawMessage(msgtype, too_long))
            other.disconnect_p2ps()
            # A peer that has not said who it is may not send that much
            peer = other.add_p2p_connection(P2PInterface(), send_version=False, wait_for_verack=False)
            with other.assert_debug_log([f"Header error: Size too large ({msgtype.decode()}, {len(too_long)} bytes)"]):
                peer.send_message(RawMessage(msgtype, too_long))
                peer.wait_for_disconnect()

        # The encrypted transport has the length of a message before its type, and has always
        # let a packet be as long as the longest message with the longest name of a type: 13
        # bytes more than the message
        longer = too_long + bytes(13)
        peer = node.add_p2p_connection(P2PInterface())
        assert peer.supports_v2_p2p
        with node.assert_debug_log(["V2 transport error: message too large (tx, "]):
            peer.send_message(RawMessage(b"tx", longer))
            peer.wait_for_disconnect()
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(["V2 transport error: message too large (nosuchtype, "]):
            peer.send_message(RawMessage(b"nosuchtype", longer))
            peer.wait_for_disconnect()
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log([f"received: block ({len(longer)} bytes)"], unexpected_msgs=["too large"], timeout=60):
            peer.send_message(RawMessage(b"block", longer))
        node.disconnect_p2ps()
        peer = node.add_p2p_connection(P2PInterface(), send_version=False, wait_for_verack=False)
        assert peer.supports_v2_p2p
        with node.assert_debug_log(["V2 transport error: packet too large"]):
            peer.send_message(RawMessage(b"block", longer))
            peer.wait_for_disconnect()


if __name__ == '__main__':
    PQWitnessRelayTest().main()
