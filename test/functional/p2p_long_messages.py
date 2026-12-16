#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test messages longer than MAX_PROTOCOL_MESSAGE_LENGTH on a chain that schedules pqai2.

Such a message is taken only from a peer that owes this node the answer to a block or
block-transactions request, one for each answer owed. Every other one closes the connection
without a score. Node 1 mines the blocks; node 0, not connected to it, gets them from test peers,
which pad their answers with bytes the node does not read.
"""

from test_framework.messages import (
    BlockTransactions,
    CBlock,
    CBlockHeader,
    CInv,
    from_hex,
    HeaderAndShortIDs,
    MAX_PROTOCOL_MESSAGE_LENGTH,
    MSG_BLOCK,
    MSG_CMPCT_BLOCK,
    msg_block,
    msg_blocktxn,
    msg_cmpctblock,
    msg_headers,
    msg_notfound,
    msg_ping,
    msg_sendcmpct,
)
from test_framework.p2p import (
    P2PInterface,
    p2p_lock,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

LONG_MESSAGE_LENGTH = MAX_PROTOCOL_MESSAGE_LENGTH + 1000
# The block download timeout with no other peer downloading: one block interval.
BLOCK_DOWNLOAD_TIMEOUT = 150


class msg_padded:
    """A message whose payload is followed by zero bytes, up to a length above MAX_PROTOCOL_MESSAGE_LENGTH."""
    __slots__ = ("msgtype", "payload")

    def __init__(self, msg, length=LONG_MESSAGE_LENGTH):
        self.msgtype = msg.msgtype
        payload = msg.serialize()
        self.payload = payload + bytes(length - len(payload))

    def serialize(self):
        return self.payload


class LongMessagePeer(P2PInterface):
    """A peer that remembers every block and block-transactions request it was sent."""
    def __init__(self):
        super().__init__()
        self.requests = []

    def on_getdata(self, message):
        self.requests.extend((inv.type, inv.hash) for inv in message.inv)

    def on_getblocktxn(self, message):
        self.requests.append(("getblocktxn", message.block_txn_request.blockhash))

    def count_requests(self, request_type, block_hash):
        with p2p_lock:
            return self.requests.count((request_type, block_hash))

    def wait_for_request(self, request_type, block_hash, count=1):
        self.wait_until(lambda: self.requests.count((request_type, block_hash)) >= count)


class LongMessagesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2

    def setup_network(self):
        self.setup_nodes()

    def mine(self, count=1, txs=0):
        """Blocks mined by node 1 on the chain node 0 follows."""
        for _ in range(txs):
            self.wallet.send_self_transfer(from_node=self.nodes[1])
        return [self.get_block(block_hash) for block_hash in self.generate(self.nodes[1], count, sync_fun=self.no_op)]

    def mine_sibling(self, of_block):
        """A block on node 1 with the parent of of_block, leaving node 1 on of_block."""
        node = self.nodes[1]
        node.invalidateblock(of_block)
        # Paid to another address than the block it replaces, so that it is another block.
        [sibling_hash] = self.generatetoaddress(node, 1, self.nodes[0].get_deterministic_priv_key().address, sync_fun=self.no_op)
        sibling = self.get_block(sibling_hash)
        node.invalidateblock(sibling.hash)
        node.reconsiderblock(of_block)
        assert_equal(node.getbestblockhash(), self.nodes[0].getbestblockhash())
        return sibling

    def get_block(self, block_hash):
        block = from_hex(CBlock(), self.nodes[1].getblock(block_hash, 0))
        block.rehash()
        for tx in block.vtx:
            tx.rehash()
        return block

    def add_peer(self):
        return self.nodes[0].add_p2p_connection(LongMessagePeer())

    def compact_block(self, block):
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(block, prefill_list=[0])
        return msg_cmpctblock(compact.to_p2p())

    def block_transactions(self, block, transactions):
        msg = msg_blocktxn()
        msg.block_transactions = BlockTransactions(block.sha256, transactions)
        return msg

    def assert_tip(self, block):
        assert_equal(self.nodes[0].getbestblockhash(), block.hash)

    def assert_long_message_refused(self, peer, msg):
        expected = ["V2 transport error: packet too large"] if self.options.v2transport else ["Header error: Size too large"]
        with self.nodes[0].assert_debug_log(expected, unexpected_msgs=["Misbehaving"]):
            peer.send_message(msg_padded(msg))
            peer.wait_for_disconnect()

    def set_mocktime(self, time):
        self.bump_mocktime(time - self.mocktime)

    def answer_long_or_refused(self, peer, msg, refused):
        if refused:
            self.assert_long_message_refused(peer, msg)
        else:
            self.answer_long(peer, msg)

    def requested_then_withdrawn(self, peer, count, withdrawn):
        slow = self.add_peer()
        blocks = self.mine(count)
        requested_at = self.mocktime
        slow.send_message(msg_headers([CBlockHeader(b) for b in blocks]))
        slow.wait_for_request(MSG_BLOCK, blocks[-1].sha256)
        self.bump_mocktime(20)
        for b in blocks[count - withdrawn:]:
            peer.send_message(msg_block(b))
        peer.sync_with_ping()
        return slow, blocks, requested_at

    def answer_long(self, peer, msg):
        peer.send_message(msg_padded(msg))
        peer.sync_with_ping()
        assert peer.is_connected

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(self.nodes[1])
        assert_equal(node.getbestblockhash(), self.nodes[1].getbestblockhash())

        self.log.info("A long message from a peer that was asked for nothing closes the connection without a score")
        self.assert_long_message_refused(self.add_peer(), msg_ping(1))

        self.log.info("A block requested after a headers announcement can be long, once for each request")
        peer = self.add_peer()
        [block] = self.mine()
        peer.send_message(msg_headers([CBlockHeader(block)]))
        peer.wait_for_request(MSG_BLOCK, block.sha256)
        self.answer_long(peer, msg_block(block))
        self.assert_tip(block)
        self.assert_long_message_refused(peer, msg_block(block))

        self.log.info("A block the peer reported not found can no longer be answered with a long message")
        peer = self.add_peer()
        [block] = self.mine()
        peer.send_message(msg_headers([CBlockHeader(block)]))
        peer.wait_for_request(MSG_BLOCK, block.sha256)
        peer.send_and_ping(msg_notfound([CInv(MSG_BLOCK, block.sha256)]))
        self.assert_long_message_refused(peer, msg_block(block))
        self.add_peer().send_and_ping(msg_block(block))
        self.assert_tip(block)

        self.log.info("A long message that answers no request closes the connection without a score, even with one outstanding")
        peer = self.add_peer()
        [block] = self.mine()
        peer.send_message(msg_headers([CBlockHeader(block)]))
        peer.wait_for_request(MSG_BLOCK, block.sha256)
        with node.assert_debug_log([f"ping ({LONG_MESSAGE_LENGTH} bytes) answers no block request"], unexpected_msgs=["Misbehaving"]):
            peer.send_message(msg_padded(msg_ping(1)))
            peer.wait_for_disconnect()
        self.add_peer().send_and_ping(msg_block(block))
        self.assert_tip(block)

        self.log.info("A compact block is never long, not even one that was asked for")
        peer = self.add_peer()
        peer.send_and_ping(msg_sendcmpct(announce=False, version=1))
        [block] = self.mine()
        peer.send_message(msg_headers([CBlockHeader(block)]))
        peer.wait_for_request(MSG_CMPCT_BLOCK, block.sha256)
        with node.assert_debug_log([f"cmpctblock ({LONG_MESSAGE_LENGTH} bytes) answers no block request"], unexpected_msgs=["Misbehaving"]):
            peer.send_message(msg_padded(self.compact_block(block)))
            peer.wait_for_disconnect()
        self.add_peer().send_and_ping(msg_block(block))
        self.assert_tip(block)

        self.log.info("A compact block requested after a headers announcement can be answered with a long block")
        peer = self.add_peer()
        peer.send_and_ping(msg_sendcmpct(announce=False, version=1))
        [block] = self.mine()
        peer.send_message(msg_headers([CBlockHeader(block)]))
        peer.wait_for_request(MSG_CMPCT_BLOCK, block.sha256)
        self.answer_long(peer, msg_block(block))
        self.assert_tip(block)

        self.log.info("A block requested by the block download, not right after an announcement, can be long")
        blocks = self.mine(18)
        with node.assert_debug_log(["Large reorg, won't direct fetch"]):
            peer.send_and_ping(msg_headers([CBlockHeader(b) for b in blocks]))
        peer.wait_for_request(MSG_BLOCK, blocks[0].sha256)
        self.answer_long(peer, msg_block(blocks[0]))
        for block in blocks[1:]:
            peer.wait_for_request(MSG_BLOCK, block.sha256)
            peer.send_message(msg_block(block))
        peer.sync_with_ping()
        self.assert_tip(blocks[-1])

        self.log.info("A block requested with getblockfrompeer can be long")
        fork = self.mine_sibling(node.getblockhash(node.getblockcount() - 1))
        peer.send_and_ping(msg_headers([CBlockHeader(fork)]))
        assert_equal(peer.count_requests(MSG_BLOCK, fork.sha256), 0)
        node.getblockfrompeer(fork.hash, node.getpeerinfo()[-1]["id"])
        peer.wait_for_request(MSG_BLOCK, fork.sha256)
        self.answer_long(peer, msg_block(fork))
        assert_equal(node.getblock(fork.hash)["hash"], fork.hash)

        self.log.info("A block requested again after a compact block with no more work than the tip can be long")
        peer = self.add_peer()
        sibling = self.mine_sibling(node.getbestblockhash())
        peer.send_message(msg_headers([CBlockHeader(sibling)]))
        peer.wait_for_request(MSG_BLOCK, sibling.sha256)
        peer.send_message(msg_notfound([CInv(MSG_BLOCK, sibling.sha256)]))
        peer.send_message(self.compact_block(sibling))
        peer.wait_for_request(MSG_BLOCK, sibling.sha256, count=2)
        self.answer_long(peer, msg_block(sibling))
        assert_equal(node.getblock(sibling.hash)["hash"], sibling.hash)

        self.log.info("A block requested after a compact block whose short ids collide can be long")
        [block] = self.mine(txs=2)
        compact = self.compact_block(block)
        compact.header_and_shortids.shortids[1] = compact.header_and_shortids.shortids[0]
        peer.send_message(compact)
        peer.wait_for_request(MSG_BLOCK, block.sha256)
        self.answer_long(peer, msg_block(block))
        self.assert_tip(block)

        self.log.info("Block transactions requested after a compact block can be long")
        [block] = self.mine(txs=2)
        peer.send_message(self.compact_block(block))
        peer.wait_for_request("getblocktxn", block.sha256)
        self.answer_long(peer, self.block_transactions(block, block.vtx[1:]))
        self.assert_tip(block)

        self.log.info("A block requested after block transactions that do not complete the block can be long")
        [block] = self.mine(txs=2)
        peer.send_message(self.compact_block(block))
        peer.wait_for_request("getblocktxn", block.sha256)
        peer.send_message(self.block_transactions(block, block.vtx[:0:-1]))
        peer.wait_for_request(MSG_BLOCK, block.sha256)
        self.answer_long(peer, msg_block(block))
        self.assert_tip(block)

        self.log.info("A block requested again after a compact block too far ahead of the tip can be long")
        blocks = self.mine(3)
        peer.send_message(msg_headers([CBlockHeader(b) for b in blocks]))
        peer.wait_for_request(MSG_BLOCK, blocks[2].sha256)
        peer.send_message(msg_notfound([CInv(MSG_BLOCK, blocks[2].sha256)]))
        peer.send_message(self.compact_block(blocks[2]))
        peer.wait_for_request(MSG_BLOCK, blocks[2].sha256, count=2)
        self.answer_long(peer, msg_block(blocks[2]))
        for block in blocks[:2]:
            peer.send_message(msg_block(block))
        peer.sync_with_ping()
        self.assert_tip(blocks[2])

        self.log.info("Block transactions requested from three peers at once can all be long")
        first = self.add_peer()
        parallel = [self.add_peer(), node.add_outbound_p2p_connection(LongMessagePeer(), p2p_idx=0)]
        for hb_peer in parallel:
            hb_peer.send_and_ping(msg_sendcmpct(announce=False, version=1))
            [block] = self.mine()
            hb_peer.send_and_ping(msg_block(block))
            self.assert_tip(block)
        [block] = self.mine(txs=2)
        for p in [first] + parallel:
            p.send_message(self.compact_block(block))
            p.wait_for_request("getblocktxn", block.sha256)
        for p in [first] + parallel:
            self.answer_long(p, self.block_transactions(block, block.vtx[1:]))
        self.assert_tip(block)

        self.log.info("A request withdrawn because the block came from elsewhere takes a long answer that begins while "
                      "the block download timeout would still let it finish")
        for late in [False, True]:
            # The first block in flight has the timeout from its request.
            slow = self.add_peer()
            [block] = self.mine()
            requested_at = self.mocktime
            slow.send_message(msg_headers([CBlockHeader(block)]))
            slow.wait_for_request(MSG_BLOCK, block.sha256)
            self.bump_mocktime(20)
            peer.send_and_ping(msg_block(block))
            self.assert_tip(block)
            self.set_mocktime(requested_at + BLOCK_DOWNLOAD_TIMEOUT + (1 if late else -1))
            self.answer_long_or_refused(slow, msg_block(block), late)

            # The second has it once the first has arrived.
            slow = self.add_peer()
            blocks = self.mine(2)
            slow.send_message(msg_headers([CBlockHeader(b) for b in blocks]))
            slow.wait_for_request(MSG_BLOCK, blocks[1].sha256)
            self.bump_mocktime(20)
            peer.send_and_ping(msg_block(blocks[1]))
            self.bump_mocktime(BLOCK_DOWNLOAD_TIMEOUT - 40)
            slow.send_and_ping(msg_block(blocks[0]))
            self.assert_tip(blocks[1])
            self.bump_mocktime(BLOCK_DOWNLOAD_TIMEOUT + (1 if late else -1))
            self.answer_long_or_refused(slow, msg_block(blocks[1]), late)

            # The same when the blocks ahead were withdrawn too: the peer still answers them first.
            slow = self.add_peer()
            blocks = self.mine(3)
            slow.send_message(msg_headers([CBlockHeader(b) for b in blocks]))
            slow.wait_for_request(MSG_BLOCK, blocks[2].sha256)
            self.bump_mocktime(20)
            for b in blocks:
                peer.send_message(msg_block(b))
            peer.sync_with_ping()
            self.assert_tip(blocks[2])
            self.bump_mocktime(BLOCK_DOWNLOAD_TIMEOUT - 40)
            slow.send_and_ping(msg_block(blocks[0]))
            self.bump_mocktime(BLOCK_DOWNLOAD_TIMEOUT - 1)
            slow.send_and_ping(msg_block(blocks[1]))
            self.bump_mocktime(BLOCK_DOWNLOAD_TIMEOUT + (1 if late else -1))
            self.answer_long_or_refused(slow, msg_block(blocks[2]), late)

            # The timeout grows with the number of peers the node downloads from, as for a block in flight.
            slow = self.add_peer()
            [block] = self.mine()
            requested_at = self.mocktime
            slow.send_message(msg_headers([CBlockHeader(block)]))
            slow.wait_for_request(MSG_BLOCK, block.sha256)
            self.bump_mocktime(20)
            peer.send_and_ping(msg_block(block))
            self.assert_tip(block)
            self.bump_mocktime(BLOCK_DOWNLOAD_TIMEOUT - 40)
            busy = self.add_peer()
            [next_block] = self.mine()
            busy.send_message(msg_headers([CBlockHeader(next_block)]))
            busy.wait_for_request(MSG_BLOCK, next_block.sha256)
            slow.sync_with_ping()
            self.set_mocktime(requested_at + BLOCK_DOWNLOAD_TIMEOUT * 3 // 2 + (1 if late else -1))
            self.answer_long_or_refused(slow, msg_block(block), late)
            busy.send_and_ping(msg_block(next_block))
            self.assert_tip(next_block)

            # A request the peer never answers holds the next one back until its deadline...
            slow, blocks, requested_at = self.requested_then_withdrawn(peer, 2, 2)
            self.set_mocktime(requested_at + 2 * BLOCK_DOWNLOAD_TIMEOUT + (1 if late else -1))
            self.answer_long_or_refused(slow, msg_block(blocks[1]), late)

            # ... even when the peer answers a later one, since only an answer to the earliest restarts the timer.
            slow, blocks, requested_at = self.requested_then_withdrawn(peer, 3, 3)
            self.set_mocktime(requested_at + BLOCK_DOWNLOAD_TIMEOUT - 20)
            slow.send_and_ping(msg_block(blocks[1]))
            self.set_mocktime(requested_at + 2 * BLOCK_DOWNLOAD_TIMEOUT + (1 if late else -1))
            self.answer_long_or_refused(slow, msg_block(blocks[2]), late)

            # A notfound for the earliest restarts it.
            slow, blocks, requested_at = self.requested_then_withdrawn(peer, 2, 1)
            self.set_mocktime(requested_at + BLOCK_DOWNLOAD_TIMEOUT - 20)
            slow.send_and_ping(msg_notfound([CInv(MSG_BLOCK, blocks[0].sha256)]))
            peer.send_and_ping(msg_block(blocks[0]))
            self.assert_tip(blocks[1])
            self.bump_mocktime(BLOCK_DOWNLOAD_TIMEOUT + (1 if late else -1))
            self.answer_long_or_refused(slow, msg_block(blocks[1]), late)

        self.log.info("A block asked for again with getblockfrompeer while it is in flight from the same peer takes both "
                      "answers, though the first begins after the first request's deadline, and no third")
        for long_answers in [False, True]:
            slow = self.add_peer()
            slow_id = node.getpeerinfo()[-1]["id"]
            [block] = self.mine()
            requested_at = self.mocktime
            slow.send_message(msg_headers([CBlockHeader(block)]))
            slow.wait_for_request(MSG_BLOCK, block.sha256)
            self.bump_mocktime(100)
            node.getblockfrompeer(block.hash, slow_id)
            slow.wait_for_request(MSG_BLOCK, block.sha256, count=2)
            self.set_mocktime(requested_at + BLOCK_DOWNLOAD_TIMEOUT + 10)
            for _ in range(2):
                if long_answers:
                    self.answer_long(slow, msg_block(block))
                else:
                    slow.send_and_ping(msg_block(block))
                self.assert_tip(block)
            self.assert_long_message_refused(slow, msg_block(block))

        self.log.info("The short answer to the first request takes that request, not the second, after its deadline")
        slow = self.add_peer()
        slow_id = node.getpeerinfo()[-1]["id"]
        [block] = self.mine()
        requested_at = self.mocktime
        slow.send_message(msg_headers([CBlockHeader(block)]))
        slow.wait_for_request(MSG_BLOCK, block.sha256)
        self.bump_mocktime(100)
        node.getblockfrompeer(block.hash, slow_id)
        slow.wait_for_request(MSG_BLOCK, block.sha256, count=2)
        self.set_mocktime(requested_at + BLOCK_DOWNLOAD_TIMEOUT + 10)
        [other] = self.mine()
        slow.send_message(msg_headers([CBlockHeader(other)]))
        slow.wait_for_request(MSG_BLOCK, other.sha256)
        slow.send_and_ping(msg_block(block))
        self.answer_long(slow, msg_block(block))
        self.answer_long(slow, msg_block(other))
        self.assert_tip(other)

        self.log.info("On a chain that does not schedule pqai2 no message may be long, not even a requested block")
        self.restart_node(0, extra_args=["-vbparams=pqai2:-2:0"])
        peer = self.add_peer()
        [block] = self.mine()
        peer.send_message(msg_headers([CBlockHeader(block)]))
        peer.wait_for_request(MSG_BLOCK, block.sha256)
        self.assert_long_message_refused(peer, msg_block(block))


if __name__ == '__main__':
    LongMessagesTest().main()
