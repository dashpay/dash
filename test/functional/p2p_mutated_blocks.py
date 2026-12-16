#!/usr/bin/env python3
# Copyright (c) The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""
Test that an attacker can't degrade compact block relay by sending unsolicited
mutated blocks to clear in-flight blocktxn requests from other honest peers.
"""

from test_framework.p2p import P2PInterface
from test_framework.messages import (
    BlockTransactions,
    CBlockHeader,
    msg_cmpctblock,
    msg_block,
    msg_blocktxn,
    msg_generic,
    HeaderAndShortIDs,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.blocktools import (
    COINBASE_MATURITY,
    create_block,
    NORMAL_GBT_REQUEST_PARAMS,
)
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet
import copy

class MutatedBlocksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, COINBASE_MATURITY)

        honest_relayer = self.nodes[0].add_outbound_p2p_connection(P2PInterface(), p2p_idx=0, connection_type="outbound-full-relay")
        attacker = self.nodes[0].add_p2p_connection(P2PInterface())

        # Create new block with two transactions (coinbase + 1 self-transfer).
        # The self-transfer transaction is needed to trigger a compact block
        # `getblocktxn` roundtrip.
        tx = self.wallet.create_self_transfer()["tx"]
        block = create_block(tmpl=self.nodes[0].getblocktemplate(NORMAL_GBT_REQUEST_PARAMS), txlist=[tx])
        block.solve()

        # Create mutated version of the block by changing the transaction
        # version on the self-transfer. Dash has no witness data, so mutating a
        # transaction (which changes its hash and hence the block's merkle root)
        # is what trips the mutation check.
        mutated_block = copy.deepcopy(block)
        mutated_block.vtx[1].nVersion = 4

        # Announce the new block via a compact block through the honest relayer
        cmpctblock = HeaderAndShortIDs()
        cmpctblock.initialize_from_block(block)
        honest_relayer.send_message(msg_cmpctblock(cmpctblock.to_p2p()))

        # Wait for a `getblocktxn` that attempts to fetch the self-transfer
        def self_transfer_requested():
            if not honest_relayer.last_message.get('getblocktxn'):
                return False

            get_block_txn = honest_relayer.last_message['getblocktxn']
            return (
                get_block_txn.block_txn_request.blockhash == block.sha256
                and get_block_txn.block_txn_request.indexes == [1]
            )
        honest_relayer.wait_until(self_transfer_requested, timeout=5)

        # Block at height 101 should be the only one in flight from peer 0
        peer_info_prior_to_attack = self.nodes[0].getpeerinfo()
        assert_equal(peer_info_prior_to_attack[0]['id'], 0)
        assert_equal([101], peer_info_prior_to_attack[0]["inflight"])

        # Attempt to clear the honest relayer's download request by sending the
        # mutated block (as the attacker).
        with self.nodes[0].assert_debug_log(expected_msgs=["Block mutated: bad-txnmrklroot, hashMerkleRoot mismatch"]):
            attacker.send_message(msg_block(mutated_block))
            # Attacker should get disconnected for sending a mutated block
            attacker.wait_for_disconnect(timeout=5)

        # Block at height 101 should *still* be the only block in-flight from
        # peer 0
        peer_info_after_attack = self.nodes[0].getpeerinfo()
        assert_equal(peer_info_after_attack[0]['id'], 0)
        assert_equal([101], peer_info_after_attack[0]["inflight"])

        # The honest relayer should be able to complete relaying the block by
        # sending the blocktxn that was requested.
        block_txn = msg_blocktxn()
        block_txn.block_transactions = BlockTransactions(blockhash=block.sha256, transactions=[tx])
        honest_relayer.send_and_ping(block_txn)
        assert_equal(int(self.nodes[0].getbestblockhash(), 16), block.sha256)


        # Check that the mutation check doesn't trigger on a header that doesn't connect to anything
        assert_equal(len(self.nodes[0].getpeerinfo()), 1)
        attacker = self.nodes[0].add_p2p_connection(P2PInterface())
        block_missing_prev = copy.deepcopy(block)
        block_missing_prev.hashPrevBlock = 123
        block_missing_prev.solve()

        # Attacker gets a DoS score of 10, not immediately disconnected, so we do it 10 times to get to 100
        for _ in range(10):
            assert_equal(len(self.nodes[0].getpeerinfo()), 2)
            with self.nodes[0].assert_debug_log(expected_msgs=[f"header {block_missing_prev.hash} has prev block not found"]):
                attacker.send_message(msg_block(block_missing_prev))
        attacker.wait_for_disconnect(timeout=5)

        # A mutated block whose header does not connect, and a compact block whose header is followed by nothing.
        mutated_missing_prev = copy.deepcopy(mutated_block)
        mutated_missing_prev.hashPrevBlock = 123
        mutated_missing_prev.solve()

        def header_alone_cmpctblock(time_offset):
            block = create_block(tmpl=self.nodes[0].getblocktemplate(NORMAL_GBT_REQUEST_PARAMS))
            block.nTime += time_offset
            block.solve()
            return block, msg_generic(b"cmpctblock", CBlockHeader(block).serialize())

        # On a chain that schedules pqai2 a block message is read after its header, so the mutated body is not read
        # and the peer is scored for the header; a compact block's header is accepted before the rest is read.
        attacker = self.nodes[0].add_p2p_connection(P2PInterface())
        with self.nodes[0].assert_debug_log(expected_msgs=["(0 -> 10): invalid header via block"], unexpected_msgs=["mutated block"]):
            attacker.send_and_ping(msg_block(mutated_missing_prev))
        cmpct_block, malformed_cmpctblock = header_alone_cmpctblock(time_offset=0)
        attacker.send_and_ping(malformed_cmpctblock)
        assert_equal(self.nodes[0].getblockheader(cmpct_block.hash)["hash"], cmpct_block.hash)

        # On a chain that does not schedule pqai2 both messages are read whole first.
        self.restart_node(0, extra_args=["-vbparams=pqai2:-2:0"])
        attacker = self.nodes[0].add_p2p_connection(P2PInterface())
        cmpct_block, malformed_cmpctblock = header_alone_cmpctblock(time_offset=1)
        attacker.send_and_ping(malformed_cmpctblock)
        assert_raises_rpc_error(-5, "Block not found", self.nodes[0].getblockheader, cmpct_block.hash)
        with self.nodes[0].assert_debug_log(expected_msgs=["(0 -> 10)", "AcceptBlock FAILED (prev-blk-not-found)"], unexpected_msgs=["mutated block"]):
            attacker.send_and_ping(msg_block(block_missing_prev))
        with self.nodes[0].assert_debug_log(expected_msgs=["Block mutated: bad-txnmrklroot", "(10 -> 110) DISCOURAGE THRESHOLD EXCEEDED: mutated block"]):
            attacker.send_message(msg_block(mutated_missing_prev))
            attacker.wait_for_disconnect(timeout=5)


if __name__ == '__main__':
    MutatedBlocksTest().main()
