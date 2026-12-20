#!/usr/bin/env python3
# Copyright (c) 2014-2020 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test running dashd with -reindex and -reindex-chainstate options.

- Start a single node and generate 3 blocks.
- Stop the node and restart it with -reindex. Verify that the node has reindexed up to block 3.
- Stop the node and restart it with -reindex-chainstate. Verify that the node has reindexed up to block 3.
- Verify that out-of-order blocks are correctly processed, see LoadExternalBlockFile()
- Verify that a node killed right after -reindex or -reindex-chainstate restarts without another reindex,
  on a chain past DIP0003 activation so that the EvoDB state is checked against the coins DB.
- Verify that a node synced past DIP0003 from an empty datadir skips the masternode list diff repair on restart.
- Verify that a node restarted without -reindex after being killed mid-reindex does not wipe the index data again.
"""

import shutil

from test_framework.test_framework import BitcoinTestFramework
from test_framework.messages import MAGIC_BYTES
from test_framework.util import assert_equal

DIP0003_HEIGHT = 432


class ReindexTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def reindex(self, justchainstate=False):
        self.generatetoaddress(self.nodes[0], 3, self.nodes[0].get_deterministic_priv_key().address)
        blockcount = self.nodes[0].getblockcount()
        self.stop_nodes()
        extra_args = [["-reindex-chainstate" if justchainstate else "-reindex"]]
        self.start_nodes(extra_args)
        assert_equal(self.nodes[0].getblockcount(), blockcount)  # start_node is blocking on reindex
        self.log.info("Success")

    # Check that blocks can be processed out of order
    def out_of_order(self):
        # The previous test created 12 blocks
        assert_equal(self.nodes[0].getblockcount(), 12)
        self.stop_nodes()

        # In this test environment, blocks will always be in order (since
        # we're generating them rather than getting them from peers), so to
        # test out-of-order handling, swap blocks 1 and 2 on disk.
        blk0 = self.nodes[0].blocks_path / "blk00000.dat"
        with open(self.nodes[0].blocks_path / "xor.dat", "rb") as xor_f:
            NUM_XOR_BYTES = 8 # From InitBlocksdirXorKey::xor_key.size()
            xor_dat = xor_f.read(NUM_XOR_BYTES)

        def util_xor(data, key, *, offset):
            data = bytearray(data)
            for i in range(len(data)):
                data[i] ^= key[(i + offset) % len(key)]
            return bytes(data)

        with open(blk0, 'r+b') as bf:
            # Read at least the first few blocks (including genesis)
            b = util_xor(bf.read(2000), xor_dat, offset=0)

            # Find the offsets of blocks 2, 3, and 4 (the first 3 blocks beyond genesis)
            # by searching for the regtest marker bytes (see pchMessageStart).
            def find_block(b, start):
                return b.find(MAGIC_BYTES["regtest"], start)+4

            genesis_start = find_block(b, 0)
            assert_equal(genesis_start, 4)
            b2_start = find_block(b, genesis_start)
            b3_start = find_block(b, b2_start)
            b4_start = find_block(b, b3_start)

            # Blocks 2 and 3 should be the same size.
            assert_equal(b3_start - b2_start, b4_start - b3_start)

            # Swap the second and third blocks (don't disturb the genesis block).
            bf.seek(b2_start)
            bf.write(util_xor(b[b3_start:b4_start], xor_dat, offset=b2_start))
            bf.write(util_xor(b[b2_start:b3_start], xor_dat, offset=b3_start))

        # The reindexing code should detect and accommodate out of order blocks.
        with self.nodes[0].assert_debug_log([
            'LoadExternalBlockFile: Out of order block',
            'LoadExternalBlockFile: Processing out of order child',
        ]):
            extra_args = [["-reindex"]]
            self.start_nodes(extra_args)

        # All blocks should be accepted and processed.
        assert_equal(self.nodes[0].getblockcount(), 12)

    def kill_after_reindex(self, justchainstate):
        node = self.nodes[0]
        blockcount = node.getblockcount()
        self.stop_nodes()
        with node.assert_debug_log(["initload thread exit"], timeout=10):
            self.start_node(0, extra_args=["-reindex-chainstate" if justchainstate else "-reindex"])
        node.kill_process()
        self.start_node(0)
        assert_equal(node.getblockcount(), blockcount)

    def no_repair_after_fresh_sync(self):
        node = self.nodes[0]
        self.stop_node(0)
        for d in ("blocks", "chainstate", "evodb", "llmq", "indexes"):
            shutil.rmtree(node.chain_path / d)
        self.start_node(0)
        self.generatetoaddress(node, DIP0003_HEIGHT + 8, node.get_deterministic_priv_key().address)
        with node.assert_debug_log(["Masternode list diffs are already repaired"],
                                   unexpected_msgs=["Verifying and repairing masternode list diffs"], timeout=10):
            self.restart_node(0)
        with node.assert_debug_log(["Verifying and repairing masternode list diffs"], timeout=10):
            self.restart_node(0, extra_args=["-forceevodbrepair"])

    def continue_reindex_after_shutdown(self):
        node = self.nodes[0]
        self.generate(node, 1500)

        # Restart node with reindex and stop reindex as soon as it starts reindexing
        self.log.info("Restarting node while reindexing..")
        node.stop_node()
        with node.busy_wait_for_debug_log([b'initload thread start']):
            node.start(['-blockfilterindex', '-reindex'])
            node.wait_for_rpc_connection(wait_for_import=False)
        node.stop_node()

        # Start node without the reindex flag and verify it does not wipe the indexes data again
        db_path = node.chain_path / 'indexes' / 'blockfilter' / 'basic' / 'db'
        with node.assert_debug_log(expected_msgs=[f'Opening LevelDB in {db_path}'], unexpected_msgs=[f'Wiping LevelDB in {db_path}']):
            node.start(['-blockfilterindex'])
            node.wait_for_rpc_connection(wait_for_import=False)
        node.stop_node()

    def run_test(self):
        self.reindex(False)
        self.reindex(True)
        self.reindex(False)
        self.reindex(True)

        self.out_of_order()

        node = self.nodes[0]
        self.generatetoaddress(node, DIP0003_HEIGHT + 8 - node.getblockcount(), node.get_deterministic_priv_key().address)
        self.kill_after_reindex(False)
        self.kill_after_reindex(True)

        self.no_repair_after_fresh_sync()
        self.continue_reindex_after_shutdown()


if __name__ == '__main__':
    ReindexTest().main()
