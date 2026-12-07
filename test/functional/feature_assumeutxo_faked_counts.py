#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check the block index of a snapshot node whose transaction counts are faked.

A node that loads a snapshot counts one transaction for each block below the
base that it lacks, until it downloads the block. Two blocks below the base
here carry a transaction besides the coinbase, so those faked counts are lower
than the real ones, and CheckBlockIndex() must not take them for a broken
chain: neither while the background chainstate syncs, nor after a restart, nor
once -reindex-chainstate has dropped a snapshot chainstate that was not
validated yet, which leaves the faked counts in the block index.

The snapshot is authorized with -assumeutxodata: the regtest chain parameters
pin a different chain.
"""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

START_HEIGHT = 199
EXTRA_TX_HEIGHTS = (210, 220)
SNAPSHOT_BASE_HEIGHT = 249
FINAL_HEIGHT = 299


class AssumeutxoFakedCountsTest(BitcoinTestFramework):
    def set_test_params(self):
        """Use the pregenerated, deterministic chain up to height 199."""
        self.num_nodes = 3
        self.rpc_timeout = 120

    def setup_network(self):
        self.add_nodes(3)
        self.start_nodes()

    def run_test(self):
        n0, n1, n2 = self.nodes
        for n in self.nodes:
            n.setmocktime(n.getblockheader(n.getbestblockhash())['time'])

        # n1 and n2 learn the headers up to the base, but not the blocks.
        mini_wallet = MiniWallet(n0)
        for height in range(START_HEIGHT + 1, SNAPSHOT_BASE_HEIGHT + 1):
            if height in EXTRA_TX_HEIGHTS:
                mini_wallet.send_self_transfer(from_node=n0)
            self.generate(n0, nblocks=1, sync_fun=self.no_op)
            block = n0.getblock(n0.getbestblockhash(), 0)
            n1.submitheader(block)
            n2.submitheader(block)
        for height in EXTRA_TX_HEIGHTS:
            assert_equal(len(n0.getblock(n0.getblockhash(height))['tx']), 2)

        dump_output = n0.dumptxoutset('utxos.dat')
        self.pin = f"-assumeutxodata={dump_output['base_height']}:{dump_output['txoutset_hash']}:{dump_output['evo']['hash']}:{dump_output['nchaintx']}:{dump_output['base_hash']}"
        for i in (1, 2):
            self.restart_node(i, extra_args=[self.pin])
        self.generate(n0, nblocks=FINAL_HEIGHT - SNAPSHOT_BASE_HEIGHT, sync_fun=self.no_op)

        self.log.info("Background validation syncs over the faked counts")
        loaded = n1.loadtxoutset(dump_output['path'])
        assert_equal(loaded['base_height'], SNAPSHOT_BASE_HEIGHT)
        self.connect_nodes(0, 1)
        self.wait_until(lambda: len(n1.getchainstates()['chainstates']) == 1)
        self.sync_blocks(nodes=(n0, n1))

        self.log.info("Restarting node 1 to ensure (Check|Load)BlockIndex passes")
        self.restart_node(1, extra_args=[self.pin])
        assert_equal(n1.getblockcount(), FINAL_HEIGHT)

        self.log.info("-reindex-chainstate drops an unvalidated snapshot, and the node syncs normally")
        loaded = n2.loadtxoutset(dump_output['path'])
        assert_equal(loaded['base_height'], SNAPSHOT_BASE_HEIGHT)
        # The snapshot chainstate connects the blocks above the base, and with no
        # peer the background chainstate gets none below it.
        for height in range(SNAPSHOT_BASE_HEIGHT + 1, FINAL_HEIGHT + 1):
            n2.submitblock(n0.getblock(n0.getblockhash(height), 0))
        assert_equal(n2.getblockcount(), FINAL_HEIGHT)
        self.restart_node(2, extra_args=['-reindex-chainstate=1', self.pin])
        chainstate, = n2.getchainstates()['chainstates']
        assert_equal(chainstate.get('snapshot_blockhash'), None)
        assert not (n2.chain_path / "chainstate_snapshot").exists()
        self.connect_nodes(0, 2)
        self.wait_until(lambda: n2.getblockcount() == FINAL_HEIGHT)

        self.log.info("Restarting node 2 to ensure (Check|Load)BlockIndex passes")
        self.restart_node(2, extra_args=[self.pin])
        assert_equal(n2.getblockcount(), FINAL_HEIGHT)


if __name__ == '__main__':
    AssumeutxoFakedCountsTest().main()
