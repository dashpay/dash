#!/usr/bin/env python3
# Copyright (c) 2014-2016 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the getchaintips RPC.

- introduce a network split
- work on chains of different lengths
- join the network together again
- verify that getchaintips now returns two chain tips.
"""

from test_framework.blocktools import (
    create_block,
    create_coinbase,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

class GetChainTipsTest (BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 4

    def run_test(self):
        self.log.info("Test getchaintips behavior with two chains of different length")
        tips = self.nodes[0].getchaintips()
        assert_equal(len(tips), 1)
        assert_equal(tips[0]['branchlen'], 0)
        assert_equal(tips[0]['height'], 200)
        assert_equal(tips[0]['status'], 'active')

        self.log.info("Split the network and build two chains of different lengths.")
        self.split_network()
        self.generate(self.nodes[0], 10, sync_fun=lambda: self.sync_all(self.nodes[:2]))
        self.generate(self.nodes[2], 20, sync_fun=lambda: self.sync_all(self.nodes[2:]))

        tips = self.nodes[1].getchaintips()
        assert_equal(len(tips), 1)
        shortTip = tips[0]
        assert_equal(shortTip['branchlen'], 0)
        assert_equal(shortTip['height'], 210)
        assert_equal(tips[0]['status'], 'active')

        tips = self.nodes[3].getchaintips()
        assert_equal(len(tips), 1)
        longTip = tips[0]
        assert_equal(longTip['branchlen'], 0)
        assert_equal(longTip['height'], 220)
        assert_equal(tips[0]['status'], 'active')

        self.log.info("Join the network halves and check that we now have two tips")
        # (at least at the nodes that previously had the short chain).
        self.join_network()

        tips = self.nodes[0].getchaintips()
        assert_equal(len(tips), 2)
        assert_equal(tips[0], longTip)

        assert_equal(tips[1]['branchlen'], 10)
        assert_equal(tips[1]['status'], 'valid-fork')
        # We already checked that the long tip is the active one,
        # update data to verify that the short tip matches the expected one.
        tips[1]['branchlen'] = 0
        tips[1]['status'] = 'active'
        tips[1]['forkpoint'] = tips[1]['hash']
        assert_equal(tips[1], shortTip)

        self.log.info("Test getchaintips behavior with invalid blocks")
        self.disconnect_nodes(0, 1)
        n0 = self.nodes[0]
        tip = int(n0.getbestblockhash(), 16)
        start_height = self.nodes[0].getblockcount()
        # Create invalid block (too high coinbase)
        block_time = n0.getblock(n0.getbestblockhash())['time'] + 1
        invalid_block = create_block(tip, create_coinbase(start_height+1, nValue=1000), block_time)
        invalid_block.solve()

        block_time += 1
        block2 = create_block(invalid_block.sha256, create_coinbase(2), block_time, version=4)
        block2.solve()

        self.log.info("Submit headers-only chain")
        n0.submitheader(invalid_block.serialize().hex())
        n0.submitheader(block2.serialize().hex())
        tips = n0.getchaintips()
        assert_equal(len(tips), 3)
        assert_equal(tips[0]['status'], 'headers-only')

        self.log.info("Submit invalid block that invalidates the headers-only chain")
        n0.submitblock(invalid_block.serialize().hex())
        tips = n0.getchaintips()
        assert_equal(len(tips), 3)
        assert_equal(tips[0]['status'], 'invalid')

        self.log.info("Test getchaintips behavior when a fork branches again")
        def tips_by_hash():
            return {tip['hash']: tip for tip in n0.getchaintips()}

        expected = tips_by_hash().keys() - {shortTip['hash']}
        for extra_time in (1, 2):
            header = create_block(int(shortTip['hash'], 16), create_coinbase(shortTip['height'] + 1), block_time + extra_time)
            header.solve()
            n0.submitheader(header.serialize().hex())
            assert_equal(tips_by_hash()[header.hash]['branchlen'], 11)
            expected |= {header.hash}
        tips = tips_by_hash()
        assert_equal(tips.keys(), expected)

        self.log.info("Test getchaintips behavior when the active chain ends below the forks")
        rolled_back = n0.getblockhash(100)
        new_tip = n0.getblockhash(99)
        n0.invalidateblock(rolled_back)
        tips_below = tips_by_hash()
        # The long chain is no tip any more, because the invalid block builds on it
        branches = tips.keys() - {longTip['hash']}
        assert_equal(tips_below.keys(), branches | {new_tip})
        assert_equal(tips_below[new_tip]['status'], 'active')
        for block_hash in branches:
            assert_equal(tips_below[block_hash]['forkpoint'], new_tip)
        n0.reconsiderblock(rolled_back)
        assert_equal(n0.getbestblockhash(), longTip['hash'])
        assert_equal(tips_by_hash().keys(), tips.keys())

        self.log.info("Test that getchaintips finds the same tips after a restart")
        self.restart_node(0)
        assert_equal(tips_by_hash().keys(), tips.keys())


if __name__ == '__main__':
    GetChainTipsTest ().main ()
