#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test which witnesses a node keeps (dashpay/dips#203).

A node drops the witnesses of a block by the block file, once every block of the file is deeper than the
last 288 blocks of its chain, or than -keepwitnesses; with -keepwitnesses=0 it keeps all. A masternode
keeps those above its retention point, and all of them where it does not know that point, as on regtest.
No output is spent through a witness yet, so a block that gets its set is connected and is invalid for its
script: that is how this test sees whether a node still had the set.

- -keepwitnesses below 288 is refused;
- a waiting block deeper than 288 blocks has its set dropped on an ordinary node, which asks a peer for it
  again when a reorganisation reaches the block, and kept on a node that keeps all and on a masternode;
- the witnesses of a block file are kept while its last block is one of the last 288 blocks of the chain,
  and dropped one block later.
"""

from test_framework.blocksize import block_from_template
from itertools import count

from test_framework.messages import NODE_WITNESS
from test_framework.p2p import P2P_SERVICES, P2PWitnessServer
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet, MiniWalletMode

IN_FORCE_HEIGHT = 150
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
    f"-vbparams=pqai:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
    f"-vbparams=pqai2:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
    "-fastprune",
    "-acceptnonstdtxn=1",
]


class WitnessKeepTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [COMMON_ARGS, COMMON_ARGS + ["-keepwitnesses=0"], COMMON_ARGS + ["-txindex=1"]]

    def setup_network(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_node(0)
        self.start_node(1)
        key = self.nodes[0].bls("generate")["secret"]
        self.extra_args[2].append(f"-masternodeblsprivkey={key}")
        self.start_node(2, extra_args=self.extra_args[2])
        self.connect_nodes(0, 1)
        self.connect_nodes(2, 1)

    def server(self, node):
        # a masternode takes no inbound peer until it counts itself synced
        return node.add_outbound_p2p_connection(P2PWitnessServer(), p2p_idx=next(self.p2p_idx), services=P2P_SERVICES | NODE_WITNESS)

    def tip_status(self, node, block):
        return [tip["status"] for tip in node.getchaintips() if tip["hash"] == block.hash]

    def waiting(self):
        """A block on the tip that commits to a witness, beside a block of the same height that every node
        connects; every node stores its set and keeps it waiting"""
        tx = self.wallet.create_self_transfer()["tx"]
        tx.vin[0].scriptSig = b""
        tx.wit = [[b"\x01"]]
        tx.rehash()
        block = block_from_template(self.nodes[0], [tx])
        competing = block_from_template(self.nodes[0], [])
        for node in self.nodes:
            assert_equal(node.submitblock(block.serialize().hex()), "inconclusive")
        for node in self.nodes:
            node.submitblock(competing.serialize().hex())
        self.sync_blocks()
        for node in self.nodes:
            server = self.server(node)
            server.serve(block)
            server.wait_until(lambda: len(server.requests) == 1)
            server.sync_with_ping()
            node.disconnect_p2ps()
            assert_equal(self.tip_status(node, block), ["valid-headers"])
        return block, competing

    def reached(self, node, block, competing, *, asked):
        """Whether the node, once a reorganisation reaches `block`, has its set or asks a peer for it"""
        server = self.server(node)
        server.serve(block)
        node.invalidateblock(competing.hash)
        self.wait_until(lambda: self.tip_status(node, block) == ["invalid"])
        assert_equal(len(server.requests), 1 if asked else 0)
        node.reconsiderblock(competing.hash)
        node.disconnect_p2ps()

    def run_test(self):
        node = self.nodes[0]
        self.p2p_idx = count()
        self.wallet = MiniWallet(node, mode=MiniWalletMode.RAW_OP_TRUE)
        self.generate(self.wallet, IN_FORCE_HEIGHT + 10)

        self.log.info("-keepwitnesses below 288 is refused")
        self.stop_node(0)
        node.assert_start_raises_init_error(self.extra_args[0] + ["-keepwitnesses=287"],
                                            "Error: -keepwitnesses must be 0 or at least 288.")
        self.start_node(0)
        self.connect_nodes(0, 1)

        old, old_competing = self.waiting()
        # enough blocks for the block file of the waiting block to lie deeper than the last 288
        self.generate(node, 400)
        recent, recent_competing = self.waiting()
        # the last block of the recent block's file is the one before the first block of the next file
        recent_file = node.blocks_path / max(path.name for path in node.blocks_path.glob("wit*.dat"))
        next_file = node.blocks_path / f"blk{int(recent_file.name[3:8]) + 1:05}.dat"
        while not next_file.exists():
            self.generate(node, 1)
        last = node.getblockcount() - 1
        # that block is the deepest of the last 288 blocks
        self.generate(node, last + 287 - node.getblockcount())
        # witnesses are dropped when the block index is written
        for i in range(self.num_nodes):
            self.restart_node(i, extra_args=self.extra_args[i])
        self.connect_nodes(0, 1)
        self.connect_nodes(2, 1)

        self.log.info("An ordinary node has dropped the deep set and asks a peer for it when a reorganisation reaches the block")
        witness_files = [sorted(path.name for path in (n.blocks_path).glob("wit*.dat")) for n in self.nodes]
        assert_equal(witness_files[1], witness_files[2])
        assert_equal(witness_files[0], witness_files[1][1:])
        with node.assert_debug_log([], unexpected_msgs=["cannot read the witnesses"]):
            self.reached(node, old, old_competing, asked=True)
        self.log.info("A node that keeps all, and a masternode that does not know its retention point, kept it")
        for keeping in self.nodes[1:]:
            self.reached(keeping, old, old_competing, asked=False)
        self.log.info("The witnesses of a block file are kept while its last block is one of the last 288, and dropped one block later")
        assert recent_file.exists()
        self.generate(node, 1)
        self.restart_node(0, extra_args=self.extra_args[0])
        self.connect_nodes(0, 1)
        assert not recent_file.exists()
        self.reached(node, recent, recent_competing, asked=True)


if __name__ == '__main__':
    WitnessKeepTest().main()
