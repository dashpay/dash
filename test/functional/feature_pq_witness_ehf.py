#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Witnesses where masternodes start the deployment (an EHF signal), and blocks come out of order.

Whether a deployment that an EHF signal starts is active for a block follows from a record
that a node makes when it connects the block's parent. Headers do not show it. A node that is
given a block before the blocks under it therefore does not know whether witnesses are active
for that block. Such a block is kept if it keeps the rules under either answer, it is never
marked invalid, and the node decides when it connects the block.

Two nodes stop following the chain before the signal is mined. The chain goes on: the signal,
the activation, and a block of more than 2 MB, which only a block with witnesses can be. Each
of the two is then given the headers, that block first, and the blocks under it afterwards;
one of them is restarted in between. Both end on the chain of the nodes that had every block
in order, with nothing marked invalid.
"""

from test_framework.messages import (
    CBlock,
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    from_hex,
    tx_from_hex,
)
from test_framework.script import pq_output_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_greater_than

WINDOW = 10
PQ_BIT = 17  # the version bit of the deployment (pqai2)
# A post-quantum output whose tree is one leaf that drops twelve items and leaves a one:
# anyone can spend it, with a witness as large as a witness may be
DROP_LEAF = bytes([0x6d] * 6 + [0x51])
DROP_SCRIPT = pq_output_script(DROP_LEAF)
CONTROL = bytes([0xd1])


class PQWitnessEhfTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # The last field: the deployment starts with an EHF signal of the masternodes
        args = [f"-vbparams=pqai2:0:999999999999:0:{WINDOW}:8:8:5:1", "-acceptnonstdtxn=1", "-rpcserialversion=1", "-persistmempool=0"]
        # One masternode is enough: the EHF signal only needs a recovered signature of any quorum
        self.set_dash_test_params(4, 1, extra_args=[args] * 4)
        self.set_dash_llmq_test_params(1, 1)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def ehf_signals_in_mempool(self, node, version_bit):
        return [txid for txid in node.getrawmempool()
                if node.getrawtransaction(txid, True).get('mnhfTx', {}).get('signal', {}).get('versionBit') == version_bit]

    def big_block(self, node):
        """A block with 2.3 MB of witnesses: 24 inputs with twelve items of 8,000 bytes each."""
        paying = CTransaction()
        paying.nVersion = 2
        paying.vout = [CTxOut(COIN, DROP_SCRIPT) for _ in range(24)]
        funded = node.signrawtransactionwithwallet(node.fundrawtransaction(paying.serialize().hex())["hex"])["hex"]
        txid = int(node.sendrawtransaction(funded), 16)
        coins = [n for n, out in enumerate(tx_from_hex(funded).vout) if out.scriptPubKey == DROP_SCRIPT]
        self.generate(node, 1, sync_fun=self.sync_chain)
        dest = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        txs = []
        for start in range(0, 24, 4):
            tx = CTransaction()
            tx.nVersion = 2
            for n in coins[start:start + 4]:
                txin = CTxIn(COutPoint(txid, n))
                txin.set_witness([bytes([start]) * 8000] + [b"\x07" * 8000] * 11 + [DROP_LEAF, CONTROL])
                tx.vin.append(txin)
            tx.vout = [CTxOut(4 * COIN - 100000, dest)]
            node.sendrawtransaction(tx.serialize().hex())
            txs.append(tx.rehash())
        block_hash = self.generate(node, 1, sync_fun=self.sync_chain)[0]
        assert_equal(sorted(txs), sorted(node.getblock(block_hash)["tx"][1:]))
        return block_hash

    def sync_chain(self):
        self.sync_blocks(self.following)

    def sync_blocks(self, nodes=None, **kwargs):
        # The helpers that mine a quorum wait for every node: here, for the nodes that follow the chain
        super().sync_blocks(nodes if nodes is not None else getattr(self, "following", None), **kwargs)

    def sync_mempools(self, nodes=None, **kwargs):
        super().sync_mempools(nodes if nodes is not None else getattr(self, "following", None), **kwargs)

    def set_sporks(self):
        self.nodes[0].sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        self.nodes[0].sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 4070908800)
        self.wait_for_sporks_same()

    def run_test(self):
        node = self.nodes[0]
        mn_node = self.mninfo[0].get_node(self)
        behind = [n for n in self.nodes if n not in (node, mn_node)]
        self.following = self.nodes
        assert_equal(len(behind), 2)
        bit = PQ_BIT
        self.set_sporks()

        self.log.info("Two nodes stop following the chain before the signal that starts the deployment")
        self.sync_blocks()
        self.following = [node, mn_node]
        for other in behind:
            for peer in self.nodes:
                if peer is not other and any(p for p in other.getpeerinfo()):
                    self.disconnect_nodes(other.index, peer.index)
            assert_equal(other.getpeerinfo(), [])
        left_at = node.getblockcount()
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["bip9"]["status"], "defined")

        self.log.info("A quorum signs the signal, a block has it, and miners signal until witnesses are active")
        self.mine_quorum_single_member()
        self.wait_until(lambda: len(self.ehf_signals_in_mempool(mn_node, bit)) == 1)
        self.sync_mempools(self.following)
        self.generate(node, 1, sync_fun=self.sync_chain)
        assert_equal(self.ehf_signals_in_mempool(node, bit), [])
        blocks = 0
        while not node.getpqinfo()["active"]:
            self.generate(node, 1, sync_fun=self.sync_chain)
            blocks += 1
            assert blocks <= 4 * WINDOW
        self.log.info(f"  the nodes that stopped are at height {left_at}; witnesses are active from height {node.getblockcount() + 1}")
        # Far enough from where the two stopped that nothing of what they have says whether
        # witnesses are active: the deployment was not started there, and takes three windows
        assert_greater_than(node.getblockcount() // WINDOW, left_at // WINDOW + 3)

        big = self.big_block(node)
        info = node.getblock(big, 1)
        self.log.info(f"  a block of {info['size']} bytes at height {info['height']}, {info['strippedsize']} without its witnesses")
        assert_greater_than(info["size"], 2000000)
        self.generate(node, 2, sync_fun=self.sync_chain)
        tip = node.getbestblockhash()
        hashes = [node.getblockhash(height) for height in range(left_at + 1, node.getblockcount() + 1)]
        blocks_hex = {block_hash: node.getblock(block_hash, 0) for block_hash in hashes}
        assert_equal(len(blocks_hex[big]) // 2, info["size"])
        stripped_hex = from_hex(CBlock(), blocks_hex[big]).serialize(with_witness=False).hex()
        assert_equal(len(stripped_hex) // 2, info["strippedsize"])

        for other, restart in zip(behind, (False, True)):
            self.log.info(f"A node is given that block before the {info['height'] - left_at - 1} blocks under it" + (", and is restarted" if restart else ""))
            for block_hash in hashes:
                other.submitheader(node.getblockheader(block_hash, False))
            assert_equal(other.getblockcount(), left_at)
            # Nothing the node has says whether witnesses are active for the block. It is not
            # refused for being larger than a block without witnesses may be, and it is kept
            # (Without its witnesses it is not the block, whatever the answer: it is turned
            # away, and that is not held against the block)
            assert_equal(other.submitblock(stripped_hex), "bad-witness-missing")
            with other.assert_debug_log(["it is not known yet whether witnesses are active"]):
                assert_equal(other.submitblock(blocks_hex[big]), "inconclusive")
            assert_equal(other.getblock(big, 1)["size"], info["size"])
            assert_equal(other.getblockcount(), left_at)
            assert_equal(sorted(t["status"] for t in other.getchaintips()), ["active", "headers-only"])
            if restart:
                self.restart_node(other.index)
                assert_equal(other.getblock(big, 1)["size"], info["size"])
                assert_equal(other.getblockcount(), left_at)
            # With the blocks under it the node connects it, by the rules it then knows
            if restart:
                # from a peer: the node decides what to ask for, and of whom, for blocks whose
                # rules it does not know yet
                self.connect_nodes(other.index, 0)
                self.sync_blocks([node, other])
            else:
                for block_hash in hashes:
                    if other.getblockcount() >= node.getblockheader(block_hash)["height"]:
                        continue
                    result = other.submitblock(blocks_hex[block_hash])
                    assert result in (None, "duplicate", "inconclusive"), result
            assert_equal(other.getbestblockhash(), tip)
            # The block that came first is the block, and was never anything else
            assert_equal(other.submitblock(blocks_hex[big]), "duplicate")
            assert_equal([t["status"] for t in other.getchaintips()], ["active"])
            assert_equal(other.getpqinfo()["active"], True)
            stored = other.getblock(big, 1)
            assert_greater_than(stored["size"], stored["strippedsize"])


if __name__ == '__main__':
    PQWitnessEhfTest().main()
