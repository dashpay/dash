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
- the nodes that assume the block valid connect it, store it with its witnesses, keep it over a
  restart and a -reindex, find the transaction after the witness through the transaction index,
  serve the block without witnesses to a peer that does not ask for them, and prune it.
"""

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import (
    CBlock,
    CBlockHeader,
    CInv,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    MSG_BLOCK,
    from_hex,
    msg_block,
    msg_getdata,
    msg_headers,
)
from test_framework.p2p import P2PInterface
from test_framework.script import CScript, OP_TRUE, witness_commitment_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, set_node_times

# Witnesses are active from this height, by miners' signals
ACTIVATION_HEIGHT = 110
SIGNAL_VERSION = 0x20000000 | (1 << 17)
# -assumevalid skips scripts only below two weeks' worth of blocks
BURY = 8400
MAX_BLOCK_WITNESS_SIZE = 4000000
# The block size limit's ceiling of 8 MB and three quarters of the witness bytes a block may have
MAX_BLOCK_SERIALIZED_SIZE = 11000000


class HeadersPeer(P2PInterface):
    def send_header_for_blocks(self, new_blocks):
        for start in range(0, len(new_blocks), 2000):
            headers_message = msg_headers()
            headers_message.headers = [CBlockHeader(b) for b in new_blocks[start:start + 2000]]
            self.send_message(headers_message)


class WitnessBlocksTest(BitcoinTestFramework):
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

    def spend(self, coinbase_block, stack):
        """A transaction that spends the block's coinbase with this witness."""
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(coinbase_block.vtx[0].sha256, 0), scriptSig=witness_commitment_script(stack)))
        tx.vout.append(CTxOut(49 * 100000000, CScript([OP_TRUE])))
        tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        tx.calc_sha256()
        return tx

    def tip_status(self, node, block):
        return [tip["status"] for tip in node.getchaintips() if tip["hash"] == block.hash]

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
        assert_equal(node.submitblock(block.serialize().hex()), "block-validation-failed")
        assert_equal(self.tip_status(node, block), ["invalid"])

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
        assert_equal(node.submitblock(early.serialize(with_witness=False).hex()), "block-validation-failed")
        assert_equal(self.tip_status(node, early), ["invalid"])

        self.log.info("Once they are active a copy without the witness or with another is not the block")
        self.extend(self.next_block())
        assert_equal(node.submitblock(self.blocks[-1].serialize().hex()), None)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["active"], True)

        self.test_block_stored_without_witnesses(stack)

        with_witness = self.spend(self.blocks[1], stack)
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
        # A peer that sends the copy without the witness, the only one a peer can send yet, is not penalised
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(["bad-witness-missing"]):
            peer.send_and_ping(msg_block(from_hex(CBlock(), stripped.hex())))
        assert peer.is_connected
        assert_equal(self.tip_status(node, block), ["headers-only"])
        with_witness.wit.vtxinwit[0].scriptWitness.stack = stack[:2] + [b"\xd0"]
        assert_equal(node.submitblock(block.serialize().hex()), "bad-witness-commitment")
        assert_equal(self.tip_status(node, block), ["headers-only"])
        with_witness.wit.vtxinwit[0].scriptWitness.stack = stack
        assert_equal(block.serialize(), whole)

        self.test_block_given_over_rpc()

        self.log.info("The block itself keeps the rules about witnesses and fails for its script")
        assert_equal(node.submitblock(whole.hex()), "block-validation-failed")
        assert_equal(self.tip_status(node, block), ["invalid"])
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 1)

        self.log.info(f"Bury the block under {BURY} blocks and give the chain to nodes that assume it valid")
        self.extend(block)
        for _ in range(BURY):
            self.extend(self.next_block())
        assume = [f"-assumevalid={block.hash}"]
        # Uncompressed records, to look for the block's bytes in the block files
        self.start_node(1, extra_args=self.common_args + assume + ["-txindex", "-blockcompression=0"])
        self.start_node(2, extra_args=self.common_args + assume + ["-prune=1", "-fastprune"])
        set_node_times(self.nodes, self.mocktime)
        for synced in self.nodes[1:]:
            peer = synced.add_p2p_connection(HeadersPeer())
            peer.send_header_for_blocks(self.blocks)
            peer.sync_with_ping(timeout=240)
            for sent in self.blocks:
                if sent is block:
                    # A peer cannot send witnesses yet
                    peer.sync_with_ping(timeout=240)
                    assert_equal(synced.getblockcount(), ACTIVATION_HEIGHT - 1)
                    assert_equal(synced.submitblock(stripped.hex()), "bad-witness-missing")
                    assert_equal(synced.submitblock(whole.hex()), None)
                    assert_equal(synced.getblockcount(), ACTIVATION_HEIGHT)
                else:
                    peer.send_message(msg_block(sent))
            peer.sync_with_ping(timeout=960)
            assert_equal(synced.getbestblockhash(), self.blocks[-1].hash)

        indexed, pruned = self.nodes[1], self.nodes[2]

        def check_block(checked):
            assert_equal(checked.getbestblockhash(), self.blocks[-1].hash)
            assert_equal(checked.getblock(block.hash)["tx"], [block.vtx[0].hash, with_witness.hash, after_it.hash])
            # RPC gives the form without witnesses
            assert_equal(checked.getblock(block.hash, 0), stripped.hex())

        def check_index():
            self.wait_until(lambda: indexed.getindexinfo()["txindex"]["synced"])
            found = indexed.getrawtransaction(after_it.hash, True)
            assert_equal(found["blockhash"], block.hash)
            assert_equal(found["hex"], after_it.serialize().hex())
            assert_equal(indexed.getrawtransaction(with_witness.hash), with_witness.serialize_without_witness().hex())

        self.log.info("The block is stored with its witnesses, found by the transaction index and served without them")
        check_block(indexed)
        check_index()
        assert any(whole in path.read_bytes() for path in indexed.blocks_path.glob("blk*.dat"))
        peer = indexed.p2ps[0]
        peer.send_and_ping(msg_getdata([CInv(MSG_BLOCK, block.sha256)]))
        assert_equal(peer.last_message["block"].block.serialize(), stripped)

        self.log.info("It is there after a restart and after -reindex")
        restart_args = self.common_args + assume + ["-txindex", "-blockcompression=0"]
        self.restart_node(1, extra_args=restart_args)
        set_node_times(self.nodes[1:2], self.mocktime)
        check_block(indexed)
        check_index()
        self.restart_node(1, extra_args=restart_args + ["-reindex"])
        set_node_times(self.nodes[1:2], self.mocktime)
        self.wait_until(lambda: indexed.getblockcount() == len(self.blocks), timeout=960)
        check_block(indexed)
        check_index()

        self.log.info("A pruning node drops the block with its witnesses")
        check_block(pruned)
        pruned.pruneblockchain(ACTIVATION_HEIGHT + 1000)
        assert_raises_rpc_error(-1, "Block not available (pruned data)", pruned.getblock, block.hash)
        self.restart_node(2, extra_args=self.common_args + assume + ["-prune=1", "-fastprune"])
        assert_equal(pruned.getbestblockhash(), self.blocks[-1].hash)


if __name__ == '__main__':
    WitnessBlocksTest().main()
