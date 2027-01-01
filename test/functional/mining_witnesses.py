#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the mining RPCs with transactions that have witnesses (dashpay/dips#203).

node0 has the transactions in its mempool. node1 never sees them: it has the witnesses of a block only where
the block is submitted with them."""

from io import BytesIO

from test_framework.blocksize import block_from_template
from test_framework.blocktools import create_block, create_coinbase
from test_framework.key import ECKey
from test_framework.messages import (
    CBlock,
    CCbTx,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    from_hex,
    msg_witness_tx,
    ser_uint256,
)
from test_framework.p2p import P2PInterface
from test_framework.script import (
    CScript,
    KEY_VERSION_ECDSA,
    LEAF_VERSION,
    OP_CHECKSIG,
    OP_DROP,
    SIGHASH_ALL,
    leaf_hash,
    leaf_signature_hash,
    merkle_root_script,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

IN_FORCE_HEIGHT = 150
RULES = {"rules": ["pqai"]}


class MiningWitnessesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # one script check at a time, so that a script failure is reported as it is
        self.extra_args = [[
            "-dip3params=2:2",
            "-testactivationheight=v20@2",
            "-testactivationheight=v24@1",
            f"-vbparams=pqai:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
            "-acceptnonstdtxn=1",
            "-par=1",
        ]] * 2

    def setup_network(self):
        self.setup_nodes()

    def give_node1_the_chain(self):
        node0, node1 = self.nodes
        for height in range(node1.getblockcount() + 1, node0.getblockcount() + 1):
            assert_equal(node1.submitblock(node0.getblock(node0.getblockhash(height), 0)), None)

    def fund(self, count):
        """Outputs that are spent through a leaf script <padding> OP_DROP <key> OP_CHECKSIG"""
        self.key = ECKey()
        self.key.set(bytes([7] * 32), compressed=True)
        self.leaf = CScript([OP_DROP, self.key.get_pubkey().get_bytes(), OP_CHECKSIG])
        tx = self.wallet.create_self_transfer_multi(num_outputs=count)["tx"]
        for txout in tx.vout:
            txout.scriptPubKey = merkle_root_script(leaf_hash(self.leaf))
        tx.rehash()
        self.generateblock(self.nodes[0], "raw(51)", [tx.serialize().hex()], sync_fun=self.no_op)
        self.coins = [(COutPoint(tx.sha256, n), txout) for n, txout in enumerate(tx.vout)]

    def spend(self, padding=b"\x42" * 3000):
        outpoint, spent = self.coins.pop()
        tx = CTransaction()
        tx.vin = [CTxIn(outpoint)]
        tx.vout = [CTxOut(spent.nValue - 20000, self.wallet.get_scriptPubKey())]
        message = leaf_signature_hash(tx, 0, [spent], SIGHASH_ALL, self.leaf, KEY_VERSION_ECDSA)
        signature = self.key.sign_ecdsa(message) + bytes([SIGHASH_ALL])
        tx.wit = [[signature, padding, bytes(self.leaf), bytes([LEAF_VERSION | 1])]]
        tx.rehash()
        return tx

    def send(self, *txs):
        peer = self.nodes[0].add_p2p_connection(P2PInterface())
        for tx in txs:
            peer.send_and_ping(msg_witness_tx(tx))
            assert tx.hash in self.nodes[0].getrawmempool()
        peer.peer_disconnect()
        peer.wait_for_disconnect()

    def block_of(self, tmpl):
        """The block of a client that takes a template as it is"""
        txs = []
        for entry in tmpl["transactions"]:
            tx = CTransaction()
            tx.deserialize(BytesIO(bytes.fromhex(entry["data"])), allow_witness=True)
            assert_equal(tx.rehash(), entry["txid"])
            txs.append(tx)
        coinbase = create_coinbase(tmpl["height"], nValue=1)
        coinbase.nVersion = 3
        coinbase.nType = 5
        coinbase.vExtraPayload = bytes.fromhex(tmpl["coinbase_payload"])
        coinbase.rehash()
        block = create_block(tmpl=tmpl, coinbase=coinbase, txlist=txs)
        block.solve()
        return block

    def propose(self, node, data):
        return node.getblocktemplate({"mode": "proposal", "data": data.hex()})

    def tip_status(self, node, block):
        return [tip["status"] for tip in node.getchaintips() if tip["hash"] == block.hash]

    def with_witness(self, block, stack):
        """A copy of `block` with `stack` as the witness of the transaction that has one, or else of the last"""
        copy = CBlock(block)
        copy.vtx = [CTransaction(tx) for tx in block.vtx]
        next((tx for tx in copy.vtx if tx.has_witness()), copy.vtx[-1]).wit = [stack]
        copy.rehash()
        assert_equal(copy.hash, block.hash)
        return copy

    def run_test(self):
        node0, node1 = self.nodes
        self.wallet = MiniWallet(node0)
        self.generate(self.wallet, IN_FORCE_HEIGHT - 10, sync_fun=self.no_op)
        self.give_node1_the_chain()

        self.log.info("Before pqai is active a block that commits to witnesses has a wrong payload, whatever the node has")
        assert "weightlimit" not in node0.getblocktemplate(RULES)

        def commit(cbtx):
            cbtx.nVersion = 5
            cbtx.merkleRootWitnesses = 1

        block = block_from_template(node0, [], change_cbtx=commit)
        assert_equal(self.propose(node0, block.serialize()), "bad-cbtx-version")
        assert_equal(node0.submitblock(block.serialize().hex()), "bad-cbtx-version")

        self.log.info("A block is refused with a witness and taken without")
        block = block_from_template(node0, [self.wallet.create_self_transfer()["tx"]])
        early = self.with_witness(block, [b"\x01"])
        assert_equal(self.propose(node0, early.serialize_with_witness()), "bad-witness-merkle-match")
        assert_equal(node0.submitblock(early.serialize_with_witness().hex()), "bad-witness-merkle-match")
        assert_equal(self.propose(node0, early.serialize()), None)
        assert_equal(node0.submitblock(early.serialize().hex()), None)
        assert_equal(node0.getbestblockhash(), block.hash)

        self.generate(node0, IN_FORCE_HEIGHT - node0.getblockcount(), sync_fun=self.no_op)
        self.fund(10)
        self.give_node1_the_chain()
        assert node0.getdeploymentinfo()["deployments"]["pqai"]["active"]
        self.test_template()
        self.test_blocks()
        self.test_invalid_blocks()
        self.test_generate()

    def test_template(self):
        node0 = self.nodes[0]
        self.log.info("Only a client that names the rule gets transactions with witnesses")
        plain = self.wallet.send_self_transfer(from_node=node0)["tx"]
        witnessed = self.spend()
        self.send(witnessed)
        self.bump_mocktime(10)
        tmpl = node0.getblocktemplate()
        assert "pqai" in tmpl["rules"]
        assert_equal([(tx["txid"], tx["hash"]) for tx in tmpl["transactions"]], [(plain.hash, plain.hash)])
        tmpl = node0.getblocktemplate(RULES)
        assert "!pqai" in tmpl["rules"]
        assert_equal(tmpl["weightlimit"], tmpl["sizelimit"] * 16)
        entries = {tx["txid"]: tx for tx in tmpl["transactions"]}
        assert_equal(set(entries), {plain.hash, witnessed.hash})
        for tx in (plain, witnessed):
            entry = entries[tx.hash]
            assert_equal(entry["data"], tx.serialize_with_witness().hex())
            assert_equal(entry["weight"], 15 * len(tx.serialize()) + len(tx.serialize_with_witness()))
            assert_equal(entry["hash"] == tx.hash, tx is plain)
        # one check in the leaf script, and one for every 1,600 bytes of the witness
        assert_equal(entries[witnessed.hash]["sigops"], 1 + 1)
        self.log.info("Its coinbase payload has the root over the hashes of its transactions")
        root = CBlock.get_merkle_root([ser_uint256(0)] + [bytes.fromhex(tx["hash"])[::-1] for tx in tmpl["transactions"]])
        assert_equal(from_hex(CCbTx(), tmpl["coinbase_payload"]).merkleRootWitnesses, root)
        # and a client without the rule gets its own template again
        assert_equal(len(node0.getblocktemplate()["transactions"]), 1)

    def test_blocks(self):
        node0, node1 = self.nodes
        block = self.block_of(node0.getblocktemplate(RULES))
        tip = node1.getbestblockhash()
        base, extended = block.serialize(), block.serialize_with_witness()

        self.log.info("A proposed block is read with its witnesses, and without where the mempool has them")
        assert_equal(self.propose(node0, base), None)
        assert_equal(self.propose(node0, extended), None)
        assert_equal(self.propose(node1, base), "unknown-witnesses")
        assert_equal(self.propose(node1, extended), None)

        self.log.info("Witnesses that are not the block's are refused, and leave no mark on the block")
        padding = b"\x11" * 16225
        for stack in ([b"\x01"], [padding] * 100):
            wrong = self.with_witness(block, stack).serialize_with_witness()
            for node in self.nodes:
                assert_equal(self.propose(node, wrong), "bad-witness-merkle-match")
                assert_equal(node.submitblock(wrong.hex()), "bad-witness-merkle-match")
                assert_equal(self.tip_status(node, block), [])
        too_many = self.with_witness(block, [b""] * 101)
        assert_raises_rpc_error(-22, "Block decode failed", node1.submitblock, too_many.serialize_with_witness().hex())

        self.log.info("A block without witnesses that the node does not have is unknown-witnesses each time, and waits")
        assert_equal(node1.submitblock(base.hex()), "unknown-witnesses")
        assert_equal(node1.submitblock(base.hex()), "unknown-witnesses")
        assert_equal(node1.submitblock(self.with_witness(block, [b"\x01"]).serialize_with_witness().hex()), "bad-witness-merkle-match")
        assert_equal(self.tip_status(node1, block), ["valid-headers"])
        assert_equal(node1.getbestblockhash(), tip)
        self.log.info("Submitted again with its witnesses, it is connected")
        assert_equal(node1.submitblock(extended.hex()), None)
        assert_equal(node1.getbestblockhash(), block.hash)
        for data in (base, extended):
            assert_equal(node1.submitblock(data.hex()), "duplicate")

        self.log.info("A block without witnesses is connected with those of the mempool")
        assert_equal(node0.submitblock(base.hex()), None)
        assert_equal(node0.getbestblockhash(), block.hash)
        assert_equal(node0.getrawmempool(), [])

    def test_invalid_blocks(self):
        node = self.nodes[1]
        self.log.info("A block whose own witnesses break a rule is refused")
        bad_signature = self.spend()
        bad_signature.wit[0][0] = bad_signature.wit[0][0][:-2] + bytes([bad_signature.wit[0][0][-2] ^ 1, SIGHASH_ALL])
        tip = node.getbestblockhash()
        for tx, reason in (
            (bad_signature, "mandatory-script-verify-flag-failed"),
            (self.spend(padding=b"\x11" * 16226), "bad-witness-size"),
        ):
            data = block_from_template(node, [tx]).serialize_with_witness()
            assert self.propose(node, data).startswith(reason)
            assert node.submitblock(data.hex()).startswith(reason)
            assert_equal(node.getbestblockhash(), tip)

    def test_generate(self):
        node0, node1 = self.nodes
        self.log.info("generateblock gives a block with its witnesses, which another node takes")
        txs = [self.spend(), self.spend()]
        self.send(*txs)
        block = self.generateblock(node0, "raw(51)", [txs[0].hash], submit=False, sync_fun=self.no_op)
        assert txs[0].serialize_with_witness().hex() in block["hex"]
        assert_equal(node0.submitblock(block["hex"]), None)
        assert_equal(node0.getblock(block["hash"], 0), block["hex"])
        assert_equal(node1.submitblock(node0.getblock(block["hash"], 0)), None)
        assert_equal(node0.getrawmempool(), [txs[1].hash])

        self.log.info("Generated blocks take transactions with witnesses from the mempool")
        self.generate(node0, 1, sync_fun=self.no_op)
        assert_equal(node0.getrawmempool(), [])
        tx = self.spend()
        self.send(tx)
        self.generateblock(node0, "raw(51)", [tx.hash], sync_fun=self.no_op)
        assert_equal(node0.getrawmempool(), [])

        self.log.info("generateblock fails where the witnesses of its block cannot be stored")
        # after a restart no earlier witnesses are left to be synced to the file
        self.restart_node(0)
        tx = self.spend()
        self.send(tx)
        witness_file = node0.blocks_path / "wit00000.dat"
        witness_file.rename(node0.blocks_path / "moved.dat")
        witness_file.mkdir()
        assert_raises_rpc_error(-32603, "Failed to write witness data", self.generateblock, node0, "raw(51)", [tx.hash], sync_fun=self.no_op)
        node0.wait_until_stopped(expect_error=True, expected_stderr="Error: A fatal internal error occurred, see debug.log for details: Failed to write witness data.")


if __name__ == '__main__':
    MiningWitnessesTest().main()
