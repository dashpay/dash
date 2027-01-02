#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test spends of post-quantum outputs (dashpay/dips#202) in blocks whose witnesses travel apart.

node0 gets each block from a test peer that serves its witnesses; node1 has only node0, and fetches
the witnesses of each block from it. The signatures are made here, by pure-Python ML-DSA-65 and
SLH-DSA-SHA2-128s and the framework's ECDSA, so that the node is checked against implementations
other than its own.

- before pqai is active, an output OP_2 <32 bytes> is spent as anyone could;
- once it is active, spends through an ML-DSA-65, an SLH-DSA-SHA2-128s and an ECDSA leaf, one
  transaction whose two inputs go through different leaves, and a block of many spends are connected
  on both nodes;
- a spend without a witness, with a wrong signature, a wrong path or the witness of another spend makes
  its block invalid, with the reason of the script check;
- a node on another branch reorganises to blocks with spends, fetching their witnesses, and connects
  them again from its stored witnesses after invalidateblock and reconsiderblock;
- verifychain at level 4, a restart with -checklevel=4, -reindex-chainstate and -reindex give the same
  chain from the stored witnesses;
- a witness that cannot be read from the store is not given; the wtxids and the compact block, which do not need
  it, still are;
- node1's address and spent indexes have the payments and spends under the address of the tree, also after a
  block is taken back and connected again, and after every restart.
"""

from test_framework.blocksize import block_from_template
from test_framework.crypto import mldsa, slhdsa
from test_framework.key import ECKey
from test_framework.messages import (
    COIN,
    MSG_CMPCT_BLOCK,
    CInv,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    msg_getdata,
    msg_getwitnesses,
    msg_getwtxids,
)
from test_framework.p2p import P2PInterface, P2PWitnessServer
from test_framework.script import (
    CScript,
    KEY_VERSION_ECDSA,
    KEY_VERSION_MLDSA65,
    KEY_VERSION_SLHDSA128S,
    LEAF_VERSION,
    OP_CHECKMLDSA65SIG,
    OP_CHECKSIG,
    OP_CHECKSLHDSA128SSIG,
    SIGHASH_ALL,
    branch_hash,
    leaf_hash,
    leaf_signature_hash,
    merkle_root_script,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

ACTIVATION_HEIGHT = 150
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
    f"-vbparams=pqai:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0",
]
SCRIPT_FAILURE = "mandatory-script-verify-flag-failed"


class PqOutputsBlocksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # node0 checks scripts one input at a time, so that the script failure is reported as it is
        self.extra_args = [COMMON_ARGS + ["-par=1"], COMMON_ARGS + ["-addressindex", "-spentindex"]]
        self.rpc_timeout = 240

    def setup_keys(self):
        self.mldsa_pk, self.mldsa_sk = mldsa.keygen(bytes(range(32)))
        self.slhdsa_pk, self.slhdsa_sk = slhdsa.keygen(bytes(range(48)))
        self.ecdsa = ECKey()
        self.ecdsa.set(bytes([5] * 32), compressed=True)
        self.leaves = {
            "mldsa": CScript([self.mldsa_pk, OP_CHECKMLDSA65SIG]),
            "slhdsa": CScript([self.slhdsa_pk, OP_CHECKSLHDSA128SSIG]),
            "ecdsa": CScript([self.ecdsa.get_pubkey().get_bytes(), OP_CHECKSIG]),
        }
        hashes = {name: leaf_hash(leaf) for name, leaf in self.leaves.items()}
        inner = branch_hash(hashes["mldsa"], hashes["slhdsa"])
        self.paths = {
            "mldsa": hashes["slhdsa"] + hashes["ecdsa"],
            "slhdsa": hashes["mldsa"] + hashes["ecdsa"],
            "ecdsa": inner,
        }
        self.output = merkle_root_script(branch_hash(inner, hashes["ecdsa"]))

    def pay(self, count, value=COIN // 10):
        """A transaction of the MiniWallet with `count` outputs to the tree"""
        tx = self.wallet.create_self_transfer()["tx"]
        change = tx.vout[0].nValue - count * value - 10000
        assert change > 0
        tx.vout = [CTxOut(value, self.output) for _ in range(count)] + [CTxOut(change, self.wallet.get_scriptPubKey())]
        tx.rehash()
        return tx

    def witness(self, leaf, tx, n, spent):
        key_version = {"mldsa": KEY_VERSION_MLDSA65, "slhdsa": KEY_VERSION_SLHDSA128S, "ecdsa": KEY_VERSION_ECDSA}[leaf]
        message = leaf_signature_hash(tx, n, spent, SIGHASH_ALL, self.leaves[leaf], key_version)
        if leaf == "mldsa":
            signature = mldsa.sign(self.mldsa_sk, message)
        elif leaf == "slhdsa":
            signature = slhdsa.sign(self.slhdsa_sk, message)
        else:
            signature = self.ecdsa.sign_ecdsa(message)
        return [signature + bytes([SIGHASH_ALL]), bytes(self.leaves[leaf]), bytes([LEAF_VERSION | 1]) + self.paths[leaf]]

    def spend(self, payment, outs, leaves):
        """A transaction that spends outputs `outs` of the payment, each through its leaf"""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(payment.sha256, n)) for n in outs]
        spent = [payment.vout[n] for n in outs]
        tx.vout = [CTxOut(sum(out.nValue for out in spent) - 20000, self.wallet.get_scriptPubKey())]
        tx.wit = [self.witness(leaf, tx, i, spent) for i, leaf in enumerate(leaves)]
        tx.rehash()
        return tx

    def address_deltas(self):
        """The records of node1's address index for the address of the tree, once it has caught up with the tip"""
        node1 = self.nodes[1]
        self.wait_until(lambda: all(info == {"synced": True, "best_block_height": node1.getblockcount()}
                                    for info in node1.getindexinfo().values()))
        return [(delta["txid"], delta["index"], delta["satoshis"]) for delta in node1.getaddressdeltas(self.address)]

    def witnesses_received(self):
        return self.nodes[1].getpeerinfo()[0]["bytesrecv_per_msg"].get("witnesses", 0)

    def tip_status(self, node, block):
        return [tip["status"] for tip in node.getchaintips() if tip["hash"] == block.hash]

    def give(self, block):
        """node0 gets the block without its witnesses, and the witnesses from the test peer"""
        if any(tx.has_witness() for tx in block.vtx):
            assert self.nodes[0].submitblock(block.serialize().hex()) is not None
            self.server.serve(block)
        else:
            assert_equal(self.nodes[0].submitblock(block.serialize().hex()), None)

    def mine(self, txs):
        """A block with `txs` that both nodes connect; node1 fetches its witnesses from node0"""
        block = block_from_template(self.nodes[0], txs)
        received = self.witnesses_received()
        self.give(block)
        self.wait_until(lambda: all(node.getbestblockhash() == block.hash for node in self.nodes))
        if any(tx.has_witness() for tx in txs):
            assert self.witnesses_received() > received
        return block

    def refuse(self, tx, reason):
        """A block with `tx` is invalid for the reason of its script check, on node0"""
        tip = self.nodes[0].getbestblockhash()
        block = block_from_template(self.nodes[0], [tx])
        with self.nodes[0].assert_debug_log([f"failed with {SCRIPT_FAILURE} ({reason})"]):
            self.give(block)
            self.wait_until(lambda: self.tip_status(self.nodes[0], block) == ["invalid"])
        assert_equal(self.nodes[0].getbestblockhash(), tip)

    def run_test(self):
        node0, node1 = self.nodes
        self.setup_keys()
        self.address = node1.decodescript(self.output.hex())["address"]
        self.wallet = MiniWallet(node0)
        self.server = node0.add_p2p_connection(P2PWitnessServer())
        self.generate(self.wallet, ACTIVATION_HEIGHT - 4)

        self.log.info("Before pqai, an output OP_2 <32 bytes> is spent as anyone could")
        early = self.pay(2)
        self.mine([early])
        assert not node0.getdeploymentinfo()["deployments"]["pqai"]["active"]
        anyone = CTransaction()
        anyone.vin = [CTxIn(COutPoint(early.sha256, 0))]
        anyone.vout = [CTxOut(early.vout[0].nValue - 20000, self.wallet.get_scriptPubKey())]
        anyone.rehash()
        self.mine([anyone])

        self.generate(node0, ACTIVATION_HEIGHT - 1 - node0.getblockcount())
        payment = self.pay(10)
        self.mine([payment])
        assert node0.getdeploymentinfo()["deployments"]["pqai"]["active"]

        self.log.info("Once it is active, only through a leaf of its tree")
        without_witness = CTransaction()
        without_witness.vin = [CTxIn(COutPoint(early.sha256, 1))]
        without_witness.vout = [CTxOut(early.vout[1].nValue - 20000, self.wallet.get_scriptPubKey())]
        without_witness.rehash()
        block = block_from_template(node0, [without_witness])
        assert_equal(node0.submitblock(block.serialize().hex()), f"{SCRIPT_FAILURE} (Post-quantum output spent without a witness)")

        wrong_signature = self.spend(payment, [0], ["mldsa"])
        wrong_signature.wit[0][0] = bytes([wrong_signature.wit[0][0][0] ^ 1]) + wrong_signature.wit[0][0][1:]
        self.refuse(wrong_signature, "Invalid signature in a leaf script")
        wrong_path = self.spend(payment, [0], ["mldsa"])
        wrong_path.wit[0][2] = wrong_path.wit[0][2][:-1] + bytes([wrong_path.wit[0][2][-1] ^ 1])
        self.refuse(wrong_path, "Leaf script and path do not match the Merkle root")
        other_witness = self.spend(payment, [0], ["mldsa"])
        other_witness.wit = self.spend(payment, [1], ["mldsa"]).wit
        self.refuse(other_witness, "Invalid signature in a leaf script")

        self.log.info("A spend through each leaf, and two inputs through different leaves")
        for n, leaf in enumerate(["mldsa", "slhdsa", "ecdsa"]):
            self.mine([self.spend(payment, [n], [leaf])])
            assert_equal(node1.gettxout(payment.hash, n, include_mempool=False), None)
        both = self.spend(payment, [3, 4], ["slhdsa", "ecdsa"])
        self.mine([both])

        self.log.info("The indexes have the payments and the spends under the address of the tree")
        value = COIN // 10
        deltas = self.address_deltas()
        assert_equal(len(deltas), 2 + 1 + 10 + 5)
        assert_equal(deltas[:3], [(early.hash, 0, value), (early.hash, 1, value), (anyone.hash, 0, -value)])
        assert_equal(deltas[-2:], [(both.hash, 0, -value), (both.hash, 1, -value)])
        assert_equal(node1.getaddressbalance(self.address.upper())["balance"], 6 * value)
        assert_equal({(utxo["address"], utxo["txid"], utxo["outputIndex"]) for utxo in node1.getaddressutxos(self.address)},
                     {(self.address, early.hash, 1)} | {(self.address, payment.hash, n) for n in range(5, 10)})
        assert_equal([txin["address"] for txin in node1.getrawtransaction(both.hash, True)["vin"]], [self.address] * 2)

        self.log.info("A block of many spends")
        many = self.pay(24, COIN // 100)
        self.mine([many])
        self.mine([self.spend(many, [n], ["mldsa"]) for n in range(24)])

        self.log.info("A node on another branch reorganises to blocks with spends")
        self.disconnect_nodes(0, 1)
        fork = self.generate(node1, 1, sync_fun=self.no_op)[0]
        reorg = self.spend(payment, [5], ["mldsa"])
        block = block_from_template(node0, [reorg])
        self.give(block)
        self.wait_until(lambda: node0.getbestblockhash() == block.hash)
        tip = self.generate(node0, 1, sync_fun=self.no_op)[0]
        self.connect_nodes(0, 1)
        self.wait_until(lambda: node1.getbestblockhash() == tip)
        assert_equal(self.tip_status(node1, block), [])
        assert_equal([t["status"] for t in node1.getchaintips() if t["hash"] == fork], ["valid-fork"])
        deltas = self.address_deltas()
        assert_equal(deltas[-1], (reorg.hash, 0, -value))

        self.log.info("invalidateblock and reconsiderblock connect it again from the stored witnesses")
        received = self.witnesses_received()
        node1.invalidateblock(block.hash)
        assert_equal(node1.getbestblockhash(), fork)
        assert node1.gettxout(payment.hash, 5, include_mempool=False) is not None
        assert_equal(self.address_deltas(), deltas[:-1])
        node1.reconsiderblock(block.hash)
        assert_equal(node1.getbestblockhash(), tip)
        assert_equal(node1.gettxout(payment.hash, 5, include_mempool=False), None)
        assert_equal(self.witnesses_received(), received)
        assert_equal(self.address_deltas(), deltas)

        self.log.info("verifychain at level 4, and restarts, from the stored witnesses")
        height = node1.getblockcount()
        assert node1.verifychain(4, height - ACTIVATION_HEIGHT + 1)
        utxos = node1.gettxoutsetinfo()
        for args in (["-checklevel=4", f"-checkblocks={height - ACTIVATION_HEIGHT + 1}"], ["-reindex-chainstate"], ["-reindex"]):
            self.restart_node(1, extra_args=self.extra_args[1] + args)
            self.wait_until(lambda: node1.getblockcount() == height)
            assert_equal(node1.getbestblockhash(), tip)
            assert_equal(node1.gettxoutsetinfo()["hash_serialized_3"], utxos["hash_serialized_3"])
            assert_equal(self.address_deltas(), deltas)

        self.log.info("A witness that cannot be read is not given; the wtxids and the compact block still are")
        asker = node1.add_p2p_connection(P2PInterface())

        # the record of the block is the last that node1 wrote, and ends with the witness of its last transaction
        witness_file = node1.blocks_path / "wit00000.dat"
        data = bytearray(witness_file.read_bytes())
        data[-1] ^= 0xff
        witness_file.write_bytes(data)
        last = len(block.vtx) - 1
        with node1.assert_debug_log([f"cannot read the witnesses of block {block.hash}"]):
            asker.send_and_ping(msg_getwitnesses(block.sha256, [last]))
        assert_equal(asker.last_message["witnesses"].indexes, [])
        asker.send_and_ping(msg_getwtxids(block.sha256))
        assert_equal(asker.last_message["wtxids"].indexes, [last])
        asker.send_and_ping(msg_getdata([CInv(MSG_CMPCT_BLOCK, block.sha256)]))
        assert_equal(asker.last_message["cmpctblock"].header_and_shortids.header.rehash(), block.sha256)
        asker.peer_disconnect()
        self.connect_nodes(0, 1)
        self.generate(node0, 1)


if __name__ == '__main__':
    PqOutputsBlocksTest().main()
