#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Witnesses under the adaptive block size limit: pqai and pqai2 both active.

Once witnesses are active the adaptive limit S bounds a block's virtual size (its weight over 4,
rounded up), its weight is at most 4 * S and its witnesses at most min(2 * S, 4,000,000) bytes;
the coinbase counts the virtual size of the block's transactions. The limit is driven above
2 MB, then:

- a block of more than 2 MB of virtual size, with witnesses, is accepted and relayed;
- one over the weight that S allows, and one over the witnesses' limit, are refused;
- with the mempool full of transactions with large witnesses, getblocktemplate keeps working,
  and every block it gives keeps the three limits.
"""

from test_framework.key import TaggedHash
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, tx_from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

WINDOW = 10
PQAI_HEIGHT = 150
CEILING = 8000000
RATE = 10
ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-vbparams=v24:0:999999999999:0:10:8:6:5:0",
    f"-vbparams=pqai:0:999999999999:{PQAI_HEIGHT}:10:8:6:5:0",
    f"-adaptiveblocksizeparams={CEILING}:{RATE}:{RATE}",
    f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
    "-acceptnonstdtxn=1",
    "-rpcserialversion=1",
    "-limitancestorsize=5000",
    "-limitdescendantsize=5000",
    "-whitelist=noban@127.0.0.1",
]

# An output anyone can spend with a large witness (as in feature_pq_witness.py)
DROP_LEAF = bytes([0x6d] * 6 + [0x51])
DROP_SCRIPT = bytes([0x52, 0x20]) + TaggedHash("DashPQ/leaf", bytes([0xd0, len(DROP_LEAF)]) + DROP_LEAF)
CONTROL = bytes([0xd1])
ITEM = 8000
MAX_WITNESS = 4000000


def witness_bytes(tx):
    return len(tx.serialize()) - len(tx.serialize_without_witness())


def vsize(tx):
    return (tx.get_weight_units() + 3) // 4


class PQWitnessAdaptiveTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [ARGS, ARGS]
        self.rpc_timeout = 480

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, count=1):
        return self.generate(self.nodes[0], count)

    def drop_coins(self, count):
        coins = []
        node = self.nodes[0]
        for start in range(0, count, 20):
            paying = CTransaction()
            paying.nVersion = 2
            paying.vout = [CTxOut(COIN, DROP_SCRIPT) for _ in range(min(20, count - start))]
            funded = node.signrawtransactionwithwallet(node.fundrawtransaction(paying.serialize().hex())["hex"])["hex"]
            txid = node.sendrawtransaction(funded)
            coins += [(txid, i) for i, out in enumerate(tx_from_hex(funded).vout) if out.scriptPubKey == DROP_SCRIPT]
        self.mine()
        return coins

    def drop_spend(self, coins, salt=0):
        """Four inputs, each with a witness just under 100,000 bytes: a weight just under 400,000."""
        tx = CTransaction()
        tx.nVersion = 2
        for txid, vout in coins:
            txin = CTxIn(COutPoint(int(txid, 16), vout))
            txin.set_witness([bytes([salt]) * ITEM] + [b"\x07" * ITEM] * 11 + [DROP_LEAF, CONTROL])
            tx.vin.append(txin)
        tx.vout = [CTxOut(COIN * len(coins) - 100000, bytes.fromhex(self.dest_script))]
        tx.rehash()
        return tx

    def ballast(self):
        """A transaction of the wallet without a witness: 95 kB of data in its outputs."""
        node = self.nodes[0]
        data = CTransaction()
        data.nVersion = 2
        data.vout = [CTxOut(0, bytes([0x6a, 0x4d]) + (9500).to_bytes(2, "little") + bytes(9500)) for _ in range(10)]
        funded = node.fundrawtransaction(data.serialize().hex(), {"lockUnspents": True})["hex"]
        return tx_from_hex(node.signrawtransactionwithwallet(funded)["hex"])

    def size_limit(self):
        """S of the block after the tip"""
        return self.nodes[0].getblockchaininfo()["blocksizelimit"]

    def check_block(self, blockhash, limit):
        """The block keeps the three limits of its own S, `limit`, and its coinbase counts virtual sizes."""
        node = self.nodes[0]
        block = node.getblock(blockhash, 2)
        txs = [tx_from_hex(t["hex"]) for t in block["tx"]]
        assert_greater_than(4 * limit + 1, block["weight"])
        assert_greater_than(min(2 * limit, MAX_WITNESS) + 1, block["size"] - block["strippedsize"])
        assert_equal(block["cbTx"]["blockSizeCounted"], sum(vsize(tx) for tx in txs[1:]))
        return block

    def run_test(self):
        node, peer = self.nodes
        self.dest_script = node.getaddressinfo(node.getnewaddress())["scriptPubKey"]
        self.mine(PQAI_HEIGHT + 10)
        deployments = node.getdeploymentinfo()["deployments"]
        assert deployments["pqai"]["active"] and deployments["pqai2"]["active"]

        self.log.info("Before the limit grows: S is the 2 MB floor, and the template says so")
        template = node.getblocktemplate({"rules": ["pqai2"]})
        assert_equal((template["sizelimit"], template["weightlimit"], template["witnesslimit"]), (2000000, 8000000, 4000000))

        self.log.info("Full blocks raise S above 2 MB")
        while self.size_limit() < 2700000:
            room = self.size_limit() - 50000
            fill = []
            while sum(len(tx.serialize()) for tx in fill) + 96000 < room:
                fill.append(self.ballast())
            node.lockunspent(True)
            limit = self.size_limit()
            blockhash = self.generateblock(node, node.getnewaddress(), [tx.serialize().hex() for tx in fill])["hash"]
            self.check_block(blockhash, limit)
        limit = self.size_limit()
        self.log.info(f"  S = {limit}")
        template = node.getblocktemplate({"rules": ["pqai2"]})
        assert_equal((template["sizelimit"], template["weightlimit"], template["witnesslimit"]), (limit, 4 * limit, MAX_WITNESS))

        self.log.info("A block of more than 2 MB of virtual size, with witnesses, is valid under S")
        coins = self.drop_coins(44)
        heavy = [self.drop_spend(coins[i:i + 4]) for i in range(0, 40, 4)]
        per_tx = witness_bytes(heavy[0])
        assert_greater_than(MAX_WITNESS, 10 * per_tx)
        heavy_vsize = sum(vsize(tx) for tx in heavy)
        ballast = []
        while heavy_vsize + sum(len(tx.serialize()) for tx in ballast) < 2150000:
            ballast.append(self.ballast())
        node.lockunspent(True)
        assert_greater_than(limit - 50000, heavy_vsize + sum(len(tx.serialize()) for tx in ballast))
        big_limit = self.size_limit()
        big_hash = self.generateblock(node, node.getnewaddress(), [tx.serialize().hex() for tx in heavy + ballast])["hash"]
        big = self.check_block(big_hash, big_limit)
        self.log.info(f"  {big['size']} bytes, {big['strippedsize']} without witnesses, weight {big['weight']}")
        assert_greater_than(big["weight"], 8000000)
        assert_greater_than(big["size"], 5000000)
        assert_equal(peer.getblock(big_hash, 0), node.getblock(big_hash, 0))

        self.log.info("Over the weight that S allows, or over the witnesses' limit, a block is refused")
        coins = self.drop_coins(48)
        heavy = [self.drop_spend(coins[i:i + 4], salt=1) for i in range(0, 44, 4)]
        limit = self.size_limit()
        over_witness = [tx.serialize().hex() for tx in heavy]
        assert_greater_than(sum(witness_bytes(tx) for tx in heavy), MAX_WITNESS)
        assert_raises_rpc_error(-25, "bad-blk-witness-length", self.generateblock, node, node.getnewaddress(), over_witness)
        ballast = []
        heavy_vsize = sum(vsize(tx) for tx in heavy[:10])
        while heavy_vsize + sum(len(tx.serialize()) for tx in ballast) <= limit:
            ballast.append(self.ballast())
        node.lockunspent(True)
        assert_raises_rpc_error(-25, "bad-blk-weight", self.generateblock, node, node.getnewaddress(),
                                [tx.serialize().hex() for tx in heavy[:10] + ballast])

        self.log.info("A mempool full of large witnesses: getblocktemplate keeps working, and its blocks keep every limit")
        # (the coins first: funding them mines a block; the ballast, not sent yet, keeps its inputs)
        node.lockunspent(False, [{"txid": f"{txin.prevout.hash:064x}", "vout": txin.prevout.n} for tx in ballast for txin in tx.vin])
        more = self.drop_coins(48)
        node.lockunspent(True)
        for tx in heavy:
            node.sendrawtransaction(tx.serialize().hex())
        for tx in ballast:
            node.sendrawtransaction(tx.serialize().hex())
        for i in range(0, 48, 4):
            node.sendrawtransaction(self.drop_spend(more[i:i + 4], salt=2 + i).serialize().hex())
        mempool_witness = sum(witness_bytes(tx_from_hex(node.getrawtransaction(txid))) for txid in node.getrawmempool())
        assert_greater_than(mempool_witness, 2 * MAX_WITNESS)
        blocks = 0
        while node.getrawmempool():
            limit = self.size_limit()
            template = node.getblocktemplate({"rules": ["pqai2"]})
            assert_equal((template["sizelimit"], template["weightlimit"]), (limit, 4 * limit))
            in_template = [tx_from_hex(t["data"]) for t in template["transactions"]]
            assert_greater_than(4 * limit + 1, sum(tx.get_weight_units() for tx in in_template))
            assert_greater_than(template["witnesslimit"] + 1, sum(witness_bytes(tx) for tx in in_template))
            self.check_block(self.mine()[0], limit)
            blocks += 1
            assert_greater_than(10, blocks)
        self.sync_blocks()


if __name__ == '__main__':
    PQWitnessAdaptiveTest().main()
