#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The address and spent indexes file post-quantum addresses from the block at which their outputs are active."""
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

ADDRESS = "tdash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7w4yukl"
SCRIPT = CScript(bytes.fromhex("5220" + bytes(range(32)).hex()))
INDEXES = ["-addressindex", "-spentindex"]
ACTIVATION_HEIGHT = 150
# pqai follows v20 and v24
PQAI_ARGS = ["-dip3params=2:2", "-testactivationheight=v20@2", "-testactivationheight=v24@1",
             f"-vbparams=pqai:0:999999999999:{ACTIVATION_HEIGHT}:1:1:1:5:0"]


class PqAddressIndexTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # The mempool takes the output before the outputs are standard
        self.extra_args = [INDEXES + PQAI_ARGS + ["-acceptnonstdtxn=1"]]

    def wait_for_indexes(self, height):
        node = self.nodes[0]
        self.wait_until(lambda: all(node.getindexinfo()[flag[1:]] == {"synced": True, "best_block_height": height}
                                    for flag in INDEXES))

    def filed(self):
        node = self.nodes[0]
        return node.getaddresstxids(ADDRESS), node.getaddressbalance(ADDRESS)["received"]

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 110)
        self.generate(node, ACTIVATION_HEIGHT - 4 - node.getblockcount())

        self.log.info("An output before activation, and its spend, are under no address")
        early = wallet.send_to(from_node=node, scriptPubKey=SCRIPT, amount=COIN)
        self.generate(node, 1)
        spend = CTransaction()
        spend.vin = [CTxIn(COutPoint(int(early["txid"], 16), early["sent_vout"]))]
        spend.vout = [CTxOut(COIN - 1000, wallet.get_scriptPubKey())]
        spend_block = self.generateblock(node, wallet.get_address(), [spend.serialize().hex()])["hash"]
        before = self.generatetoaddress(node, 1, ADDRESS)[0]
        assert node.getdeploymentinfo()["deployments"]["pqai"]["active"]
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 1)
        self.wait_for_indexes(ACTIVATION_HEIGHT - 1)
        assert_equal(self.filed(), ([], 0))
        spent = node.getspentinfo({"txid": early["txid"], "index": early["sent_vout"]})
        assert_equal(spent["txid"], spend.rehash())
        assert "address" not in node.getrawtransaction(spend.rehash(), True, spend_block)["vin"][0]

        self.log.info("An output in the activation block is filed under its address")
        at = self.generatetoaddress(node, 1, ADDRESS)[0]
        coinbase = node.getblock(at)["tx"][0]
        value = node.getblock(at, 2)["tx"][0]["vout"][0]["valueSat"]
        self.wait_for_indexes(ACTIVATION_HEIGHT)
        assert_equal(self.filed(), ([coinbase], value))
        assert_equal([utxo["txid"] for utxo in node.getaddressutxos(ADDRESS)], [coinbase])

        self.log.info("Taking the activation block back removes its records, connecting it again restores them")
        node.invalidateblock(at)
        self.wait_for_indexes(ACTIVATION_HEIGHT - 1)
        assert_equal(self.filed(), ([], 0))
        assert_equal(node.getaddressutxos(ADDRESS), [])
        node.reconsiderblock(at)
        self.wait_for_indexes(ACTIVATION_HEIGHT)
        assert_equal(self.filed(), ([coinbase], value))

        self.log.info("A payment in the mempool, then in a block, is filed under the address")
        paid = wallet.send_to(from_node=node, scriptPubKey=SCRIPT, amount=COIN)
        mempool = node.getaddressmempool(ADDRESS)
        assert_equal([(entry["address"], entry["txid"], entry["index"], entry["satoshis"]) for entry in mempool],
                     [(ADDRESS, paid["txid"], paid["sent_vout"], COIN)])
        self.generate(node, 1)
        self.wait_for_indexes(ACTIVATION_HEIGHT + 1)
        assert_equal(node.getaddressmempool(ADDRESS), [])
        records = ([coinbase, paid["txid"]], value + COIN)
        assert_equal(self.filed(), records)
        assert_equal([(delta["txid"], delta["satoshis"]) for delta in node.getaddressdeltas(ADDRESS)],
                     [(coinbase, value), (paid["txid"], COIN)])

        self.log.info("A restart and a rebuild hold the same records")
        self.restart_node(0)
        self.wait_for_indexes(ACTIVATION_HEIGHT + 1)
        assert_equal(self.filed(), records)
        self.restart_node(0, self.extra_args[0] + ["-reindex"])
        self.wait_for_indexes(ACTIVATION_HEIGHT + 1)
        assert_equal(self.filed(), records)
        assert before not in node.getaddresstxids(ADDRESS)


if __name__ == '__main__':
    PqAddressIndexTest().main()
