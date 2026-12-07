#!/usr/bin/env python3
# Copyright (c) 2014-2015 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Test addressindex generation and fetching
#
# Its last part covers the addresses of post-quantum outputs. --develop-dashd names a dashd of
# develop: the node of that part whose chain does not schedule such outputs is then also run
# with it, on the same data directory, and has to answer the same bytes.
#

import base64
import json
import shutil
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal

from test_framework.address import address_to_scriptpubkey, program_to_witness
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    COIN,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.script_util import (
    keyhash_to_p2pkh_script,
    scripthash_to_p2sh_script,
)
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error, initialize_datadir
from test_framework.wallet import MiniWallet, getnewdestination

PQ_WINDOW = 10
PQ_ARGS = [f"-vbparams=pqai2:0:9999999999:0:{PQ_WINDOW}:8:8:5:0"]
# A chain on which the outputs can never activate: mainnet and testnet as they are
NO_PQ = ["-vbparams=pqai2:-2:0"]
ADDRESS_RPCS = ("getaddressbalance", "getaddressutxos", "getaddresstxids", "getaddressdeltas", "getaddressmempool")
NO_BALANCE = {"balance": 0, "balance_immature": 0, "balance_spendable": 0, "received": 0}
NOTHING = {"getaddressbalance": NO_BALANCE, "getaddressutxos": [], "getaddresstxids": [], "getaddressdeltas": [], "getaddressmempool": []}
PQ_INDEX_REFUSED = ("%s: this index was written, for blocks in which post-quantum outputs are active, "
                    "by a version that does not index them, or on a start without their schedule or with another")


def without_time(entries):
    return [{key: value for key, value in entry.items() if key != "timestamp"} for entry in entries]


class AddressIndexTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--develop-dashd", dest="develop_dashd", default=None,
                            help="A dashd of develop to compare the answers of a node without the post-quantum schedule with")

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 4
        self.supports_cli = False

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        # Nodes 0/1 are "wallet" nodes
        self.start_node(0, [])
        self.start_node(1, ["-addressindex"] + NO_PQ)
        # Nodes 2/3 are used for testing
        self.start_node(2, ["-addressindex"] + NO_PQ)
        self.start_node(3, ["-addressindex"] + NO_PQ)
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        self.connect_nodes(0, 3)
        self.sync_all()

    def run_test(self):
        self.log.info("Mining blocks...")
        self.wallet = MiniWallet(self.nodes[0])
        mining_address = self.wallet.get_address()
        self.generatetoaddress(self.nodes[0], 105, mining_address)
        self.wallet.rescan_utxos()

        chain_height = self.nodes[1].getblockcount()
        assert_equal(chain_height, 105)

        # Check that balances are correct
        balance0 = self.nodes[1].getaddressbalance("93bVhahvUKmQu8gu9g3QnPPa2cxFK98pMB")
        balance_mining = self.nodes[1].getaddressbalance(mining_address)
        assert_equal(balance0["balance"], 0)
        assert_equal(balance_mining["balance"], 105 * 500 * COIN)
        assert_equal(balance_mining["balance_immature"], 100 * 500 * COIN)
        assert_equal(balance_mining["balance_spendable"], 5 * 500 * COIN)

        # Check p2pkh and p2sh address indexes
        self.log.info("Testing p2pkh and p2sh address index...")

        txid0 = self.send_to_address(self.nodes[0], "yMNJePdcKvXtWWQnFYHNeJ5u8TF2v1dfK4", 10)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)

        txidb0 = self.send_to_address(self.nodes[0], "93bVhahvUKmQu8gu9g3QnPPa2cxFK98pMB", 10)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)

        txid1 = self.send_to_address(self.nodes[0], "yMNJePdcKvXtWWQnFYHNeJ5u8TF2v1dfK4", 15)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)

        txidb1 = self.send_to_address(self.nodes[0], "93bVhahvUKmQu8gu9g3QnPPa2cxFK98pMB", 15)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)

        txid2 = self.send_to_address(self.nodes[0], "yMNJePdcKvXtWWQnFYHNeJ5u8TF2v1dfK4", 20)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)

        txidb2 = self.send_to_address(self.nodes[0], "93bVhahvUKmQu8gu9g3QnPPa2cxFK98pMB", 20)
        self.generate(self.nodes[0], 1)

        txids = self.nodes[1].getaddresstxids("yMNJePdcKvXtWWQnFYHNeJ5u8TF2v1dfK4")
        assert_equal(len(txids), 3)
        assert_equal(txids[0], txid0)
        assert_equal(txids[1], txid1)
        assert_equal(txids[2], txid2)

        txidsb = self.nodes[1].getaddresstxids("93bVhahvUKmQu8gu9g3QnPPa2cxFK98pMB")
        assert_equal(len(txidsb), 3)
        assert_equal(txidsb[0], txidb0)
        assert_equal(txidsb[1], txidb1)
        assert_equal(txidsb[2], txidb2)

        # Check that limiting by height works
        self.log.info("Testing querying txids by range of block heights..")
        height_txids = self.nodes[1].getaddresstxids({
            "addresses": ["93bVhahvUKmQu8gu9g3QnPPa2cxFK98pMB"],
            "start": 105,
            "end": 110
        })
        assert_equal(len(height_txids), 2)
        assert_equal(height_txids[0], txidb0)
        assert_equal(height_txids[1], txidb1)

        # Check that multiple addresses works
        multitxids = self.nodes[1].getaddresstxids({"addresses": ["93bVhahvUKmQu8gu9g3QnPPa2cxFK98pMB", "yMNJePdcKvXtWWQnFYHNeJ5u8TF2v1dfK4"]})
        assert_equal(len(multitxids), 6)
        assert_equal(multitxids[0], txid0)
        assert_equal(multitxids[1], txidb0)
        assert_equal(multitxids[2], txid1)
        assert_equal(multitxids[3], txidb1)
        assert_equal(multitxids[4], txid2)
        assert_equal(multitxids[5], txidb2)

        # Check that balances are correct
        balance0 = self.nodes[1].getaddressbalance("93bVhahvUKmQu8gu9g3QnPPa2cxFK98pMB")
        assert_equal(balance0["balance"], 45 * 100000000)

        # Check that outputs with the same address will only return one txid
        self.log.info("Testing for txid uniqueness...")
        addressHash = bytes.fromhex("FE30B718DCF0BF8A2A686BF1820C073F8B2C3B37")
        scriptPubKey = scripthash_to_p2sh_script(addressHash)
        unspent = [self.wallet.get_utxo()]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(unspent[0]["txid"], 16), unspent[0]["vout"]))]
        tx.vout = [CTxOut(10 * COIN, scriptPubKey), CTxOut(11 * COIN, scriptPubKey)]
        tx.rehash()

        self.wallet.sign_tx(tx)
        sent_txid = self.nodes[0].sendrawtransaction(tx.serialize().hex(), 0)

        self.generate(self.nodes[0], 1)

        txidsmany = self.nodes[1].getaddresstxids("93bVhahvUKmQu8gu9g3QnPPa2cxFK98pMB")
        assert_equal(len(txidsmany), 4)
        assert_equal(txidsmany[3], sent_txid)

        # Check that balances are correct
        self.log.info("Testing balances...")
        balance0 = self.nodes[1].getaddressbalance("93bVhahvUKmQu8gu9g3QnPPa2cxFK98pMB")
        assert_equal(balance0["balance"], (45 + 21) * 100000000)

        # Check that balances are correct after spending
        self.log.info("Testing balances after spending...")
        privkey2 = "cU4zhap7nPJAWeMFu4j6jLrfPmqakDAzy8zn8Fhb3oEevdm4e5Lc"
        address2 = "yeMpGzMj3rhtnz48XsfpB8itPHhHtgxLc3"
        addressHash2 = bytes.fromhex("C5E4FB9171C22409809A3E8047A29C83886E325D")
        scriptPubKey2 = keyhash_to_p2pkh_script(addressHash2)

        unspent = [self.wallet.get_utxo()]
        tx = CTransaction()
        tx_fee_sat = 1000
        tx.vin = [CTxIn(COutPoint(int(unspent[0]["txid"], 16), unspent[0]["vout"]))]
        amount = int(unspent[0]["value"] * 100000000) - tx_fee_sat
        tx.vout = [CTxOut(amount, scriptPubKey2)]
        tx.rehash()
        self.wallet.sign_tx(tx)
        spending_txid = self.nodes[0].sendrawtransaction(tx.serialize().hex(), 0)
        self.generate(self.nodes[0], 1)
        balance1 = self.nodes[1].getaddressbalance(address2)
        assert_equal(balance1["balance"], amount)

        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(spending_txid, 16), 0))]
        send_amount = 1 * 100000000 + 12840
        change_amount = amount - send_amount - 10000
        tx.vout = [CTxOut(change_amount, scriptPubKey2), CTxOut(send_amount, scriptPubKey)]
        tx.rehash()

        signed_tx = self.nodes[0].signrawtransactionwithkey(tx.serialize().hex(), [privkey2])
        sent_txid = self.nodes[0].sendrawtransaction(signed_tx["hex"], 0)
        self.generate(self.nodes[0], 1)

        balance2 = self.nodes[1].getaddressbalance(address2)
        assert_equal(balance2["balance"], change_amount)

        # Check that deltas are returned correctly
        deltas = self.nodes[1].getaddressdeltas({"addresses": [address2], "start": 0, "end": 200})
        balance3 = 0
        for delta in deltas:
            balance3 += delta["satoshis"]
        assert_equal(balance3, change_amount)
        assert_equal(deltas[0]["address"], address2)
        assert_equal(deltas[0]["blockindex"], 1)

        # Check that entire range will be queried
        deltasAll = self.nodes[1].getaddressdeltas({"addresses": [address2]})
        assert_equal(len(deltasAll), len(deltas))
        assert_equal(self.nodes[1].getaddressdeltas(address2), deltasAll)

        # Check that deltas can be returned from range of block heights
        deltas = self.nodes[1].getaddressdeltas({"addresses": [address2], "start": 113, "end": 113})
        assert_equal(len(deltas), 1)

        # Check that unspent outputs can be queried
        self.log.info("Testing utxos...")
        utxos = self.nodes[1].getaddressutxos({"addresses": [address2]})
        assert_equal(len(utxos), 1)
        assert_equal(utxos[0]["satoshis"], change_amount)

        # Check that indexes will be updated with a reorg
        self.log.info("Testing reorg...")

        best_hash = self.nodes[0].getbestblockhash()
        self.nodes[0].invalidateblock(best_hash)
        self.nodes[1].invalidateblock(best_hash)
        self.nodes[2].invalidateblock(best_hash)
        self.nodes[3].invalidateblock(best_hash)
        # Allow some time for the reorg to start
        self.bump_mocktime(2)
        self.sync_all()

        balance4 = self.nodes[1].getaddressbalance(address2)
        assert_equal(balance4, balance1)

        utxos2 = self.nodes[1].getaddressutxos({"addresses": [address2]})
        assert_equal(len(utxos2), 1)
        assert_equal(utxos2[0]["satoshis"], amount)

        # Check sorting of utxos
        self.generate(self.nodes[2], 150, sync_fun=self.no_op)

        self.send_to_address(self.nodes[2], address2, 50)
        self.generate(self.nodes[2], 1, sync_fun=self.no_op)
        self.send_to_address(self.nodes[2], address2, 50)
        self.generate(self.nodes[2], 1)

        utxos3 = self.nodes[1].getaddressutxos({"addresses": [address2]})
        assert_equal(len(utxos3), 3)
        assert_equal(utxos3[0]["height"], 114)
        assert_equal(utxos3[1]["height"], 264)
        assert_equal(utxos3[2]["height"], 265)

        # Check mempool indexing
        self.log.info("Testing mempool indexing...")

        privKey3 = "cRyrMvvqi1dmpiCmjmmATqjAwo6Wu7QTjKu1ABMYW5aFG4VXW99K"
        address3 = "yWB15aAdpeKuSaQHFVJpBDPbNSLZJSnDLA"
        addressHash3 = bytes.fromhex("6C186B3A308A77C779A9BB71C3B5A7EC28232A13")
        scriptPubKey3 = keyhash_to_p2pkh_script(addressHash3)
        # address4 = "2N8oFVB2vThAKury4vnLquW2zVjsYjjAkYQ"
        scriptPubKey4 = scripthash_to_p2sh_script(addressHash3)
        unspent = [self.wallet.get_utxo(), self.wallet.get_utxo()]

        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(unspent[0]["txid"], 16), unspent[0]["vout"]))]
        amount = int(unspent[0]["value"] * 100000000) - tx_fee_sat
        tx.vout = [CTxOut(amount, scriptPubKey3)]
        tx.rehash()
        self.wallet.sign_tx(tx)
        memtxid1 = self.nodes[2].sendrawtransaction(tx.serialize().hex(), 0)
        self.bump_mocktime(2)

        tx2 = CTransaction()
        tx2.vin = [CTxIn(COutPoint(int(unspent[1]["txid"], 16), unspent[1]["vout"]))]
        amount = int(unspent[1]["value"] * 100000000) - tx_fee_sat
        tx2.vout = [
            CTxOut(int(amount / 4), scriptPubKey3),
            CTxOut(int(amount / 4), scriptPubKey3),
            CTxOut(int(amount / 4), scriptPubKey4),
            CTxOut(int(amount / 4), scriptPubKey4)
        ]
        tx2.rehash()
        self.wallet.sign_tx(tx2)
        memtxid2 = self.nodes[2].sendrawtransaction(tx2.serialize().hex(), 0)
        self.bump_mocktime(2)

        mempool = self.nodes[2].getaddressmempool({"addresses": [address3]})
        assert_equal(len(mempool), 3)
        assert_equal(mempool[0]["txid"], memtxid1)
        assert_equal(mempool[0]["address"], address3)
        assert_equal(mempool[0]["index"], 0)
        assert_equal(mempool[1]["txid"], memtxid2)
        assert_equal(mempool[1]["index"], 0)
        assert_equal(mempool[2]["txid"], memtxid2)
        assert_equal(mempool[2]["index"], 1)

        self.generate(self.nodes[2], 1)
        mempool2 = self.nodes[2].getaddressmempool({"addresses": [address3]})
        assert_equal(len(mempool2), 0)

        tx = CTransaction()
        tx.vin = [
            CTxIn(COutPoint(int(memtxid2, 16), 0)),
            CTxIn(COutPoint(int(memtxid2, 16), 1))
        ]
        tx.vout = [CTxOut(int(amount / 2 - 10000), scriptPubKey2)]
        tx.rehash()
        signed_tx3 = self.nodes[2].signrawtransactionwithkey(tx.serialize().hex(), [privKey3])
        self.nodes[2].sendrawtransaction(signed_tx3["hex"], 0)
        self.bump_mocktime(2)

        mempool3 = self.nodes[2].getaddressmempool({"addresses": [address3]})
        assert_equal(len(mempool3), 2)
        assert_equal(mempool3[0]["prevtxid"], memtxid2)
        assert_equal(mempool3[0]["prevout"], 0)
        assert_equal(mempool3[1]["prevtxid"], memtxid2)
        assert_equal(mempool3[1]["prevout"], 1)

        # sending and receiving to the same address
        privkey1 = "cMvZn1pVWntTEcsK36ZteGQXRAcZ8CoTbMXF1QasxBLdnTwyVQCc"
        address1 = "yM9Eed1bxjy7tYxD3yZDHxjcVT48WdRoB1"
        address1hash = bytes.fromhex("0909C84A817651502E020AAD0FBCAE5F656E7D8A")
        address1script = keyhash_to_p2pkh_script(address1hash)

        self.send_to_address(self.nodes[0], address1, 10)
        self.generate(self.nodes[0], 1)

        utxos = self.nodes[1].getaddressutxos({"addresses": [address1]})
        assert_equal(len(utxos), 1)

        tx = CTransaction()
        tx.vin = [
            CTxIn(COutPoint(int(utxos[0]["txid"], 16), utxos[0]["outputIndex"]))
        ]
        amount = int(utxos[0]["satoshis"] - 10000)
        tx.vout = [CTxOut(amount, address1script)]
        tx.rehash()
        signed_tx = self.nodes[0].signrawtransactionwithkey(tx.serialize().hex(), [privkey1])
        self.nodes[0].sendrawtransaction(signed_tx["hex"], 0)

        self.sync_all()
        mempool_deltas = self.nodes[2].getaddressmempool({"addresses": [address1]})
        assert_equal(len(mempool_deltas), 2)

        self.test_reorg_while_disabled()
        self.test_post_quantum_addresses()

        self.log.info("Passed")

    def send_to_address(self, node, address, amount):
        return self.wallet.send_to(from_node=node, scriptPubKey=address_to_scriptpubkey(address), amount=amount * COIN)["txid"]

    def wait_index_synced(self, node):
        self.wait_until(lambda: node.getindexinfo()["addressindex"] == {"synced": True, "best_block_height": node.getblockcount()})

    def wait_indexes_synced(self, nodes):
        """A block that leaves the chain leaves the indexes after the call that took it away returns."""
        for node in nodes:
            self.wait_until(lambda: all(index == {"synced": True, "best_block_height": node.getblockcount()}
                                        for name, index in node.getindexinfo().items() if name in ("addressindex", "spentindex")))

    def test_reorg_while_disabled(self):
        self.log.info("Test that blocks orphaned while the index was disabled are removed from it")
        node = self.nodes[3]
        self.disconnect_nodes(0, 3)
        orphan_address = getnewdestination()[2]
        orphan_block = self.generatetoaddress(node, 1, orphan_address, sync_fun=self.no_op)[0]
        self.wait_index_synced(node)
        assert_greater_than(node.getaddressbalance(orphan_address)["received"], 0)

        self.restart_node(3, ["-addressindex=0"] + NO_PQ)
        node.invalidateblock(orphan_block)
        new_address = getnewdestination()[2]
        block_hashes = self.generatetoaddress(node, 2, new_address, sync_fun=self.no_op)
        # Greater-than-zero would pass if only one of the two blocks was indexed.
        paid = sum(vout["valueSat"]
                   for block_hash in block_hashes
                   for vout in node.getblock(block_hash, 2)["tx"][0]["vout"]
                   if vout["scriptPubKey"].get("address") == new_address)

        self.restart_node(3, ["-addressindex"] + NO_PQ)
        self.wait_index_synced(node)
        assert_equal(node.getaddressbalance(new_address)["received"], paid)
        assert_equal(node.getaddressbalance(orphan_address)["received"], 0)
        assert_equal(node.getaddresstxids(orphan_address), [])

    def answers(self, node, addresses, *, mempool=True):
        query = {"addresses": addresses}
        return {rpc: getattr(node, rpc)(query) for rpc in ADDRESS_RPCS if mempool or rpc != "getaddressmempool"}

    def raw_answer(self, node, method, params):
        """The bytes a node answers a request with."""
        url = urllib.parse.urlparse(node.url)
        credentials = base64.b64encode(f"{url.username}:{url.password}".encode()).decode()
        request = urllib.request.Request(f"http://{url.hostname}:{url.port}/", headers={"Authorization": f"Basic {credentials}"},
                                         data=json.dumps({"jsonrpc": "1.0", "id": "raw", "method": method, "params": params}).encode())
        try:
            with urllib.request.urlopen(request) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    def tx_position(self, node, txid, height):
        return node.getblock(node.getblockhash(height))["tx"].index(txid)

    def test_post_quantum_addresses(self):
        if not self.is_wallet_compiled() or not self.is_sqlite_compiled():
            self.log.info("Not testing post-quantum addresses: they are spent with a descriptor wallet")
            return
        node0, node1, node2, dormant = self.nodes
        indexed = (node1, node2)
        # A node that takes non-standard transactions takes an OP_2 <32 bytes> output before the activation
        index_args = {1: ["-addressindex", "-acceptnonstdtxn=1"] + PQ_ARGS, 2: ["-addressindex", "-spentindex", "-acceptnonstdtxn=1"] + PQ_ARGS,
                      3: ["-addressindex"] + PQ_ARGS}
        # The node without the schedule follows until a block spends a post-quantum output: such a spend is not valid for it
        following = [node0, node1, node2, dormant]
        mining_address = self.wallet.get_address()
        legacy_known = "yeMpGzMj3rhtnz48XsfpB8itPHhHtgxLc3"

        def connect(*nodes):
            for i in nodes:
                self.connect_nodes(0, i)
            self.sync_blocks(following)
            for i in nodes:
                self.wait_index_synced(self.nodes[i])

        def mine(count=1):
            hashes = self.generate(node0, count, sync_fun=self.no_op)
            self.sync_blocks(following)
            return hashes

        connect(3)
        legacy_before = self.answers(node1, [legacy_known], mempool=False)
        assert_greater_than(legacy_before["getaddressbalance"]["received"], 0)

        self.log.info("The schedule of post-quantum outputs comes to nodes whose index was built without it")
        # The test has no wallet until here; from here the first node has one
        self.restart_node(0, PQ_ARGS + ["-disablewallet=0", "-acceptnonstdtxn=1"])
        self.restart_node(1, index_args[1])
        self.restart_node(2, index_args[2])
        connect(1, 2, 3)
        self.wait_until(lambda: node2.getindexinfo()["spentindex"]["synced"])
        # Nothing was rebuilt and nothing is different
        assert_equal(self.answers(node1, [legacy_known], mempool=False), legacy_before)
        assert_equal(node0.getpqinfo()["active"], False)

        self.log.info("Before the activation an OP_2 <32 bytes> output is nobody's, in the index too")
        root = bytes(range(32, 64))
        script = "5220" + root.hex()
        early = program_to_witness(2, root)
        assert_equal(node0.validateaddress(early)["scriptPubKey"], script)
        for node in indexed:
            assert_equal(self.answers(node, [early]), NOTHING)
        early_outputs = [self.wallet.send_to(from_node=node0, scriptPubKey=bytes.fromhex(script), amount=COIN) for _ in range(2)]
        self.sync_mempools([node0, node1, node2])
        for node in indexed:
            assert_equal(self.answers(node, [early]), NOTHING)
        mine()
        # Anyone can spend one, and one does
        anyone = CTransaction()
        anyone.nVersion = 2
        anyone.vin = [CTxIn(COutPoint(int(early_outputs[0]["txid"], 16), early_outputs[0]["sent_vout"]))]
        anyone.vout = [CTxOut(COIN - 10000, address_to_scriptpubkey(mining_address))]
        self.generateblock(node0, mining_address, [anyone.serialize().hex()], sync_fun=lambda: self.sync_blocks(following))
        for node in indexed:
            assert_equal(self.answers(node, [early]), NOTHING)

        self.log.info("From the activation on it is the output of an address")
        for _ in range(4 * PQ_WINDOW):
            if node0.getpqinfo()["active"]:
                break
            mine()
        assert_equal(node0.getpqinfo()["active"], True)
        activation_height = node0.getblockcount() + 1
        # One wallet has the addresses, another pays them: the first spends only what the test tells it to
        node0.createwallet(wallet_name="pq", descriptors=True)
        node0.createwallet(wallet_name="payer", descriptors=True)
        wallet = node0.get_wallet_rpc("pq")
        payer = node0.get_wallet_rpc("payer")
        # A wallet has an address once the next block may pay one. The last block before the
        # activation is mined again, now with a payment to that address: an output of a block
        # for which the outputs are not active, which its owner can spend once they are
        old_address = wallet.pqgetnewaddress("", "slhdsa")
        last_before = node0.getbestblockhash()
        for node in following:
            node.invalidateblock(last_before)
        self.wait_indexes_synced(indexed)
        assert_equal(node0.getpqinfo()["active"], False)
        old = self.wallet.send_to(from_node=node0, scriptPubKey=bytes.fromhex(node0.validateaddress(old_address)["scriptPubKey"]), amount=3 * COIN)
        self.sync_mempools([node0, node1, node2])
        for node in indexed:
            assert_equal(self.answers(node, [old_address]), NOTHING)
        mine()
        assert_equal(node0.getpqinfo()["active"], True)
        assert_equal(node0.getblockcount() + 1, activation_height)
        assert_equal(node0.gettxout(old["txid"], old["sent_vout"])["scriptPubKey"]["address"], old_address)
        for node in indexed:
            assert_equal(self.answers(node, [old_address]), NOTHING)
        # The output that an earlier block holds is described as the address's now. The index
        # does not take it up: it holds what blocks from the activation on paid and spent, so
        # that what it holds does not depend on when it was built.
        left = early_outputs[1]
        assert_equal(node0.gettxout(left["txid"], left["sent_vout"])["scriptPubKey"]["address"], early)
        for node in indexed:
            assert_equal(self.answers(node, [early]), NOTHING)
        late = self.wallet.send_to(from_node=node0, scriptPubKey=bytes.fromhex(script), amount=2 * COIN)
        # An output of the activation block, which its owner spends later
        first_address = wallet.pqgetnewaddress("", "shrincs")
        first = self.wallet.send_to(from_node=node0, scriptPubKey=bytes.fromhex(node0.validateaddress(first_address)["scriptPubKey"]), amount=5 * COIN)
        self.sync_mempools([node0, node1, node2])
        in_mempool = [{"address": early, "txid": late["txid"], "index": late["sent_vout"], "satoshis": 2 * COIN}]
        for node in indexed:
            assert_equal(without_time(node.getaddressmempool(early)), in_mempool)
            # A string is one address in either case
            assert_equal(without_time(node.getaddressmempool({"addresses": [early.upper()]})), in_mempool)
        mine()
        assert_equal(node0.getblockcount(), activation_height)
        late_utxo = {"address": early, "txid": late["txid"], "outputIndex": late["sent_vout"], "script": script,
                     "satoshis": 2 * COIN, "height": activation_height}
        for node in indexed:
            assert_equal(node.getaddressbalance(early), {"balance": 2 * COIN, "balance_immature": 0, "balance_spendable": 2 * COIN, "received": 2 * COIN})
            assert_equal(node.getaddressutxos(early), [late_utxo])
            assert_equal(node.getaddressutxos(early.upper()), [late_utxo])
            assert_equal(node.getaddresstxids(early), [late["txid"]])
            assert_equal(node.getaddressmempool(early), [])
            assert_equal([(u["txid"], u["height"]) for u in node.getaddressutxos(first_address)], [(first["txid"], activation_height)])

        self.log.info("An address of each type is paid")
        self.wallet.send_to(from_node=node0, scriptPubKey=address_to_scriptpubkey(payer.getnewaddress()), amount=400 * COIN)
        mine()
        types = ("shrincs", "slhdsa", "hybrid", "fallback", "shrincs-slhdsa")
        addresses = {t: wallet.pqgetnewaddress("", t) for t in types}
        scripts = {t: node0.validateaddress(addresses[t])["scriptPubKey"] for t in types}
        legacy = wallet.getnewaddress()
        funded = {}
        for n, t in enumerate(types):
            txid = payer.sendtoaddress(addresses[t], 10 + n)
            vout = next(o["n"] for o in payer.gettransaction(txid, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == addresses[t])
            funded[t] = (txid, vout, (10 + n) * COIN)
        both_txid = payer.sendmany("", {legacy: 3, addresses["shrincs"]: 4})
        both_vout = next(o["n"] for o in payer.gettransaction(both_txid, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == addresses["shrincs"])
        self.sync_mempools([node0, node1, node2])
        for node in indexed:
            for t in types:
                txid, vout, amount = funded[t]
                entries = [e for e in without_time(node.getaddressmempool(addresses[t])) if e["txid"] == txid]
                assert_equal(entries, [{"address": addresses[t], "txid": txid, "index": vout, "satoshis": amount}])
            assert_equal(len(node.getaddressmempool(addresses["shrincs"])), 2)
            # Addresses of both kinds in one call
            entries = without_time(node.getaddressmempool({"addresses": [legacy, addresses["shrincs"]]}))
            assert_equal(sorted(e["address"] for e in entries if e["txid"] == both_txid), sorted([legacy, addresses["shrincs"]]))
        mine()
        fund_height = node0.getblockcount()
        # and a block is mined to one
        miner_address = wallet.pqgetnewaddress("", "hybrid")
        coinbase_txid = node0.getblock(self.generatetoaddress(node0, 1, miner_address, sync_fun=lambda: self.sync_blocks(following))[0])["tx"][0]
        for node in indexed:
            mined = node.getaddressutxos(miner_address)
            assert_equal([(u["txid"], u["height"]) for u in mined], [(coinbase_txid, fund_height + 1)])
            reward = sum(u["satoshis"] for u in mined)
            assert_greater_than(reward, 0)
            assert_equal(node.getaddressbalance(miner_address), {"balance": reward, "balance_immature": reward, "balance_spendable": 0, "received": reward})

        def utxo(t, txid, vout, amount):
            return {"address": addresses[t], "txid": txid, "outputIndex": vout, "script": scripts[t], "satoshis": amount, "height": fund_height}

        def delta(t, txid, index, amount, height):
            return {"satoshis": amount, "txid": txid, "index": index, "blockindex": self.tx_position(node0, txid, height), "height": height, "address": addresses[t]}

        for node in indexed:
            for t in types[1:]:
                txid, vout, amount = funded[t]
                assert_equal(self.answers(node, [addresses[t]]), {
                    "getaddressbalance": {"balance": amount, "balance_immature": 0, "balance_spendable": amount, "received": amount},
                    "getaddressutxos": [utxo(t, txid, vout, amount)],
                    "getaddresstxids": [txid],
                    "getaddressdeltas": [delta(t, txid, vout, amount, fund_height)],
                    "getaddressmempool": [],
                })
                in_range = {"addresses": [addresses[t]], "start": fund_height, "end": fund_height}
                out_of_range = {"addresses": [addresses[t]], "start": fund_height + 1, "end": fund_height + 9}
                assert_equal(node.getaddressdeltas(in_range), [delta(t, txid, vout, amount, fund_height)])
                assert_equal(node.getaddresstxids(in_range), [txid])
                assert_equal(node.getaddressdeltas(out_of_range), [])
                assert_equal(node.getaddresstxids(out_of_range), [])
            txid, vout, amount = funded["shrincs"]
            assert_equal(node.getaddressbalance(addresses["shrincs"])["balance"], amount + 4 * COIN)
            assert_equal(sorted(node.getaddressutxos(addresses["shrincs"]), key=lambda u: u["satoshis"]),
                         [utxo("shrincs", both_txid, both_vout, 4 * COIN), utxo("shrincs", txid, vout, amount)])
            assert_equal(sorted(node.getaddresstxids(addresses["shrincs"])), sorted([txid, both_txid]))

            # Addresses of both kinds in one call: what each has alone, together
            mixed = [legacy, addresses["slhdsa"], legacy_known, addresses["shrincs"], early]
            alone = [self.answers(node, [address], mempool=False) for address in mixed]
            together = self.answers(node, mixed, mempool=False)
            assert_equal(together["getaddressbalance"], {key: sum(a["getaddressbalance"][key] for a in alone) for key in NO_BALANCE})
            for rpc in ("getaddressutxos", "getaddressdeltas"):
                assert_equal(sorted(together[rpc], key=json.dumps), sorted((entry for a in alone for entry in a[rpc]), key=json.dumps))
            assert_equal(sorted(together["getaddresstxids"]), sorted({txid for a in alone for txid in a["getaddresstxids"]}))
            assert_equal({d["address"] for d in together["getaddressdeltas"]}, set(mixed))
        assert_equal(self.answers(node1, list(addresses.values())), self.answers(node2, list(addresses.values())))

        fund_block = node0.getblockhash(fund_height)
        self.log.info("A node whose chain does not schedule the outputs answers as it always did")
        self.wait_index_synced(dormant)
        strangers = (early, early.upper(), addresses["slhdsa"], {"addresses": [addresses["hybrid"]]}, {"addresses": [legacy, addresses["slhdsa"]]})
        for rpc in ADDRESS_RPCS:
            for params in strangers:
                assert_raises_rpc_error(-5, "Invalid address", getattr(dormant, rpc), params)
        for address in (legacy, legacy_known):
            assert_equal(self.answers(dormant, [address], mempool=False), self.answers(node1, [address], mempool=False))
        if self.options.develop_dashd:
            requests = [(rpc, [params]) for rpc in ADDRESS_RPCS for params in strangers + (legacy, {"addresses": [legacy, legacy_known]})]
            requests += [("help", [rpc]) for rpc in ADDRESS_RPCS]
            requests += [("getindexinfo", []), ("getrawtransaction", [funded["slhdsa"][0], 1, fund_block]), ("getrawtransaction", [late["txid"], 1, node0.getblockhash(activation_height)])]
            ours = [self.raw_answer(dormant, method, params) for method, params in requests]
            assert_equal(ours[0], (500, b'{"result":null,"error":{"code":-5,"message":"Invalid address"},"id":"raw"}\n'))
            this_dashd = dormant.binary
            for binary in (self.options.develop_dashd, this_dashd):
                self.stop_node(3)
                dormant.binary = binary
                dormant.args[0] = binary
                # The same data directory, and the index in it
                self.start_node(3, ["-addressindex"] + (NO_PQ if binary == this_dashd else []))
                connect(3)
                for request, answer in zip(requests, ours):
                    assert_equal((request, self.raw_answer(dormant, *request)), (request, answer))
            self.log.info(f"  {len(requests)} answers are the bytes that develop gives")

        self.disconnect_nodes(0, 3)
        following.remove(dormant)

        self.log.info("An output of each type is spent, with the keys of its type")
        sink = wallet.pqgetnewaddress("", "slhdsa")
        fee = 100000
        spends = {}
        for t in types:
            txid, vout, amount = funded[t]
            raw = wallet.createrawtransaction([{"txid": txid, "vout": vout}], {sink: Decimal(amount - fee) / COIN})
            signed = wallet.signrawtransactionwithwallet(raw)
            assert signed["complete"], signed
            spends[t] = node0.sendrawtransaction(signed["hex"])
        # and the output of the block before the activation: its spend is under no address, as the output was
        old_sink = payer.getnewaddress()
        old_outpoint = {"txid": old["txid"], "index": old["sent_vout"]}
        signed = wallet.signrawtransactionwithwallet(wallet.createrawtransaction([{"txid": old["txid"], "vout": old["sent_vout"]}], {old_sink: Decimal(3 * COIN - fee) / COIN}))
        assert signed["complete"], signed
        old_spend = node0.sendrawtransaction(signed["hex"])
        # and the output of the activation block: its spend is the address's
        first_sink = payer.getnewaddress()
        signed = wallet.signrawtransactionwithwallet(wallet.createrawtransaction([{"txid": first["txid"], "vout": first["sent_vout"]}], {first_sink: Decimal(5 * COIN - fee) / COIN}))
        assert signed["complete"], signed
        first_spend = node0.sendrawtransaction(signed["hex"])
        self.sync_mempools([node0, node1, node2])
        for node in indexed:
            assert_equal(self.answers(node, [old_address]), NOTHING)
            assert_equal(without_time(node.getaddressmempool(old_sink)), [{"address": old_sink, "txid": old_spend, "index": 0, "satoshis": 3 * COIN - fee}])
            assert_equal(without_time(node.getaddressmempool(first_address)),
                         [{"address": first_address, "txid": first_spend, "index": 0, "satoshis": -5 * COIN, "prevtxid": first["txid"], "prevout": first["sent_vout"]}])
        # The mempool's spent index keeps no spend of an output without an address, as before
        assert_raises_rpc_error(-5, "Unable to get spent info", node2.getspentinfo, old_outpoint)
        old_input = node2.getrawtransaction(old_spend, 1)["vin"][0]
        assert "address" not in old_input and "valueSat" not in old_input
        for node in indexed:
            for t in types:
                txid, vout, amount = funded[t]
                entries = [e for e in without_time(node.getaddressmempool(addresses[t])) if e["txid"] == spends[t]]
                assert_equal(entries, [{"address": addresses[t], "txid": spends[t], "index": 0, "satoshis": -amount, "prevtxid": txid, "prevout": vout}])
            assert_equal(sorted(e["satoshis"] for e in node.getaddressmempool(sink)), sorted(funded[t][2] - fee for t in types))
        for t in types:
            txid, vout, amount = funded[t]
            assert_equal(node2.getspentinfo({"txid": txid, "index": vout}), {"txid": spends[t], "index": 0, "height": -1})
            spent_input = node2.getrawtransaction(spends[t], 1)["vin"][0]
            assert_equal((spent_input["address"], spent_input["valueSat"]), (addresses[t], amount))
        spend_block = mine()[0]
        spend_height = node0.getblockcount()
        for node in indexed:
            for t in types[1:]:
                txid, vout, amount = funded[t]
                assert_equal(self.answers(node, [addresses[t]]), {
                    "getaddressbalance": {"balance": 0, "balance_immature": 0, "balance_spendable": 0, "received": amount},
                    "getaddressutxos": [],
                    "getaddresstxids": [txid, spends[t]],
                    "getaddressdeltas": [delta(t, txid, vout, amount, fund_height), delta(t, spends[t], 0, -amount, spend_height)],
                    "getaddressmempool": [],
                })
            assert_equal(node.getaddressbalance(addresses["shrincs"]), {"balance": 4 * COIN, "balance_immature": 0, "balance_spendable": 4 * COIN, "received": 14 * COIN})
            assert_equal(node.getaddressutxos(addresses["shrincs"]), [utxo("shrincs", both_txid, both_vout, 4 * COIN)])
            assert_equal(node.getaddressbalance(sink)["balance"], sum(funded[t][2] - fee for t in types))
            assert_equal(len(node.getaddressutxos(sink)), len(types))
        for t in types:
            txid, vout, amount = funded[t]
            assert_equal(node2.getspentinfo({"txid": txid, "index": vout}), {"txid": spends[t], "index": 0, "height": spend_height})
            spent_input = node2.getrawtransaction(spends[t], 1, spend_block)["vin"][0]
            assert_equal((spent_input["address"], spent_input["valueSat"]), (addresses[t], amount))
            spent_output = node2.getrawtransaction(txid, 1, fund_block)["vout"][vout]
            assert_equal((spent_output["spentTxId"], spent_output["spentIndex"], spent_output["spentHeight"]), (spends[t], 0, spend_height))

        assert_equal(node2.getspentinfo(old_outpoint), {"txid": old_spend, "index": 0, "height": spend_height})
        old_input = node2.getrawtransaction(old_spend, 1, spend_block)["vin"][0]
        assert_equal(("address" in old_input, old_input["valueSat"]), (False, 3 * COIN))
        for node in indexed:
            assert_equal(self.answers(node, [old_address]), NOTHING)
            assert_equal(node.getaddressbalance(old_sink)["balance"], 3 * COIN - fee)
            assert_equal(node.getaddressbalance(first_address), {"balance": 0, "balance_immature": 0, "balance_spendable": 0, "received": 5 * COIN})
            assert_equal([(d["txid"], d["satoshis"], d["height"]) for d in node.getaddressdeltas(first_address)],
                         [(first["txid"], 5 * COIN, activation_height), (first_spend, -5 * COIN, spend_height)])
        spent_input = node2.getrawtransaction(first_spend, 1, spend_block)["vin"][0]
        assert_equal((spent_input["address"], spent_input["valueSat"]), (first_address, 5 * COIN))

        everything = list(addresses.values()) + [sink, early, legacy, legacy_known, old_address, old_sink, miner_address, first_address, first_sink]

        def settled(node):
            return {address: self.answers(node, [address], mempool=False) for address in everything}

        final = settled(node1)
        assert_equal(settled(node2), final)

        self.log.info("A reorganisation takes the spends back, then the payments, and both return")
        tip = node0.getbestblockhash()
        for node in following:
            node.invalidateblock(spend_block)
        self.wait_indexes_synced(indexed)
        for node in indexed:
            for t in types[1:]:
                txid, vout, amount = funded[t]
                answer = self.answers(node, [addresses[t]])
                assert_equal(answer["getaddressbalance"], {"balance": amount, "balance_immature": 0, "balance_spendable": amount, "received": amount})
                assert_equal(answer["getaddressutxos"], [utxo(t, txid, vout, amount)])
                assert_equal(answer["getaddresstxids"], [txid])
                assert_equal(answer["getaddressdeltas"], [delta(t, txid, vout, amount, fund_height)])
                # The spend waits in the mempool again
                assert_equal(without_time(answer["getaddressmempool"]),
                             [{"address": addresses[t], "txid": spends[t], "index": 0, "satoshis": -amount, "prevtxid": txid, "prevout": vout}])
            assert_equal(self.answers(node, [sink], mempool=False), {rpc: NOTHING[rpc] for rpc in ADDRESS_RPCS[:-1]})
            # The output that was never in the index is not put into it
            assert_equal(self.answers(node, [old_address]), NOTHING)
        assert_equal(node2.getspentinfo({"txid": funded["hybrid"][0], "index": funded["hybrid"][1]})["height"], -1)
        for node in following:
            node.invalidateblock(fund_block)
        self.wait_indexes_synced(indexed)
        for node in indexed:
            for address in list(addresses.values()) + [miner_address]:
                assert_equal(self.answers(node, [address], mempool=False), {rpc: NOTHING[rpc] for rpc in ADDRESS_RPCS[:-1]})
        for node in following:
            node.reconsiderblock(fund_block)
        self.wait_until(lambda: all(node.getbestblockhash() == tip for node in following))
        self.wait_indexes_synced(indexed)
        for node in indexed:
            assert_equal(settled(node), final)
        assert_equal(node2.getspentinfo({"txid": funded["hybrid"][0], "index": funded["hybrid"][1]})["height"], spend_height)

        self.log.info("A restart, a kill and a reindex leave the index as it is")
        self.restart_node(1, index_args[1])
        connect(1)
        assert_equal(settled(node1), final)
        # A killed node forgets the last blocks, and the index has what they held
        payer.sendtoaddress(sink, 1)
        mine(3)
        self.wait_index_synced(node1)
        final = settled(node2)
        node1.kill_process()
        self.start_node(1, index_args[1])
        connect(1)
        assert_equal(settled(node1), final)
        self.restart_node(2, index_args[2] + ["-reindex"])
        connect(2)
        assert_equal(settled(node2), final)

        self.log.info("With the schedule, an index that was written without it past the activation is refused, and rebuilt")
        # The node that was left behind holds the blocks up to the payments, which are past the activation
        self.stop_node(3)
        dormant.assert_start_raises_init_error(index_args[3], PQ_INDEX_REFUSED % "addressindex", match=ErrorMatch.PARTIAL_REGEX)
        shutil.rmtree(dormant.chain_path / "indexes" / "addressindex")
        self.start_node(3, index_args[3])
        following.append(dormant)
        connect(3)
        assert_equal(settled(dormant), final)

        self.log.info("So is one that a start without the schedule added a block to")
        # A start without the schedule that adds nothing leaves it usable
        self.restart_node(1, ["-addressindex"] + NO_PQ)
        self.restart_node(1, index_args[1])
        connect(1)
        assert_equal(settled(node1), final)
        self.restart_node(1, ["-addressindex"] + NO_PQ)
        connect(1)
        # A payment that is valid for a node without the schedule too
        self.wallet.send_to(from_node=node0, scriptPubKey=bytes.fromhex(scripts["slhdsa"]), amount=COIN)
        mine()
        self.wait_index_synced(node1)
        final = settled(node2)
        assert_equal(final[addresses["slhdsa"]]["getaddressbalance"]["balance"], COIN)
        self.stop_node(1)
        node1.assert_start_raises_init_error(index_args[1], PQ_INDEX_REFUSED % "addressindex", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(1, index_args[1] + ["-reindex"])
        connect(1)
        assert_equal(settled(node1), final)
        assert_equal(settled(dormant), final)

        self.log.info("And one from which this version took a block back that a start without the schedule added again")
        last = node1.getbestblockhash()
        self.disconnect_nodes(0, 1)
        node1.invalidateblock(last)
        self.wait_index_synced(node1)
        self.restart_node(1, ["-addressindex"] + NO_PQ)
        node1.reconsiderblock(last)
        self.wait_until(lambda: node1.getbestblockhash() == last)
        self.wait_index_synced(node1)
        self.stop_node(1)
        node1.assert_start_raises_init_error(index_args[1], PQ_INDEX_REFUSED % "addressindex", match=ErrorMatch.PARTIAL_REGEX)
        shutil.rmtree(node1.chain_path / "indexes" / "addressindex")
        self.start_node(1, index_args[1])
        connect(1)
        assert_equal(settled(node1), final)

        self.log.info("An index is refused under another schedule than the one it was written under")
        self.stop_node(1)
        never_active = ["-addressindex", f"-vbparams=pqai2:0:9999999999:1000000:{PQ_WINDOW}:8:8:5:0"]
        node1.assert_start_raises_init_error(never_active, PQ_INDEX_REFUSED % "addressindex", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(1, index_args[1])
        connect(1)
        assert_equal(settled(node1), final)

        self.log.info("The spent index is held to the same")
        self.restart_node(2, ["-addressindex", "-spentindex"] + NO_PQ)
        connect(2)
        self.wallet.send_to(from_node=node0, scriptPubKey=bytes.fromhex(scripts["hybrid"]), amount=COIN)
        mine()
        self.wait_indexes_synced([node2])
        final = settled(node1)
        self.stop_node(2)
        for name in ("addressindex", "spentindex"):
            node2.assert_start_raises_init_error(index_args[2], PQ_INDEX_REFUSED % name, match=ErrorMatch.PARTIAL_REGEX)
            shutil.rmtree(node2.chain_path / "indexes" / name)
        self.start_node(2, index_args[2])
        connect(2)
        self.wait_indexes_synced([node2])
        assert_equal(settled(node2), final)
        assert_equal(node2.getrawtransaction(spends["hybrid"], 1, spend_block)["vin"][0]["address"], addresses["hybrid"])

        self.log.info("A block that a start without the schedule took back is taken back again by this code")
        spent_address = wallet.pqgetnewaddress("", "slhdsa")
        paid_address = wallet.pqgetnewaddress("", "shrincs")
        funding = payer.sendtoaddress(spent_address, 3)
        funding_vout = next(o["n"] for o in payer.gettransaction(funding, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == spent_address)
        mine()
        signed = wallet.signrawtransactionwithwallet(wallet.createrawtransaction([{"txid": funding, "vout": funding_vout}], {paid_address: Decimal("2.999")}))
        assert signed["complete"], signed
        node0.sendrawtransaction(signed["hex"])
        taken_back = mine()[0]
        self.wait_indexes_synced(indexed)
        touched = (spent_address, paid_address)
        with_block = {address: self.answers(node1, [address], mempool=False) for address in touched}
        assert_equal(with_block[paid_address]["getaddressbalance"]["balance"], 2999 * COIN // 1000)
        # Node 1 alone, without the schedule, takes the block back, and is started with it again
        following.remove(node1)
        self.restart_node(1, ["-addressindex"] + NO_PQ)
        node1.invalidateblock(taken_back)
        self.wait_index_synced(node1)
        # (at the default check level a start reconsiders an invalid block right above the tip)
        self.restart_node(1, index_args[1] + ["-checklevel=2"])
        self.wait_index_synced(node1)
        assert_equal(node1.getblockcount(), node0.getblockcount() - 1)
        assert_equal(self.answers(node1, [paid_address], mempool=False), {rpc: NOTHING[rpc] for rpc in ADDRESS_RPCS[:-1]})
        assert_equal([(u["txid"], u["satoshis"]) for u in node1.getaddressutxos(spent_address)], [(funding, 3 * COIN)])
        assert_equal(node1.getaddressbalance(spent_address)["balance"], 3 * COIN)
        node1.reconsiderblock(taken_back)
        following.append(node1)
        connect(1)
        assert_equal({address: self.answers(node1, [address], mempool=False) for address in touched}, with_block)

        self.log.info("A kill that loses the last blocks does not hide another schedule")
        mine(2)
        self.wait_index_synced(node1)
        lost = node1.getbestblockhash()
        following.remove(node1)
        node1.kill_process()
        node1.assert_start_raises_init_error(never_active, PQ_INDEX_REFUSED % "addressindex", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(1, index_args[1])
        # (the precondition: the block index lost the last block, which the index had recorded)
        assert_raises_rpc_error(-5, "Block not found", node1.getblockheader, lost)
        following.append(node1)
        connect(1)
        everything += list(touched)
        assert_equal(settled(node1), settled(node2))

        self.log.info("Nor does it make an index rebuilt whose last blocks the block index knows only as headers")
        following.remove(node1)
        self.disconnect_nodes(0, 1)
        new_blocks = mine(2)
        for block in new_blocks:
            node1.submitheader(node0.getblockheader(block, False))
        # The block index is written with the headers, and then the blocks are connected
        node1.gettxoutsetinfo()
        for block in new_blocks:
            node1.submitblock(node0.getblock(block, 0))
        self.wait_index_synced(node1)
        height = node1.getblockcount()
        node1.kill_process()
        self.start_node(1, index_args[1])
        # (the precondition: the headers are known, the blocks were lost)
        assert_equal(node1.getblockcount(), height - 2)
        assert_equal(node1.getblockheader(new_blocks[-1])["height"], height)
        following.append(node1)
        connect(1)
        assert_equal(settled(node1), settled(node2))

        self.log.info("An index is kept when the schedule changes but not the activation height")
        self.restart_node(1, ["-addressindex", f"-vbparams=pqai2:0:9999999998:0:{PQ_WINDOW}:8:8:5:0"])
        connect(1)
        assert_equal(settled(node1), settled(node2))
        self.restart_node(1, index_args[1])
        connect(1)

        self.log.info("An index that ends at the genesis block holds nothing, whatever the schedule")
        initialize_datadir(self.options.tmpdir, len(self.nodes), self.chain)
        self.add_nodes(1)
        fresh = self.nodes[-1]
        self.start_node(len(self.nodes) - 1, ["-addressindex", f"-vbparams=pqai2:-1:9999999999:0:{PQ_WINDOW}:8:8:5:0"])
        first_block = self.generate(fresh, 1, sync_fun=self.no_op)[0]
        self.wait_index_synced(fresh)
        fresh.invalidateblock(first_block)
        self.wait_index_synced(fresh)
        fresh_index = len(self.nodes) - 1
        self.restart_node(fresh_index, index_args[1] + ["-checklevel=2"])
        assert_equal(fresh.getindexinfo()["addressindex"], {"synced": True, "best_block_height": 0})

        self.log.info("The mempool lists no spend of a payment that it does not list")
        activation = 12 * PQ_WINDOW
        self.restart_node(fresh_index, ["-addressindex", "-acceptnonstdtxn=1", "-disablewallet=0",
                                        f"-vbparams=pqai2:0:9999999999:{activation}:{PQ_WINDOW}:8:8:5:0"])
        fresh.createwallet(wallet_name="fresh", descriptors=True)
        keys = fresh.get_wallet_rpc("fresh")
        coins = MiniWallet(fresh)
        self.generatetoaddress(fresh, activation - 1 - fresh.getblockcount(), coins.get_address(), sync_fun=self.no_op)
        assert_equal(fresh.getpqinfo()["active"], True)
        waiting_address = keys.pqgetnewaddress("", "hybrid")
        waiting_script = fresh.validateaddress(waiting_address)["scriptPubKey"]
        # A payment enters while the outputs are not active for the next block, and waits there while they become so
        fresh.invalidateblock(fresh.getbestblockhash())
        assert_equal(fresh.getpqinfo()["active"], False)
        coins.rescan_utxos()
        waiting = coins.send_to(from_node=fresh, scriptPubKey=bytes.fromhex(waiting_script), amount=4 * COIN)
        # (another block than the one taken back)
        self.generateblock(fresh, keys.getnewaddress(), [], sync_fun=self.no_op)
        assert_equal(fresh.getpqinfo()["active"], True)
        prevout = [{"txid": waiting["txid"], "vout": waiting["sent_vout"], "scriptPubKey": waiting_script, "amount": 4}]
        signed = keys.signrawtransactionwithwallet(keys.createrawtransaction(prevout, {keys.getnewaddress(): Decimal("3.999")}), prevout)
        assert signed["complete"], signed
        waiting_spend = fresh.sendrawtransaction(signed["hex"])
        assert {waiting["txid"], waiting_spend} <= set(fresh.getrawmempool())
        assert_equal(fresh.getaddressmempool(waiting_address), [])
        self.generate(fresh, 1, sync_fun=self.no_op)
        self.wait_index_synced(fresh)
        assert_equal(fresh.getaddressbalance(waiting_address), {"balance": 0, "balance_immature": 0, "balance_spendable": 0, "received": 4 * COIN})
        assert_equal([(d["txid"], d["satoshis"], d["height"]) for d in fresh.getaddressdeltas(waiting_address)],
                     [(waiting["txid"], 4 * COIN, activation), (waiting_spend, -4 * COIN, activation)])

        self.log.info("Nor where the outputs activate by signals, which a node lacks for blocks lost in a kill")
        # Regtest schedules them so by default. From v20 on, the activation at a block reads the signals kept for its
        # parent, and a node keeps none for a block it connected after the chain state was last written
        for _ in range(2):
            initialize_datadir(self.options.tmpdir, len(self.nodes), self.chain)
            self.add_nodes(1)
        miner_index, signalled_index = len(self.nodes) - 2, len(self.nodes) - 1
        miner, signalled = self.nodes[miner_index], self.nodes[signalled_index]
        for i in (miner_index, signalled_index):
            self.start_node(i, ["-addressindex"])
        paid = miner.get_deterministic_priv_key().address
        self.generatetoaddress(miner, 440, paid, sync_fun=self.no_op)
        assert_equal(miner.getdeploymentinfo()["deployments"]["v20"]["active"], True)
        self.connect_nodes(miner_index, signalled_index)
        self.sync_blocks([miner, signalled])
        self.disconnect_nodes(miner_index, signalled_index)
        new_blocks = self.generatetoaddress(miner, 2, paid, sync_fun=self.no_op)
        for block in new_blocks:
            signalled.submitheader(miner.getblockheader(block, False))
        signalled.gettxoutsetinfo()
        for block in new_blocks:
            signalled.submitblock(miner.getblock(block, 0))
        self.wait_index_synced(signalled)
        signalled.kill_process()
        # Under another schedule by signals (regtest's own with another timeout) nothing can tell whether the outputs
        # were active at the lost blocks
        signalled.assert_start_raises_init_error(["-addressindex", "-vbparams=pqai2:0:9999999998:0:250:200:150:5:1"],
                                                 PQ_INDEX_REFUSED % "addressindex", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(signalled_index, ["-addressindex"])
        # (the precondition: the headers are known, the blocks and their signals were lost)
        assert_equal(signalled.getblockcount(), 440)
        assert_equal(signalled.getblockheader(new_blocks[-1])["height"], 442)
        self.connect_nodes(miner_index, signalled_index)
        self.sync_blocks([miner, signalled])
        self.wait_index_synced(signalled)
        assert_equal(signalled.getindexinfo()["addressindex"], {"synced": True, "best_block_height": 442})
        assert_equal(self.answers(signalled, [paid], mempool=False), self.answers(miner, [paid], mempool=False))


if __name__ == '__main__':
    AddressIndexTest().main()
