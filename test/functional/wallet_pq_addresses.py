#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Post-quantum addresses in a conventional wallet, before and after their outputs are active."""
from decimal import Decimal

from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ADDRESS = "tdash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7w4yukl"
SCRIPT = "5220" + bytes(range(32)).hex()
ACTIVATION_HEIGHT = 250
# What a spend of a post-quantum output is assumed to add to a transaction when deciding whether it is dust
DUST_SPEND_SIZE = 371


class WalletPqAddressesTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # pqai follows v20 and v24
        self.extra_args = [["-dip3params=2:2", "-testactivationheight=v20@2", "-testactivationheight=v24@1",
                            f"-vbparams=pqai:0:999999999999:{ACTIVATION_HEIGHT}:1:1:1:5:0"]]

    def run_test(self):
        node = self.nodes[0]
        legacy = node.getnewaddress()
        self.generatetoaddress(node, 120, legacy)
        info = node.getaddressinfo(ADDRESS.upper())
        assert_equal(info["address"], ADDRESS)
        assert_equal(info["scriptPubKey"], SCRIPT)
        assert not info["ismine"]
        node.setlabel(ADDRESS.upper(), "recipient")
        assert_equal(list(node.getaddressesbylabel("recipient")), [ADDRESS])

        self.log.info("Raw transactions and unfunded PSBTs describe the output")
        outputs = {ADDRESS.upper(): 1}
        coin = node.listunspent()[0]
        inputs = [{"txid": coin["txid"], "vout": coin["vout"]}]
        raw = node.createrawtransaction(inputs, outputs)
        assert_equal(node.decoderawtransaction(raw)["vout"][0]["scriptPubKey"]["hex"], SCRIPT)
        psbt = node.createpsbt(inputs, outputs)
        assert_equal(node.decodepsbt(psbt)["tx"]["vout"][0]["scriptPubKey"]["address"], ADDRESS)

        self.log.info("Before activation the wallet refuses payments and change to the address")
        reason = "Post-quantum outputs are not active on this chain"
        assert_raises_rpc_error(-6, reason, node.sendtoaddress, ADDRESS, 1)
        assert_raises_rpc_error(-6, reason, node.sendmany, "", outputs)
        assert_raises_rpc_error(-8, reason, node.sendall, [ADDRESS.upper()])
        assert_raises_rpc_error(-4, reason, node.send, outputs)
        assert_raises_rpc_error(-4, reason, node.fundrawtransaction, raw)
        assert_raises_rpc_error(-4, reason, node.walletcreatefundedpsbt, [], outputs)
        assert_raises_rpc_error(-4, reason, node.walletcreatefundedpsbt, [], {legacy: 1}, 0, {"changeAddress": ADDRESS})
        assert_raises_rpc_error(-4, reason, node.fundrawtransaction, node.createrawtransaction([], {legacy: 1}),
                                {"changeAddress": ADDRESS})
        assert_equal(node.getrawmempool(), [])

        self.log.info("The output is not relayed, but a block may hold it")
        signed = node.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        assert_raises_rpc_error(-26, "scriptpubkey", node.sendrawtransaction, signed["hex"], 0)
        txid = node.decoderawtransaction(signed["hex"])["txid"]
        block = self.generateblock(node, output=legacy, transactions=[signed["hex"]])["hash"]
        script = node.getrawtransaction(txid, 1, block)["vout"][0]["scriptPubKey"]
        assert_equal(script["type"], "merkle_root")
        assert_equal(script["address"], ADDRESS)
        assert_equal(node.gettxout(txid, 0)["scriptPubKey"]["address"], ADDRESS)

        self.log.info("Anyone can spend it; such a spend is not relayed either")
        spend = node.createrawtransaction([{"txid": txid, "vout": 0}], {legacy: Decimal("0.999")})
        assert_raises_rpc_error(-26, "bad-txns-nonstandard-inputs", node.sendrawtransaction, spend)
        self.generateblock(node, output=legacy, transactions=[spend])
        assert node.gettxout(txid, 0) is None

        self.generate(node, ACTIVATION_HEIGHT - 2 - node.getblockcount())
        assert_raises_rpc_error(-6, reason, node.sendtoaddress, ADDRESS, 1)
        self.generate(node, 1)
        assert node.getdeploymentinfo()["deployments"]["pqai"]["active"]
        self.log.info("Funding uses the post-quantum dust threshold and signs ordinary inputs")
        dust = (43 + DUST_SPEND_SIZE) * 3
        assert_raises_rpc_error(-6, "Transaction amount too small", node.sendtoaddress, ADDRESS, Decimal(dust - 1) / COIN)
        txid = node.sendtoaddress(ADDRESS.upper(), Decimal(dust) / COIN)
        assert_equal(node.gettransaction(txid)["details"][0]["address"], ADDRESS)
        assert txid in node.getrawmempool()
        assert_raises_rpc_error(-8, "duplicated address", node.sendmany, "", {ADDRESS: 1, ADDRESS.upper(): 2})
        self.log.info("A fee recipient is matched by the script it pays, whatever the case of its address")
        txid = node.sendmany("", outputs, subtractfeefrom=[ADDRESS])
        tx = node.gettransaction(txid)
        assert_equal(tx["details"][0]["address"], ADDRESS)
        assert_equal(tx["amount"], -1 - tx["fee"])
        funded = node.walletcreatefundedpsbt([], outputs)
        assert funded["fee"] > 0
        signed = node.walletprocesspsbt(funded["psbt"])
        assert signed["complete"]
        txid = node.sendrawtransaction(node.finalizepsbt(signed["psbt"])["hex"])
        self.generate(node, 1)
        assert any(out["scriptPubKey"]["hex"] == SCRIPT for out in node.getrawtransaction(txid, 1)["vout"])

        self.log.info("An uppercase remainder address receives the sendall balance")
        txid = node.sendall([ADDRESS.upper()])["txid"]
        tx = node.gettransaction(txid, verbose=True)
        assert_equal(len(tx["decoded"]["vout"]), 1)
        assert_equal(tx["decoded"]["vout"][0]["scriptPubKey"]["address"], ADDRESS)
        assert tx["decoded"]["vout"][0]["value"] > 0
        assert_equal(node.getbalance(), 0)


if __name__ == '__main__':
    WalletPqAddressesTest().main()
