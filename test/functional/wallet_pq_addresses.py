#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Post-quantum addresses in a conventional wallet, before and after their outputs are active."""
from decimal import Decimal

from test_framework.descriptors import descsum_create
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ADDRESS = "tdash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7w4yukl"
SCRIPT = "5220" + bytes(range(32)).hex()
ACTIVATION_HEIGHT = 150


class WalletPqAddressesTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-dip3params=2:2",
            "-testactivationheight=v20@2",
            "-testactivationheight=v24@1",
            f"-vbparams=pqai:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0",
        ]]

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

        self.log.info("Before post-quantum outputs are active the wallet refuses payments and change to the address")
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

        self.log.info("scantxoutset finds an output by its descriptor, and describes it again")
        # The sides of a branch have no order: this is the one in which they are inferred
        descriptor = descsum_create("mr({slhdsa128s(" + "22" * 32 + "),mldsa65(" + "11" * 1952 + ")})")
        coin = node.listunspent(query_options={"minimumAmount": 2})[0]
        external = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                             {node.deriveaddresses(descriptor)[0]: coin["amount"] - 1})
        external = node.signrawtransactionwithwallet(external)["hex"]
        self.generateblock(node, output=legacy, transactions=[external])
        external = {"txid": node.decoderawtransaction(external)["txid"], "vout": 0}
        found = node.scantxoutset("start", [descriptor])["unspents"]
        assert_equal([(coin["txid"], coin["desc"]) for coin in found], [(external["txid"], descriptor)])

        self.log.info("The wallet does not fund a spend of it, whatever it is told of its script tree")
        assert_raises_rpc_error(-4, "Not solvable pre-selected input", node.fundrawtransaction,
                                node.createrawtransaction([external], {legacy: 1}), {"solving_data": {"descriptors": [descriptor]}})

        self.log.info("Once they are active for the next block it pays to the address")
        self.generate(node, ACTIVATION_HEIGHT - 2 - node.getblockcount())
        assert_raises_rpc_error(-6, reason, node.sendtoaddress, ADDRESS, 1)
        assert_raises_rpc_error(-8, reason, node.sendall, [ADDRESS])
        self.generate(node, 1)
        txids = [node.sendtoaddress(ADDRESS.upper(), 1), node.sendmany("", outputs), node.send(outputs)["txid"]]
        raw = node.fundrawtransaction(node.createrawtransaction([], {legacy: 1}), {"changeAddress": ADDRESS})["hex"]
        txids.append(node.sendrawtransaction(node.signrawtransactionwithwallet(raw)["hex"]))
        psbt = node.walletcreatefundedpsbt([], {legacy: 1}, 0, {"changeAddress": ADDRESS})["psbt"]
        psbt = node.walletprocesspsbt(psbt)["psbt"]
        txids.append(node.sendrawtransaction(node.finalizepsbt(psbt)["hex"]))
        for recipient, fee_payer in ((ADDRESS.upper(), ADDRESS), (ADDRESS, ADDRESS.upper())):
            txids.append(node.sendmany("", {recipient: 1}, subtractfeefrom=[fee_payer]))
            payment = node.gettransaction(txids[-1], verbose=True)
            assert_equal([out["value"] for out in payment["decoded"]["vout"] if out["scriptPubKey"]["hex"] == SCRIPT], [1 + payment["fee"]])
        txids.append(node.sendall([ADDRESS.upper()])["txid"])
        assert_equal(node.getbalance(), 0)
        assert_equal(set(node.getrawmempool()), set(txids))
        block = node.getblock(self.generate(node, 1)[0], 2)
        assert_equal({tx["txid"] for tx in block["tx"][1:]}, set(txids))
        for tx in block["tx"][1:]:
            assert_equal([out["scriptPubKey"]["hex"] for out in tx["vout"]].count(SCRIPT), 1)


if __name__ == '__main__':
    WalletPqAddressesTest().main()
