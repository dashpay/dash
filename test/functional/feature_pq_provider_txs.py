#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Masternodes with post-quantum scripts, before and after the ECDSA freeze.

Masternode payout and collateral scripts may be post-quantum outputs from a
height of their own. Once the freeze is active, the registered set changes
only through transactions whose inputs authorise the change: a provider
transaction that an owner's ECDSA key or an operator's BLS key authorises
is refused. The options that set these parameters are for regtest and
devnet only.
"""

from decimal import Decimal

from test_framework.blocktools import TIME_GENESIS_BLOCK
from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

WINDOW = 10
MN_PAYOUT_HEIGHT = 460
# The freeze starts once the clock is moved past its start time, and is active from its height
FREEZE_START = TIME_GENESIS_BLOCK + 199 * 156 + 10_000_000
FREEZE_HEIGHT = 600
V24_HEIGHT = 480
PQ_BIT = 1 << 17


class PQProviderTxsTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 2
        # (payouts open at their own height alone)
        self.pq_args = [
            f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
            f"-vbparams=ecdsa_freeze:{FREEZE_START}:9999999999:{FREEZE_HEIGHT}:{WINDOW}:8:8:5:0",
            f"-pqmnpayoutheight={MN_PAYOUT_HEIGHT}",
            "-pqmnpayoutswithfreeze=0",
            # (shared masternodes come with v24, which miners activate here once the payouts are checked)
            f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0",
        ]
        self.extra_args = [self.pq_args, self.pq_args]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def funded_address(self, amount, pq=False):
        node = self.nodes[0]
        address = node.pqgetnewaddress() if pq else node.getnewaddress()
        node.sendtoaddress(address, amount)
        self.generate(node, 1)
        return address

    def register(self, collateral_address, payout, fund_address, *, port):
        node = self.nodes[0]
        bls = node.bls("generate")
        owner = node.getnewaddress()
        return node.protx("register_fund", collateral_address, [f"127.0.0.1:{port}"], owner, bls["public"],
                          owner, 0, payout, fund_address), bls

    def run_test(self):
        node, other_node = self.nodes

        self.log.info("Post-quantum outputs activate with pqai2")
        first = self.generate(node, 1)[0]
        assert (node.getblockheader(first)["version"] & PQ_BIT) != 0
        self.generate(other_node, 1)
        self.generate(node, 430 - node.getblockcount())
        assert_equal(node.getpqinfo()["active"], True)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["active"], True)

        self.log.info("Before their own height, masternode scripts cannot be post-quantum outputs")
        self.generate(node, 10)
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        pq_payout = node.pqgetnewaddress()
        legacy_payout = node.getnewaddress()
        assert_raises_rpc_error(-1, "bad-protx-payee", self.register, node.getnewaddress(), pq_payout, self.funded_address(1001), port=20001)
        assert_raises_rpc_error(-1, "bad-protx-collateral-dest", self.register, node.pqgetnewaddress(), legacy_payout, self.funded_address(1001), port=20001)
        legacy_mn, _ = self.register(node.getnewaddress(), legacy_payout, self.funded_address(1001), port=20001)
        self.generate(node, 1)
        assert_raises_rpc_error(-1, "bad-protx-payee", node.protx, "update_registrar", legacy_mn, "", "", pq_payout, self.funded_address(1))
        info = node.protx("info", legacy_mn)
        assert_equal(info["state"]["payoutAddress"], legacy_payout)
        assert "pqPayoutAddress" not in info["state"]

        self.log.info("From that height they can, and the address fields other software reads hold them too")
        reorg_funds = self.funded_address(1001)
        fee_source = self.funded_address(1)
        fee_coin = [{"txid": u["txid"], "vout": u["vout"]} for u in node.listunspent(1, 9999999, [fee_source, reorg_funds])]
        self.generate(node, MN_PAYOUT_HEIGHT - 4 - node.getblockcount())
        # A registration that is as valid under the rules of the next block as it was under
        # those before stays in the mempool when they change. Its collateral is in a block: the
        # mempool takes no registration whose collateral is still waiting in it.
        node.lockunspent(False, fee_coin)
        early_collateral = node.sendtoaddress(node.getnewaddress(), 1000)
        early_vout = next(o["n"] for o in node.gettransaction(early_collateral, True, True)["decoded"]["vout"] if o["value"] == 1000)
        node.lockunspent(True, fee_coin)
        collateral_block = self.generate(node, 1)[0]
        bls = node.bls("generate")
        owner = node.getnewaddress()
        prepared = node.protx("register_prepare", early_collateral, early_vout, ["127.0.0.1:20008"], owner, bls["public"], owner, 0,
                              node.getnewaddress(), fee_source)
        signature = node.signmessage(prepared["collateralAddress"], prepared["signMessage"])
        for n in self.nodes:
            n.invalidateblock(collateral_block)
        assert early_collateral in node.getrawmempool()
        assert_raises_rpc_error(-1, "bad-protx-collateral", node.protx, "register_submit", prepared["tx"], signature)
        for n in self.nodes:
            n.reconsiderblock(collateral_block)
            assert_equal(n.getbestblockhash(), collateral_block)
        early_mn = node.protx("register_submit", prepared["tx"], signature)
        self.sync_mempools()
        self.generateblock(node, node.getnewaddress(), [])
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        self.generateblock(node, node.getnewaddress(), [])
        assert_equal(node.getblockcount(), MN_PAYOUT_HEIGHT - 1)
        assert_equal(node.getpqinfo()["masternode_payouts"], True)
        for n in self.nodes:
            assert_equal(n.getrawmempool(), [early_mn])
        self.generate(node, 1)
        assert_equal(node.protx("info", early_mn)["collateralHash"], early_collateral)
        # A registration that is waiting when a reorganisation takes the chain back below that
        # height cannot be in the next block any more, and leaves the mempool
        self.disconnect_nodes(0, 1)
        waiting, _ = self.register(node.pqgetnewaddress(), pq_payout, reorg_funds, port=20009)
        assert waiting in node.getrawmempool()
        tip = node.getbestblockhash()
        gate_block = node.getblockhash(MN_PAYOUT_HEIGHT - 1)
        node.invalidateblock(gate_block)
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        assert waiting not in node.getrawmempool()
        self.generateblock(node, node.getnewaddress(), [], sync_fun=self.no_op)
        node.invalidateblock(node.getbestblockhash())
        node.reconsiderblock(gate_block)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getpqinfo()["masternode_payouts"], True)
        # (the wallet would send it again on its own, at a time of its choosing)
        node.abandontransaction(waiting)
        self.connect_nodes(0, 1)
        pq_collateral = node.pqgetnewaddress()
        pq_mn, pq_mn_bls = self.register(pq_collateral, pq_payout, self.funded_address(1001), port=20002)
        self.generate(node, 1)
        info = node.protx("info", pq_mn)
        # (the fields that always held the address hold this one too, and others repeat it)
        assert_equal(info["state"]["pqPayoutAddress"], pq_payout)
        assert_equal(info["state"]["payoutAddress"], pq_payout)
        assert_equal(info["pqCollateralAddress"], pq_collateral)
        assert_equal(info["collateralAddress"], pq_collateral)
        assert_equal(info["state"]["ownerAddress"], node.protx("info", pq_mn)["state"]["ownerAddress"])
        # The registered masternode with legacy scripts is reported as before
        info = node.protx("info", legacy_mn)
        assert_equal(info["state"]["payoutAddress"], legacy_payout)
        assert "pqCollateralAddress" not in info
        # A masternode moves its payouts to a post-quantum address
        second_payout = node.pqgetnewaddress("", "slhdsa")
        node.protx("update_registrar", legacy_mn, "", "", second_payout, self.funded_address(1))
        self.generate(node, 1)
        info = node.protx("info", legacy_mn)
        assert_equal(info["state"]["pqPayoutAddress"], second_payout)
        assert_equal(info["state"]["payoutAddress"], second_payout)
        diff = node.protx("listdiff", node.getblockcount() - 1, node.getblockcount())
        updated = next(mn for mn in diff["updatedMNs"] if legacy_mn in mn)[legacy_mn]
        assert_equal(updated["pqPayoutAddress"], second_payout)
        assert_equal(updated["payoutAddress"], second_payout)

        self.log.info("Blocks pay masternodes at post-quantum addresses")
        paid = set()
        for _ in range(12):
            block = node.getblock(self.generate(node, 1)[0], 2)
            for out in block["tx"][0]["vout"]:
                if out["scriptPubKey"]["type"] == "pqmerkleroot":
                    paid.add(out["scriptPubKey"]["address"])
        assert_equal(paid, {pq_payout, second_payout})
        winners = [payee for block in node.masternode("payments", node.getbestblockhash(), -3)
                   for masternode in block["masternodes"] for payee in masternode["payees"]]
        assert any("pqAddress" in payee and payee["address"] == payee["pqAddress"] for payee in winners), winners

        self.log.info("A shared registration made before the lock-in")
        assert_greater_than(V24_HEIGHT, node.getblockcount())
        self.generate(node, V24_HEIGHT - node.getblockcount())
        assert_equal(node.getdeploymentinfo()["deployments"]["v24"]["active"], True)
        shared_funds = node.pqgetnewaddress()
        node.sendtoaddress(shared_funds, 1010)
        self.generate(node, 1)
        shared_coin = next(u for u in node.listunspent(1, 9999999, [shared_funds]))
        node.lockunspent(False, [{"txid": shared_coin["txid"], "vout": shared_coin["vout"]}])
        funding = node.createrawtransaction([{"txid": shared_coin["txid"], "vout": shared_coin["vout"]}], {node.pqgetnewaddress(): Decimal("9.99")})
        shares = [{"amount": 600 * COIN, "refundAddress": node.getnewaddress(), "ownerAddress": node.getnewaddress()},
                  {"amount": 400 * COIN, "refundAddress": node.getnewaddress(), "ownerAddress": node.getnewaddress()}]
        shared_args = [shares, "127.0.0.1:20006", node.bls("generate")["public"], node.getnewaddress(), 0, 10, 50 * COIN]
        prepared = node.protx("shared_register_prepare", funding, *shared_args)
        combined = node.protx("shared_combine", prepared["tx"], node.protx("shared_sign", prepared["tx"])["signatures"])
        shared_registration = node.signrawtransactionwithwallet(combined)
        assert_equal(shared_registration["complete"], True)

        self.log.info("The freeze is locked in: a masternode owner can still act with an ECDSA key")
        pq_funds = node.pqgetnewaddress()
        node.sendtoaddress(pq_funds, 5000)
        # Collateral for a registration that will come too late: from the lock-in no wallet makes
        # an output of more than 100 DASH whose spend rests on ECDSA alone
        external_collateral = node.getnewaddress()
        collateral_txid = node.sendtoaddress(external_collateral, 1000)
        collateral_vout = next(o["n"] for o in node.gettransaction(collateral_txid, True, True)["decoded"]["vout"] if o["value"] == 1000)
        node.lockunspent(False, [{"txid": collateral_txid, "vout": collateral_vout}])
        self.generate(node, 1)
        self.bump_mocktime(FREEZE_START - self.mocktime, update_schedulers=False)
        while not node.getpqinfo()["ecdsa_freeze"]["locked_in"]:
            self.generate(node, 1)
        assert_greater_than(FREEZE_HEIGHT - 10, node.getblockcount())
        assert_raises_rpc_error(None, "The ECDSA freeze is locked in", node.sendtoaddress, node.getnewaddress(), 1000)
        info = node.getpqinfo()
        assert_equal(info["ecdsa_freeze"]["locked_in"], True)
        assert_equal(info["ecdsa_freeze"]["active"], False)
        # A shared masternode registered from now on could not be dissolved once the freeze is active
        assert_raises_rpc_error(-32600, "The ECDSA freeze is locked in", node.protx, "shared_register_prepare", funding, *shared_args)
        assert_equal(other_node.getpqinfo(), info)
        third_payout = node.pqgetnewaddress()
        node.protx("update_registrar", pq_mn, "", "", third_payout, self.funded_address(1))
        self.generate(node, 1)
        # (an update under v24 lists the payouts)
        assert_equal(node.protx("info", pq_mn)["state"]["payouts"], [{"address": third_payout, "pqAddress": third_payout, "script": node.getaddressinfo(third_payout)["scriptPubKey"], "reward": 10000}])
        operator_fees = node.pqgetnewaddress()
        node.sendtoaddress(operator_fees, 10)
        self.generate(node, FREEZE_HEIGHT - 2 - node.getblockcount())

        self.log.info("An operator's update that is waiting in the mempool when the freeze activates leaves it")
        waiting = node.protx("update_service", pq_mn, ["127.0.0.1:20005"], pq_mn_bls["secret"], "", operator_fees)
        self.sync_mempools()
        assert_equal(node.getpqinfo()["ecdsa_freeze"]["active"], False)
        self.generateblock(node, node.getnewaddress(), [])
        for n in self.nodes:
            assert waiting not in n.getrawmempool()

        self.log.info("Once the freeze is active, provider transactions that rest on an ECDSA key are refused")
        assert_equal(node.getpqinfo()["ecdsa_freeze"]["active"], True)
        fee_source = node.pqgetnewaddress()
        node.sendtoaddress(fee_source, 10)
        self.generate(node, 1)
        assert_raises_rpc_error(-1, "bad-protx-ecdsa-retired", node.protx, "update_registrar", pq_mn, "", "", pq_payout, fee_source)
        bls = node.bls("generate")
        owner = node.getnewaddress()
        assert_raises_rpc_error(-1, "bad-protx-ecdsa-retired", node.protx, "register", collateral_txid, collateral_vout, ["127.0.0.1:20003"],
                                owner, bls["public"], owner, 0, pq_payout, fee_source)

        self.log.info("So are the operator's transactions, which rest on a BLS key")
        assert_raises_rpc_error(-1, "bad-protx-bls-retired", node.protx, "update_service", pq_mn, ["127.0.0.1:20005"], pq_mn_bls["secret"], "", fee_source)
        assert_raises_rpc_error(-1, "bad-protx-bls-retired", node.protx, "revoke", pq_mn, pq_mn_bls["secret"], 1, fee_source)
        assert_equal(node.protx("info", pq_mn)["state"]["addresses"]["core_p2p"], ["127.0.0.1:20002"])

        self.log.info("So is a shared registration, whose owners join by ECDSA signatures and alone could dissolve it")
        assert_raises_rpc_error(-26, "bad-protx-ecdsa-retired", node.sendrawtransaction, shared_registration["hex"])

        self.log.info("A registration that brings its collateral still works, and a collateral can be taken back")
        new_funds = node.pqgetnewaddress()
        node.sendtoaddress(new_funds, 1001)
        self.generate(node, 1)
        late_mn, _ = self.register(node.pqgetnewaddress(), node.pqgetnewaddress(), new_funds, port=20004)
        self.generate(node, 1)
        assert_equal(node.protx("info", late_mn)["state"]["addresses"]["core_p2p"], ["127.0.0.1:20004"])
        assert_equal(len(node.protx("list", "registered")), 4)
        # Spending the post-quantum collateral removes the masternode: the one change of the
        # registered set that an owner can still make to a masternode that exists
        collateral = node.protx("info", pq_mn)
        node.lockunspent(True, [{"txid": collateral["collateralHash"], "vout": collateral["collateralIndex"]}])
        raw = node.createrawtransaction([{"txid": collateral["collateralHash"], "vout": collateral["collateralIndex"]}],
                                        {node.pqgetnewaddress(): Decimal("999.9")})
        node.sendrawtransaction(node.signrawtransactionwithwallet(raw)["hex"])
        self.generate(node, 1)
        assert_equal(len(node.protx("list", "registered")), 3)
        # A wallet that holds legacy coins can spend those of 100 DASH or less, and no others
        legacy_coins = other_node.listunspent()
        assert any(coin["amount"] > 100 for coin in legacy_coins)
        assert all(coin["spendable"] == (coin["amount"] <= 100) for coin in legacy_coins)

        self.log.info("A network that others use refuses the options that set post-quantum chain parameters")
        self.stop_node(1)
        for arg in (f"-pqmnpayoutheight={MN_PAYOUT_HEIGHT}", "-pqmnpayoutswithfreeze=1"):
            name = arg.split("=")[0]
            other_node.assert_start_raises_init_error(["-regtest=0", "-testnet", arg], f"Error: {name} is for devnet and regtest only")


if __name__ == '__main__':
    PQProviderTxsTest().main()
