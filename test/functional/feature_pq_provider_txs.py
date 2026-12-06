#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Masternodes with post-quantum scripts, before and after the retirement of ECDSA.

Masternode payout and collateral scripts may be post-quantum outputs from a
height of their own. After ECDSA is retired, the registered set changes only
through transactions whose inputs authorise the change: a provider
transaction that an owner's ECDSA key or an operator's BLS key authorises
is refused. The options that set these parameters are for regtest and
devnet only.
"""

from decimal import Decimal

from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

WINDOW = 10
GRACE = 12
MN_PAYOUT_HEIGHT = 460
PQ_BIT = 1 << 17
# Lattice masternode keys (pqai) are active when the retirement comes, by miners' version bits
PQAI_HEIGHT = 400


class PQProviderTxsTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 2
        self.tripwire_key = ECKey()
        self.tripwire_key.generate()
        self.pq_args = [
            f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
            f"-vbparams=pqai:0:9999999999:{PQAI_HEIGHT}:{WINDOW}:8:6:5:0",
            f"-pqretirementgrace={GRACE}",
            f"-pqmnpayoutheight={MN_PAYOUT_HEIGHT}",
            f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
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

    def fund_tripwire(self):
        """A bounty at the tripwire key: whoever can forge an ECDSA signature for it proves so by spending it"""
        node = self.nodes[0]
        script = key_to_p2pkh_script(self.tripwire_key.get_pubkey().get_bytes())
        funding = CTransaction()
        funding.nVersion = 2
        funding.vout = [CTxOut(5 * COIN, script)]
        funded = node.signrawtransactionwithwallet(node.fundrawtransaction(funding.serialize().hex())["hex"])["hex"]
        txid = node.sendrawtransaction(funded)
        return txid, next(o["n"] for o in node.decoderawtransaction(funded)["vout"] if o["scriptPubKey"]["hex"] == script.hex())

    def spend_tripwire(self, bounty):
        script = key_to_p2pkh_script(self.tripwire_key.get_pubkey().get_bytes())
        claim = CTransaction()
        claim.nVersion = 2
        claim.vin = [CTxIn(COutPoint(int(bounty[0], 16), bounty[1]))]
        claim.vout = [CTxOut(5 * COIN - 10000, script)]
        sighash, err = LegacySignatureHash(script, claim, 0, SIGHASH_ALL)
        assert err is None
        claim.vin[0].scriptSig = CScript([self.tripwire_key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL]), self.tripwire_key.get_pubkey().get_bytes()])
        return self.nodes[0].sendrawtransaction(claim.serialize().hex())

    def run_test(self):
        node, other_node = self.nodes

        self.log.info("Post-quantum outputs activate with pqai2")
        first = self.generate(node, 1)[0]
        assert (node.getblockheader(first)["version"] & PQ_BIT) != 0
        self.generate(other_node, 1)
        self.generate(node, 430 - node.getblockcount())
        assert_equal(node.getpqinfo()["active"], True)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["active"], True)
        bounty = self.fund_tripwire()

        self.log.info("Before their own height, masternode scripts cannot be post-quantum outputs")
        self.generate(node, 10)
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        pq_payout = node.pqgetnewaddress()
        legacy_payout = node.getnewaddress()
        assert_raises_rpc_error(-1, "bad-protx-payee", self.register, node.getnewaddress(), pq_payout, self.funded_address(1001), port=20001)
        assert_raises_rpc_error(-1, "bad-protx-collateral-dest", self.register, node.pqgetnewaddress(), legacy_payout, self.funded_address(1001), port=20001)
        legacy_mn, legacy_mn_bls = self.register(node.getnewaddress(), legacy_payout, self.funded_address(1001), port=20001)
        self.generate(node, 1)
        assert_raises_rpc_error(-1, "bad-protx-payee", node.protx, "update_registrar", legacy_mn, "", "", pq_payout, self.funded_address(1))
        info = node.protx("info", legacy_mn)
        assert_equal(info["state"]["payoutAddress"], legacy_payout)
        assert "pqPayoutAddress" not in info["state"]

        self.log.info("From that height they can, and the address fields other software reads keep their meaning")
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
        early_mn_bls = bls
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
        self.connect_nodes(0, 1)
        pq_collateral = node.pqgetnewaddress()
        pq_mn, pq_mn_bls = self.register(pq_collateral, pq_payout, self.funded_address(1001), port=20002)
        self.generate(node, 1)
        info = node.protx("info", pq_mn)
        assert_equal(info["state"]["pqPayoutAddress"], pq_payout)
        assert "payoutAddress" not in info["state"]
        assert_equal(info["pqCollateralAddress"], pq_collateral)
        assert "collateralAddress" not in info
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
        assert "payoutAddress" not in info["state"]
        diff = node.protx("listdiff", node.getblockcount() - 1, node.getblockcount())
        updated = next(mn for mn in diff["updatedMNs"] if legacy_mn in mn)[legacy_mn]
        assert_equal(updated["pqPayoutAddress"], second_payout)
        assert "payoutAddress" not in updated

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
        assert any("pqAddress" in payee and payee["address"] == "" for payee in winners), winners

        self.log.info("A tripwire proof in a block starts the retirement")
        pq_funds = node.pqgetnewaddress()
        node.sendtoaddress(pq_funds, 5000)
        self.generate(node, 1)
        assert "retirement_height" not in node.getpqinfo()
        claim = self.spend_tripwire(bounty)
        self.generate(node, 1)
        retirement_start = node.getblockcount()
        assert claim in node.getblock(node.getbestblockhash())["tx"]
        info = node.getpqinfo()
        assert_equal(info["tripwire_height"], retirement_start)
        assert_equal(info["retirement_height"], retirement_start + GRACE)
        assert_equal(info["ecdsa_retired"], False)
        assert_equal(other_node.getpqinfo(), info)

        self.log.info("During the grace period a masternode owner can still act with an ECDSA key")
        third_payout = node.pqgetnewaddress()
        node.protx("update_registrar", pq_mn, "", "", third_payout, self.funded_address(1))
        self.generate(node, 1)
        assert_equal(node.protx("info", pq_mn)["state"]["pqPayoutAddress"], third_payout)
        # ... and give it lattice keys (pqai): the ECDSA owner key's last act for it
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], True)
        pq_owner = node.protx("pq_keygen", "owner")["seed"]
        pq_operator = node.protx("pq_keygen", "operator")["seed"]
        node.protx("pq_register", pq_mn, {"owner": pq_owner, "operator": pq_operator}, "", "", self.funded_address(1))
        self.generate(node, 1)
        assert_equal(node.protx("info", pq_mn)["state"]["pq"]["operatorKeyId"], node.protx("pq_keygen", "operator", pq_operator)["keyId"])
        # A service update of the operator's BLS key alone, valid now and kept for a block after the retirement
        stale_service = node.protx("update_service", legacy_mn, ["127.0.0.1:20010"], legacy_mn_bls["secret"], "", self.funded_address(1), False)
        # Collateral for a registration that will come too late
        external_collateral = node.getnewaddress()
        collateral_txid = node.sendtoaddress(external_collateral, 1000)
        collateral_vout = next(o["n"] for o in node.gettransaction(collateral_txid, True, True)["decoded"]["vout"] if o["value"] == 1000)
        operator_fees = node.pqgetnewaddress()
        node.sendtoaddress(operator_fees, 10)
        pq_operator_fees = node.pqgetnewaddress()
        node.sendtoaddress(pq_operator_fees, 10)
        bootstrap_fees = node.getnewaddress()
        node.sendtoaddress(bootstrap_fees, 10)
        self.generate(node, retirement_start + GRACE - 2 - node.getblockcount())

        self.log.info("An operator's update that is waiting in the mempool when ECDSA is retired leaves it, unless its lattice key signs it")
        waiting = node.protx("update_service", legacy_mn, ["127.0.0.1:20005"], legacy_mn_bls["secret"], "", operator_fees)
        pq_waiting = node.protx("update_service", pq_mn, ["127.0.0.1:20006"], pq_mn_bls["secret"], "", pq_operator_fees, True, pq_operator)
        # The last block before the retirement takes an ECDSA owner's bootstrap of lattice keys
        early_owner = node.protx("pq_keygen", "owner")["seed"]
        bootstrap = node.protx("pq_register", early_mn, {"owner": early_owner}, "", "", bootstrap_fees)["txid"]
        self.sync_mempools()
        assert_equal(node.getpqinfo()["ecdsa_retired"], False)
        self.generateblock(node, node.getnewaddress(), [bootstrap])
        assert_equal(node.protx("info", early_mn)["state"]["pq"]["ownerKeyId"], node.protx("pq_keygen", "owner", early_owner)["keyId"])
        for n in self.nodes:
            assert waiting not in n.getrawmempool()
            assert pq_waiting in n.getrawmempool()

        self.log.info("After the retirement, provider transactions that rest on an ECDSA key are refused")
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        fee_source = node.pqgetnewaddress()
        node.sendtoaddress(fee_source, 10)
        self.generate(node, 1)
        assert_raises_rpc_error(-1, "bad-protx-ecdsa-retired", node.protx, "update_registrar", legacy_mn, "", "", pq_payout, fee_source)
        # A bootstrap of lattice keys by the ECDSA owner key, and the operator's setting of its
        # keys with its BLS key, are refused with it
        assert_raises_rpc_error(-1, "bad-protx-pq-auth-retired", node.protx, "pq_register", legacy_mn,
                                {"owner": node.protx("pq_keygen", "owner")["seed"]}, "", "", fee_source)
        assert_raises_rpc_error(-1, "bad-protx-pq-auth-retired", node.protx, "pq_register_operator", legacy_mn, legacy_mn_bls["secret"],
                                node.protx("pq_keygen", "operator")["seed"], "", fee_source)
        bls = node.bls("generate")
        owner = node.getnewaddress()
        assert_raises_rpc_error(-1, "bad-protx-ecdsa-retired", node.protx, "register", collateral_txid, collateral_vout, ["127.0.0.1:20003"],
                                owner, bls["public"], owner, 0, pq_payout, fee_source)

        self.log.info("So are the operator's transactions, which rest on a BLS key")
        assert_raises_rpc_error(-1, "bad-protx-bls-retired", node.protx, "update_service", legacy_mn, ["127.0.0.1:20005"], legacy_mn_bls["secret"], "", fee_source)
        assert_raises_rpc_error(-1, "bad-protx-bls-retired", node.protx, "revoke", legacy_mn, legacy_mn_bls["secret"], 1, fee_source)
        assert_equal(node.protx("info", legacy_mn)["state"]["addresses"]["core_p2p"], ["127.0.0.1:20001"])
        # A lattice owner key does not make the operator's BLS key enough
        assert_raises_rpc_error(-1, "bad-protx-bls-retired", node.protx, "update_service", early_mn, ["127.0.0.1:20011"], early_mn_bls["secret"], "", fee_source)
        # and a block is held to the rule as the mempool is
        assert_raises_rpc_error(-25, "bad-protx-bls-retired", self.generateblock, node, node.getnewaddress(), [stale_service])

        self.log.info("A masternode with lattice keys goes on: its operator and its owner sign with them")
        self.generate(node, 1)
        assert_equal(node.protx("info", pq_mn)["state"]["addresses"]["core_p2p"], ["127.0.0.1:20006"])
        lattice_payout = node.pqgetnewaddress()
        node.protx("update_registrar", pq_mn, "", "", lattice_payout, fee_source, True, pq_owner)
        self.generate(node, 1)
        assert_equal(node.protx("info", pq_mn)["state"]["pqPayoutAddress"], lattice_payout)
        # What revives a masternode banned at the lattice-key deadline still works: its owner adds
        # the key it lacked with the lattice owner key (type 19), and its operator's service update
        # (above) revives it
        pq_voting = node.protx("pq_keygen", "voting")["seed"]
        node.protx("pq_register", pq_mn, {"voting": pq_voting}, "", pq_owner, fee_source)
        self.generate(node, 1)
        assert_equal(node.protx("info", pq_mn)["state"]["pq"]["votingKeyId"], node.protx("pq_keygen", "voting", pq_voting)["keyId"])
        # and its operator may revoke it
        node.protx("revoke", pq_mn, pq_mn_bls["secret"], 1, fee_source, True, pq_operator)
        self.generate(node, 1)
        assert_equal(node.protx("info", pq_mn)["state"]["revocationReason"], 1)
        assert_greater_than(node.protx("info", pq_mn)["state"]["PoSeBanHeight"], 0)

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
        # A wallet that holds legacy coins alone has nothing left to spend
        assert_raises_rpc_error(-6, "Insufficient funds", other_node.sendtoaddress, pq_payout, Decimal("0.1"))

        self.log.info("A network that others use refuses the options that set post-quantum chain parameters")
        self.stop_node(1)
        for arg in ("-pqretirementgrace=5", f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
                    f"-pqmnpayoutheight={MN_PAYOUT_HEIGHT}", "-pqmnpayoutswithretirement=1"):
            name = arg.split("=")[0]
            other_node.assert_start_raises_init_error(["-regtest=0", "-testnet", arg], f"Error: {name} is for devnet and regtest only")


if __name__ == '__main__':
    PQProviderTxsTest().main()
