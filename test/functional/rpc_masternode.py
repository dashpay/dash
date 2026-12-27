#!/usr/bin/env python3
# Copyright (c) 2020-2025 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

'''
rpc_masternode.py

Test "masternode" rpc subcommands
'''

class RPCMasternodeTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(4, 3)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        self.log.info("test that results from `winners` and `payments` RPCs match")
        blockhash = ""
        payments = []
        # we expect some masternodes to have 0 operator reward and some to have non-0 operator reward
        checked_0_operator_reward = False
        checked_non_0_operator_reward = False
        while not checked_0_operator_reward or not checked_non_0_operator_reward:
            self.generate(self.nodes[0], 1, sync_fun=self.no_op)
            bi = self.nodes[0].getblockchaininfo()
            height = bi["blocks"]
            blockhash = bi["bestblockhash"]
            winners_payee = self.nodes[0].masternode("winners")[str(height)]
            payments = self.nodes[0].masternode("payments", blockhash)
            assert_equal(len(payments), 1)
            payments_block = payments[0]
            payments_block_payees = payments_block["masternodes"][0]["payees"]

            payments_payee = ""
            for i in range(0, len(payments_block_payees)):
                if i == 0:
                    assert_equal(payments_block_payees[i]['script'], '6a')
                    continue

                payments_payee += payments_block_payees[i]["address"]
                if i < len(payments_block_payees) - 1:
                    payments_payee += ", "
            assert_equal(payments_block["height"], height)
            assert_equal(payments_block["blockhash"], blockhash)
            assert_equal(winners_payee, payments_payee)
            num_payees = len(payments_block_payees) - 1
            if num_payees == 1:
                checked_0_operator_reward = True
            if num_payees > 1:
                checked_non_0_operator_reward = True

        self.log.info("test various `payments` RPC options")
        assert_equal(self.nodes[0].masternode("payments", blockhash, None), payments)
        payments1 = self.nodes[0].masternode("payments", blockhash, -1)
        assert_equal(payments, payments1)
        payments2_1 = self.nodes[0].masternode("payments", blockhash, 2)
        # using chaintip as a start block should return 1 block only
        assert_equal(len(payments2_1), 1)
        assert_equal(payments[0], payments2_1[0])
        payments2_2 = self.nodes[0].masternode("payments", blockhash, -2)
        # using chaintip as a start block should return 2 blocks now, with the tip being the last one
        assert_equal(len(payments2_2), 2)
        assert_equal(payments[0], payments2_2[-1])
        # the genesis block has no previous block to pay masternodes from
        assert_equal(self.nodes[0].masternode("payments", self.nodes[0].getblockhash(0)), [])
        payments_to_genesis = self.nodes[0].masternode("payments", self.nodes[0].getblockhash(1), -2)
        assert_equal([p["height"] for p in payments_to_genesis], [1])
        assert_equal(self.nodes[0].masternode("payments", self.nodes[0].getblockhash(1), -9223372036854775808), payments_to_genesis)

        self.log.info("test that `masternode payments` results at chaintip match `getblocktemplate` results for that block")
        gbt_masternode = self.nodes[0].getblocktemplate()["masternode"]
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        payments_masternode = self.nodes[0].masternode("payments")[0]["masternodes"][0]
        for i in range(0, len(gbt_masternode)):
            assert_equal(gbt_masternode[i]["payee"], payments_masternode["payees"][i]["address"])
            assert_equal(gbt_masternode[i]["script"], payments_masternode["payees"][i]["script"])
            assert_equal(gbt_masternode[i]["amount"], payments_masternode["payees"][i]["amount"])

        self.log.info("test that `masternode payments` results and `protx info` results match")
        # we expect some masternodes to have 0 operator reward and some to have non-0 operator reward
        checked_0_operator_reward = False
        checked_non_0_operator_reward = False
        while not checked_0_operator_reward or not checked_non_0_operator_reward:
            payments_masternode = self.nodes[0].masternode("payments")[0]["masternodes"][0]
            protx_info = self.nodes[0].protx("info", payments_masternode["proTxHash"])
            payout_address = protx_info["state"]["payouts"][0]["address"]
            if len(payments_masternode["payees"]) == 2:
                assert_equal(payout_address, payments_masternode["payees"][1]["address"])
                checked_0_operator_reward = True
            else:
                assert_equal(len(payments_masternode["payees"]), 3)
                option1 = payout_address == payments_masternode["payees"][1]["address"] and \
                    protx_info["state"]["operatorPayoutAddress"] == payments_masternode["payees"][2]["address"]
                option2 = payout_address == payments_masternode["payees"][2]["address"] and \
                    protx_info["state"]["operatorPayoutAddress"] == payments_masternode["payees"][1]["address"]
                assert option1 or option2
                checked_non_0_operator_reward = True
            self.generate(self.nodes[0], 1, sync_fun=self.no_op)

        self.log.info("test that all `masternodelist` modes and their filters agree with the json entries")
        node = self.nodes[0]
        mn_list = node.masternodelist()
        assert_equal(len(mn_list), self.mn_count)
        for mode in ("payee", "status", "lastpaidtime", "lastpaidblock", "owneraddress", "votingaddress", "pubKeyOperator"):
            assert_equal(node.masternodelist(mode), {k: mn[mode.lower()] for k, mn in mn_list.items()})
        for outpoint, mn in mn_list.items():
            address = mn["addresses"]["core_p2p"][0]
            fields = {
                "addr": [address],
                "info": [mn["status"], str(mn["pospenaltyscore"]), mn["payee"], address],
                "full": [mn["status"], str(mn["pospenaltyscore"]), mn["payee"], str(mn["lastpaidtime"]), str(mn["lastpaidblock"]), address],
            }
            for mode, expected in fields.items():
                assert_equal(node.masternodelist(mode, outpoint)[outpoint].split(), expected)
                assert outpoint in node.masternodelist(mode, address)
            for key in ("proTxHash", "payee", "status", "lastpaidtime", "owneraddress", "votingaddress", "collateraladdress", "pubkeyoperator"):
                assert_equal(node.masternodelist("json", str(mn[key]))[outpoint], mn)
            assert_equal(node.masternodelist("json", outpoint), {outpoint: mn})

        self.log.info("test that `masternode outputs` show correct list")
        addr1 = self.nodes[0].getnewaddress()
        addr2 = self.nodes[0].getnewaddress()
        self.nodes[0].sendmany('', {addr1: 1000, addr2: 1000})
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        # we have 3 masternodes that are running already and 2 new outputs we just created
        assert_equal(len(self.nodes[0].masternode("outputs")), 5)

        self.log.info("test that masternode list RPCs refuse a block that is not connected")
        node = self.nodes[0]
        block = self.generateblock(node, output=addr1, transactions=[], submit=False)
        node.submitheader(block["hex"][:160])
        assert_raises_rpc_error(-8, "Block is not in main chain", node.protx, "info", self.mninfo[0].proTxHash, block["hash"])
        assert_raises_rpc_error(-8, "Block is not in main chain", node.protx, "listdiff", 1, block["hash"])
        assert_raises_rpc_error(-8, "Block is not in main chain", node.masternode, "payments", block["hash"])
        # a list cached for the header alone would make the next block fail with bad-cbtx-mnmerkleroot
        assert_equal(node.submitblock(block["hex"]), None)
        tip = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert_equal(node.getbestblockhash(), tip)

        spend_blockhash = self.nodes[0].getrawtransaction(self.mninfo[0].proTxHash, True)["blockhash"]

        self.log.info("test getspecialtxes skip/count bounds")
        special_txs = self.nodes[0].getspecialtxes(spend_blockhash, -1, 2147483647)
        assert len(special_txs) > 1
        assert_equal(self.nodes[0].getspecialtxes(spend_blockhash, -1, 2147483647, 1), special_txs[1:])

        self.log.info("test payments without txindex and with missing undo data")
        expected_payments = self.nodes[0].masternode("payments", spend_blockhash)
        self.restart_node(0, extra_args=self.nodes[0].extra_args + ["-txindex=0"])
        assert_equal(self.nodes[0].masternode("payments", spend_blockhash), expected_payments)
        rev_path = self.nodes[0].blocks_path / "rev00000.dat"
        rev_bak = self.nodes[0].blocks_path / "rev00000.dat.bak"
        rev_path.rename(rev_bak)
        try:
            assert_raises_rpc_error(-1, "Can't read undo data from disk",
                                    self.nodes[0].masternode, "payments", spend_blockhash)
        finally:
            rev_bak.rename(rev_path)
        assert_equal(self.nodes[0].masternode("payments", spend_blockhash), expected_payments)

        self.log.info("test that `masternode connect` opens a masternode connection rather than a probe")
        mn_a, mn_b = self.mninfo[0], self.mninfo[1]
        node_a, node_b = mn_a.get_node(self), mn_b.get_node(self)
        self.wait_until(lambda: all(n.masternode("status")["state"] == "READY" for n in (node_a, node_b)))

        def mn_peers(node):
            return [p for p in node.getpeerinfo() if p["masternode"]]

        def mn_link():
            """Direction of the only masternode connection between A and B, once both ends have verified it"""
            peers_a, peers_b = mn_peers(node_a), mn_peers(node_b)
            if len(peers_a) != 1 or len(peers_b) != 1:
                return None
            peer_a, peer_b = peers_a[0], peers_b[0]
            if peer_a.get("verified_proregtx_hash") != mn_b.proTxHash or peer_b.get("verified_proregtx_hash") != mn_a.proTxHash:
                return None
            if peer_a["inbound"] == peer_b["inbound"]:
                return None
            return "B->A" if peer_a["inbound"] else "A->B"

        assert_equal(mn_peers(node_a), [])
        assert_equal(mn_peers(node_b), [])
        assert_equal(node_a.masternode("connect", f"127.0.0.1:{mn_b.nodePort}"), "successfully connected")
        # A probe sends no MNAUTH and is dropped as soon as the peer's arrives, so neither side would verify it
        self.wait_until(lambda: mn_link() == "A->B")

        self.log.info("test that a second masternode connection between the same pair converges to one")
        # Which side logs the duplicate depends on the deterministic outbound order of the two masternodes;
        # only one of them is sure to see both connections verified
        dup_logs = [(node, node.debug_log_size(mode="rb"), f"Masternode {peer_protx} has already verified as peer".encode())
                    for node, peer_protx in ((node_a, mn_b.proTxHash), (node_b, mn_a.proTxHash))]

        def resolved_duplicate():
            for node, size, msg in dup_logs:
                with open(node.debug_log_path, "rb") as dl:
                    dl.seek(size)
                    if msg in dl.read():
                        return True
            return False

        assert_equal(node_b.masternode("connect", f"127.0.0.1:{mn_a.nodePort}"), "successfully connected")
        self.wait_until(resolved_duplicate)
        self.wait_until(lambda: mn_link() is not None)

if __name__ == '__main__':
    RPCMasternodeTest().main()
