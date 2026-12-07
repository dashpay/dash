#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Wallets and nodes at the ECDSA freeze.

Miners activate ecdsa_freeze here (no masternode signs it in this version).
From the lock-in a wallet makes no output of more than 100 DASH whose spend
rests on ECDSA alone, change included, and sends its change to a post-quantum
address. From the activation such a coin is frozen: spends of it leave the
mempool and are invalid in blocks, a coin of 100 DASH is not, and post-quantum
and hybrid spends go on. What a wallet sent of that kind and no block took is
put aside, and taken up again if a reorganisation undoes the freeze. Nodes that
restart, reindex or sync from nothing reach the same state, a node started with
other parameters for the freeze connects its blocks again, and a longer chain
without the freeze takes it away.
"""

from decimal import Decimal

from test_framework.blocktools import TIME_GENESIS_BLOCK
from test_framework.descriptors import descsum_create
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

WINDOW = 10
FREEZE_START = TIME_GENESIS_BLOCK + 199 * 156 + 10_000_000
# A key of no wallet's mnemonic, for a wallet that holds none
XPRV = "tprv8ZgxMBicQKsPdSNWUhDiwTScDr6JfkZuLshTRwzvZGnMSnGikV6jxpmdDkC3YRc4T3GD6Nvg9uv6hQg73RVv1EiTXDZwxVbsLugVHU8B1aq"
FROZEN = "mandatory-script-verify-flag-failed (Spend of more than 100 DASH relies on ECDSA alone after the ECDSA freeze)"
LARGE = Decimal(150)
SHRINCS_STATELESS_SIG = 5777


def freeze_arg(start):
    return f"-vbparams=ecdsa_freeze:{start}:9999999999:0:{WINDOW}:8:8:5:0"


class EcdsaFreezeWalletTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 5
        self.pq_args = [
            f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
            freeze_arg(FREEZE_START),
        ]
        # The rival builds a chain on which the freeze never starts
        self.rival_args = [self.pq_args[0], "-vbparams=ecdsa_freeze:-2:0"]
        self.extra_args = [self.pq_args] * 4 + [self.rival_args]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # Node 3 stays apart until the end, to sync the finished chain from the others.
        # Node 4 stays apart to build a competing chain.
        self.setup_nodes()
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.sync_all(self.nodes[:3])

    def net(self):
        return self.nodes[:3]

    def mine(self, count=1, node=None):
        return self.generate(node or self.nodes[0], count, sync_fun=lambda: self.sync_all(self.net()))

    def mine_empty(self):
        """A block with no transactions from the mempool."""
        block = self.generateblock(self.nodes[0], self.nodes[0].getnewaddress(), [], sync_fun=lambda: self.sync_blocks(self.net()))
        return block["hash"]

    def fund(self, node, address, amount):
        txid = node.sendtoaddress(address, amount)
        tx = node.gettransaction(txid, True, True)["decoded"]
        vout = next(o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == address)
        return txid, vout

    def spend(self, node, txid, vout, amount, dest, locktime=0):
        raw = node.createrawtransaction([{"txid": txid, "vout": vout, "sequence": 0xfffffffe}], {dest: amount - Decimal("0.001")}, locktime)
        signed = node.signrawtransactionwithwallet(raw)
        assert signed["complete"], signed
        return signed["hex"]

    def assert_block_rejected(self, node, tx_hex):
        tip = node.getbestblockhash()
        assert_raises_rpc_error(-25, "block-validation-failed", self.generateblock, node, node.getnewaddress(), [tx_hex])
        assert_equal(node.getbestblockhash(), tip)

    def assert_same_state(self, nodes):
        expected = self.nodes[0].getpqinfo()
        for n in nodes:
            assert_equal(n.getpqinfo(), expected)

    def run_test(self):
        node, legacy_node, third, fresh, rival = self.nodes
        joined = self.nodes[:4]

        self.log.info("Post-quantum outputs activate; the freeze has not started")
        while not node.getpqinfo()["active"]:
            self.mine()
        assert_equal(node.getpqinfo()["ecdsa_freeze"], {"locked_in": False, "active": False, "threshold": Decimal("100.00000000")})
        assert_equal(node.getpqinfo()["masternode_payouts"], False)

        self.log.info("Prepare coins of every kind")
        types = ("shrincs", "slhdsa", "hybrid", "fallback")
        addresses = {t: node.pqgetnewaddress("", t) for t in types}
        utxos = {t: [self.fund(node, addresses[t], 5) for _ in range(3)] for t in types}
        large_hybrid = self.fund(node, addresses["hybrid"], LARGE)
        # (kept for the spends below: the wallet's own payments choose from its other coins)
        node.lockunspent(False, [{"txid": txid, "vout": vout} for txid, vout in [large_hybrid] + [c for t in types for c in utxos[t]]])
        legacy_address = legacy_node.getnewaddress()
        # Before the lock-in a wallet makes outputs of any amount to any address
        legacy_utxos = [self.fund(node, legacy_address, LARGE) for _ in range(6)]
        at_limit = self.fund(node, legacy_address, 100)
        self.mine()

        self.log.info("Miners lock the freeze in")
        self.bump_mocktime(FREEZE_START - self.mocktime, update_schedulers=False)
        while not node.getpqinfo()["ecdsa_freeze"]["locked_in"]:
            self.mine()
        # (locked in from the next block, the first of a window; active from the first of the next)
        activation_height = node.getblockcount() + 1 + WINDOW
        info = node.getpqinfo()
        assert_equal(info["ecdsa_freeze"]["active"], False)
        # Masternodes may be paid at post-quantum addresses from here, so that owners can move in time
        assert_equal(info["masternode_payouts"], True)
        self.assert_same_state(self.net())

        self.log.info("A chain that does not let the freeze open post-quantum payouts keeps them shut")
        shut = self.nodes[2]
        # (from the block after the lock-in, which no block of the chain is yet: none is connected again)
        with shut.assert_debug_log(expected_msgs=[], unexpected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(2, self.pq_args + ["-pqmnpayoutswithfreeze=0"])
            self.wait_until(lambda: shut.getbestblockhash() == node.getbestblockhash())
        assert_equal(shut.getpqinfo()["ecdsa_freeze"]["locked_in"], True)
        assert_equal(shut.getpqinfo()["masternode_payouts"], False)
        self.restart_node(2, self.pq_args)
        self.connect_nodes(1, 2)
        self.wait_until(lambda: shut.getbestblockhash() == node.getbestblockhash())
        self.assert_same_state(self.net())

        self.log.info("From the lock-in a wallet makes no output of more than 100 DASH that rests on ECDSA alone")
        wallet_info = node.pqgetwalletinfo()
        assert_equal((wallet_info["freeze_locked_in"], wallet_info["freeze_active"]), (True, False))
        assert_raises_rpc_error(None, "The ECDSA freeze is locked in", node.sendtoaddress, legacy_address, LARGE)
        assert_raises_rpc_error(None, "The ECDSA freeze is locked in", node.fundrawtransaction,
                                node.createrawtransaction([], {legacy_address: Decimal("100.00000001")}))
        # 100 DASH, and any amount to a post-quantum address
        node.sendtoaddress(legacy_address, 100)
        large_pq = node.sendtoaddress(addresses["shrincs"], LARGE)
        # nor by sendall, which builds its transaction apart
        large_vout = next(o["n"] for o in node.getrawtransaction(large_pq, True)["vout"] if o["value"] == LARGE)
        sweep = {"inputs": [{"txid": large_pq, "vout": large_vout}], "add_to_wallet": False}
        assert_raises_rpc_error(-4, "The ECDSA freeze is locked in", node.sendall, [legacy_address], options=sweep)
        assert_equal(node.sendall([addresses["shrincs"]], options=sweep)["complete"], True)
        # Change goes to a post-quantum address
        txid = node.sendtoaddress(legacy_address, 1)
        tx = node.gettransaction(txid, True, True)["decoded"]
        change = next(o for o in tx["vout"] if o["scriptPubKey"]["address"] != legacy_address)
        assert_equal(change["scriptPubKey"]["type"], "pqmerkleroot")
        # A wallet that holds no mnemonic can make no post-quantum address: it says so, its change
        # stays where it can be made, and it makes no change of more than 100 DASH there
        node.createwallet(wallet_name="no_mnemonic", blank=True)
        bare = node.get_wallet_rpc("no_mnemonic")
        imported = bare.importdescriptors([{"desc": descsum_create(f"pkh({XPRV}/{internal}/*)"), "timestamp": "now", "active": True, "internal": internal == 1}
                                           for internal in (0, 1)])
        assert all(result["success"] for result in imported)
        bare_info = bare.pqgetwalletinfo()
        assert_equal(bare_info["supported"], False)
        assert_equal(bare_info["change_is_post_quantum"], False)
        node.get_wallet_rpc(self.default_wallet_name).sendtoaddress(bare.getnewaddress(), 3)
        self.mine()
        bare_tx = bare.gettransaction(bare.sendtoaddress(legacy_address, 1), True, True)["decoded"]
        bare_change = next(o for o in bare_tx["vout"] if o["scriptPubKey"]["address"] != legacy_address)
        assert_equal(bare_change["scriptPubKey"]["type"], "pubkeyhash")
        bare.unloadwallet()
        # The two-leaf address is spent through its SHRINCS leaf from now on
        fallback_spend = self.spend(node, *utxos["fallback"].pop(), Decimal(5), addresses["shrincs"])
        elements = node.decoderawtransaction(fallback_spend)["vin"][0]["txinwitness"]
        assert_equal(len(elements[0]) // 2, SHRINCS_STATELESS_SIG + 1)
        node.sendrawtransaction(fallback_spend)
        # Until the activation a large coin that rests on ECDSA is spent as ever
        legacy_node.sendrawtransaction(self.spend(legacy_node, *legacy_utxos.pop(), LARGE, legacy_address))
        self.sync_mempools(self.net())
        self.mine()
        assert_greater_than(activation_height - 2, node.getblockcount())

        self.log.info("At the activation large spends that rest on ECDSA alone leave the mempool")
        while node.getblockcount() < activation_height - 2:
            self.mine()
        assert_equal(node.getpqinfo()["ecdsa_freeze"]["active"], False)
        last_legacy = self.spend(legacy_node, *legacy_utxos.pop(), LARGE, legacy_address)
        last_legacy_txid = legacy_node.sendrawtransaction(last_legacy)
        small_txid = legacy_node.sendrawtransaction(self.spend(legacy_node, *at_limit, Decimal(100), legacy_address))
        # and a payment of that kind to the wallet of another node
        owed_address = third.getnewaddress()
        owed_txid = legacy_node.sendrawtransaction(self.spend(legacy_node, *legacy_utxos.pop(), LARGE, owed_address))
        # and one as a wallet makes them on a network that is in step: not to be in a block
        # below the height it was made at
        timed_address = third.getnewaddress()
        timed_txid = legacy_node.sendrawtransaction(self.spend(legacy_node, *legacy_utxos.pop(), LARGE, timed_address, locktime=node.getblockcount()))
        pq_spend_txid = node.sendrawtransaction(self.spend(node, *utxos["shrincs"].pop(), Decimal(5), addresses["slhdsa"]))
        hybrid_spend_txid = node.sendrawtransaction(self.spend(node, *large_hybrid, LARGE, addresses["slhdsa"]))
        self.sync_mempools(self.net())
        self.mine_empty()
        assert_equal(node.getblockcount(), activation_height - 1)
        for n in self.net():
            assert_equal(n.getpqinfo()["ecdsa_freeze"]["active"], True)
            mempool = n.getrawmempool()
            assert last_legacy_txid not in mempool
            assert small_txid in mempool
            assert pq_spend_txid in mempool
            assert hybrid_spend_txid in mempool
        assert_equal(node.getdeploymentinfo()["deployments"]["ecdsa_freeze"]["active"], True)

        def owed_put_aside(txid=owed_txid):
            """Whether the wallet of who paid and the wallet of who is paid have put the payment aside."""
            return [wallet.gettransaction(txid)["details"][0]["abandoned"] for wallet in (legacy_node, third)]
        self.wait_until(lambda: owed_put_aside() == [True, True])
        self.wait_until(lambda: owed_put_aside(timed_txid) == [True, True])
        assert_equal(third.getreceivedbyaddress(owed_address, 0), 0)

        self.log.info("Such spends are refused by the mempool and in blocks")
        assert_equal(node.testmempoolaccept([last_legacy])[0]["reject-reason"], FROZEN)
        assert_raises_rpc_error(-26, FROZEN, legacy_node.sendrawtransaction, last_legacy)
        self.assert_block_rejected(node, last_legacy)
        # The wallet no longer offers the coins it could not spend, and lists them as such
        coins = legacy_node.listunspent()
        assert any(utxo["amount"] > 100 for utxo in coins)
        assert all(utxo["spendable"] == (utxo["amount"] <= 100) for utxo in coins)
        assert all(utxo["spendable"] == (utxo["amount"] <= 100 or utxo["scriptPubKey"].startswith("5220")) for utxo in node.listunspent())
        # nor takes one that is chosen by hand
        frozen_coin = next(utxo for utxo in coins if utxo["amount"] > 100)
        assert_raises_rpc_error(None, "is frozen", legacy_node.send, outputs={addresses["shrincs"]: 1},
                                options={"inputs": [{"txid": frozen_coin["txid"], "vout": frozen_coin["vout"]}], "add_to_wallet": False})
        assert_equal(node.pqgetwalletinfo()["freeze_active"], True)

        self.log.info("Post-quantum, hybrid and small spends go on, and blocks are found")
        self.mine()
        assert_equal(node.getblockcount(), activation_height)
        assert_equal(node.getrawmempool(), [])
        for t in types:
            tx_hex = self.spend(node, *utxos[t].pop(), Decimal(5), addresses["shrincs"])
            assert_equal(node.testmempoolaccept([tx_hex])[0]["allowed"], True)
            node.sendrawtransaction(tx_hex)
        # The wallet pays from coins that are not frozen
        txid = node.sendtoaddress(legacy_address, 2)
        tx = node.gettransaction(txid, True, True)["decoded"]
        for vin in tx["vin"]:
            prev = node.getrawtransaction(vin["txid"], True)["vout"][vin["vout"]]
            assert prev["scriptPubKey"]["type"] == "pqmerkleroot" or prev["value"] <= 100
        self.sync_mempools(self.net())
        self.generatetoaddress(node, 1, addresses["shrincs"], sync_fun=lambda: self.sync_all(self.net()))
        assert_equal(node.getrawmempool(), [])
        self.assert_same_state(self.net())

        self.log.info("A reorganisation to before the activation brings the coins back until the chain returns")
        tip = node.getbestblockhash()
        self.disconnect_nodes(0, 1)
        boundary = node.getblockhash(activation_height - 1)
        node.invalidateblock(boundary)
        assert_equal(node.getpqinfo()["ecdsa_freeze"]["active"], False)
        assert_equal(node.testmempoolaccept([last_legacy])[0]["allowed"], True)
        node.sendrawtransaction(last_legacy)
        node.reconsiderblock(boundary)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getpqinfo()["ecdsa_freeze"]["active"], True)
        assert last_legacy_txid not in node.getrawmempool()
        self.connect_nodes(0, 1)

        self.log.info("What wallets put aside for the freeze is a payment again when a reorganisation undoes it")
        assert_equal(owed_put_aside(), [True, True])

        def owed_in_every_mempool():
            # Who paid and who is paid send it to their own nodes; the third node has it from a peer
            self.bump_mocktime(1)
            return all(owed_txid in n.getrawmempool() for n in self.net())
        for n in self.net():
            n.invalidateblock(boundary)
            assert_equal(n.getpqinfo()["ecdsa_freeze"]["active"], False)
        self.wait_until(owed_in_every_mempool)
        self.wait_until(lambda: owed_put_aside() == [False, False])
        assert_equal(third.getreceivedbyaddress(owed_address, 0), LARGE - Decimal("0.001"))
        self.wait_until(lambda: all(timed_txid in n.getrawmempool() for n in self.net()))
        for wallet in (legacy_node, third):
            assert_equal(wallet.gettransaction(owed_txid).get("was_abandoned_for"), "ecdsa-freeze")
        # When the chain freezes the coins anew, it is put aside anew
        for n in self.net():
            n.reconsiderblock(boundary)
        self.sync_blocks(self.net())
        assert_equal(node.getbestblockhash(), tip)
        self.wait_until(lambda: owed_put_aside() == [True, True])
        assert_equal(third.getreceivedbyaddress(owed_address, 0), 0)
        assert all(owed_txid not in n.getrawmempool() for n in self.net())
        spendable_before = legacy_node.getbalances()["mine"]["trusted"]
        self.assert_same_state(self.net())

        self.log.info("A payment in the last block before the activation, on a branch that is given up, is put aside as well")
        # At that block the freeze counts as active already, for the block that follows: the
        # wallets see it active before the reorganisation and after it, and no change between
        for n in self.net():
            n.invalidateblock(boundary)
        self.wait_until(lambda: owed_put_aside() == [False, False])
        given_up = self.generateblock(node, node.getnewaddress(), [legacy_node.gettransaction(owed_txid)["hex"]], sync_fun=lambda: self.sync_blocks(self.net()))["hash"]
        assert_equal((node.getblockcount(), node.getpqinfo()["ecdsa_freeze"]["active"]), (activation_height - 1, True))
        self.wait_until(lambda: [wallet.gettransaction(owed_txid)["confirmations"] for wallet in (legacy_node, third)] == [1, 1])
        for n in self.net():
            n.reconsiderblock(boundary)
        self.sync_blocks(self.net())
        assert_equal(node.getbestblockhash(), tip)
        for n in self.net():
            n.syncwithvalidationinterfacequeue()
        assert all(owed_txid not in n.getrawmempool() for n in self.net())
        self.wait_until(lambda: owed_put_aside() == [True, True])
        self.wait_until(lambda: owed_put_aside(timed_txid) == [True, True])
        for wallet in (legacy_node, third):
            entry = wallet.gettransaction(owed_txid)
            assert_equal((entry["confirmations"], entry.get("abandoned_for")), (0, "ecdsa-freeze"))
        assert_equal(legacy_node.getbalances()["mine"]["trusted"], spendable_before)
        assert_equal(third.getreceivedbyaddress(owed_address, 0), 0)
        self.assert_same_state(self.net())

        self.log.info("A wallet that does not broadcast asks its node too, when the freeze comes")
        self.restart_node(1, self.pq_args + ["-walletbroadcast=0"])
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.sync_blocks(self.net())
        for n in self.net():
            # (and the block of the branch that was given up above, which is as high)
            n.invalidateblock(boundary)
            n.invalidateblock(given_up)
        assert_equal(legacy_node.getpqinfo()["ecdsa_freeze"]["active"], False)
        # A payment of a large coin that only the wallet has: its node is not sent it
        quiet_hex = self.spend(legacy_node, *legacy_utxos.pop(), LARGE, third.getnewaddress())
        quiet_txid = legacy_node.sendrawtransaction(quiet_hex)
        assert "abandoned_for" not in legacy_node.gettransaction(quiet_txid)
        for n in self.net():
            n.reconsiderblock(boundary)
        self.sync_blocks(self.net())
        assert_equal(node.getbestblockhash(), tip)
        self.wait_until(lambda: legacy_node.gettransaction(quiet_txid).get("abandoned_for") == "ecdsa-freeze")
        self.wait_until(lambda: owed_put_aside() == [True, True])
        self.restart_node(1, self.pq_args)
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.sync_blocks(self.net())
        self.assert_same_state(self.net())

        self.log.info("Nodes that restart, reindex or sync from nothing agree")
        self.restart_node(0, self.pq_args)
        self.restart_node(2, self.pq_args + ["-reindex"])
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.connect_nodes(3, 0)
        self.sync_blocks(joined)
        assert_equal(fresh.getbestblockhash(), tip)
        self.assert_same_state(joined)
        assert_equal(fresh.testmempoolaccept([last_legacy])[0]["reject-reason"], FROZEN)
        self.generatetoaddress(third, 2, addresses["shrincs"], sync_fun=lambda: self.sync_all(joined))
        self.assert_same_state(joined)

        self.log.info("A node started with other parameters for the freeze connects its blocks again under them")
        height = node.getblockcount()
        never = [self.pq_args[0], "-vbparams=ecdsa_freeze:-2:0"]
        with third.assert_debug_log(expected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(2, never)
        self.wait_until(lambda: third.getblockcount() == height)
        assert_equal(third.getpqinfo()["ecdsa_freeze"]["active"], False)
        assert_equal(third.testmempoolaccept([last_legacy])[0]["allowed"], True)
        # and the next start finds nothing left to do
        with third.assert_debug_log(expected_msgs=[], unexpected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(2, never)
        # And back, with or without building the whole chain state again
        self.restart_node(2, self.pq_args)
        self.wait_until(lambda: third.getblockcount() == height)
        assert_equal(third.getpqinfo()["ecdsa_freeze"]["active"], True)
        self.restart_node(2, never)
        self.wait_until(lambda: third.getblockcount() == height)
        self.restart_node(2, self.pq_args + ["-reindex-chainstate"])
        self.wait_until(lambda: third.getblockcount() == height)
        assert_equal(third.getpqinfo()["ecdsa_freeze"]["active"], True)

        self.log.info("A change of the parameters connects again only the blocks it judges otherwise: none, where it takes effect above the tip")
        with third.assert_debug_log(expected_msgs=[], unexpected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(2, self.pq_args + [f"-pqmnpayoutheight={height + 100}"])
        # (payouts at post-quantum addresses open with the lock-in of the freeze here; from a height after the activation of the outputs too)
        payout_height = third.getdeploymentinfo()["deployments"]["pqai2"]["height"] + 2
        reconnected = f"DisconnectPQUntrackedBlocks: the {height - payout_height + 1} blocks from height {payout_height} on"
        with third.assert_debug_log(expected_msgs=[reconnected]):
            self.restart_node(2, self.pq_args + [f"-pqmnpayoutheight={payout_height}"])
        self.wait_until(lambda: third.getblockcount() == height)
        with third.assert_debug_log(expected_msgs=[reconnected]):
            self.restart_node(2, self.pq_args)
        self.wait_until(lambda: third.getblockcount() == height)
        self.connect_nodes(1, 2)
        self.sync_all(joined)
        self.assert_same_state(joined)

        self.log.info("A longer chain without the freeze takes over, and the rules go back with it")
        txid, vout = self.fund(node, addresses["shrincs"], 1)
        self.generatetoaddress(node, 1, addresses["shrincs"], sync_fun=lambda: self.sync_all(joined))
        node.sendrawtransaction(self.spend(node, txid, vout, Decimal(1), addresses["slhdsa"]))
        self.sync_mempools(joined)
        self.generate(rival, node.getblockcount() - rival.getblockcount() + 5, sync_fun=self.no_op)
        rival_info = rival.getpqinfo()
        assert_equal(rival_info["active"], True)
        assert_equal(rival_info["ecdsa_freeze"]["locked_in"], False)
        self.connect_nodes(4, 0)
        self.sync_blocks()
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), rival_info["hash"])
        self.assert_same_state(self.nodes)
        assert_equal(node.getpqinfo()["ecdsa_freeze"]["active"], False)
        # Whatever came back into the mempools is valid on this chain: blocks can be made from it
        for miner in (node, legacy_node, fresh):
            self.generate(miner, 1, sync_fun=self.sync_blocks)
        self.assert_same_state(self.nodes)


if __name__ == '__main__':
    EcdsaFreezeWalletTest().main()
