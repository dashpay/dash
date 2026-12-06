#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The tripwire and the retirement of ECDSA-only spending.

The chain replaces the tripwire key with one the test holds, to rehearse a
break of secp256k1. Spending an output of that key in a block starts the
grace period on the chain that holds the block and on no other. When the
grace period ends, spends that rest on ECDSA alone leave the mempool and are
invalid in blocks, while post-quantum and hybrid spends go on. Nodes that
restart, reindex or sync from nothing reach the same state.
"""

from decimal import Decimal

from test_framework.descriptors import descsum_create
from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pk_script, key_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

WINDOW = 10
GRACE = 12
# A key of no wallet's mnemonic, for a wallet that holds none
XPRV = "tprv8ZgxMBicQKsPdSNWUhDiwTScDr6JfkZuLshTRwzvZGnMSnGikV6jxpmdDkC3YRc4T3GD6Nvg9uv6hQg73RVv1EiTXDZwxVbsLugVHU8B1aq"
RETIRED = "mandatory-script-verify-flag-failed (Spend relies on ECDSA alone after ECDSA was retired)"
SHRINCS_STATELESS_SIG = 5777


class PQRetirementTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 5
        self.tripwire_key = ECKey()
        self.tripwire_key.generate()
        self.pq_args = [
            f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
            f"-pqretirementgrace={GRACE}",
            f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
            # the tripwire's bounties are P2PK outputs, which sendrawtransaction submits only with this
            "-allowcreatepubkeyoutputs",
        ]
        self.extra_args = [self.pq_args] * 5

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

    def fund_script(self, node, script, amount):
        """An output of the script, built by hand from a coin of the wallet: a wallet may refuse to make
        some scripts itself (P2PK, by -allowcreatepubkeyoutputs where that option exists)."""
        coin = next(u for u in node.listunspent() if u["scriptPubKey"].startswith("76a914") and u["amount"] > amount + 1)
        change_script = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]))]
        tx.vout = [CTxOut(int(amount * COIN), script), CTxOut(int((coin["amount"] - amount) * COIN) - 10000, change_script)]
        signed = node.signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"]
        return node.sendrawtransaction(signed["hex"]), 0

    def claim(self, txid, vout, amount, script, dest_script, *, p2pk):
        """Spend an output of the tripwire key, as someone who can forge its signatures would."""
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), vout))]
        tx.vout = [CTxOut(int(amount * COIN) - 10000, dest_script)]
        sighash, err = LegacySignatureHash(script, tx, 0, SIGHASH_ALL)
        assert err is None
        sig = self.tripwire_key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])
        tx.vin[0].scriptSig = CScript([sig]) if p2pk else CScript([sig, self.tripwire_key.get_pubkey().get_bytes()])
        return tx.serialize().hex()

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
            assert_equal(n.getdeploymentinfo()["pq_retirement"], self.nodes[0].getdeploymentinfo()["pq_retirement"])

    def run_test(self):
        node, legacy_node, third, fresh, rival = self.nodes
        joined = self.nodes[:4]
        key = self.tripwire_key
        p2pk = key_to_p2pk_script(key.get_pubkey().get_bytes())
        p2pkh = key_to_p2pkh_script(key.get_pubkey().get_bytes())
        info = node.getpqinfo()
        assert_equal(info["tripwire"]["test_key"], True)
        assert_equal(info["tripwire"]["pubkey"], key.get_pubkey().get_bytes().hex())
        assert_equal(info["tripwire"]["p2pk_script"], p2pk.hex())
        assert_equal(info["tripwire"]["p2pkh_script"], p2pkh.hex())
        assert_equal(node.validateaddress(info["tripwire"]["address"])["scriptPubKey"], p2pkh.hex())
        sink = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])

        self.log.info("Spending the tripwire key before activation proves nothing to the chain")
        bounties = [self.fund_script(node, p2pk, 1), self.fund_script(node, p2pkh, 2), self.fund_script(node, p2pk, 3)]
        self.mine()
        node.sendrawtransaction(self.claim(*bounties[0], 1, p2pk, sink, p2pk=True))
        self.mine()
        while not node.getpqinfo()["active"]:
            self.mine()
        info = node.getpqinfo()
        assert "tripwire_height" not in info and "retirement_height" not in info
        assert_equal(info["ecdsa_retired"], False)

        self.log.info("Prepare coins of every kind")
        types = ("shrincs", "slhdsa", "hybrid", "fallback", "mldsa")
        addresses = {t: node.pqgetnewaddress("", t) for t in types}
        utxos = {t: [self.fund(node, addresses[t], 5) for _ in range(3)] for t in types}
        assert_equal(len(node.getaddressinfo(addresses["fallback"])["leaves"]), 2)
        legacy_address = legacy_node.getnewaddress()
        legacy_utxos = [self.fund(node, legacy_address, 5) for _ in range(6)]
        self.mine()

        self.log.info("A block that spends an output of the tripwire key starts the grace period")
        # No height was set from which masternodes may be paid at post-quantum addresses
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        proof = self.claim(*bounties[1], 2, p2pkh, sink, p2pk=False)
        proof_txid = node.sendrawtransaction(proof)
        self.sync_mempools(self.net())
        tripwire_block = self.mine()[0]
        tripwire_height = node.getblockcount()
        info = node.getpqinfo()
        assert_equal(info["tripwire_height"], tripwire_height)
        assert_equal(info["retirement_height"], tripwire_height + GRACE)
        assert_equal(info["ecdsa_retired"], False)
        # From here they may, so that owners can move their payouts during the grace period
        # (feature_pq_instantsend.py has a masternode do it)
        assert_equal(info["masternode_payouts"], True)
        self.assert_same_state(self.net())
        # The state before the proof can still be asked for
        assert "tripwire_height" not in node.getpqinfo(node.getblockhash(tripwire_height - 1))

        self.log.info("The proof counts only on the chain that holds it")
        for n in self.net():
            n.invalidateblock(tripwire_block)
        assert "tripwire_height" not in node.getpqinfo()
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        assert proof_txid in node.getrawmempool()
        self.mine_empty()
        assert "tripwire_height" not in node.getpqinfo()
        self.mine()
        tripwire_height = node.getblockcount()
        assert proof_txid not in node.getrawmempool()

        self.log.info("A chain that does not let a retirement open post-quantum payouts keeps them shut")
        # As the main network and the test network are built: there a payout that Dash Platform
        # cannot read must not appear because someone spent the tripwire
        shut = self.nodes[2]
        with shut.assert_debug_log(expected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(2, self.pq_args + ["-pqmnpayoutswithretirement=0"])
            self.wait_until(lambda: shut.getbestblockhash() == node.getbestblockhash())
        info = shut.getpqinfo()
        assert_equal(info["tripwire_height"], tripwire_height)
        assert_equal(info["instantsend_cutoff"], True)
        assert_equal(info["masternode_payouts"], False)
        self.restart_node(2, self.pq_args)
        self.connect_nodes(1, 2)
        self.wait_until(lambda: shut.getbestblockhash() == node.getbestblockhash())
        assert_equal(shut.getpqinfo()["masternode_payouts"], True)
        assert_equal(node.getpqinfo()["tripwire_height"], tripwire_height)
        retirement_height = tripwire_height + GRACE
        assert_equal(node.getpqinfo()["retirement_height"], retirement_height)
        self.assert_same_state(self.net())

        self.log.info("A later proof does not move the retirement")
        node.sendrawtransaction(self.claim(*bounties[2], 3, p2pk, sink, p2pk=True))
        self.mine()
        assert_equal(node.getpqinfo()["tripwire_height"], tripwire_height)
        assert_equal(node.getpqinfo()["retirement_height"], retirement_height)

        self.log.info("The state survives a restart")
        self.restart_node(0, self.pq_args)
        self.connect_nodes(0, 1)
        assert_equal(node.getpqinfo()["tripwire_height"], tripwire_height)
        self.assert_same_state(self.net())

        self.log.info("During the grace period ECDSA still works, and the wallet stops making ECDSA change")
        wallet_info = node.pqgetwalletinfo()
        assert_equal(wallet_info["retirement_scheduled"], True)
        assert_equal(wallet_info["ecdsa_retired"], False)
        txid = node.sendtoaddress(legacy_address, 1)
        tx = node.gettransaction(txid, True, True)["decoded"]
        change = next(o for o in tx["vout"] if o["scriptPubKey"]["address"] != legacy_address)
        assert_equal(change["scriptPubKey"]["type"], "pqmerkleroot")
        # A wallet that holds no mnemonic can make no post-quantum address: it says so, and its
        # change stays where it can be made
        node.createwallet(wallet_name="no_mnemonic", blank=True)
        bare = node.get_wallet_rpc("no_mnemonic")
        imported = bare.importdescriptors([{"desc": descsum_create(f"pkh({XPRV}/{internal}/*)"), "timestamp": "now", "active": True, "internal": internal == 1}
                                           for internal in (0, 1)])
        assert all(result["success"] for result in imported)
        bare_info = bare.pqgetwalletinfo()
        assert_equal(bare_info["supported"], False)
        assert_equal(bare_info["key_scheme_makes_addresses"], False)
        assert_equal(bare_info["change_is_post_quantum"], False)
        assert any("mnemonic" in warning for warning in bare_info["warnings"])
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
        self.sync_mempools(self.net())
        legacy_spend = self.spend(legacy_node, *legacy_utxos.pop(), Decimal(5), legacy_address)
        legacy_node.sendrawtransaction(legacy_spend)
        self.sync_mempools(self.net())
        self.mine()

        self.log.info("At the end of the grace period ECDSA-only spends leave the mempool")
        while node.getblockcount() < retirement_height - 2:
            self.mine()
        assert_equal(node.getpqinfo()["ecdsa_retired"], False)
        last_legacy = self.spend(legacy_node, *legacy_utxos.pop(), Decimal(5), legacy_address)
        last_legacy_txid = legacy_node.sendrawtransaction(last_legacy)
        # and a payment of that kind to the wallet of another node
        owed_address = third.getnewaddress()
        owed_amount = Decimal(5) - Decimal("0.001")
        owed_txid = legacy_node.sendrawtransaction(self.spend(legacy_node, *legacy_utxos.pop(), Decimal(5), owed_address))
        # and one as a wallet makes them on a network that is in step: not to be in a block
        # below the height it was made at
        timed_address = third.getnewaddress()
        timed_txid = legacy_node.sendrawtransaction(self.spend(legacy_node, *legacy_utxos.pop(), Decimal(5), timed_address, locktime=node.getblockcount()))
        pq_spend_txid = node.sendrawtransaction(self.spend(node, *utxos["shrincs"].pop(), Decimal(5), addresses["slhdsa"]))
        hybrid_spend_txid = node.sendrawtransaction(self.spend(node, *utxos["hybrid"].pop(), Decimal(5), addresses["slhdsa"]))
        self.sync_mempools(self.net())
        self.mine_empty()
        assert_equal(node.getblockcount(), retirement_height - 1)
        for n in self.net():
            assert_equal(n.getpqinfo()["ecdsa_retired"], True)
            mempool = n.getrawmempool()
            assert last_legacy_txid not in mempool
            assert pq_spend_txid in mempool
            assert hybrid_spend_txid in mempool
        assert_equal(node.getdeploymentinfo()["pq_retirement"]["ecdsa_retired"], True)

        def owed_put_aside(txid=owed_txid):
            """Whether the wallet of who paid and the wallet of who is paid have put the payment aside."""
            return [wallet.gettransaction(txid)["details"][0]["abandoned"] for wallet in (legacy_node, third)]
        self.wait_until(lambda: owed_put_aside() == [True, True])
        self.wait_until(lambda: owed_put_aside(timed_txid) == [True, True])
        assert_equal(third.getreceivedbyaddress(owed_address, 0), 0)

        self.log.info("ECDSA-only spends are refused by the mempool and in blocks")
        assert_equal(node.testmempoolaccept([last_legacy])[0]["reject-reason"], RETIRED)
        assert_raises_rpc_error(-26, RETIRED, legacy_node.sendrawtransaction, last_legacy)
        self.assert_block_rejected(node, last_legacy)
        # The wallet no longer offers the coins it could not spend, and lists them as such
        assert_raises_rpc_error(-6, "Insufficient funds", legacy_node.sendtoaddress, addresses["shrincs"], 1)
        frozen = legacy_node.listunspent()
        assert len(frozen) > 0
        assert all(not utxo["spendable"] for utxo in frozen)
        assert all(utxo["spendable"] == (utxo["scriptPubKey"].startswith("5220")) for utxo in node.listunspent())
        assert_equal(node.pqgetwalletinfo()["ecdsa_retired"], True)

        self.log.info("Post-quantum and hybrid spends go on, and blocks are found")
        self.mine()
        assert_equal(node.getblockcount(), retirement_height)
        assert_equal(node.getrawmempool(), [])
        for t in types:
            tx_hex = self.spend(node, *utxos[t].pop(), Decimal(5), addresses["shrincs"])
            assert_equal(node.testmempoolaccept([tx_hex])[0]["allowed"], True)
            node.sendrawtransaction(tx_hex)
        # The wallet pays from its post-quantum coins alone, to any kind of address
        txid = node.sendtoaddress(legacy_address, 2)
        tx = node.gettransaction(txid, True, True)["decoded"]
        for vin in tx["vin"]:
            prev = node.getrawtransaction(vin["txid"], True)["vout"][vin["vout"]]
            assert_equal(prev["scriptPubKey"]["type"], "pqmerkleroot")
        self.sync_mempools(self.net())
        # A miner can be paid to a post-quantum address
        self.generatetoaddress(node, 1, addresses["shrincs"], sync_fun=lambda: self.sync_all(self.net()))
        assert_equal(node.getrawmempool(), [])
        coinbase = node.getblock(node.getbestblockhash(), 2)["tx"][0]
        assert_equal(coinbase["vout"][0]["scriptPubKey"]["type"], "pqmerkleroot")
        self.assert_same_state(self.net())

        self.log.info("A reorganisation to before the retirement brings ECDSA back until the chain returns")
        tip = node.getbestblockhash()
        self.disconnect_nodes(0, 1)
        boundary = node.getblockhash(retirement_height - 1)
        node.invalidateblock(boundary)
        assert_equal(node.getpqinfo()["ecdsa_retired"], False)
        assert_equal(node.testmempoolaccept([last_legacy])[0]["allowed"], True)
        node.sendrawtransaction(last_legacy)
        node.reconsiderblock(boundary)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        assert last_legacy_txid not in node.getrawmempool()
        self.connect_nodes(0, 1)

        self.log.info("What wallets put aside for the retirement is a payment again when a reorganisation undoes the retirement")
        assert_equal(owed_put_aside(), [True, True])

        def owed_in_every_mempool():
            # Who paid and who is paid send it to their own nodes; the third node has it from a peer
            self.bump_mocktime(1)
            return all(owed_txid in n.getrawmempool() for n in self.net())
        for n in self.net():
            n.invalidateblock(boundary)
            assert_equal(n.getpqinfo()["ecdsa_retired"], False)
        # Both wallets take it up and send it to their nodes
        self.wait_until(owed_in_every_mempool)
        self.wait_until(lambda: owed_put_aside() == [False, False])
        assert_equal(third.getreceivedbyaddress(owed_address, 0), owed_amount)
        assert_equal(third.getreceivedbyaddress(owed_address, 1), 0)
        self.wait_until(lambda: all(timed_txid in n.getrawmempool() for n in self.net()))
        # When the chain retires ECDSA anew, it is put aside anew
        for n in self.net():
            n.reconsiderblock(boundary)
        self.sync_blocks(self.net())
        assert_equal(node.getbestblockhash(), tip)
        self.wait_until(lambda: owed_put_aside() == [True, True])
        assert_equal(third.getreceivedbyaddress(owed_address, 0), 0)
        assert all(owed_txid not in n.getrawmempool() for n in self.net())
        # On a chain without the proof it is a payment like any other, and a block takes it
        proof_block = node.getblockhash(tripwire_height)
        spendable_before = legacy_node.getbalances()["mine"]["trusted"]
        for n in self.net():
            n.invalidateblock(proof_block)
            assert "tripwire_height" not in n.getpqinfo()
        # Both wallets take it up and send it to their own nodes. (A node does not announce a
        # transaction a second time to a peer that has heard of it, as the miner's node has,
        # so that node is given it here.)
        self.wait_until(lambda: all(owed_txid in n.getrawmempool() for n in (legacy_node, third)))
        if owed_txid not in node.getrawmempool():
            node.sendrawtransaction(legacy_node.gettransaction(owed_txid)["hex"])
        self.wait_until(owed_in_every_mempool)
        # The payment that is not to be in a block this far down is a payment again in both
        # wallets, and no mempool takes it yet: the wallets keep on record why they had put it aside
        self.wait_until(lambda: owed_put_aside(timed_txid) == [False, False])
        for n in self.net():
            assert_equal(n.testmempoolaccept([legacy_node.gettransaction(timed_txid)["hex"]])[0]["reject-reason"], "non-final")
            assert timed_txid not in n.getrawmempool()
        # (the reason stays until a block has the payment: a mempool can take one while the
        # blocks are still being disconnected, and drop it again at the next)
        for wallet in (legacy_node, third):
            assert_equal(wallet.gettransaction(timed_txid).get("was_abandoned_for"), "ecdsa-retirement")
            assert_equal(wallet.gettransaction(owed_txid).get("was_abandoned_for"), "ecdsa-retirement")
        self.generateblock(node, node.getnewaddress(), [owed_txid], sync_fun=lambda: self.sync_blocks(self.net()))
        assert "tripwire_height" not in node.getpqinfo()
        self.wait_until(lambda: [wallet.gettransaction(owed_txid)["confirmations"] for wallet in (legacy_node, third)] == [1, 1])
        assert_equal(owed_put_aside(), [False, False])
        self.wait_until(lambda: all("was_abandoned_for" not in wallet.gettransaction(owed_txid) for wallet in (legacy_node, third)))
        assert_equal(third.getreceivedbyaddress(owed_address, 1), owed_amount)
        # The chain with the proof has more work, and has the retirement
        for n in self.net():
            n.reconsiderblock(proof_block)
        self.sync_blocks(self.net())
        assert_equal(node.getbestblockhash(), tip)
        self.wait_until(lambda: all(n.getrawmempool() == [] for n in self.net()))
        for n in self.net():
            n.syncwithvalidationinterfacequeue()
        # With ECDSA retired again, the payment that was in no mempool is put aside again like
        # the one that was: what it spent is the payer's to spend
        self.wait_until(lambda: owed_put_aside(timed_txid) == [True, True])
        # and so is the one that a block of the chain that was left had taken
        self.wait_until(lambda: owed_put_aside() == [True, True])
        for wallet in (legacy_node, third):
            entry = wallet.gettransaction(timed_txid)
            assert_equal((entry.get("abandoned_for"), entry.get("was_abandoned_for")), ("ecdsa-retirement", None))
        assert_equal(legacy_node.getbalances()["mine"]["trusted"], spendable_before)
        assert_equal(third.getreceivedbyaddress(timed_address, 0), 0)
        assert_equal(third.getreceivedbyaddress(owed_address, 0), 0)
        assert_equal(third.gettransaction(owed_txid)["confirmations"], 0)
        self.assert_same_state(self.net())

        self.log.info("A payment in the last block before the retirement, on a branch that is given up, is put aside as well")
        # At that block ECDSA counts as retired already, for the block that follows: the wallets
        # see ECDSA retired before the reorganisation and after it, and no change between
        for n in self.net():
            n.invalidateblock(boundary)
            assert_equal(n.getpqinfo()["ecdsa_retired"], False)
        self.wait_until(lambda: owed_put_aside() == [False, False])
        given_up = self.generateblock(node, node.getnewaddress(), [legacy_node.gettransaction(owed_txid)["hex"]], sync_fun=lambda: self.sync_blocks(self.net()))["hash"]
        assert_equal((node.getblockcount(), node.getpqinfo()["ecdsa_retired"]), (retirement_height - 1, True))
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
            assert_equal((entry["confirmations"], entry.get("abandoned_for")), (0, "ecdsa-retirement"))
        assert_equal(legacy_node.getbalances()["mine"]["trusted"], spendable_before)
        assert_equal(third.getreceivedbyaddress(owed_address, 0), 0)
        self.assert_same_state(self.net())

        self.log.info("A wallet that does not broadcast asks its node too, when the retirement comes")
        self.restart_node(1, self.pq_args + ["-walletbroadcast=0"])
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.sync_blocks(self.net())
        for n in self.net():
            # (and the block of the branch that was given up above, which is as high)
            n.invalidateblock(boundary)
            n.invalidateblock(given_up)
        assert_equal(legacy_node.getpqinfo()["ecdsa_retired"], False)
        # A payment that only the wallet has: its node is not sent it
        quiet_txid = legacy_node.sendtoaddress(third.getnewaddress(), 1)
        assert quiet_txid not in legacy_node.getrawmempool()
        assert "abandoned_for" not in legacy_node.gettransaction(quiet_txid)
        for n in self.net():
            n.reconsiderblock(boundary)
        self.sync_blocks(self.net())
        assert_equal(node.getbestblockhash(), tip)
        self.wait_until(lambda: legacy_node.gettransaction(quiet_txid).get("abandoned_for") == "ecdsa-retirement")
        # (and what it had put aside before, and took up again when the retirement was undone)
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
        assert_equal(fresh.getpqinfo()["tripwire_height"], tripwire_height)
        assert_equal(fresh.testmempoolaccept([last_legacy])[0]["reject-reason"], RETIRED)
        # The chain goes on with every node on it
        self.generatetoaddress(third, 2, addresses["shrincs"], sync_fun=lambda: self.sync_all(joined))
        self.assert_same_state(joined)

        self.log.info("A mark of a proof belongs to the tripwire key and the schedule it was made under")
        other_key = ECKey()
        other_key.generate()
        other_args = self.pq_args[:2] + [f"-pqtesttripwirekey={other_key.get_pubkey().get_bytes().hex()}"]
        height = node.getblockcount()
        # Under another key the node connects every block since the activation again when it
        # starts: this chain holds no proof for that key
        with third.assert_debug_log(expected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(2, other_args)
        self.wait_until(lambda: third.getblockcount() == height)
        other_info = third.getpqinfo()
        assert_equal(other_info["hash"], node.getbestblockhash())
        assert_equal(other_info["tripwire"]["pubkey"], other_key.get_pubkey().get_bytes().hex())
        assert "tripwire_height" not in other_info
        assert_equal(other_info["ecdsa_retired"], False)
        # Which is what a node says that never knew another key, and what it says the next time
        with third.assert_debug_log(expected_msgs=[], unexpected_msgs=["DisconnectPQUntrackedBlocks: the "]):
            self.restart_node(2, other_args)
        assert_equal(third.getblockcount(), height)
        assert "tripwire_height" not in third.getpqinfo()
        # And back: the proof is found again, and the blocks after the retirement are judged by
        # it again, with or without building the whole chain state again
        self.restart_node(2, self.pq_args)
        self.wait_until(lambda: third.getblockcount() == height)
        assert_equal(third.getpqinfo()["tripwire_height"], tripwire_height)
        assert_equal(third.getpqinfo()["ecdsa_retired"], True)
        self.restart_node(2, other_args)
        self.wait_until(lambda: third.getblockcount() == height)
        assert "tripwire_height" not in third.getpqinfo()
        self.restart_node(2, self.pq_args + ["-reindex-chainstate"])
        self.wait_until(lambda: third.getblockcount() == height)
        assert_equal(third.getpqinfo()["tripwire_height"], tripwire_height)
        self.connect_nodes(1, 2)
        self.sync_all(joined)
        self.assert_same_state(joined)

        self.log.info("A longer chain without the proof takes over, and the rules go back with it")
        # A post-quantum spend waits in the mempools, its parent in the block at the tip
        txid, vout = self.fund(node, addresses["shrincs"], 1)
        self.generatetoaddress(node, 1, addresses["shrincs"], sync_fun=lambda: self.sync_all(joined))
        node.sendrawtransaction(self.spend(node, txid, vout, Decimal(1), addresses["slhdsa"]))
        self.sync_mempools(joined)
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        self.generate(rival, node.getblockcount() - rival.getblockcount() + 5, sync_fun=self.no_op)
        rival_info = rival.getpqinfo()
        assert_equal(rival_info["active"], True)
        assert "tripwire_height" not in rival_info
        self.connect_nodes(4, 0)
        self.sync_blocks()
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), rival_info["hash"])
        self.assert_same_state(self.nodes)
        assert_equal(node.getpqinfo(), rival_info)
        assert_equal(node.getpqinfo()["ecdsa_retired"], False)
        # Whatever came back into the mempools is valid on this chain: blocks can be made from it
        for miner in (node, legacy_node, fresh):
            self.generate(miner, 1, sync_fun=self.sync_blocks)
        self.assert_same_state(self.nodes)


if __name__ == '__main__':
    PQRetirementTest().main()
