#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Post-quantum outputs: activation, funding and spending with each scheme through the wallet.

Before activation an OP_2 <32 bytes> output is what it has always been: not
relayed, and spendable by anyone in a block. After activation it is a
post-quantum output that the wallet funds and spends with SHRINCS, with
SLH-DSA, with a hybrid of ECDSA and SHRINCS, and with a two-leaf script.
A wallet signs SHRINCS on its stateless path.
"""

from decimal import Decimal

from test_framework.address import program_to_witness
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, tx_from_hex, witness_commitment_script
from test_framework.script import OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

WINDOW = 10
PQ_ARGS = [
    f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
    "-acceptnonstdtxn=0",
]

SHRINCS_STATELESS_SIG = 5777
SLHDSA_SIG = 7856
MLDSA65_SIG = 3309
MLDSA65_PUBKEY = 1952


def witness_items(vin):
    """The items of the witness of a decoded input."""
    return [bytes.fromhex(item) for item in vin["txinwitness"]]


class PQOutputsTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 3
        # Node 2 accepts non-standard transactions, as test networks do
        self.extra_args = [PQ_ARGS, PQ_ARGS, PQ_ARGS[:1] + ["-acceptnonstdtxn=1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def spend_pq_utxo(self, node, txid, vout, amount, dest, *, fee=Decimal("0.001")):
        raw = node.createrawtransaction([{"txid": txid, "vout": vout}], {dest: amount - fee})
        signed = node.signrawtransactionwithwallet(raw)
        assert signed["complete"], signed
        return signed["hex"]

    def assert_block_rejected(self, node, tx_hex):
        # Script failures in a block are reported without their reason
        tip = node.getbestblockhash()
        assert_raises_rpc_error(-25, "block-validation-failed", self.generateblock, node, node.getnewaddress(), [tx_hex])
        assert_equal(node.getbestblockhash(), tip)

    def fund(self, node, address, amount):
        txid = node.sendtoaddress(address, amount)
        tx = node.gettransaction(txid, True, True)["decoded"]
        vout = next(o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == address)
        return txid, vout

    def run_test(self):
        node, node1, loose = self.nodes

        self.log.info("Before activation nothing is different")
        info = node.getpqinfo()
        assert_equal(info["active"], False)
        assert_equal(info["ecdsa_retired"], False)
        assert_equal(info["tripwire"]["pubkey"], "02bc037283009246c426ddbaf5d310790b31e58da8e3af9a67f13c415249f9523d")
        assert_equal(info["tripwire"]["test_key"], False)
        assert "pqai2" in node.getdeploymentinfo()["deployments"]
        # What getdeploymentinfo says of the retirement it says once the outputs are active
        assert "pq_retirement" not in node.getdeploymentinfo()
        assert_raises_rpc_error(-4, "Post-quantum outputs are not active on this chain", node.pqgetnewaddress)

        root = bytes(range(32))
        early_address = program_to_witness(2, root)
        validated = node.validateaddress(early_address)
        assert_equal(validated["isvalid"], True)
        assert_equal(validated["scriptPubKey"], "5220" + root.hex())
        # The wallet does not pay it, as it did not when the address was not one
        assert_raises_rpc_error(-6, "Post-quantum outputs are not active on this chain", node.sendtoaddress, early_address, 1)
        raw = node.createrawtransaction([], {early_address: 1})
        assert_raises_rpc_error(-4, "Post-quantum outputs are not active on this chain", node.fundrawtransaction, raw)
        # A transaction made by other means that pays it is not relayed
        utxo = node.listunspent()[0]
        raw = node.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}],
                                        {early_address: 1, node.getnewaddress(): utxo["amount"] - 1 - Decimal("0.001")})
        signed = node.signrawtransactionwithwallet(raw)["hex"]
        assert_equal(node.testmempoolaccept([signed])[0]["reject-reason"], "scriptpubkey")
        # Where it gets into a block anyway, anyone can spend it with an empty scriptSig,
        # and a spend that would be valid after activation is not
        early_txid = loose.sendrawtransaction(signed)
        self.generate(loose, 1)
        early_tx = tx_from_hex(signed)
        early_vout = next(i for i, o in enumerate(early_tx.vout) if o.scriptPubKey.hex() == "5220" + root.hex())
        # Asked about that output, the node says what it is until the activation: a script that
        # means nothing, and no address of anyone
        for described in (node.gettxout(early_txid, early_vout)["scriptPubKey"],
                          node.getrawtransaction(early_txid, True)["vout"][early_vout]["scriptPubKey"],
                          node.getblock(node.getbestblockhash(), 2)["tx"][-1]["vout"][early_vout]["scriptPubKey"],
                          node.decodescript("5220" + root.hex())):
            assert_equal(described["type"], "nonstandard")
            assert "address" not in described
        anyone = CTransaction()
        anyone.nVersion = 2
        anyone.vin = [CTxIn(COutPoint(int(early_txid, 16), early_vout))]
        anyone.vout = [CTxOut(COIN - 10000, bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"]))]
        big_push = CTransaction(anyone)
        big_push.vin[0].set_witness([b"\x01" * 600, bytes([OP_TRUE]), b"\xd1"])
        assert_equal(loose.testmempoolaccept([big_push.serialize().hex()])[0]["reject-reason"], "bad-witness-premature")
        assert_raises_rpc_error(-25, "bad-witness-premature", self.generateblock, loose, node.getnewaddress(), [big_push.serialize().hex()])
        # nor is the scriptSig of such a spend without its witness, which fails as any OP_RETURN does
        big_push.vin[0].scriptWitness.stack = []
        assert_equal(loose.testmempoolaccept([big_push.serialize().hex()])[0]["reject-reason"], "mandatory-script-verify-flag-failed (OP_RETURN was encountered)")
        self.assert_block_rejected(loose, big_push.serialize().hex())
        # No mempool takes such a spend, so none can be waiting in one when the rules change
        assert_equal(loose.testmempoolaccept([anyone.serialize().hex()])[0]["reject-reason"],
                     "non-mandatory-script-verify-flag (Stack size must be exactly one after execution)")
        self.generateblock(loose, node.getnewaddress(), [anyone.serialize().hex()])
        assert_equal(node.getpqinfo()["active"], False)
        self.log.info("Miners signal, and post-quantum outputs activate")
        blocks = 0
        while not node.getpqinfo()["active"]:
            self.generate(node, 1)
            blocks += 1
            assert blocks <= 4 * WINDOW
        activation_height = node.getblockcount() + 1
        self.log.info(f"Active from height {activation_height}")
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["active"], True)
        assert_equal(node.getdeploymentinfo()["pq_retirement"]["ecdsa_retired"], False)
        # The state can be asked for at any block
        before = node.getpqinfo(node.getblockhash(activation_height - 2))
        assert_equal(before["active"], False)

        self.log.info("An OP_2 <32 bytes> output is no longer spendable by anyone")
        raw = node.createrawtransaction([], {early_address: 1})
        signed = node.signrawtransactionwithwallet(node.fundrawtransaction(raw)["hex"])["hex"]
        late_txid = node.sendrawtransaction(signed)
        self.generate(node, 1)
        late_vout = next(o["n"] for o in node.getrawtransaction(late_txid, True)["vout"] if o["scriptPubKey"]["hex"] == "5220" + root.hex())
        for described in (node.gettxout(late_txid, late_vout)["scriptPubKey"], node.decodescript("5220" + root.hex())):
            assert_equal((described["type"], described["address"]), ("pqmerkleroot", early_address))
        late_tx = tx_from_hex(signed)
        anyone.vin = [CTxIn(COutPoint(int(late_txid, 16), next(i for i, o in enumerate(late_tx.vout) if o.scriptPubKey.hex() == "5220" + root.hex())))]
        anyone.rehash()
        assert_equal(loose.testmempoolaccept([anyone.serialize().hex()])[0]["reject-reason"], "mandatory-script-verify-flag-failed (The scriptSig of a witness program spend is not a commitment to its witness)")
        self.assert_block_rejected(loose, anyone.serialize().hex())

        self.log.info("Fund and spend an output of each address type")
        addresses = {t: node.pqgetnewaddress("", t) for t in ("shrincs", "slhdsa", "hybrid", "fallback", "shrincs-slhdsa", "mldsa", "mldsa-slhdsa")}
        for address in addresses.values():
            assert address.startswith("dsrt1z")
            assert_equal(len(address), 64)
            assert_equal(node.getaddressinfo(address)["ismine"], True)
        wallet_info = node.pqgetwalletinfo()
        assert_equal(wallet_info["supported"], True)
        assert_equal(wallet_info["active"], True)
        assert_equal(wallet_info["warnings"], [])
        assert_equal(wallet_info["types"]["shrincs"]["handed_out"], 1)
        assert_equal(wallet_info["types"]["shrincs"]["ready"], 5)

        utxos = {t: self.fund(node, a, 10) for t, a in addresses.items()}
        self.sync_mempools()
        self.generate(node, 1)
        for t, (txid, vout) in utxos.items():
            out = node.getrawtransaction(txid, True)["vout"][vout]
            assert_equal(out["scriptPubKey"]["type"], "pqmerkleroot")
            assert_equal(out["scriptPubKey"]["address"], addresses[t])

        dest = node1.getnewaddress()
        expected_sigs = {
            # (number of stack elements before the script and control block, size of the largest)
            "shrincs": (1, SHRINCS_STATELESS_SIG + 1),
            "slhdsa": (1, SLHDSA_SIG + 1),
            "hybrid": (2, SHRINCS_STATELESS_SIG + 1),
            "fallback": (1, 73),  # the ECDSA leaf, while ECDSA is not being retired
            "shrincs-slhdsa": (1, SHRINCS_STATELESS_SIG + 1),  # the SHRINCS leaf
            "mldsa": (1, MLDSA65_SIG + 1),
            "mldsa-slhdsa": (1, MLDSA65_SIG + 1),  # the ML-DSA-65 leaf, unless the owner says otherwise
        }
        spends = {}
        for t, (txid, vout) in utxos.items():
            tx_hex = self.spend_pq_utxo(node, txid, vout, Decimal(10), dest)
            decoded = node.decoderawtransaction(tx_hex)
            elements = witness_items(decoded["vin"][0])
            # What the txid covers of them is their hash
            assert_equal(decoded["vin"][0]["scriptSig"]["hex"], witness_commitment_script(elements).hex())
            count, largest = expected_sigs[t]
            assert_equal(len(elements), count + 2)
            if t == "fallback":
                assert max(len(e) for e in elements[:count]) <= largest
            else:
                assert_equal(max(len(e) for e in elements[:count]), largest)
            # two leaves: a control block with one sibling
            assert_equal(len(elements[-1]), 33 if t in ("fallback", "shrincs-slhdsa", "mldsa-slhdsa") else 1)
            if t in ("mldsa", "mldsa-slhdsa"):
                # The leaf holds the key, which is larger than any element of a script was
                assert_equal(len(elements[-2]), 3 + 1 + MLDSA65_PUBKEY + 1)
                assert_equal(elements[-2][3], 0x21)
            assert_equal(elements[-1][0], 0xd1)
            accept = node.testmempoolaccept([tx_hex])[0]
            assert_equal(accept["allowed"], True)
            spends[t] = (tx_hex, node.sendrawtransaction(tx_hex), decoded["size"])
            self.log.info(f"  {t}: transaction of {decoded['size']} bytes, {decoded['vsize']} virtual bytes")
        self.sync_mempools()
        self.generate(node, 1)
        for t, (_, txid, _) in spends.items():
            assert_greater_than(node1.gettransaction(txid)["confirmations"], 0)

        self.log.info("A damaged signature is refused by the mempool and in a block")
        txid, vout = self.fund(node, addresses["shrincs"], 5)
        self.generate(node, 1)
        good = self.spend_pq_utxo(node, txid, vout, Decimal(5), dest)
        bad = tx_from_hex(good)
        signature = bytearray(bad.vin[0].scriptWitness.stack[0])
        signature[100] ^= 1
        bad.vin[0].set_witness([bytes(signature)] + bad.vin[0].scriptWitness.stack[1:])
        assert_raises_rpc_error(-26, "Invalid signature in a post-quantum leaf script", node.sendrawtransaction, bad.serialize().hex())
        self.assert_block_rejected(node, bad.serialize().hex())
        # Signing again leaves a complete transaction alone
        assert_equal(node.signrawtransactionwithwallet(good)["hex"], good)
        node.sendrawtransaction(good)
        self.generate(node, 1)

        self.log.info("A restart changes nothing")
        txid, vout = self.fund(node, addresses["mldsa-slhdsa"], 5)
        self.sync_mempools()
        self.generate(node, 1)
        # An owner who no longer trusts ML-DSA spends the same coins through the SLH-DSA leaf
        self.restart_node(0, self.extra_args[0] + ["-pqavoidmldsa=1"])
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        assert_equal(node.getaddressinfo(addresses["shrincs"])["ismine"], True)
        through_slhdsa = self.spend_pq_utxo(node, txid, vout, Decimal(5), dest)
        elements = witness_items(node.decoderawtransaction(through_slhdsa)["vin"][0])
        assert_equal([len(e) for e in elements], [SLHDSA_SIG + 1, 1 + 1 + 32 + 1, 33])
        node.sendrawtransaction(through_slhdsa)
        self.sync_mempools()
        self.generate(node, 1)

        self.log.info("A wallet with only post-quantum coins pays through the usual RPCs")
        node1.createwallet("pqonly")
        pq_wallet = node1.get_wallet_rpc("pqonly")
        receive = [pq_wallet.pqgetnewaddress("", "shrincs") for _ in range(3)] + [pq_wallet.pqgetnewaddress("", "slhdsa")]
        for address in receive:
            node.sendtoaddress(address, 2)
        self.sync_mempools()
        self.generate(node, 1)
        assert_equal(pq_wallet.getbalance(), 8)
        assert_equal(len(pq_wallet.listunspent()), 4)
        pay_to = node.getnewaddress()
        txid = pq_wallet.sendtoaddress(pay_to, 7)
        tx = pq_wallet.gettransaction(txid, True, True)
        assert_equal(len(tx["decoded"]["vin"]), 4)
        size = tx["decoded"]["size"]
        vsize = tx["decoded"]["vsize"]
        fee = -tx["fee"]
        self.log.info(f"  4 inputs, {size} bytes, {vsize} virtual bytes, fee {fee}")
        # The fee was estimated from the sizes of the real signatures, which count a quarter
        entry = node1.getmempoolentry(txid)
        assert_equal(entry["vsize"], vsize)
        assert_greater_than(size, 3 * (SHRINCS_STATELESS_SIG + 40) + SLHDSA_SIG)
        assert_greater_than(size, 3 * vsize)
        assert fee * COIN >= vsize, "at least the minimum relay fee rate"
        assert fee * COIN <= vsize * 3, "and no gross overpayment"
        # Change went to an ECDSA address: ECDSA is not being retired and -pqchange is not set
        change = next(o for o in tx["decoded"]["vout"] if o["scriptPubKey"]["address"] != pay_to)
        assert_equal(change["scriptPubKey"]["type"], "pubkeyhash")
        self.sync_mempools()
        self.generate(node, 1)
        assert_equal(pq_wallet.gettransaction(txid)["confirmations"], 1)
        # sendall and a PSBT round trip work too
        for address in receive[:2]:
            node.sendtoaddress(address, 1)
        self.sync_mempools()
        self.generate(node, 1)
        psbt = pq_wallet.walletcreatefundedpsbt([], {pay_to: Decimal("1.5")})["psbt"]
        processed = pq_wallet.walletprocesspsbt(psbt)
        assert_equal(processed["complete"], True)
        final = pq_wallet.finalizepsbt(processed["psbt"])
        assert_equal(final["complete"], True)
        node1.sendrawtransaction(final["hex"])
        self.sync_mempools()
        self.generate(node, 1)

        self.log.info("A wallet is copied like any other, and the copy signs")
        txid, vout = self.fund(node, addresses["shrincs"], 5)
        self.generate(node, 1)
        backup_path = node.datadir_path / "pq-backup.dat"
        node.backupwallet(str(backup_path))
        node.restorewallet("restored", str(backup_path))
        restored = node.get_wallet_rpc("restored")
        raw = restored.createrawtransaction([{"txid": txid, "vout": vout}], {dest: Decimal("4.99")})
        stateless = restored.signrawtransactionwithwallet(raw)
        assert_equal(stateless["complete"], True)
        assert_equal(max(len(e) for e in witness_items(node.decoderawtransaction(stateless["hex"])["vin"][0])), SHRINCS_STATELESS_SIG + 1)
        node.sendrawtransaction(stateless["hex"])
        restored.unloadwallet()
        self.generate(node, 1)

        self.log.info("A locked wallet signs nothing")
        node1.createwallet("locked", passphrase="pass")
        locked = node1.get_wallet_rpc("locked")
        assert_raises_rpc_error(-12, "wallet must be unlocked", locked.pqgetnewaddress)
        locked.walletpassphrase("pass", 60)
        locked_address = locked.pqgetnewaddress()
        locked.walletlock()
        # Addresses that are ready can be handed out without the seed
        locked.pqgetnewaddress()
        txid, vout = self.fund(node, locked_address, 3)
        self.sync_mempools()
        self.generate(node, 1)
        raw = locked.createrawtransaction([{"txid": txid, "vout": vout}], {dest: Decimal("2.99")})
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase", locked.signrawtransactionwithwallet, raw)
        locked.walletpassphrase("pass", 60)
        signed = locked.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        node1.sendrawtransaction(signed["hex"])
        self.sync_mempools()
        self.generate(node, 1)

        self.log.info("A reorganisation to before activation takes the rules away, and they come back with the chain")
        # A post-quantum spend waits in every mempool
        txid, vout = self.fund(node, addresses["shrincs"], 2)
        self.generate(node, 1)
        tip = node.getbestblockhash()
        pq_waiting = node.sendrawtransaction(self.spend_pq_utxo(node, txid, vout, Decimal(2), dest))
        # And so does a payment to a post-quantum address, from legacy coins
        pq_paying = node.sendtoaddress(addresses["slhdsa"], 1)
        self.sync_mempools()
        # Activation was decided by the window of blocks that signalled, two windows before it
        signalled = node.getblockhash(activation_height - 2 * WINDOW + 1)
        for n in self.nodes:
            n.invalidateblock(signalled)
        assert_equal(node.getblockcount(), activation_height - 2 * WINDOW)
        assert_equal(node.getpqinfo()["active"], False)
        # No node keeps a transaction that only the rules of the abandoned chain allow
        for n in self.nodes:
            mempool = n.getrawmempool()
            assert pq_waiting not in mempool
            # Nor one that creates an output anyone could spend there
            assert pq_paying not in mempool
            assert_equal([txid for txid in mempool if any(
                "txinwitness" in vin for vin in n.getrawtransaction(txid, True)["vin"])], [])
        assert_raises_rpc_error(-4, "Post-quantum outputs are not active on this chain", node.pqgetnewaddress)
        for n in self.nodes:
            n.reconsiderblock(signalled)
        self.sync_blocks()
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getpqinfo()["active"], True)

        self.log.info("A node that reindexes validates the whole chain again and agrees")
        self.restart_node(2, self.extra_args[2] + ["-reindex"])
        self.connect_nodes(2, 0)
        self.sync_blocks()
        assert_equal(loose.getbestblockhash(), tip)
        assert_equal(loose.getpqinfo(), node.getpqinfo())


if __name__ == '__main__':
    PQOutputsTest().main()
