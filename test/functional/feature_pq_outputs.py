#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test post-quantum outputs (dashpay/dips#202) on a chain where pqai2 activates by miners' signals.

- Before activation, a payment to OP_2 <32 bytes> is not relayed; a spend of such an output with a
  witness is refused as premature, and one without is not standard.
- From activation, a payment to a tree with an ML-DSA-65 leaf and an SLH-DSA-SHA2-128s leaf is
  relayed and mined, and so is a spend through each leaf.
- A spend with a wrong signature, a wrong Merkle path or an oversized item is refused with its reason.
- A spend through an upgrade hook (another leaf version, OP_SUCCESSx) is valid but not relayed.
- RPC shows the output type as merkle_root.

The signatures are made here, by pure-Python ML-DSA-65 and SLH-DSA-SHA2-128s, so that the node is
checked against an implementation other than its own.
"""
from decimal import Decimal

from test_framework.crypto import mldsa, slhdsa
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    CScript,
    CScriptOp,
    KEY_VERSION_MLDSA65,
    KEY_VERSION_SLHDSA128S,
    LEAF_VERSION,
    OP_CHECKMLDSA65SIG,
    OP_CHECKSLHDSA128SSIG,
    OP_RETURN,
    SIGHASH_ALL,
    branch_hash,
    leaf_hash,
    leaf_signature_hash,
    merkle_root_script,
    witness_commitment_script,
)
from test_framework.segwit_addr import Encoding, bech32_encode, convertbits
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

# pqai2 is active from this height, by miners' signals
ACTIVATION_HEIGHT = 250
SCRIPT_FAILURE = "mandatory-script-verify-flag-failed"
NON_STANDARD = "non-mandatory-script-verify-flag"


class PqOutputsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        schedule = f"-vbparams=pqai2:0:999999999999:{ACTIVATION_HEIGHT}:1:1:1:5:0"
        self.extra_args = [[schedule, "-addressindex", "-spentindex", "-timestampindex"], [schedule, "-spentindex"]]

    def setup_keys(self):
        self.mldsa_pk, self.mldsa_sk = mldsa.keygen(bytes(range(32)))
        self.slhdsa_pk, self.slhdsa_sk = slhdsa.keygen(bytes(range(48)))
        self.mldsa_leaf = CScript([self.mldsa_pk, OP_CHECKMLDSA65SIG])
        self.slhdsa_leaf = CScript([self.slhdsa_pk, OP_CHECKSLHDSA128SSIG])
        self.root = branch_hash(leaf_hash(self.mldsa_leaf), leaf_hash(self.slhdsa_leaf))
        self.output = merkle_root_script(self.root)

    def payment(self, count, value=Decimal("1")):
        """A transaction of the MiniWallet that pays `count` outputs to the tree"""
        tx = self.wallet.create_self_transfer(fee_rate=0)["tx"]
        for _ in range(count):
            tx.vout[0].nValue -= int(value * COIN)
            tx.vout.append(CTxOut(int(value * COIN), self.output))
        tx.vout[0].nValue -= 10000
        tx.rehash()
        return tx

    def spend(self, payment, n, witness_of):
        """Spend output `n` of the payment to the MiniWallet; witness_of(tx, spent) gives the witness"""
        spent = payment.vout[n]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(payment.sha256, n))]
        tx.vout = [CTxOut(spent.nValue - 50000, self.wallet.get_scriptPubKey())]
        stack = witness_of(tx, [spent])
        tx.vin[0].scriptSig = witness_commitment_script(stack)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        tx.rehash()
        return tx

    def mldsa_witness(self, tx, spent):
        message = leaf_signature_hash(tx, 0, spent, SIGHASH_ALL, self.mldsa_leaf, KEY_VERSION_MLDSA65)
        signature = mldsa.sign(self.mldsa_sk, message) + bytes([SIGHASH_ALL])
        return [signature, bytes(self.mldsa_leaf), bytes([LEAF_VERSION | 1]) + leaf_hash(self.slhdsa_leaf)]

    def slhdsa_witness(self, tx, spent):
        message = leaf_signature_hash(tx, 0, spent, SIGHASH_ALL, self.slhdsa_leaf, KEY_VERSION_SLHDSA128S)
        signature = slhdsa.sign(self.slhdsa_sk, message) + bytes([SIGHASH_ALL])
        return [signature, bytes(self.slhdsa_leaf), bytes([LEAF_VERSION | 1]) + leaf_hash(self.mldsa_leaf)]

    def refused(self, tx, reason):
        node = self.nodes[0]
        assert_equal(node.testmempoolaccept([tx.serialize().hex()])[0]["reject-reason"], reason)
        assert_raises_rpc_error(-26, reason, node.sendrawtransaction, tx.serialize().hex())

    def run_test(self):
        node, other = self.nodes
        self.wallet = MiniWallet(node)
        self.setup_keys()
        self.generate(self.wallet, 120)
        self.generate(node, ACTIVATION_HEIGHT - 10 - node.getblockcount())

        self.log.info("The address is defined whether or not the network schedules the outputs")
        address = bech32_encode(Encoding.BECH32M, "tdash", convertbits([0x30] + list(self.root), 8, 5))
        self.restart_node(1, ["-vbparams=pqai2:-2:0"])
        for rpc in (node, other):
            assert_equal(rpc.validateaddress(address.upper()), {
                "isvalid": True, "address": address, "scriptPubKey": self.output.hex(), "isscript": True,
            })
            assert_equal(rpc.decodescript(self.output.hex())["address"], address)
            assert_equal(rpc.deriveaddresses(rpc.getdescriptorinfo(f"addr({address.upper()})")["descriptor"]), [address])
        self.restart_node(1, self.extra_args[1])
        self.connect_nodes(0, 1)

        self.log.info("Before activation the output and its spends are not relayed")
        assert not node.getdeploymentinfo()["deployments"]["pqai2"]["active"]
        early = self.payment(2)
        assert_equal(node.testmempoolaccept([early.serialize().hex()])[0]["reject-reason"], "scriptpubkey")
        # A miner may take it: until activation anyone can spend the output
        self.generateblock(node, output=self.wallet.get_address(), transactions=[early.serialize().hex()])
        assert_equal(node.getaddresstxids(address), [])
        assert_equal(node.getaddressutxos(address), [])
        premature = self.spend(early, 1, self.mldsa_witness)
        self.refused(premature, "bad-witness-premature")
        anyone = self.spend(early, 2, lambda tx, spent: [])
        anyone.wit.vtxinwit = []
        anyone.vin[0].scriptSig = b""
        anyone.rehash()
        self.refused(anyone, "bad-txns-nonstandard-inputs")
        self.generateblock(node, output=self.wallet.get_address(), transactions=[anyone.serialize().hex()])

        self.log.info("An unconfirmed payment keeps the classification it had when it entered the mempool")
        self.generate(node, ACTIVATION_HEIGHT - 2 - node.getblockcount())
        waiting = self.payment(1)
        for i, peer in enumerate(self.nodes):
            self.restart_node(i, self.extra_args[i] + ["-acceptnonstdtxn=1", "-persistmempool=0"])
            peer.sendrawtransaction(waiting.serialize().hex())
        last = self.generateblock(node, output=self.wallet.get_address(), transactions=[], sync_fun=self.no_op)
        assert_equal(other.submitblock(node.getblock(last["hash"], 0)), None)
        child = self.spend(waiting, 1, self.mldsa_witness)
        for peer in self.nodes:
            assert peer.getdeploymentinfo()["deployments"]["pqai2"]["active"]
            child_id = peer.sendrawtransaction(child.serialize().hex())
            assert "address" not in peer.getrawtransaction(child_id, 1)["vin"][0]
        assert_equal(node.getaddressmempool(address), [])
        for i in range(self.num_nodes):
            self.restart_node(i, self.extra_args[i])
        self.connect_nodes(0, 1)

        self.log.info("A payment to the tree is relayed and mined")
        early_spend = node.sendrawtransaction(premature.serialize().hex())
        self.sync_mempools()
        for peer in self.nodes:
            assert "address" not in peer.getrawtransaction(early_spend, 1)["vin"][0]
        assert_equal(node.getaddressmempool(address), [])
        payment = self.payment(8)
        txid = node.sendrawtransaction(payment.serialize().hex())
        self.sync_mempools()
        assert txid in other.getrawmempool()
        pending = node.getaddressmempool(address.upper())
        assert_equal(len(pending), 8)
        assert all(out["address"] == address and out["satoshis"] == COIN for out in pending)
        paid = self.generate(other, 1)[0]
        assert "address" not in node.getrawtransaction(early_spend, 1)["vin"][0]
        stamp = node.getblockheader(paid)["time"]
        assert paid in node.getblockhashes(stamp, stamp)
        assert_equal(node.getaddressmempool(address), [])
        assert_equal(node.getaddresstxids(address.upper()), [txid])
        assert_equal(node.getaddressbalance(address)["received"], 8 * COIN)
        utxos = node.getaddressutxos({"addresses": [address.upper(), self.wallet.get_address()]})
        assert_equal(len([out for out in utxos if out["address"] == address]), 8)
        script = node.getrawtransaction(txid, 1)["vout"][1]["scriptPubKey"]
        assert_equal(script["type"], "merkle_root")
        assert_equal(script["address"], address)

        self.log.info("A spend through the ML-DSA-65 leaf is relayed and mined")
        mldsa_spend = self.spend(payment, 1, self.mldsa_witness)
        mldsa_txid = node.sendrawtransaction(mldsa_spend.serialize().hex())
        self.sync_mempools()
        assert mldsa_txid in other.getrawmempool()

        self.log.info("A spend through the SLH-DSA-SHA2-128s leaf is relayed and mined")
        slhdsa_spend = self.spend(payment, 2, self.slhdsa_witness)
        assert_equal(len(slhdsa_spend.wit.vtxinwit[0].scriptWitness.stack[0]), 7857)
        slhdsa_txid = other.sendrawtransaction(slhdsa_spend.serialize().hex())
        self.sync_mempools()
        assert slhdsa_txid in node.getrawmempool()
        assert_equal(sorted(delta["satoshis"] for delta in node.getaddressmempool(address)), [-COIN, -COIN])
        spent = {"txid": txid, "index": 1}
        assert_equal(node.getspentinfo(spent)["height"], -1)
        for peer in self.nodes:
            assert_equal(peer.getrawtransaction(mldsa_txid, 1)["vin"][0]["address"], address)
        block = self.generate(node, 1)[0]
        for spend_txid in (mldsa_txid, slhdsa_txid):
            assert_equal(other.getrawtransaction(spend_txid, 1, block)["confirmations"], 1)
            assert_equal(node.getrawtransaction(spend_txid, 1)["vin"][0]["address"], address)
        assert_equal(node.getspentinfo(spent), {"txid": mldsa_txid, "index": 0, "height": ACTIVATION_HEIGHT + 1})
        assert_equal(node.getaddressbalance(address)["balance"], 6 * COIN)
        assert_equal(len(node.getaddressutxos(address)), 6)
        assert_equal(len(node.getaddressdeltas(address)), 10)
        assert_equal(node.getaddressdeltas({"addresses": [address], "start": 1, "end": ACTIVATION_HEIGHT - 1}), [])
        assert_equal(other.gettxout(txid, 1), None)
        assert_equal(other.gettxout(txid, 3)["scriptPubKey"]["type"], "merkle_root")

        self.log.info("Spends that break a rule are refused with its reason")
        wrong_signature = self.spend(payment, 3, self.mldsa_witness)
        stack = wrong_signature.wit.vtxinwit[0].scriptWitness.stack
        stack[0] = bytes([stack[0][0] ^ 1]) + stack[0][1:]
        self.recommit(wrong_signature)
        self.refused(wrong_signature, f"{SCRIPT_FAILURE} (Invalid signature in a leaf script)")
        wrong_path = self.spend(payment, 3, self.mldsa_witness)
        stack = wrong_path.wit.vtxinwit[0].scriptWitness.stack
        stack[2] = stack[2][:-1] + bytes([stack[2][-1] ^ 1])
        self.recommit(wrong_path)
        self.refused(wrong_path, f"{SCRIPT_FAILURE} (Leaf script and path do not match the Merkle root)")
        oversized = self.spend(payment, 3, lambda tx, spent: [b"\x01" * 16226] + self.mldsa_witness(tx, spent))
        self.refused(oversized, "bad-witness-size")
        large_element = self.spend(payment, 3, lambda tx, spent: [b"\x01" * 8001] + self.mldsa_witness(tx, spent))
        self.refused(large_element, f"{SCRIPT_FAILURE} (Push value size limit exceeded)")

        self.log.info("Spends through upgrade hooks are valid, and not relayed")
        hooks = self.upgrade_hook_payment()
        for n, (stack, reason) in enumerate(self.hook_spends, start=1):
            tx = self.spend(hooks, n, lambda tx, spent, stack=stack: stack)
            self.refused(tx, f"{NON_STANDARD} ({reason})")
            self.generateblock(node, output=self.wallet.get_address(), transactions=[tx.serialize().hex()])
        self.sync_blocks()

        self.log.info("RPC reports the address of the tree in lower case")
        decoded = node.decodescript(self.output.hex())
        assert_equal(decoded["type"], "merkle_root")
        assert_equal(decoded["address"], address)
        assert_equal(other.gettxout(txid, 3)["scriptPubKey"]["address"], address)
        assert "p2sh" not in decoded

        self.log.info("Disconnecting and reconnecting the spends restores the same history")
        history = node.getaddressdeltas(address)
        node.invalidateblock(block)
        node.syncwithvalidationinterfacequeue()
        assert_equal(len(node.getaddressutxos(address)), 8)
        assert_equal(node.getaddressbalance(address)["balance"], 8 * COIN)
        node.reconsiderblock(block)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getaddressdeltas(address), history)
        assert_equal(node.getspentinfo(spent)["txid"], mldsa_txid)

        self.log.info("Rebuild both indexes from the chain, including a spend of a pre-activation output")
        tip = node.getbestblockhash()
        self.restart_node(0, self.extra_args[0] + ["-reindex"])
        self.wait_until(lambda: node.getbestblockhash() == tip)
        self.wait_until(lambda: all(node.getindexinfo()[name]["synced"] for name in ("addressindex", "spentindex")))
        assert_equal(node.getaddressdeltas(address.upper()), history)
        assert_equal(node.getrawtransaction(mldsa_txid, 1)["vin"][0]["address"], address)
        for spend in (early_spend, anyone.hash):
            assert "address" not in node.getrawtransaction(spend, 1)["vin"][0]

        self.log.info("A spend of an unconfirmed payment to the address is filed under it")
        parent = self.payment(1)
        node.sendrawtransaction(parent.serialize().hex())
        child_id = node.sendrawtransaction(self.spend(parent, 1, self.mldsa_witness).serialize().hex())
        assert_equal(sorted(delta["satoshis"] for delta in node.getaddressmempool(address)), [-COIN, COIN])
        assert_equal(node.getrawtransaction(child_id, 1)["vin"][0]["address"], address)

    def recommit(self, tx):
        tx.vin[0].scriptSig = witness_commitment_script(tx.wit.vtxinwit[0].scriptWitness.stack)
        tx.rehash()

    def upgrade_hook_payment(self):
        """A payment to two outputs that upgrade hooks spend, mined"""
        unknown_version = CScript([OP_RETURN])
        success = CScript([OP_RETURN, CScriptOp(0xc0)])
        self.hook_spends = [
            ([bytes(unknown_version), bytes([0xc1])], "Leaf version reserved for soft-fork upgrades"),
            ([bytes(success), bytes([LEAF_VERSION | 1])], "OP_SUCCESSx reserved for soft-fork upgrades"),
        ]
        tx = self.wallet.create_self_transfer(fee_rate=0)["tx"]
        for script in (merkle_root_script(leaf_hash(unknown_version, 0xc0)), merkle_root_script(leaf_hash(success))):
            tx.vout[0].nValue -= COIN
            tx.vout.append(CTxOut(COIN, script))
        tx.vout[0].nValue -= 10000
        tx.rehash()
        self.nodes[0].sendrawtransaction(tx.serialize().hex())
        self.generate(self.nodes[0], 1)
        return tx


if __name__ == '__main__':
    PqOutputsTest().main()
