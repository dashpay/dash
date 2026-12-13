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
        self.extra_args = [[f"-vbparams=pqai2:0:999999999999:{ACTIVATION_HEIGHT}:1:1:1:5:0"]] * 2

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
        premature = self.spend(early, 1, self.mldsa_witness)
        self.refused(premature, "bad-witness-premature")
        anyone = self.spend(early, 2, lambda tx, spent: [])
        anyone.wit.vtxinwit = []
        anyone.vin[0].scriptSig = b""
        anyone.rehash()
        self.refused(anyone, "bad-txns-nonstandard-inputs")
        self.generateblock(node, output=self.wallet.get_address(), transactions=[anyone.serialize().hex()])

        self.generate(node, ACTIVATION_HEIGHT - 1 - node.getblockcount())
        assert node.getdeploymentinfo()["deployments"]["pqai2"]["active"]

        self.log.info("A payment to the tree is relayed and mined")
        payment = self.payment(8)
        txid = node.sendrawtransaction(payment.serialize().hex())
        self.sync_mempools()
        assert txid in other.getrawmempool()
        self.generate(other, 1)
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
        block = self.generate(node, 1)[0]
        for spend_txid in (mldsa_txid, slhdsa_txid):
            assert_equal(other.getrawtransaction(spend_txid, 1, block)["confirmations"], 1)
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
