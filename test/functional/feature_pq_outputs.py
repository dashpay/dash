#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the relay of payments to post-quantum outputs and of their spends (dashpay/dips#202).

- before pqai is active for the next block, neither a payment to such an output nor a spend of one is relayed;
- once it is, a payment and a spend through each leaf of its tree are relayed between two nodes, and the address and
  spent indexes of a mempool have them under the address of the output;
- a spend that breaks a rule is refused with its reason and costs its sender the connection, and one that relay
  policy alone refuses does not;
- an output below 1,242 duffs is dust;
- signrawtransactionwithkey checks the witnesses a transaction has, and combinerawtransaction puts those of its copies
  together;
- a reorganisation to a tip after which pqai is not active takes payments and spends out of the mempool.
"""

from decimal import Decimal

from test_framework.crypto import mldsa, slhdsa
from test_framework.key import ECKey
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    from_hex,
    msg_witness_tx,
)
from test_framework.p2p import P2PInterface
from test_framework.script import (
    CScript,
    CScriptOp,
    KEY_VERSION_ECDSA,
    KEY_VERSION_MLDSA65,
    KEY_VERSION_SLHDSA128S,
    LEAF_VERSION,
    OP_2DUP,
    OP_CHECKMLDSA65SIG,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_CHECKSLHDSA128SSIG,
    OP_RETURN,
    SIGHASH_ALL,
    branch_hash,
    leaf_hash,
    leaf_signature_hash,
    merkle_root_script,
)
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet
from test_framework.wallet_util import generate_keypair

ACTIVATION_HEIGHT = 150
MANDATORY = "mandatory-script-verify-flag-failed"
POLICY = "non-mandatory-script-verify-flag"


class PqOutputsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        common_args = [
            "-dip3params=2:2",
            "-testactivationheight=v20@2",
            "-testactivationheight=v24@1",
            f"-vbparams=pqai:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0",
        ]
        self.extra_args = [common_args, common_args + ["-addressindex", "-spentindex"]]

    def setup_tree(self):
        """The output of the tree ((ML-DSA-65, SLH-DSA-SHA2-128s), ECDSA)"""
        mldsa_public, mldsa_secret = mldsa.keygen(bytes(range(32)))
        slhdsa_public, slhdsa_secret = slhdsa.keygen(bytes(range(48)))
        ecdsa = ECKey()
        ecdsa.set(bytes([5] * 32), compressed=True)
        self.ecdsa_public = ecdsa.get_pubkey().get_bytes()
        self.sign = {
            KEY_VERSION_MLDSA65: lambda message: mldsa.sign(mldsa_secret, message),
            KEY_VERSION_SLHDSA128S: lambda message: slhdsa.sign(slhdsa_secret, message),
            KEY_VERSION_ECDSA: ecdsa.sign_ecdsa,
        }
        self.leaves = {
            KEY_VERSION_MLDSA65: CScript([mldsa_public, OP_CHECKMLDSA65SIG]),
            KEY_VERSION_SLHDSA128S: CScript([slhdsa_public, OP_CHECKSLHDSA128SSIG]),
            KEY_VERSION_ECDSA: CScript([self.ecdsa_public, OP_CHECKSIG]),
        }
        hashes = {scheme: leaf_hash(leaf) for scheme, leaf in self.leaves.items()}
        inner = branch_hash(hashes[KEY_VERSION_MLDSA65], hashes[KEY_VERSION_SLHDSA128S])
        self.paths = {
            KEY_VERSION_MLDSA65: hashes[KEY_VERSION_SLHDSA128S] + hashes[KEY_VERSION_ECDSA],
            KEY_VERSION_SLHDSA128S: hashes[KEY_VERSION_MLDSA65] + hashes[KEY_VERSION_ECDSA],
            KEY_VERSION_ECDSA: inner,
        }
        self.output = merkle_root_script(branch_hash(inner, hashes[KEY_VERSION_ECDSA]))

    def pay(self, scripts, value=COIN // 10):
        """A transaction with an output of `value` to each script, and change"""
        tx = self.wallet.create_self_transfer()["tx"]
        change = tx.vout[0].nValue - len(scripts) * value - 10000
        tx.vout = [CTxOut(value, script) for script in scripts] + [CTxOut(change, self.wallet.get_scriptPubKey())]
        tx.rehash()
        return tx

    def unsigned_spend(self, payment, n):
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(payment.sha256, n))]
        tx.vout = [CTxOut(payment.vout[n].nValue - 20000, self.wallet.get_scriptPubKey())]
        tx.rehash()
        return tx

    def signature(self, tx, spent, scheme, leaf):
        return self.sign[scheme](leaf_signature_hash(tx, 0, [spent], SIGHASH_ALL, leaf, scheme)) + bytes([SIGHASH_ALL])

    def spend(self, payment, n, scheme):
        """A spend of output `n`, which pays to the tree, through the leaf of `scheme`"""
        tx = self.unsigned_spend(payment, n)
        leaf = self.leaves[scheme]
        tx.wit = [[self.signature(tx, payment.vout[n], scheme, leaf), bytes(leaf), bytes([LEAF_VERSION | 1]) + self.paths[scheme]]]
        return tx

    def assert_refused(self, tx, reason):
        assert_equal(self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]["reject-reason"], reason)

    def assert_refused_from_peer(self, tx, reason, *, kept):
        peer = self.nodes[0].add_p2p_connection(P2PInterface())
        with self.nodes[0].assert_debug_log([f"was not accepted: {reason}"]):
            peer.send_message(msg_witness_tx(tx))
            if kept:
                peer.sync_with_ping()
            else:
                peer.wait_for_disconnect()
        assert tx.hash not in self.nodes[0].getrawmempool()

    def sign_and_combine(self):
        node = self.nodes[0]
        key, public_key = generate_keypair(wif=True)
        payment = self.pay([self.output] * 2 + [key_to_p2pkh_script(public_key)])
        node.sendrawtransaction(payment.serialize().hex())
        unsigned = CTransaction()
        unsigned.vin = [CTxIn(COutPoint(payment.sha256, n)) for n in range(3)]
        unsigned.vout = [CTxOut(COIN // 4, self.wallet.get_scriptPubKey())]
        leaf = self.leaves[KEY_VERSION_MLDSA65]
        first, second = [[
            self.sign[KEY_VERSION_MLDSA65](leaf_signature_hash(unsigned, n, payment.vout[:3], SIGHASH_ALL, leaf, KEY_VERSION_MLDSA65)) + bytes([SIGHASH_ALL]),
            bytes(leaf),
            bytes([LEAF_VERSION | 1]) + self.paths[KEY_VERSION_MLDSA65],
        ] for n in range(2)]

        def copy(*witnesses):
            tx = CTransaction(unsigned)
            tx.wit = list(witnesses)
            return tx.serialize_with_witness().hex()

        self.log.info("combinerawtransaction takes the witness of an input from the copy that has it")
        key_signed = node.signrawtransactionwithkey(copy([], [], []), [key])
        assert_equal(key_signed["complete"], False)
        assert_equal([(error["vout"], error["witness"], error["error"]) for error in key_signed["errors"]],
                     [(n, [], "Post-quantum output spent without a witness") for n in range(2)])
        copies = [key_signed["hex"], copy([], second, []), copy(first, [], [])]
        combined = node.combinerawtransaction(copies)
        assert_equal(combined, node.combinerawtransaction(copies[::-1]))
        assert_equal(node.testmempoolaccept([combined])[0]["allowed"], True)

        self.log.info("It refuses two different ones, and drops one of an input that is not spent through it")
        assert_raises_rpc_error(-25, "Input 0 has different witnesses", node.combinerawtransaction, [copy(first, [], []), copy([b"\x01"], [], [])])
        assert_equal(node.combinerawtransaction([copy(first, second, [b"\x01"]), key_signed["hex"]]), combined)

        self.log.info("signrawtransactionwithkey checks the witnesses of the other inputs")
        signed = node.signrawtransactionwithkey(copy(first, second, [b"\x01"]), [key])
        assert_equal(signed, {"hex": combined, "complete": True})
        stray = from_hex(CTransaction(), key_signed["hex"])
        stray.wit = [first, second, [b"\x01"]]
        assert_equal(node.signrawtransactionwithkey(stray.serialize_with_witness().hex(), []), signed)
        swapped = node.signrawtransactionwithkey(copy(second, second, []), [key])
        assert_equal(swapped["complete"], False)
        error, = swapped["errors"]
        assert_equal((error["vout"], error["error"]), (0, "Invalid signature in a leaf script"))
        assert_equal(error["witness"], [item.hex() for item in second])
        # The signatures in the witnesses commit to the amounts of all inputs
        for n in range(3):
            prevtx = {"txid": payment.hash, "vout": n, "scriptPubKey": payment.vout[n].scriptPubKey.hex()}
            assert_raises_rpc_error(-3, f"Missing amount for CTxOut(nValue=21000000.00000000, scriptPubKey={prevtx['scriptPubKey'][:30]})", node.signrawtransactionwithkey, copy(first, second, []), [key], [prevtx])
            prevtx["amount"] = Decimal(payment.vout[n].nValue) / COIN
            assert_equal(node.signrawtransactionwithkey(copy(first, second, []), [key], [prevtx]), signed)
        node.sendrawtransaction(combined)

    def run_test(self):
        node0, node1 = self.nodes
        self.setup_tree()
        self.wallet = MiniWallet(node0)
        self.generate(self.wallet, ACTIVATION_HEIGHT - 3)

        self.log.info("Before pqai is active for the next block, a payment to the output and a spend of one are not relayed")
        early = self.pay([self.output])
        self.assert_refused(early, "scriptpubkey")
        self.generateblock(node0, "raw(51)", [early.serialize().hex()])
        self.assert_refused(self.unsigned_spend(early, 0), "bad-txns-nonstandard-inputs")

        self.log.info("Once it is, a payment and a spend through each leaf are relayed")
        activating_tip = self.generate(node0, 1)[0]
        assert_equal(node0.getblockcount(), ACTIVATION_HEIGHT - 1)
        hook_version = 0xc0
        hook_leaf = CScript([OP_RETURN])
        success_leaf = CScript([OP_RETURN, CScriptOp(0xc0)])
        dense_leaf = CScript([self.ecdsa_public, OP_2DUP, OP_CHECKSIGVERIFY, OP_2DUP, OP_CHECKSIGVERIFY, OP_CHECKSIG])
        payment = self.pay([self.output] * 4 + [
            merkle_root_script(leaf_hash(hook_leaf, hook_version)),
            merkle_root_script(leaf_hash(success_leaf)),
            merkle_root_script(leaf_hash(dense_leaf)),
        ])
        node0.sendrawtransaction(payment.serialize().hex())
        self.sync_mempools()
        spends = [self.spend(payment, n, scheme) for n, scheme in enumerate(self.leaves)]
        for n, spend in enumerate(spends):
            node = self.nodes[n % 2]
            node.add_p2p_connection(P2PInterface()).send_and_ping(msg_witness_tx(spend))
            assert_equal(node.getmempoolentry(spend.hash)["vsize"], spend.get_vsize())
        self.sync_mempools()
        assert_equal(set(node1.getrawmempool()), {tx.hash for tx in [payment] + spends})

        self.log.info("The mempool lists them under the address of the output")
        address = node1.decodescript(self.output.hex())["address"]
        deltas = node1.getaddressmempool(address)
        assert_equal({delta["address"] for delta in deltas}, {address})
        assert_equal(sorted((delta["txid"], delta["index"], delta["satoshis"]) for delta in deltas),
                     sorted([(payment.hash, n, COIN // 10) for n in range(4)] + [(spend.hash, 0, -COIN // 10) for spend in spends]))
        for n, spend in enumerate(spends):
            assert_equal(node1.getspentinfo({"txid": payment.hash, "index": n}), {"txid": spend.hash, "index": 0, "height": -1})
            assert_equal(node1.getrawtransaction(spend.hash, True)["vin"][0]["address"], address)

        self.log.info("A spend that breaks a rule costs its sender the connection")
        wrong_signature = self.spend(payment, 3, KEY_VERSION_MLDSA65)
        wrong_signature.wit[0][0] = bytes([wrong_signature.wit[0][0][0] ^ 1]) + wrong_signature.wit[0][0][1:]
        self.assert_refused_from_peer(wrong_signature, f"{MANDATORY} (Invalid signature in a leaf script)", kept=False)
        wrong_path = self.spend(payment, 3, KEY_VERSION_ECDSA)
        wrong_path.wit[0][2] = wrong_path.wit[0][2][:-1] + bytes([wrong_path.wit[0][2][-1] ^ 1])
        self.assert_refused_from_peer(wrong_path, f"{MANDATORY} (Leaf script and path do not match the Merkle root)", kept=False)

        self.log.info("A spend that relay policy alone refuses does not")
        hook = self.unsigned_spend(payment, 4)
        hook.wit = [[bytes(hook_leaf), bytes([hook_version | 1])]]
        self.assert_refused_from_peer(hook, f"{POLICY} (Leaf version reserved for soft-fork upgrades)", kept=True)
        success = self.unsigned_spend(payment, 5)
        success.wit = [[bytes(success_leaf), bytes([LEAF_VERSION | 1])]]
        self.assert_refused_from_peer(success, f"{POLICY} (OP_SUCCESSx reserved for soft-fork upgrades)", kept=True)
        dense = self.unsigned_spend(payment, 6)
        dense.wit = [[self.signature(dense, payment.vout[6], KEY_VERSION_ECDSA, dense_leaf), bytes(dense_leaf), bytes([LEAF_VERSION | 1])]]
        self.assert_refused_from_peer(dense, f"{POLICY} (Too many ECDSA signature checks for the size of the witness)", kept=True)

        self.log.info("An output below 1,242 duffs is dust")
        self.assert_refused(self.pay([self.output], value=1241), "dust")
        assert_equal(node0.testmempoolaccept([self.pay([self.output], value=1242).serialize().hex()])[0]["allowed"], True)

        self.sign_and_combine()

        self.log.info("A reorganisation to a tip after which pqai is not active takes them out of the mempool")
        node0.invalidateblock(activating_tip)
        assert_equal(node0.getrawmempool(), [])
        node0.reconsiderblock(activating_tip)


if __name__ == '__main__':
    PqOutputsTest().main()
