#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the freeze of large coins that only ECDSA protects (dashpay/dips#202, "The freeze").

pqai2 and ecdsa_freeze activate by miners' signals, the freeze after the outputs.

- Before the freeze applies, a spend of more than 100 DASH that rests on ECDSA alone is relayed.
- When it starts to apply to the next block, every mempool drops such a spend and what spends from it.
- From then on such a spend is refused in the mempool and in a block, with its reason, and the peer
  that relays it is not punished. Each input counts alone: two inputs of 100 DASH are spent together,
  and so is 150 DASH through a post-quantum leaf.
- A reorganisation below the activation lets the spend in again; one above it takes it out again,
  also where the spend was in a block that the reorganisation disconnects.
"""

from test_framework.blocktools import create_block, create_coinbase
from test_framework.crypto import mldsa
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    msg_tx,
)
from test_framework.p2p import P2PInterface
from test_framework.script import (
    CScript,
    KEY_VERSION_MLDSA65,
    LEAF_VERSION,
    OP_CHECKMLDSA65SIG,
    SIGHASH_ALL,
    leaf_hash,
    leaf_signature_hash,
    merkle_root_script,
    sign_input,
    witness_commitment_script,
)
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet, MiniWalletMode

PQAI2_HEIGHT = 200
FREEZE_HEIGHT = 250
FROZEN = "mandatory-script-verify-flag-failed (Input of more than 100 DASH rests on ECDSA alone)"
FEE = 10000


class EcdsaFreezeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        deployments = [
            f"-vbparams=pqai2:0:999999999999:{PQAI2_HEIGHT}:1:1:1:5:0",
            f"-vbparams=ecdsa_freeze:0:999999999999:{FREEZE_HEIGHT}:1:1:1:5:0",
        ]
        # node1 checks the scripts of a block without threads, so a refused block reports its reason
        self.extra_args = [deployments, deployments + ["-par=1"]]

    def spend(self, coins, values, scripts=None):
        """A transaction that spends coins (outpoint, value, script) of the wallet's key to outputs of
        `values`, at P2PKH unless `scripts` says otherwise"""
        tx = CTransaction()
        tx.vin = [CTxIn(outpoint) for outpoint, _, _ in coins]
        scripts = scripts or [self.p2pkh] * len(values)
        tx.vout = [CTxOut(value, script) for value, script in zip(values, scripts)]
        for n, (_, _, script) in enumerate(coins):
            if script == self.p2pkh:
                tx.vin[n].scriptSig = CScript([self.wallet._priv_key.get_pubkey().get_bytes()])
            sign_input(tx, n, script, self.wallet._priv_key)
        return tx

    def mldsa_spend(self, coin):
        """A spend of a coin of the ML-DSA-65 tree through its leaf"""
        outpoint, value, _ = coin
        tx = CTransaction()
        tx.vin = [CTxIn(outpoint)]
        tx.vout = [CTxOut(value - FEE, self.p2pkh)]
        message = leaf_signature_hash(tx, 0, [CTxOut(value, self.pq_output)], SIGHASH_ALL, self.mldsa_leaf, KEY_VERSION_MLDSA65)
        stack = [mldsa.sign(self.mldsa_sk, message) + bytes([SIGHASH_ALL]), bytes(self.mldsa_leaf), bytes([LEAF_VERSION | 1])]
        tx.vin[0].scriptSig = witness_commitment_script(stack)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        tx.rehash()
        return tx

    def refused(self, tx):
        node = self.nodes[0]
        assert_equal(node.testmempoolaccept([tx.serialize().hex()])[0]["reject-reason"], FROZEN)
        assert_raises_rpc_error(-26, FROZEN, node.sendrawtransaction, tx.serialize().hex())

    def block_refused(self, tx):
        """A block with the transaction on node1's tip is refused for the freeze"""
        node = self.nodes[1]
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), node.getblock(tip)["time"] + 1, txlist=[tx])
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), FROZEN)

    def in_mempools(self, txid):
        return [txid in node.getrawmempool() for node in self.nodes]

    def mine_empty(self, count=1):
        for _ in range(count):
            self.generateblock(self.nodes[0], output=self.wallet.get_descriptor(), transactions=[])

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node, mode=MiniWalletMode.RAW_P2PK)
        self.mldsa_pk, self.mldsa_sk = mldsa.keygen(bytes(range(32)))
        self.mldsa_leaf = CScript([self.mldsa_pk, OP_CHECKMLDSA65SIG])
        self.pq_output = merkle_root_script(leaf_hash(self.mldsa_leaf))
        self.p2pkh = key_to_p2pkh_script(self.wallet._priv_key.get_pubkey().get_bytes())

        self.generate(self.wallet, 120)
        self.generate(node, PQAI2_HEIGHT - node.getblockcount())
        assert node.getdeploymentinfo()["deployments"]["pqai2"]["active"]

        self.log.info("Coins of 100 DASH, of one duff more, of 150 DASH, and 150 DASH at a post-quantum output")
        p2pkh = self.p2pkh
        fundings = []
        for outputs in ([(100 * COIN, p2pkh), (100 * COIN + 1, p2pkh), (100 * COIN + 1, p2pkh), (100 * COIN, p2pkh)],
                        [(150 * COIN, p2pkh), (150 * COIN, self.pq_output)]):
            utxo = self.wallet.get_utxo()
            coin = (COutPoint(int(utxo["txid"], 16), utxo["vout"]), int(utxo["value"] * COIN), self.wallet.get_scriptPubKey())
            assert coin[1] - sum(value for value, _ in outputs) > FEE
            fundings.append(self.spend([coin], [value for value, _ in outputs], [script for _, script in outputs]))
        self.generateblock(node, output=self.wallet.get_descriptor(), transactions=[tx.serialize().hex() for tx in fundings])
        exact, above, above_too, exact_too, large, pq_coin = [
            (COutPoint(tx.sha256, n), out.nValue, out.scriptPubKey) for tx in fundings for n, out in enumerate(tx.vout)]

        self.generate(node, FREEZE_HEIGHT - 2 - node.getblockcount())
        assert not node.getdeploymentinfo()["deployments"]["ecdsa_freeze"]["active"]

        self.log.info("Before the freeze applies, a spend of 150 DASH that rests on ECDSA alone is relayed")
        frozen = self.spend([large], [COIN, large[1] - COIN - FEE])
        child = self.spend([(COutPoint(frozen.sha256, 0), COIN, self.p2pkh)], [COIN - FEE])
        for tx in (frozen, child):
            node.sendrawtransaction(tx.serialize().hex())
        self.sync_mempools()
        assert_equal(self.in_mempools(frozen.hash) + self.in_mempools(child.hash), [True] * 4)

        self.log.info("When it starts to apply to the next block, every mempool drops the spend and its child")
        self.mine_empty()
        assert_equal(node.getblockcount(), FREEZE_HEIGHT - 1)
        assert node.getdeploymentinfo()["deployments"]["ecdsa_freeze"]["active"]
        assert_equal(self.in_mempools(frozen.hash) + self.in_mempools(child.hash), [False] * 4)

        self.log.info("The spend is refused in the mempool and in a block, with its reason")
        self.refused(frozen)
        self.block_refused(frozen)
        self.refused(self.spend([above], [above[1] - FEE]))
        self.log.info("Each input counts alone: one of 100 DASH does not help one of a duff more")
        self.refused(self.spend([above_too, exact_too], [above_too[1] + exact_too[1] - FEE]))

        self.log.info("The peer that relays the spend is not punished: it was valid one block earlier")
        peer = node.add_p2p_connection(P2PInterface())
        peer.send_and_ping(msg_tx(frozen))
        assert peer.is_connected
        assert not self.in_mempools(frozen.hash)[0]
        node.disconnect_p2ps()

        self.log.info("Two inputs of 100 DASH, which are not added up, and 150 DASH through an ML-DSA-65 leaf, are spent")
        exact_spend = self.spend([exact, exact_too], [exact[1] + exact_too[1] - FEE])
        pq_spend = self.mldsa_spend(pq_coin)
        for tx in (exact_spend, pq_spend):
            node.sendrawtransaction(tx.serialize().hex())
        self.sync_mempools()
        self.generate(node, 1)
        for tx in (exact_spend, pq_spend):
            assert_equal(self.nodes[1].getrawtransaction(tx.hash, 1)["confirmations"], 1)

        self.log.info("Below the activation the spend is accepted again; above it, it is taken out again")
        activating = node.getblockhash(FREEZE_HEIGHT - 1)
        for n in self.nodes:
            n.invalidateblock(activating)
        assert not node.getdeploymentinfo()["deployments"]["ecdsa_freeze"]["active"]
        assert_equal(self.in_mempools(exact_spend.hash) + self.in_mempools(pq_spend.hash), [True] * 4)
        node.sendrawtransaction(frozen.serialize().hex())
        for n in self.nodes:
            n.reconsiderblock(activating)
        self.sync_blocks()
        assert not self.in_mempools(frozen.hash)[0]

        self.log.info("A reorganisation that disconnects a block with the spend does not bring it back")
        for n in self.nodes:
            n.invalidateblock(activating)
        branch_block = self.generateblock(node, output=self.wallet.get_descriptor(), transactions=[frozen.serialize().hex()],
                                          sync_fun=self.no_op)["hash"]
        assert_equal(node.getrawtransaction(frozen.hash, 1, branch_block)["confirmations"], 1)
        for n in self.nodes:
            n.reconsiderblock(activating)
        self.sync_blocks()
        assert_equal(node.getbestblockhash(), self.nodes[1].getbestblockhash())
        assert_equal(node.getblockcount(), FREEZE_HEIGHT)
        assert_equal(self.in_mempools(frozen.hash), [False, False])
        assert_equal(node.gettxout(frozen.hash, 0, True), None)


if __name__ == '__main__':
    EcdsaFreezeTest().main()
