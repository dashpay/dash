#!/usr/bin/env python3
# Copyright (c) 2015-2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test transaction signing using the signrawtransactionwithkey RPC."""

from test_framework.messages import CTxInWitness, tx_from_hex
from test_framework.script import witness_commitment_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

INPUTS = [
    # Valid pay-to-pubkey scripts
    {'txid': '9b907ef1e3c26fc71fe4a4b3580bc75264112f95050014157059c736f0202e71', 'vout': 0,
     'scriptPubKey': '76a91460baa0f494b38ce3c940dea67f3804dc52d1fb9488ac'},
    {'txid': '83a4f6a6b73660e13ee6cb3c6063fa3759c50c9b7521d0536022961898f4fb02', 'vout': 0,
     'scriptPubKey': '76a914669b857c03a5ed269d5d85a1ffac9ed5d663072788ac'},
]
OUTPUTS = {'ycwedq2f3sz2Yf9JqZsBCQPxp18WU3Hp4J': 0.1}

class SignRawTransactionWithKeyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def send_to_address(self, addr, amount):
        input = {"txid": self.nodes[0].getblock(self.block_hash[self.blk_idx])["tx"][0], "vout": 0}
        output = {addr: amount}
        self.blk_idx += 1
        rawtx = self.nodes[0].createrawtransaction([input], output)
        txid = self.nodes[0].sendrawtransaction(self.nodes[0].signrawtransactionwithkey(rawtx, [self.nodes[0].get_deterministic_priv_key().key])["hex"], 0)
        return txid

    def assert_signing_completed_successfully(self, signed_tx):
        assert 'errors' not in signed_tx
        assert 'complete' in signed_tx
        assert_equal(signed_tx['complete'], True)

    def successful_signing_test(self):
        """Create and sign a valid raw transaction with one input.

        Expected results:

        1) The transaction has a complete set of signatures
        2) No script verification error occurred"""
        self.log.info("Test valid raw transaction with one input")
        privKeys = ['cUeKHd5orzT3mz8P9pxyREHfsWtVfgsfDjiZZBcjUBAaGk1BTj7N', 'cVKpPfVKSJxKqVpE9awvXNWuLHCa5j5tiE7K6zbUSptFpTEtiFrA']
        rawTx = self.nodes[0].createrawtransaction(INPUTS, OUTPUTS)
        rawTxSigned = self.nodes[0].signrawtransactionwithkey(rawTx, privKeys, INPUTS)

        self.assert_signing_completed_successfully(rawTxSigned)

    def witness_input_test(self):
        """An input whose scriptSig commits to a witness is left as it is, with or without the
        witness, and is reported; the other input is signed."""
        self.log.info("Test signing a transaction with an input that has a witness")
        privKeys = ['cUeKHd5orzT3mz8P9pxyREHfsWtVfgsfDjiZZBcjUBAaGk1BTj7N', 'cVKpPfVKSJxKqVpE9awvXNWuLHCa5j5tiE7K6zbUSptFpTEtiFrA']
        stack = [b"\x01\x02", b"\x03" * 80]
        tx = tx_from_hex(self.nodes[0].createrawtransaction(INPUTS, OUTPUTS))
        tx.vin[0].scriptSig = witness_commitment_script(stack)
        tx.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        for hex_tx, with_witness in ((tx.serialize_with_witness().hex(), True), (tx.serialize_without_witness().hex(), False)):
            signed = self.nodes[0].signrawtransactionwithkey(hex_tx, privKeys, INPUTS)
            assert_equal(signed["complete"], False)
            assert_equal([(error["txid"], error["vout"]) for error in signed["errors"]], [(INPUTS[0]["txid"], INPUTS[0]["vout"])])
            decoded = self.nodes[0].decoderawtransaction(signed["hex"])
            assert_equal(decoded["vin"][0]["scriptSig"]["hex"], tx.vin[0].scriptSig.hex())
            if with_witness:
                assert_equal(decoded["vin"][0]["txinwitness"], [item.hex() for item in stack])
            else:
                assert_equal(decoded["vin"][0]["witness_missing"], True)
            assert decoded["vin"][1]["scriptSig"]["hex"] != ""
        # Where witnesses are not scheduled, no scriptSig is a commitment: it is signed over
        self.restart_node(1, extra_args=["-vbparams=pqai2:-2:999999999999:0:1:1:1:5:0"])
        signed = self.nodes[1].signrawtransactionwithkey(tx.serialize_without_witness().hex(), privKeys, INPUTS)
        self.assert_signing_completed_successfully(signed)
        assert tx_from_hex(signed["hex"]).vin[0].scriptSig != tx.vin[0].scriptSig
        # but an input whose coin is not found is left as it is, as any other
        unknown = {"txid": "ee" * 32, "vout": 0}
        with_unknown = tx_from_hex(self.nodes[1].createrawtransaction(INPUTS + [unknown], OUTPUTS))
        with_unknown.vin[0].scriptSig = tx.vin[0].scriptSig
        with_unknown.vin[2].scriptSig = witness_commitment_script([b"\x05"])
        signed = self.nodes[1].signrawtransactionwithkey(with_unknown.serialize().hex(), privKeys, INPUTS)
        assert_equal(signed["complete"], False)
        assert_equal([(error["txid"], error["vout"], error["scriptSig"], error["error"]) for error in signed["errors"]],
                     [(unknown["txid"], unknown["vout"], with_unknown.vin[2].scriptSig.hex(), "Input not found or already spent")])
        assert_equal(tx_from_hex(signed["hex"]).vin[2].scriptSig, with_unknown.vin[2].scriptSig)
        assert tx_from_hex(signed["hex"]).vin[0].scriptSig != with_unknown.vin[0].scriptSig

    def invalid_sighashtype_test(self):
        self.log.info("Test signing transaction with invalid sighashtype")
        tx = self.nodes[0].createrawtransaction(INPUTS, OUTPUTS)
        privkeys = [self.nodes[0].get_deterministic_priv_key().key]
        assert_raises_rpc_error(-8, "'all' is not a valid sighash parameter.", self.nodes[0].signrawtransactionwithkey, tx, privkeys, sighashtype="all")

    def invalid_private_key_and_tx(self):
        self.log.info("Test signing transaction with an invalid private key")
        tx = self.nodes[0].createrawtransaction(INPUTS, OUTPUTS)
        privkeys = ["123"]
        assert_raises_rpc_error(-5, "Invalid private key", self.nodes[0].signrawtransactionwithkey, tx, privkeys)
        self.log.info("Test signing transaction with an invalid tx hex")
        privkeys = [self.nodes[0].get_deterministic_priv_key().key]
        assert_raises_rpc_error(-22, "TX decode failed. Make sure the tx has at least one input.", self.nodes[0].signrawtransactionwithkey, tx + "00", privkeys)

    def run_test(self):
        self.successful_signing_test()
        self.witness_input_test()
        self.invalid_sighashtype_test()
        self.invalid_private_key_and_tx()


if __name__ == '__main__':
    SignRawTransactionWithKeyTest().main()
