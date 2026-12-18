#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test coinbase payload version 6, which commits to the witnesses of a block, and when pqai2 is in force.

pqai2 (bit 17) is in force for a block only where pqai (bit 16) is active for it too. Here bit 17
becomes active first and bit 16 later: the payload version, the top-level "active" and "height" of
pqai2 in getdeploymentinfo and getblockchaininfo, and the rules of getblocktemplate follow the later
one, while "bip9" reports the deployment's own state. No transaction here has a witness.
"""

from test_framework.blocksize import block_from_template
from test_framework.messages import CCbTx, from_hex, tx_from_hex, witness_merkle_root
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

PQAI2_HEIGHT = 150
PQAI_HEIGHT = 170
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
    "-deprecatedrpc=softforks",
]
ARGS = COMMON_ARGS + [
    f"-vbparams=pqai:0:999999999999:{PQAI_HEIGHT}:10:8:6:5:0",
    f"-vbparams=pqai2:0:999999999999:{PQAI2_HEIGHT}:10:8:6:5:0",
]


class WitnessCommitmentTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [ARGS]

    def check_deployments(self, node):
        """What every interface says of pqai2 for the block after the tip"""
        height = node.getblockcount() + 1
        own_active = height >= PQAI2_HEIGHT
        in_force = height >= PQAI_HEIGHT
        for deployments in (node.getdeploymentinfo()["deployments"], node.getblockchaininfo()["softforks"]):
            pqai2 = deployments["pqai2"]
            assert_equal(pqai2["bip9"]["status_next"] == "active", own_active)
            assert_equal(pqai2["active"], in_force)
            assert_equal(pqai2.get("height"), PQAI_HEIGHT if in_force else None)
            assert_equal(deployments["pqai"]["active"], in_force)
        tmpl = node.getblocktemplate()
        assert_equal("pqai2" in tmpl["rules"], in_force)
        assert_equal("pqai" in tmpl["rules"], in_force)
        if own_active:
            assert "pqai2" not in tmpl["vbavailable"]
        cbtx = from_hex(CCbTx(), tmpl["coinbase_payload"])
        assert_equal(cbtx.nVersion, 6 if in_force else 4)
        return tmpl, cbtx

    def check_payload_versions(self, node):
        for height in range(PQAI_HEIGHT - 3, PQAI_HEIGHT + 2):
            payload = node.getblock(node.getblockhash(height))["cbTx"]
            assert_equal(payload["version"], 6 if height >= PQAI_HEIGHT else 4)

    def run_test(self):
        node = self.nodes[0]
        self.log.info("A node refuses to start where pqai2 is scheduled and pqai is never active")
        self.stop_node(0)
        node.assert_start_raises_init_error(
            extra_args=COMMON_ARGS + ["-vbparams=pqai:-2:999999999999"],
            expected_msg="Error: The pqai2 deployment is scheduled and pqai is never active",
            match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0)
        wallet = MiniWallet(node)

        self.log.info("Bit 17 activates alone; pqai2 is in force from the block for which bit 16 is active too")
        self.generate(wallet, PQAI2_HEIGHT - 5)
        while node.getblockcount() < PQAI_HEIGHT + 1:
            _, cbtx = self.check_deployments(node)
            self.generate(wallet, 1)
            block = node.getblock(node.getbestblockhash())
            assert_equal(block["cbTx"]["version"], cbtx.nVersion)
        self.check_deployments(node)

        self.log.info("A version 6 payload has the witness root and the fields of the BLS24-509 quorums")
        block = node.getblock(node.getbestblockhash(), 2)
        payload = block["cbTx"]
        assert_equal(payload["version"], 6)
        assert_equal(payload["bestCLScheme"], 0)
        assert_equal(payload["bestCLProof"], "")
        assert_equal(payload["bls24SwitchHeight"], 0)
        assert_equal(payload["merkleRootWitnesses"], "00" * 32)

        self.log.info("The miner's root is over the wtxids of the block's transactions, a leaf of zero for the coinbase")
        txids = [wallet.send_self_transfer(from_node=node)["txid"] for _ in range(3)]
        blockhash = self.generate(node, 1)[0]
        block = node.getblock(blockhash, 2)
        assert_equal(sorted(tx["txid"] for tx in block["tx"][1:]), sorted(txids))
        root = witness_merkle_root([tx_from_hex(tx["hex"]) for tx in block["tx"][1:]])
        assert_equal(int(block["cbTx"]["merkleRootWitnesses"], 16), root)

        self.log.info("generateblock commits to the transactions it is given")
        tx = wallet.create_self_transfer()["tx"]
        blockhash = self.generateblock(node, "raw(51)", [tx.serialize().hex()])["hash"]
        block = node.getblock(blockhash, 2)
        assert_equal(block["tx"][-1]["txid"], tx.rehash())
        assert_equal(int(block["cbTx"]["merkleRootWitnesses"], 16),
                     witness_merkle_root([tx_from_hex(tx["hex"]) for tx in block["tx"][1:]]))

        self.log.info("A block from a template with a transaction added")
        good = block_from_template(node, [wallet.create_self_transfer()["tx"]])
        assert_equal(node.submitblock(good.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), good.hash)

        self.log.info("A reorganisation across the first block for which pqai2 is in force, and a reindex")
        fork = node.getblockhash(PQAI_HEIGHT - 3)
        node.invalidateblock(fork)
        self.generate(node, 5)
        self.check_payload_versions(node)
        node.reconsiderblock(fork)
        assert_equal(node.getbestblockhash(), good.hash)
        for reindex in ("-reindex", "-reindex-chainstate"):
            self.restart_node(0, extra_args=ARGS + [reindex])
            self.wait_until(lambda: node.getbestblockhash() == good.hash)
            self.check_payload_versions(node)
            self.check_deployments(node)


if __name__ == '__main__':
    WitnessCommitmentTest().main()
