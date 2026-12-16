#!/usr/bin/env python3
# Copyright (c) 2025-2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Recover ChainLocks after a reorg or from coinbase signatures without a new CLSIG message."""

from test_framework.messages import CInv, MSG_CLSIG, from_hex, hash256, msg_clsig, msg_inv, uint256_from_str
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync


class LLMQChainLocksAutomaticTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 1)
        self.set_dash_llmq_test_params(1, 1)
        self.delay_v20_and_mn_rr(height=200)
        self.extra_args[1].append("-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        self.activate_v20(expected_activation_height=200)
        self.nodes[0].sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        receiver, producer = self.nodes
        self.test_deferred_chainlock_reorg(receiver, producer)

        self.log.info("Deliver only raw blocks to the isolated node over RPC")
        signed_hash = self.generate(producer, 1, sync_fun=self.no_op)[0]
        self.wait_for_chainlocked_block(producer, signed_hash)
        expected = producer.getbestchainlock()
        assert_equal(expected["blockhash"], signed_hash)
        assert_equal(receiver.submitblock(producer.getblock(signed_hash, 0)), None)
        assert receiver.getbestchainlock()["height"] < expected["height"]

        # Stop signing so every subsequent coinbase repeats the same signature.
        self.bump_mocktime(1)
        producer.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 1)
        assert_equal(producer.spork("show")["SPORK_19_CHAINLOCKS_ENABLED"], 1)
        carrier = self.generate(producer, 1, sync_fun=self.no_op)[0]
        cbtx = producer.getblock(carrier, 2)["cbTx"]
        assert_equal(cbtx["bestCLHeightDiff"], 0)
        assert_equal(cbtx["bestCLSignature"], expected["signature"])
        assert_equal(receiver.submitblock(producer.getblock(carrier, 0)), None)
        self.wait_for_chainlocked_block(receiver, signed_hash)
        assert_equal(receiver.getbestchainlock(), expected)
        assert_equal(receiver.getconnectioncount(), 0)

        self.log.info("Recover a nonzero-offset ChainLock after restart")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-connect=0"])
        receiver.setnetworkactive(False)
        force_finish_mnsync(receiver)
        carrier = self.generate(producer, 1, sync_fun=self.no_op)[0]
        cbtx = producer.getblock(carrier, 2)["cbTx"]
        assert_equal(cbtx["bestCLHeightDiff"], 1)
        assert_equal(cbtx["height"] - cbtx["bestCLHeightDiff"] - 1, expected["height"])
        assert_equal(receiver.submitblock(producer.getblock(carrier, 0)), None)
        self.wait_for_chainlocked_block(receiver, signed_hash)
        assert_equal(receiver.getbestchainlock(), expected)
        assert_equal(receiver.getconnectioncount(), 0)

        self.log.info("Repeated coinbase signatures leave the best ChainLock unchanged")
        carrier = self.generate(producer, 1, sync_fun=self.no_op)[0]
        assert_equal(receiver.submitblock(producer.getblock(carrier, 0)), None)
        receiver.syncwithvalidationinterfacequeue()
        assert_equal(receiver.getbestchainlock(), expected)

        self.log.info("Normal ChainLock relay continues after reconnection")
        self.reconnect_isolated_node(0, 1)
        self.bump_mocktime(1)
        producer.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.sync_blocks()
        block_hash = self.generate(producer, 1)[0]
        self.wait_for_chainlocked_block_all_nodes(block_hash)

    def test_deferred_chainlock_reorg(self, receiver, producer):
        self.log.info("Retry a deferred ChainLock after switching to the branch with its signing quorum")
        self.isolate_node(0)
        fork_height = receiver.getblockcount()
        self.mine_quorum_single_member(nodes=[producer])
        self.wait_for_chainlocked_block(producer, producer.getbestblockhash())
        expected = producer.getbestchainlock()
        blocks = [producer.getblockhash(h) for h in range(fork_height + 1, expected["height"] + 1)]
        for block_hash in blocks:
            receiver.submitheader(producer.getblockheader(block_hash, False))
        receiver.setnetworkactive(True)
        sender = receiver.add_p2p_connection(P2PInterface())
        clsig = from_hex(msg_clsig(), expected["hex"])
        inv = CInv(MSG_CLSIG, uint256_from_str(hash256(clsig.serialize())))
        sender.send_message(msg_inv([inv]))
        sender.wait_for_getdata([inv.hash])
        sender.send_and_ping(clsig)
        receiver.disconnect_p2ps()
        self.isolate_node(0)

        # Reach the signing start on a fork without the quorum, then switch to the longer branch.
        signing_start = len(blocks) - 8
        self.generate(receiver, signing_start, sync_fun=self.no_op)
        receiver.syncwithvalidationinterfacequeue()
        assert_equal(receiver.quorum("list")["llmq_test"], [])
        assert_raises_rpc_error(-32603, "Unable to find any ChainLock", receiver.getbestchainlock)
        for block_hash in blocks[:signing_start + 1]:
            assert receiver.submitblock(producer.getblock(block_hash, 0)) in ("inconclusive", None)
        receiver.syncwithvalidationinterfacequeue()
        assert_equal(receiver.getbestblockhash(), blocks[signing_start])
        assert_equal(receiver.getbestchainlock(), expected)
        for block_hash in blocks[signing_start + 1:]:
            assert_equal(receiver.submitblock(producer.getblock(block_hash, 0)), None)
        self.wait_for_chainlocked_block_all_nodes(blocks[-1])


if __name__ == '__main__':
    LLMQChainLocksAutomaticTest().main()
