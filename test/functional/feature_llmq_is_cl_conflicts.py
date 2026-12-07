#!/usr/bin/env python3
# Copyright (c) 2015-2025 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

'''
feature_llmq_is_cl_conflicts.py

Checks conflict handling between ChainLocks and InstantSend

'''

import contextlib
from io import BytesIO

from test_framework.blocktools import create_block_with_mnpayments
from test_framework.messages import CInv, hash256, msg_clsig, msg_getdata, msg_inv, msg_isdlock, ser_string, tx_from_hex, uint256_from_str
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


DKG_INTERVAL = 24  # llmq_test_dip0024


class TestP2PConn(P2PInterface):
    def __init__(self):
        super().__init__()
        self.clsigs = {}
        self.islocks = {}

    def send_clsig(self, clsig):
        hash = uint256_from_str(hash256(clsig.serialize()))
        self.clsigs[hash] = clsig

        inv = msg_inv([CInv(29, hash)])
        self.send_message(inv)

    def send_isdlock(self, isdlock):
        hash = uint256_from_str(hash256(isdlock.serialize()))
        self.islocks[hash] = isdlock

        inv = msg_inv([CInv(31, hash)])
        self.send_message(inv)

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.hash in self.clsigs:
                self.send_message(self.clsigs[inv.hash])
            if inv.hash in self.islocks:
                self.send_message(self.islocks[inv.hash])

    def on_isdlock(self, message):
        self.islocks[uint256_from_str(hash256(message.serialize()))] = message


class LLMQ_IS_CL_Conflicts(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(5, 4)
        self.set_dash_llmq_test_params(4, 4)
        self.delay_v20_and_mn_rr(2000)
        self.supports_cli = False

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        self.test_node = self.nodes[0].add_p2p_connection(TestP2PConn())

        self.nodes[0].sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()

        self.mine_cycle_quorum()

        # mine single block, wait for chainlock
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        self.wait_for_chainlocked_block_all_nodes(self.nodes[0].getbestblockhash())

        self.test_isdlock_encoding()
        self.test_retired_quorum_islock()

        self.test_chainlock_overrides_islock(False)
        self.test_chainlock_overrides_islock(True, False)
        self.test_chainlock_overrides_islock(True, True)
        self.test_chainlock_overrides_islock_overrides_nonchainlock()

    def test_isdlock_encoding(self):
        node = self.nodes[0]
        network = self.nodes[1:]

        def isolate():
            self.isolate_node(0)
            node.disconnect_p2ps()
            node.setnetworkactive(True)

        def decode(encoded):
            lock = msg_isdlock()
            lock.deserialize(BytesIO(bytes.fromhex(encoded)))
            return lock

        def network_lock(node_has_tx=True):
            rawtx = self.create_raw_tx(node, node, 1, 1, 100)['hex']
            txid = network[0].sendrawtransaction(rawtx)
            self.wait_for_instantlock(txid, nodes=network)
            if node_has_tx:
                node.sendrawtransaction(rawtx)
            return txid, network[0].getislocks([txid])[0]['hex']

        def check_rejected(txid, encoded, modified):
            modified_hash = uint256_from_str(hash256(modified.serialize()))
            listener = node.add_p2p_connection(TestP2PConn())
            sender = node.add_p2p_connection(P2PInterface())
            relay = node.add_p2p_connection(P2PInterface())
            marker_txid, marker = network_lock()
            # Peers that predate these checks relay such locks, so the sender is not penalized.
            with node.assert_debug_log([], unexpected_msgs=["Misbehaving"]):
                # Both are verified in one batch: the altered copy must not cost the sender its valid lock.
                node.setinstantsendworkeractive(False)
                sender.send_message(modified)
                sender.send_and_ping(decode(marker))
                # A lock that waits for its first verification is not served.
                listener.send_and_ping(msg_getdata([CInv(31, modified_hash)]))
                node.setinstantsendworkeractive(True)
                self.wait_for_instantlock(marker_txid, nodes=[node], skip_sync=True)

                original = decode(encoded)
                original_hash = uint256_from_str(hash256(original.serialize()))
                relay.send_and_ping(original)
                self.wait_for_instantlock(txid, nodes=[node], skip_sync=True)
                assert_equal(node.getislocks([txid])[0]['hex'], encoded)

                def received_original():
                    self.bump_mocktime(1)
                    return original_hash in listener.islocks

                # The original goes through a later batch, so by then every pass over the altered copy is done.
                self.wait_until(received_original)
            assert_equal(listener.islocks[original_hash].serialize().hex(), encoded)
            assert modified_hash not in listener.islocks
            node.disconnect_p2ps()

        isolate()

        self.log.info("Reject a lock with a different nVersion and relay the original encoding")
        txid, encoded = network_lock()
        modified = decode(encoded)
        modified.nVersion = 2
        check_rejected(txid, encoded, modified)

        self.log.info("Reject a lock whose cycleHash names the next cycle, which has no quorums yet")
        height = network[0].getblockcount()
        next_cycle = height - height % DKG_INTERVAL + DKG_INTERVAL
        self.generate(network[0], next_cycle + 1 - height, sync_fun=lambda: self.sync_blocks(network))
        for height in range(node.getblockcount() + 1, network[0].getblockcount() + 1):
            assert_equal(node.submitblock(network[0].getblock(network[0].getblockhash(height), 0)), None)
        txid, encoded = network_lock()
        modified = decode(encoded)
        next_cycle_hash = int(network[0].getblockhash(next_cycle), 16)
        assert modified.cycleHash != next_cycle_hash
        modified.cycleHash = next_cycle_hash
        check_rejected(txid, encoded, modified)

        self.log.info("Reject an older lock whose cycleHash names a later cycle that has quorums")
        # The node must not mine the transaction: a lock for a ChainLocked transaction is dropped anyway.
        txid, encoded = network_lock(node_has_tx=False)
        for i in range(1, self.num_nodes):
            self.connect_nodes(0, i)
        self.sync_blocks()
        self.mine_cycle_quorum()

        isolate()
        node.sendrawtransaction(network[0].getrawtransaction(txid))
        current = decode(network_lock()[1])
        modified = decode(encoded)
        assert modified.cycleHash != current.cycleHash
        modified.cycleHash = current.cycleHash
        check_rejected(txid, encoded, modified)

        self.log.info("A canonical lock with a forged signature is still penalized, and its peer's valid locks are kept")
        forger = node.add_p2p_connection(P2PInterface())
        valid = []
        for _ in range(8):
            rawtx = self.create_raw_tx(node, node, 1, 1, 100)['hex']
            network[0].sendrawtransaction(rawtx)
            valid.append((node.sendrawtransaction(rawtx), self.create_isdlock(rawtx)))
        # Signatures are checked 8 locks at a time, in no particular order. With as many forged locks as valid
        # ones, some valid lock practically always shares a group with a forged one or comes after one.
        node.setinstantsendworkeractive(False)
        for _, lock in valid:
            current.txid += 1
            forger.send_message(current)
            forger.send_message(lock)
        forger.sync_with_ping()
        # A batch scores its peer once, however many of its locks are forged.
        with node.assert_debug_log(["(0 -> 20)"], unexpected_msgs=["(20 -> 40)"], timeout=10):
            node.setinstantsendworkeractive(True)
            for valid_txid, _ in valid:
                self.wait_for_instantlock(valid_txid, nodes=[node], skip_sync=True)
        forger.sync_with_ping()

        def forger_disconnected():
            current.txid += 1
            with contextlib.suppress(IOError):
                forger.send_message(current)
            return not forger.is_connected

        self.wait_until(forger_disconnected)

        for i in range(1, self.num_nodes):
            self.connect_nodes(0, i)
        self.sync_all()
        self.test_node = node.add_p2p_connection(TestP2PConn())

    def test_retired_quorum_islock(self):
        node = self.nodes[0]

        def unsent_lock():
            rawtx = self.create_raw_tx(node, node, 1, 1, 100)['hex']
            tx = tx_from_hex(rawtx)
            node.lockunspent(False, [{"txid": f"{txin.prevout.hash:064x}", "vout": txin.prevout.n} for txin in tx.vin])
            return rawtx, tx.rehash(), self.create_isdlock(rawtx)

        old_rawtx, old_txid, old_lock = unsent_lock()
        kept_rawtx, kept_txid, kept_lock = unsent_lock()
        with node.assert_debug_log([f"ProcessInstantSendLock -- txid={kept_txid}"], timeout=10):
            node.add_p2p_connection(P2PInterface()).send_and_ping(kept_lock)
        self.mine_cycle_quorum()
        prev_rawtx, prev_txid, prev_lock = unsent_lock()
        self.mine_cycle_quorum()
        self.generate(node, 1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())

        self.isolate_node(0)
        node.disconnect_p2ps()
        node.setnetworkactive(True)
        peer = node.add_p2p_connection(P2PInterface())

        self.log.info("A lock by a quorum of the previous cycle is taken")
        peer.send_and_ping(prev_lock)
        node.sendrawtransaction(prev_rawtx)
        self.wait_for_instantlock(prev_txid, nodes=[node], skip_sync=True)

        self.log.info("A lock by a quorum two cycles older than the ChainLocked tip is not taken, and nobody is scored")
        marker_rawtx, marker_txid, marker_lock = unsent_lock()
        with node.assert_debug_log(["quorum retired"], unexpected_msgs=["Misbehaving"]):
            node.sendrawtransaction(old_rawtx)
            node.sendrawtransaction(marker_rawtx)
            peer.send_message(old_lock)
            peer.send_and_ping(marker_lock)
            self.wait_for_instantlock(marker_txid, nodes=[node], skip_sync=True)
            assert not node.getrawtransaction(old_txid, True)['instantlock']
            assert_equal(node.getislocks([old_txid])[0], "None")

        self.log.info("A lock taken before its quorum retired still binds")
        node.sendrawtransaction(kept_rawtx)
        self.wait_for_instantlock(kept_txid, nodes=[node], skip_sync=True)
        kept = tx_from_hex(kept_rawtx)
        conflict = node.signrawtransactionwithwallet(node.createrawtransaction(
            [{"txid": f"{kept.vin[0].prevout.hash:064x}", "vout": kept.vin[0].prevout.n}],
            {node.getnewaddress(): 0.5}))['hex']
        assert_raises_rpc_error(-26, "tx-txlock-conflict", node.sendrawtransaction, conflict)

        node.disconnect_p2ps()
        for i in range(1, self.num_nodes):
            self.connect_nodes(0, i)
        self.sync_blocks()
        # The transactions reached node0 alone while it was isolated. Mine them there once the unlocked one is
        # old enough, then let the masternodes see them as old enough to ChainLock again.
        self.bump_mocktime(601)
        block = self.generate(node, 1)[0]
        assert {old_txid, kept_txid, prev_txid, marker_txid} <= set(node.getblock(block)['tx'])
        self.bump_mocktime(601)
        self.generate(node, 1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.test_node = node.add_p2p_connection(TestP2PConn())

    def test_chainlock_overrides_islock(self, test_block_conflict, mine_confllicting=False):
        if not test_block_conflict:
            assert not mine_confllicting

        # create three raw TXs, they will conflict with each other
        rawtx1 = self.create_raw_tx(self.nodes[0], self.nodes[0], 1, 1, 100)['hex']
        rawtx2 = self.create_raw_tx(self.nodes[0], self.nodes[0], 1, 1, 100)['hex']
        rawtx1_obj = tx_from_hex(rawtx1)
        rawtx2_obj = tx_from_hex(rawtx2)

        rawtx1_txid = self.nodes[0].sendrawtransaction(rawtx1)
        rawtx2_txid = hash256(bytes.fromhex(rawtx2))[::-1].hex()

        # Create a chained TX on top of tx1
        inputs = []
        n = 0
        for out in rawtx1_obj.vout:
            if out.nValue == 100000000:
                inputs.append({"txid": rawtx1_txid, "vout": n})
            n += 1
        rawtx4 = self.nodes[0].createrawtransaction(inputs, {self.nodes[0].getnewaddress(): 0.999})
        rawtx4 = self.nodes[0].signrawtransactionwithwallet(rawtx4)['hex']
        rawtx4_txid = self.nodes[0].sendrawtransaction(rawtx4)

        # wait for transactions to propagate
        self.wait_for_instantlock(rawtx1_txid, rawtx4_txid)

        block = create_block_with_mnpayments(self.mninfo, self.nodes[0], [rawtx2_obj])
        if test_block_conflict:
            # The block shouldn't be accepted/connected but it should be known to node 0 now
            submit_result = self.nodes[0].submitblock(block.serialize().hex())
            assert submit_result == "conflict-tx-lock"

        cl = self.create_chainlock(self.nodes[0].getblockcount() + 1, block)

        if mine_confllicting:
            # Make sure we won't sent clsig too early
            islock_tip = self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks())[-1]

        self.test_node.send_clsig(cl)

        for node in self.nodes:
            self.wait_for_best_chainlock(node, block.hash)
        if test_block_conflict:
            # Nodes know the best ChainLock before enforcing it reconnects the block
            self.wait_for_chainlocked_block_all_nodes(block.hash)

        self.sync_blocks()

        if mine_confllicting:
            # The tip with IS-locked txes should be marked conflicting now
            found1 = False
            found2 = False
            for tip in self.nodes[0].getchaintips(2):
                if tip["hash"] == islock_tip:
                    assert tip["status"] == "conflicting"
                    found1 = True
                elif tip["hash"] == block.hash:
                    assert tip["status"] == "active"
                    found2 = True
            assert found1 and found2

        # At this point all nodes should be in sync and have the same "best chainlock"

        submit_result = self.nodes[1].submitblock(block.serialize().hex())
        if test_block_conflict:
            # Node 1 should receive the block from node 0 and should not accept it again via submitblock
            assert submit_result == "duplicate"
        else:
            # The block should get accepted now, and at the same time prune the conflicting ISLOCKs
            assert submit_result is None

        self.wait_for_chainlocked_block_all_nodes(block.hash)

        # Create a chained TX on top of tx2
        inputs = []
        n = 0
        for out in rawtx2_obj.vout:
            if out.nValue == 100000000:
                inputs.append({"txid": rawtx2_txid, "vout": n})
            n += 1
        rawtx5 = self.nodes[0].createrawtransaction(inputs, {self.nodes[0].getnewaddress(): 0.999})
        rawtx5 = self.nodes[0].signrawtransactionwithwallet(rawtx5)['hex']
        rawtx5_txid = self.nodes[0].sendrawtransaction(rawtx5)
        # wait for the transaction to propagate
        self.wait_for_instantlock(rawtx5_txid)

        if mine_confllicting:
            # Lets verify that the ISLOCKs got pruned and conflicting txes were mined but never confirmed
            for node in self.nodes:
                rawtx = node.getrawtransaction(rawtx1_txid, True)
                assert not rawtx['chainlock']
                assert not rawtx['instantlock']
                assert not rawtx['instantlock_internal']
                assert_equal(rawtx['confirmations'], 0)
                assert_equal(rawtx['height'], -1)
                rawtx = node.getrawtransaction(rawtx4_txid, True)
                assert not rawtx['chainlock']
                assert not rawtx['instantlock']
                assert not rawtx['instantlock_internal']
                assert_equal(rawtx['confirmations'], 0)
                assert_equal(rawtx['height'], -1)
                rawtx = node.getrawtransaction(rawtx2_txid, True)
                assert rawtx['chainlock']
                assert rawtx['instantlock']
                assert not rawtx['instantlock_internal']
        else:
            # Lets verify that the ISLOCKs got pruned
            for node in self.nodes:
                assert_raises_rpc_error(-5, "No such mempool or blockchain transaction", node.getrawtransaction, rawtx1_txid, True)
                assert_raises_rpc_error(-5, "No such mempool or blockchain transaction", node.getrawtransaction, rawtx4_txid, True)
                rawtx = node.getrawtransaction(rawtx2_txid, True)
                assert rawtx['chainlock']
                assert rawtx['instantlock']
                assert not rawtx['instantlock_internal']

    def test_chainlock_overrides_islock_overrides_nonchainlock(self):
        # create two raw TXs, they will conflict with each other
        rawtx1 = self.create_raw_tx(self.nodes[0], self.nodes[0], 1, 1, 100)['hex']
        rawtx2 = self.create_raw_tx(self.nodes[0], self.nodes[0], 1, 1, 100)['hex']

        rawtx1_txid = hash256(bytes.fromhex(rawtx1))[::-1].hex()
        rawtx2_txid = hash256(bytes.fromhex(rawtx2))[::-1].hex()

        # Create an ISLOCK but don't broadcast it yet
        isdlock = self.create_isdlock(rawtx2)

        # Ensure spork uniqueness in multiple function runs
        self.bump_mocktime(1)
        # Disable ChainLocks to avoid accidental locking
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        self.wait_for_sporks_same()

        # Send tx1, which will later conflict with the ISLOCK
        self.nodes[0].sendrawtransaction(rawtx1)

        # fast forward 11 minutes, so that the TX is considered safe and included in the next block
        self.bump_mocktime(int(60 * 11))

        # Mine the conflicting TX into a block
        good_tip = self.nodes[0].getbestblockhash()
        self.generate(self.nodes[0], 2)

        # Assert that the conflicting tx got mined and the locked TX is not valid
        assert self.nodes[0].getrawtransaction(rawtx1_txid, True)['confirmations'] > 0
        assert_raises_rpc_error(-25, "bad-txns-inputs-missingorspent", self.nodes[0].sendrawtransaction, rawtx2)

        # Create the block and the corresponding clsig but do not relay clsig yet
        cl_block = create_block_with_mnpayments(self.mninfo, self.nodes[0])
        cl = self.create_chainlock(self.nodes[0].getblockcount() + 1, cl_block)
        self.nodes[0].submitblock(cl_block.serialize().hex())
        self.sync_all()
        assert self.nodes[0].getbestblockhash() == cl_block.hash

        # Send the ISLOCK, which should result in the last 2 blocks to be disconnected,
        # even though the nodes don't know the locked transaction yet
        self.test_node.send_isdlock(isdlock)
        for node in self.nodes:
            self.wait_until(lambda: node.getbestblockhash() == good_tip, timeout=10)
            # islock for tx2 is incomplete, tx1 should return in mempool now that blocks are disconnected
            assert rawtx1_txid in set(node.getrawmempool())

        # Should drop tx1 and accept tx2 because there is an isdlock waiting for it
        self.nodes[0].sendrawtransaction(rawtx2)
        # bump mocktime to force tx relay
        self.wait_for_instantlock(rawtx2_txid)

        # Should not allow competing txes now
        assert_raises_rpc_error(-26, "tx-txlock-conflict", self.nodes[0].sendrawtransaction, rawtx1)

        islock_tip = self.generate(self.nodes[0], 1)[0]

        self.wait_for_instantlock(rawtx2_txid, skip_sync=True)
        for node in self.nodes:
            assert_equal(node.getrawtransaction(rawtx2_txid, True)['confirmations'], 1)
            assert_equal(node.getbestblockhash(), islock_tip)

        # Check that the CL-ed block overrides the one with islocks
        # Accept ChainLocks without signing any, so no node locks the islock-ed tip, and let every node
        # see the spork before the clsig: a node that is still disabled drops it
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 1)
        self.wait_for_sporks_same()
        self.test_node.send_clsig(cl)
        for node in self.nodes:
            self.wait_for_chainlocked_block(node, cl_block.hash)
            # Previous tip should be marked as conflicting now
            assert_equal(node.getchaintips(2)[1]["status"], "conflicting")

    def create_chainlock(self, height, block):
        request_id_buf = ser_string(b"clsig") + height.to_bytes(4, "little")
        request_id = hash256(request_id_buf)[::-1].hex()
        message_hash = block.hash

        recSig = self.get_recovered_sig(request_id, message_hash)
        clsig = msg_clsig(height, block.sha256, bytes.fromhex(recSig['sig']))
        return clsig

if __name__ == '__main__':
    LLMQ_IS_CL_Conflicts().main()
