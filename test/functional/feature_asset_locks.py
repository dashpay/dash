#!/usr/bin/env python3

# Copyright (c) 2022-2025 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test Asset Lock and Asset Unlock transactions."""

import copy
import http.client
import subprocess
from contextlib import ExitStack
from decimal import Decimal
from io import BytesIO

from test_framework.asset_locks import (
    AssetLocksMixin,
    HEIGHT_DIFF_EXPIRING,
    blocks_in_one_day,
    llmq_type_test,
    tiny_amount,
)
from test_framework.blocktools import (
    create_block,
    create_coinbase,
)
from test_framework.authproxy import JSONRPCException
from test_framework.messages import (
    CAssetUnlockTx,
    CCoinJoinBroadcastTx,
    COIN,
    MSG_ASSET_UNLOCK,
    msg_dstx,
    msg_tx,
    tx_from_hex,
)
from test_framework.p2p import P2PInterface
from test_framework.script import hash160
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import DashTestFramework, throttled
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_greater_than_or_equal,
    assert_raises,
    assert_raises_rpc_error,
    softfork_active,
)
from test_framework.segwit_addr import encode_platform_p2pkh
from test_framework.wallet_util import generate_keypair

ASSET_UNLOCK_TX_TYPE = 9 # TRANSACTION_ASSET_UNLOCK


class InvListener(P2PInterface):
    def __init__(self):
        super().__init__()
        self.asset_unlock_invs = []

    def on_inv(self, message):
        for i in message.inv:
            if i.type == MSG_ASSET_UNLOCK:
                self.asset_unlock_invs.append(i.hash)


class AssetLocksTest(AssetLocksMixin, DashTestFramework):
    def set_test_params(self):
        self.set_asset_locks_test_params()
        self.mn_rr_height = 560

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def create_assetunlock_for_oldest_quorum(self, start_index, withdrawal, pubkey):
        expected_quorum_hash = self.nodes[0].quorum('list')['llmq_test_platform'][-1]
        # Quorum selection depends on the request ID. Scan 100 candidates to
        # avoid missing the target oldest quorum by chance.
        for index in range(start_index, start_index + 100):
            request_id = self.create_assetunlock_request_id(index)
            quorum_hash = self.mninfo[0].get_node(self).quorum("selectquorum", llmq_type_test, request_id)["quorumHash"]
            if quorum_hash == expected_quorum_hash:
                self.log.info(f"Selected asset unlock index={index} for oldest active quorum {expected_quorum_hash}")
                asset_unlock_tx = self.create_assetunlock(index, withdrawal, pubkey)
                asset_unlock_tx_payload = CAssetUnlockTx()
                asset_unlock_tx_payload.deserialize(BytesIO(asset_unlock_tx.vExtraPayload))
                assert_equal(format(asset_unlock_tx_payload.quorumHash, '064x'), expected_quorum_hash)
                return asset_unlock_tx, asset_unlock_tx_payload, expected_quorum_hash

        raise AssertionError("Unable to select oldest active platform quorum")

    def get_credit_pool_balance(self, node = None, block_hash = None):
        if node is None:
            node = self.nodes[0]

        if block_hash is None:
            block_hash = node.getbestblockhash()
        block = node.getblock(block_hash)
        return int(COIN * block['cbTx']['creditPoolBalance'])

    def validate_credit_pool_balance(self, expected = None, block_hash = None):
        for node in self.nodes:
            locked = self.get_credit_pool_balance(node=node, block_hash=block_hash)
            if expected is None:
                expected = locked
            else:
                assert_equal(expected, locked)
        self.log.info(f"Credit pool amount matched with '{expected}'")
        return expected

    def check_mempool_result(self, result_expected, tx, txid=None):
        """Wrapper to check result of testmempoolaccept on node_0's mempool"""
        result_expected['txid'] = txid or tx.rehash()
        result_expected['wtxid'] = tx.rehash()
        if result_expected['allowed']:
            result_expected['vsize'] = tx.get_vsize()

        result_test = self.nodes[0].testmempoolaccept([tx.serialize().hex()])
        for r in result_test:
            # Skip these checks for now
            if "fees" in r:
                r["fees"].pop("effective-feerate")
                r["fees"].pop("effective-includes")

        assert_equal([result_expected], result_test)
        self.check_mempool_size()

    def create_and_check_block(self, txes, expected_error = None):
        node_wallet = self.nodes[0]
        best_block_hash = node_wallet.getbestblockhash()
        best_block = node_wallet.getblock(best_block_hash)
        tip = int(best_block_hash, 16)
        height = best_block["height"] + 1
        block_time = best_block["time"] + 1

        cbb = create_coinbase(height, dip4_activated=True, v20_activated=True)
        gbt = node_wallet.getblocktemplate()
        cbb.vExtraPayload = bytes.fromhex(gbt["coinbase_payload"])
        cbb.rehash()
        block = create_block(tip, cbb, block_time, version=4)
        # Add quorum commitments from block template
        for tx_obj in gbt["transactions"]:
            tx = tx_from_hex(tx_obj["data"])
            if tx.nType == 6:
                block.vtx.append(tx)
        for tx in txes:
            block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        result = node_wallet.submitblock(block.serialize().hex())
        if result != expected_error:
            raise AssertionError('mining the block should have failed with error %s, but submitblock returned %s' % (expected_error, result))

    def wait_for_platform_quorum_connections(self):
        # Sig shares travel only between connected quorum members, and one queued to a duplicate
        # connection on its way out is lost
        bump_mocktime = throttled(lambda: self.bump_mocktime(1))

        def connected():
            bump_mocktime()
            for quorum_hash in self.nodes[0].quorum('list')['llmq_test_platform']:
                members = self.get_quorum_masternodes(quorum_hash, llmq_type_test)
                for mn in members:
                    others = {other.proTxHash for other in members if other is not mn}
                    peers = [p.get('verified_proregtx_hash') for p in mn.get_node(self).getpeerinfo()
                             if p.get('verified_proregtx_hash') in others]
                    if set(peers) != others or len(peers) != len(others):
                        return False
            return True
        self.wait_until(connected)

    def ensure_tx_is_not_mined(self, tx_id):
        try:
            for node in self.nodes:
                node.gettransaction(tx_id)
            raise AssertionError("Transaction should not be mined")
        except JSONRPCException as e:
            assert "Invalid or non-wallet transaction id" in e.error['message']

    def run_test(self):
        node_wallet = self.nodes[0]
        node = self.nodes[1]

        self.set_sporks()

        assert_equal(self.nodes[0].getdeploymentinfo()['deployments']['v20']['active'], True)

        for _ in range(2):
            self.dynamically_add_masternode(evo=True)

        self.mempool_size = 0

        privkey, pubkey = generate_keypair(wif=True)
        node_wallet.importprivkey(privkey)

        self.test_asset_locks(node_wallet, node, pubkey)
        self.test_asset_unlocks(node_wallet, node, pubkey)
        self.test_full_withdrawal(node_wallet, node, pubkey)
        self.test_mn_rr(node_wallet, node, pubkey)
        self.test_signing_quorum_age(node_wallet, node, pubkey)
        self.test_withdrawal_limits(node_wallet, node, pubkey)
        self.test_asset_unlock_v2(node_wallet, node, pubkey)
        # The masternodes signal pqai, which is active from height 750: the adaptive block size rules are in
        # force by now, and a block mined under them commits to their state
        assert softfork_active(node_wallet, 'pqai')
        assert_equal(node.getblockchaininfo()["blocksizelimit"], 2000000)
        assert_equal(node.getblock(node.getbestblockhash())["cbTx"]["version"], 5)
        self.test_non_standard(node_wallet, node, pubkey)
        self.test_replay_after_crash(node_wallet, node, pubkey)

    def test_asset_locks(self, node_wallet, node, pubkey):
        self.log.info("Testing asset lock...")
        locked_1 = 10 * COIN + 141421
        locked_2 = 10 * COIN + 314159

        coins = node_wallet.listunspent(query_options={'minimumAmount': Decimal(str(locked_2 / COIN))})
        coin = coins.pop()
        asset_lock_tx = self.create_assetlock(coin, locked_1, pubkey)


        self.check_mempool_result(tx=asset_lock_tx, result_expected={'allowed': True, 'fees': {'base': Decimal(str(tiny_amount / COIN))}})
        self.validate_credit_pool_balance(0)
        txid_in_block = self.send_tx(asset_lock_tx)
        rpc_tx = node.getrawtransaction(txid_in_block, 1)
        assert_equal(len(rpc_tx["assetLockTx"]["creditOutputs"]), 2)
        assert_equal(rpc_tx["assetLockTx"]["creditOutputs"][0]["valueSat"] + rpc_tx["assetLockTx"]["creditOutputs"][1]["valueSat"], locked_1)
        assert_equal(rpc_tx["assetLockTx"]["creditOutputs"][0]["scriptPubKey"]["hex"], key_to_p2pkh_script(pubkey).hex())
        assert_equal(rpc_tx["assetLockTx"]["creditOutputs"][1]["scriptPubKey"]["hex"], key_to_p2pkh_script(pubkey).hex())
        self.validate_credit_pool_balance(0)
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(self.get_credit_pool_balance(node=node), locked_1)
        self.log.info("Generate a number of blocks to ensure this is the longest chain for later in the test when we reconsiderblock")
        self.generate(node, 12)

        self.validate_credit_pool_balance(locked_1)

        # tx is mined, let's get blockhash
        self.log.info("Invalidate block with asset lock tx...")
        self.block_hash_1 = node_wallet.gettransaction(txid_in_block)['blockhash']
        for inode in self.nodes:
            inode.invalidateblock(self.block_hash_1)
            assert_equal(self.get_credit_pool_balance(node=inode), 0)
        self.generate(node, 3)
        self.validate_credit_pool_balance(0)
        self.log.info("Resubmit asset lock tx to new chain...")
        # NEW tx appears
        asset_lock_tx_2 = self.create_assetlock(coin, locked_2, pubkey)
        txid_in_block = self.send_tx(asset_lock_tx_2)
        self.generate(node, 1)
        self.validate_credit_pool_balance(locked_2)
        self.log.info("Reconsider old blocks...")
        for inode in self.nodes:
            inode.reconsiderblock(self.block_hash_1)
        self.validate_credit_pool_balance(locked_1)
        self.sync_all()

        self.log.info('Mine block with incorrect credit-pool value...')
        coin = coins.pop()
        extra_lock_tx = self.create_assetlock(coin, COIN, pubkey)
        self.create_and_check_block([extra_lock_tx], expected_error = 'bad-cbtx-assetlocked-amount')

        self.log.info("Mine IS quorum")
        if len(self.nodes[0].quorum('list')['llmq_test_instantsend']) == 0:
            self.mine_quorum(llmq_type_name='llmq_test_instantsend', expected_members=2, expected_connections=1, expected_contributions=2, expected_commitments=2, llmq_type=104)
        else:
            self.log.info("IS quorum exist")

        self.log.info("Mine a platform quorum")
        if len(self.nodes[0].quorum('list')['llmq_test_platform']) == 0:
            self.mine_quorum_2_nodes()
        else:
            self.log.info("Platform quorum exist")

        self.validate_credit_pool_balance(locked_1)

    def test_asset_unlocks(self, node_wallet, node, pubkey):
        self.log.info("Testing asset unlock...")
        # mine_quorum() does not wait for this node, whose height is read below
        self.sync_blocks()

        self.log.info("Generating several txes by same quorum....")
        locked = self.get_credit_pool_balance()

        self.validate_credit_pool_balance(locked)
        asset_unlock_tx = self.create_assetunlock(101, COIN, pubkey)
        asset_unlock_tx_late = self.create_assetunlock(102, COIN, pubkey)
        asset_unlock_tx_too_late = self.create_assetunlock(103, COIN, pubkey)
        asset_unlock_tx_too_big_fee = self.create_assetunlock(104, COIN, pubkey, fee=int(Decimal("0.1") * COIN))
        asset_unlock_tx_zero_fee = self.create_assetunlock(105, COIN, pubkey, fee=0)
        asset_unlock_tx_duplicate_index = copy.deepcopy(asset_unlock_tx)
        # modify this tx with duplicated index to make a hash of tx different, otherwise tx would be refused too early
        asset_unlock_tx_duplicate_index.vout[0].nValue += COIN
        too_late_height = node.getblockcount() + HEIGHT_DIFF_EXPIRING

        self.log.info("Mine block to empty mempool")
        self.bump_mocktime(10 * 60 + 1)
        self.generate(self.nodes[0], 1)

        self.check_mempool_result(tx=asset_unlock_tx, result_expected={'allowed': True, 'fees': {'base': Decimal(str(tiny_amount / COIN))}})
        self.check_mempool_result(tx=asset_unlock_tx_too_big_fee,
                result_expected={'allowed': False, 'reject-reason' : 'max-fee-exceeded'})
        self.check_mempool_result(tx=asset_unlock_tx_zero_fee,
                result_expected={'allowed': False, 'reject-reason' : 'bad-txns-assetunlock-fee-outofrange'})

        self.log.info("An asset unlock has no inputs to earn a coin age discount with, and is relayed at the lowest rate anyway")
        self.restart_node(1, extra_args=self.extra_args[1] + ["-minrelaytxfee=0.001"])
        unlock_size = asset_unlock_tx.get_vsize()
        for index, fee, result in ((106, unlock_size, {'allowed': True}),
                                   (107, unlock_size - 1, {'allowed': False, 'reject-reason': 'min relay fee not met'})):
            tx = self.create_assetunlock(index, COIN, pubkey, fee=fee)
            mempool_result = self.nodes[1].testmempoolaccept([tx.serialize().hex()])[0]
            assert_equal({key: mempool_result[key] for key in result}, result)
        self.restart_node(1)
        self.connect_nodes(1, 0)
        # not-verified is a correct error message when adding to mempool because Mempool knows nothing about CreditPool and indexes.
        # but the signature is invalid so far as we changed index without re-signing it by quorum
        self.check_mempool_result(tx=asset_unlock_tx_duplicate_index,
                result_expected={'allowed': False, 'reject-reason' : 'bad-assetunlock-not-verified'})

        self.log.info("Validating payload quorum selection")
        asset_unlock_tx_payload = CAssetUnlockTx()
        asset_unlock_tx_payload.deserialize(BytesIO(asset_unlock_tx.vExtraPayload))

        request_id = self.create_assetunlock_request_id(101)
        assert_equal(asset_unlock_tx_payload.quorumHash, int(self.mninfo[0].get_node(self).quorum("selectquorum", llmq_type_test, request_id)["quorumHash"], 16))

        txid = self.send_tx(asset_unlock_tx)

        self.log.info("Test RPC getassetunlockstatuses part I")
        tip = self.nodes[0].getblockcount()
        indexes_statuses_no_height = self.nodes[0].getassetunlockstatuses(["101", "102", "300"])
        assert_equal([{'index': 101, 'status': 'mempooled', 'instantlock': False}, {'index': 102, 'status': 'unknown'}, {'index': 300, 'status': 'unknown'}], indexes_statuses_no_height)
        indexes_statuses_height = self.nodes[0].getassetunlockstatuses(["101", "102", "300"], tip)
        assert_equal([{'index': 101, 'status': 'unknown'}, {'index': 102, 'status': 'unknown'}, {'index': 300, 'status': 'unknown'}], indexes_statuses_height)


        self.log.info("Test no IS for asset unlock...")
        self.nodes[0].sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.wait_for_sporks_same()

        assert_equal(node.getmempoolentry(txid)['fees']['base'], Decimal("0.0007"))
        is_id = node_wallet.sendtoaddress(node_wallet.getnewaddress(), 1)
        self.wait_for_instantlock(is_id)

        rawtx = node.getrawtransaction(txid, 1)
        rawtx_is = node.getrawtransaction(is_id, 1)
        assert_equal(rawtx["instantlock"], False)
        assert_equal(rawtx_is["instantlock"], True)
        assert_equal(rawtx["chainlock"], False)
        assert_equal(rawtx_is["chainlock"], False)
        assert not "confirmations" in rawtx
        assert not "confirmations" in rawtx_is
        self.log.info("Reset IS spork")
        self.set_sporks()

        assert "assetUnlockTx" in node.getrawtransaction(txid, 1)

        self.mempool_size += 2
        self.check_mempool_size()
        self.validate_credit_pool_balance(locked)
        self.generate(node, 1)
        rawtx = node.getrawtransaction(txid, 1)
        assert_equal(rawtx["confirmations"], 1)
        self.validate_credit_pool_balance(locked - COIN)
        self.mempool_size -= 2
        self.check_mempool_size()
        block_asset_unlock = node.getrawtransaction(asset_unlock_tx.rehash(), 1)['blockhash']
        self.log.info("Checking rpc `getblock` and `getblockstats` succeeds as they use own fee calculation mechanism")
        assert_equal(node.getblockstats(node.getblockcount())['maxfee'], tiny_amount)
        node.getblock(block_asset_unlock, 2)

        self.send_tx(asset_unlock_tx,
            expected_error = "Transaction already in block chain",
            reason = "double copy")

        self.log.info("Mining next quorum to check tx 'asset_unlock_tx_late' is still valid...")
        self.mine_quorum_2_nodes()
        self.log.info("Checking credit pool amount is same...")
        self.validate_credit_pool_balance(locked - 1 * COIN)
        self.check_mempool_result(tx=asset_unlock_tx_late, result_expected={'allowed': True, 'fees': {'base': Decimal(str(tiny_amount / COIN))}})
        self.log.info("Checking credit pool amount still is same...")
        self.validate_credit_pool_balance(locked - 1 * COIN)
        self.send_tx(asset_unlock_tx_late)
        self.generate(node, 1)
        self.validate_credit_pool_balance(locked - 2 * COIN)

        self.log.info("Generating many blocks to make quorum far behind (even still active)...")
        self.generate_batch(too_late_height - node.getblockcount() - 1)
        self.check_mempool_result(tx=asset_unlock_tx_too_late, result_expected={'allowed': True, 'fees': {'base': Decimal(str(tiny_amount / COIN))}})
        self.generate(node, 1)
        self.check_mempool_result(tx=asset_unlock_tx_too_late,
                result_expected={'allowed': False, 'reject-reason' : 'bad-assetunlock-too-late'})
        self.log.info("A peer relaying an unlock outside the tip's height window is not punished")
        # Validity depends on the tip, so an honest peer a block behind relays it. The
        # Misbehaving line is logged even for this whitelisted (noban) peer.
        late_peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(expected_msgs=["bad-assetunlock-too-late"], unexpected_msgs=["Misbehaving"]):
            late_peer.send_and_ping(msg_tx(asset_unlock_tx_too_late))
        node.disconnect_p2ps()

        block_to_reconsider = node.getbestblockhash()
        self.log.info("Test block invalidation with asset unlock tx...")
        for inode in self.nodes:
            inode.invalidateblock(block_asset_unlock)
        self.validate_credit_pool_balance(locked)
        self.generate_batch(25, sync_fun=lambda: self.sync_blocks())
        self.validate_credit_pool_balance(locked)
        for inode in self.nodes:
            inode.reconsiderblock(block_to_reconsider)
        self.validate_credit_pool_balance(locked - 2 * COIN)

        self.generate(node, 1)

        self.validate_credit_pool_balance(locked - 2 * COIN)
        self.validate_credit_pool_balance(block_hash=self.block_hash_1, expected=locked)

        self.log.info("Forcibly mine asset_unlock_tx_duplicate_index and ensure block is invalid")
        self.create_and_check_block([asset_unlock_tx_duplicate_index], expected_error = "bad-assetunlock-duplicated-index")

        self.log.info("Forcibly mine an asset unlock with a fresh index and a wrong signature and ensure block is invalid")
        # Reconsidering one node at a time, a node still on the other chain disconnects the peers that
        # announce the reconsidered one, which may be the platform quorum's only member connection
        self.wait_for_platform_quorum_connections()
        asset_unlock_tx_bad_sig = self.create_assetunlock(106, COIN, pubkey)
        asset_unlock_tx_bad_sig.vout[0].nValue += COIN
        asset_unlock_tx_bad_sig.rehash()
        self.create_and_check_block([asset_unlock_tx_bad_sig], expected_error = "bad-assetunlock-not-verified")

    def test_full_withdrawal(self, node_wallet, node, pubkey):
        self.log.info("Testing a withdrawal of the whole credit pool...")

        self.log.info("Too big withdrawal is expected to not be mined")
        asset_unlock_tx_full = self.create_assetunlock(201, 1 + self.get_credit_pool_balance(), pubkey)

        self.log.info("Checking that transaction with exceeding amount accepted by mempool...")
        # Mempool doesn't know about the size of the credit pool
        self.check_mempool_result(tx=asset_unlock_tx_full, result_expected={'allowed': True, 'fees': {'base': Decimal(str(tiny_amount / COIN))}})

        txid_in_block = self.send_tx(asset_unlock_tx_full)
        self.generate(node, 1)

        self.ensure_tx_is_not_mined(txid_in_block)

        self.log.info("Forcibly mine asset_unlock_tx_full and ensure block is invalid...")
        self.create_and_check_block([asset_unlock_tx_full], expected_error = "failed-creditpool-unlock-too-much")

        self.mempool_size += 1
        asset_unlock_tx_full = self.create_assetunlock(301, self.get_credit_pool_balance(), pubkey)
        self.check_mempool_result(tx=asset_unlock_tx_full, result_expected={'allowed': True, 'fees': {'base': Decimal(str(tiny_amount / COIN))}})

        txid_in_block = self.send_tx(asset_unlock_tx_full)
        expected_balance = (Decimal(self.get_credit_pool_balance()) - Decimal(tiny_amount))
        self.generate(node, 1)
        self.log.info("Check txid_in_block was mined")
        block = node.getblock(node.getbestblockhash())
        assert txid_in_block in block['tx']
        self.validate_credit_pool_balance(0)

        self.log.info(f"Check status of withdrawal and try to spend it")
        withdrawal_status = node_wallet.gettransaction(txid_in_block)
        assert_equal(withdrawal_status['amount'] * COIN, expected_balance)
        assert_equal(withdrawal_status['details'][0]['category'], 'platform-transfer')

        spend_withdrawal_hex = node_wallet.createrawtransaction([{'txid': txid_in_block, 'vout' : 0}], { node_wallet.getnewaddress() : (expected_balance - Decimal(tiny_amount)) / COIN})
        spend_withdrawal_hex = node_wallet.signrawtransactionwithwallet(spend_withdrawal_hex)['hex']
        spend_withdrawal = tx_from_hex(spend_withdrawal_hex)
        self.check_mempool_result(tx=spend_withdrawal, result_expected={'allowed': True, 'fees': {'base': Decimal(str(tiny_amount / COIN))}})
        spend_txid_in_block = self.send_tx(spend_withdrawal)

        self.generate(node, 1, sync_fun=self.no_op)
        block = node.getblock(node.getbestblockhash())
        assert spend_txid_in_block in block['tx']

        self.log.info("Fast forward until the too big withdrawal expires...")
        self.generate_batch(HEIGHT_DIFF_EXPIRING)
        self.mempool_size = 0
        self.check_mempool_size()
        self.mine_quorum_2_nodes()

        total = self.get_credit_pool_balance()
        coins = node_wallet.listunspent()
        # Below 10000 the allowed drop of a window is its 2000 floor, which does not grow with the pool
        while total <= 5000 * COIN:
            if len(coins) == 0:
                coins = node_wallet.listunspent(query_options={'minimumAmount': 1})
            coin = coins.pop()
            to_lock = int(coin['amount'] * COIN) - tiny_amount

            total += to_lock
            tx = self.create_assetlock(coin, to_lock, pubkey)
            self.send_tx_simple(tx)
            self.log.info(f"Collecting coins in pool... Collected {total}/{5000 * COIN}")
        self.sync_mempools()
        self.generate(node, 1)
        credit_pool_balance_1 = self.get_credit_pool_balance()
        assert_greater_than(credit_pool_balance_1, 5000 * COIN)

        tip = self.nodes[0].getblockcount()
        indexes_statuses_no_height = self.nodes[0].getassetunlockstatuses(["101", "102", "103"])
        assert_equal([{'index': 101, 'status': 'mined'}, {'index': 102, 'status': 'mined'}, {'index': 103, 'status': 'unknown'}], indexes_statuses_no_height)
        indexes_statuses_height = self.nodes[0].getassetunlockstatuses(["101", "102", "103"], tip)
        assert_equal([{'index': 101, 'status': 'chainlocked'}, {'index': 102, 'status': 'chainlocked'}, {'index': 103, 'status': 'unknown'}], indexes_statuses_height)

    def test_mn_rr(self, node_wallet, node, pubkey):
        self.log.info("Activate mn_rr...")
        locked = self.get_credit_pool_balance()
        self.activate_mn_rr()
        self.log.info(f'mn-rr height: {node.getblockcount()} credit: {self.get_credit_pool_balance()}')
        assert_equal(locked, self.get_credit_pool_balance())

        bt = node.getblocktemplate()
        platform_reward = bt['masternode'][0]['amount']
        assert_equal(bt['masternode'][0]['script'], '6a')  # empty OP_RETURN
        owner_reward = bt['masternode'][1]['amount']
        operator_reward = bt['masternode'][2]['amount'] if len(bt['masternode']) == 3 else 0
        all_mn_rewards = platform_reward + owner_reward + operator_reward
        assert_equal(all_mn_rewards, bt['coinbasevalue'] * 3 // 4)  # 75/25 mn/miner reward split
        assert_equal(platform_reward, all_mn_rewards * 375 // 1000)  # 0.375 platform share
        assert_equal(platform_reward, 112592247)
        assert_equal(locked, self.get_credit_pool_balance())
        self.generate(node, 1)
        locked += platform_reward
        assert_equal(locked, self.get_credit_pool_balance())

        coins = node_wallet.listunspent(query_options={'minimumAmount': 1})
        coin = coins.pop()
        self.send_tx(self.create_assetlock(coin, COIN, pubkey))
        locked += platform_reward + COIN
        self.generate(node, 1)
        assert_equal(locked, self.get_credit_pool_balance())

    def test_signing_quorum_age(self, node_wallet, node, pubkey):
        self.log.info("Testing how long the signing quorum of an asset unlock stays valid...")
        asset_unlock_tx, asset_unlock_tx_payload, quorumHash_str = self.create_assetunlock_for_oldest_quorum(501, COIN, pubkey)
        self.log.info("Check that Asset Unlock tx is valid for current quorum")
        self.check_mempool_result(tx=asset_unlock_tx, result_expected={'allowed': True, 'fees': {'base': Decimal(str(tiny_amount / COIN))}})

        assert quorumHash_str in node_wallet.quorum('list')['llmq_test_platform']
        self.log.info("Generate one more quorum to make signing quorum inactive but still valid")
        self.mine_quorum_2_nodes()
        assert quorumHash_str not in node_wallet.quorum('list')['llmq_test_platform']

        assert asset_unlock_tx_payload.requestedHeight + HEIGHT_DIFF_EXPIRING > node_wallet.getblockcount()
        self.check_mempool_result(tx=asset_unlock_tx, result_expected={'allowed': True, 'fees': {'base': Decimal(str(tiny_amount / COIN))}})

        self.log.info("Generate one more quorum after which signing quorum becomes too old")
        self.mine_quorum_2_nodes()
        self.check_mempool_result(tx=asset_unlock_tx, result_expected={'allowed': False, 'reject-reason': 'bad-assetunlock-too-old-quorum'})

    def test_withdrawal_limits(self, node_wallet, node, pubkey):
        self.log.info("Testing withdrawal limits...")
        # While the window start is older than mn_rr, the Platform reward of every new block adds to the limit
        self.generate_batch(blocks_in_one_day)
        self.mempool_size = node_wallet.getmempoolinfo()['size']
        self.log.info(f'height: {node.getblockcount()} credit: {self.get_credit_pool_balance()}')

        self.test_asset_locks_v2(node_wallet, node, pubkey)

        self.test_admissible_asset_unlock_ancestor_package(node_wallet, pubkey)

        self.log.info("The v24 limit is 20% of the balance one window ago, at least 2000, net of the window's drop")
        limit = self.check_v24_unlock_limit(node)
        assert_greater_than(limit, 2000 * COIN)

        # Far over the limit, so the rewards of the next blocks cannot make it minable while it
        # waits in the mempool next to the unlocks below
        asset_unlock_tx = self.create_assetunlock(620, limit + 100 * COIN, pubkey)
        txid_in_block = self.send_tx(asset_unlock_tx)
        self.log.info(f"{txid_in_block} should not be mined")
        tip_hash = self.generate(node, 1)[0]
        assert txid_in_block not in node.getblock(tip_hash)['tx']

        # The block grew the pool by the Platform reward, which is withdrawable on top
        limit = self.check_v24_unlock_limit(node)
        asset_unlock_tx = self.create_assetunlock(621, limit, pubkey)
        txid_in_block = self.send_tx(asset_unlock_tx)
        self.log.info(f"{txid_in_block} should be mined")
        tip_hash = self.generate(node, 1)[0]
        assert txid_in_block in node.getblock(tip_hash)['tx']

        self.log.info("Deposits inside the window refill the limit: a lock is withdrawable again at once")
        limit = self.check_v24_unlock_limit(node)
        # Only the flow of one block is left: the Platform reward the pool gained, less what the
        # window start moved
        lock_amount = 10 * COIN
        assert_greater_than(lock_amount // 2, limit)
        coin = node_wallet.listunspent(query_options={'minimumAmount': 11}).pop()
        lock_tx = self.create_assetlock(coin, lock_amount, pubkey, version=2)
        self.send_tx(lock_tx)
        self.generate(node, 1)
        refilled_limit = self.check_v24_unlock_limit(node)
        # The window start moved one block too, so the balance it compares against shifted by
        # that block's own flow; the lock itself is fully withdrawable again
        assert_greater_than_or_equal(refilled_limit, lock_amount + limit - 2 * COIN)
        assert_greater_than(refilled_limit, limit)
        asset_unlock_tx = self.create_assetunlock(623, refilled_limit, pubkey)
        txid_in_block = self.send_tx(asset_unlock_tx)
        self.log.info(f"{txid_in_block} should be mined")
        tip_hash = self.generate(node, 1)[0]
        assert txid_in_block in node.getblock(tip_hash)['tx']

        limit = self.check_v24_unlock_limit(node)
        # index 622 was skipped above so that this unlock, which is never mined, is the one the
        # ancestor package test below holds on to; far over the limit for the same reason as 620
        asset_unlock_tx = self.create_assetunlock(622, limit + 100 * COIN, pubkey)
        txid_in_block = self.send_tx(asset_unlock_tx)
        self.log.info(f"{txid_in_block} should not be mined")
        tip_hash = self.generate(node, 1)[0]
        assert txid_in_block not in node.getblock(tip_hash)['tx']

        self.test_asset_unlock_ancestor_package(node_wallet, asset_unlock_tx, txid_in_block)

    def check_v24_unlock_limit(self, node):
        tip = node.getblockcount()
        window_start = tip - blocks_in_one_day
        balance = self.get_credit_pool_balance()
        window_start_balance = self.get_credit_pool_balance(block_hash=node.getblockhash(window_start))
        allowed_drop = max(window_start_balance * 20 // 100, 2000 * COIN)
        expected_limit = min(max(allowed_drop - (window_start_balance - balance), 0), balance)
        expected = {
            'height': tip,
            'blockhash': node.getbestblockhash(),
            'balance': Decimal(balance) / COIN,
            'currentlimit': Decimal(expected_limit) / COIN,
            'window': {
                'blocks': blocks_in_one_day,
                'height': window_start,
                'balance': Decimal(window_start_balance) / COIN,
                'unlocked': node.getcreditpoolinfo()['window']['unlocked'],
            },
        }
        assert_equal(node.getcreditpoolinfo(), expected)
        assert_equal(node.getcreditpoolinfo(tip), expected)
        assert_raises_rpc_error(-8, "Block height out of range", node.getcreditpoolinfo, tip + 1)
        assert_raises_rpc_error(-8, "Block height out of range", node.getcreditpoolinfo, -1)
        return expected_limit

    def test_admissible_asset_unlock_ancestor_package(self, node_wallet, pubkey):
        self.log.info("Test an admissible Asset Unlock ancestor package")
        asset_unlock_tx = self.create_assetunlock(619, COIN, pubkey)
        asset_unlock_txid = self.send_tx(asset_unlock_tx)
        child_txid = self.create_asset_unlock_child(node_wallet, asset_unlock_tx, asset_unlock_txid)

        template_txids = {tx_from_hex(tx['data']).rehash() for tx in node_wallet.getblocktemplate()['transactions']}
        assert asset_unlock_txid in template_txids
        assert child_txid in template_txids

        tip_hash = self.generate(node_wallet, 1)[0]
        mined_txids = node_wallet.getblock(tip_hash)['tx']
        assert asset_unlock_txid in mined_txids
        assert child_txid in mined_txids

    def test_asset_unlock_ancestor_package(self, node_wallet, asset_unlock_tx, asset_unlock_txid):
        self.log.info("Test an Asset Unlock that exceeds the current limit as an ancestor package")
        child_txid = self.create_asset_unlock_child(node_wallet, asset_unlock_tx, asset_unlock_txid)

        template_txids = {tx_from_hex(tx['data']).rehash() for tx in node_wallet.getblocktemplate()['transactions']}
        assert asset_unlock_txid not in template_txids
        assert child_txid not in template_txids

    def test_asset_locks_v2(self, node_wallet, node, pubkey):
        self.log.info("Testing asset lock v2...")

        locked = self.get_credit_pool_balance()

        self.log.info("Test v2 mempool acceptance, sendtoaddress, v1 compat, validateaddress...")
        coins = node_wallet.listunspent(query_options={'minimumAmount': 1})

        # v2 via raw construction
        lock_tx_v2 = self.create_assetlock(coins.pop(), COIN, pubkey, version=2)
        self.check_mempool_result(tx=lock_tx_v2,
            result_expected={'allowed': True, 'fees': {'base': Decimal(str(tiny_amount / COIN))}})
        self.send_tx(lock_tx_v2)

        # v2 via sendtoaddress (two different platform addresses)
        platform_addr_from_key = encode_platform_p2pkh('tdash', hash160(pubkey))
        txid1 = node_wallet.sendtoaddress(platform_addr_from_key, 1.0)

        self.log.info("Test subtractfeefromamount for platform sendtoaddress")
        try:
            node_wallet.sendtoaddress(
                address=platform_addr_from_key,
                amount=1,
                subtractfeefromamount=True,
                fee_rate=1000,
            )
            raise AssertionError("subtracfeefromamount for platform address expected to generate error")
        except JSONRPCException as e:
            assert "subtractfeefromamount is not supported for Platform addresses" in e.error['message']

        self.log.info("Test a Platform recipient must get at least Platform's funding minimum")
        below_min_error = "Amount for a Platform address must be at least 0.00056"
        assert_raises_rpc_error(-6, below_min_error, node_wallet.sendtoaddress,
                                platform_addr_from_key, Decimal("0.00055999"))
        assert_raises_rpc_error(-6, below_min_error, node_wallet.sendmany, "",
                                {platform_addr_from_key: 0, node_wallet.getnewaddress(): 1})
        node_wallet.sendtoaddress(platform_addr_from_key, Decimal("0.00056"))

        val = node_wallet.validateaddress(platform_addr_from_key)
        assert_equal(val['isvalid'], True)
        assert_equal(val['isplatform'], True)

        # v1 still accepted post-v24
        lock_tx_v1 = self.create_assetlock(coins.pop(), COIN, pubkey, version=1)
        self.send_tx(lock_tx_v1)

        # mine all at once
        locked += node.getblocktemplate()['masternode'][0]['amount'] + 3 * COIN + 56000
        self.generate(node, 1)
        assert_equal(self.get_credit_pool_balance(), locked)

        # verify v2 raw tx JSON
        rpc_v2 = node.getrawtransaction(lock_tx_v2.rehash(), 1)
        assert_equal(rpc_v2['assetLockTx']['version'], 2)
        assert rpc_v2['assetLockTx']['creditOutputs'][0]['address'].startswith('tdash1')

        # verify v2 sendtoaddress tx JSON
        raw1 = node.getrawtransaction(txid1, 1)
        assert_equal(raw1['type'], 8)
        assert_equal(raw1['assetLockTx']['version'], 2)
        assert_equal(raw1['assetLockTx']['creditOutputs'][0]['valueSat'], COIN)
        assert_equal(raw1['assetLockTx']['creditOutputs'][0]['address'], platform_addr_from_key)
        assert any(vout['scriptPubKey']['type'] == 'nulldata' and vout['valueSat'] == COIN for vout in raw1['vout'])

        # verify v1 has no 'address' in JSON
        rpc_v1 = node.getrawtransaction(lock_tx_v1.rehash(), 1)
        assert_equal(rpc_v1['assetLockTx']['version'], 1)
        assert 'address' not in rpc_v1['assetLockTx']['creditOutputs'][0]

    def test_asset_unlock_v2(self, node_wallet, node, pubkey):
        self.log.info("Testing v2 asset unlocks with stable txids...")
        self.log.info("Enable InstantSend: version 2 unlocks are locked once they are minable within the limit")
        node_wallet.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.wait_for_sporks_same()

        # The withdrawal window is exhausted by test_withdrawal_limits, so v2 instances created here stay
        # unminable in the mempool until the window clears
        index = 800
        listener = node_wallet.add_p2p_connection(InvListener())
        # A peer at the current protocol version supplies the first instance; refreshes of the
        # withdrawal must still be announced to it later
        sender = node_wallet.add_p2p_connection(InvListener())
        unlock_a = self.create_assetunlock(index, COIN, pubkey, version=2)
        stable_txid = self.get_v2_txid(unlock_a)
        instance_a = unlock_a.rehash()
        assert stable_txid != instance_a

        sender.send_and_ping(msg_tx(unlock_a))
        self.wait_until(lambda: stable_txid in node_wallet.getrawmempool())
        self.sync_mempools()
        rpc_tx = node_wallet.getrawtransaction(stable_txid, 1)
        assert_equal(rpc_tx['txid'], stable_txid)
        assert_equal(rpc_tx['instanceHash'], instance_a)

        self.log.info("The v2 unlock is announced by instance hash")
        self.wait_until(lambda: int(instance_a, 16) in listener.asset_unlock_invs)

        self.log.info("Pending withdrawals exceed the limit, so the unlock is not locked while an ordinary tx is")
        pending = node_wallet.getmempoolinfo()['pendingassetunlocks']
        # the over-limit unlocks left by test_withdrawal_limits exceed a whole window's allowed drop
        info = node_wallet.getcreditpoolinfo()
        allowed_drop = max(info['window']['balance'] * 20 / 100, 2000)
        assert_greater_than(pending, allowed_drop)
        assert_greater_than(pending, info['currentlimit'])
        is_txid = node_wallet.sendtoaddress(node_wallet.getnewaddress(), 1)
        self.wait_for_instantlock(is_txid)
        assert_equal(node_wallet.getrawtransaction(stable_txid, 1)['instantlock'], False)
        assert_equal(node_wallet.getassetunlockstatuses([str(index)])[0], {'index': index, 'status': 'mempooled', 'instantlock': False})

        self.log.info("A second withdrawal refused on the limit is retried automatically once the window clears")
        retry_index = 801
        unlock_retry = self.create_assetunlock(retry_index, COIN, pubkey, version=2)
        retry_txid = self.get_v2_txid(unlock_retry)
        assert_equal(self.send_tx_simple(unlock_retry), retry_txid)
        self.sync_mempools()
        assert_equal(node_wallet.getrawtransaction(retry_txid, 1)['instantlock'], False)

        self.log.info("Spend the unmined v2 unlock by its stable txid")
        child_value = Decimal(unlock_a.vout[0].nValue - tiny_amount) / COIN
        child_hex = node_wallet.createrawtransaction(
            [{'txid': stable_txid, 'vout': 0}],
            {node_wallet.getnewaddress(): child_value})
        signed_child = node_wallet.signrawtransactionwithwallet(child_hex)
        assert signed_child['complete']
        child_txid = node_wallet.sendrawtransaction(signed_child['hex'])
        self.sync_mempools()
        assert child_txid in node_wallet.getrawmempool()

        def child_output():
            return next(u for u in node_wallet.listunspent(0) if u['txid'] == child_txid)
        self.log.info("Without a lock on the withdrawal the wallet does not trust the child's output")
        assert_equal(child_output()['safe'], False)

        self.log.info("A fresher re-signed instance refreshes the entry in place; same txid, child untouched")
        self.generate(node, 1)
        unlock_a2 = self.create_assetunlock(index, COIN, pubkey, version=2)
        assert_equal(self.get_v2_txid(unlock_a2), stable_txid)
        instance_a2 = unlock_a2.rehash()
        assert instance_a2 != instance_a
        assert_equal(self.send_tx_simple(unlock_a2), stable_txid)
        self.sync_unlock_instance(stable_txid, instance_a2)
        mempool = node_wallet.getrawmempool()
        assert stable_txid in mempool
        assert child_txid in mempool
        self.log.info("The refresh is announced under its own instance hash, including to the peer that sent the first instance")
        self.wait_until(lambda: int(instance_a2, 16) in listener.asset_unlock_invs)
        self.wait_until(lambda: int(instance_a2, 16) in sender.asset_unlock_invs)
        assert int(instance_a, 16) not in sender.asset_unlock_invs

        self.log.info("A stale instance does not refresh a fresher one")
        assert_raises_rpc_error(-26, 'assetunlock-stale-instance', self.send_tx_simple, unlock_a)

        self.log.info("A stale instance in a package is rejected by the refresh path; the fresher held instance stays")
        stale_package_child_hex = node_wallet.createrawtransaction(
            [{'txid': stable_txid, 'vout': 0}],
            {node_wallet.getnewaddress(): child_value})
        signed_stale_package_child = node_wallet.signrawtransactionwithwallet(stale_package_child_hex)
        assert signed_stale_package_child['complete']
        assert_raises_rpc_error(-26, f'{stable_txid} failed: assetunlock-stale-instance', node_wallet.submitpackage,
                                [unlock_a.serialize().hex(), signed_stale_package_child['hex']])
        assert_equal(node_wallet.getrawtransaction(stable_txid, 1)['instanceHash'], instance_a2)
        assert child_txid in node_wallet.getrawmempool()

        self.log.info("Package test acceptance treats the held withdrawal as already in the mempool")
        # A multi-transaction testmempoolaccept must not route the mempooled unlock through the
        # in-place refresh path: that used to leave the package feerate accounting unfilled and
        # abort the node. Refreshes are only admitted through single-transaction submission.
        funded = node_wallet.fundrawtransaction(node_wallet.createrawtransaction([], {node_wallet.getnewaddress(): 1}))
        signed_sibling = node_wallet.signrawtransactionwithwallet(funded['hex'])
        assert signed_sibling['complete']
        package_result = node_wallet.testmempoolaccept([unlock_a2.serialize().hex(), signed_sibling['hex']])
        assert_equal(package_result[0]['txid'], stable_txid)
        assert_equal(package_result[0]['allowed'], False)
        assert_equal(package_result[0]['reject-reason'], 'txn-already-in-mempool')

        self.log.info("Expire the v2 instance; it and its child must survive in the mempool")
        self.generate_batch(HEIGHT_DIFF_EXPIRING + 1)
        mempool = node_wallet.getrawmempool()
        assert stable_txid in mempool
        assert child_txid in mempool
        assert retry_txid in mempool

        self.log.info("A node without the expired instances admits them and the child from a peer")
        expired_hexes = [node_wallet.getrawtransaction(txid) for txid in (stable_txid, retry_txid, child_txid)]
        # Stopping dumps node's mempool, which the -persistmempool=0 run neither loads nor overwrites
        self.restart_node(1, self.extra_args[1] + ["-persistmempool=0"])
        assert stable_txid not in node.getrawmempool()
        expired_peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["Misbehaving"]):
            for tx_hex in expired_hexes:
                expired_peer.send_and_ping(msg_tx(tx_from_hex(tx_hex)))
        mempool = node.getrawmempool()
        assert stable_txid in mempool
        assert retry_txid in mempool
        assert child_txid in mempool

        self.log.info("An expired instance must still carry a signature valid at its requestedHeight")
        forged = tx_from_hex(expired_hexes[0])
        forged_payload = CAssetUnlockTx()
        forged_payload.deserialize(BytesIO(forged.vExtraPayload))
        forged_payload.index = 810
        forged.vExtraPayload = forged_payload.serialize()
        forged_peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(expected_msgs=["bad-assetunlock-not-verified", "Misbehaving: peer=", "(0 -> 100)"]):
            forged_peer.send_and_ping(msg_tx(forged))
        node.disconnect_p2ps()

        self.log.info("A requestedHeight overflowing the height window is rejected as too late")
        overflow_unlock = self.create_assetunlock(812, COIN, pubkey, version=2, requested_height=2**32 - HEIGHT_DIFF_EXPIRING)
        assert_equal(node.testmempoolaccept([overflow_unlock.serialize().hex()])[0]['reject-reason'], 'bad-assetunlock-too-late')

        self.log.info("An expired instance signed by a quorum mined after its requestedHeight is admitted")
        late_index = 811
        late_quorum = self.mninfo[0].get_node(self).quorum("selectquorum", llmq_type_test, self.create_assetunlock_request_id(late_index))["quorumHash"]
        late_quorum_mined_height = node.getblock(node.quorum("info", llmq_type_test, late_quorum)["minedBlock"])["height"]
        late_quorum_unlock = self.create_assetunlock(late_index, COIN, pubkey, version=2, requested_height=late_quorum_mined_height - 1)
        blocks_to_expiry = late_quorum_mined_height - 1 + HEIGHT_DIFF_EXPIRING - node.getblockcount()
        if blocks_to_expiry > 0:
            # node is still disconnected from node_wallet after its restart above
            self.generate(node, blocks_to_expiry, sync_fun=self.no_op)
        assert_equal(node.testmempoolaccept([late_quorum_unlock.serialize().hex()])[0]['allowed'], True)

        self.log.info("The expired instances and the child survive a restart")
        self.restart_node(1, self.extra_args[1])
        mempool = node.getrawmempool()
        assert stable_txid in mempool
        assert retry_txid in mempool
        assert child_txid in mempool
        self.connect_nodes(1, 0)
        self.sync_all()

        self.log.info("Flush the leftover withdrawals and clear the window; the expired instance keeps waiting for a re-sign")
        # The pending unlocks of test_withdrawal_limits would otherwise consume the cleared window and
        # crowd this test's withdrawal out of the block. Mine until each of them is either mined
        # or expired and evicted; the expired instance under test cannot be mined and stays.

        def other_unlocks_pending():
            self.sync_mempools()
            return any(txid not in (stable_txid, retry_txid) and node_wallet.getrawtransaction(txid, 1)['type'] == ASSET_UNLOCK_TX_TYPE
                       for txid in node_wallet.getrawmempool())
        flushed = 0
        while other_unlocks_pending():
            self.generate(node, 1)
            flushed += 1
            assert flushed <= 2 * blocks_in_one_day, "leftover withdrawals never left the mempool"
        self.generate_batch(101)
        mempool = node_wallet.getrawmempool()
        assert stable_txid in mempool
        assert child_txid in mempool
        self.log.info("A whole window later the allowance has regenerated to at least the 2000 DASH floor")
        assert_greater_than_or_equal(node_wallet.getcreditpoolinfo()['currentlimit'], 2000)

        self.log.info("Both expired instances fit the cleared limit but are not minable, so neither is locked")
        assert_equal(node_wallet.getmempoolinfo()['pendingassetunlocks'], 2 * Decimal(unlock_a.vout[0].nValue + tiny_amount) / COIN)
        assert_equal(node_wallet.getrawtransaction(stable_txid, 1)['instantlock'], False)
        assert_equal(node_wallet.getrawtransaction(retry_txid, 1)['instantlock'], False)

        self.log.info("Refreshing the second withdrawal gets it locked: the per-block retry re-evaluates it against the cleared limit")
        unlock_retry_b = self.create_assetunlock(retry_index, COIN, pubkey, version=2)
        assert_equal(self.send_tx_simple(unlock_retry_b), retry_txid)
        self.sync_unlock_instance(retry_txid, unlock_retry_b.rehash())
        self.wait_for_instantlock(retry_txid)
        self.generate(node, 1)
        assert retry_txid not in node_wallet.getrawmempool()

        self.log.info("Refresh the expired instance with a fresh re-sign: minable and within the limit, it gets locked")
        unlock_b = self.create_assetunlock(index, COIN, pubkey, version=2)
        assert_equal(self.get_v2_txid(unlock_b), stable_txid)
        assert_equal(self.send_tx_simple(unlock_b), stable_txid)
        self.sync_unlock_instance(stable_txid, unlock_b.rehash())
        self.wait_for_instantlock(stable_txid)
        assert_equal(node_wallet.getassetunlockstatuses([str(index)])[0], {'index': index, 'status': 'mempooled', 'instantlock': True})
        self.log.info("The lock pins the withdrawal index as the unlock's single input")
        islock = node_wallet.getislocks([stable_txid])[0]
        assert_equal(islock['inputs'], [{'txid': self.create_assetunlock_request_id(index), 'vout': 0}])
        self.log.info("The child is an ordinary spend of a locked parent: it gets locked and the wallet trusts it")
        self.wait_for_instantlock(child_txid)
        assert_equal(child_output()['safe'], True)

        self.log.info("A peer relaying an older instance of the locked withdrawal does not strip the locks")
        # The rejected instance shares the txid of the locked one still held in the mempool
        stale_peer = node_wallet.add_p2p_connection(P2PInterface())
        with node_wallet.assert_debug_log([f"{stable_txid} from peer=", "was not accepted"]):
            stale_peer.send_and_ping(msg_tx(unlock_a2))
        assert_equal(node_wallet.getrawtransaction(stable_txid, 1)['instanceHash'], unlock_b.rehash())
        assert_equal(node_wallet.getrawtransaction(stable_txid, 1)['instantlock'], True)
        assert_equal(node_wallet.getrawtransaction(child_txid, 1)['instantlock'], True)

        self.log.info("A block template gives the instance hash of the withdrawal as its hash to a client that names pqai, and else the txid")
        for rules, tx_hash in (([], stable_txid), (["pqai"], unlock_b.rehash())):
            template = node_wallet.getblocktemplate({"rules": rules})
            entry = next(tx for tx in template["transactions"] if tx["txid"] == stable_txid)
            assert_equal(entry["hash"], tx_hash)

        self.log.info("Mine the withdrawal with its child")
        tip_hash = self.generate(node, 1)[0]
        block = node_wallet.getblock(tip_hash, 2)
        mined_txids = [t['txid'] for t in block['tx']]
        assert stable_txid in mined_txids
        assert child_txid in mined_txids
        # The coinbase commits to the mined instance's hash; a single leaf is its own merkle root
        assert_equal(block['cbTx']['merkleRootAssetUnlocks'], unlock_b.rehash())
        assert_equal(node_wallet.getassetunlockstatuses([str(index)])[0], {'index': index, 'status': 'mined'})
        child_rpc = node_wallet.getrawtransaction(child_txid, 1)
        assert_equal(child_rpc['vin'][0]['txid'], stable_txid)
        assert_equal(node_wallet.getrawtransaction(stable_txid, 1)['instantlock'], True)

        self.log.info("At most one instance of a withdrawal index is held: a version 1 instance signed one block earlier is the claimant")
        cross_index = 803
        tip_height = node_wallet.getblockcount()
        unlock_v1 = self.create_assetunlock(cross_index, COIN, pubkey, version=1, requested_height=tip_height - 1)
        v1_txid = self.send_tx_simple(unlock_v1)
        self.sync_mempools()

        self.log.info("A version 2 instance signed at the same height is stale: rejected before its signature is verified")
        unlock_v2_stale = self.create_assetunlock(cross_index, COIN, pubkey, version=2, requested_height=tip_height - 1)
        stale_result = node_wallet.testmempoolaccept([unlock_v2_stale.serialize().hex()])[0]
        assert_equal(stale_result['txid'], self.get_v2_txid(unlock_v2_stale))
        assert_equal(stale_result['allowed'], False)
        assert_equal(stale_result['reject-reason'], 'assetunlock-stale-instance')
        assert v1_txid in node_wallet.getrawmempool()

        unlock_v2_fresh = self.create_assetunlock(cross_index, COIN, pubkey, version=2, requested_height=tip_height)
        cross_txid = self.get_v2_txid(unlock_v2_fresh)
        self.log.info("A package cannot replace an unlock while spending the evicted claimant")
        package_child_hex = node_wallet.createrawtransaction(
            [{'txid': v1_txid, 'vout': 0}, {'txid': cross_txid, 'vout': 0}],
            {node_wallet.getnewaddress(): Decimal(unlock_v1.vout[0].nValue + unlock_v2_fresh.vout[0].nValue - tiny_amount) / COIN})
        fresh_prevout = {'txid': cross_txid, 'vout': 0, 'scriptPubKey': unlock_v2_fresh.vout[0].scriptPubKey.hex(),
                         'amount': Decimal(unlock_v2_fresh.vout[0].nValue) / COIN}
        signed_package_child = node_wallet.signrawtransactionwithwallet(package_child_hex, [fresh_prevout])
        assert signed_package_child['complete']
        assert_raises_rpc_error(-25, 'assetunlock-conflicting-package', node_wallet.submitpackage,
                                [unlock_v1.serialize().hex(), unlock_v2_fresh.serialize().hex(), signed_package_child['hex']])
        assert v1_txid in node_wallet.getrawmempool()
        assert cross_txid not in node_wallet.getrawmempool()

        self.log.info("Package test acceptance predicts that rejection rather than validating the child against the evicted claimant")
        evicted_child_hex = node_wallet.createrawtransaction(
            [{'txid': v1_txid, 'vout': 0}],
            {node_wallet.getnewaddress(): Decimal(unlock_v1.vout[0].nValue - tiny_amount) / COIN})
        signed_evicted_child = node_wallet.signrawtransactionwithwallet(evicted_child_hex)
        assert signed_evicted_child['complete']
        test_result = node_wallet.testmempoolaccept([unlock_v2_fresh.serialize().hex(), signed_evicted_child['hex']])
        assert_equal([r['txid'] for r in test_result], [cross_txid, node_wallet.decoderawtransaction(signed_evicted_child['hex'])['txid']])
        for r in test_result:
            assert_equal(r['package-error'], 'assetunlock-conflicting-package')
            assert 'allowed' not in r
        assert v1_txid in node_wallet.getrawmempool()
        assert cross_txid not in node_wallet.getrawmempool()

        self.log.info("A version 2 unlock wrapped in a dstx message goes through DSTX validation and is dropped")
        dstx_peer = node_wallet.add_p2p_connection(P2PInterface())
        wrapped = CCoinJoinBroadcastTx(tx=unlock_v2_fresh, m_protxHash=1, vchSig=b"\x01" * 96, sigTime=self.mocktime)
        with node_wallet.assert_debug_log(["Invalid DSTX structure", "invalid dstx"]):
            dstx_peer.send_and_ping(msg_dstx(wrapped))
        assert cross_txid not in node_wallet.getrawmempool()
        assert v1_txid in node_wallet.getrawmempool()

        self.log.info("Signed one block later, the version 2 instance is fresher: it replaces the version 1 claimant and gets locked")
        assert_equal(self.send_tx_simple(unlock_v2_fresh), cross_txid)
        self.sync_mempools()
        mempool = node_wallet.getrawmempool()
        assert cross_txid in mempool
        assert v1_txid not in mempool
        assert_equal(node_wallet.getmempoolinfo()['pendingassetunlocks'], Decimal(unlock_v2_fresh.vout[0].nValue + tiny_amount) / COIN)
        self.wait_for_instantlock(cross_txid)
        assert_equal(node_wallet.getassetunlockstatuses([str(cross_index)])[0], {'index': cross_index, 'status': 'mempooled', 'instantlock': True})
        tip_hash = self.generate(node, 1)[0]
        assert cross_txid in node_wallet.getblock(tip_hash)['tx']

        self.log.info("A rejected instance does not blacklist the txid shared by every instance of its withdrawal")
        # The node does not hold this withdrawal yet. An instance with a tampered requestedHeight
        # fails validation but carries the txid of the valid one, which a child already spends.
        orphan_index = 804
        unlock_valid = self.create_assetunlock(orphan_index, COIN, pubkey, version=2)
        parent_txid = self.get_v2_txid(unlock_valid)
        tampered_payload = CAssetUnlockTx()
        tampered_payload.deserialize(BytesIO(unlock_valid.vExtraPayload))
        tampered_payload.requestedHeight -= 1
        unlock_tampered = copy.deepcopy(unlock_valid)
        unlock_tampered.vExtraPayload = tampered_payload.serialize()
        assert_equal(self.get_v2_txid(unlock_tampered), parent_txid)
        assert unlock_tampered.rehash() != unlock_valid.rehash()

        parent_value = unlock_valid.vout[0].nValue
        orphan_child_hex = node_wallet.createrawtransaction(
            [{'txid': parent_txid, 'vout': 0}],
            {node_wallet.getnewaddress(): Decimal(parent_value - tiny_amount) / COIN})
        parent_prevout = {'txid': parent_txid, 'vout': 0, 'scriptPubKey': unlock_valid.vout[0].scriptPubKey.hex(),
                          'amount': Decimal(parent_value) / COIN}
        signed_orphan_child = node_wallet.signrawtransactionwithwallet(orphan_child_hex, [parent_prevout])
        assert signed_orphan_child['complete']
        orphan_child = tx_from_hex(signed_orphan_child['hex'])
        orphan_child_txid = orphan_child.rehash()

        relay_peer = node_wallet.add_p2p_connection(P2PInterface())
        with node_wallet.assert_debug_log([f"{parent_txid} from peer=", "was not accepted"]):
            relay_peer.send_and_ping(msg_tx(unlock_tampered))
        assert parent_txid not in node_wallet.getrawmempool()

        self.log.info("A child spending the withdrawal is kept as an orphan and accepted with its valid parent")
        with node_wallet.assert_debug_log(expected_msgs=[], unexpected_msgs=["not keeping orphan with rejected parents"]):
            relay_peer.send_and_ping(msg_tx(orphan_child))
        assert orphan_child_txid not in node_wallet.getrawmempool()
        relay_peer.send_and_ping(msg_tx(unlock_valid))
        mempool = node_wallet.getrawmempool()
        assert parent_txid in mempool
        assert orphan_child_txid in mempool
        self.wait_for_instantlock(parent_txid, orphan_child_txid)
        tip_hash = self.generate(node, 1)[0]
        mined_txids = node_wallet.getblock(tip_hash)['tx']
        assert parent_txid in mined_txids
        assert orphan_child_txid in mined_txids

        self.log.info("A peer relaying an older instance of an unlocked withdrawal does not keep it from being locked later")
        # A pending withdrawal over the credit pool limit keeps this one from being locked until it
        # expires; the per-block retry must then lock it without another re-sign
        tip_height = node_wallet.getblockcount()
        blocker = self.create_assetunlock(805, 4001 * COIN, pubkey, version=1,
                                          requested_height=tip_height - HEIGHT_DIFF_EXPIRING + 2)
        blocker_txid = self.send_tx_simple(blocker)
        # Masternodes that get the withdrawal before the blocker sign it, and it gets locked
        self.sync_mempools()
        unlock_old = self.create_assetunlock(806, COIN, pubkey, version=2)
        retry_lock_txid = self.get_v2_txid(unlock_old)
        assert_equal(self.send_tx_simple(unlock_old), retry_lock_txid)
        self.sync_mempools()
        # Empty blocks keep the withdrawal unmined while the blocker is pending
        self.generateblock(node, node_wallet.getnewaddress(), [])
        unlock_new = self.create_assetunlock(806, COIN, pubkey, version=2)
        # A peer that announced the older instance before the newer one reached it may have relayed it
        # already; the masternode then drops the resend below as a known reject without logging it
        with ExitStack() as stack:
            for mn in self.mninfo:
                stack.enter_context(mn.get_node(self).assert_debug_log([f"{retry_lock_txid} from peer=", "assetunlock-stale-instance"]))
            assert_equal(self.send_tx_simple(unlock_new), retry_lock_txid)
            self.sync_unlock_instance(retry_lock_txid, unlock_new.rehash())
            assert blocker_txid in node_wallet.getrawmempool()
            assert_equal(node_wallet.getrawtransaction(retry_lock_txid, 1)['instantlock'], False)

            for mn in self.mninfo:
                mn_node = mn.get_node(self)
                mn_node.add_p2p_connection(P2PInterface()).send_and_ping(msg_tx(unlock_old))
                mn_node.disconnect_p2ps()

        self.log.info("Once the blocking withdrawal expires, the per-block retry locks the unlock")
        for _ in range(3):
            if blocker_txid not in node_wallet.getrawmempool():
                break
            self.generateblock(node, node_wallet.getnewaddress(), [])
        assert blocker_txid not in node_wallet.getrawmempool()
        assert retry_lock_txid in node_wallet.getrawmempool()
        self.wait_for_instantlock(retry_lock_txid)
        tip_hash = self.generate(node, 1)[0]
        assert retry_lock_txid in node_wallet.getblock(tip_hash)['tx']

        node_wallet.disconnect_p2ps()
        self.set_sporks()
        self.mempool_size = node_wallet.getmempoolinfo()['size']
        self.check_mempool_size()

    def test_non_standard(self, node_wallet, node, pubkey):
        self.log.info("Testing that v2 and >100-input asset locks are non-standard...")

        coin = node_wallet.listunspent(query_options={'minimumAmount': 1}).pop()
        lock_v2 = self.create_assetlock(coin, COIN, pubkey, version=2)
        # reserve this coin so funding the split below can not spend it
        node_wallet.lockunspent(False, [{'txid': coin['txid'], 'vout': coin['vout']}])

        self.log.info("Split one coin into 101 outputs to build an asset lock with >100 inputs")
        raw = node_wallet.createrawtransaction([], [{node_wallet.getnewaddress(): 1} for _ in range(101)])
        funded = node_wallet.fundrawtransaction(raw, {'change_position': 101})['hex']
        split_txid = node_wallet.sendrawtransaction(node_wallet.signrawtransactionwithwallet(funded)['hex'])
        self.generate(node, 1)
        many_coins = [{'txid': split_txid, 'vout': i, 'amount': 1} for i in range(101)]
        tx_many_inputs = self.create_assetlock(many_coins, COIN, pubkey)
        assert_equal(len(tx_many_inputs.vin), 101)

        self.log.info("A standard node (-acceptnonstdtxn=0) rejects them; the permissive node accepts them")
        self.restart_node(1, self.extra_args[1] + ["-acceptnonstdtxn=0"])
        self.connect_nodes(1, 0)


        for tx, reason in [(lock_v2, 'assetlocktx-version-2'), (tx_many_inputs, 'assetlocktx-too-many-inputs')]:
            tx_hex = tx.serialize().hex()
            assert_equal(node_wallet.testmempoolaccept([tx_hex])[0]['allowed'], True)
            rejected = node.testmempoolaccept([tx_hex])[0]
            assert_equal(rejected['allowed'], False)
            assert_equal(rejected['reject-reason'], reason)

        self.log.info("They are still valid in a block: mine both and check the standard node accepts it")
        txids = [node_wallet.sendrawtransaction(tx.serialize().hex()) for tx in [lock_v2, tx_many_inputs]]
        block_hash = self.generate(node_wallet, 1)[0]
        for checked_node in self.nodes:
            for txid in txids:
                assert txid in checked_node.getblock(block_hash)['tx']

        self.log.info("The wallet refuses to build a v2 asset lock the local mempool would reject")
        self.restart_node(0, self.extra_args[0] + ["-acceptnonstdtxn=0"])
        assert_raises_rpc_error(-6, "assetlocktx-version-2", node_wallet.sendtoaddress,
                                encode_platform_p2pkh('tdash', hash160(pubkey)), 1)
        self.restart_node(0, self.extra_args[0])

        self.restart_node(1, self.extra_args[1])
        self.connect_nodes(1, 0)

    def test_replay_after_crash(self, node_wallet, node, pubkey):
        self.log.info("Testing recovery from a crash mid-flush with a quorum commitment and an asset unlock to replay...")
        # Every flush now dies after its first partial write, so nothing mined from here on is flushed
        self.restart_with_crashing_flush()

        self.mine_quorum_2_nodes()
        quorum_hash = node_wallet.quorum("list", 1)["llmq_test_platform"][0]
        commitment_block = node_wallet.quorum("info", llmq_type_test, quorum_hash)["minedBlock"]
        txid = self.send_tx(self.create_assetunlock(900, COIN, pubkey))
        unlock_block = self.generate(node_wallet, 1)[0]
        assert txid in node_wallet.getblock(unlock_block)["tx"]

        self.log.info("Restart without peers: the commitment block is replayed before the asset unlock block")
        self.crash_and_replay(node_wallet, node, [commitment_block, unlock_block])
        assert quorum_hash in node_wallet.quorum("list")["llmq_test_platform"]

        self.log.info("Replay an asset unlock as the first block rolled forward, with the quorum already mature and flushed")
        self.restart_with_crashing_flush()
        txid = self.send_tx(self.create_assetunlock(901, COIN, pubkey))
        unlock_block = self.generate(node_wallet, 1)[0]
        assert txid in node_wallet.getblock(unlock_block)["tx"]
        self.crash_and_replay(node_wallet, node, [unlock_block])

        self.restart_node(0, self.extra_args[0])
        for i in range(1, len(self.nodes)):
            self.connect_nodes(0, i)

    def restart_with_crashing_flush(self):
        self.restart_node(0, self.extra_args[0] + ["-dbcrashratio=1", "-dbbatchsize=1"])
        for i in range(1, len(self.nodes)):
            self.connect_nodes(0, i)

    def crash_and_replay(self, node_wallet, node, replayed_blocks):
        tip = node_wallet.getbestblockhash()
        self.log.info("Force a flush, which crashes the node")
        assert_raises((ConnectionError, http.client.CannotSendRequest, subprocess.CalledProcessError), node_wallet.gettxoutsetinfo)
        self.wait_for_node_exit(0, timeout=10)
        with node_wallet.assert_debug_log([f"Rolling forward {block}" for block in replayed_blocks]):
            self.start_node(0, extra_args=self.extra_args[0] + ["-connect=0"])
        assert_equal(node_wallet.getbestblockhash(), tip)
        assert_equal(node_wallet.gettxoutsetinfo()["hash_serialized_3"], node.gettxoutsetinfo()["hash_serialized_3"])

    def sync_unlock_instance(self, txid, instance_hash):
        # A re-signed instance shares the held entry's txid, so sync_mempools() is satisfied
        # before the refresh has propagated; wait for every node to hold this exact instance.
        # Refreshes travel as MSG_ASSET_UNLOCK invs on the trickle schedule, which needs time
        # to advance.
        def synced():
            self.bump_mocktime(1)
            return all(node.getrawtransaction(txid, 1).get('instanceHash') == instance_hash
                       for node in self.nodes)
        self.wait_until(synced, timeout=60)


if __name__ == '__main__':
    AssetLocksTest().main()
