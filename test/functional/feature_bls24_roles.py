#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Platform withdrawals and EHF signals signed by quorums on BLS24-509, and roles left on BLS12-381.

The switch height is the one the chain decides once the masternodes hold keys on BLS24-509 and
every role that moves has its quorums. Until the switch height an asset unlock is of version 1 or 2 and an EHF signal of version 1, both
signed on BLS12-381, and the versions of BLS24-509 are refused. From the switch height it is the
other way round: asset unlocks of version 3 and EHF signals of version 2, in the mempool and in a
block, and masternodes sign their own EHF signals with the new quorum. InstantSend is left on
BLS12-381 with -llmqinstantsenddip0024bls24=none and keeps working next to ChainLocks of BLS24-509.
"""

import copy
import struct
from io import BytesIO

from test_framework.asset_locks import AssetLocksMixin, tiny_amount
from test_framework.messages import (
    CAssetUnlockTx,
    CMnEhf,
    COIN,
    CTransaction,
    CTxOut,
    hash256,
    ser_string,
)
from test_framework.pqmn import pqai_args
from test_framework.script_util import key_to_p2pk_script
from test_framework.test_framework import DashTestFramework, throttled
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
    force_finish_mnsync,
    get_bip9_details,
    softfork_active,
)
from test_framework.wallet_util import generate_keypair

V24_HEIGHT = 250
ACTIVATION_HEIGHT = 360
# Masternodes register their keys on BLS24-509 as role 4 of their key entries, which pqai brings
PQAI_HEIGHT = 300
SWITCH_DELAY = 120  # the default of regtest: no block decides the switch before

LLMQ_TEST = 100
LLMQ_TEST_INSTANTSEND = 104
LLMQ_TEST_PLATFORM = 106
LLMQ_TEST_BLS24 = 110
LLMQ_TEST_PLATFORM_BLS24 = 113

SIG_SIZE_BLS12_381 = 96
SIG_SIZE_BLS24_509 = 64
ASSET_UNLOCK_TX_TYPE = 9
MNEHF_SIGNAL_TX_TYPE = 7
CREDIT_POOL_FUNDING = 50 * COIN
TESTDUMMY_BIT = 28
TESTDUMMY_NEVER = "-vbparams=testdummy:-2:999999999999:0:4:4:4:5:1"


class Bls24RolesTest(AssetLocksMixin, DashTestFramework):
    def set_test_params(self):
        self.set_asset_locks_test_params([
            f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0",
            pqai_args(PQAI_HEIGHT),
            f"-testactivationheight=pqai2@{ACTIVATION_HEIGHT}",
            "-llmqinstantsenddip0024bls24=none",
            # masternodes sign the signal of testdummy on their own; kept shut until the switch
            TESTDUMMY_NEVER,
        ])

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine_two_member_quorum(self, name, llmq_type):
        return self.mine_quorum(llmq_type_name=name, llmq_type=llmq_type, expected_members=2, expected_connections=1,
                                expected_contributions=2, expected_commitments=2)

    def mine_to(self, node, height):
        while node.getblockcount() < height:
            self.bump_mocktime(1)
            self.generate(node, min(10, height - node.getblockcount()), sync_fun=self.sync_blocks)

    def credit_pool(self, node, block_hash=None):
        return int(node.getblock(block_hash or node.getbestblockhash())["cbTx"]["creditPoolBalance"] * COIN)

    def assert_withdrawn(self, node, block_hash, amount):
        """The block took the amount out of the credit pool. Every block also adds the share of
        Platform in its reward, which is that of the block before it but for the fees."""
        def change(block):
            return self.credit_pool(node, block["hash"]) - self.credit_pool(node, block["previousblockhash"])
        block = node.getblock(block_hash)
        withdrawn = change(node.getblock(block["previousblockhash"])) - change(block)
        assert abs(withdrawn - amount) < COIN // 100, f"withdrawn {withdrawn}, expected {amount}"

    def restart_all(self, testdummy):
        """Restarts every node with the given -vbparams of testdummy; masternodes keep their keys"""
        args = [testdummy if a.startswith("-vbparams=testdummy") else a for a in self.extra_args[0]]
        self.extra_args = [list(args) for _ in self.extra_args]
        for i in range(2):
            self.restart_node(i, args)
        for mn in self.mninfo:
            self.restart_node(mn.nodeIdx, [f"-masternodeblsprivkey={mn.keyOperator}",
                                           f"-masternodebls24privkey={self.bls24_keys[mn.proTxHash]['secret']}"] + args)
            force_finish_mnsync(mn.get_node(self))
        for i in range(1, len(self.nodes)):
            self.connect_nodes(i, 0)
        self.sync_blocks()

    def unlock_tx(self, version, index, pubkey, signature, quorum_hash, requested_height, withdrawal=COIN):
        payload = CAssetUnlockTx(version=version, index=index, fee=tiny_amount, requestedHeight=requested_height,
                                 quorumHash=int(quorum_hash, 16), quorumSig=signature)
        tx = CTransaction()
        tx.vin = []
        tx.vout = [CTxOut(withdrawal - tiny_amount, key_to_p2pk_script(pubkey))]
        tx.nVersion = 3
        tx.nType = ASSET_UNLOCK_TX_TYPE
        tx.vExtraPayload = payload.serialize()
        return tx

    def signed_unlock_v3(self, index, pubkey, requested_height=None, withdrawal=COIN):
        """An asset unlock of version 3 signed by the Platform quorum on BLS24-509. What is signed is
        the transaction with the scheme and an empty signature."""
        mn_node = self.mninfo[0].get_node(self)
        request_id = self.create_assetunlock_request_id(index)
        height = mn_node.getblockcount() if requested_height is None else requested_height
        quorum_hash = mn_node.quorum("selectquorum", LLMQ_TEST_PLATFORM_BLS24, request_id)["quorumHash"]
        tx = self.unlock_tx(3, index, pubkey, b"", quorum_hash, height, withdrawal)
        tx.calc_sha256()
        recsig = self.get_recovered_sig(request_id, format(tx.sha256, '064x'), llmq_type=LLMQ_TEST_PLATFORM_BLS24,
                                        use_platformsign=True)
        assert_equal(len(recsig["sig"]), 2 * SIG_SIZE_BLS24_509)
        return self.unlock_tx(3, index, pubkey, bytes.fromhex(recsig["sig"]), quorum_hash, height, withdrawal)

    def stable_txid_v3(self, tx):
        """The txid of version 3 leaves out everything after the fee: the height, the quorum, the
        scheme and the signature"""
        cut = copy.deepcopy(tx)
        cut.vExtraPayload = cut.vExtraPayload[:13]
        cut.rehash()
        return cut.hash

    def ehf_signal(self, version, bit, llmq_type):
        request_id = hash256(ser_string(b"mnhf") + struct.pack("<Q", bit))[::-1].hex()
        quorum_hash = self.mninfo[0].get_node(self).quorum("selectquorum", llmq_type, request_id)["quorumHash"]
        sig_size = SIG_SIZE_BLS24_509 if version >= 2 else SIG_SIZE_BLS12_381
        payload = CMnEhf(version=version, versionBit=bit, quorumHash=int(quorum_hash, 16), quorumSig=b'\x00' * sig_size)
        tx = CTransaction()
        tx.vin = []
        tx.vout = []
        tx.nVersion = 3
        tx.nType = MNEHF_SIGNAL_TX_TYPE
        tx.vExtraPayload = payload.serialize()
        tx.calc_sha256()
        recsig = self.get_recovered_sig(request_id, format(tx.sha256, '064x'), llmq_type=llmq_type)
        assert_equal(len(recsig["sig"]), 2 * sig_size)
        payload.quorumSig = bytes.fromhex(recsig["sig"])
        tx.vExtraPayload = payload.serialize()
        return tx

    def signals_in_mempool(self, node, bit):
        found = []
        for txid in node.getrawmempool():
            decoded = node.getrawtransaction(txid, True)
            if decoded.get("mnhfTx", {}).get("signal", {}).get("versionBit") == bit:
                found.append(decoded)
        return found

    def refused_in_block(self, node, tx, reason):
        assert_raises_rpc_error(-25, reason, self.generateblock, node, self.nodes[0].getnewaddress(), [tx.serialize().hex()])

    def run_test(self):
        node_wallet = self.nodes[0]
        node = self.nodes[1]
        self.set_sporks()
        for _ in range(2):
            self.dynamically_add_masternode(evo=True)
        privkey, pubkey = generate_keypair(wif=True)
        node_wallet.importprivkey(privkey)

        self.log.info("Fund the credit pool")
        coins, total = [], 0
        for coin in node_wallet.listunspent():
            coins.append(coin)
            total += int(coin['amount'] * COIN)
            if total > CREDIT_POOL_FUNDING + COIN:
                break
        self.send_tx(self.create_assetlock(coins, CREDIT_POOL_FUNDING, pubkey))
        self.generate(node, 1)
        assert_greater_than_or_equal(self.credit_pool(node), CREDIT_POOL_FUNDING)

        self.mine_two_member_quorum("llmq_test_platform", LLMQ_TEST_PLATFORM)
        self.activate_by_name("v24")
        self.activate_by_name("pqai2", expected_activation_height=ACTIVATION_HEIGHT)
        info = node.getdeploymentinfo()["deployments"]["pqai2"]
        assert "signing_height" not in info
        assert_equal(info["bls24_switch"]["next_decision_height"], ACTIVATION_HEIGHT + SWITCH_DELAY)

        self.register_keys(node_wallet, node)
        self.mine_quorums_for_switch(node)
        held = self.test_before_switch(node, pubkey)
        self.switch_height = self.decide_bls24_switch(node)
        self.test_mempool_at_the_switch(node_wallet, node, pubkey, held)
        self.mine_to(node, self.switch_height)
        self.test_asset_unlocks_after_switch(node, pubkey, held)
        self.test_ehf_signals_after_switch(node, held)
        self.test_own_ehf_signal(node)
        self.test_instantsend_stays_on_bls12_381(node_wallet, node)

    def mine_quorums_for_switch(self, node):
        """The switch waits until each type on BLS24-509 that takes over a role has the quorums it
        signs with. InstantSend is left with BLS12-381 here, so those are Platform's and the one of
        ChainLocks and EHF signals."""
        types = {"llmq_test_platform_bls24": LLMQ_TEST_PLATFORM_BLS24, "llmq_test_bls24": LLMQ_TEST_BLS24}
        for _ in range(6):
            status = node.getdeploymentinfo()["deployments"]["pqai2"]["bls24_switch"]
            assert_equal(sorted(status["quorums"]), sorted(types))
            assert_equal(status["evonodes_registered"], 2)
            assert_equal(status["evonodes_required"], 2)
            # Platform passes to a quorum on BLS24-509 here, so the switch also waits for v24
            assert_equal(status["v24_active"], True)
            lacking = [name for name, count in status["quorums"].items() if count["mined"] < count["needed"]]
            if not lacking:
                assert status["ready"], status
                return
            assert not status["ready"]
            self.mine_two_member_quorum(lacking[0], types[lacking[0]])
        raise AssertionError("the quorums on BLS24-509 did not form")

    def register_keys(self, node_wallet, node):
        self.log.info("Both masternodes register an operator key on BLS24-509 and are given its secret")
        addresses = [node_wallet.getnewaddress() for _ in self.mninfo]
        node_wallet.sendmany("", {address: 1 for address in addresses})
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        self.bls24_keys = {}
        for mn, address in zip(self.mninfo, addresses):
            self.bls24_keys[mn.proTxHash], _ = self.register_bls24_key(node_wallet, mn, address)
        self.sync_mempools()
        self.bump_mocktime(10 * 60 + 1)
        # A node drops a masternode whose key was set, for it to authenticate with that key: the
        # restart below connects them again
        self.generate(node, 1, sync_fun=self.no_op)
        for mn in self.mninfo:
            assert_equal(self.bls24_operator_key(node, mn.proTxHash), self.bls24_keys[mn.proTxHash]["public"])
        self.restart_all(TESTDUMMY_NEVER)
        for mn in self.mninfo:
            self.wait_until(lambda: mn.get_node(self).masternode("status")["state"] == "READY")

    def test_before_switch(self, node, pubkey):
        self.log.info("Before the switch height: asset unlocks and EHF signals are those of BLS12-381")
        assert "signing_height" not in node.getdeploymentinfo()["deployments"]["pqai2"]
        assert softfork_active(node, "v24")
        unlock_v2 = self.create_assetunlock(101, COIN, pubkey, version=2)
        txid = self.send_tx(unlock_v2)
        block_hash = self.generate(node, 1)[0]
        assert txid in node.getblock(block_hash)["tx"]
        self.assert_withdrawn(node, block_hash, COIN)

        # The quorum on BLS24-509 exists, and still an unlock of version 3 is not yet valid
        mn_node = self.mninfo[0].get_node(self)
        quorum_hash = mn_node.quorum("selectquorum", LLMQ_TEST_PLATFORM_BLS24, self.create_assetunlock_request_id(102))["quorumHash"]
        unlock_v3_unsigned = self.unlock_tx(3, 102, pubkey, b"", quorum_hash, node.getblockcount())
        self.send_tx(unlock_v3_unsigned, expected_error="bad-assetunlock-scheme")
        self.refused_in_block(node, unlock_v3_unsigned, "bad-assetunlock-scheme")
        # platformsign follows the height: it signs with the quorum on BLS12-381
        held_unlock_v2 = self.create_assetunlock(103, COIN, pubkey, version=2)
        assert_equal(len(held_unlock_v2.vExtraPayload), 1 + 8 + 4 + 4 + 32 + SIG_SIZE_BLS12_381)

        signal_v1 = self.ehf_signal(1, 26, LLMQ_TEST)
        txid = self.send_tx(signal_v1)
        block_hash = self.generate(node, 1)[0]
        assert txid in node.getblock(block_hash)["tx"]
        signal_v2 = self.ehf_signal(2, 27, LLMQ_TEST_BLS24)
        self.send_tx(signal_v2, expected_error="bad-mnhf-version")
        self.refused_in_block(node, signal_v2, "bad-mnhf-version")
        held_signal_v1 = self.ehf_signal(1, 25, LLMQ_TEST)
        assert_equal(self.signals_in_mempool(mn_node, TESTDUMMY_BIT), [])
        return {"unlock_v2": held_unlock_v2, "signal_v1": held_signal_v1, "signal_v2": signal_v2}

    def test_mempool_at_the_switch(self, node_wallet, node, pubkey, held):
        self.log.info("An asset unlock and an EHF signal of BLS12-381 that wait in the mempool leave it at the switch")
        self.mine_to(node, self.switch_height - 2)
        waiting = [self.send_tx(self.create_assetunlock(105, COIN, pubkey, version=2)), self.send_tx(held["signal_v1"])]
        self.sync_mempools()
        for n in self.nodes:
            assert set(waiting) <= set(n.getrawmempool())
        # The last block of the old rules, without them: the next block would refuse both
        self.bump_mocktime(1)
        self.generateblock(node, node_wallet.getnewaddress(), [])
        assert_equal(node.getblockcount(), self.switch_height - 1)
        for n in self.nodes:
            assert not set(waiting) & set(n.getrawmempool())

    def test_asset_unlocks_after_switch(self, node, pubkey, held):
        self.log.info("From the switch height: asset unlocks are of version 3, signed by the Platform quorum on BLS24-509")
        assert_equal(node.getblockcount(), self.switch_height)
        self.sync_blocks()
        self.send_tx(held["unlock_v2"], expected_error="bad-assetunlock-scheme")
        self.refused_in_block(node, held["unlock_v2"], "bad-assetunlock-scheme")

        unlock = self.signed_unlock_v3(104, pubkey)
        payload = CAssetUnlockTx()
        payload.deserialize(BytesIO(unlock.vExtraPayload))
        assert_equal(payload.scheme, 1)
        assert_equal(len(unlock.vExtraPayload), 1 + 8 + 4 + 4 + 32 + 1 + 1 + SIG_SIZE_BLS24_509)
        txid = self.send_tx(unlock)
        # The txid is that of the withdrawal and not of who signed it and when
        assert_equal(txid, self.stable_txid_v3(unlock))
        other_instance = self.unlock_tx(3, 104, pubkey, b"", "11" * 32, node.getblockcount() + 5)
        assert_equal(self.stable_txid_v3(other_instance), txid)
        decoded = node.getrawtransaction(txid, True)["assetUnlockTx"]
        assert_equal(decoded["version"], 3)
        assert_equal(decoded["scheme"], 1)
        assert_equal(decoded["index"], 104)
        assert_equal(decoded["quorumSig"], payload.quorumSig.hex())
        block_hash = self.generate(node, 1)[0]
        assert txid in node.getblock(block_hash)["tx"]
        self.assert_withdrawn(node, block_hash, COIN)
        self.sync_blocks()
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), block_hash)

        self.log.info("A signature for another withdrawal, no signature and a withdrawal done before are refused")
        other = self.signed_unlock_v3(105, pubkey)
        other_payload = CAssetUnlockTx()
        other_payload.deserialize(BytesIO(other.vExtraPayload))
        forged = self.unlock_tx(3, 106, pubkey, other_payload.quorumSig, format(other_payload.quorumHash, '064x'),
                                other_payload.requestedHeight)
        self.send_tx(forged, expected_error="bad-assetunlock-not-verified")
        self.refused_in_block(node, forged, "bad-assetunlock-not-verified")
        unsigned = self.unlock_tx(3, 106, pubkey, b"", format(other_payload.quorumHash, '064x'), other_payload.requestedHeight)
        self.send_tx(unsigned, expected_error="bad-assetunlock-not-verified")
        # A signature that is not of the size of its scheme does not parse
        truncated = self.unlock_tx(3, 106, pubkey, other_payload.quorumSig[:-1], format(other_payload.quorumHash, '064x'),
                                   other_payload.requestedHeight)
        self.send_tx(truncated, expected_error="bad-assetunlocktx-payload")
        unknown_scheme = copy.deepcopy(other)
        unknown_payload = copy.deepcopy(other_payload)
        unknown_payload.scheme = 2
        unknown_scheme.vExtraPayload = unknown_payload.serialize()
        self.send_tx(unknown_scheme, expected_error="bad-assetunlocktx-payload")
        # Signed again at a later height it is the same transaction, and another withdrawal cannot
        # take its index
        signed_again = self.signed_unlock_v3(104, pubkey)
        assert signed_again.vExtraPayload != unlock.vExtraPayload
        self.send_tx(signed_again, expected_error="Transaction already in block chain")
        same_index = self.signed_unlock_v3(104, pubkey, withdrawal=2 * COIN)
        self.send_tx(same_index, expected_error="txn-already-known")
        self.refused_in_block(node, same_index, "bad-assetunlock-duplicated-index")
        self.generate(node, 1)  # a block without a withdrawal to compare the next one with
        txid = self.send_tx(other)
        block_hash = self.generate(node, 1)[0]
        assert txid in node.getblock(block_hash)["tx"]
        self.assert_withdrawn(node, block_hash, COIN)

    def test_ehf_signals_after_switch(self, node, held):
        self.log.info("From the switch height: EHF signals are of version 2, signed by the quorum on BLS24-509")
        self.send_tx(held["signal_v1"], expected_error="bad-mnhf-version")
        self.refused_in_block(node, held["signal_v1"], "bad-mnhf-version")
        # The signal that was refused before the switch height is valid now
        txid = self.send_tx(held["signal_v2"])
        decoded = node.getrawtransaction(txid, True)
        assert_equal(decoded["mnhfTx"]["version"], 2)
        payload = CMnEhf()
        payload.deserialize(BytesIO(bytes.fromhex(decoded["extraPayload"])))
        assert_equal(len(decoded["extraPayload"]), 2 * (1 + 1 + 32 + SIG_SIZE_BLS24_509))
        block_hash = self.generate(node, 1)[0]
        assert txid in node.getblock(block_hash)["tx"]

        forged = self.ehf_signal(2, 24, LLMQ_TEST_BLS24)
        forged_payload = CMnEhf()
        forged_payload.deserialize(BytesIO(forged.vExtraPayload))
        forged_payload.versionBit = 23
        forged.vExtraPayload = forged_payload.serialize()
        self.send_tx(forged, expected_error="bad-mnhf-invalid")
        self.refused_in_block(node, forged, "bad-mnhf-invalid")

    def test_own_ehf_signal(self, node):
        self.log.info("Masternodes sign the signal of a deployment on their own, with the quorum on BLS24-509")
        assert "testdummy" not in node.getdeploymentinfo()["deployments"]
        # The window opens some time after the restart: a share signed while a masternode has no
        # connection to the other member yet would reach nobody
        start_time = self.mocktime + 600
        self.restart_all(f"-vbparams=testdummy:{start_time}:999999999999:0:4:4:4:5:1")
        assert_equal(get_bip9_details(node, "testdummy")["status"], "defined")
        mn_node = self.mninfo[0].get_node(self)
        for mn in self.mninfo:
            self.wait_until(lambda: mn.get_node(self).masternode("status")["state"] == "READY")
            others = {other.proTxHash for other in self.mninfo if other is not mn}

            # The masternodes open their quorum connections on a timer of mocktime: it has to move, a second for a
            # second of the wall clock
            bump = throttled(lambda: self.bump_mocktime(1))

            def connected():
                bump()
                return others <= {peer.get("verified_proregtx_hash") for peer in mn.get_node(self).getpeerinfo()}
            self.wait_until(connected)
        assert_equal(self.signals_in_mempool(mn_node, TESTDUMMY_BIT), [])
        self.bump_mocktime(600)
        while node.getblockheader(node.getbestblockhash())["mediantime"] < start_time:
            self.generate(node, 1, sync_fun=self.sync_blocks)
        self.wait_until(lambda: len(self.signals_in_mempool(mn_node, TESTDUMMY_BIT)) == 1)
        signal = self.signals_in_mempool(mn_node, TESTDUMMY_BIT)[0]
        assert_equal(signal["mnhfTx"]["version"], 2)
        assert_equal(len(signal["extraPayload"]), 2 * (1 + 1 + 32 + SIG_SIZE_BLS24_509))
        self.sync_mempools()
        block_hash = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        assert signal["txid"] in node.getblock(block_hash)["tx"]
        # With the signal mined the deployment starts at the next window and goes through its states
        for _ in range(12):
            if get_bip9_details(node, "testdummy")["status"] == "active":
                break
            self.generate(node, 4, sync_fun=self.sync_blocks)
        assert_equal(get_bip9_details(node, "testdummy")["status"], "active")
        for n in self.nodes:
            assert softfork_active(n, "testdummy")

    def test_instantsend_stays_on_bls12_381(self, node_wallet, node):
        self.log.info("InstantSend has no quorum on BLS24-509 here: its locks stay those of BLS12-381")
        self.mine_two_member_quorum("llmq_test_instantsend", LLMQ_TEST_INSTANTSEND)
        self.mine_two_member_quorum("llmq_test_bls24", LLMQ_TEST_BLS24)
        node_wallet.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        node_wallet.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.wait_for_sporks_same()
        tip = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        self.wait_for_chainlocked_block_all_nodes(tip)
        best = node.getbestchainlock()
        assert_equal(best["scheme"], 1)
        assert_equal(len(best["signature"]), 2 * SIG_SIZE_BLS24_509)

        txid = node_wallet.sendtoaddress(node_wallet.getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        lock = node.getislocks([txid])[0]
        assert_equal(int(lock["hex"][:2], 16), 1)
        assert_equal(len(lock["signature"]), 2 * SIG_SIZE_BLS12_381)
        quorums = node.quorum("list")
        assert "llmq_test_instantsend" in quorums and len(quorums["llmq_test_instantsend"]) > 0
        # The types whose every role moved are retired
        assert_equal(quorums.get("llmq_test", []), [])
        assert_equal(quorums.get("llmq_test_platform", []), [])


if __name__ == '__main__':
    Bls24RolesTest().main()
