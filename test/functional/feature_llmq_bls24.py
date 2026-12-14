#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Quorum types on BLS24-509 (dips#201).

Before pqai2 is active no block carries a commitment of such a type. From its activation the blocks of each DKG
interval of llmq_test_bls24 carry one of version 5 and those of llmq_test_dip0024_bls24 one of version 6 per quorum
index. Their members are masternodes with an operator key on the curve, and only while four fifths of the
selectable masternodes have one.
"""

from test_framework.messages import (
    CFinalCommitment,
    CFinalCommitmentPayload,
    CRecoveredSig,
    CTransaction,
    msg_qsigrec,
    ser_compact_size,
    ser_uint256,
)
from test_framework.p2p import P2PInterface
from test_framework.pqmn import PqKey, ROLE_BLS24_OPERATOR, block_with, pqai_args
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

PQMN_HEIGHT = 200
PQAI2_HEIGHT = 300
LLMQ_TEST = 100
LLMQ_TEST_V17 = 102
LLMQ_TEST_DIP0024 = 103
LLMQ_TEST_BLS24 = 110
LLMQ_TEST_DIP0024_BLS24 = 112
DKG_INTERVAL = 24


class msg_raw:
    __slots__ = ("msgtype", "payload")

    def __init__(self, msgtype, payload):
        self.msgtype = msgtype
        self.payload = payload

    def serialize(self):
        return self.payload


class LLMQBls24Test(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        pqai2_args = f"-vbparams=pqai2:0:999999999999:{PQAI2_HEIGHT}:10:8:6:5:0"
        self.set_dash_test_params(6, 5, extra_args=[[pqai_args(PQMN_HEIGHT), pqai2_args]] * 6)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def commitments(self, first, last):
        """The commitments mined from height `first` to `last`, by type: (height, version, quorum index, key)"""
        node = self.nodes[0]
        found = {}
        for height in range(first, last + 1):
            for tx in node.getblock(node.getblockhash(height), 2)["tx"]:
                if "qcTx" not in tx:
                    continue
                qc = tx["qcTx"]["commitment"]
                found.setdefault(qc["llmqType"], []).append(
                    (height, qc["version"], qc["quorumIndex"], qc["quorumPublicKey"]))
        return found

    def commitment_tx(self, llmq_type, version, size, signers=0):
        """A commitment for the next block of the type's current DKG interval, null unless it names signers"""
        node = self.nodes[0]
        height = node.getblockcount() + 1
        qc = CFinalCommitment()
        qc.nVersion = version
        qc.llmqType = llmq_type
        qc.quorumHash = int(node.getblockhash(height - height % DKG_INTERVAL), 16)
        qc.signers = [i < signers for i in range(size)]
        qc.validMembers = [False] * size
        if qc.has_bls24_version():
            qc.quorumPublicKey, qc.quorumSig, qc.membersSig = b"\0" * 256, b"\0" * 64, b"\0" * 64
        payload = CFinalCommitmentPayload()
        payload.nVersion = 1
        payload.nHeight = height
        payload.commitment = qc
        tx = CTransaction()
        tx.nVersion = 3
        tx.nType = 6
        tx.vExtraPayload = payload.serialize()
        return tx.serialize().hex()

    def signing_messages(self, llmq_type, quorum_hash):
        """A recovered signature and a session announcement that name a quorum of a type"""
        rec_sig = CRecoveredSig()
        rec_sig.llmqType, rec_sig.quorumHash, rec_sig.id, rec_sig.msgHash = llmq_type, quorum_hash, 1, 1
        announcement = ser_compact_size(1) + ser_compact_size(1) + bytes([llmq_type])
        announcement += ser_uint256(quorum_hash) + ser_uint256(1) + ser_uint256(1)
        return msg_qsigrec(rec_sig), msg_raw(b"qsigsesann", announcement)

    def check_message(self, target, message, refused):
        """A node drops a new peer for one message (a misbehaviour score of 100), or scores it nothing"""
        peer = target.add_p2p_connection(P2PInterface())
        peer_id = target.getpeerinfo()[-1]["id"]
        if refused:
            peer.send_message(message)
            peer.wait_for_disconnect()
            return
        with target.assert_debug_log([], unexpected_msgs=[f"Misbehaving: peer={peer_id} "]):
            peer.send_message(message)
            peer.sync_with_ping()
        target.disconnect_p2ps()

    def register_bls24_keys(self, mninfos):
        node = self.nodes[0]
        fees = [node.getnewaddress() for _ in mninfos]
        node.sendmany("", {fee: 1 for fee in fees})
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        keys = {}
        for mn, fee in zip(mninfos, fees):
            keys[mn.proTxHash] = PqKey(node, ROLE_BLS24_OPERATOR)
            node.protx("pq_register_operator", mn.proTxHash, mn.keyOperator, "", fee, True, keys[mn.proTxHash].seed)
        self.sync_mempools()
        # A provider transaction is not locked: a miner takes it after ten minutes
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        for mn in mninfos:
            assert_equal(node.protx("info", mn.proTxHash)["state"]["pq"]["pubKeyOperatorBls24"],
                         keys[mn.proTxHash].pubkey.hex())
        return keys

    def upcoming_members(self, llmq_type):
        """The masternodes that `quorum dkginfo` (a masternode's command) predicts for the next DKG of a type, or None
        where it cannot"""
        node = self.mninfo[0].get_node(self)
        members = set()
        for mn in self.mninfo:
            for dkg in node.quorum("dkginfo", mn.proTxHash)["upcoming_dkgs"]:
                if dkg["llmqType"] != llmq_type:
                    continue
                if not dkg["known"]:
                    return None
                if dkg["isMember"]:
                    members.add(mn.proTxHash)
        return members

    def move_to_work_block(self):
        """To a tip whose next DKG of the 24-block types has its work block mined"""
        node = self.nodes[0]
        self.generate(node, (DKG_INTERVAL - 4 - node.getblockcount() % DKG_INTERVAL) % DKG_INTERVAL)

    def run_test(self):
        node = self.nodes[0]
        assert node.getblockcount() < PQMN_HEIGHT
        self.generate(node, PQMN_HEIGHT + 2 - node.getblockcount())

        self.log.info("Three of the five masternodes register an operator key on BLS24-509 before pqai2")
        self.register_bls24_keys(self.mninfo[:3])
        self.generate(node, PQAI2_HEIGHT - 2 - node.getblockcount())
        assert not node.getdeploymentinfo()["deployments"]["pqai2"]["active"]
        before = self.commitments(1, node.getblockcount())
        assert LLMQ_TEST in before
        assert LLMQ_TEST_BLS24 not in before
        assert LLMQ_TEST_DIP0024_BLS24 not in before

        self.log.info("Before pqai2 a block with a commitment of a type on BLS24-509 is refused, null or not")
        for tx in (self.commitment_tx(LLMQ_TEST_BLS24, 5, 3), self.commitment_tx(LLMQ_TEST_DIP0024_BLS24, 6, 4),
                   self.commitment_tx(LLMQ_TEST_BLS24, 5, 3, signers=2)):
            assert_equal(node.submitblock(block_with(node, tx)), "bad-qc-commitment-type")
        self.log.info("... while one of a type on BLS12-381 that is not enabled is accepted, as it always was")
        assert LLMQ_TEST_V17 not in before
        tip = node.getblockcount()
        assert_equal(node.submitblock(block_with(node, self.commitment_tx(LLMQ_TEST_V17, 3, 3))), None)
        assert_equal(node.getblockcount(), tip + 1)
        self.sync_blocks()

        self.log.info("A signing message that names a type on BLS24-509 is one of an unknown type: none of them signs")
        mn_node = self.mninfo[0].get_node(self)
        for llmq_type in (LLMQ_TEST_BLS24, LLMQ_TEST_DIP0024_BLS24, LLMQ_TEST):
            for message in self.signing_messages(llmq_type, 1):
                self.check_message(mn_node, message, refused=llmq_type != LLMQ_TEST)

        self.log.info("From pqai2's activation, the types on BLS24-509 are mined with their versions")
        self.generate(node, 2)
        assert node.getdeploymentinfo()["deployments"]["pqai2"]["active"]
        start = node.getblockcount()
        self.generate(node, 2 * DKG_INTERVAL)
        after = self.commitments(start + 1, node.getblockcount())
        # A null commitment in each of the nine blocks of the mining window of each interval, one per quorum index
        assert_equal(len(after[LLMQ_TEST_BLS24]), 2 * 9)
        for _, version, index, key in after[LLMQ_TEST_BLS24]:
            assert_equal((version, index, key), (5, 0, "00" * 256))
        rotating = after[LLMQ_TEST_DIP0024_BLS24]
        assert_equal(len(rotating), 2 * 9 * 2)
        assert all(version == 6 and key == "00" * 256 for _, version, _, key in rotating)
        assert_equal(sorted({index for _, _, index, _ in rotating}), [0, 1])
        assert all(version == 3 for _, version, _, _ in after[LLMQ_TEST])
        assert all(version == 4 for _, version, _, _ in after[LLMQ_TEST_DIP0024])

        self.log.info("With three of five keys (60%) the types take no members")
        self.move_to_work_block()
        assert_equal(self.upcoming_members(LLMQ_TEST_BLS24), set())
        assert_equal(len(self.upcoming_members(LLMQ_TEST)), 3)

        self.log.info("With four of five keys (80%) they take members among those with a key")
        keyed = {mn.proTxHash for mn in self.mninfo[:4]}
        self.register_bls24_keys(self.mninfo[3:4])
        self.generate(node, DKG_INTERVAL)
        self.move_to_work_block()
        members = self.upcoming_members(LLMQ_TEST_BLS24)
        assert_equal(len(members), 3)
        assert members <= keyed


if __name__ == '__main__':
    LLMQBls24Test().main()
