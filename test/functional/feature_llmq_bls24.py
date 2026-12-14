#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Quorum types on BLS24-509 (dips#201).

Before pqai2 is active no block carries a commitment of such a type. From its activation the blocks of each DKG
interval of llmq_test_bls24 carry one of version 5 and those of llmq_test_dip0024_bls24 one of version 6 per quorum
index. Their members are masternodes with an operator key on the curve, and only while four fifths of the
selectable masternodes have one. A member without its key on the curve leaves the DKG.
"""

import os
import shutil
import sys
from io import BytesIO

from test_framework.messages import (
    CFinalCommitment,
    CFinalCommitmentPayload,
    CInv,
    CRecoveredSig,
    CTransaction,
    hash256,
    msg_inv,
    msg_qsigrec,
    ser_compact_size,
    ser_dyn_bitset,
    ser_uint256,
    tx_from_hex,
    uint256_from_str,
)
from test_framework.p2p import P2PInterface
from test_framework.pqmn import PqKey, ROLE_BLS24_OPERATOR, block_with, pqai_args
from test_framework.test_framework import DashTestFramework
from test_framework.masternodes import check_banned, check_punished
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync, initialize_datadir

PQMN_HEIGHT = 200
PQAI2_HEIGHT = 300
LLMQ_TEST = 100
LLMQ_TEST_V17 = 102
LLMQ_TEST_DIP0024 = 103
LLMQ_TEST_BLS24 = 110
LLMQ_TEST_DIP0024_BLS24 = 112
DKG_INTERVAL = 24
MSG_QUORUM_FINAL_COMMITMENT = 21
MSG_QUORUM_COMPLAINT = 24
MSG_QUORUM_JUSTIFICATION = 25
PHASE_INITIALIZED, PHASE_CONTRIBUTE, PHASE_COMPLAIN, PHASE_JUSTIFY, PHASE_COMMIT = 1, 2, 3, 4, 5


class msg_raw:
    __slots__ = ("msgtype", "payload")

    def __init__(self, msgtype, payload):
        self.msgtype = msgtype
        self.payload = payload

    def serialize(self):
        return self.payload


class InvRecorder(P2PInterface):
    def __init__(self):
        super().__init__()
        self.inv_types = set()

    def on_inv(self, message):
        self.inv_types.update(inv.type for inv in message.inv)
        super().on_inv(message)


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

    def reference(self):
        """The vendored library's independent reference (src/bls24/reference), to sign as a member does"""
        path = os.path.join(self.config["environment"]["SRCDIR"], "src", "bls24", "reference")
        if path not in sys.path:
            sys.path.insert(0, path)
        import reference  # type: ignore[import]
        return reference

    def dkg_session(self, mn, quorum_hash):
        """A masternode's session of llmq_test_bls24 at the quorum hash, as `quorum dkgstatus 2` shows it, or None"""
        for session in mn.get_node(self).quorum("dkgstatus", 2)["session"]:
            if session["llmqType"] == "llmq_test_bls24" and session["status"]["quorumHash"] == quorum_hash:
                return session["status"]
        return None

    def round_is_through(self, quorum_hashes, observer, contributed):
        """Whether every member of every session of a DKG round, of all quorum types, runs its session and, with
        `contributed`, has sent its contribution and holds those of the others: no commitment of the round then
        names a member invalid. `observer` runs no session of a type on BLS24-509."""
        sessions = {}
        for mn in self.mninfo:
            for session in mn.get_node(self).quorum("dkgstatus", 2)["session"]:
                status = session["status"]
                if status["quorumHash"] in quorum_hashes:
                    sessions.setdefault((session["llmqType"], status["quorumHash"]), {})[mn.proTxHash] = status
        for (llmq_type, _), statuses in sessions.items():
            members = next(iter(statuses.values()))["allMembers"]
            senders = [member for member in members if member != observer.proTxHash or "bls24" not in llmq_type]
            if set(statuses) != set(senders):
                return False
            wanted = {members.index(sender) for sender in senders}
            if contributed and not all(status["sentContributions"] and
                                       wanted <= {c["memberIndex"] for c in status["receivedContributions"]}
                                       for status in statuses.values()):
                return False
        return True

    def complaint(self, signer_seed, quorum_hash, signer, members, complain_for):
        """A qcomplaint of member `signer` that complains about the member `complain_for` and votes nobody bad"""
        ref = self.reference()
        secret = ref.keygen(bytes.fromhex(signer_seed))[0]
        unsigned = bytes([LLMQ_TEST_BLS24]) + ser_uint256(int(quorum_hash, 16)) + ser_uint256(int(signer, 16))
        unsigned += ser_dyn_bitset([False] * len(members), False)
        unsigned += ser_dyn_bitset([member == complain_for for member in members], False)
        signature = ref.sign(secret, hash256(unsigned + bytes(64)))
        return unsigned + ref.encode(signature, 64)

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

    def restart_masternode(self, mn, bls24_seed=None):
        args = [f"-masternodebls24privkey={bls24_seed}"] if bls24_seed else []
        self.restart_node(mn.nodeIdx, extra_args=self._masternode_start_args(mn, args))
        force_finish_mnsync(mn.get_node(self))
        self.connect_nodes(mn.nodeIdx, 0)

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

    def revive_banned(self):
        """A masternode restarted just before a DKG can miss the DKGs of the BLS12-381 types that run with it and be
        banned, which takes the types on BLS24-509 below their share; a service update revives it, key kept"""
        node = self.nodes[0]
        banned = [mn for mn in self.mninfo if check_banned(node, mn)]
        for mn in banned:
            funds = node.getnewaddress()
            node.sendtoaddress(funds, 0.1)
            mn.update_service(node, submit=True, fundsAddr=funds)
        if banned:
            # A provider transaction is not locked: a miner takes it after ten minutes
            self.bump_mocktime(10 * 60 + 1)
            self.generate(node, 1)
            assert not any(check_banned(node, mn) for mn in self.mninfo)
        return banned

    def move_to_work_block(self):
        """To a tip four blocks before a DKG of the 24-block types starts, with no masternode banned at that DKG's
        work block, which is four blocks below the tip, and none penalised. A ban stays until the revival here, so
        nobody banned at a tip at or above the work block means nobody banned at the work block; a penalty wears off
        by one per block."""
        node = self.nodes[0]

        def above_work_block():
            return (node.getblockcount() + 8) % DKG_INTERVAL

        for _ in range(8):
            if above_work_block() <= 4 and not any(check_banned(node, mn) or check_punished(node, mn)
                                                   for mn in self.mninfo):
                if above_work_block() < 4:
                    self.generate(node, 4 - above_work_block())
                return
            self.revive_banned()
            self.generate(node, DKG_INTERVAL - above_work_block())
        raise AssertionError("masternodes are banned or penalised at every work block")

    def run_test(self):
        node = self.nodes[0]
        assert node.getblockcount() < PQMN_HEIGHT
        self.generate(node, PQMN_HEIGHT + 2 - node.getblockcount())

        self.log.info("Three of the five masternodes register an operator key on BLS24-509 before pqai2")
        keys = self.register_bls24_keys(self.mninfo[:3])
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
        keys.update(self.register_bls24_keys(self.mninfo[3:4]))
        self.generate(node, DKG_INTERVAL)
        self.move_to_work_block()
        members = self.upcoming_members(LLMQ_TEST_BLS24)
        assert_equal(len(members), 3)
        assert members <= keyed

        self.log.info("The masternodes with a key on BLS24-509 run its DKG and form a quorum")
        for mn in self.mninfo[:4]:
            self.restart_node(mn.nodeIdx, extra_args=self._masternode_start_args(
                mn, [f"-masternodebls24privkey={keys[mn.proTxHash].seed}"]))
            force_finish_mnsync(mn.get_node(self))
            self.connect_nodes(mn.nodeIdx, 0)
        status = self.mninfo[0].get_node(self).masternode("status")["bls24OperatorKey"]
        assert_equal(status["registered"], keys[self.mninfo[0].proTxHash].pubkey.hex())
        assert_equal(status["configured"], keys[self.mninfo[0].proTxHash].pubkey.hex())
        assert not status["missing"]
        assert "bls24OperatorKey" not in self.mninfo[4].get_node(self).masternode("status")
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        info = node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)
        assert_equal(len(info["quorumPublicKey"]), 2 * 256)
        members = {m["proTxHash"] for m in info["members"]}
        assert_equal(len(members), 3)
        assert members <= keyed
        assert all(m["valid"] for m in info["members"])
        mined_height = node.getblock(info["minedBlock"])["height"]
        mined = self.commitments(mined_height, mined_height)[LLMQ_TEST_BLS24]
        assert_equal([(version, key) for _, version, _, key in mined], [(5, info["quorumPublicKey"])])
        # Before any scenario restarts a masternode: a rotating cycle waits on the DKGs of every type at its base
        # block, and a masternode just restarted may not yet be connected to the members of a type it observes
        self.test_rotating_quorum(keys)

        self.log.info("A member started without its key on BLS24-509 takes no part, and the quorum forms without it")
        self.move_to_work_block()
        predicted = self.upcoming_members(LLMQ_TEST_BLS24)
        keyless = next(mn for mn in self.mninfo[:4] if mn.proTxHash in predicted)
        self.restart_node(keyless.nodeIdx, extra_args=self._masternode_start_args(keyless))
        force_finish_mnsync(keyless.get_node(self))
        self.connect_nodes(keyless.nodeIdx, 0)
        status = keyless.get_node(self).masternode("status")["bls24OperatorKey"]
        assert "configured" not in status
        assert status["missing"]
        # It runs no session of the type as a member, so it reports none, and the DKGs are not held up for it. The
        # framework expects a session of every online masternode, so the DKG is mined as if the node were offline,
        # which leaves the DKGs of the other types beside it unwatched: a penalty one of them gives is no matter of
        # this scenario and has worn off before the next (move_to_work_block)
        others = [mn for mn in self.mninfo if mn is not keyless]
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24,
                                       expected_members=2, expected_contributions=2, expected_commitments=2,
                                       mninfos_online=others, mninfos_valid=[])
        assert self.dkg_session(keyless, quorum_hash) is None
        valid = {m["proTxHash"]: m["valid"] for m in node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)["members"]}
        assert_equal(set(valid), predicted)
        assert_equal({pro_tx_hash for pro_tx_hash, is_valid in valid.items() if not is_valid}, {keyless.proTxHash})

        self.test_member_without_its_key_takes_no_part(keys)
        self.test_complaint_and_justification(keys)
        self.test_quorum_data_after_formation(keys)
        self.test_member_restarted_during_dkg(keys)
        self.test_operator_key_option()
        self.test_reorg_across_activation()

    def test_member_without_its_key_takes_no_part(self, keys):
        """Honest members vote a member that sent no contribution bad and complain about nobody, so a member whose node
        lacks its key would never be asked to justify by them. A complaint about it from another member, which is
        signed and valid, must not make that node justify a contribution it never made."""
        node = self.nodes[0]
        by_hash = {mn.proTxHash: mn for mn in self.mninfo}
        ref = self.reference()
        for label, seed in (("without its key", None), ("with a key that is not the one it registered",
                                                          PqKey(node, ROLE_BLS24_OPERATOR).seed)):
            self.log.info(f"A complaint about a member whose node runs {label}")
            self.move_to_work_block()
            lacking, signer, other = (by_hash[pro_tx_hash] for pro_tx_hash in sorted(self.upcoming_members(LLMQ_TEST_BLS24)))
            assert_equal(ref.encode(ref.public_key(ref.keygen(bytes.fromhex(keys[signer.proTxHash].seed))[0]), 256),
                         keys[signer.proTxHash].pubkey)
            self.restart_masternode(lacking, seed)
            lacking_node = lacking.get_node(self)
            log_position = lacking_node.debug_log_size(encoding="utf-8")

            def logged(*parts):
                with open(lacking_node.debug_log_path, encoding="utf-8", errors="replace") as debug_log:
                    debug_log.seek(log_position)
                    return any(all(part in line for part in parts) for line in debug_log)

            def mine_phase(phase, blocks=2):
                """To the next phase of the DKG, which the node's own phase handler then enters: it gives up a session
                whose phase it did not see"""
                self.generate(node, blocks, sync_fun=lambda: self.sync_blocks(online))
                self.wait_until(lambda: logged("WaitForNextPhase -- llmq_test_bls24 qi[0] - done, "
                                               f"curPhase={phase - 1 if phase > PHASE_INITIALIZED else -1}, "
                                               f"nextPhase={phase}"))

            # Every other masternode runs with its key, whatever an earlier scenario left it with
            for mn in self.mninfo[:4]:
                if mn is not lacking:
                    self.restart_masternode(mn, keys[mn.proTxHash].seed)
            online = [node] + [mn.get_node(self) for mn in self.mninfo]
            with_key = [mn for mn in self.mninfo if mn is not lacking]
            # The DKGs of every quorum type run at this base block, and their commitments penalise a member whose
            # contribution did not arrive: each step waits for all of them, as mine_quorum does
            mine_phase(PHASE_INITIALIZED, blocks=4)
            quorum_hash = node.getbestblockhash()
            self.wait_for_quorum_phase(quorum_hash, PHASE_INITIALIZED, 2, None, 0, with_key,
                                       llmq_type_name="llmq_test_bls24", all_types=True)
            self.wait_until(lambda: self.round_is_through({quorum_hash}, lacking, contributed=False))
            self.wait_for_quorum_connections(quorum_hash, 1, self.mninfo, llmq_type_name="llmq_test_bls24",
                                             wait_proc=lambda: self.bump_mocktime(1), all_types=True)
            members = self.dkg_session(other, quorum_hash)["allMembers"]
            mine_phase(PHASE_CONTRIBUTE)
            self.wait_until(lambda: self.round_is_through({quorum_hash}, lacking, contributed=True))
            # The sessions of quorum index 1 of the rotating types contribute a block later
            self.wait_for_offset_quorum_phase(quorum_hash, PHASE_CONTRIBUTE, with_key)
            self.generate(node, 1, sync_fun=lambda: self.sync_blocks(online))
            round_hashes = {quorum_hash, self.offset_quorum_hash(quorum_hash)}
            self.wait_until(lambda: self.round_is_through(round_hashes, lacking, contributed=True))

            # The signer stops once every contribution of the round has arrived, so that the complaint below is the
            # only one in its name
            self.stop_node(signer.nodeIdx)
            online.remove(signer.get_node(self))
            mine_phase(PHASE_COMPLAIN, blocks=1)
            peer = lacking_node.add_p2p_connection(InvRecorder())
            assert lacking_node.mnauth(lacking_node.getpeerinfo()[-1]["id"], signer.proTxHash, signer.pubKeyOperator)
            payload = self.complaint(keys[signer.proTxHash].seed, quorum_hash, signer.proTxHash, members,
                                     lacking.proTxHash)
            inv_hash = uint256_from_str(hash256(payload))
            peer.send_message(msg_inv([CInv(MSG_QUORUM_COMPLAINT, inv_hash)]))
            peer.wait_for_getdata([inv_hash])
            peer.send_message(msg_raw(b"qcomplaint", payload))
            peer.sync_with_ping()
            # The node has taken it into this session's complaints, whether it is a member of the session or not
            session = f"type=llmq_test_bls24, qIndex=0, h={node.getblock(quorum_hash)['height']},"
            received = f"received complaint from {signer.proTxHash}"
            self.wait_until(lambda: logged(session, received))

            # Its own phase handler goes through the Justify phase, where it would answer the complaint, and leaves it
            # for the next: the node stays up and justifies nothing
            mine_phase(PHASE_JUSTIFY)
            mine_phase(PHASE_COMMIT)
            peer.sync_with_ping()
            assert_equal(lacking_node.getbestblockhash(), node.getbestblockhash())
            assert self.dkg_session(lacking, quorum_hash) is None
            assert MSG_QUORUM_JUSTIFICATION not in peer.inv_types
            lacking_node.disconnect_p2ps()
            self.start_node(signer.nodeIdx, extra_args=self._masternode_start_args(
                signer, [f"-masternodebls24privkey={keys[signer.proTxHash].seed}"]))
            force_finish_mnsync(signer.get_node(self))
            self.connect_nodes(signer.nodeIdx, 0)
            self.sync_blocks()
        for mn in self.mninfo[:4]:
            self.restart_masternode(mn, keys[mn.proTxHash].seed)
        self.sync_blocks()

    def test_complaint_and_justification(self, keys):
        node = self.nodes[0]
        self.log.info("A member that deals wrong shares is complained about and justifies them with 52-byte shares")
        self.move_to_work_block()
        liar = next(mn for mn in self.mninfo[:4] if mn.proTxHash in self.upcoming_members(LLMQ_TEST_BLS24))
        liar.get_node(self).quorum("dkgsimerror", "contribution-lie", 100)
        # No ChainLock on the block that carries the commitment, which is replaced below
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24,
                                       expected_complaints=2, expected_justifications=1)
        liar.get_node(self).quorum("dkgsimerror", "contribution-lie", 0)
        info = node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)
        assert all(m["valid"] for m in info["members"])
        assert liar.proTxHash in {m["proTxHash"] for m in info["members"]}

        self.log.info("A block whose commitment of version 5 has another members' signature is refused")
        mined_block = info["minedBlock"]
        node.invalidateblock(mined_block)
        changed = []

        def other_members_signature(tx):
            payload = CFinalCommitmentPayload()
            payload.deserialize(BytesIO(tx.vExtraPayload))
            if payload.commitment.llmqType != LLMQ_TEST_BLS24 or payload.commitment.quorumHash != int(quorum_hash, 16):
                return
            assert_equal(payload.commitment.nVersion, 5)
            payload.commitment.membersSig = payload.commitment.quorumSig
            tx.vExtraPayload = payload.serialize()
            tx.rehash()
            changed.append(tx)
        assert_equal(node.submitblock(block_with(node, change_commitment=other_members_signature)), "bad-qc-invalid")
        assert_equal(len(changed), 1)
        node.reconsiderblock(mined_block)
        self.sync_blocks()
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()

        self.log.info("No member signs with a quorum on BLS24-509 yet, and a signing message that names it is refused")
        member = next(mn for mn in self.mninfo if mn.proTxHash in {m["proTxHash"] for m in info["members"]})
        assert not member.get_node(self).quorum("sign", LLMQ_TEST_BLS24, "00" * 32, "00" * 32)
        for message in self.signing_messages(LLMQ_TEST_BLS24, int(quorum_hash, 16)):
            self.check_message(member.get_node(self), message, refused=True)

    def test_quorum_data_after_formation(self, keys):
        node = self.nodes[0]
        # A quorum without wrong shares: the stored contributions of one whose shares were justified do not recover
        self.move_to_work_block()
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        info = node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)
        member = next(mn for mn in self.mninfo if mn.proTxHash == info["members"][0]["proTxHash"])
        member_node = member.get_node(self)
        share = member_node.quorum("info", LLMQ_TEST_BLS24, quorum_hash, True)["secretKeyShare"]
        key_shares = {m["proTxHash"]: m["pubKeyShare"] for m in member_node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)["members"]}
        assert_equal(len(share), 2 * 52)
        assert all(len(key_share) == 2 * 256 for key_share in key_shares.values())

        def quorum_data(include_share=False):
            data = member.get_node(self).quorum("info", LLMQ_TEST_BLS24, quorum_hash, include_share)
            return data.get("secretKeyShare"), {m["proTxHash"]: m.get("pubKeyShare") for m in data["members"]}

        self.log.info("A member restarted after the quorum formed reads its verification vector and share back")
        self.restart_masternode(member, keys[member.proTxHash].seed)
        assert_equal(quorum_data(True), (share, key_shares))

        def recover(bls24_seed):
            """Restart the member without its quorum database and let it recover what it can from the others"""
            self.stop_node(member.nodeIdx)
            shutil.rmtree(os.path.join(member_node.chain_path, "llmq"))
            args = ["-llmq-data-recovery=1"] + ([f"-masternodebls24privkey={bls24_seed}"] if bls24_seed else [])
            self.start_node(member.nodeIdx, extra_args=self._masternode_start_args(member, args))
            force_finish_mnsync(member.get_node(self))
            # As the framework restarts masternodes: the recovery threads connect to the other members themselves
            self.connect_nodes(member.nodeIdx, 0)
            log_position = member.get_node(self).debug_log_size(encoding="utf-8")
            self.generate(node, 1)
            self.bump_mocktime(11)
            return log_position

        def recovery_masks(log_position):
            with open(member.get_node(self).debug_log_path, encoding="utf-8", errors="replace") as debug_log:
                debug_log.seek(log_position)
                return {line.split("nDataMask (")[1].split(")")[0] for line in debug_log
                        if "DataRecoveryThread -- Start" in line and f"llmqType {LLMQ_TEST_BLS24}," in line
                        and quorum_hash in line}

        def wait_for(data, include_share=False):
            def check():
                self.bump_mocktime(1)
                return quorum_data(include_share) == data
            self.wait_until(check, timeout=60)

        self.log.info("Without its key on BLS24-509 it asks for the verification vector only, and keeps it")
        log_position = recover(None)
        wait_for((None, key_shares))
        assert_equal(recovery_masks(log_position), {"1/1"})
        self.restart_masternode(member)
        assert_equal(quorum_data(True), (None, key_shares))

        self.log.info("It keeps a verification vector that comes with shares it cannot decrypt")
        no_recovery = self._masternode_start_args(member, ["-llmq-data-recovery=0"])
        self.stop_node(member.nodeIdx)
        shutil.rmtree(os.path.join(member_node.chain_path, "llmq"))
        self.start_node(member.nodeIdx, extra_args=no_recovery)
        force_finish_mnsync(member.get_node(self))
        others = {pro_tx_hash for pro_tx_hash in key_shares if pro_tx_hash != member.proTxHash}
        self.connect_nodes(member.nodeIdx, 0)

        # The member's own quorum connections, which it makes again on a new block
        self.generate(node, 1)
        other_members = []

        def connected_to_another_member():
            self.bump_mocktime(1)
            other_members[:] = [p["id"] for p in member.get_node(self).getpeerinfo()
                                if p.get("verified_proregtx_hash") in others]
            return bool(other_members)
        self.wait_until(connected_to_another_member)
        peer_id = other_members[0]
        # The shares it cannot decrypt cost the peer nothing
        with member.get_node(self).assert_debug_log(["No operator key on BLS24-509 of the member"],
                                                    unexpected_msgs=["Misbehaving"]):
            assert member.get_node(self).quorum("getdata", peer_id, LLMQ_TEST_BLS24, quorum_hash, 3, member.proTxHash)
            wait_for((None, key_shares))
        self.restart_node(member.nodeIdx, extra_args=no_recovery)
        assert_equal(quorum_data(True), (None, key_shares))

        self.log.info("With its key it recovers its 52-byte share from the encrypted contributions of qdata")
        log_position = recover(keys[member.proTxHash].seed)
        wait_for((share, key_shares), include_share=True)
        assert_equal(recovery_masks(log_position), {"3/3"})
        self.restart_masternode(member, keys[member.proTxHash].seed)
        self.sync_blocks()

    def test_member_restarted_during_dkg(self, keys):
        """A member restarted once the contributions of its DKG on BLS24-509 have been verified takes no further part
        in it. The quorum forms with the member valid, and the member builds its share of the quorum's key from the
        contributions it stored before the restart."""
        node = self.nodes[0]
        self.log.info("A member restarted during a DKG on BLS24-509 builds its share from the contributions it stored")
        self.move_to_work_block()
        members = [mn for mn in self.mninfo if mn.proTxHash in self.upcoming_members(LLMQ_TEST_BLS24)]
        assert_equal(len(members), 3)
        restarted = members[0]
        others = [mn for mn in self.mninfo if mn is not restarted]
        nodes = [node] + [mn.get_node(self) for mn in self.mninfo]
        self.move_blocks(nodes, 4)
        quorum_hash = node.getbestblockhash()
        # Only the session of llmq_test_bls24 is followed: the DKGs of the other types beside it may lose messages to
        # a masternode an earlier scenario restarted, and a penalty they give has worn off before the next scenario
        self.wait_for_quorum_phase(quorum_hash, PHASE_INITIALIZED, 3, None, 0, self.mninfo,
                                   llmq_type_name="llmq_test_bls24")
        self.wait_for_quorum_connections(quorum_hash, 2, self.mninfo, llmq_type_name="llmq_test_bls24",
                                         wait_proc=lambda: self.bump_mocktime(1))
        if node.spork("show")["SPORK_23_QUORUM_POSE"] <= 1:
            self.wait_for_masternode_probes(quorum_hash, self.mninfo, wait_proc=lambda: self.bump_mocktime(1))
        for phase, received in ((PHASE_CONTRIBUTE, "receivedContributions"), (PHASE_COMPLAIN, "receivedComplaints")):
            self.move_blocks(nodes, 2)
            self.wait_for_quorum_phase(quorum_hash, phase, 3, received, 3 if phase == PHASE_CONTRIBUTE else 0,
                                       self.mninfo, llmq_type_name="llmq_test_bls24")

        # A member reports the complaint phase once it has verified the contributions it received and stored them
        self.restart_masternode(restarted, keys[restarted.proTxHash].seed)
        assert self.dkg_session(restarted, quorum_hash) is None
        for phase, received, count in ((PHASE_JUSTIFY, "receivedJustifications", 0),
                                       (PHASE_COMMIT, "receivedPrematureCommitments", 2), (6, None, 0)):
            self.move_blocks(nodes, 2)
            self.wait_for_quorum_phase(quorum_hash, phase, 2, received, count, others,
                                       llmq_type_name="llmq_test_bls24")
        self.wait_for_quorum_commitment(quorum_hash, others, llmq_type=LLMQ_TEST_BLS24)
        self.wait_for_quorum_commitments_on_miner(quorum_hash, others)
        self.bump_mocktime(1)
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(nodes))
        self.wait_for_quorum_list(quorum_hash, nodes, llmq_type_name="llmq_test_bls24")

        info = node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)
        assert_equal({m["proTxHash"]: m["valid"] for m in info["members"]},
                     {mn.proTxHash: True for mn in members})
        assert_equal(self.dkg_session(restarted, quorum_hash), None)
        share = restarted.get_node(self).quorum("info", LLMQ_TEST_BLS24, quorum_hash, True)["secretKeyShare"]
        assert_equal(len(share), 2 * 52)
        ref = self.reference()
        # A node that is no member has no verification vector, so no key shares
        member_view = members[1].get_node(self).quorum("info", LLMQ_TEST_BLS24, quorum_hash)
        key_share = next(m["pubKeyShare"] for m in member_view["members"] if m["proTxHash"] == restarted.proTxHash)
        assert_equal(ref.encode(ref.public_key(int(share, 16)), 256).hex(), key_share)
        self.generate(node, 8, sync_fun=lambda: self.sync_blocks(nodes))

    def test_reorg_across_activation(self):
        """A node that disconnects its blocks back to below pqai2's activation undoes the commitments of the quorums
        on BLS24-509 formed after it and drops messages of their types without a score; it has them again once it
        connects the blocks again"""
        node = self.nodes[0]
        quorum_hash = node.quorum("list")["llmq_test_bls24"][0]
        info = node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)
        commitment = None
        for tx in node.getblock(info["minedBlock"], 2)["tx"]:
            if tx.get("qcTx", {}).get("commitment", {}).get("quorumHash") == quorum_hash:
                payload = CFinalCommitmentPayload()
                payload.deserialize(BytesIO(tx_from_hex(tx["hex"]).vExtraPayload))
                if payload.commitment.llmqType == LLMQ_TEST_BLS24:
                    commitment = payload.commitment
        assert commitment is not None

        self.log.info("A node that disconnects its blocks to below pqai2's activation undoes the commitments of the "
                      "quorums on BLS24-509 formed after it")
        idx = len(self.nodes)
        initialize_datadir(self.options.tmpdir, idx, self.chain, self.disable_autoconnect)
        self.add_nodes(1, extra_args=[self.extra_args[0]])
        self.start_node(idx)
        observer = self.nodes[idx]
        force_finish_mnsync(observer)
        self.connect_nodes(idx, 0)
        self.sync_blocks([node, observer])
        assert_equal(observer.quorum("info", LLMQ_TEST_BLS24, quorum_hash)["quorumPublicKey"], info["quorumPublicKey"])
        tip = observer.getbestblockhash()
        first_active = observer.getblockhash(PQAI2_HEIGHT - 1)
        # The node would go back at once to a tip that a ChainLock names
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.disconnect_nodes(idx, 0)
        observer.invalidateblock(first_active)
        assert_equal(observer.getblockcount(), PQAI2_HEIGHT - 2)
        assert not observer.getdeploymentinfo()["deployments"]["pqai2"]["active"]
        assert "llmq_test_bls24" not in observer.quorum("list")
        assert_raises_rpc_error(-8, "quorum not found", observer.quorum, "info", LLMQ_TEST_BLS24, quorum_hash)

        self.log.info("... and drops a commitment of such a type that it asked a peer for without a score")
        # The undone commitment is mineable again, so the node would not ask for it: another one of the quorum
        commitment.membersSig = commitment.quorumSig
        payload = commitment.serialize()
        inv_hash = uint256_from_str(hash256(payload))
        peer = observer.add_p2p_connection(P2PInterface())
        with observer.assert_debug_log([f"commitment type {LLMQ_TEST_BLS24} not enabled at the tip"],
                                       unexpected_msgs=["Misbehaving"]):
            peer.send_message(msg_inv([CInv(MSG_QUORUM_FINAL_COMMITMENT, inv_hash)]))
            peer.wait_for_getdata([inv_hash])
            peer.send_message(msg_raw(b"qfcommit", payload))
            peer.sync_with_ping()
        observer.disconnect_p2ps()

        self.log.info("Once it connects the blocks again it has the quorum again")
        observer.reconsiderblock(first_active)
        assert_equal(observer.getbestblockhash(), tip)
        assert_equal(observer.quorum("info", LLMQ_TEST_BLS24, quorum_hash)["quorumPublicKey"], info["quorumPublicKey"])
        assert quorum_hash in observer.quorum("list")["llmq_test_bls24"]
        self.connect_nodes(idx, 0)
        self.sync_blocks()
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()

    def test_rotating_quorum(self, keys):
        node = self.nodes[0]
        self.log.info("A rotating quorum on BLS24-509 forms: commitments of version 6 for both quorum indexes")
        quorum_infos = self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24",
                                              llmq_type=LLMQ_TEST_DIP0024_BLS24, llmq_size=4)
        for index, info in enumerate(quorum_infos):
            assert_equal(info["quorumIndex"], index)
            assert_equal(len(info["quorumPublicKey"]), 2 * 256)
            assert all(m["valid"] and m["proTxHash"] in keys for m in info["members"])
            mined_height = node.getblock(info["minedBlock"])["height"]
            mined = self.commitments(mined_height, mined_height)[LLMQ_TEST_DIP0024_BLS24]
            assert (6, index, info["quorumPublicKey"]) in [(version, idx, key) for _, version, idx, key in mined]

    def test_operator_key_option(self):
        self.log.info("-masternodebls24privkey takes the 32-byte seed in hex, with -masternodeblsprivkey only")
        mn = self.mninfo[4]
        mn_node = mn.get_node(self)
        self.stop_node(mn.nodeIdx)
        mn_node.assert_start_raises_init_error(
            self.extra_args[mn.nodeIdx] + ["-masternodebls24privkey=" + "11" * 32],
            "Error: -masternodebls24privkey is the BLS24-509 key of a masternode's operator and needs -masternodeblsprivkey")
        for seed in ("11" * 31, "11" * 33, "11" * 52, "zz" * 32, "11" * 31 + "1"):
            mn_node.assert_start_raises_init_error(
                self._masternode_start_args(mn, [f"-masternodebls24privkey={seed}"]),
                "Error: Invalid masternodebls24privkey: a 32-byte seed in hex is expected")
        seed = "5a" * 32
        self.start_node(mn.nodeIdx, extra_args=self._masternode_start_args(mn, [f"-masternodebls24privkey={seed}"]))
        assert seed not in mn_node.debug_log_path.read_text()
        self.restart_masternode(mn)


if __name__ == '__main__':
    LLMQBls24Test().main()
