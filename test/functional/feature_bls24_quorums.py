#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Quorums on BLS24-509 through the bls24 deployment.

Before the deployment is active nothing differs from a node without it: no key on the new
curve can be registered, no quorum of the new types forms and ChainLocks are those of BLS12-381.
After it masternodes register an operator key on BLS24-509, the new quorum types run their DKGs,
and from the switch height ChainLocks and InstantSend locks are signed by them and anything
signed on BLS12-381 for those heights is refused.
"""

from decimal import Decimal
import importlib.util
from io import BytesIO
import os
import random
import shutil
import struct
import time

from test_framework.messages import (
    CFinalCommitment,
    CFinalCommitmentPayload,
    CInv,
    COIN,
    COutPoint,
    CTransaction,
    MSG_BLOCK,
    MSG_GOVERNANCE_OBJECT_VOTE,
    hash256,
    msg_clsig,
    msg_clsigbls24,
    msg_generic,
    msg_inv,
    ser_dyn_bitset,
    msg_isdlock,
    msg_notfound,
    ser_string,
    ser_uint256,
    tx_from_hex,
    uint256_from_str,
    uint256_to_string,
)
from test_framework.governance import prepare_object
from test_framework.p2p import P2PInterface, P2PMnListDiffStore
from test_framework.pqmn import pqai_args
from test_framework.test_framework import DashTestFramework
from test_framework.util import (
    append_config,
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
    force_finish_mnsync,
    get_datadir_path,
    initialize_datadir,
    softfork_active,
)

DKG_INTERVAL = 24
V24_HEIGHT = 300
ACTIVATION_HEIGHT = 20 * DKG_INTERVAL
# pqai brings role 4 of the key entries, which is where a masternode registers its key on BLS24-509
PQAI_HEIGHT = ACTIVATION_HEIGHT
SWITCH_DELAY = 5 * DKG_INTERVAL  # the default of regtest
# The penalty of the type on BLS24-509 is counted from the switch, whose height the chain decides
DKG_PENALTY_AFTER_SWITCH = 20 * DKG_INTERVAL

LLMQ_TEST = 100
LLMQ_TEST_V17 = 102
LLMQ_TEST_INSTANTSEND = 104
LLMQ_TEST_BLS24 = 110
LLMQ_TEST_PLATFORM_BLS24 = 113
LLMQ_TEST_DIP0024_BLS24 = 112

SCHEME_BLS12_381 = 0
SCHEME_BLS24_509 = 1
SIG_SIZE_BLS12_381 = 96
SIG_SIZE_BLS24_509 = 64
PUBKEY_SIZE_BLS12_381 = 48
PUBKEY_SIZE_BLS24_509 = 256
SECRET_SIZE_BLS24_509 = 52


MSG_QUORUM_FINAL_COMMITMENT = 21
MSG_QUORUM_RECOVERED_SIG = 28
MSG_CLSIG = 29
MSG_ISDLOCK = 31


class AnnouncingPeer(P2PInterface):
    """Announces final commitments that do not exist, each under a hash of its own, and records which of them the
    node asks for. With `at_every_tip` it does so each time the node announces a block to it."""
    def __init__(self, at_every_tip=0):
        super().__init__()
        self.at_every_tip = at_every_tip
        self.rounds = []
        self.blocks = set()
        self.asked = set()

    def announce(self, count):
        hashes = [random.getrandbits(256) for _ in range(count)]
        self.rounds.append(hashes)
        self.send_message(msg_inv([CInv(MSG_QUORUM_FINAL_COMMITMENT, inv_hash) for inv_hash in hashes]))

    def new_tip(self, block_hash):
        if self.at_every_tip and block_hash not in self.blocks:
            self.blocks.add(block_hash)
            self.announce(self.at_every_tip)

    def on_inv(self, message):
        for inv in message.inv:
            if inv.type & 0xff == MSG_BLOCK:
                self.new_tip(inv.hash)

    def on_headers(self, message):
        for header in message.headers:
            header.calc_sha256()
            self.new_tip(header.sha256)

    def on_getdata(self, message):
        self.asked.update(inv.hash for inv in message.inv if inv.type == MSG_QUORUM_FINAL_COMMITMENT)


class ChainLockPeer(P2PInterface):
    """Announces a ChainLock and sends it when the node asks for it: a node does not look at one it
    has not asked for"""
    def __init__(self):
        super().__init__()
        self.clsigs = {}

    def announce_clsig(self, clsig):
        inv_hash = uint256_from_str(hash256(clsig.serialize()))
        self.clsigs[inv_hash] = clsig
        self.send_message(msg_inv([CInv(MSG_CLSIG, inv_hash)]))
        self.wait_until(lambda: inv_hash not in self.clsigs)
        self.sync_with_ping()

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.hash in self.clsigs:
                self.send_message(self.clsigs.pop(inv.hash))


class CommitmentPeer(P2PInterface):
    """Announces a final commitment, or recovered signatures, and sends what the node asks for"""
    def __init__(self):
        super().__init__()
        self.commitments = {}
        self.recovered_sigs = {}

    def announce(self, commitment, wait=True):
        inv_hash = uint256_from_str(hash256(commitment))
        self.commitments[inv_hash] = commitment
        self.send_message(msg_inv([CInv(MSG_QUORUM_FINAL_COMMITMENT, inv_hash)]))
        if wait:
            self.wait_until(lambda: inv_hash not in self.commitments)
        return inv_hash

    def announce_recovered_sigs(self, recovered_sigs):
        for recovered_sig in recovered_sigs:
            self.recovered_sigs[uint256_from_str(hash256(recovered_sig))] = recovered_sig
        self.send_message(msg_inv([CInv(MSG_QUORUM_RECOVERED_SIG, inv_hash) for inv_hash in self.recovered_sigs]))

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.hash in self.commitments:
                self.send_message(msg_generic(b"qfcommit", self.commitments.pop(inv.hash)))
            if inv.hash in self.recovered_sigs:
                self.send_message(msg_generic(b"qsigrec", self.recovered_sigs.pop(inv.hash)))


def lock_message(lock, signature=None):
    message = msg_isdlock()
    message.deserialize(BytesIO(bytes.fromhex(lock["hex"])))
    if signature is not None:
        message.sig = signature
    return message


def lock_hash(lock):
    return uint256_from_str(hash256(bytes.fromhex(lock["hex"])))


class LockPeer(P2PInterface):
    """Records which locks it is asked for, sends those it was given and says that it has none of the others, as a
    node does"""
    def __init__(self):
        super().__init__()
        self.asked = []
        self.locks = {}

    def give(self, lock):
        self.locks[lock_hash(lock)] = lock_message(lock)

    def on_getdata(self, message):
        asked = [inv for inv in message.inv if inv.type == MSG_ISDLOCK]
        self.asked.extend(inv.hash for inv in asked)
        for inv in asked:
            if inv.hash in self.locks:
                self.send_message(self.locks[inv.hash])
        missing = [inv for inv in asked if inv.hash not in self.locks]
        if missing:
            self.send_message(msg_notfound(missing))


class Bls24QuorumsTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        args = [
            # v24 after the masternodes are registered: the framework reads their entries of the
            # masternode list as they were before it
            f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0",
            pqai_args(PQAI_HEIGHT),
            f"-testactivationheight=pqai2@{ACTIVATION_HEIGHT}",
            # No evo masternode here, so no Platform quorum on either curve
            "-llmqplatformbls24=none",
            # The DKG penalty of the type that locks the chain is turned on by a height, as a
            # network turns it on for a shape it has measured
            f"-bls24dkgpose=llmq_test_bls24:+{DKG_PENALTY_AFTER_SWITCH}",
        ]
        self.set_dash_test_params(6, 5, [args] * 6)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def coinbase_payload(self, node, block_hash=None):
        block_hash = block_hash or node.getbestblockhash()
        return node.getblock(block_hash, 2)["tx"][0]["cbTx"]

    def clsig_request_id(self, height):
        return hash256(ser_string(b"clsig") + height.to_bytes(4, "little"))[::-1].hex()

    def mine_mempool(self):
        """A transaction without an InstantSend lock is mined once it is ten minutes old"""
        node = self.nodes[0]
        self.sync_mempools()
        self.bump_mocktime(10 * 60 + 1)
        block_hash = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        assert_equal(node.getrawmempool(), [])
        return block_hash

    def mine_null_commitment(self, llmq_type, version, bls24_form=False, refused=None):
        """A block with a null commitment of a quorum type of three members: mined, or refused for a reason"""
        node = self.nodes[0]
        height = node.getblockcount() + 1
        payload = CFinalCommitmentPayload()
        payload.nVersion = 1
        payload.nHeight = height
        qc = payload.commitment
        qc.nVersion = version
        qc.llmqType = llmq_type
        qc.quorumHash = int(node.getblockhash(height - 1 - (height - 1) % DKG_INTERVAL), 16)
        qc.signers = qc.validMembers = [False] * 3
        key_size, sig_size = (PUBKEY_SIZE_BLS24_509, SIG_SIZE_BLS24_509) if bls24_form else (PUBKEY_SIZE_BLS12_381, SIG_SIZE_BLS12_381)
        qc.quorumPublicKey = bytes(key_size)
        qc.quorumSig = qc.membersSig = bytes(sig_size)
        tx = CTransaction()
        tx.nVersion = 3
        tx.nType = 6
        tx.vExtraPayload = payload.serialize()
        args = (self.nodes[0].getnewaddress(), [tx.serialize().hex()])
        if refused is None:
            self.generateblock(node, *args, sync_fun=self.sync_blocks)
            assert_equal(node.getblockcount(), height)
        else:
            assert_raises_rpc_error(None, refused, self.generateblock, node, *args, sync_fun=self.no_op)
            assert_equal(node.getblockcount(), height - 1)

    def fee_sources(self, count):
        """Funded addresses of the controller's wallet for the fees of provider transactions"""
        node = self.nodes[0]
        addresses = [node.getnewaddress() for _ in range(count)]
        node.sendmany("", {address: 1 for address in addresses})
        self.mine_mempool()
        return addresses

    def run_test(self):
        self.nodes[0].sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.nodes[0].sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.wait_for_sporks_same()

        self.test_before_activation()
        self.test_commitment_from_a_peer_before_activation()
        self.activate_by_name("pqai2", expected_activation_height=ACTIVATION_HEIGHT)
        self.test_key_registration()
        quorum_hash = self.test_dkg_on_bls24()
        self.test_chainlocks_before_switch()
        self.test_switch_decision()
        self.test_switch(quorum_hash)
        # The types whose roles have passed to the quorums on BLS24-509 have no commitment in a block any more
        self.mine_null_commitment(LLMQ_TEST, version=3, refused="bad-qc-type-not-enabled")
        self.test_commitment_from_a_peer()
        self.test_commitment_reaches_a_miner_without_masternode_peers()
        self.test_invalid_chainlocks()
        self.test_instantsend_after_switch()
        self.test_invalid_instantsend_locks()
        self.test_lock_sources()
        self.test_invalid_votes_from_a_peer()
        self.test_masternode_list_diff()
        self.test_signers_offline()
        self.test_restart_and_fresh_sync()
        self.test_dkg_penalty()
        self.test_reorg_across_activation()

    def commitment_of_a_peer(self, quorum_hash, llmq_type, quorum_secret, signing_secret):
        """A commitment that names every member as a signer, with a quorum key of the sender's own"""
        reference = self.reference()
        qc = CFinalCommitment()
        qc.nVersion = 5
        qc.llmqType = llmq_type
        qc.quorumHash = int(quorum_hash, 16)
        qc.signers = qc.validMembers = [True] * 3
        qc.quorumPublicKey = reference.encode(reference.public_key(quorum_secret), PUBKEY_SIZE_BLS24_509)
        qc.quorumVvecHash = 1
        signed = hash256(bytes([llmq_type]) + ser_uint256(qc.quorumHash) + ser_dyn_bitset(qc.validMembers, False) + qc.quorumPublicKey +
                         ser_uint256(qc.quorumVvecHash))
        qc.quorumSig = reference.encode(reference.sign(signing_secret, signed), SIG_SIZE_BLS24_509)
        # A signature, of no member
        qc.membersSig = reference.encode(reference.sign(signing_secret, signed), SIG_SIZE_BLS24_509)
        return qc.serialize()

    @staticmethod
    def add_manual_peer(node, connect_id=11):
        """A peer that the node connects to as to one added by hand, over v1 whatever -v2transport is (a onetry
        connection does not fall back to it). It listens where the node of the test with the index MAX_NODES -
        connect_id would, and the port stays taken."""
        manual = CommitmentPeer()
        manual.p2p_connected_to_node = False
        manual.peer_accept_connection(connect_cb=lambda address, port: node.addnode(f"{address}:{port}", "onetry", False), connect_id=connect_id,
                                      net=node.chain, timeout_factor=node.timeout_factor, supports_v2_p2p=False, reconnect=False)()
        manual.wait_for_connect()
        node.p2ps.append(manual)
        manual.wait_for_verack()
        manual.sync_with_ping()
        assert_equal([p["connection_type"] for p in node.getpeerinfo() if p["subver"] == manual.strSubVer], ["manual"])
        return manual

    def test_commitment_from_a_peer_before_activation(self):
        """Until the deployment is active a commitment that names a type on BLS24-509 gets what a node without the
        curve gives it. There its versions are unknown ones with a key of BLS12-381, which the first 48 bytes of a
        key of this curve are not: the message is not read, nobody is scored and no connection ends.
        feature_bls24_dormant.py --configured compares these and the other cases with a record of develop."""
        node = self.nodes[0]
        self.generate(node, DKG_INTERVAL - node.getblockcount() % DKG_INTERVAL, sync_fun=self.sync_blocks)
        quorum_hash = node.getbestblockhash()
        not_as_develop = ["Misbehaving", "unrequested commitment", "is not valid", "invalid quorum signature",
                          "disconnecting manually connected peer"]
        peer = node.add_p2p_connection(CommitmentPeer())
        with node.assert_debug_log(["ProcessMessages(qfcommit, 455 bytes): Exception"], unexpected_msgs=not_as_develop):
            peer.send_and_ping(msg_generic(b"qfcommit", self.commitment_of_a_peer(quorum_hash, LLMQ_TEST_BLS24, 0x1111, 0x1111)))
        with node.assert_debug_log(["ProcessMessages(qfcommit, 455 bytes): Exception"], unexpected_msgs=not_as_develop):
            peer.announce(self.commitment_of_a_peer(quorum_hash, LLMQ_TEST_BLS24, 0x1234, 0x1234))
            peer.sync_with_ping()
        assert peer.is_connected
        node.disconnect_p2ps()
        # A peer that was added by hand: after activation it is disconnected for a commitment that fails
        manual = self.add_manual_peer(node, connect_id=1)
        with node.assert_debug_log(["ProcessMessages(qfcommit, 455 bytes): Exception"], unexpected_msgs=not_as_develop):
            manual.announce(self.commitment_of_a_peer(quorum_hash, LLMQ_TEST_BLS24, 0x3333, 0x3333))
            manual.sync_with_ping()
        assert manual.is_connected
        node.disconnect_p2ps()

    def test_before_activation(self):
        node = self.nodes[0]
        self.log.info("Before activation: the deployment is known, defined or started, and changes nothing")
        info = node.getdeploymentinfo()["deployments"]["pqai2"]
        assert_equal(info["type"], "bip9")
        assert_equal(info["bip9"]["status"], "defined")
        # Its height is fixed: masternodes sign no signal for it, which a late peer would keep in its mempool
        assert not info["bip9"]["ehf"]
        assert not info["active"]
        assert "signing_height" not in info

        key = node.bls24("generate")
        assert_equal(len(key["seed"]), 2 * 32)
        assert_equal(len(key["secret"]), 2 * SECRET_SIZE_BLS24_509)
        assert_equal(len(key["public"]), 2 * PUBKEY_SIZE_BLS24_509)
        assert_equal(key["scheme"], "bls24-509")
        assert_equal(node.bls24("fromseed", key["seed"]), key)
        seed = key.pop("seed")
        assert_equal(node.bls24("fromsecret", key["secret"]), key)
        assert node.bls24("generate")["seed"] != seed
        # The first KeyGen vector of the wire-format freeze (3.2)
        assert_equal(node.bls24("fromseed", bytes(range(32)).hex())["secret"],
                     "002d7d77db334a02d88c92a56ba732e5fbe17f8e1ba76170857f01bb0726bfb7afe6613ff26f0a68006e822e62fef5b30be64bdb")
        assert_equal(len(node.bls24("fromseed", bytes(range(48)).hex())["secret"]), 2 * SECRET_SIZE_BLS24_509)
        assert_raises_rpc_error(-8, "seed must be at least 32 bytes", node.bls24, "fromseed", "00" * 31)
        assert_raises_rpc_error(-8, "must be a valid secret key of BLS24-509", node.bls24, "fromsecret", "00" * SECRET_SIZE_BLS24_509)
        assert_raises_rpc_error(-8, "must be a valid secret key of BLS24-509", node.bls24, "fromsecret", "11" * 32)

        mn = self.mninfo[0]
        fee_source = self.fee_sources(1)[0]
        # Role 4 of a key entry, where the key is registered, is in a transaction type that pqai brings
        assert not softfork_active(node, "pqai")
        assert_raises_rpc_error(None, None, self.register_bls24_key, node, mn, fee_source)

        self.mine_quorum()
        tip = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        self.wait_for_chainlocked_block_all_nodes(tip)
        best = node.getbestchainlock()
        # There is one scheme, and none is named, until the deployment is active
        assert "scheme" not in best
        assert_equal(len(best["signature"]), 2 * SIG_SIZE_BLS12_381)
        # A block takes what it took before the deployment was known: a null commitment of a type
        # that is not enabled, of any version. It takes none of a type on BLS24-509
        self.mine_null_commitment(LLMQ_TEST_V17, version=5)
        self.mine_null_commitment(LLMQ_TEST_BLS24, version=5, bls24_form=True, refused="bad-qc-type-not-enabled")
        self.mine_null_commitment(LLMQ_TEST_BLS24, version=3, refused="bad-qc-type-not-enabled")
        cbtx = self.coinbase_payload(node)
        assert_equal(cbtx["version"], 4 if softfork_active(node, "v24") else 3)
        assert "bestCLScheme" not in cbtx
        assert_equal(cbtx["bestCLSignature"], best["signature"])
        assert "llmq_test_bls24" not in node.quorum("list")
        # The rotating quorums that sign InstantSend locks until the switch
        self.mine_cycle_quorum()
        self.mine_cycle_quorum()

    def test_key_registration(self):
        node = self.nodes[0]
        self.log.info("After activation: masternodes register operator keys on BLS24-509")
        assert softfork_active(node, "v24")
        info = node.getdeploymentinfo()["deployments"]["pqai2"]
        assert info["active"]
        assert_equal(info["height"], ACTIVATION_HEIGHT)
        # The switch waits for the keys and the quorums: nothing is decided, and no block decides
        # before the delay is over
        assert "signing_height" not in info
        assert_equal(info["bls24_switch"]["next_decision_height"], ACTIVATION_HEIGHT + SWITCH_DELAY)
        assert_equal(info["bls24_switch"]["masternodes_valid"], len(self.mninfo))
        assert_equal(info["bls24_switch"]["masternodes_registered"], 0)
        assert_equal(info["bls24_switch"]["masternodes_required"], 4)  # 80% of 5
        assert_equal(info["bls24_switch"]["ready"], False)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 1)
        # From the activation a block has no commitment of a type that is not enabled, null or not
        assert "llmq_test_instantsend" not in node.quorum("list")
        self.mine_null_commitment(LLMQ_TEST_INSTANTSEND, version=3, refused="bad-qc-type-not-enabled")

        # The coinbase names the scheme of its ChainLock from the activation on
        self.generate(node, 1, sync_fun=self.sync_blocks)
        cbtx = self.coinbase_payload(node)
        assert_equal(cbtx["version"], 6)
        assert_equal(cbtx["bestCLScheme"], SCHEME_BLS12_381)
        # A type on BLS24-509 that takes over no role, as the one of Platform here, runs no DKG
        assert "llmq_test_bls24" in node.quorum("list")
        assert "llmq_test_platform_bls24" not in node.quorum("list")
        self.mine_null_commitment(LLMQ_TEST_PLATFORM_BLS24, version=5, bls24_form=True, refused="bad-qc-type-not-enabled")
        assert_equal(cbtx["bestCLProof"], "")
        assert_equal(cbtx["bls24SwitchHeight"], 0)
        assert_equal(len(cbtx["bestCLSignature"]), 2 * SIG_SIZE_BLS12_381)

        self.bls24_keys = {}
        fee_sources = self.fee_sources(len(self.mninfo))
        self.log.info("Each operator registers its key on BLS24-509 as role 4 of a key entry, with its key of BLS12-381")
        for index, mn in enumerate(self.mninfo):
            key, txid = self.register_bls24_key(node, mn, fee_sources[index])
            self.bls24_keys[mn.proTxHash] = key
            decoded = node.getrawtransaction(txid, True)
            assert_equal(decoded["type"], 19)
            # The key of a seed is the same by "bls24 fromseed" and by "protx pq_keygen"
            assert_equal(node.protx("pq_keygen", "operatorBls24", key["seed"])["publicKey"], key["public"])
        self.mine_bls24_key_changes(self.mninfo)
        assert_equal(node.getrawmempool(), [])
        for mn in self.mninfo:
            info = node.protx("info", mn.proTxHash)
            assert_equal(self.bls24_operator_key(node, mn.proTxHash), self.bls24_keys[mn.proTxHash]["public"])
            # What was there before is as it was
            assert_equal(info["state"]["pubKeyOperator"], mn.pubKeyOperator)
        self.log.info("Once the operator has a key, its key of BLS12-381 registers no other")
        mn = self.mninfo[1]
        assert_raises_rpc_error(-8, "the operator's keys are set already", self.register_bls24_key, node, mn, fee_sources[0])

        self.log.info("Masternodes are given their secret keys")
        for mn in self.mninfo:
            # in the config and not in the arguments, to keep it over later restarts
            append_config(mn.get_node(self).datadir_path, [f"masternodebls24privkey={self.bls24_keys[mn.proTxHash]['secret']}"])
            self.stop_node(mn.nodeIdx)
            self.start_masternode(mn)
        for i in range(1, len(self.nodes)):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        for mn in self.mninfo:
            self.wait_until(lambda: mn.get_node(self).masternode("status")["state"] == "READY")

    def test_dkg_on_bls24(self):
        node = self.nodes[0]
        self.log.info("A quorum of llmq_test_bls24 runs its DKG and is mined")
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        assert quorum_hash in node.quorum("list")["llmq_test_bls24"]
        info = node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)
        assert_equal(len(info["quorumPublicKey"]), 2 * PUBKEY_SIZE_BLS24_509)
        assert_equal(len(info["members"]), self.llmq_size)
        for member in info["members"]:
            assert member["valid"]
        # A member holds the verification vector and its secret share of the quorum key
        member_mn = next(mn for mn in self.mninfo if mn.proTxHash == info["members"][0]["proTxHash"])
        member_info = member_mn.get_node(self).quorum("info", LLMQ_TEST_BLS24, quorum_hash, True)
        for member in member_info["members"]:
            assert_equal(len(member["pubKeyShare"]), 2 * PUBKEY_SIZE_BLS24_509)
        assert_equal(len(member_info["secretKeyShare"]), 2 * SECRET_SIZE_BLS24_509)
        commitment = node.getblock(info["minedBlock"], 2)["tx"]
        commitments = [tx["qcTx"]["commitment"] for tx in commitment if tx["type"] == 6]
        ours = [qc for qc in commitments if qc["llmqType"] == LLMQ_TEST_BLS24 and qc["quorumHash"] == quorum_hash]
        assert_equal(len(ours), 1)
        assert_equal(ours[0]["version"], 5)
        assert_equal(len(ours[0]["quorumSig"]), 2 * SIG_SIZE_BLS24_509)
        assert_equal(len(ours[0]["membersSig"]), 2 * SIG_SIZE_BLS24_509)
        return quorum_hash

    def test_chainlocks_before_switch(self):
        node = self.nodes[0]
        self.log.info("Until the switch height ChainLocks stay with the quorums on BLS12-381")
        assert "signing_height" not in node.getdeploymentinfo()["deployments"]["pqai2"]
        tip = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        self.wait_for_chainlocked_block_all_nodes(tip)
        best = node.getbestchainlock()
        assert_equal(best["scheme"], SCHEME_BLS12_381)
        assert_equal(len(best["signature"]), 2 * SIG_SIZE_BLS12_381)

    def test_switch_decision(self):
        node = self.nodes[0]
        self.log.info("Until the switch InstantSend locks are those of the rotating quorums on BLS12-381")
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        assert_equal(node.getislocks([txid])[0]["hex"][:2], "01")
        self.generate(node, 1, sync_fun=self.sync_blocks)

        self.log.info("The switch is decided once every role has its quorums on BLS24-509")
        # ChainLocks and EHF signals pass to llmq_test_bls24, which signs with two quorums
        self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        status = node.getdeploymentinfo()["deployments"]["pqai2"]["bls24_switch"]
        assert_equal(status["quorums"]["llmq_test_bls24"], {"mined": 2, "needed": 2, "members": 6, "members_valid": 6})
        assert_equal(status["masternodes_registered"], len(self.mninfo))
        assert_equal(status["masternodes_taking_part"], len(self.mninfo))
        assert_equal(status["ready"], False)
        # InstantSend passes to the rotating llmq_test_dip0024_bls24, which signs with the two quorums of a cycle
        self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24", llmq_type=LLMQ_TEST_DIP0024_BLS24)
        status = node.getdeploymentinfo()["deployments"]["pqai2"]["bls24_switch"]
        assert_equal(status["quorums"]["llmq_test_dip0024_bls24"], {"mined": 2, "needed": 2, "members": 8, "members_valid": 8})
        assert_equal(status["ready"], True)
        self.test_locks_around_the_decision()
        assert_greater_than(self.switch_height, ACTIVATION_HEIGHT + SWITCH_DELAY)
        assert_equal(self.switch_height % DKG_INTERVAL, 0)
        for n in self.connected:
            assert_equal(n.getdeploymentinfo()["deployments"]["pqai2"]["signing_height"], self.switch_height)

    def node_apart(self, apart=True):
        """A node that syncs to here and is then kept apart from the others: it has the blocks and the locks it is given"""
        index = len(self.nodes)
        datadir = initialize_datadir(self.options.tmpdir, index, self.chain, self.disable_autoconnect)
        self.append_dip3_config(datadir)
        self.add_dynamically_node(self.extra_args[0])
        self.start_node(index)
        added = self.nodes[index]
        self.connect_nodes(index, 0)
        self.sync_blocks([self.nodes[0], added])
        force_finish_mnsync(added)
        if apart:
            self.disconnect_nodes(index, 0)
        return added

    def give_blocks(self, apart, height):
        """Gives a node that is kept apart the blocks of the others up to a height"""
        node = self.nodes[0]
        for h in range(apart.getblockcount() + 1, height + 1):
            apart.submitblock(node.getblock(node.getblockhash(h), 0))
        assert_equal(apart.getbestblockhash(), node.getblockhash(height))
        # A node without peers whose tip is a quarter of an hour old takes itself for one that has to sync
        # again when a peer leaves; it has caught up with all there is
        force_finish_mnsync(apart)

    def offer_locks(self, apart, locks):
        peer = apart.add_p2p_connection(P2PInterface())
        # A node whose only peer has just come, and whose tip is a quarter of an hour old, starts its sync again
        force_finish_mnsync(apart)
        with apart.assert_debug_log([], unexpected_msgs=["Misbehaving: peer="]):
            for lock in locks:
                message = msg_isdlock()
                message.deserialize(BytesIO(bytes.fromhex(lock["hex"])))
                peer.send_message(message)
            # A node answers a ping after a hundred of the messages that it takes before others, of which a lock
            # is one: it has taken them all when it has answered this many
            for _ in range(len(locks) // 100 + 1):
                peer.sync_with_ping()
            self.bump_mocktime(1)
        apart.disconnect_p2ps()

    def has_lock(self, n, lock):
        known = n.getislocks([lock["txid"]])
        return known != ["None"] and known[0]["signature"] == lock["signature"]

    def wait_for_lock(self, apart, lock, final):
        """The node has the lock, and reports its transaction as InstantSend-final or does not"""
        def has_it():
            self.bump_mocktime(1)
            return self.has_lock(apart, lock)
        self.wait_until(has_it)
        assert_equal(self.is_locked(apart, lock["txid"]), final)

    @staticmethod
    def is_locked(n, txid):
        return n.getrawtransaction(txid, True)["instantlock"]

    def pay_from_confirmed(self, address, amount):
        """A payment of the controller's wallet that spends one confirmed output and nothing that waits in the mempool"""
        node = self.nodes[0]
        utxo = next(u for u in node.listunspent(7) if u["amount"] > amount + 1)
        node.lockunspent(False, [{"txid": utxo["txid"], "vout": utxo["vout"]}])
        change = utxo["amount"] - amount - Decimal("0.001")
        raw = node.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}],
                                        {address: str(amount), node.getrawchangeaddress(): str(change)})
        return node.sendrawtransaction(node.signrawtransactionwithwallet(raw)["hex"])

    def double_spend(self, txid):
        """Another transaction of the controller's wallet that spends what this one spends"""
        node = self.nodes[0]
        decoded = node.decoderawtransaction(node.getrawtransaction(txid))
        inputs = [{"txid": txin["txid"], "vout": txin["vout"]} for txin in decoded["vin"]]
        total = sum(node.getrawtransaction(txin["txid"], True)["vout"][txin["vout"]]["value"] for txin in inputs)
        # Without a fee: it is mined with generateblock, whose coinbase does not count one
        raw = node.createrawtransaction(inputs, {node.getnewaddress(): str(total)})
        return node.signrawtransactionwithwallet(raw)["hex"]

    def refuses_block_with(self, n, raw_tx):
        tip = n.getbestblockhash()
        assert_raises_rpc_error(None, "conflict-tx-lock", self.generateblock, n, self.nodes[0].getnewaddress(), [raw_tx],
                                sync_fun=self.no_op)
        assert_equal(n.getbestblockhash(), tip)

    def mine_apart(self, n, raw_txs):
        """A block of a node that is kept apart, with these transactions and none of its mempool"""
        self.bump_mocktime(1)
        return self.generateblock(n, self.nodes[0].getnewaddress(), raw_txs, sync_fun=self.no_op)["hash"]

    def test_locks_around_the_decision(self):
        """InstantSend locks are of BLS12-381 until four blocks below the switch that a block decides, there are none
        in those four, and they are of BLS24-509 from the switch. A lock binds until its transaction is mined,
        whichever its curve."""
        node = self.nodes[0]
        # A node of the network with a wallet of its own, which is paid
        self.recipient = self.node_apart(apart=False)
        self.recipient.createwallet("recipient")
        connected = list(self.nodes)
        self.connected = connected
        info = node.getdeploymentinfo()["deployments"]["pqai2"]
        decision_height = info["bls24_switch"]["next_decision_height"]
        assert_greater_than(decision_height, node.getblockcount())
        while node.getblockcount() < decision_height - 1:
            self.bump_mocktime(1)
            self.generate(node, min(10, decision_height - 1 - node.getblockcount()), sync_fun=self.sync_blocks)
        # Still every role is with BLS12-381 until the height a block decides
        for n in connected:
            self.wait_for_chainlocked_block(n, node.getbestblockhash())
        assert_equal(node.getbestchainlock()["scheme"], SCHEME_BLS12_381)

        self.log.info("Locks of BLS12-381 signed below the deciding block, for transactions that are then kept out of the blocks")
        self.ahead, self.behind, self.miner = (self.node_apart() for _ in range(3))
        self.ahead.createwallet("apart")
        self.payment = Decimal("1.5")
        self.received = Decimal("1.25")
        self.trusted_before = self.recipient.getbalances()["mine"]["trusted"]
        # A payment to the wallet of a node kept apart, one within the controller's wallet and one to a node of the network
        txids = [self.pay_from_confirmed(self.ahead.getnewaddress(), self.payment), self.pay_from_confirmed(node.getnewaddress(), 1),
                 self.pay_from_confirmed(self.recipient.getnewaddress(), self.received)]
        self.wait_for_instantlock(*txids, nodes=connected)
        assert_equal(self.recipient.getbalances()["mine"]["trusted"], self.trusted_before + self.received)
        self.bls12_locks = [node.getislocks([txid])[0] for txid in txids]
        for txid in txids:
            assert_equal(node.getislocks([txid])[0]["hex"][:2], "01")
            node.prioritisetransaction(txid, -COIN)
        for lock in self.bls12_locks:
            for apart in (self.ahead, self.behind, self.miner):
                apart.sendrawtransaction(node.getrawtransaction(lock["txid"]))
                assert not self.is_locked(apart, lock["txid"])

        # And two that have no lock: they reach the masternodes while spork 2 has transactions locked only when they
        # are mined, and nothing signs for a transaction a second time before the switch
        def spork_2_is(value):
            # Not the nodes that are kept apart, which sign nothing
            node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", value)
            self.wait_until(lambda: all(n.spork("show")["SPORK_2_INSTANTSEND_ENABLED"] == value for n in connected))
        spork_2_is(1)
        self.unlocked_at_decision = [self.pay_from_confirmed(node.getnewaddress(), 1) for _ in range(2)]
        self.sync_mempools(connected)
        spork_2_is(0)
        self.bump_mocktime(30)
        for txid in self.unlocked_at_decision:
            node.prioritisetransaction(txid, -COIN)
            assert_equal(node.getislocks([txid]), ["None"])
        assert_equal(node.getblockcount(), decision_height - 1)
        assert node.getdeploymentinfo()["deployments"]["pqai2"]["bls24_switch"]["ready"]

        self.log.info("The deciding block: the quorums of BLS12-381 still sign")
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(connected))
        info = node.getdeploymentinfo()["deployments"]["pqai2"]
        self.switch_height = info["signing_height"]
        assert_equal(self.switch_height, decision_height + DKG_INTERVAL)
        assert "ehf_height" not in info["bip9"]
        txid = self.pay_from_confirmed(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid, nodes=connected)
        lock = node.getislocks([txid])[0]
        assert_equal(lock["hex"][:2], "01")
        node.prioritisetransaction(txid, -COIN)
        self.bls12_locks.append(lock)
        for apart in (self.ahead, self.behind):
            apart.sendrawtransaction(node.getrawtransaction(txid))

    def mine_connected_to(self, height):
        node = self.nodes[0]
        while node.getblockcount() < height:
            self.bump_mocktime(1)
            self.generate(node, min(10, height - node.getblockcount()), sync_fun=lambda: self.sync_blocks(self.connected))

    def test_switch(self, quorum_hash):
        node = self.nodes[0]
        connected = self.connected
        ahead, behind, miner = self.ahead, self.behind, self.miner
        S = self.switch_height
        payment, held, _, last_bls12 = self.bls12_locks

        self.log.info("Four blocks below the switch no lock is signed: a payment then waits without one")
        self.mine_connected_to(S - 5)
        paused = self.pay_from_confirmed(self.recipient.getnewaddress(), 2)
        self.sync_mempools(connected)
        node.prioritisetransaction(paused, -COIN)
        # A transaction before the pause has its lock within seconds (wait_for_instantlock above)
        self.let_lock_worker_run(20)
        for n in connected:
            assert_equal(n.getislocks([paused]), ["None"])
        self.mine_connected_to(S - 3)
        for n in connected:
            assert_equal(n.getislocks([paused]), ["None"])
        assert_equal(self.recipient.getbalances()["mine"]["untrusted_pending"], 2)

        self.log.info("From the switch what is signed is signed by the quorums on BLS24-509")
        # A block is locked when it is the tip, by the quorum type in force for the block after it:
        # the last ChainLock of BLS12-381 is that of the block two below the switch height
        last_before = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(connected))[0]
        assert_equal(node.getblockcount(), S - 2)
        for n in connected:
            self.wait_for_chainlocked_block(n, last_before)
        assert_equal(node.getbestchainlock()["scheme"], SCHEME_BLS12_381)
        self.last_bls12_381_chainlock = node.getbestchainlock()
        for apart in (ahead, behind, miner):
            self.give_blocks(apart, S - 2)
            assert_equal(apart.getislocks([payment["txid"]]), ["None"])

        self.log.info("A lock of BLS12-381 is taken by a node whose next block is below the switch, and by none past it")
        self.offer_locks(ahead, [payment])
        self.wait_for_lock(ahead, payment, final=True)
        balances = ahead.getbalances()["mine"]
        assert_equal((balances["trusted"], balances["untrusted_pending"]), (self.payment, 0))
        spend = self.double_spend(payment["txid"])
        self.refuses_block_with(ahead, spend)

        self.log.info("A miner keeps the block below the switch to itself, and spends in the next what a lock of BLS12-381 holds")
        withheld = self.mine_apart(miner, [])
        with_double_spend = self.mine_apart(miner, [self.double_spend(held["txid"])])
        assert_equal(miner.getblockcount(), S)
        # Released together: the first is a block like any other, the second is none for any node
        assert_equal(node.submitblock(miner.getblock(withheld, 0)), None)
        self.sync_blocks(connected)
        assert_equal(node.submitblock(miner.getblock(with_double_spend, 0)), "conflict-tx-lock")
        # A node that has heard of the block from the first knows it as invalid already. The first announces a
        # block to its peers before it has connected it: a node that has the block from there and has not come to
        # it yet answers "duplicate", and judges it in that call.
        answer = self.recipient.submitblock(miner.getblock(with_double_spend, 0))
        assert answer in ("conflict-tx-lock", "duplicate-invalid", "duplicate"), answer
        for n in (node, self.recipient):
            self.wait_until(lambda: any(tip["hash"] == with_double_spend and tip["status"] == "invalid" for tip in n.getchaintips()))
        first_after = withheld
        for n in connected:
            assert_equal(n.getbestblockhash(), first_after)
            assert self.is_locked(n, held["txid"])
        assert_equal(node.getblockcount(), S - 1)

        self.log.info("At the block below the switch the quorums on BLS24-509 sign for what waits without a lock")
        waited = [paused] + self.unlocked_at_decision
        self.wait_until(lambda: all(n.getislocks([txid]) != ["None"] for n in connected for txid in waited), timeout=120)
        bls24_locks = [node.getislocks([txid])[0] for txid in waited]
        for lock in bls24_locks:
            assert_equal(lock["hex"][:2], "03")
            assert_equal(len(lock["signature"]), 2 * SIG_SIZE_BLS24_509)
        assert_equal(self.recipient.getbalances()["mine"]["trusted"], self.trusted_before + self.received + 2)
        # The locks of BLS12-381 stay what they were
        for n in connected:
            for lock in self.bls12_locks:
                assert_equal(n.getislocks([lock["txid"]])[0]["hex"][:2], "01")

        # The other node takes the locks of BLS24-509 once its chain has decided, and one of BLS12-381 while its next
        # block is below the switch. One of BLS12-381 that came then and waits until its next block is the switch
        # is neither verified nor taken; the locks of BLS24-509 queued beside it are
        for txid in waited:
            behind.sendrawtransaction(node.getrawtransaction(txid))
        behind.setinstantsendworkeractive(False)
        with behind.assert_debug_log([f"ISDLOCK txid={lock['txid']}" for lock in [last_bls12] + bls24_locks]):
            self.offer_locks(behind, [last_bls12] + bls24_locks)
        self.give_blocks(behind, S - 1)
        # Its quorums are retired from the block below the switch: a verification would fail, and hold it against
        # the peer that relayed it in time
        with behind.assert_debug_log([], unexpected_msgs=[f"txid={last_bls12['txid']}, islock=", "Misbehaving: peer="]):
            behind.setinstantsendworkeractive(True)
            for lock in bls24_locks:
                self.wait_for_lock(behind, lock, final=True)
            self.let_lock_worker_run(4)
        assert_equal(behind.getislocks([last_bls12["txid"]]), ["None"])
        # And at the block below the switch none of BLS12-381 is taken when it comes
        with behind.assert_debug_log([], unexpected_msgs=[f"ISDLOCK txid={lock['txid']}" for lock in (payment, last_bls12)]):
            self.offer_locks(behind, [payment, last_bls12])
            self.bump_mocktime(5)
        for lock in (payment, last_bls12):
            assert_equal(behind.getislocks([lock["txid"]]), ["None"])

        for n in connected:
            self.wait_for_chainlocked_block(n, first_after)
        for n in connected:
            best = n.getbestchainlock()
            assert_equal(best["blockhash"], first_after)
            assert_equal(best["scheme"], SCHEME_BLS24_509)
            assert_equal(len(best["signature"]), 2 * SIG_SIZE_BLS24_509)
        best = node.getbestchainlock()
        # height, block hash, scheme id, length of the proof and the proof
        assert_equal(len(best["hex"]), 2 * (4 + 32 + 1 + 1 + SIG_SIZE_BLS24_509))
        assert node.verifychainlock(first_after, best["signature"], S - 1)
        # The same request signed by the quorum of BLS12-381 would be none: neither does the last
        # signature of that quorum lock this block
        assert not node.verifychainlock(first_after, self.last_bls12_381_chainlock["signature"], S - 1)
        assert node.verifychainlock(last_before, self.last_bls12_381_chainlock["signature"], S - 2)

        self.log.info("A lock of BLS12-381 made before the pause binds across the switch: a block at the switch that spends what it holds is refused")
        block_with_spend = self.mine_apart(behind, [spend])
        assert_equal(behind.getblockcount(), S)
        self.give_blocks(ahead, S - 1)
        for n in (ahead, node):
            assert_equal(n.submitblock(behind.getblock(block_with_spend, 0)), "conflict-tx-lock")
        behind.invalidateblock(block_with_spend)

        self.log.info("The coinbase of the next block carries it after the fields of version 4")
        next_block = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(connected))[0]
        cbtx = self.coinbase_payload(node, next_block)
        assert_equal(cbtx["version"], 6)
        assert_equal(cbtx["bestCLHeightDiff"], 0)
        assert_equal(cbtx["bestCLScheme"], SCHEME_BLS24_509)
        assert_equal(cbtx["bestCLProof"], best["signature"])
        assert_equal(cbtx["bestCLSignature"], "00" * SIG_SIZE_BLS12_381)
        for n in connected:
            self.wait_for_chainlocked_block(n, next_block)
        assert_equal(self.recipient.getbalances()["mine"]["trusted"], self.trusted_before + self.received + 2)

        self.log.info("Every lock binds until its transaction is mined: they are mined now, and all nodes are on one chain")
        for apart in (ahead, behind):
            self.connect_nodes(apart.index, 0)
        everyone = connected + [ahead, behind]
        for txid in [lock["txid"] for lock in self.bls12_locks] + waited:
            node.prioritisetransaction(txid, COIN)
        mined = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(everyone))[0]
        assert_equal(node.getrawmempool(), [])
        in_block = node.getblock(mined)["tx"]
        for txid in [lock["txid"] for lock in self.bls12_locks] + waited:
            assert txid in in_block
        for n in everyone:
            self.wait_for_chainlocked_block(n, mined)
        for _ in range(4):
            index = len(self.nodes) - 1
            self.stop_node(index)
            self.nodes.pop()
            shutil.rmtree(get_datadir_path(self.options.tmpdir, index))

        self.log.info("The quorums whose roles moved run no further DKG")
        listed = node.quorum("list")
        assert_greater_than(len(listed["llmq_test_bls24"]), 0)

    def test_commitment_from_a_peer(self):
        node = self.nodes[0]
        self.log.info("A commitment from a peer that is not a masternode: what is cheap is checked first")
        reference = self.reference()

        # The first block of a DKG interval is tip: the quorum that starts there has no commitment yet
        self.generate(node, DKG_INTERVAL - node.getblockcount() % DKG_INTERVAL, sync_fun=self.sync_blocks)
        quorum_hash = node.getbestblockhash()

        def commitment(llmq_type, quorum_secret, signing_secret):
            return self.commitment_of_a_peer(quorum_hash, llmq_type, quorum_secret, signing_secret)

        # The quorum's signature is one verification. The members' needs the sum of every signer's key, and is only
        # looked at for a commitment whose own signature holds. Either way the peer has sent its last message
        own_key_wrong_signature = commitment(LLMQ_TEST_BLS24, 0x1234, 0x4321)
        own_key = commitment(LLMQ_TEST_BLS24, 0x1234, 0x1234)
        for message, expected, unexpected in (
                (own_key_wrong_signature, "invalid quorum signature", "invalid aggregated members signature"),
                (own_key, "invalid aggregated members signature", "invalid quorum signature")):
            peer = node.add_p2p_connection(CommitmentPeer())
            with node.assert_debug_log([expected, "is not valid"], unexpected_msgs=[unexpected]):
                peer.announce(message)
                peer.wait_for_disconnect()

        # No block takes a commitment of a type that runs no DKG: nothing of it is verified, and the peer may be one
        # that is behind
        peer = node.add_p2p_connection(CommitmentPeer())
        with node.assert_debug_log([f"commitment of type {LLMQ_TEST_PLATFORM_BLS24}, which is not enabled"],
                                   unexpected_msgs=["is not valid"]):
            peer.announce(commitment(LLMQ_TEST_PLATFORM_BLS24, 0x1234, 0x1234))
            peer.sync_with_ping()
        node.disconnect_p2ps()

        self.log.info("Every commitment that fails its verification ends the connection it came on, as one of BLS12-381 does: nothing is counted")
        # Every peer of this test connects from the one address, which is asked for four commitments at a tip: a new
        # tip before the next three, and one more before the last
        self.generate(node, 1, sync_fun=self.sync_blocks)
        # The verification is two signatures whatever the number of signers. A commitment that differs in a byte
        # costs its sender a signature and a connection
        for secret in (0x5678, 0x9abc, 0xdef0):
            peer = node.add_p2p_connection(CommitmentPeer())
            with node.assert_debug_log(["invalid aggregated members signature", "is not valid"]):
                peer.announce(commitment(LLMQ_TEST_BLS24, secret, secret))
                peer.wait_for_disconnect()
        # The same bytes from the next connection are not asked for: what failed fails again
        peer = node.add_p2p_connection(CommitmentPeer())
        with node.assert_debug_log([], unexpected_msgs=["is not valid", "Misbehaving"]):
            again = peer.announce(commitment(LLMQ_TEST_BLS24, 0x9abc, 0x9abc), wait=False)
            for _ in range(3):
                self.bump_mocktime(30)
                peer.sync_with_ping()
        assert again in peer.commitments
        node.disconnect_p2ps()
        # One that ends inside its signatures is refused by its length, before a key or a signature is read
        self.generate(node, 1, sync_fun=self.sync_blocks)
        peer = node.add_p2p_connection(CommitmentPeer())
        with node.assert_debug_log(["bytes after its members", "malformed quorum commitment"], unexpected_msgs=["is not valid"]):
            peer.announce(commitment(LLMQ_TEST_BLS24, 0x4444, 0x4444)[:-1])
            peer.wait_for_disconnect()
        # One that was not asked for is refused by its hash, before anything of it is read
        peer = node.add_p2p_connection(CommitmentPeer())
        with node.assert_debug_log(["unrequested commitment", "Misbehaving"], unexpected_msgs=["is not valid"]):
            peer.send_and_ping(msg_generic(b"qfcommit", commitment(LLMQ_TEST_BLS24, 0x1111, 0x1111)))
        node.disconnect_p2ps()
        # A peer that the node connected to is as any other
        chosen = node.add_outbound_p2p_connection(CommitmentPeer(), p2p_idx=0, connection_type="outbound-full-relay")
        with node.assert_debug_log(["invalid aggregated members signature", "is not valid"]):
            chosen.announce(commitment(LLMQ_TEST_BLS24, 0x2222, 0x2222))
            chosen.wait_for_disconnect()
        node.disconnect_p2ps()
        # A peer that was added by hand is not punished for a score. It is disconnected all the same: it would
        # have every commitment it sends verified otherwise, for as long as the quorum is not mined
        manual = self.add_manual_peer(node)
        with node.assert_debug_log(["invalid aggregated members signature", "is not valid"]):
            manual.announce(commitment(LLMQ_TEST_BLS24, 0x3333, 0x3333))
            manual.wait_for_disconnect()
        node.disconnect_p2ps()
        # The masternodes form the quorum, and its commitment is mined as ever
        self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)

        self.log.info("Recovered signatures from a peer that proved no masternode key: none that was not asked for, two to a batch of those that were")
        active_quorum = node.quorum("list")["llmq_test_bls24"][0]
        signature = reference.encode(reference.sign(0x4242, b"\x11" * 32), SIG_SIZE_BLS24_509)

        def recovered_sig(request_id):
            return bytes([LLMQ_TEST_BLS24]) + ser_uint256(int(active_quorum, 16)) + ser_uint256(request_id) + b"\x77" * 32 + signature
        peer = node.add_p2p_connection(CommitmentPeer())
        with node.assert_debug_log(["that was not asked for, from a peer without MNAUTH"],
                                   unexpected_msgs=["verified recovered sig(s)", "invalid recSig", "Misbehaving"]):
            for request_id in range(1, 33):
                peer.send_message(msg_generic(b"qsigrec", recovered_sig(request_id)))
            peer.sync_with_ping()
            self.bump_mocktime(1)
            peer.sync_with_ping()
        assert peer.is_connected
        # Those the node asks the peer for are verified two at a time, and the first that fails is the last
        log_before = os.path.getsize(node.debug_log_path)
        with node.assert_debug_log(["invalid recSig from other node, banning"], timeout=60):
            peer.announce_recovered_sigs([recovered_sig(request_id) for request_id in range(101, 133)])
            peer.wait_for_disconnect(timeout=60)
        with open(node.debug_log_path, encoding="utf8") as log:
            log.seek(log_before)
            verified = [int(line.split("count=")[1].split(",")[0]) for line in log if "verified recovered sig(s). count=" in line]
        assert_greater_than(3, sum(verified))
        assert_greater_than(sum(verified), 0)

        # Valid ones that the node asked such a peer for are all taken, two to a batch: none is dropped for
        # having come with others
        # A node that has the blocks and none of the signatures: it was not there when the blocks were locked
        behind = self.node_apart()
        # Those of the ChainLocks of the last blocks, which a masternode has
        has_them = self.mninfo[0].get_node(self)
        heights = [height for height in range(node.getblockcount() - 16, node.getblockcount() - 1)
                   if has_them.quorum("hasrecsig", LLMQ_TEST_BLS24, self.clsig_request_id(height), node.getblockhash(height))][:6]
        assert_equal(len(heights), 6)
        valid = []
        for height in heights:
            assert not behind.quorum("hasrecsig", LLMQ_TEST_BLS24, self.clsig_request_id(height), node.getblockhash(height))
            known = has_them.quorum("getrecsig", LLMQ_TEST_BLS24, self.clsig_request_id(height), node.getblockhash(height))
            valid.append(bytes([LLMQ_TEST_BLS24]) + ser_uint256(int(known["quorumHash"], 16)) + ser_uint256(int(known["id"], 16)) +
                         ser_uint256(int(known["msgHash"], 16)) + bytes.fromhex(known["sig"]))
        peer = behind.add_p2p_connection(CommitmentPeer())
        force_finish_mnsync(behind)
        peer.announce_recovered_sigs(valid)

        def has_them_all():
            self.bump_mocktime(1)
            return all(behind.quorum("hasrecsig", LLMQ_TEST_BLS24, self.clsig_request_id(height), node.getblockhash(height)) for height in heights)
        self.wait_until(has_them_all, timeout=60)
        assert peer.is_connected
        behind.disconnect_p2ps()
        self.stop_node(behind.index)
        self.nodes.pop()
        shutil.rmtree(get_datadir_path(self.options.tmpdir, behind.index))

    def dkg_until_commitment(self, last_blocks_of=None):
        """A DKG of llmq_test_bls24 from the base block that is tip, up to where the masternodes and the controller
        have its final commitment and no block of the mining window is mined. The two blocks that bring the last
        phase are mined by `last_blocks_of`, if given: that node has them before any member has"""
        nodes = [self.nodes[0]] + [mn.get_node(self) for mn in self.mninfo]
        quorum_hash = self.nodes[0].getbestblockhash()
        name = {"llmq_type_name": "llmq_test_bls24", "all_types": False}
        self.wait_for_quorum_phase(quorum_hash, 1, self.llmq_size, None, 0, self.mninfo, **name)
        self.wait_for_quorum_connections(quorum_hash, 2, self.mninfo, wait_proc=lambda: self.bump_mocktime(1), **name)
        for phase, field, expected in ((2, "receivedContributions", self.llmq_size), (3, "receivedComplaints", 0),
                                       (4, "receivedJustifications", 0), (5, "receivedPrematureCommitments", self.llmq_size)):
            self.move_blocks(nodes, 2)
            self.wait_for_quorum_phase(quorum_hash, phase, self.llmq_size, field, expected, self.mninfo, **name)
        if last_blocks_of is None:
            self.move_blocks(nodes, 2)
        else:
            self.bump_mocktime(1)
            self.generate(last_blocks_of, 2, sync_fun=lambda: self.sync_blocks(nodes + [last_blocks_of]))
        self.wait_for_quorum_phase(quorum_hash, 6, self.llmq_size, None, 0, self.mninfo, **name)
        self.wait_for_quorum_commitment(quorum_hash, self.mninfo, llmq_type=LLMQ_TEST_BLS24)
        self.wait_for_quorum_commitments_on_miner(quorum_hash, self.mninfo)
        return quorum_hash

    def test_commitment_reaches_a_miner_without_masternode_peers(self):
        """A miner whose own peers are no masternodes takes the quorum's commitment from the peer it has, whatever
        peers that connected to it sent before and however many commitments they announce, and mines it."""
        node = self.nodes[0]
        reference = self.reference()
        self.log.info("A miner whose only peer is no masternode, and peers that send it commitments of the quorum that fail")
        index = len(self.nodes)
        datadir = initialize_datadir(self.options.tmpdir, index, self.chain, self.disable_autoconnect)
        self.append_dip3_config(datadir)
        self.add_dynamically_node(self.extra_args[0])
        self.start_node(index)
        miner = self.nodes[index]
        miner.setmocktime(self.mocktime)
        force_finish_mnsync(miner)
        # The miner connects to the controller, which is no masternode: its only peer, and one it chose
        self.connect_nodes(index, 0)
        self.wait_until(lambda: miner.getbestblockhash() == node.getbestblockhash())
        everyone = [node, miner] + [mn.get_node(self) for mn in self.mninfo]
        self.bump_mocktime(1)
        self.generate(node, DKG_INTERVAL - node.getblockcount() % DKG_INTERVAL, sync_fun=lambda: self.sync_blocks(everyone))
        quorum_hash = node.getbestblockhash()

        def refused_commitment(secret):
            qc = CFinalCommitment()
            qc.nVersion = 5
            qc.llmqType = LLMQ_TEST_BLS24
            qc.quorumHash = int(quorum_hash, 16)
            qc.signers = qc.validMembers = [True] * 3
            qc.quorumPublicKey = reference.encode(reference.public_key(secret), PUBKEY_SIZE_BLS24_509)
            qc.quorumVvecHash = 1
            signed = hash256(bytes([LLMQ_TEST_BLS24]) + ser_uint256(qc.quorumHash) + ser_dyn_bitset(qc.validMembers, False) +
                             qc.quorumPublicKey + ser_uint256(qc.quorumVvecHash))
            qc.quorumSig = qc.membersSig = reference.encode(reference.sign(secret, signed), SIG_SIZE_BLS24_509)
            return qc.serialize()

        # Commitments that are refused, from three connections: each is verified, and ends its connection
        for secret in (0x5151, 0x5252, 0x5353):
            peer = miner.add_p2p_connection(CommitmentPeer())
            with miner.assert_debug_log(["invalid aggregated members signature"]):
                peer.announce(refused_commitment(secret))
                peer.wait_for_disconnect()
        miner.disconnect_p2ps()
        force_finish_mnsync(miner)

        # What a node asks the peers that connected to it for is bounded for the node, not for a source: sixteen
        # commitments that nobody announced to it before, at one tip, and four of them from one address. The three
        # connections above came from this peer's address at this tip: one is left of its four. What a peer
        # announces beyond that is kept for it until the next tip (p2p_bls24_commitment_budget.py)
        announcer = miner.add_p2p_connection(AnnouncingPeer())
        announcer.announce(20)
        announcer.sync_with_ping()
        self.bump_mocktime(5)
        announcer.sync_with_ping()
        assert_equal(len(announcer.asked), 1)
        miner.disconnect_p2ps()

        # The masternodes run the DKG, and the controller has the commitment from them. The miner takes it from
        # the controller, the peer it chose, while a peer that connected to it announces twenty commitments at
        # every tip: the miner mines the blocks that bring the DKG's last phase, so at that tip it has been
        # announced those twenty before any member has made the quorum's commitment
        connected_at = miner.getblockcount()
        announcer = miner.add_p2p_connection(AnnouncingPeer(at_every_tip=20))
        with miner.assert_debug_log([f"received commitment for quorum {quorum_hash}:{LLMQ_TEST_BLS24}",
                                     "not asking inbound peer="], timeout=60):
            self.dkg_until_commitment(last_blocks_of=miner)
            self.bump_mocktime(1)
        announcer.sync_with_ping()
        self.bump_mocktime(5)
        announcer.sync_with_ping()
        # Ten blocks since the base, which reached the miner one or two at a time: four of this peer's at each tip
        # of the miner, of what it announced then or of what was kept for it from the tips before
        assert_greater_than(len(announcer.rounds), 4)
        assert_greater_than(4 * (miner.getblockcount() - connected_at + 1) + 1, len(announcer.asked))
        assert_greater_than(len(announcer.asked), 15)
        # At the tip that brought the last phase, the miner had put off more than three of the twenty before the
        # quorum's commitment came from the controller
        with open(miner.debug_log_path, encoding="utf-8", errors="replace") as log:
            lines = log.read().splitlines()
        last_tip = max(i for i, line in enumerate(lines) if f"UpdateTip: new best={miner.getbestblockhash()}" in line)
        came = next(i for i, line in enumerate(lines) if i > last_tip and f"received commitment for quorum {quorum_hash}:{LLMQ_TEST_BLS24}" in line)
        assert_greater_than(sum("not asking inbound peer=" in line for line in lines[last_tip:came]), 3)
        miner.disconnect_p2ps()
        # and mines it: the quorum forms with the miner's blocks alone
        while miner.getblockcount() < node.getblock(quorum_hash)["height"] + 19:
            self.bump_mocktime(1)
            self.generate(miner, 1, sync_fun=self.no_op)
        self.sync_blocks(everyone)
        assert quorum_hash in node.quorum("list")["llmq_test_bls24"]
        # A commitment that the miner took is not asked for again when a peer announces it after it was mined: the
        # peer that has it no longer would be asked for nothing, and that is held against a peer (four in a row)
        mined_block = node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)["minedBlock"]
        mined = [tx_from_hex(tx["hex"]) for tx in miner.getblock(mined_block, 2)["tx"] if tx["type"] == 6]
        # After the payload's version and height: the commitment, whose version and type come first
        mined = [tx.vExtraPayload[6:] for tx in mined if tx.vExtraPayload[8] == LLMQ_TEST_BLS24]
        assert_equal(len(mined), 1)
        late = miner.add_p2p_connection(AnnouncingPeer())
        late.send_message(msg_inv([CInv(MSG_QUORUM_FINAL_COMMITMENT, uint256_from_str(hash256(mined[0])))]))
        late.sync_with_ping()
        self.bump_mocktime(5)
        late.sync_with_ping()
        assert_equal(late.asked, set())
        miner.disconnect_p2ps()
        self.disconnect_nodes(index, 0)
        self.stop_node(index)
        self.nodes.pop()
        shutil.rmtree(get_datadir_path(self.options.tmpdir, index))
        # Eight blocks more, as after any quorum that the next steps sign with
        self.bump_mocktime(1)
        self.generate(node, 8, sync_fun=self.sync_blocks)

    def test_invalid_chainlocks(self):
        node = self.nodes[0]
        self.log.info("ChainLocks of the wrong scheme, of a wrong quorum and replays are refused")
        tip_height = node.getblockcount()
        tip = node.getbestblockhash()
        self.wait_for_chainlocked_block_all_nodes(tip)
        best = node.getbestchainlock()
        assert_equal(best["height"], tip_height)

        # Mine a block that no masternode sees, so that it has no ChainLock yet
        for i in range(1, len(self.nodes)):
            self.disconnect_nodes(0, i)
        height = tip_height + 1
        block_hash = self.generate(node, 1, sync_fun=self.no_op)[0]
        request_id = self.clsig_request_id(height)

        # A signature of the quorum on BLS12-381 over the same request does not lock the block
        assert_raises_rpc_error(-8, "invalid signature format", node.verifychainlock, block_hash, "00" * 10, height)
        assert not node.verifychainlock(block_hash, self.last_bls12_381_chainlock["signature"], height)
        assert not node.verifychainlock(block_hash, best["signature"], height)

        peer = node.add_p2p_connection(P2PInterface())
        # Unrequested: scored, and not taken
        garbage = msg_clsigbls24(height, int(block_hash, 16), b"\x01" * SIG_SIZE_BLS24_509)
        with node.assert_debug_log(["invalid clsigbls24"]):
            peer.send_message(garbage)
            peer.sync_with_ping()
        wrong_size = msg_clsigbls24(height, int(block_hash, 16), b"\x01" * SIG_SIZE_BLS12_381)
        with node.assert_debug_log(["invalid clsigbls24"]):
            peer.send_message(wrong_size)
            peer.sync_with_ping()
        unknown_scheme = msg_clsigbls24(height, int(block_hash, 16), bytes.fromhex(best["signature"]), scheme=2)
        with node.assert_debug_log(["invalid clsigbls24"]):
            peer.send_message(unknown_scheme)
            peer.sync_with_ping()
        # The valid signature of another block
        replay = msg_clsigbls24(height, int(block_hash, 16), bytes.fromhex(best["signature"]))
        with node.assert_debug_log(["unrequested clsig"]):
            peer.send_message(replay)
            peer.sync_with_ping()
        # A ChainLock of BLS12-381 for a height at which those do not sign any more
        old_scheme = msg_clsig(height, int(block_hash, 16), bytes.fromhex(self.last_bls12_381_chainlock["signature"]))
        with node.assert_debug_log(["unrequested clsig"]):
            peer.send_message(old_scheme)
            peer.sync_with_ping()
        assert not node.getblock(block_hash)["chainlock"]
        assert_equal(node.getbestchainlock()["height"], tip_height)

        # The same two when the node has asked for them: now the signature is looked at
        asked = node.add_p2p_connection(ChainLockPeer())
        for refused in (replay, old_scheme):
            with node.assert_debug_log(["invalid CLSIG"]):
                asked.announce_clsig(refused)
        # That was the one ChainLock on BLS24-509 verified for this peer: another that the node asks it for is not looked at
        another = msg_clsigbls24(height, int(block_hash, 16),
                                 self.reference().encode(self.reference().sign(0x4242, b"\x11" * 32), SIG_SIZE_BLS24_509))
        with node.assert_debug_log([], unexpected_msgs=["invalid CLSIG"]):
            asked.announce_clsig(another)
        # For a minute, not for the life of the connection: an honest peer's ChainLock fails at a node that is behind
        self.bump_mocktime(61)
        later = msg_clsigbls24(height, int(block_hash, 16),
                               self.reference().encode(self.reference().sign(0x4243, b"\x11" * 32), SIG_SIZE_BLS24_509))
        with node.assert_debug_log(["invalid CLSIG"]):
            asked.announce_clsig(later)
        assert not node.getblock(block_hash)["chainlock"]
        assert_equal(node.getbestchainlock()["height"], tip_height)

        # A ChainLock for a height this node has no quorum for yet, as an honest peer relays one to a node that is
        # behind, costs no verification: the peer's next is looked at
        ahead_of_us = node.add_p2p_connection(ChainLockPeer())
        with node.assert_debug_log(["invalid CLSIG"]):
            ahead_of_us.announce_clsig(msg_clsigbls24(height + 40, 0x7777, bytes.fromhex(best["signature"])))
        with node.assert_debug_log(["invalid CLSIG"]):
            ahead_of_us.announce_clsig(msg_clsigbls24(height, int(block_hash, 16),
                                                      self.reference().encode(self.reference().sign(0x4244, b"\x11" * 32), SIG_SIZE_BLS24_509)))

        # submitchainlock refuses them too
        assert_raises_rpc_error(-8, "invalid signature", node.submitchainlock, block_hash, best["signature"], height)
        assert_raises_rpc_error(-8, "invalid signature", node.submitchainlock, block_hash,
                                self.last_bls12_381_chainlock["signature"], height)
        node.disconnect_p2ps()

        for i in range(1, len(self.nodes)):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        self.wait_for_chainlocked_block_all_nodes(block_hash)
        assert_equal(node.getbestchainlock()["scheme"], SCHEME_BLS24_509)
        assert request_id is not None

    def test_instantsend_after_switch(self):
        node = self.nodes[0]
        self.log.info("InstantSend locks are signed by the rotating quorums on BLS24-509")
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.locked_txid = txid
        self.wait_for_instantlock(txid)
        for n in self.nodes:
            locks = n.getislocks([txid])
            assert_equal(len(locks), 1)
            assert_equal(len(locks[0]["signature"]), 2 * SIG_SIZE_BLS24_509)
            assert_equal(locks[0]["hex"][:2], "03")
        tip = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        self.wait_for_chainlocked_block_all_nodes(tip)
        assert_equal(node.getrawtransaction(txid, True)["confirmations"], 1)

    def test_invalid_instantsend_locks(self):
        node = self.nodes[0]
        self.log.info("InstantSend locks of the old version and locks with a bad signature lock nothing")
        # A node that leaves before the next cycle of the rotating type, for what follows that cycle
        receiver = self.node_apart()
        # A second cycle of the rotating type, and a lock of it: a lock that fails is scored only
        # if it fails against the quorums of the cycle before as well
        self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24", llmq_type=LLMQ_TEST_DIP0024_BLS24)
        self.test_lock_of_a_quorum_the_receiver_has_not(receiver)
        self.stop_node(receiver.index)
        self.nodes.pop()
        shutil.rmtree(get_datadir_path(self.options.tmpdir, receiver.index))
        self.locked_txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(self.locked_txid)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        # A transaction that only this node knows, so that no quorum locks it
        for i in range(1, len(self.nodes)):
            self.disconnect_nodes(0, i)
        address = node.getnewaddress()
        utxo = next(u for u in node.listunspent() if u["amount"] > 1 and u["confirmations"] > 6)
        raw = node.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}], {address: utxo["amount"] - Decimal("0.001")})
        signed = node.signrawtransactionwithwallet(raw)["hex"]
        tx = tx_from_hex(signed)
        tx.rehash()
        inputs = [txin.prevout for txin in tx.vin]
        valid_lock = node.getislocks([self.locked_txid])[0]
        # The cycle of the rotating type on BLS24-509 that signed that lock
        cycle_hash = int(valid_lock["cycleHash"], 16)

        peer = node.add_p2p_connection(P2PInterface())
        # Version 1 names the quorums on BLS12-381, which sign no more: dropped unseen, as a lock
        # that arrives from a peer still below the switch would be, without a score
        old_version = msg_isdlock(1, inputs, tx.sha256, cycle_hash, b"\x01" * SIG_SIZE_BLS12_381)
        with node.assert_debug_log([], unexpected_msgs=["Misbehaving: peer=", "ISDLOCK txid="]):
            peer.send_message(old_version)
            peer.sync_with_ping()
        assert peer.is_connected
        # Version 2 with the valid signature of another transaction's lock: checked against the
        # quorum of its cycle, refused and scored
        txid = node.sendrawtransaction(signed)
        replayed = msg_isdlock(3, inputs, tx.sha256, cycle_hash, bytes.fromhex(valid_lock["signature"]))
        with node.assert_debug_log(["Misbehaving: peer="], timeout=30):
            peer.send_message(replayed)
            peer.sync_with_ping()
            self.bump_mocktime(1)
        assert_equal(node.getislocks([txid]), ["None"])
        assert not node.getrawtransaction(txid, True)["instantlock"]
        # Version 2 with bytes that are no point of the curve where the signature stands: no quorum made it and no
        # honest peer relays it. Scored as a malformed lock is when its turn comes, and the connection ends
        garbage = msg_isdlock(3, inputs, tx.sha256, cycle_hash, b"\x01" * SIG_SIZE_BLS24_509)
        # From another peer: of the one whose lock was just refused nothing is looked at for a minute
        node.disconnect_p2ps()
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(["Misbehaving: peer="], timeout=30):
            peer.send_message(garbage)
            peer.wait_for_disconnect()
        assert_equal(node.getislocks([txid]), ["None"])
        node.disconnect_p2ps()
        # Thirty-two locks that carry a signature, from a peer that proved no masternode key, all there
        # before any is checked: two are verified, against the quorum of their cycle, and when that is not
        # the quorum that signed them the peer's others are not verified for it. (A peer that announces one of them
        # later is asked for it: test_lock_sources.)
        # With the peer still there, and with the peer gone before any is checked: its being gone frees it of nothing
        for peer_stays in (True, False):
            peer = node.add_p2p_connection(P2PInterface())
            node.setinstantsendworkeractive(False)
            for i in range(32):
                peer.send_message(msg_isdlock(3, [COutPoint(0xb1524 + i + 100 * peer_stays, 0)], 0xfa4e + i + 100 * peer_stays, cycle_hash,
                                              bytes.fromhex(valid_lock["signature"])))
            peer.sync_with_ping()
            if not peer_stays:
                node.disconnect_p2ps()
            log_before = os.path.getsize(node.debug_log_path)
            with node.assert_debug_log(["verification failed"], timeout=30):
                node.setinstantsendworkeractive(True)
                self.bump_mocktime(1)
            # What is left of the 32 would be checked within a few rounds of the worker, which sleeps 100 ms between them
            for _ in range(5):
                time.sleep(0.2)
                self.bump_mocktime(1)
            with open(node.debug_log_path, encoding="utf8") as log:
                log.seek(log_before)
                verified = [int(line.split("count=")[1].split(",")[0]) for line in log if "verified locks. count=" in line]
            # The two, once: the quorums of the cycle before have nothing to say about a lock whose own cycle's quorum was asked
            assert_equal(sum(verified), 2)
            node.disconnect_p2ps()

        for i in range(1, len(self.nodes)):
            self.connect_nodes(i, 0)
        # The masternodes hear of the transaction now and lock it
        for n in self.nodes[1:]:
            n.sendrawtransaction(signed)
        self.wait_for_instantlock(txid)
        assert_equal(node.getislocks([txid])[0]["hex"][:2], "03")
        self.generate(node, 1, sync_fun=self.sync_blocks)

    def test_lock_sources(self):
        """What one source of unverified locks of BLS24-509 has verified: a sixteenth of the queue, eight of a
        masternode and two of any other peer to a batch, and nothing for a minute once one of its locks was refused
        on its own signature, on whatever connection a masternode comes back. A lock that is left out so is taken
        from the next peer that announces it."""
        node = self.nodes[0]
        victim = self.node_apart()
        others = [n for n in self.nodes if n is not victim]
        txids = [node.sendtoaddress(node.getnewaddress(), 1) for _ in range(3)]
        self.wait_for_instantlock(*txids, nodes=others)
        locks = [node.getislocks([txid])[0] for txid in txids]
        for lock in locks:
            assert_equal(lock["hex"][:2], "03")
            victim.sendrawtransaction(node.getrawtransaction(lock["txid"]))
            assert_equal(victim.getislocks([lock["txid"]]), ["None"])
        capped, from_masternode, undecodable = locks

        self.log.info("A peer has a sixteenth of the queue of unverified locks: a lock that finds it full is taken from another peer")
        filler = victim.add_p2p_connection(LockPeer())
        honest = victim.add_p2p_connection(LockPeer())
        force_finish_mnsync(victim)
        victim.setinstantsendworkeractive(False)
        for message in self.unsigned_locks(capped, 64, 1):
            filler.send_message(message)
        filler.sync_with_ping()
        with victim.assert_debug_log(["64 locks of the peer wait already"]):
            filler.send_message(lock_message(capped))
            filler.sync_with_ping()
        # While the peer's others still wait, unverified
        self.wait_until_asked(honest, capped)
        victim.setinstantsendworkeractive(True)
        self.wait_for_lock(victim, capped, final=True)
        victim.disconnect_p2ps()

        self.log.info("A peer that proved a masternode's key and sends locks that no quorum signed: eight are verified, and nothing more for that masternode for a minute, on whatever connection")
        mn = self.mninfo[0]
        peer = self.as_masternode(victim, mn)
        victim.setinstantsendworkeractive(False)
        for message in self.unsigned_locks(from_masternode, 20, 2):
            peer.send_message(message)
        peer.sync_with_ping()
        offset = os.path.getsize(victim.debug_log_path)
        with victim.assert_debug_log(["verification failed"], timeout=30):
            victim.setinstantsendworkeractive(True)
            self.bump_mocktime(1)
        self.let_lock_worker_run(6)
        assert_equal(self.verified_since(victim, offset), 8)
        victim.disconnect_p2ps()
        honest = victim.add_p2p_connection(LockPeer())
        peer = self.as_masternode(victim, mn)
        offset = os.path.getsize(victim.debug_log_path)
        for message in self.unsigned_locks(from_masternode, 20, 3):
            peer.send_message(message)
        peer.send_message(lock_message(from_masternode))
        peer.sync_with_ping()
        self.wait_until_asked(honest, from_masternode)
        self.wait_for_lock(victim, from_masternode, final=True)
        # The one that the other peer sent, and none of the masternode's
        assert_equal(self.verified_since(victim, offset), 1)
        victim.disconnect_p2ps()

        self.log.info("A lock whose signature is no point of the group says of its source what one that is refused says: nothing of that masternode is verified for a minute, on whatever connection")
        mn = self.mninfo[1]
        cycle_hash = int(undecodable["cycleHash"], 16)
        peer = self.as_masternode(victim, mn)
        with victim.assert_debug_log(["Misbehaving: peer="], timeout=30):
            peer.send_message(msg_isdlock(3, [COutPoint(0xdead01, 0)], 0xbeef01, cycle_hash, b"\x01" * SIG_SIZE_BLS24_509))
            peer.wait_for_disconnect()
        victim.disconnect_p2ps()
        honest = victim.add_p2p_connection(LockPeer())
        peer = self.as_masternode(victim, mn)
        offset = os.path.getsize(victim.debug_log_path)
        peer.send_message(lock_message(undecodable))
        peer.sync_with_ping()
        self.wait_until_asked(honest, undecodable)
        self.wait_for_lock(victim, undecodable, final=True)
        assert_equal(self.verified_since(victim, offset), 1)
        victim.disconnect_p2ps()

        self.stop_node(victim.index)
        self.nodes.pop()
        shutil.rmtree(get_datadir_path(self.options.tmpdir, victim.index))
        self.generate(node, 1, sync_fun=self.sync_blocks)

    def let_lock_worker_run(self, seconds):
        """Time for the thread that verifies locks"""
        for _ in range(seconds):
            self.bump_mocktime(1)
            time.sleep(0.25)

    def wait_until_asked(self, honest, lock):
        """A lock that the node did not take from one peer is taken from another that announces it"""
        honest.give(lock)
        wanted = lock_hash(lock)
        honest.send_message(msg_inv([CInv(MSG_ISDLOCK, wanted)]))

        def asked():
            self.bump_mocktime(5)
            return wanted in honest.asked
        self.wait_until(asked, timeout=60)

    @staticmethod
    def unsigned_locks(lock, count, salt):
        """Locks of BLS24-509 on transactions that do not exist, with the signature of another lock: a point of the
        group, which the quorum of the cycle did not make for them"""
        cycle_hash, signature = int(lock["cycleHash"], 16), bytes.fromhex(lock["signature"])
        return [msg_isdlock(3, [COutPoint(0x5a17 + 1000 * salt + i, 0)], 0x7a17 + 1000 * salt + i, cycle_hash, signature) for i in range(count)]

    @staticmethod
    def as_masternode(victim, mn):
        """A connection to the node that has proved the operator key of the masternode"""
        peer = victim.add_p2p_connection(LockPeer())
        force_finish_mnsync(victim)
        peer_id = [p for p in victim.getpeerinfo() if p["subver"] == peer.strSubVer][-1]["id"]
        assert victim.mnauth(peer_id, mn.proTxHash, mn.pubKeyOperator)
        return peer

    @staticmethod
    def verified_since(victim, offset):
        with open(victim.debug_log_path, encoding="utf8") as log:
            log.seek(offset)
            return sum(int(line.split("count=")[1].split(",")[0]) for line in log if "verified locks. count=" in line)

    def test_lock_of_a_quorum_the_receiver_has_not(self, receiver):
        """The two quorums of a cycle have a commitment each, and a node can have one mined and not the other. A
        lock that the other one signed fails there, against a quorum of the cycle before: that says where the
        receiver is, and nothing about the peer that relayed the lock. The peer's next locks are taken."""
        node = self.nodes[0]
        self.log.info("A lock signed by a quorum whose commitment the receiver's chain has not: the peer that relays it is not held to it")
        quorums = {}
        for quorum_hash in node.quorum("list")["llmq_test_dip0024_bls24"]:
            info = node.quorum("info", LLMQ_TEST_DIP0024_BLS24, quorum_hash)
            quorums[info["quorumIndex"]] = info
        assert_equal(sorted(quorums), [0, 1])
        mined_block = quorums[0]["minedBlock"]
        mined_height = node.getblock(mined_block)["height"]
        assert_greater_than(mined_height, receiver.getblockcount())
        [mined_txid] = [tx["txid"] for tx in node.getblock(mined_block, 2)["tx"] if tx["type"] == 6 and
                        tx["qcTx"]["commitment"]["llmqType"] == LLMQ_TEST_DIP0024_BLS24 and
                        tx["qcTx"]["commitment"]["quorumHash"] == quorums[0]["quorumHash"]]
        # The commitment of the first quorum as a peer relays it: the payload of its transaction without version and height
        commitment = tx_from_hex(node.getrawtransaction(mined_txid, False, mined_block)).vExtraPayload[6:]
        self.give_blocks(receiver, mined_height - 1)
        peer = receiver.add_p2p_connection(CommitmentPeer())
        force_finish_mnsync(receiver)
        with receiver.assert_debug_log([f"received commitment for quorum {quorums[0]['quorumHash']}"]):
            peer.announce(commitment)
            peer.sync_with_ping()
        receiver.disconnect_p2ps()
        # Its own blocks from here: the first quorum's commitment is mined, the second's never
        for _ in range(12):
            self.bump_mocktime(1)
            self.generate(receiver, 1, sync_fun=self.no_op)
        force_finish_mnsync(receiver)
        listed = receiver.quorum("list")["llmq_test_dip0024_bls24"]
        assert quorums[0]["quorumHash"] in listed and quorums[1]["quorumHash"] not in listed

        # Locks of the network, by the quorum that signed each
        by_index = {0: [], 1: []}
        while len(by_index[0]) < 2 or len(by_index[1]) < 1:
            txid = node.sendtoaddress(node.getnewaddress(), 1)
            self.wait_for_instantlock(txid, nodes=[n for n in self.nodes if n != receiver])
            lock = node.getislocks([txid])[0]
            signer = node.quorum("selectquorum", LLMQ_TEST_DIP0024_BLS24, lock["id"])["quorumHash"]
            by_index[0 if signer == quorums[0]["quorumHash"] else 1].append(lock)

        def message(lock):
            relayed = msg_isdlock()
            relayed.deserialize(BytesIO(bytes.fromhex(lock["hex"])))
            return relayed
        peer = receiver.add_p2p_connection(P2PInterface())
        force_finish_mnsync(receiver)
        with receiver.assert_debug_log(["verification failed"], timeout=30):
            peer.send_message(message(by_index[1][0]))
            peer.sync_with_ping()
            self.bump_mocktime(1)
        # The same peer's locks of the quorum that the receiver has: verified, and they wait for their transactions
        with receiver.assert_debug_log([f"txid={lock['txid']}, islock={uint256_to_string(uint256_from_str(hash256(bytes.fromhex(lock['hex']))))}: processing islock"
                                        for lock in by_index[0][:2]], timeout=30):
            for lock in by_index[0][:2]:
                peer.send_message(message(lock))
            peer.sync_with_ping()
            self.bump_mocktime(1)
        assert peer.is_connected
        receiver.disconnect_p2ps()

    def test_invalid_votes_from_a_peer(self):
        node = self.nodes[0]
        self.log.info("Votes with an invalid signature on BLS24-509: the first that is verified and refused is scored, and the peer's others are not looked at")
        proposal_time = self.mocktime
        proposal = prepare_object(node, 1, uint256_to_string(0), proposal_time, 1, "Proposal", 1, node.getnewaddress())
        # A block takes its collateral once it is locked
        self.wait_for_instantlock(proposal["collateralHash"])
        self.bump_mocktime(6)
        self.generate(node, 6, sync_fun=self.sync_blocks)
        parent = int(node.gobject("submit", "0", 1, proposal_time, proposal["hex"], proposal["collateralHash"]), 16)
        info = node.protx("info", self.mninfo[0].proTxHash)
        assert self.bls24_operator_key(node, self.mninfo[0].proTxHash) is not None
        outpoint = COutPoint(int(info["collateralHash"], 16), info["collateralIndex"])
        # A point of the group, so that the pairing is what refuses it
        signature = self.reference().encode(self.reference().sign(0x4242, b"\x11" * 32), SIG_SIZE_BLS24_509)
        peer = node.add_p2p_connection(P2PInterface())

        def send_vote(vote_time, outpoint=outpoint):
            signal, outcome = 2, 1  # "valid", yes: a vote the operator key signs
            fields = ser_uint256(parent) + struct.pack("<ii", signal, outcome) + struct.pack("<q", vote_time)
            vote_hash = uint256_from_str(hash256(outpoint.serialize() + b"\x00" + b"\xff" * 4 + fields))
            peer.send_message(msg_inv([CInv(MSG_GOVERNANCE_OBJECT_VOTE, vote_hash)]))
            peer.send_message(msg_generic(b"govobjvote", outpoint.serialize() + ser_uint256(parent) + struct.pack("<ii", outcome, signal) +
                                          struct.pack("<q", vote_time) + ser_string(signature)))
            peer.sync_with_ping()
        # A vote of a masternode that the node does not know, as one that was registered a block ago is to a node
        # that is a block behind: scored as it was, and nothing was verified for it, so the peer's next is looked at
        with node.assert_debug_log(["Misbehaving: peer="], unexpected_msgs=["VerifyInsecure() failed"]):
            send_vote(self.mocktime - 1, COutPoint(0x5eed, 0))
        with node.assert_debug_log(["CGovernanceVote::CheckSignature -- VerifyInsecure() failed", "Misbehaving: peer="]):
            send_vote(self.mocktime)
        with node.assert_debug_log([], unexpected_msgs=["VerifyInsecure() failed", "Misbehaving: peer="]):
            for i in range(1, 6):
                send_vote(self.mocktime + i)
        assert peer.is_connected
        node.disconnect_p2ps()

    def reference(self):
        """src/bls24/reference/reference.py as a module"""
        if getattr(self, "reference_module", None) is None:
            path = os.path.join(self.config["environment"]["SRCDIR"], "src", "bls24", "reference", "reference.py")
            spec = importlib.util.spec_from_file_location("bls24_reference", path)
            self.reference_module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.reference_module)
        return self.reference_module

    def chainlock_quorum_members(self, height):
        """The masternodes of the quorum that signs the ChainLock of a block at this height"""
        node = self.nodes[0]
        quorum_hash = node.quorum("selectquorum", LLMQ_TEST_BLS24, self.clsig_request_id(height))["quorumHash"]
        return self.get_quorum_masternodes(quorum_hash, llmq_type=LLMQ_TEST_BLS24)

    def restart_masternodes_and_reconnect(self, masternodes):
        for mn in masternodes:
            self.start_masternode(mn)
        for mn in masternodes:
            self.connect_nodes(mn.nodeIdx, 0)
        self.sync_blocks()
        for mn in masternodes:
            self.wait_until(lambda: mn.get_node(self).masternode("status")["state"] == "READY")
        self.bump_mocktime(1)

    def test_signers_offline(self):
        node = self.nodes[0]
        self.log.info("A threshold of members locks a block, one fewer does not")
        # Let the quorums of the last cycles become the ones selected, which they are 8 blocks after being mined
        self.generate(node, 8, sync_fun=self.sync_blocks)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())

        height = node.getblockcount() + 1
        members = self.chainlock_quorum_members(height)
        assert_equal(len(members), self.llmq_size)
        self.stop_node(members[0].nodeIdx)
        online = [n for i, n in enumerate(self.nodes) if i != members[0].nodeIdx]
        # llmq_test_bls24 is 2 of 3: the two members left are exactly the threshold
        at_threshold = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(online))[0]
        for n in online:
            self.wait_for_chainlocked_block(n, at_threshold)
        assert_equal(node.getbestchainlock()["scheme"], SCHEME_BLS24_509)

        height = node.getblockcount() + 1
        next_members = self.chainlock_quorum_members(height)
        stopped = [members[0]]
        for mn in next_members:
            if len([m for m in next_members if m in stopped]) >= 2:
                break
            if mn not in stopped:
                self.stop_node(mn.nodeIdx)
                stopped.append(mn)
        online = [n for i, n in enumerate(self.nodes) if i not in [mn.nodeIdx for mn in stopped]]
        below_threshold = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(online))[0]
        self.wait_for_chainlocked_block(node, below_threshold, expected=False, timeout=5)
        assert_equal(node.getbestchainlock()["blockhash"], at_threshold)

        self.log.info("Members that were restarted sign with the shares they kept on disk")
        self.restart_masternodes_and_reconnect(stopped)
        # Restart the others too, so that every member's share has been read back from disk
        others = [mn for mn in self.mninfo if mn not in stopped]
        for mn in others:
            self.stop_node(mn.nodeIdx)
        self.restart_masternodes_and_reconnect(others)
        self.wait_for_sporks_same()
        height = node.getblockcount() + 1
        members = self.chainlock_quorum_members(height)
        for mn in members:
            assert_equal(len(mn.get_node(self).quorum("info", LLMQ_TEST_BLS24, node.quorum(
                "selectquorum", LLMQ_TEST_BLS24, self.clsig_request_id(height))["quorumHash"], True)["secretKeyShare"]),
                2 * SECRET_SIZE_BLS24_509)
        self.stop_node(members[0].nodeIdx)
        online = [n for i, n in enumerate(self.nodes) if i != members[0].nodeIdx]
        # A share signed while a restarted member has no connection to the other one yet reaches nobody
        for mn in members[1:]:
            others = {other.proTxHash for other in members[1:] if other is not mn}
            self.wait_until(lambda: others <= {peer.get("verified_proregtx_hash") for peer in mn.get_node(self).getpeerinfo()})
        tip = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(online))[0]
        for n in online:
            self.wait_for_chainlocked_block(n, tip)
        # The block that had too few signers is locked by its descendant
        assert node.getblock(below_threshold)["chainlock"]
        self.restart_masternodes_and_reconnect([members[0]])

    def mine_quorum_without(self, left_out):
        """A quorum of the type that locks the chain whose DKG one of its members sends no contribution to: the commitment leaves that member out"""
        node = self.nodes[0]
        while True:
            # The members are known from the work block, eight blocks below the base of the quorum
            ahead = DKG_INTERVAL - node.getblockcount() % DKG_INTERVAL
            if ahead > 8:
                self.bump_mocktime(1)
                self.generate(node, ahead - 8, sync_fun=self.sync_blocks)
            base = node.getblockcount() + DKG_INTERVAL - node.getblockcount() % DKG_INTERVAL
            upcoming = self.get_upcoming_dkg_predictions(self.mninfo[1].get_node(self), LLMQ_TEST_BLS24)[left_out.proTxHash]
            if any(dkg["quorumHeight"] == base and dkg["known"] and dkg["isMember"] for dkg in upcoming):
                break
            # Not a member of the next one: the one after
            self.bump_mocktime(1)
            self.generate(node, DKG_INTERVAL, sync_fun=self.sync_blocks)
        left_out.get_node(self).quorum("dkgsimerror", "contribution-omit", 100)
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24, expected_contributions=2,
                                       mninfos_valid=[mn for mn in self.mninfo if mn != left_out])
        left_out.get_node(self).quorum("dkgsimerror", "contribution-omit", 0)
        members = {m["proTxHash"]: m["valid"] for m in node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)["members"]}
        assert_equal(members[left_out.proTxHash], False)
        assert_equal(sum(members.values()), 2)
        return node.getblock(node.quorum("info", LLMQ_TEST_BLS24, quorum_hash)["minedBlock"])["height"]

    def test_dkg_penalty(self):
        node = self.nodes[0]
        left_out = self.mninfo[0]
        penalty = lambda: node.protx("info", left_out.proTxHash)["state"]["PoSePenalty"]
        self.log.info("A commitment on BLS24-509 penalises the member it leaves out from as many blocks after the switch as the network names for its type")
        info = node.getdeploymentinfo()["deployments"]["pqai2"]
        assert_equal(info["dkg_pose_after_switch"], {"llmq_test_bls24": DKG_PENALTY_AFTER_SWITCH})
        assert_equal(info["dkg_pose"]["llmq_test_bls24"], -1)
        penalty_height = self.switch_height + DKG_PENALTY_AFTER_SWITCH
        assert_greater_than(penalty_height, node.getblockcount() + 3 * DKG_INTERVAL)
        assert_equal(penalty(), 0)
        mined_at = self.mine_quorum_without(left_out)
        assert_greater_than(penalty_height, mined_at)
        assert_equal(penalty(), 0)
        while node.getblockcount() < penalty_height:
            self.bump_mocktime(1)
            self.generate(node, min(10, penalty_height - node.getblockcount()), sync_fun=self.sync_blocks)
        mined_at = self.mine_quorum_without(left_out)
        assert_greater_than(mined_at, penalty_height)
        # Two thirds of what bans, less one for each block since
        assert_greater_than(penalty(), 0)
        for mn in self.mninfo[1:]:
            assert_equal(node.protx("info", mn.proTxHash)["state"]["PoSePenalty"], 0)
        assert_equal(node.protx("info", left_out.proTxHash)["state"]["PoSeBanHeight"], -1)

    def test_reorg_across_activation(self):
        node = self.nodes[0]
        self.log.info("Disconnecting the chain to below the activation and connecting it again gives the same state")
        for i in range(1, len(self.nodes)):
            self.disconnect_nodes(0, i)
        # A ChainLock keeps its chain: let go of them for the node that is rewound
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        tip = node.getbestblockhash()
        height = node.getblockcount()
        before = {
            "quorums": node.quorum("list"),
            "masternodes": {mn.proTxHash: node.protx("info", mn.proTxHash)["state"] for mn in self.mninfo},
            "deployment": node.getdeploymentinfo()["deployments"]["pqai2"],
            "utxos": node.gettxoutsetinfo()["hash_serialized_3"],
        }

        # To below the switch: the quorums on BLS12-381 are the ones that count again
        node.invalidateblock(node.getblockhash(self.switch_height - 1))
        assert_equal(node.getblockcount(), self.switch_height - 2)
        assert softfork_active(node, "pqai2")
        assert_greater_than(len(node.quorum("list")["llmq_test"]), 0)
        cbtx = self.coinbase_payload(node)
        assert_equal(cbtx["version"], 6)
        assert_equal(cbtx["bestCLScheme"], SCHEME_BLS12_381)

        # To below the activation: no key on BLS24-509, no quorum on it, the old coinbase
        node.invalidateblock(node.getblockhash(ACTIVATION_HEIGHT - 1))
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 2)
        assert not softfork_active(node, "pqai2")
        assert "llmq_test_bls24" not in node.quorum("list")
        for mn in self.mninfo:
            assert self.bls24_operator_key(node, mn.proTxHash) is None
        assert_equal(self.coinbase_payload(node)["version"], 4)

        node.reconsiderblock(node.getblockhash(ACTIVATION_HEIGHT - 2))
        self.wait_until(lambda: node.getblockcount() == height, timeout=120)
        assert_equal(node.getbestblockhash(), tip)
        after = {
            "quorums": node.quorum("list"),
            "masternodes": {mn.proTxHash: node.protx("info", mn.proTxHash)["state"] for mn in self.mninfo},
            "deployment": node.getdeploymentinfo()["deployments"]["pqai2"],
            "utxos": node.gettxoutsetinfo()["hash_serialized_3"],
        }
        assert_equal(after, before)

        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        for i in range(1, len(self.nodes)):
            self.connect_nodes(i, 0)
        self.wait_for_sporks_same()
        new_tip = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        self.wait_for_chainlocked_block_all_nodes(new_tip)
        assert_equal(node.getbestchainlock()["scheme"], SCHEME_BLS24_509)

    def test_masternode_list_diff(self):
        node = self.nodes[0]
        self.log.info("The masternode list diff carries the new quorums and the ChainLock signatures they were shuffled by")
        # The quorums so far formed before the switch, under ChainLocks of BLS12-381: one more
        self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        tip = node.getbestblockhash()
        peer = node.add_p2p_connection(P2PMnListDiffStore())
        diff = peer.getmnlistdiff(0, int(tip, 16))
        rpc_diff = node.protx("diff", 1, node.getblockcount())
        # One of the ChainLock signatures is of BLS24-509, which the 96 bytes of version 1 have no place for
        assert_equal(diff.nVersion, 2)
        assert_equal(rpc_diff["nVersion"], 2)
        self.log.info(f"Diff of {len(diff.newQuorums)} quorums: {sorted((qc.llmqType, qc.nVersion) for qc in diff.newQuorums)}, "
                      f"signature sizes {sorted(len(signature) for signature in diff.quorumsCLSigs)}")
        bls24_commitments = [qc for qc in diff.newQuorums if qc.llmqType in (LLMQ_TEST_BLS24, LLMQ_TEST_DIP0024_BLS24)]
        assert_greater_than(len(bls24_commitments), 0)
        for qc in bls24_commitments:
            assert qc.nVersion in (5, 6)
            assert_equal(len(qc.quorumPublicKey), PUBKEY_SIZE_BLS24_509)
            assert_equal(len(qc.quorumSig), SIG_SIZE_BLS24_509)
        for qc in diff.newQuorums:
            if qc.llmqType not in (LLMQ_TEST_BLS24, LLMQ_TEST_DIP0024_BLS24, 113):
                assert qc.nVersion in (3, 4)
                assert_equal(len(qc.quorumPublicKey), 48)
        sizes = {len(signature) for signature in diff.quorumsCLSigs}
        assert SIG_SIZE_BLS24_509 in sizes
        assert sizes <= {SIG_SIZE_BLS24_509, SIG_SIZE_BLS12_381}
        rpc_sigs = {sig for entry in rpc_diff["quorumsCLSigs"] for sig in entry}
        assert_equal(rpc_sigs, {signature.hex() for signature in diff.quorumsCLSigs})
        # Every new quorum is named by one of the signatures
        named = sorted(index for indexes in diff.quorumsCLSigs.values() for index in indexes)
        assert_equal(named, list(range(len(diff.newQuorums))))
        # A diff over a range before the switch is of version 1, as it always was
        before = node.getblockhash(ACTIVATION_HEIGHT - 1)
        old_diff = peer.getmnlistdiff(0, int(before, 16))
        assert_equal(old_diff.nVersion, 1)
        assert all(len(signature) == SIG_SIZE_BLS12_381 for signature in old_diff.quorumsCLSigs)
        # The rotation info of the rotating type that signs now
        rotation = node.quorum("rotationinfo", tip)
        assert_greater_than(len(rotation["lastCommitmentPerIndex"]), 0)
        for commitment in rotation["lastCommitmentPerIndex"]:
            assert_equal(commitment["llmqType"], LLMQ_TEST_DIP0024_BLS24)
            assert_equal(len(commitment["quorumPublicKey"]), 2 * PUBKEY_SIZE_BLS24_509)
        node.disconnect_p2ps()

    def test_restart_and_fresh_sync(self):
        node = self.nodes[0]
        self.log.info("A restarted node keeps the state, and a fresh node syncs through activation and switch")
        tip = node.getbestblockhash()
        best = node.getbestchainlock()
        index = self.mninfo[0].nodeIdx
        self.stop_node(index)
        self.start_masternode(self.mninfo[0])
        self.connect_nodes(index, 0)
        self.sync_blocks()
        restarted = self.nodes[index]
        assert_equal(restarted.getbestblockhash(), tip)
        assert_equal(self.bls24_operator_key(restarted, self.mninfo[0].proTxHash),
                     self.bls24_keys[self.mninfo[0].proTxHash]["public"])
        assert_equal(restarted.quorum("list")["llmq_test_bls24"], node.quorum("list")["llmq_test_bls24"])

        # An empty datadir: everything from the genesis block on comes from its peer
        fresh_index = len(self.nodes)
        datadir = initialize_datadir(self.options.tmpdir, fresh_index, self.chain, self.disable_autoconnect)
        self.append_dip3_config(datadir)
        self.add_dynamically_node(self.extra_args[0])
        self.start_node(fresh_index)
        fresh = self.nodes[fresh_index]
        self.connect_nodes(fresh_index, 0)
        self.sync_blocks([node, fresh])
        assert_equal(fresh.getbestblockhash(), tip)
        assert_equal(fresh.quorum("list")["llmq_test_bls24"], node.quorum("list")["llmq_test_bls24"])
        assert softfork_active(fresh, "pqai2")
        # It takes the next ChainLock as every other node does
        new_tip = self.generate(node, 1, sync_fun=lambda: self.sync_blocks([node, fresh]))[0]
        self.wait_for_chainlocked_block(fresh, new_tip)
        assert_equal(fresh.getbestchainlock()["scheme"], SCHEME_BLS24_509)
        assert_greater_than(fresh.getbestchainlock()["height"], best["height"])

        self.log.info("A reindexed node arrives at the same state")
        self.restart_node(fresh_index, extra_args=self.extra_args[0] + ["-reindex"])
        self.connect_nodes(fresh_index, 0)
        self.sync_blocks([node, fresh])
        assert_equal(fresh.getbestblockhash(), node.getbestblockhash())
        assert_equal(fresh.quorum("list")["llmq_test_bls24"], node.quorum("list")["llmq_test_bls24"])


if __name__ == '__main__':
    Bls24QuorumsTest().main()
