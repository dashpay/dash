#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A masternode key's share of the cache of lattice-signed orphan votes keeps its newest votes.

A recent vote whose object a node does not have waits for the object, and each key of a masternode
has room for 32 such votes. Votes are signed, so anyone who has seen a key's earlier votes can send
them again: a share that is full gives up its oldest vote for a newer one and refuses an older one,
so that earlier votes take no room from a vote the key signs now. Whether a vote waited shows when
its object arrives: the vote is counted then. Whoever sends the votes is not
scored: a vote on an object the receiver does not have is what an honest peer relays too.
Nor is the sender of a vote whose signature has the size of the keys the masternode had before
or after a change of its keys; a signature of the right size that its key did not make is.
Once the object is known, so is the key the vote needs, and only that key's sizes count."""

import json
import random
import struct

from test_framework import p2p
from test_framework.governance import prepare_object
from test_framework.messages import (CGovernanceObject, CGovernanceVote, CInv, COutPoint, hash256, msg_govobj, msg_inv,
                                     ser_compact_size, ser_string, ser_uint256, uint256_to_string)
from test_framework.p2p import P2PInterface
from test_framework.pqmn import pqai_args, PqKey, PqMasternode, ROLE_OPERATOR, ROLE_OWNER, ROLE_VOTING, hash_to_bytes, setup_wallets
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

PQMN_HEIGHT = 130
MSG_GOVERNANCE_OBJECT = 17
MSG_GOVERNANCE_OBJECT_VOTE = 18
SHARE = 32


class msg_govobjvote:
    __slots__ = ("vote",)
    msgtype = b"govobjvote"

    def __init__(self, vote=None):
        self.vote = vote

    def deserialize(self, f):
        self.vote = CGovernanceVote()
        self.vote.deserialize(f)

    def serialize(self):
        return self.vote.serialize()


class msg_govsync:
    __slots__ = ("hash", "rest")
    msgtype = b"govsync"

    def deserialize(self, f):
        self.hash = f.read(32)[::-1].hex()
        self.rest = f.read()


class VoteSender(P2PInterface):
    """A peer that is no masternode and has votes; it sees which objects the node asks it for"""

    def __init__(self):
        super().__init__()
        self.objects_asked = []
        self.objects_requested = []
        self.votes_asked = []

    def on_govsync(self, message):
        self.objects_asked.append(message.hash)

    def on_getdata(self, message):
        self.votes_asked.extend(inv.hash for inv in message.inv if inv.type == MSG_GOVERNANCE_OBJECT_VOTE)
        self.objects_requested.extend(inv.hash for inv in message.inv if inv.type == MSG_GOVERNANCE_OBJECT)


class PqmnOrphanVotesTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[["-budgetparams=10:10:10", pqai_args(PQMN_HEIGHT), "-deprecatedrpc=banscore"]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def vote_of(self, mn, key, time, parent=None, signature=None):
        """A funding vote of the masternode's lattice voting key on an object nobody has, or on
        `parent`; or one with the `signature` given"""
        parent = parent or random.randbytes(32)
        outpoint = COutPoint(int(mn.collateral_txid, 16), mn.collateral_vout)
        vote = CGovernanceVote()
        vote.masternodeOutpoint = outpoint
        vote.nParentHash = int.from_bytes(parent, "little")
        vote.nVoteOutcome = 1
        vote.nVoteSignal = 1
        vote.nTime = time
        fields = parent + struct.pack("<iiq", 1, 1, time)
        vote.vchSig = signature or key.sign_vote(self.nodes[0], hash_to_bytes(mn.pro_tx_hash), hash256(outpoint.serialize() + fields))
        inv_hash = hash256(outpoint.serialize() + b"\x00" + b"\xff\xff\xff\xff" + fields)
        return vote, int.from_bytes(inv_hash, "little"), parent[::-1].hex()

    def send_vote(self, peer, vote, inv_hash, parent):
        """The peer gives the node the vote, and the node asks it for the object the vote is for"""
        asked_before = peer.votes_asked.count(inv_hash)
        peer.send_message(msg_inv([CInv(MSG_GOVERNANCE_OBJECT_VOTE, inv_hash)]))
        self.wait_until(lambda: peer.votes_asked.count(inv_hash) > asked_before, timeout=30)
        peer.send_message(msg_govobjvote(vote))
        peer.sync_with_ping()
        return parent in peer.objects_asked

    def proposals(self, bank, count, time):
        """Proposals the node does not have, their collaterals confirmed: (object, hash in the node's byte order)"""
        made = []
        for i in range(count):
            prepared = prepare_object(bank, 1, uint256_to_string(0), time, 1, f"Proposal_{i}", 1, bank.getnewaddress())
            proposal = CGovernanceObject()
            proposal.nRevision = 1
            proposal.nTime = time
            proposal.nCollateralHash = int(prepared["collateralHash"], 16)
            proposal.vchData = bytes.fromhex(prepared["hex"])
            proposal.nObjectType = 1
            # (the collateral commits to the hash of the object)
            committed = self.nodes[0].getrawtransaction(prepared["collateralHash"], 1)["vout"][0]["scriptPubKey"]["asm"]
            made.append((proposal, bytes.fromhex(committed.split()[1])))
        # (a transaction without an InstantSend lock is mined once it is ten minutes old)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(self.nodes[0], 6, sync_fun=self.no_op)
        return made

    def kept(self, peer, mn, key, time, proposal):
        """Whether the node keeps a vote of the key on the proposal, which it does not have: the
        proposal then arrives, and the vote that waited for it is counted"""
        obj, object_hash = proposal
        assert self.send_vote(peer, *self.vote_of(mn, key, time, object_hash))
        object_inv = int.from_bytes(object_hash, "little")
        peer.send_message(msg_inv([CInv(MSG_GOVERNANCE_OBJECT, object_inv)]))
        self.wait_until(lambda: object_inv in peer.objects_requested, timeout=30)
        peer.send_message(msg_govobj(obj))
        peer.sync_with_ping()
        return len(self.nodes[0].gobject("getcurrentvotes", object_hash[::-1].hex())) == 1

    def score(self, peer_id):
        return next(info for info in self.nodes[0].getpeerinfo() if info["id"] == peer_id)["banscore"]

    def run_test(self):
        p2p.MESSAGEMAP[b"govsync"] = msg_govsync
        node = self.nodes[0]
        bank, wallet = setup_wallets(self, node)
        self.generate(node, PQMN_HEIGHT - node.getblockcount() + 1)
        for _ in range(6):
            node.mnsync("next")
        masternodes = []
        for port in (25001, 25002):
            mn = PqMasternode(self, bank, wallet, port)
            voting_key = PqKey(node, ROLE_VOTING)
            self.bury_tx(node, mn.pq_register({"owner": PqKey(node, ROLE_OWNER).seed, "voting": voting_key.seed}))
            masternodes.append((mn, voting_key))
        (mn, key), (other, other_key) = masternodes
        ids_before = {info["id"] for info in node.getpeerinfo()}
        peer = node.add_p2p_connection(VoteSender())
        peer_id, = {info["id"] for info in node.getpeerinfo()} - ids_before

        waiting = iter(self.proposals(bank, 8, self.mocktime - 3600))
        # (a vote signed more than an hour ago does not wait for its object at all)
        before = self.mocktime - 3000
        self.log.info("A peer sends a vote of a masternode's voting key, some time old, for each place of the key's share: all are kept")
        for i in range(SHARE):
            newest = self.vote_of(mn, key, before + 10 + i)
            assert self.send_vote(peer, *newest)
        # (the share is full: a vote older than all of it gets no place)
        assert not self.kept(peer, mn, key, before + 5, next(waiting))

        self.log.info("A vote that is in the share already, sent again, moves nothing out of it")
        self.send_vote(peer, *newest)
        assert not self.kept(peer, mn, key, before + 6, next(waiting))

        self.log.info("A vote the key signs now takes the place of the oldest of them, and an older one gets none")
        assert self.kept(peer, mn, key, self.mocktime, next(waiting))
        # (a vote that was counted has left the share: one of the same time takes the place again)
        self.send_vote(peer, *self.vote_of(mn, key, self.mocktime))
        assert not self.kept(peer, mn, key, before + 10, next(waiting))  # that one was the oldest, and is gone
        assert self.kept(peer, mn, key, before + 11 + SHARE, next(waiting))
        for i in range(SHARE + 1):
            self.send_vote(peer, *self.vote_of(mn, key, self.mocktime + 1 + i))
        # (all of them were kept, each in the place of the oldest; of two votes of one second the one that came first stays)
        assert not self.kept(peer, mn, key, self.mocktime + 2, next(waiting))
        assert self.kept(peer, mn, key, self.mocktime + 2 + SHARE, next(waiting))
        self.log.info("... another masternode's votes have their own room, and the peer is scored for none of it")
        assert self.kept(peer, other, other_key, self.mocktime, next(waiting))
        assert peer.is_connected
        assert_equal(self.score(peer_id), 0)

        self.log.info("A vote with a signature of the size the masternode's ECDSA voting key made is dropped without a score")
        vote, inv_hash, parent = self.vote_of(mn, key, self.mocktime + 100)
        vote.vchSig = bytes(65)
        assert not self.send_vote(peer, vote, inv_hash, parent)
        assert_equal(self.score(peer_id), 0)
        self.log.info("... and one of the lattice key's size that the key did not make is scored")
        vote, inv_hash, parent = self.vote_of(mn, key, self.mocktime + 101)
        vote.vchSig = vote.vchSig[:-1] + bytes([vote.vchSig[-1] ^ 1])
        assert not self.send_vote(peer, vote, inv_hash, parent)
        assert_equal(self.score(peer_id), 20)

        self.log.info("A funding vote on a proposal the node has needs the voting key")
        plain = PqMasternode(self, bank, wallet, 25003)
        self.bury_tx(node, other.pq_register_operator(PqKey(node, ROLE_OPERATOR).seed))
        proposal_time = self.mocktime
        prepared = prepare_object(bank, 1, uint256_to_string(0), proposal_time, 1, "Proposal_votes", 1, bank.getnewaddress())
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 6, sync_fun=self.no_op)
        proposal = hash_to_bytes(node.gobject("submit", "0", 1, proposal_time, prepared["hex"], prepared["collateralHash"]))
        self.log.info("... so a signature of a lattice voting key's size for a masternode that has none is not scored")
        self.send_vote(peer, *self.vote_of(plain, None, self.mocktime + 102, proposal, bytes(len(vote.vchSig))))
        assert_equal(self.score(peer_id), 20)
        self.log.info("... and one of the size of a BLS key, which signs no such vote, is, though the masternode has a "
                      "lattice operator key")
        self.send_vote(peer, *self.vote_of(other, None, self.mocktime + 103, proposal, bytes(96)))
        assert_equal(self.score(peer_id), 40)

        self.log.info("A trigger of a masternode with a lattice operator key whose signature has the size of neither the "
                      "BLS key nor both keys is scored")
        trigger = CGovernanceObject()
        trigger.nRevision = 1
        trigger.nTime = self.mocktime
        # (a trigger for no superblock that is near is dropped before its signature is looked at)
        superblock_height = node.getblockcount() // 20 * 20 + 20
        trigger.vchData = json.dumps({"type": 2, "event_block_height": superblock_height,
                                      "payment_addresses": bank.getnewaddress(), "payment_amounts": "1",
                                      "proposal_hashes": proposal[::-1].hex()}).encode()
        trigger.nObjectType = 2
        trigger.masternodeOutpoint = COutPoint(int(other.collateral_txid, 16), other.collateral_vout)
        trigger.vchSig = bytes(50)
        object_hash = hash256(ser_uint256(0) + struct.pack("<iq", trigger.nRevision, trigger.nTime) +
                              ser_string(trigger.vchData.hex().encode()) + trigger.masternodeOutpoint.serialize() +
                              b"\x00" + b"\xff\xff\xff\xff" + ser_compact_size(len(trigger.vchSig)) + trigger.vchSig)
        object_inv = int.from_bytes(object_hash, "little")
        peer.send_message(msg_inv([CInv(MSG_GOVERNANCE_OBJECT, object_inv)]))
        self.wait_until(lambda: object_inv in peer.objects_requested, timeout=30)
        peer.send_message(msg_govobj(trigger))
        peer.sync_with_ping()
        assert_equal(self.score(peer_id), 60)


if __name__ == '__main__':
    PqmnOrphanVotesTest().main()
