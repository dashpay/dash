#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A masternode key's share of the cache of lattice-signed orphan votes keeps its newest votes.

A vote whose object a node does not have waits for the object, and each key of a masternode has
room for 32 such votes. Votes are signed, so anyone who has seen a key's old votes can send them
again: a share that is full gives up its oldest vote for a newer one and refuses an older one,
so that old votes take no room from a vote the key signs now. Whoever sends them is not
scored: a vote on an object the receiver does not have is what an honest peer relays too."""

import random
import struct

from test_framework import p2p
from test_framework.messages import CGovernanceVote, CInv, COutPoint, hash256, msg_inv
from test_framework.p2p import P2PInterface
from test_framework.pqmn import pqai_args, PqKey, PqMasternode, ROLE_OWNER, ROLE_VOTING, hash_to_bytes, setup_wallets
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

PQMN_HEIGHT = 130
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
        self.votes_asked = []

    def on_govsync(self, message):
        self.objects_asked.append(message.hash)

    def on_getdata(self, message):
        self.votes_asked.extend(inv.hash for inv in message.inv if inv.type == MSG_GOVERNANCE_OBJECT_VOTE)


class PqmnOrphanVotesTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[pqai_args(PQMN_HEIGHT)]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def vote_of(self, mn, key, time):
        """A funding vote of the masternode's lattice voting key on an object nobody has"""
        parent = random.randbytes(32)
        outpoint = COutPoint(int(mn.collateral_txid, 16), mn.collateral_vout)
        vote = CGovernanceVote()
        vote.masternodeOutpoint = outpoint
        vote.nParentHash = int.from_bytes(parent, "little")
        vote.nVoteOutcome = 1
        vote.nVoteSignal = 1
        vote.nTime = time
        fields = parent + struct.pack("<iiq", 1, 1, time)
        vote.vchSig = key.sign_vote(self.nodes[0], hash_to_bytes(mn.pro_tx_hash), hash256(outpoint.serialize() + fields))
        inv_hash = hash256(outpoint.serialize() + b"\x00" + b"\xff\xff\xff\xff" + fields)
        return vote, int.from_bytes(inv_hash, "little"), parent[::-1].hex()

    def kept(self, peer, vote, inv_hash, parent):
        """Whether the node keeps the vote: it then asks for the object the vote is for"""
        asked_before = peer.votes_asked.count(inv_hash)
        peer.send_message(msg_inv([CInv(MSG_GOVERNANCE_OBJECT_VOTE, inv_hash)]))
        self.wait_until(lambda: peer.votes_asked.count(inv_hash) > asked_before, timeout=30)
        peer.send_message(msg_govobjvote(vote))
        peer.sync_with_ping()
        return parent in peer.objects_asked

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
        peer = node.add_p2p_connection(VoteSender())

        self.log.info("A peer sends a month-old vote of a masternode's voting key for each place of the key's share: all are kept")
        month_ago = self.mocktime - 30 * 24 * 3600
        for i in range(SHARE):
            newest = self.vote_of(mn, key, month_ago + 10 + i)
            assert self.kept(peer, *newest)

        self.log.info("A vote that is in the share already, sent again, moves nothing out of it")
        self.kept(peer, *newest)
        assert not self.kept(peer, *self.vote_of(mn, key, month_ago + 5))  # the share is still full, and this is older than all of it

        self.log.info("A vote the key signs now takes the place of the oldest of them, and an older one gets none")
        assert self.kept(peer, *self.vote_of(mn, key, self.mocktime))
        assert not self.kept(peer, *self.vote_of(mn, key, month_ago))
        assert not self.kept(peer, *self.vote_of(mn, key, month_ago + 10))  # that one was the oldest, and is gone
        assert self.kept(peer, *self.vote_of(mn, key, month_ago + 11 + SHARE))
        for i in range(SHARE + 1):
            assert self.kept(peer, *self.vote_of(mn, key, self.mocktime + 1 + i))
        # (of two votes of one second the one that came first stays)
        assert not self.kept(peer, *self.vote_of(mn, key, self.mocktime + 2))
        self.log.info("... another masternode's votes have their own room, and the peer is scored for none of it")
        assert self.kept(peer, *self.vote_of(other, other_key, self.mocktime))
        assert peer.is_connected
        assert_equal([info.get("misbehavior_score", 0) for info in node.getpeerinfo() if info["subver"] == peer.strSubVer], [0])


if __name__ == '__main__':
    PqmnOrphanVotesTest().main()
