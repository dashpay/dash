#!/usr/bin/env python3
# Copyright (c) 2025 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import copy

from test_framework.messages import msg_platformban, hash256, ser_string, ser_uint256
from test_framework.p2p import (
    p2p_lock,
    P2PInterface,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import (
    assert_equal,
    wait_until_helper_internal,
)


class PlatformBanMessagesTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.noban_tx_relay = True
        self.set_dash_test_params(1, 0, [[]], evo_count=3)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def check_banned(self, mn):
        info = self.nodes[0].protx('info', mn.proTxHash)
        return info['state']['PoSeBanHeight'] != -1

    def run_test(self):
        node = self.nodes[0]

        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_23_QUORUM_POSE", 0)
        self.wait_for_sporks_same()

        evo_info_0 = self.dynamically_add_masternode(evo=True)
        for _ in range(2):
            self.dynamically_add_masternode(evo=True)
        # Quorum members are taken from the list WORK_DIFF_DEPTH (8) blocks below the cycle base and
        # must be confirmed there, so make sure the new masternodes qualify for the next cycle
        # regardless of where in the cycle the tip is
        self.generate(self.nodes[0], 10, sync_fun=self.no_op)

        self.mine_quorum(llmq_type_name='llmq_test_platform', llmq_type=106)

        self.log.info("Create and sign platform-ban messages")
        msg = self.create_ban(self.mninfo[0], node.getblockcount())
        # Signed by the same quorum: four newer quorums are mined below the later height
        late = self.create_ban(self.mninfo[1], msg.requested_height)
        stale = self.create_ban(self.mninfo[2], msg.requested_height + 110)

        self.log.info("Platform ban message is created and signed")
        p2p_node2 = self.mninfo[2].get_node(self).add_p2p_connection(P2PInterface())
        p2p_node2.send_message(msg)
        wait_until_helper_internal(lambda: p2p_node2.message_count["platformban"] > 0, timeout=10, lock=p2p_lock)
        p2p_node2.message_count["platformban"] = 0

        self.log.info("An already verified Platform ban skips handler work")
        ban_inv_hash = hash256(msg.serialize()[:-96])[::-1].hex()
        with self.mninfo[2].get_node(self).assert_debug_log([], unexpected_msgs=[f"PLATFORMBAN -- hash: {ban_inv_hash}"]):
            p2p_node2.send_and_ping(msg)

        assert not self.check_banned(self.mninfo[0])

        mninfos_valid = self.mninfo.copy()[1:]
        self.mine_quorum(llmq_type_name='llmq_test_platform', expected_members=2, expected_connections=1, expected_contributions=2, expected_commitments=2, llmq_type=106, mninfos_valid=mninfos_valid)

        p2p_node = node.add_p2p_connection(P2PInterface())
        p2p_node.send_message(msg)
        self.mine_quorum(llmq_type_name='llmq_test_platform', expected_members=2, expected_connections=1, expected_contributions=2, expected_commitments=2, llmq_type=106, mninfos_valid=mninfos_valid)
        assert self.check_banned(self.mninfo[0])

        for _ in range(2):
            self.mine_quorum(llmq_type_name='llmq_test_platform', expected_members=2, expected_connections=1, expected_contributions=2, expected_commitments=2, llmq_type=106, mninfos_valid=mninfos_valid)
        self.generate(node, stale.requested_height - node.getblockcount(), sync_fun=self.no_op)
        newest_quorums = node.quorum("list", 4)["llmq_test_platform"]
        assert f"{stale.quorum_hash:064x}" not in newest_quorums

        self.log.info("A forged ban naming a retired quorum is scored")
        forged = copy.deepcopy(stale)
        forged.sig = late.sig
        with node.assert_debug_log(["(0 -> 100) DISCOURAGE THRESHOLD EXCEEDED"]):
            node.add_p2p_connection(P2PInterface()).send_and_ping(forged)

        self.log.info("A ban signed by a quorum that had retired by the signed height is not taken")
        with node.assert_debug_log(["is not a signing quorum at height"], unexpected_msgs=["Misbehaving"]):
            p2p_node.send_and_ping(stale)
        assert not self.is_platform_banned(self.mninfo[2])

        self.log.info("A ban signed by a quorum that has retired since the signed height is still taken")
        assert_equal(late.quorum_hash, stale.quorum_hash)
        p2p_node.send_and_ping(late)
        assert self.is_platform_banned(self.mninfo[1])

        self.log.info("A ban signed by a current quorum for a height before that quorum was mined is not taken")
        early = self.create_ban(self.mninfo[2], late.requested_height)
        assert f"{early.quorum_hash:064x}" in newest_quorums
        with node.assert_debug_log([], unexpected_msgs=["Misbehaving"]):
            p2p_node.send_and_ping(early)
        assert not self.is_platform_banned(self.mninfo[2])

        self.dynamically_evo_update_service(evo_info_0)
        assert not self.check_banned(self.mninfo[0])

    def is_platform_banned(self, mn):
        return self.nodes[0].protx('info', mn.proTxHash)['metaInfo']['is_platform_banned']

    def create_ban(self, mn, requested_height):
        msg = msg_platformban()
        msg.protx_hash = int(mn.proTxHash, 16)
        msg.requested_height = requested_height

        request_id_buf = ser_string(b"PlatformPoSeBan") + ser_uint256(msg.protx_hash) + msg.requested_height.to_bytes(4, "little")
        request_id = hash256(request_id_buf)[::-1].hex()

        quorum_hash = self.mninfo[1].get_node(self).quorum("selectquorum", 106, request_id)["quorumHash"]
        msg.quorum_hash = int(quorum_hash, 16)

        msg_hash = format(msg.calc_sha256(), '064x')

        recsig = self.get_recovered_sig(request_id, msg_hash, llmq_type=106, use_platformsign=True)
        msg.sig = bytearray.fromhex(recsig["sig"])
        return msg


if __name__ == '__main__':
    PlatformBanMessagesTest().main()
