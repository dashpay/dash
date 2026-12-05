#!/usr/bin/env python3
# Copyright (c) 2025 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.messages import CInv, msg_inv, msg_platformban, hash256, ser_string, ser_uint256
from test_framework.p2p import (
    p2p_lock,
    P2PInterface,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import wait_until_helper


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

        self.log.info("Create and sign platform-ban message for mn-0")
        msg = msg_platformban()
        msg.protx_hash = int(self.mninfo[0].proTxHash, 16)
        msg.requested_height = node.getblockcount()

        request_id_buf = ser_string(b"PlatformPoSeBan") + ser_uint256(msg.protx_hash) + msg.requested_height.to_bytes(4, "little")
        request_id = hash256(request_id_buf)[::-1].hex()

        quorum_hash = self.mninfo[1].get_node(self).quorum("selectquorum", 106, request_id)["quorumHash"]
        msg.quorum_hash = int(quorum_hash, 16)

        msg_hash = format(msg.calc_sha256(), '064x')

        recsig = self.get_recovered_sig(request_id, msg_hash, llmq_type=106, use_platformsign=True)
        msg.sig = bytearray.fromhex(recsig["sig"])

        self.log.info("Platform ban message is created and signed")
        p2p_node2 = self.mninfo[2].get_node(self).add_p2p_connection(P2PInterface())
        p2p_node2.send_message(msg)
        wait_until_helper(lambda: p2p_node2.message_count["platformban"] > 0, timeout=10, lock=p2p_lock)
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

        self.dynamically_evo_update_service(evo_info_0)
        assert not self.check_banned(self.mninfo[0])

        # The revived mn-0 must be confirmed below the next cycle's work block to be a member again
        self.generate(node, 10, sync_fun=self.no_op)
        late = self.create_ban(self.mninfo[1])
        # Signed now for a height the chain reaches only after newer quorums replaced the signer
        stale = self.create_ban(self.mninfo[2], requested_height=node.getblockcount() + 110)
        for _ in range(4):
            self.mine_quorum(llmq_type_name='llmq_test_platform', llmq_type=106)
        assert node.getblockcount() <= stale.requested_height
        self.generate(node, max(0, stale.requested_height - node.getblockcount()), sync_fun=self.no_op)
        assert node.getblockcount() - late.requested_height < 576

        self.log.info("A ban whose quorum was recent at its requested height is taken even after newer quorums")
        with node.assert_debug_log(["forward message to other nodes"]):
            node.add_p2p_connection(P2PInterface()).send_and_ping(late)

        self.log.info("A ban whose quorum was recent neither at its requested height nor at the tip is not taken")
        stale_hash = hash256(stale.serialize()[:-96])[::-1].hex()
        with node.assert_debug_log([f"PLATFORMBAN -- hash: {stale_hash} protx_hash: {self.mninfo[2].proTxHash} quorum_hash"],
                                   unexpected_msgs=["forward message to other nodes", "Misbehaving"]):
            node.add_p2p_connection(P2PInterface()).send_and_ping(stale)

        self.log.info("A refused ban sent again is dropped before its signature is verified")
        with node.assert_debug_log([], unexpected_msgs=[f"PLATFORMBAN -- hash: {stale_hash}"]):
            node.add_p2p_connection(P2PInterface()).send_and_ping(stale)

        self.log.info("A refused ban announced by another peer is not requested, while an unknown one is")
        MSG_PLATFORM_BAN = 33
        unknown, refused = node.add_p2p_connection(P2PInterface()), node.add_p2p_connection(P2PInterface())
        unknown.send_and_ping(msg_inv([CInv(MSG_PLATFORM_BAN, 1)]))
        refused.send_and_ping(msg_inv([CInv(MSG_PLATFORM_BAN, int(stale_hash, 16))]))
        self.bump_mocktime(60)
        unknown.wait_for_getdata([1])
        refused.sync_with_ping()
        with p2p_lock:
            assert "getdata" not in refused.last_message

    def create_ban(self, mn, requested_height=None):
        node = self.nodes[0]
        msg = msg_platformban()
        msg.protx_hash = int(mn.proTxHash, 16)
        msg.requested_height = node.getblockcount() if requested_height is None else requested_height
        request_id_buf = ser_string(b"PlatformPoSeBan") + ser_uint256(msg.protx_hash) + msg.requested_height.to_bytes(4, "little")
        request_id = hash256(request_id_buf)[::-1].hex()
        quorum_hash = self.mninfo[0].get_node(self).quorum("selectquorum", 106, request_id)["quorumHash"]
        msg.quorum_hash = int(quorum_hash, 16)
        recsig = self.get_recovered_sig(request_id, format(msg.calc_sha256(), '064x'), llmq_type=106, use_platformsign=True)
        msg.sig = bytearray.fromhex(recsig["sig"])
        return msg


if __name__ == '__main__':
    PlatformBanMessagesTest().main()
