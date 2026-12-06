#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""pqai activated as on a network: a masternode signs its hard-fork signal, miners take it,
and the heights of the lattice key rules follow from the block from which pqai is active."""

from test_framework.messages import CBlock, from_hex, msg_block, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.pqmn import PqKey, ROLE_OPERATOR, ROLE_OWNER, ROLE_VOTING, block_with, registration_with_keys, rival_of_tip
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, get_bip9_details

PQAI_BIT = 16
WINDOW = 10
DEADLINE_DELAY = 1000  # regtest's
QUORUM_LIFE = 144  # regtest's longest-lived quorum


class PqmnEhfActivationTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # short windows, activation by the masternodes' signal (the last field)
        args = [f"-vbparams=pqai:0:999999999999:0:{WINDOW}:8:6:5:1", "-vbparams=pqai2:-2:-2"]
        self.set_dash_test_params(2, 1, extra_args=[args] * 2)
        self.set_dash_llmq_test_params(1, 1)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def pqai_signals(self, node):
        return [txid for txid in node.getrawmempool()
                if node.getrawtransaction(txid, True).get("mnhfTx", {}).get("signal", {}).get("versionBit") == PQAI_BIT]

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        mn = self.mninfo[0]
        fee = node.getnewaddress()
        node.sendtoaddress(fee, 1)
        self.generate(node, 1)

        self.log.info("Without the masternodes' signal pqai does not start, however long miners signal")
        self.generate(node, 3 * WINDOW)
        assert_equal(get_bip9_details(node, "pqai")["status"], "defined")
        assert_equal(node.protx("pq_status")["activationHeight"], -1)

        self.log.info("A masternode of a quorum signs pqai's signal by itself; a block takes it")
        self.mine_quorum_single_member()
        mn_node = mn.get_node(self)
        self.wait_until(lambda: len(self.pqai_signals(mn_node)) == 1)
        signal = self.pqai_signals(mn_node)[0]
        self.sync_mempools()
        self.generate(node, 1)
        assert signal in node.getblock(node.getbestblockhash())["tx"]

        self.log.info("Locked in by the miners' bit, pqai is active a window later")
        while get_bip9_details(node, "pqai")["status"] != "locked_in":
            assert node.getblockcount() < 400
            self.generate(node, 1)
        activation = get_bip9_details(node, "pqai")["since"] + WINDOW
        self.generate(node, activation - 2 - node.getblockcount())
        owner_key = PqKey(node, ROLE_OWNER)
        assert_raises_rpc_error(None, "bad-tx-type-check", node.protx, "pq_register", mn.proTxHash, {"owner": owner_key.seed}, "", "", fee)
        assert_equal(node.protx("pq_status")["activationHeight"], -1)

        self.log.info("... and a block of a transaction of its type, on a parent the node stored and never connected, "
                      "is refused for its type, as develop refuses it")
        coin = node.listunspent()[0]
        unknown_type = tx_from_hex(node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                                             {node.getnewaddress(): 1}))
        unknown_type.nVersion, unknown_type.nType, unknown_type.vExtraPayload = 3, 19, b"\x01"
        rival = rival_of_tip(node)
        tip = node.getbestblockhash()
        assert node.submitblock(rival.serialize().hex()) in (None, "inconclusive")
        assert_equal(node.submitblock(block_with(node, unknown_type.serialize().hex(), parent=rival.hash)), "bad-txns-type")
        assert node.getbestblockhash() in (tip, rival.hash)

        self.log.info("... from the block at its activation height a lattice key is registered")
        self.generate(node, 1)
        txid = node.protx("pq_register", mn.proTxHash, {"owner": owner_key.seed}, "", "", fee)["txid"]
        self.bump_mocktime(10 * 60 + 1)  # (miners take an unlocked transaction once it is ten minutes old)
        self.generate(node, 1)
        assert_equal(node.getblockcount(), activation)
        assert txid in node.getblock(node.getbestblockhash())["tx"]
        assert_equal(node.protx("info", mn.proTxHash)["state"]["pq"]["ownerKeyId"], owner_key.key_id_hex)

        self.log.info("The deadline is the delay after the activation, the selection height one quorum life before it")
        assert_equal(get_bip9_details(node, "pqai")["since"], activation)
        expected = {"activationHeight": activation, "selectionHeight": activation + DEADLINE_DELAY - QUORUM_LIFE,
                    "deadlineHeight": activation + DEADLINE_DELAY}
        status = node.protx("pq_status")
        assert_equal({key: status[key] for key in expected}, expected)

        self.log.info("... and so after a restart and a reindex, when they are read back from the stored signal")
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.connect_nodes(1, 0)
        self.sync_blocks()
        status = self.nodes[1].protx("pq_status")
        assert_equal({key: status[key] for key in expected}, expected)
        assert_equal(self.nodes[1].protx("info", mn.proTxHash)["state"]["pq"]["ownerKeyId"], owner_key.key_id_hex)

        self.log.info("A block of pqai's payload sizes whose parent a node does not know yet is refused for that, as "
                      "develop refuses any such block, and not as invalid")
        late = self.nodes[1]
        self.disconnect_nodes(0, 1)
        self.generate(node, 1, sync_fun=self.no_op)
        raw = registration_with_keys(node, node, [PqKey(node, role) for role in (ROLE_OWNER, ROLE_VOTING, ROLE_OPERATOR)])
        assert len(tx_from_hex(raw).vExtraPayload) > 10000
        node.sendrawtransaction(raw)
        self.bump_mocktime(10 * 60 + 1)
        child = node.getblock(self.generate(node, 1, sync_fun=self.no_op)[0], 0)
        peer = late.add_p2p_connection(P2PInterface())
        with late.assert_debug_log(["state=prev-blk-not-found", "(0 -> 10)"],
                                   unexpected_msgs=["bad-txns-payload-oversize"]):
            peer.send_message(msg_block(from_hex(CBlock(), child)))
            peer.sync_with_ping()
        assert peer.is_connected
        assert late.submitblock(child) in ("inconclusive", "prev-blk-not-found")
        self.connect_nodes(0, 1)
        self.sync_blocks()


if __name__ == '__main__':
    PqmnEhfActivationTest().main()
