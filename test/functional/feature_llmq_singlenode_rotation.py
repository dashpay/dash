#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""One evonode can form all five test quorums without any peers."""

from io import BytesIO

from test_framework.messages import CBlock, CFinalCommitmentPayload, from_hex, msg_getqrinfo
from test_framework.p2p import P2PMnListDiffStore
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, get_bip9_details
from test_framework.wallet import MiniWallet


CYCLE = 24
ROTATED = "llmq_test_dip0024"
TYPES = {100: "llmq_test", 102: "llmq_test_v17", 103: ROTATED, 104: "llmq_test_instantsend", 106: "llmq_test_platform"}


class SingleNodeRotationTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def set_test_params(self):
        self.set_dash_test_params(1, 0, [[
            "-deprecatedrpc=banscore", "-dip3params=2:500", "-vbparams=testdummy:0:999999999999:0:10:8:6:5:0",
            "-llmqtestdip0024params=4:1", "-llmqtestv17params=3:1", "-dip0024quorumsheight=2147483646",
        ]], evo_count=2)
        self.set_dash_llmq_test_params(3, 1)

    def restart_operator(self, reindex=False):
        node = self.nodes[0]
        tip = node.getbestblockhash()
        args = self.extra_args[0] + [f"-masternodeblsprivkey={self.mninfo[0].keyOperator}"]
        if reindex:
            self.stop_node(0)
            node.start(args + ["-reindex"])
            node.wait_for_rpc_connection(wait_for_import=False)
            self.wait_until(lambda: node.getmempoolinfo()["loaded"], timeout=240)
        else:
            self.restart_node(0, args)
        self.wait_until(lambda: node.getbestblockhash() == tip)
        force_finish_mnsync(node)
        assert_equal(node.getconnectioncount(), 0)

    def mine(self, count):
        self.bump_mocktime(count)
        self.generatetoaddress(self.nodes[0], count, self.wallet.get_address(), sync_fun=self.sync_blocks)

    def commitments(self, height):
        node = self.nodes[0]
        block = from_hex(CBlock(), node.getblock(node.getblockhash(height), 0))
        for tx in block.vtx:
            if tx.nType == 6:
                payload = CFinalCommitmentPayload()
                payload.deserialize(BytesIO(tx.vExtraPayload))
                yield payload.commitment

    def cycle(self, interrupt=False):
        node = self.nodes[0]
        previous = node.quorum("list")
        self.mine(CYCLE - node.getblockcount() % CYCLE)
        height = node.getblockcount()
        bases = []
        for index, names in enumerate((set(TYPES.values()), {ROTATED})):
            if index:
                self.mine(1)
            base = node.getbestblockhash()
            bases.append(base)

            def finalized():
                return names <= {s["llmqType"] for n in self.nodes for s in n.quorum("dkgstatus")["session"]
                                 if s["status"]["quorumHash"] == base and s["status"]["phase"] == 6}

            self.wait_until(finalized, timeout=15)

        if interrupt:
            self.mine(2)
            self.restart_operator()
        for offset, types in ((10, set(TYPES) - {103}), (12, {103})):
            self.mine(height + offset - 1 - node.getblockcount())
            if not interrupt:
                for base in bases if offset == 12 else bases[:1]:
                    self.wait_until(lambda: types <= self.node_quorum_commitment_types(node, base), timeout=15)
            self.mine(1)
            commitments = list(self.commitments(height + offset))
            # Null commitments repeat until the end of their mining window.
            expected = list(set(TYPES) - {103}) if offset == 10 or interrupt else []
            if offset == 12:
                expected.extend([103, 103])
            assert_equal(sorted(q.llmqType for q in commitments), sorted(expected))
            for qc in commitments:
                size = 4 if qc.llmqType == 103 else 3
                assert_equal(qc.signers, qc.validMembers, [not interrupt] + [False] * (size - 1))
                if interrupt:
                    assert_equal(qc.quorumPublicKey, bytes(48))
                    continue
                assert_equal(f"{qc.quorumHash:064x}", bases[qc.quorumIndex])
                if qc.llmqType == 103:
                    assert_equal(qc.nVersion, 4)
        self.mine(8)  # SIGN_HEIGHT_OFFSET
        current = node.quorum("list")
        if interrupt:
            assert_equal(previous, current)
            return
        assert_equal(set(current), set(TYPES.values()))
        for llmq_type, name in TYPES.items():
            expected = bases if name == ROTATED else bases[:1]
            for index, base in enumerate(expected):
                assert base not in previous[name]
                assert base in current[name]
                info = node.quorum("info", llmq_type, base)
                assert_equal(len(info["members"]), 1)
                if name == ROTATED:
                    assert_equal(info["quorumIndex"], index)
        return bases

    def check_signing(self, bases, start):
        node = self.nodes[0]
        assert_equal(node.getconnectioncount(), 0)
        self.wait_for_chainlocked_block(node, node.getbestblockhash())
        # With two active slots, rotation selects the second most significant bit of the request ID.
        for index, selected in enumerate(bases):
            request = f"{(index << 254) + start:064x}"
            message = f"{start + 1:064x}"
            assert_equal(node.quorum("selectquorum", 103, request)["quorumHash"], selected)
            assert node.quorum("sign", 103, request, message)
            self.wait_until(lambda: node.quorum("hasrecsig", 103, request, message))
            recovered = node.quorum("getrecsig", 103, request, message)
            assert_equal(recovered["quorumHash"], selected)
            sig = recovered["sig"]
            assert node.quorum("verify", 103, request, message, sig, selected)
            assert not node.quorum("verify", 103, request, message, sig, bases[1 - index])
            assert not node.quorum("verify", 103, request, request, sig, selected)

        self.wallet.rescan_utxos()
        locked = set()
        for _ in range(20):
            coin = self.wallet.get_utxo(confirmed_only=True)
            txid = self.wallet.send_self_transfer(from_node=node, utxo_to_spend=coin)["txid"]
            self.wait_for_instantlock(txid)
            lock = node.getislocks([txid])[0]
            selected = node.quorum("selectquorum", 103, lock["id"])["quorumHash"]
            assert node.quorum("verify", 103, lock["id"], txid, lock["signature"], selected)
            locked.add(bases.index(selected))
            if len(locked) == 2:
                break
        assert_equal(locked, {0, 1})

    def check_rotation_info(self, bases):
        node = self.nodes[0]
        tip = node.getbestblockhash()
        info = node.quorum("rotationinfo", tip, True, [])
        modes = [info[f"quorumSnapshotAtHMinus{i}C"]["mnSkipListMode"] for i in ("", 2, 3, 4)]
        assert_equal(sorted(modes), [0, 4, 4, 4])
        assert info["extraShare"]
        assert_equal(sorted((q["quorumIndex"], q["quorumHash"]) for q in info["lastCommitmentPerIndex"]),
                     list(enumerate(bases)))
        peer = node.add_p2p_connection(P2PMnListDiffStore())
        with node.assert_debug_log([], unexpected_msgs=["Misbehaving"]):
            peer.send_and_ping(msg_getqrinfo([], int(tip, 16), extraShare=True))
            self.wait_until(lambda: node.getpeerinfo()[0]["bytessent_per_msg"].get("qrinfo", 0) > 0)
            assert_equal(node.getpeerinfo()[0]["banscore"], 0)
        node.disconnect_p2ps()

    def run_test(self):
        node = self.nodes[0]
        # Fund independent spends before switching roles, since masternodes disable the native wallet.
        self.wallet = MiniWallet(node)
        self.mine(501 - node.getblockcount())
        first = self.dynamically_prepare_masternode(0, evo=True)
        first.set_node(0)
        self.mine(8)
        self.restart_operator()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        assert_equal(get_bip9_details(node, "testdummy")["status"], "active")
        assert node.getblockcount() > 500
        self.mine_until_mns_confirmed_for_next_dkg()

        self.log.info("Warm up four quarters, then replace every quorum for eight consecutive cycles")
        for _ in range(4):
            self.cycle()
        for _ in range(8):
            bases = self.cycle()
            assert_equal([len(v) for v in node.quorum("list").values()], [2] * 5)
            assert_equal(node.getconnectioncount(), 0)
        self.check_signing(bases, 1)
        self.check_rotation_info(bases)

        self.log.info("Reindex the same chain and sign again")
        self.restart_operator(reindex=True)
        self.check_signing(bases, 101)

        self.log.info("Restart at H+3 loses the in-memory commitments for just that cycle")
        self.cycle(interrupt=True)
        self.cycle()

        self.log.info("Register a second evonode and check neither operator is penalized")
        self.restart_node(0)
        force_finish_mnsync(node)
        second = self.dynamically_prepare_masternode(1, evo=True)
        self.restart_operator()
        self.dynamically_start_masternode(1, second)
        # The initial connection precedes sync, so the new node ignores its peer's MNAUTH.
        self.disconnect_nodes(1, 0)
        self.connect_nodes(1, 0)
        for operator in self.nodes:
            self.wait_for_mnauth(operator, 1)
        self.mine_until_mns_confirmed_for_next_dkg()
        for _ in range(4):
            self.cycle()
            for mn in self.mninfo:
                assert_equal(mn.get_node(self).masternode("status")["state"], "READY")
                assert_equal(node.protx("info", mn.proTxHash)["state"]["PoSePenalty"], 0)


if __name__ == "__main__":
    SingleNodeRotationTest().main()
