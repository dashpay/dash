#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Check the Dash evo section dumptxoutset appends to a UTXO snapshot, and the
nodes that do not load a snapshot.

On a chain with rotating quorums, the section carries the rotation quarters
the planner derives from the carried commitments and the base's cycle, the
work blocks of the next cycle when they are already mined, the credit-pool
window and the header-proven base coinbase. Its hash is the single SHA256 of
the section bytes in the file.
"""

import hashlib
from shutil import rmtree

from test_framework.test_framework import DashTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    initialize_datadir,
    write_config,
)

EVO_MARKER = b"DASHEVO\x00"
LLMQ_TEST_DIP0024 = 103
CYCLE = 24
CREDIT_POOL_PERIOD = 100  # regtest


class AssumeutxoDashTest(DashTestFramework):
    def set_test_params(self):
        # One masternode more than a quorum has members, so the members differ
        # between quorums and cycles.
        self.set_dash_test_params(6, 5)
        self.set_dash_llmq_test_params(4, 4)

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        first = self.cycle_of(self.mine_cycle_quorum()[0]["height"])
        second = self.cycle_of(self.mine_cycle_quorum()[0]["height"])
        assert_equal(second, first + CYCLE)

        self.log.info("Dump at a base before the mining window of its own cycle")
        h = second + CYCLE
        self.advance_to(h + 3)
        evo = self.dump("before-window.dat")
        rotating = self.quorum_type(evo, LLMQ_TEST_DIP0024)
        assert_equal(rotating["rotation"], True)
        assert_equal(rotating["active_commitments"], 2)
        assert_equal(rotating["safety_commitments"], 2)
        base = h + 3
        # A_T: the carried cycles, the base's cycle h and the next cycle N.
        assert_equal(set(rotating["rotation_cycles"]), self.quarters({first, second, h, h + CYCLE}, base))
        assert_equal(set(rotating["rotation_cycles"]),
                     {first - 3 * CYCLE, first - 2 * CYCLE, first - CYCLE, first, second, h})
        for quorum in evo["quorums"]:
            assert_equal("rotation_cycles" in quorum, quorum["rotation"])
        # Every cycle up to h has its quarter carried, and N's work block is
        # not mined yet.
        assert_equal(rotating["bootstrap_work"], [])

        self.log.info("Dump at the block before the next cycle")
        self.advance_to(h + CYCLE - 1)
        evo = self.dump("before-next-cycle.dat")
        rotating = self.quorum_type(evo, LLMQ_TEST_DIP0024)
        # N's work block is mined but no quarter or commitment references it.
        assert_equal(rotating["bootstrap_work"], [h + CYCLE])

        self.test_masternode_refusals()
        self.test_plain_node_refusals()
        self.test_index_snapshot_node()

    def cycle_of(self, height):
        return height - height % CYCLE

    def advance_to(self, height):
        node = self.nodes[0]
        assert node.getblockcount() < height
        self.move_blocks(self.nodes, height - 1 - node.getblockcount())
        # The base certifies a recent ChainLock, so its ChainLock scans are
        # provable from the carried commitments.
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.move_blocks(self.nodes, 1)
        assert_equal(node.getblockcount(), height)

    def quarters(self, cycles, base):
        """S_T: the three quarters before each cycle that exist at the base."""
        return {c - k * CYCLE for c in cycles for k in (1, 2, 3) if CYCLE <= c - k * CYCLE <= base}

    def quorum_type(self, evo, llmq_type):
        matches = [q for q in evo["quorums"] if q["llmq_type"] == llmq_type]
        assert_equal(len(matches), 1)
        return matches[0]

    def dump(self, filename):
        node = self.nodes[0]
        result = node.dumptxoutset(filename)
        evo = result["evo"]
        assert_equal(result["base_height"], node.getblockcount())
        assert_equal(evo["version"], 4)
        assert_equal(evo["mn_count"], self.mn_count)
        assert_equal(evo["credit_history"], CREDIT_POOL_PERIOD)
        assert_equal(evo["base_coinbase"], True)
        assert evo["quorum_modifiers"] > 0
        assert evo["historical_mn_lists"] > 0

        # The section ends the file and its hash covers exactly its bytes.
        data = (node.chain_path / filename).read_bytes()
        start = data.find(EVO_MARKER)
        assert start > 0
        digest = hashlib.sha256(data[start + len(EVO_MARKER):]).digest()
        assert_equal(digest[::-1].hex(), evo["hash"])

        # Another node at the same tip, which derived its state itself, dumps
        # the same section.
        self.sync_blocks()
        assert_equal(self.nodes[1].dumptxoutset(filename)["evo"]["hash"], evo["hash"])
        self.snapshot = result
        return evo

    def snapshot_pin(self):
        s = self.snapshot
        return f"-assumeutxodata={s['base_height']}:{s['txoutset_hash']}:{s['evo']['hash']}:{s['nchaintx']}:{s['base_hash']}"

    def fake_snapshot_chainstate(self, node):
        """A snapshot chainstate directory as a load leaves it, for the startup checks."""
        snapshot_dir = node.chain_path / "chainstate_snapshot"
        snapshot_dir.mkdir()
        (snapshot_dir / "base_blockhash").write_bytes(bytes.fromhex(self.snapshot["base_hash"])[::-1])
        return snapshot_dir

    def add_headers_node(self, extra_args):
        """A node that has the headers up to the snapshot base but no blocks."""
        i = len(self.nodes)
        initialize_datadir(self.options.tmpdir, i, self.chain, self.disable_autoconnect)
        self.add_nodes(1)
        self.start_node(i, extra_args=[*self.extra_args[0], self.snapshot_pin(), *extra_args])
        node = self.nodes[i]
        source = self.nodes[0]
        for height in range(1, self.snapshot["base_height"] + 1):
            node.submitheader(source.getblock(source.getblockhash(height), 0))
        return i

    def test_plain_node_refusals(self):
        prune_args = ["-prune=1", "-fastprune", "-txindex=0"]
        i = self.add_headers_node(prune_args)
        node = self.nodes[i]
        base_hash = self.snapshot["base_hash"]

        self.log.info("A pruned node does not load a snapshot")
        with node.assert_debug_log([f"[snapshot] refusing to activate snapshot {base_hash}: pruning is enabled"]):
            assert_raises_rpc_error(-32603, "Unable to load UTXO snapshot", node.loadtxoutset, self.snapshot["path"])
        assert_equal(len(node.getchainstates()["chainstates"]), 1)

        self.log.info("A node does not start with -prune while a snapshot chainstate is in use")
        self.stop_node(i)
        snapshot_dir = self.fake_snapshot_chainstate(node)
        node.assert_start_raises_init_error(
            extra_args=[*self.extra_args[0], self.snapshot_pin(), *prune_args],
            expected_msg="Error: An assumeutxo snapshot chainstate is in use, which pruning would break.",
            match=ErrorMatch.PARTIAL_REGEX)
        rmtree(snapshot_dir)

        self.log.info("A node watching quorums does not load a snapshot")
        watch_args = [*self.extra_args[0], self.snapshot_pin(), "-watchquorums"]
        self.start_node(i, extra_args=watch_args)
        with node.assert_debug_log([f"[snapshot] refusing to activate snapshot {base_hash}: the node is a masternode or watches quorums"]):
            assert_raises_rpc_error(-32603, "Unable to load UTXO snapshot", node.loadtxoutset, self.snapshot["path"])

        self.log.info("A node watching quorums does not start while a snapshot chainstate is in use")
        self.stop_node(i)
        snapshot_dir = self.fake_snapshot_chainstate(node)
        node.assert_start_raises_init_error(
            extra_args=watch_args,
            expected_msg="Error: An assumeutxo snapshot chainstate is in use, which a node watching quorums cannot run on.",
            match=ErrorMatch.PARTIAL_REGEX)
        rmtree(snapshot_dir)

        self.log.info("-assumeutxodata is regtest-only")
        conf_file = node.datadir_path / "dash.conf"
        existing_paths = set(node.datadir_path.iterdir())
        pin = self.snapshot_pin().removeprefix("-")
        for chain_name in ["", "testnet3", "devnet"]:
            write_config(conf_file, n=i, chain=chain_name, extra_config=f"{pin}\n")
            node.assert_start_raises_init_error(expected_msg="Error: -assumeutxodata is only available on regtest.")
        # Remove the chain dirs the failed starts created, as feature_config_args.py does.
        for path in set(node.datadir_path.iterdir()) - existing_paths:
            if path.is_dir():
                rmtree(path)

    def test_index_snapshot_node(self):
        node0 = self.nodes[0]
        indexes = ["-addressindex=1", "-spentindex=1", "-timestampindex=1"]

        self.log.info("A node with the address, spent and timestamp indexes loads the snapshot")
        i = self.add_headers_node(indexes)
        node = self.nodes[i]
        loaded = node.loadtxoutset(self.snapshot["path"])
        assert_equal(loaded["base_height"], self.snapshot["base_height"])

        self.log.info("Until background validation completes, their RPCs refuse to answer")
        coinbase = node0.getblock(node0.getblockhash(1), 2)["tx"][0]
        query = {"addresses": [coinbase["vout"][0]["scriptPubKey"]["address"]]}
        for rpc in ("getaddressbalance", "getaddresstxids", "getaddressdeltas", "getaddressutxos"):
            assert_raises_rpc_error(-1, "Address index is unavailable until assumeutxo background validation completes",
                                    getattr(node, rpc), query)
        assert_raises_rpc_error(-1, "Spent index is unavailable until assumeutxo background validation completes",
                                node.getspentinfo, {"txid": coinbase["txid"], "index": 0})
        assert_raises_rpc_error(-1, "Timestamp index is unavailable until assumeutxo background validation completes",
                                node.getblockhashes, 2**31 - 1, 0)

        # A node with the same indexes that syncs normally, to compare with.
        ref_i = len(self.nodes)
        initialize_datadir(self.options.tmpdir, ref_i, self.chain, self.disable_autoconnect)
        self.add_nodes(1)
        self.start_node(ref_i, extra_args=[*self.extra_args[0], *indexes])
        ref = self.nodes[ref_i]
        self.connect_nodes(i, 0)
        self.connect_nodes(ref_i, 0)
        self.wait_until(lambda: len(node.getchainstates()["chainstates"]) == 1)
        self.sync_blocks([node0, node, ref])
        for n in (node, ref):
            self.wait_until(lambda: all(v["synced"] for v in n.getindexinfo().values()))

        self.log.info("After background validation they answer as on a node that synced normally")
        tip = node0.getblockcount()
        blocks = [node0.getblock(node0.getblockhash(height), 2) for height in range(1, tip + 1)]
        addresses = sorted({out["scriptPubKey"]["address"] for block in blocks for tx in block["tx"]
                            for out in tx["vout"] if "address" in out["scriptPubKey"]})
        spent = [{"txid": vin["txid"], "index": vin["vout"]} for block in blocks for tx in block["tx"]
                 for vin in tx["vin"] if "txid" in vin]
        assert len(spent) > 0
        query = {"addresses": addresses}
        for rpc in ("getaddressbalance", "getaddresstxids", "getaddressdeltas", "getaddressutxos"):
            assert_equal(getattr(node, rpc)(query), getattr(ref, rpc)(query))
        for key in spent:
            assert_equal(node.getspentinfo(key), ref.getspentinfo(key))
        first = blocks[0]["time"]
        last = blocks[-1]["time"]
        assert_equal(node.getblockhashes(last + 1, first), ref.getblockhashes(last + 1, first))

    def test_masternode_refusals(self):
        mn = self.mninfo[0]
        node = mn.get_node(self)
        base_hash = self.snapshot["base_hash"]

        self.log.info("A masternode does not load a snapshot")
        self.stop_node(mn.nodeIdx)
        self.start_masternode(mn, [self.snapshot_pin()])
        with node.assert_debug_log([f"[snapshot] refusing to activate snapshot {base_hash}: the node is a masternode or watches quorums"]):
            assert_raises_rpc_error(-32603, "Unable to load UTXO snapshot", node.loadtxoutset, self.snapshot["path"])
        assert_equal(len(node.getchainstates()["chainstates"]), 1)

        self.log.info("A masternode does not start while a snapshot chainstate is in use")
        self.stop_node(mn.nodeIdx)
        snapshot_dir = self.fake_snapshot_chainstate(node)
        node.assert_start_raises_init_error(
            extra_args=self._masternode_start_args(mn),
            expected_msg="Error: An assumeutxo snapshot chainstate is in use, which a masternode cannot run on.",
            match=ErrorMatch.PARTIAL_REGEX)
        rmtree(snapshot_dir)
        self.start_masternode(mn)


if __name__ == "__main__":
    AssumeutxoDashTest().main()
