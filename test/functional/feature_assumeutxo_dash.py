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

A snapshot node's governance waits until its collateral index follows the
active chainstate.
"""

import hashlib
from shutil import rmtree

from test_framework.address import ADDRESS_BCRT1_UNSPENDABLE
from test_framework.governance import prepare_object
from test_framework.messages import (
    CGovernanceObject,
    CInv,
    MSG_GOVERNANCE_OBJECT,
    hash256,
    msg_govobj,
    msg_inv,
    ser_string,
    ser_uint256,
    uint256_from_str,
)
from test_framework.p2p import P2PInterface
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
COLLATERAL_REFUSAL = "Can't look up collateral until the governance collateral index has synced"


def governance_object_hash(obj):
    """CGovernanceObject::GetHash(), which hashes these fields rather than the serialization."""
    data = ser_uint256(obj.nHashParent)
    data += obj.nRevision.to_bytes(4, "little", signed=True)
    data += obj.nTime.to_bytes(8, "little", signed=True)
    data += ser_string(obj.vchData.hex().encode())
    data += obj.masternodeOutpoint.serialize() + b"\x00" + b"\xff" * 4
    data += ser_string(obj.vchSig)
    return uint256_from_str(hash256(data))


class ProposalPeer(P2PInterface):
    """Serves one governance object on request, and no blocks."""
    def __init__(self, obj):
        super().__init__()
        self.obj = obj
        self.hash = governance_object_hash(obj)
        self.requests = 0

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.type == MSG_GOVERNANCE_OBJECT and inv.hash == self.hash:
                self.requests += 1
                self.send_message(msg_govobj(self.obj))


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
        # The snapshot covers a proposal's collateral.
        self.prepare_proposal()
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

    def prepare_proposal(self):
        """Mine the collateral of a valid proposal that node 0 does not submit."""
        node = self.nodes[0]
        created_at = node.getblockheader(node.getbestblockhash())["time"]
        prepared = prepare_object(node, 1, "0", created_at, 1, "snapshot_proposal", 1, ADDRESS_BCRT1_UNSPENDABLE)
        self.proposal = CGovernanceObject()
        self.proposal.nRevision = prepared["revision"]
        self.proposal.nTime = prepared["createdAt"]
        self.proposal.vchData = bytes.fromhex(prepared["hex"])
        self.proposal.nObjectType = 1
        self.proposal.nCollateralHash = int(prepared["collateralHash"], 16)
        # Node 0 mines it once it is locked.
        self.wait_for_instantlock(prepared["collateralHash"])

    def proposal_known(self, node):
        try:
            node.gobject("get", f"{governance_object_hash(self.proposal):064x}")
            return True
        except Exception:
            return False

    def test_governance_waits(self, n1):
        """The node's collateral index follows its background chainstate, which
        lacks the proposal's collateral."""
        proposal_hash = governance_object_hash(self.proposal)
        peer = n1.add_p2p_connection(ProposalPeer(self.proposal))
        peer_id = n1.getpeerinfo()[-1]['id']
        n1.mnsync("next")
        status = n1.mnsync("status")
        assert status['IsBlockchainSynced']
        assert_equal(status['AssetName'], "MASTERNODE_SYNC_GOVERNANCE")

        self.log.info("A peer's announcement of the proposal is held, with no penalty")
        with n1.assert_debug_log(expected_msgs=[f"got inv: govobj {proposal_hash:064x}  deferred peer={peer_id}"],
                                 unexpected_msgs=[f"Misbehaving: peer={peer_id} ", "Can't find collateral tx", "Can't look up collateral"]):
            peer.send_and_ping(msg_inv([CInv(MSG_GOVERNANCE_OBJECT, proposal_hash)]))
            peer.sync_with_ping()
        assert_equal(peer.requests, 0)
        assert peer.is_connected
        assert not self.proposal_known(n1)

        self.log.info("gobject submit refuses the proposal")
        assert_raises_rpc_error(-32603, COLLATERAL_REFUSAL, n1.gobject, "submit", "0", self.proposal.nRevision,
                                self.proposal.nTime, self.proposal.vchData.hex(), f"{self.proposal.nCollateralHash:064x}")
        return peer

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

        peer = self.test_governance_waits(node)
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

        self.log.info("Once the collateral index has caught up, the held proposal is requested and accepted")
        self.wait_until(lambda: node.getindexinfo()['govcollateralindex'] == {'synced': True, 'best_block_height': node.getblockcount()})
        # Node 0's headers restarted mnsync, which mock time does not move on.
        node.mnsync("next")
        assert node.mnsync("status")['IsBlockchainSynced']
        self.wait_until(lambda: self.proposal_known(node))
        assert_equal(peer.requests, 1)
        assert peer.is_connected
        node.disconnect_p2ps()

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
