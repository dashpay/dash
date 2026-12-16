#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Check assumeutxo end to end on a masternode network.

On a chain with rotating quorums, the evo section dumptxoutset appends to a
UTXO snapshot carries the rotation quarters the planner derives from the
carried commitments and the base's cycle, the work blocks of the next cycle
when they are already mined, the credit-pool window and the header-proven
base coinbase. Its hash is the single SHA256 of the section bytes in the file.

Three cold nodes, which know only the headers, then load node 0's dumps at
three positions in the rotation cycle, one of them inside the mining window:

- node X rejects mutated files and pins, then loads; -reindex and
  -reindex-chainstate drop its snapshot, after which it syncs from blocks;
- node R loads an evo section that differs from the validated state in a
  field only completion checks, under a pin reviewed against that section.
  Completion rejects it without blaming a block or a peer, and after the
  restart the node syncs from blocks and refuses another snapshot while the
  rejected one is kept;
- node A refuses Evo history at or below its base over RPC until
  background validation completes, and syncs the snapshot chain through
  InstantSend, asset-unlock and EHF traffic, an InstantSend conflict and a ChainLock while its background
  chainstate is still before v19, stalls on an EHF signal of a quorum the
  snapshot does not carry, completes background validation in the same run,
  refuses to start as a masternode, and connects that block once a restart
  has promoted the snapshot.

Before the first dump, node 0 restarts after a block that registers and
removes a masternode, so it numbers masternodes differently from every other
node: its dumps still match theirs, and node A still completes and promotes.

A masternode, a node watching quorums and a pruned node do not load a
snapshot, nor start while a snapshot chainstate is in use unless a reindex
discards it, and -assumeutxodata is regtest-only while the snapshot RPCs
are not. A node with the address, spent and timestamp indexes loads one and,
after background validation, answers as a node that synced normally. Its
governance waits until its collateral index follows the active chainstate.
"""

import hashlib
from decimal import Decimal
from io import BytesIO
from pathlib import Path
from shutil import rmtree
import struct

from test_framework.address import ADDRESS_BCRT1_UNSPENDABLE
from test_framework.asset_locks import AssetLocksMixin
from test_framework.governance import prepare_object
from test_framework.messages import (
    CBlock,
    CBlockHeader,
    CGovernanceObject,
    CInv,
    CMnEhf,
    COIN,
    COutPoint,
    MSG_GOVERNANCE_OBJECT,
    from_hex,
    hash256,
    msg_block,
    msg_clsig,
    msg_getdata,
    msg_getmnlistd,
    msg_getqrinfo,
    msg_govobj,
    msg_headers,
    msg_inv,
    msg_isdlock,
    ser_string,
    ser_uint256,
    uint256_from_str,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework, MasternodeInfo, SPORK_KEY
from test_framework.test_node import ErrorMatch
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    force_finish_mnsync,
    initialize_datadir,
    p2p_port,
    write_config,
)
from test_framework.wallet_util import generate_keypair

EVO_MARKER = b"DASHEVO\x00"
LLMQ_TEST = 100
LLMQ_TEST_DIP0024 = 103
LLMQ_TEST_PLATFORM = 106
QUORUM_TYPES = {"llmq_test": LLMQ_TEST, "llmq_test_v17": 102, "llmq_test_dip0024": LLMQ_TEST_DIP0024,
                "llmq_test_instantsend": 104, "llmq_test_platform": LLMQ_TEST_PLATFORM}
CYCLE = 24
CREDIT_POOL_PERIOD = 100  # regtest
V19_HEIGHT = 60
# Bits no deployment uses, so masternodes never sign them on their own.
OLD_QUORUM_EHF_BIT = 27
BASE_EHF_BIT = 26
CARRIED_QUORUM_EHF_BIT = 25
WITHDRAWAL_INDEX = 101
MASTERNODE_REFUSAL = "An assumeutxo snapshot chainstate is in use, which a masternode cannot run on."
COLLATERAL_REFUSAL = "Can't look up collateral until the governance collateral index has synced"
UNTIL_VALIDATED = "is unavailable until assumeutxo background validation completes"
UNAVAILABLE = "is not available (pruned or below an unvalidated snapshot base)"
COMMON_ARGS = [f"-testactivationheight=v19@{V19_HEIGHT}"]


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


class LockRelay(P2PInterface):
    """Announces ChainLocks and InstantSend locks, and serves them on request."""
    def __init__(self):
        super().__init__()
        self.objects = {}

    def announce(self, msg, inv_type):
        h = uint256_from_str(hash256(msg.serialize()))
        self.objects[h] = msg
        self.send_message(msg_inv([CInv(inv_type, h)]))

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.hash in self.objects:
                self.send_message(self.objects[inv.hash])


class BlockServer(P2PInterface):
    """Announces the given blocks' headers and serves only those blocks."""
    def __init__(self, blocks):
        super().__init__()
        self.blocks = {b.sha256: b for b in blocks}
        self.headers = [CBlockHeader(b) for b in blocks]

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.hash in self.blocks:
                self.send_message(msg_block(self.blocks[inv.hash]))


class AssumeutxoDashTest(AssetLocksMixin, DashTestFramework):
    def set_test_params(self):
        args = COMMON_ARGS + ["-llmqtestparams=4:4", "-llmqtestinstantsendparams=4:4", "-llmqtestplatformparams=2:2"]
        self.set_dash_test_params(5, 4, extra_args=[list(args) for _ in range(5)], evo_count=2)
        self.llmq_size = 4
        self.llmq_threshold = 4
        self.rpc_timeout = 120

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        self.importer_args = {}
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        privkey, self.pubkey = generate_keypair(wif=True)
        node.importprivkey(privkey)
        # Platform quorums, which sign withdrawals, have only EvoNodes as members.
        for _ in range(2):
            self.dynamically_add_masternode(evo=True)
        self.diverge_mn_numbering()

        first = self.cycle_of(self.mine_cycle_quorum()[0]["height"])
        # Signed now, mined only above node A's base, by when its quorum is
        # older than every quorum the snapshot carries.
        self.old_ehf = self.create_mnehf(OLD_QUORUM_EHF_BIT)
        self.old_ehf_quorum = self.ehf_quorum(self.old_ehf)
        # Fund the credit pool, so a withdrawal can follow above a base.
        coin = next(c for c in node.listunspent() if c["amount"] > 10)
        node.sendrawtransaction(self.create_assetlock(coin, 5 * COIN, self.pubkey).serialize().hex())
        self.generate(node, 1)
        second = self.cycle_of(self.mine_cycle_quorum()[0]["height"])
        assert_equal(second, first + CYCLE)

        self.log.info("Dump at a base before the mining window of its own cycle")
        h = second + CYCLE
        self.advance_to(h + 3)
        self.dump_x = self.dump("before-window.dat")
        rotating = self.quorum_type(self.dump_x["evo"], LLMQ_TEST_DIP0024)
        assert_equal(rotating["rotation"], True)
        assert_equal(rotating["active_commitments"], 2)
        assert_equal(rotating["safety_commitments"], 2)
        base = h + 3
        # A_T: the carried cycles, the base's cycle h and the next cycle N.
        expected = self.quarters({first, second, h, h + CYCLE}, base)
        assert_equal(set(rotating["rotation_cycles"]), expected)
        assert_equal(expected, {first - 3 * CYCLE, first - 2 * CYCLE, first - CYCLE, first, second, h})
        for quorum in self.dump_x["evo"]["quorums"]:
            assert_equal("rotation_cycles" in quorum, quorum["rotation"])
        # Every cycle up to h has its quarter carried, and N's work block is
        # not mined yet.
        assert_equal(rotating["bootstrap_work"], [])

        self.log.info("Dump at the block before the next cycle")
        # The snapshot covers a proposal's collateral.
        self.prepare_proposal()
        self.advance_to(h + CYCLE - 1)
        self.dump_r = self.dump("before-next-cycle.dat")
        self.snapshot = self.dump_r
        rotating = self.quorum_type(self.dump_r["evo"], LLMQ_TEST_DIP0024)
        # N's work block is mined but no quorum commitment references it.
        assert_equal(rotating["bootstrap_work"], [h + CYCLE])
        # Mined just above the base, so that R's mempool holds a child of it.
        # Node 0 mines it only once it is locked, and its wallet keeps the
        # output unspent for R.
        address = node.getnewaddress()
        self.r_parent_txid = node.sendtoaddress(address, 1)
        self.r_parent_vout, = [o["n"] for o in node.getrawtransaction(self.r_parent_txid, True)["vout"]
                               if o["scriptPubKey"].get("address") == address]
        node.lockunspent(False, [{"txid": self.r_parent_txid, "vout": self.r_parent_vout}])
        self.wait_for_instantlock(self.r_parent_txid)

        # Carried by the last base, and the newest one of its type when it signs
        # a withdrawal above that base.
        self.mine_quorum(llmq_type_name="llmq_test_platform", llmq_type=LLMQ_TEST_PLATFORM, expected_members=2,
                         expected_connections=1, expected_contributions=2, expected_commitments=2)

        # Two active and two safety quorums of a type are carried, so four
        # newer ones leave the EHF signal's quorum out of the snapshot.
        while self.nodes[0].quorum("list", 10)["llmq_test"].index(self.old_ehf_quorum) < 4:
            self.mine_cycle_quorum()

        self.log.info("Dump at a base inside the mining window, whose block mines an EHF signal")
        self.advance_to(self.cycle_of(node.getblockcount()) + CYCLE + 17)
        base_ehf = self.create_mnehf(BASE_EHF_BIT)
        base_ehf_txid = node.sendrawtransaction(base_ehf.serialize().hex(), maxfeerate=0)
        self.generate(node, 1)
        assert base_ehf_txid in node.getblock(node.getbestblockhash())["tx"]
        self.dump_a = self.dump("in-window.dat")
        # The section carries the record as stored, with the bit no deployment uses.
        assert_equal(self.dump_a["evo"]["mnhf_signals"], self.dump_r["evo"]["mnhf_signals"] + 1)

        self.mine_traffic_above_base()

        self.test_mutated_snapshots_and_reindex()
        self.test_rejected_at_completion()
        self.test_dual_mode()
        self.test_masternode_refusals()
        self.test_plain_node_refusals()
        self.test_index_snapshot_node()

    # Chain building ---------------------------------------------------------

    def diverge_mn_numbering(self):
        """Mine a ProRegTx together with the spend of its collateral, then
        restart node 0. The block advances the registration counter, but no
        list diff records the masternode, so node 0 rebuilds its tip list from
        the diffs with a counter one lower than the other nodes keep."""
        self.log.info("Node 0 numbers masternodes differently from the other nodes")
        node = self.nodes[0]
        mn = MasternodeInfo(evo=False, legacy=False)
        mn.generate_addresses(node)
        mn.set_params(nodePort=p2p_port(len(self.nodes) + 10))
        node.sendtoaddress(mn.fundsAddr, mn.get_collateral_value() + 1)
        self.generate(node, 1)
        protx = mn.register_fund(node, submit=True)
        spend = node.createrawtransaction([{"txid": protx, "vout": mn.get_collateral_vout(node, protx)}],
                                          {node.getnewaddress(): mn.get_collateral_value() - Decimal("0.001")})
        spend = node.sendrawtransaction(node.signrawtransactionwithwallet(spend)["hex"])
        count = node.masternode("count")["total"]
        # With ChainLocks on, a transaction without a lock is mined once it is 10 minutes old.
        self.bump_mocktime(11 * 60)
        block = self.generate(node, 1)[0]
        assert {protx, spend} <= set(node.getblock(block)["tx"])
        assert_equal(node.masternode("count")["total"], count)
        self.restart_node(0)
        for i in range(1, len(self.nodes)):
            self.connect_nodes(0, i)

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
        assert_equal(evo["mn_count"], len(self.mninfo))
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
        return result

    def pin(self, dump, evo_hash=None, txoutset_hash=None):
        return (f"-assumeutxodata={dump['base_height']}:{txoutset_hash or dump['txoutset_hash']}:"
                f"{evo_hash or dump['evo']['hash']}:{dump['nchaintx']}:{dump['base_hash']}")

    def args_with_pin(self, idx, dump, **pin_overrides):
        """Node idx's arguments, with dump's base pinned as given instead."""
        kept = [a for a in self.importer_args[idx] if dump["base_hash"] not in a]
        return kept + [self.pin(dump, **pin_overrides)]

    @staticmethod
    def write_flipped(dump, offset, suffix=".mod"):
        """A copy of dump's file with the byte at offset flipped."""
        data = Path(dump["path"]).read_bytes()
        path = dump["path"] + suffix
        Path(path).write_bytes(data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:])
        return path

    def ehf_quorum(self, ehf):
        payload = CMnEhf()
        payload.deserialize(BytesIO(ehf.vExtraPayload))
        return f"{payload.quorumHash:064x}"

    def islock_msg(self, txid):
        islock, = self.nodes[0].getislocks([txid])
        inputs = [COutPoint(int(i["txid"], 16), i["vout"]) for i in islock["inputs"]]
        return msg_isdlock(1, inputs, int(txid, 16), int(islock["cycleHash"], 16), bytes.fromhex(islock["signature"]))

    def chainlock_msg(self):
        cl = self.nodes[0].getbestchainlock()
        return cl, msg_clsig(cl["height"], int(cl["blockhash"], 16), bytes.fromhex(cl["signature"]))

    def mine_traffic_above_base(self):
        """Mine, above node A's base, what its snapshot chain must process."""
        node = self.nodes[0]
        self.log.info("Mine InstantSend, withdrawal, conflict and EHF traffic above the last base")
        # V24's EHF signal is mined below every base; this one is signed by a
        # quorum the last base carries.
        ehf = self.create_mnehf(CARRIED_QUORUM_EHF_BIT)
        carried_ehf_txid = node.sendrawtransaction(ehf.serialize().hex(), maxfeerate=0)
        self.is_txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(self.is_txid)
        self.generate(node, 1)
        assert carried_ehf_txid in node.getblock(node.getbestblockhash())["tx"]

        withdrawal = self.create_assetunlock(WITHDRAWAL_INDEX, COIN, self.pubkey)
        self.platform_recsig = self.get_recovered_sig(hash256(b"assumeutxo platform signature")[::-1].hex(),
                                                      withdrawal.hash, llmq_type=LLMQ_TEST_PLATFORM, use_platformsign=True)
        self.platform_quorum = self.platform_recsig["quorumHash"]
        withdrawal_txid = node.sendrawtransaction(withdrawal.serialize().hex())
        self.generate(node, 1)
        assert withdrawal_txid in node.getblock(node.getbestblockhash())["tx"]

        # An InstantSend lock signed in the next cycle, delivered to node A
        # only once a later cycle's quorums sign InstantSend.
        self.mine_cycle_quorum()
        cycle_txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(cycle_txid)
        self.cycle_islock = self.islock_msg(cycle_txid)
        assert_equal(self.cycle_islock.cycleHash, int(node.getblockhash(self.cycle_of(node.getblockcount())), 16))
        self.generate(node, 1)

        # Two spends of one coin: the honest chain mines the locked one, and
        # node A first mines the other itself.
        coin = next(c for c in node.listunspent() if c["amount"] > 2)
        spends = []
        for _ in range(2):
            raw = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                            {node.getnewaddress(): Decimal(coin["amount"]) - Decimal("0.001")})
            spends.append(node.signrawtransactionwithwallet(raw)["hex"])
        assert spends[0] != spends[1]
        self.conflicting_spend = spends[0]
        self.conflict_height = node.getblockcount() + 1
        self.locked_txid = node.sendrawtransaction(spends[1])
        self.wait_for_instantlock(self.locked_txid)
        self.locked_islock = self.islock_msg(self.locked_txid)
        self.generate(node, 1)
        assert self.locked_txid in node.getblock(node.getblockhash(self.conflict_height))["tx"]

        # The verifier also tries the previous cycle's quorums, so the lock is
        # delivered two cycles after its own.
        self.mine_cycle_quorum()
        self.mine_cycle_quorum()
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.chainlock, self.chainlock_clsig = self.chainlock_msg()
        assert_equal(self.chainlock["height"], node.getblockcount())

        self.old_ehf_height = node.getblockcount() + 1
        node.sendrawtransaction(self.old_ehf.serialize().hex(), maxfeerate=0)
        self.generate(node, 1)
        assert_equal(len(node.getblock(node.getbestblockhash())["tx"]), 2)
        self.move_blocks(self.nodes, 3)
        self.tip = node.getbestblockhash()

    # Importers ---------------------------------------------------------------

    def add_cold_node(self, name, spork_key=False):
        """A node with only the headers, which authorizes all three dumps."""
        self.log.info(f"Start node {name}, which knows only the headers")
        idx = len(self.nodes)
        args = list(self.extra_args[0]) + [self.pin(d) for d in (self.dump_x, self.dump_r, self.dump_a)]
        if spork_key:
            # Its only peer is the test, so it signs the sporks node 0 set itself.
            args.append(f"-sporkkey={SPORK_KEY}")
        initialize_datadir(self.options.tmpdir, idx, self.chain, self.disable_autoconnect)
        self.add_nodes(1, extra_args=[args])
        self.importer_args[idx] = args
        self.start_node(idx)
        importer = self.nodes[idx]
        self.submit_headers(importer)
        if spork_key:
            for spork in ("SPORK_2_INSTANTSEND_ENABLED", "SPORK_19_CHAINLOCKS_ENABLED"):
                importer.sporkupdate(spork, 0)
        force_finish_mnsync(importer)
        return idx

    def submit_headers(self, importer):
        node = self.nodes[0]
        for height in range(1, node.getblockcount() + 1):
            importer.submitheader(node.getblockheader(node.getblockhash(height), False))
        assert_equal(importer.getblockchaininfo()["headers"], node.getblockcount())
        assert_equal(importer.getblockcount(), 0)

    def submit_blocks(self, importer, first, last):
        node = self.nodes[0]
        for height in range(first, last + 1):
            importer.submitblock(node.getblock(node.getblockhash(height), 0))

    def chainstates(self, importer):
        return importer.getchainstates()["chainstates"]

    def assert_loaded(self, importer, dump):
        loaded = importer.loadtxoutset(dump["path"])
        assert_equal(loaded["coins_loaded"], dump["coins_written"])
        assert_equal(loaded["base_height"], dump["base_height"])
        normal, snapshot = self.chainstates(importer)
        assert_equal(normal["blocks"], 0)
        assert_equal(snapshot["blocks"], dump["base_height"])
        assert_equal(snapshot["snapshot_blockhash"], dump["base_hash"])
        assert_equal(snapshot["validated"], False)

    def assert_evo_state(self, importer):
        """The importer reports the masternodes and quorums of its tip as node 0 does for that block."""
        height = importer.getblockcount()
        for call in (("list", "valid", False, height), ("list", "registered", False, height)):
            assert_equal(sorted(importer.protx(*call)), sorted(self.nodes[0].protx(*call)))
        quorums = importer.quorum("listextended", height)
        assert_equal(quorums, self.nodes[0].quorum("listextended", height))
        for name, entries in quorums.items():
            for call in (("info", QUORUM_TYPES[name], h) for entry in entries for h in entry):
                assert_equal(importer.quorum(*call), self.nodes[0].quorum(*call))

    def invalid_tips(self, importer):
        return [tip["hash"] for tip in importer.getchaintips() if tip["status"] == "invalid"]

    def snapshot_dir(self, importer, suffix=""):
        return importer.chain_path / f"chainstate_snapshot{suffix}"

    def assert_no_snapshot(self, importer):
        chainstate, = self.chainstates(importer)
        assert_equal(chainstate.get("snapshot_blockhash"), None)
        assert not self.snapshot_dir(importer).exists()

    def assert_refused(self, importer, path, msg):
        assert_raises_rpc_error(-32603, f"Unable to load UTXO snapshot: {msg}", importer.loadtxoutset, path)
        assert not self.snapshot_dir(importer).exists()

    def restart(self, idx, extra_args=None):
        self.restart_node(idx, extra_args=self.importer_args[idx] + (extra_args or []))
        force_finish_mnsync(self.nodes[idx])

    def sync_from_blocks(self, idx):
        """Connect a node without a snapshot to node 0 and let it sync."""
        importer = self.nodes[idx]
        self.connect_nodes(idx, 0)
        self.wait_until(lambda: importer.getbestblockhash() == self.tip)
        assert_equal(importer.gettxoutsetinfo()["hash_serialized_3"], self.nodes[0].gettxoutsetinfo()["hash_serialized_3"])
        self.disconnect_nodes(idx, 0)
        self.log.info("Restart, so that LoadBlockIndex and CheckBlockIndex run over the synced chain")
        self.restart(idx)
        assert_equal(importer.getbestblockhash(), self.tip)

    # Scenarios ---------------------------------------------------------------

    def test_evo_history_refused(self, importer, base):
        self.log.info("Before background validation completes, Evo history at or below the base is refused")
        node = self.nodes[0]
        tip = importer.getblockcount()
        tip_hash = importer.getbestblockhash()
        base_hash = node.getblockhash(base)
        protx = self.mninfo[0].proTxHash

        def refused(*call):
            assert_raises_rpc_error(-1, UNTIL_VALIDATED, *call)

        def unavailable(*call):
            assert_raises_rpc_error(-1, UNAVAILABLE, *call)

        assert_raises_rpc_error(-32600, UNAVAILABLE, importer.quorum, "rotationinfo", tip_hash)
        unavailable(importer.protx, "diff", base - 1, tip)
        unavailable(importer.protx, "listdiff", base - 1, tip)
        refused(importer.getchainlockbyheight, base)
        refused(importer.dumptxoutset, "refused.dat")
        assert not (importer.chain_path / "refused.dat.incomplete").exists()

        refused(importer.protx, "list", "registered", False, base)
        assert_equal(importer.protx("list", "registered", False, tip), importer.protx("list"))
        refused(importer.protx, "info", protx, base_hash)
        assert_equal(importer.protx("info", protx, tip_hash)["proTxHash"], protx)
        assert_equal(importer.protx("info", protx)["proTxHash"], protx)

        active = importer.quorum("list")
        refused(importer.quorum, "list", 3)
        refused(importer.quorum, "listextended", base)
        assert_equal([next(iter(q)) for q in importer.quorum("listextended")["llmq_test"]], active["llmq_test"])
        refused(importer.quorum, "memberof", protx, 3)
        importer.quorum("memberof", protx)
        assert_raises_rpc_error(-1, "at or below the snapshot base is not available", importer.quorum, "info", LLMQ_TEST,
                                self.old_ehf_quorum)
        assert_equal(importer.quorum("info", LLMQ_TEST, active["llmq_test"][0])["quorumHash"], active["llmq_test"][0])

        recsig = self.platform_recsig
        refused(importer.quorum, "verify", LLMQ_TEST_PLATFORM, recsig["id"], recsig["msgHash"], recsig["sig"], "", base)
        refused(importer.quorum, "verify", LLMQ_TEST_PLATFORM, recsig["id"], recsig["msgHash"], recsig["sig"])
        refused(importer.quorum, "verify", LLMQ_TEST_PLATFORM, recsig["id"], recsig["msgHash"], recsig["sig"],
                self.platform_quorum)
        refused(importer.verifychainlock, base_hash, recsig["sig"], base)
        refused(importer.verifychainlock, base_hash, recsig["sig"])
        refused(importer.verifychainlock, tip_hash, recsig["sig"], tip)
        refused(importer.verifyislock, recsig["id"], self.is_txid, recsig["sig"], base)
        refused(importer.getassetunlockstatuses, [str(WITHDRAWAL_INDEX)], base)
        assert_equal(importer.getassetunlockstatuses([str(WITHDRAWAL_INDEX)], tip)[0]["status"], "chainlocked")
        # Above the base the window start comes from the carried history, without its block on disk.
        assert_equal(importer.getcreditpoolinfo(base + 1), node.getcreditpoolinfo(base + 1))
        assert_equal(importer.getcreditpoolinfo(), node.getcreditpoolinfo(tip))
        # With the block that starts the base's window on disk, the carried pool would be answered.
        self.submit_blocks(importer, base - CREDIT_POOL_PERIOD, base - CREDIT_POOL_PERIOD)
        refused(importer.getcreditpoolinfo, base)

        # Winners at height h are paid from the list at h - 1, which for h = base + 1 is the base's own list.
        unavailable(importer.masternode, "winners", tip - base)
        assert str(base + 1) in importer.masternode("winners", tip - base - 1)

        self.log.info("Masternode list and quorum rotation requests from peers are dropped without a penalty")
        peer = importer.add_p2p_connection(P2PInterface())
        with importer.assert_debug_log(expected_msgs=[], unexpected_msgs=["Misbehaving"]):
            peer.send_message(msg_getmnlistd(int(base_hash, 16), int(tip_hash, 16)))
            peer.send_message(msg_getqrinfo([int(base_hash, 16)], int(tip_hash, 16)))
            peer.sync_with_ping()
        assert_equal(peer.message_count["mnlistdiff"], 0)
        assert peer.is_connected
        peer.peer_disconnect()
        peer.wait_for_disconnect()

    def test_mutated_snapshots_and_reindex(self):
        idx = self.add_cold_node("X")
        importer = self.nodes[idx]
        dump = self.dump_x
        contents = Path(dump["path"]).read_bytes()

        self.log.info("A mutated coin, a mutated evo section and either pinned hash are each refused")
        # Snapshot magic, version, network magic, hash, coins count, then the first coin's txid and the size of its group.
        vout_offset = 5 + 2 + 4 + 32 + 8 + 32 + 1
        bad_path = self.write_flipped(dump, vout_offset)
        self.assert_refused(importer, bad_path, f"Population failed: Bad snapshot content hash: expected {dump['txoutset_hash']}, got ")
        # The first credit-pool window entry, a fixed-size amount near the end.
        credit_offset = len(contents) - 1 - 5 * dump["evo"]["mnhf_signals"] - 16 * CREDIT_POOL_PERIOD
        assert_equal(contents[credit_offset - 1], CREDIT_POOL_PERIOD)
        bad_path = self.write_flipped(dump, credit_offset)
        self.assert_refused(importer, bad_path, f"Population failed: Bad evo section hash: expected {dump['evo']['hash']}, got ")
        for evo_hash, txoutset_hash, msg in [
            (self.dump_r["evo"]["hash"], None, f"Population failed: Bad evo section hash: expected {self.dump_r['evo']['hash']}, got {dump['evo']['hash']}"),
            (None, self.dump_r["txoutset_hash"], f"Population failed: Bad snapshot content hash: expected {self.dump_r['txoutset_hash']}, got {dump['txoutset_hash']}"),
        ]:
            self.restart_node(idx, extra_args=self.args_with_pin(idx, dump, evo_hash=evo_hash, txoutset_hash=txoutset_hash))
            self.assert_refused(importer, dump["path"], msg)
        self.restart(idx)
        self.assert_no_snapshot(importer)
        assert_equal(importer.getblockcount(), 0)

        self.log.info("-reindex drops a snapshot whose chain connected blocks above the base")
        self.assert_loaded(importer, dump)
        top = self.dump_a["base_height"]
        self.submit_blocks(importer, dump["base_height"] + 1, top)
        assert_equal(self.chainstates(importer)[-1]["blocks"], top)
        self.restart(idx, extra_args=["-reindex"])
        self.assert_no_snapshot(importer)
        assert_equal(importer.getblockcount(), 0)

        self.log.info("After the reindex the node loads again, and -reindex-chainstate drops that snapshot too")
        # The reindex kept only what the block files hold.
        self.submit_headers(importer)
        self.assert_loaded(importer, dump)
        self.restart(idx, extra_args=["-reindex-chainstate"])
        self.assert_no_snapshot(importer)

        self.log.info("Plain IBD over the blocks the dropped snapshot connected")
        self.sync_from_blocks(idx)

    def test_rejected_at_completion(self):
        idx = self.add_cold_node("R")
        importer = self.nodes[idx]
        dump = self.dump_r

        self.log.info("An evo section differing in an EHF signal only completion checks, under its own pin")
        contents = Path(dump["path"]).read_bytes()
        signals = dump["evo"]["mnhf_signals"]
        tail = len(contents) - 5 * signals - 1
        assert_equal(contents[tail], signals)
        entries = sorted([contents[tail + 1 + 5 * i:tail + 6 + 5 * i] for i in range(signals)] +
                         [bytes([OLD_QUORUM_EHF_BIT - 1]) + struct.pack("<i", dump["base_height"] - 1)])
        altered = contents[:tail] + bytes([signals + 1]) + b"".join(entries)
        evo_hash = hashlib.sha256(altered[altered.find(EVO_MARKER) + len(EVO_MARKER):]).digest()[::-1].hex()
        altered_path = dump["path"] + ".altered"
        Path(altered_path).write_bytes(altered)
        self.importer_args[idx] = self.args_with_pin(idx, dump, evo_hash=evo_hash) + ["-persistmempool=0"]
        self.restart(idx)
        altered_dump = dict(dump, path=altered_path)
        self.assert_loaded(importer, altered_dump)

        self.log.info("Completion rejects it and stops the node, blaming no block and no peer")
        base = dump["base_height"]
        self.submit_blocks(importer, base + 1, base + 3)
        self.wait_until(lambda: self.chainstates(importer)[-1]["blocks"] == base + 3)
        self.log.info("Without a restart, the masternode list at the tip follows the snapshot chain")
        importer.syncwithvalidationinterfacequeue()
        assert_equal(max(importer.masternodelist("lastpaidblock").values()), base + 3)
        node = self.nodes[0]
        # A child of a transaction mined above the base is valid only on the
        # snapshot chain.
        parent = node.gettransaction(self.r_parent_txid)
        assert_equal(parent["blockheight"], base + 1)
        raw = node.createrawtransaction([{"txid": self.r_parent_txid, "vout": self.r_parent_vout}],
                                        {node.getnewaddress(): Decimal("0.999")})
        child = node.signrawtransactionwithwallet(raw)
        assert child["complete"]
        c_txid = importer.sendrawtransaction(child["hex"])
        assert_equal(importer.getrawmempool(), [c_txid])
        blocks = []
        for height in range(1, dump["base_height"] + 1):
            block = from_hex(CBlock(), node.getblock(node.getblockhash(height), 0))
            block.rehash()
            blocks.append(block)
        server = importer.add_p2p_connection(BlockServer(blocks))
        with importer.assert_debug_log(expected_msgs=["[snapshot] the evo section differs from the validated state",
                                                      "[snapshot] deleting snapshot, reverting to validated chain, and stopping node"],
                                       unexpected_msgs=["Misbehaving"], timeout=60):
            server.send_message(msg_headers(server.headers))
            importer.wait_until_stopped(timeout=60, expect_error=True, expected_stderr=(
                "Error: Dash Core failed to validate the -assumeutxo snapshot state. This indicates a hardware problem, "
                "or a bug in the software, or a bad software modification that allowed an invalid snapshot to be loaded. "
                "As a result of this, the node will shut down and stop using any state that was built on the snapshot, "
                f"resetting the chain height from {base + 3} to {base}. On the next restart, the node will resume syncing "
                f"from {base} without using any snapshot data. Please report this incident to "
                "https://github.com/dashpay/dash/issues, including how you obtained the snapshot. The invalid snapshot "
                "chainstate will be left on disk in case it is helpful in diagnosing the issue that caused this error."))
        assert self.snapshot_dir(importer, "_INVALID").exists()

        self.log.info("After the restart the node is back on its validated chain and marks no block invalid")
        self.restart(idx)
        self.assert_no_snapshot(importer)
        assert_equal(importer.getblockcount(), base + 3)
        assert_equal(self.invalid_tips(importer), [])

        self.log.info("Another snapshot is refused while the rejected one is kept")
        self.assert_refused(importer, self.dump_a["path"], "An earlier rejected snapshot chainstate is still at")
        assert self.snapshot_dir(importer, "_INVALID").exists()

        self.log.info("Plain IBD after the rejection")
        self.sync_from_blocks(idx)

    def test_dual_mode(self):
        idx = self.add_cold_node("A", spork_key=True)
        importer = self.nodes[idx]
        node = self.nodes[0]
        dump = self.dump_a
        base = dump["base_height"]
        self.assert_loaded(importer, dump)

        self.log.info("A block template on the base carries the ChainLock of the base's coinbase")
        assert_equal(importer.getblocktemplate()["previousblockhash"], dump["base_hash"])

        self.log.info("A restart before any block keeps both chainstates")
        self.restart(idx)
        assert_equal([c["blocks"] for c in self.chainstates(importer)], [0, base])

        self.log.info("Below the base the snapshot chain refuses deployment state of blocks it has not validated")
        for height in (base - 1, base):
            assert_raises_rpc_error(-1, "MNHF signals unavailable for an invalid or unvalidated block",
                                    importer.getdeploymentinfo, node.getblockhash(height))
        assert_equal(importer.getdeploymentinfo(), node.getdeploymentinfo(dump["base_hash"]))

        self.log.info("A transaction spending snapshot coins enters the mempool, and a carried quorum's lock for it verifies")
        importer.sendrawtransaction(node.getrawtransaction(self.is_txid))
        relay = importer.add_p2p_connection(LockRelay())
        relay.announce(self.islock_msg(self.is_txid), 31)
        self.wait_until(lambda: importer.getrawtransaction(self.is_txid, True)["instantlock_internal"])

        self.log.info("A lock naming a cycle whose quorums the snapshot does not carry is dropped")
        lock = self.islock_msg(self.is_txid)
        old_cycle = msg_isdlock(1, [COutPoint(1, 0)], 2, int(node.getblockhash(2 * CYCLE), 16), lock.sig)
        with importer.assert_debug_log(["cannot select a quorum"]):
            relay.announce(old_cycle, 31)
        relay.sync_with_ping()

        self.log.info("The snapshot chain connects InstantSend and withdrawal traffic above the base")
        self.submit_blocks(importer, base + 1, self.conflict_height - 1)
        is_block = node.getrawtransaction(self.is_txid, True)["blockhash"]
        assert importer.getrawtransaction(self.is_txid, True, is_block)["instantlock_internal"]
        before_conflict = node.getblockhash(self.conflict_height - 1)
        assert_equal(importer.getbestblockhash(), before_conflict)
        assert_equal(importer.getdeploymentinfo(), node.getdeploymentinfo(before_conflict))
        self.assert_evo_state(importer)
        index = str(WITHDRAWAL_INDEX)
        # Mined below a block whose coinbase carries a ChainLock.
        assert_equal(importer.getassetunlockstatuses([index]), [{"index": WITHDRAWAL_INDEX, "status": "chainlocked"}])
        # A coin from the snapshot spends in the mempool. It is mature at the
        # snapshot chain's tip even if it is a coinbase.
        coin = next(c for c in node.listunspent() if c["confirmations"] > node.getblockcount() - base + 110)
        raw = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                        {node.getnewaddress(): Decimal(coin["amount"]) - Decimal("0.001")})
        signed = node.signrawtransactionwithwallet(raw)["hex"]
        assert_equal(importer.testmempoolaccept([signed])[0].get("reject-reason"), None)

        self.test_evo_history_refused(importer, base)

        self.log.info("Before background validation completes, an InstantSend lock keeps a block with a conflicting spend")
        conflicting_txid = importer.sendrawtransaction(self.conflicting_spend)
        # With ChainLocks on, a transaction without a lock is mined once it is 10 minutes old.
        self.bump_mocktime(11 * 60, nodes=[importer])
        # A lock finds a conflicting block only once InstantSend has been told about it.
        conflicting_block = self.generate(importer, 1, sync_fun=importer.syncwithvalidationinterfacequeue)[0]
        assert conflicting_txid in importer.getblock(conflicting_block)["tx"]
        with importer.assert_debug_log(["conflicting blocks are kept before snapshot validation completes, discarding the lock"],
                                       unexpected_msgs=["invalidating block", "Misbehaving"], timeout=30):
            relay.announce(self.locked_islock, 31)
        assert_equal(importer.getbestblockhash(), conflicting_block)
        assert_equal(self.invalid_tips(importer), [])
        # The discarded lock, which still waited for its transaction, is not served.
        asker = importer.add_p2p_connection(P2PInterface())
        asker.send_and_ping(msg_getdata([CInv(31, uint256_from_str(hash256(self.locked_islock.serialize())))]))
        assert_equal(asker.message_count["isdlock"], 0)
        assert_equal(asker.message_count["notfound"], 1)
        asker.peer_disconnect()
        asker.wait_for_disconnect()

        self.log.info("The snapshot chain follows the chain with the locked spend once it has more work")
        stall_height = self.old_ehf_height
        self.submit_blocks(importer, self.conflict_height, stall_height - 1)
        assert_equal(importer.getbestblockhash(), node.getblockhash(stall_height - 1))
        # The block with the other spend is left on a stale branch, not marked invalid.
        assert_equal(self.invalid_tips(importer), [])

        self.log.info("The background chainstate connects blocks before v19, then a basic-scheme ChainLock is accepted")
        # An invalid block with more work than the background tip is not a
        # reason to warn about a fork: the background chainstate checks for
        # one after each block it connects.
        importer.invalidateblock(conflicting_block)
        assert_equal(self.invalid_tips(importer), [conflicting_block])
        with importer.assert_debug_log(expected_msgs=[], unexpected_msgs=["Found invalid chain which has higher work"]):
            self.submit_blocks(importer, 1, V19_HEIGHT - 2)
        assert_equal([c["blocks"] for c in self.chainstates(importer)], [V19_HEIGHT - 2, stall_height - 1])
        self.assert_evo_state(importer)
        assert "We do not appear to fully agree" not in importer.getblockchaininfo()["warnings"]
        # Answered from the background chainstate, which has validated it.
        validated = importer.getblockhash(V19_HEIGHT - 2)
        assert_equal(importer.getdeploymentinfo(validated), node.getdeploymentinfo(validated))
        with importer.assert_debug_log(expected_msgs=[], unexpected_msgs=["Misbehaving"]):
            relay.announce(self.chainlock_clsig, 29)
            self.wait_until(lambda: importer.getbestchainlock()["blockhash"] == self.chainlock["blockhash"])
        assert relay.is_connected

        self.log.info("An EHF signal of a quorum the snapshot does not carry stalls the snapshot chain")
        stall_hash = node.getblockhash(stall_height)
        with importer.assert_debug_log([f"stalled at block {stall_hash} (height {stall_height})"]):
            assert_raises_rpc_error(-25, "evo-local-unavailable", importer.submitblock, node.getblock(stall_hash, 0))
        assert_equal(importer.getbestblockhash(), node.getblockhash(stall_height - 1))
        assert_equal(self.invalid_tips(importer), [conflicting_block])
        assert_equal(importer.getblockheader(stall_hash)["chainlock"], False)
        importer.disconnect_p2ps()

        self.log.info("A restart while stalled keeps the stall")
        with importer.assert_debug_log([f"stalled at block {stall_hash} (height {stall_height})"]):
            self.restart(idx)
        assert_equal(importer.getbestblockhash(), node.getblockhash(stall_height - 1))

        self.log.info("Background validation completes in the same run while the snapshot chain stays stalled")
        self.connect_nodes(idx, 0)
        self.wait_until(lambda: len(self.chainstates(importer)) == 1)
        assert_equal(importer.getbestblockhash(), node.getblockhash(stall_height - 1))
        self.disconnect_nodes(idx, 0)
        for height in (base - 1, base):
            h = node.getblockhash(height)
            assert_equal(importer.getdeploymentinfo(h), node.getdeploymentinfo(h))
        # The base's window starts one block before the history the snapshot carried.
        assert_equal(importer.getcreditpoolinfo(base), node.getcreditpoolinfo(base))
        self.assert_evo_state(importer)

        self.log.info("The indexes follow the snapshot chain, and after completion a lock of a quorum replaced at the ChainLocked tip is dropped")
        self.wait_until(lambda: importer.getindexinfo("txindex")["txindex"]["best_block_height"] == stall_height - 1)
        relay = importer.add_p2p_connection(LockRelay())
        relay_id = importer.getpeerinfo()[-1]["id"]
        # The restart forgot this ChainLock. Without it the floor is the ChainLock in the tip's coinbase, which
        # covers the last cycle's commitments only if node 0 had ChainLocked their block before mining on.
        relay.announce(self.chainlock_clsig, 29)
        self.wait_until(lambda: importer.getblockheader(self.chainlock["blockhash"])["chainlock"])
        cycle_islock_hash = f"{uint256_from_str(hash256(self.cycle_islock.serialize())):064x}"
        with importer.assert_debug_log(expected_msgs=[f"islock={cycle_islock_hash}: quorum retired, peer={relay_id}"],
                                       unexpected_msgs=["Misbehaving", "cannot select a quorum",
                                                        f"islock={cycle_islock_hash}: processing islock"],
                                       timeout=10):
            relay.announce(self.cycle_islock, 31)
            relay.sync_with_ping()
            importer.syncwithvalidationinterfacequeue()
        assert relay.is_connected
        assert not importer.getrawtransaction(f"{self.cycle_islock.txid:064x}", True)["instantlock_internal"]
        importer.disconnect_p2ps()

        self.log.info("A validated, unpromoted snapshot keeps a masternode key from starting")
        self.stop_node(idx)
        importer.assert_start_raises_init_error(
            extra_args=self.importer_args[idx] + [f"-masternodeblsprivkey={self.mninfo[0].keyOperator}"],
            expected_msg=f"Error: {MASTERNODE_REFUSAL}", match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("The restart promotes the snapshot and the stalled block connects")
        self.restart(idx)
        self.assert_no_snapshot(importer)
        self.sync_from_blocks(idx)
        assert_equal(importer.getdeploymentinfo(), node.getdeploymentinfo())

        self.log.info("The promoted masternode lists above the base extend the validated ones below it")

        def listdiff(n, start, end):
            # Each node orders the updates by its own internal ids.
            diff = n.protx("listdiff", start, end)
            diff["updatedMNs"] = {k: v for update in diff["updatedMNs"] for k, v in update.items()}
            return diff

        tip_height = node.getblockcount()
        for start, end in [(base - 1, base + 1), (base - 1, tip_height), (base + 1, tip_height)]:
            assert_equal(listdiff(importer, start, end), listdiff(node, start, end))
            assert_equal(importer.protx("diff", start, end), node.protx("diff", start, end))
        self.assert_evo_state(importer)

        self.log.info("The promoted node verifies a lock signed after the load and mines a block the network ChainLocks")
        self.connect_nodes(idx, 0)
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid, nodes=[node, importer])
        block = self.generate(importer, 1, sync_fun=lambda: self.sync_blocks([node, importer]))[0]
        assert txid in node.getblock(block)["tx"]
        self.wait_for_chainlocked_block(importer, block)


    # Nodes that refuse a snapshot, and a node with indexes -------------------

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

        self.log.info("A reindex discards an unvalidated snapshot, so the node starts with -prune")
        j = self.add_headers_node([])
        reindexed = self.nodes[j]
        reindexed.loadtxoutset(self.snapshot["path"])
        loaded_dir = reindexed.chain_path / "chainstate_snapshot"
        assert loaded_dir.exists()
        self.restart_node(j, extra_args=[*self.extra_args[0], self.snapshot_pin(), "-reindex", *prune_args])
        assert not loaded_dir.exists()
        chainstate, = reindexed.getchainstates()["chainstates"]
        assert_equal(chainstate["blocks"], 0)
        assert_equal(chainstate.get("snapshot_blockhash"), None)
        self.stop_node(j)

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

        self.log.info("-assumeutxodata is regtest-only, the snapshot RPCs are not")
        conf_file = node.datadir_path / "dash.conf"
        existing_paths = set(node.datadir_path.iterdir())
        pin = self.snapshot_pin().removeprefix("-")
        for chain_name in ["", "testnet3", "devnet"]:
            write_config(conf_file, n=i, chain=chain_name, extra_config=f"{pin}\n")
            node.assert_start_raises_init_error(expected_msg="Error: -assumeutxodata is only available on regtest.")
        # The framework finds the RPC cookie under the regtest directory only.
        for chain_name, network in [("", "main"), ("testnet3", "test")]:
            write_config(conf_file, n=i, chain=chain_name, extra_config="rpcuser=snapshot\nrpcpassword=snapshot\n")
            self.start_node(i)
            chainstates = node.getchainstates()
            assert_equal(len(chainstates['chainstates']), 1)
            assert_equal(chainstates['chainstates'][0]['blocks'], 0)
            assert_raises_rpc_error(-22, f"Unable to parse metadata: The network of the snapshot (regtest) does not match the network of this node ({network}).", node.loadtxoutset, self.snapshot["path"])
            # A first start warns when the tmpdir is smaller than the network's assumed chain size.
            node.stderr.seek(0)
            stderr = node.stderr.read().decode('utf-8').strip()
            assert stderr == "" or "may not accommodate the block files" in stderr, stderr
            self.stop_node(i, expected_stderr=stderr)
        write_config(conf_file, n=i, chain="regtest")
        # Remove what the starts on other networks created; mainnet writes into the datadir itself.
        for path in set(node.datadir_path.iterdir()) - existing_paths:
            if path.is_dir():
                rmtree(path)
            else:
                path.unlink()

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
