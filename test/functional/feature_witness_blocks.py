#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test blocks whose transactions have witnesses, where pqai is active.

A block is sent and stored without the witnesses of its transactions, and a node connects it only with
them, checked as a set against its merkleRootWitnesses. A scripted peer serves the sets here. The witnesses
here are on inputs that do not spend post-quantum outputs: every witness fails the script of its input, and
a block that has one is invalid.

- blocks without witnesses are connected as before, and a proposed block is checked against its root; a submitted
  block with a wrong root is refused where it can have no witness, and answered unknown-witnesses otherwise;
- a block that commits to a witness is stored, and is neither connected nor marked invalid until its
  set comes; a block of the same height is connected meanwhile;
- a set that is not the block's, and entries that do not fit it, change nothing for the block; the
  block's own set is stored, and the block, whose set passed after the other block was connected, does
  not displace it;
- a branch of more work over the block has it connected with its set: it is invalid for its script;
- -reindex finds the stored set again by the block hash, and -reindex-chainstate connects the chain again;
- a node that skips the scripts of the block under -assumevalid connects it without its witnesses, and so sends it
  whole where a compact block of it is asked for; disconnected, the block's transactions return to the mempool
  with the witnesses that the node has, here none;
- once it checks them, -checklevel=4 stops before the block it cannot reconnect without its witnesses,
  and a reorganisation that finds a block invalid leaves it on the best chain it can still connect, not
  where the chains fork;
- a pruned node counts the witnesses it stores toward its -prune target and stays within it, removing a
  witness file only with its block file; -reindex on it removes the witness files.
"""

import json
import urllib.parse
import urllib.request

from test_framework.blocksize import block_from_template
from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import (
    CBlock,
    CBlockHeader,
    CCbTx,
    CInv,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    MSG_CMPCT_BLOCK,
    from_hex,
    hash256,
    msg_getdata,
    msg_headers,
)
from test_framework.p2p import P2PInterface, P2PWitnessServer
from test_framework.script import CScript, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error, set_node_times
from test_framework.wallet import MiniWallet, MiniWalletMode

IN_FORCE_HEIGHT = 150
# -assumevalid skips the scripts of a block only below two weeks' worth of blocks
BURY = 8200
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
    f"-vbparams=pqai:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
]
SCRIPT_FAILURE = "mandatory-script-verify-flag-failed (Witness provided for non-witness script)"
MAX_WITNESS_ITEM_SIZE = 16225
PRUNE_TARGET = 550 * 1024 * 1024


class WitnessBlocksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        # node0 checks scripts, one input at a time, so that the script failure is reported as it is
        self.extra_args = [COMMON_ARGS + ["-par=1", "-rest"], COMMON_ARGS, COMMON_ARGS + [f"-prune={PRUNE_TARGET // 1024 // 1024}", "-fastprune"]]
        self.rpc_timeout = 240

    def setup_network(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        # the node that assumes the block valid starts once the block exists
        self.start_node(0)

    def serving(self, block):
        """A peer that announces `block` and serves its witnesses"""
        peer = self.nodes[0].add_p2p_connection(P2PWitnessServer())
        peer.blocks[block.sha256] = block
        peer.send_message(msg_headers([CBlockHeader(block)]))
        return peer

    def files(self, node, prefix):
        """The sizes of node's block, undo or witness files, by file number"""
        blocks = node.chain_path / "blocks"
        return {int(f.name[3:8]): f.stat().st_size for f in blocks.iterdir() if f.name.startswith(prefix) and f.name.endswith(".dat")}

    def store_heavy_record(self, node, peer, heavy):
        """Have node store the witnesses of a block with `heavy` beside the block it connects at that height"""
        withheld = block_from_template(node, heavy)
        assert_equal(node.submitblock(withheld.serialize().hex()), "unknown-witnesses")
        self.generateblock(node, "raw(51)", [], sync_fun=self.no_op)
        before = node.getblockchaininfo()["size_on_disk"]
        peer.serve(withheld)
        entries = sum(len(tx.witness_entry()) for tx in withheld.vtx)
        self.wait_until(lambda: node.getblockchaininfo()["size_on_disk"] >= before + entries)
        assert_equal(self.tip_status(node, withheld), ["valid-headers"])
        return entries

    def tip_status(self, node, block):
        return [tip["status"] for tip in node.getchaintips() if tip["hash"] == block.hash]

    def bury(self, block, count=BURY, block_height=IN_FORCE_HEIGHT + 1):
        """Blocks on `block` whose headers pass, and that fail when they are connected"""
        buried = []
        prev, time = block, block.nTime
        for height in range(block_height + 1, block_height + 1 + count):
            coinbase = create_coinbase(height)
            coinbase.nVersion = 3
            coinbase.nType = 5
            coinbase.vExtraPayload = CCbTx(version=5, height=height, merkleRootMNList=0, merkleRootQuorums=0).serialize()
            coinbase.rehash()
            time += 1
            child = create_block(prev.sha256, coinbase, time, version=0x20000000)
            child.solve()
            buried.append(child)
            prev = child
        return buried

    def shows_block(self, node, block, spend, *, has_witnesses):
        """getblock and getrawtransaction on a block whose last transaction is spend, with a witness"""
        assert_equal(node.getblock(block.hash, 0), block.serialize().hex())
        shown = node.getblock(block.hash, 2)
        assert_equal("weight" in shown, has_witnesses)
        assert_equal(shown["size"], len(block.serialize()))
        tx = shown["tx"][-1]
        assert_equal(tx["txid"], spend.hash)
        assert_equal(tx["vin"][0].get("txinwitness"), ["01"] if has_witnesses else None)
        assert_equal(tx["hash"], hash256(spend.serialize_with_witness())[::-1].hex() if has_witnesses else spend.hash)
        raw = spend.serialize_with_witness() if has_witnesses else spend.serialize()
        assert_equal(node.getrawtransaction(spend.hash, False, block.hash), raw.hex())

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, IN_FORCE_HEIGHT - 12, sync_fun=self.no_op)
        assert "weightlimit" not in node.getblocktemplate()
        self.log.info("Blocks without witnesses are connected as before where pqai is active")
        self.generate(node, 12, sync_fun=self.no_op)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], True)
        assert_equal(node.getblockcount(), IN_FORCE_HEIGHT)
        parent = node.getbestblockhash()

        spend = wallet.create_self_transfer()["tx"]
        spend.wit = [[b"\x01"]]
        withheld = block_from_template(node, [spend])
        competing = block_from_template(node, [])
        assert withheld.hash != competing.hash

        self.log.info("A proposed block is checked against its merkleRootWitnesses")
        wrong_root = block_from_template(node, [], change_cbtx=lambda cbtx: setattr(cbtx, "merkleRootWitnesses", 1))
        assert_equal(node.getblocktemplate({"mode": "proposal", "data": wrong_root.serialize().hex()}), "bad-witness-merkle-match")
        assert_equal(node.getblocktemplate({"mode": "proposal", "data": competing.serialize().hex()}), None)

        self.log.info("A submitted block whose merkleRootWitnesses is wrong is refused where it can have no witness")
        assert_equal(node.submitblock(wrong_root.serialize().hex()), "bad-witness-merkle-match")
        assert_equal(node.submitblock(wrong_root.serialize().hex()), "bad-witness-merkle-match")
        node.invalidateblock(wrong_root.hash)
        # a spend with an empty scriptSig may have a witness: a wrong root cannot be told from witnesses the node lacks
        funding = wallet.create_self_transfer()["tx"]
        funding.vout[0].scriptPubKey = CScript([OP_TRUE])
        funding.rehash()
        open_spend = CTransaction()
        open_spend.vin = [CTxIn(COutPoint(funding.sha256, 0))]
        open_spend.vout = [CTxOut(funding.vout[0].nValue - 1000, CScript([OP_TRUE]))]
        open_spend.rehash()
        unknown = block_from_template(node, [funding, open_spend], change_cbtx=lambda cbtx: setattr(cbtx, "merkleRootWitnesses", 1))
        assert_equal(node.getblocktemplate({"mode": "proposal", "data": unknown.serialize().hex()}), "unknown-witnesses")
        assert_equal(node.submitblock(unknown.serialize().hex()), "unknown-witnesses")
        # and so again when it is submitted again
        assert_equal(node.submitblock(unknown.serialize().hex()), "unknown-witnesses")
        node.invalidateblock(unknown.hash)
        assert_equal(node.getbestblockhash(), parent)

        self.log.info(f"A node that assumes the block valid connects it without its witnesses ({BURY} headers on it)")
        buried = self.bury(withheld)
        assumes = self.nodes[1]
        self.start_node(1, extra_args=COMMON_ARGS + [f"-assumevalid={buried[-1].hash}"])
        # the headers above the block are from the future of the node's clock otherwise
        set_node_times([assumes], buried[-1].nTime + 100)
        self.connect_nodes(1, 0)
        self.wait_until(lambda: assumes.getbestblockhash() == parent)
        self.disconnect_nodes(1, 0)
        assumes.submitheader(CBlockHeader(withheld).serialize().hex())
        headers = assumes.add_p2p_connection(P2PInterface())
        for start in range(0, len(buried), 2000):
            headers.send_message(msg_headers([CBlockHeader(b) for b in buried[start:start + 2000]]))
        headers.sync_with_ping()
        self.wait_until(lambda: assumes.getblockchaininfo()["headers"] == IN_FORCE_HEIGHT + 1 + BURY)
        assumes.submitblock(withheld.serialize().hex())
        assert_equal(assumes.getbestblockhash(), withheld.hash)
        # a miner builds only on what its node checked
        assert_raises_rpc_error(-10, "connected its tip without its witnesses", assumes.getblocktemplate)
        self.log.info("Over RPC it shows the block and its transaction as it has them: without the witness")
        self.shows_block(assumes, withheld, spend, has_witnesses=False)
        assert_raises_rpc_error(-1, "Block witnesses not available", assumes.getblockstats, withheld.hash)
        assert_equal(assumes.getblockstats(withheld.hash, ["height", "txs"]), {"height": IN_FORCE_HEIGHT + 1, "txs": len(withheld.vtx)})
        # close enough to the tip for a compact block, which needs the witnesses that this node does not have
        set_node_times([assumes], withheld.nTime + 10)
        asker = assumes.add_p2p_connection(P2PInterface())
        asker.send_and_ping(msg_getdata([CInv(MSG_CMPCT_BLOCK, withheld.sha256)]))
        assert_equal(asker.last_message["block"].block.rehash(), withheld.sha256)
        assert "cmpctblock" not in asker.message_count

        self.log.info("Disconnected, the block's transactions return to the mempool with the witnesses that the node has")
        assumes.invalidateblock(withheld.hash)
        assert_equal(assumes.getrawtransaction(spend.hash), spend.serialize().hex())
        assumes.reconsiderblock(withheld.hash)
        assert_equal(assumes.getbestblockhash(), withheld.hash)
        assert spend.hash not in assumes.getrawmempool()
        self.stop_node(1)

        self.log.info("A block that commits to a witness waits for it, and a block of the same height is connected")
        # its spend has a scriptSig, so no valid block has a witness for it: the set of empty entries is its only one
        assert_equal(node.submitblock(withheld.serialize().hex()), "bad-witness-merkle-match")
        assert_equal(node.getbestblockhash(), parent)
        assert_equal(self.tip_status(node, withheld), ["valid-headers"])
        assert_equal(node.submitblock(competing.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), competing.hash)

        self.log.info("A set that is not the block's, and entries that do not fit it, change nothing for the block")
        wrong, misfit = CBlock(withheld), CBlock(withheld)
        wrong.vtx, misfit.vtx = withheld.vtx[:-1] + [CTransaction(spend)], withheld.vtx[:-1] + [CTransaction(spend)]
        wrong.vtx[-1].wit = [[b"\x02"]]
        # an entry of two witnesses, for a transaction of one input
        misfit.vtx[-1].vin = spend.vin * 2
        with node.assert_debug_log(["bad-witness-merkle-match"]):
            # the peer is disconnected as soon as it has answered
            self.serving(wrong).wait_for_disconnect()
        # entries that do not fit make a message that does not decode, which is held against nobody
        with node.assert_debug_log(["Witness entry does not fit its transaction"]):
            peer = self.serving(misfit)
            peer.wait_until(lambda: len(peer.requests) == 1)
            peer.sync_with_ping()
        assert peer.is_connected
        peer.peer_disconnect()
        assert_equal(self.tip_status(node, withheld), ["valid-headers"])

        self.log.info("Its set is stored; the block does not displace the block that was connected first")
        peer = self.serving(withheld)
        peer.wait_until(lambda: len(peer.requests) == 1)
        peer.sync_with_ping()
        assert_equal(node.getbestblockhash(), competing.hash)
        assert_equal(self.tip_status(node, withheld), ["valid-headers"])
        peer.peer_disconnect()

        self.log.info("Over RPC and REST a node that has the block's witnesses shows them, and serializes the block without them")
        self.shows_block(node, withheld, spend, has_witnesses=True)
        rest = urllib.parse.urlparse(node.url)

        def get(path):
            with urllib.request.urlopen(f"http://{rest.hostname}:{rest.port}/rest/{path}") as reply:
                return reply.read().decode().strip()
        assert_equal(get(f"block/{withheld.hash}.hex"), withheld.serialize().hex())
        assert_equal(json.loads(get(f"block/{withheld.hash}.json"))["tx"][-1]["vin"][0]["txinwitness"], ["01"])

        self.log.info("A branch of more work over it has it connected with its set: it is invalid for its script")
        with node.assert_debug_log([SCRIPT_FAILURE]):
            node.submitblock(buried[0].serialize().hex())
        assert_equal(node.getbestblockhash(), competing.hash)
        assert_equal(self.tip_status(node, buried[0]), ["invalid"])

        self.log.info("-reindex finds the stored set by the block hash, and the block is invalid again")
        with node.assert_debug_log([SCRIPT_FAILURE], timeout=120):
            self.restart_node(0, extra_args=self.extra_args[0] + ["-reindex"])
            self.wait_until(lambda: node.getbestblockhash() == competing.hash)
        assert_equal(self.tip_status(node, buried[0]), ["invalid"])

        self.log.info("-reindex-chainstate connects the chain again")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-reindex-chainstate"])
        self.wait_until(lambda: node.getbestblockhash() == competing.hash)
        assert_equal(node.getblockcount(), IN_FORCE_HEIGHT + 1)

        self.log.info("A node that no longer assumes the block valid, and fails a reorganisation, ends on the best chain it can connect")
        self.start_node(1, extra_args=COMMON_ARGS)
        assert_equal(assumes.getbestblockhash(), withheld.hash)
        # -checklevel=4 cannot reconnect the block without its witnesses, and stops there
        with assumes.assert_debug_log([f"block reconnection stopping at height {IN_FORCE_HEIGHT + 1} (no witnesses stored)"]):
            assert_equal(assumes.verifychain(4, 2), False)
        assert_equal(assumes.submitblock(competing.serialize().hex()), "inconclusive")
        self.generate(assumes, 1, sync_fun=self.no_op)
        fork = from_hex(CBlockHeader(), node.getblockheader(parent, False))
        fork.calc_sha256()
        failing = self.bury(fork, count=3, block_height=IN_FORCE_HEIGHT)
        for block in failing:
            assumes.submitblock(block.serialize().hex())
        assert_equal(assumes.getbestblockhash(), competing.hash)
        assert_equal(self.tip_status(assumes, failing[-1]), ["invalid"])

        self.log.info("A template gives the txid, the wtxid and the weight of each transaction, and the limit of the block's weight")
        wallet.rescan_utxos()
        tx = wallet.send_self_transfer(from_node=node)["tx"]
        tmpl = node.getblocktemplate()
        assert_equal(tmpl["weightlimit"], tmpl["sizelimit"] * 16)
        assert "pqai" in tmpl["rules"]
        entry = next(entry for entry in tmpl["transactions"] if entry["txid"] == tx.hash)
        assert_equal((entry["data"], entry["hash"], entry["weight"]), (tx.serialize().hex(), tx.hash, len(tx.serialize()) * 16))

        self.stop_node(1)

        self.log.info("A pruned node counts the witnesses it stores toward its target and prunes them with their block files")
        pruned = self.nodes[2]
        self.start_node(2)
        pruned_wallet = MiniWallet(pruned, mode=MiniWalletMode.RAW_OP_TRUE)
        self.generate(pruned_wallet, IN_FORCE_HEIGHT + 10, sync_fun=self.no_op)
        fan_out = pruned_wallet.create_self_transfer_multi(num_outputs=150)["hex"]
        self.generateblock(pruned, "raw(51)", [fan_out], sync_fun=self.no_op)
        pruned_wallet.scan_tx(pruned.decoderawtransaction(fan_out))
        # ten spends of 15 inputs each, a witness of almost MAX_WITNESS_SIZE on each input: about 1.46 MB a spend. Their
        # scriptSigs are empty, so that their entries are asked for.
        heavy = []
        for _ in range(10):
            tx = pruned_wallet.create_self_transfer_multi(utxos_to_spend=[pruned_wallet.get_utxo() for _ in range(15)])["tx"]
            for txin in tx.vin:
                txin.scriptSig = b""
            tx.wit = [[b"\x11" * MAX_WITNESS_ITEM_SIZE] * 6 for _ in tx.vin]
            tx.rehash()
            heavy.append(tx)
        # v1 even with --v2transport: the framework takes minutes to encrypt 550 MiB
        peer = pruned.add_p2p_connection(P2PWitnessServer(), supports_v2_p2p=False)
        first_record_height = pruned.getblockcount() + 1
        stored = 0
        while stored < PRUNE_TARGET:
            stored += self.store_heavy_record(pruned, peer, heavy)
        peer.peer_disconnect()
        witnesses_before = self.files(pruned, "wit")
        assert_greater_than(sum(witnesses_before.values()), PRUNE_TARGET)
        # nothing can be pruned yet: every block is among the last 288
        assert_greater_than(pruned.getblockchaininfo()["size_on_disk"], sum(witnesses_before.values()))
        self.generate(pruned, 400, sync_fun=self.no_op)
        info = pruned.getblockchaininfo()
        assert_greater_than(PRUNE_TARGET, info["size_on_disk"])
        assert_greater_than(info["pruneheight"], first_record_height)
        blocks, witnesses = self.files(pruned, "blk"), self.files(pruned, "wit")
        assert_greater_than(PRUNE_TARGET, sum(blocks.values()) + sum(self.files(pruned, "rev").values()) + sum(witnesses.values()))

        self.log.info("A witness file stays while its block file does")
        assert set(witnesses) <= set(blocks)
        kept = set(witnesses_before) & set(blocks)
        assert kept and set(witnesses_before) - kept
        assert_equal({n: witnesses[n] for n in kept}, {n: witnesses_before[n] for n in kept})

        self.log.info("A restart reads the size of the witness files again")
        size_on_disk = info["size_on_disk"]
        self.restart_node(2)
        assert_equal(pruned.getblockchaininfo()["size_on_disk"], size_on_disk)

        self.log.info("-reindex on a pruned node removes the witness files with the undo files")
        self.restart_node(2, extra_args=self.extra_args[2] + ["-reindex"])
        assert_equal(self.files(pruned, "wit"), {})

if __name__ == '__main__':
    WitnessBlocksTest().main()
