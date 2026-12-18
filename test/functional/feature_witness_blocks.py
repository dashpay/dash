#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test blocks whose transactions have witnesses, where pqai2 is in force.

A block is sent and stored without the witnesses of its transactions, and a node connects it only with
them, checked as a set against its merkleRootWitnesses. A scripted peer serves the sets here. No output
is spent through a witness yet: every witness fails the script of its input, and a block that has one is
invalid.

- blocks without witnesses are connected as before, and a proposed block is checked against its root;
- a block that commits to a witness is stored, and is neither connected nor marked invalid until its
  set comes; a block of the same height is connected meanwhile;
- a set that is not the block's, and entries that do not fit it, change nothing for the block; the
  block's own set is stored, and the block, whose set passed after the other block was connected, does
  not displace it;
- a branch of more work over the block has it connected with its set: it is invalid for its script;
- -reindex finds the stored set again by the block hash, and -reindex-chainstate connects the chain again;
- a node that skips the scripts of the block under -assumevalid connects it without its witnesses, and so sends it
  whole where a compact block of it is asked for; it does not fetch them, but a masternode, which keeps them,
  does: on the data directory of such a node, and when it connects the block so itself, from a masternode that
  has them; disconnected, the block's transactions return to the mempool with the witnesses the node has;
- once it checks them, a reorganisation that finds a block invalid leaves it on the best chain it can
  still connect, not where the chains fork.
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
    NODE_WITNESS,
    from_hex,
    hash256,
    msg_getdata,
    msg_getwitnesses,
    msg_headers,
    witness_entries,
)
from test_framework.p2p import P2P_SERVICES, P2PInterface, P2PWitnessServer
from test_framework.script import CScript, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync, set_node_times
from test_framework.wallet import MiniWallet

IN_FORCE_HEIGHT = 150
# -assumevalid skips the scripts of a block only below two weeks' worth of blocks
BURY = 8200
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
    f"-vbparams=pqai:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
    f"-vbparams=pqai2:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
]
SCRIPT_FAILURE = "mandatory-script-verify-flag-failed (Witness provided for non-witness script)"


class WitnessBlocksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        # node0 checks scripts, one input at a time, so that the script failure is reported as it is
        self.extra_args = [COMMON_ARGS + ["-par=1"], COMMON_ARGS, COMMON_ARGS]
        self.rpc_timeout = 240

    def setup_network(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        # the nodes that assume the block valid start once the block exists
        self.start_node(0)

    def serving(self, block):
        """A peer that announces `block` and serves its witnesses"""
        peer = self.nodes[0].add_p2p_connection(P2PWitnessServer())
        peer.blocks[block.sha256] = block
        peer.send_message(msg_headers([CBlockHeader(block)]))
        return peer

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
            coinbase.vExtraPayload = CCbTx(version=6, height=height, merkleRootMNList=0, merkleRootQuorums=0).serialize()
            coinbase.rehash()
            time += 1
            child = create_block(prev.sha256, coinbase, time, version=0x20000000)
            child.solve()
            buried.append(child)
            prev = child
        return buried

    def shows_block(self, node, block, spend, *, has_witnesses):
        """getblock, getrawtransaction and getblockstats on a block whose last transaction is spend, with a witness"""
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
        if has_witnesses:
            assert_equal(node.getblockstats(block.hash)["txs"], len(block.vtx))
        else:
            assert_raises_rpc_error(-1, "Block witnesses not available", node.getblockstats, block.hash)

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, IN_FORCE_HEIGHT - 12, sync_fun=self.no_op)
        assert "weightlimit" not in node.getblocktemplate()
        self.log.info("Blocks without witnesses are connected as before where pqai2 is in force")
        self.generate(node, 12, sync_fun=self.no_op)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["active"], True)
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
        # close enough to the tip for a compact block, which needs the witnesses that this node does not have
        set_node_times([assumes], withheld.nTime + 10)
        asker = assumes.add_p2p_connection(P2PInterface())
        asker.send_and_ping(msg_getdata([CInv(MSG_CMPCT_BLOCK, withheld.sha256)]))
        assert_equal(asker.last_message["block"].block.rehash(), withheld.sha256)
        assert "cmpctblock" not in asker.message_count

        self.log.info("It does not fetch the witnesses of the block; started again as a masternode on its data directory, it does")
        assumes_args = COMMON_ARGS + [f"-assumevalid={buried[-1].hash}"]
        # a block on it whose set is that of empty entries, which no node fetches, with a spend whose scriptSig is
        # empty: the entry of such a spend is not known without the set
        funding = wallet.create_self_transfer()["tx"]
        funding.vout[0].scriptPubKey = CScript([OP_TRUE])
        funding.rehash()
        empty_script_sig = CTransaction()
        empty_script_sig.vin = [CTxIn(COutPoint(funding.sha256, 0))]
        empty_script_sig.vout = [CTxOut(funding.vout[0].nValue - 1000, CScript([OP_TRUE]))]
        child_txs = [funding.serialize().hex(), empty_script_sig.serialize().hex()]
        child_hash = self.generateblock(assumes, "raw(51)", child_txs, sync_fun=self.no_op)["hash"]
        child_header = from_hex(CBlockHeader(), assumes.getblockheader(child_hash, False))

        def asks_only_for_withheld(server):
            """A server that announces the tip is asked for the set of the block whose set is not that of empty entries, and no other"""
            server.send_and_ping(msg_headers([CBlockHeader(withheld), child_header]))
            server.wait_until(lambda: withheld.sha256 in [r.block_hash for r in server.requests])
            server.sync_with_ping()
            assert_equal({r.block_hash for r in server.requests}, {withheld.sha256})

        self.restart_node(1, extra_args=assumes_args)
        server = assumes.add_p2p_connection(P2PWitnessServer())
        server.blocks[withheld.sha256] = withheld
        server.send_and_ping(msg_headers([CBlockHeader(withheld), child_header]))
        assert_equal(server.requests, [])
        masternode_args = assumes_args + ["-txindex=1", f"-masternodeblsprivkey={node.bls('generate')['secret']}"]
        # it marks the child, which has no witnesses, so as not to read it again at the next start
        with assumes.assert_debug_log([f"Block {child_hash} has no witnesses"]):
            self.restart_node(1, extra_args=masternode_args)
        # a masternode takes no inbound peer until it counts itself synced
        server = assumes.add_outbound_p2p_connection(P2PWitnessServer(), p2p_idx=0, services=P2P_SERVICES | NODE_WITNESS)
        server.blocks[withheld.sha256] = withheld
        asks_only_for_withheld(server)

        self.log.info("A masternode that connects the block under -assumevalid fetches its witnesses, from a masternode that has them")
        force_finish_mnsync(assumes)
        second = self.nodes[2]
        self.start_node(2, extra_args=assumes_args + ["-txindex=1", "-rest", f"-masternodeblsprivkey={node.bls('generate')['secret']}"])
        set_node_times([second], buried[-1].nTime + 100)
        self.connect_nodes(2, 0)
        self.wait_until(lambda: second.getbestblockhash() == parent)
        self.disconnect_nodes(2, 0)
        second.submitheader(CBlockHeader(withheld).serialize().hex())
        headers = second.add_outbound_p2p_connection(P2PInterface(), p2p_idx=1, services=P2P_SERVICES | NODE_WITNESS)
        for start in range(0, len(buried), 2000):
            headers.send_message(msg_headers([CBlockHeader(b) for b in buried[start:start + 2000]]))
        headers.sync_with_ping()
        self.wait_until(lambda: second.getblockchaininfo()["headers"] == IN_FORCE_HEIGHT + 1 + BURY)
        headers.peer_disconnect()
        headers.wait_for_disconnect()
        second.submitblock(withheld.serialize().hex())
        second.submitblock(assumes.getblock(child_hash, 0))
        assert_equal(second.getbestblockhash(), child_hash)
        asks_only_for_withheld(second.add_outbound_p2p_connection(P2PWitnessServer("empty"), p2p_idx=2, services=P2P_SERVICES | NODE_WITNESS))
        self.connect_nodes(2, 1)
        force_finish_mnsync(second)
        index = len(withheld.vtx) - 1
        asker = second.add_p2p_connection(P2PInterface())

        def served():
            asker.send_and_ping(msg_getwitnesses(withheld.sha256, index, 1))
            return asker.last_message["witnesses"].entries == witness_entries(withheld, index, 1)
        self.wait_until(served)
        self.log.info("Over RPC and REST a node that has the block's witnesses shows them, and serializes the block without them")
        self.shows_block(second, withheld, spend, has_witnesses=True)
        rest = urllib.parse.urlparse(second.url)

        def get(path):
            with urllib.request.urlopen(f"http://{rest.hostname}:{rest.port}/rest/{path}") as reply:
                return reply.read().decode().strip()
        assert_equal(get(f"block/{withheld.hash}.hex"), withheld.serialize().hex())
        assert_equal(json.loads(get(f"block/{withheld.hash}.json"))["tx"][-1]["vin"][0]["txinwitness"], ["01"])
        assert_equal(get(f"tx/{spend.hash}.hex"), spend.serialize_with_witness().hex())

        self.log.info("Disconnected, the block's transactions return to the mempool with the witnesses that the node has")
        second.invalidateblock(withheld.hash)
        # with its witness the spend fails its script; without it, it would be taken
        assert spend.hash not in second.getrawmempool()
        self.stop_node(2)
        # (once the scan at startup is done)
        with assumes.assert_debug_log(["Blocks whose witnesses to fetch: 0"], unexpected_msgs=["has no witnesses"]):
            self.restart_node(1, extra_args=masternode_args)
        self.stop_node(1)

        self.log.info("A block that commits to a witness waits for it, and a block of the same height is connected")
        assert_equal(node.submitblock(withheld.serialize().hex()), "inconclusive")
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
        # without the block that the masternodes above had on it
        assumes.invalidateblock(child_hash)
        assert_equal(assumes.getbestblockhash(), withheld.hash)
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
        assert "pqai2" in tmpl["rules"]
        entry = next(entry for entry in tmpl["transactions"] if entry["txid"] == tx.hash)
        assert_equal((entry["data"], entry["hash"], entry["weight"]), (tx.serialize().hex(), tx.hash, len(tx.serialize()) * 16))


if __name__ == '__main__':
    WitnessBlocksTest().main()
