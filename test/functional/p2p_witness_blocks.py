#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test fetching the witnesses of a block from peers (getwitnesses and witnesses, protocol 70244).

A block is sent without the witnesses of its transactions; where pqai is active a node asks peers for
them and checks them as a set. Scripted peers serve the sets here. The witnesses here are on inputs that
do not spend post-quantum outputs, so a block that gets its set is connected and is invalid for its
script: that is how this test sees that a set was taken.

- a block for which pqai is active is sent as a compact block once it was connected with its set, whose
  witnesses the short ids need;
- a peer below 70244 is not asked, nor is a peer that has not announced the block; a set comes whole
  from one peer, and a node answers getwitnesses with no entries, as a node without the witnesses does;
- the entry of a transaction with a scriptSig on every input is not asked for, since it has no witness in
  a valid block; where the set then fails, nobody is held to it and the whole set is asked of one peer;
- a set of more than 4,000,000 bytes of entries comes in parts, and a message with more does not decode;
  a peer has the time of a block again for each 4,000,000 bytes it gave;
- a set that is not the block's and came whole from one peer is held against that peer, and the set is
  asked of another; a peer that stops partway is passed over, and the set is asked whole of another;
- a set that this node has without asking and that fails is handed over once; one that breaks a limit of
  its transaction makes the block invalid and is not asked for again;
- an answer that was not asked for, or that does not answer the open request, is ignored, and one with an
  entry that does not fit its transaction, or that is heavier than a transaction may be, does not decode;
- the time for a set runs from the first request to a peer: a peer that answers each request with one
  entry is disconnected as a peer that does not deliver a block;
- once pqai is active, an outbound peer that does not set NODE_WITNESS is disconnected and the witnesses are
  asked of one that does; before, a peer without it is kept;
- a second node syncs the chain of the first, and a block for which pqai is active comes as a compact block;
- for a compact block, only the witnesses of the transactions that the node lacks are asked for; an
  answer that comes before the block is asked for again once the block is stored; a compact block that
  is not the block's leaves nothing that an honest peer is held to.
"""

from test_framework.blocksize import block_from_template
from test_framework.messages import (
    CBlockHeader,
    CInv,
    MSG_CMPCT_BLOCK,
    NODE_WITNESS,
    CTxOut,
    HeaderAndShortIDs,
    msg_blocktxn,
    msg_cmpctblock,
    from_hex,
    msg_getdata,
    msg_getwitnesses,
    msg_headers,
    msg_sendcmpct,
    msg_witnesses,
    ser_compact_size,
    witness_entries,
)
from test_framework.p2p import (
    P2P_SERVICES,
    P2PInterface,
    P2PWitnessServer,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.script import CScript, OP_1, OP_RETURN
from test_framework.wallet import MiniWallet, MiniWalletMode

IN_FORCE_HEIGHT = 150
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
    f"-vbparams=pqai:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
]
SCRIPT_FAILURE = "mandatory-script-verify-flag-failed (Witness provided for non-witness script)"
# a witness of six items of the largest size, about 97 kB
HEAVY = [b"\x11" * 16225] * 6
# one byte more than an item of a witness may have
TOO_LONG = [b"\x11" * 16226]
# the time a node allows a peer for a block on regtest: the block interval
BLOCK_TIME = 150
MAX_TX_WEIGHT = 1_600_000


class OlderPeer(P2PInterface):
    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        self.on_connection_send_msg.nVersion = 70243


class WitnessBlocksP2PTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # the wallet spends raw OP_TRUE outputs, which the mempool takes only when it takes non-standard ones
        self.extra_args = [COMMON_ARGS + ["-par=1", "-acceptnonstdtxn=1"]] * 2

    def setup_network(self):
        # the second node is connected for the scenario of two nodes
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()

    def tip_status(self, block):
        return [tip["status"] for tip in self.nodes[0].getchaintips() if tip["hash"] == block.hash]

    def block_with(self, txs):
        """A block on the tip with `txs`, which the node gets without their witnesses and keeps waiting"""
        block = block_from_template(self.nodes[0], txs)
        assert_equal(self.nodes[0].submitblock(block.serialize().hex()), "unknown-witnesses")
        assert_equal(self.tip_status(block), ["valid-headers"])
        return block

    def witnessed(self, stack=None):
        """A spend with a witness and an empty scriptSig (the wallet pads short spends with OP_NOP)"""
        tx = self.wallet.create_self_transfer()["tx"]
        tx.vin[0].scriptSig = b""
        tx.wit = [stack or [b"\x01"]]
        tx.rehash()
        return tx

    def other_witnesses(self, block):
        """A copy of `block` whose transactions have other witnesses: not its set"""
        copy = block.__class__(block)
        copy.vtx = [tx.__class__(tx) for tx in block.vtx]
        for tx in copy.vtx:
            if tx.has_witness():
                tx.wit = [[b"\x02" + item[1:] for item in stack] for stack in tx.wit]
        return copy

    def serving(self, blocks, mode="whole"):
        """A peer that announces `blocks` and serves their witnesses"""
        peer = self.nodes[0].add_p2p_connection(P2PWitnessServer(mode))
        for block in blocks:
            peer.serve(block)
        return peer

    def wait_invalid(self, block):
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])

    def run_test(self):
        node = self.nodes[0]
        # spends whose scriptSig is empty, so that their witnesses are asked for
        self.wallet = MiniWallet(node, mode=MiniWalletMode.RAW_OP_TRUE)
        self.generate(self.wallet, IN_FORCE_HEIGHT + 180, sync_fun=self.no_op)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], True)

        self.log.info("A block for which pqai is active, connected with its set, is announced and sent as a compact block")
        compact = node.add_p2p_connection(P2PInterface())
        compact.send_and_ping(msg_sendcmpct(announce=True, version=1))
        # a peer known to have the tip is sent a new block at once, as a compact block where one is made
        compact.send_and_ping(msg_headers([from_hex(CBlockHeader(), node.getblockheader(node.getbestblockhash(), False))]))
        tip = int(self.generate(node, 1, sync_fun=self.no_op)[0], 16)
        compact.wait_until(lambda: "cmpctblock" in compact.last_message)
        assert_equal(compact.last_message["cmpctblock"].header_and_shortids.header.rehash(), tip)
        del compact.last_message["cmpctblock"]
        compact.send_and_ping(msg_getdata([CInv(MSG_CMPCT_BLOCK, tip)]))
        assert_equal(compact.last_message["cmpctblock"].header_and_shortids.header.rehash(), tip)
        assert "block" not in compact.message_count
        # and its witnesses, the set of empty entries, are given, as for every recent block that has that set
        compact.send_and_ping(msg_getwitnesses(tip, 0, 1))
        assert_equal(compact.last_message["witnesses"].entries, ser_compact_size(1) + ser_compact_size(0))
        compact.send_and_ping(msg_getwitnesses(int(node.getblockhash(IN_FORCE_HEIGHT), 16), 0, 1))
        assert_equal(compact.last_message["witnesses"].entries, ser_compact_size(0))
        compact.peer_disconnect()

        self.log.info("A peer below 70244 is not asked, nor one that has not announced the block; a set comes whole from a peer that is")
        older = node.add_p2p_connection(OlderPeer())
        good = node.add_p2p_connection(P2PWitnessServer())
        block = block_from_template(node, [self.witnessed()])
        good.blocks[block.sha256] = block
        assert_equal(node.submitblock(block.serialize().hex()), "unknown-witnesses")
        # the older peer has the block too
        older.send_and_ping(msg_headers([CBlockHeader(block)]))
        for _ in range(3):
            self.bump_mocktime(1)
            good.sync_with_ping()
        assert_equal(good.requests, [])
        with node.assert_debug_log([SCRIPT_FAILURE]):
            good.serve(block)
            self.wait_invalid(block)
        # the template's own transactions are quorum commitments, which never have a witness
        start = len(block.vtx) - 1
        assert_equal([(r.block_hash, r.first, r.count) for r in good.requests], [(block.sha256, start, 1)])
        assert "getwitnesses" not in older.message_count
        self.log.info("getwitnesses is answered with no entries")
        good.send_and_ping(msg_getwitnesses(block.sha256, 0, 2))
        assert_equal(good.last_message["witnesses"].entries, ser_compact_size(0))
        older.peer_disconnect()

        self.log.info("A transaction with a scriptSig on every input is asked for only once the set fails")
        good.requests.clear()
        signed = self.witnessed()
        signed.vin[0].scriptSig = CScript([OP_1])
        signed.rehash()
        block = block_from_template(node, [self.witnessed(), signed])
        assert_equal(node.submitblock(block.serialize().hex()), "unknown-witnesses")
        good.serve(block)
        self.wait_invalid(block)
        start = len(block.vtx) - 2
        assert_equal([(r.first, r.count) for r in good.requests], [(start, 1), (start, 2)])
        assert good.is_connected

        self.log.info("A set of more than 4,000,000 bytes of entries comes in parts, and a peer has more time for more")
        good.requests.clear()
        good.mode = "manual"
        block = block_from_template(node, [self.witnessed(HEAVY) for _ in range(90)])
        assert_equal(node.submitblock(block.serialize().hex()), "unknown-witnesses")
        good.serve(block)
        good.wait_until(lambda: len(good.requests) == 1)
        with node.assert_debug_log(["Witness size limit exceeded"]):
            good.answer(good.requests[0], count=42)
            good.sync_with_ping()
        for part in range(2):
            good.answer(good.requests[part])
            good.wait_until(lambda: len(good.requests) == part + 2)
        # it gave more than 4,000,000 bytes: twice the time of a block
        self.bump_mocktime(BLOCK_TIME * 3 // 2)
        good.sync_with_ping()
        assert good.is_connected
        good.answer(good.requests[2])
        self.wait_invalid(block)
        start = len(block.vtx) - 90
        assert_equal([(r.first, r.count) for r in good.requests], [(start, 90), (start + 41, 49), (start + 82, 8)])
        good.mode = "whole"

        self.log.info("A set from one peer that is not the block's is held against it, and asked of another")
        good.peer_disconnect()
        block = self.block_with([self.witnessed()])
        wrong = node.add_p2p_connection(P2PWitnessServer())
        wrong.blocks[block.sha256] = self.other_witnesses(block)
        wrong.send_message(msg_headers([CBlockHeader(block)]))
        wrong.wait_for_disconnect()
        assert_equal(self.tip_status(block), ["valid-headers"])
        good = self.serving([block])
        self.wait_invalid(block)

        self.log.info("A peer that stops partway is passed over, and the set is asked whole of another")
        good.peer_disconnect()
        block = self.block_with([self.witnessed(HEAVY) for _ in range(45)])
        first = self.serving([self.other_witnesses(block)], mode="manual")
        first.wait_until(lambda: len(first.requests) == 1)
        first.answer(first.requests[0])
        first.wait_until(lambda: len(first.requests) == 2)
        first.mode = "empty"
        first.answer(first.requests[1])
        second = self.serving([block])
        self.wait_invalid(block)
        start = len(block.vtx) - 45
        assert_equal([(r.first, r.count) for r in second.requests], [(start, 45), (start + 41, 4)])
        assert first.is_connected and second.is_connected
        first.peer_disconnect()

        self.log.info("A set that this node has without asking and that fails is handed over once")
        stuck = block_from_template(node, [], change_cbtx=lambda cbtx: setattr(cbtx, "merkleRootWitnesses", 1))
        # none of its transactions can have a witness: the set of empty entries, which fails, is its only one
        assert_equal(node.submitblock(stuck.serialize().hex()), "bad-witness-merkle-match")
        refused = f"The witnesses of block {stuck.hash} are not its set"
        self.wait_until(lambda: refused in node.debug_log_path.read_text())
        for _ in range(5):
            self.bump_mocktime(1)
            second.sync_with_ping()
        assert_equal(node.debug_log_path.read_text().count(refused), 1)
        assert_equal(self.tip_status(stuck), ["valid-headers"])

        self.log.info("A set that breaks a limit of its transaction makes the block invalid, and is not asked for again")
        block = self.block_with([self.witnessed(TOO_LONG)])
        second.requests.clear()
        second.serve(block)
        self.wait_invalid(block)
        for _ in range(5):
            self.bump_mocktime(1)
            second.sync_with_ping()
        assert_equal(len(second.requests), 1)
        second.peer_disconnect()

        self.log.info("An answer that was not asked for, or that does not answer the open request, is ignored")
        block = self.block_with([self.witnessed()])
        asked = self.serving([block], mode="manual")
        asked.wait_until(lambda: len(asked.requests) == 1)
        index = len(block.vtx) - 1
        other = node.add_p2p_connection(P2PWitnessServer())
        other.send_and_ping(msg_witnesses(block.sha256, index, witness_entries(block, index, 1)))
        asked.send_and_ping(msg_witnesses(block.sha256, 0, witness_entries(block, 0, 2)))
        # an entry of two witnesses, for a transaction of one input
        misfit = block.__class__(block)
        misfit.vtx = block.vtx[:-1] + [block.vtx[-1].__class__(block.vtx[-1])]
        misfit.vtx[-1].vin = misfit.vtx[-1].vin * 2
        with node.assert_debug_log(["Witness entry does not fit its transaction"]):
            asked.send_and_ping(msg_witnesses(block.sha256, index, witness_entries(misfit, index, 1)))
        # an entry heavier than a transaction may be
        heavy = block.__class__(block)
        heavy.vtx = block.vtx[:-1] + [block.vtx[-1].__class__(block.vtx[-1])]
        heavy.vtx[-1].wit = [[b"\x11" * MAX_TX_WEIGHT]]
        with node.assert_debug_log(["Witness entry heavier than a transaction"]):
            asked.send_and_ping(msg_witnesses(block.sha256, index, witness_entries(heavy, index, 1)))
        assert_equal(self.tip_status(block), ["valid-headers"])
        assert other.is_connected and asked.is_connected
        asked.answer(asked.requests[0])
        self.wait_invalid(block)
        asked.peer_disconnect()
        other.peer_disconnect()

        self.log.info("The time for a set runs from the first request: one entry an answer does not extend it")
        block = self.block_with([self.witnessed() for _ in range(20)])
        drip = self.serving([block], mode="manual")
        for answered in range(20):
            self.wait_until(lambda: len(drip.requests) == answered + 1 or not drip.is_connected)
            if not drip.is_connected:
                break
            self.bump_mocktime(20)
            drip.answer(drip.requests[-1], count=1)
        drip.wait_for_disconnect()
        assert answered < 19
        assert_equal(self.tip_status(block), ["valid-headers"])
        good = self.serving([block])
        self.wait_invalid(block)
        good.peer_disconnect()

        self.log.info("For a compact block, only the witnesses of the transactions the node lacks are asked for")
        # without the wallet's padding, which is not push-only, and long enough for the mempool
        in_mempool = self.wallet.create_self_transfer()["tx"]
        in_mempool.vin[0].scriptSig = b""
        in_mempool.vout.append(CTxOut(0, CScript([OP_RETURN, bytes(20)])))
        in_mempool.rehash()
        lacking = self.witnessed()
        block = block_from_template(node, [in_mempool, lacking])
        node.sendrawtransaction(in_mempool.serialize().hex())
        # the compact block announces it
        peer = self.serving([], mode="manual")
        peer.blocks[block.sha256] = block
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(block)
        peer.send_message(msg_cmpctblock(compact.to_p2p()))
        peer.wait_until(lambda: "getblocktxn" in peer.last_message and len(peer.requests) == 1)
        # the quorum commitments, which are not in a mempool, are lacking too; their entries are asked for
        # with that of the spend, as the node does not know their type before they arrive
        missing = [i for i, tx in enumerate(block.vtx) if i > 0 and tx.sha256 != in_mempool.sha256]
        assert_equal(peer.last_message["getblocktxn"].block_txn_request.to_absolute(), missing)
        response = msg_blocktxn()
        response.block_transactions.blockhash = block.sha256
        response.block_transactions.transactions = [block.vtx[i] for i in missing]
        peer.send_message(response)
        peer.sync_with_ping()
        peer.mode = "whole"
        peer.answer(peer.requests[0])
        self.wait_invalid(block)
        asked = sorted(i for r in peer.requests for i in range(r.first, r.first + r.count))
        assert_equal(asked, missing)

        self.log.info("An answer that comes before its block is stored is not taken; the set is asked again once it is")
        self.generate(node, 1, sync_fun=self.no_op)
        block = block_from_template(node, [self.witnessed()])
        peer.blocks[block.sha256] = block
        peer.requests.clear()
        peer.mode = "manual"
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(block)
        peer.send_message(msg_cmpctblock(compact.to_p2p()))
        peer.wait_until(lambda: peer.last_message["getblocktxn"].block_txn_request.blockhash == block.sha256 and len(peer.requests) == 1)
        peer.answer(peer.requests[0])
        peer.sync_with_ping()
        peer.mode = "whole"
        response = msg_blocktxn()
        response.block_transactions.blockhash = block.sha256
        response.block_transactions.transactions = [block.vtx[i] for i in peer.last_message["getblocktxn"].block_txn_request.to_absolute()]
        peer.send_message(response)
        self.wait_invalid(block)
        assert_equal([(r.first, r.count) for r in peer.requests[1:]], [(len(block.vtx) - 1, 1)])
        peer.peer_disconnect()

        self.log.info("A compact block that is not the block's leaves nothing that an honest peer is held to")
        block = block_from_template(node, [self.witnessed()])
        forger = self.serving([], mode="manual")
        forged = HeaderAndShortIDs()
        forged.initialize_from_block(block)
        # one transaction more than the block has
        forged.shortids.append(1)
        forger.send_message(msg_cmpctblock(forged.to_p2p()))
        forger.wait_until(lambda: len(forger.requests) == 1)
        assert_equal(node.submitblock(block.serialize().hex()), "unknown-witnesses")
        # it does not answer, and is disconnected once its time is up
        self.bump_mocktime(2 * BLOCK_TIME + 1)
        forger.wait_for_disconnect()
        honest = self.serving([block])
        self.wait_invalid(block)
        assert_equal([(r.first, r.count) for r in honest.requests], [(len(block.vtx) - 1, 1)])
        assert honest.is_connected

        self.log.info("Once pqai is active, an outbound peer without NODE_WITNESS is disconnected, and one with it asked")
        node.add_outbound_p2p_connection(P2PInterface(), p2p_idx=0, services=P2P_SERVICES, wait_for_disconnect=True)
        block = self.block_with([self.witnessed()])
        witnessing = node.add_outbound_p2p_connection(P2PWitnessServer(), p2p_idx=1, services=P2P_SERVICES | NODE_WITNESS)
        witnessing.serve(block)
        self.wait_invalid(block)
        witnessing.peer_disconnect()

        self.log.info("Before pqai is active, an outbound peer without NODE_WITNESS is kept, from its last block on not")
        second = self.nodes[1]
        for p2p_idx, tip_height in enumerate([0, IN_FORCE_HEIGHT - 2, IN_FORCE_HEIGHT - 1], start=2):
            while second.getblockcount() < tip_height:
                second.submitblock(node.getblock(node.getblockhash(second.getblockcount() + 1), 0))
            second.syncwithvalidationinterfacequeue()
            if tip_height < IN_FORCE_HEIGHT - 1:
                older = second.add_outbound_p2p_connection(P2PInterface(), p2p_idx=p2p_idx, services=P2P_SERVICES)
                # a recent block for which pqai is not active has no witnesses to give
                older.send_and_ping(msg_getwitnesses(int(second.getbestblockhash(), 16), 0, 1))
                assert_equal(older.last_message["witnesses"].entries, ser_compact_size(0))
                assert older.is_connected
                older.peer_disconnect()
            else:
                second.add_outbound_p2p_connection(P2PInterface(), p2p_idx=p2p_idx, services=P2P_SERVICES, wait_for_disconnect=True)

        self.log.info("A second node syncs the chain of the first; a block for which pqai is active comes as a compact block")
        self.connect_nodes(1, 0)
        self.sync_blocks()
        for _ in range(3):
            self.wallet.send_self_transfer(from_node=node)
        self.sync_mempools()
        with second.assert_debug_log(["Successfully reconstructed block"]):
            self.generate(node, 1)

if __name__ == '__main__':
    WitnessBlocksP2PTest().main()
