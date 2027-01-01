#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test fetching the witnesses of a block from peers (protocol 70300).

A block is sent without the witnesses of its transactions. Where pqai is active a node asks peers which
transactions have a witness and for their wtxids (getwtxids), checks these against merkleRootWitnesses of the
stored block, and then takes each entry (getwitnesses) from any peer, checked against its wtxid. The witnesses
here are on inputs that do not spend post-quantum outputs, so a block that has them all is connected and is
invalid for its script: that is how this test sees that they were taken.

Every way a peer can misbehave is played by a scripted peer: silence, a wrong list, a wrong entry, an answer
with less than it was asked for, one with nothing, one that does not decode, one that was not asked for, a
disconnect, and a compact block that is not the block's.
"""

from test_framework.blocksize import FRAC_BITS, block_from_template
from test_framework.messages import (
    CBlockHeader,
    CInv,
    CTransaction,
    CTxOut,
    HeaderAndShortIDs,
    MSG_CMPCT_BLOCK,
    WITNESS_SCALE_FACTOR,
    from_hex,
    msg_block,
    msg_blocktxn,
    msg_cmpctblock,
    msg_getdata,
    msg_getwitnesses,
    msg_getwtxids,
    msg_headers,
    msg_sendcmpct,
    msg_witnesses,
    msg_wtxids,
)
from test_framework.p2p import (
    P2PInterface,
    P2PWitnessServer,
)
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet, MiniWalletMode

IN_FORCE_HEIGHT = 150
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
    f"-vbparams=pqai:0:999999999999:{IN_FORCE_HEIGHT}:10:8:6:5:0",
]
SCRIPT_FAILURE = "mandatory-script-verify-flag-failed (Witness provided for non-witness script)"
# a witness of six items of the largest size, about 97 kB: 41 of them fit in a message
HEAVY = [b"\x11" * 16225] * 6
# one byte more than an item of a witness may have
TOO_LONG = [b"\x11" * 16226]
# seconds after which a peer that did not answer keeps no other from being asked for the same
LATE = 2
# seconds by which peers that are not preferred are asked later where there are preferred ones
INBOUND_DELAY = 1
# seconds until a peer that did not have the witnesses is asked again
RETRY = 10
# seconds until a peer that does not answer is disconnected: the block interval
BLOCK_TIME = 150
MAX_INDEXES = 500


class StallingPeer(P2PWitnessServer):
    """Answers getwitnesses with the witnesses `filler` of the block, whatever it is asked for"""
    def __init__(self, filler):
        super().__init__()
        self.filler = filler

    def answer(self, request):
        if isinstance(request, msg_getwitnesses):
            block = self.blocks[request.block_hash]
            self.send_message(msg_witnesses(request.block_hash, self.filler, b"".join(block.vtx[i].witness_entry() for i in self.filler)))
        else:
            super().answer(request)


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

    def witnessed(self, stack=None):
        """A spend with a witness and an empty scriptSig (the wallet pads short spends with OP_NOP)"""
        tx = self.wallet.create_self_transfer()["tx"]
        tx.vin[0].scriptSig = b""
        tx.wit = [stack or [b"\x01"]]
        tx.rehash()
        return tx

    def block_with(self, txs):
        """A block on the tip with `txs`, which the node gets without their witnesses and keeps waiting, and the
        index of the first of them. The template's own transactions never have a witness."""
        block = block_from_template(self.nodes[0], txs)
        assert_equal(self.nodes[0].submitblock(block.serialize().hex()), "unknown-witnesses")
        assert_equal(self.tip_status(block), ["valid-headers"])
        return block, len(block.vtx) - len(txs)

    def other_witnesses(self, block, indexes):
        """A copy of `block` whose transactions `indexes` have other witnesses"""
        copy = block.__class__(block)
        copy.vtx = [CTransaction(tx) for tx in block.vtx]
        for index in indexes:
            copy.vtx[index].wit = [[b"\x02"]]
        return copy

    def serving(self, block, answers=True, outbound=False, peer=None):
        """A peer that announces `block` and serves its witnesses"""
        peer = peer or P2PWitnessServer(answers)
        if outbound:
            self.nodes[0].add_outbound_p2p_connection(peer, p2p_idx=self.outbound, connection_type="outbound-full-relay")
            self.outbound += 1
        else:
            self.nodes[0].add_p2p_connection(peer)
        if block:
            peer.serve(block)
        return peer

    def pass_time(self, seconds, *peers):
        if seconds > 0:
            self.bump_mocktime(seconds)
        # twice, so that what the node asks one peer after another's turn is seen
        for _ in range(2):
            for peer in peers:
                peer.sync_with_ping()

    def finish(self, block, *peers):
        """The node has the witnesses of `block`: it is connected, and invalid"""
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])
        self.nodes[0].disconnect_p2ps()

    def wait_asked(self, peer, indexes, with_list):
        peer.wait_until(lambda: len(peer.requests) >= 1 + with_list)
        requests = [(type(r), getattr(r, "indexes", None)) for r in peer.requests]
        assert_equal(requests, [(msg_getwtxids, None)] * with_list + [(msg_getwitnesses, indexes)])

    def run_test(self):
        self.outbound = 0
        self.wallet = MiniWallet(self.nodes[0], mode=MiniWalletMode.RAW_OP_TRUE)
        self.generate(self.wallet, IN_FORCE_HEIGHT + 180, sync_fun=self.no_op)
        assert_equal(self.nodes[0].getdeploymentinfo()["deployments"]["pqai"]["active"], True)

        self.test_who_is_asked()
        self.test_silent_peers()
        self.test_one_delay_for_a_silent_peer()
        self.test_wrong_answers()
        self.test_incomplete_answers()
        self.test_filler()
        self.test_large_sets()
        self.test_oversized_block()
        self.test_compact_blocks()
        self.test_two_nodes()

    def test_who_is_asked(self):
        node = self.nodes[0]
        self.log.info("A compact block is made of a block without witnesses, and of no block whose witnesses the node lacks")
        compact = node.add_p2p_connection(P2PInterface())
        compact.send_and_ping(msg_sendcmpct(announce=True, version=1))
        # a peer known to have the tip is sent a new block at once, as a compact block where one is made
        compact.send_and_ping(msg_headers([from_hex(CBlockHeader(), node.getblockheader(node.getbestblockhash(), False))]))
        tip = int(self.generate(node, 1, sync_fun=self.no_op)[0], 16)
        compact.wait_until(lambda: "cmpctblock" in compact.last_message)
        assert_equal(compact.last_message["cmpctblock"].header_and_shortids.header.rehash(), tip)
        compact.send_and_ping(msg_getdata([CInv(MSG_CMPCT_BLOCK, tip)]))
        assert_equal(compact.message_count["cmpctblock"], 2)
        block, index = self.block_with([self.witnessed(), self.witnessed()])
        compact.sync_with_ping()
        assert_equal(compact.message_count["cmpctblock"], 2)

        self.log.info("Neither a peer below 70300 nor one that has not announced the block is asked; the list and the entries are asked for together")
        older = node.add_p2p_connection(OlderPeer())
        older.send_and_ping(msg_headers([CBlockHeader(block)]))
        good = self.serving(None)
        self.pass_time(1, good, older)
        assert_equal(good.requests, [])
        with node.assert_debug_log([SCRIPT_FAILURE]):
            good.serve(block)
            self.wait_until(lambda: self.tip_status(block) == ["invalid"])
        self.wait_asked(good, [index, index + 1], with_list=True)
        assert "getwtxids" not in older.message_count and "getwitnesses" not in older.message_count

        self.log.info("getwtxids and getwitnesses are answered with nothing for a block that the node would not send")
        good.send_and_ping(msg_getwtxids(block.sha256))
        assert_equal((good.last_message["wtxids"].block_hash, good.last_message["wtxids"].indexes), (block.sha256, []))
        good.send_and_ping(msg_getwitnesses(block.sha256, [index]))
        assert_equal((good.last_message["witnesses"].block_hash, good.last_message["witnesses"].indexes), (block.sha256, []))
        node.disconnect_p2ps()

        self.log.info("Witnesses that break a limit of their transaction make the block invalid, and are not asked for again")
        block, _ = self.block_with([self.witnessed(TOO_LONG)])
        peer = self.serving(block)
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])
        self.pass_time(RETRY + 1, peer)
        assert_equal(len(peer.requests), 2)
        node.disconnect_p2ps()

        self.log.info("A list that no peer has is asked for again after a while, and nobody is held to it")
        stuck = block_from_template(node, [], change_cbtx=lambda cbtx: setattr(cbtx, "merkleRootWitnesses", 1))
        assert_equal(node.submitblock(stuck.serialize().hex()), "unknown-witnesses")
        peer = self.serving(stuck)
        for times in (1, 2):
            peer.wait_until(lambda: len(peer.requests) == times)
            # the pause starts when the node reads the answer
            peer.sync_with_ping()
            self.pass_time(RETRY - 1, peer)
            assert_equal(len(peer.requests), times)
            self.pass_time(2, peer)
        assert peer.is_connected
        assert_equal(self.tip_status(stuck), ["valid-headers"])
        node.invalidateblock(stuck.hash)
        node.disconnect_p2ps()

    def test_silent_peers(self):
        node = self.nodes[0]
        self.log.info("A silent peer keeps others from being asked for two seconds; an outbound peer is asked before inbound ones")
        block, index = self.block_with([self.witnessed()])
        silent = self.serving(block, answers=False)
        self.wait_asked(silent, [index], with_list=True)
        others = [self.serving(block, answers=False) for _ in range(5)]
        outbound = self.serving(block, answers=False, outbound=True)
        self.pass_time(LATE - 1, outbound, *others)
        assert_equal([p.requests for p in (outbound, *others)], [[]] * 6)
        self.pass_time(1, outbound, *others)
        self.wait_asked(outbound, [index], with_list=True)
        assert_equal([p.requests for p in others], [[]] * 5)

        self.log.info("Another one follows when that one does not answer either")
        self.pass_time(LATE, *others)
        assert_equal(sorted(len(p.requests) for p in others), [0, 0, 0, 0, 2])

        self.log.info("What a late peer still sends is taken, and none is disconnected")
        for request in silent.requests:
            silent.answer(request)
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])
        assert all(p.is_connected for p in (silent, outbound, *others))
        node.disconnect_p2ps()

        self.log.info("A peer that does not answer in the time of a block is disconnected")
        block, index = self.block_with([self.witnessed()])
        silent = self.serving(block, answers=False)
        self.wait_asked(silent, [index], with_list=True)
        self.pass_time(BLOCK_TIME - 1, silent)
        assert silent.is_connected
        with node.assert_debug_log([f"Timeout downloading the witnesses of block {block.hash}"]):
            self.bump_mocktime(2)
            silent.wait_for_disconnect()
        assert_equal(self.tip_status(block), ["valid-headers"])
        self.serving(block)
        self.finish(block)

        self.log.info("What a peer gave stays when it leaves, and the rest is asked of another peer at once")
        block, index = self.block_with([self.witnessed() for _ in range(3)])
        leaving = self.serving(block, answers=False)
        leaving.wait_until(lambda: len(leaving.requests) == 2)
        leaving.answer(leaving.requests[0])
        leaving.sync_with_ping()
        leaving.peer_disconnect()
        good = self.serving(block)
        # the list is known
        self.wait_asked(good, [index, index + 1, index + 2], with_list=False)
        self.finish(block)

    def test_one_delay_for_a_silent_peer(self):
        self.log.info("A peer that does not answer is not asked for another block, so that it does not delay each block of a sync")
        silent = self.serving(None, answers=False, outbound=True)
        good = self.serving(None, outbound=True)
        for delay in (LATE, 0, 0):
            block, _ = self.block_with([self.witnessed()])
            # it is the first peer known to have each block
            silent.serve(block)
            self.pass_time(0, silent)
            good.serve(block)
            self.pass_time(delay, good)
            self.wait_until(lambda: self.tip_status(block) == ["invalid"])
        assert_equal(len(silent.requests), 2)

        self.log.info("It is kept however late it is, as no block waits for its answer")
        self.pass_time(BLOCK_TIME + 1, silent, good)
        assert silent.is_connected

        self.log.info("It is once it has answered, if with nothing and for a block that is done with")
        first = silent.requests[0].block_hash
        silent.send_message(msg_wtxids(first))
        silent.send_and_ping(msg_witnesses(first))
        block, index = self.block_with([self.witnessed()])
        silent.requests.clear()
        silent.serve(block)
        self.wait_asked(silent, [index], with_list=True)
        for request in silent.requests:
            silent.answer(request)
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])

        self.log.info("A peer that is late for a block that another one completed is disconnected once a block waits for witnesses")
        block, index = self.block_with([self.witnessed()])
        silent.requests.clear()
        silent.serve(block)
        self.wait_asked(silent, [index], with_list=True)
        good.serve(block)
        self.pass_time(LATE, good)
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])
        self.pass_time(BLOCK_TIME, silent, good)
        assert silent.is_connected
        with self.nodes[0].assert_debug_log([f"Timeout downloading the witnesses of block {block.hash}"]):
            block, _ = self.block_with([self.witnessed()])
            silent.wait_for_disconnect()
        good.serve(block)
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])

        self.log.info("An inbound peer is asked a little later where the node has outbound ones")
        block, index = self.block_with([self.witnessed()])
        inbound = self.serving(block, answers=False)
        self.pass_time(0, inbound)
        assert_equal(inbound.requests, [])
        self.pass_time(INBOUND_DELAY, inbound)
        self.wait_asked(inbound, [index], with_list=True)
        for request in inbound.requests:
            inbound.answer(request)
        self.finish(block)

    def test_wrong_answers(self):
        node = self.nodes[0]
        self.log.info("A list that is not the block's is held against its sender, and another peer is asked at once")
        block, index = self.block_with([self.witnessed() for _ in range(3)])
        wtxids = [tx.wtxid_bytes() for tx in block.vtx]
        for indexes, given in (
            # another wtxid; one too few; one that is none of the block's; one that never has a witness; an index the block does not have
            ([index, index + 1, index + 2], [wtxids[index], wtxids[index + 1], bytes(32)]),
            ([index, index + 1], wtxids[index:index + 2]),
            ([index - 1, index, index + 1, index + 2], [bytes(32)] + wtxids[index:]),
            ([0, index, index + 1, index + 2], [bytes(32)] + [wtxids[index + 1]] + wtxids[index + 1:]),
            ([index, index + 1, index + 2, index + 3], wtxids[index:] + [wtxids[-1]]),
        ):
            wrong = self.serving(block, answers=False)
            wrong.wait_until(lambda: len(wrong.requests) == 2)
            with node.assert_debug_log(["wtxids that are not those of the block"]):
                wrong.send_message(msg_wtxids(block.sha256, indexes, given))
                wrong.wait_for_disconnect()
        good = self.serving(block)
        self.wait_asked(good, [index, index + 1, index + 2], with_list=True)
        self.finish(block)

        self.log.info("An entry that is not the block's is held against its sender; the entries before it stay, whoever gave them")
        block, index = self.block_with([self.witnessed() for _ in range(3)])
        peer = self.serving(block, answers=False)
        peer.wait_until(lambda: len(peer.requests) == 2)
        peer.answer(peer.requests[0])
        peer.blocks[block.sha256] = self.other_witnesses(block, [index + 1])
        with node.assert_debug_log(["witnesses that are not those of the block"]):
            peer.answer(peer.requests[1])
            peer.wait_for_disconnect()
        # an entry of two witnesses for a transaction of one input
        peer = self.serving(block, answers=False)
        self.wait_asked(peer, [index + 1, index + 2], with_list=False)
        misfit = CTransaction(block.vtx[index + 1])
        misfit.vin = misfit.vin * 2
        with node.assert_debug_log(["witnesses that are not those of the block"]):
            peer.send_message(msg_witnesses(block.sha256, [index + 1], misfit.witness_entry()))
            peer.wait_for_disconnect()
        # an index that the block does not have
        peer = self.serving(block, answers=False)
        peer.wait_until(lambda: len(peer.requests) == 1)
        with node.assert_debug_log(["witnesses that are not those of the block"]):
            peer.send_message(msg_witnesses(block.sha256, [len(block.vtx)], block.vtx[-1].witness_entry()))
            peer.wait_for_disconnect()
        assert_equal(self.tip_status(block), ["valid-headers"])
        good = self.serving(block)
        self.wait_asked(good, [index + 1, index + 2], with_list=False)
        self.finish(block)

        self.log.info("Answers that were not asked for are ignored, wrong or not")
        block, index = self.block_with([self.witnessed()])
        asked = self.serving(block, answers=False)
        asked.wait_until(lambda: len(asked.requests) == 2)
        other = self.serving(None)
        other.send_message(msg_wtxids(block.sha256, [index], [bytes(32)]))
        other.send_message(msg_witnesses(block.sha256, [index], b"\x01"))
        other.send_and_ping(msg_witnesses(1, [0], b""))
        assert other.is_connected
        assert_equal(self.tip_status(block), ["valid-headers"])
        for request in asked.requests:
            asked.answer(request)
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])
        # nor is an answer held against a peer after the block has its witnesses
        asked.send_and_ping(msg_witnesses(block.sha256, [index], self.other_witnesses(block, [index]).vtx[index].witness_entry()))
        assert asked.is_connected
        node.disconnect_p2ps()

    def test_incomplete_answers(self):
        node = self.nodes[0]
        self.log.info("What a peer leaves out is asked of another at once, and of a peer that gave nothing again only after a while")
        block, index = self.block_with([self.witnessed() for _ in range(4)])
        last = block.vtx[index + 3].witness_entry()
        nothing = self.serving(block, answers=False)
        nothing.wait_until(lambda: len(nothing.requests) == 2)
        nothing.send_message(msg_wtxids(block.sha256))
        nothing.send_and_ping(msg_witnesses(block.sha256))

        dripping = self.serving(block, answers=False)
        self.wait_asked(dripping, [index, index + 1, index + 2, index + 3], with_list=True)
        undecodable = self.serving(block, answers=False)
        dripping.answer(dripping.requests[0])
        dripping.sync_with_ping()
        self.pass_time(0, undecodable)
        assert_equal(undecodable.requests, [])
        dripping.send_and_ping(msg_witnesses(block.sha256, [index + 1], block.vtx[index + 1].witness_entry()))
        self.wait_asked(undecodable, [index, index + 2, index + 3], with_list=False)
        assert_equal(len(dripping.requests), 2)
        with node.assert_debug_log(["ProcessMessages(witnesses"]):
            undecodable.send_and_ping(msg_witnesses(block.sha256, [index, index + 3], block.vtx[index].witness_entry() + last[:-1]))

        self.log.info("A peer that gave something is asked again at once where no other is left")
        dripping.wait_until(lambda: len(dripping.requests) == 3)
        assert_equal(dripping.requests[2].indexes, [index + 2, index + 3])
        dripping.send_and_ping(msg_witnesses(block.sha256))

        peers = (nothing, dripping, undecodable)
        self.pass_time(RETRY - 1, *peers)
        assert_equal([len(p.requests) for p in peers], [2, 3, 1])
        assert all(p.is_connected for p in peers)
        self.pass_time(2, *peers)
        assert_equal(sum(len(p.requests) for p in peers), 7)
        asked = next(p for p, before in zip(peers, (2, 3, 1)) if len(p.requests) > before)
        assert_equal(asked.requests[-1].indexes, [index + 2, index + 3])
        asked.answer(asked.requests[-1])
        self.finish(block)

    def test_filler(self):
        self.log.info("A peer that answers again and again with large witnesses that the node has does not keep others from being asked")
        block, index = self.block_with([self.witnessed(HEAVY) for _ in range(30)] + [self.witnessed()])
        stalling = self.serving(block, peer=StallingPeer(list(range(index, index + 30))))
        # the first answer gave what the later ones repeat
        stalling.wait_until(lambda: len(stalling.asked()) >= 2)
        assert_equal(stalling.asked()[1], [index + 30])
        honest = self.serving(block)
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])
        assert_equal(honest.asked(), [[index + 30]])
        self.nodes[0].disconnect_p2ps()

    def test_large_sets(self):
        node = self.nodes[0]
        self.log.info("A message with more than 4,000,000 bytes of entries does not decode, and more than fits comes with the next answer")
        block, index = self.block_with([self.witnessed(HEAVY) for _ in range(90)])
        indexes = list(range(index, index + 90))
        over = self.serving(block, answers=False)
        over.wait_until(lambda: len(over.requests) == 2)
        over.answer(over.requests[0])
        with node.assert_debug_log(["Witness size limit exceeded"]):
            over.send_and_ping(msg_witnesses(block.sha256, indexes[:42], b"".join(block.vtx[i].witness_entry() for i in indexes[:42])))
        # the 41 entries that are within the limit stay
        good = self.serving(block, answers=False)
        self.wait_asked(good, indexes[41:], with_list=False)
        good.answer(good.requests[0])
        good.wait_until(lambda: len(good.requests) == 2)
        assert_equal(good.requests[1].indexes, indexes[82:])
        good.answer(good.requests[1])
        self.finish(block)

        self.log.info("Two peers are asked at once for different entries, and no more is scheduled until some arrive")
        fan_out = self.wallet.create_self_transfer_multi(num_outputs=1700)["hex"]
        self.generateblock(node, "raw(51)", [fan_out], sync_fun=self.no_op)
        self.wallet.scan_tx(node.decoderawtransaction(fan_out))
        block, index = self.block_with([self.witnessed() for _ in range(1600)])
        indexes = list(range(index, index + 1600))
        first = self.serving(block, answers=False)
        self.wait_asked(first, indexes[:MAX_INDEXES], with_list=True)
        second = self.serving(block, answers=False)
        assert_equal(second.requests, [])
        first.answer(first.requests[0])
        first.sync_with_ping()
        self.wait_asked(second, indexes[MAX_INDEXES:2 * MAX_INDEXES], with_list=False)
        inbound = [self.serving(block, answers=False) for _ in range(8)]
        outbound = self.serving(block, answers=False, outbound=True)
        self.pass_time(LATE - 1, outbound, *inbound)
        assert_equal([p.requests for p in (outbound, *inbound)], [[]] * 9)

        self.log.info("What late peers were asked for goes to an outbound peer first, and the rest of it is shared among the inbound ones")
        self.pass_time(1, outbound, *inbound)
        self.wait_asked(outbound, indexes[:MAX_INDEXES], with_list=False)
        self.wait_until(lambda: sorted(i for p in inbound for r in p.requests for i in r.indexes) == indexes[MAX_INDEXES:2 * MAX_INDEXES])
        assert all(len(p.requests) <= 1 for p in inbound)

        self.log.info("As entries arrive, the following ones are asked for")
        outbound.answer(outbound.requests[0])
        outbound.wait_until(lambda: len(outbound.requests) == 2)
        assert_equal(outbound.requests[1].indexes, indexes[2 * MAX_INDEXES:3 * MAX_INDEXES])
        for peer in inbound:
            for request in list(peer.requests):
                peer.answer(request)
            peer.sync_with_ping()

        self.log.info("A late peer whose entries another one has given meanwhile is asked for others")
        for peer in (second, *inbound):
            peer.peer_disconnect()
            peer.wait_for_disconnect()
        first.answer(first.requests[1])
        self.pass_time(0, first)
        self.pass_time(INBOUND_DELAY, first)
        first.wait_until(lambda: len(first.requests) == 3)
        assert_equal(first.requests[2].indexes, indexes[3 * MAX_INDEXES:])
        outbound.answer(outbound.requests[1])
        first.answer(first.requests[2])
        self.finish(block)

    def test_oversized_block(self):
        node = self.nodes[0]
        self.log.info("A block is invalid as soon as the witnesses received make it larger than its limit, and the rest is not asked for")
        txs = [self.witnessed(HEAVY) for _ in range(16)]
        # the block names a size state with a limit that eight of its witnesses exceed and seven do not
        witness_size = len(txs[0].serialize_with_witness()) - len(txs[0].serialize())
        limit = len(block_from_template(node, txs).serialize()) + (7 * witness_size + witness_size // 2) // WITNESS_SCALE_FACTOR

        def name_limit(cbtx):
            cbtx.blockSizeControl = limit << FRAC_BITS
            cbtx.blockSizeBuffer = 0

        # what follows the eighth witness in the message, and whether the peer is disconnected for it
        for ending, penalised in [("nothing", False), ("an entry that is cut off", False), ("a wrong witness", True)]:
            self.log.info(f"The witness that exceeds the limit is followed by {ending}")
            block = block_from_template(node, txs, change_cbtx=name_limit)
            indexes = list(range(len(block.vtx) - len(txs), len(block.vtx)))
            entries = [block.vtx[i].witness_entry() for i in indexes]
            sender = node.add_p2p_connection(P2PInterface())
            sender.send_and_ping(msg_block(block))
            assert_equal(self.tip_status(block), ["valid-headers"])
            peer = self.serving(block, answers=False)
            self.wait_asked(peer, indexes, with_list=True)
            peer.answer(peer.requests[0])
            peer.send_message(msg_witnesses(block.sha256, indexes[:7], b"".join(entries[:7])))
            peer.wait_until(lambda: len(peer.requests) == 3)
            assert_equal(peer.requests[2].indexes, indexes[7:])
            assert_equal(self.tip_status(block), ["valid-headers"])
            # next in line for what the first peer was asked for
            other = self.serving(block, answers=False)
            self.pass_time(0, other)
            last = {
                "nothing": msg_witnesses(block.sha256, indexes[7:8], entries[7]),
                "an entry that is cut off": msg_witnesses(block.sha256, indexes[7:9], entries[7] + entries[8][:-1]),
                "a wrong witness": msg_witnesses(block.sha256, indexes[7:9], entries[7] + self.other_witnesses(block, indexes[8:9]).vtx[indexes[8]].witness_entry()),
            }[ending]
            with node.assert_debug_log([f"Block {block.hash} is given up", "bad-blk-length"]):
                peer.send_message(last)
                # the block is held against the peer that sent it
                sender.wait_for_disconnect()
            assert_equal(self.tip_status(block), ["invalid"])

            # Nobody is asked for it again, the peer is penalised only for a wrong witness, and the next block is connected
            if penalised:
                peer.wait_for_disconnect()
            self.pass_time(RETRY + 1, *([other] if penalised else [peer, other]))
            assert_equal((len(peer.requests), other.requests), (3, []))
            assert_equal(peer.is_connected, not penalised)
            tip = self.generate(node, 1, sync_fun=self.no_op)[0]
            assert_equal(node.getbestblockhash(), tip)
            node.disconnect_p2ps()

    def compact_of(self, block):
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(block)
        return compact

    def missing_txs(self, peer, block):
        """Answer the getblocktxn of the node for `block`"""
        response = msg_blocktxn()
        response.block_transactions.blockhash = block.sha256
        response.block_transactions.transactions = [block.vtx[i] for i in peer.last_message["getblocktxn"].block_txn_request.to_absolute()]
        return response

    def wait_getblocktxn(self, peer, block):
        peer.wait_until(lambda: "getblocktxn" in peer.last_message and peer.last_message["getblocktxn"].block_txn_request.blockhash == block.sha256 and len(peer.requests) == 2)

    def test_compact_blocks(self):
        node = self.nodes[0]
        self.log.info("With the transactions that a compact block lacks, their witnesses are asked for, in one round trip")
        # without the wallet's padding, which is not push-only, and long enough for the mempool
        in_mempool = self.wallet.create_self_transfer()["tx"]
        in_mempool.vin[0].scriptSig = b""
        in_mempool.vout.append(CTxOut(0, CScript([OP_RETURN, bytes(20)])))
        in_mempool.rehash()
        block = block_from_template(node, [in_mempool, self.witnessed()])
        node.sendrawtransaction(in_mempool.serialize().hex())
        peer = self.serving(None, answers=False)
        peer.blocks[block.sha256] = block
        peer.send_message(msg_cmpctblock(self.compact_of(block).to_p2p()))
        self.wait_getblocktxn(peer, block)
        # the quorum commitments of the block, which no mempool has, are lacking too
        missing = [i for i, tx in enumerate(block.vtx) if i > 0 and tx.sha256 != in_mempool.sha256]
        assert_equal(peer.last_message["getblocktxn"].block_txn_request.to_absolute(), missing)
        self.wait_asked(peer, missing, with_list=True)
        peer.send_message(self.missing_txs(peer, block))
        for request in list(peer.requests):
            peer.answer(request)
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])
        assert_equal(len(peer.requests), 2)
        node.disconnect_p2ps()

        self.log.info("Answers that come before the block are not judged; the peer is asked again once the block is stored")
        self.generate(node, 1, sync_fun=self.no_op)
        block = block_from_template(node, [self.witnessed()])
        peer = self.serving(None, answers=False)
        peer.blocks[block.sha256] = block
        peer.send_message(msg_cmpctblock(self.compact_of(block).to_p2p()))
        self.wait_getblocktxn(peer, block)
        peer.send_message(msg_wtxids(block.sha256, [0], [bytes(32)]))
        peer.send_message(msg_witnesses(block.sha256, [0], b"\x00"))
        peer.answers = True
        peer.send_and_ping(self.missing_txs(peer, block))
        self.finish(block)

        self.log.info("A silent first peer with several connections does not hold the block of an honest one back for long")
        block = block_from_template(node, [self.witnessed()])
        attackers = [self.serving(None, answers=False) for _ in range(6)]
        for attacker in attackers:
            attacker.send_message(msg_cmpctblock(self.compact_of(block).to_p2p()))
            attacker.sync_with_ping()
        assert_equal(node.submitblock(block.serialize().hex()), "unknown-witnesses")
        honest = self.serving(block, outbound=True)
        self.pass_time(LATE - 1, honest)
        assert_equal(honest.requests, [])
        self.pass_time(1, honest)
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])
        node.disconnect_p2ps()

        self.log.info("Nobody is held to a compact block whose coinbase is not the block's")
        block = block_from_template(node, [self.witnessed()])
        false_block = block_from_template(node, [self.witnessed()], change_cbtx=lambda cbtx: setattr(cbtx, "merkleRootWitnesses", 1))
        forged = self.compact_of(false_block)
        forged.header = CBlockHeader(block)
        # and one transaction more than the block has
        forged.shortids.append(1)
        forger = self.serving(None, answers=False)
        forger.send_message(msg_cmpctblock(forged.to_p2p()))
        forger.wait_until(lambda: len(forger.requests) == 2)
        # the honest list is right for the block, and wrong for the false coinbase
        honest = self.serving(None, answers=False)
        honest.blocks[block.sha256] = block
        forger.blocks[block.sha256] = block
        for request in forger.requests:
            forger.answer(request)
        forger.sync_with_ping()
        assert forger.is_connected
        assert_equal(node.submitblock(block.serialize().hex()), "unknown-witnesses")
        honest.answers = True
        honest.serve(block)
        # the forger announced the block and may have been asked again
        self.pass_time(LATE, honest)
        self.wait_until(lambda: self.tip_status(block) == ["invalid"])
        assert honest.is_connected and forger.is_connected
        node.disconnect_p2ps()

    def test_two_nodes(self):
        node, second = self.nodes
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
