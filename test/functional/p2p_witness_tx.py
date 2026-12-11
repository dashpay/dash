#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test how a node takes copies of a transaction with a witness from its peers (deployment pqai2).

An input that has a witness commits to it with a scriptSig of OP_RETURN and a hash, which fails
every script: until an output type is spent through a witness, no transaction with a witness is
valid, and none enters the mempool. So this test cannot show a node sending such a transaction.
It shows what a node does with the copies it is sent:

- before witnesses are active a transaction with one is refused without a penalty;
- once they are, a transaction is asked for with MSG_WITNESS_FLAG of a peer that sends witnesses
  and without it of one that does not, and a notfound for what was asked with the flag is
  understood;
- a copy without the witness is not held against the txid: a peer that sends witnesses is asked
  for the transaction whole, once, and a peer that does not is not penalised;
- a copy with another witness is not held against the txid either, and its sender is dropped;
- a message with more witness bytes than the weight of a transaction may be is not decoded;
- a transaction that is given over RPC is read with its witnesses and judged the same way;
- the transaction itself keeps the rules about witnesses and fails for its script.
"""

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import (
    CInv,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    CTxWitness,
    HeaderAndShortIDs,
    MSG_DSTX,
    MSG_TX,
    MSG_WITNESS_FLAG,
    msg_cmpctblock,
    msg_generic,
    msg_getdata,
    msg_inv,
    msg_notfound,
    msg_tx,
)
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.script import CScript, OP_TRUE, witness_commitment_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

# Witnesses are active from this height, by miners' signals
ACTIVATION_HEIGHT = 110
STACK = [b"\x11" * 300, bytes([0x21, 0x01]) + b"\x33" * 48 + b"\xac", b"\xd1"]
SCRIPT_FAILURE = "mandatory-script-verify-flag-failed (OP_RETURN was encountered)"
MAX_TX_WEIGHT = 400000


class TxPeer(P2PInterface):
    """A peer that remembers what it was asked for, and how."""

    def __init__(self, version=None):
        super().__init__()
        self.version = version
        self.requested = []

    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        if self.version is not None:
            self.on_connection_send_msg.nVersion = self.version

    def on_getdata(self, message):
        self.requested += [(inv.type, inv.hash) for inv in message.inv]


class WitnessTxTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        # (the outputs of this test are not standard ones)
        self.extra_args = [[f"-vbparams=pqai2:0:999999999999:{ACTIVATION_HEIGHT}:1:1:1:5:0", "-acceptnonstdtxn=1"]]

    def spend(self, utxo):
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]), scriptSig=witness_commitment_script(STACK)))
        tx.vout.append(CTxOut(int(utxo["value"] * 100000000) - 10000, CScript([OP_TRUE])))
        tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = STACK
        tx.calc_sha256()
        return tx

    def without_witness(self, tx):
        copy = CTransaction(tx)
        copy.wit = CTxWitness()
        return copy

    def with_another_witness(self, tx):
        copy = CTransaction(tx)
        copy.wit.vtxinwit[0].scriptWitness.stack = STACK[:2] + [b"\xd0"]
        return copy

    def requests(self, peer, txid):
        """How the peer was asked for the transaction, once the node has had time to ask."""
        self.bump_mocktime(5)
        peer.sync_with_ping()
        peer.sync_with_ping()
        return [inv_type for inv_type, inv_hash in peer.requested if inv_hash == txid]

    def next_asked(self, peers, txid):
        """The one of these peers that is asked next, long before a request to another would expire (60 s)."""
        self.bump_mocktime(5)
        for peer in peers:
            peer.sync_with_ping()
            peer.sync_with_ping()
        asked = [peer for peer in peers if any(inv_hash == txid for _, inv_hash in peer.requested)]
        assert_equal(len(asked), 1)
        return asked[0]

    def was_announced(self, peer, txid):
        self.bump_mocktime(5)
        peer.sync_with_ping()
        return any(inv.hash == txid for inv in peer.last_message.get("inv", msg_inv()).inv)

    def judged(self, node, tx):
        """The node takes the transaction for what it is and refuses it for its script, dropping the peer."""
        peer = node.add_p2p_connection(TxPeer())
        with node.assert_debug_log([f"{tx.hash} from peer={node.getpeerinfo()[-1]['id']} was not accepted: {SCRIPT_FAILURE}"]):
            peer.send_message(msg_tx(tx))
            peer.wait_for_disconnect()

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, ACTIVATION_HEIGHT - 2)
        txs = [self.spend(wallet.get_utxo()) for _ in range(8)]

        self.log.info("Before witnesses are active a transaction with one is refused without a penalty")
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["active"], False)
        peer = node.add_p2p_connection(TxPeer())
        with node.assert_debug_log([f"{txs[0].hash} from peer=0 came with a witness before witnesses are active"]):
            peer.send_and_ping(msg_tx(txs[0]))
        assert peer.is_connected
        # nor one without the witness it commits to, which was a transaction that fails its script
        with node.assert_debug_log([f"{txs[0].hash} from peer=0 came without a witness that it commits to"]):
            peer.send_and_ping(msg_tx(self.without_witness(txs[0])))
        assert peer.is_connected
        # (a copy with another witness is no transaction's at any time)
        bad = node.add_p2p_connection(TxPeer())
        with node.assert_debug_log(["transaction with a witness that is not its own"]):
            bad.send_message(msg_tx(self.with_another_witness(txs[5])))
            bad.wait_for_disconnect()
        # and a transaction is asked for as before
        peer.send_and_ping(msg_inv([CInv(MSG_TX, txs[1].sha256)]))
        self.wait_until(lambda: self.requests(peer, txs[1].sha256) == [MSG_TX])
        peer.send_and_ping(msg_notfound([CInv(MSG_TX, txs[1].sha256)]))

        # A transaction that is asked for now is asked for without the flag
        early = node.add_p2p_connection(TxPeer())
        early.send_and_ping(msg_inv([CInv(MSG_TX, txs[7].sha256)]))
        self.wait_until(lambda: self.requests(early, txs[7].sha256) == [MSG_TX])
        # (the peer has many more requests open, which are asked for after it)
        others = range(1, 601)
        early.send_and_ping(msg_inv([CInv(MSG_TX, txid) for txid in others]))
        self.wait_until(lambda: self.requests(early, others[-1]) == [MSG_TX])
        # (another peer announces it as well, and is not asked while that request is open)
        other = node.add_p2p_connection(TxPeer())
        other.send_and_ping(msg_inv([CInv(MSG_TX, txs[7].sha256)]))

        self.generate(wallet, 1)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 1)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["active"], True)

        self.log.info("A peer that was asked before witnesses were active and answers after is asked again, with the flag")
        early.send_and_ping(msg_tx(self.without_witness(txs[7])))
        self.wait_until(lambda: self.requests(early, txs[7].sha256) == [MSG_TX, MSG_TX | MSG_WITNESS_FLAG])
        assert_equal(self.requests(other, txs[7].sha256), [])
        # once: a copy without the witness is its answer to that, and the next peer is asked
        early.send_and_ping(msg_tx(self.without_witness(txs[7])))
        self.wait_until(lambda: self.requests(other, txs[7].sha256) == [MSG_TX | MSG_WITNESS_FLAG])
        assert_equal(self.requests(early, txs[7].sha256), [MSG_TX, MSG_TX | MSG_WITNESS_FLAG])
        other.send_and_ping(msg_notfound([CInv(MSG_TX | MSG_WITNESS_FLAG, txs[7].sha256)]))
        assert early.is_connected

        self.log.info("For the block after the tip they are: a peer that sends witnesses is asked for a transaction with them")
        old = node.add_p2p_connection(TxPeer(70242))
        announcers = [node.add_p2p_connection(TxPeer()), node.add_p2p_connection(TxPeer()), old]
        for announcer in announcers:
            announcer.send_and_ping(msg_inv([CInv(MSG_TX, txs[1].sha256)]))
        # and a peer from before witnesses without. A notfound for what was asked with the flag is
        # an answer: the next peer is asked without waiting for the request to expire
        while announcers:
            asked = self.next_asked(announcers, txs[1].sha256)
            inv_type = MSG_TX if asked is old else MSG_TX | MSG_WITNESS_FLAG
            assert_equal([asked_type for asked_type, inv_hash in asked.requested if inv_hash == txs[1].sha256], [inv_type])
            asked.send_and_ping(msg_notfound([CInv(inv_type, txs[1].sha256)]))
            announcers.remove(asked)

        self.log.info("A copy without the witness is not the transaction: the peer is asked for it whole, once")
        with node.assert_debug_log([f"{txs[2].hash} from peer={node.getpeerinfo()[0]['id']} came without a witness that it commits to"]):
            peer.send_and_ping(msg_tx(self.without_witness(txs[2])))
        self.wait_until(lambda: self.requests(peer, txs[2].sha256) == [MSG_TX | MSG_WITNESS_FLAG])
        peer.send_and_ping(msg_tx(self.without_witness(txs[2])))
        assert_equal(self.requests(peer, txs[2].sha256), [MSG_TX | MSG_WITNESS_FLAG])
        assert peer.is_connected
        # Such a copy is the answer to the request: another peer that has the transaction is asked
        # without waiting for the request to expire
        announcers = [peer, node.add_p2p_connection(TxPeer())]
        for announcer in announcers:
            announcer.send_and_ping(msg_inv([CInv(MSG_TX, txs[6].sha256)]))
        asked = self.next_asked(announcers, txs[6].sha256)
        asked.send_and_ping(msg_tx(self.without_witness(txs[6])))
        announcers.remove(asked)
        self.next_asked(announcers, txs[6].sha256)
        assert_equal(self.requests(asked, txs[6].sha256), [MSG_TX | MSG_WITNESS_FLAG])
        # A peer from before witnesses has no other copy to send: it is not asked, and not penalised
        old.send_and_ping(msg_tx(self.without_witness(txs[2])))
        assert_equal(self.requests(old, txs[2].sha256), [])
        assert old.is_connected
        # Nothing was remembered under the txid
        self.judged(node, txs[2])

        self.log.info("A copy with another witness is no transaction's: its sender is dropped")
        bad = node.add_p2p_connection(TxPeer())
        with node.assert_debug_log(["transaction with a witness that is not its own"]):
            bad.send_message(msg_tx(self.with_another_witness(txs[3])))
            bad.wait_for_disconnect()
        self.judged(node, txs[3])

        self.log.info("A message with more witness bytes than the weight of a transaction may be is not decoded")

        def with_witness_of(size):
            copy = CTransaction(txs[3])
            # One item: the count, the five bytes of its length, its bytes
            copy.wit.vtxinwit[0].scriptWitness.stack = [bytes(size - 6)]
            assert_equal(len(copy.wit.serialize()), size)
            return copy

        with node.assert_debug_log(["Witness size limit exceeded"]):
            peer.send_and_ping(msg_tx(with_witness_of(MAX_TX_WEIGHT + 1)))
        # (for what it declares: neither the bytes of the item nor the lock time need be there)
        declared = msg_tx(with_witness_of(MAX_TX_WEIGHT + 1)).serialize()[:-(MAX_TX_WEIGHT + 1 - 6 + 4)]
        with node.assert_debug_log(["Witness size limit exceeded"], unexpected_msgs=["end of data"]):
            peer.send_and_ping(msg_generic(b"tx", declared))
        # One byte less and it is read, and is no transaction's
        bad = node.add_p2p_connection(TxPeer())
        with node.assert_debug_log(["transaction with a witness that is not its own"], unexpected_msgs=["Witness size limit exceeded"]):
            bad.send_message(msg_tx(with_witness_of(MAX_TX_WEIGHT)))
            bad.wait_for_disconnect()

        self.log.info("A transaction that is given over RPC is read with its witnesses, and judged as one from a peer")
        whole, stripped = txs[3].serialize_with_witness(), txs[3].serialize_without_witness()
        weight = 3 * len(stripped) + len(whole)
        decoded = node.decoderawtransaction(whole.hex())
        assert_equal(decoded["txid"], txs[3].hash)
        assert_equal([decoded["size"], decoded["vsize"], decoded["weight"]], [len(whole), (weight + 3) // 4, weight])
        assert_equal(decoded["vin"][0]["txinwitness"], [item.hex() for item in STACK])
        assert "witness_missing" not in decoded["vin"][0]
        # A copy without the witness is shown as one
        decoded = node.decoderawtransaction(stripped.hex())
        assert_equal(decoded["txid"], txs[3].hash)
        assert_equal([decoded["size"], decoded["vsize"], decoded["weight"]], [len(stripped), len(stripped), 4 * len(stripped)])
        assert_equal(decoded["vin"][0]["witness_missing"], True)
        assert "txinwitness" not in decoded["vin"][0]
        for tx_hex, reason in ((whole.hex(), SCRIPT_FAILURE), (stripped.hex(), "bad-witness-missing")):
            assert_equal(node.testmempoolaccept([tx_hex])[0]["reject-reason"], reason)
            assert_raises_rpc_error(-26, reason, node.sendrawtransaction, tx_hex)
        # No more witness bytes are read than the weight of a transaction may be
        over = with_witness_of(MAX_TX_WEIGHT + 1).serialize_with_witness().hex()
        for call, argument in ((node.decoderawtransaction, over), (node.sendrawtransaction, over), (node.testmempoolaccept, [over])):
            assert_raises_rpc_error(-22, "TX decode failed", call, argument)
        assert_equal(node.decoderawtransaction(with_witness_of(MAX_TX_WEIGHT).serialize_with_witness().hex())["txid"], txs[3].hash)

        self.log.info("The parent of an orphan is asked for with the flag")
        orphan = CTransaction()
        orphan.vin.append(CTxIn(COutPoint(txs[4].sha256, 0)))
        orphan.vout.append(CTxOut(1000, CScript([OP_TRUE] * 40)))
        orphan.calc_sha256()
        peer.send_and_ping(msg_tx(orphan))
        self.wait_until(lambda: self.requests(peer, txs[4].sha256) == [MSG_DSTX | MSG_WITNESS_FLAG])

        self.log.info("An orphan with a witness is kept for compact blocks if it takes less than 100,000 bytes of memory")
        # An item of one byte is two bytes of a witness and a vector in memory: 1,000 of them take
        # about 56,000 bytes there where a pointer takes 8 bytes, and 28,000 where it takes 4. Four
        # inputs with two items of 11,750 bytes each take about 95,000 bytes in both. The payload of
        # a special transaction counts too.
        small, large = [b"\x01"] * 1000, [bytes(11750)] * 2
        cases = (([small], 0, True), ([small] * 4, 0, False), ([large] * 4, 0, True), ([large] * 4, 10000, False))
        for case, (stacks, payload, kept) in enumerate(cases):
            orphan = CTransaction()
            for n, stack in enumerate(stacks):
                orphan.vin.append(CTxIn(COutPoint(txs[5].sha256, 1 + n), scriptSig=witness_commitment_script(stack)))
                orphan.wit.vtxinwit.append(CTxInWitness())
                orphan.wit.vtxinwit[n].scriptWitness.stack = stack
            orphan.vout.append(CTxOut(1000 + case, CScript([OP_TRUE] * 40)))
            if payload:
                orphan.nVersion = 3
                orphan.nType = 8
                orphan.vExtraPayload = bytes(payload)
            orphan.calc_sha256()
            with node.assert_debug_log([f"stored orphan tx {orphan.hash}"]):
                peer.send_and_ping(msg_tx(orphan))
            block = create_block(int(node.getbestblockhash(), 16), create_coinbase(node.getblockcount() + 1), self.mocktime, txlist=[orphan])
            block.solve()
            compact = HeaderAndShortIDs()
            compact.initialize_from_block(block)
            announcer = node.add_p2p_connection(TxPeer())
            announcer.send_and_ping(msg_cmpctblock(compact.to_p2p()))
            # The node asks for the transaction of the block unless it has it, and then tries the
            # block at once: its transaction spends nothing that exists
            assert_equal("getblocktxn" in announcer.last_message, not kept)
            assert_equal([tip["status"] for tip in node.getchaintips() if tip["hash"] == block.hash], ["invalid" if kept else "headers-only"])

        self.log.info("A transaction with a witness that was refused is kept for them on the same terms")
        for case, (stacks, payload, kept) in enumerate(cases[2:]):
            refused = CTransaction()
            for n, stack in enumerate(stacks):
                utxo = wallet.get_utxo()
                refused.vin.append(CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]), scriptSig=witness_commitment_script(stack)))
                refused.wit.vtxinwit.append(CTxInWitness())
                refused.wit.vtxinwit[n].scriptWitness.stack = stack
            refused.vout.append(CTxOut(2000 + case, CScript([OP_TRUE] * 40)))
            if payload:
                refused.nVersion = 3
                refused.nType = 8
                refused.vExtraPayload = bytes(payload)
            refused.calc_sha256()
            sender = node.add_p2p_connection(TxPeer())
            with node.assert_debug_log([f"{refused.hash} from peer={node.getpeerinfo()[-1]['id']} was not accepted"]):
                sender.send_message(msg_tx(refused))
            block = create_block(int(node.getbestblockhash(), 16), create_coinbase(node.getblockcount() + 1), self.mocktime, txlist=[refused])
            block.solve()
            compact = HeaderAndShortIDs()
            compact.initialize_from_block(block)
            announcer = node.add_p2p_connection(TxPeer())
            announcer.send_and_ping(msg_cmpctblock(compact.to_p2p()))
            assert_equal("getblocktxn" in announcer.last_message, not kept)
            assert_equal([tip["status"] for tip in node.getchaintips() if tip["hash"] == block.hash], ["invalid" if kept else "headers-only"])

        self.log.info("An orphan with a witness that is early once its parent comes is dropped, and nothing is remembered under its txid")
        parent = wallet.create_self_transfer()
        orphan = self.spend(parent["new_utxo"])
        peer.send_and_ping(msg_tx(orphan))
        tip = node.getbestblockhash()
        node.invalidateblock(tip)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai2"]["active"], False)
        with node.assert_debug_log([f"invalid orphan tx {orphan.hash}", "bad-witness-premature"]):
            peer.send_and_ping(msg_tx(parent["tx"]))
            peer.sync_with_ping()
        assert_equal(node.getrawmempool(), [parent["txid"]])
        # A peer that announces it is asked for it
        announcer = node.add_p2p_connection(TxPeer())
        announcer.send_and_ping(msg_inv([CInv(MSG_TX, orphan.sha256)]))
        self.wait_until(lambda: self.requests(announcer, orphan.sha256) == [MSG_TX])
        node.reconsiderblock(tip)
        assert_equal(node.getbestblockhash(), tip)
        self.generate(wallet, 1)

        self.log.info("A request with the flag is answered to a peer that sends witnesses, and is ignored from another")
        assert_equal(node.getrawmempool(), [])
        plain = wallet.send_self_transfer(from_node=node)
        txid = int(plain["txid"], 16)
        for asking in (peer, old):
            self.wait_until(lambda: self.was_announced(asking, txid))
            # (a test peer asks for what is announced to it)
            asking.sync_with_ping()
            with p2p_lock:
                del asking.last_message["tx"]
        peer.send_and_ping(msg_getdata([CInv(MSG_TX | MSG_WITNESS_FLAG, txid)]))
        assert_equal(peer.last_message["tx"].tx.serialize().hex(), plain["hex"])
        old.send_and_ping(msg_getdata([CInv(MSG_TX | MSG_WITNESS_FLAG, txid)]))
        assert "tx" not in old.last_message and "notfound" not in old.last_message
        old.send_and_ping(msg_getdata([CInv(MSG_TX, txid)]))
        assert_equal(old.last_message["tx"].tx.serialize().hex(), plain["hex"])

        self.log.info("No transaction with a witness is in the mempool, which is kept over a restart")
        self.restart_node(0)
        assert_equal(node.getrawmempool(), [plain["txid"]])


if __name__ == '__main__':
    WitnessTxTest().main()
