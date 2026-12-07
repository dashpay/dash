#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The witness of a post-quantum spend, from the wallet to a pruned node.

A post-quantum output is spent through a witness: the scriptSig of the input is
OP_RETURN and the hash of the witness, so the transaction id covers the witness,
and the witness travels as BIP 144 has it. This test funds such outputs, spends
them, and follows the spends through the mempool, the peer-to-peer messages, a
block, the block files, a node that prunes old blocks, and nodes that build
their index or chain state again.

Node 0 mines and has the wallet. Node 1 keeps everything. Node 2 prunes old
blocks. Node 3 is started late and takes the blocks with their witnesses.
"""

from decimal import Decimal
import http.client
import os
import urllib.parse

from test_framework.key import ECKey, TaggedHash
from test_framework.messages import (
    BlockTransactions,
    BlockTransactionsRequest,
    CBlock,
    CBlockHeader,
    CInv,
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    HeaderAndShortIDs,
    MAX_BLOCK_WEIGHT,
    MAX_BLOCK_WITNESS_SIZE,
    MSG_BLOCK,
    MSG_TX,
    MSG_WITNESS_BLOCK,
    MSG_WITNESS_TX,
    from_hex,
    hash256,
    msg_block,
    msg_blocktxn,
    msg_cmpctblock,
    msg_getblocktxn,
    msg_getdata,
    msg_headers,
    msg_sendcmpct,
    msg_tx,
    ser_string_vector,
    tx_from_hex,
    witness_commitment_script,
)
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.script import (
    CScript,
    OP_0,
    OP_1,
    OP_2DUP,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_ENDIF,
    OP_IF,
    OP_SWAP,
    PQSignatureHash,
    SIGHASH_ALL,
    pq_output_script,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error, p2p_port

WINDOW = 10
MIN_BLOCKS_TO_KEEP = 288  # what a node that prunes blocks keeps at least, on regtest
PQ_ARGS = [f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0", "-acceptnonstdtxn=1", "-txindex=1"]
PRUNE_ARGS = [a for a in PQ_ARGS if a != "-txindex=1"] + ["-prune=1", "-fastprune"]
# What a node tells of the chain in serialized form is without witnesses unless it is asked to
WITH_WITNESSES = ["-rpcserialversion=1"]

# A post-quantum output whose tree is one leaf that drops twelve items and leaves a one:
# anyone can spend it, with a witness as large as a witness may be
DROP_LEAF = bytes([0x6d] * 6 + [0x51])
DROP_SCRIPT = bytes([0x52, 0x20]) + TaggedHash("DashPQ/leaf", bytes([0xd0, len(DROP_LEAF)]) + DROP_LEAF)
CONTROL = bytes([0xd1])


def drop_witness(item_size, first=0):
    """A witness for DROP_SCRIPT: twelve items of the given size, the leaf, the control block."""
    return [bytes([first]) * item_size] + [b"\x07" * item_size] * 11 + [DROP_LEAF, CONTROL]


def stripped(tx):
    """The same transaction without its witnesses."""
    return tx_from_hex(tx.serialize_without_witness().hex())


def witness_bytes(tx):
    """How many bytes the witnesses add to the serialization of a transaction."""
    return len(tx.serialize()) - len(tx.serialize_without_witness())


def witness_stack(vin):
    """The witness of a decoded input, as bytes."""
    return [bytes.fromhex(item) for item in vin["txinwitness"]]


def witness_files(node):
    return [f for f in os.listdir(node.blocks_path) if f.startswith("wit")]


class TxAndBlockCollector(P2PInterface):
    def __init__(self):
        super().__init__()
        self.txs = []
        self.blocks = []

    def on_tx(self, message):
        self.txs.append(message.tx)

    def on_block(self, message):
        self.blocks.append(message.block)

    def on_inv(self, message):
        pass

    def asked(self, inv_type, inv_hash):
        """What the node sends for one request."""
        got = self.blocks if inv_type in (MSG_BLOCK, MSG_WITNESS_BLOCK) else self.txs
        before = len(got)
        self.send_and_ping(msg_getdata([CInv(inv_type, inv_hash)]))
        self.wait_until(lambda: len(got) == before + 1)
        return got[-1]


class PeerBeforeWitnesses(P2PInterface):
    """A peer that speaks the last protocol version without witnesses."""
    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        self.on_connection_send_msg.nVersion = 70242


class PQWitnessTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 4
        self.extra_args = [
            PQ_ARGS + WITH_WITNESSES,
            PQ_ARGS + WITH_WITNESSES + ["-rest"],
            PRUNE_ARGS + WITH_WITNESSES,
            PQ_ARGS,
        ]
        self.rpc_timeout = 240

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        self.connect_nodes(1, 2)
        self.sync_all(self.nodes[:3])

    def net(self):
        return self.nodes[:3]

    def mine(self, count=1):
        return self.generate(self.nodes[0], count, sync_fun=lambda: self.sync_all(self.net()))

    def fund(self, node, address, amount):
        txid = node.sendtoaddress(address, amount)
        tx = node.gettransaction(txid, True, True)["decoded"]
        vout = next(o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == address)
        return txid, vout

    def spend_pq_utxo(self, node, txid, vout, amount, dest, *, fee=Decimal("0.001")):
        raw = node.createrawtransaction([{"txid": txid, "vout": vout}], {dest: amount - fee})
        signed = node.signrawtransactionwithwallet(raw)
        assert signed["complete"], signed
        return signed["hex"]

    def drop_coins(self, count, value):
        """Outputs that anyone can spend with a large witness."""
        coins = []
        for start in range(0, count, 20):
            coins += self.pay_drop_script(self.nodes[0], min(20, count - start), value)
        self.mine()
        assert_equal(len(coins), count)
        return coins

    def drop_spend(self, coins, item_size, value, *, salt=0):
        """A transaction that spends each of the coins with twelve witness items of the given size."""
        tx = CTransaction()
        tx.nVersion = 2
        for txid, vout in coins:
            txin = CTxIn(COutPoint(int(txid, 16), vout))
            txin.set_witness(drop_witness(item_size, first=salt))
            tx.vin.append(txin)
        tx.vout = [CTxOut(int(value * COIN) * len(coins) - 100000, bytes.fromhex(self.dest_script))]
        tx.rehash()
        return tx

    def run_test(self):
        node, keeper, pruner, late = self.nodes
        self.dest_script = node.getaddressinfo(node.getnewaddress())["scriptPubKey"]

        self.log.info("Before activation a transaction with a witness waits for the rule")
        utxo = node.listunspent()[0]
        raw = node.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}], {node.getnewaddress(): utxo["amount"] - Decimal("0.001")})
        legacy = tx_from_hex(node.signrawtransactionwithwallet(raw)["hex"])
        early = CTransaction(legacy)
        early.vin[0].scriptWitness.stack = [b"\x01"]
        assert_equal(node.testmempoolaccept([early.serialize().hex()])[0]["reject-reason"], "bad-witness-premature")
        assert_raises_rpc_error(-25, "bad-witness-premature", self.generateblock, node, node.getnewaddress(), [early.serialize().hex()])
        # The same transaction without the witness is a transaction as it ever was
        assert_equal(node.testmempoolaccept([legacy.serialize().hex()])[0]["allowed"], True)
        assert_equal(early.rehash(), legacy.rehash())
        # A block with the witness is not the block: it is turned away and not held against the
        # block, which is taken when it comes as it is
        made = from_hex(CBlock(), self.generateblock(node, node.getnewaddress(), [legacy.serialize().hex()], False, sync_fun=self.no_op)["hex"])
        made.rehash()
        with_witness = from_hex(CBlock(), made.serialize().hex())
        with_witness.vtx[1].vin[0].scriptWitness.stack = [b"\x01"]
        assert_equal(node.submitblock(with_witness.serialize().hex()), "bad-witness-premature")
        assert_equal([tip["status"] for tip in node.getchaintips() if tip["hash"] == made.hash], ["headers-only"])
        assert_equal(node.submitblock(made.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), made.hash)
        self.sync_all(self.net())

        blocks = 0
        while not node.getpqinfo()["active"]:
            self.mine()
            blocks += 1
            assert blocks <= 4 * WINDOW
        self.active_height = node.getblockcount() + 1
        self.log.info(f"Witnesses are active from height {self.active_height}")

        self.log.info("The wallet spends each kind of address through a witness")
        addresses = {t: node.pqgetnewaddress("", t) for t in ("shrincs", "slhdsa", "hybrid", "fallback", "mldsa", "shrincs-slhdsa", "mldsa-slhdsa")}
        utxos = {t: self.fund(node, a, 10) for t, a in addresses.items()}
        self.mine()
        dest = keeper.getnewaddress()
        spends = {}
        for t, (txid, vout) in utxos.items():
            tx_hex = self.spend_pq_utxo(node, txid, vout, Decimal(10), dest)
            decoded = node.decoderawtransaction(tx_hex)
            vin = decoded["vin"][0]
            stack = witness_stack(vin)
            # The scriptSig is OP_RETURN and the hash of the witness, which is all it is
            assert_equal(vin["scriptSig"]["hex"], witness_commitment_script(stack).hex())
            assert_equal(len(vin["scriptSig"]["hex"]), 2 * 34)
            assert_equal(stack[-1][0], 0xd1)
            tx = tx_from_hex(tx_hex)
            assert_equal(tx.serialize().hex(), tx_hex)
            assert_equal(tx.vin[0].scriptWitness.stack, stack)
            # The id is the hash of the transaction without the witness
            assert_equal(decoded["txid"], hash256(tx.serialize_without_witness())[::-1].hex())
            assert_equal(decoded["size"], len(tx.serialize()))
            assert_equal(decoded["weight"], tx.get_weight_units())
            assert_equal(decoded["vsize"], tx.get_vsize())
            assert_greater_than(decoded["size"], decoded["vsize"])
            accept = node.testmempoolaccept([tx_hex])[0]
            assert_equal((accept["allowed"], accept["vsize"]), (True, decoded["vsize"]))
            spends[t] = tx
            self.log.info(f"  {t}: {decoded['size']} bytes, {len(tx.serialize_without_witness())} without the witness, {decoded['vsize']} virtual bytes")

        self.log.info("A copy without its witness, or with another, is not the transaction and is not remembered")
        whole = spends["shrincs"]
        bare = stripped(whole)
        assert_equal(bare.rehash(), whole.rehash())
        other = CTransaction(whole)
        other.vin[0].scriptWitness.stack[0] = bytes([other.vin[0].scriptWitness.stack[0][0] ^ 1]) + other.vin[0].scriptWitness.stack[0][1:]
        elsewhere = CTransaction(whole)
        elsewhere.vin[0].scriptSig = b""
        for copy, reason in ((bare, "bad-witness-missing"), (other, "bad-witness-commitment"), (elsewhere, "bad-witness-commitment")):
            assert_equal(node.testmempoolaccept([copy.serialize().hex()])[0]["reject-reason"], reason)
            assert_raises_rpc_error(-26, reason, node.sendrawtransaction, copy.serialize().hex())
            assert_raises_rpc_error(-25, reason, self.generateblock, node, node.getnewaddress(), [copy.serialize().hex()])
        # A witness that the commitment covers and the script does not accept is an invalid
        # transaction with another id
        damaged = CTransaction(whole)
        damaged.vin[0].set_witness(other.vin[0].scriptWitness.stack)
        assert damaged.rehash() != whole.rehash()
        assert_raises_rpc_error(-26, "Invalid signature in a post-quantum leaf script", node.sendrawtransaction, damaged.serialize().hex())

        # From a peer: the copy without the witness changes nothing, the copy with another
        # one costs the peer its connection, and the transaction is taken afterwards
        peer = keeper.add_p2p_connection(P2PInterface())
        with keeper.assert_debug_log(["came without witnesses that it commits to"]):
            peer.send_and_ping(msg_tx(bare))
        assert whole.hash not in keeper.getrawmempool()
        liar = keeper.add_p2p_connection(P2PInterface())
        with keeper.assert_debug_log(["came with witnesses that are not its own"]):
            liar.send_message(msg_tx(other))
            liar.wait_for_disconnect()
        peer.send_and_ping(msg_tx(whole))
        assert whole.hash in keeper.getrawmempool()
        self.sync_mempools(self.net())
        for t in ("slhdsa", "hybrid", "fallback", "mldsa", "shrincs-slhdsa", "mldsa-slhdsa"):
            node.sendrawtransaction(spends[t].serialize().hex())
        self.sync_mempools(self.net())
        entry = node.getmempoolentry(whole.hash)
        assert_equal(entry["vsize"], whole.get_vsize())

        self.log.info("A peer is sent the witness if it asks for it")
        collector = keeper.add_p2p_connection(TxAndBlockCollector())
        assert_equal(collector.asked(MSG_TX, whole.sha256).serialize(), bare.serialize())
        assert_equal(collector.asked(MSG_WITNESS_TX, whole.sha256).serialize(), whole.serialize())

        self.log.info("A block has the witnesses, and its size and weight follow")
        block_hash = self.mine()[0]
        height = node.getblockcount()
        for n in self.net():
            block = n.getblock(block_hash, 2)
            in_block = next(tx for tx in block["tx"] if tx["txid"] == whole.hash)
            assert_equal(witness_stack(in_block["vin"][0]), whole.vin[0].scriptWitness.stack)
            assert_equal(block["weight"], 3 * block["strippedsize"] + block["size"])
            assert_greater_than(block["size"], block["strippedsize"] + 5777 + 7856)
            assert_equal(n.getrawtransaction(whole.hash, False, block_hash), whole.serialize().hex())
            raw_block = from_hex(CBlock(), n.getblock(block_hash, 0))
            assert_equal(len(raw_block.serialize()), block["size"])
            assert_equal(len(raw_block.serialize(with_witness=False)), block["strippedsize"])
            # There is no file for witnesses beside the block files
            assert_equal(witness_files(n), [])
        # and the transaction index points into it
        for n in (node, keeper):
            assert_equal(n.getrawtransaction(whole.hash), whole.serialize().hex())

        assert_equal(len(collector.asked(MSG_BLOCK, int(block_hash, 16)).serialize()), block["strippedsize"])
        assert_equal(collector.asked(MSG_WITNESS_BLOCK, int(block_hash, 16)).serialize().hex(), keeper.getblock(block_hash, 0))
        self.what_a_parser_from_before_witnesses_is_given(keeper, whole, block_hash)

        self.log.info("A block that comes without its witnesses is not the block, and is not held against it")
        coins = self.drop_coins(2, 3)
        self.disconnect_nodes(0, 1)
        self.disconnect_nodes(1, 2)
        spend = self.drop_spend(coins, 100, 3)
        next_hex = self.generateblock(node, node.getnewaddress(), [spend.serialize().hex()], sync_fun=self.no_op)
        next_hash = next_hex["hash"]
        full = from_hex(CBlock(), node.getblock(next_hash, 0))
        without = full.serialize(with_witness=False)
        assert_equal(keeper.submitblock(without.hex()), "bad-witness-missing")
        assert next_hash not in [tip["hash"] for tip in keeper.getchaintips() if tip["status"] == "invalid"]
        not_invalid = lambda: next_hash not in [tip["hash"] for tip in keeper.getchaintips() if tip["status"] == "invalid"]  # noqa: E731

        # A peer of the version before witnesses that announces the block is not asked for it.
        # The block it sends anyway is the only form it has: it changes nothing, and neither
        # the peer nor the block is the worse for it.
        full.rehash()
        for tx in full.vtx:
            tx.rehash()
        old = keeper.add_p2p_connection(PeerBeforeWitnesses())
        old.send_and_ping(msg_headers([CBlockHeader(full)]))
        assert "getdata" not in old.last_message
        old.send_and_ping(msg_block(from_hex(CBlock(), without.hex())))
        old.sync_with_ping()
        assert "getdata" not in old.last_message
        assert keeper.getbestblockhash() != next_hash
        assert not_invalid()

        # A peer of this version sends the block in compact form. The transaction the node asks
        # for comes back without its witness: the node asks for the whole block, with witnesses.
        compact_peer = keeper.add_p2p_connection(P2PInterface())
        compact_peer.send_and_ping(msg_sendcmpct(announce=True, version=1))
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(full, prefill_list=[0])
        compact_peer.send_and_ping(msg_cmpctblock(compact.to_p2p()))
        with p2p_lock:
            assert_equal(compact_peer.last_message["getblocktxn"].block_txn_request.to_absolute(), [1])
        answer = msg_blocktxn()
        answer.block_transactions = BlockTransactions(full.sha256, [stripped(spend)])
        compact_peer.send_and_ping(answer)
        assert keeper.getbestblockhash() != next_hash
        compact_peer.wait_for_getdata([full.sha256])
        assert_equal(compact_peer.last_message["getdata"].inv[0].type, MSG_WITNESS_BLOCK)
        assert not_invalid()

        cheat = keeper.add_p2p_connection(P2PInterface())
        with keeper.assert_debug_log(["mutated block"]):
            cheat.send_message(msg_block(from_hex(CBlock(), without.hex())))
            cheat.wait_for_disconnect()
        assert keeper.getbestblockhash() != next_hash
        assert_equal(keeper.submitblock(full.serialize().hex()), None)
        assert_equal(keeper.getbestblockhash(), next_hash)
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.sync_all(self.net())
        self.first_witness_height = height
        self.first_witness_block = block_hash
        self.whole = whole

        self.block_limits()
        self.signature_work_of_a_block()
        self.fees_follow_the_virtual_size()
        self.old_blocks_are_pruned()
        self.what_the_raw_topics_give()
        self.a_late_node_takes_the_witnesses()
        self.an_index_built_again()

    def pay_drop_script(self, node, count, value):
        return self.pay_script(node, DROP_SCRIPT, count, value)

    def pay_script(self, node, script, count, value):
        paying = CTransaction()
        paying.nVersion = 2
        paying.vout = [CTxOut(int(value * COIN), script) for _ in range(count)]
        funded = node.signrawtransactionwithwallet(node.fundrawtransaction(paying.serialize().hex())["hex"])["hex"]
        txid = node.sendrawtransaction(funded)
        return [(txid, i) for i, out in enumerate(tx_from_hex(funded).vout) if out.scriptPubKey == script]

    def coins_of_script(self, script, count, value):
        """Outputs with the script, confirmed, as (txid, vout, CTxOut)."""
        coins = []
        for start in range(0, count, 200):
            coins += self.pay_script(self.nodes[0], script, min(200, count - start), value)
            self.mine()
        assert_equal(len(coins), count)
        return [(txid, vout, CTxOut(int(value * COIN), script)) for txid, vout in coins]

    def ballast(self, node):
        """A transaction of the wallet without a witness: 95 kB of data in its outputs."""
        data = CTransaction()
        data.nVersion = 2
        data.vout = [CTxOut(0, bytes([0x6a, 0x4d]) + (9500).to_bytes(2, "little") + bytes(9500)) for _ in range(10)]
        funded = node.fundrawtransaction(data.serialize().hex(), {"lockUnspents": True})["hex"]
        return node.signrawtransactionwithwallet(funded)["hex"]

    def block_limits(self):
        node, keeper, pruner, _ = self.nodes
        self.log.info("The witnesses of a block may add up to 4,000,000 bytes, and its weight to 8,000,000")
        # 44 coins in 11 transactions of 4 inputs: each input has a witness just under the 100,000
        # bytes that one may have, each transaction a weight just under the 400,000 that one may have
        coins = self.drop_coins(48, 1)
        item = 8000
        txs = [self.drop_spend(coins[i:i + 4], item, 1) for i in range(0, 40, 4)]
        per_tx = witness_bytes(txs[0])
        assert_greater_than(400000, txs[0].get_weight_units())
        assert_greater_than(txs[0].get_weight_units(), 380000)

        # One input over the size a witness may have
        too_big = self.drop_spend(coins[40:41], item + 400, 1)
        assert_greater_than(len(too_big.vin[0].scriptWitness.serialize()), 100000)
        assert_equal(node.testmempoolaccept([too_big.serialize().hex()])[0]["reject-reason"], "mandatory-script-verify-flag-failed (Witness size limit exceeded)")
        # One transaction over the weight a transaction may have
        too_heavy = self.drop_spend(coins[40:45], item, 1)
        assert_greater_than(too_heavy.get_weight_units(), 400000)
        assert_equal(node.testmempoolaccept([too_heavy.serialize().hex()])[0]["reject-reason"], "bad-txns-overweight")
        assert_raises_rpc_error(-25, "bad-txns-overweight", self.generateblock, node, node.getnewaddress(), [too_heavy.serialize().hex()])

        # Ten of them are 3.85 MB of witnesses. An eleventh takes the block over the limit.
        assert_greater_than(MAX_BLOCK_WITNESS_SIZE, 10 * per_tx)
        last = self.drop_spend(coins[40:44], item, 1)
        assert_greater_than(11 * per_tx, MAX_BLOCK_WITNESS_SIZE)
        over = [tx.serialize().hex() for tx in txs + [last]]
        assert_raises_rpc_error(-25, "bad-blk-witness-length", self.generateblock, node, node.getnewaddress(), over)
        # Up to the limit: the last transaction with smaller items
        room = MAX_BLOCK_WITNESS_SIZE - 10 * per_tx
        fitted = None
        for size in range(item, 0, -1):
            candidate = self.drop_spend(coins[40:44], size, 1)
            if witness_bytes(candidate) <= room:
                fitted = candidate
                break
        used = 10 * per_tx + witness_bytes(fitted)
        self.log.info(f"  a block with {used} bytes of witnesses")
        with_witnesses = [tx.serialize().hex() for tx in txs + [fitted]]
        # The weight: beside those witnesses a block has room for a megabyte of what is counted
        # in full. Ten transactions of 95 kB without witnesses fit, an eleventh does not.
        ballast = [self.ballast(node) for _ in range(11)]
        node.lockunspent(True)
        assert_greater_than(100000, len(ballast[0]) // 2)
        assert_raises_rpc_error(-25, "bad-blk-weight", self.generateblock, node, node.getnewaddress(), with_witnesses + ballast)
        big_hash = self.generateblock(node, node.getnewaddress(), with_witnesses + ballast[:10], sync_fun=lambda: self.sync_all(self.net()))["hash"]
        big = keeper.getblock(big_hash, 1)
        self.log.info(f"  it is {big['size']} bytes, {big['strippedsize']} without the witnesses, and weighs {big['weight']}")
        # It went to the other nodes in a message larger than any message was allowed to be
        assert_greater_than(big["size"], 4900000)
        assert_greater_than(MAX_BLOCK_WEIGHT, big["weight"])
        assert_greater_than(big["weight"] + 4 * len(ballast[10]) // 2, MAX_BLOCK_WEIGHT)
        assert_equal(big["size"] - big["strippedsize"], used)
        assert_equal(pruner.getblock(big_hash, 0), keeper.getblock(big_hash, 0))
        self.big_block = big_hash

        # The miner's own template keeps both limits
        many = self.drop_coins(60, 1)
        for i in range(0, 60, 4):
            node.sendrawtransaction(self.drop_spend(many[i:i + 4], item, 1, salt=i + 1).serialize().hex())
        # A miner that has not said that it knows the rule is given a block without them
        unaware = node.getblocktemplate()
        assert_equal((unaware["weightlimit"], unaware["witnesslimit"]), (MAX_BLOCK_WEIGHT, MAX_BLOCK_WITNESS_SIZE))
        assert_equal([t for t in unaware["transactions"] if tx_from_hex(t["data"]).has_witness()], [])
        assert "pqai2" in unaware["rules"]
        template = node.getblocktemplate({"rules": ["pqai2"]})
        assert_equal(node.getblocktemplate()["transactions"], unaware["transactions"])
        assert_equal(template["weightlimit"], MAX_BLOCK_WEIGHT)
        assert_equal(template["witnesslimit"], MAX_BLOCK_WITNESS_SIZE)
        assert_equal(template["sizelimit"], 2000000)
        in_template = [tx_from_hex(t["data"]) for t in template["transactions"]]
        for t, tx in zip(template["transactions"], in_template):
            # "data" has the witnesses, "hash" is the txid
            assert_equal(t["hash"], tx.rehash())
            assert_equal(t["weight"], tx.get_weight_units())
        template_witness = sum(witness_bytes(tx) for tx in in_template)
        assert_greater_than(MAX_BLOCK_WITNESS_SIZE + 1, template_witness)
        assert_greater_than(template_witness, MAX_BLOCK_WITNESS_SIZE - per_tx)
        assert_greater_than(len(node.getrawmempool()), len(in_template))
        mined = self.mine()[0]
        mined_block = node.getblock(mined, 1)
        assert_greater_than(MAX_BLOCK_WITNESS_SIZE + 1, mined_block["size"] - mined_block["strippedsize"])
        self.mine()
        assert_equal(node.getrawmempool(), [])

    def signature_work_of_a_block(self):
        node, keeper, pruner, _ = self.nodes
        self.log.info("The witness of a spend counts against the signature operations of its block: the checks of its leaf, and one for each 400 bytes")
        limit = node.getblocktemplate({"rules": ["pqai2"]})["sigoplimit"]
        assert_equal(limit, 40000)
        value = Decimal("0.01")
        p2pkh = bytes.fromhex(self.dest_script)
        assert_equal(CScript(p2pkh).GetSigOpCount(False), 1)

        def spend(coins, witness_of, outputs=1):
            tx = CTransaction()
            tx.nVersion = 2
            tx.vin = [CTxIn(COutPoint(int(txid, 16), vout)) for txid, vout, _ in coins]
            total = sum(out.nValue for _, _, out in coins) - 100000
            tx.vout = [CTxOut(total // outputs, p2pkh) for _ in range(outputs)]
            for i in range(len(coins)):
                tx.vin[i].set_witness(witness_of(tx, i))
            tx.rehash()
            return tx

        # A leaf with 180 checks in a branch that is not run. They count as the checks of a
        # script behind a script hash always did: by what the script has, not by what runs
        idle_leaf = bytes([OP_0, OP_IF] + [OP_CHECKSIG] * 180 + [OP_ENDIF, OP_1])
        idle = self.coins_of_script(pq_output_script(idle_leaf), 222 + 15 * 20 + 23, value)
        idle_witness = [idle_leaf, CONTROL]
        assert_greater_than(400, len(ser_string_vector(idle_witness)))
        per_input = 180

        def idle_spend(coins, outputs=1):
            return spend(coins, lambda tx, i: idle_witness, outputs)

        # What the block has beside these spends: its coinbase
        probe = from_hex(CBlock(), self.generateblock(node, node.getnewaddress(), [], False, sync_fun=self.no_op)["hex"])
        coinbase_sigops = sum(CScript(out.scriptPubKey).GetSigOpCount(False) for out in probe.vtx[0].vout)
        room = limit - 222 * per_input - coinbase_sigops
        assert_greater_than(room, 0)
        assert_greater_than(per_input, room)
        # One signature operation over the limit, by one more output that counts for one
        over = idle_spend(idle[:222], outputs=room + 1)
        assert_raises_rpc_error(-25, "bad-blk-sigops", self.generateblock, node, node.getnewaddress(), [over.serialize().hex()])
        # At the limit
        at_limit = idle_spend(idle[:222], outputs=room)
        block_hash = self.generateblock(node, node.getnewaddress(), [at_limit.serialize().hex()], sync_fun=lambda: self.sync_all(self.net()))["hash"]
        assert_equal(keeper.getbestblockhash(), block_hash)
        self.log.info(f"  a block with {222 * per_input + room + coinbase_sigops} signature operations, {222 * per_input} of them in witnesses")

        self.log.info("One signature checked a hundred times in a leaf: valid, counted a hundred times, and not relayed")
        key = ECKey()
        key.generate()
        typed_key = key.get_pubkey().get_bytes()
        repeating_leaf = bytes(CScript([OP_SWAP, OP_DROP, typed_key] + [OP_2DUP, OP_CHECKSIGVERIFY] * 99 + [OP_CHECKSIG]))
        repeating = self.coins_of_script(pq_output_script(repeating_leaf), 792, value)

        def repeating_spend(coins):
            spent = [out for _, _, out in coins]
            # The first item is there for the validation budget, which asks for 50 bytes of witness for a check
            return spend(coins, lambda tx, i: [bytes(4700), key.sign_ecdsa(PQSignatureHash(tx, i, spent, repeating_leaf, typed_key[0])) + bytes([SIGHASH_ALL]), repeating_leaf, CONTROL])

        # The block of review 1: 792 inputs in 11 transactions, 79,200 verifications of an
        # ECDSA signature in 4 MB of witnesses. It was valid; it counts for 88,704 operations
        worst = [repeating_spend(repeating[i:i + 72]) for i in range(0, 792, 72)]
        assert_greater_than(MAX_BLOCK_WITNESS_SIZE, sum(witness_bytes(tx) for tx in worst))
        assert_greater_than(sum(witness_bytes(tx) for tx in worst), 3900000)
        counted = len(ser_string_vector(worst[0].vin[0].scriptWitness.stack)) // 400 + 100
        assert_equal(counted, 112)
        assert_raises_rpc_error(-25, "bad-blk-sigops", self.generateblock, node, node.getnewaddress(), [tx.serialize().hex() for tx in worst])
        # Such a spend is valid in a block, and is not relayed: an input is relayed if it has
        # the weight of 42 bytes without a witness for each ECDSA signature it verifies
        assert_equal(node.testmempoolaccept([worst[0].serialize().hex()])[0]["reject-reason"], "bad-txns-too-many-sigops")
        one = repeating_spend(repeating[:8])
        assert_equal(node.testmempoolaccept([one.serialize().hex()])[0]["reject-reason"],
                     "non-mandatory-script-verify-flag (More ECDSA signature checks than a standard post-quantum spend of its size makes)")
        self.generateblock(node, node.getnewaddress(), [one.serialize().hex()], sync_fun=lambda: self.sync_all(self.net()))
        assert_equal(node.gettxout(one.hash, 0)["confirmations"], 1)

        self.log.info("The mempool and the miner count the same")
        # 23 inputs of 180 are more than a transaction is relayed with
        assert_equal(node.testmempoolaccept([idle_spend(idle[222:245]).serialize().hex()])[0]["reject-reason"], "bad-txns-too-many-sigops")
        in_pool = [idle_spend(idle[245 + i:265 + i]) for i in range(0, 300, 20)]
        for tx in in_pool:
            node.sendrawtransaction(tx.serialize().hex())
        # Its size for fees is what its signature operations make it, as for any transaction
        tx_sigops = 20 * per_input + 1  # and one for its output
        assert_equal(node.getmempoolentry(in_pool[0].hash)["vsize"], tx_sigops * 20)
        template = node.getblocktemplate({"rules": ["pqai2"]})
        assert_equal([t["sigops"] for t in template["transactions"]], [tx_sigops] * len(template["transactions"]))
        assert_equal(len(template["transactions"]), (limit - coinbase_sigops) // tx_sigops)
        assert_greater_than(len(in_pool), len(template["transactions"]))
        mined = node.getblock(self.mine()[0], 1)
        assert_equal(len(mined["tx"]), 1 + len(template["transactions"]))
        self.mine()
        assert_equal(node.getrawmempool(), [])

    def what_a_parser_from_before_witnesses_is_given(self, keeper, whole, block_hash):
        self.log.info("By default the chain is told in the form that every parser reads, with the same txids")
        whole_block = keeper.getblock(block_hash, 0)
        whole_rest = {
            "tx": self.rest(keeper, f"/rest/tx/{whole.hash}.hex"),
            "block": self.rest(keeper, f"/rest/block/{block_hash}.hex"),
        }
        assert_equal((whole_rest["tx"], whole_rest["block"]), (whole.serialize().hex(), whole_block))
        self.restart_node(1, extra_args=PQ_ARGS + ["-rest"])
        base = whole.serialize_without_witness().hex()
        base_block = from_hex(CBlock(), whole_block).serialize(with_witness=False).hex()
        assert_equal(keeper.getrawtransaction(whole.hash), base)
        assert_equal(keeper.getrawtransactionmulti({block_hash: [whole.hash]}), {whole.hash: base})
        assert_equal(keeper.getblock(block_hash, 0), base_block)
        assert_equal(self.rest(keeper, f"/rest/tx/{whole.hash}.hex"), base)
        assert_equal(self.rest(keeper, f"/rest/block/{block_hash}.hex"), base_block)
        # Read as it always was read, it has the id it has
        assert_equal(hash256(bytes.fromhex(base))[::-1].hex(), whole.hash)
        # The decoded forms have the witness, beside the same hex
        verbose = keeper.getrawtransaction(whole.hash, True)
        assert_equal((verbose["hex"], verbose["txid"]), (base, whole.hash))
        assert_equal(witness_stack(verbose["vin"][0]), whole.vin[0].scriptWitness.stack)
        assert_equal((verbose["size"], verbose["vsize"], verbose["weight"]), (len(whole.serialize()), whole.get_vsize(), whole.get_weight_units()))
        in_block = next(tx for tx in keeper.getblock(block_hash, 2)["tx"] if tx["txid"] == whole.hash)
        assert_equal(in_block["hex"], base)
        assert_equal(witness_stack(in_block["vin"][0]), whole.vin[0].scriptWitness.stack)
        # What is given back to a node in that form is not the transaction or the block
        assert_equal(keeper.testmempoolaccept([base])[0]["reject-reason"], "bad-witness-missing")
        # and whoever decodes that form is told so
        decoded = keeper.decoderawtransaction(base)
        assert_equal(decoded["vin"][0]["witness_missing"], True)
        assert "txinwitness" not in decoded["vin"][0]
        assert "witness_missing" not in keeper.decoderawtransaction(whole.serialize().hex())["vin"][0]
        assert "witness_missing" not in verbose["vin"][0]
        # A wallet shows what it holds as it holds it
        assert_equal(self.nodes[0].gettransaction(whole.hash)["hex"], whole.serialize().hex())
        self.restart_node(1, extra_args=self.extra_args[1])
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        assert_equal(keeper.getrawtransaction(whole.hash), whole.serialize().hex())

    def what_the_raw_topics_give(self):
        node, keeper = self.nodes[:2]
        try:
            import zmq
        except ImportError:
            zmq = None
        if zmq is None or not self.is_zmq_compiled():
            self.log.info("ZMQ is not available: its raw topics are not tested")
            return
        self.log.info("The raw topics of ZMQ give the form that every parser reads, unless they are told to give witnesses")
        addresses = [f"tcp://127.0.0.1:{p2p_port(self.num_nodes + 1 + i)}" for i in range(2)]
        topics = [f"-zmqpubrawtx={addresses[0]}", f"-zmqpubrawblock={addresses[0]}"]
        self.restart_node(0, extra_args=self.extra_args[0] + topics)
        self.restart_node(1, extra_args=self.extra_args[1] + [t.replace(addresses[0], addresses[1]) for t in topics] + ["-zmqserialversion=1"])
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        self.connect_nodes(1, 2)
        context = zmq.Context()
        sockets = {}
        for name, address in zip(("default", "witnesses"), addresses):
            for topic in (b"rawtx", b"rawblock"):
                socket = context.socket(zmq.SUB)
                socket.setsockopt(zmq.SUBSCRIBE, topic)
                socket.set(zmq.RCVTIMEO, 1000)
                socket.connect(address)
                sockets[name, topic] = socket

        def received(socket, wanted):
            """Read what was published until the wanted body comes."""
            for _ in range(120):
                try:
                    _, body, _ = socket.recv_multipart()
                except zmq.ZMQError:
                    continue
                if body == wanted:
                    return True
            return False

        # A subscriber gets what is published after its connection is up: blocks are mined until each has one
        for _ in range(30):
            block = bytes.fromhex(node.getblock(self.mine()[0], 0))
            if all(received(sockets[name, b"rawblock"], block) for name in ("default", "witnesses")):
                break
        else:
            raise AssertionError("no block arrived at the subscribers")
        tx = self.drop_spend(self.drop_coins(1, 1), 500, 1)
        node.sendrawtransaction(tx.serialize().hex())
        self.sync_mempools(self.net())
        assert received(sockets["default", b"rawtx"], tx.serialize_without_witness())
        assert received(sockets["witnesses", b"rawtx"], tx.serialize())
        whole_block = from_hex(CBlock(), node.getblock(self.mine()[0], 0))
        assert_greater_than(len(whole_block.serialize()), len(whole_block.serialize(with_witness=False)))
        assert received(sockets["default", b"rawblock"], whole_block.serialize(with_witness=False))
        assert received(sockets["witnesses", b"rawblock"], whole_block.serialize())
        for socket in sockets.values():
            socket.close(linger=0)
        context.destroy(linger=0)
        self.restart_node(0, extra_args=self.extra_args[0])
        self.restart_node(1, extra_args=self.extra_args[1])
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        self.connect_nodes(1, 2)

    def rest(self, node, path):
        url = urllib.parse.urlparse(node.url)
        conn = http.client.HTTPConnection(url.hostname, url.port)
        conn.request("GET", path)
        response = conn.getresponse()
        assert_equal(response.status, 200)
        return response.read().decode().strip()

    def fees_follow_the_virtual_size(self):
        node = self.nodes[0]
        self.log.info("The wallet pays for the virtual size")
        address = node.pqgetnewaddress("", "shrincs")
        for _ in range(3):
            node.sendtoaddress(address, 2)
        self.mine()
        coins = [{"txid": u["txid"], "vout": u["vout"]} for u in node.listunspent(1, 9999999, [address])]
        assert_equal(len(coins), 3)
        txid = node.send(outputs={node.getnewaddress(): 5}, options={"inputs": coins, "add_inputs": False, "fee_rate": 10})["txid"]
        tx = node.gettransaction(txid, True, True)
        decoded = tx["decoded"]
        assert_equal(len([vin for vin in decoded["vin"] if "txinwitness" in vin]), 3)
        entry = node.getmempoolentry(txid)
        assert_equal(entry["vsize"], decoded["vsize"])
        fee = int(-tx["fee"] * COIN)
        # 10 duffs a virtual byte: what was estimated before signing is what was signed
        assert_greater_than(fee + 1, decoded["vsize"] * 10)
        assert_greater_than(decoded["vsize"] * 10 + 40, fee)
        assert_greater_than(decoded["size"] * 10, 2 * fee)
        self.mine()

    def old_blocks_are_pruned(self):
        node, keeper, pruner, _ = self.nodes
        self.log.info("A node that prunes drops old blocks with their witnesses, and keeps every recent block whole")
        old_hash = self.first_witness_block
        whole = self.whole
        self.mine(MIN_BLOCKS_TO_KEEP + 5)
        assert_greater_than(pruner.pruneblockchain(pruner.getblockcount() - MIN_BLOCKS_TO_KEEP), self.first_witness_height)
        assert_raises_rpc_error(-1, "Block not available (pruned data)", pruner.getblock, old_hash)
        assert_equal(witness_files(pruner), [])
        assert_equal(pruner.gettxout(whole.hash, 0), keeper.gettxout(whole.hash, 0))
        assert pruner.gettxout(whole.hash, 0) is not None

        # A recent block with witnesses is served with them to a peer that asks for them, and
        # without them to one that does not
        recent = self.drop_spend(self.drop_coins(1, 1), 100, 1)
        node.sendrawtransaction(recent.serialize().hex())
        recent_hash = self.mine()[0]
        assert_equal(pruner.getblock(recent_hash, 0), keeper.getblock(recent_hash, 0))
        reader = pruner.add_p2p_connection(TxAndBlockCollector())
        assert_equal(reader.asked(MSG_WITNESS_BLOCK, int(recent_hash, 16)).serialize().hex(), keeper.getblock(recent_hash, 0))
        assert_equal(len(reader.asked(MSG_BLOCK, int(recent_hash, 16)).serialize()), pruner.getblock(recent_hash, 1)["strippedsize"])

        # Asked for transactions of a block that is too deep for that, a node sends the block:
        # with its witnesses, to a peer that would have been sent the transactions with theirs
        asker = keeper.add_p2p_connection(TxAndBlockCollector())
        request = msg_getblocktxn()
        request.block_txn_request = BlockTransactionsRequest(int(old_hash, 16), [0])
        asker.send_and_ping(request)
        asker.wait_until(lambda: len(asker.blocks) == 1)
        assert_equal(asker.blocks[0].serialize().hex(), keeper.getblock(old_hash, 0))

        # It still verifies every new spend
        coins = self.drop_coins(1, 1)
        bad = self.drop_spend(coins, 100, 1)
        bad.vin[0].scriptWitness.stack[-2] = DROP_LEAF + b"\x61"
        bad.vin[0].scriptSig = witness_commitment_script(bad.vin[0].scriptWitness.stack)
        bad.rehash()
        assert_equal(pruner.testmempoolaccept([bad.serialize().hex()])[0]["allowed"], False)

    def a_late_node_takes_the_witnesses(self):
        node, keeper, _, late = self.nodes
        self.log.info("A new node takes the blocks with their witnesses")
        self.connect_nodes(3, 1)
        self.sync_blocks([node, keeper, late])
        found = late.getrawtransaction(self.whole.hash, True)["vin"][0]
        assert_equal(witness_stack(found), self.whole.vin[0].scriptWitness.stack)
        assert_equal(late.getblock(self.big_block, 1)["size"], keeper.getblock(self.big_block, 1)["size"])

    def an_index_built_again(self):
        node, keeper, pruner, _ = self.nodes
        self.log.info("A node builds its index again from its own block files, witnesses and all")
        tip = node.getbestblockhash()
        first = keeper.getblock(self.first_witness_block, 0)
        big = keeper.getblock(self.big_block, 0)
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.wait_until(lambda: keeper.getbestblockhash() == tip, timeout=240)
        assert_equal(keeper.getblock(self.first_witness_block, 0), first)
        assert_equal(keeper.getblock(self.big_block, 0), big)
        assert_equal(keeper.getrawtransaction(self.whole.hash), self.whole.serialize().hex())

        self.log.info("and its chain state, from blocks that have their witnesses")
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex-chainstate"])
        self.wait_until(lambda: keeper.getbestblockhash() == tip, timeout=240)

        self.log.info("Blocks with witnesses are disconnected with their undo data and connected again")
        assert keeper.verifychain(4, keeper.getblockcount() - self.first_witness_height + 1)

        self.log.info("A node that prunes builds its index again: it fetches the blocks it pruned, with their witnesses")
        self.restart_node(2, extra_args=self.extra_args[2] + ["-reindex"])
        self.connect_nodes(2, 1)
        self.connect_nodes(2, 0)
        self.wait_until(lambda: pruner.getbestblockhash() == tip, timeout=240)
        assert_equal(pruner.getblock(tip, 0), keeper.getblock(tip, 0))
        self.connect_nodes(1, 0)
        self.connect_nodes(3, 1)
        self.mine()
        self.sync_blocks(self.nodes)

if __name__ == '__main__':
    PQWitnessTest().main()
