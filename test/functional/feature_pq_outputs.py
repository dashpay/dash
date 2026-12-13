#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test spends of post-quantum outputs (dashpay/dips#202) in blocks whose witnesses travel apart.

node0 gets each block from a test peer that serves its witnesses; node1 has only node0, and fetches
the witnesses of each block from it. The signatures are made here, by pure-Python ML-DSA-65 and
SLH-DSA-SHA2-128s and the framework's ECDSA, so that the node is checked against implementations
other than its own.

- before pqai is active, an output OP_2 <32 bytes> is spent as anyone could;
- once it is active, spends through an ML-DSA-65, an SLH-DSA-SHA2-128s and an ECDSA leaf, one
  transaction whose two inputs go through different leaves, and a block of many spends are connected
  on both nodes;
- a spend without a witness, with a wrong signature, a wrong path or the witness of another spend makes
  its block invalid, with the reason of the script check;
- a node on another branch reorganises to blocks with spends, fetching their witnesses, and connects
  them again from its stored witnesses after invalidateblock and reconsiderblock;
- verifychain at level 4, a restart with -checklevel=4, -reindex-chainstate and -reindex give the same
  chain from the stored witnesses;
- a block whose stored witnesses cannot be read is sent whole where its compact block is asked for, also
  once the record is dropped, and getwitnesses gives no entries for it;
- before pqai, a payment to such an output and a spend of one are not relayed; once it is active, a
  payment and spends through each leaf are relayed between the nodes and mined from their templates;
- a spend that breaks a rule is refused with its reason and its sender disconnected; a spend through an
  upgrade hook or with too many ECDSA checks for its witness is valid in a block and not relayed, and
  its sender is kept; an output below 1,242 duffs is dust;
- a block with a transaction that the mempool holds, and another witness, has its scripts checked again;
- RPC names the output type merkle_root and gives its address in lower case;
- node1's address and spent indexes file the outputs from the activation block on, and their spends,
  under the address of the tree, and none before; taking a block back and every restart keep them;
  its mempool files a relayed payment, a spend of a confirmed payment and a spend of an unconfirmed one.
"""

from test_framework.blocksize import block_from_template
from test_framework.crypto import mldsa, slhdsa
from test_framework.key import ECKey
from test_framework.messages import (
    COIN,
    MSG_CMPCT_BLOCK,
    CInv,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    msg_getdata,
    msg_getwitnesses,
    msg_witness_tx,
    ser_compact_size,
)
from test_framework.p2p import P2PInterface, P2PWitnessServer
from test_framework.script import (
    CScript,
    KEY_VERSION_ECDSA,
    KEY_VERSION_MLDSA65,
    KEY_VERSION_SLHDSA128S,
    LEAF_VERSION,
    OP_2DUP,
    OP_CHECKMLDSA65SIG,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_CHECKSLHDSA128SSIG,
    OP_RETURN,
    CScriptOp,
    SIGHASH_ALL,
    branch_hash,
    leaf_hash,
    leaf_signature_hash,
    merkle_root_script,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

ACTIVATION_HEIGHT = 150
COMMON_ARGS = [
    "-dip3params=2:2",
    "-testactivationheight=v20@2",
    "-testactivationheight=v24@1",
    f"-vbparams=pqai:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0",
]
SCRIPT_FAILURE = "mandatory-script-verify-flag-failed"
NON_STANDARD = "non-mandatory-script-verify-flag"


class PqOutputsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # node0 checks scripts one input at a time, so that the script failure is reported as it is
        self.extra_args = [COMMON_ARGS + ["-par=1"], COMMON_ARGS + ["-addressindex", "-spentindex"]]
        self.rpc_timeout = 240

    def setup_keys(self):
        self.mldsa_pk, self.mldsa_sk = mldsa.keygen(bytes(range(32)))
        self.slhdsa_pk, self.slhdsa_sk = slhdsa.keygen(bytes(range(48)))
        self.ecdsa = ECKey()
        self.ecdsa.set(bytes([5] * 32), compressed=True)
        self.leaves = {
            "mldsa": CScript([self.mldsa_pk, OP_CHECKMLDSA65SIG]),
            "slhdsa": CScript([self.slhdsa_pk, OP_CHECKSLHDSA128SSIG]),
            "ecdsa": CScript([self.ecdsa.get_pubkey().get_bytes(), OP_CHECKSIG]),
        }
        hashes = {name: leaf_hash(leaf) for name, leaf in self.leaves.items()}
        inner = branch_hash(hashes["mldsa"], hashes["slhdsa"])
        self.paths = {
            "mldsa": hashes["slhdsa"] + hashes["ecdsa"],
            "slhdsa": hashes["mldsa"] + hashes["ecdsa"],
            "ecdsa": inner,
        }
        self.output = merkle_root_script(branch_hash(inner, hashes["ecdsa"]))

    def pay(self, count, value=COIN // 10):
        """A transaction of the MiniWallet with `count` outputs to the tree"""
        return self.pay_to([self.output] * count, value)

    def pay_to(self, scripts, value=COIN // 10):
        """A transaction of the MiniWallet with an output of `value` to each script, and its change"""
        tx = self.wallet.create_self_transfer()["tx"]
        change = tx.vout[0].nValue - len(scripts) * value - 10000
        assert change > 0
        tx.vout = [CTxOut(value, script) for script in scripts] + [CTxOut(change, self.wallet.get_scriptPubKey())]
        tx.rehash()
        return tx

    def witness(self, leaf, tx, n, spent):
        key_version = {"mldsa": KEY_VERSION_MLDSA65, "slhdsa": KEY_VERSION_SLHDSA128S, "ecdsa": KEY_VERSION_ECDSA}[leaf]
        message = leaf_signature_hash(tx, n, spent, SIGHASH_ALL, self.leaves[leaf], key_version)
        if leaf == "mldsa":
            signature = mldsa.sign(self.mldsa_sk, message)
        elif leaf == "slhdsa":
            signature = slhdsa.sign(self.slhdsa_sk, message)
        else:
            signature = self.ecdsa.sign_ecdsa(message)
        return [signature + bytes([SIGHASH_ALL]), bytes(self.leaves[leaf]), bytes([LEAF_VERSION | 1]) + self.paths[leaf]]

    def spend(self, payment, outs, leaves):
        """A transaction that spends outputs `outs` of the payment, each through its leaf"""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(payment.sha256, n)) for n in outs]
        spent = [payment.vout[n] for n in outs]
        tx.vout = [CTxOut(sum(out.nValue for out in spent) - 20000, self.wallet.get_scriptPubKey())]
        tx.wit = [self.witness(leaf, tx, i, spent) for i, leaf in enumerate(leaves)]
        tx.rehash()
        return tx

    def spend_with(self, payment, n, stack_of):
        """A transaction that spends output `n` of the payment with the witness stack_of(tx, spent) gives"""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(payment.sha256, n))]
        tx.vout = [CTxOut(payment.vout[n].nValue - 20000, self.wallet.get_scriptPubKey())]
        tx.wit = [stack_of(tx, [payment.vout[n]])]
        tx.rehash()
        return tx

    def refused(self, tx, reason):
        """node0 refuses a transaction without witnesses for `reason`"""
        assert_equal(self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]["reject-reason"], reason)

    def refused_from_peer(self, tx, reason, *, kept):
        """node0 refuses a transaction with witnesses from a peer for `reason`, and keeps the peer or not"""
        peer = self.nodes[0].add_p2p_connection(P2PInterface())
        with self.nodes[0].assert_debug_log([f"was not accepted: {reason}"]):
            peer.send_message(msg_witness_tx(tx))
            if kept:
                peer.sync_with_ping()
            else:
                peer.wait_for_disconnect()
        assert tx.hash not in self.nodes[0].getrawmempool()

    def send(self, n, tx):
        """A test peer of node n sends it the transaction with its witnesses, and the node takes it"""
        self.senders[n].send_and_ping(msg_witness_tx(tx))
        assert tx.hash in self.nodes[n].getrawmempool()

    def indexed(self):
        """node1's indexes, once they have caught up with its tip"""
        node1 = self.nodes[1]
        self.wait_until(lambda: all(info == {"synced": True, "best_block_height": node1.getblockcount()}
                                    for info in node1.getindexinfo().values()))
        return node1

    def spender(self, tx, n=0):
        """The address node1 gives for input n of tx, if any"""
        return self.nodes[1].getrawtransaction(tx.hash, True)["vin"][n].get("address")

    def witnesses_received(self):
        return self.nodes[1].getpeerinfo()[0]["bytesrecv_per_msg"].get("witnesses", 0)

    def tip_status(self, node, block):
        return [tip["status"] for tip in node.getchaintips() if tip["hash"] == block.hash]

    def give(self, block):
        """node0 gets the block without its witnesses, and the witnesses from the test peer"""
        if any(tx.has_witness() for tx in block.vtx):
            assert self.nodes[0].submitblock(block.serialize().hex()) is not None
            self.server.serve(block)
        else:
            assert_equal(self.nodes[0].submitblock(block.serialize().hex()), None)

    def mine(self, txs):
        """A block with `txs` that both nodes connect; node1 fetches its witnesses from node0"""
        block = block_from_template(self.nodes[0], txs)
        received = self.witnesses_received()
        self.give(block)
        self.wait_until(lambda: all(node.getbestblockhash() == block.hash for node in self.nodes))
        if any(tx.has_witness() for tx in txs):
            assert self.witnesses_received() > received
        return block

    def refuse(self, tx, reason):
        """A block with `tx` is invalid for the reason of its script check, on node0"""
        tip = self.nodes[0].getbestblockhash()
        block = block_from_template(self.nodes[0], [tx])
        with self.nodes[0].assert_debug_log([f"failed with {SCRIPT_FAILURE} ({reason})"]):
            self.give(block)
            self.wait_until(lambda: self.tip_status(self.nodes[0], block) == ["invalid"])
        assert_equal(self.nodes[0].getbestblockhash(), tip)

    def run_test(self):
        node0, node1 = self.nodes
        self.setup_keys()
        self.wallet = MiniWallet(node0)
        self.server = node0.add_p2p_connection(P2PWitnessServer())
        self.generate(self.wallet, ACTIVATION_HEIGHT - 4)

        self.log.info("Before pqai, an output OP_2 <32 bytes> is spent as anyone could")
        early = self.pay(2)
        self.refused(early, "scriptpubkey")
        self.mine([early])
        assert not node0.getdeploymentinfo()["deployments"]["pqai"]["active"]
        anyone = CTransaction()
        anyone.vin = [CTxIn(COutPoint(early.sha256, 0))]
        anyone.vout = [CTxOut(early.vout[0].nValue - 20000, self.wallet.get_scriptPubKey())]
        anyone.rehash()
        self.refused(anyone, "bad-txns-nonstandard-inputs")
        self.mine([anyone])
        address = node1.decodescript(self.output.hex())["address"]
        assert_equal(self.indexed().getaddresstxids(address), [])
        assert_equal(self.spender(anyone), None)

        self.generate(node0, ACTIVATION_HEIGHT - 1 - node0.getblockcount())
        payment = self.pay(10)
        self.mine([payment])
        assert node0.getdeploymentinfo()["deployments"]["pqai"]["active"]
        assert_equal(self.indexed().getaddresstxids(address.upper()), [payment.hash])
        assert_equal(node1.getaddressbalance(address)["received"], 10 * (COIN // 10))

        self.log.info("Once it is active, only through a leaf of its tree")
        without_witness = CTransaction()
        without_witness.vin = [CTxIn(COutPoint(early.sha256, 1))]
        without_witness.vout = [CTxOut(early.vout[1].nValue - 20000, self.wallet.get_scriptPubKey())]
        without_witness.rehash()
        block = block_from_template(node0, [without_witness])
        assert_equal(node0.submitblock(block.serialize().hex()), f"{SCRIPT_FAILURE} (Post-quantum output spent without a witness)")

        wrong_signature = self.spend(payment, [0], ["mldsa"])
        wrong_signature.wit[0][0] = bytes([wrong_signature.wit[0][0][0] ^ 1]) + wrong_signature.wit[0][0][1:]
        self.refuse(wrong_signature, "Invalid signature in a leaf script")
        wrong_path = self.spend(payment, [0], ["mldsa"])
        wrong_path.wit[0][2] = wrong_path.wit[0][2][:-1] + bytes([wrong_path.wit[0][2][-1] ^ 1])
        self.refuse(wrong_path, "Leaf script and path do not match the Merkle root")
        other_witness = self.spend(payment, [0], ["mldsa"])
        other_witness.wit = self.spend(payment, [1], ["mldsa"]).wit
        self.refuse(other_witness, "Invalid signature in a leaf script")

        self.log.info("A spend through each leaf, and two inputs through different leaves")
        for n, leaf in enumerate(["mldsa", "slhdsa", "ecdsa"]):
            self.mine([self.spend(payment, [n], [leaf])])
            assert_equal(node1.gettxout(payment.hash, n, include_mempool=False), None)
        both = self.spend(payment, [3, 4], ["slhdsa", "ecdsa"])
        self.mine([both])
        first = self.indexed().getspentinfo({"txid": payment.hash, "index": 0})["txid"]
        assert_equal(self.spender(both, 1), address)
        assert_equal(self.spender(both), address)
        assert_equal(node1.getrawtransaction(first, True)["vin"][0]["address"], address)
        assert_equal(node1.getaddressbalance(address)["balance"], 5 * (COIN // 10))
        assert_equal(len(node1.getaddressdeltas(address)), 15)

        self.log.info("A block of many spends")
        many = self.pay(24, COIN // 100)
        self.mine([many])
        self.mine([self.spend(many, [n], ["mldsa"]) for n in range(24)])

        self.log.info("A node on another branch reorganises to blocks with spends")
        self.disconnect_nodes(0, 1)
        fork = self.generate(node1, 1, sync_fun=self.no_op)[0]
        reorg = self.spend(payment, [5], ["mldsa"])
        block = block_from_template(node0, [reorg])
        self.give(block)
        self.wait_until(lambda: node0.getbestblockhash() == block.hash)
        tip = self.generate(node0, 1, sync_fun=self.no_op)[0]
        self.connect_nodes(0, 1)
        self.wait_until(lambda: node1.getbestblockhash() == tip)
        assert_equal(self.tip_status(node1, block), [])
        assert_equal([t["status"] for t in node1.getchaintips() if t["hash"] == fork], ["valid-fork"])

        reorged = {"txid": payment.hash, "index": 5}
        assert_equal(self.indexed().getspentinfo(reorged)["txid"], reorg.hash)
        history = node1.getaddressdeltas(address)

        self.log.info("invalidateblock and reconsiderblock connect it again from the stored witnesses")
        received = self.witnesses_received()
        node1.invalidateblock(block.hash)
        assert_equal(node1.getbestblockhash(), fork)
        assert node1.gettxout(payment.hash, 5, include_mempool=False) is not None
        assert_equal(len(self.indexed().getaddressdeltas(address)), len(history) - 1)
        if reorg.hash in node1.getrawmempool():
            assert_equal(node1.getspentinfo(reorged)["height"], -1)
        else:
            assert_raises_rpc_error(-5, "Unable to get spent info", node1.getspentinfo, reorged)
        node1.reconsiderblock(block.hash)
        assert_equal(node1.getbestblockhash(), tip)
        assert_equal(node1.gettxout(payment.hash, 5, include_mempool=False), None)
        assert_equal(self.witnesses_received(), received)
        assert_equal(self.indexed().getaddressdeltas(address), history)
        assert_equal(node1.getspentinfo(reorged)["txid"], reorg.hash)

        self.log.info("verifychain at level 4, and restarts, from the stored witnesses")
        height = node1.getblockcount()
        assert node1.verifychain(4, height - ACTIVATION_HEIGHT + 1)
        utxos = node1.gettxoutsetinfo()
        for args in (["-checklevel=4", f"-checkblocks={height - ACTIVATION_HEIGHT + 1}"], ["-reindex-chainstate"], ["-reindex"]):
            self.restart_node(1, extra_args=self.extra_args[1] + args)
            self.wait_until(lambda: node1.getblockcount() == height)
            assert_equal(node1.getbestblockhash(), tip)
            assert_equal(node1.gettxoutsetinfo()["hash_serialized_3"], utxos["hash_serialized_3"])
            assert_equal(self.indexed().getaddressdeltas(address), history)
            assert_equal(self.spender(both), address)
            assert_equal(self.spender(anyone), None)

        self.log.info("A block whose stored witnesses cannot be read is sent whole, and its witnesses are not served")
        asker = node1.add_p2p_connection(P2PInterface())

        def ask_compact():
            asker.last_message.pop("block", None)
            asker.last_message.pop("cmpctblock", None)
            asker.send_and_ping(msg_getdata([CInv(MSG_CMPCT_BLOCK, block.sha256)]))
            assert "cmpctblock" not in asker.last_message
            assert_equal(asker.last_message["block"].block.rehash(), block.sha256)
        # the record of the block is the last that node1 wrote
        witness_file = node1.blocks_path / "wit00000.dat"
        data = bytearray(witness_file.read_bytes())
        data[-1] ^= 0xff
        witness_file.write_bytes(data)
        with node1.assert_debug_log([f"cannot read the witnesses of block {block.hash}"]):
            ask_compact()
        # the record is dropped: the set of empty entries is not the block's, so the block is still sent whole
        ask_compact()
        asker.send_and_ping(msg_getwitnesses(block.sha256, 0, len(block.vtx)))
        assert_equal(asker.last_message["witnesses"].entries, ser_compact_size(0))
        asker.peer_disconnect()
        self.connect_nodes(0, 1)
        self.generate(node0, 1)
        self.relay_and_mining()

    def relay_and_mining(self):
        node0, node1 = self.nodes

        self.log.info("A payment to the tree, and spends through each leaf, are relayed and mined")
        self.senders = [node.add_p2p_connection(P2PInterface()) for node in self.nodes]
        payment = self.pay(6)
        txid = node0.sendrawtransaction(payment.serialize().hex())
        self.sync_mempools()
        address = node1.decodescript(self.output.hex())["address"]
        assert_equal([(entry["txid"], entry["satoshis"]) for entry in node1.getaddressmempool(address)],
                     [(txid, COIN // 10)] * 6)
        self.generate(node1, 1)
        assert_equal(node1.getaddressmempool(address), [])
        assert_equal(node0.getrawtransaction(txid, 1)["vout"][0]["scriptPubKey"]["type"], "merkle_root")
        spends = [self.spend(payment, [n], [leaf]) for n, leaf in enumerate(["mldsa", "slhdsa", "ecdsa"])]
        for n, spend in enumerate(spends):
            self.send(n % 2, spend)
        self.sync_mempools()
        assert_equal(len(node1.getrawmempool()), 3)
        assert_equal([entry["satoshis"] for entry in node1.getaddressmempool(address)], [-(COIN // 10)] * 3)
        assert_equal(node1.getspentinfo({"txid": txid, "index": 0})["height"], -1)
        assert_equal(self.spender(spends[0]), address)
        block = self.generate(node0, 1)[0]
        for spend in spends:
            assert_equal(node1.getrawtransaction(spend.hash, 1, block)["confirmations"], 1)
        assert_equal(node1.getaddressmempool(address), [])
        assert_equal(self.indexed().getspentinfo({"txid": txid, "index": 0})["height"], node1.getblockcount())

        self.log.info("A spend of an unconfirmed payment to the tree is filed under its address")
        parent = self.pay(1)
        node1.sendrawtransaction(parent.serialize().hex())
        child = self.spend(parent, [0], ["ecdsa"])
        self.send(1, child)
        assert_equal(sorted(entry["satoshis"] for entry in node1.getaddressmempool(address)), [-(COIN // 10), COIN // 10])
        assert_equal(self.spender(child), address)
        self.sync_mempools()
        self.generate(node0, 1)
        assert_equal(node1.getaddressmempool(address), [])

        self.log.info("Spends that break a rule are refused with its reason")
        wrong_signature = self.spend(payment, [3], ["mldsa"])
        wrong_signature.wit[0][0] = bytes([wrong_signature.wit[0][0][0] ^ 1]) + wrong_signature.wit[0][0][1:]
        self.refused_from_peer(wrong_signature, f"{SCRIPT_FAILURE} (Invalid signature in a leaf script)", kept=False)
        wrong_path = self.spend(payment, [3], ["mldsa"])
        wrong_path.wit[0][2] = wrong_path.wit[0][2][:-1] + bytes([wrong_path.wit[0][2][-1] ^ 1])
        self.refused_from_peer(wrong_path, f"{SCRIPT_FAILURE} (Leaf script and path do not match the Merkle root)", kept=False)
        large_element = self.spend(payment, [3], ["mldsa"])
        large_element.wit[0] = [b"\x01" * 8001] + large_element.wit[0]
        self.refused_from_peer(large_element, f"{SCRIPT_FAILURE} (Push value size limit exceeded)", kept=False)
        large_item = self.spend(payment, [3], ["mldsa"])
        large_item.wit[0] = [b"\x01" * 16226] + large_item.wit[0]
        self.refused_from_peer(large_item, "bad-witness-size", kept=False)

        self.log.info("Spends through upgrade hooks, and too many ECDSA checks for the witness, are valid and not relayed")
        pubkey = self.ecdsa.get_pubkey().get_bytes()
        unknown_version = CScript([OP_RETURN])
        success = CScript([OP_RETURN, CScriptOp(0xc0)])
        dense = CScript([pubkey, OP_2DUP, OP_CHECKSIGVERIFY, OP_2DUP, OP_CHECKSIGVERIFY, OP_CHECKSIG])

        def dense_witness(tx, spent):
            message = leaf_signature_hash(tx, 0, spent, SIGHASH_ALL, dense, KEY_VERSION_ECDSA)
            return [self.ecdsa.sign_ecdsa(message) + bytes([SIGHASH_ALL]), bytes(dense), bytes([LEAF_VERSION | 1])]
        hooks = self.pay_to([merkle_root_script(leaf_hash(unknown_version, 0xc0)), merkle_root_script(leaf_hash(success)),
                             merkle_root_script(leaf_hash(dense))])
        node0.sendrawtransaction(hooks.serialize().hex())
        self.generate(node0, 1)
        for n, (stack_of, reason) in enumerate([
            (lambda tx, spent: [bytes(unknown_version), bytes([0xc1])], "Leaf version reserved for soft-fork upgrades"),
            (lambda tx, spent: [bytes(success), bytes([LEAF_VERSION | 1])], "OP_SUCCESSx reserved for soft-fork upgrades"),
            (dense_witness, "Too many ECDSA signature checks for the size of the witness"),
        ]):
            tx = self.spend_with(hooks, n, stack_of)
            self.refused_from_peer(tx, f"{NON_STANDARD} ({reason})", kept=True)
            self.mine([tx])

        self.log.info("An output below 1,242 duffs is dust")
        self.refused(self.pay(1, 1241), "dust")
        assert_equal(node0.testmempoolaccept([self.pay(1, 1242).serialize().hex()])[0]["allowed"], True)

        self.log.info("A block with a transaction of the mempool and another witness has its scripts checked again")
        self.disconnect_nodes(0, 1)
        valid = self.spend(payment, [3], ["mldsa"])
        self.send(0, valid)
        block = block_from_template(node1, [wrong_signature])
        assert_equal(wrong_signature.sha256, valid.sha256)
        with node0.assert_debug_log([f"failed with {SCRIPT_FAILURE} (Invalid signature in a leaf script)"]):
            self.give(block)
            self.wait_until(lambda: self.tip_status(node0, block) == ["invalid"])
        assert valid.hash in node0.getrawmempool()
        self.connect_nodes(0, 1)
        self.generate(node0, 1)
        assert_equal(node1.gettxout(payment.hash, 3, include_mempool=False), None)

        self.log.info("RPC names the output type and gives its address")
        decoded = node0.decodescript(self.output.hex())
        assert_equal(decoded["type"], "merkle_root")
        address = decoded["address"]
        assert address.startswith("tdash1x") and address == address.lower()
        assert_equal(node0.validateaddress(address.upper())["scriptPubKey"], self.output.hex())
        assert_equal(node0.getrawtransaction(txid, 1)["vout"][0]["scriptPubKey"]["address"], address)
        assert "p2sh" not in decoded


if __name__ == '__main__':
    PqOutputsTest().main()
