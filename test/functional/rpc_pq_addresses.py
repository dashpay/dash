#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A post-quantum address in every RPC that takes an address.

On a chain whose rules do not schedule post-quantum outputs, which is every
chain until a release schedules them, the node answers as it does without
this code: the string is not an address and the script is not a type.

On a chain where the outputs are active the address is one. Every RPC that
takes an address gets it and returns a result or an ordinary error; none
may end the node, which the address index RPCs once did.
"""

import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import time
from decimal import Decimal

from test_framework.address import program_to_witness
from test_framework.authproxy import JSONRPCException
from test_framework.descriptors import descsum_create
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, hash256, msg_isdlock
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet_util import generate_keypair

WINDOW = 10
PQ_ARGS = [f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0"]
SPORK_KEY = "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"
ROOT = bytes(range(32))
PQ_SCRIPT = "5220" + ROOT.hex()
# The address of ROOT on regtest: version 2 and the Merkle root, in Bech32m
PQ_ADDRESS = program_to_witness(2, ROOT)


class PQAddressRPCTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 3
        # Node 0 runs with no post-quantum option at all. Nodes 1 and 2 schedule the outputs,
        # node 2 with the indexes that take addresses.
        # (the first node's chain can never activate pqai2: mainnet and testnet as they are)
        # (the first two may turn InstantSend on)
        self.extra_args = [["-vbparams=pqai2:-2:0", SPORK_KEY], PQ_ARGS + [SPORK_KEY], PQ_ARGS + ["-addressindex", "-spentindex", "-timestampindex", "-txindex", "-reindex"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # The first node is on a chain of its own: its rules differ
        self.setup_nodes()
        self.wait_until(lambda: self.nodes[2].getblockcount() == self.nodes[1].getblockcount())
        self.connect_nodes(1, 2)

    def every_address_rpc(self, node, address):
        """Every RPC that takes an address, called with the given one. Returns {name: result or error}."""
        now = int(time.time())
        proposal = {"name": "pq", "type": 1, "start_epoch": now, "end_epoch": now + 10**7, "payment_amount": 1,
                    "payment_address": address, "url": "https://dash.org"}
        proposal_hex = json.dumps(proposal).encode().hex()
        paying = CTransaction()
        paying.nVersion = 2
        paying.vout = [CTxOut(COIN, bytes.fromhex(PQ_SCRIPT))]
        bls = node.bls("generate")["public"]
        legacy = node.getnewaddress()
        calls = [
            ("validateaddress", [address]),
            ("getaddressinfo", [address]),
            ("getaddressbalance", [address]),
            ("getaddressbalance", [{"addresses": [address]}]),
            ("getaddressutxos", [{"addresses": [address]}]),
            ("getaddressdeltas", [{"addresses": [address]}]),
            ("getaddresstxids", [{"addresses": [address]}]),
            ("getaddressmempool", [{"addresses": [address]}]),
            ("createrawtransaction", [[], {address: 1}]),
            ("createpsbt", [[], {address: 1}]),
            ("walletcreatefundedpsbt", [[], {address: 1}]),
            ("fundrawtransaction", [paying.serialize().hex()]),
            ("fundrawtransaction", [node.createrawtransaction([], {legacy: 1}), {"changeAddress": address}]),
            ("sendtoaddress", [address, 1]),
            ("sendmany", ["", {address: 1}]),
            ("send", [{address: 1}]),
            ("getreceivedbyaddress", [address]),
            ("listreceivedbyaddress", [0, True, True, address]),
            ("listunspent", [0, 9999999, [address]]),
            ("setlabel", [address, "label"]),
            ("signmessage", [address, "message"]),
            ("verifymessage", [address, "aW52YWxpZA==", "message"]),
            ("dumpprivkey", [address]),
            ("importaddress", [address]),
            ("getdescriptorinfo", [f"addr({address})"]),
            ("deriveaddresses", [f"addr({address})#00000000"]),
            ("scantxoutset", ["start", [f"addr({address})"]]),
            ("importdescriptors", [[{"desc": f"addr({address})#00000000", "timestamp": "now"}]]),
            ("generatetoaddress", [1, address]),
            ("generateblock", [address, []]),
            ("gobject", ["check", proposal_hex]),
            ("protx", ["register_fund", address, ["127.0.0.1:19999"], legacy, bls, legacy, 0, legacy]),
            ("protx", ["register_fund", legacy, ["127.0.0.1:19999"], address, bls, legacy, 0, legacy]),
            ("protx", ["register_fund", legacy, ["127.0.0.1:19999"], legacy, bls, address, 0, legacy]),
            ("protx", ["register_fund", legacy, ["127.0.0.1:19999"], legacy, bls, legacy, 0, address]),
            ("protx", ["register_fund", legacy, ["127.0.0.1:19999"], legacy, bls, legacy, 0, legacy, address]),
            ("decodescript", [PQ_SCRIPT]),
            ("decoderawtransaction", [paying.serialize().hex()]),
        ]
        results = {}
        for name, args in calls:
            key = name if name not in results else f"{name}#{sum(1 for k in results if k.split('#')[0] == name)}"
            # The framework wants block generation to go through its own helpers; not here
            kwargs = {"invalid_call": False} if name.startswith("generate") else {}
            try:
                results[key] = getattr(node, name)(*args, **kwargs)
            except JSONRPCException as e:
                results[key] = e
            # Whatever the answer was, the node is there to give the next one
            assert_equal(node.getblockcount(), node.getblockcount())
        return results

    def wallet_file(self, node, name):
        """The file of a wallet of this node, which is in the directory for wallets if the node has one."""
        return next(path for path in (base / name / "wallet.dat" for base in (node.wallets_path, node.chain_path)) if path.exists())

    def load_without_mnemonic(self, node, name):
        """The warnings with which a descriptor wallet that holds the keys of the node's wallet, but no mnemonic, is loaded."""
        node.createwallet(wallet_name=name, blank=True)
        bare = node.get_wallet_rpc(name)
        source = node.get_wallet_rpc(self.default_wallet_name)
        imported = bare.importdescriptors([{"desc": d["desc"], "timestamp": "now", "active": True, "internal": d["internal"]}
                                           for d in source.listdescriptors(True)["descriptors"] if d["active"]])
        assert all(result["success"] for result in imported)
        bare.unloadwallet()
        warnings = node.loadwallet(name).get("warnings", [])
        bare.unloadwallet()
        return warnings

    def run_test(self):
        dormant, active, indexed = self.nodes

        self.log.info("Without a schedule the node answers as it did before: no such address, no such script type")
        assert "pqai2" not in dormant.getdeploymentinfo()["deployments"]
        assert_equal(dormant.getpqinfo()["active"], False)
        results = self.every_address_rpc(dormant, PQ_ADDRESS)
        assert_equal(results["validateaddress"]["isvalid"], False)
        assert "address" not in results["validateaddress"]
        assert_equal(results["decodescript"]["type"], "nonstandard")
        assert "address" not in results["decodescript"]
        assert_equal(results["decodescript"]["asm"], f"2 {ROOT.hex()}")
        vout = results["decoderawtransaction"]["vout"][0]["scriptPubKey"]
        assert_equal(vout["type"], "nonstandard")
        assert "address" not in vout
        # The wallet pays the script, as it pays any script it is handed in a raw transaction
        assert isinstance(results["fundrawtransaction"], dict)
        # Everything else takes the string for what it is: not an address
        for name, result in results.items():
            if name in ("validateaddress", "decodescript", "decoderawtransaction", "fundrawtransaction", "importdescriptors"):
                continue
            assert isinstance(result, JSONRPCException), f"{name} returned {result}"
        assert_equal(results["importdescriptors"][0]["success"], False)
        assert_equal(results["createrawtransaction"].error["message"], f"Invalid Dash address: {PQ_ADDRESS}")
        assert_equal(results["createrawtransaction"].error["code"], -5)
        assert_equal(results["getaddressinfo"].error["code"], -5)
        assert_equal(results["getaddressbalance"].error, {"code": -5, "message": "Invalid address"})
        assert_equal(results["sendtoaddress"].error["code"], -5)
        assert_equal(results["generatetoaddress"].error, {"code": -5, "message": "Error: Invalid address"})
        # Such a script's dust threshold is that of any other script: 1000 duffs are paid
        small = CTransaction()
        small.nVersion = 2
        small.vout = [CTxOut(1000, bytes.fromhex(PQ_SCRIPT))]
        assert "hex" in dormant.fundrawtransaction(small.serialize().hex())
        # A signature for a coin at such a script is checked as develop checks it
        privkey, _ = generate_keypair(wif=True)
        spend = CTransaction()
        spend.nVersion = 2
        spend.vin = [CTxIn(COutPoint(int("11" * 32, 16), 0))]
        spend.vout = [CTxOut(COIN // 2, bytes.fromhex("51"))]
        signed = dormant.signrawtransactionwithkey(spend.serialize().hex(), [privkey], [{"txid": "11" * 32, "vout": 0, "scriptPubKey": PQ_SCRIPT, "amount": 1}])
        assert_equal(signed["errors"][0]["error"], "Stack size must be exactly one after execution")
        # A legacy address gets the errors it always got from the address index RPCs
        assert_raises_rpc_error(-1, "Address index is not enabled", dormant.getaddressbalance, dormant.getnewaddress())
        assert_equal(dormant.getblockcount(), 200)

        self.log.info("An InstantSend lock of an epoch other than 0 is ignored, unscored, until a retirement is foreseen")
        # Such a lock exists only once the tripwire proof is in the chain (the retirement epoch), as
        # on develop, which knows no version 2. Either node takes up the lock of epoch 0 the peer
        # sends after it, so the peer is still connected.
        genesis = int(dormant.getblockhash(0), 16)
        inputs = [COutPoint(int("22" * 32, 16), 0)]
        of_epoch_0 = msg_isdlock(1, inputs, int("33" * 32, 16), genesis, b"\x01" * 96)
        of_epoch_1 = msg_isdlock(2, inputs, int("33" * 32, 16), genesis, b"\x01" * 96, epoch=1)

        def lock_hash(lock):
            return hash256(lock.serialize())[::-1].hex()

        for node in (dormant, active):
            node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
            self.wait_until(lambda: node.spork("show")["SPORK_2_INSTANTSEND_ENABLED"] == 0)
            taken = [f"islock={lock_hash(of_epoch_0)}: received islock"]
            ignored = [f"islock={lock_hash(of_epoch_1)}: received islock", "Misbehaving"]
            with node.assert_debug_log(taken, unexpected_msgs=ignored, timeout=10):
                peer = node.add_p2p_connection(P2PInterface())
                peer.send_message(of_epoch_1)
                peer.send_and_ping(of_epoch_0)
            assert peer.is_connected
            node.disconnect_p2ps()
            # (off again: with no masternodes to lock them, payments would wait to be mined)
            node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 4070908800)
            self.wait_until(lambda: node.spork("show")["SPORK_2_INSTANTSEND_ENABLED"] == 4070908800)

        self.log.info("With a schedule the address is one before activation, and the wallet does not pay it yet")
        assert_equal(active.getpqinfo()["active"], False)
        assert_equal(active.validateaddress(PQ_ADDRESS)["isvalid"], True)
        # It is a witness program of version 2, and no other address is described as one
        described = active.validateaddress(PQ_ADDRESS)
        assert_equal((described["iswitness"], described["witness_version"], described["witness_program"]), (True, 2, PQ_SCRIPT[4:]))
        assert "iswitness" not in active.validateaddress(active.getnewaddress())
        # A script of that form can be spent by anyone until the outputs are active. Asked about
        # one, the node says what a node without a schedule says: no type and no address.
        paying = CTransaction()
        paying.nVersion = 2
        paying.vout = [CTxOut(COIN, bytes.fromhex(PQ_SCRIPT))]
        assert_equal(active.decodescript(PQ_SCRIPT), dormant.decodescript(PQ_SCRIPT))
        assert_equal(active.decodescript(PQ_SCRIPT)["type"], "nonstandard")
        # (a node with a schedule knows of witnesses, and gives every transaction a weight)
        decoded = active.decoderawtransaction(paying.serialize().hex())
        assert_equal((decoded.pop("vsize"), decoded.pop("weight")), (decoded["size"], 4 * decoded["size"]))
        assert_equal(decoded, dormant.decoderawtransaction(paying.serialize().hex()))
        assert "address" not in active.decoderawtransaction(paying.serialize().hex())["vout"][0]["scriptPubKey"]
        assert_raises_rpc_error(-6, "Post-quantum outputs are not active on this chain", active.sendtoaddress, PQ_ADDRESS, 1)
        assert_raises_rpc_error(-5, "Post-quantum outputs are not active on this chain", active.generatetoaddress, 1, PQ_ADDRESS, invalid_call=False)
        assert_raises_rpc_error(-5, "Post-quantum outputs are not active on this chain", active.generateblock, PQ_ADDRESS, [], invalid_call=False)
        # The wallet makes no post-quantum key before that, by any call
        assert_raises_rpc_error(-4, "Post-quantum outputs are not active on this chain", active.pqgetnewaddress)
        assert_raises_rpc_error(-4, "Post-quantum outputs are not active on this chain", active.pqkeypoolrefill, "shrincs", 3)
        # A wallet without a mnemonic is loaded as before, with no word of post-quantum addresses
        for node in (dormant, active):
            assert_equal(self.load_without_mnemonic(node, "no_mnemonic"), [])

        self.log.info("With the outputs active, every RPC that takes an address takes this one or says why not")
        while not active.getpqinfo()["active"]:
            self.generate(active, 1, sync_fun=lambda: self.sync_blocks([active, indexed]))
        # Now that wallet is told it can have none
        assert any("mnemonic" in warning for warning in active.loadwallet("no_mnemonic")["warnings"])
        active.unloadwallet("no_mnemonic")
        for node in (active, indexed):
            results = self.every_address_rpc(node, PQ_ADDRESS)
            self.sync_blocks([active, indexed])
            assert_equal(results["validateaddress"]["isvalid"], True)
            assert_equal(results["validateaddress"]["scriptPubKey"], PQ_SCRIPT)
            assert_equal(results["getaddressinfo"]["ismine"], False)
            assert_equal(results["decodescript"]["type"], "pqmerkleroot")
            assert_equal(results["decodescript"]["address"], PQ_ADDRESS)
            assert_equal(results["decoderawtransaction"]["vout"][0]["scriptPubKey"]["address"], PQ_ADDRESS)
            # The address index takes it, where there is one
            for name in ("getaddressbalance", "getaddressbalance#1", "getaddressutxos", "getaddressdeltas", "getaddresstxids", "getaddressmempool"):
                if node is indexed:
                    assert not isinstance(results[name], JSONRPCException), f"{name}: {results[name]}"
                else:
                    assert_equal(results[name].error, {"code": -1, "message": "Address index is not enabled. Start with -addressindex to enable."})
            # Paying it works by every route
            for name in ("createrawtransaction", "createpsbt", "walletcreatefundedpsbt", "fundrawtransaction", "fundrawtransaction#1",
                         "sendtoaddress", "sendmany", "send", "generatetoaddress", "generateblock", "getdescriptorinfo",
                         "listunspent", "scantxoutset"):
                assert not isinstance(results[name], JSONRPCException), f"{name}: {results[name]}"
            # It is not this wallet's
            assert_equal(results["getreceivedbyaddress"].error["message"], "Address not found in wallet")
            # There is no key behind it to sign or to own a masternode with
            assert_equal(results["signmessage"].error["message"], "Address does not refer to key")
            assert_equal(results["verifymessage"].error["message"], "Address does not refer to key")
            for name in ("protx", "protx#1", "protx#2", "protx#3", "protx#4", "dumpprivkey", "importaddress", "setlabel"):
                assert isinstance(results[name], JSONRPCException) or name == "setlabel", f"{name}: {results[name]}"
            # A proposal may pay it
            assert_equal(results["gobject"]["Object status"], "OK")
        # The descriptor of the address round trips
        descriptor = descsum_create(f"addr({PQ_ADDRESS})")
        assert_equal(active.deriveaddresses(descriptor), [PQ_ADDRESS])
        assert_equal(active.getdescriptorinfo(f"addr({PQ_ADDRESS})")["descriptor"], descriptor)
        # What was paid to it is found by a scan of the UTXO set
        self.generate(active, 1, sync_fun=lambda: self.sync_blocks([active, indexed]))
        scan = indexed.scantxoutset("start", [descriptor])
        assert scan["total_amount"] > Decimal(3)
        assert all(u["scriptPubKey"] == PQ_SCRIPT for u in scan["unspents"])
        # and the address index has the same outputs
        assert_equal({(u["txid"], u["outputIndex"], u["satoshis"]) for u in indexed.getaddressutxos(PQ_ADDRESS)},
                     {(u["txid"], u["vout"], int(u["amount"] * COIN)) for u in scan["unspents"]})
        assert_equal(indexed.getaddressbalance(PQ_ADDRESS)["balance"], int(scan["total_amount"] * COIN))

        self.log.info("The scan of a UTXO snapshot that a chain needs before it schedules the outputs finds the same")
        snapshot = indexed.datadir_path / "utxo.dat"
        indexed.dumptxoutset(str(snapshot))
        scanner = self.config["environment"]["SRCDIR"] + "/contrib/pqsig/scan_utxo_snapshot.py"
        lines = subprocess.run([sys.executable, scanner, str(snapshot)], check=True, capture_output=True, text=True).stdout.splitlines()
        found = len(scan["unspents"])
        assert_equal({line.split()[0] for line in lines[:found]}, {f"{u['txid']}:{u['vout']}" for u in scan["unspents"]})
        assert_equal(sum(Decimal(line.split()[3]) for line in lines[:found]), scan["total_amount"])
        base = indexed.getbestblockhash()
        coins = indexed.gettxoutsetinfo()["txouts"]
        assert_equal(lines[found], f"{found} outputs with an OP_2 <32 bytes> script, {scan['total_amount']:.8f} in all, among {coins} coins at block {base}")
        # The file does not say which network it is of: the operator is given the block to compare
        assert f"SCANNED: a snapshot made at block {base}; its newest coin is of height {indexed.getblockcount()}." in lines[found + 1:]
        # The evo section after the coins is not read, and a file without it is scanned alike
        whole = snapshot.read_bytes()
        coins_only = whole[:whole.index((0x004f564548534144).to_bytes(8, "little"))]
        damaged = indexed.datadir_path / "utxo-damaged.dat"
        damaged.write_bytes(coins_only)
        assert_equal(subprocess.run([sys.executable, scanner, str(damaged)], check=True, capture_output=True, text=True).stdout.splitlines(), lines)
        # A file that is cut short, or has more than that section after its coins, is an error and gives no list
        for content, message in ((coins_only[:-5], f"is cut short: it announces {coins} coins and ends in coin {coins}"),
                                 (coins_only[:len(coins_only) // 2], "is cut short"),
                                 (whole[:20], "is too short to be a snapshot"),
                                 (coins_only + b"\x00", f"is longer than the {coins} coins it announces, and what follows them is no evo section")):
            damaged.write_bytes(content)
            result = subprocess.run([sys.executable, scanner, str(damaged)], capture_output=True, text=True)
            assert_equal((result.returncode, result.stdout), (1, ""))
            assert message in result.stderr, result.stderr
        result = subprocess.run([sys.executable, scanner, str(indexed.datadir_path / "none.dat")], capture_output=True, text=True)
        assert_equal((result.returncode, result.stdout), (1, ""))
        assert "cannot read" in result.stderr and "Traceback" not in result.stderr, result.stderr
        # As one command, which has the node write the snapshot, with the chain, the block and
        # its height for the operator to compare. Not into a directory that is kept in memory
        # unless the operator says so.
        cli = [self.options.bitcoincli, f"-datadir={indexed.datadir_path}"]
        on_disk = dict(os.environ, TMPDIR=str(indexed.datadir_path))
        mounts = pathlib.Path("/proc/self/mounts")
        if mounts.exists() and any(line.split()[1:3] == ["/dev/shm", "tmpfs"] for line in mounts.read_text(encoding="utf8").splitlines()):
            result = subprocess.run([sys.executable, scanner, "--dump"] + cli, capture_output=True, text=True, env=dict(os.environ, TMPDIR="/dev/shm"))
            assert_equal((result.returncode, result.stdout), (1, ""))
            assert "is kept in memory (tmpfs)" in result.stderr, result.stderr
            on_disk = dict(os.environ, TMPDIR="/dev/shm")
        dumped = subprocess.run([sys.executable, scanner, "--allow-tmpfs", "--dump"] + cli, check=True, capture_output=True, text=True, env=on_disk).stdout.splitlines()
        assert_equal(dumped[:found + 1], lines[:found + 1])
        assert f'SCANNED: chain "regtest", block {base}, height {indexed.getblockcount()}.' in dumped[found + 1:]
        assert_equal(list(pathlib.Path(on_disk["TMPDIR"]).glob("pq-utxo-scan-*")), [])
        # A masternode validates and signs nothing while it writes a snapshot: not there
        answers_anything = [sys.executable, "-c", "pass"]
        result = subprocess.run([sys.executable, scanner, "--dump"] + answers_anything, capture_output=True, text=True)
        assert_equal((result.returncode, result.stdout), (1, ""))
        assert "This node is a masternode" in result.stderr, result.stderr
        assert_equal(subprocess.run([sys.executable, scanner], capture_output=True).returncode, 2)
        assert_equal(subprocess.run([sys.executable, scanner, "--dump"], capture_output=True).returncode, 2)

        self.log.info("What the wallet knows of its post-quantum addresses does not depend on how far the node's chain has come")
        labelled = active.pqgetnewaddress("pqlabel")
        active.sendtoaddress(labelled, 1)
        self.generate(active, 1, sync_fun=self.no_op)
        height = active.getblockcount()
        # While the node goes through its blocks again, the outputs are not active at its tip
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.wait_until(lambda: active.getblockcount() == height)
        assert_equal(list(active.getaddressesbylabel("pqlabel")), [labelled])
        assert_equal(active.getaddressinfo(labelled)["labels"], ["pqlabel"])
        assert_equal(active.getreceivedbyaddress(labelled), 1)
        assert labelled in [entry["address"] for entry in active.listreceivedbyaddress(0, True, True)]
        # A finished PSBT that spends it is final here; a node without a schedule checks its input as develop does
        coin = active.listunspent(1, 9999999, [labelled])[0]
        psbt = active.walletcreatefundedpsbt([coin], {active.getnewaddress(): Decimal("0.5")}, 0, {"add_inputs": False})["psbt"]
        signed = active.walletprocesspsbt(psbt)
        assert_equal(signed["complete"], True)
        assert_equal(active.analyzepsbt(signed["psbt"])["inputs"][0]["is_final"], True)
        assert_equal(dormant.analyzepsbt(signed["psbt"])["inputs"][0]["is_final"], False)

        self.log.info("A wallet that avoids reuse marks a post-quantum address as spent from, and leaves what arrives there later")
        active.createwallet(wallet_name="avoids", avoid_reuse=True)
        avoids = active.get_wallet_rpc("avoids")
        funder = active.get_wallet_rpc(self.default_wallet_name)
        paid_twice = avoids.pqgetnewaddress()
        first, second = (funder.sendtoaddress(paid_twice, 1), funder.sendtoaddress(paid_twice, 2))
        self.generate(active, 1, sync_fun=self.no_op)
        assert_equal(sorted((u["amount"], u["reused"]) for u in avoids.listunspent()), [(1, False), (2, False)])
        assert_equal((avoids.getbalances()["mine"]["trusted"], avoids.getbalances()["mine"]["used"]), (3, 0))
        coin = next({"txid": u["txid"], "vout": u["vout"]} for u in avoids.listunspent() if u["txid"] == first)
        spend = avoids.signrawtransactionwithwallet(avoids.createrawtransaction([coin], {funder.getnewaddress(): Decimal("0.999")}))
        assert spend["complete"]
        active.sendrawtransaction(spend["hex"])
        # The other coin at that address is one at a reused address from the moment the wallet has the spend
        assert_equal([(u["txid"], u["amount"], u["reused"]) for u in avoids.listunspent(0)], [(second, 2, True)])
        self.generate(active, 1, sync_fun=self.no_op)
        assert_equal((avoids.getbalances()["mine"]["trusted"], avoids.getbalances()["mine"]["used"]), (0, 2))
        assert_equal(avoids.getbalance(), 0)
        assert_equal(avoids.getbalance(avoid_reuse=False), 2)
        # It is not spent unless the caller says so, and neither is what arrives there afterwards
        assert_raises_rpc_error(-6, "Insufficient funds", avoids.sendtoaddress, funder.getnewaddress(), 1)
        funder.sendtoaddress(paid_twice, 4)
        self.generate(active, 1, sync_fun=self.no_op)
        assert_equal(sorted((u["amount"], u["reused"]) for u in avoids.listunspent()), [(2, True), (4, True)])
        assert_equal((avoids.getbalances()["mine"]["trusted"], avoids.getbalances()["mine"]["used"]), (0, 6))
        # An address that was not spent from is not touched by any of that
        fresh = avoids.pqgetnewaddress()
        funder.sendtoaddress(fresh, 5)
        self.generate(active, 1, sync_fun=self.no_op)
        assert_equal((avoids.getbalances()["mine"]["trusted"], avoids.getbalances()["mine"]["used"]), (5, 6))
        assert_equal([u["reused"] for u in avoids.listunspent() if u["address"] == fresh], [False])
        # A caller who says so spends what is at the reused address: more than the other address holds
        avoids.sendtoaddress(address=funder.getnewaddress(), amount=8, avoid_reuse=False)
        assert sum(u["amount"] for u in avoids.listunspent(0) if u.get("address") == paid_twice) < 6
        funder.sendtoaddress(paid_twice, 1)
        self.generate(active, 1, sync_fun=self.no_op)
        avoids.unloadwallet()
        # The mark is kept under the root of the address's script tree, not under the address as
        # it is written: no record of the wallet file holds the address as text for it
        database = sqlite3.connect(f"file:{self.wallet_file(active, 'avoids')}?mode=ro", uri=True)
        try:
            records = [(bytes(key), bytes(value)) for key, value in database.execute("SELECT key, value FROM main")]
        finally:
            database.close()
        root = bytes.fromhex(active.validateaddress(paid_twice)["scriptPubKey"])[2:]
        assert_equal(len(root), 32)
        assert_equal([value for key, value in records if key == b"\x0bpqspentfrom" + root], [b"\x01"])
        assert not any(paid_twice.encode() in key and key.endswith(b"\x04used") for key, _ in records)
        # and is there when the wallet is loaded again
        active.loadwallet("avoids")
        at_the_reused_address = [u["reused"] for u in avoids.listunspent(0) if u.get("address") == paid_twice]
        assert at_the_reused_address and all(at_the_reused_address)
        avoids.unloadwallet()

        self.log.info("A wallet file with copies of a key's record at indexes no wallet reaches is loaded without them, and a payment to the key's address is taken as any other")
        active.createwallet("farindex")
        damaged = active.get_wallet_rpc("farindex")
        address = damaged.pqgetnewaddress()
        damaged.unloadwallet()
        prefix = b"\x05pqkey"
        database = sqlite3.connect(self.wallet_file(active, "farindex"))
        try:
            key_records = [(bytes(key), bytes(value)) for key, value in database.execute("SELECT key, value FROM main") if bytes(key).startswith(prefix)]
            first_key, first_record = next((key, value) for key, value in key_records if key[len(prefix) + 1:] == bytes(4))
            for index in (2**32 - 1, 2**31):
                database.execute("INSERT INTO main (key, value) VALUES (?, ?)", (first_key[:len(prefix) + 1] + index.to_bytes(4, "little"), first_record))
            database.commit()
        finally:
            database.close()
        with active.assert_debug_log([f"address {2**32 - 1}: no wallet has that many addresses", f"address {2**31}: no wallet has that many addresses"]):
            active.loadwallet("farindex")
        funder.sendtoaddress(address, 1)
        # The wallet goes through the payment and answers: it does not count up to an index that is not there
        self.wait_until(lambda: damaged.getbalances()["mine"]["untrusted_pending"] == 1, timeout=30)
        self.generate(active, 1, sync_fun=self.no_op)
        assert_equal(damaged.getbalance(), 1)
        # and the coin is with the record that signs for it
        (coin,) = damaged.listunspent()
        assert damaged.signrawtransactionwithwallet(damaged.createrawtransaction([coin], {funder.getnewaddress(): Decimal("0.999")}))["complete"]
        assert_equal(damaged.pqgetnewaddress() == address, False)
        damaged.unloadwallet()


if __name__ == '__main__':
    PQAddressRPCTest().main()
