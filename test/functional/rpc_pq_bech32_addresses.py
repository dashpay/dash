#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The Bech32m form of a post-quantum address.

A post-quantum output is OP_2 <32-byte root>, and its address is BIP 350's
for that script under the chain's own prefix: "dsrt" on regtest. A node prints
that form and no other, in lower case, and reads it in lower or upper case.
Nothing but version 2 with 32 bytes is an address.

On a chain without a schedule for the outputs the string is not an address.
With a schedule it is one, and it can be paid once the outputs are active.

rpc_pq_addresses.py calls every RPC that takes an address with one address of
this form; this test is about the form.
"""

import json
import shutil
import sqlite3
import time
from decimal import Decimal

from test_framework.address import byte_to_base58, program_to_witness
from test_framework.descriptors import descsum_create
from test_framework.segwit_addr import Encoding, bech32_encode, convertbits, decode_segwit_address, encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error

WINDOW = 10
PQ_ARGS = [f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0"]
HRP = "dsrt"
ROOT = bytes(range(32))
PQ_SCRIPT = "5220" + ROOT.hex()
# The vectors of the design note, which the reference code of BIP 350 gave
PQ_ADDRESS = "dsrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sc02u38"
PQ_ADDRESS_TESTNET = "tds1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0shvtjt9"
PQ_ADDRESS_MAINNET = "ds1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sk4e462"
# The Base58 form that test builds gave these addresses before: no address on any chain
PQ_ADDRESS_BASE58 = byte_to_base58(bytes([91]) + ROOT, 181)
PLATFORM_ADDRESS = "tdash1krma5z3ttj75la4m93xcndna9ullamq9y5fzq2j7"
NOT_IN_USE = "Post-quantum addresses are not in use on this chain"
NOT_ACTIVE = "Post-quantum outputs are not active on this chain"


def raw_address(version, program, *, encoding=Encoding.BECH32M, hrp=HRP):
    """A string that is well-formed down to its checksum, whatever it says."""
    return bech32_encode(encoding, hrp, [version] + convertbits(list(program), 8, 5))


def substituted(address, *positions):
    chars = list(address)
    for position in positions:
        chars[position] = "p" if chars[position] == "q" else "q"
    return "".join(chars)


class PQBech32AddressTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 3
        # Node 0 has no schedule for the outputs. Nodes 1 and 2 have one.
        self.extra_args = [["-vbparams=pqai2:-2:0"], PQ_ARGS, PQ_ARGS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # The first node is on a chain of its own: its rules differ
        self.setup_nodes()
        self.connect_nodes(1, 2)

    def check_invalid(self, node, address, error, locations=None):
        result = node.validateaddress(address)
        assert_equal(result, {"isvalid": False, "error_locations": locations or [], "error": error})

    def check_malformed(self, node):
        """What is refused whatever the chain's rules say, and why."""
        assert_equal(PQ_ADDRESS, program_to_witness(2, ROOT))
        self.check_invalid(node, substituted(PQ_ADDRESS, 30), "Invalid Bech32m checksum", [30])
        self.check_invalid(node, substituted(PQ_ADDRESS, 30, 58), "Invalid Bech32m checksum", [30, 58])
        self.check_invalid(node, substituted(PQ_ADDRESS, 30).upper(), "Invalid Bech32m checksum", [30])
        self.check_invalid(node, PQ_ADDRESS[:20] + PQ_ADDRESS[20].upper() + PQ_ADDRESS[21:], "Invalid character or mixed case", [20])
        self.check_invalid(node, PQ_ADDRESS[:-1] + "b", "Invalid Base 32 character", [63])
        # A character that is missing is found, though not where
        assert_equal(node.validateaddress(PQ_ADDRESS[:5] + PQ_ADDRESS[6:])["error"], "Invalid checksum")
        self.check_invalid(node, HRP + "1", "Invalid separator position", [4])
        self.check_invalid(node, HRP + "1" + "q" * 86, "Bech32 string too long", [90])
        # Version 2 with 32 bytes is the only address of this form
        self.check_invalid(node, raw_address(0, ROOT), "Version 0 programs do not exist on Dash")
        self.check_invalid(node, raw_address(0, ROOT[:20]), "Version 0 programs do not exist on Dash")
        for version in (1, 3, 16):
            self.check_invalid(node, raw_address(version, ROOT), f"Unsupported Bech32m address program version ({version})")
        self.check_invalid(node, raw_address(17, ROOT), "Invalid Bech32m address program version")
        self.check_invalid(node, raw_address(2, ROOT[:20]), "Invalid program size for a version 2 address (20 bytes, must be 32)")
        self.check_invalid(node, raw_address(2, ROOT + b"\x00"), "Invalid program size for a version 2 address (33 bytes, must be 32)")
        self.check_invalid(node, raw_address(2, ROOT[:1]), "Invalid Bech32m address program size (1 byte)")
        self.check_invalid(node, raw_address(2, ROOT + ROOT[:9]), "Invalid Bech32m address program size (41 bytes)")
        for encoding in (Encoding.BECH32, Encoding.BECH32M):
            self.check_invalid(node, bech32_encode(encoding, HRP, []), "Empty Bech32 data section")
        data = [2] + convertbits(list(ROOT), 8, 5)
        self.check_invalid(node, bech32_encode(Encoding.BECH32M, HRP, data[:-1] + [data[-1] | 1]), "Invalid padding in Bech32m data section")
        self.check_invalid(node, bech32_encode(Encoding.BECH32M, HRP, data + [0, 0]), "Invalid padding in Bech32m data section")
        # BIP 173's checksum is for version 0 alone
        for version in (1, 2, 16):
            self.check_invalid(node, raw_address(version, ROOT, encoding=Encoding.BECH32), "Dash Core addresses require the Bech32m checksum")
        # Version 0 with it is what a library for another coin writes for OP_0 and 20 or 32 bytes
        for program in (ROOT[:20], ROOT):
            self.check_invalid(node, raw_address(0, program, encoding=Encoding.BECH32), "Version 0 programs do not exist on Dash")
        # An address of another network, or of another coin
        for address, hrp in ((PQ_ADDRESS_MAINNET, "ds"), (PQ_ADDRESS_TESTNET, "tds"),
                             ("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "bc")):
            self.check_invalid(node, address, f"Invalid or unsupported prefix for Bech32m address (expected {HRP}, got {hrp}).")
            self.check_invalid(node, address.upper(), f"Invalid or unsupported prefix for Bech32m address (expected {HRP}, got {hrp}).")
        # A Platform address is one, and is not an address of this chain
        platform = node.validateaddress(PLATFORM_ADDRESS)
        assert_equal((platform["isvalid"], platform["isplatform"], platform["address"]), (True, True, PLATFORM_ADDRESS))
        # The address that says what it pays in the same characters under Platform's prefix is not a Platform address
        self.check_invalid(node, raw_address(2, ROOT, hrp="tdash"), "Invalid Platform address payload length")

    def run_test(self):
        dormant, node, other = self.nodes

        self.log.info("Without a schedule the string is not an address, and the node says why")
        assert "pqai2" not in dormant.getdeploymentinfo()["deployments"]
        for address in (PQ_ADDRESS, PQ_ADDRESS.upper()):
            self.check_invalid(dormant, address, NOT_IN_USE)
            assert_raises_rpc_error(-5, f"Invalid Dash address: {address}", dormant.createrawtransaction, [], {address: 1})
            assert_raises_rpc_error(-5, "Invalid Dash address", dormant.sendtoaddress, address, 1)
            assert_raises_rpc_error(-5, "Invalid Dash address", dormant.sendmany, "", {address: 1})
            assert_raises_rpc_error(-5, NOT_IN_USE, dormant.getaddressinfo, address)
            assert_raises_rpc_error(-5, "Error: Invalid address", dormant.generatetoaddress, 1, address, invalid_call=False)
            assert_raises_rpc_error(-5, "Address is not valid", dormant.getdescriptorinfo, f"addr({address})")
            assert_raises_rpc_error(-5, "Invalid Dash address", dormant.setlabel, address, "label")
        self.check_invalid(dormant, PQ_ADDRESS_BASE58, "Invalid checksum or length of Base58 address (P2PKH or P2SH)")
        assert_equal(dormant.decodescript(PQ_SCRIPT)["type"], "nonstandard")
        assert "address" not in dormant.decodescript(PQ_SCRIPT)
        self.check_malformed(dormant)
        assert_equal(dormant.getblockcount(), 200)

        self.log.info("With a schedule it is an address before the outputs are active, and nothing pays it yet")
        assert_equal(node.getpqinfo()["active"], False)
        described = {"isvalid": True, "address": PQ_ADDRESS, "scriptPubKey": PQ_SCRIPT, "isscript": True,
                     "ispostquantum": True, "merkle_root": ROOT.hex(),
                     "iswitness": True, "witness_version": 2, "witness_program": ROOT.hex()}
        for address in (PQ_ADDRESS, PQ_ADDRESS.upper()):
            assert_equal(node.validateaddress(address), described)
            assert_raises_rpc_error(-6, NOT_ACTIVE, node.sendtoaddress, address, 1)
            assert_raises_rpc_error(-5, NOT_ACTIVE, node.generatetoaddress, 1, address, invalid_call=False)
        assert "address" not in node.decodescript(PQ_SCRIPT)
        self.check_malformed(node)

        self.log.info("Once the outputs are active the node prints the address in this form alone")
        while not node.getpqinfo()["active"]:
            self.generate(node, 1, sync_fun=lambda: self.sync_blocks([node, other]))
        self.check_malformed(node)
        for address in (PQ_ADDRESS, PQ_ADDRESS.upper()):
            assert_equal(node.validateaddress(address), described)
            info = node.getaddressinfo(address)
            assert_equal((info["address"], info["scriptPubKey"], info["ismine"]), (PQ_ADDRESS, PQ_SCRIPT, False))
            out = node.decoderawtransaction(node.createrawtransaction([], {address: 1}))["vout"][0]["scriptPubKey"]
            assert_equal((out["asm"], out["desc"], out["hex"], out["address"], out["type"]),
                         (f"2 {ROOT.hex()}", descsum_create(f"addr({PQ_ADDRESS})"), PQ_SCRIPT, PQ_ADDRESS, "pqmerkleroot"))
            assert_equal(node.getdescriptorinfo(f"addr({address})")["descriptor"], descsum_create(f"addr({PQ_ADDRESS})"))
            assert_equal(node.deriveaddresses(descsum_create(f"addr({address})")), [PQ_ADDRESS])
        assert_equal(node.decodescript(PQ_SCRIPT)["address"], PQ_ADDRESS)
        # The reference code of BIP 350 reads the address as the script says
        assert_equal(decode_segwit_address(HRP, PQ_ADDRESS), (2, list(ROOT)))

        self.log.info("The wallet hands out addresses of this form for every kind of post-quantum output")
        own = {kind: node.pqgetnewaddress(kind, kind) for kind in ("shrincs", "slhdsa", "hybrid", "fallback", "shrincs-slhdsa")}
        for kind, address in own.items():
            assert address.startswith(HRP + "1z") and address == address.lower(), address
            assert_equal(len(address), 64)
            info = node.getaddressinfo(address)
            version, program = decode_segwit_address(HRP, address)
            assert_equal(info["scriptPubKey"], "5220" + bytes(program).hex())
            assert_equal((version, info["ismine"], info["address"], info["labels"]), (2, True, address, [kind]))
            assert_equal(node.getaddressinfo(address.upper())["address"], address)
            assert_equal(encode_segwit_address(HRP, version, program), address)
            assert_equal(list(node.getaddressesbylabel(kind)), [address])

        self.log.info("Paying to it by every route, in either case")
        receiver = own["shrincs"]
        paid = [
            node.sendtoaddress(receiver, 1),
            node.sendtoaddress(receiver.upper(), 1),
            node.sendmany("", {receiver: 1}),
            node.sendmany("", {receiver.upper(): 1}),
            node.send({receiver: 1})["txid"],
            node.send([{receiver.upper(): 1}])["txid"],
            node.sendrawtransaction(node.signrawtransactionwithwallet(node.fundrawtransaction(node.createrawtransaction([], {receiver: 1}))["hex"])["hex"]),
        ]
        funded = node.walletcreatefundedpsbt([], {receiver.upper(): 1})["psbt"]
        assert receiver in [out["scriptPubKey"].get("address") for out in node.decodepsbt(funded)["tx"]["vout"]]
        paid.append(node.sendrawtransaction(node.finalizepsbt(node.walletprocesspsbt(funded)["psbt"])["hex"]))
        change = node.fundrawtransaction(node.createrawtransaction([], {node.getnewaddress(): 1}), {"changeAddress": own["slhdsa"].upper()})
        paid.append(node.sendrawtransaction(node.signrawtransactionwithwallet(change["hex"])["hex"]))
        for txid in paid:
            entry = node.gettransaction(txid, True, True)
            assert all(detail["address"][0] in "y8" or detail["address"].startswith(HRP + "1z") for detail in entry["details"]), entry["details"]
            addresses = [out["scriptPubKey"].get("address") for out in entry["decoded"]["vout"]]
            assert (own["slhdsa"] if txid == paid[-1] else receiver) in addresses, addresses
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks([node, other]))
        self.generatetoaddress(node, 1, receiver.upper(), sync_fun=lambda: self.sync_blocks([node, other]))
        self.generateblock(node, receiver, [], sync_fun=lambda: self.sync_blocks([node, other]))
        coinbase = node.getblock(node.getbestblockhash(), 2)["tx"][0]["vout"][0]["scriptPubKey"]
        assert_equal((coinbase["address"], coinbase["type"]), (receiver, "pqmerkleroot"))

        self.log.info("What was paid is listed under the same address")
        assert_equal(node.getreceivedbyaddress(receiver), 8)
        assert_equal(node.getreceivedbyaddress(receiver.upper()), 8)
        listed = {entry["address"]: entry for entry in node.listreceivedbyaddress()}
        assert_equal((listed[receiver]["amount"], listed[receiver]["label"]), (8, "shrincs"))
        assert_equal(node.listreceivedbyaddress(1, False, False, False, receiver.upper())[0]["address"], receiver)
        unspent = node.listunspent(1, 9999999, [receiver.upper()])
        assert unspent and all(coin["address"] == receiver and coin["scriptPubKey"] == node.getaddressinfo(receiver)["scriptPubKey"] for coin in unspent)
        assert_equal({entry["address"] for entry in node.listtransactions("shrincs", 100)}, {receiver})
        out = node.gettxout(unspent[0]["txid"], unspent[0]["vout"])["scriptPubKey"]
        assert_equal((out["address"], out["type"], out["desc"]), (receiver, "pqmerkleroot", descsum_create(f"addr({receiver})")))
        in_block = node.gettransaction(unspent[0]["txid"])["blockhash"]
        assert_equal(other.getrawtransaction(unspent[0]["txid"], True, in_block)["vout"][unspent[0]["vout"]]["scriptPubKey"]["address"], receiver)
        scan = other.scantxoutset("start", [f"addr({receiver.upper()})"])
        assert_equal({coin["desc"] for coin in scan["unspents"]}, {descsum_create(f"addr({receiver})")})
        assert {(coin["txid"], coin["vout"]) for coin in unspent} <= {(coin["txid"], coin["vout"]) for coin in scan["unspents"]}
        node.setlabel(receiver.upper(), "renamed")
        assert_equal(list(node.getaddressesbylabel("renamed")), [receiver])
        assert_equal(node.getaddressinfo(receiver)["labels"], ["renamed"])

        self.log.info("Paying from it, to an address of each form")
        legacy = other.getnewaddress()
        there = other.pqgetnewaddress()
        coin = unspent[0]
        spend = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {legacy: Decimal("0.4"), there.upper(): Decimal("0.5")})
        signed = node.signrawtransactionwithwallet(spend)
        assert_equal(signed["complete"], True)
        txid = node.sendrawtransaction(signed["hex"])
        self.sync_mempools([node, other])
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks([node, other]))
        received = {detail["address"]: detail["amount"] for detail in other.gettransaction(txid)["details"]}
        assert_equal(received, {legacy: Decimal("0.4"), there: Decimal("0.5")})
        assert_equal(other.getreceivedbyaddress(there), Decimal("0.5"))
        # And onwards from the second wallet's post-quantum coin
        there_vout = next(out["n"] for out in other.gettransaction(txid, True, True)["decoded"]["vout"] if out["scriptPubKey"].get("address") == there)
        onward = other.signrawtransactionwithwallet(other.createrawtransaction([{"txid": txid, "vout": there_vout}], {own["hybrid"]: Decimal("0.45")}))
        assert_equal(onward["complete"], True)
        onward = other.sendrawtransaction(onward["hex"])
        self.sync_mempools([node, other])
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks([node, other]))
        assert_equal(node.gettransaction(onward)["details"][0]["address"], own["hybrid"])

        self.log.info("The wallet keeps addresses and labels over a restart, and the address a watching wallet is given")
        self.restart_node(1, extra_args=self.extra_args[1])
        self.connect_nodes(1, 2)
        assert_equal(list(node.getaddressesbylabel("renamed")), [receiver])
        assert_equal({kind: list(node.getaddressesbylabel(kind)) for kind in ("slhdsa", "hybrid", "fallback")},
                     {kind: [own[kind]] for kind in ("slhdsa", "hybrid", "fallback")})
        assert_equal(node.getreceivedbyaddress(receiver), 8)
        default = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet(wallet_name="watching", disable_private_keys=True)
        watching = node.get_wallet_rpc("watching")
        imported = watching.importdescriptors([{"desc": descsum_create(f"addr({there.upper()})"), "timestamp": 0, "label": "theirs"}])
        assert_equal(imported[0]["success"], True)
        assert_equal(list(watching.getaddressesbylabel("theirs")), [there])
        assert_equal(watching.getreceivedbyaddress(there.upper()), Decimal("0.5"))
        assert_equal(watching.listunspent(), [])
        assert_equal(watching.listdescriptors()["descriptors"][0]["desc"], descsum_create(f"addr({there})"))

        self.log.info("The Base58 form that test builds once gave these addresses is no address")
        self.check_invalid(node, PQ_ADDRESS_BASE58, "Invalid checksum or length of Base58 address (P2PKH or P2SH)")
        assert_raises_rpc_error(-5, "Invalid Dash address", default.sendtoaddress, PQ_ADDRESS_BASE58, 1)
        assert_raises_rpc_error(-5, "Address is not valid", node.getdescriptorinfo, f"addr({PQ_ADDRESS_BASE58})")

        self.log.info("A wallet that names an address in that form is not loaded, and the node says why")
        node.createwallet(wallet_name="oldform", disable_private_keys=True)
        node.unloadwallet("oldform")

        def wallets_dir(of_node):
            return of_node.wallets_path if of_node.wallets_path.is_dir() else of_node.chain_path
        wallet_dir = wallets_dir(node) / "oldform"

        def ser_string(text):
            return bytes([len(text)]) + text.encode()

        def records():
            database = sqlite3.connect(wallet_dir / self.wallet_data_filename)
            try:
                return database.execute("SELECT key, value FROM main ORDER BY key").fetchall()
            finally:
                database.close()
        database = sqlite3.connect(wallet_dir / self.wallet_data_filename)
        database.execute("INSERT INTO main VALUES (?, ?)", (ser_string("name") + ser_string(PQ_ADDRESS_BASE58), ser_string("a label")))
        database.commit()
        database.close()
        shutil.copytree(wallet_dir, wallets_dir(dormant) / "oldform")
        written = records()
        cause = "names a post-quantum address in a Base58 form that only experimental builds wrote and that is no address any more"
        assert_raises_rpc_error(-4, cause, node.loadwallet, "oldform")
        assert "oldform" not in node.listwallets()
        assert_equal(records(), written)
        self.stop_node(1)
        node.assert_start_raises_init_error(self.extra_args[1] + ["-wallet=oldform"], cause, match=ErrorMatch.PARTIAL_REGEX)
        assert_equal(records(), written)
        self.start_node(1, self.extra_args[1])
        self.connect_nodes(1, 2)
        assert_equal(node.listwallets(), [self.default_wallet_name])
        default = node.get_wallet_rpc(self.default_wallet_name)
        # Where the rules do not schedule the outputs nothing is an address of theirs and nothing
        # is looked for: the label is under a string that is no address, as on any version
        dormant.loadwallet("oldform")
        assert_equal(dormant.get_wallet_rpc("oldform").listlabels(), ["a label"])
        assert_equal(dormant.get_wallet_rpc("oldform").getaddressesbylabel("a label"), {"": {"purpose": "unknown"}})

        self.log.info("A proposal names the address in lower case: its hash covers the text")
        now = int(time.time())

        def proposal(address):
            return json.dumps({"name": "pq", "type": 1, "start_epoch": now, "end_epoch": now + 10**7, "payment_amount": 1,
                               "payment_address": address, "url": "https://dash.org"}).encode().hex()
        assert_equal(node.gobject("check", proposal(receiver))["Object status"], "OK")
        assert_raises_rpc_error(-8, "post-quantum payment_address must be in lower case", node.gobject, "check", proposal(receiver.upper()))
        assert_raises_rpc_error(-8, "post-quantum payment_address must be in lower case", default.gobject, "prepare", "0", 1, now, proposal(receiver.upper()))
        # An address of the other kinds has one spelling, as it always had
        assert_equal(node.gobject("check", proposal(legacy))["Object status"], "OK")


if __name__ == '__main__':
    PQBech32AddressTest().main()
