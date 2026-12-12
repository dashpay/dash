#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node on a chain where pqai cannot activate, and one where it is scheduled and not yet
active, do what a node without the code does.

Node 0 has no parameter of the deployment, node 1 has an activation height far ahead. With
--develop=<dashd> a node of that binary joins: every answer is then compared with its answer,
and each binary is started once on a data directory the other one wrote.
"""

import struct

from test_framework.messages import CProRegTx, msg_generic, ser_string, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.pqmn import (
    TX_TYPE_PROREG,
    NoClockJumpInFlight,
    PqKey,
    PqKeyEntry,
    PqMasternode,
    ROLE_BLS24_OPERATOR,
    ROLE_OPERATOR,
    ROLE_OWNER,
    ROLE_VOTING,
    block_with,
    fund_fee_addresses,
    make_special_tx,
    owner_update_raw,
    pqai_args,
    registration_with_keys,
    rewrite_payload,
    rival_of_tip,
    ser_pq_auth,
    ser_proregtx_pq_section,
    setup_wallets,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync, initialize_datadir

FAR_AHEAD = 100000000
# as mainnet and testnet are until pqai's dates are set
NEVER = ["-vbparams=pqai:-2:-2"]
SCHEDULED = [pqai_args(FAR_AHEAD)]
# ... and as a release for mainnet would schedule it: by its version bit, with a start time far ahead
SCHEDULED_BY_BIT = ["-vbparams=pqai:4000000000:4100000000"]


class PqmnDormancyTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--develop", dest="develop", default=None,
                            help="dashd of the develop branch, to compare every answer with")

    def set_test_params(self):
        self.set_dash_test_params(3, 0, extra_args=[NEVER, SCHEDULED, SCHEDULED_BY_BIT])

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def answers(self, n, raw_tx):
        """What a node says to a transaction in the mempool and in a block. The block is its own
        for every node: a block one node found invalid may be known as that to its peers."""
        try:
            n.sendrawtransaction(raw_tx)
            mempool = "accepted"
        except Exception as e:  # noqa: BLE001
            mempool = e.error["message"]
        return mempool, n.submitblock(block_with(self.nodes[0], raw_tx, time_offset=1 + self.nodes.index(n)))

    def vote_with_signature_of(self, size):
        """A governance vote as it is on the wire, with a signature of `size` bytes"""
        return (b"\x01" * 32 + struct.pack("<I", 0) + b"\x02" * 32 + struct.pack("<iiq", 1, 1, self.mocktime)
                + ser_string(b"\x03" * size))

    def run_test(self):
        node, scheduled, by_bit = self.nodes
        bank, wallet = setup_wallets(self, node)
        nodes = list(self.nodes)
        develop = None
        if self.options.develop:
            initialize_datadir(self.options.tmpdir, 3, self.chain)
            self.add_nodes(1, binary=[self.options.develop])
            develop = self.nodes[3]
            self.start_node(3)
            force_finish_mnsync(develop)
            self.connect_nodes(3, 0)
            self.sync_blocks()
            nodes.append(develop)
            self.log.info("Comparing with %s", develop.getnetworkinfo()["subversion"])

        self.log.info("The deployment is not there, or is there and not active")
        deployments = node.getdeploymentinfo()["deployments"]
        assert "pqai" not in deployments
        for other, status in ((scheduled, ("started", "locked_in")), (by_bit, ("defined",))):
            info = other.getdeploymentinfo()["deployments"]
            pqai = info.pop("pqai")
            assert_equal(pqai["active"], False)
            assert pqai["bip9"]["status"] in status, pqai
            assert_equal(info, deployments)
        for n in (node, scheduled, by_bit):
            assert_equal(n.protx("pq_status")["active"], False)
        if develop:
            # (develop may not have the deployments this branch merged)
            on_develop = develop.getdeploymentinfo()["deployments"]
            common = on_develop.keys() & deployments.keys()
            assert_equal({name: on_develop[name] for name in common}, {name: deployments[name] for name in common})
        assert_equal(node.protx("pq_status")["active"], False)
        assert_equal(scheduled.protx("pq_status")["active"], False)
        assert_equal(by_bit.protx("pq_status")["active"], False)

        self.log.info("A masternode is registered, updated and revoked: every node has the same chain, list and JSON")
        mn = PqMasternode(self, bank, wallet, 21001)
        txids = [mn.pro_tx_hash]
        # updates of it that are kept, for the lattice signature they get further down
        fees = fund_fee_addresses(self, bank, wallet, 3)
        updates = [
            wallet.protx("update_service", mn.pro_tx_hash, ["127.0.0.1:21003"], mn.bls["secret"], "", fees[0], False),
            wallet.protx("update_registrar", mn.pro_tx_hash, "", wallet.getnewaddress(), "", fees[1], False),
            wallet.protx("revoke", mn.pro_tx_hash, mn.bls["secret"], 2, fees[2], False),
        ]
        txids.append(wallet.protx("update_service", mn.pro_tx_hash, ["127.0.0.1:21002"], mn.bls["secret"], "", mn.fee_address))
        self.bury_tx(node, txids[-1])
        txids.append(wallet.protx("update_registrar", mn.pro_tx_hash, "", wallet.getnewaddress(), "", mn.fee_address))
        self.bury_tx(node, txids[-1])
        txids.append(wallet.protx("revoke", mn.pro_tx_hash, mn.bls["secret"], 1, mn.fee_address))
        self.bury_tx(node, txids[-1])
        self.sync_all()
        for n in nodes[1:]:
            assert_equal(n.getbestblockhash(), node.getbestblockhash())
            assert_equal(n.protx("info", mn.pro_tx_hash)["state"], mn.state(node))
            assert_equal(n.protx("diff", 1, node.getblockcount()), node.protx("diff", 1, node.getblockcount()))
            for txid in txids:
                assert_equal(n.getrawtransaction(txid, 1), node.getrawtransaction(txid, 1))
        assert "pq" not in mn.state(node)

        self.log.info("What the deployment adds is refused by every node with the same words")
        keys = [PqKey(node, role) for role in (ROLE_OWNER, ROLE_VOTING, ROLE_OPERATOR)]
        for raw_tx, expected in (
            (owner_update_raw(node, bank, mn, keys[0], fee=100000), "bad-txns-type"),
            (registration_with_keys(node, bank, keys[1:2]), "bad-protx-payload"),
            (registration_with_keys(node, bank, [PqKey(node, ROLE_BLS24_OPERATOR)]), "bad-protx-payload"),
            (registration_with_keys(node, bank, keys), "bad-txns-payload-oversize"),
        ) + tuple(
            (rewrite_payload(wallet, raw, lambda payload, key=key: payload + ser_pq_auth(key.pubkey, key.sign_protx(node, 2, b"\x00" * 32, b"\x00" * 32))),
             "bad-protx-payload")
            for raw, key in zip(updates, (keys[2], keys[0], keys[2]))
        ):
            for n in nodes:
                # the wallet paid for the size the update had without the signature
                n.prioritisetransaction(tx_from_hex(raw_tx).rehash(), 100000)
                assert_equal(self.answers(n, raw_tx), (expected, expected))
            # (decoding is not validating: a node with this code shows what the payload says, on any chain)
            decoded = [n.decoderawtransaction(raw_tx) for n in nodes if n is not develop]
            assert all(d == decoded[0] for d in decoded)
            assert "extraPayload" in decoded[0]
        assert_raises_rpc_error(None, "bad-tx-type-check", mn.pq_register, {"owner": keys[0].seed})

        self.log.info("A block with a transaction that is wrong twice is refused for the reason that always came first")
        twice = tx_from_hex(registration_with_keys(node, bank, keys[1:2]))
        twice.vExtraPayload += b"\x00" * (10001 - len(twice.vExtraPayload))
        twice.vout[0].nValue = -1
        for n in nodes:
            assert_equal(n.submitblock(block_with(node, twice.serialize().hex(), time_offset=1 + self.nodes.index(n))),
                         "bad-txns-payload-oversize")

        self.log.info("... also a block whose parent the node stored and never connected: the payload's size")
        too_large = registration_with_keys(node, bank, keys)
        rival = rival_of_tip(node)
        child = block_with(node, too_large, parent=rival.hash)
        for n in nodes:
            assert n.submitblock(rival.serialize().hex()) in (None, "inconclusive", "duplicate")
            assert_equal(n.submitblock(child), "bad-txns-payload-oversize")
        self.generate(node, 1)

        self.log.info("A vote with a signature of a lattice key's size is the malformed message it always was")
        for n in nodes:
            for size in (97, 3309, 3405):
                peer = n.add_p2p_connection(P2PInterface())
                if n in (scheduled, by_bit) and size != 97:
                    # ... except where the chain will have lattice keys: there it is ahead of its
                    # time, and a peer that may be a block further is not punished for it
                    with n.assert_debug_log([], unexpected_msgs=["malformed governance vote"]):
                        peer.send_message(msg_generic(b"govobjvote", self.vote_with_signature_of(size)))
                        peer.sync_with_ping()
                    assert_equal(n.gobject("count")["votes"], 0)
                    continue
                with n.assert_debug_log(["malformed governance vote"]):
                    peer.send_message(msg_generic(b"govobjvote", self.vote_with_signature_of(size)))
                    peer.wait_for_disconnect()

        self.log.info("A block whose key entries would cost more than a block may check is refused for its transactions")
        role_4_sized = PqKeyEntry(4, b"\x04" * 256, b"\x04" * 64)
        self.bury_tx(node, bank.sendmany("", {wallet.getnewaddress(): 3 for _ in range(26)}))

        def registration_with_section(tx):
            payload = CProRegTx(collateralIndex=0, port=len(tx.vout), keyIDOwner=b"\x01" * 20, pubKeyOperator=b"\x02" * 48,
                                keyIDVoting=b"\x03" * 20, scriptPayout=b"\x51")
            payload.set_inputs_hash(tx)
            return payload.serialize() + ser_proregtx_pq_section([role_4_sized] * 4)

        over_budget = [make_special_tx(wallet, TX_TYPE_PROREG, registration_with_section, extra_outputs={wallet.getnewaddress(): 1})
                       for _ in range(26)]
        for n in nodes:
            assert_equal(n.submitblock(block_with(node, *over_budget, time_offset=1 + self.nodes.index(n))), "bad-protx-payload")

        if develop:
            self.log.info("Each binary runs on the data directory the other one wrote")
            tip, listing = node.getbestblockhash(), node.protx("list", "registered", True)
            ours, theirs = self.nodes[0].binary, develop.binary
            self.stop_node(1)
            self.stop_node(3)
            for index, binary in ((1, theirs), (3, ours)):
                self.nodes[index].binary = binary
                self.nodes[index].args[0] = binary
                self.start_node(index, extra_args=[])
                force_finish_mnsync(self.nodes[index])
                assert_equal(self.nodes[index].getbestblockhash(), tip)
                assert_equal([e["state"] for e in self.nodes[index].protx("list", "registered", True)], [e["state"] for e in listing])
                self.connect_nodes(index, 0)
            self.generate(node, 2)
            assert_equal(self.nodes[1].getbestblockhash(), self.nodes[3].getbestblockhash())


if __name__ == '__main__':
    PqmnDormancyTest().main()
