#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a key or a quorum of BLS12-381 can still do once the quorums on BLS24-509 sign: nothing
that decides who is in those quorums.

Every action here is authorised by a signature of BLS12-381 or of secp256k1 that is genuine: the
transactions are signed while their signer still has the say and are held back, the messages are
signed by the quorum that used to hold the role. A forger of those curves could make the same.

  - a masternode with an operator key on BLS24-509 (role 4 of its key entries) is operated with it
    alone, before the switch and after: service updates and revocations signed with the key of
    BLS12-381 are refused, and that key registers no other operator key;
  - from the switch a masternode without a lattice operator key has no operator that can act for
    it, and its key of BLS12-381 cannot register a key on BLS24-509 (ProUpPqTx);
  - from the switch the operator's lattice key alone authorises a service update or a revocation:
    one that carries a signature of BLS12-381 is refused, even for a masternode with a lattice key,
    and before the switch one without that signature is;
  - from the switch the owner, whose key is of secp256k1, does not take the masternode from its
    operator;
  - a Platform ban signed by the quorum of BLS12-381 bans no one from the switch on, one of the
    quorum on BLS24-509 does;
  - a masternode is known to its peers by its key on BLS24-509.
"""

import os

from feature_bls24_roles import (
    ACTIVATION_HEIGHT,
    Bls24RolesTest,
    LLMQ_TEST_PLATFORM,
    LLMQ_TEST_PLATFORM_BLS24,
    PQAI_HEIGHT,
    TESTDUMMY_NEVER,
    V24_HEIGHT,
)
from test_framework.messages import (
    COIN,
    NODE_BLOOM,
    NODE_NETWORK,
    hash256,
    msg_generic,
    msg_platformban,
    ser_string,
    ser_uint256,
    tx_from_hex,
)
from test_framework.p2p import P2PInterface
from test_framework.pqmn import pqai_args
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync, p2p_port

SIG_SIZE_BLS12_381 = 96
SIG_SIZE_BLS24_509 = 64


class Bls24AuthorityTest(Bls24RolesTest):
    def set_test_params(self):
        self.set_asset_locks_test_params([
            f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0",
            pqai_args(PQAI_HEIGHT),
            f"-testactivationheight=pqai2@{ACTIVATION_HEIGHT}",
            "-llmqinstantsenddip0024bls24=none",
            # Two of three masternodes register a key
            "-bls24minkeypercent=60",
            TESTDUMMY_NEVER,
        ])

    def fund(self, node_wallet, node, count):
        """Addresses with a coin each, for the fees of provider transactions. A transaction that is
        held back keeps its coin: nothing else may spend it."""
        addresses = [node_wallet.getnewaddress() for _ in range(count)]
        node_wallet.sendmany("", {address: 1 for address in addresses})
        self.sync_mempools()
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        return addresses

    def hold(self, node_wallet, raw):
        tx = tx_from_hex(raw)
        node_wallet.lockunspent(False, [{"txid": format(txin.prevout.hash, '064x'), "vout": txin.prevout.n} for txin in tx.vin])
        return tx

    def mine(self, node, changed=(), nodes=None):
        """The mempool, with the masternodes whose key on BLS24-509 it sets, replaces or clears"""
        return self.mine_bls24_key_changes(changed, miner=node, nodes=nodes)

    def refused(self, node, tx, reason):
        """In the mempool and in a block"""
        assert_raises_rpc_error(-26, reason, node.sendrawtransaction, tx.serialize().hex())
        self.refused_in_block(node, tx, reason)

    def state(self, node, mn):
        return node.protx("info", mn.proTxHash)["state"]

    def key_of(self, node, mn):
        return self.bls24_operator_key(node, mn.proTxHash)

    def platform_ban(self, target, quorum_type, quorum_hash, requested_height):
        """A ban of the masternode signed by a Platform quorum, the way Platform has one signed"""
        msg = msg_platformban()
        msg.protx_hash = int(target.proTxHash, 16)
        msg.requested_height = requested_height
        msg.quorum_hash = int(quorum_hash, 16)
        signed = ser_string(b"PlatformPoSeBan") + ser_uint256(msg.protx_hash) + requested_height.to_bytes(4, "little")
        request_id = hash256(signed)[::-1].hex()
        msg_hash = format(msg.calc_sha256(), '064x')
        signers = [mn for mn in self.mninfo if mn.evo]
        for mn in signers:
            mn.get_node(self).quorum("sign", quorum_type, request_id, msg_hash, quorum_hash)

        def recovered():
            self.bump_mocktime(1)
            return signers[0].get_node(self).quorum("hasrecsig", quorum_type, request_id, msg_hash)
        self.wait_until(recovered, timeout=60)
        msg.sig = bytes.fromhex(signers[0].get_node(self).quorum("getrecsig", quorum_type, request_id, msg_hash)["sig"])
        # "quorum verify" reads a signature by the curve of the quorum type
        assert self.nodes[0].quorum("verify", quorum_type, request_id, msg_hash, msg.sig.hex(), quorum_hash)
        return msg

    def run_test(self):
        node_wallet = self.nodes[0]
        node = self.nodes[1]
        self.set_sporks()
        for _ in range(2):
            self.dynamically_add_masternode(evo=True)
        outsider = self.dynamically_add_masternode(evo=False)
        evo_a, evo_b = [mn for mn in self.mninfo if mn.evo]

        old_platform_quorum = self.mine_two_member_quorum("llmq_test_platform", LLMQ_TEST_PLATFORM)
        self.activate_by_name("v24")
        self.activate_by_name("pqai2", expected_activation_height=ACTIVATION_HEIGHT)

        self.log.info("Signed while the keys of BLS12-381 still have the say, and held back")
        fees = self.fund(node_wallet, node, 24)
        held = {}
        # By the operator key of BLS12-381 of a masternode that is about to register a key on BLS24-509
        held["revoke_a"] = self.hold(node_wallet, node_wallet.protx("revoke", evo_a.proTxHash, evo_a.keyOperator, 1, fees[0], False))
        held["key_a_by_bls12"] = self.hold(node_wallet, self.register_bls24_key(node_wallet, evo_a, fees[1], submit=False)[1])
        # By the operator key of BLS12-381 of a masternode that never registers one
        held["service_outsider"] = self.hold(node_wallet, node_wallet.protx(
            "update_service", outsider.proTxHash, [f"127.0.0.3:{outsider.nodePort}"], outsider.keyOperator, "", fees[2], False))
        held["revoke_outsider"] = self.hold(node_wallet, node_wallet.protx(
            "revoke", outsider.proTxHash, outsider.keyOperator, 1, fees[3], False))
        held["key_outsider_by_bls12"] = self.hold(node_wallet, self.register_bls24_key(node_wallet, outsider, fees[4], submit=False)[1])
        # By the operator key of BLS12-381 of a masternode that gets a lattice operator key after the switch
        held["service_b"] = self.hold(node_wallet, node_wallet.protx(
            "update_service_evo", evo_b.proTxHash, [f"127.0.0.1:{evo_b.nodePort}"], evo_b.keyOperator, "%040x" % (evo_b.nodePort + 2),
            [f"127.0.0.1:{evo_b.nodePort + 3000}"], [f"127.0.0.1:{evo_b.nodePort + 4000}"], "", fees[19], False))
        # By the owner: another operator for a masternode that is about to register a key on BLS24-509
        held["operator_a_by_owner"] = self.hold(node_wallet, node_wallet.protx(
            "update_registrar", evo_a.proTxHash, node_wallet.bls("generate")["public"], "", "", fees[8], False))
        for tx in held.values():
            assert_equal(len(node_wallet.testmempoolaccept([tx.serialize().hex()])), 1)
            assert node_wallet.testmempoolaccept([tx.serialize().hex()])[0]["allowed"]
        assert_equal(len(held["revoke_a"].vExtraPayload), 2 + 32 + 2 + 32 + SIG_SIZE_BLS12_381)

        self.log.info("The two evo masternodes register operator keys on BLS24-509, as role 4 of their key entries")
        self.bls24_keys = {}
        for mn, fee in ((evo_a, fees[5]), (evo_b, fees[6])):
            self.bls24_keys[mn.proTxHash], _ = self.register_bls24_key(node_wallet, mn, fee)
        self.mine(node, [evo_a, evo_b])
        for mn in (evo_a, evo_b):
            assert_equal(self.key_of(node, mn), self.bls24_keys[mn.proTxHash]["public"])
        assert self.key_of(node, outsider) is None
        self.restart_with_keys()

        self.test_registered_before_switch(node_wallet, node, evo_a, evo_b, outsider, held, fees)
        self.mine_quorums_for_switch(node)
        new_platform_quorum = node.quorum("list")["llmq_test_platform_bls24"][0]
        self.switch_height = self.decide_bls24_switch(node)
        # The Platform quorum of BLS12-381 signs until the switch: a ban for a height after it
        early_ban = self.platform_ban(evo_b, LLMQ_TEST_PLATFORM, old_platform_quorum, self.switch_height + 2)
        waiting = self.send_what_the_switch_refuses(node_wallet, evo_a, evo_b, held, fees)
        self.test_platform_ban_before_switch(node, evo_a, evo_b, old_platform_quorum)
        self.test_mempool_at_the_switch(node, waiting)
        self.mine_to(node, self.switch_height)
        self.sync_blocks()
        # A ban that rests on BLS12-381 does not outlast it
        for n in self.nodes:
            assert not n.protx("info", evo_b.proTxHash)["metaInfo"]["is_platform_banned"]

        self.test_operator_keys_after_switch(node_wallet, node, evo_a, outsider, held, fees)
        self.test_owner_keys_after_switch(node_wallet, node, evo_a, outsider, held, fees)
        ban_sig = self.test_platform_ban_after_switch(node, evo_a, evo_b, early_ban, new_platform_quorum)
        self.test_mnauth(node, evo_b, early_ban.sig, ban_sig)
        self.test_operator_after_switch(node_wallet, node, evo_a, outsider, fees)
        owner_seed = self.test_owner_bootstrap_after_switch(node_wallet, node, evo_b, fees)
        self.test_lattice_operator_after_switch(node_wallet, node, evo_b, owner_seed, held, fees)

    def send_what_the_switch_refuses(self, node_wallet, evo_a, evo_b, held, fees):
        """Valid until the switch, and left out of the blocks until then. By the operator key of
        BLS12-381 of the masternode without a key on BLS24-509: a first key (a transaction that
        changes a masternode's keys is alone in the mempool for it). By the owner: another operator
        for a masternode with a key."""
        waiting = [held["key_outsider_by_bls12"].serialize().hex(),
                   node_wallet.protx("update_registrar", evo_b.proTxHash, node_wallet.bls("generate")["public"], "", "", fees[20], False)]
        txids = [node_wallet.sendrawtransaction(raw) for raw in waiting]
        self.sync_mempools()
        for n in self.nodes:
            for txid in txids:
                n.prioritisetransaction(txid, -COIN)
        return waiting

    def test_mempool_at_the_switch(self, node, waiting):
        self.log.info("What the switch refuses does not wait in the mempools past it")
        txids = sorted(tx_from_hex(raw).rehash() for raw in waiting)
        assert_equal(node.getblockcount(), self.switch_height - 2)
        for n in self.nodes:
            assert_equal(sorted(n.getrawmempool()), txids)
        # The block below the switch height: the next one is under the new rules
        below_switch = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        for n in self.nodes:
            assert_equal(n.getrawmempool(), [])
            for txid in txids:
                # No longer held back: from here they are refused for what they are
                n.prioritisetransaction(txid, COIN)

        # A reorganisation back below the switch puts the old rules in force, and what they admit
        # is admitted again; forward across the switch it goes as before
        self.isolate_node(1)
        node.invalidateblock(below_switch)
        assert_equal(node.getblockcount(), self.switch_height - 2)
        back = node.sendrawtransaction(waiting[0])
        assert_equal(node.getrawmempool(), [back])
        node.reconsiderblock(below_switch)
        assert_equal(node.getbestblockhash(), below_switch)
        assert_equal(node.getrawmempool(), [])
        self.reconnect_isolated_node(1, 0)

    def restart_with_keys(self):
        """Every masternode gets the secret of the key it registered, if it registered one"""
        args = self.extra_args[0]
        for mn in self.mninfo:
            key = self.bls24_keys.get(mn.proTxHash)
            bls24_arg = [f"-masternodebls24privkey={key['secret']}"] if key else []
            self.restart_node(mn.nodeIdx, [f"-masternodeblsprivkey={mn.keyOperator}"] + bls24_arg + args)
            force_finish_mnsync(mn.get_node(self))
        for i in range(1, len(self.nodes)):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        for mn in self.mninfo:
            self.wait_until(lambda: mn.get_node(self).masternode("status")["state"] == "READY")

    def test_registered_before_switch(self, node_wallet, node, evo_a, evo_b, outsider, held, fees):
        self.log.info("Before the switch: the key of BLS12-381 signs the operator's provider transactions, one on BLS24-509 none")
        assert "signing_height" not in node.getdeploymentinfo()["deployments"]["pqai2"]
        assert node.testmempoolaccept([held["revoke_a"].serialize().hex()])[0]["allowed"]
        # Its key entries are set: the operator's key of BLS12-381 adds none
        self.refused(node, held["key_a_by_bls12"], "bad-protx-pq-auth")
        update_service = ["update_service_evo", evo_b.proTxHash, [f"127.0.0.1:{evo_b.nodePort}"]]
        service_fields = ["%040x" % (evo_b.nodePort + 1), [f"127.0.0.1:{evo_b.nodePort + 3000}"],
                          [f"127.0.0.1:{evo_b.nodePort + 4000}"], "", fees[7], False]
        assert_raises_rpc_error(-8, "operatorKey must be a valid BLS secret key", node_wallet.protx,
                                *update_service, self.bls24_keys[evo_b.proTxHash]["secret"], *service_fields)
        service = node_wallet.protx(*update_service, evo_b.keyOperator, *service_fields)
        # Before the switch the signature of BLS12-381 is not left out
        unsigned = tx_from_hex(service)
        unsigned.vExtraPayload = unsigned.vExtraPayload[:-SIG_SIZE_BLS12_381] + bytes(SIG_SIZE_BLS12_381)
        self.refused(node, unsigned, "bad-protx-sig-before-switch")
        # A signature of 64 bytes in its place is no payload
        short = tx_from_hex(service)
        short.vExtraPayload = short.vExtraPayload[:-SIG_SIZE_BLS12_381] + b"\x01" * SIG_SIZE_BLS24_509
        assert_raises_rpc_error(-26, "bad-protx-payload", node_wallet.sendrawtransaction, short.serialize().hex())
        node_wallet.sendrawtransaction(service)
        self.mine(node)
        assert_equal(self.state(node, evo_b)["platformNodeID"], "%040x" % (evo_b.nodePort + 1))
        assert_equal(self.state(node, evo_a)["PoSeBanHeight"], -1)
        assert_equal(self.key_of(node, evo_a), self.bls24_keys[evo_a.proTxHash]["public"])
        # The owner's first lattice key, signed with its key of secp256k1, names the key on BLS24-509 again: the
        # quorums that sign from the switch are formed before it
        owner_seed = node_wallet.protx("pq_keygen", "owner", "")["seed"]
        for keys in ({"owner": owner_seed}, {"owner": owner_seed, "operatorBls24": node_wallet.bls24("generate")["seed"]}):
            assert_raises_rpc_error(-1, "bad-protx-bls24-auth-key-set", node_wallet.protx, "pq_register", evo_b.proTxHash,
                                    keys, "", "", fees[21])
        # Nor in the block in which the operator's key of BLS12-381 gave the masternode its key on BLS24-509, by the
        # list as the block builds it
        operator_tx = self.register_bls24_key(node_wallet, outsider, fees[22], submit=False)[1]
        bootstrap = node_wallet.protx("pq_register", outsider.proTxHash, {"owner": owner_seed}, "", "", fees[23], False)
        bootstrap = bootstrap if isinstance(bootstrap, str) else bootstrap["hex"]
        assert_raises_rpc_error(-25, "bad-protx-bls24-auth-key-set", self.generateblock, node, node_wallet.getnewaddress(),
                                [operator_tx, bootstrap])
        assert self.key_of(node, outsider) is None

    def test_operator_keys_after_switch(self, node_wallet, node, evo_a, outsider, held, fees):
        self.log.info("From the switch: an operator key of BLS12-381 authorises nothing")
        assert_equal(node.getblockcount(), self.switch_height)
        self.refused(node, held["revoke_a"], "bad-protx-bls-retired")
        self.refused(node, held["key_a_by_bls12"], "bad-protx-pq-auth")
        # Not for a masternode without a key on BLS24-509 either: it has no operator that can act
        self.refused(node, held["service_outsider"], "bad-protx-bls-retired")
        self.refused(node, held["revoke_outsider"], "bad-protx-bls-retired")
        self.refused(node, held["key_outsider_by_bls12"], "bad-protx-pq-auth")
        for mn in (evo_a, outsider):
            assert_equal(self.state(node, mn)["PoSeBanHeight"], -1)
        assert_equal(self.key_of(node, evo_a), self.bls24_keys[evo_a.proTxHash]["public"])

    def test_owner_keys_after_switch(self, node_wallet, node, evo_a, outsider, held, fees):
        self.log.info("From the switch: the owner does not take the masternode from its operator")
        self.refused(node, held["operator_a_by_owner"], "bad-protx-bls24-operator-bound")
        new_operator = node_wallet.bls("generate")
        # What does not touch the operator is the owner's as before
        new_voting = node_wallet.getnewaddress()
        node_wallet.protx("update_registrar", evo_a.proTxHash, "", new_voting, "", fees[12])
        self.mine(node)
        state = self.state(node, evo_a)
        assert_equal(state["votingAddress"], new_voting)
        assert_equal(self.key_of(node, evo_a), self.bls24_keys[evo_a.proTxHash]["public"])
        assert_equal(state["PoSeBanHeight"], -1)
        # Nor, from the wallet, a masternode without a key: no BLS key signs the service update that would lift the
        # ban of a new operator
        assert_raises_rpc_error(-8, "no BLS key signs a service update", node_wallet.protx, "update_registrar",
                                outsider.proTxHash, new_operator["public"], "", "", fees[9])
        self.sync_blocks()

    def test_platform_ban_before_switch(self, node, evo_a, evo_b, old_platform_quorum):
        self.log.info("Until the switch the Platform quorum of BLS12-381 bans as it always did")
        # In the last blocks before the switch, when the DKGs of this cycle are over
        self.mine_to(node, self.switch_height - 2)
        self.sync_blocks()
        ban = self.platform_ban(evo_b, LLMQ_TEST_PLATFORM, old_platform_quorum, node.getblockcount())
        assert_equal(len(ban.sig), SIG_SIZE_BLS12_381)
        receiver = evo_a.get_node(self)
        peer = receiver.add_p2p_connection(P2PInterface())
        with receiver.assert_debug_log(["forward message to other nodes"]):
            peer.send_and_ping(ban)
        self.wait_until(lambda: all(n.protx("info", evo_b.proTxHash)["metaInfo"]["is_platform_banned"] for n in self.nodes))
        receiver.disconnect_p2ps()

    def test_platform_ban_after_switch(self, node, evo_a, evo_b, early_ban, new_platform_quorum):
        self.log.info("A Platform ban signed by the quorum of BLS12-381 bans no one from the switch on")
        self.mine_to(node, early_ban.requested_height)
        self.sync_blocks()
        receiver = evo_a.get_node(self)
        peer = receiver.add_p2p_connection(P2PInterface())
        assert_equal(len(early_ban.sig), SIG_SIZE_BLS12_381)
        with receiver.assert_debug_log(["PLATFORMBAN -- hash:"], unexpected_msgs=["forward message to other nodes"]):
            peer.send_and_ping(early_ban)
        assert not receiver.protx("info", evo_b.proTxHash)["metaInfo"]["is_platform_banned"]

        self.log.info("One signed by the Platform quorum on BLS24-509 does")
        ban = self.platform_ban(evo_b, LLMQ_TEST_PLATFORM_BLS24, new_platform_quorum, node.getblockcount())
        assert_equal(len(ban.sig), SIG_SIZE_BLS24_509)
        with receiver.assert_debug_log(["forward message to other nodes"]):
            peer.send_and_ping(ban)
        assert receiver.protx("info", evo_b.proTxHash)["metaInfo"]["is_platform_banned"]
        receiver.disconnect_p2ps()
        return ban.sig

    def test_mnauth(self, node, evo_b, signature_bls12, signature_bls24):
        self.log.info("A masternode is known to its peers by its key on BLS24-509")
        controller = self.nodes[0]
        self.wait_until(lambda: any(peer.get("verified_proregtx_hash") == evo_b.proTxHash for peer in controller.getpeerinfo()))
        # A peer that names the masternode and has a signature of the curve that is not the masternode's: one is
        # verified on a connection, at fifteen times what one of BLS12-381 costs. The next is not read.
        peer = controller.add_p2p_connection(P2PInterface(), services=NODE_NETWORK | NODE_BLOOM)
        force_finish_mnsync(controller)
        claim = msg_generic(b"mnauth", ser_uint256(int(evo_b.proTxHash, 16)) + signature_bls12 + signature_bls24)
        log_before = os.path.getsize(controller.debug_log_path)
        with controller.assert_debug_log(["duplicate mnauth"]):
            for _ in range(3):
                peer.send_and_ping(claim)
        controller.disconnect_p2ps()
        with open(controller.debug_log_path, encoding="utf8") as log:
            log.seek(log_before)
            assert_equal(log.read().count("mnauth signature verification failed"), 1)
        # A signature of the key of BLS12-381 alone, which is what a forger of that curve has, does not make it
        # the masternode
        peer = controller.add_p2p_connection(P2PInterface(), services=NODE_NETWORK | NODE_BLOOM)
        force_finish_mnsync(controller)
        with controller.assert_debug_log(["mnauth without a signature of the registered key on BLS24-509"]):
            peer.send_and_ping(msg_generic(b"mnauth", ser_uint256(int(evo_b.proTxHash, 16)) + signature_bls12))
        controller.disconnect_p2ps()
        # Started without the secret of that key the node claims nothing: its peers take it for an ordinary node
        self.stop_node(evo_b.nodeIdx)
        with controller.assert_debug_log([], unexpected_msgs=["mnauth without a signature of the registered key on BLS24-509"]):
            with evo_b.get_node(self).assert_debug_log(["not sending MNAUTH: the entry's operator key is not this node's"]):
                self.start_node(evo_b.nodeIdx, [f"-masternodeblsprivkey={evo_b.keyOperator}"] + self.extra_args[0])
                force_finish_mnsync(evo_b.get_node(self))
                self.connect_nodes(evo_b.nodeIdx, 0)
        assert not any(peer.get("verified_proregtx_hash") == evo_b.proTxHash for peer in controller.getpeerinfo())
        self.stop_node(evo_b.nodeIdx)
        self.start_node(evo_b.nodeIdx, [f"-masternodeblsprivkey={evo_b.keyOperator}",
                                        f"-masternodebls24privkey={self.bls24_keys[evo_b.proTxHash]['secret']}"] + self.extra_args[0])
        force_finish_mnsync(evo_b.get_node(self))
        self.connect_nodes(evo_b.nodeIdx, 0)
        self.wait_until(lambda: any(peer.get("verified_proregtx_hash") == evo_b.proTxHash for peer in controller.getpeerinfo()))
        self.sync_blocks()

    def test_operator_after_switch(self, node_wallet, node, evo_a, outsider, fees):
        self.log.info("From the switch no BLS key signs a provider transaction; the owner gives a masternode its key on BLS24-509")
        # A node is dropped by its peers when its key goes: every node keeps a connection to the controller
        for i in range(1, len(self.nodes)):
            if not any(peer["addr"].endswith(f":{p2p_port(0)}") for peer in self.nodes[i].getpeerinfo()):
                self.connect_nodes(i, 0)
        assert_raises_rpc_error(-8, "the quorums on BLS24-509 sign: only the operator's lattice key authorises a provider "
                                "transaction, and the masternode has none",
                                node_wallet.protx, "revoke", evo_a.proTxHash, evo_a.keyOperator, 1, fees[14])
        assert_raises_rpc_error(-8, "operatorKey must be a valid BLS secret key", node_wallet.protx, "revoke",
                                evo_a.proTxHash, self.bls24_keys[evo_a.proTxHash]["secret"], 1, fees[14])
        # The operator of the masternode without a key: its key of BLS12-381 registers nothing. The owner gives the
        # masternode its key on BLS24-509, with its first lattice key
        assert_raises_rpc_error(-8, "no BLS key authorises a provider transaction", self.register_bls24_key, node_wallet,
                                outsider, fees[15])
        first = node_wallet.bls24("generate")
        owner_seed = node_wallet.protx("pq_keygen", "owner", "")["seed"]
        node_wallet.protx("pq_register", outsider.proTxHash, {"owner": owner_seed, "operatorBls24": first["seed"]}, "", "", fees[16])
        self.mine(node, [outsider])
        assert_equal(self.key_of(node, outsider), first["public"])

    def test_owner_bootstrap_after_switch(self, node_wallet, node, evo_b, fees):
        self.log.info("The owner's first lattice key, signed with its key of secp256k1, keeps the key on BLS24-509")
        owner_seed = node_wallet.protx("pq_keygen", "owner", "")["seed"]
        other = node_wallet.bls24("generate")
        for keys in ({"owner": owner_seed}, {"owner": owner_seed, "operatorBls24": other["seed"]}):
            assert_raises_rpc_error(-1, "bad-protx-bls24-auth-key-set", node_wallet.protx, "pq_register", evo_b.proTxHash,
                                    keys, "", "", fees[17])
        node_wallet.protx("pq_register", evo_b.proTxHash,
                          {"owner": owner_seed, "operatorBls24": self.bls24_keys[evo_b.proTxHash]["seed"]}, "", "", fees[18])
        self.mine(node)
        state = self.state(node, evo_b)
        assert "ownerKeyId" in state["pq"]
        assert_equal(self.key_of(node, evo_b), self.bls24_keys[evo_b.proTxHash]["public"])
        return owner_seed

    def test_lattice_operator_after_switch(self, node_wallet, node, evo_b, owner_seed, held, fees):
        self.log.info("From the switch the operator's lattice key alone authorises its service updates and revocations")
        operator_seed = node_wallet.protx("pq_keygen", "operator", "")["seed"]
        node_wallet.protx("pq_register", evo_b.proTxHash,
                          {"operator": operator_seed, "operatorBls24": self.bls24_keys[evo_b.proTxHash]["seed"]},
                          "", owner_seed, fees[10])
        self.mine(node)
        assert_equal(self.state(node, evo_b)["pq"]["operatorKeyId"], node_wallet.protx("pq_keygen", "operator", operator_seed)["keyId"])
        # Signed with the key of BLS12-381 alone, by a masternode that now has a lattice key
        self.refused(node, held["service_b"], "bad-protx-bls-sig-retired")
        service_args = ["update_service_evo", evo_b.proTxHash, [f"127.0.0.1:{evo_b.nodePort}"], evo_b.keyOperator,
                        "%040x" % (evo_b.nodePort + 5), [f"127.0.0.1:{evo_b.nodePort + 3000}"],
                        [f"127.0.0.1:{evo_b.nodePort + 4000}"], "", fees[11], False]
        assert_raises_rpc_error(-8, "the masternode has a lattice operator key: its seed is needed to sign",
                                node_wallet.protx, *service_args)
        service = node_wallet.protx(*service_args, operator_seed)
        # The field of the BLS signature is empty: its zero bytes
        assert bytes(SIG_SIZE_BLS12_381) in tx_from_hex(service).vExtraPayload
        node.sendrawtransaction(service)
        self.mine(node)
        assert_equal(self.state(node, evo_b)["platformNodeID"], "%040x" % (evo_b.nodePort + 5))
        node_wallet.protx("revoke", evo_b.proTxHash, evo_b.keyOperator, 1, fees[13], True, operator_seed)
        # The revocation clears its operator keys, the one on BLS24-509 with them: the controller drops it, or it
        # lets go of the controller first
        self.sync_mempools()
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1, sync_fun=self.no_op)
        controller_addr = f"127.0.0.1:{p2p_port(0)}"
        self.wait_until(lambda: not any(peer.get("verified_proregtx_hash") == evo_b.proTxHash for peer in self.nodes[0].getpeerinfo()))
        self.wait_until(lambda: not any(peer["addr"] == controller_addr for peer in evo_b.get_node(self).getpeerinfo()))
        self.connect_nodes(evo_b.nodeIdx, 0)
        self.sync_blocks()
        assert_equal(self.state(node, evo_b)["revocationReason"], 1)


if __name__ == '__main__':
    Bls24AuthorityTest().main()
