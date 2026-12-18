#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""mnauth with the operator's lattice key, from the side of a peer that has a valid BLS mnauth
for its connection and no lattice key (a man in the middle relays one; somebody who forges the
BLS key makes one):

- for a number of blocks after an operator lattice key is mined, the BLS key alone still
  authenticates, so that a node is never one block or one restart away from its peers;
- from then on a mnauth without the lattice signature authenticates nobody, is read once on a
  connection, and a second one is punished;
- a peer that has a masternode's identity by the BLS key alone loses it to the masternode when
  that connects with both keys, and otherwise keeps it through those blocks however far the clock
  moves, and loses it at the block from which the lattice key is required;
- a node whose masternode is registered with a key it does not hold says so;
- a masternode that holds its key when the key is registered adds the key's signature on the
  connections it has, some blocks later, and twice more some blocks apart, so that a peer that
  could not read the first reads a later one; it keeps those connections when the BLS key alone
  stops counting; so does one whose connection was refused for the missing signature;
- a peer repeats the lattice signature it was authenticated with twice without a fault, and not
  a third time, nor with a signature that fails or without one;
- a peer that has not connected the block with the key reads its signature without a score, and
  a later one once it has the block;
- a lattice signature that fails to verify scores 10, in a first mnauth and in a second one."""

import time

from test_framework.messages import NODE_BLOOM, NODE_HEADERS_COMPRESSED, NODE_NETWORK, ser_compact_size
from test_framework.p2p import MESSAGEMAP, P2PInterface, p2p_lock
from test_framework.pqmn import pqai_args, PqKey, ROLE_OPERATOR, ROLE_OWNER, NoClockJumpInFlight, mnauth_required_height
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, p2p_port

PQMN_HEIGHT = 140
GRACE_BLOCKS = 48  # regtest's mnauth grace
# Those blocks' worth of seconds, and more: a BLS-only connection of the grace stays as long
GRACE_SECONDS = GRACE_BLOCKS * 150
SERVICES = NODE_NETWORK | NODE_BLOOM | NODE_HEADERS_COMPRESSED
ARGS = ["-budgetparams=10:10:10", pqai_args(PQMN_HEIGHT), "-debug=net", "-deprecatedrpc=banscore"]
NO_LATTICE_SIGNATURE = "mnauth without the lattice signature"
LATTICE_SIGNATURE_FAILED = "mnauth lattice signature verification failed"
# a signature of an operator lattice key's size that no key made
FAILING_LATTICE_SIGNATURE = ser_compact_size(3309) + bytes(3309)


class msg_mnauth_raw:
    __slots__ = ("data",)
    msgtype = b"mnauth"

    def __init__(self, data=b""):
        self.data = data

    def deserialize(self, f):
        self.data = f.read()

    def serialize(self):
        return self.data

    def __repr__(self):
        return f"msg_mnauth_raw({len(self.data)} bytes)"


MESSAGEMAP[b"mnauth"] = msg_mnauth_raw  # type: ignore[assignment]


class Relay(P2PInterface):
    """The far end of a masternode's outbound connection, which announces a chosen challenge"""

    def __init__(self, challenge):
        super().__init__()
        self.challenge = challenge

    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        self.on_connection_send_msg.mnauth_challenge = self.challenge

    def on_mnauth(self, message):
        pass


class Imposter(P2PInterface):
    """An inbound peer that announces a masternode's protocol version"""

    def __init__(self, version):
        super().__init__()
        self.version = version

    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        self.on_connection_send_msg.nVersion = self.version

    def on_mnauth(self, message):
        pass


class PqmnMnauthTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(5, 4, [ARGS] * 5)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, count=1, sync=True):
        for _ in range(count):
            self.bump_mocktime(1)
            self.generate(self.nodes[0], 1, sync_fun=self.sync_blocks if sync else self.no_op)

    def verified_as(self, mn):
        return [p for p in self.nodes[0].getpeerinfo() if p.get("verified_proregtx_hash") == mn.proTxHash]

    def log_count(self, text):
        with open(self.nodes[0].debug_log_path, encoding="utf-8") as log:
            return log.read().count(text)

    def score(self, peer):
        return next(p["banscore"] for p in self.nodes[0].getpeerinfo() if p["id"] == peer.peer_id)

    def add_imposter(self, version):
        ids_before = {p["id"] for p in self.nodes[0].getpeerinfo()}
        imposter = self.nodes[0].add_p2p_connection(Imposter(version), services=SERVICES)
        imposter.peer_id, = {p["id"] for p in self.nodes[0].getpeerinfo()} - ids_before
        return imposter

    def signed_mnauth(self, mn, imposter, p2p_idx):
        """The mnauth that the masternode's node signs for the challenge the controller gave `imposter`"""
        relay = Relay(imposter.last_message["version"].mnauth_challenge)
        self.nodes[mn.nodeIdx].add_outbound_p2p_connection(relay, p2p_idx=p2p_idx)
        relay.wait_until(lambda: "mnauth" in relay.last_message)
        with p2p_lock:
            data = relay.last_message["mnauth"].data
        relay.peer_disconnect()
        return data

    def bls_only_mnauth(self, mn, imposter, p2p_idx, strip=False):
        """The mnauth that the masternode's node, which has no lattice key, signs for the
        challenge the controller gave `imposter`; with `strip`, the node has the key and the
        lattice signature is cut off, which is what a forger of the BLS key could send"""
        data = self.signed_mnauth(mn, imposter, p2p_idx)
        if strip:
            assert len(data) > 32 + 96
            data = data[:32 + 96]
        assert_equal(len(data), 32 + 96)
        return data

    def restart_masternode(self, mn, pq_seed=None):
        pq_args = None
        if pq_seed is not None:
            pq_args = [f"-masternodepqkey={pq_seed}"]
        self.restart_node(mn.nodeIdx, extra_args=self._masternode_start_args(mn, extra_args=pq_args))
        force_finish_mnsync(self.nodes[mn.nodeIdx])

    def register_operator_key(self, mn, fee, sync=True):
        node = self.nodes[0]
        mn.pq_operator = PqKey(node, ROLE_OPERATOR)
        node.protx("pq_register_operator", mn.proTxHash, mn.keyOperator, mn.pq_operator.seed, fee)
        self.mine(sync=sync)
        state = node.protx("info", mn.proTxHash)["state"]["pq"]
        assert_equal(state["operatorKeyId"], mn.pq_operator.key_id_hex)
        return state["operatorKeyHeight"]

    def run_test(self):
        node = self.nodes[0]
        # without InstantSend a provider transaction is mined in the next block
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        mn_version = self.nodes[1].getnetworkinfo()["protocolversion"]
        first, second, third, fourth = self.mninfo

        self.log.info("Before pqai is active, a second mnauth on a connection is punished as it always was")
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], False)
        if self.verified_as(fourth):
            self.disconnect_nodes(0, fourth.nodeIdx)
        early = self.add_imposter(mn_version)
        data = self.bls_only_mnauth(fourth, early, p2p_idx=7)
        early.send_message(msg_mnauth_raw(data))
        early.sync_with_ping()
        assert_equal([p["id"] for p in self.verified_as(fourth)], [early.peer_id])
        with node.assert_debug_log(["duplicate mnauth"]):
            early.send_message(msg_mnauth_raw(data))
            early.wait_for_disconnect()
        node.clearbanned()
        self.connect_nodes(fourth.nodeIdx, 0)
        self.wait_until(lambda: len(self.verified_as(fourth)) == 1)

        self.mine(max(0, PQMN_HEIGHT - node.getblockcount()))
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], True)
        fees = [node.getnewaddress() for _ in range(7)]
        node.sendmany("", {address: 1 for address in fees})
        self.mine()

        self.log.info("A masternode whose node holds its operator lattice key before the key is registered ...")
        fourth.pq_operator = PqKey(node, ROLE_OPERATOR)
        self.restart_masternode(fourth, fourth.pq_operator.seed)
        status = self.nodes[fourth.nodeIdx].masternode("status")["pqOperatorKey"]
        assert_equal((status["missing"], status["status"]), (False, "configured, not registered"))
        self.connect_nodes(fourth.nodeIdx, 0)
        self.wait_until(lambda: len(self.verified_as(fourth)) == 1)
        fourth_id = self.verified_as(fourth)[0]["id"]
        assert "verified_pq_operator_key" not in self.verified_as(fourth)[0]
        node.protx("pq_register_operator", fourth.proTxHash, fourth.keyOperator, fourth.pq_operator.seed, fees[3])
        self.mine()
        fourth_key_height = node.protx("info", fourth.proTxHash)["state"]["pq"]["operatorKeyHeight"]
        self.log.info("... adds the key's signature on the connection it has, within a quarter of the grace, "
                      "and a peer that could not read it then ...")
        duplicates = self.log_count("duplicate mnauth")
        node.mnsync("reset")  # until it is synced again the controller reads no mnauth
        to_controller, = (p["id"] for p in self.nodes[fourth.nodeIdx].getpeerinfo() if p["addr"] == f"127.0.0.1:{p2p_port(0)}")
        with self.nodes[fourth.nodeIdx].assert_debug_log([f"Sending MNAUTH, peer={to_controller}\n"], timeout=30):
            self.mine(GRACE_BLOCKS // 4)
        assert not node.mnsync("status")["IsBlockchainSynced"]
        assert "verified_pq_operator_key" not in self.verified_as(fourth)[0]
        force_finish_mnsync(node)
        self.log.info("... reads it a quarter of the grace later")
        self.mine(GRACE_BLOCKS // 4)
        self.wait_until(lambda: self.verified_as(fourth)[0].get("verified_pq_operator_key", False), timeout=30)
        assert_equal([p["id"] for p in self.verified_as(fourth)], [fourth_id])
        self.log.info("... and its third is no fault")
        with node.assert_debug_log([f"Masternode {fourth.proTxHash} repeated the signature of its lattice key"], timeout=30):
            self.mine(GRACE_BLOCKS // 4)
        assert_equal(self.log_count("duplicate mnauth"), duplicates)
        assert_equal([(p["id"], p["banscore"]) for p in self.verified_as(fourth)], [(fourth_id, 0)])

        self.log.info("An operator lattice key is registered and the masternode's node does not hold it: it says so")
        status = self.nodes[first.nodeIdx].masternode("status")
        assert "pqOperatorKey" not in status
        key_height = self.register_operator_key(first, fees[0])
        required_height = mnauth_required_height(key_height, GRACE_BLOCKS)
        status = self.nodes[first.nodeIdx].masternode("status")["pqOperatorKey"]
        assert_equal((status["registeredKeyId"], status["missing"], status["requiredFromHeight"]),
                     (first.pq_operator.key_id_hex, True, required_height))
        assert status["status"].startswith("MISSING") and "-masternodepqkey" in status["status"]
        assert "configuredKeyId" not in status
        with self.nodes[first.nodeIdx].assert_debug_log(["WARNING: operator lattice key MISSING"]):
            self.mine()

        self.log.info("For some blocks its BLS key alone still authenticates it, also on a new connection")
        assert_equal(len(self.verified_as(first)), 1)
        with self.nodes[first.nodeIdx].assert_debug_log(["WARNING: operator lattice key MISSING"]):
            self.restart_masternode(first)
        self.connect_nodes(first.nodeIdx, 0)
        self.wait_until(lambda: len(self.verified_as(first)) == 1)
        assert_equal(self.log_count(NO_LATTICE_SIGNATURE), 0)

        self.log.info("... and a node that holds another key says that too")
        self.restart_masternode(first, PqKey(node, ROLE_OPERATOR).seed)
        status = self.nodes[first.nodeIdx].masternode("status")["pqOperatorKey"]
        assert status["missing"] and status["status"].startswith("MISMATCH") and status["configuredKeyId"] != status["registeredKeyId"]
        self.restart_masternode(first)
        self.connect_nodes(first.nodeIdx, 0)
        self.wait_until(lambda: len(self.verified_as(first)) == 1)

        self.log.info("From then on a mnauth without the lattice signature authenticates nobody")
        self.mine(required_height - 1 - node.getblockcount())
        assert_equal(len(self.verified_as(first)), 1)
        # With this block every peer drops the masternode's connections, some seconds later. The
        # sync of the framework wants a peer on every node, so the block is waited for here.
        self.mine(sync=False)
        first_node = self.nodes[first.nodeIdx]

        def has_the_block():
            if first_node.getbestblockhash() == node.getbestblockhash():
                return True
            if not first_node.getpeerinfo():
                self.connect_nodes(first.nodeIdx, 0)
            return False

        self.wait_until(has_the_block)
        self.wait_until(lambda: all(n.getbestblockhash() == node.getbestblockhash() for n in self.nodes))
        self.disconnect_nodes(0, first.nodeIdx)
        refused_before = self.log_count(NO_LATTICE_SIGNATURE)  # (one more if the masternode had to connect again for the block)
        self.connect_nodes(first.nodeIdx, 0)
        self.wait_until(lambda: self.log_count(NO_LATTICE_SIGNATURE) == refused_before + 1)
        assert_equal(self.verified_as(first), [])
        self.disconnect_nodes(0, first.nodeIdx)

        self.log.info("... is read once on a connection, and a second one is punished")
        attacker = node.add_p2p_connection(Imposter(mn_version), services=SERVICES)
        data = self.bls_only_mnauth(first, attacker, p2p_idx=1)
        before = self.log_count(NO_LATTICE_SIGNATURE)
        with node.assert_debug_log(["duplicate mnauth"]):
            for _ in range(300):
                if not attacker.is_connected:
                    break
                try:
                    attacker.send_message(msg_mnauth_raw(data))
                except OSError:
                    break  # the node has closed the connection between the check and the send
            attacker.wait_for_disconnect(timeout=60)
        assert_equal(self.log_count(NO_LATTICE_SIGNATURE) - before, 1)
        assert_equal(self.verified_as(first), [])
        node.clearbanned()

        self.log.info("A lattice signature that fails scores 10: in a first mnauth ...")
        failing = self.add_imposter(mn_version)
        with node.assert_debug_log([LATTICE_SIGNATURE_FAILED]):
            failing.send_message(msg_mnauth_raw(self.bls_only_mnauth(first, failing, p2p_idx=4) + FAILING_LATTICE_SIGNATURE))
            failing.sync_with_ping()
        assert_equal(self.score(failing), 10)
        self.log.info("... and in one after a mnauth without it")
        unscored = self.add_imposter(mn_version)
        data = self.bls_only_mnauth(first, unscored, p2p_idx=5)
        unscored.send_message(msg_mnauth_raw(data))
        unscored.sync_with_ping()
        assert_equal(self.score(unscored), 0)
        with node.assert_debug_log([LATTICE_SIGNATURE_FAILED], unexpected_msgs=["duplicate mnauth"]):
            unscored.send_message(msg_mnauth_raw(data + FAILING_LATTICE_SIGNATURE))
            unscored.sync_with_ping()
        assert_equal(self.score(unscored), 10)
        assert_equal(self.verified_as(first), [])
        failing.peer_disconnect()
        unscored.peer_disconnect()
        self.log.info("... and with the key the masternode is authenticated")
        self.restart_masternode(first, first.pq_operator.seed)
        status = self.nodes[first.nodeIdx].masternode("status")["pqOperatorKey"]
        assert_equal((status["missing"], status["status"], status["configuredKeyId"]), (False, "ok", first.pq_operator.key_id_hex))
        self.connect_nodes(first.nodeIdx, 0)
        self.wait_until(lambda: len(self.verified_as(first)) == 1)
        assert_equal(self.verified_as(first)[0]["verified_pq_operator_key"], True)

        self.log.info("A peer that repeats the lattice signature it was authenticated with does no wrong twice, and does the third time")
        self.disconnect_nodes(0, first.nodeIdx)
        repeater = self.add_imposter(mn_version)
        data = self.signed_mnauth(first, repeater, p2p_idx=6)
        assert len(data) > 32 + 96
        repeater.send_message(msg_mnauth_raw(data))
        repeater.sync_with_ping()
        assert_equal([(p["id"], p["verified_pq_operator_key"]) for p in self.verified_as(first)], [(repeater.peer_id, True)])
        with node.assert_debug_log([], unexpected_msgs=["duplicate mnauth"]):
            for _ in range(2):
                repeater.send_message(msg_mnauth_raw(data))
                repeater.sync_with_ping()
        assert_equal(self.score(repeater), 0)
        with node.assert_debug_log(["duplicate mnauth"]):
            repeater.send_message(msg_mnauth_raw(data))
            repeater.wait_for_disconnect()
        node.clearbanned()
        self.log.info("... and one whose lattice signature fails, or is missing, does wrong at once")
        for p2p_idx, lattice_signature in ((1, FAILING_LATTICE_SIGNATURE), (2, b"")):
            repeater = self.add_imposter(mn_version)
            data = self.signed_mnauth(first, repeater, p2p_idx=p2p_idx)
            repeater.send_message(msg_mnauth_raw(data))
            repeater.sync_with_ping()
            self.wait_until(lambda: [(p["id"], p["verified_pq_operator_key"]) for p in self.verified_as(first)] ==
                            [(repeater.peer_id, True)])
            with node.assert_debug_log(["duplicate mnauth"]):
                repeater.send_message(msg_mnauth_raw(data[:32 + 96] + lattice_signature))
                repeater.wait_for_disconnect()
            node.clearbanned()
        self.connect_nodes(first.nodeIdx, 0)
        self.wait_until(lambda: len(self.verified_as(first)) == 1)

        self.log.info("An identity taken with the BLS key alone before the masternode's first lattice key ...")
        self.disconnect_nodes(0, second.nodeIdx)
        imposter = self.add_imposter(mn_version)
        data = self.bls_only_mnauth(second, imposter, p2p_idx=2)
        imposter.send_message(msg_mnauth_raw(data))
        imposter.sync_with_ping()
        imposter_id, = (p["id"] for p in self.verified_as(second))
        assert "verified_pq_operator_key" not in self.verified_as(second)[0]
        self.register_operator_key(second, fees[1], sync=False)  # its node is not connected to the controller
        assert_equal([p["id"] for p in self.verified_as(second)], [imposter_id])
        self.log.info("... and which adds a lattice signature that fails is scored 10 for it, and keeps it")
        with node.assert_debug_log([LATTICE_SIGNATURE_FAILED]):
            imposter.send_message(msg_mnauth_raw(data + FAILING_LATTICE_SIGNATURE))
            imposter.sync_with_ping()
        assert_equal(self.score(imposter), 10)
        assert_equal([p["id"] for p in self.verified_as(second)], [imposter_id])
        self.log.info("... goes to the masternode when that connects with both keys")
        self.restart_masternode(second, second.pq_operator.seed)
        self.connect_nodes(second.nodeIdx, first.nodeIdx)
        self.wait_until(lambda: self.nodes[second.nodeIdx].getbestblockhash() == node.getbestblockhash())
        with node.assert_debug_log(["authenticated with its lattice key, dropping peer"]):
            self.connect_nodes(second.nodeIdx, 0)
        imposter.wait_for_disconnect()
        self.wait_until(lambda: [p["id"] for p in self.verified_as(second)] not in ([], [imposter_id]))
        assert_equal(self.verified_as(second)[0]["verified_pq_operator_key"], True)

        self.log.info("... and a connection with the BLS key alone does not take it back, though that key alone is still accepted")
        holder_id, = (p["id"] for p in self.verified_as(second))
        imposter = node.add_p2p_connection(Imposter(mn_version), services=SERVICES)
        with node.assert_debug_log(["dropping the connection that came without it"]):
            imposter.send_message(msg_mnauth_raw(self.bls_only_mnauth(second, imposter, p2p_idx=3, strip=True)))
            imposter.wait_for_disconnect()
        assert_equal([(p["id"], p["verified_pq_operator_key"]) for p in self.verified_as(second)], [(holder_id, True)])

        self.log.info("... and is kept through the grace period if the masternode does not come, however far the clock moves")
        assert_equal(len(self.verified_as(third)), 1)
        third_required_height = mnauth_required_height(self.register_operator_key(third, fees[2], sync=False), GRACE_BLOCKS)
        self.wait_until(lambda: self.nodes[third.nodeIdx].getbestblockhash() == node.getbestblockhash())
        held = [p["id"] for p in self.verified_as(third)]
        assert_equal(len(held), 1)
        with node.assert_debug_log([], unexpected_msgs=["that authenticated without the lattice key its entry names"]):
            time.sleep(6)  # (the node looks every few seconds)
            for _ in range(3):  # (the scheduler moves an hour at most at a time)
                self.bump_mocktime(GRACE_SECONDS // 3 + 5)
                time.sleep(6)
        assert_equal([p["id"] for p in self.verified_as(third)], held)
        assert_equal(len(self.verified_as(first)), 1)
        assert_equal(len(self.verified_as(second)), 1)

        self.log.info("... and is lost at the block from which the lattice key is required")
        assert "verified_pq_operator_key" not in self.verified_as(third)[0]
        with node.assert_debug_log(["that authenticated without the lattice key its entry names"], timeout=60):
            self.mine(third_required_height - node.getblockcount(), sync=False)
            self.wait_until(lambda: self.verified_as(third) == [], timeout=30)
        assert_equal(len(self.verified_as(first)), 1)
        assert_equal(len(self.verified_as(second)), 1)
        self.log.info("... while the masternode that added its key's signature has kept its connection past its own")
        assert node.getblockcount() >= mnauth_required_height(fourth_key_height, GRACE_BLOCKS)
        assert_equal([(p["id"], p["verified_pq_operator_key"]) for p in self.verified_as(fourth)], [(fourth_id, True)])

        self.log.info("A masternode refused for the missing signature, whose owner then names the key its node holds, "
                      "adds the signature on that connection and is not punished for its second mnauth")
        replacement = PqKey(node, ROLE_OPERATOR)
        self.restart_masternode(third, replacement.seed)
        refused_before = self.log_count(NO_LATTICE_SIGNATURE)
        ids_before = {p["id"] for p in node.getpeerinfo()}
        self.connect_nodes(third.nodeIdx, 0)
        self.wait_until(lambda: self.log_count(NO_LATTICE_SIGNATURE) == refused_before + 1)
        third_id, = {p["id"] for p in node.getpeerinfo()} - ids_before
        assert_equal(self.verified_as(third), [])
        node.protx("pq_register", third.proTxHash, {"owner": PqKey(node, ROLE_OWNER).seed, "operator": replacement.seed}, "", fees[4])
        self.mine(2 + GRACE_BLOCKS // 4, sync=False)
        self.wait_until(lambda: [(p["id"], p.get("verified_pq_operator_key")) for p in self.verified_as(third)] == [(third_id, True)],
                        timeout=30)
        assert_equal(node.listbanned(), [])

        self.log.info("A peer that has not connected the block with a masternode's operator lattice key reads the key's "
                      "signature without a score, and authenticates the key with it once it has the block")
        self.sync_blocks()
        # The owner's first lattice key leaves the masternode without an operator lattice key ...
        second.pq_owner = PqKey(node, ROLE_OWNER)
        node.protx("pq_register", second.proTxHash, {"owner": second.pq_owner.seed}, "", fees[5])
        self.mine(sync=False)
        assert "operatorKeyId" not in node.protx("info", second.proTxHash)["state"]["pq"]
        cleared = node.getbestblockhash()
        # ... and its node, which holds the key the owner names next and is connected to nobody, mines the block that names it
        second.pq_operator = PqKey(node, ROLE_OPERATOR)
        self.restart_masternode(second, second.pq_operator.seed)
        second_node = self.nodes[second.nodeIdx]
        if second_node.getbestblockhash() != cleared:
            second_node.submitblock(node.getblock(cleared, 0))
        assert_equal(second_node.getbestblockhash(), cleared)
        txid = node.protx("pq_register", second.proTxHash, {"operator": second.pq_operator.seed}, second.pq_owner.seed, fees[6])["txid"]
        second_node.sendrawtransaction(node.getrawtransaction(txid))
        self.bump_mocktime(1)
        key_block, = self.generate(second_node, 1, sync_fun=self.no_op)
        behind = self.add_imposter(mn_version)
        data = self.signed_mnauth(second, behind, p2p_idx=3)
        assert len(data) > 32 + 96
        behind.send_message(msg_mnauth_raw(data[:32 + 96]))
        behind.sync_with_ping()
        assert_equal([(p["id"], "verified_pq_operator_key" in p) for p in self.verified_as(second)], [(behind.peer_id, False)])
        assert_equal(node.getbestblockhash(), cleared)
        with node.assert_debug_log([], unexpected_msgs=["duplicate mnauth", LATTICE_SIGNATURE_FAILED]):
            behind.send_message(msg_mnauth_raw(data))
            behind.sync_with_ping()
        assert_equal([(p["id"], "verified_pq_operator_key" in p) for p in self.verified_as(second)], [(behind.peer_id, False)])
        node.submitblock(second_node.getblock(key_block, 0))
        assert_equal(node.getbestblockhash(), key_block)
        behind.send_message(msg_mnauth_raw(data))
        behind.sync_with_ping()
        assert_equal([(p["id"], p.get("verified_pq_operator_key")) for p in self.verified_as(second)], [(behind.peer_id, True)])
        assert_equal(self.score(behind), 0)


if __name__ == '__main__':
    PqmnMnauthTest().main()
