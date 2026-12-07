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
- a peer that has a masternode's identity by the BLS key alone loses it: to the masternode when
  that connects with both keys, and otherwise at a random time within those blocks' worth of
  seconds;
- a node whose masternode is registered with a key it does not hold says so."""

import time

from test_framework.messages import NODE_BLOOM, NODE_HEADERS_COMPRESSED, NODE_NETWORK
from test_framework.p2p import MESSAGEMAP, P2PInterface, p2p_lock
from test_framework.pqmn import pqai_args, PqKey, ROLE_OPERATOR, NoClockJumpInFlight, mnauth_required_height
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, p2p_port

PQMN_HEIGHT = 140
GRACE_BLOCKS = 48  # regtest's mnauth grace
# DropBlsOnlyPeers closes such a connection at a random time within this, from when it first looks
DROP_WINDOW_SECONDS = GRACE_BLOCKS * 150 // 2
SERVICES = NODE_NETWORK | NODE_BLOOM | NODE_HEADERS_COMPRESSED
ARGS = ["-budgetparams=10:10:10", pqai_args(PQMN_HEIGHT), "-debug=net"]
NO_LATTICE_SIGNATURE = "mnauth without the lattice signature"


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
        self.set_dash_test_params(4, 3, [ARGS] * 4)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, count=1, sync=True):
        for _ in range(count):
            self.bump_mocktime(1)
            self.generate(self.nodes[0], 1, sync_fun=self.sync_reconnecting if sync else self.no_op)

    def sync_reconnecting(self):
        """The blocks synced; a node that its peers dropped (the BLS key alone, in the grace) connects again"""
        def synced():
            for i, n in enumerate(self.nodes[1:], start=1):
                if not n.getpeerinfo():
                    n.addnode(f"127.0.0.1:{p2p_port(0)}", "onetry")
            return len({n.getbestblockhash() for n in self.nodes}) == 1
        self.wait_until(synced)

    def verified_again(self, mn):
        """Whether the controller holds the masternode as verified, connecting it again if it was dropped"""
        if len(self.verified_as(mn)) == 1:
            return True
        if not self.nodes[mn.nodeIdx].getpeerinfo():
            self.nodes[mn.nodeIdx].addnode(f"127.0.0.1:{p2p_port(0)}", "onetry")
        return False

    def verified_as(self, mn):
        return [p for p in self.nodes[0].getpeerinfo() if p.get("verified_proregtx_hash") == mn.proTxHash]

    def log_count(self, text):
        with open(self.nodes[0].debug_log_path, encoding="utf-8") as log:
            return log.read().count(text)

    def bls_only_mnauth(self, mn, imposter, p2p_idx, strip=False):
        """The mnauth that the masternode's node, which has no lattice key, signs for the
        challenge the controller gave `imposter`; with `strip`, the node has the key and the
        lattice signature is cut off, which is what a forger of the BLS key could send"""
        relay = Relay(imposter.last_message["version"].mnauth_challenge)
        self.nodes[mn.nodeIdx].add_outbound_p2p_connection(relay, p2p_idx=p2p_idx)
        relay.wait_until(lambda: "mnauth" in relay.last_message)
        with p2p_lock:
            data = relay.last_message["mnauth"].data
        relay.peer_disconnect()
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
        node.protx("pq_register_operator", mn.proTxHash, mn.keyOperator, mn.pq_operator.seed, "", fee)
        self.mine(sync=sync)
        state = node.protx("info", mn.proTxHash)["state"]["pq"]
        assert_equal(state["operatorKeyId"], mn.pq_operator.key_id_hex)
        return state["operatorKeyHeight"]

    def run_test(self):
        node = self.nodes[0]
        # without InstantSend a provider transaction is mined in the next block
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.mine(max(0, PQMN_HEIGHT - node.getblockcount()))
        assert_equal(node.getdeploymentinfo()["deployments"]["pqai"]["active"], True)
        mn_version = self.nodes[1].getnetworkinfo()["protocolversion"]
        fees = [node.getnewaddress() for _ in range(4)]
        node.sendmany("", {address: 1 for address in fees})
        self.mine()
        first, second, third = self.mninfo

        self.log.info("An operator lattice key is registered and the masternode's node does not hold it: it says so")
        status = self.nodes[first.nodeIdx].masternode("status")
        assert "pqOperatorKey" not in status
        key_height = self.register_operator_key(first, fees[0])
        # every masternode has a height of its own, a function of its entry: not all that were registered in one block end in one
        required_height = mnauth_required_height(key_height, GRACE_BLOCKS)
        assert required_height in (key_height + GRACE_BLOCKS, key_height + GRACE_BLOCKS + 1)
        status = self.nodes[first.nodeIdx].masternode("status")["pqOperatorKey"]
        assert_equal((status["registeredKeyId"], status["missing"], status["requiredFromHeight"]),
                     (first.pq_operator.key_id_hex, True, required_height))
        assert status["status"].startswith("MISSING") and "-masternodepqkey" in status["status"]
        assert "configuredKeyId" not in status
        with self.nodes[first.nodeIdx].assert_debug_log(["WARNING: operator lattice key MISSING"]):
            self.mine()

        self.log.info("For some blocks its BLS key alone still authenticates it, also on a new connection")
        # (in the grace its peers drop it at a random time; it is then connected again and authenticated anew)
        self.wait_until(lambda: self.verified_again(first))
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
        self.wait_until(lambda: self.verified_again(first))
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
        self.log.info("... and with the key the masternode is authenticated")
        self.restart_masternode(first, first.pq_operator.seed)
        status = self.nodes[first.nodeIdx].masternode("status")["pqOperatorKey"]
        assert_equal((status["missing"], status["status"], status["configuredKeyId"]), (False, "ok", first.pq_operator.key_id_hex))
        self.connect_nodes(first.nodeIdx, 0)
        self.wait_until(lambda: len(self.verified_as(first)) == 1)
        assert_equal(self.verified_as(first)[0]["verified_pq_operator_key"], True)

        self.log.info("An identity taken with the BLS key alone before the masternode's first lattice key ...")
        self.disconnect_nodes(0, second.nodeIdx)
        imposter = node.add_p2p_connection(Imposter(mn_version), services=SERVICES)
        imposter.send_message(msg_mnauth_raw(self.bls_only_mnauth(second, imposter, p2p_idx=2)))
        imposter.sync_with_ping()
        imposter_id, = (p["id"] for p in self.verified_as(second))
        assert "verified_pq_operator_key" not in self.verified_as(second)[0]
        self.register_operator_key(second, fees[1], sync=False)  # its node is not connected to the controller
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

        self.log.info("... and is lost at a random time within the grace period if the masternode does not come")
        assert_equal(len(self.verified_as(third)), 1)
        third_required_height = mnauth_required_height(self.register_operator_key(third, fees[2], sync=False), GRACE_BLOCKS)
        self.wait_until(lambda: self.nodes[third.nodeIdx].getbestblockhash() == node.getbestblockhash())
        assert_equal(len(self.verified_as(third)), 1)
        with node.assert_debug_log(["that authenticated without the lattice key its entry names"], timeout=60):
            # the node looks every few seconds: once to choose the time, once more when it has come
            time.sleep(6)
            for _ in range(2):  # (the scheduler moves an hour at most at a time)
                self.bump_mocktime(DROP_WINDOW_SECONDS // 2 + 5)
            self.wait_until(lambda: self.verified_as(third) == [], timeout=30)
        assert_equal(len(self.verified_as(first)), 1)
        assert_equal(len(self.verified_as(second)), 1)

        self.log.info("... or, if it came back with the BLS key alone, at the block from which the lattice key is required")
        # Its node may have connected again by itself in the meantime. If not it is asked to, once
        # its own end of the closed connection is gone: until then it takes itself for connected.
        third_node, controller_address = self.nodes[third.nodeIdx], f"127.0.0.1:{p2p_port(0)}"

        def connected_again():
            if len(self.verified_as(third)) == 1:
                return True
            if not any(peer["addr"] == controller_address for peer in third_node.getpeerinfo()):
                third_node.addnode(controller_address, "onetry")
            return False

        self.wait_until(connected_again, timeout=60)
        assert_equal(len(self.verified_as(third)), 1)
        assert "verified_pq_operator_key" not in self.verified_as(third)[0]
        with node.assert_debug_log(["that authenticated without the lattice key its entry names"], timeout=60):
            self.mine(third_required_height - node.getblockcount(), sync=False)
            self.wait_until(lambda: self.verified_as(third) == [], timeout=30)
        assert_equal(len(self.verified_as(first)), 1)
        assert_equal(len(self.verified_as(second)), 1)


if __name__ == '__main__':
    PqmnMnauthTest().main()
