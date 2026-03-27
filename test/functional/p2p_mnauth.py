#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""
Test that a masternode sends MNAUTH only to inbound peers that reached it on its listening
or registered port, and never to inbound peers that reached it over Tor or I2P.
"""

import platform

from test_framework.test_framework import (
    DashTestFramework,
    MasternodeInfo,
)
from test_framework.util import (
    assert_equal,
    force_finish_mnsync,
    p2p_port,
)


class P2PMNAUTHTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def skip_test_if_missing_module(self):
        # protx update_service needs the controller wallet
        self.skip_if_no_wallet()

    def set_test_params(self):
        # Keep every bind of the masternode visible here instead of the implicit bind=127.0.0.1
        self.bind_to_localhost_only = False
        local_only = ["-bind=127.0.0.1"]
        self.mn_port = p2p_port(2)
        self.alt_port = p2p_port(10)
        # Only Linux routes all of 127.0.0.0/8 to the loopback interface by default
        self.has_loopback_aliases = platform.system() == "Linux"

        self.mn_args = [f"-externalip=127.0.0.1:{self.mn_port}"]
        binds = [f"-bind=127.0.0.1:{self.mn_port}", f"-bind=127.0.0.1:{self.alt_port}"]
        if self.has_loopback_aliases:
            binds.append(f"-bind=127.0.0.2:{self.mn_port}")
        self.set_dash_test_params(3, 1, extra_args=[local_only, local_only, self.mn_args + binds])

    def connector_peer(self, addr):
        return next((peer for peer in self.connector.getpeerinfo() if peer["addr"] == addr), None)

    def check_mnauth(self, addr, *, expect_mnauth):
        transport = 'v2' if self.options.v2transport else 'v1'
        self.log.info(f"Connect to {addr} over {transport}, expect {'MNAUTH' if expect_mnauth else 'no MNAUTH'}")
        mn_log = "Sending MNAUTH" if expect_mnauth else "Not sending MNAUTH on unexpected local service"
        with self.mn_node.assert_debug_log([mn_log]):
            assert_equal(self.connector.masternode("connect", addr, self.options.v2transport), "successfully connected")
            # The masternode sends MNAUTH before its first ping, so our pong means MNAUTH was processed
            self.wait_until(lambda: "pong" in (self.connector_peer(addr) or {}).get("bytessent_per_msg", {}))
        peer = self.connector_peer(addr)
        assert_equal(peer.get("verified_proregtx_hash"), self.mn.proTxHash if expect_mnauth else None)
        self.connector.disconnectnode(nodeid=peer["id"])
        self.wait_until(lambda: self.connector_peer(addr) is None)

    def wait_for_ready(self, service):
        self.wait_until(lambda: self.mn_node.masternode("status")["state"] == "READY")
        assert_equal(self.mn_node.masternode("status")["service"], service)

    def restart_mn(self, externalip, bind, *extra_args):
        self.stop_node(self.mn.nodeIdx)
        self.start_node(self.mn.nodeIdx, extra_args=[f"-masternodeblsprivkey={self.mn.keyOperator}",
                                                     f"-externalip={externalip}", f"-bind={bind}", *extra_args])
        self.connect_nodes(self.mn.nodeIdx, 0)
        force_finish_mnsync(self.mn_node)
        self.wait_for_ready(externalip)

    def run_test(self):
        self.mn: MasternodeInfo = self.mninfo[0]
        self.mn_node = self.mn.get_node(self)
        self.connector = self.nodes[1]
        assert_equal(self.mn.nodePort, self.mn_port)

        self.wait_for_ready(f"127.0.0.1:{self.mn_port}")
        self.check_mnauth(f"127.0.0.1:{self.mn_port}", expect_mnauth=True)
        self.check_mnauth(f"127.0.0.1:{self.alt_port}", expect_mnauth=False)
        if self.has_loopback_aliases:
            # NAT-style: the bind address differs from the advertised one, the port matches
            self.check_mnauth(f"127.0.0.2:{self.mn_port}", expect_mnauth=True)

        self.log.info("Tag the registered port as an onion listener: port matches, only the network differs")
        self.restart_mn(f"127.0.0.1:{self.mn_port}", f"127.0.0.1:{self.mn_port}=onion")
        self.check_mnauth(f"127.0.0.1:{self.mn_port}", expect_mnauth=False)

        self.log.info("Register a routable service behind a port-translating forwarder: the peer source is loopback")
        self.log.info("The forwarder target is the first bind, the registered port is a second bind")
        public_service = f"1.1.1.1:{self.mn_port}"
        self.mn.update_service(self.nodes[0], submit=True, addrs_core_p2p=[public_service])
        self.bump_mocktime(10 * 60 + 1)  # to make the tx safe to include in a block
        self.generate(self.nodes[0], 1)
        # The startup check that the service is reachable fails on regtest without consequence, don't wait for it
        self.restart_mn(public_service, f"127.0.0.1:{self.alt_port}", f"-bind=127.0.0.1:{self.mn_port}", "-timeout=100")
        self.check_mnauth(f"127.0.0.1:{self.alt_port}", expect_mnauth=True)
        self.check_mnauth(f"127.0.0.1:{self.mn_port}", expect_mnauth=True)


if __name__ == '__main__':
    P2PMNAUTHTest().main()
