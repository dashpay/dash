#!/usr/bin/env python3
# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import threading
from test_framework.messages import MAX_PROTOCOL_MESSAGE_LENGTH, msg_generic
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from random import randbytes

class NetDeadlockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def run_test(self):
        node0 = self.nodes[0]
        node1 = self.nodes[1]

        self.log.info("Simultaneously send a large message on both sides")
        rand_msg = randbytes(MAX_PROTOCOL_MESSAGE_LENGTH).hex()

        thread0 = threading.Thread(target=node0.sendmsgtopeer, args=(0, "unknown", rand_msg))
        thread1 = threading.Thread(target=node1.sendmsgtopeer, args=(0, "unknown", rand_msg))

        thread0.start()
        thread1.start()
        thread0.join()
        thread1.join()

        self.log.info("Check whether a deadlock happened")
        self.generate(self.nodes[0], 1)

        self.log.info("Check that a peer that resets while both directions are paused is dropped")
        peer = node0.add_p2p_connection(P2PInterface())
        peer_id = node0.getpeerinfo()[-1]["id"]
        self.network_thread.network_event_loop.call_soon_threadsafe(peer._transport.pause_reading)
        for _ in range(2):
            node0.sendmsgtopeer(peer_id, "unknown", rand_msg)
        for _ in range(2):
            peer.send_message(msg_generic(b"unknown", bytes.fromhex(rand_msg)))
        # The first message fills the receive buffer and is not processed while sending is paused, so the second waits
        self.wait_until(lambda: node0.getpeerinfo()[-1]["bytesrecv"] > MAX_PROTOCOL_MESSAGE_LENGTH)
        node0.disconnect_p2ps()


if __name__ == '__main__':
    NetDeadlockTest().main()
