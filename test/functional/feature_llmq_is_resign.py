#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

'''
feature_llmq_is_resign.py

Masternodes sign the InstantSend lock of a transaction that is still unmined again once a quorum of a newer cycle
signs its request id, at most MAX_LOCKS_RESIGNED_PER_QUORUM a quorum and block, and every node takes the newer lock in
place of the one it holds. A node that starts afterwards takes the newer lock and refuses a block that conflicts
with it. With pqai active, a node refuses a lock once its quorum is replaced twice below the ChainLocked chain, unless
it verified the lock before.
'''

import re
from collections import Counter

from test_framework.messages import COIN, CInv, from_hex, hash256, msg_getdata, msg_isdlock, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_greater_than, force_finish_mnsync, softfork_active

MAX_LOCKS_RESIGNED_PER_QUORUM = 32
MSG_ISDLOCK = 31


class LLMQISResignTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # Node 1 is a plain node that starts once the locks were signed again; the masternodes are nodes 2 to 5
        self.set_dash_test_params(6, 4, extra_args=[["-vbparams=pqai:0:999999999999:200:10:8:6:5:0"]] * 6)
        self.set_dash_llmq_test_params(4, 4)
        self.supports_cli = False

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def online(self):
        return [n for n in self.nodes if n is not self.nodes[1]]

    def chainlocked_block(self):
        tip = self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(self.online()))[0]
        for n in self.online():
            self.wait_for_chainlocked_block(n, tip)

    def resign_lines(self, mn, offset):
        with open(mn.debug_log_path, encoding='utf-8') as f:
            f.seek(offset)
            return re.findall(r"txid=([0-9a-f]{64}): re-signing the lock of cycle height \d+ with quorum ([0-9a-f]{64})", f.read())

    def log_size(self, node):
        with open(node.debug_log_path, encoding='utf-8') as f:
            return f.seek(0, 2)

    def cycle_of(self, node, txid):
        return node.getislocks([txid])[0]['cycleHash']

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_cycle_quorum()
        self.chainlocked_block()
        self.isolate_node(1)

        count = 2 * MAX_LOCKS_RESIGNED_PER_QUORUM + 8
        funding = node.sendmany("", {node.getnewaddress(): 1 for _ in range(count + 1)})
        self.wait_for_instantlock(funding, nodes=self.online())
        self.chainlocked_block()
        coins = [{"txid": funding, "vout": n} for n, out in enumerate(node.getrawtransaction(funding, True)['vout'])
                 if out['value'] == 1]
        assert_equal(len(coins), count + 1)

        def spend(coin):
            raw = node.signrawtransactionwithwallet(node.createrawtransaction([coin], {node.getnewaddress(): 0.999}))['hex']
            return raw, node.sendrawtransaction(raw)

        self.log.info("A transaction that is mined and ChainLocked before the rotation")
        _, mined_txid = spend(coins.pop())
        self.wait_for_instantlock(mined_txid, nodes=self.online())
        self.chainlocked_block()
        assert mined_txid not in node.getrawmempool()

        self.log.info(f"{count} locked transactions that stay unmined across the rotation")
        raws = {}
        for coin in coins:
            raw, txid = spend(coin)
            raws[txid] = raw
            # Only node 0 mines
            node.prioritisetransaction(txid, -COIN)
        self.wait_for_instantlock(*raws, nodes=self.online())
        old_locks = {txid: node.getislocks([txid])[0] for txid in raws}
        old_cycle = old_locks[next(iter(raws))]['cycleHash']
        assert all(lock['cycleHash'] == old_cycle for lock in old_locks.values())

        mns = [info.get_node(self) for info in self.mninfo]
        offsets = [self.log_size(m) for m in mns]
        self.mine_cycle_quorum()
        new_cycle = node.getblockhash(node.getblockcount() - node.getblockcount() % 24)

        self.log.info("The first block of the newer quorums starts at most MAX_LOCKS_RESIGNED_PER_QUORUM sessions a quorum")
        for m in mns:
            m.syncwithvalidationinterfacequeue()
        # A session needs three of the four shares, and a member signs only after its own pass: at least three
        # masternodes choose before any session completes, so the longest choice is the whole one
        scans = [self.resign_lines(m, o) for m, o in zip(mns, offsets)]
        first = max(scans, key=len)
        mn = mns[scans.index(first)]
        for scan in scans:
            assert max(Counter(quorum for _, quorum in scan).values(), default=0) <= MAX_LOCKS_RESIGNED_PER_QUORUM
        assert_equal(max(Counter(quorum for _, quorum in first).values()), MAX_LOCKS_RESIGNED_PER_QUORUM)
        self.wait_until(lambda: all(sum(self.cycle_of(n, txid) == new_cycle for txid in raws) == len(first)
                                    for n in self.online()))
        assert_greater_than(count, len(first))
        assert_equal(len(set(txid for txid, _ in first)), len(first))
        assert mined_txid not in {txid for txid, _ in first}
        assert all(node.getrawtransaction(txid, True)['instantlock'] for txid in raws)

        self.log.info("The next block signs the rest, and every node holds the newer locks")
        offsets = [self.log_size(m) for m in mns]
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(self.online()))
        for m in mns:
            m.syncwithvalidationinterfacequeue()
        rest = max((self.resign_lines(m, o) for m, o in zip(mns, offsets)), key=len)
        self.wait_until(lambda: all(self.cycle_of(n, txid) == new_cycle for n in self.online() for txid in raws))
        assert_equal(len(rest), count - len(first))
        assert_equal(set(raws), {txid for txid, _ in first} | {txid for txid, _ in rest})
        assert all(txid in node.getrawmempool() for txid in raws)
        # All of one cycle, so each quorum starts with its lowest request ids
        for quorum in {q for _, q in rest}:
            assert_greater_than(min(request_id_order(old_locks[txid]) for txid, q in rest if q == quorum),
                                max(request_id_order(old_locks[txid]) for txid, q in first if q == quorum))

        self.log.info("Locks of the newest cycle are not signed again")
        offset = self.log_size(mn)
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(self.online()))
        mn.syncwithvalidationinterfacequeue()
        assert_equal(self.resign_lines(mn, offset), [])

        txid, raw = next(iter(raws.items()))
        new_lock = node.getislocks([txid])[0]
        assert new_lock['hex'] != old_locks[txid]['hex']
        assert_equal(new_lock['id'], old_locks[txid]['id'])
        assert_equal(new_lock['inputs'], old_locks[txid]['inputs'])
        new_hash, old_hash = (int(lock_hash(lock), 16) for lock in (new_lock, old_locks[txid]))

        self.log.info("A node serves the newer lock and no longer the older one")
        peer = node.add_p2p_connection(P2PInterface())
        peer.send_and_ping(msg_getdata([CInv(MSG_ISDLOCK, new_hash)]))
        assert_equal(peer.last_message['isdlock'].serialize().hex(), new_lock['hex'])
        peer.send_and_ping(msg_getdata([CInv(MSG_ISDLOCK, old_hash)]))
        assert_equal(peer.last_message['notfound'].vec[0].hash, old_hash)
        node.disconnect_p2ps()

        self.log.info("A node that starts afterwards takes the newer lock and drops the older one")
        late = self.nodes[1]
        self.reconnect_isolated_node(1, 0)
        self.sync_blocks()
        assert_equal(late.getrawmempool(), [])
        locked = tx_from_hex(raw)
        # Without a fee, so that the block's coinbase stays as built for an empty block
        conflict = node.signrawtransactionwithwallet(node.createrawtransaction(
            [{"txid": f"{locked.vin[0].prevout.hash:064x}", "vout": locked.vin[0].prevout.n}],
            {node.getnewaddress(): 1}))['hex']
        # Mined before the node knows of the lock, and not submitted
        conflicting_block = self.generateblock(late, node.getnewaddress(), [conflict], False, sync_fun=self.no_op)["hex"]
        peer = late.add_p2p_connection(P2PInterface())
        late.sendrawtransaction(raw)
        peer.send_and_ping(isdlock(new_lock))
        self.wait_until(lambda: late.getrawtransaction(txid, True)['instantlock'])
        assert_equal(self.cycle_of(late, txid), new_cycle)
        with late.assert_debug_log([f"islock={lock_hash(old_locks[txid])}: processing islock"]):
            peer.send_and_ping(isdlock(old_locks[txid]))
        # The worker takes this one only after it has decided on the older lock
        marker_txid, marker_raw = list(raws.items())[1]
        late.sendrawtransaction(marker_raw)
        peer.send_and_ping(isdlock(node.getislocks([marker_txid])[0]))
        self.wait_until(lambda: late.getrawtransaction(marker_txid, True)['instantlock'])
        assert_equal(late.getislocks([txid])[0]['hex'], new_lock['hex'])

        self.log.info("It refuses a block with a transaction that conflicts with the lock")
        assert_equal(late.submitblock(conflicting_block), "conflict-tx-lock")

        self.log.info("A lock verified before its quorum retires keeps binding")
        assert softfork_active(node, 'pqai')
        (kept_txid, kept_raw), (retired_txid, retired_raw) = list(raws.items())[2:4]
        # Without other nodes, so that it can't get the transaction of the lock
        self.isolate_node(1)
        late.disconnect_p2ps()
        late.setnetworkactive(True)
        peer = late.add_p2p_connection(P2PInterface())
        with late.assert_debug_log([f"ProcessInstantSendLock -- txid={kept_txid}"], timeout=10):
            peer.send_and_ping(isdlock(old_locks[kept_txid]))
        late.disconnect_p2ps()
        self.mine_cycle_quorum()
        # The coinbase of the second block has the ChainLock of the first
        self.chainlocked_block()
        self.chainlocked_block()
        self.wait_until(lambda: self.cycle_of(node, retired_txid) not in (old_cycle, new_cycle))
        self.reconnect_isolated_node(1, 0)
        self.sync_blocks()
        force_finish_mnsync(late)
        assert kept_txid not in late.getrawmempool()
        late.sendrawtransaction(kept_raw)
        self.wait_until(lambda: late.getrawtransaction(kept_txid, True)['instantlock'])
        assert_equal(late.getislocks([kept_txid])[0]['hex'], old_locks[kept_txid]['hex'])

        self.log.info("After a restart, with only the ChainLock of the tip's coinbase, it refuses a retired lock and takes the newest")
        self.restart_node(1, extra_args=self.extra_args[1] + ["-connect=0"])
        force_finish_mnsync(late)
        peer = late.add_p2p_connection(P2PInterface())
        late.sendrawtransaction(retired_raw)
        with late.assert_debug_log([f"txid={retired_txid}", "quorum retired"], unexpected_msgs=["Misbehaving"], timeout=20):
            peer.send_and_ping(isdlock(old_locks[retired_txid]))
        assert not late.getrawtransaction(retired_txid, True)['instantlock']
        newest_lock = node.getislocks([retired_txid])[0]
        peer.send_and_ping(isdlock(newest_lock))
        self.wait_until(lambda: late.getrawtransaction(retired_txid, True)['instantlock'])
        assert_equal(late.getislocks([retired_txid])[0]['hex'], newest_lock['hex'])

def isdlock(lock):
    return from_hex(msg_isdlock(), lock['hex'])


def lock_hash(lock):
    return hash256(bytes.fromhex(lock['hex']))[::-1].hex()


def request_id_order(lock):
    """The lock's request id as uint256 compares it: by the bytes of the hex from the last"""
    return bytes.fromhex(lock['id'])[::-1]


if __name__ == '__main__':
    LLMQISResignTest().main()
