#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend while the active quorums are of both eras.

From the tripwire proof on, masternodes sign every transaction under the
retirement epoch and none under epoch 0, and only quorums whose cycle began at
or after the proof sign. With one active quorum of each era, a spend of one coin
whose inputs all fall to the new quorum is locked; a spend of that coin with
another coin, whose input falls to the old quorum, waits, rather than being
locked under epoch 0 at the same tip (as it was before: the two locks then
bound until the retirement, where only the newer one did, and the payment a
merchant took as locked was spent otherwise). The spend that is locked is the
one mined at the retirement.
"""
from decimal import Decimal
import struct
import time

from test_framework.key import ECKey
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    from_hex,
    hash256,
    msg_isdlock,
    ser_string,
    ser_vector,
)
from test_framework.p2p import P2PInterface
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

GRACE = 96
MERCHANT = 1
NO_QUORUM = "no quorum may sign it now"


def req_id_inlock(txid_hex, vout, epoch):
    op = COutPoint(int(txid_hex, 16), vout).serialize()
    return hash256(ser_string(b"inlock") + op + (struct.pack("<I", epoch) if epoch != 0 else b""))


def req_id_islock(outpoints, epoch):
    ops = [COutPoint(int(txid_hex, 16), vout) for txid_hex, vout in outpoints]
    return hash256(ser_string(b"islock") + ser_vector(ops) + (struct.pack("<I", epoch) if epoch != 0 else b""))


def dip0024_slot(req_id_raw, num_slots=2):
    """The active quorum a request id falls to (SelectQuorumForSigning with rotation)"""
    n = num_slots.bit_length() - 1
    b = int.from_bytes(req_id_raw[24:32], "little")
    return ((1 << n) - 1) & (b >> (64 - n - 1))


class PQMixedQuorumsTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def set_test_params(self):
        self.tripwire_key = ECKey()
        self.tripwire_key.generate()
        self.pq_args = [
            "-vbparams=pqai2:0:9999999999:0:10:8:8:5:0",
            f"-pqretirementgrace={GRACE}",
            f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
            "-whitelist=127.0.0.1",
        ]
        # node0 mines and pays, node1 is paid, the rest are twelve masternodes
        self.set_dash_test_params(14, 12, [list(self.pq_args) for _ in range(14)])
        self.set_dash_llmq_test_params(4, 3)

    def epoch_of(self, n, txid):
        lock = n.getislocks([txid])[0]
        return None if lock == "None" else lock.get("epoch", 0)

    def send_lock(self, n, lock_hex):
        peer = n.add_p2p_connection(P2PInterface())
        peer.send_and_ping(from_hex(msg_isdlock(), lock_hex))
        n.disconnect_p2ps()

    def logged(self, n, txid, text):
        return any(f"txid={txid}" in line and text in line for line in n.debug_log_path.read_text(encoding="utf-8").splitlines())

    def get_active_dip0024_quorums(self, node):
        by_idx = {}
        for qhash in node.quorum("list")["llmq_test_dip0024"]:
            info = node.quorum("info", 103, qhash)
            idx = info["quorumIndex"]
            members = {m["proTxHash"] for m in info["members"] if m["valid"]}
            if idx not in by_idx or info["height"] > by_idx[idx]["height"]:
                by_idx[idx] = {"qhash": qhash, "height": info["height"], "members": members}
        return by_idx

    def run_test(self):
        node = self.nodes[0]
        merchant = self.nodes[MERCHANT]
        mns = [m.get_node(self) for m in self.mninfo]
        protx_to_mn = {m.proTxHash: m for m in self.mninfo}

        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()

        while not node.getpqinfo()["active"]:
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.sync_blocks)

        # Create tripwire bounty output + 32 PQ UTXOs (0.5 DASH each) BEFORE tripwire
        bounty_script = key_to_p2pkh_script(self.tripwire_key.get_pubkey().get_bytes())
        bounty = CTransaction()
        bounty.nVersion = 2
        bounty.vout = [CTxOut(5 * COIN, bounty_script)]
        bounty_signed = node.signrawtransactionwithwallet(node.fundrawtransaction(bounty.serialize().hex())["hex"])["hex"]
        bounty_txid = node.sendrawtransaction(bounty_signed)
        bounty_vout = next(o["n"] for o in node.decoderawtransaction(bounty_signed)["vout"] if o["scriptPubKey"]["hex"] == bounty_script.hex())

        pq_addrs = [node.pqgetnewaddress() for _ in range(32)]
        fund_txid = node.sendmany("", {a: Decimal("0.5") for a in pq_addrs})
        decoded_fund = node.gettransaction(fund_txid, True, True)["decoded"]
        pq_coins = []
        pq_addr_set = set(pq_addrs)
        for o in decoded_fund["vout"]:
            if o["scriptPubKey"].get("address") in pq_addr_set:
                pq_coins.append({
                    "txid": fund_txid,
                    "vout": o["n"],
                    "scriptPubKey": o["scriptPubKey"]["hex"],
                    "amount": o["value"],
                })
        assert_equal(len(pq_coins), 32)

        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1, sync_fun=self.sync_blocks)

        # Mine pre-tripwire DIP0024 cycle (both slots hold Q_old with cycle < tripwire)
        self.mine_cycle_quorum()
        for _ in range(9):
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.sync_blocks)
        old_quorums = self.get_active_dip0024_quorums(node)
        assert_equal(len(old_quorums), 2)
        self.log.info(f"Pre-tripwire active DIP0024 quorums: {[(k, v['qhash'][:10], v['height']) for k, v in old_quorums.items()]}")

        # Fire tripwire proof!
        claim = CTransaction()
        claim.nVersion = 2
        claim.vin = [CTxIn(COutPoint(int(bounty_txid, 16), bounty_vout))]
        claim.vout = [CTxOut(5 * COIN - 10000, bytes.fromhex(node.getaddressinfo(node.pqgetnewaddress())["scriptPubKey"]))]
        sighash, err = LegacySignatureHash(bounty_script, claim, 0, SIGHASH_ALL)
        assert err is None
        claim.vin[0].scriptSig = CScript([self.tripwire_key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL]), self.tripwire_key.get_pubkey().get_bytes()])
        claim_txid = node.sendrawtransaction(claim.serialize().hex())
        self.wait_until(lambda: all(self.epoch_of(n, claim_txid) is not None for n in [node] + mns), timeout=60)
        self.bump_mocktime(1)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        tripwire_height = node.getblockcount()
        retirement = node.getpqinfo()["retirement_height"]
        self.log.info(f"Tripwire at {tripwire_height}, retirement R={retirement}")
        assert all(v["height"] < tripwire_height for v in old_quorums.values())

        # Create a mixed active set: 1 slot holds Q_new (cycle >= tripwire) and 1 slot holds Q_old (cycle < tripwire)
        # with |Q_new ∩ Q_old| <= 1 (mirroring mainnet 60/3000 expected overlap 1.2 << 15 slack!).
        new_slot = None
        old_slot = None
        for attempt in range(2):
            # Advance to next dkgInterval (cycle base h % 24 == 0) + 1 so both DKG sessions exist
            while node.getblockcount() % 24 != 0:
                self.bump_mocktime(1)
                self.generate(node, 1, sync_fun=self.sync_blocks)
            cycle_base = node.getblockcount()
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.sync_blocks)  # cycle_base + 1 (quorumIndex=1 init)
            time.sleep(1.5)

            # Inspect dkgstatus across all 12 MNs to find members of session 0 and session 1
            sess_members = {0: set(), 1: set()}

            def sessions_ready():
                sess_members[0].clear()
                sess_members[1].clear()
                for m in self.mninfo:
                    st = m.get_node(self).quorum("dkgstatus", 2)
                    for s in st.get("session", []):
                        if s.get("llmqType") == "llmq_test_dip0024":
                            qi = s.get("status", {}).get("quorumIndex", s.get("quorumIndex"))
                            if qi in (0, 1):
                                sess_members[qi].add(m.proTxHash)
                return len(sess_members[0]) == 4 and len(sess_members[1]) == 4

            self.wait_until(sessions_ready, timeout=30)
            ov01 = len(sess_members[0] & old_quorums[1]["members"])
            ov10 = len(sess_members[1] & old_quorums[0]["members"])
            self.log.info(f"Cycle {cycle_base}: |new0 ∩ old1|={ov01}, |new1 ∩ old0|={ov10}")

            if min(ov01, ov10) <= 1:
                new_slot, old_slot = (0, 1) if ov01 <= ov10 else (1, 0)
                # Stop 1 member of sess_members[old_slot] (disjoint from sess_members[new_slot]!) so ONLY old_slot fails DKG
                assert len(sess_members[0] & sess_members[1]) == 0
                victim_protx = sorted(sess_members[old_slot])[0]
                victim_mn = protx_to_mn[victim_protx]
                self.log.info(f"Keeping slot {new_slot} as Q_new, failing slot {old_slot} DKG by isolating MN {victim_mn.nodeIdx}")
                vnode = victim_mn.get_node(self)
                vnode.setnetworkactive(False)
                self.wait_until(lambda: vnode.getconnectioncount() == 0, timeout=15)
                online_nodes = [n for i, n in enumerate(self.nodes) if i != victim_mn.nodeIdx]

                # Advance DKG phase by phase until new_slot commitment is mined
                for step in range(15):
                    time.sleep(0.6)
                    self.bump_mocktime(1)
                    self.generate(node, 1, sync_fun=lambda: self.sync_blocks(online_nodes))
                    cur = self.get_active_dip0024_quorums(node)
                    if cur[new_slot]["height"] >= cycle_base:
                        break
                assert cur[new_slot]['height'] >= cycle_base, f"new_slot DKG did not mine: {cur}"
                assert cur[old_slot]['height'] < tripwire_height, f"old_slot unexpectedly updated: {cur}"

                # Reconnect the isolated MN and advance 9 blocks so Q_new is active at tip - SIGN_HEIGHT_OFFSET (8)
                vnode.setnetworkactive(True)
                self.connect_nodes(victim_mn.nodeIdx, 0)
                self.sync_blocks()
                for _ in range(9):
                    self.bump_mocktime(1)
                    self.generate(node, 1, sync_fun=self.sync_blocks)
                break
            else:
                # Fail BOTH slots (stop 1 from each) so old_quorums stay intact, then retry next cycle
                v0 = protx_to_mn[sorted(sess_members[0])[0]]
                v1 = protx_to_mn[sorted(sess_members[1])[0]]
                self.stop_node(v0.nodeIdx)
                self.stop_node(v1.nodeIdx)
                online = [n for i, n in enumerate(self.nodes) if i not in (v0.nodeIdx, v1.nodeIdx)]
                while node.getblockcount() < cycle_base + 21:
                    self.bump_mocktime(1, nodes=online)
                    self.generate(node, 1, sync_fun=lambda: self.sync_blocks(online))
                for v in (v0, v1):
                    self.start_masternode(v, extra_args=[f"-mocktime={self.mocktime}"])
                    self.connect_nodes(v.nodeIdx, 0)
                self.sync_blocks()

        assert new_slot is not None, "Could not obtain |Q_new ∩ Q_old| <= 1 in 2 cycles"
        active_q = self.get_active_dip0024_quorums(node)
        q_new = active_q[new_slot]
        q_old = active_q[old_slot]
        overlap = q_new["members"] & q_old["members"]
        tip_h = node.getblockcount()
        assert tip_h < retirement - 2
        assert q_new["height"] >= tripwire_height
        assert q_old["height"] < tripwire_height
        assert len(overlap) <= 1
        self.log.info(
            f"MIXED ACTIVE SET AT TIP H={tip_h} (R={retirement}): "
            f"slot {new_slot}=Q_new(cycle={q_new['height']}), slot {old_slot}=Q_old(cycle={q_old['height']}), "
            f"|Q_new ∩ Q_old|={len(overlap)}"
        )

        # Find PQ UTXOs in0 and in1 matching the exact slot mapping:
        #   in0: epoch-1 inlock -> new_slot, epoch-1 islock([in0]) -> new_slot, epoch-0 inlock -> old_slot
        #   in1: epoch-1 inlock -> old_slot (the setup in which the masternodes once locked T_B under epoch 0), epoch-0 inlock -> old_slot,
        #        epoch-0 islock([in0, in1]) -> old_slot
        in0 = None
        in1 = None
        cand0 = [
            c for c in pq_coins
            if dip0024_slot(req_id_inlock(c["txid"], c["vout"], 1)) == new_slot
            and dip0024_slot(req_id_islock([(c["txid"], c["vout"])], 1)) == new_slot
            and dip0024_slot(req_id_inlock(c["txid"], c["vout"], 0)) == old_slot
        ]
        cand1 = [
            c for c in pq_coins
            if dip0024_slot(req_id_inlock(c["txid"], c["vout"], 1)) == old_slot
            and dip0024_slot(req_id_inlock(c["txid"], c["vout"], 0)) == old_slot
        ]
        for c0 in cand0:
            for c1 in cand1:
                if c0["vout"] == c1["vout"]:
                    continue
                if dip0024_slot(req_id_islock([(c0["txid"], c0["vout"]), (c1["txid"], c1["vout"])], 0)) == old_slot:
                    in0, in1 = c0, c1
                    break
            if in0 is not None:
                break
        assert in0 is not None and in1 is not None, f"Failed to find (in0, in1): len(cand0)={len(cand0)}, len(cand1)={len(cand1)}"
        self.log.info(f"Crafted coins: in0={in0['txid'][:10]}:{in0['vout']}, in1={in1['txid'][:10]}:{in1['vout']}")

        # T_A spends in0 alone (its ids fall to Q_new); T_B, the merchant's payment, spends in0 and in1
        attacker_addr = node.pqgetnewaddress()
        merchant_addr = merchant.pqgetnewaddress()

        raw_a = node.createrawtransaction([{"txid": in0["txid"], "vout": in0["vout"]}], {attacker_addr: Decimal("0.499")})
        signed_a = node.signrawtransactionwithwallet(raw_a, [in0])
        assert signed_a["complete"]
        ta_hex = signed_a["hex"]
        ta_txid = node.decoderawtransaction(ta_hex)["txid"]

        raw_b = node.createrawtransaction(
            [{"txid": in0["txid"], "vout": in0["vout"]}, {"txid": in1["txid"], "vout": in1["vout"]}],
            {merchant_addr: Decimal("0.999")},
        )
        signed_b = node.signrawtransactionwithwallet(raw_b, [in0, in1])
        assert signed_b["complete"]
        tb_hex = signed_b["hex"]
        tb_txid = node.decoderawtransaction(tb_hex)["txid"]

        self.log.info("At one tip with a quorum of each era, the spend whose inputs fall to the new one is locked under the retirement epoch")
        tip_hash = node.getbestblockhash()
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip_hash)
        q_old_only_idxs = [protx_to_mn[p].nodeIdx for p in (q_old["members"] - q_new["members"])]
        q_new_only_idxs = [protx_to_mn[p].nodeIdx for p in (q_new["members"] - q_old["members"])]
        assert len(q_old_only_idxs) >= 3 and len(q_new_only_idxs) >= 3
        self.wait_until(lambda: all(m.get_node(self).getconnectioncount() >= 1 for m in self.mninfo), timeout=30)
        # Each spend reaches only the members of one quorum: the old quorum's members see the
        # merchant's payment first, as an attacker would arrange
        paused_idxs = [i for i in range(len(self.nodes)) if i not in q_new_only_idxs and i not in q_old_only_idxs]
        for idx in paused_idxs:
            self.nodes[idx].setnetworkactive(False)
        self.wait_until(lambda: all(self.nodes[idx].getconnectioncount() == 0 for idx in paused_idxs), timeout=15)
        for idx in q_new_only_idxs:
            self.nodes[idx].sendrawtransaction(ta_hex)
        for idx in q_old_only_idxs:
            self.nodes[idx].sendrawtransaction(tb_hex)
        q_new_rep = self.nodes[q_new_only_idxs[0]]
        self.wait_until(lambda: self.epoch_of(q_new_rep, ta_txid) == 1, timeout=60)

        self.log.info("The spend with a coin whose input falls to the old quorum is locked under no epoch: it waits for a quorum of the new era")
        self.wait_until(lambda: any(self.logged(self.nodes[idx], tb_txid, NO_QUORUM) for idx in q_old_only_idxs), timeout=30)
        self.bump_mocktime(30)
        time.sleep(3)
        for idx in q_old_only_idxs + q_new_only_idxs:
            assert_equal(self.epoch_of(self.nodes[idx], tb_txid), None)
        assert_equal(node.getbestblockhash(), tip_hash)

        self.log.info("The merchant, given its payment and then the lock of the other spend, holds that lock and never counts its payment as locked")
        lock_hex = q_new_rep.getislocks([ta_txid])[0]["hex"]
        merchant.setnetworkactive(True)
        merchant.sendrawtransaction(tb_hex)
        assert_equal(merchant.getrawtransaction(tb_txid, True)["instantlock"], False)
        self.send_lock(merchant, lock_hex)
        self.wait_until(lambda: self.logged(merchant, ta_txid, "processing islock"), timeout=30)
        # (the lock waits for its transaction, which then takes the payment's place in the mempool)
        merchant.sendrawtransaction(ta_hex)
        self.wait_until(lambda: self.epoch_of(merchant, ta_txid) == 1, timeout=30)
        assert tb_txid not in merchant.getrawmempool()
        assert_equal(self.epoch_of(merchant, tb_txid), None)
        for idx in paused_idxs:
            self.nodes[idx].setnetworkactive(True)
        for idx in range(1, len(self.nodes)):
            self.connect_nodes(idx, 0)
        if ta_txid not in node.getrawmempool():
            node.sendrawtransaction(ta_hex)
        self.send_lock(node, lock_hex)
        self.wait_until(lambda: self.epoch_of(node, ta_txid) == 1, timeout=30)
        for n in self.nodes:
            assert_equal(self.epoch_of(n, tb_txid), None)

        self.log.info("Through the retirement the merchant's view does not change: the locked spend is the one mined, and the payment never counted as locked")
        while node.getblockcount() < retirement:
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.sync_blocks)
        assert any(ta_txid in node.getblock(node.getblockhash(h))["tx"] for h in range(tip_h + 1, retirement + 1))
        assert_equal(merchant.getbestblockhash(), node.getbestblockhash())
        assert_equal(merchant.getrawtransaction(ta_txid, True)["confirmations"] > 0, True)
        assert tb_txid not in merchant.getrawmempool()
        assert_equal(self.epoch_of(merchant, tb_txid), None)


if __name__ == '__main__':
    PQMixedQuorumsTest().main()
