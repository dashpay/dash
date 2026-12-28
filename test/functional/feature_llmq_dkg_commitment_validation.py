#!/usr/bin/env python3
"""Invalid premature commitment copies must not consume the member's retained-message quota.

Relay two invalid copies before one valid commitment and check that every member
still accepts the valid commitment and completes the round.
"""
import threading
import time
from collections import deque

from test_framework.messages import CInv, hash256, msg_getdata, msg_inv, msg_qwatch, uint256_from_str
from test_framework import p2p as p2p_mod
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework

MSG_QUORUM_CONTRIB = 23
MSG_QUORUM_PREMATURE_COMMITMENT = 26
FAKE_PROTX = "cecf37bf0ec05d2d22cb8227f88074bb882b94cd2081ba318a5a444b1b15b9fd"
FAKE_PUBKEY = "8e7afdb849e5e2a085b035b62e21c0940c753f2d4501325743894c37162f287bccaffbedd60c36581dabbf127a22e43f"


def raw_msg(name):
    class M:
        msgtype = name
        def __init__(self, payload=b""):
            self.payload = payload
        def deserialize(self, f):
            self.payload = f.read()
        def serialize(self):
            return self.payload
        def __repr__(self):
            return "raw(%s,%d)" % (name, len(self.payload))
    return M


for _n in (b"qcontrib", b"qcomplaint", b"qjustify", b"qpcommit"):
    p2p_mod.MESSAGEMAP[_n] = raw_msg(_n)
QPCOMMIT = p2p_mod.MESSAGEMAP[b"qpcommit"]


def h_of(payload):
    return uint256_from_str(hash256(payload))


class Watcher(P2PInterface):
    def __init__(self, idx, events):
        super().__init__()
        self.idx = idx
        self.events = events

    def on_inv(self, message):
        for i in message.inv:
            if i.type in (MSG_QUORUM_CONTRIB, MSG_QUORUM_PREMATURE_COMMITMENT):
                self.events.append(("inv", self.idx, i.type, i.hash))

    def on_getdata(self, message):
        for i in message.inv:
            self.events.append(("getdata", self.idx, i.type, i.hash))

    def on_qcontrib(self, m):
        self.events.append(("contrib", self.idx, m.payload))

    def on_qpcommit(self, m):
        self.events.append(("pcommit", self.idx, m.payload))

    def on_qcomplaint(self, m):
        pass

    def on_qjustify(self, m):
        pass


class CommitmentRelay:
    def __init__(self, test, peers, inject_invalid):
        self.t, self.peers, self.inject_invalid = test, peers, inject_invalid
        self.events = deque()
        for p in peers:
            p.events = self.events
        self.real = {}        # hash -> source idx
        self.real_bytes = {}  # hash -> payload
        self.fh_of = {}       # real hash -> forged hashes
        self.forged = {}      # hash -> payload
        self.held = {}        # hash -> set(idx) waiting for R
        self.sigpool = []
        self.timers = []
        self.stats = {"announced": 0, "held": 0, "forged_sent": 0, "real_released": 0, "commitments": 0}
        self.stop = False
        self.target_hash = None
        self.th = threading.Thread(target=self.loop, daemon=True)

    def send(self, idx, msg):
        try:
            self.peers[idx].send_message(msg)
        except Exception:
            pass

    def loop(self):
        while not self.stop:
            now = time.time()
            due = [x for x in self.timers if x[0] <= now]
            self.timers = [x for x in self.timers if x[0] > now]
            for _, fn in due:
                fn()
            if not self.events:
                time.sleep(0.005)
                continue
            ev = self.events.popleft()
            kind = ev[0]
            if kind == "inv":
                _, src, typ, h = ev
                if h in self.forged or h in self.real:
                    continue
                if typ == MSG_QUORUM_CONTRIB:
                    self.real[h] = src
                    self.send(src, msg_getdata([CInv(typ, h)]))
                    continue
                if self.target_hash is None:
                    self.target_hash = h
                self.real[h] = src
                self.stats["commitments"] += 1
                self.send(src, msg_getdata([CInv(typ, h)]))
                if self.inject_invalid and h == self.target_hash:
                    for k in range(len(self.peers)):
                        if k != src:
                            self.send(k, msg_inv([CInv(typ, h)]))
                            self.stats["announced"] += 1
            elif kind == "getdata":
                _, k, typ, h = ev
                if h in self.forged:
                    self.send(k, QPCOMMIT(self.forged[h]))
                    self.stats["forged_sent"] += 1
                elif h in self.real and typ == MSG_QUORUM_PREMATURE_COMMITMENT:
                    self.stats["held"] += 1
                    if not self.inject_invalid:
                        if h in self.real_bytes:
                            self.send(k, QPCOMMIT(self.real_bytes[h]))
                        else:
                            self.held.setdefault(h, set()).add(k)
                    elif h in self.fh_of:
                        # R already known: forgeries first, R 1.5 s later
                        self.send(k, msg_inv([CInv(MSG_QUORUM_PREMATURE_COMMITMENT, x) for x in self.fh_of[h]]))
                        self.timers.append((time.time() + 1.5, lambda h=h, k=k: self.release_one(h, k)))
                    else:
                        self.held.setdefault(h, set()).add(k)
            elif kind == "contrib":
                self.sigpool.append(ev[2][-96:])
            elif kind == "pcommit":
                _, src, R = ev
                h = h_of(R)
                if h not in self.real or h in self.real_bytes:
                    continue
                self.real_bytes[h] = R
                if not self.inject_invalid or h != self.target_hash:
                    for k in self.held.pop(h, set()):
                        self.send(k, QPCOMMIT(R))
                    continue
                other = next((s for s in self.sigpool if s != R[-192:-96]), R[-96:])
                f1 = R[:-192] + R[-96:] + R[-96:]          # quorumSig := sig
                f2 = R[:-192] + other + R[-96:]            # quorumSig := another valid G2 point
                fh = []
                for f in (f1, f2):
                    if f == R:
                        continue
                    self.forged[h_of(f)] = f
                    fh.append(h_of(f))
                self.fh_of[h] = fh
                waiting = set(self.held.get(h, set()))
                for k in waiting:
                    self.send(k, msg_inv([CInv(MSG_QUORUM_PREMATURE_COMMITMENT, x) for x in fh]))
                self.timers.append((time.time() + 1.5, lambda h=h: self.release(h)))

    def release_one(self, h, k):
        self.send(k, QPCOMMIT(self.real_bytes[h]))
        self.stats["real_released"] += 1

    def release(self, h):
        for k in self.held.pop(h, set()):
            self.send(k, QPCOMMIT(self.real_bytes[h]))
            self.stats["real_released"] += 1


class DKGCommitmentValidationTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--mode", default="mixed", choices=["mixed", "control"])
        parser.add_argument("--size", type=int, default=6)
        parser.add_argument("--threshold", type=int, default=4)

    def set_test_params(self):
        self.set_dash_test_params(1 + 6, 6, extra_args=[["-debug=llmq-dkg", "-debug=net", "-deprecatedrpc=banscore"]] * 7)

    def setup_network(self):
        # size/threshold come from the CLI options, so apply them here
        self.set_dash_llmq_test_params(self.options.size, self.options.threshold)
        super().setup_network()

    def peer_ids(self, node):
        return {p["subver"]: p for p in node.getpeerinfo()}

    def run_test(self):
        n0 = self.nodes[0]
        n0.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.log.info("warm-up quorum (no watcher)")
        self.mine_quorum()

        inject_invalid = self.options.mode == "mixed"
        mns = self.mninfo
        nodes = [n0] + [mn.get_node(self) for mn in mns]
        peers = []
        for i, mn in enumerate(mns):
            node = mn.get_node(self)
            p = node.add_p2p_connection(Watcher(i, None))
            pid = node.getpeerinfo()[-1]["id"]
            node.mnauth(pid, FAKE_PROTX, FAKE_PUBKEY)
            p.send_message(msg_qwatch())
            p.sync_with_ping()
            peers.append(p)
        relay = CommitmentRelay(self, peers, inject_invalid)
        relay.th.start()
        qlist_before = len(n0.quorum("list")["llmq_test"])

        cycle = 24
        skip = cycle - (n0.getblockcount() % cycle)
        self.bump_mocktime(1)
        self.generate(n0, skip, sync_fun=lambda: self.sync_blocks(nodes))
        q = n0.getbestblockhash()
        self.log.info(f"[{self.options.mode}] quorum {q[:16]} size={self.options.size} minSize/threshold={self.options.threshold}")
        self.wait_for_quorum_phase(q, 1, self.options.size, None, 0, mns)
        self.wait_for_quorum_connections(q, 2, mns, wait_proc=lambda: self.bump_mocktime(1))
        for ph, field, cnt in ((2, "receivedContributions", self.options.size), (3, "receivedComplaints", 0),
                               (4, "receivedJustifications", 0), (5, "receivedPrematureCommitments", self.options.size)):
            self.move_blocks(nodes, 2)
            try:
                self.wait_for_quorum_phase(q, ph, self.options.size, field, cnt, mns, timeout=60)
                self.log.info(f"  phase {ph} reached, {field}={cnt} on every MN")
            except AssertionError:
                vals = []
                for mn in mns:
                    st = mn.get_node(self).quorum("dkgstatus").get("session", [])
                    ss = [x["status"] for x in st if x.get("llmqType") == "llmq_test"] if isinstance(st, list) else []
                    vals.append((ss[0].get("phase"), ss[0].get(field)) if ss else None)
                self.log.info(f"  phase {ph} wait timed out; (phase, {field}) per MN: {vals}")
            if ph == 5:
                t0 = time.time()
                while time.time() - t0 < 25:
                    self.bump_mocktime(1)
                    time.sleep(0.5)
        self.move_blocks(nodes, 2)
        self.wait_for_quorum_phase(q, 6, self.options.size, None, 0, mns)
        self.wait_for_quorum_phase(q, 6, self.options.size, "receivedPrematureCommitments", self.options.size, mns)
        time.sleep(3)

        t0 = time.time()
        while time.time() - t0 < 20 and not all(self.node_has_quorum_commitment(mn.get_node(self), q, 100) for mn in mns):
            self.bump_mocktime(1)
            time.sleep(0.5)
        minable = [bool(self.node_has_quorum_commitment(mn.get_node(self), q, 100)) for mn in mns]
        self.log.info(f"[{self.options.mode}] final commitment for llmq_test built, per MN: {minable}")
        if any(minable):
            try:
                self.wait_for_quorum_commitments_on_miner(q, mns, timeout=20)
            except AssertionError:
                pass
        self.bump_mocktime(1)
        n0.getblocktemplate()
        self.generate(n0, 1, sync_fun=lambda: self.sync_blocks(nodes))
        time.sleep(1)
        for _ in range(10):
            self.bump_mocktime(1)
            self.generate(n0, 1, sync_fun=lambda: self.sync_blocks(nodes))
        qlist_after = len(n0.quorum("list")["llmq_test"])
        new_q = q in n0.quorum("list", 10)["llmq_test"]
        relay.stop = True

        drops, qsig_fail, ban = [], [], []
        for i, mn in enumerate(mns):
            log = open(mn.get_node(self).debug_log_path, encoding="utf-8", errors="replace").read()
            seg = log[log.find(q):] if q in log else log
            drops.append(seg.count("as we already got 2 commitments"))
            recv = seg.count("received premature commitment from")
            ver = seg.count("verified premature commitment")
            skipv = seg.count("failed to build quorum verification vector")
            self.log.info(f"  MN{i} debug.log since {q[:16]}: received {recv}, verified {ver}, could-not-verify (no vvec) {skipv}, dropped 'already got 2' {drops[-1]}")
            qsig_fail.append(seg.count("failed to verify quorumSig"))
            for p in mn.get_node(self).getpeerinfo():
                if p["subver"] == peers[i].strSubVer:
                    ban.append(p.get("banscore"))
        self.log.info(f"[{self.options.mode}] relay stats {relay.stats}; contrib sigs pooled {len(relay.sigpool)}")
        self.log.info(f"[{self.options.mode}] per MN: real commitments dropped 'already got 2' {drops}; 'failed to verify quorumSig' {qsig_fail}; relay score {ban}")
        self.log.info(f"RESULT [{self.options.mode}] quorum {q[:16]} mined={new_q}; llmq_test list {qlist_before}->{qlist_after}; minable per MN {minable}")
        if inject_invalid:
            assert relay.stats["forged_sent"] > 0, "the relay did not deliver invalid copies"
            assert sum(qsig_fail) > 0, "the receiver did not check the invalid quorum share"
        assert all(minable), f"members did not complete the round: {minable}"
        assert new_q, "the completed commitment was not mined"


if __name__ == "__main__":
    DKGCommitmentValidationTest().main()
