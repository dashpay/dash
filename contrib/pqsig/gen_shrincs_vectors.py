#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate src/test/data/pqsig_shrincs.json from the SHRINCS reference code.

Usage: gen_shrincs_vectors.py <path to a shrincs-bip checkout> > pqsig_shrincs.json

The checkout must be https://github.com/SHRINCS/shrincs-bip at commit
ab78e53e09736576adc53a76a0e6aa0efbc8b6b7. The "official" entries reproduce the
inputs of that repository's gen_test_vectors.py, whose output files are
published there as SHA-256 fingerprints only. The rest are extra cases run
through the same reference functions.
"""

import hashlib
import importlib.util
import json
import sys


def load_reference(path):
    spec = importlib.util.spec_from_file_location("shrincs_ref", path + "/impl/shrincs.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["shrincs_ref"] = mod
    spec.loader.exec_module(mod)
    return mod


def main():
    ref = load_reference(sys.argv[1])
    UNB, BAL = ref.FXMSS_SHAPE_UNBALANCED, ref.FXMSS_SHAPE_BALANCED

    def seed_for(label):
        return (hashlib.sha256(label + b"1").digest() + hashlib.sha256(label + b"2").digest())[:48]

    def keygen(label, shape, depth):
        res = ref.shrincs_keygen(seed_for(label), bytes([shape, depth]))
        assert not isinstance(res, ref.Err)
        return res

    keygen_cases = [
        (b"bxmss-5", BAL, 5, True), (b"bxmss-8", BAL, 8, True), (b"uxmss-5", UNB, 5, True),
        (b"uxmss-6", UNB, 6, True), (b"uxmss-8", UNB, 8, True), (b"uxmss-255", UNB, 255, True),
        (b"uxmss-0", UNB, 0, False), (b"bxmss-0", BAL, 0, False), (b"uxmss-1", UNB, 1, False),
        (b"uxmss-64", UNB, 64, False), (b"bxmss-1", BAL, 1, False),
    ]
    keygen_out = []
    for label, shape, depth, official in keygen_cases:
        sk, pk = keygen(label, shape, depth)
        keygen_out.append({"seed": seed_for(label).hex(), "structure": bytes([shape, depth]).hex(),
                           "seckey": sk.hex(), "pubkey": pk.hex(), "official": official})

    u6, _ = keygen(b"uxmss-6", UNB, 6)
    b5, _ = keygen(b"bxmss-5", BAL, 5)
    u255, _ = keygen(b"uxmss-255", UNB, 255)
    u0, _ = keygen(b"uxmss-0", UNB, 0)
    b1, _ = keygen(b"bxmss-1", BAL, 1)
    digest = hashlib.sha256(b"a 32-byte transaction digest").digest()

    # (seckey, message, ctx, state_ctr, opt_rand, official)
    sign_cases = [
        (u6, b"hello", b"", 0, None, True),
        (u6, b"hello", b"", 2, None, True),
        (b5, b"hello", b"", 22, None, True),
        (u6, b"hello", b"", None, None, True),
        (u6, digest, b"", 1, None, False),
        (u6, digest, b"", 5, None, False),
        (u6, digest, b"", 6, None, False),          # last leaf, on the spine
        (u6, digest, b"", 7, None, False),          # exhausted: stateless
        (u6, b"", b"", 3, None, False),
        (u6, digest, b"dash", 4, None, False),
        (u6, digest, bytes(range(255)), 0, None, False),
        (b5, digest, b"", 0, None, False),
        (b5, digest, b"", 31, None, False),
        (b1, digest, b"", 1, None, False),
        (u255, digest, b"", 0, None, False),
        (u255, digest, b"", 7, None, False),        # leaf depth 8: one index byte
        (u255, digest, b"", 8, None, False),        # leaf depth 9: two index bytes
        (u255, digest, b"", 63, None, False),       # leaf depth 64
        (u255, digest, b"", 64, None, False),       # leaf depth 65: index stays 8 bytes
        (u255, digest, b"", 254, None, False),
        (u255, digest, b"", 255, None, False),
        (u0, digest, b"", 0, None, False),          # depth 0 has no stateful leaf
        (u6, digest, b"dash", None, bytes(range(16)), False),
    ]
    sign_out = []
    for sk, msg, ctx, ctr, opt_rand, official in sign_cases:
        sig = ref.shrincs_sign(msg, ctx, sk, ctr, opt_rand)
        assert not isinstance(sig, ref.Err)
        pk = ref.shrincs_pubkey_from_seckey(sk)
        assert ref.shrincs_verify(msg, sig, ctx, pk)
        sign_out.append({"seckey": sk.hex(), "pubkey": pk.hex(), "message": msg.hex(), "ctx": ctx.hex(),
                         "state_ctr": ctr, "opt_rand": None if opt_rand is None else opt_rand.hex(),
                         "signature": sig.hex(), "official": official})

    # Mutations the reference verifier rejects. Each names the valid vector it starts from.
    def flip(data, pos, bit=0):
        out = bytearray(data)
        out[pos] ^= 1 << bit
        return bytes(out)

    invalid_out = []

    def add_invalid(base, comment, msg=None, ctx=None, pk=None, sig=None):
        v = sign_out[base]
        m = bytes.fromhex(v["message"]) if msg is None else msg
        c = bytes.fromhex(v["ctx"]) if ctx is None else ctx
        p = bytes.fromhex(v["pubkey"]) if pk is None else pk
        s = bytes.fromhex(v["signature"]) if sig is None else sig
        assert not ref.shrincs_verify(m, s, c, p), comment
        entry = {"base": base, "comment": comment}
        if msg is not None:
            entry["message"] = m.hex()
        if ctx is not None:
            entry["ctx"] = c.hex()
        if pk is not None:
            entry["pubkey"] = p.hex()
        if sig is not None:
            # Store mutated signatures as edits so the file stays small.
            if len(s) == len(bytes.fromhex(v["signature"])):
                base_sig = bytes.fromhex(v["signature"])
                entry["sig_xor"] = [[i, a ^ b] for i, (a, b) in enumerate(zip(base_sig, s)) if a != b]
            else:
                entry["signature"] = s.hex()
        invalid_out.append(entry)

    for base in (4, 6, 12, 18, 3):
        v = sign_out[base]
        sig = bytes.fromhex(v["signature"])
        pk = bytes.fromhex(v["pubkey"])
        add_invalid(base, "wrong message", msg=b"x" + bytes.fromhex(v["message"]))
        add_invalid(base, "wrong ctx", ctx=b"other")
        for off in (0, 16, 32, 47):
            add_invalid(base, f"pubkey byte {off} flipped", pk=flip(pk, off))
        add_invalid(base, "pubkey truncated", pk=pk[:-1])
        add_invalid(base, "pubkey extended", pk=pk + b"\x00")
        add_invalid(base, "signature truncated", sig=sig[:-1])
        add_invalid(base, "signature extended", sig=sig + b"\x00")
        add_invalid(base, "signature truncated by one node", sig=sig[:-16])
        add_invalid(base, "empty signature", sig=b"")
        step = max(1, len(sig) // 41)
        for off in list(range(0, len(sig), step)) + [len(sig) - 1]:
            add_invalid(base, f"signature byte {off} flipped", sig=flip(sig, off, off % 8))

    # Stateful signature relabelled as stateless and the reverse.
    sf = bytes.fromhex(sign_out[4]["signature"])
    sl = bytes.fromhex(sign_out[3]["signature"])
    add_invalid(4, "stateful with stateless indicator", sig=bytes([255]) + sf[1:])
    add_invalid(3, "stateless with stateful indicator", sig=bytes([254]) + sl[1:])
    # A grinding counter that does not reach the constant sum.
    ctr_off = 1 + 16 + 1
    bad_ctr = (int.from_bytes(sf[ctr_off:ctr_off + 2], "big") + 1) % 65536
    add_invalid(4, "grinding counter incremented", sig=sf[:ctr_off] + bad_ctr.to_bytes(2, "big") + sf[ctr_off + 2:])
    # A leaf index outside the tree at that depth.
    add_invalid(4, "leaf index out of range", sig=sf[:17] + bytes([4]) + sf[18:])

    json.dump({"source": "https://github.com/SHRINCS/shrincs-bip ab78e53e09736576adc53a76a0e6aa0efbc8b6b7",
               "keygen": keygen_out, "sign": sign_out, "invalid": invalid_out}, sys.stdout, indent=0)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
