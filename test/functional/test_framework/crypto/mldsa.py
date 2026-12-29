#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ML-DSA-65 (FIPS 204) in pure Python, for tests: key generation from a seed and signing of the
pure variant with a context. Not constant time."""

import hashlib
import unittest

Q = 8380417
N = 256
D = 13
TAU = 49
LAMBDA = 192
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
K = 6
L = 5
ETA = 4
BETA = TAU * ETA
OMEGA = 55

SEED_SIZE = 32
PUBLIC_KEY_SIZE = 32 + 32 * K * 10
SECRET_KEY_SIZE = 128 + 32 * (K + L) * 4 + 32 * D * K
SIGNATURE_SIZE = LAMBDA // 4 + L * 32 * 20 + OMEGA + K


def _brv8(x):
    return int(f"{x:08b}"[::-1], 2)


ZETAS = [pow(1753, _brv8(i), Q) for i in range(N)]
N_INV = pow(256, -1, Q)


def _shake256(data, size):
    return hashlib.shake_256(data).digest(size)


def _ntt(f):
    w = list(f)
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def _intt(w):
    f = list(w)
    m = N
    length = 1
    while length < N:
        start = 0
        while start < N:
            m -= 1
            z = Q - ZETAS[m]
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = z * (t - f[j + length]) % Q
            start += 2 * length
        length *= 2
    return [x * N_INV % Q for x in f]


def _mul(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def _add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def _sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def _mod_pm(r, alpha):
    r %= alpha
    return r - alpha if r > alpha // 2 else r


def _norm(poly):
    return max(abs(_mod_pm(x, Q)) for x in poly)


def _expand_a(rho):
    a = []
    for r in range(K):
        row = []
        for s in range(L):
            stream = hashlib.shake_128(rho + bytes([s, r])).digest(1344)
            poly, pos = [], 0
            while len(poly) < N:
                if pos + 3 > len(stream):
                    stream = hashlib.shake_128(rho + bytes([s, r])).digest(2 * len(stream))
                coeff = stream[pos] | (stream[pos + 1] << 8) | ((stream[pos + 2] & 0x7f) << 16)
                pos += 3
                if coeff < Q:
                    poly.append(coeff)
            row.append(poly)
        a.append(row)
    return a


def _rej_bounded(seed):
    stream = _shake256(seed, 512)
    poly, pos = [], 0
    while len(poly) < N:
        if pos >= len(stream):
            stream = _shake256(seed, 2 * len(stream))
        for b in (stream[pos] & 15, stream[pos] >> 4):
            if b < 9 and len(poly) < N:
                poly.append((ETA - b) % Q)
        pos += 1
    return poly


def _expand_s(rho_prime):
    s1 = [_rej_bounded(rho_prime + r.to_bytes(2, "little")) for r in range(L)]
    s2 = [_rej_bounded(rho_prime + (r + L).to_bytes(2, "little")) for r in range(K)]
    return s1, s2


def _bit_pack(values, bits):
    acc = 0
    for i, v in enumerate(values):
        acc |= v << (i * bits)
    return acc.to_bytes(len(values) * bits // 8, "little")


def _bit_unpack(data, bits, count):
    acc = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(acc >> (i * bits)) & mask for i in range(count)]


def _power2round(r):
    r %= Q
    r0 = _mod_pm(r, 1 << D)
    return (r - r0) >> D, r0


def _decompose(r):
    r %= Q
    r0 = _mod_pm(r, 2 * GAMMA2)
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def _high_bits(r):
    return _decompose(r)[0]


def _matvec(a_hat, v_hat):
    out = []
    for row in a_hat:
        acc = [0] * N
        for a, v in zip(row, v_hat):
            acc = _add(acc, _mul(a, v))
        out.append(acc)
    return out


def _sample_in_ball(seed):
    stream = _shake256(seed, 8 + 256)
    signs = int.from_bytes(stream[:8], "little")
    c = [0] * N
    pos = 8
    for i in range(N - TAU, N):
        while True:
            if pos >= len(stream):
                stream = _shake256(seed, 2 * len(stream))
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = Q - 1 if (signs >> (i + TAU - N)) & 1 else 1
    return c


def keygen(seed):
    """ML-DSA.KeyGen_internal; returns (public key, secret key)"""
    assert len(seed) == SEED_SIZE
    expanded = _shake256(seed + bytes([K, L]), 128)
    rho, rho_prime, key = expanded[:32], expanded[32:96], expanded[96:]
    a_hat = _expand_a(rho)
    s1, s2 = _expand_s(rho_prime)
    t = [_add(_intt(x), e) for x, e in zip(_matvec(a_hat, [_ntt(s) for s in s1]), s2)]
    t1, t0 = [], []
    for poly in t:
        pairs = [_power2round(x) for x in poly]
        t1.append([p[0] for p in pairs])
        t0.append([p[1] for p in pairs])
    pk = rho + b"".join(_bit_pack(p, 10) for p in t1)
    tr = _shake256(pk, 64)
    sk = (rho + key + tr +
          b"".join(_bit_pack([(ETA - _mod_pm(x, Q)) for x in p], 4) for p in s1 + s2) +
          b"".join(_bit_pack([(1 << (D - 1)) - x for x in p], D) for p in t0))
    return pk, sk


def _sk_decode(sk):
    rho, key, tr = sk[:32], sk[32:64], sk[64:128]
    pos = 128
    s = []
    for _ in range(L + K):
        s.append([(ETA - x) % Q for x in _bit_unpack(sk[pos:pos + 128], 4, N)])
        pos += 128
    t0 = []
    for _ in range(K):
        t0.append([((1 << (D - 1)) - x) % Q for x in _bit_unpack(sk[pos:pos + 32 * D], D, N)])
        pos += 32 * D
    return rho, key, tr, s[:L], s[L:], t0


def sign(secret_key, message, context=b"", randomness=bytes(32)):
    """ML-DSA.Sign of the pure variant with the given randomness (all zero: deterministic)"""
    assert len(secret_key) == SECRET_KEY_SIZE and len(context) <= 255 and len(randomness) == 32
    rho, key, tr, s1, s2, t0 = _sk_decode(secret_key)
    s1_hat = [_ntt(p) for p in s1]
    s2_hat = [_ntt(p) for p in s2]
    t0_hat = [_ntt(p) for p in t0]
    a_hat = _expand_a(rho)
    mu = _shake256(tr + bytes([0, len(context)]) + context + message, 64)
    rho2 = _shake256(key + randomness + mu, 64)
    kappa = 0
    while True:
        y = []
        for r in range(L):
            values = _bit_unpack(_shake256(rho2 + (kappa + r).to_bytes(2, "little"), 640), 20, N)
            y.append([(GAMMA1 - v) % Q for v in values])
        kappa += L
        w = [_intt(p) for p in _matvec(a_hat, [_ntt(p) for p in y])]
        w1 = [[_high_bits(x) for x in p] for p in w]
        c_tilde = _shake256(mu + b"".join(_bit_pack(p, 4) for p in w1), LAMBDA // 4)
        c_hat = _ntt(_sample_in_ball(c_tilde))
        cs1 = [_intt(_mul(c_hat, p)) for p in s1_hat]
        cs2 = [_intt(_mul(c_hat, p)) for p in s2_hat]
        z = [_add(a, b) for a, b in zip(y, cs1)]
        w_minus = [_sub(a, b) for a, b in zip(w, cs2)]
        if max(_norm(p) for p in z) >= GAMMA1 - BETA:
            continue
        if max(abs(_decompose(x)[1]) for p in w_minus for x in p) >= GAMMA2 - BETA:
            continue
        ct0 = [_intt(_mul(c_hat, p)) for p in t0_hat]
        if max(_norm(p) for p in ct0) >= GAMMA2:
            continue
        hints = []
        for a, b in zip(ct0, w_minus):
            hints.append([int(_high_bits(y0) != _high_bits((y0 + x) % Q)) for x, y0 in zip(a, b)])
        if sum(map(sum, hints)) > OMEGA:
            continue
        packed_h = bytearray(OMEGA + K)
        index = 0
        for i, poly in enumerate(hints):
            for j, bit in enumerate(poly):
                if bit:
                    packed_h[index] = j
                    index += 1
            packed_h[OMEGA + i] = index
        packed_z = b"".join(_bit_pack([GAMMA1 - _mod_pm(x, Q) for x in p], 20) for p in z)
        return c_tilde + packed_z + bytes(packed_h)


class TestFrameworkMlDsa(unittest.TestCase):
    def test_acvp_keygen(self):
        """keyGen tcId 26 of the NIST ACVP vectors for FIPS 204, ML-DSA-65"""
        pk, sk = keygen(bytes.fromhex("89fa68c4fb91ef4b99881feec9c101b9b58387d20ac49067fcd0948ee63abdf7"))
        self.assertEqual(hashlib.sha256(pk).hexdigest(), "2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7")
        self.assertEqual(hashlib.sha256(sk).hexdigest(), "62d32c82bfb6a82dd8f657c3436b52cdc3101fc93df813d15c3ae6fd35508ad8")

    def test_strict_vector(self):
        # The valid signature of the strict-verification vectors of dashpay/dips#203, which dilithium-py and
        # OpenSSL make alike
        pk, sk = keygen(bytes(range(32)))
        self.assertEqual(len(pk), PUBLIC_KEY_SIZE)
        self.assertEqual(len(sk), SECRET_KEY_SIZE)
        self.assertEqual(hashlib.sha256(pk).hexdigest(), "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9")
        signature = sign(sk, b"\x00" + b"\x5a" * 31)
        self.assertEqual(len(signature), SIGNATURE_SIZE)
        self.assertEqual(hashlib.sha256(signature).hexdigest(), "37e7bcb9f334dcf6805f460c3bfaf8b36f5869c29da49daeb515a3354393ee79")
