#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test-only BLS12-381 signing in the basic scheme Dash uses for non-legacy signatures.

Signatures are sk * H(msg) in G2, where H is hash_to_curve with suite
BLS12381G2_XMD:SHA-256_SSWU_RO_ (RFC 9380) and the basic scheme's domain separation tag,
serialized in the compressed form (ZCash/IETF). Only signing is implemented: it needs no
pairing. This code is slow and not constant time. Do not use it for anything but testing.
"""

import hashlib
import unittest

P = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
H_EFF = 0xbc69f08f2ee75b3584c6a0ea91b352888e2a8e9145ad7689986ff031508ffe1329c2f178731db956d82bf015d1212b02ec0ec69d7477c1ae954cbc06689f6a359894c0adebbf6b4e8020005aaa95551
DST_BASIC = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"

# Elements of Fp2 = Fp[u] / (u^2 + 1) are tuples (c0, c1) meaning c0 + c1 * u.
ZERO = (0, 0)
ONE = (1, 0)


def fadd(a, b):
    return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)


def fsub(a, b):
    return ((a[0] - b[0]) % P, (a[1] - b[1]) % P)


def fneg(a):
    return (-a[0] % P, -a[1] % P)


def fmul(a, b):
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def fsqr(a):
    return fmul(a, a)


def finv(a):
    norm_inv = pow(a[0] * a[0] + a[1] * a[1], -1, P)
    return (a[0] * norm_inv % P, -a[1] * norm_inv % P)


def fpow(a, e):
    result = ONE
    while e:
        if e & 1:
            result = fmul(result, a)
        a = fsqr(a)
        e >>= 1
    return result


def is_square(a):
    """a is a square in Fp2 iff its norm is a square in Fp."""
    norm = (a[0] * a[0] + a[1] * a[1]) % P
    return norm == 0 or pow(norm, (P - 1) // 2, P) == 1


def fsqrt(a):
    """Square root in Fp2 for p = 3 mod 4 (Adj and Rodriguez-Henriquez, algorithm 9)."""
    a1 = fpow(a, (P - 3) // 4)
    alpha = fmul(fsqr(a1), a)
    x0 = fmul(a1, a)
    if alpha == (P - 1, 0):
        root = fmul((0, 1), x0)
    else:
        root = fmul(fpow(fadd(ONE, alpha), (P - 1) // 2), x0)
    assert fsqr(root) == a
    return root


def sgn0(a):
    sign_0 = a[0] % 2
    zero_0 = a[0] == 0
    sign_1 = a[1] % 2
    return sign_0 or (zero_0 and sign_1)


def expand_message_xmd(msg, dst, len_in_bytes):
    b_in_bytes = 32
    r_in_bytes = 64
    ell = (len_in_bytes + b_in_bytes - 1) // b_in_bytes
    assert ell <= 255 and len(dst) <= 255
    dst_prime = dst + bytes([len(dst)])
    msg_prime = bytes(r_in_bytes) + msg + len_in_bytes.to_bytes(2, "big") + b"\x00" + dst_prime
    b0 = hashlib.sha256(msg_prime).digest()
    b = [hashlib.sha256(b0 + b"\x01" + dst_prime).digest()]
    for i in range(2, ell + 1):
        b.append(hashlib.sha256(bytes(x ^ y for x, y in zip(b0, b[-1])) + bytes([i]) + dst_prime).digest())
    return b"".join(b)[:len_in_bytes]


def hash_to_field_fp2(msg, count, dst):
    L = 64
    uniform_bytes = expand_message_xmd(msg, dst, count * 2 * L)
    elements = []
    for i in range(count):
        coeffs = []
        for j in range(2):
            offset = L * (j + i * 2)
            coeffs.append(int.from_bytes(uniform_bytes[offset:offset + L], "big") % P)
        elements.append(tuple(coeffs))
    return elements


# Simplified SWU on the curve 3-isogenous to E2 (RFC 9380 section 8.8.2)
ISO_A = (0, 240)
ISO_B = (1012, 1012)
ISO_Z = (P - 2, P - 1)

# 3-isogeny map coefficients k_(i,0), k_(i,1), ... (RFC 9380 appendix E.3)
ISO_X_NUM = [
    (0x5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97d6, 0x5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97d6),
    (0x0, 0x11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71a),
    (0x11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71e, 0x8ab05f8bdd54cde190937e76bc3e447cc27c3d6fbd7063fcd104635a790520c0a395554e5c6aaaa9354ffffffffe38d),
    (0x171d6541fa38ccfaed6dea691f5fb614cb14b4e7f4e810aa22d6108f142b85757098e38d0f671c7188e2aaaaaaaa5ed1, 0x0),
]
ISO_X_DEN = [
    (0x0, 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa63),
    (0xc, 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa9f),
    (0x1, 0x0),
]
ISO_Y_NUM = [
    (0x1530477c7ab4113b59a4c18b076d11930f7da5d4a07f649bf54439d87d27e500fc8c25ebf8c92f6812cfc71c71c6d706, 0x1530477c7ab4113b59a4c18b076d11930f7da5d4a07f649bf54439d87d27e500fc8c25ebf8c92f6812cfc71c71c6d706),
    (0x0, 0x5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97be),
    (0x11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71c, 0x8ab05f8bdd54cde190937e76bc3e447cc27c3d6fbd7063fcd104635a790520c0a395554e5c6aaaa9354ffffffffe38f),
    (0x124c9ad43b6cf79bfbf7043de3811ad0761b0f37a1e26286b0e977c69aa274524e79097a56dc4bd9e1b371c71c718b10, 0x0),
]
ISO_Y_DEN = [
    (0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa8fb, 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa8fb),
    (0x0, 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa9d3),
    (0x12, 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa99),
    (0x1, 0x0),
]


def map_to_curve_sswu(u):
    tv1 = fadd(fmul(fsqr(ISO_Z), fpow(u, 4)), fmul(ISO_Z, fsqr(u)))
    if tv1 == ZERO:
        x1 = fmul(ISO_B, finv(fmul(ISO_Z, ISO_A)))
    else:
        x1 = fmul(fmul(fneg(ISO_B), finv(ISO_A)), fadd(ONE, finv(tv1)))
    gx1 = fadd(fadd(fmul(fsqr(x1), x1), fmul(ISO_A, x1)), ISO_B)
    if is_square(gx1):
        x, y = x1, fsqrt(gx1)
    else:
        x = fmul(fmul(ISO_Z, fsqr(u)), x1)
        y = fsqrt(fadd(fadd(fmul(fsqr(x), x), fmul(ISO_A, x)), ISO_B))
    if sgn0(u) != sgn0(y):
        y = fneg(y)
    return x, y


def eval_poly(coeffs, x):
    result = ZERO
    for c in reversed(coeffs):
        result = fadd(fmul(result, x), c)
    return result


def iso_map(point):
    x, y = point
    x_out = fmul(eval_poly(ISO_X_NUM, x), finv(eval_poly(ISO_X_DEN, x)))
    y_out = fmul(y, fmul(eval_poly(ISO_Y_NUM, x), finv(eval_poly(ISO_Y_DEN, x))))
    return x_out, y_out


# Affine points on E2: y^2 = x^3 + 4(1 + u). None is the point at infinity.
def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0]:
        if p1[1] != p2[1] or p1[1] == ZERO:
            return None
        slope = fmul(fmul((3, 0), fsqr(p1[0])), finv(fmul((2, 0), p1[1])))
    else:
        slope = fmul(fsub(p2[1], p1[1]), finv(fsub(p2[0], p1[0])))
    x3 = fsub(fsub(fsqr(slope), p1[0]), p2[0])
    y3 = fsub(fmul(slope, fsub(p1[0], x3)), p1[1])
    return x3, y3


def point_mul(point, scalar):
    result = None
    while scalar:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result


def hash_to_g2(msg, dst=DST_BASIC):
    u0, u1 = hash_to_field_fp2(msg, 2, dst)
    q = point_add(iso_map(map_to_curve_sswu(u0)), iso_map(map_to_curve_sswu(u1)))
    return point_mul(q, H_EFF)


def serialize_g2(point):
    if point is None:
        return bytes([0xc0]) + bytes(95)
    x, y = point
    data = bytearray(x[1].to_bytes(48, "big") + x[0].to_bytes(48, "big"))
    y_largest = y[1] > (P - 1) // 2 if y[1] != 0 else y[0] > (P - 1) // 2
    data[0] |= 0x80 | (0x20 if y_largest else 0)
    return bytes(data)


def sign(secret_key, msg):
    """Basic-scheme signature of msg with the 32-byte big-endian secret_key, as 96 bytes."""
    sk = int.from_bytes(secret_key, "big") % R
    return serialize_g2(point_mul(hash_to_g2(msg), sk))


class TestFrameworkBLS(unittest.TestCase):
    def test_expand_message_xmd(self):
        # RFC 9380 appendix K.1, expand_message_xmd(SHA-256)
        dst = b"QUUX-V01-CS02-with-expander-SHA256-128"
        self.assertEqual(expand_message_xmd(b"", dst, 0x20).hex(),
                         "68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235")
        self.assertEqual(expand_message_xmd(b"abc", dst, 0x20).hex(),
                         "d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615")

    def test_hash_to_g2(self):
        # RFC 9380 appendix J.10.1, BLS12381G2_XMD:SHA-256_SSWU_RO_, msg ""
        point = hash_to_g2(b"", b"QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_")
        self.assertEqual(point[0], (
            0x0141ebfbdca40eb85b87142e130ab689c673cf60f1a3e98d69335266f30d9b8d4ac44c1038e9dcdd5393faf5c41fb78a,
            0x05cb8437535e20ecffaef7752baddf98034139c38452458baeefab379ba13dff5bf5dd71b72418717047f5b0f37da03d))
        self.assertEqual(point[1], (
            0x0503921d7f6a12805e72940b963c0cf3471c7b2a524950ca195d11062ee75ec076daf2d4bc358c4b190c0c98064fdd92,
            0x12424ac32561493f3fe3c260708a12b7c620e7be00099a974e259ddc7d1f6395c3c811cdd19f1e8dbf3e9ecfdcbab8d6))
