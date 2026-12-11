#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""An independent reference for BLS24-509 as Dash Core uses it.

Written from the curve's definition and from RFC 9380, sharing no code with RELIC
or with the library (src/, include/): plain integers, affine formulas, no optimisation. It derives
every constant from the curve seed and reproduces

  - the mapping of a message to G1 (hash_to_curve with expand_message_xmd over
    SHA-384 and the Shallue-van de Woestijne map),
  - signing (the mapped point times the secret key),
  - public keys (the generator of G2 times the secret key),
  - the 64-byte and 256-byte encodings,
  - what Dash Core derives around them: the number a member id is, a secret share and its
    public key, the members' aggregate of a commitment, the key that encrypts a DKG share and
    the proof of possession of an operator key for a masternode on a chain.

  - decoding, with every encoding a decoder has to reject,
  - verification, by its own pairing: the ate pairing computed in F_p[w]/(w^24 - 2*w^12 + 2)
    with the final exponentiation as one power, a few seconds a verification,
  - the recovery of a signature from signature shares, the members' aggregate, and the
    aggregate with factors of the quorums on BLS12-381, which this curve does not have: a
    vector that must be refused.

Run it to print the known answers that kat/kat.cpp and test/bls24_tests.cpp check.

  reference.py                   the known answers, as kat/gen_vectors.py reads them
  reference.py --markdown        the same with every input in full, and the vectors of verification,
                                 recovery, aggregation and rejection, as a section of a document
  reference.py --update FILE     writes that section into FILE, between the two marker lines
  reference.py --check FILE      fails if the section of FILE is not what --update would write
  reference.py --json FILE       writes the vectors of verification, recovery, aggregation and
                                 rejection, and of Dash Core's signed messages, as
                                 vectors/bls24_vectors.json has them: the file Dash Core's tests read
  reference.py --check-json FILE fails if FILE is not what --json would write
  reference.py --vectors DIR     writes the vector suite, one JSON file a subject and MANIFEST.json with their
                                 hashes, into DIR: what every implementation reads (vectors/ of the library)
  reference.py --check-vectors DIR  fails if a file of the suite in DIR is not what --vectors would write
"""

import hashlib
import hmac
import sys
from math import isqrt

# The seed of the curve. Everything else follows from it.
X = -(2**51) - 2**28 + 2**11 - 1
R = X**8 - X**4 + 1
P = (X - 1)**2 * R // 3 + X
assert (X - 1)**2 * R % 3 == 0
assert P.bit_length() == 509 and R.bit_length() == 409
assert P % 4 == 3

# E: y^2 = x^3 + 1 over F_p
B = 1
# The cofactor is cleared by 1 - x, which maps every point of E(F_p) into G1
H_EFF = 1 - X

SIG_DST = b"BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_NUL_"
POP_DST = b"BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_"

# Security level in bits, which sets the length of hash_to_field's output
K = 192
L = (P.bit_length() + K + 7) // 8


def inv(a):
    return pow(a, P - 2, P)


def is_square(a):
    return a % P == 0 or pow(a, (P - 1) // 2, P) == 1


def sqrt(a):
    root = pow(a, (P + 1) // 4, P)
    return root if root * root % P == a % P else None


def sgn0(a):
    return a % P % 2


def g(x):
    return (x * x * x + B) % P


def find_z_svdw():
    """RFC 9380, appendix H.1, for A = 0."""
    ctr = 1
    while True:
        for z in (ctr, P - ctr):
            gz = g(z)
            if gz == 0:
                continue
            h = (-(3 * z * z) * inv(4 * gz)) % P
            if h == 0 or not is_square(h):
                continue
            if is_square(gz) or is_square(g((-z * inv(2)) % P)):
                return z
        ctr += 1


Z = find_z_svdw()
C1 = g(Z)
C2 = (-Z * inv(2)) % P
C3 = sqrt((-C1 * 3 * Z * Z) % P)
if sgn0(C3) == 1:
    C3 = P - C3
C4 = (-4 * C1 * inv(3 * Z * Z)) % P


def map_to_curve_svdw(u):
    """RFC 9380, section 6.6.1."""
    tv1 = u * u % P * C1 % P
    tv2 = (1 + tv1) % P
    tv1 = (1 - tv1) % P
    tv3 = tv1 * tv2 % P
    tv3 = inv(tv3) if tv3 else 0
    tv4 = u * tv1 % P * tv3 % P * C3 % P
    x1 = (C2 - tv4) % P
    x2 = (C2 + tv4) % P
    x3 = tv2 * tv2 % P * tv3 % P
    x3 = (x3 * x3 % P * C4 + Z) % P
    if is_square(g(x1)):
        x = x1
    elif is_square(g(x2)):
        x = x2
    else:
        x = x3
    y = sqrt(g(x))
    if sgn0(u) != sgn0(y):
        y = P - y
    return (x, y)


def expand_message_xmd(msg, dst, length):
    """RFC 9380, section 5.3.1, with SHA-384."""
    b_in_bytes, s_in_bytes = 48, 128
    ell = (length + b_in_bytes - 1) // b_in_bytes
    assert ell <= 255 and len(dst) <= 255
    dst_prime = dst + bytes([len(dst)])
    b0 = hashlib.sha384(bytes(s_in_bytes) + msg + length.to_bytes(2, "big") + b"\x00" + dst_prime).digest()
    b = [hashlib.sha384(b0 + b"\x01" + dst_prime).digest()]
    for i in range(2, ell + 1):
        b.append(hashlib.sha384(bytes(x ^ y for x, y in zip(b0, b[-1])) + bytes([i]) + dst_prime).digest())
    return b"".join(b)[:length]


class Field:
    """F_p, or an extension of a field by the square root of a non-residue."""

    def __init__(self, base=None, non_residue=None):
        self.base = base
        self.non_residue = non_residue

    def zero(self):
        return 0 if self.base is None else (self.base.zero(), self.base.zero())

    def one(self):
        return 1 if self.base is None else (self.base.one(), self.base.zero())

    def lift(self, n):
        return n % P if self.base is None else (self.base.lift(n), self.base.zero())

    def add(self, a, b):
        if self.base is None:
            return (a + b) % P
        return (self.base.add(a[0], b[0]), self.base.add(a[1], b[1]))

    def neg(self, a):
        if self.base is None:
            return -a % P
        return (self.base.neg(a[0]), self.base.neg(a[1]))

    def sub(self, a, b):
        return self.add(a, self.neg(b))

    def mul(self, a, b):
        if self.base is None:
            return a * b % P
        f = self.base
        cross = f.mul(a[1], b[1])
        return (f.add(f.mul(a[0], b[0]), f.mul(cross, self.non_residue)),
                f.add(f.mul(a[0], b[1]), f.mul(a[1], b[0])))

    def inv(self, a):
        if self.base is None:
            return inv(a)
        f = self.base
        norm = f.sub(f.mul(a[0], a[0]), f.mul(f.mul(a[1], a[1]), self.non_residue))
        norm_inv = f.inv(norm)
        return (f.mul(a[0], norm_inv), f.neg(f.mul(a[1], norm_inv)))

    def is_zero(self, a):
        return a == self.zero()


FP = Field()
# F_p2 = F_p[u] / (u^2 + 1), F_p4 = F_p2[v] / (v^2 - (1 + u))
FP2 = Field(FP, P - 1)
FP4 = Field(FP2, (1, 1))


class Curve:
    """y^2 = x^3 + b in affine coordinates. None is the point at infinity."""

    def __init__(self, field, b):
        self.f = field
        self.b = b

    def on_curve(self, point):
        f = self.f
        x, y = point
        return f.mul(y, y) == f.add(f.mul(f.mul(x, x), x), self.b)

    def add(self, p, q):
        f = self.f
        if p is None:
            return q
        if q is None:
            return p
        if p[0] == q[0]:
            if f.is_zero(f.add(p[1], q[1])):
                return None
            slope = f.mul(f.mul(f.add(f.add(p[0], p[0]), p[0]), p[0]), f.inv(f.add(p[1], p[1])))
        else:
            slope = f.mul(f.sub(q[1], p[1]), f.inv(f.sub(q[0], p[0])))
        x = f.sub(f.sub(f.mul(slope, slope), p[0]), q[0])
        return (x, f.sub(f.mul(slope, f.sub(p[0], x)), p[1]))

    def mul(self, point, k):
        if k < 0:
            point, k = (point[0], self.f.neg(point[1])), -k
        result = None
        while k:
            if k & 1:
                result = self.add(result, point)
            point = self.add(point, point)
            k >>= 1
        return result


E1 = Curve(FP, B)

# The generator of G1 and, on the twist y^2 = x^3 + b', the generator of G2. No standard fixes
# generators for this curve. Each is given by value and is what one rule gives (generator_by_rule
# below): the cofactor times the point of the least positive integer abscissa that the cofactor
# does not take to the point at infinity, with the larger ordinate.
G1_GENERATOR = (
    0x118F08CEC4C82DCAA9C240B50EC60AAFF53DA181ABB24F4F1BB96C09C696DA1FFB1794746CF9A0582E5ED2ECB5689C3D57A6140EE29D099619C455279C82E2D3,
    0x86B48A4539E514DBD0754CFE03DDD7A76F9B894AF4F84F523D34D14880E62B69E0BF48700BE85CF53E15BA009DF292E06F4512EB44EB6D3C8BE9388E23BED96,
)
TWIST_B = ((0, 0), (
    0xAAAAB7FFF9CE54DFE76F95A7CE0767B65C56424AE8C3F4619750081F008485DB13742DFBE0C507867E5AE3038DD69E97731DE83B746C980509E88C6DC5FE956,
    0xAAAAB7FFF9CE54DFE76F95A7CE0767B65C56424AE8C3F4619750081F008485DB13742DFBE0C507867E5AE3038DD69E97731DE83B746C980509E88C6DC5FE955,
))
G2_GENERATOR = (
    ((0x123CC561D1499DAE80798048D9F46FDBFCBCD51C4508D60A0C46179BCBFF78F80D597747C6B5B97953E9D62586992E2C2A1FC5462C47AE295C72638E85273F8F,
      0x0F97C7E528532CF37F3B8A21FDC07F53F2260D16BB6FA7AECFBCE145377167600553784FE96252EFECBB3720D2F07BC6F33DFD5AA25DBFFD4510405463FFC9F3),
     (0x03DE8A4C14160D408A6BEA37BA5D3444ACD95078ECA5A76CA38EFAF845F4138540B701BB015B5A69CE63D0C815B94D4A566E0860E776B2910BE8FC05926FD0F6,
      0x086C71F1C9A51AE6AEEC302981522C554F80479568FBD94CC88F13507A9DFB996EEDBB728F17104AA0B8BDC129EF769A644F991180ED0EA144B6B335EA6C48A5)),
    ((0x0C7953C751A321FCEE30FCFD7897B5E6FE2DF1EED13ECBD99584F6F4A915EED9D0DE0C254568D8FFABA5431CD61879148038C4B420FF7DEC044B3322655C91EB,
      0x0EE4DF146811C6677452772FF571BA3A4084EF493A598035ED97041E0D0B794DD61BBE5FBF6DE8B4ACD3784108E7D4D297183A0F5B3819C78A58DE40BCC3741D),
     (0x06ED0EC4A37BB33E3F404CCA5BC93BA0B9AE66357692A40B396AD84023F6D0244A000978E5F4F4C8B5CF43961466BA245B4ED05C6F61A6720780929174ABF85A,
      0x05F972BEAE3500743C88DED72B744EF5DF15E4C28A008F896251220977348789BCB8CD7A867094DFF1CF084A41197D3E144237174C32B167A48C2E0B453CC933)),
)
E2 = Curve(FP4, TWIST_B)

assert E1.on_curve(G1_GENERATOR) and E1.mul(G1_GENERATOR, R) is None
assert E2.on_curve(G2_GENERATOR) and E2.mul(G2_GENERATOR, R) is None


def twist_cofactor():
    """h2 = #E'(F_p4) / r. The trace of Frobenius over F_p is x + 1, over F_p4 it is t4 by t_(k+1) = t1*t_k - p*t_(k-1).
    The sextic twists of E over F_p4 have the orders p^4 + 1 - T for T in {+-t4, (+-t4 +- 3f) / 2}, with
    t4^2 - 4p^4 = -3f^2. Of those r divides two; the one that is E''s is the one that kills a point of E'."""
    t = [2, X + 1]
    for k in range(2, 5):
        t.append(t[1] * t[k - 1] - P * t[k - 2])
    q = P**4
    f2, rem = divmod(4 * q - t[4] * t[4], 3)
    f = isqrt(f2)
    assert rem == 0 and f * f == f2
    traces = {t[4], -t[4]} | {(a + b) // 2 for a in (t[4], -t[4]) for b in (3 * f, -3 * f) if (a + b) % 2 == 0}
    orders = sorted({q + 1 - T for T in traces if (q + 1 - T) % R == 0})
    k = 2
    while True:
        y = ((k, 1), (0, 0))
        x = fp4_cube_root(FP4.sub(FP4.mul(y, y), TWIST_B))
        if x is not None:
            break
        k += 1
    right = [n for n in orders if E2.mul((x, y), n) is None]
    assert len(right) == 1 and E2.mul((x, y), R) is not None
    return right[0] // R, (x, y)


def hash_to_g1(msg, dst):
    uniform = expand_message_xmd(msg, dst, 2 * L)
    u0 = int.from_bytes(uniform[:L], "big") % P
    u1 = int.from_bytes(uniform[L:], "big") % P
    point = E1.add(map_to_curve_svdw(u0), map_to_curve_svdw(u1))
    return E1.mul(point, H_EFF)


def flatten(a):
    """The F_p coordinates of a field element, lowest first."""
    if isinstance(a, int):
        return [a]
    return flatten(a[0]) + flatten(a[1])


def sign_of(y):
    """Whether y is the larger of y and -y: decided by the highest non-zero coordinate, which
    is the larger one when it is above (p - 1) / 2."""
    for coordinate in reversed(flatten(y)):
        if coordinate:
            return coordinate > (P - 1) // 2
    return False


def encode(point, size):
    """The abscissa's coordinates, highest first (c3, c2, c1, c0 for G2), with the flags in the first byte"""
    if point is None:
        return bytes([0xc0]) + bytes(size - 1)
    out = bytearray(b"".join(c.to_bytes(64, "big") for c in reversed(flatten(point[0]))))
    assert len(out) == size
    out[0] |= 0x80 | (0x20 if sign_of(point[1]) else 0)
    return bytes(out)


def public_key(secret):
    return E2.mul(G2_GENERATOR, secret)


def sign(secret, message_hash):
    return E1.mul(hash_to_g1(message_hash, SIG_DST), secret)


# A proof of possession signs a 32-byte m_pop under POP_DST, and nothing else is ever hashed under that tag. How m_pop
# is made is the masternode registration's (wire-format freeze, 4.3); the functions below build it for the vectors.
TEST_M_POP = hashlib.sha256(b"dash bls24 test m_pop").digest()
TEST_CHAIN_ID = bytes(range(0x80, 0xa0))
TEST_PROTX = bytes(range(0x40, 0x60))


def pop_key_id(key_encoding):
    """keyId of an operator key: SHA256d of its algorithm id 5, its length 256 as a compact size, and its encoding"""
    assert len(key_encoding) == 256
    return sha256d(b"\x05\xfd\x00\x01" + key_encoding)


def pop_registration_anchor(key_id_owner, pub_key_operator, key_id_voting):
    """The anchor of type 2, in a ProRegTx, which has no proTxHash before it is complete"""
    assert len(key_id_owner) == 20 and len(pub_key_operator) == 48 and len(key_id_voting) == 20
    return sha256d(key_id_owner + pub_key_operator + key_id_voting)


def pop_message(chain_id, anchor_type, anchor, key_id):
    """m_pop: SHA256d of the purpose string as ser_string writes it, the chain, the role 4, the anchor's type and the
    anchor (1: the proTxHash; 2: pop_registration_anchor) and the keyId"""
    assert len(chain_id) == 32 and anchor_type in (1, 2) and len(anchor) == 32 and len(key_id) == 32
    return sha256d(ser_string(b"DashPQMN/pop/v1") + chain_id + b"\x04" + bytes([anchor_type]) + anchor + key_id)


def registration_m_pop(secret, chain_id=TEST_CHAIN_ID, anchor=TEST_PROTX):
    return pop_message(chain_id, 1, anchor, pop_key_id(encode(public_key(secret), 256)))


def keygen(seed):
    """KeyGen of the IETF BLS signature draft (draft-irtf-cfrg-bls-signature-06, section 2.3) with SHA-512 as its H
    and this curve's r: HKDF-SHA-512, the salt H("BLS-SIG-KEYGEN-SALT-") that the draft names, L = 77, an empty key_info. The draft's H has to give at least ceil(log2(r))
    bits (section 2.2), which are 409 here: SHA-512, where the message mapping has SHA-384. Returns the secret key and
    the salt, PRK and OKM of the last round. The seed is at least 32 bytes."""
    if len(seed) < 32:
        raise ValueError("seed_too_short")
    length = (3 * R.bit_length() + 15) // 16
    assert length == 77 and 8 * hashlib.sha512().digest_size >= R.bit_length() > 8 * hashlib.sha384().digest_size
    salt = b"BLS-SIG-KEYGEN-SALT-"
    secret = 0
    while secret == 0:
        salt = hashlib.sha512(salt).digest()
        prk = hmac.new(salt, seed + b"\x00", hashlib.sha512).digest()
        info = length.to_bytes(2, "big")
        okm, block, counter = b"", b"", 1
        while len(okm) < length:
            block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha512).digest()
            okm += block
            counter += 1
        okm = okm[:length]
        secret = int.from_bytes(okm, "big") % R
    return secret, salt, prk, okm


def prove_possession(secret, m_pop):
    """The 32-byte m_pop, signed under POP_DST"""
    assert len(m_pop) == 32
    return E1.mul(hash_to_g1(m_pop, POP_DST), secret)


def id_scalar(member_id):
    """A member id is 32 bytes, a hash as it is serialised. The number it stands for is those
    bytes read big-endian. It is below 2^256 and so below the group order: nothing is reduced."""
    assert len(member_id) == 32
    return int.from_bytes(member_id, "big")


def secret_share(coefficients, member_id):
    """The polynomial with these coefficients, lowest first, at the id, modulo the group order.
    The id zero has no share: the polynomial at zero is the secret itself."""
    x = id_scalar(member_id)
    if x == 0:
        raise ValueError("the id zero has no share")
    return sum(c * pow(x, k, R) for k, c in enumerate(coefficients)) % R


def aggregation_weights(public_keys):
    """Not a rule of this curve: the factors of the aggregate that the quorums on BLS12-381 use,
    here only to make the aggregate that a verifier of this curve must refuse (aggregate_secure).
    The weight of each key, in the order the keys are given: the keys
    are sorted by their encodings, c is the SHA-256 of the sorted encodings one after the other,
    and the key at position i of the sorted order has the weight SHA-256(i as 4 bytes big-endian
    then c), a number of 256 bits that is not reduced."""
    encodings = [encode(key, 256) for key in public_keys]
    order = sorted(range(len(encodings)), key=lambda i: encodings[i])
    c = hashlib.sha256(b"".join(encodings[i] for i in order)).digest()
    weights = [None] * len(encodings)
    for position, i in enumerate(order):
        weights[i] = int.from_bytes(hashlib.sha256(position.to_bytes(4, "big") + c).digest(), "big")
    return weights


def share_encryption_key(secret, public):
    """The AES-256 key of the point two parties share: one SHA-256 over the byte 9, the nine
    bytes of "BLS24-IES" and the 256-byte encoding of the point"""
    shared = E2.mul(public, secret)
    return hashlib.sha256(b"\x09BLS24-IES" + encode(shared, 256)).digest()


def verify_possession(public, proof, m_pop):
    """A proof of possession is a signature of the 32-byte m_pop under POP_DST"""
    return public is not None and len(m_pop) == 32 and verify(public, m_pop, proof, POP_DST)


def field_pow(field, a, e):
    out = field.one()
    while e:
        if e & 1:
            out = field.mul(out, a)
        a = field.mul(a, a)
        e >>= 1
    return out


def fp4_cube_root(a):
    """A cube root of a in F_p4, or None if a is no cube. p^4 - 1 = 3^s * t with 3 not dividing t: a^t lies in the
    subgroup of order 3^s, where its logarithm to the base of a generator is found by trying."""
    f = FP4
    q1 = P**4 - 1
    if f.is_zero(a):
        return a
    if field_pow(f, a, q1 // 3) != f.one():
        return None
    s, t = 0, q1
    while t % 3 == 0:
        s, t = s + 1, t // 3
    c = ((2, 1), (1, 0))
    while field_pow(f, c, q1 // 3) == f.one():
        c = ((c[0][0] + 1, 1), (1, 0))
    g = field_pow(f, c, t)
    alpha = next(k for k in (1, 2) if (k * t + 1) % 3 == 0)
    root = field_pow(f, a, (alpha * t + 1) // 3)
    b = field_pow(f, a, t)
    g3 = field_pow(f, g, 3)
    power, m = f.one(), 0
    while power != b:
        power, m = f.mul(power, g3), m + 1
        assert m < 3**s
    root = f.mul(root, field_pow(f, g, 3**s - alpha * m % 3**s))
    assert f.mul(f.mul(root, root), root) == a
    return root


# What follows writes bytes as Dash serialises them, for the vectors of messages: numbers little-endian, a hash
# as its 32 bytes, a count as a "compact size".
def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def compact_size(n):
    assert n < 0xfd
    return bytes([n])


def ser_string(text):
    return compact_size(len(text)) + text


def dyn_bitset(bits):
    """The number of bits, then the bits, the first in the lowest bit of the first byte"""
    out = bytearray((len(bits) + 7) // 8)
    for i, bit in enumerate(bits):
        if bit:
            out[i // 8] |= 1 << (i % 8)
    return compact_size(len(bits)) + bytes(out)


def sign_hash(llmq_type, quorum_hash, request_id, message_hash):
    """What a quorum signs: SHA256d of its type, its hash, the id of the request and the message"""
    return sha256d(bytes([llmq_type]) + quorum_hash + request_id + message_hash)


# AES-256, to encrypt, as FIPS 197 has it: only for the vector of an encrypted share
def _aes_tables():
    sbox, p, q = [0] * 256, 1, 1
    while True:
        p = p ^ ((p << 1) & 0xff) ^ (0x1b if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xff
        if q & 0x80:
            q ^= 0x09
        x = q ^ (q << 1 | q >> 7) & 0xff ^ (q << 2 | q >> 6) & 0xff ^ (q << 3 | q >> 5) & 0xff ^ (q << 4 | q >> 4) & 0xff
        sbox[p] = (x ^ 0x63) & 0xff
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


AES_SBOX = _aes_tables()


def aes256_encrypt_block(key, block):
    def xtime(a):
        return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else a << 1

    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    rcon = 1
    for i in range(8, 60):
        w = list(words[i - 1])
        if i % 8 == 0:
            w = [AES_SBOX[b] for b in w[1:] + w[:1]]
            w[0] ^= rcon
            rcon = xtime(rcon)
        elif i % 8 == 4:
            w = [AES_SBOX[b] for b in w]
        words.append([a ^ b for a, b in zip(words[i - 8], w)])
    round_keys = [sum(words[4 * r:4 * r + 4], []) for r in range(15)]
    state = [a ^ b for a, b in zip(block, round_keys[0])]
    for r in range(1, 15):
        state = [AES_SBOX[b] for b in state]
        state = [state[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if r < 14:
            mixed = []
            for c in range(0, 16, 4):
                a = state[c:c + 4]
                total = a[0] ^ a[1] ^ a[2] ^ a[3]
                mixed += [a[i] ^ total ^ xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            state = mixed
        state = [a ^ b for a, b in zip(state, round_keys[r])]
    return bytes(state)


assert aes256_encrypt_block(bytes(range(32)), bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == "8ea2b7ca516745bfeafc49904b496089"


def aes256_cbc_encrypt(key, iv, data):
    """Without padding: the data is a whole number of blocks"""
    assert len(key) == 32 and len(iv) == 16 and len(data) % 16 == 0
    out, previous = b"", iv
    for i in range(0, len(data), 16):
        previous = aes256_encrypt_block(key, bytes(a ^ b for a, b in zip(data[i:i + 16], previous)))
        out += previous
    return out


def encrypt_share(ephemeral_secret, recipient_public, iv_seed, index, share):
    """A DKG share for the member at this index of a contribution, encrypted to the member's operator key: AES-256
    in CBC mode under share_encryption_key, the share as 52 bytes followed by zeros up to 64. The initialisation
    vector is the first 16 bytes of the contribution's 32-byte seed hashed (SHA256d) once for every member before."""
    iv = iv_seed
    for _ in range(index):
        iv = sha256d(iv)
    plaintext = share.to_bytes(52, "big") + bytes(12)
    return iv[:16], plaintext, aes256_cbc_encrypt(share_encryption_key(ephemeral_secret, recipient_public), iv[:16], plaintext)


def field_sqrt(field, a):
    """A square root of a in F_p or in one of its extensions here, or None if a has none.
    In F(sqrt(n)), with a = a0 + a1*sqrt(n) and s a root of the norm a0^2 - n*a1^2 in F:
    x^2 = (a0 + s) / 2 or (a0 - s) / 2, whichever is a square in F, and the root is
    x + (a1 / (2*x))*sqrt(n)."""
    if field.base is None:
        return sqrt(a) if is_square(a) else None
    f = field.base
    a0, a1 = a
    if f.is_zero(a1):
        root = field_sqrt(f, a0)
        if root is not None:
            return (root, f.zero())
        # Not a square in F: then a0 / n is one, and its root times sqrt(n) is a root of a0
        root = field_sqrt(f, f.mul(a0, f.inv(field.non_residue)))
        return None if root is None else (f.zero(), root)
    s = field_sqrt(f, f.sub(f.mul(a0, a0), f.mul(f.mul(a1, a1), field.non_residue)))
    if s is None:
        return None
    half = f.inv(f.add(f.one(), f.one()))
    for candidate in (f.mul(f.add(a0, s), half), f.mul(f.sub(a0, s), half)):
        x = field_sqrt(f, candidate)
        if x is not None and not f.is_zero(x):
            root = (x, f.mul(a1, f.inv(f.add(x, x))))
            if field.mul(root, root) == a:
                return root
    return None


def decode(data, size):
    """The point an encoding of 64 (G1) or 256 (G2) bytes stands for, None for the point at
    infinity. Raises ValueError with the reason for every encoding a decoder has to reject."""
    if len(data) != size:
        raise ValueError("not the size of a point")
    flags = data[0] & 0xe0
    if not flags & 0x80:
        raise ValueError("the compression bit is clear")
    body = bytes([data[0] & 0x1f]) + data[1:]
    if flags & 0x40:
        if flags & 0x20 or any(body):
            raise ValueError("the point at infinity with another bit set")
        return None
    # Highest coordinate first: c3, c2, c1, c0
    coordinates = [int.from_bytes(body[i:i + 64], "big") for i in range(0, size, 64)][::-1]
    if any(c >= P for c in coordinates):
        raise ValueError("a coordinate is not below p")
    curve, x = (E1, coordinates[0]) if size == 64 else (E2, ((coordinates[0], coordinates[1]), (coordinates[2], coordinates[3])))
    f = curve.f
    y = field_sqrt(f, f.add(f.mul(f.mul(x, x), x), curve.b))
    if y is None:
        raise ValueError("no point has this x")
    if f.is_zero(y):
        if flags & 0x20:
            raise ValueError("the sign bit is set for y = 0")
    elif sign_of(y) != bool(flags & 0x20):
        y = f.neg(y)
    if curve.mul((x, y), R) is not None:
        raise ValueError("the point is outside the group of order r")
    return (x, y)


def generator_by_rule(curve, cofactor):
    """The generator of a group by the rule of the least abscissa: the cofactor times the point (x, y) of the curve
    with the least positive integer x that the cofactor does not take to the point at infinity, and with the larger y
    of the two (sign_of, the rule of the sign bit of an encoding). Returns that x and the generator."""
    f = curve.f
    n = 0
    while True:
        n += 1
        x = f.lift(n)
        y = field_sqrt(f, f.add(f.mul(f.mul(x, x), x), curve.b))
        if y is None:
            continue
        if not sign_of(y):
            y = f.neg(y)
        generator = curve.mul((x, y), cofactor)
        if generator is not None:
            return n, generator


G1_COFACTOR = (X - 1)**2 // 3
G1_GENERATOR_ABSCISSA, G2_GENERATOR_ABSCISSA = 3, 2
assert generator_by_rule(E1, G1_COFACTOR) == (G1_GENERATOR_ABSCISSA, G1_GENERATOR)
assert generator_by_rule(E2, twist_cofactor()[0]) == (G2_GENERATOR_ABSCISSA, G2_GENERATOR)


# The pairing. F_p24 = F_p4[w] / (w^6 - v): with u = w^12 - 1 and v = w^6 that is
# F_p[w] / (w^24 - 2*w^12 + 2), and an element is its 24 coefficients, lowest first. The twist
# E' maps to the curve over F_p24 by (x, y) -> (x*w^2, y*w^3), since b' = b / v.
SLOT = 2 * P.bit_length() + 8
SLOT_MASK = (1 << SLOT) - 1
FP24_ONE = [1] + [0] * 23


def fp24_mul(a, b):
    """The product of two polynomials through one product of integers: each coefficient has a
    slot wide enough for a coefficient of the product, which is a sum of 24 products below p^2"""
    product = sum(c << (i * SLOT) for i, c in enumerate(a)) * sum(c << (i * SLOT) for i, c in enumerate(b))
    c = [(product >> (k * SLOT)) & SLOT_MASK for k in range(47)]
    for k in range(46, 23, -1):
        # w^24 = 2*w^12 - 2
        c[k - 12] += 2 * c[k]
        c[k - 24] -= 2 * c[k]
    return [x % P for x in c[:24]]


def fp24_pow(a, e):
    result = FP24_ONE
    for bit in bin(e)[2:]:
        result = fp24_mul(result, result)
        if bit == "1":
            result = fp24_mul(result, a)
    return result


def fp4_times_power_of_w(a, power, scale=1):
    """(a0 + a1*u) + (b0 + b1*u)*v, times an integer, times w^power, as an element of F_p24:
    (a0 - a1) + (b0 - b1)*w^6 + a1*w^12 + b1*w^18, shifted"""
    (a0, a1), (b0, b1) = a
    out = [0] * 24
    for index, c in ((0, a0 - a1), (6, b0 - b1), (12, a1), (18, b1)):
        out[index + power] = c * scale % P
    return out


def miller_loop(q, p):
    """The Miller function of the ate pairing: of length |x|, on a point q of the twist, at a
    point p of the curve over F_p. A line through the image of t with the slope lam*w takes the
    value y_p - lam*x_p*w + (lam*x_t - y_t)*w^3 at p. Lines that are vertical have their value
    in a subfield and are left out, as the final exponentiation takes them to one."""
    f4 = FP4

    def line_and_next(t, other):
        if other is None:
            lam = f4.mul(f4.mul(f4.add(f4.add(t[0], t[0]), t[0]), t[0]), f4.inv(f4.add(t[1], t[1])))
            other = t
        else:
            lam = f4.mul(f4.sub(other[1], t[1]), f4.inv(f4.sub(other[0], t[0])))
        value = [(a + b + c) % P for a, b, c in zip([p[1]] + [0] * 23, fp4_times_power_of_w(f4.neg(lam), 1, p[0]),
                                                 fp4_times_power_of_w(f4.sub(f4.mul(lam, t[0]), t[1]), 3))]
        x = f4.sub(f4.sub(f4.mul(lam, lam), t[0]), other[0])
        return value, (x, f4.sub(f4.mul(lam, f4.sub(t[0], x)), t[1]))

    f, t = FP24_ONE, q
    for bit in bin(abs(X))[3:]:
        value, t = line_and_next(t, None)
        f = fp24_mul(fp24_mul(f, f), value)
        if bit == "1":
            value, t = line_and_next(t, q)
            f = fp24_mul(f, value)
    return f


def pairing_product_is_one(pairs):
    """Whether the product of e(p, q) over the pairs (q on the twist, p on the curve) is one. The
    loop runs over |x| for a negative x, which inverts every factor alike."""
    f = FP24_ONE
    for q, p in pairs:
        f = fp24_mul(f, miller_loop(q, p))
    return fp24_pow(f, (P**24 - 1) // R) == FP24_ONE


def verify(public, message_hash, signature, dst=SIG_DST):
    """e(signature, g2) == e(H(m), public key). Neither may be the point at infinity."""
    if public is None or signature is None:
        return False
    hashed = hash_to_g1(message_hash, dst)
    return pairing_product_is_one([(G2_GENERATOR, signature), (public, (hashed[0], -hashed[1] % P))])


def recover(shares):
    """The signature of the polynomial's constant coefficient from signature shares, given as
    (member id, share): the Lagrange interpolation at zero over the ids as numbers"""
    xs = [id_scalar(member_id) for member_id, _ in shares]
    if 0 in xs:
        raise ValueError("a share at the id zero")
    if len(set(xs)) != len(xs):
        raise ValueError("two shares at one id")
    result = None
    for i, (_, share) in enumerate(shares):
        numerator = denominator = 1
        for j, x in enumerate(xs):
            if j != i:
                numerator = numerator * x % R
                denominator = denominator * (x - xs[i]) % R
        result = E1.add(result, E1.mul(share, numerator * pow(denominator, -1, R) % R))
    return result


def aggregate_members(public_keys, signatures):
    """The members' aggregate of a commitment: the sum of the keys and the sum of their signatures
    of one message. The second verifies under the first. That says that every key signed only
    where every key was registered with a proof of possession; a key given twice counts twice."""
    key = signature = None
    for public, sig in zip(public_keys, signatures):
        key = E2.add(key, public)
        signature = E1.add(signature, sig)
    return key, signature


def aggregate_secure(public_keys, signatures):
    """Not a rule of this curve (aggregation_weights). The aggregate key and the aggregate
    signature of signatures of one message, each key and its signature times the key's weight"""
    weights = aggregation_weights(public_keys)
    key = signature = None
    for weight, public, sig in zip(weights, public_keys, signatures):
        key = E2.add(key, E2.mul(public, weight))
        signature = E1.add(signature, E1.mul(sig, weight))
    return key, signature


def main():
    print(f"p = {P:#x}")
    print(f"r = {R:#x}")
    print(f"h_eff = {H_EFF:#x}")
    print(f"svdw Z = {Z if Z < P // 2 else Z - P}")
    print(f"g1 generator = {encode(G1_GENERATOR, 64).hex()}")
    print(f"g2 generator = {encode(G2_GENERATOR, 256).hex()}")
    print()
    print("# hash_to_curve: message (hex), dst, encoded point")
    for msg in (b"", b"abc", bytes(range(32)), b"\xff" * 32, b"a" * 200):
        for dst in (SIG_DST, POP_DST):
            print(msg.hex() or '""', dst.decode(), encode(hash_to_g1(msg, dst), 64).hex())
    print()
    print("# keys and signatures: secret key, public key, message hash, signature, proof of possession over TEST_M_POP")
    for i, secret in enumerate((1, 2, R - 1, int.from_bytes(hashlib.sha512(b"dash bls24 test secret").digest(), "big") % R)):
        message_hash = hashlib.sha256(b"dash bls24 test message %d" % i).digest()
        print(secret.to_bytes(52, "big").hex())
        print(encode(public_key(secret), 256).hex())
        print(message_hash.hex())
        print(encode(sign(secret, message_hash), 64).hex())
        print(encode(prove_possession(secret, TEST_M_POP), 64).hex())
        print()
    secrets = [1, 2, R - 1, int.from_bytes(hashlib.sha512(b"dash bls24 test secret").digest(), "big") % R]
    print("# member id (32 bytes as serialised), the number it is (52 bytes)")
    ids = [bytes(range(32)), bytes([0xff] * 32), hashlib.sha256(b"dash bls24 test id").digest()]
    for member_id in ids:
        print(member_id.hex(), id_scalar(member_id).to_bytes(52, "big").hex())
    print()
    print("# shares: coefficients (lowest first), then per id: id, secret share, public key share")
    coefficients = secrets[1:]
    print(" ".join(c.to_bytes(52, "big").hex() for c in coefficients))
    for member_id in ids:
        share = secret_share(coefficients, member_id)
        print(member_id.hex())
        print(share.to_bytes(52, "big").hex())
        print(encode(public_key(share), 256).hex())
    print()
    print("# members' aggregate: a message hash, the sum of the public keys of the secrets above, the sum of their signatures of it")
    aggregate_hash = hashlib.sha256(b"dash bls24 test message aggregate").digest()
    aggregate_key, aggregate_signature = aggregate_members([public_key(secret) for secret in secrets],
                                                           [sign(secret, aggregate_hash) for secret in secrets])
    print(aggregate_hash.hex())
    print(encode(aggregate_key, 256).hex())
    print(encode(aggregate_signature, 64).hex())
    print()
    print("# share encryption: secret, public key of the other party, AES-256 key")
    for mine, theirs in ((secrets[1], secrets[3]), (secrets[3], secrets[2])):
        print(mine.to_bytes(52, "big").hex())
        print(encode(public_key(theirs), 256).hex())
        print(share_encryption_key(mine, public_key(theirs)).hex())
    print()
    print("# proof of possession for a registration: secret, m_pop (32 bytes), proof")
    for secret in (secrets[1], secrets[3]):
        print(secret.to_bytes(52, "big").hex())
        print(registration_m_pop(secret).hex())
        print(encode(prove_possession(secret, registration_m_pop(secret)), 64).hex())
    print()


TEST_SECRETS = (1, 2, R - 1, int.from_bytes(hashlib.sha512(b"dash bls24 test secret").digest(), "big") % R)
MARKER_BEGIN = "<!-- vectors: written by contrib/bls24/reference.py --update, do not edit by hand -->"
MARKER_END = "<!-- vectors: end -->"


def block(*lines):
    """A code block. A value of more than 64 bytes is broken over lines of 64 bytes."""
    out = ["```"]
    for line in lines:
        label, _, value = line.rpartition(" ")
        if len(value) > 128 and all(c in "0123456789abcdef" for c in value):
            pad = " " * (len(label) + 1 if label else 0)
            chunks = [value[i:i + 128] for i in range(0, len(value), 128)]
            out.append((label + " " if label else "") + chunks[0])
            out.extend(pad + chunk for chunk in chunks[1:])
        else:
            out.append(line)
    out.append("```")
    return out


def markdown():
    def fp(a):
        return f"{a:0128x}"

    def secret_hex(a):
        return a.to_bytes(52, "big").hex()

    def g1(point):
        return encode(point, 64).hex()

    def g2(point):
        return encode(point, 256).hex()

    out = [
        "**Every value in this section is produced by `contrib/bls24/reference.py --update`**, a program in plain",
        "integers that shares no code with RELIC or with `src/bls24`, and `reference.py --check` fails if one of them",
        "is not what the script computes. The implementation (RELIC and `src/bls24`) produced none of them and is",
        "checked against all of them: `src/test/bls24_tests.cpp` compares the encodings, the message mapping, keys,",
        "signatures, proofs and shares (`reference_vectors`, `derived_values_reference_vectors`) and accepts,",
        "rejects, recovers and aggregates as the script does",
        "(`reference_vectors_of_verification_recovery_aggregation_and_rejection`, from `src/test/data/bls24_vectors.json`,",
        "which is `reference.py --json`); `contrib/bls24/kat` runs the first group on hosts of 32 bits and on a",
        "big-endian one. Every input is given in full. Numbers are big-endian; a value of more than 64 bytes is broken",
        "over lines of 64 bytes.",
        "",
        "**Fields.** `F_p2 = F_p[u]/(u^2 + 1)` and `F_p4 = F_p2[v]/(v^2 - (1 + u))`. An element of F_p4 is",
        "`(c0 + c1*u) + (c2 + c3*u)*v` with `c0, c1, c2, c3` in F_p, and is written `(c0, c1, c2, c3)`.",
        "",
        "**Twist.** `E': y^2 = x^3 + b'` over F_p4 with `b' = (b1 + b2*u)*v`, which is `(0, 0, b1, b2)`:",
        "",
        *block(f"b1 = {fp(TWIST_B[1][0])}", f"b2 = {fp(TWIST_B[1][1])}"),
        "",
        "**Generators.** No standard fixes generators for this curve. Each is the cofactor of its group times the",
        "point with the least positive integer abscissa that the cofactor does not take to the point at infinity,",
        "and with the larger ordinate of the two (the one whose encoding has the sign bit):",
        f"`[h]({G1_GENERATOR_ABSCISSA}, y)` on `E` and `[h2]({G2_GENERATOR_ABSCISSA}, y)` on `E'`.",
        "",
        "**Generator of G1**, its coordinates and its encoding:",
        "",
        *block(f"x = {fp(G1_GENERATOR[0])}", f"y = {fp(G1_GENERATOR[1])}", f"encoded = {g1(G1_GENERATOR)}"),
        "",
        "**Generator of G2**, a point of `E'`: the coordinates `(c0, c1, c2, c3)` of x and of y, and its encoding,",
        "which is the four coordinates of x with the flags in the first byte. It is the public key of the",
        "secret key 1.",
        "",
        *block(*[f"x.c{i} = {fp(c)}" for i, c in enumerate(flatten(G2_GENERATOR[0]))],
               *[f"y.c{i} = {fp(c)}" for i, c in enumerate(flatten(G2_GENERATOR[1]))],
               f"encoded = {g2(G2_GENERATOR)}"),
        "",
        "**`hash_to_curve`**: the message as bytes in hex, then the encoded point.",
    ]
    messages = (b"", b"abc", bytes(range(32)), b"\xff" * 32, b"a" * 200)
    for dst in (SIG_DST, POP_DST):
        out += ["", f"With the DST `{dst.decode()}`:", ""]
        lines = []
        for msg in messages:
            lines += [f"msg = {msg.hex() or '(empty)'}", f"  -> {g1(hash_to_g1(msg, dst))}"]
        out += block(*lines)
    out += [
        "",
        "**Keys and signatures.** The message of a signature is the 32 bytes of the sign hash as they are",
        "serialised, which is the reverse of the hex string that RPC shows for a hash; `message` below is those",
        "bytes. `possession` is the proof of possession over `m_pop = SHA-256(\"dash bls24 test m_pop\")`. The secrets are 1, 2, `r - 1`",
        "and `SHA-512(\"dash bls24 test secret\") mod r`; the message of the secret at position `i` (from 0) is",
        "`SHA-256(\"dash bls24 test message i\")`.",
    ]
    for i, secret in enumerate(TEST_SECRETS):
        message_hash = hashlib.sha256(b"dash bls24 test message %d" % i).digest()
        out += ["", *block(f"secret     = {secret_hex(secret)}", f"public key = {g2(public_key(secret))}",
                           f"message    = {message_hash.hex()}", f"signature  = {g1(sign(secret, message_hash))}",
                           f"possession = {g1(prove_possession(secret, TEST_M_POP))}")]
    ids = [bytes(range(32)), bytes([0xff] * 32), hashlib.sha256(b"dash bls24 test id").digest()]
    out += ["", "**Member id**: the 32 bytes of a proTxHash as serialised, and the number they are (52 bytes).", ""]
    lines = []
    for member_id in ids:
        lines += [f"id = {member_id.hex()}", f"  -> {secret_hex(id_scalar(member_id))}"]
    out += block(*lines)
    coefficients = TEST_SECRETS[1:]
    out += ["", "**Shares** of the polynomial whose coefficients, lowest first, are the second, third and fourth secret",
            "above, at the three ids above: the secret share and its public key, which is the public key share.", ""]
    lines = []
    for member_id in ids:
        share = secret_share(coefficients, member_id)
        lines += [f"id               = {member_id.hex()}", f"secret share     = {secret_hex(share)}",
                  f"public key share = {g2(public_key(share))}"]
    out += block(*lines)
    aggregate_hash = hashlib.sha256(b"dash bls24 test message aggregate").digest()
    aggregate_key, aggregate_signature = aggregate_members([public_key(secret) for secret in TEST_SECRETS],
                                                           [sign(secret, aggregate_hash) for secret in TEST_SECRETS])
    out += ["", "**Members' aggregate**: the four secrets above sign `SHA-256(\"dash bls24 test message aggregate\")`; the sum of",
            "their public keys and the sum of their signatures.", ""]
    out += block(f"message       = {aggregate_hash.hex()}", f"sum of keys   = {g2(aggregate_key)}",
                 f"sum of sigs   = {g1(aggregate_signature)}")
    out += ["", "**Share encryption key**: one party's secret, the other party's public key, the AES-256 key.", ""]
    lines = []
    for mine, theirs in ((TEST_SECRETS[1], TEST_SECRETS[3]), (TEST_SECRETS[3], TEST_SECRETS[2])):
        lines += [f"secret     = {secret_hex(mine)}", f"public key = {g2(public_key(theirs))}",
                  f"AES key    = {share_encryption_key(mine, public_key(theirs)).hex()}"]
    out += block(*lines)
    out += ["", "**Proof of possession for a registration**: the secret, the m_pop (the proTxHash 40..5f, the chain 80..9f, anchor type 1), the",
            "hash of the genesis block, 32 bytes, each as serialised) and the proof.", ""]
    lines = []
    for secret in (TEST_SECRETS[1], TEST_SECRETS[3]):
        lines += [f"secret  = {secret_hex(secret)}", f"m_pop   = {registration_m_pop(secret).hex()}",
                  f"proof   = {g1(prove_possession(secret, registration_m_pop(secret)))}"]
    out += block(*lines)
    return "\n".join(out) + "\n" + further_markdown(further_vectors())


def further_vectors():
    """Verification, recovery, the members' aggregate and the encodings to reject, as a structure
    that the DIP's section is written from and that src/test/data/bls24_vectors.json is"""
    def g1(point):
        return encode(point, 64).hex()

    def g2(point):
        return encode(point, 256).hex()

    secret = TEST_SECRETS[3]
    message = hashlib.sha256(b"dash bls24 test message 3").digest()
    public, signature = public_key(secret), sign(secret, message)
    negated = (signature[0], -signature[1] % P)
    verification = [
        ("the signature of the key over the message", public, message, signature),
        ("the same over the message reversed", public, message[::-1], signature),
        ("the same under the public key of the secret 2", public_key(TEST_SECRETS[1]), message, signature),
        ("the signature with the other y", public, message, negated),
        ("the signature of the secret 2 over the message", public, message, sign(TEST_SECRETS[1], message)),
        ("the point at infinity as the public key", None, message, signature),
        ("the point at infinity as the signature", public, message, None),
    ]
    out = {"verification": [{"case": case, "public_key": g2(pk), "message": msg.hex(), "signature": g1(sig),
                             "valid": verify(pk, msg, sig)} for case, pk, msg, sig in verification]}
    assert [v["valid"] for v in out["verification"]] == [True, False, False, False, False, False, False]

    coefficients = TEST_SECRETS[1:]
    ids = [bytes(range(32)), bytes([0xff] * 32), hashlib.sha256(b"dash bls24 test id").digest(),
           hashlib.sha256(b"dash bls24 test id 2").digest(), hashlib.sha256(b"dash bls24 test id 3").digest()]
    shares = [sign(secret_share(coefficients, member_id), message) for member_id in ids]
    recovered = sign(coefficients[0], message)
    for members in ((0, 1, 2), (2, 3, 4), (4, 0, 3)):
        assert recover([(ids[i], shares[i]) for i in members]) == recovered
    assert recover([(ids[i], shares[i]) for i in (0, 1)]) != recovered
    assert verify(public_key(coefficients[0]), message, recovered)
    out["recovery"] = {"message": message.hex(), "ids": [member_id.hex() for member_id in ids],
                       "signature_shares": [g1(share) for share in shares], "members": [[0, 1, 2], [2, 3, 4], [4, 0, 3]],
                       "public_key": g2(public_key(coefficients[0])), "recovered": g1(recovered),
                       "too_few": {"members": [0, 1], "result": g1(recover([(ids[i], shares[i]) for i in (0, 1)]))}}
    # What is no recovery: a share at the id zero, where the polynomial is the secret itself, and two shares at one id
    refused = [("a share at the id zero", [bytes(32), ids[0], ids[1]], [shares[2], shares[0], shares[1]]),
               ("two shares at one id", [ids[0], ids[1], ids[0]], [shares[0], shares[1], shares[0]])]
    out["recovery"]["refused"] = []
    for case, refused_ids, refused_shares in refused:
        try:
            recover(list(zip(refused_ids, refused_shares)))
            raise AssertionError(case)
        except ValueError as reason:
            out["recovery"]["refused"].append({"case": case, "reason": str(reason), "ids": [member_id.hex() for member_id in refused_ids],
                                               "signature_shares": [g1(share) for share in refused_shares]})
    try:
        secret_share(coefficients, bytes(32))
        raise AssertionError("the id zero has a share")
    except ValueError:
        pass

    order = (3, 0, 2, 1)
    aggregate_message = hashlib.sha256(b"dash bls24 test message aggregate").digest()
    keys = [public_key(TEST_SECRETS[i]) for i in order]
    signatures = [sign(TEST_SECRETS[i], aggregate_message) for i in order]
    aggregate_key, aggregate_signature = aggregate_members(keys, signatures)
    assert verify(aggregate_key, aggregate_message, aggregate_signature)
    assert not verify(aggregate_key, message, aggregate_signature)
    out["aggregate"] = {"message": aggregate_message.hex(), "public_keys": [g2(key) for key in keys],
                        "signatures": [g1(sig) for sig in signatures], "aggregate_key": g2(aggregate_key),
                        "aggregate_signature": g1(aggregate_signature)}
    # The aggregate with factors of the same signatures: an aggregate under its own sum of the keys, which is
    # not the members' sum, and neither verifies as the other
    weighted_key, weighted_signature = aggregate_secure(keys, signatures)
    assert verify(weighted_key, aggregate_message, weighted_signature)
    assert not verify(aggregate_key, aggregate_message, weighted_signature)
    assert not verify(weighted_key, aggregate_message, aggregate_signature)
    out["aggregate_weighted"] = {"aggregate_key": g2(weighted_key), "aggregate_signature": g1(weighted_signature)}
    # A key that is given twice counts twice, and so does its signature
    repeated_keys, repeated_signatures = [keys[0], keys[1], keys[0]], [signatures[0], signatures[1], signatures[0]]
    repeated_key, repeated_signature = aggregate_members(repeated_keys, repeated_signatures)
    assert verify(repeated_key, aggregate_message, repeated_signature)
    assert not verify(repeated_key, aggregate_message, aggregate_members(keys[:2], signatures[:2])[1])
    out["aggregate_repeated"] = {"message": aggregate_message.hex(), "public_keys": [g2(key) for key in repeated_keys],
                                 "signatures": [g1(sig) for sig in repeated_signatures], "aggregate_key": g2(repeated_key),
                                 "aggregate_signature": g1(repeated_signature)}

    def flagged(encoding, clear=0, set_=0):
        return bytes([(encoding[0] & ~clear) | set_]) + encoding[1:]

    def first_x(curve, size, wanted):
        """The encoding with the smallest x counted from 1, in the first coordinate, that is `wanted`:
        "no point", or "outside" for a point of the curve that is not in the group"""
        f = curve.f
        for k in range(1, 1000):
            x = k if size == 64 else ((k, 0), (0, 0))
            y = field_sqrt(f, f.add(f.mul(f.mul(x, x), x), curve.b))
            if y is None and wanted == "no point":
                return bytes([0x80]) + bytes(size - 2) + bytes([k])
            if y is not None and wanted == "outside" and curve.mul((x, y), R) is not None:
                return encode((x, y), size)
        raise AssertionError

    p_bytes = P.to_bytes(64, "big")
    g1_valid, g2_valid = encode(signature, 64), encode(public, 256)
    rejected = [
        ("G1", "the compression bit is clear", flagged(g1_valid, clear=0x80)),
        ("G1", "all bytes zero, which is \"not set\"", bytes(64)),
        ("G1", "the point at infinity with the sign bit", bytes([0xe0]) + bytes(63)),
        ("G1", "the point at infinity with a bit of x", bytes([0xc0]) + bytes(62) + bytes([1])),
        ("G1", "x = p", flagged(p_bytes, set_=0x80)),
        ("G1", "x = 2^509 - 1", bytes([0x9f]) + bytes([0xff] * 63)),
        ("G1", "no point has this x", first_x(E1, 64, "no point")),
        ("G1", "x = p - 1, where y = 0, with the sign bit", flagged((P - 1).to_bytes(64, "big"), set_=0xa0)),
        ("G1", "x = p - 1, where y = 0: a point of order 2", flagged((P - 1).to_bytes(64, "big"), set_=0x80)),
        ("G1", "a point of the curve outside the group", first_x(E1, 64, "outside")),
        ("G2", "the compression bit is clear", flagged(g2_valid, clear=0x80)),
        ("G2", "all bytes zero, which is \"not set\"", bytes(256)),
        ("G2", "the point at infinity with the sign bit", bytes([0xe0]) + bytes(255)),
        ("G2", "the point at infinity with a bit of x", bytes([0xc0]) + bytes(254) + bytes([1])),
        ("G2", "c3 = p", flagged(p_bytes, set_=0x80) + g2_valid[64:]),
        ("G2", "c2 = p", g2_valid[:64] + p_bytes + g2_valid[128:]),
        ("G2", "c1 = p", g2_valid[:128] + p_bytes + g2_valid[192:]),
        ("G2", "c0 = p", g2_valid[:192] + p_bytes),
        ("G2", "no point has this x", first_x(E2, 256, "no point")),
        ("G2", "a point of the twist outside the group", first_x(E2, 256, "outside")),
    ]
    out["rejected"] = []
    for group, case, encoding in rejected:
        try:
            decode(encoding, len(encoding))
            raise AssertionError(case)
        except ValueError as reason:
            out["rejected"].append({"group": group, "case": case, "encoding": encoding.hex(), "reason": str(reason)})
    # What decodes, for comparison: a point with either root, and the point at infinity
    accepted = [("G1", "the signature above", g1_valid), ("G1", "the same x with the other root", encode(negated, 64)),
                ("G1", "the point at infinity, which decodes and is no signature", bytes([0xc0]) + bytes(63)),
                ("G2", "the public key above", g2_valid),
                ("G2", "the same x with the other root", encode((public[0], FP4.neg(public[1])), 256)),
                ("G2", "the point at infinity, which decodes and is no key", bytes([0xc0]) + bytes(255))]
    out["accepted"] = []
    for group, case, encoding in accepted:
        point = decode(encoding, len(encoding))
        out["accepted"].append({"group": group, "case": case, "encoding": encoding.hex(), "infinity": point is None})

    def secret_hex(a):
        return a.to_bytes(52, "big").hex()

    # Proofs of possession, and what is none
    m_pop = registration_m_pop(secret)
    other_m_pop = registration_m_pop(secret, chain_id=hashlib.sha256(b"dash bls24 test chain 2").digest())
    proof = prove_possession(secret, m_pop)
    as_signature = sign(secret, m_pop)
    possession = [
        ("the proof of the key for its m_pop", public, m_pop, proof),
        ("the same for the m_pop of another chain", public, other_m_pop, proof),
        ("the proof of the secret 2 over the key's m_pop, offered for the key", public, m_pop, prove_possession(TEST_SECRETS[1], m_pop)),
        ("the proof over another m_pop, offered for the key's", public, m_pop, prove_possession(secret, TEST_M_POP)),
        ("a signature of the key over m_pop under the DST of signatures", public, m_pop, as_signature),
        ("the proof with the other y", public, m_pop, (proof[0], -proof[1] % P)),
        ("the point at infinity as the key", None, m_pop, proof),
        ("the point at infinity as the proof", public, m_pop, None),
    ]
    out["possession"] = [{"case": case, "public_key": g2(pk), "m_pop": msg.hex(), "proof": g1(pop),
                          "valid": verify_possession(pk, pop, msg)} for case, pk, msg, pop in possession]
    assert [v["valid"] for v in out["possession"]] == [True] + [False] * 7

    # A key and its negative, each with a valid proof: the sum of the two is the point at infinity, and so is the sum
    # of their signatures. No members' signature verifies under it, though e(0, g2) = e(H, 0).
    negative = R - secret
    pair_keys = [public, public_key(negative)]
    assert pair_keys[1] == (public[0], FP4.neg(public[1]))
    pair_m_pops = [registration_m_pop(k) for k in (secret, negative)]
    pair_proofs = [prove_possession(k, m) for k, m in zip((secret, negative), pair_m_pops)]
    pair_signatures = [sign(k, aggregate_message) for k in (secret, negative)]
    pair_key, pair_signature = aggregate_members(pair_keys, pair_signatures)
    assert pair_key is None and pair_signature is None
    assert all(verify_possession(k, pop, m) for k, pop, m in zip(pair_keys, pair_proofs, pair_m_pops))
    assert not verify(pair_key, aggregate_message, pair_signature)
    with_third = aggregate_members(pair_keys + [keys[1]], pair_signatures + [signatures[1]])
    assert with_third == (keys[1], signatures[1]) and verify(*[with_third[0], aggregate_message, with_third[1]])
    out["aggregate_cancelling"] = {
        "message": aggregate_message.hex(), "m_pops": [m.hex() for m in pair_m_pops], "secrets": [secret_hex(secret), secret_hex(negative)],
        "public_keys": [g2(k) for k in pair_keys], "proofs": [g1(pop) for pop in pair_proofs],
        "signatures": [g1(sig) for sig in pair_signatures], "aggregate_key": g2(pair_key),
        "aggregate_signature": g1(pair_signature), "valid": False,
        "with_a_third": {"public_key": g2(keys[1]), "signature": g1(signatures[1]), "aggregate_key": g2(with_third[0]),
                         "aggregate_signature": g1(with_third[1]), "valid": True}}

    # hash_to_curve, step by step
    def affine(point):
        return {"x": f"{point[0]:0128x}", "y": f"{point[1]:0128x}"}
    out["hash_to_curve"] = []
    for dst in (SIG_DST, POP_DST):
        for msg in (b"", b"abc", bytes(range(32))):
            uniform = expand_message_xmd(msg, dst, 2 * L)
            u0, u1 = (int.from_bytes(part, "big") % P for part in (uniform[:L], uniform[L:]))
            q0, q1 = map_to_curve_svdw(u0), map_to_curve_svdw(u1)
            both = E1.add(q0, q1)
            point = E1.mul(both, H_EFF)
            assert point == hash_to_g1(msg, dst)
            out["hash_to_curve"].append({"dst": dst.decode(), "message": msg.hex(), "uniform_bytes": uniform.hex(),
                                         "u0": f"{u0:0128x}", "u1": f"{u1:0128x}", "q0": affine(q0), "q1": affine(q1),
                                         "sum": affine(both), "point": g1(point)})

    # Secret keys: 52 bytes, a number above zero and below the group order
    secret_keys = [("zero", 0, False), ("one", 1, True), ("the group order less one", R - 1, True), ("the group order", R, False),
                   ("the group order and one", R + 1, False), ("2^409, the first number of more bits than the order", 1 << 409, False),
                   ("all bits set", (1 << 416) - 1, False)]
    assert R.bit_length() == 409
    out["secret_keys"] = [{"case": case, "encoding": secret_hex(number), "valid": valid} for case, number, valid in secret_keys]

    # The sign of y where the highest coordinates of y are zero: points of the twist that are outside the group, which
    # no decoder of keys accepts. Each is given with its sum with the generator of G2, which shows the y a decoder took.
    out["sign_of_y"] = []
    for shape in ((1, 0, 0, 0), (1, 1, 0, 0), (1, 1, 1, 0)):
        found = 0
        for k in range(2, 400):
            if found == 2:
                break
            coordinates = [(k + 17 * i) * used for i, used in enumerate(shape)]
            y = ((coordinates[0], coordinates[1]), (coordinates[2], coordinates[3]))
            x = fp4_cube_root(FP4.sub(FP4.mul(y, y), TWIST_B))
            if x is None:
                continue
            # one with the lower y and one with the higher
            if found == 1:
                y = FP4.neg(y)
            point = (x, y)
            assert E2.on_curve(point) and E2.mul(point, R) is not None
            encoding = encode(point, 256)
            assert bool(encoding[0] & 0x20) == (found == 1)
            out["sign_of_y"].append({"y": [f"{c:0128x}" for c in flatten(y)], "sign_bit": found == 1, "encoding": encoding.hex(),
                                     "sum_with_generator": g2(E2.add(point, G2_GENERATOR))})
            found += 1
        assert found == 2

    # A share of a DKG contribution, encrypted to a member
    ephemeral, recipient = TEST_SECRETS[3], TEST_SECRETS[1]
    iv_seed = hashlib.sha256(b"dash bls24 test iv seed").digest()
    share = secret_share(coefficients, ids[2])
    out["share_encryption"] = []
    for index in (0, 2):
        iv, plaintext, ciphertext = encrypt_share(ephemeral, public_key(recipient), iv_seed, index, share)
        out["share_encryption"].append({
            "ephemeral_secret": secret_hex(ephemeral), "ephemeral_public_key": g2(public_key(ephemeral)),
            "recipient_secret": secret_hex(recipient), "recipient_public_key": g2(public_key(recipient)),
            "key": share_encryption_key(ephemeral, public_key(recipient)).hex(), "iv_seed": iv_seed.hex(), "index": index,
            "iv": iv.hex(), "share": secret_hex(share), "plaintext": plaintext.hex(), "ciphertext": ciphertext.hex()})
    assert share_encryption_key(ephemeral, public_key(recipient)) == share_encryption_key(recipient, public_key(ephemeral))

    out["messages"] = message_vectors()
    return out


def input_lock_request_id(outpoint):
    """The request id of one input of an InstantSend lock: SHA256d(ser("inlock") || outpoint)."""
    return sha256d(ser_string(b"inlock") + outpoint)


def lock_request_id(outpoints):
    """The request id of an InstantSend lock: SHA256d(ser("islock") || ser(inputs))."""
    return sha256d(ser_string(b"islock") + compact_size(len(outpoints)) + b"".join(outpoints))


def message_vectors():
    """What a quorum on BLS24-509 signs and how the signed objects are serialised: the ChainLock, the InstantSend locks
    of version 3, the final commitment of versions 5 and 6, the coinbase payload of version 5, the asset unlock of
    version 3, the EHF signal of version 2 and the recovered signature. The quorum's key is the fourth test key;
    the quorum types are testnet's (117 ChainLocks and EHF, 118 InstantSend, 119 Platform)."""
    def g1(point):
        return encode(point, 64).hex()

    def test_hash(label):
        return hashlib.sha256(b"dash bls24 test " + label).digest()

    quorum_secret = TEST_SECRETS[3]
    quorum_key = encode(public_key(quorum_secret), 256)
    quorum_hash = test_hash(b"quorum hash")
    out = {"quorum_public_key": quorum_key.hex(), "quorum_hash": quorum_hash.hex()}

    # ChainLock
    height, block_hash = 1234567, test_hash(b"block hash")
    request_id = sha256d(ser_string(b"clsig") + height.to_bytes(4, "little", signed=True))
    signed = sign_hash(117, quorum_hash, request_id, block_hash)
    chainlock_signature = encode(sign(quorum_secret, signed), 64)
    message = height.to_bytes(4, "little", signed=True) + block_hash + b"\x01" + compact_size(64) + chainlock_signature
    out["chainlock"] = {"llmq_type": 117, "height": height, "block_hash": block_hash.hex(), "request_id": request_id.hex(),
                        "sign_hash": signed.hex(), "signature": chainlock_signature.hex(), "clsigbls24": message.hex(),
                        "inventory_hash": sha256d(message).hex()}

    # InstantSend lock, version 3: the fields of version 1 with a signature on BLS24-509
    inputs = [(test_hash(b"input 0"), 0), (test_hash(b"input 1"), 1)]
    txid, cycle_hash = test_hash(b"txid"), test_hash(b"cycle hash")
    outpoints = [input_txid + index.to_bytes(4, "little") for input_txid, index in inputs]
    request_id = lock_request_id(outpoints)
    signed = sign_hash(118, quorum_hash, request_id, txid)
    lock_signature = encode(sign(quorum_secret, signed), 64)
    message = b"\x03" + compact_size(len(outpoints)) + b"".join(outpoints) + txid + cycle_hash + lock_signature
    out["instantsend_locks"] = [{
        "llmq_type": 118, "version": 3,
        "inputs": [{"txid": input_txid.hex(), "index": index} for input_txid, index in inputs],
        "txid": txid.hex(), "cycle_hash": cycle_hash.hex(), "request_id": request_id.hex(),
        "input_request_ids": [input_lock_request_id(outpoint).hex() for outpoint in outpoints],
        "sign_hash": signed.hex(), "signature": lock_signature.hex(), "isdlock": message.hex(),
        "inventory_hash": sha256d(message).hex()}]

    # Final commitments: version 5 of a type that does not rotate, version 6 of one that does. The members' operator
    # keys are the four test keys in their order; the members' signature is the sum of the signers' signatures.
    vvec_hash = test_hash(b"verification vector hash")
    out["commitments"] = []
    # (Never the first and the third key together: their secrets are 1 and r - 1, and the keys sum to nothing.)
    for version, llmq_type, valid, signers, quorum_index in ((5, 110, [True, True, True], [True, True, False], None),
                                                            (6, 112, [True, True, True, True], [False, True, True, True], 1)):
        commitment_hash = sha256d(bytes([llmq_type]) + quorum_hash + dyn_bitset(valid) + quorum_key + vvec_hash)
        quorum_signature = encode(sign(quorum_secret, commitment_hash), 64)
        member_secrets = [TEST_SECRETS[i] for i, signs in enumerate(signers) if signs]
        signers_key, members_signature = aggregate_members([public_key(k) for k in member_secrets],
                                                           [sign(k, commitment_hash) for k in member_secrets])
        assert verify(signers_key, commitment_hash, members_signature)
        serialised = (version.to_bytes(2, "little") + bytes([llmq_type]) + quorum_hash
                      + (b"" if quorum_index is None else quorum_index.to_bytes(2, "little", signed=True))
                      + dyn_bitset(signers) + dyn_bitset(valid) + quorum_key + vvec_hash + quorum_signature
                      + encode(members_signature, 64))
        out["commitments"].append({
            "version": version, "llmq_type": llmq_type, "quorum_index": quorum_index, "signers": signers, "valid_members": valid,
            "verification_vector_hash": vvec_hash.hex(), "commitment_hash": commitment_hash.hex(),
            "operator_public_keys": [encode(public_key(k), 256).hex() for k in TEST_SECRETS[:len(valid)]],
            "sum_of_signers_keys": encode(signers_key, 256).hex(), "quorum_signature": quorum_signature.hex(),
            "members_signature": encode(members_signature, 64).hex(), "serialised": serialised.hex()})

    # Coinbase payload, version 5: without a ChainLock, and with the ChainLock above as the best one
    merkle_mn, merkle_quorums, merkle_unlocks = test_hash(b"merkle root mn list"), test_hash(b"merkle root quorums"), test_hash(b"merkle root asset unlocks")
    out["coinbase_payloads"] = []
    for scheme, proof, diff, switch_height in ((0, b"", 0, 0), (1, chainlock_signature, 2, 1234600)):
        payload = ((5).to_bytes(2, "little") + (height + 3).to_bytes(4, "little", signed=True) + merkle_mn + merkle_quorums
                   + compact_size(diff) + bytes(96) + (987654321).to_bytes(8, "little", signed=True) + merkle_unlocks
                   + bytes([scheme]) + compact_size(len(proof)) + proof + switch_height.to_bytes(4, "little"))
        out["coinbase_payloads"].append({
            "height": height + 3, "merkle_root_mn_list": merkle_mn.hex(), "merkle_root_quorums": merkle_quorums.hex(),
            "best_cl_height_diff": diff, "credit_pool_balance": 987654321, "merkle_root_asset_unlocks": merkle_unlocks.hex(),
            "best_cl_scheme": scheme, "best_cl_proof": proof.hex(), "bls24_switch_height": switch_height, "serialised": payload.hex()})

    # A transaction of the special type that carries a payload: version 3, no input, one output
    def special_transaction(tx_type, payload):
        output = (100000000).to_bytes(8, "little") + ser_string(bytes.fromhex("76a914") + bytes(range(20)) + bytes.fromhex("88ac"))
        return ((3 | tx_type << 16).to_bytes(4, "little") + compact_size(0) + compact_size(1) + output + bytes(4)
                + compact_size(len(payload)) + payload)

    # Asset unlock, version 3
    index, fee, requested_height = 77, 3000, height
    without_proof = bytes([3]) + index.to_bytes(8, "little") + fee.to_bytes(4, "little") + requested_height.to_bytes(4, "little") + quorum_hash + b"\x01" + compact_size(0)
    request_id = sha256d(ser_string(b"plwdtx") + index.to_bytes(8, "little"))
    message_hash = sha256d(special_transaction(9, without_proof))
    signed = sign_hash(119, quorum_hash, request_id, message_hash)
    unlock_signature = encode(sign(quorum_secret, signed), 64)
    payload = without_proof[:-1] + compact_size(64) + unlock_signature
    transaction = special_transaction(9, payload)
    out["asset_unlock"] = {
        "llmq_type": 119, "index": index, "fee": fee, "requested_height": requested_height, "request_id": request_id.hex(),
        "payload_without_proof": without_proof.hex(), "message_hash": message_hash.hex(), "sign_hash": signed.hex(),
        "signature": unlock_signature.hex(), "payload": payload.hex(), "transaction": transaction.hex(),
        "txid": sha256d(special_transaction(9, payload[:13])).hex()}

    # EHF signal, version 2
    bit = 9
    request_id = sha256d(ser_string(b"mnhf") + bit.to_bytes(8, "little"))
    unsigned = bytes([2, bit]) + quorum_hash + bytes(64)
    message_hash = sha256d(special_transaction(7, unsigned))
    signed = sign_hash(117, quorum_hash, request_id, message_hash)
    signal_signature = encode(sign(quorum_secret, signed), 64)
    payload = unsigned[:-64] + signal_signature
    out["ehf_signal"] = {
        "llmq_type": 117, "version_bit": bit, "request_id": request_id.hex(), "payload_without_signature": unsigned.hex(),
        "message_hash": message_hash.hex(), "sign_hash": signed.hex(), "signature": signal_signature.hex(), "payload": payload.hex(),
        "transaction": special_transaction(7, payload).hex()}

    # A recovered signature as it is relayed: that of the ChainLock above
    chainlock = out["chainlock"]
    message = bytes([117]) + quorum_hash + bytes.fromhex(chainlock["request_id"]) + block_hash + chainlock_signature
    out["recovered_signature"] = {"llmq_type": 117, "request_id": chainlock["request_id"], "message_hash": block_hash.hex(),
                                  "signature": chainlock_signature.hex(), "qsigrec": message.hex(),
                                  "inventory_hash": sha256d(message).hex()}
    for item in [out[name] for name in ("chainlock", "asset_unlock", "ehf_signal")] + out["instantsend_locks"]:
        assert verify(public_key(quorum_secret), bytes.fromhex(item["sign_hash"]), decode(bytes.fromhex(item["signature"]), 64))
    return out


def further_markdown(vectors):
    out = ["", "**Verification** with the fourth key above and its message: each case is a public key, a message and a",
           "signature, and whether a verifier accepts. Computed by this script's own pairing (the ate pairing over",
           "`F_p[w]/(w^24 - 2*w^12 + 2)`, with the final exponentiation as one power), which shares no code with RELIC."]
    for case in vectors["verification"]:
        out += ["", *block(f"case       = {case['case']}", f"public key = {case['public_key']}", f"message    = {case['message']}",
                           f"signature  = {case['signature']}", f"accepted   = {'yes' if case['valid'] else 'no'}")]
    recovery = vectors["recovery"]
    out += ["", "**Recovery.** The polynomial of the shares above at five ids: the three above, then",
            "`SHA-256(\"dash bls24 test id 2\")` and `SHA-256(\"dash bls24 test id 3\")`. Each member's signature share is the",
            "signature of its secret share over the message. Any three recover the signature of the constant coefficient,",
            "which verifies under that coefficient's public key; two give another point.", ""]
    lines = [f"message = {recovery['message']}"]
    for index, (member_id, share) in enumerate(zip(recovery["ids"], recovery["signature_shares"])):
        lines += [f"id {index}    = {member_id}", f"share {index} = {share}"]
    lines += [f"recovered from {', '.join(map(str, members))} = {recovery['recovered']}" for members in recovery["members"]]
    lines += [f"public key = {recovery['public_key']}",
              f"from {', '.join(map(str, recovery['too_few']['members']))} alone = {recovery['too_few']['result']}"]
    out += block(*lines)
    out += ["", "**What is no recovery.** A share at the id zero, where the polynomial is the secret itself, and two shares at",
            "one id: an implementation refuses both and returns no signature."]
    for case in recovery["refused"]:
        lines = [f"case = {case['case']}", f"refused: {case['reason']}"]
        for index, (member_id, share) in enumerate(zip(case["ids"], case["signature_shares"])):
            lines += [f"id {index}    = {member_id}", f"share {index} = {share}"]
        out += ["", *block(*lines)]
    aggregate = vectors["aggregate"]
    out += ["", "**Members' aggregate** of the four keys in the order fourth, first, third, second, each signing",
            "`SHA-256(\"dash bls24 test message aggregate\")`: the signatures in that order, the sum of the keys and the sum of",
            "the signatures, which verifies under the sum of the keys.", ""]
    lines = [f"message = {aggregate['message']}"]
    lines += [f"signature {index} = {sig}" for index, sig in enumerate(aggregate["signatures"])]
    lines += [f"aggregate key = {aggregate['aggregate_key']}", f"aggregate signature = {aggregate['aggregate_signature']}"]
    out += block(*lines)
    weighted = vectors["aggregate_weighted"]
    out += ["", "**Refused: the aggregate with factors.** The same four signatures aggregated as the quorums on BLS12-381",
            "aggregate theirs, each key and its signature times a factor derived from all the keys. It verifies under its own",
            "sum of the keys. It does not verify under the sum of the keys above, and the members' aggregate above does not",
            "verify under its key: a verifier of this curve refuses it as a members' signature.", ""]
    out += block(f"aggregate key with factors = {weighted['aggregate_key']}",
                 f"aggregate signature with factors = {weighted['aggregate_signature']}")
    repeated = vectors["aggregate_repeated"]
    out += ["", "**A key given twice.** The first, the second and the first again of the keys of that aggregate, with their",
            "signatures: the key and its signature count twice, and the sum of the signatures verifies under the sum of the",
            "keys. Nothing in this document builds such an aggregate: the signers of a commitment are distinct members, and",
            "no two masternodes have one operator key.", ""]
    lines = [f"message = {repeated['message']}"]
    lines += [f"public key {index} = {key}" for index, key in enumerate(repeated["public_keys"])]
    lines += [f"signature {index} = {sig}" for index, sig in enumerate(repeated["signatures"])]
    lines += [f"aggregate key = {repeated['aggregate_key']}", f"aggregate signature = {repeated['aggregate_signature']}"]
    out += block(*lines)
    out += ["", "**Encodings a decoder rejects**, each with the reason, for G1 (64 bytes) and for G2 (256 bytes):"]
    for case in vectors["rejected"]:
        out += ["", *block(f"{case['group']}: {case['case']}", f"rejected: {case['reason']}", case["encoding"])]
    out += ["", "**Encodings that decode**, for comparison:"]
    for case in vectors["accepted"]:
        out += ["", *block(f"{case['group']}: {case['case']}", case["encoding"])]

    out += ["", "**Proofs of possession, and what is none.** The key is the fourth above; its m_pop is that of a",
            "registration as above. A verifier accepts the first and none of the others."]
    for case in vectors["possession"]:
        out += ["", *block(f"case       = {case['case']}", f"public key = {case['public_key']}", f"m_pop      = {case['m_pop']}",
                           f"proof      = {case['proof']}", f"accepted   = {'yes' if case['valid'] else 'no'}")]
    cancelling = vectors["aggregate_cancelling"]
    out += ["", "**Keys that sum to nothing.** The fourth secret and its negative `r - secret`: each has a valid proof of",
            "possession for its own m_pop, and each signs the message of the members' aggregate. The sum of the two keys is",
            "the point at infinity and so is the sum of the two signatures. **A verifier refuses a members' signature under",
            "keys that sum to the point at infinity**, though the pairing equation holds for it (`e(0, g2) = e(H, 0)`): an",
            "implementation that leaves the check out accepts a commitment that nobody signed. Beside a third key the two",
            "cancel, and what verifies is the third key's own signature: whoever holds both secrets gains two seats that",
            "count as signers, which they could have signed for.", ""]
    lines = [f"message = {cancelling['message']}"] + [f"m_pop {index} = {m}" for index, m in enumerate(cancelling["m_pops"])]
    for index in range(2):
        lines += [f"secret {index}     = {cancelling['secrets'][index]}", f"public key {index} = {cancelling['public_keys'][index]}",
                  f"proof {index}      = {cancelling['proofs'][index]}", f"signature {index}  = {cancelling['signatures'][index]}"]
    lines += [f"sum of keys = {cancelling['aggregate_key']}", f"sum of signatures = {cancelling['aggregate_signature']}", "accepted = no",
              f"third key = {cancelling['with_a_third']['public_key']}", f"third signature = {cancelling['with_a_third']['signature']}",
              f"sum of the three keys = {cancelling['with_a_third']['aggregate_key']}",
              f"sum of the three signatures = {cancelling['with_a_third']['aggregate_signature']}", "accepted = yes"]
    out += block(*lines)

    out += ["", "**`hash_to_curve`, step by step**, for three of the messages above under each DST: the 2 * 88 bytes of",
            "`expand_message_xmd`, the two field elements, the two points of the Shallue-van de Woestijne map, their sum, and",
            "that sum times `1 - x`, which is the point above. Coordinates are 64 bytes each."]
    for case in vectors["hash_to_curve"]:
        out += ["", *block(f"DST   = {case['dst']}", f"msg   = {case['message'] or '(empty)'}", f"uniform_bytes = {case['uniform_bytes']}",
                           f"u0    = {case['u0']}", f"u1    = {case['u1']}", f"Q0.x  = {case['q0']['x']}", f"Q0.y  = {case['q0']['y']}",
                           f"Q1.x  = {case['q1']['x']}", f"Q1.y  = {case['q1']['y']}", f"sum.x = {case['sum']['x']}",
                           f"sum.y = {case['sum']['y']}", f"point = {case['point']}")]

    out += ["", "**Secret keys**: 52 bytes, a number above zero and below the group order.", ""]
    lines = []
    for case in vectors["secret_keys"]:
        lines += [f"{case['case']}: {'a secret key' if case['valid'] else 'refused'}", f"  {case['encoding']}"]
    out += block(*lines)

    out += ["", "**The sign of y in G2 where the highest coordinates of y are zero.** The sign bit says whether y is the larger of",
            "y and -y, decided by the highest coordinate of y that is not zero. No point of the group has a y with a zero",
            "coordinate that anyone could find, so these are points of the twist outside the group: **a decoder of keys refuses",
            "every one of them.** They are for a decoder's inner step, which takes the x and the sign bit and finds y. Each is",
            "given with the coordinates of its y and with the encoding of its sum with the generator of G2, which differs if",
            "the other y was taken."]
    for case in vectors["sign_of_y"]:
        out += ["", *block(*[f"y.c{i} = {c}" for i, c in enumerate(case["y"])], f"sign bit = {int(case['sign_bit'])}",
                           f"encoded = {case['encoding']}", f"encoded sum with the generator = {case['sum_with_generator']}")]

    out += ["", "**An encrypted share of a DKG contribution.** The share of a member is encrypted to its operator key with a",
            "key that the sender makes for the contribution (the ephemeral key): AES-256 in CBC mode, without padding of the",
            "cipher's own, under the share encryption key above. What is encrypted is the share's 52 bytes followed by twelve",
            "zero bytes; a reader refuses any other padding. The initialisation vector is the first 16 bytes of `iv_i`, with",
            "`iv_0` the 32-byte seed that the contribution carries and `iv_(i+1) = SHA256d(iv_i)`, for the member at position",
            "`i` of the quorum. The share is the one above at the third id."]
    for case in vectors["share_encryption"]:
        out += ["", *block(f"ephemeral secret     = {case['ephemeral_secret']}", f"ephemeral public key = {case['ephemeral_public_key']}",
                           f"member's secret      = {case['recipient_secret']}", f"member's public key  = {case['recipient_public_key']}",
                           f"AES key    = {case['key']}", f"seed       = {case['iv_seed']}", f"position   = {case['index']}",
                           f"iv         = {case['iv']}", f"share      = {case['share']}", f"plaintext  = {case['plaintext']}",
                           f"ciphertext = {case['ciphertext']}")]
    return "\n".join(out) + "\n" + message_markdown(vectors["messages"])


def message_markdown(messages):
    out = ["", "**What a quorum signs, and the objects as they are serialised.** Every hash is given as its 32 bytes in the order",
           "they are serialised and hashed, which is the reverse of the hex string that RPC shows. A quorum signs",
           "`SHA256d(type, quorum hash, request id, message hash)`: one byte, then three hashes. Counts and lengths are one byte",
           "here (a \"compact size\" below 253). The quorum's key is the fourth key above; the quorum hash is",
           "`SHA-256(\"dash bls24 test quorum hash\")`, and the other hashes are made the same way from the words in their names.",
           "The types are testnet's: 117 for ChainLocks and EHF signals, 118 for InstantSend, 119 for Platform.", "",
           *block(f"quorum public key = {messages['quorum_public_key']}", f"quorum hash = {messages['quorum_hash']}")]
    chainlock = messages["chainlock"]
    out += ["", "**ChainLock.** The request id is `SHA256d(5, \"clsig\", height)`, the height as four bytes little-endian; the",
            "message hash is the block hash. The `clsigbls24` message is the height, the block hash, the scheme id 1 and the",
            "signature as a byte string; its inventory hash is the SHA256d of those bytes.", "",
            *block(f"type = {chainlock['llmq_type']}", f"height = {chainlock['height']}", f"block hash = {chainlock['block_hash']}",
                   f"request id = {chainlock['request_id']}", f"sign hash = {chainlock['sign_hash']}", f"signature = {chainlock['signature']}",
                   f"clsigbls24 = {chainlock['clsigbls24']}", f"inventory hash = {chainlock['inventory_hash']}")]
    out += ["", "**InstantSend lock, version 3.** An input is the 32 bytes of a transaction id and the index of the output as four",
            "bytes little-endian. The request id of the lock is `SHA256d(6, \"islock\", count, inputs)`, that of one input",
            "`SHA256d(6, \"inlock\", input)`; the message hash is the transaction id. The `isdlock` message is the version 3, the",
            "count, the inputs, the transaction id, the cycle hash and the 64 bytes of the signature."]
    for lock in messages["instantsend_locks"]:
        lines = [f"type = {lock['llmq_type']}"]
        for index, lock_input in enumerate(lock["inputs"]):
            lines += [f"input {index} = {lock_input['txid']} : {lock_input['index']}", f"input {index} request id = {lock['input_request_ids'][index]}"]
        lines += [f"txid = {lock['txid']}", f"cycle hash = {lock['cycle_hash']}", f"request id = {lock['request_id']}",
                  f"sign hash = {lock['sign_hash']}", f"signature = {lock['signature']}", f"isdlock = {lock['isdlock']}",
                  f"inventory hash = {lock['inventory_hash']}"]
        out += ["", *block(*lines)]
    out += ["", "**Final commitment.** The commitment hash, which the quorum and the members sign, is",
            "`SHA256d(type, quorum hash, valid members, quorum public key, verification vector hash)`. A set of members is the",
            "number of members and then one bit for each, the first in the lowest bit of the first byte. Version 5 is of a type",
            "that does not rotate; version 6 has the quorum's index, two bytes little-endian, after the quorum hash. The operator",
            "keys of the members are the four keys above in their order; the members' signature is the sum of the signers'",
            "signatures, which verifies under the sum of the signers' keys."]
    for commitment in messages["commitments"]:
        lines = [f"version = {commitment['version']}", f"type = {commitment['llmq_type']}"]
        if commitment["quorum_index"] is not None:
            lines.append(f"quorum index = {commitment['quorum_index']}")
        lines += [f"signers = {''.join(str(int(b)) for b in commitment['signers'])}",
                  f"valid members = {''.join(str(int(b)) for b in commitment['valid_members'])}",
                  f"verification vector hash = {commitment['verification_vector_hash']}",
                  f"commitment hash = {commitment['commitment_hash']}", f"sum of the signers' keys = {commitment['sum_of_signers_keys']}",
                  f"quorum signature = {commitment['quorum_signature']}", f"members' signature = {commitment['members_signature']}",
                  f"serialised = {commitment['serialised']}"]
        out += ["", *block(*lines)]
    out += ["", "**Coinbase payload, version 5**: the version, the height, two Merkle roots, the distance to the best ChainLock,",
            "the 96 bytes of a signature of BLS12-381 (zeros when the best ChainLock is not of that curve, and when there is",
            "none), the credit pool balance, the Merkle root of the asset unlocks, and then the scheme of the best ChainLock, its",
            "proof as a byte string and the switch height. The first has no ChainLock; the second has the ChainLock above."]
    for payload in messages["coinbase_payloads"]:
        out += ["", *block(f"height = {payload['height']}", f"distance to the best ChainLock = {payload['best_cl_height_diff']}",
                           f"credit pool balance = {payload['credit_pool_balance']}", f"scheme = {payload['best_cl_scheme']}",
                           f"proof = {payload['best_cl_proof'] or '(empty)'}", f"switch height = {payload['bls24_switch_height']}",
                           f"serialised = {payload['serialised']}")]
    unlock = messages["asset_unlock"]
    out += ["", "**Asset unlock, version 3.** The payload is the version, the index (8 bytes), the fee (4), the requested height",
            "(4), the quorum hash, the scheme id 1 and the signature as a byte string. The request id is",
            "`SHA256d(6, \"plwdtx\", index)`. The message hash is the SHA256d of the whole transaction with the proof empty (the",
            "payload ends in the scheme id and a zero). The transaction id is the SHA256d of the transaction with the payload",
            "cut to its first 13 bytes. The transaction here is of version 3 and type 9, without inputs, with one output.", "",
            *block(f"type = {unlock['llmq_type']}", f"index = {unlock['index']}", f"fee = {unlock['fee']}",
                   f"requested height = {unlock['requested_height']}", f"request id = {unlock['request_id']}",
                   f"payload without the proof = {unlock['payload_without_proof']}", f"message hash = {unlock['message_hash']}",
                   f"sign hash = {unlock['sign_hash']}", f"signature = {unlock['signature']}", f"payload = {unlock['payload']}",
                   f"transaction = {unlock['transaction']}", f"txid = {unlock['txid']}")]
    signal = messages["ehf_signal"]
    out += ["", "**EHF signal, version 2.** The payload is the version, the bit, the quorum hash and the 64 bytes of the signature.",
            "The request id is `SHA256d(4, \"mnhf\", bit)`, the bit as eight bytes little-endian. The message hash is the id of",
            "the transaction with the 64 bytes of the signature zero.", "",
            *block(f"type = {signal['llmq_type']}", f"bit = {signal['version_bit']}", f"request id = {signal['request_id']}",
                   f"payload with the signature zero = {signal['payload_without_signature']}", f"message hash = {signal['message_hash']}",
                   f"sign hash = {signal['sign_hash']}", f"signature = {signal['signature']}", f"payload = {signal['payload']}",
                   f"transaction = {signal['transaction']}")]
    recovered = messages["recovered_signature"]
    out += ["", "**Recovered signature** as members relay it (`qsigrec`): the type, the quorum hash, the request id, the message",
            "hash and the signature. This is the one of the ChainLock above; what it signs is that ChainLock's sign hash.", "",
            *block(f"type = {recovered['llmq_type']}", f"request id = {recovered['request_id']}", f"message hash = {recovered['message_hash']}",
                   f"signature = {recovered['signature']}", f"qsigrec = {recovered['qsigrec']}", f"inventory hash = {recovered['inventory_hash']}")]
    return "\n".join(out) + "\n"


# The vector suite: one directory of JSON files that every implementation reads. This script writes it from the
# definitions above; the library has to write the same bytes from the inputs alone before a case counts
# (vectors/reproduce.cpp). A file is {"file", "description", "groups"}; a group is {"name", "operation",
# "description", "cases"}; a case is {"id", "description", "input", "output"} or, for what is to be refused,
# {"id", "description", "input", "valid": false, "reason"}. Bytes are lowercase hex as on the wire; a number that is
# no wire object is big-endian hex of the stated width. "reference_only" holds values of this script that an
# implementation has no call for (the steps inside the message mapping, the number an id is).
SUITE_NAME = "bls24-509"
SUITE_FORMAT = 2
REASONS = ("wrong_size", "not_compressed", "infinity_with_sign", "infinity_not_zero", "coordinate_not_below_p", "not_on_curve",
           "not_in_subgroup", "is_infinity", "secret_zero", "secret_not_below_r", "id_zero", "id_repeated", "message_repeated",
           "not_verified", "seed_too_short")


def refusal(data, size):
    """Why a decoder refuses an encoding of 64 (G1) or 256 (G2) bytes: the first reason that applies, None if it
    decodes. A point with y = 0 has order two and is refused as outside the group, whatever its sign bit."""
    if len(data) != size:
        return "wrong_size"
    flags = data[0] & 0xe0
    if not flags & 0x80:
        return "not_compressed"
    body = bytes([data[0] & 0x1f]) + data[1:]
    if flags & 0x40:
        if flags & 0x20:
            return "infinity_with_sign"
        return "infinity_not_zero" if any(body) else None
    coordinates = [int.from_bytes(body[i:i + 64], "big") for i in range(0, size, 64)][::-1]
    if any(c >= P for c in coordinates):
        return "coordinate_not_below_p"
    curve, x = (E1, coordinates[0]) if size == 64 else (E2, ((coordinates[0], coordinates[1]), (coordinates[2], coordinates[3])))
    f = curve.f
    y = field_sqrt(f, f.add(f.mul(f.mul(x, x), x), curve.b))
    if y is None:
        return "not_on_curve"
    if curve.mul((x, y), R) is not None:
        return "not_in_subgroup"
    return None


def secret_refusal(data):
    if len(data) != 52:
        return "wrong_size"
    number = int.from_bytes(data, "big")
    if number == 0:
        return "secret_zero"
    return None if number < R else "secret_not_below_r"


class Suite:
    """The files of the suite, in the order they are written"""

    def __init__(self):
        self.files = {}
        self._public_keys = {}
        self._hashes = {}

    def file(self, name, description):
        self.files[name] = {"file": name, "description": description, "groups": []}
        return name

    def group(self, file, name, operation, description):
        group = {"name": name, "operation": operation, "description": description, "cases": []}
        self.files[file]["groups"].append(group)

        def add(description, inputs, output=None, reason=None, reference_only=None):
            assert (output is None) != (reason is None) and (reason is None or reason in REASONS), description
            case = {"id": f"{file}/{name}/{len(group['cases']):02d}", "description": description, "input": inputs}
            if reason is None:
                case["output"] = output
            else:
                case["valid"] = False
                case["reason"] = reason
            if reference_only is not None:
                case["reference_only"] = reference_only
            group["cases"].append(case)
        return add

    # The same key and the same mapped message are asked for many times
    def public_key(self, secret):
        if secret not in self._public_keys:
            self._public_keys[secret] = public_key(secret)
        return self._public_keys[secret]

    def hashed(self, message, dst=SIG_DST):
        if (message, dst) not in self._hashes:
            self._hashes[(message, dst)] = hash_to_g1(message, dst)
        return self._hashes[(message, dst)]

    def sign(self, secret, message, dst=SIG_DST):
        return E1.mul(self.hashed(message, dst), secret)

    def prove(self, secret, m_pop):
        assert len(m_pop) == 32
        return E1.mul(self.hashed(m_pop, POP_DST), secret)


def vector_suite():
    suite = Suite()

    def g1(point):
        return encode(point, 64).hex()

    def g2(point):
        return encode(point, 256).hex()

    def fp(a):
        return f"{a:0128x}"

    def scalar(a):
        return a.to_bytes(52, "big").hex()

    def fp4(a):
        return [fp(c) for c in flatten(a)]

    def test_message(label):
        return hashlib.sha256(b"dash bls24 test message " + label).digest()

    def verify_case(add, description, public, message, signature):
        """A case of verification by the encodings, with what a verifier answers"""
        inputs = {"public_key": public.hex(), "message": message.hex(), "signature": signature.hex()}
        reason = refusal(public, 256) or refusal(signature, 64)
        if reason is None and (decode(public, 256) is None or decode(signature, 64) is None):
            reason = "is_infinity"
        if reason is None and not verify(decode(public, 256), message, decode(signature, 64)):
            reason = "not_verified"
        if reason is None:
            add(description, inputs, output={"verified": True})
        else:
            add(description, inputs, reason=reason)
        return reason is None

    secrets = list(TEST_SECRETS)
    messages = [test_message(b"%d" % i) for i in range(len(secrets))]
    infinity_g1, infinity_g2 = encode(None, 64), encode(None, 256)

    # ---- curve.json ----
    name = suite.file("curve", "The curve by its seed and what follows from it, and the two generators by value. No standard "
                               "fixes generators for this curve: an implementation takes them from here.")
    add = suite.group(name, "constants", "constant",
                      "A constant by its name. Numbers are big-endian hex: of 64 bytes for an element of F_p, of 52 for a number "
                      "modulo r. F_p2 = F_p[u]/(u^2 + 1), F_p4 = F_p2[v]/(v^2 - (1 + u)); an element (c0 + c1*u) + (c2 + c3*u)*v "
                      "of F_p4 is the list [c0, c1, c2, c3]. E: y^2 = x^3 + 1 over F_p, and the twist E': y^2 = x^3 + b' over F_p4.")
    add("the seed x of the curve, which is negative: its absolute value", {"name": "x"}, output={"negative": X < 0, "magnitude": f"{abs(X):016x}"})
    add("the field modulus p = (x - 1)^2 * r / 3 + x", {"name": "p"}, output={"value": fp(P)})
    add("the group order r = x^8 - x^4 + 1", {"name": "r"}, output={"value": scalar(R)})
    add("the cofactor of G1 in E(F_p), (x - 1)^2 / 3", {"name": "h"}, output={"value": f"{G1_COFACTOR:026x}"})
    h2, outside = twist_cofactor()
    assert h2.bit_length() == 1626
    add("the cofactor of G2 in E'(F_p4), #E'(F_p4) / r: 1,626 bits, 204 bytes. The point is one of E' outside G2: times "
        "h2 * r it is the point at infinity, times r it is not", {"name": "h2", "point": g2(outside)}, output={"value": f"{h2:0408x}"})
    add("the factor 1 - x that the message mapping clears the cofactor with", {"name": "h_eff"}, output={"value": f"{H_EFF:016x}"})
    add("b' of the twist", {"name": "twist_b"}, output={"value": fp4(TWIST_B)})
    add("the generator of G1: its coordinates and its encoding. It is h times the point of E with the abscissa given and "
        "the larger ordinate (the one whose encoding has the sign bit: of y and p - y the one above (p - 1) / 2): the "
        "least positive integer abscissa of a point that h does not take to the point at infinity",
        {"name": "g1_generator", "abscissa": G1_GENERATOR_ABSCISSA},
        output={"x": fp(G1_GENERATOR[0]), "y": fp(G1_GENERATOR[1]), "encoded": g1(G1_GENERATOR)})
    add("the generator of G2, a point of the twist: its coordinates and its encoding. It is h2 times the point of E' with "
        "the abscissa given, an integer n as (n, 0, 0, 0), and the larger ordinate (the one whose encoding has the sign "
        "bit: of y and -y the one whose highest non-zero coefficient, from c3 down, is above (p - 1) / 2): the least "
        "positive integer abscissa of a point that h2 does not take to the point at infinity",
        {"name": "g2_generator", "abscissa": G2_GENERATOR_ABSCISSA},
        output={"x": fp4(G2_GENERATOR[0]), "y": fp4(G2_GENERATOR[1]), "encoded": g2(G2_GENERATOR)})
    add = suite.group(name, "g1_order", "g1_weighted_sum", "The generator of G1 times r and times r - 1")
    assert E1.mul(G1_GENERATOR, R) is None
    add("r times the generator is the point at infinity", {"points": [g1(G1_GENERATOR)], "factors": [scalar(R)]}, output={"point": infinity_g1.hex()})
    add("r - 1 times the generator is its negative", {"points": [g1(G1_GENERATOR)], "factors": [scalar(R - 1)]},
        output={"point": g1(E1.mul(G1_GENERATOR, R - 1))})
    add = suite.group(name, "g2_order", "g2_weighted_sum", "The generator of G2 times r and times r - 1")
    assert E2.mul(G2_GENERATOR, R) is None
    add("r times the generator is the point at infinity", {"points": [g2(G2_GENERATOR)], "factors": [scalar(R)]}, output={"point": infinity_g2.hex()})
    add("r - 1 times the generator is its negative", {"points": [g2(G2_GENERATOR)], "factors": [scalar(R - 1)]},
        output={"point": g2(suite.public_key(R - 1))})

    # ---- encoding.json ----
    name = suite.file("encoding", "Encodings of points and of secret keys: what decodes, and everything a decoder has to refuse "
                                  "with the reason. A point is its abscissa, big-endian, with three flags in the highest bits "
                                  "of the first byte: 0x80 always, 0x40 for the point at infinity, 0x20 for the larger ordinate.")
    signature, public = suite.sign(secrets[3], messages[3]), suite.public_key(secrets[3])
    g1_valid, g2_valid = encode(signature, 64), encode(public, 256)
    p_bytes = P.to_bytes(64, "big")

    def flagged(encoding, flags):
        return bytes([(encoding[0] & 0x1f) | flags]) + encoding[1:]

    def first_x(curve, size, wanted):
        f = curve.f
        for k in range(1, 1000):
            x = k if size == 64 else ((k, 0), (0, 0))
            y = field_sqrt(f, f.add(f.mul(f.mul(x, x), x), curve.b))
            if y is None and wanted == "no point":
                return bytes([0x80]) + bytes(size - 2) + bytes([k])
            if y is not None and wanted == "outside" and curve.mul((x, y), R) is not None:
                return encode((x, y), size)
        raise AssertionError

    def decode_case(add, size, description, encoding):
        reason = refusal(encoding, size)
        if reason is None:
            add(description, {"encoding": encoding.hex()}, output={"infinity": decode(encoding, size) is None})
        else:
            try:
                decode(encoding, size)
                raise AssertionError(description)
            except ValueError:
                pass
            add(description, {"encoding": encoding.hex()}, reason=reason)
        return reason

    for group, size, valid, generator in (("g1", 64, g1_valid, G1_GENERATOR), ("g2", 256, g2_valid, G2_GENERATOR)):
        curve = E1 if size == 64 else E2
        point = decode(valid, size)
        other_root = encode((point[0], curve.f.neg(point[1])), size)
        add = suite.group(name, f"{group}_decode", f"{group}_check",
                          "Whether the bytes are the encoding of a point of the group, the point at infinity included")
        assert decode_case(add, size, "the generator", encode(generator, size)) is None
        assert decode_case(add, size, "a point of the group", valid) is None
        assert decode_case(add, size, "the same abscissa with the other ordinate", other_root) is None
        assert decode_case(add, size, "the point at infinity", encode(None, size)) is None
        assert decode_case(add, size, "all bytes zero", bytes(size)) == "not_compressed"
        assert decode_case(add, size, "one byte short", valid[:-1]) == "wrong_size"
        assert decode_case(add, size, "one byte long", valid + b"\x00") == "wrong_size"
        assert decode_case(add, size, "the point at infinity with a bit of the abscissa", bytes([0xc0]) + bytes(size - 2) + bytes([1])) == "infinity_not_zero"
        for position in range(size // 64):
            def with_coordinate(coordinate, position=position):
                return flagged(valid[:64 * position] + coordinate + valid[64 * (position + 1):], valid[0] & 0xe0)
            label = "the abscissa" if size == 64 else f"the coordinate c{3 - position}"
            assert decode_case(add, size, f"{label} is p", with_coordinate(p_bytes)) == "coordinate_not_below_p"
            assert decode_case(add, size, f"{label} is p + 1", with_coordinate((P + 1).to_bytes(64, "big"))) == "coordinate_not_below_p"
            assert decode_case(add, size, f"{label} is 2^509 - 1", with_coordinate(((1 << 509) - 1).to_bytes(64, "big"))) == "coordinate_not_below_p"
            if position:
                # Only the first coordinate has flags: these bits are bits of the number
                assert decode_case(add, size, f"{label} has its highest bit set", with_coordinate(bytes([valid[64 * position] | 0x80]) + valid[64 * position + 1:64 * (position + 1)])) == "coordinate_not_below_p"
        assert decode_case(add, size, "no point of the curve has this abscissa", first_x(curve, size, "no point")) == "not_on_curve"
        assert decode_case(add, size, "a point of the curve outside the group", first_x(curve, size, "outside")) == "not_in_subgroup"
        if size == 64:
            order_two = (P - 1).to_bytes(64, "big")
        else:
            root = fp4_cube_root(FP4.neg(TWIST_B))
            # E': y^2 = x^3 + b' has a point of order two only if -b' is a cube in F_p4, which it is not
            assert root is None
            order_two = None
        if order_two is not None:
            assert decode_case(add, size, "a point with the ordinate zero, which has order two", flagged(order_two, 0x80)) == "not_in_subgroup"
            assert decode_case(add, size, "the same with the sign bit", flagged(order_two, 0xa0)) == "not_in_subgroup"
        if size == 256:
            # The generator in the order of the encoding before the freeze (c0 first): other bytes, refused
            old = b"".join(c.to_bytes(64, "big") for c in flatten(G2_GENERATOR[0]))
            old = bytes([old[0] | 0x80 | (0x20 if sign_of(G2_GENERATOR[1]) else 0)]) + old[1:]
            assert decode_case(add, size, "the generator in the coordinate order before the freeze, lowest first", old) is not None

        add = suite.group(name, f"{group}_flags", f"{group}_check",
                          "Every combination of the three flag bits, on the abscissa of a point of the group and on an abscissa of zero")
        for body_label, body in (("the abscissa of a point of the group", valid), ("an abscissa of zero", bytes(size))):
            for flags in range(8):
                decode_case(add, size, f"flags {flags:03b} ({flags << 5:#04x}) on {body_label}", flagged(body, flags << 5))

    add = suite.group(name, "g2_sign_of_ordinate", "g2_sign_of_ordinate",
                      "Which ordinate the sign bit selects when the highest coordinates of the ordinate are zero: the highest "
                      "coordinate that is not zero decides, and it is the larger one when it is above (p - 1) / 2. The points are "
                      "on the twist and outside the group, so that no decoder of keys accepts them; each is given with its sum "
                      "with the generator of G2, which shows the ordinate that was taken.")
    for shape in ((1, 0, 0, 0), (1, 1, 0, 0), (1, 1, 1, 0)):
        found = 0
        for k in range(2, 400):
            if found == 2:
                break
            coordinates = [(k + 17 * i) * used for i, used in enumerate(shape)]
            y = ((coordinates[0], coordinates[1]), (coordinates[2], coordinates[3]))
            x = fp4_cube_root(FP4.sub(FP4.mul(y, y), TWIST_B))
            if x is None:
                continue
            if found == 1:
                y = FP4.neg(y)
            point = (x, y)
            assert E2.on_curve(point) and E2.mul(point, R) is not None
            encoding = encode(point, 256)
            assert bool(encoding[0] & 0x20) == (found == 1) and refusal(encoding, 256) == "not_in_subgroup"
            add(f"an ordinate with {sum(shape)} of its four coordinates not zero, the {'larger' if found else 'smaller'} one",
                {"encoding": encoding.hex()}, output={"sum_with_generator": g2(E2.add(point, G2_GENERATOR))},
                reference_only={"y": fp4(y)})
            found += 1
        assert found == 2

    add = suite.group(name, "secret_key", "secret_key_check", "A secret key is 52 bytes: a number above zero and below the group order")
    for description, data in (("one", (1).to_bytes(52, "big")), ("two", (2).to_bytes(52, "big")), ("the group order less one", (R - 1).to_bytes(52, "big")),
                              ("a hashed value", secrets[3].to_bytes(52, "big")), ("zero", bytes(52)), ("the group order", R.to_bytes(52, "big")),
                              ("the group order and one", (R + 1).to_bytes(52, "big")),
                              ("2^409, the first number of more bits than the order", (1 << 409).to_bytes(52, "big")),
                              ("all bits set", bytes([0xff] * 52)), ("51 bytes", (1).to_bytes(51, "big")), ("53 bytes", (1).to_bytes(53, "big"))):
        reason = secret_refusal(data)
        if reason is None:
            add(description, {"secret": data.hex()}, output={})
        else:
            add(description, {"secret": data.hex()}, reason=reason)

    # ---- hash_to_curve.json ----
    name = suite.file("hash_to_curve", "A message as a point of G1: hash_to_curve of RFC 9380 with expand_message_xmd over SHA-384, "
                                       "two field elements of L = 88 bytes each, the Shallue-van de Woestijne map with Z = 2 and "
                                       "the cofactor cleared by 1 - x. RFC 9380 has no suite for this curve.")
    assert L == 88 and Z == 2
    for group, dst in (("signatures", SIG_DST), ("proofs_of_possession", POP_DST)):
        add = suite.group(name, group, "hash_to_g1", f"Under the tag {dst.decode()}. The output is expand_message_xmd's bytes, the two "
                          "field elements, and the point by its coordinates and its encoding; reference_only has the two mapped "
                          "points q0 and q1 and their sum, before the cofactor is cleared.")
        for description, msg in (("the empty message", b""), ("abc", b"abc"), ("the bytes 0 to 31", bytes(range(32))),
                                 ("32 bytes of 0xff", b"\xff" * 32), ("200 bytes of a", b"a" * 200)):
            uniform = expand_message_xmd(msg, dst, 2 * L)
            u0, u1 = (int.from_bytes(part, "big") % P for part in (uniform[:L], uniform[L:]))
            q0, q1 = map_to_curve_svdw(u0), map_to_curve_svdw(u1)
            both = E1.add(q0, q1)
            point = E1.mul(both, H_EFF)
            assert point == suite.hashed(msg, dst)
            add(description, {"dst": dst.hex(), "message": msg.hex()},
                output={"uniform_bytes": uniform.hex(), "u0": fp(u0), "u1": fp(u1), "x": fp(point[0]), "y": fp(point[1]), "point": g1(point)},
                reference_only={"q0": {"x": fp(q0[0]), "y": fp(q0[1])}, "q1": {"x": fp(q1[0]), "y": fp(q1[1])},
                                "sum": {"x": fp(both[0]), "y": fp(both[1])}})

    # ---- keys.json ----
    name = suite.file("keys", "Secret keys from seeds, secret keys to public keys, and sums of secret keys. A secret key is made "
                              "from a seed of at least 32 bytes by KeyGen (keygen), or drawn as 52 random bytes again until they are a "
                              "number in [1, r - 1].")
    add = suite.group(name, "keygen", "secret_key_from_seed",
                      "KeyGen of the IETF BLS signature draft, section 2.3, with SHA-512 for SHA-256 and this curve's r: salt = "
                      "SHA-512('BLS-SIG-KEYGEN-SALT-'), PRK = HKDF-Extract(salt, seed || 00), OKM = HKDF-Expand(PRK, 00 4d, 77), "
                      "both HKDF steps over SHA-512, SK = OKM mod r, with the salt hashed again and all of it repeated while SK "
                      "is zero (no known seed does). The hash gives the ceil(log2(r)) = 409 bits the draft asks of it. "
                      "key_info is empty. reference_only has the salt, PRK and OKM of the round that gave SK.")
    for description, seed in (("the bytes 0 to 31", bytes(range(32))), ("32 bytes of ff", b"\xff" * 32),
                              ("the bytes 0 to 47", bytes(range(48))), ("64 bytes of SHA-512('dash bls24 test seed')",
                                                                         hashlib.sha512(b"dash bls24 test seed").digest())):
        secret_k, salt, prk, okm = keygen(seed)
        add(description, {"seed": seed.hex()}, output={"secret": scalar(secret_k), "public_key": g2(suite.public_key(secret_k))},
            reference_only={"salt": salt.hex(), "prk": prk.hex(), "okm": okm.hex()})
    add("31 bytes, which are too few", {"seed": bytes(range(31)).hex()}, reason="seed_too_short")
    add = suite.group(name, "public_key", "secret_key_public_key", "The public key of a secret key: the generator of G2 times it")
    for description, secret in (("one: the generator", secrets[0]), ("two", secrets[1]), ("the group order less one: the generator's negative", secrets[2]),
                                ("SHA-512(\"dash bls24 test secret\") mod r", secrets[3])):
        add(description, {"secret": scalar(secret)}, output={"public_key": g2(suite.public_key(secret))})
    add("zero is no secret key", {"secret": scalar(0)}, reason="secret_zero")
    add("the group order is no secret key", {"secret": scalar(R)}, reason="secret_not_below_r")
    add = suite.group(name, "sum", "secret_key_add", "a + b modulo the group order. The inputs need not be below the group order.")
    all_ones = (1 << 416) - 1
    for description, a, b in (("two secret keys", secrets[1], secrets[3]), ("(r - 1) + 2", R - 1, 2), ("a key and its negative", secrets[3], R - secrets[3]),
                              ("(2^416 - 1) + 0", all_ones, 0), ("(2^416 - 1) + (2^416 - 1)", all_ones, all_ones)):
        add(description, {"a": scalar(a), "b": scalar(b)}, output={"sum": scalar((a + b) % R)})

    # ---- signatures.json ----
    name = suite.file("signatures", "Signatures and proofs of possession. The message of a signature is 32 bytes, a hash in the order "
                                    "its bytes are serialised. A signature is the message's point times the secret key; it verifies when "
                                    "e(signature, g2) = e(H(message), public key). Neither a key nor a signature may be the point at infinity.")
    add = suite.group(name, "sign", "secret_key_sign", "The signature of a message under the tag of signatures")
    for i, (secret, message) in enumerate(zip(secrets, messages)):
        add(f"the test secret {i} over SHA-256(\"dash bls24 test message {i}\")", {"secret": scalar(secret), "message": message.hex()},
            output={"signature": g1(suite.sign(secret, message))})
    add("zero is no secret key", {"secret": scalar(0), "message": messages[0].hex()}, reason="secret_zero")
    add = suite.group(name, "verify", "verify", "A public key, a message and a signature, and whether a verifier accepts")
    for i, (secret, message) in enumerate(zip(secrets, messages)):
        assert verify_case(add, f"the signature of the test secret {i} over its message", encode(suite.public_key(secret), 256), message,
                           encode(suite.sign(secret, message), 64))
    secret, message = secrets[3], messages[3]
    negated = (signature[0], -signature[1] % P)
    for description, pk, msg, sig in (
            ("the message reversed", g2_valid, message[::-1], g1_valid),
            ("under the public key of another secret", encode(suite.public_key(secrets[1]), 256), message, g1_valid),
            ("the signature with the other ordinate", g2_valid, message, encode(negated, 64)),
            ("the signature of another secret over the message", g2_valid, message, encode(suite.sign(secrets[1], message), 64)),
            ("a signature made under the tag of proofs of possession", g2_valid, message, encode(suite.sign(secret, message, POP_DST), 64)),
            ("the point at infinity as the public key", infinity_g2, message, g1_valid),
            ("the point at infinity as the signature", g2_valid, message, infinity_g1),
            ("the point at infinity as both", infinity_g2, message, infinity_g1),
            ("a public key outside the group", first_x(E2, 256, "outside"), message, g1_valid),
            ("a signature outside the group", g2_valid, message, first_x(E1, 64, "outside")),
            ("a signature whose compression bit is clear", g2_valid, message, flagged(g1_valid, g1_valid[0] & 0x60))):
        assert not verify_case(add, description, pk, msg, sig)

    # Proofs of possession (wire-format freeze 4.3): the proof signs the 32-byte m_pop. How m_pop is made is given in
    # reference_only, for an implementation of the registration to check its own construction against
    other_chain = hashlib.sha256(b"dash bls24 test chain 2").digest()
    other_protx = bytes(range(0x41, 0x61))
    owner, operator_381, voting = bytes(range(0x10, 0x24)), bytes(range(0xa0, 0xd0)), bytes(range(0x30, 0x44))

    def pop_case(secret_i, chain_id, anchor_type, anchor_input):
        key = encode(suite.public_key(secret_i), 256)
        key_id = pop_key_id(key)
        if anchor_type == 1:
            anchor, detail = anchor_input, {}
        else:
            anchor = pop_registration_anchor(*anchor_input)
            detail = {"key_id_owner": anchor_input[0].hex(), "pub_key_operator": anchor_input[1].hex(), "key_id_voting": anchor_input[2].hex()}
        m_pop = pop_message(chain_id, anchor_type, anchor, key_id)
        construction = {"public_key": key.hex(), "key_id": key_id.hex(), "chain_id": chain_id.hex(), "anchor_type": anchor_type,
                        "anchor": anchor.hex(), **detail}
        return m_pop, construction

    add = suite.group(name, "prove_possession", "secret_key_prove_possession",
                      "The proof of possession of a secret key: the signature, under the tag of proofs, of the 32-byte m_pop. "
                      "reference_only has how this m_pop was made (wire-format freeze 4.3): key_id = SHA256d(05 fd 00 01 || key); "
                      "m_pop = SHA256d(0f 'DashPQMN/pop/v1' || chain_id || 04 || anchor_type || anchor || key_id); the anchor of type "
                      "1 is the proTxHash, of type 2 SHA256d(key_id_owner || pub_key_operator || key_id_voting)")
    pops = {}
    for i in (1, 3):
        for anchor_type, anchor_input in ((1, TEST_PROTX), (2, (owner, operator_381, voting))):
            m_pop, construction = pop_case(secrets[i], TEST_CHAIN_ID, anchor_type, anchor_input)
            pops[(i, anchor_type)] = (m_pop, construction)
            add(f"the test secret {i}, anchor type {anchor_type}", {"secret": scalar(secrets[i]), "m_pop": m_pop.hex()},
                output={"proof": g1(suite.prove(secrets[i], m_pop))}, reference_only=construction)
    add("an m_pop of 31 bytes", {"secret": scalar(secrets[1]), "m_pop": pops[(1, 1)][0][:31].hex()}, reason="wrong_size")
    add("zero is no secret key", {"secret": scalar(0), "m_pop": pops[(1, 1)][0].hex()}, reason="secret_zero")

    add = suite.group(name, "verify_possession", "verify_possession", "A public key, an m_pop and a proof, and whether a verifier accepts")

    def possession_case(description, pk, m_pop, pop, construction=None):
        inputs = {"public_key": pk.hex(), "m_pop": m_pop.hex(), "proof": pop.hex()}
        reason = refusal(pk, 256) or refusal(pop, 64)
        if reason is None and len(m_pop) != 32:
            reason = "wrong_size"
        if reason is None and (decode(pk, 256) is None or decode(pop, 64) is None):
            reason = "is_infinity"
        if reason is None and not verify_possession(decode(pk, 256), decode(pop, 64), m_pop):
            reason = "not_verified"
        if reason is None:
            add(description, inputs, output={"verified": True}, reference_only=construction)
        else:
            add(description, inputs, reason=reason, reference_only=construction)
        return reason is None

    m_pop, construction = pops[(3, 1)]
    proof = suite.prove(secret, m_pop)
    assert possession_case("the proof of the key for its m_pop, anchor type 1", g2_valid, m_pop, encode(proof, 64), construction)
    assert possession_case("the proof of the key for its m_pop, anchor type 2", g2_valid, pops[(3, 2)][0],
                           encode(suite.prove(secret, pops[(3, 2)][0]), 64), pops[(3, 2)][1])
    other_chain_m_pop, other_chain_construction = pop_case(secret, other_chain, 1, TEST_PROTX)
    other_anchor_m_pop, other_anchor_construction = pop_case(secret, TEST_CHAIN_ID, 1, other_protx)
    old_form = E1.mul(hash_to_g1(g2_valid + bytes(range(0x40, 0x60)) + bytes(range(0x80, 0xa0)), POP_DST), secret)
    for description, pk, msg, pop, cons in (
            ("the proof for the m_pop of another chain", g2_valid, other_chain_m_pop, encode(proof, 64), other_chain_construction),
            ("the proof for the m_pop of another anchor", g2_valid, other_anchor_m_pop, encode(proof, 64), other_anchor_construction),
            ("the proof of another key over this key's m_pop", g2_valid, m_pop, encode(suite.prove(secrets[1], m_pop), 64), construction),
            ("the other key's proof for its own m_pop, offered for this key", g2_valid, m_pop, encode(suite.prove(secrets[1], pops[(1, 1)][0]), 64), construction),
            ("a signature of the key over m_pop under the tag of signatures", g2_valid, m_pop, encode(suite.sign(secret, m_pop), 64), construction),
            ("a proof of the form before the freeze: the key's encoding and a 64-byte context", g2_valid, m_pop, encode(old_form, 64), construction),
            ("the proof with the other ordinate", g2_valid, m_pop, encode((proof[0], -proof[1] % P), 64), construction),
            ("the point at infinity as the key", infinity_g2, m_pop, encode(proof, 64), None),
            ("the point at infinity as the proof", g2_valid, m_pop, infinity_g1, construction)):
        assert not possession_case(description, pk, msg, pop, cons)
    add = suite.group(name, "proof_is_no_signature", "verify", "A proof of possession offered as a signature of its own m_pop")
    assert not verify_case(add, "the proof over m_pop as a signature over m_pop", g2_valid, m_pop, encode(proof, 64))

    # ---- aggregation.json ----
    name = suite.file("aggregation", "Sums of keys and of signatures. The aggregate of this curve is the plain sum: signatures of one "
                                     "message sum to a signature that verifies under the sum of their keys, which is sound only where "
                                     "every key was registered with a proof of possession. The aggregate with factors that quorums on "
                                     "BLS12-381 use does not exist on this curve, and is refused.")
    aggregate_message = test_message(b"aggregate")
    order = (3, 0, 2, 1)
    keys = [suite.public_key(secrets[i]) for i in order]
    signatures = [suite.sign(secrets[i], aggregate_message) for i in order]
    keys_hex, signatures_hex = [g2(k) for k in keys], [g1(s) for s in signatures]
    add_keys = suite.group(name, "public_keys", "aggregate_public_keys", "The sum of public keys. A key given twice counts twice.")
    add_sigs = suite.group(name, "signatures", "aggregate_signatures", "The sum of signatures")
    add_verify = suite.group(name, "verify", "verify", "An aggregate signature under an aggregate key")

    def aggregate_case(description, some_keys, some_signatures):
        key, sig = aggregate_members(some_keys, some_signatures)
        for add_one, encoder, points, total, field in ((add_keys, g2, some_keys, key, "public_keys"), (add_sigs, g1, some_signatures, sig, "signatures")):
            if total is None:
                add_one(description, {field: [encoder(point) for point in points]}, reason="is_infinity")
            else:
                add_one(description, {field: [encoder(point) for point in points]}, output={field[:-1]: encoder(total)})
        return key, sig

    three_key, three_signature = aggregate_case("three keys over one message", keys[:3], signatures[:3])
    assert verify_case(add_verify, "three signatures of one message under the sum of the three keys", encode(three_key, 256), aggregate_message, encode(three_signature, 64))
    four_key, four_signature = aggregate_case("four keys over one message", keys, signatures)
    assert verify_case(add_verify, "four signatures of one message under the sum of the four keys", encode(four_key, 256), aggregate_message, encode(four_signature, 64))
    assert not verify_case(add_verify, "the same under the sum of the first three keys", encode(three_key, 256), aggregate_message, encode(four_signature, 64))
    assert not verify_case(add_verify, "the same over another message", encode(four_key, 256), messages[3], encode(four_signature, 64))
    repeated_key, repeated_signature = aggregate_case("a key given twice, and its signature twice", [keys[0], keys[1], keys[0]],
                                                      [signatures[0], signatures[1], signatures[0]])
    assert verify_case(add_verify, "a key that is given twice counts twice, and so does its signature", encode(repeated_key, 256), aggregate_message, encode(repeated_signature, 64))
    assert not verify_case(add_verify, "the sum with a key twice, under the signatures of each key once", encode(repeated_key, 256), aggregate_message,
                           encode(aggregate_members(keys[:2], signatures[:2])[1], 64))
    negative = R - secrets[3]
    pair_keys = [suite.public_key(secrets[3]), suite.public_key(negative)]
    pair_signatures = [suite.sign(secrets[3], aggregate_message), suite.sign(negative, aggregate_message)]
    assert aggregate_case("a key and its negative: the sum is the point at infinity", pair_keys, pair_signatures) == (None, None)
    assert not verify_case(add_verify, "the point at infinity as the sum of a key and its negative, with the sum of their signatures",
                           infinity_g2, aggregate_message, infinity_g1)
    third_key, third_signature = aggregate_case("a key, its negative and a third key: the sum is the third", pair_keys + [keys[1]],
                                                pair_signatures + [signatures[1]])
    assert (third_key, third_signature) == (keys[1], signatures[1])
    weighted_key, weighted_signature = aggregate_secure(keys, signatures)
    assert not verify_case(add_verify, "the aggregate with the factors of BLS12-381's quorums, under the plain sum of the keys",
                           encode(four_key, 256), aggregate_message, encode(weighted_signature, 64))
    assert not verify_case(add_verify, "the plain sum of the signatures under the aggregate key with those factors",
                           encode(weighted_key, 256), aggregate_message, encode(four_signature, 64))

    add = suite.group(name, "distinct_messages", "verify_aggregated",
                      "One signature for several keys that each signed its own message: e(signature, g2) = prod e(H(message_i), key_i). "
                      "The messages must all be different.")
    distinct_keys = [suite.public_key(s) for s in secrets[1:]]
    distinct_messages = messages[1:]
    distinct_signature = None
    for secret_i, message_i in zip(secrets[1:], distinct_messages):
        distinct_signature = E1.add(distinct_signature, suite.sign(secret_i, message_i))

    def distinct_case(description, some_keys, some_messages, sig):
        inputs = {"public_keys": [g2(k) for k in some_keys], "messages": [m.hex() for m in some_messages], "signature": g1(sig)}
        if len(set(some_messages)) != len(some_messages):
            add(description, inputs, reason="message_repeated")
            return False
        pairs = [(G2_GENERATOR, sig)]
        for key, message_i in zip(some_keys, some_messages):
            hashed = suite.hashed(message_i)
            pairs.append((key, (hashed[0], -hashed[1] % P)))
        if pairing_product_is_one(pairs):
            add(description, inputs, output={"verified": True})
            return True
        add(description, inputs, reason="not_verified")
        return False

    assert distinct_case("three keys, each over its own message", distinct_keys, distinct_messages, distinct_signature)
    assert not distinct_case("the same with two messages exchanged", distinct_keys, [distinct_messages[1], distinct_messages[0], distinct_messages[2]], distinct_signature)
    assert not distinct_case("a message given twice", distinct_keys, [distinct_messages[0], distinct_messages[0], distinct_messages[2]], distinct_signature)

    def factors_from(label, count, size):
        return [int.from_bytes(hashlib.sha512(b"dash bls24 test factor %s %d" % (label, i)).digest()[:size], "big") for i in range(count)]

    add = suite.group(name, "g1_weighted_sum", "g1_weighted_sum", "The sum of points of G1, each times its factor: a number of 52 bytes that need not be below the group order")
    points = signatures[:3]
    for description, factors in (("factors of 256 bits", factors_from(b"g1", 3, 32)), ("factors of 52 bytes, above the group order as often as not", factors_from(b"g1 wide", 3, 52)),
                                 ("the factors zero, one and the group order", [0, 1, R])):
        total = None
        for point, factor in zip(points, factors):
            total = E1.add(total, E1.mul(point, factor) if factor else None)
        add(description, {"points": [g1(point) for point in points], "factors": [scalar(f) for f in factors]}, output={"point": g1(total)})
    add = suite.group(name, "g2_weighted_sum", "g2_weighted_sum", "The same in G2, for three points and for twelve")
    for description, points, factors in (("three points, factors of 256 bits", keys[:3], factors_from(b"g2", 3, 32)),
                                         ("twelve points, factors of 52 bytes", [keys[i % 4] for i in range(12)], factors_from(b"g2 wide", 12, 52)),
                                         ("a point, the point at infinity and a point, with the factors one, one and zero", [keys[0], None, keys[1]], [1, 1, 0])):
        total = None
        for point, factor in zip(points, factors):
            total = E2.add(total, E2.mul(point, factor) if factor and point is not None else None)
        add(description, {"points": [g2(point) for point in points], "factors": [scalar(f) for f in factors]}, output={"point": g2(total)})

    # ---- threshold.json ----
    name = suite.file("threshold", "Shares of a secret key by a polynomial, and the recovery of a signature from signature shares. The id "
                                   "of a member is 32 bytes, read big-endian as a number, which is below the group order and is not "
                                   "reduced. A member's secret share is the polynomial at its id; the id zero has none.")
    message = messages[3]

    def threshold_groups(label, coefficients, ids, recover_subsets, what):
        vvec = [suite.public_key(c) for c in coefficients]
        vvec_hex = [g2(c) for c in vvec]
        shares = [secret_share(coefficients, member_id) for member_id in ids]
        add = suite.group(name, f"{label}_secret_key_share", "secret_key_share", f"{what}: each member's secret share from the coefficients, lowest first")
        for i, (member_id, share) in enumerate(zip(ids, shares)):
            add(f"member {i}", {"coefficients": [scalar(c) for c in coefficients], "id": member_id.hex()}, output={"share": scalar(share)},
                reference_only={"id_as_number": scalar(id_scalar(member_id))})
        add("the id zero has no share", {"coefficients": [scalar(c) for c in coefficients], "id": bytes(32).hex()}, reason="id_zero")
        add = suite.group(name, f"{label}_public_key_share", "public_key_share",
                          f"{what}: each member's public key share from the verification vector, which is the public keys of the coefficients")
        for i, (member_id, share) in enumerate(zip(ids, shares)):
            add(f"member {i}", {"verification_vector": vvec_hex, "id": member_id.hex()}, output={"public_key": g2(suite.public_key(share))})
        add("the id zero has no share", {"verification_vector": vvec_hex, "id": bytes(32).hex()}, reason="id_zero")
        add = suite.group(name, f"{label}_secret_key_share_verify", "secret_key_share_verify",
                          f"{what}: whether a secret share is the one the verification vector commits to for the member")
        for i, (member_id, share) in enumerate(zip(ids, shares)):
            add(f"member {i} and its share", {"share": scalar(share), "verification_vector": vvec_hex, "id": member_id.hex()}, output={"verified": True})
        add("member 0 with the share of member 1", {"share": scalar(shares[1]), "verification_vector": vvec_hex, "id": ids[0].hex()}, reason="not_verified")
        add("the id zero", {"share": scalar(shares[0]), "verification_vector": vvec_hex, "id": bytes(32).hex()}, reason="id_zero")
        add("zero as the share", {"share": scalar(0), "verification_vector": vvec_hex, "id": ids[0].hex()}, reason="secret_zero")
        signature_shares = [suite.sign(share, message) for share in shares]
        add = suite.group(name, f"{label}_signature_share", "secret_key_sign", f"{what}: each member's signature share, the signature of its secret share")
        for i, (share, signature_share) in enumerate(zip(shares, signature_shares)):
            add(f"member {i}", {"secret": scalar(share), "message": message.hex()}, output={"signature": g1(signature_share)})
        add = suite.group(name, f"{label}_recover", "recover_signature",
                          f"{what}: the signature of the constant coefficient from signature shares, by Lagrange interpolation at zero")
        recovered = suite.sign(coefficients[0], message)
        for members in recover_subsets:
            assert recover([(ids[i], signature_shares[i]) for i in members]) == recovered
            add(f"from the members {', '.join(map(str, members))}",
                {"signature_shares": [g1(signature_shares[i]) for i in members], "ids": [ids[i].hex() for i in members]}, output={"signature": g1(recovered)})
        return vvec, shares, signature_shares, recovered, add

    ids = [bytes(range(32)), bytes([0xff] * 32), hashlib.sha256(b"dash bls24 test id").digest(),
           hashlib.sha256(b"dash bls24 test id 2").digest(), hashlib.sha256(b"dash bls24 test id 3").digest()]
    coefficients = secrets[1:]
    subsets = [(a, b, c) for a in range(5) for b in range(a + 1, 5) for c in range(b + 1, 5)]
    assert len(subsets) == 10
    vvec, shares, signature_shares, recovered, add = threshold_groups(
        "three_of_five", coefficients, ids, subsets + [(4, 0, 3), (0, 1, 2, 3), (0, 1, 2, 3, 4)], "A polynomial of degree two over five members")
    too_few = recover([(ids[i], signature_shares[i]) for i in (0, 1)])
    assert too_few != recovered
    add("from two members, which are too few: another point", {"signature_shares": [g1(signature_shares[i]) for i in (0, 1)], "ids": [ids[i].hex() for i in (0, 1)]},
        output={"signature": g1(too_few)})
    wrong = recover([(ids[0], signature_shares[0]), (ids[1], signature_shares[1]), (ids[2], signature_shares[3])])
    assert wrong != recovered
    add("from three members, one with the share of another: another point",
        {"signature_shares": [g1(signature_shares[i]) for i in (0, 1, 3)], "ids": [ids[i].hex() for i in (0, 1, 2)]}, output={"signature": g1(wrong)})
    add("a share at the id zero", {"signature_shares": [g1(signature_shares[i]) for i in (2, 0, 1)], "ids": [bytes(32).hex(), ids[0].hex(), ids[1].hex()]}, reason="id_zero")
    add("two shares at one id", {"signature_shares": [g1(signature_shares[i]) for i in (0, 1, 0)], "ids": [ids[i].hex() for i in (0, 1, 0)]}, reason="id_repeated")
    add("the point at infinity as a share", {"signature_shares": [g1(signature_shares[0]), infinity_g1.hex(), g1(signature_shares[2])], "ids": [ids[i].hex() for i in (0, 1, 2)]},
        reason="is_infinity")
    add = suite.group(name, "three_of_five_verify", "verify", "What was recovered, under the public key of the constant coefficient")
    quorum_key = encode(vvec[0], 256)
    assert verify_case(add, "the recovered signature", quorum_key, message, encode(recovered, 64))
    assert not verify_case(add, "what two members give", quorum_key, message, encode(too_few, 64))
    assert not verify_case(add, "what three members give when one share is another member's", quorum_key, message, encode(wrong, 64))
    assert verify_case(add, "the signature share of member 0 under its public key share", encode(suite.public_key(shares[0]), 256), message, encode(signature_shares[0], 64))

    high_ids = [bytes([0xff] * 32), bytes([0x80]) + bytes(30) + bytes([1]), bytes([0xfe]) + hashlib.sha256(b"dash bls24 test id high").digest()[1:]]
    high_vvec, _, _, high_recovered, _ = threshold_groups("two_of_three", secrets[2:], high_ids, [(0, 1), (0, 2), (1, 2), (0, 1, 2)],
                                                          "A polynomial of degree one over three members whose ids have their highest bits set")
    add = suite.group(name, "two_of_three_verify", "verify", "What was recovered, under the public key of the constant coefficient")
    assert verify_case(add, "the recovered signature", encode(high_vvec[0], 256), message, encode(high_recovered, 64))

    add = suite.group(name, "revealed_shares", "revealed_shares_verify",
                      "The check of shares that a dealer has revealed against the verification vector, as one equation: with a weight "
                      "w_i for each share s_i at the id x_i, sum_j (sum_i w_i x_i^j) C_j - (sum_i w_i s_i) g2 is the point at infinity. "
                      "The output has the factors of the points C_j, lowest first, and then the factor of the generator of G2. The "
                      "weights are random in use; here they are fixed.")
    weights = factors_from(b"weight", 5, 16)

    def revealed_case(description, some_ids, some_shares, some_weights):
        factors = [sum(w * pow(id_scalar(x), j, R) for w, x in zip(some_weights, some_ids)) % R for j in range(len(vvec))]
        factors.append(-sum(w * s for w, s in zip(some_weights, some_shares)) % R)
        total = None
        for point, factor in zip(vvec + [G2_GENERATOR], factors):
            total = E2.add(total, E2.mul(point, factor) if factor else None)
        inputs = {"verification_vector": [g2(c) for c in vvec], "ids": [x.hex() for x in some_ids], "shares": [scalar(s) for s in some_shares],
                  "weights": [scalar(w) for w in some_weights]}
        if total is None:
            add(description, inputs, output={"factors": [scalar(f) for f in factors], "verified": True})
        else:
            add(description, inputs, reason="not_verified", reference_only={"factors": [scalar(f) for f in factors]})
        return total is None

    assert revealed_case("the five shares of the polynomial of degree two", ids, shares, weights)
    assert revealed_case("one share with the weight one", ids[:1], shares[:1], [1])
    assert not revealed_case("the five shares with two of them exchanged", ids, [shares[0], shares[3], shares[2], shares[1], shares[4]], weights)
    assert not revealed_case("one share that is another member's, with the weight one", ids[:1], shares[1:2], [1])
    add("a share at the id zero", {"verification_vector": [g2(c) for c in vvec], "ids": [bytes(32).hex()], "shares": [scalar(shares[0])], "weights": [scalar(1)]},
        reason="id_zero")
    add("zero as a share", {"verification_vector": [g2(c) for c in vvec], "ids": [ids[0].hex()], "shares": [scalar(0)], "weights": [scalar(1)]}, reason="secret_zero")
    return suite.files


def write_vector_suite(directory, check):
    """Writes the files of the suite and MANIFEST.json into the directory, or with `check` fails if they are not
    there as this script writes them. A file of the directory that the suite does not have is left alone and, if
    it is JSON, listed in the manifest under other_files with its hash."""
    import json
    import os
    files = {f"{name}.json": json.dumps(content, indent=2) + "\n" for name, content in vector_suite().items()}
    with open(__file__, "rb") as f:
        generator_hash = hashlib.sha256(f.read()).hexdigest()
    manifest = {"suite": SUITE_NAME, "format": SUITE_FORMAT,
                "generator": "reference/reference.py --vectors", "generator_sha256": generator_hash,
                "reasons": list(REASONS),
                "files": {name: {"sha256": hashlib.sha256(text.encode()).hexdigest(),
                                 "cases": sum(len(group["cases"]) for group in json.loads(text)["groups"])}
                          for name, text in files.items()},
                "other_files": {}}
    for name in sorted(os.listdir(directory)) if os.path.isdir(directory) else []:
        if name.endswith(".json") and name not in files and name != "MANIFEST.json":
            with open(os.path.join(directory, name), "rb") as f:
                manifest["other_files"][name] = {"sha256": hashlib.sha256(f.read()).hexdigest()}
    files["MANIFEST.json"] = json.dumps(manifest, indent=2) + "\n"
    failed = []
    for name, text in files.items():
        path = os.path.join(directory, name)
        if check:
            try:
                with open(path, encoding="utf8") as f:
                    if f.read() != text:
                        failed.append(name)
            except FileNotFoundError:
                failed.append(name)
        else:
            os.makedirs(directory, exist_ok=True)
            with open(path, "w", encoding="utf8") as f:
                f.write(text)
    return failed


def section_of(text):
    begin = text.index(MARKER_BEGIN) + len(MARKER_BEGIN)
    return begin, text.index(MARKER_END, begin)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.exit(main())
    if sys.argv[1:] == ["--markdown"]:
        sys.stdout.write(markdown())
    elif len(sys.argv) == 3 and sys.argv[1] in ("--json", "--check-json"):
        import json
        # In a list of one: the unit tests' reader of JSON data takes an array
        written = json.dumps([further_vectors()], indent=1) + "\n"
        if sys.argv[1] == "--check-json":
            with open(sys.argv[2], encoding="utf8") as f:
                sys.exit(0 if f.read() == written else f"{sys.argv[2]}: the vectors are not those of this script")
        with open(sys.argv[2], "w", encoding="utf8") as f:
            f.write(written)
    elif len(sys.argv) == 3 and sys.argv[1] in ("--update", "--check"):
        with open(sys.argv[2], encoding="utf8") as f:
            document = f.read()
        begin, end = section_of(document)
        written = "\n\n" + markdown() + "\n"
        if sys.argv[1] == "--check":
            sys.exit(0 if document[begin:end] == written else f"{sys.argv[2]}: the vectors are not those of this script")
        with open(sys.argv[2], "w", encoding="utf8") as f:
            f.write(document[:begin] + written + document[end:])
    elif len(sys.argv) == 3 and sys.argv[1] in ("--vectors", "--check-vectors"):
        not_as_written = write_vector_suite(sys.argv[2], sys.argv[1] == "--check-vectors")
        sys.exit(f"{sys.argv[2]}: not the vectors of this script: {', '.join(not_as_written)}" if not_as_written else 0)
    else:
        sys.exit(__doc__)
