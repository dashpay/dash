#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""SLH-DSA-SHA2-128s (FIPS 205) in pure Python, for tests: key generation, signing and verification
of the pure variant with a context. Slow (a signature takes seconds) and not constant time."""

import hashlib
import hmac
import unittest

N = 16
H = 63
D = 7
HP = 9
A = 12
K = 14
LG_W = 4
W = 16
M = 30
LEN1 = 2 * N
LEN2 = 3
LEN = LEN1 + LEN2

SEED_SIZE = 3 * N
PUBLIC_KEY_SIZE = 2 * N
SECRET_KEY_SIZE = 4 * N
SIGNATURE_SIZE = (1 + K * (1 + A) + H + D * LEN) * N

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class _Adrs:
    """The 22-byte compressed address of the SHA-2 instantiation: layer, tree, type, then three
    words (key pair, chain or tree height, hash or tree index)"""
    __slots__ = ("layer", "tree", "type", "keypair", "height", "index")

    def __init__(self, layer=0, tree=0):
        self.layer = layer
        self.tree = tree
        self.type = 0
        self.keypair = 0
        self.height = 0
        self.index = 0

    def copy(self):
        other = _Adrs(self.layer, self.tree)
        other.type, other.keypair, other.height, other.index = self.type, self.keypair, self.height, self.index
        return other

    def set_type(self, adrs_type):
        self.type = adrs_type
        self.keypair = self.height = self.index = 0

    def head(self):
        return (bytes([self.layer]) + self.tree.to_bytes(8, "big") + bytes([self.type]) +
                self.keypair.to_bytes(4, "big") + self.height.to_bytes(4, "big"))

    def bytes(self):
        return self.head() + self.index.to_bytes(4, "big")


class _Hashes:
    """F, PRF, H and T (SHA-256) with the PK.seed block absorbed once"""

    def __init__(self, pk_seed):
        self.pk_seed = pk_seed
        self.sha256 = hashlib.sha256(pk_seed + bytes(64 - N))

    def f(self, adrs_bytes, data):
        h = self.sha256.copy()
        h.update(adrs_bytes + data)
        return h.digest()[:N]

    def h(self, adrs, data):
        h = self.sha256.copy()
        h.update(adrs.bytes() + data)
        return h.digest()[:N]

    def chain(self, x, adrs, start, steps):
        head = adrs.head()
        for j in range(start, start + steps):
            x = self.f(head + j.to_bytes(4, "big"), x)
        return x


def _base_2b(data, b, out_len):
    bits, total, out = 0, 0, []
    i = 0
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | data[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


def _wots_digits(msg):
    digits = _base_2b(msg, LG_W, LEN1)
    csum = sum(W - 1 - x for x in digits) << ((8 - ((LEN2 * LG_W) % 8)) % 8)
    return digits + _base_2b(csum.to_bytes((LEN2 * LG_W + 7) // 8, "big"), LG_W, LEN2)


def _wots_sk(hs, sk_seed, adrs, i):
    sk_adrs = adrs.copy()
    sk_adrs.set_type(WOTS_PRF)
    sk_adrs.keypair = adrs.keypair
    sk_adrs.height = i
    return hs.f(sk_adrs.bytes(), sk_seed)


def _wots_pk(hs, adrs, chains):
    pk_adrs = adrs.copy()
    pk_adrs.set_type(WOTS_PK)
    pk_adrs.keypair = adrs.keypair
    return hs.h(pk_adrs, b"".join(chains))


def _wots_pkgen(hs, sk_seed, adrs):
    chains = []
    for i in range(LEN):
        adrs.height = i
        chains.append(hs.chain(_wots_sk(hs, sk_seed, adrs, i), adrs, 0, W - 1))
    return _wots_pk(hs, adrs, chains)


def _wots_sign(hs, msg, sk_seed, adrs):
    sig = []
    for i, digit in enumerate(_wots_digits(msg)):
        adrs.height = i
        sig.append(hs.chain(_wots_sk(hs, sk_seed, adrs, i), adrs, 0, digit))
    return b"".join(sig)


def _wots_pk_from_sig(hs, sig, msg, adrs):
    chains = []
    for i, digit in enumerate(_wots_digits(msg)):
        adrs.height = i
        chains.append(hs.chain(sig[i * N:(i + 1) * N], adrs, digit, W - 1 - digit))
    return _wots_pk(hs, adrs, chains)


def _xmss_tree(hs, sk_seed, adrs):
    """Every node of the XMSS tree of `adrs`, level by level from the leaves"""
    leaves = []
    for i in range(1 << HP):
        adrs.set_type(WOTS_HASH)
        adrs.keypair = i
        leaves.append(_wots_pkgen(hs, sk_seed, adrs))
    levels = [leaves]
    adrs.set_type(TREE)
    for z in range(1, HP + 1):
        below = levels[-1]
        level = []
        for i in range(len(below) // 2):
            adrs.height, adrs.index = z, i
            level.append(hs.h(adrs, below[2 * i] + below[2 * i + 1]))
        levels.append(level)
    return levels


def _auth_path(levels, idx, height):
    return b"".join(levels[j][(idx >> j) ^ 1] for j in range(height))


def _climb(hs, node, idx, auth, adrs, height, offset=0):
    """The root above `node` at leaf `idx` along `auth`; the tree index of a FORS tree is offset"""
    index = offset + idx
    for j in range(height):
        adrs.height = j + 1
        sibling = auth[j * N:(j + 1) * N]
        if (idx >> j) & 1 == 0:
            index //= 2
            adrs.index = index
            node = hs.h(adrs, node + sibling)
        else:
            index = (index - 1) // 2
            adrs.index = index
            node = hs.h(adrs, sibling + node)
    return node


def _xmss_pk_from_sig(hs, idx, sig, msg, adrs):
    adrs.set_type(WOTS_HASH)
    adrs.keypair = idx
    node = _wots_pk_from_sig(hs, sig[:LEN * N], msg, adrs)
    adrs.set_type(TREE)
    return _climb(hs, node, idx, sig[LEN * N:], adrs, HP)


def _ht_sign(hs, msg, sk_seed, idx_tree, idx_leaf):
    sig = b""
    root = msg
    for j in range(D):
        adrs = _Adrs(j, idx_tree)
        levels = _xmss_tree(hs, sk_seed, adrs)
        adrs.set_type(WOTS_HASH)
        adrs.keypair = idx_leaf
        layer_sig = _wots_sign(hs, root, sk_seed, adrs) + _auth_path(levels, idx_leaf, HP)
        sig += layer_sig
        root = levels[HP][0]
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
    return sig


def _ht_verify(hs, msg, sig, idx_tree, idx_leaf, pk_root):
    node = msg
    layer_size = (LEN + HP) * N
    for j in range(D):
        node = _xmss_pk_from_sig(hs, idx_leaf, sig[j * layer_size:(j + 1) * layer_size], node, _Adrs(j, idx_tree))
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
    return node == pk_root


def _fors_sk(hs, sk_seed, adrs, index):
    sk_adrs = adrs.copy()
    sk_adrs.set_type(FORS_PRF)
    sk_adrs.keypair = adrs.keypair
    sk_adrs.index = index
    return hs.f(sk_adrs.bytes(), sk_seed)


def _fors_roots_pk(hs, adrs, roots):
    pk_adrs = adrs.copy()
    pk_adrs.set_type(FORS_ROOTS)
    pk_adrs.keypair = adrs.keypair
    return hs.h(pk_adrs, b"".join(roots))


def _fors_sign(hs, md, sk_seed, adrs):
    sig = b""
    for i, idx in enumerate(_base_2b(md, A, K)):
        base = i << A
        adrs.height = 0
        leaves = []
        for leaf in range(1 << A):
            adrs.height, adrs.index = 0, base + leaf
            leaves.append(hs.f(adrs.bytes(), _fors_sk(hs, sk_seed, adrs, base + leaf)))
        levels = [leaves]
        for z in range(1, A + 1):
            below = levels[-1]
            level = []
            for j in range(len(below) // 2):
                adrs.height, adrs.index = z, (base >> z) + j
                level.append(hs.h(adrs, below[2 * j] + below[2 * j + 1]))
            levels.append(level)
        sig += _fors_sk(hs, sk_seed, adrs, base + idx) + _auth_path(levels, idx, A)
    return sig


def _fors_pk_from_sig(hs, sig, md, adrs):
    roots = []
    for i, idx in enumerate(_base_2b(md, A, K)):
        part = sig[i * (A + 1) * N:(i + 1) * (A + 1) * N]
        adrs.height, adrs.index = 0, (i << A) + idx
        node = hs.f(adrs.bytes(), part[:N])
        roots.append(_climb(hs, node, idx, part[N:], adrs, A, offset=i << A))
    return _fors_roots_pk(hs, adrs, roots)


def _h_msg(r, pk_seed, pk_root, msg):
    inner = hashlib.sha256(r + pk_seed + pk_root + msg).digest()
    seed = r + pk_seed + inner
    out = b""
    counter = 0
    while len(out) < M:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:M]


def _split_digest(digest):
    md = digest[:(K * A + 7) // 8]
    tree_bytes = (H - HP + 7) // 8
    leaf_bytes = (HP + 7) // 8
    rest = digest[len(md):]
    idx_tree = int.from_bytes(rest[:tree_bytes], "big") % (1 << (H - HP))
    idx_leaf = int.from_bytes(rest[tree_bytes:tree_bytes + leaf_bytes], "big") % (1 << HP)
    return md, idx_tree, idx_leaf


def _message_prime(message, context):
    assert len(context) <= 255
    return bytes([0, len(context)]) + context + message


def keygen(seed):
    """slh_keygen_internal from SK.seed || SK.prf || PK.seed; returns (public key, secret key)"""
    assert len(seed) == SEED_SIZE
    sk_seed, sk_prf, pk_seed = seed[:N], seed[N:2 * N], seed[2 * N:]
    hs = _Hashes(pk_seed)
    pk_root = _xmss_tree(hs, sk_seed, _Adrs(D - 1, 0))[HP][0]
    return pk_seed + pk_root, sk_seed + sk_prf + pk_seed + pk_root


def sign(secret_key, message, context=b"", randomness=None):
    """slh_sign; `randomness` (N bytes) defaults to PK.seed, the deterministic variant"""
    assert len(secret_key) == SECRET_KEY_SIZE
    sk_seed, sk_prf, pk_seed, pk_root = (secret_key[i * N:(i + 1) * N] for i in range(4))
    msg = _message_prime(message, context)
    opt_rand = pk_seed if randomness is None else randomness
    r = hmac.new(sk_prf, opt_rand + msg, hashlib.sha256).digest()[:N]
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    hs = _Hashes(pk_seed)
    adrs = _Adrs(0, idx_tree)
    adrs.set_type(FORS_TREE)
    adrs.keypair = idx_leaf
    sig_fors = _fors_sign(hs, md, sk_seed, adrs)
    pk_fors = _fors_pk_from_sig(hs, sig_fors, md, adrs)
    return r + sig_fors + _ht_sign(hs, pk_fors, sk_seed, idx_tree, idx_leaf)


def verify(public_key, message, signature, context=b""):
    if len(public_key) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE or len(context) > 255:
        return False
    pk_seed, pk_root = public_key[:N], public_key[N:]
    msg = _message_prime(message, context)
    r = signature[:N]
    fors_size = K * (A + 1) * N
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    hs = _Hashes(pk_seed)
    adrs = _Adrs(0, idx_tree)
    adrs.set_type(FORS_TREE)
    adrs.keypair = idx_leaf
    pk_fors = _fors_pk_from_sig(hs, signature[N:N + fors_size], md, adrs)
    return _ht_verify(hs, pk_fors, signature[N + fors_size:], idx_tree, idx_leaf, pk_root)


class TestFrameworkSlhDsa(unittest.TestCase):
    def test_acvp(self):
        """Cases of the NIST ACVP vectors for FIPS 205, SLH-DSA-SHA2-128s: keyGen tcId 1, and the
        deterministic pure sigGen tcId 160 through the external interface"""
        seed = bytes.fromhex("1010a04fbdbbe331ef54e52b4e58bcb0"
                             "0a7334ac5998af386cd155d989d6246c"
                             "50db57e8f03f02b7c670e4611f07c8cf")
        pk, sk = keygen(seed)
        self.assertEqual(pk.hex(), "50db57e8f03f02b7c670e4611f07c8cf"
                                   "3c91e93cd3e8586312337465d64b2056")
        self.assertEqual(sk, seed + pk[N:])

        sk = bytes.fromhex("ca58593f2303fb6eaf4784ab999f13da"
                           "13a87cae95364fb9a5d11bcfb9967396"
                           "d4e33a6b717c95b9248fba2ecdda072e"
                           "e8640389b0c5cc723bd07642f59f6357")
        context = bytes.fromhex(
            "ebee60c0e22046d478968a115c54ab447b1d8a9407d634da348b1b8659272d1502ae626c7f3a609e3a0072e3db9b8a7f"
            "38f5f053f200b14e5bdffa42bf80d4eb7a66ac")
        signature = sign(sk, b"\xe7", context)
        self.assertEqual(len(signature), SIGNATURE_SIZE)
        self.assertEqual(hashlib.sha256(signature).hexdigest(), "174d85454652fac6a43517dbc38012de37acf14ff603291ba754d46c4a0cc83a")
        self.assertTrue(verify(sk[2 * N:], b"\xe7", signature, context))
        self.assertFalse(verify(sk[2 * N:], b"\xe6", signature, context))
        self.assertFalse(verify(sk[2 * N:], b"\xe7", signature, context[1:]))
        self.assertFalse(verify(sk[2 * N:], b"\xe7", signature[:-1] + bytes([signature[-1] ^ 1]), context))
