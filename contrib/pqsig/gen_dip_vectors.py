#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compute the fixed test vectors of the post-quantum outputs DIP.

This follows the text of the DIP, and of DIP-18 for the addresses (type byte
0x30 and the root, the form that replaces the DIP's Base58 one). It shares no code with
Dash Core. The unit test dip_test_vectors in src/test/pq_script_tests.cpp
checks Dash Core against the values this prints, so a difference between the
text and the code shows.
"""

import hashlib
import struct

BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def sha256(data):
    return hashlib.sha256(data).digest()


def tagged(tag, data):
    t = sha256(tag.encode())
    return sha256(t + t + data)


def compact_size(n):
    if n < 253:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def ser_bytes(data):
    return compact_size(len(data)) + data


def bech32m(hrp, values):
    """Bech32m (BIP 350): the human-readable part, the separator, the 5-bit values and their checksum."""
    def polymod(vals):
        chk = 1
        for v in vals:
            top = chk >> 25
            chk = (chk & 0x1ffffff) << 5 ^ v
            for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
                chk ^= g if (top >> i) & 1 else 0
        return chk
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    check = polymod(expanded + values + [0] * 6) ^ 0x2bc830a3
    return hrp + "1" + "".join(BECH32[v] for v in values + [(check >> 5 * (5 - i)) & 31 for i in range(6)])


LEAF_VERSION = 0xd0


def leaf_script(*typed_keys):
    """<key> OP_CHECKSIGVERIFY ... <key> OP_CHECKSIG"""
    out = b""
    for i, key in enumerate(typed_keys):
        out += bytes([len(key)]) + key + (b"\xac" if i == len(typed_keys) - 1 else b"\xad")
    return out


def leaf_hash(script):
    return tagged("DashPQ/leaf", bytes([LEAF_VERSION]) + ser_bytes(script))


def branch_hash(a, b):
    return tagged("DashPQ/branch", a + b if a < b else b + a)


def output_script(root):
    return b"\x52\x20" + root


def address(root, mainnet):
    """DIP-18: type byte 0x30 and the root, in groups of five bits, the last one padded with zeros."""
    bits = "".join(f"{byte:08b}" for byte in b"\x30" + root)
    bits += "0" * (-len(bits) % 5)
    return bech32m("dash" if mainnet else "tdash", [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)])


def ser_output(amount, script):
    return struct.pack("<q", amount) + ser_bytes(script)


def ser_outpoint(txid, n):
    return txid + struct.pack("<I", n)


class Tx:
    def __init__(self, version, tx_type, locktime, inputs, outputs, payload, spent):
        self.version, self.tx_type, self.locktime = version, tx_type, locktime
        self.inputs, self.outputs, self.payload, self.spent = inputs, outputs, payload, spent


def signature_hash(tx, in_pos, hash_type, leaf, key_type):
    output_type = hash_type & 0x7f
    anyone_can_pay = bool(hash_type & 0x80)
    assert output_type in (1, 2, 3)
    msg = bytes([0, hash_type])
    msg += struct.pack("<I", (tx.version & 0xffff) | (tx.tx_type << 16))
    msg += struct.pack("<I", tx.locktime)
    if not anyone_can_pay:
        msg += sha256(b"".join(ser_outpoint(txid, n) for txid, n, _ in tx.inputs))
        msg += sha256(b"".join(struct.pack("<q", amount) for amount, _ in tx.spent))
        msg += sha256(b"".join(ser_bytes(script) for _, script in tx.spent))
        msg += sha256(b"".join(struct.pack("<I", seq) for _, _, seq in tx.inputs))
    if output_type == 1:
        msg += sha256(b"".join(ser_output(amount, script) for amount, script in tx.outputs))
    msg += sha256(ser_bytes(tx.payload))
    if anyone_can_pay:
        txid, n, seq = tx.inputs[in_pos]
        msg += ser_outpoint(txid, n) + ser_output(*tx.spent[in_pos]) + struct.pack("<I", seq)
    else:
        msg += struct.pack("<I", in_pos)
    if output_type == 3:
        msg += sha256(ser_output(*tx.outputs[in_pos]))
    msg += leaf + bytes([key_type])
    return tagged("DashPQ/sighash", msg)


def main():
    counting = bytes(range(32))
    print("counting_script", output_script(counting).hex())
    print("counting_address_main", address(counting, True))
    print("counting_address_test", address(counting, False))

    slhdsa_key = b"\x10" + bytes(range(1, 33))
    shrincs_key = b"\x01" + bytes(range(1, 49))
    ecdsa_key = bytes.fromhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    leaf_a, leaf_b, leaf_c = leaf_script(slhdsa_key), leaf_script(shrincs_key), leaf_script(ecdsa_key)
    hash_a, hash_b, hash_c = leaf_hash(leaf_a), leaf_hash(leaf_b), leaf_hash(leaf_c)
    for name, script, digest in (("a", leaf_a, hash_a), ("b", leaf_b, hash_b), ("c", leaf_c, hash_c)):
        print(f"leaf_{name}", script.hex())
        print(f"leaf_hash_{name}", digest.hex())
    print("one_leaf_address_main", address(hash_a, True))
    print("one_leaf_address_test", address(hash_a, False))
    root_ab = branch_hash(hash_a, hash_b)
    print("two_leaf_root", root_ab.hex())
    print("two_leaf_address_main", address(root_ab, True))

    # Input 0 spends the one-leaf tree of leaf c, input 1 the two-leaf tree of a and b
    spent = [(50 * 10**8, output_script(hash_c)), (30 * 10**8, output_script(root_ab))]
    inputs = [(bytes([1]) + bytes(31), 0, 0xfffffffe), (bytes([2]) + bytes(31), 1, 0xfffffffd)]
    outputs = [(40 * 10**8, bytes([0x51])), (2 * 10**8, bytes([0x52, 0x75, 0x51]))]
    plain = Tx(2, 0, 7, inputs, outputs, b"", spent)
    special = Tx(3, 8, 7, inputs, outputs, bytes(range(0xa0, 0xb0)), spent)
    cases = [(0, hash_c, 0x02, "c"), (1, hash_a, 0x10, "a"), (1, hash_b, 0x01, "b")]
    for label, tx in (("plain", plain), ("payload", special)):
        for in_pos, leaf, key_type, name in cases:
            print(f"sighash_{label}_in{in_pos}_leaf_{name}_all", signature_hash(tx, in_pos, 0x01, leaf, key_type).hex())
    for hash_type in (0x02, 0x03, 0x81, 0x82, 0x83):
        print(f"sighash_plain_in1_leaf_b_{hash_type:02x}", signature_hash(plain, 1, hash_type, hash_b, 0x01).hex())


if __name__ == "__main__":
    main()
