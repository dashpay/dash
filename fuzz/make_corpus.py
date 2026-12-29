#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Writes a seed corpus for the fuzz targets from the vector suite: every encoding the suite has for the decoders, and
for the other targets the suite's keys, messages, polynomials and ids laid out as each target reads its input.

    fuzz/make_corpus.py <vectors directory> <output directory>

A target takes its numbers from the end of the input and its bytes from the beginning (fuzz/fuzz.h), so a seed is
the bytes in the order the target reads them, followed by the numbers in the reverse of that order.
"""
import hashlib
import json
import os
import sys


def groups(directory, name):
    with open(os.path.join(directory, name + ".json"), encoding="utf8") as f:
        return {group["name"]: group["cases"] for group in json.load(f)["groups"]}


def main(vectors, out):
    corpus = {}

    def seed(target, *parts):
        data = b"".join(part if isinstance(part, bytes) else bytes(part) for part in parts)
        corpus.setdefault(target, set()).add(data)

    def hexes(values):
        return b"".join(bytes.fromhex(value) for value in values)

    encoding = groups(vectors, "encoding")
    for group in ("g1", "g2"):
        for cases in (encoding[f"{group}_decode"], encoding[f"{group}_flags"]):
            for case in cases:
                seed(f"bls24_decode_{group}", bytes.fromhex(case["input"]["encoding"]))
    for case in encoding["g2_sign_of_ordinate"]:
        seed("bls24_decode_g2", bytes.fromhex(case["input"]["encoding"]))

    signatures = groups(vectors, "signatures")
    secrets = [bytes.fromhex(case["input"]["secret"]) for case in signatures["sign"] if "output" in case]
    for i, case in enumerate(signatures["verify"]):
        fields = case["input"]
        seed("bls24_decode_g2", bytes.fromhex(fields["public_key"]))
        seed("bls24_decode_g1", bytes.fromhex(fields["signature"]))
        bit = (37 * i) % (8 * 352)
        seed("bls24_c_verify", hexes([fields["public_key"], fields["signature"], fields["message"]]), secrets[i % len(secrets)],
             [bit >> 8, bit & 0xff])
    message = bytes.fromhex(signatures["sign"][0]["input"]["message"])
    for i, case in enumerate(signatures["prove_possession"]):
        if "output" in case:
            bit = (997 * i) % (8 * 320)
            seed("bls24_c_possession", bytes.fromhex(case["input"]["secret"]), message, [bit >> 8, bit & 0xff])

    threshold = groups(vectors, "threshold")
    for label in ("three_of_five", "two_of_three"):
        shares = [case for case in threshold[f"{label}_secret_key_share"] if "output" in case]
        coefficients = shares[0]["input"]["coefficients"]
        ids = [case["input"]["id"] for case in shares]
        message = bytes.fromhex(threshold[f"{label}_signature_share"][0]["input"]["message"])
        for count in range(1, len(coefficients) + 1):
            for x in ids:
                seed("bls24_scalar_fields", hexes(coefficients[:count]), bytes.fromhex(x), [32], [count - 1])
        for members in range(len(coefficients), min(len(ids), len(coefficients) + 3) + 1):
            extra = members - len(coefficients)
            for first in range(members):
                seed("bls24_recover", hexes(coefficients), hexes(ids[:members]), message, [first], [extra], [len(coefficients) - 1])
        for members in range(len(coefficients), min(len(ids), len(coefficients) + 2) + 1):
            extra = members - len(coefficients)
            weighted = b"".join(bytes.fromhex(member) + hashlib.sha256(bytes.fromhex(member)).digest()[:16] for member in ids[:members])
            for wrong in range(members):
                seed("bls24_c_threshold", hexes(coefficients), message, weighted, [wrong], [extra], [len(coefficients) - 1])
        # The same with an id given twice, and with the id zero
        repeated = b"".join(bytes.fromhex(member) + bytes(15) + b"\x01" for member in [ids[0]] * len(coefficients))
        seed("bls24_c_threshold", hexes(coefficients), message, repeated, [0], [0], [len(coefficients) - 1])
        seed("bls24_c_threshold", hexes(coefficients), message, bytes(48) * len(coefficients), [0], [0], [len(coefficients) - 1])

    aggregation = groups(vectors, "aggregation")
    for case in aggregation["g1_weighted_sum"]:
        points, factors = case["input"]["points"], case["input"]["factors"]
        for count in range(1, min(len(points), 4) + 1):
            body = b"".join(bytes.fromhex(point) + bytes.fromhex(factor) for point, factor in zip(points[:count], factors[:count]))
            seed("bls24_c_sums", body, [0], [count - 1])
            seed("bls24_c_sums", body, [1], [count - 1])
    for case in encoding["g1_decode"]:
        point = bytes.fromhex(case["input"]["encoding"])
        if len(point) == 64:
            seed("bls24_c_sums", point, bytes(51), b"\x02", [0], [0])

    total = 0
    for target, seeds in sorted(corpus.items()):
        directory = os.path.join(out, target)
        os.makedirs(directory, exist_ok=True)
        for data in seeds:
            with open(os.path.join(directory, hashlib.sha1(data).hexdigest()), "wb") as f:
                f.write(data)
        total += len(seeds)
        print(f"{target}: {len(seeds)} seeds")
    print(f"{total} seeds in {out}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
