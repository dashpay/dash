#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Extract the SLH-DSA-SHA2-128s cases from the NIST ACVP vectors.

Usage: gen_slhdsa_acvp_vectors.py <dir> > src/test/data/pqsig_slhdsa_acvp.json

<dir> holds the SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205 directories of
https://github.com/usnistgov/ACVP-Server at tag v1.1.0.40, path
gen-val/json-files. The pre-hash groups are left out, as the pre-hash variants
are not built. Expected signatures of the sigGen cases are stored as their
SHA-256 to keep the file small; sigVer cases keep the full signature.
"""

import hashlib
import json
import sys

PARAMETER_SET = "SLH-DSA-SHA2-128s"


def load(directory, kind, name):
    with open(f"{directory}/SLH-DSA-{kind}-FIPS205/{name}.json", encoding="utf-8") as f:
        return json.load(f)


def groups(doc):
    return [g for g in doc["testGroups"] if g.get("parameterSet") == PARAMETER_SET and g.get("preHash") != "preHash"]


def results(doc):
    return {(g["tgId"], t["tcId"]): t for g in doc["testGroups"] for t in g["tests"]}


def main():
    directory = sys.argv[1]
    out = {"source": "https://github.com/usnistgov/ACVP-Server v1.1.0.40 gen-val/json-files",
           "parameter_set": PARAMETER_SET, "keygen": [], "siggen": [], "sigver": []}

    expected = results(load(directory, "keyGen", "expectedResults"))
    for g in groups(load(directory, "keyGen", "prompt")):
        for t in g["tests"]:
            e = expected[(g["tgId"], t["tcId"])]
            out["keygen"].append({"tc": t["tcId"], "sk_seed": t["skSeed"], "sk_prf": t["skPrf"],
                                  "pk_seed": t["pkSeed"], "sk": e["sk"], "pk": e["pk"]})

    expected = results(load(directory, "sigGen", "expectedResults"))
    for g in groups(load(directory, "sigGen", "prompt")):
        for t in g["tests"]:
            e = expected[(g["tgId"], t["tcId"])]
            out["siggen"].append({"tc": t["tcId"], "interface": g["signatureInterface"], "sk": t["sk"],
                                  "message": t["message"], "context": t.get("context"),
                                  "addrnd": t.get("additionalRandomness"),
                                  "signature_sha256": hashlib.sha256(bytes.fromhex(e["signature"])).hexdigest()})

    expected = results(load(directory, "sigVer", "expectedResults"))
    reasons = results(load(directory, "sigVer", "internalProjection"))
    for g in groups(load(directory, "sigVer", "prompt")):
        for t in g["tests"]:
            key = (g["tgId"], t["tcId"])
            out["sigver"].append({"tc": t["tcId"], "interface": g["signatureInterface"], "pk": t["pk"],
                                  "message": t["message"], "context": t.get("context"), "signature": t["signature"],
                                  "passed": expected[key]["testPassed"], "reason": reasons[key].get("reason")})

    json.dump(out, sys.stdout, indent=0)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
