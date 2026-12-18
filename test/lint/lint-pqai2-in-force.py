#!/usr/bin/env python3
#
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# pqai2 is in force for a block only where pqai is active for it too. Every rule of pqai2 asks
# Pqai2InForceAfter() or Pqai2InForceHeight(), and only these two functions ask for the
# version bits state or the activation height of DEPLOYMENT_PQAI2.
#
# So that no other code reads the deployment's own state, by a call or through a variable, every
# line outside the tests that names DEPLOYMENT_PQAI2 has to be listed here: the lines of the two
# functions, the definition of the deployment and of its parameters, and the RPC code that reports
# it. A new line that names the deployment fails until it is added to the list, which is the
# moment to ask whether it should call one of the two functions instead. A deployment reached by
# arithmetic on another one, or by a loop over all of them, is not seen.

import re
import subprocess
import sys

DEPLOYMENT = "DEPLOYMENT_PQAI2"

# Lines that may name the deployment, without their indentation, and how often each occurs
ALLOWED_LINES = {
    "src/chainparams.cpp": {
        "if (consensus.vDeployments[Consensus::DEPLOYMENT_PQAI2].nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE) return;": 1,
    },
    "src/consensus/params.h": {
        "DEPLOYMENT_PQAI2,       // Deployment of the second set of post-quantum / post-AI changes": 1,
    },
    "src/rpc/blockchain.cpp": {
        "if (id == Consensus::DEPLOYMENT_PQAI2) {": 1,
        "Consensus::DEPLOYMENT_PQAI2,": 1,
    },
    "src/rpc/mining.cpp": {
        "if (pos == Consensus::DEPLOYMENT_PQAI2 && state == ThresholdState::ACTIVE && !Pqai2InForceAfter(pindexPrev, chainman)) {": 1,
        "const bool with_witnesses{setClientRules.contains(VersionBitsDeploymentInfo[Consensus::DEPLOYMENT_PQAI2].name)};": 1,
        "aRules.push_back((pos == Consensus::DEPLOYMENT_PQAI2 && has_witnesses ? \"!\" : \"\") + gbt_vb_name(pos));": 1,
    },
    "src/validation.cpp": {
        "return DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_PQAI2) &&": 1,
        "return std::max(cache.StateSinceHeight(pindexPrev, consensus, Consensus::DEPLOYMENT_PQAI2),": 1,
    },
}
# A chain's parameters of the deployment, any number of times
ALLOWED_PATTERNS = {
    "src/kernel/chainparams.cpp": re.compile(r"consensus\.vDeployments\[Consensus::DEPLOYMENT_PQAI2\]\.\w+ = [^;]*;( *//.*)?"),
}

EXCLUDED = [
    ":(exclude)src/bench",
    ":(exclude)src/qt/test",
    ":(exclude)src/test",
    ":(exclude)src/wallet/test",
]


def main():
    grep = subprocess.run(
        ["git", "grep", "-n", "-w", "-e", DEPLOYMENT, "--", "src", *EXCLUDED],
        stdout=subprocess.PIPE, text=True, encoding="utf8", check=False,
    )
    if grep.returncode > 1:
        sys.exit(grep.returncode)

    exit_code = 0
    seen = {}
    for found in grep.stdout.splitlines():
        path, number, line = found.split(":", 2)
        line = line.strip()
        pattern = ALLOWED_PATTERNS.get(path)
        if pattern and pattern.fullmatch(line):
            continue
        seen[(path, line)] = seen.get((path, line), 0) + 1
        if seen[(path, line)] > ALLOWED_LINES.get(path, {}).get(line, 0):
            print(f"{path}:{number} names {DEPLOYMENT}. pqai2 is in force only where pqai is active too: use "
                  f"Pqai2InForceAfter() or Pqai2InForceHeight(), or list the line in {sys.argv[0]} if it does "
                  f"not read the deployment's state.")
            exit_code = 1
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
