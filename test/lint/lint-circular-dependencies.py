#!/usr/bin/env python3
#
# Copyright (c) 2020-2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Check for circular dependencies

import os
import re
import subprocess
import sys

EXPECTED_BITCOIN_CIRCULAR_DEPENDENCIES = (
    "chainparamsbase -> common/args -> chainparamsbase",
    "node/blockstorage -> validation -> node/blockstorage",
    "node/utxo_snapshot -> validation -> node/utxo_snapshot",
    "qt/addresstablemodel -> qt/walletmodel -> qt/addresstablemodel",
    "qt/recentrequeststablemodel -> qt/walletmodel -> qt/recentrequeststablemodel",
    "qt/transactiontablemodel -> qt/walletmodel -> qt/transactiontablemodel",
    "wallet/pqscriptpubkeyman -> wallet/walletdb -> wallet/pqscriptpubkeyman",
    "wallet/wallet -> wallet/walletdb -> wallet/wallet",
    "kernel/coinstats -> validation -> kernel/coinstats",

    # Temporary, removed in followup https://github.com/bitcoin/bitcoin/pull/24230
    "index/base -> node/context -> net_processing -> index/blockfilterindex -> index/base",
    "index/base -> node/context -> net_processing -> index/txindex -> index/base",
)

EXPECTED_DASH_CIRCULAR_DEPENDENCIES = (
    "index/addressindex -> index/base -> node/context -> index/addressindex",
    "index/base -> node/context -> index/spentindex -> index/base",
    "index/base -> node/context -> index/timestampindex -> index/base",
    "index/base -> node/context -> index/govcollateralindex -> index/base",
    "banman -> common/bloom -> evo/assetlocktx -> llmq/quorumsman -> llmq/blockprocessor -> net -> banman",
    "blockfilter -> evo/specialtx_filter -> evo/assetlocktx -> node/blockstorage -> kernel/chain -> interfaces/chain.h -> blockfilter",
    "coinjoin/client -> coinjoin/util -> wallet/wallet -> psbt -> node/transaction -> net_processing -> coinjoin/walletman -> coinjoin/client",
    "common/bloom -> evo/assetlocktx -> llmq/commitment -> evo/deterministicmns -> evo/simplifiedmns -> merkleblock -> common/bloom",
    "common/bloom -> evo/assetlocktx -> llmq/quorumsman -> llmq/blockprocessor -> net -> common/bloom",
    "consensus/tx_verify -> evo/assetlocktx -> llmq/commitment -> validation -> consensus/tx_verify",
    "consensus/tx_verify -> evo/assetlocktx -> llmq/commitment -> validation -> txmempool -> consensus/tx_verify",
    "evo/assetlocktx -> llmq/commitment -> validation -> evo/assetlocktx",
    "evo/assetlocktx -> llmq/commitment -> validation -> txmempool -> evo/assetlocktx",
    "evo/cbtx -> llmq/blockprocessor -> validation -> evo/cbtx",
    "evo/creditpool -> validation -> evo/creditpool",
    "evo/creditpool -> validation -> evo/snapshot -> evo/creditpool",
    "evo/deterministicmns -> node/blockstorage -> validation -> evo/deterministicmns",
    "evo/deterministicmns -> node/blockstorage -> validation -> masternode/payments -> evo/deterministicmns",
    "evo/deterministicmns -> node/blockstorage -> validation -> txmempool -> evo/deterministicmns",
    "evo/evochainstate -> validation -> evo/evochainstate",
    "evo/mnhftx -> llmq/commitment -> validation -> evo/mnhftx",
    "evo/smldiff -> llmq/blockprocessor -> llmq/utils -> llmq/snapshot -> evo/smldiff",
    "evo/snapshot -> llmq/commitment -> validation -> evo/snapshot",
    "evo/creditpool -> validation -> evo/specialtxman -> evo/creditpool",
    "evo/specialtxman -> llmq/blockprocessor -> validation -> evo/specialtxman",
    "instantsend/instantsend -> node/blockstorage -> validation -> instantsend/instantsend",
    "instantsend/instantsend -> node/blockstorage -> validation -> txmempool -> instantsend/instantsend",
    "llmq/blockprocessor -> llmq/utils -> llmq/snapshot -> llmq/blockprocessor",
    "llmq/commitment -> llmq/utils -> llmq/snapshot -> llmq/commitment",
    "net -> netmessagemaker -> net",
    "netaddress -> netbase -> netaddress",
    "qt/bitcoinaddressvalidator -> qt/guiutil -> qt/bitcoinaddressvalidator",
    "qt/clientfeeds -> qt/clientmodel -> qt/clientfeeds",
    "qt/guiutil -> qt/qvalidatedlineedit -> qt/guiutil",
    "wallet/coinjoin -> wallet/receive -> wallet/coinjoin",
)

EXPECTED_CIRCULAR_DEPENDENCIES = EXPECTED_BITCOIN_CIRCULAR_DEPENDENCIES + EXPECTED_DASH_CIRCULAR_DEPENDENCIES

CODE_DIR = "src"


def main():
    circular_dependencies = []
    exit_code = 0

    os.chdir(CODE_DIR)
    files = subprocess.check_output(
        ['git', 'ls-files', '--', '*.h', '*.cpp'],
        text=True,
    ).splitlines()

    command = [sys.executable, "../contrib/devtools/circular-dependencies.py", *files]
    dependencies_output = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        text=True,
    )

    for dependency_str in dependencies_output.stdout.rstrip().split("\n"):
        circular_dependencies.append(
            re.sub("^Circular dependency: ", "", dependency_str)
        )

    # Check for an unexpected dependencies
    for dependency in circular_dependencies:
        if dependency not in EXPECTED_CIRCULAR_DEPENDENCIES:
            exit_code = 1
            print(
                f'A new circular dependency in the form of "{dependency}" appears to have been introduced.\n',
                file=sys.stderr,
            )

    # Check for missing expected dependencies
    for expected_dependency in EXPECTED_CIRCULAR_DEPENDENCIES:
        if expected_dependency not in circular_dependencies:
            exit_code = 1
            print(
                f'Good job! The circular dependency "{expected_dependency}" is no longer present.',
            )
            print(
                f"Please remove it from EXPECTED_CIRCULAR_DEPENDENCIES in {__file__}",
            )
            print(
                "to make sure this circular dependency is not accidentally reintroduced.\n",
            )

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
