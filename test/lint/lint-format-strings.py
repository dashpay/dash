#!/usr/bin/env python3
#
# Copyright (c) 2018-2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#

"""
Lint format strings: This program checks that the number of arguments passed
to a variadic format string function matches the number of format specifiers
in the format string.
"""

import subprocess
import re
import sys

FUNCTION_NAMES_AND_NUMBER_OF_LEADING_ARGUMENTS = [
    'FatalErrorf,0',
    'fprintf,1',
    'tfm::format,1',  # Assuming tfm::::format(std::ostream&, ...
    'LogConnectFailure,1',
    'LogError,0',
    'LogWarning,0',
    'LogInfo,0',
    'LogDebug,1',
    'LogTrace,1',
    'LogPrint,1',
    'LogPrintf,0',
    'LogPrintfCategory,1',
    'LogPrintLevel,2',
    'printf,0',
    'snprintf,2',
    'sprintf,1',
    'strprintf,0',
    'vfprintf,1',
    'vprintf,1',
    'vsnprintf,1',
    'vsprintf,1',
    'WalletLogPrintf,0',
]
RUN_LINT_FILE = 'test/lint/run-lint-format-strings.py'

def check_doctest():
    command = [
        sys.executable,
        '-m',
        'doctest',
        RUN_LINT_FILE,
    ]
    try:
        subprocess.run(command, check = True)
    except subprocess.CalledProcessError:
        sys.exit(1)

def get_matching_files(function_names):
    command = ['git', 'grep', '--full-name', '-l']
    for function_name in function_names:
        command.extend(['-e', function_name])
    command.extend(['--', '*.c', '*.cpp', '*.h'])
    try:
        return subprocess.check_output(command, stderr=subprocess.STDOUT).decode('utf-8').splitlines()
    except subprocess.CalledProcessError as e:
        if e.returncode == 1:
            return []
        print(e.output.decode('utf-8'), end='')
        sys.exit(1)

def main():
    check_doctest()
    matching_files = [
        matching_file for matching_file in get_matching_files([s.split(',')[0] for s in FUNCTION_NAMES_AND_NUMBER_OF_LEADING_ARGUMENTS])
        if not re.search('^src/(blst|bls24|leveldb|secp256k1|minisketch|mldsa-native|slhdsa-c|tinyformat|test/fuzz/strprintf.cpp|clientversion.cpp)|contrib/devtools/bitcoin-tidy/example_logprintf.cpp', matching_file)
    ]
    matching_files.sort()
    try:
        subprocess.run([
            sys.executable,
            RUN_LINT_FILE,
            *sum((["--function", spec] for spec in FUNCTION_NAMES_AND_NUMBER_OF_LEADING_ARGUMENTS), []),
            '--files',
            *matching_files,
        ], check=True)
    except subprocess.CalledProcessError:
        sys.exit(1)

if __name__ == '__main__':
    main()
