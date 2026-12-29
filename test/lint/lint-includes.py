#!/usr/bin/env python3
#
# Copyright (c) 2018-2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Check for duplicate includes.
# Guard against accidental introduction of new Boost dependencies.
# Check includes: Check for duplicate includes. Enforce bracket syntax includes.

import os
import re
import sys

from collections import defaultdict
from subprocess import check_output, CalledProcessError

from lint_ignore_dirs import SHARED_EXCLUDED_SUBTREES

EXCLUDED_DIRS = ("contrib/devtools/bitcoin-tidy/", *SHARED_EXCLUDED_SUBTREES)

EXPECTED_BOOST_INCLUDES = ["boost/date_time/posix_time/posix_time.hpp",
                           "boost/hana/for_each.hpp",
                           "boost/hana/tuple.hpp",
                           "boost/multi_index/detail/hash_index_iterator.hpp",
                           "boost/multi_index/hashed_index.hpp",
                           "boost/multi_index/identity.hpp",
                           "boost/multi_index/indexed_by.hpp",
                           "boost/multi_index/ordered_index.hpp",
                           "boost/multi_index/sequenced_index.hpp",
                           "boost/multi_index/tag.hpp",
                           "boost/multi_index_container.hpp",
                           "boost/operators.hpp",
                           "boost/pool/pool_alloc.hpp",
                           "boost/signals2/connection.hpp",
                           "boost/signals2/optional_last_value.hpp",
                           "boost/signals2/signal.hpp",
                           "boost/test/included/unit_test.hpp",
                           "boost/test/unit_test.hpp",
                           "boost/tuple/tuple.hpp",
                          ]

EXCLUDED_BOOST_DIRS = ("src/immer/",)


def get_toplevel():
    return check_output(["git", "rev-parse", "--show-toplevel"], text=True, encoding="utf8").rstrip("\n")


def get_includes():
    includes = defaultdict(list)
    try:
        lines = check_output(
            ["git", "grep", "-z", "--no-color", "--no-line-number", "--no-column",
             "-E", "^#include", "--", "*.cpp", "*.h"],
            text=True, encoding="utf8",
        ).splitlines()
    except CalledProcessError as e:
        if e.returncode != 1:
            raise
        return includes

    for line in lines:
        filename, include = line.split("\0", 1)
        includes[filename].append(include)
    return includes


def find_duplicate_includes(include_list):
    tempset = set()
    duplicates = set()

    for inclusion in include_list:
        if inclusion in tempset:
            duplicates.add(inclusion)
        else:
            tempset.add(inclusion)

    return duplicates


def main():
    exit_code = 0

    os.chdir(get_toplevel())

    included_cpps = []
    quote_syntax_inclusions = []
    boost_includes = set()
    checked_boosts = set()
    cpp_include = re.compile(r'^#include [<"][^>"]+\.cpp[>"]')
    for filename, include_list in get_includes().items():
        if filename.startswith("src/") and not filename.startswith(tuple(SHARED_EXCLUDED_SUBTREES)):
            duplicates = find_duplicate_includes(include_list)
            if duplicates:
                print(f"Duplicate include(s) in {filename}:")
                for duplicate in duplicates:
                    print(duplicate)
                print("")
                exit_code = 1

        for include in include_list:
            if cpp_include.match(include):
                included_cpps.append(f"{filename}:{include}")
            if include.startswith('#include "') and not filename.startswith(EXCLUDED_DIRS):
                quote_syntax_inclusions.append(f"{filename}:{include}")
            if include.startswith("#include <boost/"):
                boost_includes.add(include)
                if not filename.startswith(EXCLUDED_BOOST_DIRS):
                    checked_boosts.add(re.findall(r"<([^>]+)>", include)[0])

    if included_cpps:
        print("The following files #include .cpp files:")
        for included_cpp in included_cpps:
            print(included_cpp)
        print("")
        exit_code = 1

    # Guard against accidental introduction of new Boost dependencies
    extra_boosts = {boost for boost in checked_boosts
                    if not any(expected in boost for expected in EXPECTED_BOOST_INCLUDES)}

    if extra_boosts:
        for boost in extra_boosts:
            print(f"A new Boost dependency in the form of \"{boost}\" appears to have been introduced:")
            print(check_output(["git", "grep", boost, "--", "*.cpp", "*.h"], text=True, encoding="utf8"))
        exit_code = 1

    # Check if Boost dependencies are no longer used
    for expected_boost in EXPECTED_BOOST_INCLUDES:
        if not any(re.match(f"#include <{expected_boost}>", include) for include in boost_includes):
            print(f"Good job! The Boost dependency \"{expected_boost}\" is no longer used. "
                   "Please remove it from EXPECTED_BOOST_INCLUDES in test/lint/lint-includes.py "
                   "to make sure this dependency is not accidentally reintroduced.\n")
            exit_code = 1

    # Enforce bracket syntax includes
    if quote_syntax_inclusions:
        print("Please use bracket syntax includes (\"#include <foo.h>\") instead of quote syntax includes:")
        for quote_syntax_inclusion in quote_syntax_inclusions:
            print(quote_syntax_inclusion)
        exit_code = 1

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
