#!/usr/bin/env bash
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Compiles, without generating code, the library's own sources for a host of 32 bits, where
# the arithmetic on secrets is in words of 32 bits (include/bls24/fr.h).
#
#   contrib/check-32bit.sh [compiler] [flags]
#
# The compiler defaults to g++ with -m32, which needs the multilib packages; for another
# target: contrib/check-32bit.sh arm-linux-gnueabihf-g++
export LC_ALL=C
set -e
if [ $# -eq 0 ]; then
  COMPILER=(g++ -m32)
else
  COMPILER=("$@")
fi
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INCLUDES=("-I$ROOT/include" "-I$ROOT" "-isystem" "$ROOT/config" "-isystem" "$ROOT/relic/include" "-isystem" "$ROOT/relic/include/low")
if "${COMPILER[@]}" -dM -E -x c++ /dev/null | grep -q __SIZEOF_INT128__; then
  echo "$0: this compiler has an integer of 128 bits: it is not one for a host of 32 bits" >&2
  exit 1
fi
failed=0
for source in "$ROOT"/src/*.cpp "$ROOT"/vectors/reproduce.cpp "$ROOT"/test/bls24_tests.cpp "$ROOT"/fuzz/*.cpp; do
  if "${COMPILER[@]}" -std=c++20 -fsyntax-only -Wall -Werror -DBLS24_FUZZ_TARGET=bls24_decode_g1 "${INCLUDES[@]}" "$source"; then
    echo "ok      ${source#"$ROOT"/}"
  else
    echo "FAILED  ${source#"$ROOT"/}"
    failed=1
  fi
done
exit $failed
