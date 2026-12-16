#!/usr/bin/env bash
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Builds the known-answer harness of the library (kat.cpp) with RELIC for one host, outside
# the build system, so that it can be built with a cross compiler and run under an emulator.
# For a big-endian host:
#
#   kat/build.sh powerpc64-linux-gnu- /tmp/kat-ppc64 && qemu-ppc64 /tmp/kat-ppc64/kat
#
# With an empty prefix it builds for the machine it runs on. Flags after the directory go to
# every compiler and linker call, which is how a 32-bit build is made with a multilib compiler:
#
#   kat/build.sh "" /tmp/kat-i686 -m32 && /tmp/kat-i686/kat
#   kat/build.sh arm-linux-gnueabihf- /tmp/kat-arm && qemu-arm /tmp/kat-arm/kat
#
# The compilers are ${PREFIX}gcc and ${PREFIX}g++ unless CC and CXX are set. The program is
# linked statically except for a target that has no static C library (macOS), or when
# KAT_STATIC=0 is set.
#
# `kat --transcript` prints every result of a fixed run of the library instead; two hosts agree
# if what they print is the same bytes. kat/transcript.sha256 is the SHA-256 of those bytes.
export LC_ALL=C
set -e
PREFIX=$1
OUT=$2
if [ -z "$OUT" ]; then
  echo "usage: $0 <prefix of the compiler, or \"\"> <output directory> [compiler flags]" >&2
  exit 1
fi
shift 2
FLAGS=("$@")
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
CC="${CC:-${PREFIX}gcc}"
CXX="${CXX:-${PREFIX}g++}"
mkdir -p "$OUT"
"$ROOT/reference/reference.py" | "$HERE/gen_vectors.py" > "$OUT/vectors.inc"

# The sources are those of cmake/sources.cmake, the one list
# shellcheck disable=SC2016
mapfile -t SOURCES < <(sed -n 's|^  ${BLS24_SOURCE_DIR}/\(relic/src/.*\.c\)$|\1|p' "$ROOT/cmake/sources.cmake")
if [ "${#SOURCES[@]}" -lt 100 ]; then
  echo "$0: could not read the list of sources from cmake/sources.cmake" >&2
  exit 1
fi
INCLUDES=("-I$ROOT/include" "-I$ROOT/config" "-I$ROOT/relic/include" "-I$ROOT/relic/include/low" "-I$ROOT/relic/src/tmpl")
n=0
for source in "${SOURCES[@]}"; do
  n=$((n + 1))
  "$CC" "${FLAGS[@]}" -std=gnu99 -O2 -w "${INCLUDES[@]}" -c "$ROOT/$source" -o "$OUT/relic_$n.o"
done
for source in src/bls24.cpp src/cleanse.cpp kat/kat.cpp; do
  "$CXX" "${FLAGS[@]}" -std=c++20 -O2 -w -I"$OUT" "${INCLUDES[@]}" -c "$ROOT/$source" -o "$OUT/$(basename "$source" .cpp).o"
done
STATIC=(-static)
case "$("$CC" "${FLAGS[@]}" -dumpmachine)" in
  *darwin*|*apple*) STATIC=() ;;
esac
if [ "${KAT_STATIC:-1}" = 0 ]; then
  STATIC=()
fi
"$CXX" "${FLAGS[@]}" "${STATIC[@]}" -o "$OUT/kat" "$OUT"/kat.o "$OUT"/bls24.o "$OUT"/cleanse.o "$OUT"/relic_*.o -lpthread
echo "built $OUT/kat"
