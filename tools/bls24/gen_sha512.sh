#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Writes build/{elf,coff,mach-o}/sha512-* from sha512-x86_64.pl and
# sha512-armv8.pl, as build/refresh.sh does for the assembly of BLS12-381.
#
#   sh gen_sha512.sh [DIR]
#
# The two scripts print through blst's own translators, x86_64-xlate.pl and
# arm-xlate.pl. This branch has no src/asm, but its history does: they are
# taken from v0.3.17. Without the history, in a shallow clone, give a DIR
# that has them, that is src/asm of a checkout of supranational/blst.

set -e

PERL=${PERL:-perl}
V0_3_17=54e6e55674722fc2797ebb4bbb71b26d881eb4b8

tmp=`mktemp -d`
trap 'rm -rf "${tmp:?}"' 0

for xlate in x86_64-xlate.pl arm-xlate.pl; do
    if [ -n "$1" ]; then
        cp "$1/$xlate" "$tmp/"
    else
        git -C "`dirname "$0"`" show $V0_3_17:src/asm/$xlate > "$tmp/$xlate"
    fi
done

cd "`dirname "$0"`"
cp sha512-x86_64.pl sha512-armv8.pl "$tmp/"
cd ../../build

${PERL} "$tmp/sha512-x86_64.pl" elf     > elf/sha512-x86_64.s
${PERL} "$tmp/sha512-x86_64.pl" mingw64 > coff/sha512-x86_64.s
${PERL} "$tmp/sha512-x86_64.pl" macosx  > mach-o/sha512-x86_64.s
${PERL} "$tmp/sha512-armv8.pl" linux64  > elf/sha512-armv8.S
${PERL} "$tmp/sha512-armv8.pl" coff64   > coff/sha512-armv8.S
${PERL} "$tmp/sha512-armv8.pl" ios64    > mach-o/sha512-armv8.S
