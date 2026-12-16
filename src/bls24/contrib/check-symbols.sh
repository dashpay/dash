#!/usr/bin/env bash
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Fails if the static library defines an external symbol outside its names: bls24_ for the C
# interface and for RELIC (whose symbols carry the label bls24_relic_), and the namespace bls24
# for C++. Weak symbols (template instantiations, inline functions) are left out. For ELF
# objects, with GNU nm:
#
#   contrib/check-symbols.sh build/libbls24.a
export LC_ALL=C
set -e
if [ $# -ne 1 ]; then
  echo "usage: $0 <libbls24.a>" >&2
  exit 1
fi
symbols="$(nm -g --defined-only "$1")"
defined="$(awk 'NF == 3 && $2 !~ /^[WVu]$/ { print $3 }' <<<"$symbols")"
if ! grep -q '^bls24_' <<<"$defined"; then
  echo "$1: no symbol of the C interface, so not the library" >&2
  exit 1
fi
outside="$(grep -Ev '^(bls24_|_ZN5bls24|_ZNK5bls24)' <<<"$defined" | sort -u || true)"
if [ -n "$outside" ]; then
  echo "$1 defines symbols outside bls24_ and the namespace bls24:" >&2
  echo "$outside" >&2
  exit 1
fi
echo "every external symbol of $1 is bls24_ or in the namespace bls24"
