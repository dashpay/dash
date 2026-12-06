#!/usr/bin/env bash
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Fails if VERSIONS does not describe the tree it is in: the hash of the vector manifest, the
# manifest of the frozen vector suite, the recorded transcript hash, the library version in the
# sources, the version of RELIC, and, where the history is there to look at, the commit that relic/
# was last taken from.
export LC_ALL=C
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
value() { sed -n "s/^$1 //p" "$ROOT/VERSIONS"; }
failed=0
# The manifest of the frozen vector suite, format 1. Changing it is changing the format.
FROZEN_MANIFEST=4c06839c1b42e7cd38cc648b123ecf4946ac84214c97737a27ac07a23e03cdc6
check() {
  if [ "$2" = "$3" ]; then
    echo "ok      $1 $2"
  else
    echo "FAILED  $1: VERSIONS has '$2', the tree has '$3'"
    failed=1
  fi
}
check vectors_manifest_sha256 "$(value vectors_manifest_sha256)" "$(sha256sum "$ROOT/vectors/MANIFEST.json" | cut -d' ' -f1)"
check vectors_frozen "$FROZEN_MANIFEST" "$(value vectors_frozen)"
check vectors_frozen "$FROZEN_MANIFEST" "$(sha256sum "$ROOT/vectors/MANIFEST.json" | cut -d' ' -f1)"
check kat_transcript_sha256 "$(value kat_transcript_sha256)" "$(cat "$ROOT/kat/transcript.sha256")"
check library "$(value library)" "$(sed -n 's/^const char\* bls24_version(void) { return "\(.*\)"; }$/\1/p' "$ROOT/src/bls24_c.cpp")"
check library "$(value library)" "$(sed -n 's/^  VERSION \([0-9.]*\)$/\1/p' "$ROOT/CMakeLists.txt")"
check relic_upstream_base "$(value relic_upstream_base | cut -d' ' -f1)" "$(sed -n 's/^#define RLC_VERSION "\(.*\)"$/\1/p' "$ROOT/config/relic_conf.h")"
if git -C "$ROOT" rev-parse --show-toplevel >/dev/null 2>&1 && [ "$(git -C "$ROOT" rev-parse --show-toplevel)" = "$ROOT" ]; then
  split="$(git -C "$ROOT" log --grep='^git-subtree-dir: relic/*$' --format=%b -1 | sed -n 's/^git-subtree-split: //p')"
  if [ -n "$split" ]; then
    check relic_subtree_commit "$(value relic_subtree_commit)" "$split"
  fi
fi
exit $failed
