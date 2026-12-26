#!/usr/bin/env bash
# Copyright (c) 2018-2025 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# This script is executed inside the builder image

export LC_ALL=C.UTF-8

set -e

PASS_ARGS="$*"

source ./ci/dash/matrix.sh

if [ "$RUN_FUNCTIONAL_TESTS" != "true" ]; then
  echo "Skipping integration tests"
  exit 0
fi

echo "System info: $(uname --kernel-name --kernel-release)"

if [ -z "$NO_DEPENDS" ]; then
  export LD_LIBRARY_PATH=$DEPENDS_DIR/$HOST/lib
fi

if [ "$DOWNLOAD_PREVIOUS_RELEASES" = "true" ]; then
  echo "Downloading previous releases..."
  # shellcheck disable=SC2086
  ./test/get_previous_releases.py --target-dir "$PREVIOUS_RELEASES_DIR"
fi

cd "build-ci/dashcore-$BUILD_TARGET"

if [ -n "${CI_LIMIT_STACK_SIZE}" ]; then
  # Upstream uses 512, which segfaults dashd during test framework startup.
  ulimit -s 1024
fi

if [ "$SOCKETEVENTS" = "" ]; then
  # Let's switch socketevents mode to some random mode
  R=$((RANDOM%3))
  if [ "$R" == "0" ]; then
    SOCKETEVENTS="select"
  elif [ "$R" == "1" ]; then
    SOCKETEVENTS="poll"
  else
    SOCKETEVENTS="epoll"
  fi
fi
echo "Using socketevents mode: $SOCKETEVENTS"
EXTRA_ARGS="--dashd-arg=-socketevents=$SOCKETEVENTS"

# parses TEST_RUNNER_EXTRA as an array which allows for multiple arguments such as TEST_RUNNER_EXTRA='--exclude "rpc_bind.py --ipv6"'
eval "TEST_RUNNER_EXTRA=($TEST_RUNNER_EXTRA)"
set +e
# shellcheck disable=SC2086
./test/functional/test_runner.py --ci --attempts=3 --ansi --combinedlogslen=4000 --timeout-factor="${TEST_RUNNER_TIMEOUT_FACTOR}" --jobs="${FUNCTIONAL_TEST_JOBS:-${TEST_RUNNER_JOBS:-4}}" "${TEST_RUNNER_EXTRA[@]}" --failfast --tmpdir="$(pwd)/testdatadirs" $PASS_ARGS $EXTRA_ARGS
RESULT=$?
set -e

# Passing tests remove their datadirs, so what is left belongs to failed attempts
# and to tests that --failfast interrupted.
echo "Collecting logs..."
cd testdatadirs
find . -type f \( -name debug.log -o -name test_framework.log -o -path '*/stdout/*' -o -path '*/stderr/*' \) -print0 |
  while IFS= read -r -d '' f; do
    # Drop the test runner's own directory, ./test_runner_*/
    d="../../../testlogs/$(dirname "${f#./*/}")"
    mkdir -p "$d"
    # An interrupted test may still be running and remove its files
    mv "$f" "$d/" || true
  done

exit $RESULT
