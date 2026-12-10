#!/usr/bin/env bash
# Copyright (c) 2024-2025 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

export LC_ALL=C.UTF-8

set -eo pipefail

SH_NAME="$(basename "${0}")"
VERB="${1}"

if [ -z "${BUILD_TARGET}" ]; then
  echo "${SH_NAME}: BUILD_TARGET not defined, cannot continue!";
  exit 1;
elif [ -z "${BUNDLE_KEY}" ]; then
  echo "${SH_NAME}: BUNDLE_KEY not defined, cannot continue!";
  exit 1;
elif  [ ! "$(command -v zstd)" ]; then
  echo "${SH_NAME}: zstd not found, cannot continue!";
  exit 1;
elif [ -z "${VERB}" ]; then
  echo "${SH_NAME}: Verb missing, acceptable values 'create' or 'extract'";
  exit 1;
elif [ "${VERB}" != "create" ] && [ "${VERB}" != "extract" ]; then
  echo "${SH_NAME}: Invalid verb '${VERB}', expected 'create' or 'extract'";
  exit 1;
fi

OUTPUT_ARCHIVE="${BUNDLE_KEY}.tar.zst"
if [ -f "${OUTPUT_ARCHIVE}" ] && [ "${VERB}" = "create" ]; then
  echo "${SH_NAME}: ${OUTPUT_ARCHIVE} already exists, cannot continue!";
  exit 1;
elif [ ! -f "${OUTPUT_ARCHIVE}" ] && [ "${VERB}" = "extract" ]; then
  echo "${SH_NAME}: ${OUTPUT_ARCHIVE} missing, cannot continue!";
  exit 1;
fi

if [ "${VERB}" = "create" ]; then
  EXCLUSIONS=(
    "*.a"
    "*.o"
    ".deps"
    ".libs"
    # Test binaries that only the unit tests, run before bundling, need
    "src/bench/bench_dash"
    "src/bench/bench_dash.exe"
    "src/qt/test/test_dash-qt"
    "src/qt/test/test_dash-qt.exe"
    "src/test/bls24_kat"
    "src/test/bls24_kat.exe"
    "src/test/bls24_unit_tests"
    "src/test/bls24_unit_tests.exe"
    "src/test/bls24_vector_tests"
    "src/test/bls24_vector_tests.exe"
    "src/test/fuzz/fuzz.exe"
    "src/test/test_dash"
    "src/test/test_dash.exe"
  )
  if [ "${BUILD_TARGET}" = "linux64_fuzz" ]; then
    test -x "build-ci/dashcore-${BUILD_TARGET}/src/test/fuzz/fuzz"
  else
    EXCLUSIONS+=("src/test/fuzz/fuzz")
  fi
  if [ "${BUILD_TARGET}" = "linux64_multiprocess" ]; then
    # The lint job consumes the compilation database and generated sources.
    test -s "build-ci/dashcore-${BUILD_TARGET}/compile_commands.json"
  fi
  EXCLUSIONS_ARG=""
  for excl in "${EXCLUSIONS[@]}"
  do
    EXCLUSIONS_ARG+=" --exclude=${excl}";
  done

  # shellcheck disable=SC2086
  tar ${EXCLUSIONS_ARG} --use-compress-program="zstd -T0 -5" -cf "${OUTPUT_ARCHIVE}" "build-ci";
elif [ "${VERB}" = "extract" ]; then
  tar --use-compress-program="unzstd" -xf "${OUTPUT_ARCHIVE}";
else
  echo "${SH_NAME}: Generic error";
  exit 1;
fi
