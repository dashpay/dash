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
  BUILD_DIR="build-ci/dashcore-${BUILD_TARGET}"
  list_contents() {
    find "${BUILD_DIR}/test" -print0
    if [ "${BUILD_TARGET}" = "linux64_fuzz" ]; then
      printf '%s\0' "${BUILD_DIR}/src/test/fuzz/fuzz"
    else
      # The binaries that test/functional/test_framework/test_framework.py runs
      printf '%s\0' "${BUILD_DIR}/src/"{dashd,dash-cli,dash-util}
      if [ "${BUILD_TARGET}" != "linux64_nowallet" ]; then
        printf '%s\0' "${BUILD_DIR}/src/dash-wallet"
      fi
    fi
    if [ "${BUILD_TARGET}" = "linux64_multiprocess" ]; then
      # The lint job consumes the compilation database and generated sources. It
      # runs in the directories the database names, even those without sources.
      printf '%s\0' "${BUILD_DIR}/compile_commands.json"
      find "${BUILD_DIR}/src" \( -type d -o -type f -regex '.*\.\(h\|inc\|moc\|c\|cpp\|c\+\+\)' -not -name 'qrc_*.cpp' \) -print0
    fi
  }
  if [ "${BUILD_TARGET}" = "linux64_multiprocess" ]; then
    test -s "${BUILD_DIR}/compile_commands.json"
  fi

  list_contents | tar --use-compress-program="zstd -T0 -5" -cf "${OUTPUT_ARCHIVE}" --no-recursion --null -T -;
elif [ "${VERB}" = "extract" ]; then
  tar --use-compress-program="unzstd" -xf "${OUTPUT_ARCHIVE}";
else
  echo "${SH_NAME}: Generic error";
  exit 1;
fi
