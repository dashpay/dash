#!/usr/bin/env bash
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Replay all Dash Core fuzz targets against bitcoin-core/qa-assets and
# dashpay/qa-assets corpora using test/fuzz/test_runner.py.
#
# Local usage:
#   FUZZ_BUILD_DIR=build-fuzz ./ci/dash/test_fuzz.sh
#   FUZZ_BUILD_DIR=build-fuzz FUZZ_CORPUS_DIR=/path/to/corpus ./ci/dash/test_fuzz.sh

export LC_ALL=C.UTF-8

set -euo pipefail

BUILD_TARGET="${BUILD_TARGET:-linux64_fuzz}"
FUZZ_BUILD_DIR="${FUZZ_BUILD_DIR:-build-ci/dashcore-${BUILD_TARGET}}"
BITCOIN_QA_ASSETS_REPO="${BITCOIN_QA_ASSETS_REPO:-https://github.com/bitcoin-core/qa-assets.git}"
BITCOIN_QA_ASSETS_REF="${BITCOIN_QA_ASSETS_REF:-main}"
DASH_QA_ASSETS_REPO="${DASH_QA_ASSETS_REPO:-https://github.com/dashpay/qa-assets.git}"
DASH_QA_ASSETS_REF="${DASH_QA_ASSETS_REF:-master}"
JOBS="${FUZZ_JOBS:-$(nproc)}"

TMP_DIR=""
trap 'if [ -n "${TMP_DIR}" ]; then rm -rf "${TMP_DIR}"; fi' EXIT

if [ -n "${GITHUB_ACTIONS:-}" ]; then
  git config --global --add safe.directory "${PWD}"
fi

python3 -m unittest discover -s contrib/fuzz -p 'test_*.py' -v

if [ -n "${BUNDLE_KEY:-}" ]; then
  ./ci/dash/bundle-artifacts.sh extract
fi

FUZZ_BIN="${FUZZ_BUILD_DIR}/src/test/fuzz/fuzz"
if [ ! -x "${FUZZ_BIN}" ]; then
  echo "ERROR: fuzz binary not found or not executable at ${FUZZ_BIN}" >&2
  exit 1
fi

CONFIG_INI="${FUZZ_BUILD_DIR}/test/config.ini"
if [ -f "${CONFIG_INI}" ]; then
  # Point config.ini at this checkout in case build and test used different runner paths.
  FUZZ_BUILD_ABS="$(cd "${FUZZ_BUILD_DIR}" && pwd)"
  sed -i "s|^SRCDIR=.*|SRCDIR=${PWD}|; s|^BUILDDIR=.*|BUILDDIR=${FUZZ_BUILD_ABS}|" "${CONFIG_INI}"
fi

CORPUS_DIR="${FUZZ_CORPUS_DIR:-}"
if [ -z "${CORPUS_DIR}" ]; then
  TMP_DIR="$(mktemp -d)"
  git clone --depth 1 --branch "${BITCOIN_QA_ASSETS_REF}" "${BITCOIN_QA_ASSETS_REPO}" "${TMP_DIR}/btc-qa"
  git clone --depth 1 --branch "${DASH_QA_ASSETS_REF}" "${DASH_QA_ASSETS_REPO}" "${TMP_DIR}/dash-qa"
  CORPUS_DIR="${TMP_DIR}/fuzz-corpus"
  mkdir -p "${CORPUS_DIR}"
  cp -r "${TMP_DIR}/btc-qa/fuzz_corpora/." "${CORPUS_DIR}/"
  cp -r "${TMP_DIR}/dash-qa/fuzz_corpora/." "${CORPUS_DIR}/"
fi

FUZZ_BIN_ABS="$(cd "$(dirname "${FUZZ_BIN}")" && pwd)/$(basename "${FUZZ_BIN}")"
DASHFUZZ="${FUZZ_BIN_ABS}" \
  python3 "${FUZZ_BUILD_DIR}/test/fuzz/test_runner.py" -j"${JOBS}" "${CORPUS_DIR}" "$@"
