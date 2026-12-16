#!/usr/bin/env bash
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Run plateau-aware fuzz corpus expansion over a rotating shard of Dash fuzz
# targets and package only the changed minimized target directories.
#
# Local usage:
#   FUZZ_BUILD_DIR=build-fuzz EXPANSION_BUDGET_SEC=120 ./ci/dash/expand_fuzz_corpus.sh

export LC_ALL=C.UTF-8

set -euo pipefail

BUILD_TARGET="${BUILD_TARGET:-linux64_fuzz}"
FUZZ_BUILD_DIR="${FUZZ_BUILD_DIR:-build-ci/dashcore-${BUILD_TARGET}}"
DASH_QA_ASSETS_REPO="${DASH_QA_ASSETS_REPO:-https://github.com/dashpay/qa-assets.git}"
DASH_QA_ASSETS_REF="${DASH_QA_ASSETS_REF:-master}"
EXPANSION_BUDGET_SEC="${EXPANSION_BUDGET_SEC:-2400}"
SHARD_COUNT="${FUZZ_SHARD_COUNT:-3}"
SHARD_INDEX="${FUZZ_SHARD_INDEX:-$(( 10#$(date -u +%j) % SHARD_COUNT ))}"
JOBS="${FUZZ_JOBS:-$(nproc)}"
OUT_DIR="${FUZZ_EXPAND_OUT_DIR:-/tmp/fuzz-expand}"
FILTER_REGEX="${FUZZ_FILTER_REGEX:-^(blocksize|cbtx_payload|dkg_message_framing|dash_|bls_|asset_|credit_pool|ranges_set|chainlock_|coinjoin_|deterministic_mn|governance_|instantsend_|llmq_|process_message_dash|proof_merkle|protx_|quorum_proof|simplified_mn|special_tx|adaptive_blocksize|evo_snapshot)}"

TMP_DIR=""
trap 'if [ -n "${TMP_DIR}" ]; then rm -rf "${TMP_DIR}"; fi' EXIT

if [ -n "${GITHUB_ACTIONS:-}" ]; then
  git config --global --add safe.directory "${PWD}"
fi

if [ -n "${BUNDLE_KEY:-}" ]; then
  ./ci/dash/bundle-artifacts.sh extract
fi

FUZZ_BIN="${FUZZ_BUILD_DIR}/src/test/fuzz/fuzz"
if [ ! -x "${FUZZ_BIN}" ]; then
  echo "ERROR: fuzz binary not found or not executable at ${FUZZ_BIN}" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
CRASH_DIR="${OUT_DIR}/crashes"
REPORT_JSON="${OUT_DIR}/report.json"
SUMMARY_MD="${OUT_DIR}/summary.md"
DELTA_ARCHIVE="${OUT_DIR}/fuzz-corpus-delta.tar.gz"
rm -rf "${CRASH_DIR}" "${REPORT_JSON}" "${SUMMARY_MD}" "${DELTA_ARCHIVE}"
mkdir -p "${CRASH_DIR}"

TMP_DIR="$(mktemp -d)"
DASH_QA_DIR="${TMP_DIR}/dash-qa"
git clone --depth 1 --branch "${DASH_QA_ASSETS_REF}" "${DASH_QA_ASSETS_REPO}" "${DASH_QA_DIR}"
BASE_SHA="$(git -C "${DASH_QA_DIR}" rev-parse HEAD)"

echo "Running Dash corpus expansion shard ${SHARD_INDEX}/${SHARD_COUNT} (budget=${EXPANSION_BUDGET_SEC}s)"
set +e
python3 contrib/fuzz/fuzz_expand.py \
  --fuzz-bin "${FUZZ_BIN}" \
  --src-dir "${PWD}" \
  --corpus-dir "${DASH_QA_DIR}/fuzz_corpora" \
  --crash-dir "${CRASH_DIR}" \
  --filter-regex "${FILTER_REGEX}" \
  --shard-index "${SHARD_INDEX}" \
  --shard-count "${SHARD_COUNT}" \
  --jobs "${JOBS}" \
  --total-budget-sec "${EXPANSION_BUDGET_SEC}" \
  --report-json "${REPORT_JSON}" \
  --summary-md "${SUMMARY_MD}"
EXPAND_RC=$?
set -e

if [ -f "${SUMMARY_MD}" ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "${SUMMARY_MD}" >> "${GITHUB_STEP_SUMMARY}"
fi

DELTA_COV=0
CRASHES=0
if [ -f "${REPORT_JSON}" ]; then
  DELTA_COV="$(jq -r '.total_delta_cov' "${REPORT_JSON}")"
  CRASHES="$(jq -r '.crashes' "${REPORT_JSON}")"
fi

HAS_CHANGES="false"
if [ "${EXPAND_RC}" -eq 0 ] && [ "${CRASHES}" = "0" ] && [ "${DELTA_COV}" != "0" ]; then
  mapfile -t CHANGED_TARGETS < <(
    git -C "${DASH_QA_DIR}" -c core.quotePath=false status --porcelain --untracked-files=all -- fuzz_corpora \
      | sed -E 's/^...//; s/.* -> //' \
      | awk -F/ 'NF>=2 && $1=="fuzz_corpora" && $2!="" && $2!="." && $2!=".." {print $1"/"$2}' \
      | sort -u
  )
  if [ "${#CHANGED_TARGETS[@]}" -gt 0 ]; then
    tar -C "${DASH_QA_DIR}" -czf "${DELTA_ARCHIVE}" "${CHANGED_TARGETS[@]}"
    HAS_CHANGES="true"
  fi
fi

ARTIFACT_NAME="fuzz-corpus-delta-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "base_sha=${BASE_SHA}"
    echo "delta_cov=${DELTA_COV}"
    echo "crashes=${CRASHES}"
    echo "has_changes=${HAS_CHANGES}"
    echo "artifact_name=${ARTIFACT_NAME}"
  } >> "${GITHUB_OUTPUT}"
fi

exit "${EXPAND_RC}"
