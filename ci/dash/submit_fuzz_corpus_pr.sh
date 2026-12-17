#!/usr/bin/env bash
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Apply a minimized fuzz corpus delta archive to dashpay/qa-assets and open
# (or update) a pull request.
#
# Local dry-run usage:
#   DRY_RUN=1 DELTA_DIR=/tmp/fuzz-expand QA_ASSETS_BASE_SHA=<sha> DELTA_COV=42 \
#     ./ci/dash/submit_fuzz_corpus_pr.sh

export LC_ALL=C.UTF-8

set -euo pipefail

DRY_RUN="${DRY_RUN:-0}"
DELTA_DIR="${DELTA_DIR:-/tmp/corpus-delta}"
DELTA_ARCHIVE="${DELTA_DIR}/fuzz-corpus-delta.tar.gz"
SUMMARY_MD="${DELTA_DIR}/summary.md"
DASH_QA_ASSETS_REPO="${DASH_QA_ASSETS_REPO:-https://github.com/dashpay/qa-assets.git}"
DASH_QA_ASSETS_REF="${DASH_QA_ASSETS_REF:-master}"
DASH_QA_ASSETS_GH_REPO="${DASH_QA_ASSETS_GH_REPO:-dashpay/qa-assets}"
DELTA_COV="${DELTA_COV:-0}"
QA_ASSETS_BASE_SHA="${QA_ASSETS_BASE_SHA:-}"
DASH_COMMIT="${DASH_COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
RUN_ID="${RUN_ID:-${GITHUB_RUN_ID:-local}}"
RUN_ATTEMPT="${RUN_ATTEMPT:-${GITHUB_RUN_ATTEMPT:-1}}"
RUN_URL="${RUN_URL:-}"
QA_ASSETS_PR_TOKEN="${QA_ASSETS_PR_TOKEN:-}"

if [ "${DRY_RUN}" != "1" ] && [ -z "${QA_ASSETS_PR_TOKEN}" ]; then
  MSG="QA_ASSETS_PR_TOKEN not configured; minimized corpus delta is attached as a workflow artifact."
  echo "${MSG}"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    echo "${MSG}" >> "${GITHUB_STEP_SUMMARY}"
  fi
  exit 0
fi

if [ ! -f "${DELTA_ARCHIVE}" ]; then
  echo "ERROR: corpus delta archive not found at ${DELTA_ARCHIVE}" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

QA_DIR="${TMP_DIR}/dash-qa"
git clone --depth 1 --branch "${DASH_QA_ASSETS_REF}" "${DASH_QA_ASSETS_REPO}" "${QA_DIR}"

if [ -n "${QA_ASSETS_BASE_SHA}" ]; then
  if [ "$(git -C "${QA_DIR}" rev-parse HEAD)" != "${QA_ASSETS_BASE_SHA}" ]; then
    git -C "${QA_DIR}" fetch --depth 1 origin "${QA_ASSETS_BASE_SHA}"
  fi
  BASE_REF="${QA_ASSETS_BASE_SHA}"
else
  BASE_REF="HEAD"
fi

BRANCH="auto/corpus-$(date -u +%Y-%m-%d)-${RUN_ID}-${RUN_ATTEMPT}"
git -C "${QA_DIR}" config user.name "dash-fuzz-bot"
git -C "${QA_DIR}" config user.email "dash-fuzz-bot@users.noreply.github.com"
git -C "${QA_DIR}" checkout -B "${BRANCH}" "${BASE_REF}"

mapfile -t REPLACED_DIRS < <(
  tar -tzf "${DELTA_ARCHIVE}" \
    | awk -F/ 'NF>=2 && $1=="fuzz_corpora" && $2!="" && $2!="." && $2!=".." {print $1"/"$2}' \
    | sort -u
)
if [ "${#REPLACED_DIRS[@]}" -eq 0 ]; then
  echo "Delta archive contains no fuzz_corpora/<target> directories; skipping."
  exit 0
fi

for target_dir in "${REPLACED_DIRS[@]}"; do
  rm -rf "${QA_DIR:?}/${target_dir}"
done
tar -C "${QA_DIR}" -xzf "${DELTA_ARCHIVE}"

if [ -z "$(git -C "${QA_DIR}" status --porcelain -- fuzz_corpora)" ]; then
  echo "No file changes in fuzz_corpora; skipping PR."
  exit 0
fi

git -C "${QA_DIR}" add -A fuzz_corpora
git -C "${QA_DIR}" commit -m "corpus: nightly plateau-aware expansion (+${DELTA_COV} edges) from ${DASH_COMMIT:0:11}"

if [ "${DRY_RUN}" = "1" ]; then
  echo "DRY_RUN=1: created commit $(git -C "${QA_DIR}" rev-parse --short HEAD) on branch ${BRANCH} touching ${#REPLACED_DIRS[@]} target(s)"
  git -C "${QA_DIR}" show --stat HEAD
  exit 0
fi

AUTH_HEADER="AUTHORIZATION: basic $(printf 'x-access-token:%s' "${QA_ASSETS_PR_TOKEN}" | base64 -w0)"
git -C "${QA_DIR}" -c "http.extraheader=${AUTH_HEADER}" push --force origin "HEAD:refs/heads/${BRANCH}"

PR_BODY=""
if [ -f "${SUMMARY_MD}" ]; then
  PR_BODY="$(cat "${SUMMARY_MD}")"
fi
PR_BODY+=$'\n\n'"Automated nightly expansion from \`dashpay/dash\` \`${DASH_COMMIT}\`${RUN_URL:+ (${RUN_URL})}. Minimized with \`-merge=1\` after 0 crashes."
PR_TITLE="corpus: nightly expansion (+${DELTA_COV} edges, $(date -u +%Y-%m-%d))"

EXISTING_PR="$(GH_TOKEN="${QA_ASSETS_PR_TOKEN}" gh pr list --repo "${DASH_QA_ASSETS_GH_REPO}" --head "${BRANCH}" --state open --json number --jq '.[0].number // empty')"
if [ -n "${EXISTING_PR}" ]; then
  GH_TOKEN="${QA_ASSETS_PR_TOKEN}" gh pr edit "${EXISTING_PR}" --repo "${DASH_QA_ASSETS_GH_REPO}" \
    --title "${PR_TITLE}" --body "${PR_BODY}"
else
  GH_TOKEN="${QA_ASSETS_PR_TOKEN}" gh pr create --repo "${DASH_QA_ASSETS_GH_REPO}" \
    --base "${DASH_QA_ASSETS_REF}" --head "${BRANCH}" \
    --title "${PR_TITLE}" --body "${PR_BODY}"
fi
