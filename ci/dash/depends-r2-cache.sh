#!/usr/bin/env bash
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

export LC_ALL=C.UTF-8

set -euo pipefail

ACTION="${1:-}"
EMPTY_SHA256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

if [[ -z "${CACHE_KEY:-}" ]]; then
  echo "::warning::CACHE_KEY is empty; skipping R2 depends cache"
  exit 0
fi

KEY_SHA256="$(printf '%s' "${CACHE_KEY}" | sha256sum | awk '{print $1}')"
OBJECT="depends/${KEY_SHA256}.tar"

case "${ACTION}" in
  check)
    BASE_URL="${R2_PUBLIC_URL%/}"
    if curl -fsIL --proto '=https' --proto-redir '=https' --connect-timeout 5 --max-time 15 "${BASE_URL}/${OBJECT}" > /dev/null; then
      echo "R2 depends cache hit: ${OBJECT}"
      echo "cache-hit=true" >> "${GITHUB_OUTPUT}"
    else
      echo "R2 depends cache miss: ${OBJECT}"
      echo "cache-hit=false" >> "${GITHUB_OUTPUT}"
    fi
    ;;

  restore)
    BASE_URL="${R2_PUBLIC_URL%/}"
    DEST="depends/built/${DEPENDS_HOST}"
    rm -rf "${DEST}"
    mkdir -p "${DEST}"
    if curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 180 --retry 2 --retry-delay 3 \
      "${BASE_URL}/${OBJECT}" | tar --no-same-owner -xf - -C "${DEST}"; then
      echo "Restored ${OBJECT} from R2"
      echo "cache-hit=true" >> "${GITHUB_OUTPUT}"
    else
      rm -rf "${DEST}"
      echo "::warning::Failed to restore ${OBJECT} from R2"
    fi
    ;;

  save)
    if [[ -z "${R2_AUTH:-}" ]]; then
      echo "R2 depends save: skipped (read-only run)"
      exit 0
    fi
    if [[ "${R2_AUTH}" != ?*:?* || "${R2_AUTH}" == *$'\n'* || "${R2_AUTH}" == *$'\r'* ]]; then
      echo "::warning::DEPENDS_R2_AUTH must be formatted as access_key_id:secret_access_key; skipping R2 save"
      exit 0
    fi
    if [[ -n "${R2_ENDPOINT:-}" ]]; then
      ENDPOINT="${R2_ENDPOINT%/}"
    elif [[ -z "${R2_ACCOUNT_ID:-}" ]]; then
      echo "R2 depends save: skipped (DEPENDS_R2_ACCOUNT_ID not set)"
      exit 0
    elif [[ ! "${R2_ACCOUNT_ID}" =~ ^[A-Za-z0-9-]+$ ]]; then
      echo "::warning::DEPENDS_R2_ACCOUNT_ID contains invalid characters; skipping R2 save"
      exit 0
    else
      ENDPOINT="https://${R2_ACCOUNT_ID}.r2.cloudflarestorage.com"
    fi

    BUCKET="${R2_BUCKET#/}"
    BUCKET="${BUCKET%/}"
    TAR_PATH="${RUNNER_TEMP}/depends-${KEY_SHA256}.tar"
    CFG_PATH="${RUNNER_TEMP}/r2-curl.cfg"
    trap 'rm -f "${TAR_PATH}" "${CFG_PATH}"' EXIT

    ESCAPED_AUTH="${R2_AUTH//\\/\\\\}"
    ESCAPED_AUTH="${ESCAPED_AUTH//\"/\\\"}"
    (umask 077 && printf 'user = "%s"\n' "${ESCAPED_AUTH}" > "${CFG_PATH}")

    if curl -fsSI --proto '=https' --connect-timeout 5 --max-time 15 \
      -K "${CFG_PATH}" \
      --aws-sigv4 "aws:amz:auto:s3" \
      -H "x-amz-content-sha256: ${EMPTY_SHA256}" \
      "${ENDPOINT}/${BUCKET}/${OBJECT}" > /dev/null; then
      echo "R2 depends cache already populated: ${OBJECT}"
      exit 0
    fi

    if ! tar -cf "${TAR_PATH}" -C "depends/built/${DEPENDS_HOST}" .; then
      echo "::warning::Failed to pack depends/built/${DEPENDS_HOST} for R2"
      exit 0
    fi
    TAR_SHA256="$(sha256sum "${TAR_PATH}" | awk '{print $1}')"

    if curl -fsS --proto '=https' --connect-timeout 10 --max-time 300 --retry 2 --retry-delay 3 \
      -K "${CFG_PATH}" \
      -T "${TAR_PATH}" \
      --aws-sigv4 "aws:amz:auto:s3" \
      -H "x-amz-content-sha256: ${TAR_SHA256}" \
      "${ENDPOINT}/${BUCKET}/${OBJECT}"; then
      echo "Saved ${OBJECT} to R2 (${TAR_SHA256})"
    else
      echo "::warning::Failed to upload ${OBJECT} to R2"
    fi
    ;;

  *)
    echo "Usage: $0 {check|restore|save}" >&2
    exit 1
    ;;
esac
