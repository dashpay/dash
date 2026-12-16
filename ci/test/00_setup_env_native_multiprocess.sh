#!/usr/bin/env bash
#
# Copyright (c) 2020 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

export LC_ALL=C.UTF-8

export CONTAINER_NAME=ci_native_multiprocess
# DEPENDS_ARCH overrides the machine arch (uname -m) when the depends are
# computed on a different machine than the one that builds them (CI check-cache).
case "${DEPENDS_ARCH:-$(uname -m)}" in
  aarch64)
    export HOST=aarch64-linux-gnu
    ;;
  x86_64)
    export HOST=x86_64-pc-linux-gnu
    ;;
  *)
    if command -v dpkg >/dev/null 2>&1; then
      arch="$(dpkg --print-architecture)"
      if [ "${arch}" = "arm64" ]; then
        export HOST=aarch64-linux-gnu
      elif [ "${arch}" = "amd64" ]; then
        export HOST=x86_64-pc-linux-gnu
      fi
    fi
    ;;
esac
export PACKAGES="llvm clang"
export DEP_OPTS="MULTIPROCESS=1 CC=clang-19 CXX=clang++-19"
export RUN_TIDY=true
export GOAL="install"
export TEST_RUNNER_EXTRA="--v2transport"
export TEST_RUNNER_JOBS=8
export BITCOIN_CONFIG="-DCMAKE_BUILD_TYPE=Debug"
# Additional flags for RUN_TIDY. Keep C++ at -O1 (rather than -O0) so unit and
# functional tests run significantly faster while preserving Debug Assume() and -ftrapv;
# C code (secp256k1, most of X11) stays at -O2.
export BITCOIN_CONFIG="${BITCOIN_CONFIG} -DENABLE_HARDENING=OFF -DCMAKE_C_FLAGS_DEBUG='-O2 -g0' -DCMAKE_CXX_FLAGS_DEBUG='-ftrapv -O1 -g0'"
export BITCOIN_CONFIG="${BITCOIN_CONFIG} -DAPPEND_CXXFLAGS='-Wno-error=documentation'"
# The Debug build turns on the lock-order and lock-contention tracking; disable them here to keep dashd CPU bounded
export BITCOIN_CONFIG="${BITCOIN_CONFIG} -DAPPEND_CPPFLAGS='-UDEBUG_LOCKORDER -UDEBUG_LOCKCONTENTION'"
export BITCOIND=dash-node  # Used in functional tests
