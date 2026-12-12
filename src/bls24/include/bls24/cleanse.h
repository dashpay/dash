// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BLS24_CLEANSE_H
#define BLS24_CLEANSE_H

#include <cstddef>

namespace bls24 {
//! Overwrites memory that held a secret with zeros, in a way the compiler does not remove
void Cleanse(void* ptr, size_t len);
} // namespace bls24

#endif // BLS24_CLEANSE_H
