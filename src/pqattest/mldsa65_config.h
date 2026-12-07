// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_MLDSA65_CONFIG_H
#define BITCOIN_PQATTEST_MLDSA65_CONFIG_H

/* Build configuration for the vendored mldsa-native: ML-DSA-65 only, portable C,
 * one compilation unit, and no randomized API so that the library never asks
 * for entropy itself (callers pass the 32 bytes of signing randomness). */
#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NAMESPACE_PREFIX dash_mldsa65
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#endif // BITCOIN_PQATTEST_MLDSA65_CONFIG_H
