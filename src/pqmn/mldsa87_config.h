// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_MLDSA87_CONFIG_H
#define BITCOIN_PQMN_MLDSA87_CONFIG_H

/* Build configuration for the vendored mldsa-native (src/pqattest/mldsa-native): ML-DSA-87,
 * portable C, one compilation unit, and no randomized API so that the library never asks for
 * entropy itself (callers pass the 32 bytes of signing randomness). The ML-DSA-65 build is
 * configured by pqattest/mldsa65_config.h. */
#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX dash_mldsa87
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#endif // BITCOIN_PQMN_MLDSA87_CONFIG_H
