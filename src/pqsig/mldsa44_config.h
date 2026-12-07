// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_MLDSA44_CONFIG_H
#define BITCOIN_PQSIG_MLDSA44_CONFIG_H

/* Build configuration for the vendored mldsa-native: ML-DSA-44 only, portable C,
 * no randomness of its own (the caller gives it), and every symbol that is not
 * part of the API internal to the one compilation unit. */
#define MLD_CONFIG_PARAMETER_SET 44
#define MLD_CONFIG_NAMESPACE_PREFIX dash_mldsa44
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#endif // BITCOIN_PQSIG_MLDSA44_CONFIG_H
