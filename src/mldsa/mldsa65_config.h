// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_MLDSA_MLDSA65_CONFIG_H
#define BITCOIN_MLDSA_MLDSA65_CONFIG_H

/* Build configuration of src/mldsa-native, read by its sources and by its API header through
 * MLD_CONFIG_FILE. Whatever is not set here keeps the default of mldsa_native_config.h: the
 * portable C backend and the library's own SHA-3.
 *
 * MLD_CONFIG_NO_RANDOMIZED_API leaves out the functions that draw randomness themselves, so
 * the library needs no random number generator: the caller passes the 32 bytes that a
 * signature takes. MLD_CONFIG_INTERNAL_API_QUALIFIER makes every symbol but the API local to
 * the one compilation unit. */
#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NAMESPACE_PREFIX dash_mldsa65
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#endif // BITCOIN_MLDSA_MLDSA65_CONFIG_H
