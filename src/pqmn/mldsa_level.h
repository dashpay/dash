// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_MLDSA_LEVEL_H
#define BITCOIN_PQMN_MLDSA_LEVEL_H

#include <span.h>

#include <cstdint>

/** The per-parameter-set functions behind pqmn/mldsa.h. Each set is its own translation unit
 *  (mldsa44.cpp, mldsa65.cpp, mldsa87.cpp) because the library's header describes one set per
 *  inclusion. Callers have checked every buffer size. */
namespace pqmn::detail {

#define PQMN_DECLARE_LEVEL(level)                                                                                 \
    bool MlDsa##level##KeyGen(const uint8_t* seed, uint8_t* pubkey, uint8_t* seckey);                             \
    bool MlDsa##level##Sign(const uint8_t* seckey, Span<const uint8_t> msg, Span<const uint8_t> context,           \
                            const uint8_t* rnd, uint8_t* sig);                                                    \
    bool MlDsa##level##Verify(const uint8_t* pubkey, Span<const uint8_t> msg, Span<const uint8_t> context,         \
                              const uint8_t* sig);

PQMN_DECLARE_LEVEL(44)
PQMN_DECLARE_LEVEL(65)
PQMN_DECLARE_LEVEL(87)
#undef PQMN_DECLARE_LEVEL

} // namespace pqmn::detail

#endif // BITCOIN_PQMN_MLDSA_LEVEL_H
