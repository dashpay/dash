// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_PQSIG_H
#define BITCOIN_PQSIG_PQSIG_H

#include <pqsig/shrincs.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

/** Post-quantum signature schemes usable in post-quantum outputs. */
namespace pqsig {

/**
 * The first byte of a public key in a post-quantum leaf script names its
 * scheme. 0x02 and 0x03 are the parity bytes of a compressed secp256k1 key, so
 * an ECDSA key is its usual 33 bytes.
 */
inline constexpr uint8_t KEY_TYPE_SHRINCS{0x01};
inline constexpr uint8_t KEY_TYPE_ECDSA_EVEN{0x02};
inline constexpr uint8_t KEY_TYPE_ECDSA_ODD{0x03};
inline constexpr uint8_t KEY_TYPE_SLHDSA_SHA2_128S{0x10};

inline constexpr size_t SLHDSA_SEED_SIZE{48};
inline constexpr size_t SLHDSA_SECKEY_SIZE{64};
inline constexpr size_t SLHDSA_PUBKEY_SIZE{32};
inline constexpr size_t SLHDSA_SIG_SIZE{7856};

using SlhDsaSecKey = std::array<uint8_t, SLHDSA_SECKEY_SIZE>;
using SlhDsaPubKey = std::array<uint8_t, SLHDSA_PUBKEY_SIZE>;

/** FIPS 205 slh_keygen_internal for SLH-DSA-SHA2-128s; seed is SK.seed | SK.prf | PK.seed. */
bool SlhDsaKeyGen(Span<const uint8_t> seed, SlhDsaSecKey& seckey, SlhDsaPubKey& pubkey);

/**
 * FIPS 205 slh_sign (pure, empty context) for SLH-DSA-SHA2-128s. addrnd is 16
 * bytes of fresh randomness for the hedged variant, or empty for the
 * deterministic one.
 */
bool SlhDsaSign(Span<const uint8_t> message, const SlhDsaSecKey& seckey, Span<const uint8_t> addrnd,
                std::vector<uint8_t>& signature);

/** FIPS 205 slh_verify (pure, empty context) for SLH-DSA-SHA2-128s. */
bool SlhDsaVerify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey);

/** SHRINCS verification with an empty context, as post-quantum outputs use it. */
bool ShrincsVerify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey);

/**
 * Sign message with the secret key of a SHRINCS or SLH-DSA key, selected by
 * key_type, the way post-quantum outputs verify it.
 *
 * shrincs_state is the SHRINCS state counter to use, which the caller must
 * have recorded as used, or nullopt for the stateless path. It is ignored for
 * SLH-DSA. random is 16 fresh random bytes that hedge the stateless signatures.
 */
bool SignTyped(uint8_t key_type, Span<const uint8_t> seckey, std::optional<uint64_t> shrincs_state,
               Span<const uint8_t> random, Span<const uint8_t> message, std::vector<uint8_t>& signature);

} // namespace pqsig

#endif // BITCOIN_PQSIG_PQSIG_H
