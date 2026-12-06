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
//! 0x22 is left for ML-DSA-87
inline constexpr uint8_t KEY_TYPE_MLDSA44{0x20};
inline constexpr uint8_t KEY_TYPE_MLDSA65{0x21};

inline constexpr size_t SLHDSA_SEED_SIZE{48};
inline constexpr size_t SLHDSA_SECKEY_SIZE{64};
inline constexpr size_t SLHDSA_PUBKEY_SIZE{32};
inline constexpr size_t SLHDSA_SIG_SIZE{7856};

using SlhDsaSecKey = std::array<uint8_t, SLHDSA_SECKEY_SIZE>;
using SlhDsaPubKey = std::array<uint8_t, SLHDSA_PUBKEY_SIZE>;

inline constexpr size_t MLDSA44_SEED_SIZE{32};
inline constexpr size_t MLDSA44_SECKEY_SIZE{2560};
inline constexpr size_t MLDSA44_PUBKEY_SIZE{1312};
inline constexpr size_t MLDSA44_SIG_SIZE{2420};
inline constexpr size_t MLDSA44_RND_SIZE{32};

using MlDsa44SecKey = std::array<uint8_t, MLDSA44_SECKEY_SIZE>;
using MlDsa44PubKey = std::array<uint8_t, MLDSA44_PUBKEY_SIZE>;

inline constexpr size_t MLDSA65_SEED_SIZE{32};
inline constexpr size_t MLDSA65_SECKEY_SIZE{4032};
inline constexpr size_t MLDSA65_PUBKEY_SIZE{1952};
inline constexpr size_t MLDSA65_SIG_SIZE{3309};
inline constexpr size_t MLDSA65_RND_SIZE{32};

using MlDsa65SecKey = std::array<uint8_t, MLDSA65_SECKEY_SIZE>;
using MlDsa65PubKey = std::array<uint8_t, MLDSA65_PUBKEY_SIZE>;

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

/** FIPS 204 ML-DSA.KeyGen_internal for ML-DSA-44; seed is the 32 bytes xi. */
bool MlDsa44KeyGen(Span<const uint8_t> seed, MlDsa44SecKey& seckey, MlDsa44PubKey& pubkey);

/**
 * FIPS 204 ML-DSA.Sign (pure) for ML-DSA-44. rnd is 32 bytes: fresh randomness for the hedged
 * variant, zeroes for the deterministic one. Post-quantum outputs sign with an empty context.
 */
bool MlDsa44Sign(Span<const uint8_t> message, const MlDsa44SecKey& seckey, Span<const uint8_t> rnd,
                 std::vector<uint8_t>& signature, Span<const uint8_t> context = {});

/** FIPS 204 ML-DSA.Verify (pure) for ML-DSA-44. Post-quantum outputs verify with an empty context. */
bool MlDsa44Verify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey,
                   Span<const uint8_t> context = {});

/** ML-DSA-65 as ML-DSA-44 above, with the parameter set of FIPS 204's ML-DSA-65. */
bool MlDsa65KeyGen(Span<const uint8_t> seed, MlDsa65SecKey& seckey, MlDsa65PubKey& pubkey);
bool MlDsa65Sign(Span<const uint8_t> message, const MlDsa65SecKey& seckey, Span<const uint8_t> rnd,
                 std::vector<uint8_t>& signature, Span<const uint8_t> context = {});
bool MlDsa65Verify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey,
                   Span<const uint8_t> context = {});

/** SHRINCS verification with an empty context, as post-quantum outputs use it. */
bool ShrincsVerify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey);

/** The fresh random bytes that SignTyped() takes: as many as the scheme that uses most of them, ML-DSA. */
inline constexpr size_t SIGN_RANDOM_SIZE{32};

/**
 * Sign message with the secret key of a SHRINCS, SLH-DSA or ML-DSA key, selected
 * by key_type, the way post-quantum outputs verify it.
 *
 * shrincs_state is the SHRINCS state counter to use, which the caller must
 * have recorded as used, or nullopt for the stateless path. It is ignored for
 * the other schemes. random is SIGN_RANDOM_SIZE fresh random bytes that hedge the signatures
 * that are not a function of key, state and message: ML-DSA takes all of them, SHRINCS
 * and SLH-DSA the first 16. The caller cleanses them.
 */
bool SignTyped(uint8_t key_type, Span<const uint8_t> seckey, std::optional<uint64_t> shrincs_state,
               Span<const uint8_t> random, Span<const uint8_t> message, std::vector<uint8_t>& signature);

} // namespace pqsig

#endif // BITCOIN_PQSIG_PQSIG_H
