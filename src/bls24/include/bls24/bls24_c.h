/* Copyright (c) 2026 The Dash Core developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#ifndef BLS24_BLS24_C_H
#define BLS24_BLS24_C_H

/*
 * BLS signatures on BLS24-509, as a flat C interface for bindings.
 *
 * Every value crosses the interface as bytes in its wire form, in an array of a fixed size:
 *
 *   a secret key, or any number modulo the group order   52 bytes, big-endian
 *   a signature, a proof of possession: a point of G1    64 bytes, compressed
 *   a public key: a point of G2                          256 bytes, compressed
 *   a message hash, a member id                          32 bytes
 *
 * A list of n values is n arrays one after the other. Every function returns a bls24_status and
 * writes its result into an array of the caller's. Nothing is allocated for the caller and
 * nothing the caller passes is kept: a function has finished with its arguments when it returns.
 *
 * Every point that comes in is decoded in full each time: flags, coordinates below the field
 * modulus, on the curve, in the group of prime order. An encoding that fails names the reason in
 * the status. A function that takes keys, signatures or proofs also refuses the point at
 * infinity (BLS24_IS_INFINITY); the group functions take it.
 *
 * Functions whose names begin with bls24_secret_ read a secret. They do the arithmetic on the
 * secret modulo the group order in constant time and wipe their own copies of it. The
 * multiplication of a point by a secret runs a fixed sequence of point operations on field
 * arithmetic that is not constant time. No other function is given a secret, and none of the
 * others runs in constant time.
 *
 * The library has no source of randomness. Where a function takes random numbers
 * (bls24_revealed_shares_verify), the caller draws them.
 *
 * Threads: every function may be called from any thread at any time. A thread's first call
 * allocates a context of about 258 kB for it, which is released when the thread ends. The
 * process ends by abort() if that allocation fails.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BLS24_SCALAR_SIZE 52
#define BLS24_G1_SIZE 64
#define BLS24_G2_SIZE 256
#define BLS24_SECRET_KEY_SIZE BLS24_SCALAR_SIZE
#define BLS24_SIGNATURE_SIZE BLS24_G1_SIZE
#define BLS24_PUBLIC_KEY_SIZE BLS24_G2_SIZE
#define BLS24_HASH_SIZE 32
#define BLS24_ID_SIZE 32
#define BLS24_SEED_MIN_SIZE 32

typedef enum bls24_status {
    BLS24_OK = 0,

    /* An encoding of a point that no decoder accepts, by the first reason that applies. */
    BLS24_NOT_COMPRESSED = 1,         /* the bit 0x80 of the first byte is clear */
    BLS24_INFINITY_WITH_SIGN = 2,     /* the point at infinity with the sign bit set */
    BLS24_INFINITY_NOT_ZERO = 3,      /* the point at infinity with another bit set */
    BLS24_COORDINATE_NOT_BELOW_P = 4, /* a coordinate is not below the field modulus */
    BLS24_NOT_ON_CURVE = 5,           /* no point of the curve has this abscissa */
    BLS24_NOT_IN_SUBGROUP = 6,        /* a point of the curve outside the group of prime order */

    /* A well-formed value that the function does not take. */
    BLS24_IS_INFINITY = 7,        /* the point at infinity as a key, a signature or a proof */
    BLS24_SECRET_ZERO = 8,        /* zero as a secret key */
    BLS24_SECRET_NOT_BELOW_R = 9, /* a secret key that is not below the group order */
    BLS24_ID_ZERO = 10,           /* the member id zero, whose share would be the secret itself */
    BLS24_ID_REPEATED = 11,       /* two shares of one member id */
    BLS24_MESSAGE_REPEATED = 12,  /* two equal messages in an aggregate of distinct messages */

    /* Every input was taken and the equation that was checked does not hold. */
    BLS24_NOT_VERIFIED = 13,

    BLS24_BAD_ARGUMENT = 14,  /* a null pointer, a count of zero, a tag of no or of more than 255 bytes */
    BLS24_INTERNAL_ERROR = 15, /* out of memory, or an error of the arithmetic library */

    BLS24_SEED_TOO_SHORT = 16 /* a seed of fewer than BLS24_SEED_MIN_SIZE bytes */
} bls24_status;

/* The name of a status in lower case ("ok", "not_compressed", ...), as the test vectors give the
 * reason of a refusal. A string that lives as long as the program. */
const char* bls24_status_name(bls24_status status);

/* The version of the library, "MAJOR.MINOR.PATCH". */
const char* bls24_version(void);

/* ---- Constants ---- */

/* The group order r. */
bls24_status bls24_group_order(uint8_t out[BLS24_SCALAR_SIZE]);
/* The generator of G1. */
bls24_status bls24_g1_generator(uint8_t out[BLS24_G1_SIZE]);
/* The generator of G2: the public key of the secret key 1. */
bls24_status bls24_g2_generator(uint8_t out[BLS24_G2_SIZE]);

/* ---- Group elements ---- */

/* Whether the bytes are the encoding of a point of the group, the point at infinity included. */
bls24_status bls24_g1_check(const uint8_t point[BLS24_G1_SIZE]);
bls24_status bls24_g2_check(const uint8_t point[BLS24_G2_SIZE]);

/* A message as a point of G1: hash_to_curve of RFC 9380 with expand_message_xmd over SHA-384 and
 * the Shallue-van de Woestijne map, under the domain separation tag `dst` of 1 to 255 bytes.
 * `message` may be null when `message_size` is zero. */
bls24_status bls24_hash_to_g1(uint8_t out[BLS24_G1_SIZE], const uint8_t* message, size_t message_size,
                              const uint8_t* dst, size_t dst_size);

/* The sum of `count` points, each times its factor, a number of 52 bytes that need not be below
 * the group order. In variable time: for factors that are no secret. The points and the result
 * may be the point at infinity. */
bls24_status bls24_g1_weighted_sum(uint8_t out[BLS24_G1_SIZE], const uint8_t* points, const uint8_t* factors,
                                   size_t count);
bls24_status bls24_g2_weighted_sum(uint8_t out[BLS24_G2_SIZE], const uint8_t* points, const uint8_t* factors,
                                   size_t count);

/* ---- Secret keys ---- */

/* The secret key of a seed of at least BLS24_SEED_MIN_SIZE bytes: KeyGen of the IETF BLS
 * signature draft (section 2.3) with SHA-384 in place of SHA-256 and this curve's group order,
 * that is HKDF-SHA-384 with the draft's salt, 77 bytes of output and an empty key_info, reduced
 * modulo the group order. The seed is a secret. */
bls24_status bls24_secret_key_from_seed(uint8_t secret[BLS24_SECRET_KEY_SIZE], const uint8_t* seed, size_t seed_size);
/* Whether the number can be a secret key: above zero and below the group order. */
bls24_status bls24_secret_key_check(const uint8_t secret[BLS24_SECRET_KEY_SIZE]);
/* The public key of a secret key: the generator of G2 times it. */
bls24_status bls24_secret_key_public_key(uint8_t public_key[BLS24_PUBLIC_KEY_SIZE],
                                         const uint8_t secret[BLS24_SECRET_KEY_SIZE]);
/* The signature of a 32-byte message hash. */
bls24_status bls24_secret_key_sign(uint8_t signature[BLS24_SIGNATURE_SIZE], const uint8_t secret[BLS24_SECRET_KEY_SIZE],
                                   const uint8_t hash[BLS24_HASH_SIZE]);
/* The proof of possession of a secret key: the signature, under the tag of proofs, of the 32-byte
 * m_pop, which names the key and what it is registered for. */
bls24_status bls24_secret_key_prove_possession(uint8_t proof[BLS24_SIGNATURE_SIZE],
                                               const uint8_t secret[BLS24_SECRET_KEY_SIZE],
                                               const uint8_t m_pop[BLS24_HASH_SIZE]);
/* out = a + b modulo the group order. The inputs need not be below the group order and the sum
 * is not checked: it is zero when the two cancel. `out` may be `a` or `b`. */
bls24_status bls24_secret_key_add(uint8_t out[BLS24_SECRET_KEY_SIZE], const uint8_t a[BLS24_SECRET_KEY_SIZE],
                                  const uint8_t b[BLS24_SECRET_KEY_SIZE]);
/* The share of the member `id`: the polynomial whose `count` coefficients, lowest first, are the
 * given secret numbers, at the id. Refuses the id zero. */
bls24_status bls24_secret_key_share(uint8_t share[BLS24_SECRET_KEY_SIZE], const uint8_t* coefficients, size_t count,
                                    const uint8_t id[BLS24_ID_SIZE]);
/* Whether a secret share is the one the verification vector commits to for the member `id`: the
 * share's public key equals the value at the id of the polynomial whose `count` coefficients,
 * lowest first, are the points of the vector. */
bls24_status bls24_secret_key_share_verify(const uint8_t share[BLS24_SECRET_KEY_SIZE], const uint8_t* verification_vector,
                                           size_t count, const uint8_t id[BLS24_ID_SIZE]);

/* ---- Verification ---- */

/* e(signature, g2) == e(H(hash), public_key) */
bls24_status bls24_verify(const uint8_t public_key[BLS24_PUBLIC_KEY_SIZE], const uint8_t hash[BLS24_HASH_SIZE],
                          const uint8_t signature[BLS24_SIGNATURE_SIZE]);
/* e(signature, g2) == prod e(H(hash_i), public_key_i) for `count` keys and as many hashes, which
 * must all be different. */
bls24_status bls24_verify_aggregated(const uint8_t* public_keys, const uint8_t* hashes, size_t count,
                                     const uint8_t signature[BLS24_SIGNATURE_SIZE]);
/* Whether `proof` is the proof of possession of the key over the 32-byte m_pop. */
bls24_status bls24_verify_possession(const uint8_t public_key[BLS24_PUBLIC_KEY_SIZE],
                                     const uint8_t proof[BLS24_SIGNATURE_SIZE], const uint8_t m_pop[BLS24_HASH_SIZE]);

/* ---- Aggregation ---- */

/* The sum of `count` public keys, or of `count` signatures. A signature that is the sum of
 * signatures of one message verifies under the sum of their keys; that says that every key signed
 * only where every key was registered with a proof of possession. A key that is given twice
 * counts twice. BLS24_IS_INFINITY, with the encoding of the point at infinity in `out`, when the
 * sum is the point at infinity: no signature verifies under it. */
bls24_status bls24_aggregate_public_keys(uint8_t out[BLS24_PUBLIC_KEY_SIZE], const uint8_t* public_keys, size_t count);
bls24_status bls24_aggregate_signatures(uint8_t out[BLS24_SIGNATURE_SIZE], const uint8_t* signatures, size_t count);

/* ---- Threshold ---- */

/* The public key share of the member `id`: the value at the id of the polynomial whose `count`
 * coefficients, lowest first, are the points of the verification vector. Refuses the id zero. */
bls24_status bls24_public_key_share(uint8_t out[BLS24_PUBLIC_KEY_SIZE], const uint8_t* verification_vector, size_t count,
                                    const uint8_t id[BLS24_ID_SIZE]);
/* The signature of the polynomial's constant coefficient from `count` signature shares and the
 * ids of their members: the Lagrange interpolation at zero over the ids as numbers. Refuses the
 * id zero and a repeated id. It cannot tell whether the shares are enough: from fewer than the
 * polynomial has coefficients it gives a point that does not verify under the quorum's key. */
bls24_status bls24_recover_signature(uint8_t out[BLS24_SIGNATURE_SIZE], const uint8_t* signature_shares,
                                     const uint8_t* ids, size_t count);
/* The check, as one equation, of `count` shares that a dealer has revealed against the
 * verification vector of `coefficients` points it committed to. `shares` are the revealed
 * numbers, no secrets any more; `weights` are numbers the caller draws at random for this call,
 * of 128 bits or more, one for each share. A wrong share passes for at most one value of its
 * weight. With one share the weight may be 1. */
bls24_status bls24_revealed_shares_verify(const uint8_t* verification_vector, size_t coefficients, const uint8_t* ids,
                                          const uint8_t* shares, const uint8_t* weights, size_t count);

#ifdef __cplusplus
}
#endif

#endif /* BLS24_BLS24_C_H */
