/* Copyright (c) 2026 The Dash Core developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* The C interface, used from C: every function once on what it takes and once on what it
 * refuses. The values it computes are checked against the reference by the vector suite; here
 * the functions are checked against each other. */

#include <bls24/bls24_c.h>

#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            printf("%s:%d: FAILED %s\n", __FILE__, __LINE__, #condition);   \
            failures++;                                                     \
        }                                                                   \
    } while (0)
#define CHECK_STATUS(call, expected)                                                                                  \
    do {                                                                                                              \
        const bls24_status check_status = (call);                                                                     \
        if (check_status != (expected)) {                                                                             \
            printf("%s:%d: FAILED %s is %s, not %s\n", __FILE__, __LINE__, #call, bls24_status_name(check_status),    \
                   bls24_status_name(expected));                                                                      \
            failures++;                                                                                               \
        }                                                                                                             \
    } while (0)

enum { MEMBERS = 5, THRESHOLD = 3 };

/* A number below the group order that is not zero: the first byte is zero */
static void secret_from(uint8_t out[BLS24_SECRET_KEY_SIZE], uint8_t seed)
{
    size_t i;
    for (i = 0; i < BLS24_SECRET_KEY_SIZE; i++) {
        out[i] = (uint8_t)(i == 0 ? 0 : seed * 31 + i * 7 + 1);
    }
}

static void id_of(uint8_t out[BLS24_ID_SIZE], uint8_t member)
{
    memset(out, 0, BLS24_ID_SIZE);
    out[0] = 0xf0; /* an id with its highest bits set */
    out[BLS24_ID_SIZE - 1] = (uint8_t)(member + 1);
}

int main(void)
{
    uint8_t order[BLS24_SCALAR_SIZE], zero[BLS24_SCALAR_SIZE] = {0}, one[BLS24_SCALAR_SIZE] = {0};
    uint8_t g1[BLS24_G1_SIZE], g2[BLS24_G2_SIZE], infinity1[BLS24_G1_SIZE] = {0xc0}, infinity2[BLS24_G2_SIZE] = {0xc0};
    uint8_t secret[2][BLS24_SECRET_KEY_SIZE], key[2 * BLS24_PUBLIC_KEY_SIZE], sig[2 * BLS24_SIGNATURE_SIZE];
    uint8_t hash[2 * BLS24_HASH_SIZE], proof[BLS24_SIGNATURE_SIZE], point1[BLS24_G1_SIZE], point2[BLS24_G2_SIZE];
    uint8_t aggregate_key[BLS24_PUBLIC_KEY_SIZE], aggregate_sig[BLS24_SIGNATURE_SIZE], sum[BLS24_SECRET_KEY_SIZE];
    uint8_t m_pop[BLS24_HASH_SIZE], other_m_pop[BLS24_HASH_SIZE];
    static const uint8_t dst[] = "BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_NUL_";
    size_t i;

    one[BLS24_SCALAR_SIZE - 1] = 1;
    for (i = 0; i < BLS24_HASH_SIZE; i++) {
        m_pop[i] = (uint8_t)(0x40 + i);
        other_m_pop[i] = (uint8_t)(0x40 + i);
    }
    other_m_pop[BLS24_HASH_SIZE - 1] ^= 1;
    for (i = 0; i < sizeof(hash); i++) hash[i] = (uint8_t)(i * 5 + 3);

    CHECK(strcmp(bls24_status_name(BLS24_OK), "ok") == 0);
    CHECK(strcmp(bls24_status_name(BLS24_NOT_IN_SUBGROUP), "not_in_subgroup") == 0);
    CHECK(strcmp(bls24_status_name(BLS24_INTERNAL_ERROR), "internal_error") == 0);
    CHECK(strlen(bls24_version()) >= 5);

    /* Constants */
    CHECK_STATUS(bls24_group_order(order), BLS24_OK);
    CHECK(order[0] == 0x01 && order[BLS24_SCALAR_SIZE - 1] == 0x01);
    CHECK_STATUS(bls24_g1_generator(g1), BLS24_OK);
    CHECK_STATUS(bls24_g2_generator(g2), BLS24_OK);
    CHECK_STATUS(bls24_g1_check(g1), BLS24_OK);
    CHECK_STATUS(bls24_g2_check(g2), BLS24_OK);
    CHECK_STATUS(bls24_group_order(NULL), BLS24_BAD_ARGUMENT);

    /* Secret keys */
    CHECK_STATUS(bls24_secret_key_check(one), BLS24_OK);
    CHECK_STATUS(bls24_secret_key_check(zero), BLS24_SECRET_ZERO);
    CHECK_STATUS(bls24_secret_key_check(order), BLS24_SECRET_NOT_BELOW_R);
    CHECK_STATUS(bls24_secret_key_public_key(point2, one), BLS24_OK);
    CHECK(memcmp(point2, g2, sizeof(g2)) == 0);
    CHECK_STATUS(bls24_secret_key_public_key(point2, zero), BLS24_SECRET_ZERO);
    CHECK_STATUS(bls24_secret_key_public_key(point2, order), BLS24_SECRET_NOT_BELOW_R);
    for (i = 0; i < 2; i++) {
        secret_from(secret[i], (uint8_t)(i + 1));
        CHECK_STATUS(bls24_secret_key_check(secret[i]), BLS24_OK);
        CHECK_STATUS(bls24_secret_key_public_key(key + i * BLS24_PUBLIC_KEY_SIZE, secret[i]), BLS24_OK);
        CHECK_STATUS(bls24_secret_key_sign(sig + i * BLS24_SIGNATURE_SIZE, secret[i], hash), BLS24_OK);
    }
    {
        uint8_t seed[BLS24_SEED_MIN_SIZE];
        uint8_t from_seed[BLS24_SECRET_KEY_SIZE], again[BLS24_SECRET_KEY_SIZE];
        for (i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)i;
        CHECK_STATUS(bls24_secret_key_from_seed(from_seed, seed, sizeof(seed)), BLS24_OK);
        CHECK(from_seed[0] == 0x00 && from_seed[1] == 0x2d && from_seed[BLS24_SECRET_KEY_SIZE - 1] == 0xdb);
        CHECK_STATUS(bls24_secret_key_check(from_seed), BLS24_OK);
        CHECK_STATUS(bls24_secret_key_from_seed(again, seed, sizeof(seed)), BLS24_OK);
        CHECK(memcmp(from_seed, again, sizeof(again)) == 0);
        CHECK_STATUS(bls24_secret_key_from_seed(again, seed, sizeof(seed) - 1), BLS24_SEED_TOO_SHORT);
        CHECK_STATUS(bls24_secret_key_from_seed(again, NULL, sizeof(seed)), BLS24_BAD_ARGUMENT);
        CHECK_STATUS(bls24_secret_key_from_seed(NULL, seed, sizeof(seed)), BLS24_BAD_ARGUMENT);
        CHECK(strcmp(bls24_status_name(BLS24_SEED_TOO_SHORT), "seed_too_short") == 0);
    }
    CHECK_STATUS(bls24_secret_key_sign(point1, zero, hash), BLS24_SECRET_ZERO);
    CHECK_STATUS(bls24_secret_key_sign(point1, secret[0], NULL), BLS24_BAD_ARGUMENT);

    /* A signature is the message's point times the secret */
    CHECK_STATUS(bls24_hash_to_g1(point1, hash, BLS24_HASH_SIZE, dst, sizeof(dst) - 1), BLS24_OK);
    CHECK_STATUS(bls24_g1_weighted_sum(aggregate_sig, point1, secret[0], 1), BLS24_OK);
    CHECK(memcmp(aggregate_sig, sig, BLS24_SIGNATURE_SIZE) == 0);
    CHECK_STATUS(bls24_hash_to_g1(point1, NULL, 0, dst, sizeof(dst) - 1), BLS24_OK);
    CHECK_STATUS(bls24_hash_to_g1(point1, hash, BLS24_HASH_SIZE, dst, 0), BLS24_BAD_ARGUMENT);
    CHECK_STATUS(bls24_hash_to_g1(point1, hash, BLS24_HASH_SIZE, dst, 256), BLS24_BAD_ARGUMENT);

    /* Verification, and what it refuses */
    CHECK_STATUS(bls24_verify(key, hash, sig), BLS24_OK);
    CHECK_STATUS(bls24_verify(key, hash + BLS24_HASH_SIZE, sig), BLS24_NOT_VERIFIED);
    CHECK_STATUS(bls24_verify(key + BLS24_PUBLIC_KEY_SIZE, hash, sig), BLS24_NOT_VERIFIED);
    CHECK_STATUS(bls24_verify(infinity2, hash, sig), BLS24_IS_INFINITY);
    CHECK_STATUS(bls24_verify(key, hash, infinity1), BLS24_IS_INFINITY);
    memcpy(point1, sig, sizeof(point1));
    point1[0] &= 0x7f;
    CHECK_STATUS(bls24_verify(key, hash, point1), BLS24_NOT_COMPRESSED);
    memset(point1, 0xff, sizeof(point1));
    point1[0] = 0x9f;
    CHECK_STATUS(bls24_verify(key, hash, point1), BLS24_COORDINATE_NOT_BELOW_P);
    memcpy(point1, infinity1, sizeof(point1));
    point1[0] = 0xe0;
    CHECK_STATUS(bls24_g1_check(point1), BLS24_INFINITY_WITH_SIGN);
    point1[0] = 0xc0;
    point1[BLS24_G1_SIZE - 1] = 1;
    CHECK_STATUS(bls24_g1_check(point1), BLS24_INFINITY_NOT_ZERO);
    CHECK_STATUS(bls24_g1_check(infinity1), BLS24_OK);
    CHECK_STATUS(bls24_g2_check(infinity2), BLS24_OK);
    memset(point2, 0, sizeof(point2));
    CHECK_STATUS(bls24_g2_check(point2), BLS24_NOT_COMPRESSED);
    /* The abscissa zero: the points (0, 1) and (0, -1) of the curve have order three */
    memset(point1, 0, sizeof(point1));
    point1[0] = 0x80;
    CHECK_STATUS(bls24_g1_check(point1), BLS24_NOT_IN_SUBGROUP);

    /* Proof of possession */
    CHECK_STATUS(bls24_secret_key_prove_possession(proof, secret[0], m_pop), BLS24_OK);
    CHECK_STATUS(bls24_verify_possession(key, proof, m_pop), BLS24_OK);
    CHECK_STATUS(bls24_verify_possession(key, proof, other_m_pop), BLS24_NOT_VERIFIED);
    CHECK_STATUS(bls24_verify_possession(key + BLS24_PUBLIC_KEY_SIZE, proof, m_pop), BLS24_NOT_VERIFIED);
    CHECK_STATUS(bls24_verify(key, m_pop, proof), BLS24_NOT_VERIFIED);
    CHECK_STATUS(bls24_verify_possession(infinity2, proof, m_pop), BLS24_IS_INFINITY);
    CHECK_STATUS(bls24_verify_possession(key, proof, NULL), BLS24_BAD_ARGUMENT);
    CHECK_STATUS(bls24_secret_key_prove_possession(proof, zero, m_pop), BLS24_SECRET_ZERO);

    /* The aggregate of one message: the sum of the signatures under the sum of the keys */
    CHECK_STATUS(bls24_aggregate_public_keys(aggregate_key, key, 2), BLS24_OK);
    CHECK_STATUS(bls24_aggregate_signatures(aggregate_sig, sig, 2), BLS24_OK);
    CHECK_STATUS(bls24_verify(aggregate_key, hash, aggregate_sig), BLS24_OK);
    CHECK_STATUS(bls24_verify(aggregate_key, hash, sig), BLS24_NOT_VERIFIED);
    CHECK_STATUS(bls24_aggregate_public_keys(aggregate_key, key, 0), BLS24_BAD_ARGUMENT);
    {
        /* A sum of secret keys is the secret key of the sum of their public keys */
        uint8_t key_of_sum[BLS24_PUBLIC_KEY_SIZE], factors[2 * BLS24_SCALAR_SIZE] = {0};
        CHECK_STATUS(bls24_secret_key_add(sum, secret[0], secret[1]), BLS24_OK);
        CHECK_STATUS(bls24_secret_key_public_key(key_of_sum, sum), BLS24_OK);
        CHECK(memcmp(key_of_sum, aggregate_key, sizeof(aggregate_key)) == 0);
        /* ... and so is the sum with the factors one */
        factors[BLS24_SCALAR_SIZE - 1] = 1;
        factors[2 * BLS24_SCALAR_SIZE - 1] = 1;
        CHECK_STATUS(bls24_g2_weighted_sum(key_of_sum, key, factors, 2), BLS24_OK);
        CHECK(memcmp(key_of_sum, aggregate_key, sizeof(aggregate_key)) == 0);
        /* No points sum to the point at infinity */
        CHECK_STATUS(bls24_g2_weighted_sum(key_of_sum, NULL, NULL, 0), BLS24_OK);
        CHECK(memcmp(key_of_sum, infinity2, sizeof(infinity2)) == 0);
        CHECK_STATUS(bls24_g1_weighted_sum(point1, NULL, NULL, 0), BLS24_OK);
        CHECK(memcmp(point1, infinity1, sizeof(infinity1)) == 0);
    }
    {
        /* A key and its negative sum to the point at infinity, which is reported */
        uint8_t pair[2 * BLS24_PUBLIC_KEY_SIZE];
        memcpy(pair, key, BLS24_PUBLIC_KEY_SIZE);
        memcpy(pair + BLS24_PUBLIC_KEY_SIZE, key, BLS24_PUBLIC_KEY_SIZE);
        pair[BLS24_PUBLIC_KEY_SIZE] ^= 0x20;
        CHECK_STATUS(bls24_aggregate_public_keys(point2, pair, 2), BLS24_IS_INFINITY);
        CHECK(memcmp(point2, infinity2, sizeof(infinity2)) == 0);
    }
    {
        /* One signature for two keys over two messages */
        uint8_t second[BLS24_SIGNATURE_SIZE], both[2 * BLS24_SIGNATURE_SIZE], distinct[BLS24_SIGNATURE_SIZE];
        uint8_t repeated[2 * BLS24_HASH_SIZE];
        CHECK_STATUS(bls24_secret_key_sign(second, secret[1], hash + BLS24_HASH_SIZE), BLS24_OK);
        memcpy(both, sig, BLS24_SIGNATURE_SIZE);
        memcpy(both + BLS24_SIGNATURE_SIZE, second, BLS24_SIGNATURE_SIZE);
        CHECK_STATUS(bls24_aggregate_signatures(distinct, both, 2), BLS24_OK);
        CHECK_STATUS(bls24_verify_aggregated(key, hash, 2, distinct), BLS24_OK);
        CHECK_STATUS(bls24_verify_aggregated(key, hash, 2, aggregate_sig), BLS24_NOT_VERIFIED);
        memcpy(repeated, hash, BLS24_HASH_SIZE);
        memcpy(repeated + BLS24_HASH_SIZE, hash, BLS24_HASH_SIZE);
        CHECK_STATUS(bls24_verify_aggregated(key, repeated, 2, aggregate_sig), BLS24_MESSAGE_REPEATED);
        CHECK_STATUS(bls24_verify_aggregated(key, hash, 0, distinct), BLS24_BAD_ARGUMENT);
    }
    {
        /* Shares of a polynomial of degree two over five members */
        uint8_t coefficients[THRESHOLD * BLS24_SECRET_KEY_SIZE], vector[THRESHOLD * BLS24_PUBLIC_KEY_SIZE];
        uint8_t ids[MEMBERS * BLS24_ID_SIZE], shares[MEMBERS * BLS24_SECRET_KEY_SIZE], share_sigs[MEMBERS * BLS24_SIGNATURE_SIZE];
        uint8_t weights[MEMBERS * BLS24_SCALAR_SIZE] = {0}, key_share[BLS24_PUBLIC_KEY_SIZE], expected[BLS24_PUBLIC_KEY_SIZE];
        uint8_t recovered[BLS24_SIGNATURE_SIZE], quorum_sig[BLS24_SIGNATURE_SIZE], zero_id[BLS24_ID_SIZE] = {0};
        uint8_t swapped[BLS24_SECRET_KEY_SIZE];
        for (i = 0; i < THRESHOLD; i++) {
            secret_from(coefficients + i * BLS24_SECRET_KEY_SIZE, (uint8_t)(10 + i));
            CHECK_STATUS(bls24_secret_key_public_key(vector + i * BLS24_PUBLIC_KEY_SIZE, coefficients + i * BLS24_SECRET_KEY_SIZE), BLS24_OK);
        }
        for (i = 0; i < MEMBERS; i++) {
            const uint8_t* id = ids + i * BLS24_ID_SIZE;
            const uint8_t* share = shares + i * BLS24_SECRET_KEY_SIZE;
            id_of(ids + i * BLS24_ID_SIZE, (uint8_t)i);
            CHECK_STATUS(bls24_secret_key_share(shares + i * BLS24_SECRET_KEY_SIZE, coefficients, THRESHOLD, id), BLS24_OK);
            CHECK_STATUS(bls24_secret_key_share_verify(share, vector, THRESHOLD, id), BLS24_OK);
            CHECK_STATUS(bls24_public_key_share(key_share, vector, THRESHOLD, id), BLS24_OK);
            CHECK_STATUS(bls24_secret_key_public_key(expected, share), BLS24_OK);
            CHECK(memcmp(key_share, expected, sizeof(expected)) == 0);
            CHECK_STATUS(bls24_secret_key_sign(share_sigs + i * BLS24_SIGNATURE_SIZE, share, hash), BLS24_OK);
            CHECK_STATUS(bls24_verify(key_share, hash, share_sigs + i * BLS24_SIGNATURE_SIZE), BLS24_OK);
            /* A weight of 128 bits */
            memset(weights + i * BLS24_SCALAR_SIZE + BLS24_SCALAR_SIZE - 16, (int)(0x11 * (i + 1)), 16);
        }
        CHECK_STATUS(bls24_secret_key_share(swapped, coefficients, THRESHOLD, zero_id), BLS24_ID_ZERO);
        CHECK_STATUS(bls24_public_key_share(key_share, vector, THRESHOLD, zero_id), BLS24_ID_ZERO);
        CHECK_STATUS(bls24_secret_key_share_verify(shares, vector, THRESHOLD, ids + BLS24_ID_SIZE), BLS24_NOT_VERIFIED);
        CHECK_STATUS(bls24_secret_key_share_verify(shares, vector, THRESHOLD, zero_id), BLS24_ID_ZERO);
        CHECK_STATUS(bls24_secret_key_share(swapped, coefficients, 0, ids), BLS24_BAD_ARGUMENT);

        /* Any three shares recover the signature of the constant coefficient */
        CHECK_STATUS(bls24_secret_key_sign(quorum_sig, coefficients, hash), BLS24_OK);
        CHECK_STATUS(bls24_recover_signature(recovered, share_sigs, ids, THRESHOLD), BLS24_OK);
        CHECK(memcmp(recovered, quorum_sig, sizeof(quorum_sig)) == 0);
        CHECK_STATUS(bls24_recover_signature(recovered, share_sigs + 2 * BLS24_SIGNATURE_SIZE, ids + 2 * BLS24_ID_SIZE, THRESHOLD), BLS24_OK);
        CHECK(memcmp(recovered, quorum_sig, sizeof(quorum_sig)) == 0);
        CHECK_STATUS(bls24_verify(vector, hash, recovered), BLS24_OK);
        /* Two are too few: they give another point */
        CHECK_STATUS(bls24_recover_signature(recovered, share_sigs, ids, THRESHOLD - 1), BLS24_OK);
        CHECK_STATUS(bls24_verify(vector, hash, recovered), BLS24_NOT_VERIFIED);
        {
            uint8_t bad_ids[THRESHOLD * BLS24_ID_SIZE];
            memcpy(bad_ids, ids, sizeof(bad_ids));
            memcpy(bad_ids + BLS24_ID_SIZE, ids, BLS24_ID_SIZE);
            CHECK_STATUS(bls24_recover_signature(recovered, share_sigs, bad_ids, THRESHOLD), BLS24_ID_REPEATED);
            memset(bad_ids + BLS24_ID_SIZE, 0, BLS24_ID_SIZE);
            CHECK_STATUS(bls24_recover_signature(recovered, share_sigs, bad_ids, THRESHOLD), BLS24_ID_ZERO);
        }
        CHECK_STATUS(bls24_recover_signature(recovered, share_sigs, ids, 0), BLS24_BAD_ARGUMENT);

        /* The revealed shares in one equation, and with two of them exchanged */
        CHECK_STATUS(bls24_revealed_shares_verify(vector, THRESHOLD, ids, shares, weights, MEMBERS), BLS24_OK);
        memcpy(swapped, shares, BLS24_SECRET_KEY_SIZE);
        memcpy(shares, shares + BLS24_SECRET_KEY_SIZE, BLS24_SECRET_KEY_SIZE);
        memcpy(shares + BLS24_SECRET_KEY_SIZE, swapped, BLS24_SECRET_KEY_SIZE);
        CHECK_STATUS(bls24_revealed_shares_verify(vector, THRESHOLD, ids, shares, weights, MEMBERS), BLS24_NOT_VERIFIED);
        memset(shares, 0, BLS24_SECRET_KEY_SIZE);
        CHECK_STATUS(bls24_revealed_shares_verify(vector, THRESHOLD, ids, shares, weights, MEMBERS), BLS24_SECRET_ZERO);
        CHECK_STATUS(bls24_revealed_shares_verify(vector, 0, ids, shares, weights, MEMBERS), BLS24_BAD_ARGUMENT);
    }

    printf("%s: %d failures\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
