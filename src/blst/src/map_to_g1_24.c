/*
 * Copyright Supranational LLC
 * Licensed under the Apache License, Version 2.0, see LICENSE for details.
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * hash_to_curve of RFC 9380 for G1 of BLS24-509: expand_message_xmd over
 * SHA-384, hash_to_field with k = 192 (L = 88 bytes per element), the
 * Shallue-van de Woestijne map (section 6.6.1, straight-line as appendix
 * F.1), and the cofactor cleared by 1 - x.
 */

#include "sha512.h"

#define H2C_L 88

static void expand_message_xmd_sha384(unsigned char *bytes, size_t len_in_bytes,
                                      const unsigned char *msg, size_t msg_len,
                                      const unsigned char *DST, size_t DST_len)
{
    unsigned char b_0[48], b_i[48], dst_prime_len, zero = 0, ib;
    unsigned char lib[2];
    unsigned char oversize[48];
    SHA512_CTX ctx;
    size_t ell, i, j, k;

    if (DST_len > 255) {
        sha384_init(&ctx);
        sha512_update(&ctx, "H2C-OVERSIZE-DST-", 17);
        sha512_update(&ctx, DST, DST_len);
        sha512_final(oversize, &ctx);
        DST = oversize, DST_len = 48;
    }
    dst_prime_len = (unsigned char)DST_len;

    ell = (len_in_bytes + 47) / 48;
    lib[0] = (unsigned char)(len_in_bytes >> 8);
    lib[1] = (unsigned char)len_in_bytes;

    /* b_0 = H(Z_pad || msg || l_i_b_str || I2OSP(0, 1) || DST_prime) */
    sha384_init(&ctx);
    {
        unsigned char zpad[128] = { 0 };
        sha512_update(&ctx, zpad, sizeof(zpad));
    }
    sha512_update(&ctx, msg, msg_len);
    sha512_update(&ctx, lib, 2);
    sha512_update(&ctx, &zero, 1);
    sha512_update(&ctx, DST, DST_len);
    sha512_update(&ctx, &dst_prime_len, 1);
    sha512_final(b_0, &ctx);

    /* b_1 = H(b_0 || I2OSP(1, 1) || DST_prime) */
    for (i = 1, j = 0; i <= ell; i++) {
        unsigned char x[48];
        for (k = 0; k < 48; k++)
            x[k] = i == 1 ? b_0[k] : (unsigned char)(b_0[k] ^ b_i[k]);
        sha384_init(&ctx);
        sha512_update(&ctx, x, 48);
        ib = (unsigned char)i;
        sha512_update(&ctx, &ib, 1);
        sha512_update(&ctx, DST, DST_len);
        sha512_update(&ctx, &dst_prime_len, 1);
        sha512_final(b_i, &ctx);
        for (k = 0; k < 48 && j < len_in_bytes; k++)
            bytes[j++] = b_i[k];
    }
}

/* an 88-byte big-endian number modulo p, in Montgomery form */
static void fp_from_88_bytes(vec512 out, const unsigned char in[H2C_L])
{
    vec1024 t;

    vec_zero(t, sizeof(t));
    limbs_from_be_bytes(t, in, H2C_L);
    redc_fp(out, t);                    /* in / 2^512 */
    mul_fp(out, out, BLS24_RRRR);       /* * 2^1536 / 2^512 */
}

static void map_to_E1_svdw(POINTonB1 *out, const vec512 u)
{
    vec512 tv1, tv2, tv3, tv4, x1, x2, x3, gx1, gx2, x, gx, y;
    bool_t e1, e2, e3;

    sqr_fp(tv1, u);
    mul_fp(tv1, tv1, BLS24_SVDW_C1);    /* tv1 = u^2 g(Z) */
    add_fp(tv2, BLS24_ONE, tv1);        /* tv2 = 1 + tv1 */
    sub_fp(tv1, BLS24_ONE, tv1);        /* tv1 = 1 - tv1 */
    mul_fp(tv3, tv1, tv2);
    reciprocal_fp(tv3, tv3);            /* inv0(tv1 tv2) */
    mul_fp(tv4, u, tv1);
    mul_fp(tv4, tv4, tv3);
    mul_fp(tv4, tv4, BLS24_SVDW_C3);

    sub_fp(x1, BLS24_SVDW_C2, tv4);
    sqr_fp(gx1, x1);
    mul_fp(gx1, gx1, x1);
    add_fp(gx1, gx1, BLS24_ONE);
    e1 = is_square_fp(gx1);

    add_fp(x2, BLS24_SVDW_C2, tv4);
    sqr_fp(gx2, x2);
    mul_fp(gx2, gx2, x2);
    add_fp(gx2, gx2, BLS24_ONE);
    e2 = is_square_fp(gx2) & (e1 ^ 1);

    sqr_fp(x3, tv2);
    mul_fp(x3, x3, tv3);
    sqr_fp(x3, x3);
    mul_fp(x3, x3, BLS24_SVDW_C4);
    add_fp(x3, x3, BLS24_SVDW_Z);

    vec_select(x, x1, x3, sizeof(x), e1);
    vec_select(x, x2, x, sizeof(x), e2);

    sqr_fp(gx, x);
    mul_fp(gx, gx, x);
    add_fp(gx, gx, BLS24_ONE);
    (void)sqrt_fp(y, gx);

    e3 = (sgn0_fp(u) ^ sgn0_fp(y)) & 1;
    cneg_fp(y, y, e3);

    vec_copy(out->X, x, sizeof(x));
    vec_copy(out->Y, y, sizeof(y));
    vec_copy(out->Z, BLS24_ONE, sizeof(out->Z));
}

/* [1 - x] P = [|x| + 1] P */
static void POINTonB1_clear_cofactor(POINTonB1 *out, const POINTonB1 *in)
{
    POINTonB1 t;

    POINTonB1_mult_absx(&t, in);
    POINTonB1_dadd(out, &t, in, NULL);
}

static void hash_to_g1(POINTonB1 *out,
                       const unsigned char *msg, size_t msg_len,
                       const unsigned char *DST, size_t DST_len)
{
    unsigned char uniform[2*H2C_L];
    vec512 u[2];
    POINTonB1 p[2];

    expand_message_xmd_sha384(uniform, sizeof(uniform), msg, msg_len,
                              DST, DST_len);
    fp_from_88_bytes(u[0], uniform);
    fp_from_88_bytes(u[1], uniform + H2C_L);

    map_to_E1_svdw(&p[0], u[0]);
    map_to_E1_svdw(&p[1], u[1]);
    POINTonB1_dadd(&p[0], &p[0], &p[1], NULL);
    POINTonB1_clear_cofactor(out, &p[0]);
}
