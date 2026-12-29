/*
 * Copyright Supranational LLC
 * Licensed under the Apache License, Version 2.0, see LICENSE for details.
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * The two groups of BLS24-509.
 *
 *   G1 on E  : y^2 = x^3 + 1     over Fp,  POINTonB1
 *   G2 on E' : y^2 = x^3 + 1/v   over Fp4, POINTonB2 (D-type sextic twist)
 *
 * Point arithmetic is blst's: the macros of ec_ops.h and ec_mult.h
 * instantiated for the 512-bit field and its quartic extension.
 */

#include "fields24.h"

/*
 * point.h also declares the points of BLS12-381, which this unit never
 * defines, and ec_ops.h and ec_mult.h generate more functions than
 * one curve calls: from here on, as in blst, unused functions are not
 * reported. fields24.h and fp24_tower.c, above, are held to the warning.
 */
#if defined(__GNUC__) || defined(__clang__)
# pragma GCC diagnostic ignored "-Wunused-function"
#endif
#include "point.h"
#include "errors.h"

DECLARE_POINT(POINTonB1, 512)
DECLARE_POINT(POINTonB2, 512fp4)

static const vec512fp4 BLS24_ONE4 = { { { ONE_MONT_P24 } } };

/*
 * Common to both groups
 */
#define POINT_JACOBIAN_IMPL(ptype, bits, field, one) \
static void ptype##_cneg(ptype *p, bool_t cbit) \
{   cneg_##field(p->Y, p->Y, cbit);   } \
\
static void ptype##_from_Jacobian(ptype *out, const ptype *in) \
{ \
    vec##bits Z, ZZ; \
    limb_t inf = vec_is_zero(in->Z, sizeof(in->Z)); \
\
    reciprocal_##field(Z, in->Z);                       /* 1/Z   */\
\
    sqr_##field(ZZ, Z); \
    mul_##field(out->X, in->X, ZZ);                     /* X = X/Z^2 */\
\
    mul_##field(ZZ, ZZ, Z); \
    mul_##field(out->Y, in->Y, ZZ);                     /* Y = Y/Z^3 */\
\
    vec_select(out->Z, in->Z, one, sizeof(out->Z), inf); /* Z = inf ? 0 : 1 */\
} \
\
static void ptype##_to_affine(ptype##_affine *out, const ptype *in) \
{ \
    ptype p; \
\
    if (!vec_is_equal(in->Z, one, sizeof(in->Z))) { \
        ptype##_from_Jacobian(&p, in); \
        in = &p; \
    } \
    vec_copy(out, in, sizeof(*out)); \
} \
\
static void ptype##_from_affine(ptype *out, const ptype##_affine *in) \
{ \
    vec_copy(out, in, sizeof(*in)); \
    vec_select(out->Z, in->X, one, sizeof(out->Z), \
                       vec_is_zero(in, sizeof(*in))); \
} \
\
static bool_t ptype##_is_inf(const ptype *p) \
{   return vec_is_zero(p->Z, sizeof(p->Z));   }

POINT_JACOBIAN_IMPL(POINTonB1, 512, fp, BLS24_ONE)
POINT_JACOBIAN_IMPL(POINTonB2, 512fp4, fp4, BLS24_ONE4)

#include "ec_ops.h"
POINT_DADD_IMPL(POINTonB1, 512, fp)
POINT_DADD_AFFINE_IMPL_A0(POINTonB1, 512, fp, BLS24_ONE)
POINT_ADD_IMPL(POINTonB1, 512, fp)
POINT_ADD_AFFINE_IMPL(POINTonB1, 512, fp, BLS24_ONE)
POINT_DOUBLE_IMPL_A0(POINTonB1, 512, fp)
POINT_IS_EQUAL_IMPL(POINTonB1, 512, fp)

POINT_DADD_IMPL(POINTonB2, 512fp4, fp4)
POINT_DADD_AFFINE_IMPL_A0(POINTonB2, 512fp4, fp4, BLS24_ONE4)
POINT_ADD_IMPL(POINTonB2, 512fp4, fp4)
POINT_ADD_AFFINE_IMPL(POINTonB2, 512fp4, fp4, BLS24_ONE4)
POINT_DOUBLE_IMPL_A0(POINTonB2, 512fp4, fp4)
POINT_IS_EQUAL_IMPL(POINTonB2, 512fp4, fp4)

#include "ec_mult.h"
POINT_MULT_SCALAR_WX_IMPL(POINTonB1, 5)     /* GLV, 2 points */
POINT_MULT_SCALAR_WX_IMPL(POINTonB2, 4)     /* GLS, 8 points */

/*
 * Curve equations
 */
static bool_t POINTonB1_affine_on_curve(const POINTonB1_affine *p)
{
    vec512 XXX, YY;

    sqr_fp(XXX, p->X);
    mul_fp(XXX, XXX, p->X);                             /* X^3 */
    add_fp(XXX, XXX, BLS24_ONE);                        /* X^3 + 1 */
    sqr_fp(YY, p->Y);                                   /* Y^2 */

    return vec_is_equal(XXX, YY, sizeof(XXX));
}

static bool_t POINTonB2_affine_on_curve(const POINTonB2_affine *p)
{
    vec512fp4 XXX, YY;

    sqr_fp4(XXX, p->X);
    mul_fp4(XXX, XXX, p->X);                            /* X^3 */
    add_fp4(XXX, XXX, BLS24_B_E2);     /* X^3 + 1/v */
    sqr_fp4(YY, p->Y);                                  /* Y^2 */

    return vec_is_equal(XXX, YY, sizeof(XXX));
}

static bool_t POINTonB1_on_curve(const POINTonB1 *p)
{
    vec512 XXX, YY, BZ6;
    limb_t inf = vec_is_zero(p->Z, sizeof(p->Z));

    sqr_fp(BZ6, p->Z);
    mul_fp(BZ6, BZ6, p->Z);
    sqr_fp(BZ6, BZ6);                                   /* Z^6 */

    sqr_fp(XXX, p->X);
    mul_fp(XXX, XXX, p->X);
    add_fp(XXX, XXX, BZ6);                              /* X^3 + Z^6 */
    sqr_fp(YY, p->Y);

    return vec_is_equal(XXX, YY, sizeof(XXX)) | inf;
}

static bool_t POINTonB2_on_curve(const POINTonB2 *p)
{
    vec512fp4 XXX, YY, BZ6;
    limb_t inf = vec_is_zero(p->Z, sizeof(p->Z));

    sqr_fp4(BZ6, p->Z);
    mul_fp4(BZ6, BZ6, p->Z);
    sqr_fp4(BZ6, BZ6);                                  /* Z^6 */
    mul_fp4(BZ6, BZ6, BLS24_B_E2);     /* Z^6 / v */

    sqr_fp4(XXX, p->X);
    mul_fp4(XXX, XXX, p->X);
    add_fp4(XXX, XXX, BZ6);
    sqr_fp4(YY, p->Y);

    return vec_is_equal(XXX, YY, sizeof(XXX)) | inf;
}

/*
 * Square roots in Fp2 and Fp4, for decompression. Variable time: only
 * public points are decompressed.
 */
static inline bool_t is_square_fp2(const vec512x a)
{
    vec512 n, t;

    sqr_fp(n, a[0]);
    sqr_fp(t, a[1]);
    add_fp(n, n, t);
    return is_square_fp(n);
}

static bool_t sqrt_fp2(vec512x out, const vec512x a)
{
    vec512 n, g, d, t;

    if (vec_is_zero(a[1], sizeof(a[1]))) {
        if (is_square_fp(a[0])) {
            (void)sqrt_fp(out[0], a[0]);
            vec_zero(out[1], sizeof(out[1]));
            return 1;
        }
        /* (b u)^2 = -b^2 */
        neg_fp(t, a[0]);
        if (!sqrt_fp(out[1], t))
            return 0;
        vec_zero(out[0], sizeof(out[0]));
        return 1;
    }

    /* x0^2 = (a0 +- sqrt(a0^2 + a1^2)) / 2, x1 = a1 / (2 x0) */
    sqr_fp(n, a[0]);
    sqr_fp(t, a[1]);
    add_fp(n, n, t);
    if (!sqrt_fp(g, n))
        return 0;
    add_fp(d, a[0], g);
    mul_fp(d, d, BLS24_INV2);
    if (!is_square_fp(d)) {
        sub_fp(d, a[0], g);
        mul_fp(d, d, BLS24_INV2);
    }
    if (!sqrt_fp(t, d))
        return 0;
    add_fp(d, t, t);
    reciprocal_fp(d, d);
    mul_fp(out[1], a[1], d);
    vec_copy(out[0], t, sizeof(t));

    return 1;
}

static bool_t sqrt_fp4(vec512fp4 out, const vec512fp4 a)
{
    vec512x n, g, d, t;
    vec512fp4 r;

    if (vec_is_zero(a[1], sizeof(a[1]))) {
        if (is_square_fp2(a[0])) {
            (void)sqrt_fp2(out[0], a[0]);
            vec_zero(out[1], sizeof(out[1]));
            return 1;
        }
        /* (b v)^2 = b^2 (1+u): b = sqrt(a0 / (1+u)), 1/(1+u) = (1-u)/2 */
        vec_copy(t[0], a[0][0], sizeof(t[0]));
        vec_copy(t[1], a[0][1], sizeof(t[1]));
        add_fp(d[0], t[0], t[1]);
        sub_fp(d[1], t[1], t[0]);                   /* a0 (1-u) */
        mul_fp2_by_fp(d, d, BLS24_INV2);
        if (!sqrt_fp2(out[1], d))
            return 0;
        vec_zero(out[0], sizeof(out[0]));
        return 1;
    }

    sqr_fp2(n, a[0]);
    sqr_fp2(t, a[1]);
    mul_by_u_plus_1_fp2(t, t);
    sub_fp2(n, n, t);                   /* norm a0^2 - (1+u) a1^2 */
    if (!is_square_fp2(n) || !sqrt_fp2(g, n))
        return 0;

    add_fp2(d, a[0], g);
    mul_fp2_by_fp(d, d, BLS24_INV2);
    if (!is_square_fp2(d)) {
        sub_fp2(d, a[0], g);
        mul_fp2_by_fp(d, d, BLS24_INV2);
    }
    if (!sqrt_fp2(t, d))
        return 0;
    vec_copy(r[0], t, sizeof(t));
    add_fp2(t, t, t);
    reciprocal_fp2(t, t);
    mul_fp2(r[1], a[1], t);

    sqr_fp4(out, r);
    if (!vec_is_equal(out, a, sizeof(vec512fp4)))
        return 0;
    vec_copy(out, r, sizeof(r));
    return 1;
}

/*
 * Encodings. G1: 64 bytes, x big-endian; G2: 256 bytes, the coordinates
 * c3, c2, c1, c0 of x = (c0 + c1 u) + (c2 + c3 u) v, each 64 bytes
 * big-endian. The top three bits of the first byte are flags: 0x80
 * compressed (always), 0x40 infinity, 0x20 the larger of y and -y.
 * An element of Fp4 is the larger when its highest non-zero coefficient,
 * from c3 down, is above (p-1)/2.
 */

/* a - p: returns the borrow, 1 iff a < p; |ret| may be |a| */
static limb_t sub_p(vec512 ret, const vec512 a)
{
    llimb_t limbx;
    limb_t borrow;
    size_t i;

    for (borrow = 0, i = 0; i < NL24; i++) {
        limbx = a[i] - (BLS24_P[i] + (llimb_t)borrow);
        ret[i] = (limb_t)limbx;
        borrow = (limb_t)(limbx >> LIMB_T_BITS) & 1;
    }
    return borrow;
}

/* 1 if a > (p-1)/2, that is if 2a >= p, for a canonical value below p */
static limb_t is_upper_half(const vec512 a)
{
    vec512 t;
    limb_t carry = 0;
    size_t i;

    for (i = 0; i < NL24; i++) {
        t[i] = (a[i] << 1) | carry;
        carry = a[i] >> (LIMB_T_BITS - 1);
    }
    return sub_p(t, t) ^ 1;             /* 2a < 2^510: no carry out */
}

static limb_t sign_fp(const vec512 a_mont)
{
    vec512 t;
    from_fp(t, a_mont);
    return is_upper_half(t);
}

static limb_t sign_fp4(const vec512fp4 a_mont)
{
    vec512 t;
    int k;

    for (k = 3; k >= 0; k--) {
        from_fp(t, a_mont[k >> 1][k & 1]);
        if (!vec_is_zero(t, sizeof(t)))
            return is_upper_half(t);
    }
    return 0;
}

/* whether the 64 bytes, flags cleared, are below p; writes Montgomery form */
static bool_t fp_from_bytes(vec512 out, const unsigned char in[64])
{
    vec512 t, s;

    limbs_from_be_bytes(t, in, 64);
    if (!sub_p(s, t))
        return 0;
    to_fp(out, t);
    return 1;
}

static void fp_to_bytes(unsigned char out[64], const vec512 a)
{
    vec512 t;
    from_fp(t, a);
    be_bytes_from_limbs(out, t, 64);
}

static void POINTonB1_affine_Compress(unsigned char out[64],
                                      const POINTonB1_affine *in)
{
    fp_to_bytes(out, in->X);
    out[0] |= 0x80 | (sign_fp(in->Y) ? 0x20 : 0);
}

static void POINTonB1_Compress(unsigned char out[64], const POINTonB1 *in)
{
    POINTonB1_affine a;

    if (POINTonB1_is_inf(in)) {
        bytes_zero(out, 64);
        out[0] = 0xc0;
        return;
    }
    POINTonB1_to_affine(&a, in);
    POINTonB1_affine_Compress(out, &a);
}

static void POINTonB2_affine_Compress(unsigned char out[256],
                                      const POINTonB2_affine *in)
{
    int k;

    for (k = 3; k >= 0; k--)
        fp_to_bytes(out + 64*(3-k), in->X[k >> 1][k & 1]);
    out[0] |= 0x80 | (sign_fp4(in->Y) ? 0x20 : 0);
}

static void POINTonB2_Compress(unsigned char out[256], const POINTonB2 *in)
{
    POINTonB2_affine a;

    if (POINTonB2_is_inf(in)) {
        bytes_zero(out, 256);
        out[0] = 0xc0;
        return;
    }
    POINTonB2_to_affine(&a, in);
    POINTonB2_affine_Compress(out, &a);
}

/*
 * Flags: BLST_SUCCESS with *inf set for the encoding of infinity,
 * BLST_BAD_ENCODING for any combination no encoder writes.
 */
static BLST_ERROR read_flags(const unsigned char *in, size_t len,
                             bool_t *inf, bool_t *sign)
{
    unsigned char in0 = in[0];

    if (!(in0 & 0x80))
        return BLST_BAD_ENCODING;
    *sign = (in0 >> 5) & 1;
    *inf = (in0 >> 6) & 1;
    if (*inf) {
        if (*sign || (in0 & 0x1f) || !bytes_are_zero(in + 1, len - 1))
            return BLST_BAD_ENCODING;
    }
    return BLST_SUCCESS;
}

/* A point of the curve, or infinity; the subgroup is not checked. */
static BLST_ERROR POINTonB1_Uncompress(POINTonB1_affine *out,
                                       const unsigned char in[64])
{
    bool_t inf, sign;
    unsigned char buf[64];
    vec512 YY;
    BLST_ERROR err;

    if ((err = read_flags(in, 64, &inf, &sign)) != BLST_SUCCESS)
        return err;
    if (inf) {
        vec_zero(out, sizeof(*out));
        return BLST_SUCCESS;
    }
    vec_copy(buf, in, 64);
    buf[0] &= 0x1f;
    if (!fp_from_bytes(out->X, buf))
        return BLST_BAD_ENCODING;

    sqr_fp(YY, out->X);
    mul_fp(YY, YY, out->X);
    add_fp(YY, YY, BLS24_ONE);
    if (!sqrt_fp(out->Y, YY))
        return BLST_POINT_NOT_ON_CURVE;
    cneg_fp(out->Y, out->Y, sign_fp(out->Y) ^ sign);

    return BLST_SUCCESS;
}

static BLST_ERROR POINTonB2_Uncompress(POINTonB2_affine *out,
                                       const unsigned char in[256])
{
    bool_t inf, sign;
    unsigned char buf[64];
    vec512fp4 YY;
    BLST_ERROR err;
    int k;

    if ((err = read_flags(in, 256, &inf, &sign)) != BLST_SUCCESS)
        return err;
    if (inf) {
        vec_zero(out, sizeof(*out));
        return BLST_SUCCESS;
    }
    for (k = 3; k >= 0; k--) {
        vec_copy(buf, in + 64*(3-k), 64);
        if (k == 3)
            buf[0] &= 0x1f;
        if (!fp_from_bytes(out->X[k >> 1][k & 1], buf))
            return BLST_BAD_ENCODING;
    }

    sqr_fp4(YY, out->X);
    mul_fp4(YY, YY, out->X);
    add_fp4(YY, YY, BLS24_B_E2);
    if (!sqrt_fp4(out->Y, YY))
        return BLST_POINT_NOT_ON_CURVE;
    cneg_fp4(out->Y, out->Y, sign_fp4(out->Y) ^ sign);

    return BLST_SUCCESS;
}

/*
 * Multiplication by |x| = 2^51 + 2^28 - 2^11 + 1, the curve's seed with its
 * sign dropped. A public constant: the sequence of operations is fixed.
 */
#define POINT_MULT_X_IMPL(ptype) \
static void ptype##_mult_absx(ptype *out, const ptype *in) \
{ \
    ptype t, neg; \
    size_t i; \
\
    vec_copy(&neg, in, sizeof(neg)); \
    ptype##_cneg(&neg, 1); \
    vec_copy(&t, in, sizeof(t)); \
    for (i = 51; i-- > 0;) { \
        ptype##_double(&t, &t); \
        if (i == 28) ptype##_dadd(&t, &t, in, NULL); \
        if (i == 11) ptype##_dadd(&t, &t, &neg, NULL); \
        if (i == 0)  ptype##_dadd(&t, &t, in, NULL); \
    } \
    vec_copy(out, &t, sizeof(t)); \
}

POINT_MULT_X_IMPL(POINTonB1)
POINT_MULT_X_IMPL(POINTonB2)

/*
 * G1: phi(x, y) = (beta x, y) acts on G1 as x^4 - 1. A point P of E(Fp)
 * is in G1 iff [x^4] P == phi(P) + P.
 */
static void POINTonB1_phi(POINTonB1 *out, const POINTonB1 *in)
{
    mul_fp(out->X, in->X, BLS24_BETA);
    vec_copy(out->Y, in->Y, sizeof(out->Y));
    vec_copy(out->Z, in->Z, sizeof(out->Z));
}

static bool_t POINTonB1_in_G1(const POINTonB1 *p)
{
    POINTonB1 t, s;

    POINTonB1_mult_absx(&t, p);
    POINTonB1_mult_absx(&t, &t);
    POINTonB1_mult_absx(&t, &t);
    POINTonB1_mult_absx(&t, &t);        /* [x^4] P */
    POINTonB1_phi(&s, p);
    POINTonB1_dadd(&s, &s, p, NULL);    /* phi(P) + P */

    return POINTonB1_is_equal(&t, &s);
}

/*
 * G2: psi = twist^-1 o Frobenius o twist acts on G2 as p = x mod r.
 * A point Q of E'(Fp4) is in G2 iff psi(Q) == [x] Q.
 */
static void POINTonB2_psi(POINTonB2 *out, const POINTonB2 *in)
{
    /* in Jacobian coordinates (X, Y, Z): (X^p cx, Y^p cy, Z^p) */
    frobenius_fp4(out->X, in->X);
    mul_fp4(out->X, out->X, BLS24_PSI_X);
    frobenius_fp4(out->Y, in->Y);
    mul_fp4(out->Y, out->Y, BLS24_PSI_Y);
    frobenius_fp4(out->Z, in->Z);
}

static bool_t POINTonB2_in_G2(const POINTonB2 *p)
{
    POINTonB2 t, s;

    POINTonB2_mult_absx(&t, p);
    POINTonB2_cneg(&t, 1);              /* [x] Q, x < 0 */
    POINTonB2_psi(&s, p);

    return POINTonB2_is_equal(&t, &s);
}
