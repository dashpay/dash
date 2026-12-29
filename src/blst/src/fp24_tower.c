/*
 * Copyright Supranational LLC
 * Licensed under the Apache License, Version 2.0, see LICENSE for details.
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * Fp12 = Fp4[s]  / (s^3 - v)
 * Fp24 = Fp12[z] / (z^2 - s)
 *
 * This is fp12_tower.c one level up: Fp2 becomes Fp4 and the non-residue
 * u+1 becomes v. An element a of Fp24 is a[j][i], the coefficient of
 * s^i z^j = z^(2i+j).
 */

#include "fields24.h"

/*
 * Fp12
 */
static void add_fp12(vec512fp12 ret, const vec512fp12 a, const vec512fp12 b)
{
    add_fp4(ret[0], a[0], b[0]);
    add_fp4(ret[1], a[1], b[1]);
    add_fp4(ret[2], a[2], b[2]);
}

static void sub_fp12(vec512fp12 ret, const vec512fp12 a, const vec512fp12 b)
{
    sub_fp4(ret[0], a[0], b[0]);
    sub_fp4(ret[1], a[1], b[1]);
    sub_fp4(ret[2], a[2], b[2]);
}

static void neg_fp12(vec512fp12 ret, const vec512fp12 a)
{
    neg_fp4(ret[0], a[0]);
    neg_fp4(ret[1], a[1]);
    neg_fp4(ret[2], a[2]);
}

typedef vec1024fp4 vec1024fp12[3];

static inline void add_fp12x2(vec1024fp12 ret, const vec1024fp12 a, const vec1024fp12 b)
{
    add_fp4x2(ret[0], a[0], b[0]);
    add_fp4x2(ret[1], a[1], b[1]);
    add_fp4x2(ret[2], a[2], b[2]);
}

static inline void sub_fp12x2(vec1024fp12 ret, const vec1024fp12 a, const vec1024fp12 b)
{
    sub_fp4x2(ret[0], a[0], b[0]);
    sub_fp4x2(ret[1], a[1], b[1]);
    sub_fp4x2(ret[2], a[2], b[2]);
}

static inline void redc_fp12x2(vec512fp12 ret, const vec1024fp12 a)
{
    redc_fp4x2(ret[0], a[0]);
    redc_fp4x2(ret[1], a[1]);
    redc_fp4x2(ret[2], a[2]);
}

static void mul_fp12x2(vec1024fp12 ret, const vec512fp12 a, const vec512fp12 b)
{
    vec1024fp4 t0, t1, t2, tx;
    vec512fp4 aa, bb;

    mul_fp4x2(t0, a[0], b[0]);
    mul_fp4x2(t1, a[1], b[1]);
    mul_fp4x2(t2, a[2], b[2]);

    /* ret[0] = (a1*b2 + a2*b1)*v + a0*b0 */
    add_fp4(aa, a[1], a[2]);
    add_fp4(bb, b[1], b[2]);
    mul_fp4x2(tx, aa, bb);
    sub_fp4x2(tx, tx, t1);
    sub_fp4x2(tx, tx, t2);
    mul_by_v_fp4x2(ret[0], tx);
    add_fp4x2(ret[0], ret[0], t0);

    /* ret[1] = a0*b1 + a1*b0 + a2*b2*v */
    add_fp4(aa, a[0], a[1]);
    add_fp4(bb, b[0], b[1]);
    mul_fp4x2(ret[1], aa, bb);
    sub_fp4x2(ret[1], ret[1], t0);
    sub_fp4x2(ret[1], ret[1], t1);
    mul_by_v_fp4x2(tx, t2);
    add_fp4x2(ret[1], ret[1], tx);

    /* ret[2] = a0*b2 + a2*b0 + a1*b1 */
    add_fp4(aa, a[0], a[2]);
    add_fp4(bb, b[0], b[2]);
    mul_fp4x2(ret[2], aa, bb);
    sub_fp4x2(ret[2], ret[2], t0);
    sub_fp4x2(ret[2], ret[2], t2);
    add_fp4x2(ret[2], ret[2], t1);
}

/* a * s, double width */
static inline void mul_by_s_fp12x2(vec1024fp12 ret, const vec1024fp12 a)
{
    vec1024fp4 t;

    mul_by_v_fp4x2(t, a[2]);
    vec_copy(ret[2], a[1], sizeof(a[1]));
    vec_copy(ret[1], a[0], sizeof(a[0]));
    vec_copy(ret[0], t, sizeof(t));
}

/* a * (b0 + b1 s), double width */
static void mul_by_xy0_fp12x2(vec1024fp12 ret, const vec512fp12 a,
                                               const vec512fp4 b0,
                                               const vec512fp4 b1)
{
    vec1024fp4 t0, t1, tx;
    vec512fp4 aa, bb;

    mul_fp4x2(t0, a[0], b0);
    mul_fp4x2(t1, a[1], b1);

    /* ret[0] = a2*b1*v + a0*b0 */
    mul_fp4x2(tx, a[2], b1);
    mul_by_v_fp4x2(ret[0], tx);
    add_fp4x2(ret[0], ret[0], t0);

    /* ret[1] = a0*b1 + a1*b0 */
    add_fp4(aa, a[0], a[1]);
    add_fp4(bb, b0, b1);
    mul_fp4x2(ret[1], aa, bb);
    sub_fp4x2(ret[1], ret[1], t0);
    sub_fp4x2(ret[1], ret[1], t1);

    /* ret[2] = a2*b0 + a1*b1 */
    mul_fp4x2(ret[2], a[2], b0);
    add_fp4x2(ret[2], ret[2], t1);
}

static void mul_fp12(vec512fp12 ret, const vec512fp12 a, const vec512fp12 b)
{
    vec1024fp12 t;

    mul_fp12x2(t, a, b);
    redc_fp12x2(ret, t);
}

static void sqr_fp12(vec512fp12 ret, const vec512fp12 a)
{
    vec512fp4 s0, m01, m12, s2;

    sqr_fp4(s0, a[0]);

    mul_fp4(m01, a[0], a[1]);
    add_fp4(m01, m01, m01);

    mul_fp4(m12, a[1], a[2]);
    add_fp4(m12, m12, m12);

    sqr_fp4(s2, a[2]);

    /* ret[2] = a1^2 + 2*(a0*a2) */
    add_fp4(ret[2], a[2], a[1]);
    add_fp4(ret[2], ret[2], a[0]);
    sqr_fp4(ret[2], ret[2]);
    sub_fp4(ret[2], ret[2], s0);
    sub_fp4(ret[2], ret[2], s2);
    sub_fp4(ret[2], ret[2], m01);
    sub_fp4(ret[2], ret[2], m12);

    /* ret[0] = a0^2 + 2*(a1*a2)*v */
    mul_by_v_fp4(ret[0], m12);
    add_fp4(ret[0], ret[0], s0);

    /* ret[1] = a2^2*v + 2*(a0*a1) */
    mul_by_v_fp4(ret[1], s2);
    add_fp4(ret[1], ret[1], m01);
}

/* a * s */
static inline void mul_by_s_fp12(vec512fp12 ret, const vec512fp12 a)
{
    vec512fp4 t;

    mul_by_v_fp4(t, a[2]);
    vec_copy(ret[2], a[1], sizeof(a[1]));
    vec_copy(ret[1], a[0], sizeof(a[0]));
    vec_copy(ret[0], t, sizeof(t));
}

static void inverse_fp12(vec512fp12 ret, const vec512fp12 a)
{
    vec512fp4 c0, c1, c2, t0, t1;

    /* c0 = a0^2 - (a1*a2)*v */
    sqr_fp4(c0, a[0]);
    mul_fp4(t0, a[1], a[2]);
    mul_by_v_fp4(t0, t0);
    sub_fp4(c0, c0, t0);

    /* c1 = a2^2*v - (a0*a1) */
    sqr_fp4(c1, a[2]);
    mul_by_v_fp4(c1, c1);
    mul_fp4(t0, a[0], a[1]);
    sub_fp4(c1, c1, t0);

    /* c2 = a1^2 - a0*a2 */
    sqr_fp4(c2, a[1]);
    mul_fp4(t0, a[0], a[2]);
    sub_fp4(c2, c2, t0);

    /* (a2*c1 + a1*c2)*v + a0*c0 */
    mul_fp4(t0, c1, a[2]);
    mul_fp4(t1, c2, a[1]);
    add_fp4(t0, t0, t1);
    mul_by_v_fp4(t0, t0);
    mul_fp4(t1, c0, a[0]);
    add_fp4(t0, t0, t1);

    reciprocal_fp4(t1, t0);

    mul_fp4(ret[0], c0, t1);
    mul_fp4(ret[1], c1, t1);
    mul_fp4(ret[2], c2, t1);
}

/*
 * Fp24
 */
static void mul_fp24(vec512fp24 ret, const vec512fp24 a, const vec512fp24 b)
{
    vec1024fp12 t0, t1, rx;
    vec512fp12 aa, bb;

    mul_fp12x2(t0, a[0], b[0]);
    mul_fp12x2(t1, a[1], b[1]);

    /* ret[1] = a0*b1 + a1*b0 */
    add_fp12(aa, a[0], a[1]);
    add_fp12(bb, b[0], b[1]);
    mul_fp12x2(rx, aa, bb);
    sub_fp12x2(rx, rx, t0);
    sub_fp12x2(rx, rx, t1);
    redc_fp12x2(ret[1], rx);

    /* ret[0] = a0*b0 + a1*b1*s */
    mul_by_s_fp12x2(rx, t1);
    add_fp12x2(rx, rx, t0);
    redc_fp12x2(ret[0], rx);
}

static void sqr_fp24(vec512fp24 ret, const vec512fp24 a)
{
    vec1024fp12 t0, t1, tx;
    vec512fp12 aa, bb;

    add_fp12(aa, a[0], a[1]);
    mul_by_s_fp12(bb, a[1]);
    add_fp12(bb, a[0], bb);
    mul_fp12x2(t0, aa, bb);
    mul_fp12x2(t1, a[0], a[1]);

    /* ret[0] = (a0 + a1)*(a0 + a1*s) - a0*a1 - a0*a1*s = a0^2 + a1^2*s */
    sub_fp12x2(t0, t0, t1);
    mul_by_s_fp12x2(tx, t1);
    sub_fp12x2(t0, t0, tx);
    redc_fp12x2(ret[0], t0);

    /* ret[1] = 2*(a0*a1) */
    add_fp12x2(t1, t1, t1);
    redc_fp12x2(ret[1], t1);
}

/*
 * a times a line l2 + l1 z + l0 z^3, that is (l2, 0, 0) + (l1, l0, 0) z,
 * as line_by_Px2() leaves it in line[2], line[1], line[0]
 */
static void mul_by_line_fp24(vec512fp24 ret, const vec512fp24 a,
                                             const vec512fp4 line[3])
{
    vec1024fp12 t0, t1, rx;
    vec512fp12 t2;
    vec512fp4 b0;

    mul_fp4x2(t0[0], a[0][0], line[2]);
    mul_fp4x2(t0[1], a[0][1], line[2]);
    mul_fp4x2(t0[2], a[0][2], line[2]);
    mul_by_xy0_fp12x2(t1, a[1], line[1], line[0]);

    /* ret[1] = (a0 + a1)*(l2 + l1 + l0 s) - t0 - t1 */
    add_fp4(b0, line[2], line[1]);
    add_fp12(t2, a[0], a[1]);
    mul_by_xy0_fp12x2(rx, t2, b0, line[0]);
    sub_fp12x2(rx, rx, t0);
    sub_fp12x2(rx, rx, t1);
    redc_fp12x2(ret[1], rx);

    /* ret[0] = t0 + t1*s */
    mul_by_s_fp12x2(rx, t1);
    add_fp12x2(rx, rx, t0);
    redc_fp12x2(ret[0], rx);
}

static inline void conjugate_fp24(vec512fp24 a)
{   neg_fp12(a[1], a[1]);   }

static void inverse_fp24(vec512fp24 ret, const vec512fp24 a)
{
    vec512fp12 t0, t1;

    sqr_fp12(t0, a[0]);
    sqr_fp12(t1, a[1]);
    mul_by_s_fp12(t1, t1);
    sub_fp12(t0, t0, t1);

    inverse_fp12(t1, t0);

    mul_fp12(ret[0], a[0], t1);
    mul_fp12(ret[1], a[1], t1);
    neg_fp12(ret[1], ret[1]);
}

/* (a0 + a1 t)^2 in Fp8 = Fp4[t]/(t^2 - v) */
static void sqr_fp8(vec512fp4 ret[2], const vec512fp4 a0, const vec512fp4 a1)
{
    vec1024fp4 t0, t1, t2;
    vec512fp4 s;

    sqr_fp4x2(t0, a0);
    sqr_fp4x2(t1, a1);
    add_fp4(s, a0, a1);

    mul_by_v_fp4x2(t2, t1);
    add_fp4x2(t2, t2, t0);
    redc_fp4x2(ret[0], t2);

    sqr_fp4x2(t2, s);
    sub_fp4x2(t2, t2, t0);
    sub_fp4x2(t2, t2, t1);
    redc_fp4x2(ret[1], t2);
}

/* Granger-Scott, for a in the cyclotomic subgroup of order p^8 - p^4 + 1 */
static void cyclotomic_sqr_fp24(vec512fp24 ret, const vec512fp24 a)
{
    vec512fp4 t0[2], t1[2], t2[2];

    sqr_fp8(t0, a[0][0], a[1][1]);
    sqr_fp8(t1, a[1][0], a[0][2]);
    sqr_fp8(t2, a[0][1], a[1][2]);

    sub_fp4(ret[0][0], t0[0],     a[0][0]);
    add_fp4(ret[0][0], ret[0][0], ret[0][0]);
    add_fp4(ret[0][0], ret[0][0], t0[0]);

    sub_fp4(ret[0][1], t1[0],     a[0][1]);
    add_fp4(ret[0][1], ret[0][1], ret[0][1]);
    add_fp4(ret[0][1], ret[0][1], t1[0]);

    sub_fp4(ret[0][2], t2[0],     a[0][2]);
    add_fp4(ret[0][2], ret[0][2], ret[0][2]);
    add_fp4(ret[0][2], ret[0][2], t2[0]);

    mul_by_v_fp4(t2[1], t2[1]);
    add_fp4(ret[1][0], t2[1],     a[1][0]);
    add_fp4(ret[1][0], ret[1][0], ret[1][0]);
    add_fp4(ret[1][0], ret[1][0], t2[1]);

    add_fp4(ret[1][1], t0[1],     a[1][1]);
    add_fp4(ret[1][1], ret[1][1], ret[1][1]);
    add_fp4(ret[1][1], ret[1][1], t0[1]);

    add_fp4(ret[1][2], t1[1],     a[1][2]);
    add_fp4(ret[1][2], ret[1][2], ret[1][2]);
    add_fp4(ret[1][2], ret[1][2], t1[1]);
}

/* a^(p^n) for n = 1, 2 or 4 */
static void frobenius_map_fp24(vec512fp24 ret, const vec512fp24 a, size_t n)
{
    const vec512fp4 *coeffs = n == 1 ? BLS24_FROB1 :
                                n == 2 ? BLS24_FROB2 : BLS24_FROB4;
    size_t i, j;

    for (j = 0; j < 2; j++) {
        for (i = 0; i < 3; i++) {
            size_t k = 2*i + j;

            if (n == 1)
                frobenius_fp4(ret[j][i], a[j][i]);
            else if (n == 2)
                frobenius2_fp4(ret[j][i], a[j][i]);
            else
                vec_copy(ret[j][i], a[j][i], sizeof(a[j][i]));
            if (k != 0)
                mul_fp4(ret[j][i], ret[j][i], coeffs[k]);
        }
    }
}

static inline bool_t is_one_fp24(const vec512fp24 a)
{
    return vec_is_equal(a[0][0][0][0], BLS24_ONE, sizeof(vec512)) &
           vec_is_zero(a[0][0][0][1],
                       sizeof(vec512fp24) - sizeof(vec512));
}

static inline void one_fp24(vec512fp24 a)
{
    vec_zero(a, sizeof(vec512fp24));
    vec_copy(a[0][0][0][0], BLS24_ONE, sizeof(vec512));
}
