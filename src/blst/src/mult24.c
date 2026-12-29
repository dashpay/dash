/*
 * Copyright Supranational LLC
 * Licensed under the Apache License, Version 2.0, see LICENSE for details.
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * Scalar multiplication with the endomorphisms, and multi-scalar sums.
 *
 *   G1: phi acts as x^4 - 1, so [x^4] P = phi(P) + P and a scalar below r
 *       splits as k = k0 + k1 x^4 with k0, k1 below |x|^4 (205 bits).
 *   G2: psi acts as x, so [|x|^i] Q = (-1)^i psi^i(Q) and a scalar splits
 *       into its eight digits in base |x| (52 bits each).
 *
 * The digits are taken in constant time (binary long division by |x|), so
 * the same splits serve the secret multiplications, which then run blst's
 * constant-time multi-point window method of ec_mult.h.
 */

#if LIMB_T_BITS != 64
# error "the scalar splits of this file are written for 64-bit limbs"
#endif

#define BLS24_ABSX ((limb_t)0x0008000010000000ULL - 0x800 + 1)  /* 2^51+2^28-2^11+1 */

/* the split scalars: bytes and bits of a half below |x|^4, of a digit below |x| */
#define GLV_DIM 2
#define GLV_BYTES 26                    /* |x|^4 is below 2^205 */
#define GLV_BITS 206
#define GLS_DIM 8
#define GLS_BYTES 7                     /* |x| is below 2^52 */
#define GLS_BITS 53

/*
 * q = a / |x|, returns a mod |x|, for a of n limbs; constant time in a.
 * q may be a.
 */
static limb_t div_by_absx(limb_t q[], const limb_t a[], size_t n)
{
    limb_t rem = 0, t, mask, bit;
    size_t i, j;

    for (i = n; i--;) {
        limb_t a_i = a[i], q_i = 0;
        for (j = LIMB_T_BITS; j--;) {
            bit = (a_i >> j) & 1;
            rem = (rem << 1) | bit;         /* below 2|x| < 2^53 */
            t = rem - BLS24_ABSX;
            mask = (t >> (LIMB_T_BITS-1)) - 1;  /* all ones iff rem >= |x| */
            rem = (t & mask) | (rem & ~mask);
            q_i |= (mask & 1) << j;
        }
        q[i] = q_i;
    }
    return rem;
}

/*
 * The bytes to read of a scalar of |nbits|. One below r has 52, and whatever
 * is above them is zero: a longer one doesn't overrun the caller's limbs.
 */
static size_t scalar_bytes(size_t nbits)
{
    size_t n = nbits / 8 + (nbits % 8 != 0);
    return n < 52 ? n : 52;
}

/* k (below r, |nbits| bits LE) to k0 + k1 x^4: two 26-byte LE halves */
static void split_glv(byte k0[GLV_BYTES], byte k1[GLV_BYTES],
                      const byte *scalar, size_t nbits)
{
    limb_t k[NL24], d[4], lo[NL24];
    size_t i;
    llimb_t limbx;
    limb_t carry;

    vec_zero(k, sizeof(k));
    limbs_from_le_bytes(k, scalar, scalar_bytes(nbits));
    for (i = 0; i < 4; i++)
        d[i] = div_by_absx(k, k, NL24);     /* k = k / |x|, digit d[i] */

    /* k0 = d0 + |x| (d1 + |x| (d2 + |x| d3)), below |x|^4 < 2^208 */
    vec_zero(lo, sizeof(lo));
    lo[0] = d[3];
    for (i = 3; i--;) {
        size_t j;
        for (carry = d[i], j = 0; j < NL24; j++) {
            limbx = (llimb_t)lo[j] * BLS24_ABSX + carry;
            lo[j] = (limb_t)limbx;
            carry = (limb_t)(limbx >> LIMB_T_BITS);
        }
    }
    le_bytes_from_limbs(k0, lo, GLV_BYTES);
    le_bytes_from_limbs(k1, k, GLV_BYTES);
    vec_zero(k, sizeof(k));
    vec_zero(lo, sizeof(lo));
    vec_zero(d, sizeof(d));
}

/* k (below r) to its 8 digits in base |x|, 7 bytes LE each */
static void split_gls(byte digits[GLS_DIM][GLS_BYTES],
                      const byte *scalar, size_t nbits)
{
    limb_t k[NL24], d;
    size_t i, j;

    vec_zero(k, sizeof(k));
    limbs_from_le_bytes(k, scalar, scalar_bytes(nbits));
    for (i = 0; i < GLS_DIM; i++) {
        d = div_by_absx(k, k, NL24);
        for (j = 0; j < GLS_BYTES; j++)
            digits[i][j] = (byte)(d >> (8 * j));
    }
    vec_zero(k, sizeof(k));
}

/* [k] P for P in G1 and k below r, in constant time */
static void POINTonB1_mult_glv(POINTonB1 *out, const POINTonB1 *P,
                               const byte *scalar, size_t nbits)
{
    POINTonB1 table[GLV_DIM][1<<(5-1)];
    POINTonB1 Q;
    const POINTonB1 *points[2];
    byte k0[GLV_BYTES], k1[GLV_BYTES];
    const byte *scalars[GLV_DIM] = { k0, k1 };

    split_glv(k0, k1, scalar, nbits);
    POINTonB1_phi(&Q, P);
    POINTonB1_dadd(&Q, &Q, P, NULL);    /* [x^4] P */
    points[0] = P, points[1] = &Q;
    POINTonB1s_mult_w5(out, points, GLV_DIM, scalars, GLV_BITS, table);
    vec_zero(k0, sizeof(k0));
    vec_zero(k1, sizeof(k1));
}

/*
 * [k] Q for Q in G2 and k below r, in constant time. The window table of Q
 * is computed once; the tables of psi^i(Q) are psi applied to it, which
 * costs two Frobenius maps and two multiplications in Fp4 per entry.
 */
static void POINTonB2_mult_gls(POINTonB2 *out, const POINTonB2 *Q,
                               const byte *scalar, size_t nbits)
{
    POINTonB2 table[GLS_DIM][1<<(4-1)];
    byte digits[GLS_DIM][GLS_BYTES];
    const byte *scalars[GLS_DIM];
    size_t i, j;

    split_gls(digits, scalar, nbits);
    POINTonB2_precompute_w4(table[0], Q);
    for (i = 1; i < GLS_DIM; i++)       /* [|x|^i] Q = (-1)^i psi^i(Q) */
        for (j = 0; j < (1<<(4-1)); j++) {
            POINTonB2_psi(&table[i][j], &table[i-1][j]);
            POINTonB2_cneg(&table[i][j], 1);
        }
    for (i = 0; i < GLS_DIM; i++)
        scalars[i] = digits[i];
    POINTonB2s_mult_w4(out, NULL, GLS_DIM, scalars, GLS_BITS, table);
    vec_zero(digits, sizeof(digits));
}

/*
 * [k] P for any point of the curve and any scalar, in variable time: for
 * public scalars. ec_mult.h's constant-time windows keep a dummy copy of
 * the point while the sum is at infinity, which goes wrong for points of
 * order 2 or 3 (doubling the dummy gives Z = 0). E(Fp) of BLS24-509 has both
 * ((-1, 0) and (0, +-1)), so a multiplication that may see points outside
 * the subgroups uses complete additions on the real values only.
 */
#define POINT_MULT_VARTIME_IMPL(ptype) \
static void ptype##_mult_vartime(ptype *out, const ptype *P, \
                                 const byte *scalar, size_t nbits) \
{ \
    ptype table[16], ret; \
    size_t i, w; \
    bool_t started = 0; \
\
    vec_zero(&table[0], sizeof(table[0])); \
    vec_copy(&table[1], P, sizeof(*P)); \
    for (i = 2; i < 16; i++) \
        ptype##_dadd(&table[i], &table[i-1], P, NULL); \
    vec_zero(&ret, sizeof(ret)); \
    for (w = (nbits + 3) / 4; w--;) { \
        size_t b = 4*w, d = 0; \
        for (i = 0; i < 4; i++) \
            if (b + i < nbits) \
                d |= (size_t)((scalar[(b + i) / 8] >> ((b + i) % 8)) & 1) << i; \
        if (started) \
            for (i = 0; i < 4; i++) \
                ptype##_double(&ret, &ret); \
        if (d) { \
            ptype##_dadd(&ret, &ret, &table[d], NULL); \
            started = 1; \
        } \
    } \
    vec_copy(out, &ret, sizeof(ret)); \
}

POINT_MULT_VARTIME_IMPL(POINTonB1)
POINT_MULT_VARTIME_IMPL(POINTonB2)

/*
 * Batch conversion to affine with one inversion, as multi_scalar.c's
 * POINTS_TO_AFFINE_IMPL, for a flat array and with the partial products in
 * |acc|, |npoints| elements of the caller's.
 */
#define POINTS_TO_AFFINE_IMPL24(ptype, bits, field, one) \
static void ptype##s_to_affine(ptype##_affine dst[], \
                               const ptype points[], size_t npoints, \
                               vec##bits acc[]) \
{ \
    size_t i; \
    vec##bits ZZ, ZZZ; \
    const ptype *p; \
\
    if (npoints == 0) return; \
    vec_select(acc[0], one, points[0].Z, sizeof(vec##bits), \
                       vec_is_zero(points[0].Z, sizeof(points[0].Z))); \
    for (i = 1; i < npoints; i++) { \
        vec_select(acc[i], one, points[i].Z, sizeof(vec##bits), \
                           vec_is_zero(points[i].Z, sizeof(points[i].Z))); \
        mul_##field(acc[i], acc[i], acc[i-1]); \
    } \
    reciprocal_##field(acc[npoints-1], acc[npoints-1]); \
    for (i = npoints; i--;) { \
        vec##bits inv; \
        p = &points[i]; \
        if (i) { \
            mul_##field(inv, acc[i], acc[i-1]);     /* 1/Z_i */\
            if (!vec_is_zero(p->Z, sizeof(p->Z))) \
                mul_##field(acc[i-1], acc[i], p->Z); \
            else \
                vec_copy(acc[i-1], acc[i], sizeof(acc[i])); \
        } else { \
            vec_copy(inv, acc[0], sizeof(inv)); \
        } \
        sqr_##field(ZZ, inv); \
        mul_##field(ZZZ, ZZ, inv); \
        mul_##field(dst[i].X, p->X, ZZ); \
        mul_##field(dst[i].Y, p->Y, ZZZ); \
        vec_czero(&dst[i], sizeof(dst[i]), vec_is_zero(p->Z, sizeof(p->Z))); \
    } \
}

POINTS_TO_AFFINE_IMPL24(POINTonB1, 512, fp, BLS24_ONE)
POINTS_TO_AFFINE_IMPL24(POINTonB2, 512fp4, fp4, BLS24_ONE4)

/*
 * Pippenger: multi_scalar.c's POINTS_MULT_PIPPENGER_IMPL, verbatim but
 * for the exported wrappers, on blst's xyzz buckets.
 */
static size_t pippenger_window_size(size_t npoints)
{
    size_t wbits;

    for (wbits=0; npoints>>=1; wbits++) ;

    if (wbits > 27)
        return 24;
    else if (wbits > 12)
        return wbits - 3;
    else if (wbits > 8)
        return wbits - 2;
    else if (wbits > 4)
        return wbits - 1;

    return wbits ? 2 : 1;
}

#define DECLARE_PRIVATE_POINTXYZZ(ptype, bits) \
typedef struct { vec##bits X,Y,ZZZ,ZZ; } ptype##xyzz;

#define POINTS_MULT_PIPPENGER_IMPL24(ptype) \
static void ptype##_integrate_buckets(ptype *out, ptype##xyzz buckets[], \
                                                  size_t wbits) \
{ \
    ptype##xyzz ret[1], acc[1]; \
    size_t n = (size_t)1 << wbits; \
\
    vec_copy(acc, &buckets[--n], sizeof(acc)); \
    vec_copy(ret, &buckets[n], sizeof(ret)); \
    vec_zero(&buckets[n], sizeof(buckets[n])); \
    while (n--) { \
        ptype##xyzz_dadd(acc, acc, &buckets[n]); \
        ptype##xyzz_dadd(ret, ret, acc); \
        vec_zero(&buckets[n], sizeof(buckets[n])); \
    } \
    ptype##xyzz_to_Jacobian(out, ret); \
} \
\
static void ptype##_bucket(ptype##xyzz buckets[], limb_t booth_idx, \
                           size_t wbits, const ptype##_affine *p) \
{ \
    bool_t booth_sign = (booth_idx >> wbits) & 1; \
\
    booth_idx &= (1<<wbits) - 1; \
    if (booth_idx--) \
        ptype##xyzz_dadd_affine(&buckets[booth_idx], &buckets[booth_idx], \
                                                     p, booth_sign); \
} \
\
static void ptype##s_tile_pippenger(ptype *ret, \
                                    const ptype##_affine points[], \
                                    size_t npoints, \
                                    const byte *scalars, size_t nbits, \
                                    ptype##xyzz buckets[], \
                                    size_t bit0, size_t wbits, size_t cbits) \
{ \
    limb_t wmask, wval; \
    size_t i, z, nbytes; \
\
    nbytes = (nbits + 7)/8; \
    wmask = ((limb_t)1 << (wbits+1)) - 1; \
    z = is_zero(bit0); \
    bit0 -= z^1; wbits += z^1; \
    for (i = 0; i < npoints; i++) { \
        wval = (get_wval_limb(scalars + i*nbytes, bit0, wbits) << z) & wmask; \
        wval = booth_encode(wval, cbits); \
        ptype##_bucket(buckets, wval, cbits, &points[i]); \
    } \
    ptype##_integrate_buckets(ret, buckets, cbits - 1); \
} \
\
static void ptype##s_mult_pippenger(ptype *ret, \
                                    const ptype##_affine points[], \
                                    size_t npoints, \
                                    const byte *scalars, size_t nbits, \
                                    ptype##xyzz buckets[], size_t window) \
{ \
    size_t i, wbits, cbits, bit0 = nbits; \
    ptype tile[1]; \
\
    window = window ? window : pippenger_window_size(npoints); \
    vec_zero(buckets, sizeof(buckets[0]) << (window-1)); \
    vec_zero(ret, sizeof(*ret)); \
\
    wbits = nbits % window; \
    cbits = wbits + 1; \
    while (bit0 -= wbits) { \
        ptype##s_tile_pippenger(tile, points, npoints, scalars, nbits, \
                                      buckets, bit0, wbits, cbits); \
        ptype##_dadd(ret, ret, tile, NULL); \
        for (i = 0; i < window; i++) \
            ptype##_double(ret, ret); \
        cbits = wbits = window; \
    } \
    ptype##s_tile_pippenger(tile, points, npoints, scalars, nbits, \
                                  buckets, 0, wbits, cbits); \
    ptype##_dadd(ret, ret, tile, NULL); \
}

DECLARE_PRIVATE_POINTXYZZ(POINTonB1, 512)
POINTXYZZ_TO_JACOBIAN_IMPL(POINTonB1, 512, fp)
POINTXYZZ_DADD_IMPL(POINTonB1, 512, fp)
POINTXYZZ_DADD_AFFINE_IMPL(POINTonB1, 512, fp, BLS24_ONE)
POINTS_MULT_PIPPENGER_IMPL24(POINTonB1)

DECLARE_PRIVATE_POINTXYZZ(POINTonB2, 512fp4)
POINTXYZZ_TO_JACOBIAN_IMPL(POINTonB2, 512fp4, fp4)
POINTXYZZ_DADD_IMPL(POINTonB2, 512fp4, fp4)
POINTXYZZ_DADD_AFFINE_IMPL(POINTonB2, 512fp4, fp4, BLS24_ONE4)
POINTS_MULT_PIPPENGER_IMPL24(POINTonB2)

/*
 * sum [k_i] P_i over G1 or G2 for scalars below r (LE, |nbytes| apart),
 * each split along the endomorphism: 2n points of G1 with 26-byte scalars,
 * 8n points of G2 with 7-byte ones. Variable time: for public scalars.
 *
 * As everywhere in blst the memory is the caller's: |scratch| has
 * ptype##s_mult_scratch_sizeof(n) bytes, aligned as limb_t is. It holds
 * the m = 2n or 8n split points in Jacobian and in affine form, the
 * partial products of their conversion, the split scalars and the buckets.
 */
#define LIMB_ALIGNED(n) (((n) + sizeof(limb_t) - 1) / sizeof(limb_t) \
                                                    * sizeof(limb_t))

#define POINTS_MULT_SCRATCH_IMPL24(ptype, bits, DIM, BYTES) \
static size_t ptype##s_mult_scratch_sizeof(size_t n) \
{ \
    size_t m = DIM * n; \
\
    return m * (sizeof(ptype) + sizeof(ptype##_affine) + sizeof(vec##bits)) \
         + LIMB_ALIGNED(m * BYTES) \
         + (sizeof(ptype##xyzz) << (pippenger_window_size(m) - 1)); \
} \
\
typedef struct { \
    ptype *all; ptype##_affine *aff; vec##bits *acc; byte *k; \
    ptype##xyzz *buckets; size_t window; \
} ptype##_msm_scratch; \
\
static void ptype##s_mult_scratch(ptype##_msm_scratch *s, void *scratch, \
                                  size_t n) \
{ \
    size_t m = DIM * n; \
\
    s->all = (ptype *)scratch; \
    s->aff = (ptype##_affine *)(s->all + m); \
    s->acc = (vec##bits *)(s->aff + m); \
    s->k = (byte *)(s->acc + m); \
    s->buckets = (ptype##xyzz *)(s->k + LIMB_ALIGNED(m * BYTES)); \
    s->window = pippenger_window_size(m); \
}

POINTS_MULT_SCRATCH_IMPL24(POINTonB1, 512, GLV_DIM, GLV_BYTES)
POINTS_MULT_SCRATCH_IMPL24(POINTonB2, 512fp4, GLS_DIM, GLS_BYTES)

static void POINTonB1s_mult_glv_pippenger(POINTonB1 *ret, const POINTonB1 P[],
                                          size_t n, const byte *scalars,
                                          size_t nbytes, void *scratch)
{
    POINTonB1_msm_scratch s;
    size_t i;

    POINTonB1s_mult_scratch(&s, scratch, n);
    for (i = 0; i < n; i++) {
        vec_copy(&s.all[i], &P[i], sizeof(P[i]));
        POINTonB1_phi(&s.all[n+i], &P[i]);
        POINTonB1_dadd(&s.all[n+i], &s.all[n+i], &P[i], NULL);  /* [x^4] P */
        split_glv(s.k + GLV_BYTES*i, s.k + GLV_BYTES*(n+i),
                  scalars + nbytes*i, 8*nbytes);
    }
    POINTonB1s_to_affine(s.aff, s.all, GLV_DIM*n, s.acc);
    POINTonB1s_mult_pippenger(ret, s.aff, GLV_DIM*n, s.k, GLV_BITS,
                              s.buckets, s.window);
}

static void POINTonB2s_mult_gls_pippenger(POINTonB2 *ret, const POINTonB2 Q[],
                                          size_t n, const byte *scalars,
                                          size_t nbytes, void *scratch)
{
    POINTonB2_msm_scratch s;
    size_t i, j, b;

    POINTonB2s_mult_scratch(&s, scratch, n);
    for (i = 0; i < n; i++) {
        byte digits[GLS_DIM][GLS_BYTES];

        vec_copy(&s.all[i], &Q[i], sizeof(Q[i]));
        for (j = 1; j < GLS_DIM; j++) {     /* [|x|^j] Q = (-1)^j psi^j(Q) */
            POINTonB2_psi(&s.all[j*n+i], &s.all[(j-1)*n+i]);
            POINTonB2_cneg(&s.all[j*n+i], 1);
        }
        split_gls(digits, scalars + nbytes*i, 8*nbytes);
        for (j = 0; j < GLS_DIM; j++)
            for (b = 0; b < GLS_BYTES; b++) /* not whole limbs: no vec_copy */
                s.k[GLS_BYTES*(j*n+i) + b] = digits[j][b];
    }
    POINTonB2s_to_affine(s.aff, s.all, GLS_DIM*n, s.acc);
    POINTonB2s_mult_pippenger(ret, s.aff, GLS_DIM*n, s.k, GLS_BITS,
                              s.buckets, s.window);
}
