/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * BLS24-509 in blst: the low-level interface, in the manner of blst.h.
 *
 * The curve: x = -2^51 - 2^28 + 2^11 - 1, r = x^8 - x^4 + 1 (409 bits),
 * p = (x-1)^2 r/3 + x (509 bits), E: y^2 = x^3 + 1 over Fp, G2 on the
 * D-type sextic twist y^2 = x^3 + 1/v over Fp4 = Fp[u,v]/(u^2+1, v^2-1-u).
 *
 * Points and field elements are opaque, in Montgomery form, and may be
 * copied as plain memory. Scalars are little-endian byte strings with an
 * explicit bit length, as in blst.
 *
 * 64-bit limbs only for now, and no heap: every buffer is the caller's.
 */
#ifndef __BLST24_H__
#define __BLST24_H__

#include <stddef.h>
#include <stdint.h>
#include "blst.h"   /* BLST_ERROR, byte, limb_t */

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { limb_t l[512/8/sizeof(limb_t)]; } blst24_fp;
typedef struct { blst24_fp fp[4]; } blst24_fp4;
typedef struct { blst24_fp4 fp4[6]; } blst24_fp24;

typedef struct { blst24_fp x, y, z; } blst24_p1;
typedef struct { blst24_fp x, y; } blst24_p1_affine;
typedef struct { blst24_fp4 x, y, z; } blst24_p2;
typedef struct { blst24_fp4 x, y; } blst24_p2_affine;

#define BLST24_P1_COMPRESSED 64
#define BLST24_P2_COMPRESSED 256
#define BLST24_SCALAR_BYTES 52
#define BLST24_SCALAR_BITS 409

/* G1 */
const blst24_p1 *blst24_p1_generator(void);
void blst24_p1_from_affine(blst24_p1 *out, const blst24_p1_affine *in);
void blst24_p1_to_affine(blst24_p1_affine *out, const blst24_p1 *in);
void blst24_p1_add(blst24_p1 *out, const blst24_p1 *a, const blst24_p1 *b);
void blst24_p1_double(blst24_p1 *out, const blst24_p1 *a);
void blst24_p1_cneg(blst24_p1 *p, int cbit);
int blst24_p1_is_equal(const blst24_p1 *a, const blst24_p1 *b);
int blst24_p1_is_inf(const blst24_p1 *p);
int blst24_p1_on_curve(const blst24_p1 *p);
int blst24_p1_in_g1(const blst24_p1 *p);
/*
 * Scalar multiplication. Unlike blst_p1_mult neither is both general and
 * constant-time, and the names say which is which:
 *
 * _mult_vartime  any point of the curve, any scalar; variable time, for
 *                public scalars only.
 * _mult_g1/_g2   constant time in the scalar. The point MUST be in the
 *                group and the scalar below r, with nbits <= 409: neither
 *                is checked, and the result is undefined otherwise (the
 *                curves have points of order 2 and 3 on which constant-time
 *                windows go wrong, and the split of a larger scalar does
 *                not fit).
 */
void blst24_p1_mult_vartime(blst24_p1 *out, const blst24_p1 *p,
                            const byte *scalar_le, size_t nbits);
void blst24_p1_mult_g1(blst24_p1 *out, const blst24_p1 *p,
                       const byte *scalar_le, size_t nbits);
/*
 * sum [k_i] P_i for P_i in G1 and k_i below r, |nbytes| LE bytes each.
 * Variable time: for public scalars. |scratch| is the caller's, of
 * blst24_p1s_mult_scratch_sizeof(n) bytes.
 */
size_t blst24_p1s_mult_scratch_sizeof(size_t n);
void blst24_p1s_mult(blst24_p1 *out, const blst24_p1 points[], size_t n,
                     const byte *scalars, size_t nbytes, limb_t *scratch);
void blst24_p1_compress(byte out[BLST24_P1_COMPRESSED], const blst24_p1 *in);
/* A point of the curve or infinity; in_g1 is the caller's to check. */
BLST_ERROR blst24_p1_uncompress(blst24_p1_affine *out,
                                const byte in[BLST24_P1_COMPRESSED]);
void blst24_hash_to_g1(blst24_p1 *out, const byte *msg, size_t msg_len,
                       const byte *DST, size_t DST_len);

/* G2 */
const blst24_p2 *blst24_p2_generator(void);
void blst24_p2_from_affine(blst24_p2 *out, const blst24_p2_affine *in);
void blst24_p2_to_affine(blst24_p2_affine *out, const blst24_p2 *in);
void blst24_p2_add(blst24_p2 *out, const blst24_p2 *a, const blst24_p2 *b);
void blst24_p2_double(blst24_p2 *out, const blst24_p2 *a);
void blst24_p2_cneg(blst24_p2 *p, int cbit);
int blst24_p2_is_equal(const blst24_p2 *a, const blst24_p2 *b);
int blst24_p2_is_inf(const blst24_p2 *p);
int blst24_p2_on_curve(const blst24_p2 *p);
int blst24_p2_in_g2(const blst24_p2 *p);
void blst24_p2_mult_vartime(blst24_p2 *out, const blst24_p2 *p,
                            const byte *scalar_le, size_t nbits);
void blst24_p2_mult_g2(blst24_p2 *out, const blst24_p2 *p,
                       const byte *scalar_le, size_t nbits);
size_t blst24_p2s_mult_scratch_sizeof(size_t n);
void blst24_p2s_mult(blst24_p2 *out, const blst24_p2 points[], size_t n,
                     const byte *scalars, size_t nbytes, limb_t *scratch);
void blst24_p2_compress(byte out[BLST24_P2_COMPRESSED], const blst24_p2 *in);
BLST_ERROR blst24_p2_uncompress(blst24_p2_affine *out,
                                const byte in[BLST24_P2_COMPRESSED]);

/*
 * Pairing: the Miller loop of prod e(P[i], Q[i]) over n pairs. No point may
 * be at infinity (unlike blst_miller_loop_n, which is given none either
 * but tolerates one pair of them): drop such pairs, their pairing is one.
 */
void blst24_miller_loop_n(blst24_fp24 *ret, const blst24_p2_affine Q[],
                          const blst24_p1_affine P[], size_t n);
/* Fixed argument: the lines at Q, blst24_lines_sizeof() bytes, then the
 * Miller loop of (P0, that Q) and n more pairs */
size_t blst24_lines_sizeof(void);
void blst24_precompute_lines(void *lines, const blst24_p2_affine *Q);
void blst24_miller_loop_n_fixed(blst24_fp24 *ret, const void *lines,
                                const blst24_p1_affine *P0,
                                const blst24_p2_affine Q[],
                                const blst24_p1_affine P[], size_t n);
void blst24_final_exp(blst24_fp24 *ret, const blst24_fp24 *f);
void blst24_fp24_mul(blst24_fp24 *ret, const blst24_fp24 *a,
                     const blst24_fp24 *b);
int blst24_fp24_is_one(const blst24_fp24 *a);
int blst24_fp24_is_equal(const blst24_fp24 *a, const blst24_fp24 *b);
const blst24_fp24 *blst24_fp24_one(void);

/* Hashes */
void blst24_sha384(byte out[48], const byte *msg, size_t len);
void blst24_sha512(byte out[64], const byte *msg, size_t len);

#ifdef __cplusplus
}
#endif
#endif
