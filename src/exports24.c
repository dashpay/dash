/*
 * Copyright Supranational LLC
 * Licensed under the Apache License, Version 2.0, see LICENSE for details.
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * The blst24_ interface of ../bindings/blst24.h.
 */

typedef struct { limb_t l[NL24]; } blst24_fp;
typedef struct { blst24_fp fp[4]; } blst24_fp4;
typedef struct { blst24_fp4 fp4[6]; } blst24_fp24;
typedef struct { blst24_fp x, y, z; } blst24_p1;
typedef struct { blst24_fp x, y; } blst24_p1_affine;
typedef struct { blst24_fp4 x, y, z; } blst24_p2;
typedef struct { blst24_fp4 x, y; } blst24_p2_affine;

/* G1 */
const blst24_p1 *blst24_p1_generator(void)
{   return (const blst24_p1 *)BLS24_G1_JAC;   }

void blst24_p1_from_affine(blst24_p1 *out, const blst24_p1_affine *in)
{   POINTonB1_from_affine((POINTonB1 *)out, (const POINTonB1_affine *)in);   }

void blst24_p1_to_affine(blst24_p1_affine *out, const blst24_p1 *in)
{   POINTonB1_to_affine((POINTonB1_affine *)out, (const POINTonB1 *)in);   }

void blst24_p1_add(blst24_p1 *out, const blst24_p1 *a, const blst24_p1 *b)
{   POINTonB1_dadd((POINTonB1 *)out, (const POINTonB1 *)a,
                   (const POINTonB1 *)b, NULL);   }

void blst24_p1_double(blst24_p1 *out, const blst24_p1 *a)
{   POINTonB1_double((POINTonB1 *)out, (const POINTonB1 *)a);   }

void blst24_p1_cneg(blst24_p1 *p, int cbit)
{   POINTonB1_cneg((POINTonB1 *)p, is_zero(cbit) ^ 1);   }

int blst24_p1_is_equal(const blst24_p1 *a, const blst24_p1 *b)
{   return (int)POINTonB1_is_equal((const POINTonB1 *)a, (const POINTonB1 *)b);   }

int blst24_p1_is_inf(const blst24_p1 *p)
{   return (int)POINTonB1_is_inf((const POINTonB1 *)p);   }

int blst24_p1_on_curve(const blst24_p1 *p)
{   return (int)POINTonB1_on_curve((const POINTonB1 *)p);   }

int blst24_p1_in_g1(const blst24_p1 *p)
{   return (int)POINTonB1_in_G1((const POINTonB1 *)p);   }

void blst24_p1_mult_vartime(blst24_p1 *out, const blst24_p1 *p,
                            const byte *scalar, size_t nbits)
{   POINTonB1_mult_vartime((POINTonB1 *)out, (const POINTonB1 *)p, scalar, nbits);   }

void blst24_p1_mult_g1(blst24_p1 *out, const blst24_p1 *p,
                       const byte *scalar, size_t nbits)
{   POINTonB1_mult_glv((POINTonB1 *)out, (const POINTonB1 *)p, scalar, nbits);   }

size_t blst24_p1s_mult_scratch_sizeof(size_t n)
{   return POINTonB1s_mult_scratch_sizeof(n);   }

void blst24_p1s_mult(blst24_p1 *out, const blst24_p1 points[], size_t n,
                     const byte *scalars, size_t nbytes, limb_t *scratch)
{
    if (n == 0) { vec_zero(out, sizeof(*out)); return; }
    POINTonB1s_mult_glv_pippenger((POINTonB1 *)out, (const POINTonB1 *)points,
                                  n, scalars, nbytes, scratch);
}

void blst24_p1_compress(byte out[64], const blst24_p1 *in)
{   POINTonB1_Compress(out, (const POINTonB1 *)in);   }

BLST_ERROR blst24_p1_uncompress(blst24_p1_affine *out, const byte in[64])
{   return POINTonB1_Uncompress((POINTonB1_affine *)out, in);   }

void blst24_hash_to_g1(blst24_p1 *out, const byte *msg, size_t msg_len,
                       const byte *DST, size_t DST_len)
{   hash_to_g1((POINTonB1 *)out, msg, msg_len, DST, DST_len);   }

/* G2 */
const blst24_p2 *blst24_p2_generator(void)
{   return (const blst24_p2 *)BLS24_G2_JAC;   }

void blst24_p2_from_affine(blst24_p2 *out, const blst24_p2_affine *in)
{   POINTonB2_from_affine((POINTonB2 *)out, (const POINTonB2_affine *)in);   }

void blst24_p2_to_affine(blst24_p2_affine *out, const blst24_p2 *in)
{   POINTonB2_to_affine((POINTonB2_affine *)out, (const POINTonB2 *)in);   }

void blst24_p2_add(blst24_p2 *out, const blst24_p2 *a, const blst24_p2 *b)
{   POINTonB2_dadd((POINTonB2 *)out, (const POINTonB2 *)a,
                   (const POINTonB2 *)b, NULL);   }

void blst24_p2_double(blst24_p2 *out, const blst24_p2 *a)
{   POINTonB2_double((POINTonB2 *)out, (const POINTonB2 *)a);   }

void blst24_p2_cneg(blst24_p2 *p, int cbit)
{   POINTonB2_cneg((POINTonB2 *)p, is_zero(cbit) ^ 1);   }

int blst24_p2_is_equal(const blst24_p2 *a, const blst24_p2 *b)
{   return (int)POINTonB2_is_equal((const POINTonB2 *)a, (const POINTonB2 *)b);   }

int blst24_p2_is_inf(const blst24_p2 *p)
{   return (int)POINTonB2_is_inf((const POINTonB2 *)p);   }

int blst24_p2_on_curve(const blst24_p2 *p)
{   return (int)POINTonB2_on_curve((const POINTonB2 *)p);   }

int blst24_p2_in_g2(const blst24_p2 *p)
{   return (int)POINTonB2_in_G2((const POINTonB2 *)p);   }

void blst24_p2_mult_vartime(blst24_p2 *out, const blst24_p2 *p,
                            const byte *scalar, size_t nbits)
{   POINTonB2_mult_vartime((POINTonB2 *)out, (const POINTonB2 *)p, scalar, nbits);   }

void blst24_p2_mult_g2(blst24_p2 *out, const blst24_p2 *p,
                       const byte *scalar, size_t nbits)
{   POINTonB2_mult_gls((POINTonB2 *)out, (const POINTonB2 *)p, scalar, nbits);   }

size_t blst24_p2s_mult_scratch_sizeof(size_t n)
{   return POINTonB2s_mult_scratch_sizeof(n);   }

void blst24_p2s_mult(blst24_p2 *out, const blst24_p2 points[], size_t n,
                     const byte *scalars, size_t nbytes, limb_t *scratch)
{
    if (n == 0) { vec_zero(out, sizeof(*out)); return; }
    POINTonB2s_mult_gls_pippenger((POINTonB2 *)out, (const POINTonB2 *)points,
                                  n, scalars, nbytes, scratch);
}

void blst24_p2_compress(byte out[256], const blst24_p2 *in)
{   POINTonB2_Compress(out, (const POINTonB2 *)in);   }

BLST_ERROR blst24_p2_uncompress(blst24_p2_affine *out, const byte in[256])
{   return POINTonB2_Uncompress((POINTonB2_affine *)out, in);   }

/* Pairing */
void blst24_miller_loop_n(blst24_fp24 *ret, const blst24_p2_affine Q[],
                          const blst24_p1_affine P[], size_t n)
{   miller_loop_n((vec512fp4 (*)[3])ret, (const POINTonB2_affine *)Q,
                  (const POINTonB1_affine *)P, n);   }

size_t blst24_lines_sizeof(void)
{   return sizeof(bls24_lines_t);   }

void blst24_precompute_lines(void *lines, const blst24_p2_affine *Q)
{   precompute_lines((vec512fp4 (*)[3])lines, (const POINTonB2_affine *)Q);   }

void blst24_miller_loop_n_fixed(blst24_fp24 *ret, const void *lines,
                                const blst24_p1_affine *P0,
                                const blst24_p2_affine Q[],
                                const blst24_p1_affine P[], size_t n)
{   miller_loop_n_fixed((vec512fp4 (*)[3])ret,
                        (const vec512fp4 (*)[3])lines,
                        (const POINTonB1_affine *)P0,
                        (const POINTonB2_affine *)Q,
                        (const POINTonB1_affine *)P, n);   }

void blst24_final_exp(blst24_fp24 *ret, const blst24_fp24 *f)
{   final_exp((vec512fp4 (*)[3])ret, (const vec512fp4 (*)[3])f);   }

void blst24_fp24_mul(blst24_fp24 *ret, const blst24_fp24 *a,
                     const blst24_fp24 *b)
{   mul_fp24((vec512fp4 (*)[3])ret, (const vec512fp4 (*)[3])a,
             (const vec512fp4 (*)[3])b);   }

int blst24_fp24_is_one(const blst24_fp24 *a)
{   return (int)is_one_fp24((const vec512fp4 (*)[3])a);   }

int blst24_fp24_is_equal(const blst24_fp24 *a, const blst24_fp24 *b)
{   return (int)vec_is_equal(a, b, sizeof(*a));   }

const blst24_fp24 *blst24_fp24_one(void)
{   return (const blst24_fp24 *)BLS24_FP24_ONE;   }

/* Hashes */
void blst24_sha384(byte out[48], const byte *msg, size_t len)
{
    SHA512_CTX ctx;
    sha384_init(&ctx);
    sha512_update(&ctx, msg, len);
    sha512_final(out, &ctx);
}

void blst24_sha512(byte out[64], const byte *msg, size_t len)
{
    SHA512_CTX ctx;
    sha512_init(&ctx);
    sha512_update(&ctx, msg, len);
    sha512_final(out, &ctx);
}
