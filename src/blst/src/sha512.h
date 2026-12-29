/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * SHA-384 and SHA-512 (FIPS 180-4), for BLS24-509: its message mapping is
 * over SHA-384 and its KeyGen over SHA-512. The block function is OpenSSL's,
 * build/assembly24.S or sha512_no_asm.h; what is here only buffers and pads.
 */
#ifndef __BLS24_SHA512_H__
#define __BLS24_SHA512_H__

#include <stddef.h>
#include <stdint.h>
#include "vect.h"

typedef struct {
    uint64_t h[8];
    uint64_t N;                 /* bytes so far, below 2^61 */
    unsigned char buf[128];
    size_t off;
    size_t out_len;             /* 48 or 64 */
} SHA512_CTX;

#if (defined(__x86_64__) || defined(__aarch64__)) \
    && !defined(__BLST_NO_ASM__) && !defined(__CHERI_PURE_CAPABILITY__)

/* build/assembly24.S */
void blst_sha512_block_data_order(uint64_t h[8], const void *inp,
                                  size_t blocks);
# define sha512_block blst_sha512_block_data_order

#else
# include "sha512_no_asm.h"
#endif

static void sha512_init(SHA512_CTX *ctx)
{
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
        0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    size_t i;
    for (i = 0; i < 8; i++) ctx->h[i] = iv[i];
    ctx->N = 0; ctx->off = 0; ctx->out_len = 64;
}

static void sha384_init(SHA512_CTX *ctx)
{
    static const uint64_t iv[8] = {
        0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL,
        0x152fecd8f70e5939ULL, 0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
        0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL
    };
    size_t i;
    for (i = 0; i < 8; i++) ctx->h[i] = iv[i];
    ctx->N = 0; ctx->off = 0; ctx->out_len = 48;
}

static void sha512_update(SHA512_CTX *ctx, const void *_in, size_t len)
{
    const unsigned char *in = (const unsigned char *)_in;
    size_t n;

    ctx->N += len;
    if (ctx->off) {
        n = 128 - ctx->off;
        if (len < n) {
            for (n = 0; n < len; n++) ctx->buf[ctx->off + n] = in[n];
            ctx->off += len;
            return;
        }
        for (len -= n; n--;) ctx->buf[ctx->off + n] = in[n];
        in += 128 - ctx->off;
        sha512_block(ctx->h, ctx->buf, 1);
        ctx->off = 0;
    }
    if (len >= 128) {
        n = len / 128;
        sha512_block(ctx->h, in, n);
        in += n * 128;
        len -= n * 128;
    }
    for (n = 0; n < len; n++) ctx->buf[n] = in[n];
    ctx->off = len;
}

static void sha512_final(unsigned char *md, SHA512_CTX *ctx)
{
    uint64_t bits = ctx->N << 3;
    size_t i, off = ctx->off;

    ctx->buf[off++] = 0x80;
    if (off > 112) {
        while (off < 128) ctx->buf[off++] = 0;
        sha512_block(ctx->h, ctx->buf, 1);
        off = 0;
    }
    while (off < 120) ctx->buf[off++] = 0;  /* high 64 bits of the length */
    for (i = 0; i < 8; i++) ctx->buf[120 + i] = (unsigned char)(bits >> (56 - 8*i));
    sha512_block(ctx->h, ctx->buf, 1);

    for (i = 0; i < ctx->out_len; i++)
        md[i] = (unsigned char)(ctx->h[i/8] >> (56 - 8*(i%8)));
    for (i = 0; i < sizeof(*ctx); i++)
        ((volatile unsigned char *)ctx)[i] = 0;
}

#endif
