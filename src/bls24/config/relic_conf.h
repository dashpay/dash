// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/*
 * Build configuration of the RELIC subset in relic/: one
 * pairing-friendly curve, BLS24-509, on the portable C backend.
 *
 * Upstream generates this header from include/relic_conf.h.in with CMake. The
 * selections below are those of
 *   -DFP_PRIME=509 -DFP_QNRES=on -DARITH=easy -DALLOC=AUTO -DMULTI=PTHREAD
 *   -DCHECK=on -DRAND=CALL -DSEED= -DMD_METHD="SH384;B2XS"
 *   -DFP_METHD="INTEG;INTEG;INTEG;MONTY;JMPDS;JMPDS;SLIDE"
 *   -DFPX_METHD="INTEG;INTEG;LAZYR" -DEP_METHD="JACOB;LWNAF;LWREG;SSWUM"
 *   -DPP_METHD="LAZYR;OATEP" -DWITH="BN;DV;FP;FPX;EP;EPX;PP;PC;MD"
 * with the word size and operating system taken from the compiler instead of
 * from the build machine, so that the header is the same for every host.
 */

#ifndef RLC_CONF_H
#define RLC_CONF_H

#define RLC_STRING "RELIC"
#define RLC_VERSION "0.8.0"
#define RLC_CC "dash"
#define RLC_FLAGS ""

/* Errors unwind to the caller, which reads them from the context. */
#define RLC_CHECK
/* The library prints nothing unless it is built for its own tests. */
#ifndef DASH_RELIC_TESTS
#define RLC_QUIET
/* No default context in thread-local storage: src/bls24 allocates the context of a thread when
 * the thread first uses the curve. RELIC's own tests call core_init() without one. */
#define DASH_RELIC_NO_DEFAULT_CTX
#endif
#define RLC_STLIB

#define RLC_WIDTH 4
#define RLC_DEPTH 5
#define RLC_TESTS    10
#define RLC_BENCH    0
#define RLC_CORES    1

#define RLC_AVR      1
/** MSP430 16-bit architecture. */
#define RLC_MSP      2
/** ARM 32-bit architecture. */
#define RLC_ARM      3
/** ARM 64-bit architecture. */
#define RLC_A64      4
/** Intel x86-compatible 32-bit architecture. */
#define RLC_X86      5
/** AMD64-compatible 64-bit architecture. */
#define RLC_X64      6
/** Chosen architecture. */

/** Size of word in this architecture. */
#if defined(__SIZEOF_INT128__) && (defined(__LP64__) || defined(_WIN64))
#define RLC_WSIZE    64
#else
#define RLC_WSIZE    32
#endif

/** Byte boundary to align digit vectors. */
#define RLC_ALIGN    1

/** Build multiple precision integer module. */
#define WITH_BN
/** Build prime field module. */
#define WITH_FP
/** Build prime field extension module. */
#define WITH_FPX
/** Build binary field module. */
/* #undef WITH_FB */
/** Build prime elliptic curve module. */
#define WITH_EP
/** Build prime field extension elliptic curve module. */
#define WITH_EPX
/** Build binary elliptic curve module. */
/* #undef WITH_EB */
/** Build elliptic Edwards curve module. */
/* #undef WITH_ED */
/** Build elliptic curve cryptography module. */
/* #undef WITH_EC */
/** Build pairings over prime curves module. */
#define WITH_PP
/** Build pairing-based cryptography module. */
#define WITH_PC
/** Build block ciphers. */
/* #undef WITH_BC */
/** Build hash functions. */
#define WITH_MD
/** Build cryptographic protocols. */
/* #undef WITH_CP */
/** Build Multi-party computation primitives. */
/* #undef WITH_MPC */

/** Easy C-only backend. */
#define RLC_EASY  1
/** GMP backend. */
#define RLC_GMP      2
/** GMP constant-time backend. */
#define RLC_GMP_SEC  3
/** Arithmetic backend. */
#define RLC_ARITH    RLC_EASY

/** Required precision in bits. */
#define BN_PRECI 2048
/** Number of Karatsuba steps. */
#define BN_KARAT 0

/** Schoolbook multiplication. */
#define BN_BASIC    1
/** Comba multiplication. */
#define BN_COMBA    2
/** Chosen multiple precision multiplication method. */
#define BN_MUL   BN_COMBA

/** Schoolbook squaring. */
#define BN_BASIC    1
/** Comba squaring. */
#define BN_COMBA    2
/** Reuse multiplication for squaring. */
#define BN_MULTP    4
/** Chosen multiple precision multiplication method. */
#define BN_SQR   BN_COMBA

/** Division modular reduction. */
#define BN_BASIC    1
/** Barrett modular reduction. */
#define BN_BARRT    2
/** Montgomery modular reduction. */
#define BN_MONTY    3
/** Pseudo-Mersenne modular reduction. */
#define BN_PMERS    4
/** Chosen multiple precision modular reduction method. */
#define BN_MOD   BN_MONTY

/** Binary modular exponentiation. */
#define BN_BASIC    1
/** Sliding window modular exponentiation. */
#define BN_SLIDE    2
/** Montgomery powering ladder. */
#define BN_MONTY    3
/** Chosen multiple precision modular exponentiation method. */
#define BN_MXP   BN_SLIDE

/** Basic Euclidean GCD Algorithm. */
#define BN_BASIC    1
/** Binary GCD Algorithm. */
#define BN_BINAR    2
/** Lehmer's fast GCD Algorithm. */
#define BN_LEHME    3
/** Chosen multiple precision greatest common divisor method. */
#define BN_GCD   BN_LEHME

/** Multiple precision arithmetic method */
#define BN_METHD "COMBA;COMBA;MONTY;SLIDE;LEHME"

/** Prime field size in bits. */
#define FP_PRIME 509
/** Number of Karatsuba steps. */
#define FP_KARAT 0
/** Use -1 as quadratic non-residue. */
#define FP_QNRES

/** Schoolbook addition. */
#define FP_BASIC    1
/** Integrated modular addtion. */
#define FP_INTEG    3
/** Chosen prime field multiplication method. */
#define FP_ADD   FP_INTEG

/** Schoolbook multiplication. */
#define FP_BASIC    1
/** Comba multiplication. */
#define FP_COMBA    2
/** Integrated modular multiplication. */
#define FP_INTEG    3
/** Chosen prime field multiplication method. */
#define FP_MUL   FP_INTEG

/** Schoolbook squaring. */
#define FP_BASIC    1
/** Comba squaring. */
#define FP_COMBA    2
/** Integrated modular squaring. */
#define FP_INTEG    3
/** Reuse multiplication for squaring. */
#define FP_MULTP    4
/** Chosen prime field multiplication method. */
#define FP_SQR   FP_INTEG

/** Division-based reduction. */
#define FP_BASIC    1
/** Fast reduction modulo special form prime. */
#define FP_QUICK    2
/** Montgomery modular reduction. */
#define FP_MONTY    3
/** Use implementation provided by the lower layer. */
#define FP_LOWER    7
/** Chosen prime field reduction method. */
#define FP_RDC   FP_MONTY

/** Inversion by Fermat's Little Theorem. */
#define FP_BASIC    1
/** Binary inversion. */
#define FP_BINAR    2
/** Integrated modular multiplication. */
#define FP_MONTY    3
/** Extended Euclidean algorithm. */
#define FP_EXGCD    4
/** Constant-time inversion by Bernstein-Yang division steps. */
#define FP_DIVST    5
/** Constant-time inversion by Bernstein-Yang jump division steps. */
#define FP_JMPDS    6
/** Use implementation provided by the lower layer. */
#define FP_LOWER    7
/** Chosen prime field inversion method. */
#define FP_INV   FP_JMPDS

/** Legendre by Fermat's Little Theorem. */
#define FP_BASIC    1
/** Binary method. */
#define FP_BINAR    2
/** Constant-time inversion by Bernstein-Yang division steps. */
#define FP_DIVST    5
/** Constant-time inversion by Bernstein-Yang jump division steps. */
#define FP_JMPDS    6
/** Use implementation provided by the lower layer. */
#define FP_LOWER    7
/** Chosen prime field inversion method. */
#define FP_SMB   FP_JMPDS

/** Binary modular exponentiation. */
#define FP_BASIC    1
/** Sliding window modular exponentiation. */
#define FP_SLIDE    2
/** Constant-time Montgomery powering ladder. */
#define FP_MONTY    3
/** Chosen multiple precision modular exponentiation method. */
#define FP_EXP   FP_SLIDE

/** Prime field arithmetic method */
#define FP_METHD "INTEG;INTEG;INTEG;MONTY;JMPDS;JMPDS;SLIDE"

/** Basic quadratic extension field arithmetic. */
#define FPX_BASIC    1
/** Integrated extension field arithmetic. */
#define FPX_INTEG    3
/* Chosen extension field arithmetic method. */
#define FPX_QDR   FPX_INTEG

/** Basic cubic extension field arithmetic. */
#define FPX_BASIC    1
/** Integrated extension field arithmetic. */
#define FPX_INTEG    3
/* Chosen extension field arithmetic method. */
#define FPX_CBC   FPX_INTEG

/** Basic quadratic extension field arithmetic. */
#define FPX_BASIC    1
/** Lazy-reduced extension field arithmetic. */
#define FPX_LAZYR    2
/* Chosen extension field arithmetic method. */
#define FPX_RDC   FPX_LAZYR

/** Prime extension field arithmetic method */
#define FPX_METHD "INTEG;INTEG;LAZYR"

/** Irreducible polynomial size in bits. */
#define FB_POLYN 283
/** Number of Karatsuba steps. */
#define FB_KARAT 0
/** Prefer trinomials over pentanomials. */
#define FB_TRINO
/** Prefer square-root friendly polynomials. */
/* #undef FB_SQRTF */
/** Precompute multiplication table for sqrt(z). */
#define FB_PRECO

/** Shift-and-add multiplication. */
#define FB_BASIC    1
/** Lopez-Dahab multiplication. */
#define FB_LODAH  2
/** Integrated modular multiplication. */
#define FB_INTEG  3
/** Chosen binary field multiplication method. */
#define FB_MUL   FB_LODAH

/** Basic squaring. */
#define FB_BASIC    1
/** Table-based squaring. */
#define FB_QUICK    2
/** Integrated modular squaring. */
#define FB_INTEG  3
/** Chosen binary field squaring method. */
#define FB_SQR   FB_QUICK

/** Shift-and-add modular reduction. */
#define FB_BASIC    1
/** Fast reduction modulo a trinomial or pentanomial. */
#define FB_QUICK  2
/** Chosen binary field modular reduction method. */
#define FB_RDC   FB_QUICK

/** Square root by repeated squaring. */
#define FB_BASIC    1
/** Fast square root extraction. */
#define FB_QUICK  2
/** Chosen binary field modular reduction method. */
#define FB_SRT   FB_QUICK

/** Trace by repeated squaring. */
#define FB_BASIC    1
/** Fast trace computation. */
#define FB_QUICK  2
/** Chosen trace computation method. */
#define FB_TRC   FB_QUICK

/** Solve by half-trace computation. */
#define FB_BASIC    1
/** Solve with precomputed half-traces. */
#define FB_QUICK  2
/** Chosen method to solve a quadratic equation. */
#define FB_SLV   FB_QUICK

/** Inversion by Fermat's Little Theorem. */
#define FB_BASIC    1
/** Binary inversion. */
#define FB_BINAR    2
/** Constant-time version of almost inverse. */
#define FB_CTAIA    3
/** Extended Euclidean algorithm. */
#define FB_EXGCD    4
/** Itoh-Tsuji inversion. */
#define FB_ITOHT    5
/** Use implementation provided by the lower layer. */
#define FB_LOWER    7
/** Chosen binary field inversion method. */
#define FB_INV   FB_EXGCD

/** Binary modular exponentiation. */
#define FB_BASIC    1
/** Sliding window modular exponentiation. */
#define FB_SLIDE    2
/** Constant-time Montgomery powering ladder. */
#define FB_MONTY    3
/** Chosen multiple precision modular exponentiation method. */
#define FB_EXP   FB_SLIDE

/** Iterated squaring/square-root by consecutive squaring/square-root. */
#define FB_BASIC    1
/** Iterated squaring/square-root by table-based method. */
#define FB_QUICK  2
/** Chosen method to solve a quadratic equation. */
#define FB_ITR   FB_QUICK

/** Binary field arithmetic method */
#define FB_METHD "LODAH;QUICK;QUICK;QUICK;QUICK;QUICK;EXGCD;SLIDE;QUICK"

/** Build precomputation table for generator. */
#define EP_PRECO

/** Affine coordinates. */
#define EP_BASIC  1
/** Projective coordinates. */
#define EP_PROJC  2
/** Jacobian coordinates. */
#define EP_JACOB  3
/** Chosen prime elliptic curve coordinate method. */
#define EP_ADD  EP_JACOB

/** Binary point multiplication. */
#define EP_BASIC  1
/** Left-to-right regular recoding. */
#define EP_LWREG  2
/** Montgomery powering ladder. */
#define EP_MONTY  3
/** Left-to-right Width-w NAF. */
#define EP_LWNAF  4
/** Chosen prime elliptic curve point multiplication method. */
#define EP_MUL  EP_LWNAF

/** Single-table comb method. */
#define EP_BASIC  1
/** Regular signed comb method. */
#define EP_LWREG  2
/** Double-table comb method. */
#define EP_COMBD    3
/** Chosen prime elliptic curve fixed point multiplication method. */
#define EP_FIX  EP_LWREG

/** Basic hash to x-coordinate and increment. */
#define EP_BASIC    1
/** (Simplified) Shallue-van de Woestijne-Ulas map. */
#define EP_SSWUM    2
/** SwiftEC method. */
#define EP_SWIFT    3
/** Chosen prime elliptic curve hashing method. */
#define EP_MAP   EP_SSWUM

/** Prime elliptic curve arithmetic method. */
#define EP_METHD "JACOB;LWNAF;LWREG;SSWUM"

/** Build precomputation table for generator. */
#define EB_PRECO

/** Binary elliptic curve arithmetic method. */
#define EB_METHD "PROJC;LWNAF;BASIC"

/** Affine coordinates. */
#define EB_BASIC  1
/** López-Dahab Projective coordinates. */
#define EB_PROJC  2
/** Chosen binary elliptic curve coordinate method. */
#define EB_ADD  EB_PROJC

/** Binary point multiplication. */
#define EB_BASIC  1
/** L�pez-Dahab point multiplication. */
#define EB_LODAH  2
/** Halving. */
#define EB_HALVE    3
/** Left-to-right width-w (T)NAF. */
#define EB_LWNAF  4
/** Right-to-left width-w (T)NAF. */
#define EB_RWNAF  5
/** Chosen binary elliptic curve point multiplication method. */
#define EB_MUL  EB_LWNAF

/** Single-table comb method. */
#define EB_BASIC  1
/** Regular signed comb method. */
#define EB_LWREG  2
/** Double-table comb method. */
#define EB_COMBD    3
/** Left-to-right Width-w NAF. */
#define EB_LWNAF  4
/** Chosen binary elliptic curve fixed point multiplication method. */
#define EB_FIX  EB_BASIC

/** Build precomputation table for generator. */
#define ED_PRECO

/** Edwards elliptic curve arithmetic method. */
#define ED_METHD "PROJC;LWNAF;BASIC"

/** Affine coordinates. */
#define ED_BASIC    1
/** Simple projective twisted Edwards coordinates */
#define ED_PROJC  2
/** Extended projective twisted Edwards coordinates */
#define ED_EXTND  3
/** Chosen binary elliptic curve coordinate method. */
#define ED_ADD  ED_PROJC

/** Binary point multiplication. */
#define ED_BASIC  1
/** Left-to-right regular recoding. */
#define ED_LWREG  2
/** Montgomery powering ladder. */
#define ED_MONTY  3
/** Left-to-right Width-w NAF. */
#define ED_LWNAF  4
/** Chosen prime elliptic twisted Edwards curve point multiplication method. */
#define ED_MUL  ED_LWNAF

/** Single-table comb method. */
#define ED_BASIC  1
/** Regular signed comb method. */
#define ED_LWREG  2
/** Double-table comb method. */
#define ED_COMBD    3
/** Chosen prime elliptic twisted Edwards curve fixed point multiplication method. */
#define ED_FIX  ED_BASIC

/** Prime curves. */
#define EC_PRIME    1
/** Binary curves. */
#define EC_CHAR2    2
/** Edwards curves */
#define EC_EDDIE    3
/** Chosen elliptic curve type. */
#define EC_CUR  EC_PRIME

/** Chosen elliptic curve cryptography method. */
#define EC_METHD "PRIME"
/** Prefer curves with efficient endomorphisms. */
/* #undef EC_ENDOM */
/** Prefer supersingular curves, also for pairings. */
/* #undef EC_SUPER */

/** Basic quadratic extension field arithmetic. */
#define PP_BASIC    1
/** Lazy-reduced extension field arithmetic. */
#define PP_LAZYR    2
/* Chosen extension field arithmetic method. */
#define PP_EXT   PP_LAZYR

/** Bilinear pairing method. */
#define PP_METHD "LAZYR;OATEP"

/** Tate pairing. */
#define PP_TATEP    1
/** Weil pairing. */
#define PP_WEILP    2
/** Optimal ate pairing. */
#define PP_OATEP    3
/** Chosen pairing method over prime elliptic curves. */
#define PP_MAP   PP_OATEP

/** Build precomputation table for generator of G_2. */
#define PC_PRECO

/** SHA-224 hash function. */
#define MD_SH224          2
/** SHA-256 hash function. */
#define MD_SH256          3
/** SHA-384 hash function. */
#define MD_SH384          4
/** SHA-512 hash function. */
#define MD_SH512          5
/** BLAKE2s-160 hash function. */
#define MD_B2S160         6
/** BLAKE2s-256 hash function. */
#define MD_B2S256         7
/** SHA3-224 hash function. */
#define MD_S3224          8
/** SHA3-256 hash function. */
#define MD_S3256          9
/** SHA3-384 hash function. */
#define MD_S3384          10
/** SHA3-512 hash function. */
#define MD_S3512          11
/** Chosen hash function. */
#define MD_MAP   MD_SH384

/** BLAKE2s-based extendable-output function. */
#define MD_B2XS           12
/** SHAKE128 extendable-output function. */
#define MD_SK128          13
/** SHAKE256 extendable-output function. */
#define MD_SK256          14
/** Chosen extendable-output function. */
#define MD_XOF   MD_B2XS

/** Choice of hash function. */
#define MD_METHD "SH384;B2XS"

/** Automatic memory allocation. */
#define RLC_AUTO     1
/** Dynamic memory allocation. */
#define RLC_DYNAMIC  2
/** Chosen memory allocation policy. */
#define RLC_ALLOC    RLC_AUTO

/** NIST HASH-DRBG generator. */
#define RLC_HASHD    1
/** NIST HMAC-DRBG generator. */
#define RLC_HMACD    2
/** Operating system underlying generator. */
#define RLC_UDEV     3
/** Override library generator with the callback. */
#define RLC_CALL     4
/** Chosen random generator. */
#define RLC_RAND  RLC_CALL

/** No seeding, a fixed zero seed. */
#define RLC_NONE     1
/** Intel RdRand instruction. */
#define RLC_RDRND    2
/** Device node generator. */
#define RLC_UDEV     3
/** Use Windows' CryptGenRandom. */
#define RLC_WCGR     4
/** Chosen random generator seeder. */
#define RLC_SEED  RLC_NONE

/** GNU/Linux operating system. */
#define RLC_LINUX    1
/** FreeBSD operating system. */
#define RLC_FREEBSD  2
/** Windows operating system. */
#define RLC_MACOSX   3
/** Windows operating system. */
#define RLC_WINDOWS  4
/** Android operating system. */
#define RLC_DROID    5
/** Arduino platform. */
#define RLC_DUINO    6
/** NetBSD operating system. */
#define RLC_NETBSD  7
/** Detected operation system. */
#if defined(_WIN32)
#define RLC_OPSYS    RLC_WINDOWS
#elif defined(__APPLE__)
#define RLC_OPSYS    RLC_MACOSX
#elif defined(__FreeBSD__)
#define RLC_OPSYS    RLC_FREEBSD
#elif defined(__NetBSD__)
#define RLC_OPSYS    RLC_NETBSD
#elif defined(__linux__)
#define RLC_OPSYS    RLC_LINUX
#endif

/** OpenMP multithreading support. */
#define RLC_OPENMP   1
/** POSIX multithreading support. */
#define RLC_PTHREAD  2
/** Chosen multithreading API. */
#define RLC_MULTI  RLC_PTHREAD

/** Monotonic high-resolution timer. */
#define RLC_HREAL    1
/** Per-process high-resolution timer. */
#define RLC_HPROC    2
/** Per-thread high-resolution timer. */
#define RLC_HTHRD    3
/** ANSI-compatible timer. */
#define RLC_ANSI     5
/** Cycle-counting timer. */
#define RLC_CYCLE    6
/** Performance monitoring framework. */
#define RLC_PERF     7
/** Chosen timer. */

/** Prefix to identity this build of the library. */
#define RLC_LABEL bls24_relic

#ifndef ASM
#include <relic_label.h>
void conf_print(void);
#endif /* ASM */

#endif /* !RLC_CONF_H */
