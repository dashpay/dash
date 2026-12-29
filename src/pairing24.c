/*
 * Copyright Supranational LLC
 * Licensed under the Apache License, Version 2.0, see LICENSE for details.
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * The optimal ate pairing on BLS24-509: a Miller loop of length x over the
 * twist, and the final exponentiation to the power (p^24 - 1)/r times 3.
 *
 * The line formulas are pairing.c's, over Fp4. The twist is of D type,
 * so a line l0, l1, l2 lands in Fp24 as l2*2yP + (-2xP*l1) z + l0 z^3 (see
 * mul_by_line_fp24); pairing.c's M-type twist puts them elsewhere.
 */

/*
 * Line evaluations from https://eprint.iacr.org/2010/354.pdf
 * with a twist moving common expression to line_by_Px2.
 */
static void line_add(vec512fp4 line[3], POINTonB2 *T, const POINTonB2 *R,
                                        const POINTonB2_affine *Q)
{
    vec512fp4 Z1Z1, U2, S2, H, HH, I, J, V;
#define r line[1]

    sqr_fp4(Z1Z1, R->Z);                /* Z1Z1 = Z1^2 */
    mul_fp4(U2, Q->X, Z1Z1);            /* U2 = X2*Z1Z1 */

    mul_fp4(S2, Q->Y, R->Z);
    mul_fp4(S2, S2, Z1Z1);              /* S2 = Y2*Z1*Z1Z1 */

    sub_fp4(H, U2, R->X);               /* H = U2-X1 */

    sqr_fp4(HH, H);                     /* HH = H^2 */
    add_fp4(I, HH, HH);
    add_fp4(I, I, I);                   /* I = 4*HH */

    mul_fp4(J, H, I);                   /* J = H*I */

    sub_fp4(r, S2, R->Y);
    add_fp4(r, r, r);                   /* r = 2*(S2-Y1) */

    mul_fp4(V, R->X, I);                /* V = X1*I */

    sqr_fp4(T->X, r);
    sub_fp4(T->X, T->X, J);
    sub_fp4(T->X, T->X, V);
    sub_fp4(T->X, T->X, V);             /* X3 = r^2-J-2*V */

    mul_fp4(J, J, R->Y);
    sub_fp4(T->Y, V, T->X);
    mul_fp4(T->Y, T->Y, r);
    sub_fp4(T->Y, T->Y, J);
    sub_fp4(T->Y, T->Y, J);             /* Y3 = r*(V-X3)-2*Y1*J */

    add_fp4(T->Z, R->Z, H);
    sqr_fp4(T->Z, T->Z);
    sub_fp4(T->Z, T->Z, Z1Z1);
    sub_fp4(T->Z, T->Z, HH);            /* Z3 = (Z1+H)^2-Z1Z1-HH */

    /*
     * line evaluation
     */
    mul_fp4(I, r, Q->X);
    mul_fp4(J, Q->Y, T->Z);
    sub_fp4(I, I, J);
    add_fp4(line[0], I, I);             /* 2*(r*X2 - Y2*Z3) */
#undef r
    vec_copy(line[2], T->Z, sizeof(T->Z));
}

static void line_dbl(vec512fp4 line[3], POINTonB2 *T, const POINTonB2 *Q)
{
    vec512fp4 ZZ, A, B, C, D, E, F;

    sqr_fp4(A, Q->X);                   /* A = X1^2 */
    sqr_fp4(B, Q->Y);                   /* B = Y1^2 */
    sqr_fp4(ZZ, Q->Z);                  /* ZZ = Z1^2 */
    sqr_fp4(C, B);                      /* C = B^2 */

    add_fp4(D, Q->X, B);                /* X1+B */
    sqr_fp4(D, D);                      /* (X1+B)^2 */
    sub_fp4(D, D, A);                   /* (X1+B)^2-A */
    sub_fp4(D, D, C);                   /* (X1+B)^2-A-C */
    add_fp4(D, D, D);                   /* D = 2*((X1+B)^2-A-C) */

    mul_by_3_fp4(E, A);                 /* E = 3*A */
    sqr_fp4(F, E);                      /* F = E^2 */

    add_fp4(line[0], E, Q->X);          /* 3*A+X1 for line evaluation */

    sub_fp4(T->X, F, D);
    sub_fp4(T->X, T->X, D);             /* X3 = F-2*D */

    add_fp4(T->Z, Q->Y, Q->Z);
    sqr_fp4(T->Z, T->Z);
    sub_fp4(T->Z, T->Z, B);
    sub_fp4(T->Z, T->Z, ZZ);            /* Z3 = (Y1+Z1)^2-B-ZZ */

    mul_by_8_fp4(C, C);                 /* 8*C */
    sub_fp4(T->Y, D, T->X);             /* D-X3 */
    mul_fp4(T->Y, T->Y, E);             /* E*(D-X3) */
    sub_fp4(T->Y, T->Y, C);             /* Y3 = E*(D-X3)-8*C */

    /*
     * line evaluation
     */
    sqr_fp4(line[0], line[0]);
    sub_fp4(line[0], line[0], A);
    sub_fp4(line[0], line[0], F);       /* (3*A+X1)^2 - X1^2 - 9*A^2 */
    lshift_fp4(B, B, 2);
    sub_fp4(line[0], line[0], B);       /* 6*X1^3 - 4*Y1^2 */

    mul_fp4(line[1], E, ZZ);            /* 3*X1^2 * Z1^2 */

    mul_fp4(line[2], T->Z, ZZ);         /* Z3 * Z1^2 */
}

static void line_by_Px2(vec512fp4 line[3], const POINTonB1_affine *Px2)
{
    mul_fp4_by_fp(line[1], line[1], Px2->X);    /* *= -2*P->X */
    mul_fp4_by_fp(line[2], line[2], Px2->Y);    /* *= 2*P->Y */
}

/*
 * Fixed argument: the lines of the loop at one point Q of G2, before they
 * are evaluated at a point of G1, so that a pairing with Q does no
 * arithmetic on the twist (https://eprint.iacr.org/2010/354, section 4).
 * 51 doublings and 3 additions.
 */
#define BLS24_LINES 54
typedef vec512fp4 bls24_lines_t[BLS24_LINES][3];

/*
 * The loop runs over |x| = 2^51 + 2^28 - 2^11 + 1 from the top: 51
 * doublings, with an addition of Q after those of bits 28 and 0 and of -Q
 * after that of bit 11.
 */
#define BLS24_LOOP_ADDS(i) ((i) == 28 || (i) == 11 || (i) == 0)
#define BLS24_LOOP_NEG(i)  ((i) == 11)

static void precompute_lines(bls24_lines_t L, const POINTonB2_affine *Q)
{
    POINTonB2 T;
    POINTonB2_affine Qn;
    size_t i, k = 0;

    vec_copy(T.X, Q->X, 2*sizeof(T.X));
    vec_copy(T.Z, BLS24_ONE4, sizeof(T.Z));
    vec_copy(Qn.X, Q->X, sizeof(Qn.X));
    neg_fp4(Qn.Y, Q->Y);

    for (i = 51; i-- > 0;) {
        line_dbl(L[k++], &T, &T);
        if (BLS24_LOOP_ADDS(i))
            line_add(L[k++], &T, &T, BLS24_LOOP_NEG(i) ? &Qn : Q);
    }
}

/*
 * prod of the Miller functions of the |n| pairs (P[k], Q[k]) and, when |L|
 * is not NULL, of one more pair (P0, the Q of the lines L). No point may be
 * at infinity: the caller answers for those pairs, whose pairing is one.
 */
static void miller_loop_lines_n(vec512fp24 ret, const vec512fp4 L[][3],
                                const POINTonB1_affine *P0,
                                const POINTonB2_affine Q[],
                                const POINTonB1_affine P[], size_t n)
{
    POINTonB2 T[n ? n : 1];
    POINTonB2_affine Qn[n ? n : 1];
    POINTonB1_affine Px2[n ? n : 1], P0x2;
    vec512fp4 line[3];
    size_t i, k, l = 0;

    /* Move common expression from line evaluation to line_by_Px2. */
    if (L != NULL) {
        add_fp(P0x2.X, P0->X, P0->X);
        neg_fp(P0x2.X, P0x2.X);
        add_fp(P0x2.Y, P0->Y, P0->Y);
    }
    for (k = 0; k < n; k++) {
        add_fp(Px2[k].X, P[k].X, P[k].X);
        neg_fp(Px2[k].X, Px2[k].X);
        add_fp(Px2[k].Y, P[k].Y, P[k].Y);
        vec_copy(T[k].X, Q[k].X, 2*sizeof(T[k].X));
        vec_copy(T[k].Z, BLS24_ONE4, sizeof(T[k].Z));
        vec_copy(Qn[k].X, Q[k].X, sizeof(Qn[k].X));
        neg_fp4(Qn[k].Y, Q[k].Y);
    }

    one_fp24(ret);
    for (i = 51; i-- > 0;) {
        if (i != 50)
            sqr_fp24(ret, ret);
        if (L != NULL) {
            vec_copy(line, L[l++], sizeof(line));
            line_by_Px2(line, &P0x2);
            mul_by_line_fp24(ret, ret, (const vec512fp4 *)line);
        }
        for (k = 0; k < n; k++) {
            line_dbl(line, T+k, T+k);
            line_by_Px2(line, Px2+k);
            mul_by_line_fp24(ret, ret, (const vec512fp4 *)line);
        }
        if (!BLS24_LOOP_ADDS(i))
            continue;
        if (L != NULL) {
            vec_copy(line, L[l++], sizeof(line));
            line_by_Px2(line, &P0x2);
            mul_by_line_fp24(ret, ret, (const vec512fp4 *)line);
        }
        for (k = 0; k < n; k++) {
            line_add(line, T+k, T+k, BLS24_LOOP_NEG(i) ? Qn+k : Q+k);
            line_by_Px2(line, Px2+k);
            mul_by_line_fp24(ret, ret, (const vec512fp4 *)line);
        }
    }
    conjugate_fp24(ret);                /* account for x being negative */
}

static void miller_loop_n(vec512fp24 ret, const POINTonB2_affine Q[],
                                          const POINTonB1_affine P[],
                                          size_t n)
{   miller_loop_lines_n(ret, NULL, NULL, Q, P, n);   }

static void miller_loop_n_fixed(vec512fp24 ret, const bls24_lines_t L,
                                const POINTonB1_affine *P0,
                                const POINTonB2_affine Q[],
                                const POINTonB1_affine P[], size_t n)
{   miller_loop_lines_n(ret, L, P0, Q, P, n);   }

/*
 * a^x for a in the cyclotomic subgroup, where the inverse is the conjugate:
 * a^|x| = a^(2^51) a^(2^28) a^(-2^11) a, conjugated since x < 0.
 */
static void cyclotomic_exp_x(vec512fp24 ret, const vec512fp24 a)
{
    vec512fp24 t, a11, a28;
    size_t i;

    vec_copy(t, a, sizeof(t));
    for (i = 1; i <= 51; i++) {
        cyclotomic_sqr_fp24(t, t);
        if (i == 11) vec_copy(a11, t, sizeof(t));
        if (i == 28) vec_copy(a28, t, sizeof(t));
    }

    conjugate_fp24(a11);
    mul_fp24(t, t, a28);
    mul_fp24(t, t, a11);
    mul_fp24(t, t, a);
    conjugate_fp24(t);
    vec_copy(ret, t, sizeof(t));
}

/*
 * f^((p^24 - 1)/r * 3):
 *   easy part  (p^12 - 1)(p^4 + 1)
 *   hard part  3(p^8 - p^4 + 1)/r = (x-1)^2 (x+p) (x^2+p^2) (x^4+p^4-1) + 3
 */
static void final_exp(vec512fp24 ret, const vec512fp24 f)
{
    vec512fp24 y0, y1, y2;

    /* easy part */
    inverse_fp24(y0, f);
    vec_copy(y1, f, sizeof(y1));
    conjugate_fp24(y1);
    mul_fp24(y0, y1, y0);               /* f^(p^12 - 1) */
    frobenius_map_fp24(y1, y0, 4);
    mul_fp24(y0, y1, y0);               /* ^(p^4 + 1) */

    /* hard part */
    cyclotomic_exp_x(y1, y0);
    vec_copy(y2, y0, sizeof(y2));
    conjugate_fp24(y2);
    mul_fp24(y1, y1, y2);               /* y0^(x-1) */
    cyclotomic_exp_x(y2, y1);
    conjugate_fp24(y1);
    mul_fp24(y1, y2, y1);               /* y0^((x-1)^2) */

    cyclotomic_exp_x(y2, y1);
    frobenius_map_fp24(y1, y1, 1);
    mul_fp24(y1, y2, y1);               /* ^(x+p) */

    cyclotomic_exp_x(y2, y1);
    cyclotomic_exp_x(y2, y2);
    frobenius_map_fp24(y1, y1, 2);
    mul_fp24(y1, y2, y1);               /* ^(x^2+p^2) */

    cyclotomic_exp_x(y2, y1);
    cyclotomic_exp_x(y2, y2);
    cyclotomic_exp_x(y2, y2);
    cyclotomic_exp_x(y2, y2);           /* y1^(x^4) */
    frobenius_map_fp24(ret, y1, 4);
    mul_fp24(y2, y2, ret);
    conjugate_fp24(y1);
    mul_fp24(y1, y2, y1);               /* ^(x^4+p^4-1) */

    cyclotomic_sqr_fp24(y2, y0);
    mul_fp24(y2, y2, y0);               /* y0^3 */
    mul_fp24(ret, y1, y2);
}
