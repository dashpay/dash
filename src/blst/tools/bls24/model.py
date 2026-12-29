#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Executable model of the BLS24-509 arithmetic in src/*24.*: the same tower,
the same line formulas, the same Miller loop and final exponentiation, in
plain Python integers. It derives every constant that consts24.h holds and
writes that file (--consts), and serves as a step-by-step oracle for the C
(dump_model.py against test24.c).

  python3 model.py                      self-test
  python3 model.py --consts [FILE]      regenerate ../../src/consts24.h, or FILE

  Fp2  = Fp[u]   / (u^2 + 1)
  Fp4  = Fp2[v]  / (v^2 - (1 + u))
  Fp12 = Fp4[s]  / (s^3 - v)
  Fp24 = Fp12[z] / (z^2 - s)          i.e. z^6 = v

  E  : y^2 = x^3 + 1        over Fp
  E' : y^2 = x^3 + 1/v      over Fp4, D-type sextic twist,
       psi(x', y') = (x' z^2, y' z^3) maps E'(Fp4) to E(Fp24)
"""

import os
import sys

X = -(2**51) - 2**28 + 2**11 - 1
R = X**8 - X**4 + 1
P = (X - 1)**2 * R // 3 + X
assert P.bit_length() == 509 and R.bit_length() == 409 and P % 4 == 3 and P % 6 == 1

def inv(a, m=P): return pow(a % m, -1, m)

# ---------------------------------------------------------------- Fp2
def f2(a=0, b=0): return (a % P, b % P)
def f2add(a, b): return ((a[0]+b[0]) % P, (a[1]+b[1]) % P)
def f2sub(a, b): return ((a[0]-b[0]) % P, (a[1]-b[1]) % P)
def f2neg(a): return ((-a[0]) % P, (-a[1]) % P)
def f2mul(a, b): return ((a[0]*b[0]-a[1]*b[1]) % P, (a[0]*b[1]+a[1]*b[0]) % P)
def f2muls(a, s): return (a[0]*s % P, a[1]*s % P)
def f2conj(a): return (a[0], (-a[1]) % P)
def f2inv(a):
    n = inv(a[0]*a[0] + a[1]*a[1])
    return (a[0]*n % P, (-a[1])*n % P)
def f2mul_xi(a):            # times (1 + u)
    return ((a[0]-a[1]) % P, (a[0]+a[1]) % P)
F2ZERO, F2ONE = (0, 0), (1, 0)

def f2pow(a, e):
    r = F2ONE
    while e:
        if e & 1: r = f2mul(r, a)
        a = f2mul(a, a); e >>= 1
    return r

# ---------------------------------------------------------------- Fp4
def f4add(a, b): return (f2add(a[0], b[0]), f2add(a[1], b[1]))
def f4sub(a, b): return (f2sub(a[0], b[0]), f2sub(a[1], b[1]))
def f4neg(a): return (f2neg(a[0]), f2neg(a[1]))
def f4mul(a, b):
    t0 = f2mul(a[0], b[0]); t1 = f2mul(a[1], b[1])
    return (f2add(t0, f2mul_xi(t1)),
            f2sub(f2sub(f2mul(f2add(a[0], a[1]), f2add(b[0], b[1])), t0), t1))
def f4sqr(a): return f4mul(a, a)
def f4muls(a, s): return (f2muls(a[0], s), f2muls(a[1], s))
def f4mul_v(a):             # times v: (a0 + a1 v) v = a1 (1+u) + a0 v
    return (f2mul_xi(a[1]), a[0])
def f4inv(a):
    n = f2sub(f2mul(a[0], a[0]), f2mul_xi(f2mul(a[1], a[1])))
    n = f2inv(n)
    return (f2mul(a[0], n), f2neg(f2mul(a[1], n)))
F4ZERO, F4ONE = (F2ZERO, F2ZERO), (F2ONE, F2ZERO)
V4 = (F2ZERO, F2ONE)
def f4pow(a, e):
    r = F4ONE
    while e:
        if e & 1: r = f4mul(r, a)
        a = f4mul(a, a); e >>= 1
    return r
def f4frob(a, n=1):
    """a^(p^n)"""
    r = a
    for _ in range(n):
        r = (f2conj(r[0]), f2mul(f2conj(r[1]), V_FROB))
    return r

# v^(p-1) = (1+u)^((p-1)/2), an element of Fp2
V_FROB = f2pow((1, 1), (P - 1) // 2)
assert f4pow(V4, P) == (F2ZERO, V_FROB)

# ---------------------------------------------------------------- Fp12 = Fp4[s]/(s^3 - v)
def f12add(a, b): return tuple(f4add(x, y) for x, y in zip(a, b))
def f12sub(a, b): return tuple(f4sub(x, y) for x, y in zip(a, b))
def f12neg(a): return tuple(f4neg(x) for x in a)
def f12mul(a, b):
    t0 = f4mul(a[0], b[0]); t1 = f4mul(a[1], b[1]); t2 = f4mul(a[2], b[2])
    r0 = f4add(t0, f4mul_v(f4add(f4mul(a[1], b[2]), f4mul(a[2], b[1]))))
    r1 = f4add(f4add(f4mul(a[0], b[1]), f4mul(a[1], b[0])), f4mul_v(t2))
    r2 = f4add(f4add(f4mul(a[0], b[2]), f4mul(a[2], b[0])), t1)
    return (r0, r1, r2)
def f12mul_s(a):            # times s
    return (f4mul_v(a[2]), a[0], a[1])
def f12inv(a):
    a0, a1, a2 = a
    c0 = f4sub(f4sqr(a0), f4mul_v(f4mul(a1, a2)))
    c1 = f4sub(f4mul_v(f4sqr(a2)), f4mul(a0, a1))
    c2 = f4sub(f4sqr(a1), f4mul(a0, a2))
    t = f4add(f4mul(a0, c0), f4mul_v(f4add(f4mul(a2, c1), f4mul(a1, c2))))
    t = f4inv(t)
    return (f4mul(c0, t), f4mul(c1, t), f4mul(c2, t))
F12ZERO = (F4ZERO, F4ZERO, F4ZERO)
F12ONE = (F4ONE, F4ZERO, F4ZERO)

# ---------------------------------------------------------------- Fp24 = Fp12[z]/(z^2 - s)
def f24mul(a, b):
    t0 = f12mul(a[0], b[0]); t1 = f12mul(a[1], b[1])
    return (f12add(t0, f12mul_s(t1)),
            f12add(f12mul(a[0], b[1]), f12mul(a[1], b[0])))
def f24sqr(a): return f24mul(a, a)
def f24conj(a): return (a[0], f12neg(a[1]))
def f24inv(a):
    t = f12sub(f12mul(a[0], a[0]), f12mul_s(f12mul(a[1], a[1])))
    t = f12inv(t)
    return (f12mul(a[0], t), f12neg(f12mul(a[1], t)))
F24ONE = (F12ONE, F12ZERO)

def f24coeffs(a):
    """coefficient of z^k, k = 0..5: A[i] is z^(2i), B[i] is z^(2i+1)"""
    return [a[0][0], a[1][0], a[0][1], a[1][1], a[0][2], a[1][2]]
def f24from(c):
    return ((c[0], c[2], c[4]), (c[1], c[3], c[5]))

# z^(p^n - 1) = v^((p^n - 1)/6); Frobenius constants gamma[n][k] = v^(k (p^n - 1)/6)
def frob_consts(n):
    e = (P**n - 1) // 6
    g = f4pow(V4, e)
    out = [F4ONE]
    for k in range(1, 6):
        out.append(f4mul(out[-1], g))
    return out
FROB = {n: frob_consts(n) for n in (1, 2, 3, 4)}

def f24frob(a, n):
    c = f24coeffs(a)
    g = FROB[n]
    return f24from([f4mul(f4frob(c[k], n), g[k]) for k in range(6)])

def f24pow(a, e):
    if e < 0: return f24pow(f24inv(a), -e)
    r = F24ONE
    while e:
        if e & 1: r = f24mul(r, a)
        a = f24sqr(a); e >>= 1
    return r

# ---------------------------------------------------------------- curves
B1 = 1
B2 = f4inv(V4)             # 1/v

def on_e1(Pt): x, y = Pt; return (y*y - x*x*x - B1) % P == 0
def on_e2(Q): x, y = Q; return f4sub(f4sqr(y), f4add(f4mul(f4sqr(x), x), B2)) == F4ZERO

class Ops:
    def __init__(s, add, sub, mul, inv, zero, one, neg):
        s.add, s.sub, s.mul, s.inv, s.zero, s.one, s.neg = add, sub, mul, inv, zero, one, neg
OP1 = Ops(lambda a, b: (a+b) % P, lambda a, b: (a-b) % P, lambda a, b: a*b % P, inv, 0, 1, lambda a: (-a) % P)
OP4 = Ops(f4add, f4sub, f4mul, f4inv, F4ZERO, F4ONE, f4neg)

def ec_add(o, p, q):
    if p is None: return q
    if q is None: return p
    if p[0] == q[0]:
        if o.add(p[1], q[1]) == o.zero: return None
        num = o.mul(o.mul(o.add(o.add(p[0], p[0]), p[0]), p[0]), o.one)
        lam = o.mul(num, o.inv(o.add(p[1], p[1])))
    else:
        lam = o.mul(o.sub(q[1], p[1]), o.inv(o.sub(q[0], p[0])))
    x = o.sub(o.sub(o.mul(lam, lam), p[0]), q[0])
    return (x, o.sub(o.mul(lam, o.sub(p[0], x)), p[1]))

def ec_mul(o, p, k):
    if k < 0:
        p, k = (p[0], o.neg(p[1])), -k
    r = None
    while k:
        if k & 1: r = ec_add(o, r, p)
        p = ec_add(o, p, p); k >>= 1
    return r

G1 = (0x118F08CEC4C82DCAA9C240B50EC60AAFF53DA181ABB24F4F1BB96C09C696DA1FFB1794746CF9A0582E5ED2ECB5689C3D57A6140EE29D099619C455279C82E2D3,
      0x86B48A4539E514DBD0754CFE03DDD7A76F9B894AF4F84F523D34D14880E62B69E0BF48700BE85CF53E15BA009DF292E06F4512EB44EB6D3C8BE9388E23BED96)
G2 = (((0x123CC561D1499DAE80798048D9F46FDBFCBCD51C4508D60A0C46179BCBFF78F80D597747C6B5B97953E9D62586992E2C2A1FC5462C47AE295C72638E85273F8F,
        0x0F97C7E528532CF37F3B8A21FDC07F53F2260D16BB6FA7AECFBCE145377167600553784FE96252EFECBB3720D2F07BC6F33DFD5AA25DBFFD4510405463FFC9F3),
       (0x03DE8A4C14160D408A6BEA37BA5D3444ACD95078ECA5A76CA38EFAF845F4138540B701BB015B5A69CE63D0C815B94D4A566E0860E776B2910BE8FC05926FD0F6,
        0x086C71F1C9A51AE6AEEC302981522C554F80479568FBD94CC88F13507A9DFB996EEDBB728F17104AA0B8BDC129EF769A644F991180ED0EA144B6B335EA6C48A5)),
      ((0x0C7953C751A321FCEE30FCFD7897B5E6FE2DF1EED13ECBD99584F6F4A915EED9D0DE0C254568D8FFABA5431CD61879148038C4B420FF7DEC044B3322655C91EB,
        0x0EE4DF146811C6677452772FF571BA3A4084EF493A598035ED97041E0D0B794DD61BBE5FBF6DE8B4ACD3784108E7D4D297183A0F5B3819C78A58DE40BCC3741D),
       (0x06ED0EC4A37BB33E3F404CCA5BC93BA0B9AE66357692A40B396AD84023F6D0244A000978E5F4F4C8B5CF43961466BA245B4ED05C6F61A6720780929174ABF85A,
        0x05F972BEAE3500743C88DED72B744EF5DF15E4C28A008F896251220977348789BCB8CD7A867094DFF1CF084A41197D3E144237174C32B167A48C2E0B453CC933)))

# ---------------------------------------------------------------- endomorphisms
# G1: phi(x, y) = (beta x, y), beta a primitive cube root of unity in Fp
def cube_roots():
    g = 2
    while True:
        b = pow(g, (P - 1) // 3, P)
        if b != 1: return b, b * b % P
        g += 1
# G2: psi = twist^-1 o Frobenius o twist: (x, y) -> (x^p * z^(2(p-1)), y^p * z^(3(p-1)))
PSI_X = f4pow(V4, (P - 1) // 3)
PSI_Y = f4pow(V4, (P - 1) // 2)
def psi(Q):
    return (f4mul(f4frob(Q[0]), PSI_X), f4mul(f4frob(Q[1]), PSI_Y))

# ---------------------------------------------------------------- Miller loop, the C's formulas
# Jacobian T = (X, Y, Z) on E', x = X/Z^2, y = Y/Z^3. A line is three Fp4 values
#   l0 -> coefficient of z^3, l1 -> of z (times -2 xP), l2 -> of 1 (times 2 yP)
def line_dbl(T):
    X1, Y1, Z1 = T
    A = f4sqr(X1); B = f4sqr(Y1); ZZ = f4sqr(Z1); C = f4sqr(B)
    D = f4sub(f4sub(f4sqr(f4add(X1, B)), A), C); D = f4add(D, D)
    E = f4add(f4add(A, A), A); F = f4sqr(E)
    l0 = f4add(E, X1)
    X3 = f4sub(f4sub(F, D), D)
    Z3 = f4sub(f4sub(f4sqr(f4add(Y1, Z1)), B), ZZ)
    C8 = f4muls(C, 8)
    Y3 = f4sub(f4mul(f4sub(D, X3), E), C8)
    l0 = f4sub(f4sub(f4sqr(l0), A), F)
    l0 = f4sub(l0, f4muls(B, 4))
    l1 = f4mul(E, ZZ)
    l2 = f4mul(Z3, ZZ)
    return (X3, Y3, Z3), (l0, l1, l2)

def line_add(T, Q):
    X1, Y1, Z1 = T
    X2, Y2 = Q
    Z1Z1 = f4sqr(Z1); U2 = f4mul(X2, Z1Z1); S2 = f4mul(f4mul(Y2, Z1), Z1Z1)
    H = f4sub(U2, X1); HH = f4sqr(H); I = f4muls(HH, 4); J = f4mul(H, I)
    r = f4sub(S2, Y1); r = f4add(r, r)
    Vv = f4mul(X1, I)
    X3 = f4sub(f4sub(f4sub(f4sqr(r), J), Vv), Vv)
    Y3 = f4sub(f4sub(f4mul(f4sub(Vv, X3), r), f4mul(J, Y1)), f4mul(J, Y1))
    Z3 = f4sub(f4sub(f4sqr(f4add(Z1, H)), Z1Z1), HH)
    l0 = f4sub(f4mul(r, X2), f4mul(Y2, Z3)); l0 = f4add(l0, l0)
    return (X3, Y3, Z3), (l0, r, Z3)

def line_by_P(l, Pt):
    """the line as an Fp24 element: l2*2yP + (-2xP l1) z + l0 z^3"""
    return f24from([f4muls(l[2], 2 * Pt[1]), f4muls(l[1], -2 * Pt[0]), F4ZERO, l[0], F4ZERO, F4ZERO])

# |x| = 2^51 + 2^28 - 2^11 + 1, digits from the top
XABS = -X
X_NAF = {51: 1, 28: 1, 11: -1, 0: 1}
assert sum(d << i for i, d in X_NAF.items()) == XABS

def miller_loop(Q, Pt):
    T = (Q[0], Q[1], F4ONE)
    Qn = (Q[0], f4neg(Q[1]))
    f = F24ONE
    for i in range(50, -1, -1):
        T, l = line_dbl(T)
        f = f24mul(f24sqr(f), line_by_P(l, Pt))
        d = X_NAF.get(i, 0)
        if d:
            T, l = line_add(T, Q if d > 0 else Qn)
            f = f24mul(f, line_by_P(l, Pt))
    return f24conj(f)       # x < 0

# 3 (p^8 - p^4 + 1) / r = (x - 1)^2 (x + p) (x^2 + p^2) (x^4 + p^4 - 1) + 3
assert 3 * ((P**8 - P**4 + 1) // R) == (X - 1)**2 * (X + P) * (X**2 + P**2) * (X**4 + P**4 - 1) + 3
assert (P**8 - P**4 + 1) % R == 0

def cyc_exp_x(f):
    """f^x for f in the cyclotomic subgroup"""
    return f24conj(f24pow(f, XABS))

def final_exp(f):
    f = f24mul(f24conj(f), f24inv(f))          # ^(p^12 - 1)
    f = f24mul(f24frob(f, 4), f)               # ^(p^4 + 1)
    a = f24mul(cyc_exp_x(f), f24conj(f))       # f^(x-1)
    a = f24mul(cyc_exp_x(a), f24conj(a))       # f^((x-1)^2)
    b = f24mul(cyc_exp_x(a), f24frob(a, 1))    # ^(x + p)
    c = f24mul(cyc_exp_x(cyc_exp_x(b)), f24frob(b, 2))     # ^(x^2 + p^2)
    t = c
    for _ in range(4): t = cyc_exp_x(t)
    d = f24mul(f24mul(t, f24frob(c, 4)), f24conj(c))     # ^(x^4 + p^4 - 1)
    return f24mul(d, f24mul(f24sqr(f), f))

def pairing(Pt, Q): return final_exp(miller_loop(Q, Pt))


def selftest():
    assert on_e1(G1) and on_e2(G2)
    beta, beta2 = cube_roots()
    # eigenvalue of phi on G1
    lam = [l for l in ((X**4 - 1) % R, (-X**4) % R) if ec_mul(OP1, G1, l) == ((beta * G1[0]) % P, G1[1])]
    print("phi eigenvalue on G1 with beta:", "x^4-1" if lam and lam[0] == (X**4 - 1) % R else "-x^4" if lam else "none")
    # psi on G2 acts as p == x mod r
    assert psi(G2) == ec_mul(OP4, G2, X % R), "psi(Q) != [x]Q"
    # Frobenius sanity: frob1 four times == frob4
    import random
    rnd = random.Random(1)
    a = tuple(tuple(((rnd.randrange(P), rnd.randrange(P)), (rnd.randrange(P), rnd.randrange(P))) for _ in range(3)) for _ in range(2))
    assert f24frob(f24frob(f24frob(f24frob(a, 1), 1), 1), 1) == f24frob(a, 4)
    assert f24frob(f24frob(a, 1), 1) == f24frob(a, 2)
    assert f24mul(a, f24inv(a)) == F24ONE
    assert f4frob(f4frob(a[0][0])) == (a[0][0][0], f2neg(a[0][0][1]))
    # pairing bilinearity and non-degeneracy
    e = pairing(G1, G2)
    assert e != F24ONE
    assert f24pow(e, R) == F24ONE
    e2 = pairing(ec_mul(OP1, G1, 5), ec_mul(OP4, G2, 7))
    assert e2 == f24pow(e, 35)
    print("model selftest ok")


if __name__ == "__main__" and len(sys.argv) == 1:
    selftest()


# ---------------------------------------------------------------- consts24.h
RMONT = 1 << 512

def limbs(n, count=8):
    return [(n >> (64 * i)) & (2**64 - 1) for i in range(count)]

def c_vec(n, indent="    "):
    ls = limbs(n)
    rows = []
    for i in range(0, 8, 2):
        rows.append(indent + "TO_LIMB_T(0x%016x), TO_LIMB_T(0x%016x)" % (ls[i], ls[i + 1]))
    return "{\n" + ",\n".join(rows) + "\n" + indent[:-4] + "}"

def mont(a): return a * RMONT % P

def c_fp(a, ind):  return c_vec(mont(a), ind + "    ")
def c_fp2(a, ind): return "{ " + c_fp(a[0], ind + "  ") + ",\n" + ind + "  " + c_fp(a[1], ind + "  ") + " }"
def c_fp4(a, ind): return "{ " + c_fp2(a[0], ind + "  ") + ",\n" + ind + "  " + c_fp2(a[1], ind + "  ") + " }"

def sqrt_fp(a):
    r = pow(a, (P + 1) // 4, P)
    return r if r * r % P == a % P else None

def svdw_constants():
    def g(x): return (x**3 + B1) % P
    def is_sq(a): return a % P == 0 or pow(a, (P - 1) // 2, P) == 1
    ctr = 1
    while True:
        for z in (ctr, P - ctr):
            gz = g(z)
            if gz == 0: continue
            h = (-(3 * z * z) * inv(4 * gz)) % P
            if h == 0 or not is_sq(h): continue
            if is_sq(gz) or is_sq(g((-z * inv(2)) % P)):
                c1 = gz
                c2 = (-z * inv(2)) % P
                c3 = sqrt_fp((-gz * 3 * z * z) % P)
                if c3 % 2 == 1: c3 = P - c3
                c4 = (-4 * gz * inv(3 * z * z)) % P
                return z, c1, c2, c3, c4
        ctr += 1

def write_consts(path):
    beta, _ = cube_roots()
    z, c1, c2, c3, c4 = svdw_constants()
    out = []
    w = out.append
    w("/*\n * SPDX-License-Identifier: Apache-2.0\n *\n * Generated by tools/bls24/model.py --consts: do not edit.\n"
      " * Field elements are in Montgomery form, R = 2^512.\n */\n")
    w("#ifndef __BLS24_CONSTS24_H__\n#define __BLS24_CONSTS24_H__\n")
    w("/* x = -2^51 - 2^28 + 2^11 - 1, p = (x-1)^2 (x^8-x^4+1)/3 + x */")
    w("static const vec512 BLS24_P = " + c_vec(P) + ";")
    w("static const limb_t BLS24_p0 = (limb_t)0x%016x;  /* -1/P mod 2^64 */" % ((-inv(P, 2**64)) % 2**64))
    w("static const vec512 BLS24_RR = " + c_vec(RMONT * RMONT % P) + ";")
    one = limbs(RMONT % P)
    w("#define ONE_MONT_P24 " + ", \\\n    ".join("TO_LIMB_T(0x%016x)" % l for l in one))
    w("static const vec512 BLS24_ONE = { ONE_MONT_P24 };")
    w("static const vec512 BLS24_INV2 = " + c_fp(inv(2), "") + ";  /* 1/2 */")
    w("static const vec512 BLS24_RRRR = " + c_vec(pow(2, 512 * 3, P)) + ";  /* 2^1536 mod P */")
    w("static const vec512 BLS24_Px8 = " + c_vec(P << 3) + ";  /* left-aligned */")
    w("static const vec512fp4 BLS24_B_E2 = " + c_fp4(B2, "") + ";  /* 1/v */")
    w("static const vec512 BLS24_BETA = " + c_fp(beta, "") + ";  /* phi(x,y) = (beta x, y) acts as x^4-1 on G1 */")
    w("static const vec512x BLS24_V_FROB = " + c_fp2(V_FROB, "") + ";  /* (1+u)^((p-1)/2) */")
    w("static const vec512fp4 BLS24_PSI_X = " + c_fp4(PSI_X, "") + ";  /* v^((p-1)/3) */")
    w("static const vec512fp4 BLS24_PSI_Y = " + c_fp4(PSI_Y, "") + ";  /* v^((p-1)/2) */")
    for n in (1, 2, 4):
        w("static const vec512fp4 BLS24_FROB%d[6] = {  /* v^(k(p^%d-1)/6) */" % (n, n))
        w(",\n".join("  " + c_fp4(FROB[n][k], "  ") for k in range(6)))
        w("};")
    w("/* the generators, Jacobian with Z = 1: their first two coordinates are the affine points */")
    w("static const vec512 BLS24_G1_JAC[3] = { " + c_fp(G1[0], "  ") + ",\n  " + c_fp(G1[1], "  ") + ",\n  { ONE_MONT_P24 } };")
    w("static const vec512fp4 BLS24_G2_JAC[3] = { " + c_fp4(G2[0], "  ") + ",\n  " + c_fp4(G2[1], "  ") + ",\n  { { { ONE_MONT_P24 } } } };")
    w("static const vec512fp24 BLS24_FP24_ONE = { { { { { ONE_MONT_P24 } } } } };")
    w("/* Shallue-van de Woestijne, RFC 9380 section 6.6.1, Z = %s */" % ("%d" % z if z < 1000 else "-%d" % (P - z)))
    w("static const vec512 BLS24_SVDW_Z = " + c_fp(z, "") + ";")
    w("static const vec512 BLS24_SVDW_C1 = " + c_fp(c1, "") + ";")
    w("static const vec512 BLS24_SVDW_C2 = " + c_fp(c2, "") + ";")
    w("static const vec512 BLS24_SVDW_C3 = " + c_fp(c3, "") + ";")
    w("static const vec512 BLS24_SVDW_C4 = " + c_fp(c4, "") + ";")
    def c_bytes(name, n):
        b = n.to_bytes(64, "big")
        w("static const byte %s[64] = {  /* big-endian */" % name)
        w(",\n".join("    " + ", ".join("0x%02x" % c for c in b[i:i+16]) for i in range(0, 64, 16)))
        w("};")
    c_bytes("BLS24_SQRT_EXP", (P + 1) // 4)
    c_bytes("BLS24_P_MINUS_2", P - 2)
    w("#endif")
    open(path, "w").write("\n".join(out) + "\n")


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "--consts":
    write_consts(sys.argv[2] if len(sys.argv) > 2 else
                 os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../src/consts24.h"))
