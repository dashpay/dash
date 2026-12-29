#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# What "test24 dump" prints, from the model.
from hashlib import sha384, sha512
from model import *
def h(a): return "%0128x" % a
def dump24(f):
    out=[]
    for j in range(2):
        for i in range(3):
            c=f[j][i]
            out += [h(c[0][0]),h(c[0][1]),h(c[1][0]),h(c[1][1])]
    return " ".join(out)
m = miller_loop(G2, G1)
print("miller", dump24(m))
print("pairing", dump24(final_exp(m)))
msg = bytes((i * 7 + 1) & 255 for i in range(300))
print("sha384", sha384(b"".join(sha512(msg[:i]).digest() for i in range(300))).hexdigest())
print("sha512", sha512(b"".join(sha384(msg[:i]).digest() for i in range(300))).hexdigest())
