#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Writes mulx_mont_512.h: Montgomery multiplication modulo the 509-bit prime of
BLS24-509 with MULX/ADCX/ADOX, as GCC/Clang extended inline assembly, so that
it is the same code on ELF and on Win64 (MinGW) whatever the calling
convention.

The modulus has three spare bits, so nine words hold every intermediate of
CIOS (coarsely integrated operand scanning) and the result is below 2p
before the one conditional subtraction.

Also writes mulx_512 (8x8 -> 16 words) and redcx_mont_512 (16 -> 8 words),
for the lazy reduction of the extension fields.

  python3 gen_mulx.py [FILE]   writes ../../src/mulx_mont_512.h, or FILE
"""

import os
import sys

T = ["%r8", "%r9", "%r10", "%r11", "%r12", "%r13", "%r14", "%r15", "%rax"]
LO, HI = "%rcx", "%rdi"
A, B = "%rsi", "%rbx"


def mont_mul():
    """plain AT&T; %[p], %[n0], %[ret] are operands of the asm statement"""
    t = list(T)
    out = []
    o = out.append
    for i in range(8):
        o("mov %d(%s), %%rdx" % (8 * i, B))
        o("xor %ecx, %ecx")
        if i == 0:
            # acc = a * b[0]
            o("mulx 0(%s), %s, %s" % (A, t[0], t[1]))
            for j in range(1, 8):
                o("mulx %d(%s), %s, %s" % (8 * j, A, LO, t[j + 1]))
                o("adcx %s, %s" % (LO, t[j]))
            o("mov $0, %s" % LO)
            o("adcx %s, %s" % (LO, t[8]))
        else:
            for j in range(8):
                o("mulx %d(%s), %s, %s" % (8 * j, A, LO, HI))
                o("adox %s, %s" % (LO, t[j]))
                o("adcx %s, %s" % (HI, t[j + 1]))
            o("mov $0, %s" % HI)
            o("adox %s, %s" % (HI, t[8]))
        # reduction: acc += m p, m = acc[0] n0
        o("mov %s, %%rdx" % t[0])
        o("imul %[n0], %rdx")
        o("xor %ecx, %ecx")
        for j in range(8):
            o("mulx %d+%%[p], %s, %s" % (8 * j, LO, HI))
            o("adox %s, %s" % (LO, t[j]))
            o("adcx %s, %s" % (HI, t[j + 1]))
        o("mov $0, %s" % HI)
        o("adox %s, %s" % (HI, t[8]))
        # t[0] is zero now: it becomes the top word of the next round
        t = t[1:] + t[:1]
    # result in t[0..7] < 2p; subtract p unless that borrows
    o("mov %[ret], %rsi")
    for j in range(8):
        o("mov %s, %d(%%rsi)" % (t[j], 8 * j))
    o("sub 0+%%[p], %s" % t[0])
    for j in range(1, 8):
        o("sbb %d+%%[p], %s" % (8 * j, t[j]))
    for j in range(8):
        o("cmovc %d(%%rsi), %s" % (8 * j, t[j]))
    for j in range(8):
        o("mov %s, %d(%%rsi)" % (t[j], 8 * j))
    return out


def esc(ins):
    """% to %% for registers, operands %[x] untouched"""
    import re
    return re.sub(r"%(?!\[)", "%%", ins)


def emit(name, body):
    lines = []
    w = lines.append
    w("static void %s(vec512 ret, const vec512 a, const vec512 b," % name)
    w("                         const vec512 p, limb_t n0)")
    w("{")
    w("    const limb_t *a_ = a, *b_ = b;")
    w("    limb_t *ret_ = ret;")
    w("    (void)p; (void)n0;")
    w("    __asm__ __volatile__(")
    for ins in body:
        w('        "%s\\n\\t"' % esc(ins))
    w('        : "+S"(a_), "+b"(b_)')
    w('        : [ret] "m"(ret_), [p] "m"(*(const limb_t (*)[8])BLS24_P),')
    w('          [n0] "m"(BLS24_p0)')
    w('        : "rax", "rcx", "rdx", "rdi", "r8", "r9", "r10", "r11", "r12",')
    w('          "r13", "r14", "r15", "cc", "memory");')
    w("}")
    return "\n".join(lines)


def mul_512():
    """ret[0..15] = a * b, no reduction"""
    t = list(T)
    out = []
    o = out.append
    for i in range(8):
        o("mov %d(%s), %%rdx" % (8 * i, B))
        o("xor %ecx, %ecx")
        if i == 0:
            o("mulx 0(%s), %s, %s" % (A, t[0], t[1]))
            for j in range(1, 8):
                o("mulx %d(%s), %s, %s" % (8 * j, A, LO, t[j + 1]))
                o("adcx %s, %s" % (LO, t[j]))
            o("mov $0, %s" % LO)
            o("adcx %s, %s" % (LO, t[8]))
        else:
            o("mov $0, %s" % t[8])
            for j in range(8):
                o("mulx %d(%s), %s, %s" % (8 * j, A, LO, HI))
                o("adox %s, %s" % (LO, t[j]))
                o("adcx %s, %s" % (HI, t[j + 1]))
            o("mov $0, %s" % HI)
            o("adox %s, %s" % (HI, t[8]))
        o("mov %[ret], %rcx")
        o("mov %s, %d(%%rcx)" % (t[0], 8 * i))
        t = t[1:] + t[:1]
    o("mov %[ret], %rcx")
    for j in range(8):
        o("mov %s, %d(%%rcx)" % (t[j], 64 + 8 * j))
    return out


def redc_512():
    """ret = a / 2^512 mod p for a < p 2^512, a of 16 words at %rsi"""
    t = list(T)
    out = []
    o = out.append
    for j in range(8):
        o("mov %d(%s), %s" % (8 * j, A, t[j]))
    for i in range(8):
        o("mov $0, %s" % t[8])
        o("mov %s, %%rdx" % t[0])
        o("imul %[n0], %rdx")
        o("xor %ecx, %ecx")
        for j in range(8):
            o("mulx %d+%%[p], %s, %s" % (8 * j, LO, HI))
            o("adox %s, %s" % (LO, t[j]))
            o("adcx %s, %s" % (HI, t[j + 1]))
        o("mov $0, %s" % HI)
        o("adox %s, %s" % (HI, t[8]))
        t = t[1:] + t[:1]
    # (a_lo + m p) / 2^512 < p + 1; plus a_hi < p: below 2p + 1
    o("add 64(%s), %s" % (A, t[0]))
    for j in range(1, 8):
        o("adc %d(%s), %s" % (64 + 8 * j, A, t[j]))
    o("mov %[ret], %rsi")
    for j in range(8):
        o("mov %s, %d(%%rsi)" % (t[j], 8 * j))
    o("sub 0+%%[p], %s" % t[0])
    for j in range(1, 8):
        o("sbb %d+%%[p], %s" % (8 * j, t[j]))
    for j in range(8):
        o("cmovc %d(%%rsi), %s" % (8 * j, t[j]))
    for j in range(8):
        o("mov %s, %d(%%rsi)" % (t[j], 8 * j))
    return out


def add_mod_x2():
    """(a + b) mod p 2^512, 16 words each; the sum of two values below p 2^512 does not carry out"""
    t = T[:8]
    out = []
    o = out.append
    for j in range(8):
        o("mov %d(%%rsi), %s" % (8 * j, t[j]))
    o("add 0(%%rbx), %s" % t[0])
    for j in range(1, 8):
        o("adc %d(%%rbx), %s" % (8 * j, t[j]))
    for j in range(8):
        o("mov %s, %d(%%rdi)" % (t[j], 8 * j))
    for j in range(8):
        o("mov %d(%%rsi), %s" % (64 + 8 * j, t[j]))
    for j in range(8):
        o("adc %d(%%rbx), %s" % (64 + 8 * j, t[j]))
    for j in range(8):
        o("mov %s, %d(%%rdi)" % (t[j], 64 + 8 * j))
    o("sub 0+%%[p], %s" % t[0])
    for j in range(1, 8):
        o("sbb %d+%%[p], %s" % (8 * j, t[j]))
    for j in range(8):
        o("cmovc %d(%%rdi), %s" % (64 + 8 * j, t[j]))
    for j in range(8):
        o("mov %s, %d(%%rdi)" % (t[j], 64 + 8 * j))
    return out


def sub_mod_x2():
    t = T[:8]
    out = []
    o = out.append
    for j in range(8):
        o("mov %d(%%rsi), %s" % (8 * j, t[j]))
    o("sub 0(%%rbx), %s" % t[0])
    for j in range(1, 8):
        o("sbb %d(%%rbx), %s" % (8 * j, t[j]))
    for j in range(8):
        o("mov %s, %d(%%rdi)" % (t[j], 8 * j))
    for j in range(8):
        o("mov %d(%%rsi), %s" % (64 + 8 * j, t[j]))
    for j in range(8):
        o("sbb %d(%%rbx), %s" % (64 + 8 * j, t[j]))
    o("sbb %rax, %rax")
    for j in range(8):
        o("mov %s, %d(%%rdi)" % (t[j], 64 + 8 * j))
    for j in range(8):
        o("mov %d+%%[p], %s" % (8 * j, t[j]))
        o("and %%rax, %s" % t[j])
    o("add 64(%%rdi), %s" % t[0])
    for j in range(1, 8):
        o("adc %d(%%rdi), %s" % (64 + 8 * j, t[j]))
    for j in range(8):
        o("mov %s, %d(%%rdi)" % (t[j], 64 + 8 * j))
    return out


def add_plain(n):
    """ret = a + b over n words, no reduction (the caller knows it does not carry out)"""
    t = T[:8]
    out = []
    o = out.append
    for base in range(0, n, 8):
        for j in range(8):
            o("mov %d(%%rsi), %s" % (8 * (base + j), t[j]))
        for j in range(8):
            o("%s %d(%%rbx), %s" % ("add" if base == 0 and j == 0 else "adc", 8 * (base + j), t[j]))
        for j in range(8):
            o("mov %s, %d(%%rdi)" % (t[j], 8 * (base + j)))
    return out


def sub_plain(n):
    t = T[:8]
    out = []
    o = out.append
    for base in range(0, n, 8):
        for j in range(8):
            o("mov %d(%%rsi), %s" % (8 * (base + j), t[j]))
        for j in range(8):
            o("%s %d(%%rbx), %s" % ("sub" if base == 0 and j == 0 else "sbb", 8 * (base + j), t[j]))
        for j in range(8):
            o("mov %s, %d(%%rdi)" % (t[j], 8 * (base + j)))
    return out


def add_mod():
    t = T[:8]
    out = []
    o = out.append
    for j in range(8):
        o("mov %d(%%rsi), %s" % (8 * j, t[j]))
    o("add 0(%%rbx), %s" % t[0])
    for j in range(1, 8):
        o("adc %d(%%rbx), %s" % (8 * j, t[j]))
    for j in range(8):
        o("mov %s, %d(%%rdi)" % (t[j], 8 * j))
    o("sub 0+%%[p], %s" % t[0])
    for j in range(1, 8):
        o("sbb %d+%%[p], %s" % (8 * j, t[j]))
    for j in range(8):
        o("cmovc %d(%%rdi), %s" % (8 * j, t[j]))
    for j in range(8):
        o("mov %s, %d(%%rdi)" % (t[j], 8 * j))
    return out


def sub_mod():
    t = T[:8]
    out = []
    o = out.append
    for j in range(8):
        o("mov %d(%%rsi), %s" % (8 * j, t[j]))
    o("sub 0(%%rbx), %s" % t[0])
    for j in range(1, 8):
        o("sbb %d(%%rbx), %s" % (8 * j, t[j]))
    o("sbb %rax, %rax")           # 0 or -1
    # p or 0 into ret first: "and" would break the carry chain
    for j in range(8):
        o("mov %d+%%[p], %%rcx" % (8 * j))
        o("and %rax, %rcx")
        o("mov %%rcx, %d(%%rdi)" % (8 * j))
    o("add 0(%%rdi), %s" % t[0])
    for j in range(1, 8):
        o("adc %d(%%rdi), %s" % (8 * j, t[j]))
    for j in range(8):
        o("mov %s, %d(%%rdi)" % (t[j], 8 * j))
    return out


def emit3(name, body):
    lines = []
    w = lines.append
    w("static void %s(vec512 ret, const vec512 a, const vec512 b)" % name)
    w("{")
    w("    const limb_t *a_ = a, *b_ = b;")
    w("    limb_t *ret_ = ret;")
    w("    __asm__ __volatile__(")
    for ins in body:
        w('        "%s\\n\\t"' % esc(ins))
    w('        : "+S"(a_), "+b"(b_), "+D"(ret_)')
    w('        : [p] "m"(*(const limb_t (*)[8])BLS24_P)')
    w('        : "rax", "rcx", "r8", "r9", "r10", "r11", "r12",')
    w('          "r13", "r14", "r15", "cc", "memory");')
    w("}")
    return "\n".join(lines)


def emit_mul512(name, body):
    lines = []
    w = lines.append
    w("static void %s(vec1024 ret, const vec512 a, const vec512 b)" % name)
    w("{")
    w("    const limb_t *a_ = a, *b_ = b;")
    w("    limb_t *ret_ = ret;")
    w("    __asm__ __volatile__(")
    for ins in body:
        w('        "%s\\n\\t"' % esc(ins))
    w('        : "+S"(a_), "+b"(b_)')
    w('        : [ret] "m"(ret_)')
    w('        : "rax", "rcx", "rdx", "rdi", "r8", "r9", "r10", "r11", "r12",')
    w('          "r13", "r14", "r15", "cc", "memory");')
    w("}")
    return "\n".join(lines)


def emit_redc512(name, body):
    lines = []
    w = lines.append
    w("static void %s(vec512 ret, const vec1024 a)" % name)
    w("{")
    w("    const limb_t *a_ = a;")
    w("    limb_t *ret_ = ret;")
    w("    __asm__ __volatile__(")
    for ins in body:
        w('        "%s\\n\\t"' % esc(ins))
    w('        : "+S"(a_)')
    w('        : [ret] "m"(ret_), [p] "m"(*(const limb_t (*)[8])BLS24_P),')
    w('          [n0] "m"(BLS24_p0)')
    w('        : "rax", "rcx", "rdx", "rdi", "r8", "r9", "r10", "r11", "r12",')
    w('          "r13", "r14", "r15", "cc", "memory");')
    w("}")
    return "\n".join(lines)


def main():
    body = mont_mul()
    hdr = ["/*", " * SPDX-License-Identifier: Apache-2.0", " *",
           " * Generated by tools/bls24/gen_mulx.py: do not edit.", " */",
           "#ifndef __BLS24_MULX_MONT_512_H__", "#define __BLS24_MULX_MONT_512_H__", ""]
    hdr.append(emit("mulx_mont_512", body))
    hdr.append("")
    hdr.append("static inline void sqrx_mont_512(vec512 ret, const vec512 a,")
    hdr.append("                                 const vec512 p, limb_t n0)")
    hdr.append("{   mulx_mont_512(ret, a, a, p, n0);   }")
    hdr.append("")
    hdr.append(emit_mul512("mulx_512", mul_512()))
    hdr.append("")
    hdr.append(emit_redc512("redcx_mont_512", redc_512()))
    hdr.append("")
    hdr.append(emit3("addx_512", add_plain(8)))
    hdr.append("")
    hdr.append(emit3("addx_1024", add_plain(16)).replace("(vec512 ret, const vec512 a, const vec512 b)", "(vec1024 ret, const vec1024 a, const vec1024 b)"))
    hdr.append("")
    hdr.append(emit3("subx_1024", sub_plain(16)).replace("(vec512 ret, const vec512 a, const vec512 b)", "(vec1024 ret, const vec1024 a, const vec1024 b)"))
    hdr.append("")
    hdr.append(emit3("addx_mod_512", add_mod()))
    hdr.append("")
    hdr.append(emit3("addx_mod_512x512", add_mod_x2()).replace("(vec512 ret, const vec512 a, const vec512 b)", "(vec1024 ret, const vec1024 a, const vec1024 b)"))
    hdr.append("")
    hdr.append(emit3("subx_mod_512x512", sub_mod_x2()).replace("(vec512 ret, const vec512 a, const vec512 b)", "(vec1024 ret, const vec1024 a, const vec1024 b)"))
    hdr.append("")
    hdr.append(emit3("subx_mod_512", sub_mod()))
    hdr.append("")
    hdr.append("#endif")
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "../../src/mulx_mont_512.h")
    open(path, "w").write("\n".join(hdr) + "\n")


main()
