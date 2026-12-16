# Licences

| Path | Licence |
|---|---|
| Everything outside `relic/` | MIT (`COPYING`). `include/bls24/cleanse.h` and `src/cleanse.cpp` are from Bitcoin Core, MIT, and carry its copyright lines. |
| `relic/` | RELIC, dual-licensed Apache-2.0 or LGPL-2.1-or-later (`relic/LICENSE`, `relic/LICENSE.Apache-2.0`, `relic/LICENSE.LGPL-2.1`, `relic/COPYRIGHT`). This library uses it under Apache-2.0. |
| `relic/src/md/sha.h`, `sha_private.h`, `sha224-256.c`, `sha384-512.c` | The SHA-2 sample code of RFC 4634 (2006), Section 8, as RELIC ships it. RELIC's changes include: the SHA-1, unified-interface and HMAC functions removed, `sha-private.h` renamed `sha_private.h`, temporaries local to the functions, and the 32-bit-only path chosen when RELIC's word is 32 bits or smaller. The RELIC fork adds the include of `relic_label.h` to `sha.h`. The files carry no licence text of their own; each names RFC 4634 in its first lines. RFC 4634 §1.1 permits all uses, commercial and non-commercial, and grants a royalty-free licence to use, copy, modify and distribute that code, provided RFC 4634 is identified in all material mentioning or referencing it and redistributed derivative works contain no misleading author or version information. The code is provided as is, without warranty (§1.1). |
| `relic/src/md/blake2.h`, `blake2-impl.h`, `blake2s-ref.c` | The BLAKE2 reference implementation: CC0 1.0, the OpenSSL licence or Apache-2.0, at the user's choice (`relic/src/md/blake2.h`, `relic/src/md/blake2_COPYING`). |
| `relic/src/arch/lzcnt.inc`, `tzcnt.inc` | Bit-count helpers by David Reid, dedicated to the public domain under the Unlicense, whose text each file carries; `tzcnt.inc` also names MIT-0 as an alternative. Only RELIC's x86, x64, ARM and AArch64 backends include them; the portable backend this library builds does not. |

A binary that links this library contains code under each of these and has to
carry their notices.
