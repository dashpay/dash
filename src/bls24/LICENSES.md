# Licences

| Path | Licence |
|---|---|
| Everything outside `relic/` | MIT (`COPYING`). `include/bls24/cleanse.h` and `src/cleanse.cpp` are from Bitcoin Core, MIT, and carry its copyright lines. |
| `relic/` | RELIC, dual-licensed Apache-2.0 or LGPL-2.1-or-later (`relic/LICENSE`, `relic/LICENSE.Apache-2.0`, `relic/LICENSE.LGPL-2.1`, `relic/COPYRIGHT`). This library uses it under Apache-2.0. |
| `relic/src/md/sha.h`, `sha_private.h`, `sha224-256.c`, `sha384-512.c` | The SHA-2 reference code published with RFC 4634, as the files state. The files carry no licence text of their own; the RFC's code is distributed under the terms of the IETF Trust given in the RFC. |
| `relic/src/md/blake2.h`, `blake2-impl.h`, `blake2s-ref.c` | The BLAKE2 reference implementation: CC0 1.0, the OpenSSL licence or Apache-2.0, at the user's choice (`relic/src/md/blake2.h`, `relic/src/md/blake2_COPYING`). |

A binary that links this library contains code under each of these and has to
carry their notices.
