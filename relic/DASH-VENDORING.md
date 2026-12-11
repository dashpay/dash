# RELIC, the `dash-subtree` branch

This branch is a subset of [RELIC](https://github.com/relic-toolkit/relic), an
elliptic-curve and pairing library, with three local changes. It exists to be
pulled as a git subtree: `git subtree` cannot leave paths out, so the trim and
the changes are commits here, on top of upstream's history.

| | |
|---|---|
| Upstream | https://github.com/relic-toolkit/relic |
| Base | release tag `0.8.0`, commit `97db921bf8cbf9221742c7655c5099b1741cb286` (2026-11-15) |
| Licence | Apache-2.0 OR LGPL-2.1-or-later (`LICENSE`, `LICENSE.Apache-2.0`, `LICENSE.LGPL-2.1`). The consumers of this branch use it under Apache-2.0. |

## What it is used for

BLS signatures on the pairing-friendly curve BLS24-509 (RELIC's `B24_P509`): the
field tower, both curve groups, the optimal ate pairing, subgroup checks and the
mapping of messages to the curve.

## The commits on top of the base

1. **Trim to the BLS24-509 subset on the portable backend.** Removes files and
   changes none. Kept, identical to the base:
   - `COPYRIGHT`, `LICENSE*`, `README.md`
   - `include/` (all headers)
   - `src/relic_conf.c`, `src/relic_core.c`, `src/relic_err.c`, `src/relic_util.c`,
     `src/relic_test.c`
   - `src/arch`, `src/bn`, `src/dv`, `src/fp`, `src/fpx`, `src/ep`, `src/epx`,
     `src/pp`, `src/pc`, `src/md`, `src/rand`, `src/tmpl`, `src/low/easy`
   - `test/test_{core,bn,dv,fp,fpx,ep,epx,pp,pc,md}.c`

   Removed: the other arithmetic backends (`src/low/*` except `easy`), binary
   fields and curves, Edwards curves, the protocol collection (`src/cp`), block
   ciphers, multi-party code, benchmarks, demos, presets, tools, documentation,
   CI files and upstream's CMake files.
2. **core: no default context when `DASH_RELIC_NO_DEFAULT_CTX` is defined**
   (`src/relic_core.c`). With the define, the default context `first_ctx` is not
   defined and `core_init()` fails when the thread has no context set. Upstream
   keeps `first_ctx` in thread-local storage, 258 kB that every thread of the
   process is given whether it uses the library or not. The consumer allocates a
   thread's context when the thread first uses the curve and passes it with
   `core_set()`. Without the define nothing changes; RELIC's own test programs
   are built without it and use the default context.
3. This file.
4. **label: prefix the hash code of `src/md`** (`include/relic_label.h`,
   `src/md/sha.h`, `src/md/blake2.h`). At the base, `RLC_LABEL` prefixes every
   external symbol of the library except 25: `md_keccak_init`,
   `md_keccak_absorb` and `md_keccak_squeeze`, which `relic_label.h` does not
   list, and the 22 functions of the SHA-2 code of RFC 4634 and the BLAKE2s
   reference, whose headers do not include it. The three are added to the list,
   the 22 are added under a heading of their own, and the two headers include
   `relic_label.h`. Without `RLC_LABEL` nothing changes.
5. **alloc: no `<alloca.h>` where the compiler's builtin is used**
   (`include/relic_alloc.h`). With stack allocation, GCC and Clang allocate
   through `__builtin_alloca_with_align`, which needs no header, but the header
   still included `<alloca.h>`. FreeBSD, OpenBSD and NetBSD have no such header
   (they declare `alloca` in `<stdlib.h>`), so nothing that includes
   `relic_core.h` compiled there. The header is now included only for other
   compilers. MSVC, MinGW and dynamic allocation are unchanged.

`git diff 0.8.0 -- . ':!DASH-VENDORING.md'` shows the trim and the changes, and
`git diff 0.8.0 --diff-filter=M` the changes alone.

## How it is built

Upstream configures the library through CMake options that end up in a generated
`relic_conf.h`. This branch has no build files. The consumer lists the sources
and supplies `relic_conf.h`, written out once and the same for every host:
BLS24-509 only, the portable C backend (`ARITH=easy`, no assembly and no GMP),
stack allocation, one context per thread, error checking on.

## Updating

The branch is never rewritten, so that every commit a consumer has pinned stays
reachable.

```bash
git merge <new upstream tag>
# repeat the removal for files upstream added outside the kept set, then
# check whether the local change is still needed and update the table above
git push <remote> dash-subtree
# in the consumer
git subtree pull --prefix=relic <remote> dash-subtree --squash
```

A new upstream base is its own step in the consumer: the known-answer
transcript must be the same bytes on every host before and after, and a new
configuration option of upstream's goes into the consumer's `relic_conf.h`.
