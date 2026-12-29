# bls24

BLS signatures on the pairing-friendly curve BLS24-509, in the minimal-signature
layout: a signature is a point of G1 (64 bytes), a public key is a point of G2
(256 bytes), a secret key is a number modulo the group order (52 bytes).

The library adds to a curve arithmetic library what a signature scheme needs:
the encodings, the mapping of messages to the curve under a domain separation
tag, signing and verification, proofs of possession, sums of keys and of
signatures, and threshold operations (shares of a polynomial, their
verification, the recovery of a signature from shares). The field tower, both
groups, the pairing and the mapping are [RELIC](https://github.com/relic-toolkit/relic)'s,
held in `relic/` as a git subtree.

**Status.** Experimental. Nothing here has been audited. RELIC describes itself
as "at best alpha-quality software" whose implementations "may not be correct
or secure", and does not consider side channels unless it says so. The
operations on secrets in this library are described one by one below; none of
them is constant time from end to end.

**Place in Dash.** Dash Core vendors this library as a git subtree at `src/bls24`
(dashpay/dash#8389). It is an interim source: in the long term Dash Core is to
take BLS24-509 from [dashpay/base-sdk](https://github.com/dashpay/base-sdk),
which it cannot consume yet. This repository exists so that the code that uses
the curve can be merged and tested until then. The encodings, the signature
scheme and the vectors are specified in dashpay/dips#200 and dashpay/dips#201,
not here.

## The curve

The name "BLS24-509" is used for more than one curve. This one has the seed

```
x = -2^51 - 2^28 + 2^11 - 1
r = x^8 - x^4 + 1               the group order, 409 bits
p = (x - 1)^2 * r / 3 + x       the field modulus, 509 bits
E: y^2 = x^3 + 1 over F_p
```

(RELIC's `B24_P509`; Aranha, Fotiadis, Guillevic, IACR CiC 1(3), 2024). No
standard fixes generators for it. They are given by value in
`vectors/curve.json`, and each is what one rule gives: the cofactor of its
group times the point with the least positive integer abscissa that the
cofactor does not take to the point at infinity, and with the larger ordinate
of the two (the one whose encoding has the sign bit; an element of F_p4 is
larger than its negative when its highest non-zero coefficient is above
`(p - 1) / 2`). That is `[h](3, y)` on `E` and `[h2](2, y)` on the twist. A
public key is the generator of G2 times the secret key, so an implementation
with other generators has other keys.

RELIC 0.8.0 has the same generator of G1 and another of G2, `[h2](2 + v, y)`.
The library puts the specified one into each RELIC context it makes, together
with everything RELIC derived from its own (the table of the fixed-base
multiplication, the lines and the value of the pairing with the generator), and
refuses to run unless RELIC then returns the specified generators and those
derived values agree with them.

Messages are mapped to G1 by the `hash_to_curve` construction of RFC 9380 with
`expand_message_xmd` over SHA-384 and the Shallue-van de Woestijne map. RFC 9380
defines no suite for this curve.

The signature scheme is the proof-of-possession scheme of the IETF BLS
signature draft (draft-irtf-cfrg-bls-signature-07, section 3.3) in its
minimal-signature-size variant, and the tags are the ones its section 4.1
gives that scheme: `BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_`, the
ciphersuite ID, for signatures, and `BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_`
for proofs of possession. A key whose signatures are summed is used only once
its proof of possession has been verified, so a sum of signatures of one
message is verified under the plain sum of the keys (the draft's
FastAggregateVerify, section 3.3.4). The proof
of possession of a key is the draft's PopProve (section 3.3.2): the signature of
the 256-byte encoded public key under the second tag, checked by PopVerify
(section 3.3.3). It names nothing but the key, so whoever sees a key and its
proof can present both elsewhere: a protocol that cares binds the key to its
owner by other means. Nothing else is hashed under the second tag.

## Layout

| Path | What |
|---|---|
| `include/bls24/bls24.h` | The C++ interface (C++20) |
| `include/bls24/bls24_c.h` | The flat C interface, for bindings |
| `include/bls24/fr.h` | Fixed-width arithmetic modulo the group order, for secrets |
| `src/` | The implementation |
| `config/relic_conf.h` | The configuration of RELIC, the same for every host |
| `relic/` | RELIC, a git subtree (see `VERSIONS` and `relic/DASH-VENDORING.md`) |
| `reference/reference.py` | An independent implementation in plain Python integers, which writes the vectors |
| `vectors/` | The test vectors, one JSON file a subject, and the program that reproduces them |
| `kat/` | The known-answer program and its transcript hash |
| `test/` | Unit tests of the C++ interface and of the C interface |
| `fuzz/` | Fuzz targets and the generator of their seed corpus |
| `cmake/` | The list of sources (`sources.cmake`), toolchain files for cross builds |
| `contrib/` | Checks: `VERSIONS` against the tree, a 32-bit syntax check, sanitizer suppressions |

## Interfaces

**C++** (`bls24/bls24.h`, namespace `bls24`): the types `G1` and `G2` and free
functions on them. A 32-byte message hash or member id is passed as
`bls24::Bytes32`, a view that is made from any object of 32 bytes with `data()`.

**C** (`bls24/bls24_c.h`): every value crosses as bytes in its wire form in an
array of a fixed size, every function returns a `bls24_status`, nothing is
allocated across the boundary and nothing the caller passes is kept. Every
point that comes in is decoded in full: flags, coordinates below the modulus,
on the curve, in the group of prime order. The functions that read a secret are
the ones named `bls24_secret_*`.

Neither interface has a source of randomness. A secret key is made from a seed
of at least 32 bytes that the caller draws, by `KeyGen` of the IETF BLS
signature draft (draft-irtf-cfrg-bls-signature-07, section 2.3) with SHA-512 as
its hash `H` and this curve's `r`: HKDF-SHA-512, the salt
`H("BLS-SIG-KEYGEN-SALT-")` that the draft names (hashed again for each further
round), 77 bytes of output, an empty `key_info`, the output reduced modulo `r`
(`bls24::KeyGen`, `bls24_secret_key_from_seed`). The draft asks of that hash at least
`ceil(log2(r))` bits, which are 409 here, so it is SHA-512 and not the SHA-384
of the message mapping. Where no seed is kept, as for the coefficients of
a secret polynomial, the caller may draw the key itself: 52 random bytes with
the seven highest bits cleared, drawn again until the number is in `[1, r - 1]`.

**What runs in constant time, and what does not.**

| Operation | |
|---|---|
| Sums of secret keys, the polynomial a secret share is a value of (`fr.h`) | Constant time: the same instructions on the same number of words whatever the values; intermediates are wiped |
| A secret key from a seed | HMAC over RELIC's SHA-512. The library wipes its own buffers (the seed's copy, the key pads, the inner hashes, PRK and OKM) however the call ends; RELIC's hash code leaves its working state, which comes from the seed, on the stack. The reduction modulo `r` as the line above |
| A point times a secret: public key, signature, proof of possession | A fixed sequence of point operations (RELIC's regular recoding) on field arithmetic that is not constant time; RELIC's temporaries are not wiped |
| Everything else: decoding, verification, sums with public factors, recovery, the check of revealed shares | Variable time, on public values only |

**Batch verification** is the caller's: with random weights it has no vector. Its
property is that a batch is accepted exactly when each of its members is, up to
the chance of guessing a weight.

**Symbols.** Every external symbol the library defines is `bls24_` or in the
namespace `bls24`: RELIC is built with the label `bls24_relic`
(`RLC_LABEL` in `config/relic_conf.h`), so that it can share a process with
another copy of RELIC or of the hash code it carries. `contrib/check-symbols.sh`
checks a built library.

**Threads.** Every function may be called from any thread. RELIC keeps its
state in a context per thread of about 258 kB; the library allocates it at a
thread's first call and keeps it as the value of a POSIX thread key, whose
destructor wipes and frees it when the thread ends (the main thread's is left
to the end of the process: it holds curve parameters, no secret). No object with a destructor
is `thread_local`. The library needs POSIX threads, which a MinGW-w64 build has
through winpthreads.

## Building

A C99 compiler, a C++20 compiler and CMake 3.22 or later. Nothing else: RELIC is
built on its portable C backend, with no assembly and no GMP. Python 3 is needed
for the tests, which write the known answers with the reference script.

```bash
cmake -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
```

| Option | Default | |
|---|---|---|
| `BLS24_BUILD_TESTS` | on when built on its own | The known-answer program, the unit tests, the reproducer of the vectors |
| `BLS24_BUILD_RELIC_TESTS` | off | RELIC's own test programs against `config/relic_conf.h` |
| `BLS24_BUILD_FUZZ` | off | The fuzz targets; with `BLS24_FUZZ_ENGINE=ON` they link libFuzzer |
| `BLS24_WERROR` | off | Warnings in the library's own sources are errors |

A cross build takes a toolchain file of `cmake/toolchains/` and runs its tests
under an emulator: `cmake -B build --toolchain cmake/toolchains/powerpc64-linux-gnu.cmake`.
`kat/build.sh` builds the known-answer program alone with any cross compiler,
without CMake.

A project that holds the library as a subtree and builds it with its own flags
includes `cmake/sources.cmake`, which is the one list of what is compiled.

The library must not be compiled with `NDEBUG`: it uses `assert()` for the
conditions it cannot go on without.

## Tests

| Test | What it shows |
|---|---|
| `kat` | The reference script's known answers hold on this host |
| `kat_transcript` | A fixed run of every operation prints the same bytes as on every other host (`kat/transcript.sha256`) |
| `vectors` | The library writes every file of `vectors/` byte for byte from the inputs alone |
| `unit` | The C++ interface: encodings, rejections, signatures, aggregates, threshold shapes, the arithmetic on secrets in words of 32 and of 64 bits |
| `c_api` | The C interface, compiled as C |
| `relic_*` | RELIC's own tests for the field tower, the groups and the pairing |
| `fuzz_corpus_*` | Every fuzz target over a seed corpus written from the vectors |
| `reference_vectors` (`ctest -L reference`) | The reference script still writes the files of `vectors/` (minutes of plain-integer pairings) |

## Vectors

`vectors/` is one set for every implementation of this curve's signatures, in
any language. `MANIFEST.json` has the SHA-256 of every file; an implementation
vendors the directory and checks the hashes.

**The suite is frozen** (format 4, 270 cases). The SHA-256 of `MANIFEST.json` is

```
16d4dca79d9c98ff011e55869c2fd16c827a86c931e7bb2e59800b5336afb3f4
```

No byte of any file under `vectors/` changes except by a dated amendment listed
here, which records the manifest it replaces. A new case or a new file is a new
format of the suite with a new manifest and a new MAJOR version.
`contrib/check-versions.sh` fails on any other manifest until the frozen hash in
it is changed on purpose.

| Date | Manifest | What changed |
|---|---|---|
| 2026-12-06 | `50e649de0074570beb10adaf43130c5689c65aab1d835359999851aab4fefebd` | Frozen. Reproduced from the inputs by the reference script, by this library, and by an implementation in Rust that shares no code with either |
| 2026-12-06 | `4c06839c1b42e7cd38cc648b123ecf4946ac84214c97737a27ac07a23e03cdc6` | Amendment: the InstantSend lock of `bls24_vectors.json` is version 3 (the epoch, four bytes little-endian, after the cycle hash, then the signature), given in epochs 0, 1 and `0x80000005`; in every epoch but 0 its request ids end in the epoch. The seven files of the suite are unchanged |
| 2026-12-06 | `e7d54e5120961304b49433c96fee2a8aaf98f4a96ea23943686ced80f804dd01` | Amendment: lock epochs are removed. The InstantSend lock of `bls24_vectors.json` is version 3 with the fields of version 1 (inputs, transaction id, cycle hash) and a 64-byte signature, one lock under `instantsend_locks`, with the request ids of version 1. The seven files of the suite are unchanged |
| 2026-12-10 | `2e4ab8d11c0a3b224bb111b76f11bc1b05bb66520964626e818102ba8d915b3f` | Format 2: the generator of G2 is `[h2](2, y)`, the point the rule of the least abscissa gives, where format 1 had RELIC 0.8.0's `[h2](2 + v, y)`. For a given secret key the public key changes, and with it every sum of keys and verification vector, the identifier of the key, the `m_pop` of a registration, which names that identifier, and so the proof of possession over it. A secret key, the point of a message, and the signature or proof of a given secret over given bytes do not change (`hash_to_curve.json` is the same file). `curve.json` names the abscissa of each generator. Format 1 ended at `e7d54e51…` |
| 2026-12-10 | `1fd8edc9b8adf89273d1d384f3afc1c8d349157bb8b59b89dce529f0cd77c8e8` | Format 2: KeyGen is over SHA-512 (the salt and both steps of HKDF), which gives the `ceil(log2(r))` = 409 bits the IETF BLS signature draft asks of that hash; format 1 had SHA-384. The `keygen` group of `keys.json` changes: every secret key of a seed, its public key, and the salt, PRK and OKM under `reference_only`. Nothing else does |
| 2026-12-10 | `5274d1ef4b1b8fd74890e957624da2c1819323dd2cb27d6406d4a7b553aa02c7` | Format 2, completed and frozen. The descriptions of the two generators in `curve.json` say which ordinate is the larger one; no value changes, and the other six files are those of the row above |
| 2026-12-16 | `c95261dd753a03b5016cc09d2271628536fbd06cef51aae0e2483a019d035e2e` | Format 3: signatures are hashed under `BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_`, the tag of the proof-of-possession scheme, where format 2 had the basic scheme's `BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_NUL_`. Every signature, sum of signatures, signature share and recovered signature changes, and with them the points of the signature tag in `hash_to_curve.json`, the signature that `encoding.json` takes as its point of G1, the weighted sums of points of G1 in `aggregation.json`, whose points are signatures, the signature that `signatures.json` offers as a proof of possession to be refused, and `bls24_vectors.json`. Keys, sums of keys, proofs of possession and the points of the proof tag do not change (`curve.json` and `keys.json` are the same files). Format 2 ended at `5274d1ef…` |
| 2026-12-29 | `16d4dca79d9c98ff011e55869c2fd16c827a86c931e7bb2e59800b5336afb3f4` | Format 4: a proof of possession signs the 256-byte encoding of the public key, as PopProve of the IETF BLS signature draft does, where format 3 signed a 32-byte `m_pop` that the caller made of the key, the chain and what the key was registered for. The groups `prove_possession` and `verify_possession` of `signatures.json` have no `m_pop` and other cases, and its group `proof_is_no_signature` is gone; `bls24_vectors.json` changes in the same way. No key and no signature changes, and the other six files of the suite are the same. Format 3 ended at `c95261dd…` |

- **Who writes them.** `reference/reference.py --vectors vectors`, a program in
  plain integers that shares no code with RELIC or with `src/`.
- **Who has to agree.** `vectors/reproduce.cpp` (`bls24-vectors`) reads every
  file, keeps the inputs, computes every result with the library through the C
  interface, and writes the file again. A case counts only when the two
  programs write the same bytes; CI fails on any difference.
- **Format.** A file is `{"file", "description", "groups"}`; a group is
  `{"name", "operation", "description", "cases"}`, where `operation` names a
  function of the C interface without its prefix; a case is
  `{"id", "description", "input", "output"}` or, for what must be refused,
  `{"id", "description", "input", "valid": false, "reason"}` with a reason from
  the list in `MANIFEST.json`, which is the list of `bls24_status` names. Bytes
  are lowercase hex exactly as on the wire; a number that is no wire object is
  big-endian hex of a fixed width. Every case gives its inputs in full.
  `reference_only` holds values of the reference that an implementation has no
  call for, such as the steps inside the message mapping.

| File | Subject |
|---|---|
| `curve.json` | Seed, moduli, cofactors, twist, both generators by coordinates and by encoding |
| `encoding.json` | Points that decode and every kind that must be refused, the table of the three flag bits, the sign of an ordinate in F_p4, secret keys |
| `hash_to_curve.json` | Both tags, with `expand_message_xmd`'s bytes, the field elements and the point |
| `keys.json` | A secret key from a seed (KeyGen), secret key to public key, sums of secret keys |
| `signatures.json` | Signing, verification, proofs of possession, and what is refused |
| `aggregation.json` | Sums of keys and of signatures, repeated and cancelling keys, the weighted aggregate to refuse, distinct messages, weighted sums |
| `threshold.json` | A polynomial to shares, the verification vector to public key shares, share verification, recovery from every threshold subset, refusals, the check of revealed shares in one equation |
| `bls24_vectors.json` | An earlier single-file set, kept for Dash Core's unit tests: the same subjects in less detail, and Dash Core's signed messages as bytes. Written by `reference.py --json` |

## Versions

`VERSIONS` records the library version, the commit `relic/` was taken from, the
upstream release under it, each local patch, the hash of the vector manifest
and the hash of the transcript. `contrib/check-versions.sh` compares it with the
tree.

A release is a signed tag `vMAJOR.MINOR.PATCH` on a commit for which CI is green
on every host, the transcript has the recorded hash on each, and the library
reproduces the vectors. MAJOR changes when a byte of an existing vector changes.

`relic/` is updated with

```bash
git subtree pull --prefix=relic <the RELIC fork> dash-subtree --squash
```

and nothing else: no file under `relic/` is edited here. A change to RELIC is a
commit on the fork's branch.

## Licence

MIT (`COPYING`), except `relic/`, which is RELIC under Apache-2.0 with
third-party code of its own. `LICENSES.md` has the list.
