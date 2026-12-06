# slhdsa-c (vendored)

A portable C90 implementation of SLH-DSA (FIPS 205), used by `src/pqsig/` for
the SLH-DSA-SHA2-128s parameter set.

- Upstream: https://github.com/pq-code-package/slhdsa-c
- Commit: dbfe42e6b0268ba31d568166550ee5bffa3be67d (2026-11-29)
- Licence: Apache-2.0 OR ISC OR MIT (see `LICENSE`)

The files here are unmodified copies. Only what the SHA-2 parameter sets need
is included: `slh_dsa.c`, `slh_sha2.c`, `sha2_256.c`, `sha2_512.c` and their
headers. The SHAKE parameter sets, the pre-hash variants, the tests, the proofs
and the build files are left out.

Upstream states that the library is work in progress and not yet recommended
for production use.

To update, copy the same files from a newer upstream commit, change the commit
above, and run the `pqsig_slhdsa_tests` unit tests, which check the NIST ACVP
known-answer vectors for SLH-DSA-SHA2-128s.
