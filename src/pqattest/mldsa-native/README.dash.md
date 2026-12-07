# mldsa-native (vendored)

ML-DSA (FIPS 204) in portable C, from the Post-Quantum Cryptography Alliance.

- Upstream: https://github.com/pq-code-package/mldsa-native
- Version: tag `v2.1.0`, commit `c9999d77599a9f0f0281ad745ad59a83f177b22c`
- Licence: Apache-2.0 OR ISC OR MIT (see `LICENSE`)

What is here: the upstream `mldsa/` directory and `LICENSE`, unmodified, minus
the native backends (`mldsa/src/native`, `mldsa/src/fips202/native`,
`mldsa/mldsa_native_asm.S`). Dash builds the single compilation unit
`mldsa/mldsa_native.c` for ML-DSA-65 with the C backend; the build
configuration lives outside this directory in `src/pqattest/mldsa65_config.h`.

To update: replace `mldsa/` and `LICENSE` from the new upstream tag, delete the
three native paths again, and run `test_dash --run_test=pqattest_mldsa_tests`
(FIPS 204 ACVP known-answer vectors).

Do not edit files in this directory.
