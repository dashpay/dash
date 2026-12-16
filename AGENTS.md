# Dash Core Agent Guide

This file is for automated coding agents working in Dash Core. Keep it
practical: prefer local source, tests, and project history over guesses.

## First Principles

- Understand the code path before editing. Read callers, callees, tests, and
  recent history for the touched files.
- Keep changes narrow. Do not mix cleanup, formatting, refactors, and behavior
  changes unless the task explicitly asks for it.
- Preserve Dash-specific behavior when backporting or refactoring Bitcoin Core
  code. Dash consensus, masternodes, LLMQs, ChainLocks, InstantSend, Platform
  credit-pool logic, governance, and sporks often extend the upstream path.
- Do not add symlinks. `contrib/devtools/github-merge.py` rejects symlinks in
  the tree during merge.
- Do not edit generated release artifacts, Guix/release files, vendored code, or
  translations unless the task is specifically about those files.
- Code should be readable on its own. Needing a significant comment usually
  means the code itself should be clearer. Avoid comments that restate the
  code; reserve them for things that genuinely need explaining (non-obvious
  invariants, workaround rationale, non-local side effects).

## Assertions and Checks

Full guidance lives in `doc/developer-notes.md` under "Assertions and Checks".
Short version, in order of preference:

- `Assume(cond)` is the default. Use it for "this is how things are supposed to
  be": a violation means someone has a bug worth investigating, but execution
  stays well-defined. A negative rate-limit counter is the archetype - somebody
  decremented twice, we may be more DoS-exposed than intended, but nothing is
  corrupt. It aborts in `Debug` and `BUILD_FOR_FUZZING=ON` builds (CI's
  `linux64_multiprocess` and fuzz jobs) while a failure is silent in release,
  so it must never take down a production node. The expression is always
  evaluated.
- `assert(cond)` / `Assert(cond)` is the "we must crash now" case. Use it only
  when continuing would be undefined behavior, memory corruption, or corrupt
  persisted/consensus state - aborting has to be the safer outcome. It should
  be rare and obviously justified, but do use it where it is genuinely needed
  to document and enforce a precondition that keeps the code below it safe.
  `Assert` returns its argument: `assert(ptr != nullptr); obj = *ptr;` becomes
  `obj = *Assert(ptr);`
- `CHECK_NONFATAL(cond)` / `NONFATAL_UNREACHABLE()` for internal logic bugs on
  a path with a caller to report to. Required in RPC code for `src/rpc/` and
  `src/wallet/rpc*`.

The production-crash guidance above does not apply to C++ regression and
unit-test sources under `src/test/`, `src/qt/test/`, `src/wallet/test/`. They compile into test
binaries, not user-facing `dashd` or `dash-qt`; `assert`, `Assert`, `Assume`,
and related fatal test checks are all acceptable. Do not flag the choice among
them as a production-crash risk.

None of these validate input. Data from peers, RPC arguments, wallet files, or
on-disk state must be checked and rejected through normal error handling -
asserting on it turns a peer-triggered inconsistency into a remote crash.
Environment failures (disk full, corrupt block on disk, failed DB write) are
not checks at all: return an error, `AbortNode()`, or `InitError()`.

## Repository Map

- `src/` - C++ implementation.
- `src/bench/` - benchmarks.
- `src/index/`, `src/interfaces/`, `src/node/`, `src/rpc/`, `src/wallet/` -
  subsystem code inherited mostly from Bitcoin Core.
- `src/llmq/`, `src/masternode/`, `src/evo/`, `src/governance/`,
  `src/coinjoin/`, `src/instantsend/` - Dash-specific systems (`src/spork*` is
  test-chain only; sporks are hardcoded on mainnet).
- `src/test/`, `src/wallet/test/`, `src/qt/test/` - C++ unit tests.
- `test/functional/` - Python functional tests for `dashd`.
- `test/lint/` - static checks.
- `depends/` - dependency build system.
- `ci/`, `.github/` - CI entry points and GitHub workflows.
- `doc/` - user and developer documentation.
- `contrib/` - scripts and release/maintenance tooling.

Vendored or subtree-style code should normally be left alone:

- `src/{bls24,blst,crc32c,gsl,immer,leveldb,minisketch,mldsa-native,secp256k1,slhdsa-c,univalue}`
- `src/crypto/{ctaes,x11}`

`test/util/data/non-backported.txt` lists Dash-specific files used by Dash
style/lint checks such as clang-format-diff and cppcheck. Do not treat it as a
list of skipped upstream backport hunks.

## Build Commands

Use portable parallelism in examples. Linux-only CPU-count helpers are not
available on every supported developer host.

```bash
JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu)"
JOBS="$(( JOBS > 1 ? JOBS - 1 : 1 ))"

make -C depends -j"$JOBS"

# Use the toolchain generated for your platform, for example
# depends/x86_64-pc-linux-gnu/toolchain.cmake.
cmake -B build --toolchain depends/[platform-triplet]/toolchain.cmake
cmake --build build -j"$JOBS"
```

Useful developer configuration options:

```bash
cmake -B build --toolchain depends/[platform-triplet]/toolchain.cmake \
      -DENABLE_HARDENING=OFF \
      -DENABLE_CRASH_HOOKS=ON \
      -DCMAKE_BUILD_TYPE=Debug \
      -DREDUCE_EXPORTS=ON \
      -DENABLE_STACKTRACES=ON \
      -DWERROR=ON
```

To generate `compile_commands.json` or run clang-tidy, see
`doc/developer-notes.md` under "Running clang-tidy".

When adding, removing, or renaming C++ source files, update the build system in
the same change. Update the relevant `CMakeLists.txt`, and new Dash-specific
files must also be appended to `test/util/data/non-backported.txt`.

## Writing Tests

Pick the test type by what it can observe, not by where it is easiest to
write.

- A unit test (`src/test/`, `src/wallet/test/` with Boost; `src/qt/test/` with QTest) checks one function or class through the standard fixtures (`BasicTestingSetup`, `TestingSetup`) and its public surface, (not `friend` or injected private state); if the behavior can't be observed that way, extract a testable function or write a functional test. Name it after the scenario.
- A functional test (`test/functional/`) proves a user-visible outcome over RPC or P2P — a block accepted, a lock formed, a peer banned — and is the home for anything spanning several subsystems.
- Don't force a test: when a change is self-evident from the diff (typo, missing `const`, log category, renamed local) or untestable deterministically (performance, races, timing), state in the PR how you actually verified it, and claim mutation checks or "fails without the fix" only when you really ran them. Add a test only when catching the regression outweighs its maintenance and compile cost.
- If a regression test is added, it must fail without the fix, pass with it, and observe the actual claimed behavior rather than a reachable proxy like a cache entry, seen-set size, or returned container.
- A scope is what a test file covers (a subsystem, RPC, or feature), a scenario is one setup inside it (a fixture and the sequence of steps run on it), and a case is a single check or input-table row inside a scenario.
- If a feature or fix can be tested by adding an extra check to an existing relevant scenario, avoid creating a new scenario. If an existing fixture can be used for a new scenario, use it. Add new scenarios to the file that already covers that scope. Cover every special-cased path, including a negative case, preferably as extra checks or input-table rows in an existing scenario.

## Test Commands

Choose tests based on the files touched.

```bash
# All unit tests
ctest --test-dir build

# One Boost test suite or case
./build/src/test/test_dash --run_test=getarg_tests

# All functional tests
build/test/functional/test_runner.py

# One functional test
build/test/functional/test_runner.py wallet_hd.py

# Parallel functional tests
JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu)"
build/test/functional/test_runner.py -j"$JOBS"

# Lint
test/lint/all-lint.py
test/lint/lint-python.py
test/lint/lint-shell.py
test/lint/lint-whitespace.py
test/lint/lint-circular-dependencies.py
```

Functional-test prerequisites and usage details live in `test/README.md`.
Several Dash-specific tests need the `dash_hash` Python package.
To reproduce the CI lint and cppcheck jobs, run `ci/dash/lint.sh` and
`test/lint/cppcheck-dash.py` in the `ci-slim` container as described in
`test/lint/README.md`.

## Backport Work

Dash Core regularly backports Bitcoin Core changes. Treat backports as
source-history work, not only conflict resolution.

- Identify the exact upstream Bitcoin Core PR(s) and commit(s).
- Keep upstream backport commits as close to 1:1 as practical. Put shared Dash
  repair work on a staging/base branch instead of hiding it inside an unrelated
  upstream backport commit.
- When reviewing Bitcoin Core backports, absent a clear bug, prefer staying
  aligned with upstream. Do not request Dash-only policy or style changes, such
  as replacing an assertion primitive solely to match this guide. Dash-specific
  correctness, security, or consensus issues are valid reasons to adapt
  upstream code.
- Compare the upstream diff to the Dash diff file by file.
- Check prerequisite PRs. If an upstream hunk depends on a helper, test, type,
  or file introduced by an earlier Bitcoin PR, either backport the prerequisite
  or document why the hunk is intentionally excluded.
- Do not silently drop upstream tests. If a test depends on a missing
  prerequisite, call that out in the PR description or add the prerequisite.
- If a backport is partial, explain the omitted upstream commits, hunks, or
  tests in the commit or PR text.
- Verify the PR title/body matches the actual commits still reachable from the
  branch. Stale "backports X" metadata has caused bad reviews.
- Keep Dash adaptations explicit. When upstream code touches a path that Dash
  has extended, inspect the Dash-specific logic before accepting the upstream
  shape.
- Resolve conflicts against Dash APIs, not only upstream structure. A backport
  that textually resembles Bitcoin Core can still fail to compile or lose Dash
  behavior if Dash-only overloads, helpers, or wallet paths are removed.

### Upstream features Dash never adopts

The following Bitcoin Core features are permanently absent from Dash Core.
Their absence is a design decision, not a pending or partial backport. Do not
flag missing hunks, tests, RPC fields, or options that exist only to serve
them, do not open follow-ups to add them, and do not describe a backport as
"partial" solely because it omits them. Drop such hunks silently and mention
the omission in one line only if the upstream commit is otherwise unclear.

- SegWit's outputs, relay and options: `-blockmaxweight`, `NODE_WITNESS`,
  wtxid-based relay (BIP 339), P2WPKH and P2WSH outputs, `wpkh()`/`wsh()`
  descriptors, BIP 49/84 derivation paths. Witness data, its BIP 144
  serialization and weight are a separate matter: Dash uses them in its own
  form (dashpay/dips#203; the `scriptSig` commits to the witness, so there is
  no wtxid) and keeps upstream's names (`CScriptWitness`, `scriptWitness`,
  `TX_WITH_WITNESS`), so keep those hunks when a backport touches them.
  Taproot is a separate matter too: BIP 143 signature hashing, BIP 340/341/342,
  P2TR outputs, tapscript, `tr()` descriptors, bech32m payment addresses may
  be adopted together as one future project. Until that lands, treat them as
  temporarily absent or incomplete.
- Replace-by-fee (BIP 125) and everything built on it: `replaceable` flags,
  `-walletrbf`, `-mempoolfullrbf`, `bumpfee`/`psbtbumpfee`, mempool
  replacement policy, v3/TRUC transactions, ephemeral anchors. Dash mempool
  conflicts are rejected outright.
- `feefilter` (BIP 133). The message slot exists in `src/net.cpp` only so the
  message table stays aligned with upstream.
- Signet.

If a backport touches one of these areas, keep the surrounding upstream
structure and remove only the feature-specific lines, so later backports still
apply cleanly.

## Dash-Specific Review Hotspots

Be extra careful around:

- consensus and script flags;
- special transaction payload serialization;
- deterministic masternode list updates;
- LLMQ DKG, signing sessions, recovered signatures, and quorum rotation;
- InstantSend and ChainLocks request/relay paths;
- governance object and superblock payment logic;
- EvoDB, credit-pool, asset-lock, and Platform integration code;
- network-message serialization, checksums, and partial-send paths;
- BLS schemes: an unnamed scheme is basic; legacy is selected by a payload's
  version (encoding) or by the block being validated (signature verification).
  Uniqueness checks also probe both encodings, and RPC or log code may print or
  parse a key or signature in either one. See "BLS schemes" in
  `doc/developer-notes.md`;
- future DKG/quorum prediction, which must evaluate quorum availability at the
  relevant future work/cycle base instead of only the current tip;
- sporks (`src/spork.*`): sporks are test-chain only (`testnet`, `devnet`,
  `regtest`). On mainnet (`!Params().IsTestChain()`),
  `CSporkManager::GetSporkValue()` hardcodes `SPORK_21_QUORUM_ALL_CONNECTED` to
  `1` and all other sporks to `0` (active), while `SPORK`/`GETSPORKS` P2P
  messages and `sporkupdate` are ignored/rejected. Do not treat dynamic spork
  toggling or P2P spork messages as mainnet behavior or mainnet attack paths;
- time, mocktime, scheduler, and interrupt/shutdown behavior.

## PR Hygiene

- Always open PRs against `develop` unless explicitly told to make a backport
  PR; agents do not decide what gets backported to release branches. Backport
  PRs typically batch many changes at once, so single-PR backports are rare.
- Follow `.github/PULL_REQUEST_TEMPLATE.md`: remove its italicized prompts,
  fill in the required sections, and keep the checklist accurate for the
  change. The title must satisfy `.github/workflows/semantic-pull-request.yml`
  (Conventional Commits, with `backport:` for Bitcoin Core backports).
- Use atomic commits. Each commit should make sense on its own and generally
  build and pass tests. An intentionally non-building commit (e.g. a
  regression test landing before its fix) is fine if called out explicitly so
  it isn't mistaken for an oversight.
- Do not put `@` mentions in PR descriptions; they are copied into merge
  commits and notify users repeatedly.
- Explain what changed and why. For bug fixes, include the failure mode and why
  the chosen fix is correct.
- If CI fails for reasons unrelated to the PR, document the evidence instead of
  pushing empty commits or unrelated changes.
- For depends/cache failures, inspect both the cache-producing and
  cache-consuming jobs. Rerunning only the failed consumer can preserve the same
  missing-cache failure.

## Local Debugging

```bash
# Run dashd with broad logging
./build/src/dashd -debug=all -printtoconsole

# Run a functional test against a custom binary
build/test/functional/test_runner.py --dashd=/path/to/dashd wallet_hd.py

# Keep failed functional-test datadirs
build/test/functional/test_runner.py --nocleanup --tracerpc -l DEBUG wallet_hd.py

# Debug a unit-test binary
gdb ./build/src/test/test_dash

# Profile a functional test
build/test/functional/test_runner.py --perf wallet_hd.py
perf report -i /path/to/datadir/test.perf.data --stdio | c++filt
```

## When In Doubt

- Read `CONTRIBUTING.md`, `doc/developer-notes.md`, and nearby tests.
- Search for similar code with `rg` before inventing a new pattern.
- Prefer established project helpers over ad hoc parsing or shell tricks.
- Leave a clear note in the PR when a choice is deliberate and could otherwise
  look like an omission.
