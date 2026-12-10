# Upstream source record

- Project: BearSSL
- Official site: https://bearssl.org
- Source: official git repository https://www.bearssl.org/git/BearSSL (git clone, 2026-12-10)
- Checked-out revision: `7bea48e` — `git describe` = `v0.6-39-g7bea48e`
  (39 commits after the 0.6 release tag; last commit fixes a bug in handling
  incoming records with invalid length)
- License: MIT (see upstream `LICENSE.txt`; copied to repo root at packaging time)
- Local path: `upstream/BearSSL/` (kept pristine; all QNX changes live in
  `patches/` and are applied on top — no fork of upstream history)

## Host baseline (comparison line for the QNX port)

- Host: Linux x86_64, gcc 13.3.0 (Ubuntu 24.04)
- Build: plain `make` in `upstream/BearSSL` → exit 0
  (artifacts: `libbearssl.a`, `libbearssl.so`, `brssl`, `testcrypto`,
  `testx509`, `testspeed`)
- Logs: `logs/host-build.log`, `logs/host-testcrypto.log`,
  `logs/host-testx509.log`, `logs/host-testspeed.log`
- Measured results (2026-12-10):
  - `testcrypto all` → exit 0; 99 "Test" suite lines, 0 fail/error lines
  - `testx509` → exit 0; 53 "OK" lines, 0 fail/error lines
    (internal accounting: max data stack 17, max return stack 27)
  - `testspeed all` → **did not complete on this host**: two runs raced on
    the same log file; the surviving log is partial (31 lines: hashes, AES,
    RSA and ECDSA up to i15 P-256) and the long run was killed at a 900 s
    timeout (exit 124). This VM is CPU-throttled (1.5 shared CPUs), so the
    full speed suite is impractical here. testspeed is a benchmark, not a
    pass/fail gate — on target, run it per-algorithm in subsets instead.
    The correctness baseline (testcrypto + testx509, both exit 0) is
    unaffected.
- Note: there is **no standalone `testmath` binary** in this revision.
  The big-integer tests (ModPow/i31, ModPow/i62, etc.) are part of
  `testcrypto`. Any plan or report that lists testmath separately is
  referring to those in-testcrypto suites.
