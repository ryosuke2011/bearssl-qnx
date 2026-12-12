# BearSSL on QNX 8.0 — a verified port with a mutual-TLS codelab

> Status: **port complete and verified on target** (2026-12-10).
> BearSSL builds for QNX 8.0 with **zero upstream source changes** — the
> entire port is one new build-configuration file, `conf/QNX.mk` — and
> passes the full upstream test suites on a QNX 8.0 QEMU guest, including
> a live mutual-TLS handshake with client-certificate enforcement.

## Headline results

Measured on a QNX 8.0 QEMU guest (x86_64); the host (Linux) baseline is
identical, suite by suite (logs under `logs/`):

- `testcrypto all` — **99 suites, 0 failures**, exit 0
- `testx509` — **53/53 cases OK**, exit 0
- That is every test the upstream project ships, passing on QNX:
  **99/99 suites and 53/53 cases — a 100% pass rate**, not a subset.
- Mutual TLS between two `brssl` endpoints on the guest: TLS 1.2,
  `ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`; a client presenting no
  certificate is rejected (`BR_ERR_NO_CLIENT_AUTH`).
- Port delta: **one new file** (`conf/QNX.mk`), zero upstream source
  changes. Submitted upstream as
  [qnx-ports PR #371](https://github.com/qnx-ports/build-files/pull/371).

## What this is

A port of [BearSSL](https://bearssl.org) — the small, auditable,
constant-time TLS library by Thomas Pornin — to **QNX 8.0 (QNX
Everywhere)**, running on a **QEMU x86_64** guest, together with a
step-by-step codelab that reproduces the port and proves it with a live
mutual-TLS handshake between two `brssl` endpoints on the QNX guest.

BearSSL was, at the time of writing, absent from the official QNX ports
collection and from the port catalogues of the automated porting tools
entered in this hackathon — this is a hand-done port, not a re-badge.

## Why BearSSL on QNX

- BearSSL is designed for constrained systems: no dynamic allocation in the
  core, constant-time implementations, and a codebase small enough to audit
  end-to-end. That profile matches safety-oriented QNX deployments where
  OpenSSL's footprint and CVE surface are a poor fit.
- The port is proven, not asserted: BearSSL ships its own test programs
  (`testcrypto`, `testx509`) whose pass/fail output is numeric and
  reproducible, and the `brssl` tool gives a real TLS endpoint for the demo.

## Target

| Item | Value |
|---|---|
| OS | QNX 8.0 (QNX Everywhere, non-commercial licence) |
| Toolchain | QNX SDP 8.0, `ntox86_64-gcc` (GCC 12.2 based) |
| Runtime | QEMU x86_64 guest (user-mode networking) |
| Upstream | BearSSL, revision `v0.6-39-g7bea48e` (see `SOURCE.md`) |

## Build

Fetch upstream at the pinned revision, drop in this repo's `conf/QNX.mk`,
and build:

```sh
source ~/qnx800/qnxsdp-env.sh        # QNX SDP 8.0 environment
git clone https://www.bearssl.org/git/BearSSL
cd BearSSL
git checkout v0.6-39-g7bea48e        # pinned upstream revision
cp /path/to/this/repo/conf/QNX.mk conf/QNX.mk
make CONF=QNX
./build/testcrypto all               # 99 suites
./build/testx509                     # 53 chain-validation cases
```

The host (Linux) baseline is just `make` with the default `conf/Unix.mk`;
its results are stored under `logs/` and are the comparison line for the
target run — the QNX build produces the same pass results, suite by suite.

## What the port actually consists of

One file, `conf/QNX.mk`, which does three things (full rationale, one
patch = one reason, in `PATCHES.md`):

1. Points the build at the QNX cross toolchain and links the tools
   against `libsocket` (`-lsocket`).
2. `-DBR_USE_URANDOM=1` — BearSSL's OS auto-detection does not list QNX,
   so without this the entropy seeder silently falls back to RDRAND only.
3. `-DBR_USE_UNIX_TIME=1` — same detection gap for the X.509 validator's
   clock; without this, certificate validation fails with
   `BR_ERR_X509_TIME_UNKNOWN` on valid certificates.

## Evidence of QNX use

Which QNX facilities this port actually exercises, and where each one
is enabled or consumed. The port adds no QNX-specific source files —
the entries below are the configuration that activates each facility
in the upstream code, plus the upstream file that uses it.

| QNX facility | How it is used | Where |
|---|---|---|
| QNX SDP 8.0 cross toolchain (`ntox86_64-gcc` / `ntox86_64-ar`) | Builds every binary as a QNX ELF (interpreter `/usr/lib/ldqnx-64.so.2`) | `conf/QNX.mk` |
| `libsocket` (`-lsocket`) | TCP sockets for the `brssl` client/server; QNX keeps the socket API outside libc, so the tools do not link without it | `conf/QNX.mk` (`LDFLAGS`); upstream `tools/` client/server code |
| `/dev/urandom` | OS entropy source for BearSSL's seeder, enabled with `BR_USE_URANDOM=1`; without it the seeder silently falls back to RDRAND only | `conf/QNX.mk`; upstream `src/rand/sysrng.c` (`seeder_urandom`) |
| POSIX `time()` | Validation clock for the X.509 minimal validator, enabled with `BR_USE_UNIX_TIME=1`; upstream's auto-detection (`src/inner.h`) matches `__unix__`/`__linux__`/`_POSIX_*`, none of which the QNX driver defines | `conf/QNX.mk`; upstream `src/x509/x509_minimal.c` |
| RDRAND (CPU) | Supplementary entropy source, combined with the OS source when available (the guest logs show `RNG: rdrand`) | upstream `src/rand/sysrng.c` (`seeder_rdrand`) |

## Architectures

- **x86_64** — build and full runtime verification on a QNX 8.0 guest
  (QEMU), see below.
- **aarch64** — cross-builds cleanly with the same configuration approach
  (`conf/QNXaarch64.mk`, `make CONF=QNXaarch64`; QNX aarch64 ELF).
  Runtime verification on aarch64 needs a board startup/BSP, which the
  free SDP does not ship for aarch64le (no `startup-*` binaries), so
  aarch64 runtime results are not claimed.

One-shot: `./build-qnx.sh [x86_64|aarch64]` clones upstream, checks out
the pinned revision, installs the config and builds.

## Verification results

| Check | Host (Linux x86_64) | QNX 8.0 guest (QEMU) |
|---|---|---|
| Build | ✅ exit 0 | ✅ exit 0 |
| testcrypto (all) | ✅ 99 suites, 0 failures, exit 0 | ✅ 99 suites, 0 failures, exit 0 |
| testx509 | ✅ 53 OK, 0 failures, exit 0 | ✅ 53 OK, 0 failures, exit 0 |
| brssl mutual TLS | n/a | ✅ TLS 1.2, ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 |
| Client-cert enforcement | n/a | ✅ certless client rejected (`BR_ERR_NO_CLIENT_AUTH`) |
| TLS matrix (2026-12-13) | n/a | ✅ 18/18 pinned handshakes: 15 cipher suites (ECDHE-ECDSA ×7, ECDHE-RSA ×5, RSA key exchange ×3) + TLS 1.0 / 1.1 / 1.2 |
| Negative / A-B tests (2026-12-13) | n/a | ✅ 7/7: rogue-CA client and server certs (`BR_ERR_X509_NOT_TRUSTED`), expired cert (`BR_ERR_X509_EXPIRED`), wrong host name (`BR_ERR_X509_BAD_SERVER_NAME`), certless client rejected only when enforcement is on, and a build without `BR_USE_UNIX_TIME` failing with `BR_ERR_X509_TIME_UNKNOWN` |

Logs: `logs/qnx-build2.log`, `logs/qnx-testcrypto.log`,
`logs/qnx-testx509.log`, `logs/qnx-mtls-demo2.log`,
`logs/qnx-session.log` (full guest session: `uname`, testx509, demo).

The whole verification was **reproduced from a fresh clone on
2026-12-13** (host baseline re-measured, QNX build redone, full
guest pass re-run): `logs/qnx-repro-2026-12-13.log`,
`logs/qnx-testcrypto-repro-2026-12-13.log`,
`logs/qnx-tls-matrix-2026-12-13.log`,
`logs/qnx-negative-tests-2026-12-13.log`. The re-run also caught a
real defect in the codelab itself — see Chapter 4 of `CODELAB.md`.

## Repository layout

- `conf/QNX.mk` — the port itself (the only file added to upstream)
- `SOURCE.md` — upstream origin, pinned revision, baseline record
- `PATCHES.md` — every QNX change, one patch = one reason, incl. the two
  auto-detection gaps and the sshd-on-QEMU friction point
- `CODELAB.md` — the codelab: port BearSSL to QNX 8.0 and prove mutual TLS
- `demo/` — certificate generation + the mutual-TLS demo script;
  `gen-matrix-certs.sh` / `run-tls-matrix.sh` / `run-negative-tests.sh`
  generate and run the extended TLS matrix and negative-test set
- `forge-report/` — an independent QNX Forge verification report for
  this port (build → boot → deploy → test in the guest, 4/4 PASS)
- `logs/` — build and test logs, host and target

## How AI was used

- **Human (project owner):** chose BearSSL and the porting strategy —
  one build-configuration file, zero upstream source changes, submitted
  through the official qnx-ports route; set the definition of done
  (the target must match the host baseline suite-by-suite, and mutual
  TLS must *enforce* client certificates, not just complete); reviewed
  and accepted the recorded results.
- **AI (Claude, Anthropic):** diagnosed the two OS auto-detection gaps
  from the upstream validator and seeder source and wrote
  `conf/QNX.mk`; wrote the build, demo and test scripts and this
  documentation; executed the builds and the guest test runs and
  recorded the logs in this repository.
- Every result quoted here was measured by running the code — on the
  host for the baseline, and inside the QNX 8.0 guest for everything
  claimed about the target. Nothing rests on reasoning alone.

## Licence

This project's own material is released under the MIT licence (see
`LICENSE`). BearSSL itself is MIT-licensed by its author; its licence text
is preserved in the upstream tree.
