# BearSSL on QNX 8.0 — a verified port with a mutual-TLS codelab

> Status: **port complete and verified on target** (2026-12-10).
> BearSSL builds for QNX 8.0 with **zero upstream source changes** — the
> entire port is one new build-configuration file, `conf/QNX.mk` — and
> passes the full upstream test suites on a QNX 8.0 QEMU guest, including
> a live mutual-TLS handshake with client-certificate enforcement.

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

Logs: `logs/qnx-build2.log`, `logs/qnx-testcrypto.log`,
`logs/qnx-testx509.log`, `logs/qnx-mtls-demo2.log`,
`logs/qnx-session.log` (full guest session: `uname`, testx509, demo).

## Repository layout

- `conf/QNX.mk` — the port itself (the only file added to upstream)
- `SOURCE.md` — upstream origin, pinned revision, baseline record
- `PATCHES.md` — every QNX change, one patch = one reason, incl. the two
  auto-detection gaps and the sshd-on-QEMU friction point
- `CODELAB.md` — the codelab: port BearSSL to QNX 8.0 and prove mutual TLS
- `demo/` — certificate generation + the mutual-TLS demo script
- `logs/` — build and test logs, host and target

## Licence

This project's own material is released under the MIT licence (see
`LICENSE`). BearSSL itself is MIT-licensed by its author; its licence text
is preserved in the upstream tree.
