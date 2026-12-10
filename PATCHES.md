# QNX 8.0 port — patch list (1 patch = 1 reason)

Status: **complete and verified on target** (QNX 8.0, QEMU x86_64 guest,
2026-12-10). Every change the port needs is on this list; if a change is not
on this list, it does not exist. Notably, **no upstream source file is
modified** — the whole port lives in one new build-configuration file,
`conf/QNX.mk`, modelled on upstream's own `conf/Unix.mk`.

---

## P001 — Point the build at the QNX cross toolchain

- Reason: upstream defaults to the host `cc`. The port must build with the
  QNX SDP toolchain.
- Change (build config only): `conf/QNX.mk` sets
  `CC = ntox86_64-gcc`, `AR = ntox86_64-ar`, `LDDLL = ntox86_64-gcc`,
  `LD = ntox86_64-gcc`. Build with `make CONF=QNX` after sourcing
  `qnxsdp-env.sh`.
- Verified: `build/testcrypto`, `build/brssl` etc. are x86-64 QNX/Neutrino
  ELFs (interpreter `/usr/lib/ldqnx-64.so.2`); full build exits 0
  (`logs/qnx-build2.log`).

## P002 — Entropy source: enable the /dev/urandom seeder for QNX

- Reason: BearSSL's system seeder auto-detection (`src/inner.h`) enables
  `BR_USE_URANDOM` for Linux, the BSDs, AIX, Android and Solaris — but not
  for QNX, which is absent from the list. With no OS seeder selected, the
  `brssl` tool fell back to RDRAND only. That happens to work on a QEMU
  x86_64 CPU with RDRAND, but it silently leaves QNX targets without RDRAND
  (typical embedded boards) with no seed source at all.
- Change: `conf/QNX.mk` adds `-DBR_USE_URANDOM=1` to CFLAGS. QNX provides
  `/dev/urandom`, so the generic POSIX read path is correct.
- Verified: `brssl` handshakes succeed on the guest; testcrypto keygen
  suites (RSA/EC) pass on target.

## P003 — Time source for X.509 validation: enable Unix time for QNX

- Reason: the X.509 minimal validator reads the current time only when
  `BR_USE_UNIX_TIME` (or the Win32 equivalent) is defined. Its
  auto-detection in `src/inner.h` keys on `__unix__`, `__linux__` or
  `_POSIX_*` macros. The QNX compiler driver defines `__QNX__ 800` but
  **none of those**, so the validator had no clock at all.
- Symptom (first mTLS attempt, before this fix): the handshake aborted with
  `ERROR: SSL error 53 (BR_ERR_X509_TIME_UNKNOWN)` on perfectly valid
  certificates — the failure mode is indistinguishable from a certificate
  problem until you read the validator source.
- Change: `conf/QNX.mk` adds `-DBR_USE_UNIX_TIME=1` to CFLAGS, selecting
  the `time()`-based path, which QNX supports.
- Verified: after the fix, the mutual-TLS handshake completes on the guest
  (TLS 1.2, ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256) and testx509 passes
  53/53 on target, matching the host baseline.

## P004 — Socket library link for the tools (brssl)

- Reason: on QNX the socket API lives in `libsocket`; the upstream link
  line for the tools assumes libc-integrated sockets (glibc style).
- Change: `conf/QNX.mk` sets `LDFLAGS = -lsocket`.
- Verified: `brssl server` binds and serves on the guest; `brssl client`
  connects over IPv6 loopback.

## P005 — Feature switches in config.h

- **Not needed.** No `BR_*` feature switch had to be flipped and no
  upstream source had to be edited. The two `-D` flags in P002/P003 only
  complete BearSSL's own OS auto-detection for a platform it does not list;
  they select code paths that already exist upstream.

---

## Friction points found on target (for the codelab diagnostics table)

1. **sshd on the stock mkqnximage QEMU image segfaults at startup**
   (QNX 8.0, image built by `mkqnximage` from SDP 8.0). The port's file
   transfer therefore used the serial console plus `curl` over QEMU
   user-mode networking instead of scp. Unrelated to BearSSL, but anyone
   reproducing this port in QEMU will hit it first.
2. **X.509 time** — see P003. The single most misleading failure in the
   port: valid certificates, correct guest clock, still `TIME_UNKNOWN`.
3. **Entropy fallback masking** — see P002. RDRAND on the development CPU
   hides the missing OS seeder; the fix matters on real boards.
4. **testx509 fixture paths**: the test reads fixtures relative to the
   source layout (`build/` + sibling `test/`); the guest run staged the
   same layout, so no path errors occurred.
5. **Stack usage on target**: testx509 reports the same internal accounting
   as on host (max data stack 17, max return stack 27).
