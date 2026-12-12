# Codelab: Port BearSSL to QNX 8.0 and prove mutual TLS in QEMU

**Definition of done (declared up front, Chapter 0):** (1) `testcrypto`
and `testx509` pass on the QNX guest with the same results as the host
baseline, and (2) a `brssl` server on the QNX guest completes a mutual-TLS
handshake with a `brssl` client — also on the guest — with client
certificates enforced (a client without a certificate must be rejected).
Nothing else counts as "the port works".

Everything below was executed for real on 2026-12-10; the logs referenced
are in `logs/` of this repository.

---

## Chapter 0 — Prerequisites and what "done" means

You need: a 64-bit x86 Linux host, ~10 GB free disk, and a free myQNX
account (QNX Everywhere non-commercial licence). No QNX board is required;
the target is a QEMU guest.

Why BearSSL: it is small, auditable, constant-time, and — decisive for a
port you want to *prove* — it ships its own numeric test suites and a TLS
command-line tool (`brssl`). A port you can count is a port you can trust.

## Chapter 1 — Install SDP 8.0 (headless, via the command-line tool)

The GUI installer is optional. The whole SDP can be installed from the
command line with the QNX Software Center CLT:

```sh
# after downloading and unpacking the QNX Software Center (v2.0.4):
cd qnxsoftwarecenter
./qnxsoftwarecenter_clt -addLicenseKey <YOUR-KEY>          # from myQNX
./qnxsoftwarecenter_clt -myqnx.user <EMAIL> -myqnx.password <PW> \
    -activateLicenseKey <YOUR-KEY>
./qnxsoftwarecenter_clt -myqnx.user <EMAIL> -myqnx.password <PW> -mirror
./qnxsoftwarecenter_clt -myqnx.user <EMAIL> -myqnx.password <PW> \
    -mirrorBaseline com.qnx.qnx800/8.0.0.00141T202311271501L
./qnxsoftwarecenter_clt -myqnx.user <EMAIL> -myqnx.password <PW> \
    -destination ~/qnx800 \
    -installBaseline com.qnx.qnx800/8.0.0.00141T202311271501L
```

Traps, in the order you will hit them:

1. A licence that is *accepted* in myQNX is not enough — it must be
   **deployed** to your user, then **activated** with `-activateLicenseKey`
   (a plain `-activateAll` reported "Activated" yet installs still failed
   with "License key is not activated").
2. `-installBaseline` fails with "run with -mirrorBaseline first" until
   the baseline metadata is mirrored, and fails again on missing
   dependencies until a full `-mirror` has populated the local cache.
3. If `qcc` later says "You don't have a valid license", copy the licence
   file the CLT wrote (`/root/.qnx/license/licenses` when the CLT ran as
   root) to `~/.qnx/license/licenses`.

Checkpoint: `source ~/qnx800/qnxsdp-env.sh`, then cross-compile hello
world and check it: `qcc -Vgcc_ntox86_64 -o hello hello.c` →
`ELF 64-bit LSB pie executable, x86-64, ... interpreter /usr/lib/ldqnx-64.so.2`.

## Chapter 2 — Build a QEMU image; get a shell (console first!)

```sh
mkdir qnx-vm && cd qnx-vm
mkqnximage --type=qemu --arch=x86_64 --hostname=qnxbear --noprompt
```

The stock run script assumes bridged networking. Use QEMU user-mode
networking instead — the guest gets `10.0.2.15`, the host is `10.0.2.2`:

```sh
qemu-system-x86_64 -m 1G -smp 2 -cpu max \
  -kernel output/ifs.bin \
  -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 \
  -netdev user,id=net0,hostfwd=tcp::2222-:22 \
  -device virtio-net-pci,netdev=net0 \
  -object rng-random,filename=/dev/urandom,id=rng0 \
  -device virtio-rng-pci,rng=rng0 \
  -display none -serial unix:/tmp/qnx-serial.sock,server,nowait \
  -monitor none -daemonize
socat - UNIX-CONNECT:/tmp/qnx-serial.sock   # root shell on the console
```

**The trap everyone hits first:** on the stock image, `sshd` *segfaults
at startup* (`Memory fault (core dumped)`; `sshd -t` returns 139). Do not
burn a day on SSH. The serial console gives you a root shell, and the
guest ships `curl`, which is all the file transfer you need:

```sh
# host:  cd <dir-with-files> && python3 -m http.server 8899
# guest: curl -sO http://10.0.2.2:8899/<file>
```

(Guest user passwords default to the user names on a `--noprompt` image:
`root`/`root`, `qnxuser`/`qnxuser` — fine for a local VM, worth knowing.)

Checkpoint: `uname -a` in the guest prints
`QNX qnxbear 8.0.0 ... x86pc x86_64`, and `ping -c2 10.0.2.2` succeeds.

## Chapter 3 — Build upstream BearSSL on the host; record the baseline

```sh
git clone https://www.bearssl.org/git/BearSSL
cd BearSSL && git checkout v0.6-39-g7bea48e
make
./build/testcrypto all     # 99 suites
./build/testx509           # 53 cases
```

Save the logs. These results are the comparison line — a target failure
is only meaningful against a known-good host result. (There is no separate
`testmath` binary in current BearSSL; the big-integer suites live inside
`testcrypto`.)

Host baseline (this run): testcrypto **99 suites, 0 failures, exit 0**;
testx509 **53 OK, 0 failures, exit 0**.

## Chapter 4 — The port: one build-configuration file

Copy this repository's `conf/QNX.mk` into the BearSSL tree and build:

```sh
source ~/qnx800/qnxsdp-env.sh
cp conf/QNX.mk BearSSL/conf/QNX.mk   # (paths as in your layout)
cd BearSSL && rm -rf build && make CONF=QNX
file build/testcrypto   # x86-64 QNX ELF
```

**Do not skip the `rm -rf build`.** If you built the host baseline in
this same tree in Chapter 3, BearSSL's Makefile will *not* rebuild for
the new `CONF` — it reports "Nothing to be done for 'all'", exits 0,
and leaves the host (Linux) binaries in `build/`. The port then
appears to succeed until the guest refuses to run a Linux ELF. This
was re-measured on 2026-12-13: same-tree `make CONF=QNX` after the
host build did nothing; after `rm -rf build` it produced QNX ELFs in
34 s. (`build-qnx.sh` in this repository already removes `build/`
before compiling, for exactly this reason.)

`conf/QNX.mk` is upstream's `conf/Unix.mk` with exactly three changes,
each with its own reason (full write-up in `PATCHES.md`):

1. **Toolchain**: `ntox86_64-gcc` / `ntox86_64-ar`, and `LDFLAGS =
   -lsocket` (QNX keeps sockets in `libsocket`).
2. **`-DBR_USE_UNIX_TIME=1`**: BearSSL's X.509 validator only reads the
   clock when this is set, and its auto-detection keys on `__unix__` /
   `__linux__` / `_POSIX_*`. The QNX driver defines `__QNX__` but none of
   those — without the flag, validation dies with
   `BR_ERR_X509_TIME_UNKNOWN` on valid certificates.
3. **`-DBR_USE_URANDOM=1`**: the entropy seeder has the same detection
   gap; without the flag it silently falls back to RDRAND only, which
   leaves boards without RDRAND with no seed source.

No upstream source file is modified. If a change is not in `PATCHES.md`,
it does not exist.

Checkpoint: build exits 0 and the binaries are QNX ELFs.

## Chapter 5 — Run the suites on the guest; reconcile with the baseline

Stage the same layout as on the host (`build/` plus the sibling `test/`
directory — testx509 reads its fixtures relative to that layout; path
errors are not crypto errors), then:

```sh
cd /data/bearssl/build
./testcrypto all
./testx509
```

Target results (this run, `logs/qnx-testcrypto.log`,
`logs/qnx-testx509.log`): testcrypto **99 suites, 0 failures**;
testx509 **53 OK, 0 failures, exit 0** — identical to the host baseline,
including testx509's internal stack accounting (data 17, return 27).

Note: under QEMU without KVM the RSA key-generation suites take minutes.
That is emulation, not a port defect — the suite still completes green.

## Chapter 6 — Mutual TLS on the guest

Generate demo certificates on the host (`demo/gen-certs.sh`, EC P-256:
one CA, one server cert for `localhost`, one client cert), copy them to
the guest, and run `demo/run-mtls-demo.sh`. The core commands:

```sh
# server: requires a client certificate issued by our CA
brssl server -p 8443 -cert server-chain.pem -key server-key.pem -CA ca.pem &
# client: presents its certificate
echo 'hello over mutual TLS' | brssl client localhost:8443 \
    -CA ca.pem -cert client-chain.pem -key client-key.pem
# negative test: no certificate — must fail
brssl client localhost:8443 -CA ca.pem
```

Expected evidence (`logs/qnx-mtls-demo2.log`):

- With certificate: `Server requests a client certificate.` →
  `Handshake completed — version: TLS 1.2, cipher suite:
  ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, ECDHE curve: Curve25519` →
  `SSL closed normally`, exit 0.
- Without: client exits 1; the server logs
  `ERROR: SSL error 29 (BR_ERR_NO_CLIENT_AUTH)`.

Before the Chapter 4 time fix, this chapter failed with
`BR_ERR_X509_TIME_UNKNOWN` even though every certificate was valid and
the guest clock was correct — the single most misleading failure in the
whole port, and the reason PATCHES.md exists.

## Chapter 7 — Failure-diagnosis table

| Symptom | Cause | Fix |
|---|---|---|
| "License key is not activated" at install | licence deployed but not activated via CLT | `-activateLicenseKey` (Ch. 1) |
| "run with -mirrorBaseline first" / missing requirements | metadata / dependency cache incomplete | `-mirrorBaseline`, then full `-mirror` (Ch. 1) |
| `qcc`: "You don't have a valid license" | licence file not in `~/.qnx/license/` | copy it from the CLT's licence dir (Ch. 1) |
| sshd dies at boot (`Memory fault`, RC 139) | stock QEMU image's sshd segfaults | use serial console + `curl` (Ch. 2) |
| background job exits instantly with code 126 | the stock image has **no `setsid`** | detach long runs with `nohup ... &` instead |
| Guest unreachable with stock run script | bridged networking assumed | QEMU user-net + hostfwd (Ch. 2) |
| `BR_ERR_X509_TIME_UNKNOWN` on valid certs | `BR_USE_UNIX_TIME` not auto-detected for QNX | `-DBR_USE_UNIX_TIME=1` (Ch. 4) |
| Seeding works on dev CPU, fails on a board | RDRAND masks the missing OS seeder | `-DBR_USE_URANDOM=1` (Ch. 4) |
| Certless client connects anyway | server started without `-CA` | `-CA` makes client auth mandatory (Ch. 6) |
| testx509 "file not found" failures | fixtures not staged in the host layout | stage `build/` + `test/` as siblings (Ch. 5) |
| `make CONF=QNX` says "Nothing to be done" and the binaries stay Linux ELFs | BearSSL's Makefile does not track `CONF` switches; the Chapter 3 host build is considered up to date | `rm -rf build` before `make CONF=QNX` (Ch. 4) |

Closing thought: the whole port is one configuration file — but finding
*which* file, and proving the result suite-by-suite and handshake-by-
handshake, is the work. Automated porting tools are excellent at making
code compile; a verified port is the part where someone still has to
read the validator source at 1 a.m. That someone might as well be you.
