#!/bin/sh
# One-shot build & test for the BearSSL QNX 8.0 port.
# Usage: ./build-qnx.sh [x86_64|aarch64]   (default: x86_64)
# Requires: QNX SDP 8.0 with qnxsdp-env.sh already sourced.
set -e
ARCH="${1:-x86_64}"
case "$ARCH" in
  x86_64)  CONF=QNX ;;
  aarch64) CONF=QNXaarch64 ;;
  *) echo "unknown arch: $ARCH" >&2; exit 2 ;;
esac
REV="v0.6-39-g7bea48e"
if [ ! -d BearSSL ]; then
  git clone https://www.bearssl.org/git/BearSSL
fi
cd BearSSL
git checkout "$REV"
cp "../conf/$CONF.mk" conf/
# BearSSL's Makefile does not track CONF switches: if this tree was
# already built for the host, `make CONF=QNX` reports "Nothing to be
# done" and silently keeps the host ELF binaries. Drop any previous
# build output so the target build always starts clean (measured
# 2026-12-13, see CODELAB.md Chapter 4).
rm -rf build
make CONF="$CONF"
echo "Built for QNX 8.0 ($ARCH). On the target/guest, run:"
echo "  ./build/testcrypto all   # 99 suites, 0 failures"
echo "  ./build/testx509         # 53 OK, exit 0 (stage test/ next to build/)"
