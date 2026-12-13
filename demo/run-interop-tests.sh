#!/bin/sh
# Interop test: BearSSL (brssl) running on the QNX guest against OpenSSL
# 3.0.13 s_server / s_client running on the Linux host.
#
# Directions covered:
#   A. brssl client (guest) -> openssl s_server (host, port 18443, EC cert
#      for 10.0.2.2, client certificate REQUIRED and verified)
#   B. brssl client (guest) -> openssl s_server (host, port 18444, RSA cert,
#      client certificate REQUIRED and verified)
#   C. negative: certless client and rogue-CA client against port 18443
#      (both must be rejected by the OpenSSL server)
#
# The host signals "servers are listening" by placing interop-go.txt on
# the file server; this script waits for that file before starting.
#
# The guest connects to the host as "interop" (an /etc/hosts entry for
# 10.0.2.2), NOT by IP literal: BearSSL's minimal X.509 validator matches
# the server name against dNSName SAN entries only (see
# src/x509/x509_minimal.c at the pinned revision) and has no iPAddress
# SAN matching, so an IP-literal connection fails with
# BR_ERR_X509_BAD_SERVER_NAME even when the certificate carries a
# matching IP SAN. The host server certificates therefore carry
# DNS:interop in their SAN list.
#
# Run inside the guest:
#   sh /data/bearssl/demo/run-interop-tests.sh
# Results are written to /data/interop-guest.log and uploaded to the host.

B=/data/bearssl/build/brssl
M=/data/bearssl/demo/matrix
LOG=/data/interop-guest.log
HOST=http://10.0.2.2:8899

: > $LOG
echo "=== BearSSL-on-QNX <-> OpenSSL-on-host interop ===" >> $LOG
date >> $LOG
uname -a >> $LOG

echo "waiting for host servers..." >> $LOG
i=0
until curl -s $HOST/interop-go.txt > /dev/null 2>&1; do
    i=$((i+1))
    if [ $i -gt 60 ]; then echo "TIMEOUT waiting for host" >> $LOG; break; fi
    sleep 2
done
echo "host servers up (after ${i}x2s)" >> $LOG

count_runs() {
    # $1 = label, $2 = port, $3.. = extra brssl client args
    label=$1; port=$2; shift 2
    ok=0; n=0
    total=$1; shift
    while [ $n -lt $total ]; do
        n=$((n+1))
        echo "interop probe $label $n" | $B client interop:$port \
            -CA $M/ca.pem "$@" >> $LOG 2>&1
        rc=$?
        echo "[$label run $n] rc=$rc" >> $LOG
        if [ $rc -eq 0 ]; then ok=$((ok+1)); fi
    done
    echo "RESULT $label: $ok/$total client-success" >> $LOG
}

# A. EC mutual TLS, 20 runs
count_runs EC 18443 20 -cert $M/client-ec-chain.pem -key $M/client-ec-key.pem
# B. RSA mutual TLS, 5 runs
count_runs RSA 18444 5 -cert $M/client-rsa-chain.pem -key $M/client-rsa-key.pem
# C1. certless client, 3 runs (expect rc != 0)
count_runs CERTLESS 18443 3
# C2. rogue-CA client certificate, 2 runs (expect rc != 0)
count_runs ROGUE 18443 2 -cert $M/client-rogue-chain.pem -key $M/client-rogue-key.pem

echo "=== interop guest side done ===" >> $LOG
curl -sT $LOG $HOST/interop-guest.log
cat $LOG
