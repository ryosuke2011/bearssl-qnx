#!/bin/sh
# TLS matrix on the QNX guest: for each (certificate type, cipher suite)
# pair and each TLS version, pin both brssl endpoints to exactly one
# suite / version and record whether the mutual-TLS handshake completes
# and what was negotiated. Run inside the guest, in a directory that
# contains ./brssl and ./matrix/*.pem (see gen-matrix-certs.sh).
#
# Output: one MATRIX-RESULT line per case and a MATRIX-SUMMARY line.
cd "$(dirname "$0")" || exit 1
B=./brssl
M=matrix
PORT=18600
TOTAL=0
PASSED=0

# run_case <name> <srvcert-prefix> <clicert-prefix> <suite> <version|->
run_case() {
  name=$1; srv=$2; cli=$3; suite=$4; ver=$5
  PORT=$((PORT + 1))
  TOTAL=$((TOTAL + 1))
  sargs="-cs $suite"
  cargs="-cs $suite"
  if [ "$ver" != "-" ]; then
    sargs="$sargs -vmin $ver -vmax $ver"
    cargs="$cargs -vmin $ver -vmax $ver"
  fi
  # shellcheck disable=SC2086
  $B server -p $PORT -cert $M/$srv-chain.pem -key $M/$srv-key.pem \
    -CA $M/ca.pem $sargs > "mx-$name-srv.log" 2>&1 &
  SRVPID=$!
  sleep 2
  # shellcheck disable=SC2086
  (echo 'matrix probe'; sleep 2) | $B client localhost:$PORT -CA $M/ca.pem \
    -cert $M/$cli-chain.pem -key $M/$cli-key.pem $cargs \
    > "mx-$name-cli.log" 2>&1
  crc=$?
  kill $SRVPID 2>/dev/null
  wait $SRVPID 2>/dev/null
  got_suite=$(grep "cipher suite:" "mx-$name-cli.log" | sed 's/.*cipher suite: *//')
  got_ver=$(grep "version:" "mx-$name-cli.log" | sed 's/.*version: *//')
  ok=0
  if [ $crc -eq 0 ] && grep -q "Handshake completed" "mx-$name-cli.log" \
     && [ "$got_suite" = "$suite" ]; then
    if [ "$ver" = "-" ] || [ "$got_ver" = "$(echo "$ver" | tr '-' ' ')" ]; then
      ok=1
    fi
  fi
  if [ $ok -eq 1 ]; then
    PASSED=$((PASSED + 1))
    echo "MATRIX-RESULT: PASS $name suite=$got_suite version=$got_ver"
  else
    echo "MATRIX-RESULT: FAIL $name client_rc=$crc suite=$got_suite version=$got_ver (wanted $suite / $ver)"
  fi
}

EC=server-ec; RSA=server-rsa; CEC=client-ec; CRSA=client-rsa

# --- ECDHE-ECDSA suites, EC server certificate, TLS 1.2 ----------------
run_case ec-chacha            $EC $CEC ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 -
run_case ec-aes128-gcm        $EC $CEC ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 -
run_case ec-aes256-gcm        $EC $CEC ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 -
run_case ec-aes128-cbc-sha256 $EC $CEC ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 -
run_case ec-aes256-cbc-sha384 $EC $CEC ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 -
run_case ec-aes128-cbc-sha    $EC $CEC ECDHE_ECDSA_WITH_AES_128_CBC_SHA -
run_case ec-3des              $EC $CEC ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA -

# --- ECDHE-RSA and RSA key-exchange suites, RSA server certificate -----
run_case rsa-chacha            $RSA $CEC ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 -
run_case rsa-aes128-gcm        $RSA $CEC ECDHE_RSA_WITH_AES_128_GCM_SHA256 -
run_case rsa-aes256-gcm        $RSA $CEC ECDHE_RSA_WITH_AES_256_GCM_SHA384 -
run_case rsa-aes128-cbc-sha    $RSA $CEC ECDHE_RSA_WITH_AES_128_CBC_SHA -
run_case rsa-kx-aes128-gcm     $RSA $CEC RSA_WITH_AES_128_GCM_SHA256 -
run_case rsa-kx-aes128-cbc256  $RSA $CEC RSA_WITH_AES_128_CBC_SHA256 -
run_case rsa-kx-3des           $RSA $CEC RSA_WITH_3DES_EDE_CBC_SHA -

# --- RSA client certificate as well ------------------------------------
run_case rsa-rsa-client        $RSA $CRSA ECDHE_RSA_WITH_AES_128_GCM_SHA256 -

# --- Version axis: one CBC suite, both endpoints pinned ----------------
run_case ver-tls10 $EC $CEC ECDHE_ECDSA_WITH_AES_128_CBC_SHA TLS-1.0
run_case ver-tls11 $EC $CEC ECDHE_ECDSA_WITH_AES_128_CBC_SHA TLS-1.1
run_case ver-tls12 $EC $CEC ECDHE_ECDSA_WITH_AES_128_CBC_SHA TLS-1.2

echo "MATRIX-SUMMARY: total=$TOTAL pass=$PASSED fail=$((TOTAL - PASSED))"
