#!/bin/sh
# Negative / A-B tests on the QNX guest. Every case states what must
# happen; a case PASSes when reality matches the expectation (for the
# negative cases that means the handshake is rejected). Run inside the
# guest, in a directory that contains ./brssl, ./brssl-notime (a brssl
# built without BR_USE_UNIX_TIME), ./demo/*.pem (gen-certs.sh) and
# ./matrix/*.pem (gen-matrix-certs.sh).
#
# Output: one NEG-RESULT line per case and a NEG-SUMMARY line.
cd "$(dirname "$0")" || exit 1
B=./brssl
D=demo
M=matrix
PORT=18700
TOTAL=0
PASSED=0

# start_server <bin> <cert-prefix-path> <key-path> <ca-file-or-empty> <log>
start_server() {
  if [ -n "$4" ]; then
    $1 server -p $PORT -cert "$2" -key "$3" -CA "$4" > "$5" 2>&1 &
  else
    $1 server -p $PORT -cert "$2" -key "$3" > "$5" 2>&1 &
  fi
  SRVPID=$!
  sleep 2
}

verdict() { # $1 name, $2 ok(0/1), $3 observed
  TOTAL=$((TOTAL + 1))
  if [ "$2" -eq 0 ]; then
    PASSED=$((PASSED + 1))
    echo "NEG-RESULT: PASS $1 observed=\"$3\""
  else
    echo "NEG-RESULT: FAIL $1 observed=\"$3\""
  fi
}

# 1. Certless client vs enforcing server (server started with -CA):
#    must be rejected, server logs BR_ERR_NO_CLIENT_AUTH.
PORT=$((PORT + 1))
start_server $B $D/server-chain.pem $D/server-key.pem $D/ca.pem neg1-srv.log
echo 'should not get through' | $B client localhost:$PORT -CA $D/ca.pem > neg1-cli.log 2>&1
crc=$?
sleep 1
kill $SRVPID 2>/dev/null; wait $SRVPID 2>/dev/null
err=$(grep -o "BR_ERR_[A-Z0-9_]*" neg1-srv.log | head -1)
if [ $crc -ne 0 ] && [ "$err" = "BR_ERR_NO_CLIENT_AUTH" ]; then
  verdict neg-nocert-rejected 0 "client_rc=$crc server_error=$err"
else
  verdict neg-nocert-rejected 1 "client_rc=$crc server_error=$err"
fi

# 2. A/B counterpart: same certless client, server WITHOUT -CA
#    (client authentication not requested): handshake must succeed.
#    This is the control that makes case 1 a measurement, not an
#    assertion: the only difference is the enforcement switch.
PORT=$((PORT + 1))
start_server $B $D/server-chain.pem $D/server-key.pem "" neg2-srv.log
(echo 'no client auth requested'; sleep 2) | $B client localhost:$PORT -CA $D/ca.pem > neg2-cli.log 2>&1
crc=$?
kill $SRVPID 2>/dev/null; wait $SRVPID 2>/dev/null
if [ $crc -eq 0 ] && grep -q "Handshake completed" neg2-cli.log; then
  verdict ab-certless-accepted-without-enforcement 0 "client_rc=0 handshake completed"
else
  verdict ab-certless-accepted-without-enforcement 1 "client_rc=$crc"
fi

# 3. A/B on the port itself: brssl built WITHOUT BR_USE_UNIX_TIME runs
#    the same mutual-TLS exchange. Certificate validation has no time
#    source, so the handshake must fail with BR_ERR_X509_TIME_UNKNOWN
#    even though every certificate is valid and the guest clock is
#    correct. (The shipped brssl, case 1's server side, succeeds.)
PORT=$((PORT + 1))
start_server ./brssl-notime $D/server-chain.pem $D/server-key.pem $D/ca.pem neg3-srv.log
(echo 'hello'; sleep 2) | ./brssl-notime client localhost:$PORT -CA $D/ca.pem \
  -cert $D/client-chain.pem -key $D/client-key.pem > neg3-cli.log 2>&1
crc=$?
kill $SRVPID 2>/dev/null; wait $SRVPID 2>/dev/null
err=$(cat neg3-cli.log neg3-srv.log | grep -o "BR_ERR_[A-Z0-9_]*" | head -1)
if [ $crc -ne 0 ] && [ "$err" = "BR_ERR_X509_TIME_UNKNOWN" ]; then
  verdict ab-notime-build-rejected 0 "client_rc=$crc error=$err"
else
  verdict ab-notime-build-rejected 1 "client_rc=$crc error=$err"
fi

# 4. Client certificate issued by an untrusted second CA: the server
#    must reject the handshake.
PORT=$((PORT + 1))
start_server $B $M/server-ec-chain.pem $M/server-ec-key.pem $M/ca.pem neg4-srv.log
echo 'rogue client' | $B client localhost:$PORT -CA $M/ca.pem \
  -cert $M/client-rogue-chain.pem -key $M/client-rogue-key.pem > neg4-cli.log 2>&1
crc=$?
sleep 1
kill $SRVPID 2>/dev/null; wait $SRVPID 2>/dev/null
err=$(cat neg4-cli.log neg4-srv.log | grep -o "BR_ERR_[A-Z0-9_]*" | head -1)
if [ $crc -ne 0 ]; then
  verdict neg-client-rogue-ca 0 "client_rc=$crc error=$err"
else
  verdict neg-client-rogue-ca 1 "client_rc=0 (handshake unexpectedly succeeded)"
fi

# 5. Server certificate issued by the untrusted second CA: the client
#    must reject it.
PORT=$((PORT + 1))
start_server $B $M/server-rogue-chain.pem $M/server-rogue-key.pem $M/ca.pem neg5-srv.log
echo 'hi' | $B client localhost:$PORT -CA $M/ca.pem \
  -cert $M/client-ec-chain.pem -key $M/client-ec-key.pem > neg5-cli.log 2>&1
crc=$?
kill $SRVPID 2>/dev/null; wait $SRVPID 2>/dev/null
err=$(grep -o "BR_ERR_[A-Z0-9_]*" neg5-cli.log | head -1)
if [ $crc -ne 0 ]; then
  verdict neg-server-rogue-ca 0 "client_rc=$crc error=$err"
else
  verdict neg-server-rogue-ca 1 "client_rc=0 (handshake unexpectedly succeeded)"
fi

# 6. Expired server certificate (validity 2020-2021, issued by the
#    trusted CA): the client must reject it as expired.
PORT=$((PORT + 1))
start_server $B $M/server-expired-chain.pem $M/server-expired-key.pem $M/ca.pem neg6-srv.log
echo 'hi' | $B client localhost:$PORT -CA $M/ca.pem \
  -cert $M/client-ec-chain.pem -key $M/client-ec-key.pem > neg6-cli.log 2>&1
crc=$?
kill $SRVPID 2>/dev/null; wait $SRVPID 2>/dev/null
err=$(grep -o "BR_ERR_[A-Z0-9_]*" neg6-cli.log | head -1)
if [ $crc -ne 0 ]; then
  verdict neg-server-expired 0 "client_rc=$crc error=$err"
else
  verdict neg-server-expired 1 "client_rc=0 (handshake unexpectedly succeeded)"
fi

# 7. Server certificate for a different host name (wrong.example),
#    presented to a client connecting to localhost: must be rejected.
PORT=$((PORT + 1))
start_server $B $M/server-wronghost-chain.pem $M/server-wronghost-key.pem $M/ca.pem neg7-srv.log
echo 'hi' | $B client localhost:$PORT -CA $M/ca.pem \
  -cert $M/client-ec-chain.pem -key $M/client-ec-key.pem > neg7-cli.log 2>&1
crc=$?
kill $SRVPID 2>/dev/null; wait $SRVPID 2>/dev/null
err=$(grep -o "BR_ERR_[A-Z0-9_]*" neg7-cli.log | head -1)
if [ $crc -ne 0 ]; then
  verdict neg-server-wrong-hostname 0 "client_rc=$crc error=$err"
else
  verdict neg-server-wrong-hostname 1 "client_rc=0 (handshake unexpectedly succeeded)"
fi

echo "NEG-SUMMARY: total=$TOTAL pass=$PASSED fail=$((TOTAL - PASSED))"
