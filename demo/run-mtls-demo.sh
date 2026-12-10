#!/bin/sh
# Mutual-TLS demo on QNX 8.0: brssl server requires a client certificate.
cd /data/bearssl/demo
B=/data/bearssl/build/brssl
echo "== starting brssl server on port 8443 (client certificate required) =="
$B server -p 8443 -cert server-chain.pem -key server-key.pem -CA ca.pem > server.log 2>&1 &
SRVPID=$!
sleep 3
echo "== client WITH a valid certificate =="
 (echo 'hello over mutual TLS'; sleep 3) | $B client localhost:8443 -CA ca.pem -cert client-chain.pem -key client-key.pem > client-ok.log 2>&1
echo "CLIENT_WITH_CERT_RC=$?"
cat client-ok.log
echo "== client WITHOUT a certificate (must be rejected) =="
echo 'should not get through' | $B client localhost:8443 -CA ca.pem > client-nocert.log 2>&1
echo "CLIENT_NO_CERT_RC=$?"
cat client-nocert.log
kill $SRVPID 2>/dev/null
echo "== server log =="
cat server.log
echo "== DEMO DONE =="
