#!/bin/sh
# Generate the demo CA + server/client certificates (EC P-256) with OpenSSL.
# Run on the host; the guest only receives the resulting .pem files.
set -e
cd "$(dirname "$0")"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout ca-key.pem -out ca.pem -days 3650 -nodes -subj '/CN=BearSSL-QNX Demo CA'
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout server-key.pem -out server.csr -nodes -subj '/CN=localhost'
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > server-ext.txt
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
  -out server-cert.pem -days 825 -extfile server-ext.txt
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout client-key.pem -out client.csr -nodes -subj '/CN=qnx-client'
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
  -out client-cert.pem -days 825
cat server-cert.pem ca.pem > server-chain.pem
cat client-cert.pem ca.pem > client-chain.pem
rm -f *.csr *.srl *-ext.txt ca-key.pem
echo "demo certificates written to $(pwd)"
