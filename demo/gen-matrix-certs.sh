#!/bin/sh
# Generate the certificate set for the TLS matrix / negative tests
# (run-tls-matrix.sh, run-negative-tests.sh). Run on the host; the guest
# only receives the resulting .pem files under demo/matrix/.
#
# Set:
#   ca.pem                 demo CA (EC P-256) - the trusted root
#   ca2.pem                a second CA (EC P-256) - never trusted
#   server-ec-*            EC server cert for localhost, signed by ca
#   server-rsa-*           RSA-2048 server cert for localhost, signed by ca
#   client-ec-*            EC client cert, signed by ca
#   client-rsa-*           RSA-2048 client cert, signed by ca
#   client-rogue-*         EC client cert signed by ca2 (untrusted issuer)
#   server-rogue-*         EC server cert for localhost signed by ca2
#   server-wronghost-*     EC server cert for wrong.example, signed by ca
#   server-expired-*       EC server cert for localhost, signed by ca,
#                          validity 2020-01-01..2021-01-01 (expired)
set -e
cd "$(dirname "$0")"
OUT=matrix
mkdir -p "$OUT"
cd "$OUT"

mkca() { # $1 = prefix, $2 = CN
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$1-key.pem" -out "$1.pem" -days 3650 -nodes -subj "/CN=$2"
}
sign() { # $1 = csr, $2 = ca prefix, $3 = out cert, $4 = san (may be empty), $5 = days
  if [ -n "$4" ]; then
    printf 'subjectAltName=%s\n' "$4" > _ext.txt
    openssl x509 -req -in "$1" -CA "$2.pem" -CAkey "$2-key.pem" -CAcreateserial \
      -out "$3" -days "$5" -extfile _ext.txt
    rm -f _ext.txt
  else
    openssl x509 -req -in "$1" -CA "$2.pem" -CAkey "$2-key.pem" -CAcreateserial \
      -out "$3" -days "$5"
  fi
}
eckey() { # $1 = prefix, $2 = CN
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$1-key.pem" -out "$1.csr" -nodes -subj "/CN=$2"
}
rsakey() { # $1 = prefix, $2 = CN
  openssl req -newkey rsa:2048 \
    -keyout "$1-key.pem" -out "$1.csr" -nodes -subj "/CN=$2"
}
chain() { cat "$1-cert.pem" "$2.pem" > "$1-chain.pem"; }

mkca ca  'BearSSL-QNX Demo CA'
mkca ca2 'Untrusted Second CA'

eckey  server-ec       localhost
sign   server-ec.csr ca server-ec-cert.pem 'DNS:localhost,IP:127.0.0.1' 825
chain  server-ec ca

rsakey server-rsa      localhost
sign   server-rsa.csr ca server-rsa-cert.pem 'DNS:localhost,IP:127.0.0.1' 825
chain  server-rsa ca

eckey  client-ec       qnx-client
sign   client-ec.csr ca client-ec-cert.pem '' 825
chain  client-ec ca

rsakey client-rsa      qnx-client-rsa
sign   client-rsa.csr ca client-rsa-cert.pem '' 825
chain  client-rsa ca

eckey  client-rogue    rogue-client
sign   client-rogue.csr ca2 client-rogue-cert.pem '' 825
chain  client-rogue ca2

eckey  server-rogue    localhost
sign   server-rogue.csr ca2 server-rogue-cert.pem 'DNS:localhost,IP:127.0.0.1' 825
chain  server-rogue ca2

eckey  server-wronghost wrong.example
sign   server-wronghost.csr ca server-wronghost-cert.pem 'DNS:wrong.example' 825
chain  server-wronghost ca

# Expired server cert: needs openssl ca for explicit start/end dates.
eckey  server-expired  localhost
mkdir -p cadb
touch cadb/index.txt
echo 1000 > cadb/serial
cat > ca.cnf <<'EOF'
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = ./cadb
database = $dir/index.txt
new_certs_dir = $dir
serial = $dir/serial
private_key = ./ca-key.pem
certificate = ./ca.pem
default_md = sha256
policy = policy_any
copy_extensions = none
[ policy_any ]
commonName = supplied
[ ext_server ]
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF
openssl ca -batch -config ca.cnf -extensions ext_server \
  -startdate 20200101000000Z -enddate 20210101000000Z \
  -in server-expired.csr -out server-expired-cert.pem
chain server-expired ca
rm -rf cadb ca.cnf

rm -f *.csr *.srl
echo "matrix certificates written to $(pwd)"
ls
