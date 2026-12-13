#!/bin/sh
# Run the TLS performance benchmark (bench-tls.c) and record the
# environment next to the numbers. Works on the host and in the guest.
#
# Usage: ./run-bench.sh /path/to/bench-tls [certdir] [iters] [bulk_mib]
#   certdir defaults to ./matrix next to this script.
set -e
BENCH=$1
CERTDIR=${2:-$(dirname "$0")/matrix}
ITERS=${3:-100}
BULK=${4:-32}
echo "BENCH-RUN date=$(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "BENCH-RUN uname=$(uname -a)"
echo "BENCH-RUN iters=$ITERS bulk_mib=$BULK certdir=$CERTDIR"
"$BENCH" "$CERTDIR" "$ITERS" "$BULK"
echo "BENCH-RUN done"
