import socket, ssl, threading, sys, datetime, os

# Enforcing TLS server for the interop test (see INTEROP-2026-12-14.md).
# Unlike `openssl s_server -Verify`, this server aborts the handshake
# when the client certificate is missing or fails verification
# (ssl.CERT_REQUIRED), which is what the negative cases need.
# Usage:
#   python3 demo/interop-server.py <ec-chain.pem> <ec-key.pem> \
#                                  <rsa-chain.pem> <rsa-key.pem>
# The server certificates must be issued by the matrix CA and carry a
# SAN the client can match (DNS name; BearSSL's minimal validator does
# not match iPAddress SANs). Listens on 18443 (EC) and 18444 (RSA).

M = os.path.join(os.path.dirname(os.path.abspath(__file__)), "matrix")
LOG = open(os.environ.get("INTEROP_SERVER_LOG", "/tmp/interop-server.log"), "a", buffering=1)

def log(msg):
    LOG.write("%s %s\n" % (datetime.datetime.now().isoformat(timespec="seconds"), msg))

def serve(port, cert, key, label):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(cafile=M + "/ca.pem")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", port))
    ls.listen(8)
    log("%s listening on %d" % (label, port))
    while True:
        try:
            raw, addr = ls.accept()
        except OSError:
            return
        def handle(raw=raw):
            try:
                conn = ctx.wrap_socket(raw, server_side=True)
            except ssl.SSLError as e:
                log("%s REJECT from %s: %s" % (label, addr, e))
                try: raw.close()
                except OSError: pass
                return
            peer = conn.getpeercert()
            subj = dict(x[0] for x in peer.get("subject", ())) if peer else {}
            data = b""
            try:
                while b"\n" not in data and len(data) < 4096:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                conn.sendall(b"ok\n")
            except ssl.SSLError as e:
                log("%s ERROR after handshake: %s" % (label, e))
            log("%s ACCEPT cipher=%s peerCN=%s data=%r" % (
                label, conn.cipher()[0] if conn.cipher() else "?",
                subj.get("commonName"), data[:40]))
            try:
                conn.settimeout(5)
                conn.unwrap()
            except (ssl.SSLError, OSError):
                pass
            try: conn.close()
            except OSError: pass
        threading.Thread(target=handle, daemon=True).start()

EC_CHAIN, EC_KEY, RSA_CHAIN, RSA_KEY = sys.argv[1:5]
t1 = threading.Thread(target=serve, args=(18443, EC_CHAIN, EC_KEY, "EC"), daemon=True)
t2 = threading.Thread(target=serve, args=(18444, RSA_CHAIN, RSA_KEY, "RSA"), daemon=True)
t1.start(); t2.start()
log("strict servers starting")
try:
    t1.join()
except KeyboardInterrupt:
    pass
