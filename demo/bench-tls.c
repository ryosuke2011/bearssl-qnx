/*
 * bench-tls.c -- TLS performance benchmark for the BearSSL QNX 8.0 port.
 *
 * Measures, over loopback TCP on the machine it runs on:
 *   - full TLS 1.2 handshake latency (median of N runs)
 *   - resumed (session-ID) handshake latency (median of N runs)
 *   - bulk application-data throughput (one connection, M MiB,
 *     client -> server, timed until the server confirms receipt)
 * for two pinned cipher suites:
 *   - ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (EC P-256 server certificate)
 *   - ECDHE_RSA_WITH_AES_128_GCM_SHA256   (RSA-2048 server certificate)
 *
 * The server runs in a forked child process (one child per phase, so
 * the session cache lives exactly as long as the phase needs it); the
 * client drives it over 127.0.0.1. Certificates come from the matrix
 * set (see gen-matrix-certs.sh). Handshake time is measured on the
 * client with CLOCK_MONOTONIC, from just before connect() to just
 * after the handshake completes.
 *
 * Usage: bench-tls CERTDIR [handshake_iters] [bulk_mib]
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "bearssl.h"

static pid_t g_server_pid = -1;

static void
die(const char *msg)
{
	fprintf(stderr, "FATAL: %s\n", msg);
	if (g_server_pid > 0) {
		kill(g_server_pid, SIGKILL);
	}
	exit(1);
}

static void *
xmalloc(size_t len)
{
	void *p = malloc(len ? len : 1);
	if (p == NULL) {
		die("out of memory");
	}
	return p;
}

static unsigned char *
xblobdup(const unsigned char *src, size_t len)
{
	unsigned char *dst = xmalloc(len);
	memcpy(dst, src, len);
	return dst;
}

static double
now_s(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

/* ------------------------------------------------------------------ */
/* File and PEM helpers                                               */
/* ------------------------------------------------------------------ */

static unsigned char *
read_file(const char *path, size_t *out_len)
{
	FILE *f = fopen(path, "rb");
	if (f == NULL) {
		fprintf(stderr, "FATAL: cannot open %s: %s\n",
			path, strerror(errno));
		exit(1);
	}
	size_t cap = 8192, len = 0;
	unsigned char *buf = xmalloc(cap);
	for (;;) {
		if (len == cap) {
			cap *= 2;
			buf = realloc(buf, cap);
			if (buf == NULL) {
				die("out of memory");
			}
		}
		size_t r = fread(buf + len, 1, cap - len, f);
		if (r == 0) {
			break;
		}
		len += r;
	}
	fclose(f);
	*out_len = len;
	return buf;
}

typedef struct {
	unsigned char *buf;
	size_t len, cap;
} acc_t;

static void
acc_put(void *ctx, const void *src, size_t len)
{
	acc_t *a = ctx;
	if (a->len + len > a->cap) {
		size_t nc = (a->len + len) * 2 + 64;
		a->buf = realloc(a->buf, nc);
		if (a->buf == NULL) {
			die("out of memory");
		}
		a->cap = nc;
	}
	memcpy(a->buf + a->len, src, len);
	a->len += len;
}

/* Load every CERTIFICATE block of a PEM file as a BearSSL chain. */
static size_t
load_chain(const char *path, br_x509_certificate **out)
{
	size_t flen;
	unsigned char *fdata = read_file(path, &flen);
	br_pem_decoder_context pc;
	acc_t acc;
	br_x509_certificate *certs = NULL;
	size_t num = 0, cap = 0;
	int in_cert = 0;
	size_t idx;

	memset(&acc, 0, sizeof acc);
	br_pem_decoder_init(&pc);
	br_pem_decoder_setdest(&pc, acc_put, &acc);
	for (idx = 0; idx < flen; idx ++) {
		(void)br_pem_decoder_push(&pc, fdata + idx, 1);
		switch (br_pem_decoder_event(&pc)) {
		case BR_PEM_BEGIN_OBJ:
			in_cert = strcmp(br_pem_decoder_name(&pc),
				"CERTIFICATE") == 0;
			acc.len = 0;
			break;
		case BR_PEM_END_OBJ:
			if (in_cert && acc.len > 0) {
				if (num == cap) {
					cap = cap ? cap * 2 : 4;
					certs = realloc(certs,
						cap * sizeof *certs);
					if (certs == NULL) {
						die("out of memory");
					}
				}
				certs[num].data = xblobdup(acc.buf, acc.len);
				certs[num].data_len = acc.len;
				num ++;
			}
			in_cert = 0;
			break;
		case BR_PEM_ERROR:
			die("PEM decoding error");
		}
	}
	free(fdata);
	free(acc.buf);
	if (num == 0) {
		fprintf(stderr, "FATAL: no certificate in %s\n", path);
		exit(1);
	}
	*out = certs;
	return num;
}

/*
 * Extract the DER bytes of the first PEM object whose name matches
 * one of the given names. (This BearSSL revision's key decoder takes
 * DER only; PEM unwrapping is the caller's job, as in the brssl tool.)
 */
static unsigned char *
pem_extract(const char *path, const char *const *names, size_t n_names,
	size_t *out_len)
{
	size_t flen;
	unsigned char *fdata = read_file(path, &flen);
	br_pem_decoder_context pc;
	acc_t acc;
	int in_obj = 0;
	size_t idx, k;

	memset(&acc, 0, sizeof acc);
	br_pem_decoder_init(&pc);
	br_pem_decoder_setdest(&pc, acc_put, &acc);
	for (idx = 0; idx < flen; idx ++) {
		(void)br_pem_decoder_push(&pc, fdata + idx, 1);
		switch (br_pem_decoder_event(&pc)) {
		case BR_PEM_BEGIN_OBJ:
			in_obj = 0;
			for (k = 0; k < n_names; k ++) {
				if (strcmp(br_pem_decoder_name(&pc),
					names[k]) == 0) {
					in_obj = 1;
				}
			}
			acc.len = 0;
			break;
		case BR_PEM_END_OBJ:
			if (in_obj && acc.len > 0) {
				*out_len = acc.len;
				free(fdata);
				return acc.buf;
			}
			in_obj = 0;
			break;
		case BR_PEM_ERROR:
			die("PEM decoding error");
		}
	}
	fprintf(stderr, "FATAL: no matching PEM object in %s\n", path);
	exit(1);
}

/* Load a PEM private key (RSA or EC). Returns BR_KEYTYPE_*. */
static int
load_key(const char *path, br_rsa_private_key *rsa, br_ec_private_key *ec)
{
	static const char *const key_names[3] = {
		"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"
	};
	size_t dlen;
	unsigned char *der = pem_extract(path, key_names, 3, &dlen);
	br_skey_decoder_context kc;
	int ty;

	br_skey_decoder_init(&kc);
	br_skey_decoder_push(&kc, der, dlen);
	ty = br_skey_decoder_key_type(&kc);
	if (ty == BR_KEYTYPE_RSA) {
		const br_rsa_private_key *k = br_skey_decoder_get_rsa(&kc);
		rsa->n_bitlen = k->n_bitlen;
		rsa->p = xblobdup(k->p, k->plen);
		rsa->plen = k->plen;
		rsa->q = xblobdup(k->q, k->qlen);
		rsa->qlen = k->qlen;
		rsa->dp = xblobdup(k->dp, k->dplen);
		rsa->dplen = k->dplen;
		rsa->dq = xblobdup(k->dq, k->dqlen);
		rsa->dqlen = k->dqlen;
		rsa->iq = xblobdup(k->iq, k->iqlen);
		rsa->iqlen = k->iqlen;
	} else if (ty == BR_KEYTYPE_EC) {
		const br_ec_private_key *k = br_skey_decoder_get_ec(&kc);
		ec->curve = k->curve;
		ec->x = xblobdup(k->x, k->xlen);
		ec->xlen = k->xlen;
	} else {
		fprintf(stderr, "FATAL: no usable key in %s\n", path);
		exit(1);
	}
	free(der);
	return ty;
}

static void
dn_append(void *ctx, const void *src, size_t len)
{
	acc_put(ctx, src, len);
}

/* Build a trust anchor from the first certificate of a PEM file. */
static void
load_ta(const char *path, br_x509_trust_anchor *ta)
{
	br_x509_certificate *certs;
	size_t num = load_chain(path, &certs);
	br_x509_decoder_context dc;
	acc_t dn;
	br_x509_pkey *pk;

	memset(&dn, 0, sizeof dn);
	br_x509_decoder_init(&dc, dn_append, &dn);
	br_x509_decoder_push(&dc, certs[0].data, certs[0].data_len);
	pk = br_x509_decoder_get_pkey(&dc);
	if (pk == NULL) {
		die("cannot decode CA certificate");
	}
	ta->dn.data = dn.buf;
	ta->dn.len = dn.len;
	ta->flags = br_x509_decoder_isCA(&dc) ? BR_X509_TA_CA : 0;
	ta->pkey.key_type = pk->key_type;
	if (pk->key_type == BR_KEYTYPE_RSA) {
		ta->pkey.key.rsa.n = xblobdup(pk->key.rsa.n, pk->key.rsa.nlen);
		ta->pkey.key.rsa.nlen = pk->key.rsa.nlen;
		ta->pkey.key.rsa.e = xblobdup(pk->key.rsa.e, pk->key.rsa.elen);
		ta->pkey.key.rsa.elen = pk->key.rsa.elen;
	} else if (pk->key_type == BR_KEYTYPE_EC) {
		ta->pkey.key.ec.curve = pk->key.ec.curve;
		ta->pkey.key.ec.q = xblobdup(pk->key.ec.q, pk->key.ec.qlen);
		ta->pkey.key.ec.qlen = pk->key.ec.qlen;
	} else {
		die("unsupported CA key type");
	}
	(void)num;
}

/* ------------------------------------------------------------------ */
/* Engine <-> socket plumbing                                         */
/* ------------------------------------------------------------------ */

static int
flush_one(br_ssl_engine_context *eng, int fd)
{
	size_t len;
	unsigned char *b = br_ssl_engine_sendrec_buf(eng, &len);
	ssize_t w;
	if (len == 0) {
		return 0;
	}
	w = send(fd, b, len, 0);
	if (w <= 0) {
		return -1;
	}
	br_ssl_engine_sendrec_ack(eng, (size_t)w);
	return 0;
}

static int
recv_one(br_ssl_engine_context *eng, int fd)
{
	size_t len;
	unsigned char *b = br_ssl_engine_recvrec_buf(eng, &len);
	ssize_t r = recv(fd, b, len, 0);
	if (r <= 0) {
		return -1;
	}
	br_ssl_engine_recvrec_ack(eng, (size_t)r);
	return 0;
}

static int
engine_flush(br_ssl_engine_context *eng, int fd)
{
	br_ssl_engine_flush(eng, 0);
	while (br_ssl_engine_current_state(eng) & BR_SSL_SENDREC) {
		if (flush_one(eng, fd) < 0) {
			return -1;
		}
	}
	return 0;
}

static int
engine_handshake(br_ssl_engine_context *eng, int fd)
{
	for (;;) {
		unsigned st = br_ssl_engine_current_state(eng);
		if (st == BR_SSL_CLOSED) {
			return -1;
		}
		if (st & (BR_SSL_SENDAPP | BR_SSL_RECVAPP)) {
			return 0;
		}
		if (st & BR_SSL_SENDREC) {
			if (flush_one(eng, fd) < 0) {
				return -1;
			}
		} else if (st & BR_SSL_RECVREC) {
			if (recv_one(eng, fd) < 0) {
				return -1;
			}
		}
	}
}

/* ------------------------------------------------------------------ */
/* Server (forked child)                                              */
/* ------------------------------------------------------------------ */

/* This BearSSL revision fails reset() with BR_ERR_BAD_PARAM unless a
   real I/O buffer was set on the engine first (reset's internal
   set_buffer(NULL, 0, 0) only preserves an existing buffer). */
static unsigned char g_cli_iobuf[BR_SSL_BUFSIZE_BIDI];
static unsigned char g_srv_iobuf[BR_SSL_BUFSIZE_BIDI];
static br_x509_certificate *g_chain;
static size_t g_chain_num;
static int g_key_type;
static br_rsa_private_key g_rsa_key;
static br_ec_private_key g_ec_key;
static uint16_t g_suite;
static int g_bulk_mode;
static uint64_t g_bulk_bytes;
static unsigned char g_cache_store[65536];
static br_ssl_session_cache_lru g_cache;

static void
serve_conn(int fd)
{
	br_ssl_server_context sc;
	if (g_key_type == BR_KEYTYPE_EC) {
		/* The matrix CA is an EC key (see gen-matrix-certs.sh). */
		br_ssl_server_init_full_ec(&sc,
			g_chain, g_chain_num, BR_KEYTYPE_EC, &g_ec_key);
	} else {
		br_ssl_server_init_full_rsa(&sc,
			g_chain, g_chain_num, &g_rsa_key);
	}
	br_ssl_engine_set_suites(&sc.eng, &g_suite, 1);
	br_ssl_engine_set_buffer(&sc.eng,
		g_srv_iobuf, sizeof g_srv_iobuf, 1);
	br_ssl_server_set_cache(&sc, &g_cache.vtable);
	if (!br_ssl_server_reset(&sc)) {
		return;
	}
	if (engine_handshake(&sc.eng, fd) < 0) {
		return;
	}
	if (g_bulk_mode) {
		uint64_t got = 0;
		while (got < g_bulk_bytes) {
			unsigned st = br_ssl_engine_current_state(&sc.eng);
			if (st == BR_SSL_CLOSED) {
				return;
			}
			if (st & BR_SSL_RECVAPP) {
				size_t len;
				(void)br_ssl_engine_recvapp_buf(&sc.eng, &len);
				got += len;
				br_ssl_engine_recvapp_ack(&sc.eng, len);
			} else if (st & BR_SSL_SENDREC) {
				if (flush_one(&sc.eng, fd) < 0) {
					return;
				}
			} else if (st & BR_SSL_RECVREC) {
				if (recv_one(&sc.eng, fd) < 0) {
					return;
				}
			}
		}
		/* Confirm receipt with one application byte. */
		for (;;) {
			size_t len;
			unsigned char *b = br_ssl_engine_sendapp_buf(
				&sc.eng, &len);
			if (b != NULL && len > 0) {
				b[0] = 'D';
				br_ssl_engine_sendapp_ack(&sc.eng, 1);
				break;
			}
			if (flush_one(&sc.eng, fd) < 0) {
				return;
			}
		}
		(void)engine_flush(&sc.eng, fd);
	}
	br_ssl_engine_close(&sc.eng);
	(void)engine_flush(&sc.eng, fd);
}

static void
server_loop(int lfd, int max_conn)
{
	int n = 0;
	br_ssl_session_cache_lru_init(&g_cache,
		g_cache_store, sizeof g_cache_store);
	while (max_conn < 0 || n < max_conn) {
		int fd = accept(lfd, NULL, NULL);
		struct timeval tv;
		if (fd < 0) {
			if (errno == EINTR) {
				continue;
			}
			_exit(1);
		}
		tv.tv_sec = 120;
		tv.tv_usec = 0;
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
		setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
		serve_conn(fd);
		close(fd);
		n ++;
	}
	_exit(0);
}

static int g_port = 18777;

static void
start_server(int max_conn)
{
	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in sa;
	int one = 1;
	if (lfd < 0) {
		die("socket");
	}
	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	memset(&sa, 0, sizeof sa);
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(0x7F000001);
	for (;;) {
		g_port ++;
		if (g_port > 18877) {
			die("no free port");
		}
		sa.sin_port = htons((uint16_t)g_port);
		if (bind(lfd, (struct sockaddr *)&sa, sizeof sa) == 0) {
			break;
		}
		if (errno != EADDRINUSE) {
			die("bind");
		}
	}
	if (listen(lfd, 16) < 0) {
		die("listen");
	}
	fflush(NULL);
	g_server_pid = fork();
	if (g_server_pid < 0) {
		die("fork");
	}
	if (g_server_pid == 0) {
		/* The child must not hold the parent's stdout open
		   (that would keep pipes and redirected logs from ever
		   reaching EOF); its diagnostics go to a side file. */
		int efd = open("/tmp/bench-server-err.log",
			O_WRONLY | O_CREAT | O_APPEND, 0644);
		int nfd = open("/dev/null", O_WRONLY);
		if (nfd >= 0) {
			dup2(nfd, STDOUT_FILENO);
		}
		if (efd >= 0) {
			dup2(efd, STDERR_FILENO);
		}
		server_loop(lfd, max_conn);
		_exit(0);
	}
	close(lfd);
	/* Give the child a moment to reach accept(). */
	{
		struct timespec ts;
		ts.tv_sec = 0;
		ts.tv_nsec = 100000000;
		nanosleep(&ts, NULL);
	}
}

static void
stop_server(void)
{
	if (g_server_pid > 0) {
		kill(g_server_pid, SIGTERM);
		(void)waitpid(g_server_pid, NULL, 0);
		g_server_pid = -1;
	}
}

/* ------------------------------------------------------------------ */
/* Client                                                             */
/* ------------------------------------------------------------------ */

static br_x509_trust_anchor g_ta;
static uint32_t g_days, g_secs;

static int
connect_loopback(void)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in sa;
	struct timeval tv;
	if (fd < 0) {
		return -1;
	}
	tv.tv_sec = 120;
	tv.tv_usec = 0;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
	memset(&sa, 0, sizeof sa);
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(0x7F000001);
	sa.sin_port = htons((uint16_t)g_port);
	if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void
client_init(br_ssl_client_context *cc, br_x509_minimal_context *xc)
{
	br_x509_minimal_init_full(xc, &g_ta, 1);
	br_x509_minimal_set_time(xc, g_days, g_secs);
	br_ssl_client_init_full(cc, xc, &g_ta, 1);
	br_ssl_engine_set_suites(&cc->eng, &g_suite, 1);
	br_ssl_engine_set_buffer(&cc->eng,
		g_cli_iobuf, sizeof g_cli_iobuf, 1);
}

/*
 * One connection + handshake. If resume is 0 and saved != NULL, the
 * negotiated session parameters are stored into *saved. If resume is
 * non-zero, *saved is offered for resumption and *resumed_out reports
 * whether the server actually resumed (same session ID).
 * Returns handshake latency in milliseconds (connect() included),
 * or -1 on failure.
 */
static double
one_handshake(int resume, br_ssl_session_parameters *saved,
	int *resumed_out)
{
	int fd;
	br_x509_minimal_context xc;
	br_ssl_client_context cc;
	double t0, t1;
	br_ssl_session_parameters pp;

	t0 = now_s();
	fd = connect_loopback();
	if (fd < 0) {
	}
	client_init(&cc, &xc);
	if (resume) {
		br_ssl_engine_set_session_parameters(&cc.eng, saved);
	}
	if (!br_ssl_client_reset(&cc, "localhost", resume)) {
		close(fd);
		return -1;
	}
	if (engine_handshake(&cc.eng, fd) < 0) {
		close(fd);
		return -1;
	}
	t1 = now_s();
	br_ssl_engine_get_session_parameters(&cc.eng, &pp);
	if (resumed_out != NULL) {
		*resumed_out = resume
			&& pp.session_id_len == saved->session_id_len
			&& memcmp(pp.session_id, saved->session_id,
				pp.session_id_len) == 0;
	}
	if (!resume && saved != NULL) {
		*saved = pp;
	}
	br_ssl_engine_close(&cc.eng);
	(void)engine_flush(&cc.eng, fd);
	close(fd);
	return (t1 - t0) * 1000.0;
}

/* One bulk transfer; returns elapsed seconds or -1 on failure. */
static double
one_bulk(uint64_t total)
{
	static unsigned char payload[16384];
	int fd;
	br_x509_minimal_context xc;
	br_ssl_client_context cc;
	uint64_t sent = 0;
	size_t i;
	double t0, t1;

	for (i = 0; i < sizeof payload; i ++) {
		payload[i] = (unsigned char)(i * 31u + 7u);
	}
	fd = connect_loopback();
	if (fd < 0) {
	}
	client_init(&cc, &xc);
	if (!br_ssl_client_reset(&cc, "localhost", 0)) {
		close(fd);
		return -1;
	}
	if (engine_handshake(&cc.eng, fd) < 0) {
		close(fd);
		return -1;
	}
	t0 = now_s();
	while (sent < total) {
		unsigned st = br_ssl_engine_current_state(&cc.eng);
		if (st == BR_SSL_CLOSED) {
			close(fd);
			return -1;
		}
		if (st & BR_SSL_SENDAPP) {
			size_t len, n;
			unsigned char *b = br_ssl_engine_sendapp_buf(
				&cc.eng, &len);
			n = len;
			if (n > total - sent) {
				n = (size_t)(total - sent);
			}
			memcpy(b, payload, n);
			br_ssl_engine_sendapp_ack(&cc.eng, n);
			sent += n;
		} else if (st & BR_SSL_SENDREC) {
			if (flush_one(&cc.eng, fd) < 0) {
				close(fd);
				return -1;
			}
		} else if (st & BR_SSL_RECVREC) {
			if (recv_one(&cc.eng, fd) < 0) {
				close(fd);
				return -1;
			}
		}
	}
	if (engine_flush(&cc.eng, fd) < 0) {
		close(fd);
		return -1;
	}
	/* Wait for the server's receipt confirmation byte. */
	{
		size_t got = 0;
		while (got < 1) {
			unsigned st = br_ssl_engine_current_state(&cc.eng);
			if (st == BR_SSL_CLOSED) {
				close(fd);
				return -1;
			}
			if (st & BR_SSL_RECVAPP) {
				size_t len;
				(void)br_ssl_engine_recvapp_buf(&cc.eng, &len);
				br_ssl_engine_recvapp_ack(&cc.eng, len);
				got += len;
			} else if (st & BR_SSL_SENDREC) {
				if (flush_one(&cc.eng, fd) < 0) {
					close(fd);
					return -1;
				}
			} else if (st & BR_SSL_RECVREC) {
				if (recv_one(&cc.eng, fd) < 0) {
					close(fd);
					return -1;
				}
			}
		}
	}
	t1 = now_s();
	br_ssl_engine_close(&cc.eng);
	(void)engine_flush(&cc.eng, fd);
	close(fd);
	return t1 - t0;
}

/* ------------------------------------------------------------------ */
/* Statistics and main                                                */
/* ------------------------------------------------------------------ */

static int
cmp_double(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;
	return (x < y) ? -1 : (x > y) ? 1 : 0;
}

static void
report(const char *name, double *v, int n)
{
	double sum = 0;
	int i;
	qsort(v, (size_t)n, sizeof(double), cmp_double);
	for (i = 0; i < n; i ++) {
		sum += v[i];
	}
	printf("%s n=%d median_ms=%.3f min_ms=%.3f max_ms=%.3f mean_ms=%.3f\n",
		name, n, v[n / 2], v[0], v[n - 1], sum / n);
	fflush(stdout);
}

typedef struct {
	const char *name;
	const char *prefix;
	const char *key_desc;
	uint16_t suite;
	const char *suite_name;
} config_t;

int
main(int argc, char **argv)
{
	static const config_t configs[2] = {
		{ "ecdsa", "server-ec", "EC P-256",
			BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			"ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" },
		{ "rsa", "server-rsa", "RSA-2048",
			BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			"ECDHE_RSA_WITH_AES_128_GCM_SHA256" }
	};
	const char *dir;
	int iters, bulk_mib, ci;
	char path[1024];
	time_t now;

	if (argc < 2) {
		fprintf(stderr, "usage: bench-tls CERTDIR [iters] [bulk_mib]\n");
		return 1;
	}
	dir = argv[1];
	iters = (argc > 2) ? atoi(argv[2]) : 100;
	bulk_mib = (argc > 3) ? atoi(argv[3]) : 32;
	if (iters < 1 || bulk_mib < 1) {
		die("bad arguments");
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGPIPE, SIG_IGN);

	snprintf(path, sizeof path, "%s/ca.pem", dir);
	load_ta(path, &g_ta);
	now = time(NULL);
	g_days = (uint32_t)(now / 86400);
	g_secs = (uint32_t)(now % 86400);

	printf("BENCH certdir=%s iters=%d bulk_mib=%d\n", dir, iters, bulk_mib);
	for (ci = 0; ci < 2; ci ++) {
		const config_t *cfg = &configs[ci];
		double *full, *res;
		int i, nok, resumed_ok;
		br_ssl_session_parameters saved;
		double bt;

		snprintf(path, sizeof path, "%s/%s-chain.pem",
			dir, cfg->prefix);
		g_chain_num = load_chain(path, &g_chain);
		snprintf(path, sizeof path, "%s/%s-key.pem",
			dir, cfg->prefix);
		g_key_type = load_key(path, &g_rsa_key, &g_ec_key);
		g_suite = cfg->suite;
		printf("CONFIG name=%s suite=%s server_key=%s\n",
			cfg->name, cfg->suite_name, cfg->key_desc);
		fflush(stdout);

		/* Handshake phase: one server child for both benches,
		   so the session cache persists across them. */
		g_bulk_mode = 0;
		start_server(-1);
		for (i = 0; i < 3; i ++) {
			(void)one_handshake(0, NULL, NULL);
		}
		full = xmalloc(sizeof(double) * (size_t)iters);
		res = xmalloc(sizeof(double) * (size_t)iters);
		nok = 0;
		memset(&saved, 0, sizeof saved);
		for (i = 0; i < iters; i ++) {
			double d = one_handshake(0,
				(i == 0) ? &saved : NULL, NULL);
			if (d >= 0) {
				full[nok ++] = d;
			}
		}
		if (nok == 0) {
			die("all full handshakes failed");
		}
		report("FULL", full, nok);
		nok = 0;
		resumed_ok = 0;
		for (i = 0; i < iters; i ++) {
			int r = 0;
			double d = one_handshake(1, &saved, &r);
			if (d >= 0) {
				res[nok ++] = d;
				resumed_ok += r;
			}
		}
		if (nok == 0) {
			die("all resumed handshakes failed");
		}
		printf("RESUMED-OK resumed=%d of %d\n", resumed_ok, nok);
		report("RESUMED", res, nok);
		stop_server();

		/* Bulk phase: fresh server child expecting one conn. */
		g_bulk_mode = 1;
		g_bulk_bytes = (uint64_t)bulk_mib * 1048576u;
		start_server(1);
		bt = one_bulk(g_bulk_bytes);
		stop_server();
		if (bt < 0) {
			die("bulk transfer failed");
		}
		printf("BULK suite=%s bytes=%llu seconds=%.3f mib_per_s=%.2f\n",
			cfg->suite_name,
			(unsigned long long)g_bulk_bytes, bt,
			(double)bulk_mib / bt);
		fflush(stdout);
		free(full);
		free(res);
	}
	printf("BENCH-DONE\n");
	return 0;
}
