/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <assert.h>
#include <errno.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <tap/basic.h>
#include <tap/files.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>

#include "libknot/descriptor.h"
#include "libknot/errcode.h"
#include "libknot/quic/tls.h"
#ifdef ENABLE_QUIC
#include "knot/query/quic-requestor.h"
#endif
#include "knot/common/unreachable.h"
#include "knot/query/layer.h"
#include "knot/query/requestor.h"
#include "contrib/mempattern.h"
#include "contrib/net.h"
#include "contrib/sockaddr.h"
#include "contrib/ucw/mempool.h"

/* @note Purpose of this test is not to verify process_answer functionality,
 *       but simply if the requesting/receiving works, so mirror is okay. */
static int reset(knot_layer_t *ctx) { return KNOT_STATE_PRODUCE; }
static int begin(knot_layer_t *ctx, void *module_param) { return reset(ctx); }
static int finish(knot_layer_t *ctx) { return reset(ctx); }
static int in(knot_layer_t *ctx, knot_pkt_t *pkt) { return KNOT_STATE_DONE; }
static int out(knot_layer_t *ctx, knot_pkt_t *pkt) { return KNOT_STATE_CONSUME; }

static const int TIMEOUT = 2000;

// Setup calls must also execute in a package build with NDEBUG.
#define REQUIRE(expr) do { if (!(expr)) bail("failed: %s", #expr); } while (0)

/*! \brief Dummy answer processing module. */
const knot_layer_api_t dummy_module = {
        &begin, &reset, &finish, &in, &out
};

static void set_blocking_mode(int sock)
{
	int flags = fcntl(sock, F_GETFL);
	flags &= ~O_NONBLOCK;
	fcntl(sock, F_SETFL, flags);
}

static void *responder_thread(void *arg)
{
	int fd = *(int *)arg;

	set_blocking_mode(fd);
	uint8_t buf[KNOT_WIRE_MAX_PKTSIZE] = { 0 };
	while (true) {
		int client = accept(fd, NULL, NULL);
		if (client < 0) {
			break;
		}
		int len = net_dns_tcp_recv(client, buf, sizeof(buf), -1);
		if (len < KNOT_WIRE_HEADER_SIZE) {
			close(client);
			break;
		}
		knot_wire_set_qr(buf);
		net_dns_tcp_send(client, buf, len, -1);
		close(client);
	}

	return NULL;
}

/* Test implementations. */

static knot_request_t *make_query(knot_requestor_t *requestor,
                                  const struct sockaddr_storage *dst,
                                  const struct sockaddr_storage *src)
{
	knot_pkt_t *pkt = knot_pkt_new(NULL, KNOT_WIRE_MAX_PKTSIZE, requestor->mm);
	assert(pkt);
	static const knot_dname_t *root = (uint8_t *)"";
	knot_pkt_put_question(pkt, root, KNOT_CLASS_IN, KNOT_RRTYPE_SOA);

	knot_request_flag_t flags = KNOT_REQUEST_NONE;

	return knot_request_make_generic(requestor->mm, dst, src, NULL, pkt, NULL,
	                                 NULL, NULL, NULL, NULL, flags);
}

static void test_disconnected(knot_requestor_t *requestor,
                              const struct sockaddr_storage *dst,
                              const struct sockaddr_storage *src)
{
	knot_request_t *req = make_query(requestor, dst, src);
	int ret = knot_requestor_exec(requestor, req, TIMEOUT);
	/* ECONNREFUSED on FreeBSD, ETIMEOUT on NetBSD/OpenBSD/macOS. */
	ret = (ret == KNOT_ECONNREFUSED || ret == KNOT_ETIMEOUT) ? KNOT_ECONN : ret;
	is_int(KNOT_ECONN, ret, "requestor: disconnected/exec");
	ok(requestor->layer.flags & KNOT_REQUESTOR_ATTEMPTED, "a failed connection is a transport attempt");
	knot_request_free(req, requestor->mm);

	global_unreachables = knot_unreachables_init(60000);
	assert(global_unreachables != NULL);
	knot_unreachable_add(global_unreachables, dst, src, NULL);
	req = make_query(requestor, dst, src);
	is_int(KNOT_EUNREACH, knot_requestor_exec(requestor, req, TIMEOUT), "skip cached unreachable destination");
	ok(!(requestor->layer.flags & KNOT_REQUESTOR_ATTEMPTED), "a cache hit didn't attempt a connection");
	knot_request_free(req, requestor->mm);
	knot_unreachables_deinit(&global_unreachables);

	// Reuse the requestor. This time the OPT cannot fit in the query.
	req = make_query(requestor, dst, src);
	query_edns_data_t edns = { .max_payload = 1232 };
	req->edns = &edns;
	is_int(KNOT_EOK, knot_pkt_reserve(req->query, req->query->max_size - req->query->size), "reserve packet tail");
	is_int(KNOT_ESPACE, knot_requestor_exec(requestor, req, TIMEOUT), "cannot construct request");
	ok(!(requestor->layer.flags & KNOT_REQUESTOR_ATTEMPTED), "an unbuilt query never entered the transport");
	knot_request_free(req, requestor->mm);
}

static void test_unix(knot_requestor_t *requestor, knot_request_flag_t transport)
{
	char dir[] = "requestor.XXXXXX";
	REQUIRE(mkdtemp(dir) != NULL);
	char path[64];
	struct sockaddr_storage dst, src;
	snprintf(path, sizeof(path), "%s/absent", dir);
	sockaddr_set(&dst, AF_UNIX, path, 0);
	snprintf(path, sizeof(path), "%s/absent/source", dir);
	sockaddr_set(&src, AF_UNIX, path, 0);

	knot_request_t *req = make_query(requestor, &dst, NULL);
	req->flags |= transport;
	is_int(KNOT_ENOENT, knot_requestor_exec(requestor, req, TIMEOUT), "missing destination socket");
	ok(requestor->layer.flags & KNOT_REQUESTOR_ATTEMPTED, "ENOENT from UNIX connect is a transport attempt");
	knot_request_free(req, requestor->mm);
	req = make_query(requestor, &dst, &src);
	req->flags |= transport;
	is_int(KNOT_ENOENT, knot_requestor_exec(requestor, req, TIMEOUT), "missing source directory");
	ok(!(requestor->layer.flags & KNOT_REQUESTOR_ATTEMPTED), "ENOENT from UNIX bind never reached connect");
	knot_request_free(req, requestor->mm);

	// The socket exists, but its type is incompatible with this transport.
	bool stream = transport == KNOT_REQUEST_NONE;
	snprintf(path, sizeof(path), "%s/wrong-type", dir);
	sockaddr_set(&dst, AF_UNIX, path, 0);
	int other = net_bound_socket(stream ? SOCK_DGRAM : SOCK_STREAM, &dst, 0, 0, NULL);
	REQUIRE(other >= 0 && (stream || listen(other, 1) == 0));
	req = make_query(requestor, &dst, NULL);
	req->flags |= transport;
	ok(knot_requestor_exec(requestor, req, TIMEOUT) != KNOT_EOK, "Unix peer rejected the socket type");
	ok(requestor->layer.flags & KNOT_REQUESTOR_ATTEMPTED, "incompatible Unix listener was attempted");
	knot_request_free(req, requestor->mm);
	close(other);
	unlink(path);

	rmdir(dir);
}

#ifdef ENABLE_QUIC
static void test_quic(knot_requestor_t *requestor, struct sockaddr_storage dst)
{
	sockaddr_port_set(&dst, 0);
	int fd = net_bound_socket(SOCK_DGRAM, &dst, 0, 0, NULL);
	socklen_t len = sockaddr_len(&dst);
	REQUIRE(fd >= 0 && getsockname(fd, (struct sockaddr *)&dst, &len) == 0);
	// A connected UDP fd and an existing QUIC context do not prove a send.
	// At the stream limit, enqueue fails before the datagram callback runs.
	knot_request_t *req = make_query(requestor, &dst, NULL);
	req->flags |= KNOT_REQUEST_QUIC;
	req->fd = net_connected_socket(SOCK_DGRAM, &dst, NULL, NULL);
	assert(req->fd >= 0);
	knot_quic_conn_t full = { .streams_count = MAX_STREAMS_PER_CONN };
	knot_quic_reply_t reply = { .in_ctx = &full };
	req->quic_ctx = &reply;
	is_int(KNOT_NET_ESEND, knot_requestor_exec(requestor, req, TIMEOUT), "QUIC stream queue full");
	uint8_t buf[2048] = { 0 };
	ok(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK),
	   "no QUIC datagram was sent");
	ok(!(requestor->layer.flags & KNOT_REQUESTOR_ATTEMPTED), "local QUIC failure didn't attempt delivery");
	req->quic_ctx = NULL;
	knot_request_free(req, requestor->mm);

	// Exercise the first send, not just setup: the connected datagram
	// socket is out of local send space before QUIC can write its Initial.
	int pair[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
	REQUIRE(fcntl(pair[0], F_SETFL, O_NONBLOCK) == 0);
	while (send(pair[0], "x", 1, 0) == 1) {}
	REQUIRE(errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS);
	req = make_query(requestor, &dst, &dst);
	req->flags |= KNOT_REQUEST_QUIC;
	req->fd = pair[0];
	ok(knot_qreq_connect(req, NULL, 200) != KNOT_EOK, "first QUIC write blocked locally");
	ok(!req->attempted, "a locally rejected datagram is not an attempt");
	knot_request_free(req, requestor->mm);
	close(pair[1]);

	req = make_query(requestor, &dst, NULL);
	req->flags |= KNOT_REQUEST_QUIC;
	ok(knot_requestor_exec(requestor, req, 200) != KNOT_EOK, "unanswered QUIC handshake");
	ok(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) >= 1200, "peer received a QUIC Initial");
	ok(requestor->layer.flags & KNOT_REQUESTOR_ATTEMPTED, "a failed handshake that sent a datagram counts");
	knot_request_free(req, requestor->mm);
	close(fd);
}
#endif

// Backpressure on an established stream is not a connect timeout. Fill it
// with known bytes and check that none of this query reached the other end.
static void test_blocked_stream(knot_requestor_t *requestor, const struct sockaddr_storage *dst)
{
	int pair[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	REQUIRE(fcntl(pair[0], F_SETFL, O_NONBLOCK) == 0);
	uint8_t buf[4096] = { 0 };
	ssize_t n, filled = 0;
	while ((n = send(pair[0], buf, sizeof(buf), 0)) > 0) {
		filled += n;
	}
	REQUIRE(filled > 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS));
	knot_request_t *req = make_query(requestor, dst, NULL);
	req->fd = pair[0];
	global_unreachables = knot_unreachables_init(60000);
	is_int(KNOT_ETIMEOUT, knot_requestor_exec(requestor, req, 100), "established stream send timed out");
	ok(!(requestor->layer.flags & KNOT_REQUESTOR_ATTEMPTED), "no destination attempt on local send timeout");
	ok(!knot_unreachable_is(global_unreachables, dst, &req->source, NULL), "backpressure didn't blacklist peer");
	knot_unreachables_deinit(&global_unreachables);
	knot_request_free(req, requestor->mm);
	ssize_t received = 0;
	while ((n = recv(pair[1], buf, sizeof(buf), 0)) > 0) {
		received += n;
	}
	ok(n == 0 && received == filled, "peer received only the prefilled bytes");
	close(pair[1]);
}

static int reject_client_hello(gnutls_session_t session, unsigned type, unsigned when,
                               unsigned incoming, const gnutls_datum_t *msg)
{
	return GNUTLS_E_USER_ERROR;
}

static void test_tls(knot_requestor_t *requestor, const struct sockaddr_storage *dst, int listener)
{
	set_blocking_mode(listener);
	for (int local = 0; local <= 1; local++) {
		knot_request_t *req = make_query(requestor, dst, NULL);
		req->flags |= KNOT_REQUEST_TLS;
		req->fd = net_connected_socket(SOCK_STREAM, dst, NULL, NULL);
		REQUIRE(req->fd >= 0);
		int peer = accept(listener, NULL, NULL);
		REQUIRE(peer >= 0);
		REQUIRE(knot_tls_req_ctx_init(req, NULL, TIMEOUT) == KNOT_EOK);
		if (local) {
			gnutls_handshake_set_hook_function(req->tls_req_ctx.conn->session, GNUTLS_HANDSHAKE_CLIENT_HELLO,
			                                   GNUTLS_HOOK_PRE, reject_client_hello);
		} else {
			const uint8_t alert[] = { 21, 3, 3, 0, 2, 2, 40 }; // fatal handshake_failure
			REQUIRE(send(peer, alert, sizeof(alert), 0) == sizeof(alert));
		}
		ok(knot_requestor_exec(requestor, req, TIMEOUT) != KNOT_EOK, "TLS handshake failed");
		uint8_t record;
		ssize_t len = recv(peer, &record, 1, MSG_DONTWAIT);
		if (local) {
			ok(len < 0 && (errno == EAGAIN || errno == EWOULDBLOCK), "local TLS error sent no bytes");
			ok(!(requestor->layer.flags & KNOT_REQUESTOR_ATTEMPTED), "open TCP is not a TLS attempt");
		} else {
			ok(len == 1 && record == 22, "peer received a TLS handshake record");
			ok(requestor->layer.flags & KNOT_REQUESTOR_ATTEMPTED, "a rejected ClientHello counts");
		}
		knot_request_free(req, requestor->mm);
		close(peer);
	}
}

static void test_connected(knot_requestor_t *requestor,
                           const struct sockaddr_storage *dst,
                           const struct sockaddr_storage *src)
{
	/* Enqueue packet. */
	knot_request_t *req = make_query(requestor, dst, src);
	int ret = knot_requestor_exec(requestor, req, TIMEOUT);
	is_int(KNOT_EOK, ret, "requestor: connected/exec");
	knot_request_free(req, requestor->mm);
}

static void *ticket_server(void *arg)
{
	knot_tls_conn_t *server = arg;
	REQUIRE(knot_tls_handshake(server, false) == KNOT_EOK);
	REQUIRE(knot_tls_send(server, "x", 1) == 1);
	return NULL;
}

static void test_tls_ticket(const char *key, struct knot_creds *publisher, const char *dir)
{
	// Use a real certificate file so its encoding can change without
	// regenerating a self-signed certificate.
	char cert[strlen(dir) + sizeof("/cert")];
	sprintf(cert, "%s/cert", dir);
	gnutls_x509_crt_t crt;
	gnutls_datum_t pem;
	REQUIRE(knot_creds_cert(publisher, &crt) == KNOT_EOK);
	REQUIRE(gnutls_x509_crt_export2(crt, GNUTLS_X509_FMT_PEM, &pem) == 0);
	gnutls_x509_crt_deinit(crt);
	FILE *file = fopen(cert, "w");
	REQUIRE(file != NULL && fwrite(pem.data, 1, pem.size, file) == pem.size);
	REQUIRE(fclose(file) == 0);
	gnutls_free(pem.data);
	REQUIRE(knot_creds_update(publisher, key, cert, NULL, false, -1, -1) == KNOT_EOK);
	knot_tls_ctx_t *srv = knot_tls_ctx_new(publisher, TIMEOUT, TIMEOUT, KNOT_TLS_SERVER | KNOT_TLS_EARLY_DATA);
	knot_tls_ctx_t *cli = knot_tls_ctx_new(publisher, TIMEOUT, TIMEOUT, KNOT_TLS_CLIENT | KNOT_TLS_EARLY_DATA);
	REQUIRE(srv != NULL && cli != NULL);
	int pair[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	knot_tls_conn_t *s = knot_tls_conn_new(srv, pair[0]);
	knot_tls_conn_t *c = knot_tls_conn_new(cli, pair[1]);
	REQUIRE(s != NULL && c != NULL);
	pthread_t thread;
	REQUIRE(pthread_create(&thread, NULL, ticket_server, s) == 0);
	REQUIRE(knot_tls_handshake(c, false) == KNOT_EOK);
	char response;
	REQUIRE(knot_tls_recv(c, &response, 1) == 1 && response == 'x');
	pthread_join(thread, NULL);

	file = fopen(cert, "a");
	REQUIRE(file != NULL && fputc('\n', file) != EOF && fclose(file) == 0);
	REQUIRE(knot_creds_update(publisher, key, cert, NULL, false, -1, -1) == KNOT_EOK);
	struct knot_creds *peer = knot_creds_init_peer(publisher, NULL, NULL);
	REQUIRE(peer != NULL);
	knot_tls_ctx_t *wrapped = knot_tls_ctx_new(peer, TIMEOUT, TIMEOUT, KNOT_TLS_CLIENT | KNOT_TLS_EARLY_DATA);
	REQUIRE(wrapped != NULL);
	knot_tls_conn_t *compatible = knot_tls_conn_new(wrapped, -1);
	char rotated[strlen(dir) + sizeof("/rotated")];
	sprintf(rotated, "%s/rotated", dir);
	REQUIRE(knot_creds_update(publisher, rotated, NULL, NULL, false, -1, -1) == KNOT_EOK);
	knot_tls_conn_t *different = knot_tls_conn_new(cli, -1);
	struct knot_tls_session *ticket = knot_tls_session_save(c);
	REQUIRE(ticket != NULL && compatible != NULL && different != NULL);
	int ret = knot_tls_session_load(different, ticket);
	is_int(KNOT_EINVAL, ret, "TLS ticket saved after rotation rejects the new identity");
	if (ret == KNOT_EINVAL) { // Rejected ticket is still caller-owned.
		is_int(KNOT_EOK, knot_tls_session_load(compatible, ticket),
		       "direct TLS ticket accepts an empty peer policy after PEM reformat");
	}
	knot_tls_conn_del(different);
	knot_tls_conn_del(compatible);
	knot_tls_conn_del(c);
	knot_tls_conn_del(s);
	close(pair[1]);
	close(pair[0]);
	knot_tls_ctx_free(wrapped);
	knot_creds_free(peer);
	knot_tls_ctx_free(cli);
	knot_tls_ctx_free(srv);
}

static void test_snapshot_hash(void)
{
	char *dir = test_mkdtemp();
	if (dir == NULL) {
		bail("creating credentials directory");
	}
	char key[strlen(dir) + sizeof("/key2")];
	sprintf(key, "%s/key1", dir);
	struct knot_creds *publisher;
	if (knot_creds_init(&publisher, key, NULL, NULL, false, -1, -1) != KNOT_EOK) {
		bail("creating self-signed certificate");
	}
	struct knot_creds *first = knot_creds_snapshot(publisher);
	uint64_t hash = knot_creds_hash(first);
	int ret = knot_creds_update(publisher, key, NULL, NULL, false, -1, -1);
	struct knot_creds *unchanged = knot_creds_snapshot(publisher);
	ok(ret == KNOT_EOK && unchanged == first, "generated key is cached on the first load");
	knot_creds_free(unchanged);
	sprintf(key, "%s/key2", dir);
	if (knot_creds_update(publisher, key, NULL, NULL, false, -1, -1) != KNOT_EOK) {
		bail("rotating certificate");
	}
	struct knot_creds *second = knot_creds_snapshot(publisher);
	test_tls_ticket(key, publisher, dir);
	knot_creds_free(publisher);
	ok(knot_creds_hash(second) != hash, "new credential snapshot has a different ticket identity");
	ok(knot_creds_hash(first) == hash, "pinned generation keeps its own ticket identity");
	knot_creds_free(second);
	knot_creds_free(first);
	test_rm_rf(dir);
	free(dir);
}

int main(int argc, char *argv[])
{
	plan_lazy();
	test_snapshot_hash();

	knot_mm_t mm;
	mm_ctx_mempool(&mm, MM_DEFAULT_BLKSIZE);

	/* Initialize requestor. */
	knot_requestor_t requestor;
	knot_requestor_init(&requestor, &dummy_module, NULL, &mm);

	/* Define endpoints. */
	struct sockaddr_storage client = { 0 };
	sockaddr_set(&client, AF_INET, "127.0.0.1", 0);
	struct sockaddr_storage server = { 0 };
	sockaddr_set(&server, AF_INET, "127.0.0.1", 0);

	/* Bind to random port. */
	int responder_fd = net_bound_socket(SOCK_STREAM, &server, 0, 0, NULL);
	assert(responder_fd >= 0);
	socklen_t addr_len = sockaddr_len(&server);
	int ret = getsockname(responder_fd, (struct sockaddr *)&server, &addr_len);
	ok(ret == 0, "check getsockname return");

	/* Test requestor in disconnected environment. */
	test_disconnected(&requestor, &server, &client);
	test_unix(&requestor, KNOT_REQUEST_NONE);
	test_unix(&requestor, KNOT_REQUEST_UDP);
	test_blocked_stream(&requestor, &server);
#ifdef ENABLE_QUIC
	test_unix(&requestor, KNOT_REQUEST_QUIC);
	test_quic(&requestor, server);
#endif

	/* Start responder. */
	ret = listen(responder_fd, 10);
	ok(ret == 0, "check listen return");
	test_tls(&requestor, &server, responder_fd);

	pthread_t thread;
	pthread_create(&thread, 0, responder_thread, &responder_fd);

	/* Test requestor in connected environment. */
	test_connected(&requestor, &server, &client);

	/* Terminate responder. */
	int conn = net_connected_socket(SOCK_STREAM, &server, NULL, NULL);
	assert(conn > 0);
	conn = net_dns_tcp_send(conn, (uint8_t *)"", 1, TIMEOUT);
	assert(conn > 0);
	pthread_join(thread, NULL);
	close(responder_fd);

	/* Cleanup. */
	mp_delete((struct mempool *)mm.ctx);

	return 0;
}
