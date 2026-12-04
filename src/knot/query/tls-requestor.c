/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <gnutls/gnutls.h>
#include <string.h>

#include "knot/query/tls-requestor.h"
#include "knot/query/requestor.h"
#include "libknot/error.h"
#include "libknot/quic/session.h"
#include "libknot/quic/tls.h"
#include "contrib/conn_pool.h"
#include "contrib/net.h"

#define TLS_LOG_PREFIX "TLS requestor"

// Observe writes, including the ClientHello. GnuTLS can fail locally before
// its first write, or reject the handshake after the peer has answered.
static ssize_t tls_push(gnutls_transport_ptr_t ptr, const giovec_t *iov, int count)
{
	knot_request_t *request = ptr;
	struct msghdr msg = { .msg_iov = (struct iovec *)iov, .msg_iovlen = count };
	return net_try_sendmsg(request->fd, &msg, &request->attempted);
}

int knot_tls_req_ctx_init(knot_request_t *request, bool *reused_fd, int io_timeout_ms)
{
	knot_tls_req_ctx_t *ctx = &request->tls_req_ctx;
	struct knot_creds *creds = knot_creds_init_peer(request->creds, request->hostnames, request->pins);
	if (creds == NULL) {
		return KNOT_ENOMEM;
	}

	// Use HS = 4x IO timeout, as the RMT IO timeout is usually high.
	ctx->ctx = knot_tls_ctx_new(creds, io_timeout_ms, 4 * io_timeout_ms,
	                            KNOT_TLS_CLIENT | KNOT_TLS_DNS | KNOT_TLS_EARLY_DATA);
	if (ctx->ctx == NULL) {
		knot_creds_free(creds);
		return KNOT_ENOMEM;
	}

	ctx->conn = knot_tls_conn_new(ctx->ctx, request->fd);
	if (ctx->conn == NULL) {
		knot_tls_req_ctx_deinit(ctx);
		return KNOT_ERROR;
	}

	gnutls_transport_set_ptr2(ctx->conn->session, (gnutls_transport_ptr_t)(intptr_t)request->fd, request);
	gnutls_transport_set_vec_push_function(ctx->conn->session, tls_push);

	intptr_t sessticket = conn_pool_get_ticket(global_sessticket_pool, &request->source, &request->remote,
	                                           tls_ticket_matches, knot_creds_hash(ctx->conn->session_creds));
	if (sessticket != CONN_POOL_FD_INVALID) {
		int ret = knot_tls_session_load(ctx->conn, (void *)sessticket);
		log_debug(TLS_LOG_PREFIX ", loading session %p", (void *)sessticket);
		if (ret != KNOT_EOK) {
			if (ret == KNOT_EINVAL) { // Incompatible ticket; load didn't consume it.
				global_sessticket_pool->close_cb(sessticket);
			}
		} else if (reused_fd != NULL) {
			*reused_fd = true;
		}
	}

	return KNOT_EOK;
}

void knot_tls_req_ctx_maint(knot_tls_req_ctx_t *ctx, struct knot_request *r)
{
	if (global_sessticket_pool != NULL &&
	    knot_tls_session_available(ctx->conn)) {
		void *sessticket = knot_tls_session_save(ctx->conn);
		if (sessticket != NULL && ctx->conn->ticket_lifetime > 0) {
			log_debug(TLS_LOG_PREFIX ", storing session %p, lifetime %u",
			          sessticket, ctx->conn->ticket_lifetime);
			intptr_t tofree = conn_pool_put(global_sessticket_pool, &r->source,
			                                &r->remote, NULL,
			                                knot_time() + ctx->conn->ticket_lifetime,
			                                (intptr_t)sessticket);
			global_sessticket_pool->close_cb(tofree);
		}
	}
}

void knot_tls_req_ctx_deinit(knot_tls_req_ctx_t *ctx)
{
	if (ctx != NULL) {
		knot_tls_conn_del(ctx->conn);
		if (ctx->ctx != NULL) {
			knot_creds_free(ctx->ctx->creds);
		}
		knot_tls_ctx_free(ctx->ctx);
		memset(ctx, 0, sizeof(*ctx));
	}
}
