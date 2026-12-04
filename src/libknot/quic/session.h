/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#pragma once

#include <gnutls/gnutls.h>
#include <stdint.h>

#include "contrib/ucw/lists.h"
#include "libknot/quic/tls_common.h"

// Like knot_tls_session, but retains the installed credentials until connection teardown.
int tls_session_init(gnutls_session_t *session, struct knot_creds *creds,
                     gnutls_priority_t priority, knot_tls_flag_t flags,
                     struct knot_creds **installed);

// Private, in-memory ticket shared by TLS and QUIC. The address-keyed pool can
// receive a ticket from a pending handshake even after a credential rotation.
typedef struct knot_tls_session {
	node_t n;
	gnutls_datum_t tls_session;
	uint64_t auth;
	size_t quic_params_len; // Zero for TLS.
	uint8_t quic_params[];
} knot_tls_session_t;

static inline bool tls_ticket_matches(const void *ticket, uint64_t auth)
{
	const knot_tls_session_t *session = ticket;
	return session->quic_params_len == 0 && session->auth == auth;
}

static inline bool quic_ticket_matches(const void *ticket, uint64_t auth)
{
	const knot_tls_session_t *session = ticket;
	return session->quic_params_len != 0 && session->auth == auth;
}
