/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#pragma once

#include "contrib/openbsd/siphash.h"
#include "knot/query/query.h"
#include "knot/zone/notify-ledger.h"

typedef struct {
	uint64_t id;        //!< Named remote, independent of addresses and settings.
	uint64_t peer;      //!< Individual endpoint within the remote.
	uint64_t request;   //!< Also includes EDNS and TSIG secret.
	uint8_t mark : 6;   //!< Scratch for in-place filtering; keep bytewise comparisons padding-free.
	uint8_t responder : 1; //!< This pass's terminal reply came from here, not just an earlier pass's.
	uint8_t partial : 1;    //!< Some requests lack individual attempt evidence before refusal/exhaustion.
	uint8_t by_name;    //!< The pending attempt may use this name's current routes.
	uint8_t name_only;  //!< Captured addresses are only placeholders for the name.
	uint8_t outcome;    //!< This pass's report for the name (notify_outcome_t).
	uint8_t visited;    //!< Transport was actually attempted with this request's settings.
	uint8_t reply;      //!< Endpoint reply retained on these routes (a retry may rebind).
	uint8_t wire_reply; //!< Reply to the exact request; only this can prove a changed program.
	uint8_t name_reply; //!< Strongest reply for the name, even after pruning its endpoint.
} notify_target_t;
knot_dynarray_declare(notify_target, notify_target_t, DYNARRAY_VISIBILITY_NORMAL, 2);

struct notify_via {
	conf_val_t cursor, selected;
	struct sockaddr_storage addr;
	const char *dev;
};

// One cursor supplies both the request to send and its identity. Policy capture,
// live reconciliation and the network worker must resolve address/via in the same order.
struct notify_remote {
	conf_t *conf;
	conf_remote_t addr;
	int route_error; //!< Failed to construct this route. Part of the policy, but never sent.
	query_edns_data_t edns; //!< Parameters for the current address, shared by fingerprint and sender.
	notify_target_t key;
	conf_val_t dst;
	struct notify_via inet4, inet6, local;
};

uint64_t notify_remote_id(conf_val_t *id);
int notify_rundir(conf_t *conf, char **rundir);
struct notify_remote notify_remote_init(conf_t *conf, conf_val_t *id);
bool notify_next_target(struct notify_remote *it, const char *rundir, notify_target_t *target);
SIPHASH_CTX notify_hash_begin(uint64_t seed);

/*! Expand effective recipients without consulting delivery history. Each name contributes one ordered
 *  program to the hash. Optional output arrays must be empty on entry; no partial policy on error. */
int notify_policy_capture(conf_t *conf, const knot_dname_t *name, notify_target_dynarray_t *targets,
                          notify_program_dynarray_t *programs, uint64_t *hash);
static inline int zone_notify_targets_hash(conf_t *conf, const knot_dname_t *name, uint64_t *hash)
{
	return notify_policy_capture(conf, name, NULL, NULL, hash);
}

typedef bool (*notify_program_cb)(const notify_program_t *p, conf_val_t *id, void *ctx);
/*! Check effective programs without allocating recipient storage. */
bool notify_policy_all(conf_t *conf, const knot_dname_t *name, notify_program_cb predicate, void *ctx);
