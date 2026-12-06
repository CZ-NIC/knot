/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <sys/un.h>

#include "contrib/sockaddr.h"
#include "libknot/quic/tls_common.h"
#include "knot/zone/notify-target.h"

knot_dynarray_define(notify_target, notify_target_t, DYNARRAY_VISIBILITY_NORMAL);

uint64_t notify_remote_id(conf_val_t *id)
{
	conf_val(id);
	return SipHash24_Key0(id->data, id->len);
}

SIPHASH_CTX notify_hash_begin(uint64_t seed)
{
	SIPHASH_CTX ctx;
	SIPHASH_KEY key = { seed, 0 };
	SipHash24_Init(&ctx, &key);
	return ctx;
}

static notify_target_t notify_remote_hash(conf_t *conf, conf_val_t *id, const conf_remote_t *remote)
{
	SIPHASH_CTX ctx = notify_hash_begin(0);
	SipHash24_Update(&ctx, id->data, id->len);
	if (remote->tls || remote->quic) {
		uint64_t auth = knot_creds_peer_key(conf->notify_creds, remote->hostnames, remote->pins);
		SipHash24_Update(&ctx, &auth, sizeof(auth));
	}
	SipHash24_Update(&ctx, &remote->tls, sizeof(remote->tls));
	SipHash24_Update(&ctx, &remote->quic, sizeof(remote->quic));
	SipHash24_Update(&ctx, &remote->key.algorithm, sizeof(remote->key.algorithm));
	if (remote->key.name != NULL) {
		SipHash24_Update(&ctx, remote->key.name, knot_dname_size(remote->key.name));
	}
	SIPHASH_CTX peer = ctx;
	SipHash24_Update(&ctx, remote->key.secret.data, remote->key.secret.size);
	return (notify_target_t){ .id = notify_remote_id(id),
	                          .peer = SipHash24_End(&peer), .request = SipHash24_End(&ctx) };
}

int notify_rundir(conf_t *conf, char **rundir)
{
	conf_val_t val = conf_get(conf, C_SRV, C_RUNDIR);
	*rundir = NULL;
	if (val.code != KNOT_EOK && !conf_val_absent(val.code)) {
		return val.code;
	}
	*rundir = conf_abs_path(&val, NULL);
	return *rundir != NULL ? KNOT_EOK : KNOT_ENOMEM;
}

struct notify_remote notify_remote_init(conf_t *conf, conf_val_t *id)
{
	conf_val_t dst, via;
	conf_remote_t addr = conf_remote_init_txn(conf, &conf->read_txn, id, &dst, &via);
	if (addr.lookup_error != KNOT_EOK) {
		dst.code = addr.lookup_error;
	}
	return (struct notify_remote){ .conf = conf, .addr = addr, .key = notify_remote_hash(conf, id, &addr),
	                               .dst = dst,
	                               .inet4.cursor = via, .inet6.cursor = via, .local.cursor = via };
}

// An unrepresentable relative Unix path still occupies its place in the
// ordered program. Identify the intended path, never its truncated sockaddr.
static int hash_address(SIPHASH_CTX *ctx, const conf_val_t *val, const char *rundir,
                        const struct sockaddr_storage *addr)
{
	int ret = val->code;
	// conf_addr_alt reports expansion errors; yp_addr itself doesn't report
	// truncation if the configured Unix path was already too long.
	if (ret == KNOT_EOK && addr->ss_family == AF_UNIX &&
	    strlen((const char *)val->data + 1) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
		ret = KNOT_ESPACE;
	}
	if (ret == KNOT_EOK) {
		SipHash24_Update(ctx, addr, sockaddr_len(addr));
	} else {
		sa_family_t invalid = AF_UNSPEC;
		SipHash24_Update(ctx, &invalid, sizeof(invalid));
		SipHash24_Update(ctx, rundir, strlen(rundir) + 1);
		SipHash24_Update(ctx, val->data, val->len);
	}
	return ret;
}

bool notify_next_target(struct notify_remote *it, const char *rundir, notify_target_t *target)
{
	if (it->dst.code != KNOT_EOK) {
		return false;
	}
	conf_val(&it->dst);
	conf_val_t dst = it->dst;
	conf_val_next(&it->dst);
	conf_remote_t *addr = &it->addr;
	addr->addr = conf_addr_alt(&dst, rundir, NULL, addr->tls || addr->quic);
	// Each family advances through its own source addresses in destination order.
	sa_family_t family = addr->addr.ss_family;
	struct notify_via *via = family == AF_INET ? &it->inet4 : family == AF_INET6 ? &it->inet6 : &it->local;
	conf_remote_next_via(&via->cursor, family, rundir, &via->addr, &via->dev, &via->selected);
	addr->via = via->addr;
	addr->via_dev = via->dev;

	SIPHASH_CTX ctx = notify_hash_begin(it->key.peer);
	int dst_error = hash_address(&ctx, &dst, rundir, &addr->addr);
	int via_error = hash_address(&ctx, &via->selected, rundir, &addr->via);
	it->route_error = dst_error != KNOT_EOK ? dst_error : via_error;
	const char *dev = addr->via_dev != NULL ? addr->via_dev : "";
	SipHash24_Update(&ctx, dev, strlen(dev) + 1);
	SIPHASH_CTX peer = ctx;
	SipHash24_Update(&ctx, &it->key.request, sizeof(it->key.request));
	it->edns = query_edns_data_init(it->conf, addr, 0);
	uint16_t payload = it->edns.no_edns ? 0 : it->edns.max_payload;
	SipHash24_Update(&ctx, &payload, sizeof(payload));
	*target = (notify_target_t){ .id = it->key.id, .peer = SipHash24_End(&peer), .request = SipHash24_End(&ctx) };
	return true;
}

static int walk_policy(conf_t *conf, const knot_dname_t *name, notify_target_dynarray_t *targets,
                       notify_program_dynarray_t *programs, notify_program_cb visit, void *data, uint64_t *hash)
{
	conf_val_t notify = conf_zone_get(conf, C_NOTIFY, name);
	*hash = 0;
	if (notify.code != KNOT_EOK) {
		return conf_val_absent(notify.code) ? KNOT_EOK : notify.code;
	}
	char *rundir;
	int ret = notify_rundir(conf, &rundir);
	if (ret != KNOT_EOK) {
		return ret;
	}
	conf_mix_iter_t it;
	for (conf_mix_iter_init(conf, &notify, &it); it.id->code == KNOT_EOK; conf_mix_iter_next(&it)) {
		struct notify_remote remote = notify_remote_init(conf, it.id);
		if (conf_val_absent(remote.dst.code)) {
			continue;
		} else if (remote.dst.code != KNOT_EOK) {
			ret = remote.dst.code;
			goto done;
		}
		SIPHASH_CTX ctx = notify_hash_begin(remote.key.id);
		notify_target_t target;
		while (notify_next_target(&remote, rundir, &target)) {
			SipHash24_Update(&ctx, &target.request, sizeof(target.request));
			if (targets != NULL && notify_target_dynarray_add(targets, &target) == NULL) {
				ret = KNOT_ENOMEM;
				goto done;
			}
		}
		notify_program_t p = { .id = remote.key.id, .policy = SipHash24_End(&ctx) };
		*hash += p.policy;
		if (programs != NULL && notify_program_dynarray_add(programs, &p) == NULL) {
			ret = KNOT_ENOMEM;
			goto done;
		}
		if (visit != NULL && !visit(&p, it.id, data)) {
			ret = KNOT_ERROR;
			goto done;
		}
	}
	ret = it.id->code == KNOT_EOF ? KNOT_EOK : it.id->code;
done:
	free(rundir);
	return ret;
}

int notify_policy_capture(conf_t *conf, const knot_dname_t *name, notify_target_dynarray_t *targets,
                          notify_program_dynarray_t *programs, uint64_t *hash)
{
	uint64_t result;
	int ret = walk_policy(conf, name, targets, programs, NULL, NULL, &result);
	if (ret == KNOT_EOK) {
		*hash = result;
	} else {
		if (targets != NULL) {
			notify_target_dynarray_free(targets);
		}
		if (programs != NULL) {
			notify_program_dynarray_free(programs);
		}
	}
	return ret;
}

bool notify_policy_all(conf_t *conf, const knot_dname_t *name, notify_program_cb predicate, void *ctx)
{
	uint64_t unused = 0;
	return walk_policy(conf, name, NULL, NULL, predicate, ctx, &unused) == KNOT_EOK;
}
