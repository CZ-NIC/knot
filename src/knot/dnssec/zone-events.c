/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <assert.h>

#include "libknot/libknot.h"
#include "knot/conf/conf.h"
#include "knot/common/dbus.h"
#include "knot/common/log.h"
#include "knot/dnssec/key-events.h"
#include "knot/dnssec/key_records.h"
#include "knot/dnssec/policy.h"
#include "knot/dnssec/zone-events.h"
#include "knot/dnssec/zone-keys.h"
#include "knot/dnssec/zone-nsec.h"
#include "knot/dnssec/zone-sign.h"
#include "knot/zone/adjust.h"
#include "knot/zone/digest.h"

static knot_time_t schedule_next(kdnssec_ctx_t *kctx, const zone_keyset_t *keyset,
				 knot_time_t keys_expire, knot_time_t rrsigs_expire)
{
	knot_time_t rrsigs_refresh = knot_time_add(rrsigs_expire, -(knot_timediff_t)kctx->policy->rrsig_refresh_before);
	knot_time_t zone_refresh = knot_time_min(keys_expire, rrsigs_refresh);

	knot_time_t dnskey_update = knot_get_next_zone_key_event(keyset);
	knot_time_t next = knot_time_min(zone_refresh, dnskey_update);

	return next;
}

static int generate_salt(dnssec_binary_t *salt, uint16_t length)
{
	assert(salt);
	dnssec_binary_t new_salt = { 0 };

	if (length > 0) {
		int r = dnssec_binary_alloc(&new_salt, length);
		if (r != KNOT_EOK) {
			return r;
		}

		r = dnssec_random_binary(&new_salt);
		if (r != KNOT_EOK) {
			dnssec_binary_free(&new_salt);
			return r;
		}
	}

	dnssec_binary_free(salt);
	*salt = new_salt;

	return KNOT_EOK;
}

int knot_dnssec_nsec3resalt(kdnssec_ctx_t *ctx, bool soa_rrsigs_ok,
                            knot_time_t *salt_changed, knot_time_t *when_resalt)
{
	int ret = KNOT_EOK;

	if (!ctx->policy->nsec3_enabled) {
		return KNOT_EOK;
	}

	if (ctx->policy->nsec3_salt_lifetime < 0 && !soa_rrsigs_ok) {
		*when_resalt = ctx->now;
	} else if (ctx->zone->nsec3_salt.size != ctx->policy->nsec3_salt_length || ctx->zone->nsec3_salt_created == 0) {
		*when_resalt = ctx->now;
	} else if (knot_time_cmp(ctx->now, ctx->zone->nsec3_salt_created) < 0) {
		return KNOT_EINVAL;
	} else if (ctx->policy->nsec3_salt_lifetime > 0) {
		*when_resalt = knot_time_plus(ctx->zone->nsec3_salt_created, ctx->policy->nsec3_salt_lifetime);
	}

	if (knot_time_cmp(*when_resalt, ctx->now) <= 0) {
		if (ctx->policy->nsec3_salt_length == 0) {
			ctx->zone->nsec3_salt.size = 0;
			ctx->zone->nsec3_salt_created = ctx->now;
			*salt_changed = ctx->now;
			*when_resalt = 0;
			return kdnssec_ctx_commit(ctx);
		}

		ret = generate_salt(&ctx->zone->nsec3_salt, ctx->policy->nsec3_salt_length);
		if (ret == KNOT_EOK) {
			ctx->zone->nsec3_salt_created = ctx->now;
			ret = kdnssec_ctx_commit(ctx);
			*salt_changed = ctx->now;
			*when_resalt = 0;
		}
		// continue to planning next resalt even if NOK
		if (ctx->policy->nsec3_salt_lifetime > 0) {
			*when_resalt = knot_time_plus(ctx->now, ctx->policy->nsec3_salt_lifetime);
		}
	}

	return ret;
}

static int check_offline_records(kdnssec_ctx_t *ctx)
{
	if (!ctx->policy->offline_ksk) {
		return KNOT_EOK;
	}

	if (ctx->offline_records.dnskey.rrs.count == 0 ||
	    ctx->offline_records.rrsig.rrs.count == 0) {
		log_zone_error(ctx->zone->dname,
		               "DNSSEC, no offline KSK records available");
		return KNOT_ENOENT;
	}

	int ret;
	knot_time_t last;
	if (ctx->offline_next_time == 0) {
		log_zone_warning(ctx->zone->dname,
		                 "DNSSEC, using last offline KSK records available, "
		                 "import new SKR before RRSIGs expire");
	} else if ((ret = key_records_last_timestamp(ctx, &last)) != KNOT_EOK) {
		log_zone_error(ctx->zone->dname,
		               "DNSSEC, failed to load offline KSK records (%s)",
		               knot_strerror(ret));
	} else if (knot_time_diff(last, ctx->now) < 7 * 24 * 3600) {
		log_zone_notice(ctx->zone->dname,
		                "DNSSEC, having offline KSK records for less than "
		                "a week, import new SKR");
	}

	return KNOT_EOK;
}

int knot_dnssec_zone_sign(zone_update_t *update,
                          conf_t *conf,
                          zone_sign_flags_t flags,
                          zone_sign_roll_flags_t roll_flags,
                          knot_time_t adjust_now,
                          zone_sign_reschedule_t *reschedule)
{
	if (!update || !reschedule) {
		return KNOT_EINVAL;
	}

	const knot_dname_t *zone_name = update->new_cont->apex->owner;
	kdnssec_ctx_t ctx = { 0 };
	zone_keyset_t keyset = { 0 };

	zone_unset_flag(update->zone, ZONE_LAST_SIGN_OK);

	int result = kdnssec_ctx_init(conf, &ctx, zone_name, zone_kaspdb(update->zone), NULL);
	if (result != KNOT_EOK) {
		log_zone_error(zone_name, "DNSSEC, failed to initialize signing context (%s)",
		               knot_strerror(result));
		return result;
	}
	if (adjust_now) {
		ctx.now = adjust_now;
	}

	result = zone_adjust_contents(update->new_cont, adjust_cb_flags, adjust_cb_void,
	                              true, false, true, 1, update->a_ctx->node_ptrs);
	if (result != KNOT_EOK) {
		return result;
	}

	// update policy based on the zone content
	update_policy_from_zone(ctx.policy, update->new_cont);

	// perform key rollover if needed
	result = knot_dnssec_key_rollover(&ctx, roll_flags, reschedule);
	if (result != KNOT_EOK) {
		log_zone_error(zone_name, "DNSSEC, failed to update key set (%s)",
		               knot_strerror(result));
		goto done;
	}

	ctx.rrsig_drop_existing = flags & ZONE_SIGN_DROP_SIGNATURES;

	// create placeholder ZONEMD to be signed and later filled in
	// ...or remove it if zonemd_alg == ZONE_DIGEST_REMOVE
	// removing non-existent ZONEMD is ok
	conf_val_t val = conf_zone_get(conf, C_ZONEMD_GENERATE, zone_name);
	unsigned zonemd_alg = conf_opt(&val);
	val = conf_zone_get(conf, C_ZONEMD_SCHEME, zone_name);
	unsigned zonemd_scheme = conf_opt(&val);
	if (zonemd_alg != ZONE_DIGEST_NONE) {
		result = zone_update_add_digest(update, zonemd_alg, zonemd_scheme, true);
		if (result != KNOT_EOK) {
			log_zone_error(zone_name, "DNSSEC, failed to reserve dummy ZONEMD (%s)",
			               knot_strerror(result));
			goto done;
		}
	}

	uint32_t ms;
	if (zone_is_slave(conf, update->zone) && zone_get_master_serial(update->zone, &ms) == KNOT_ENOENT) {
		// zone had been XFRed before on-slave-signing turned on
		zone_set_master_serial(update->zone, zone_contents_serial(update->new_cont));
	}

	result = load_zone_keys(&ctx, &keyset, true, true);
	if (result != KNOT_EOK) {
		log_zone_error(zone_name, "DNSSEC, failed to load keys (%s)",
		               knot_strerror(result));
		goto done;
	}

	// perform nsec3resalt if pending
	if (roll_flags & KEY_ROLL_ALLOW_NSEC3RESALT) {
		bool issbaz = update->zone->contents == NULL
		            ? true /* dont perform opportunistic resalt upon cold start */
		            : is_soa_signed_by_all_zsks(&keyset, node_rdataset(update->zone->contents->apex, KNOT_RRTYPE_RRSIG));
		result = knot_dnssec_nsec3resalt(&ctx, issbaz, &reschedule->last_nsec3resalt, &reschedule->next_nsec3resalt);
		if (result != KNOT_EOK) {
			log_zone_error(zone_name, "DNSSEC, failed to update NSEC3 salt (%s)",
			               knot_strerror(result));
			goto done;
		}
	}

	log_zone_info(zone_name, "DNSSEC, signing started");

	result = knot_zone_sign_update_dnskeys(update, &keyset, &ctx);
	if (result != KNOT_EOK) {
		log_zone_error(zone_name, "DNSSEC, failed to update DNSKEY records (%s)",
			       knot_strerror(result));
		goto done;
	}

	result = knot_zone_create_nsec_chain(update, &ctx);
	if (result != KNOT_EOK) {
		log_zone_error(zone_name, "DNSSEC, failed to create NSEC%s chain (%s)",
		               ctx.policy->nsec3_enabled ? "3" : "",
		               knot_strerror(result));
		goto done;
	}

	result = check_offline_records(&ctx);
	if (result != KNOT_EOK) {
		goto done;
	}

	result = knot_zone_sign(update, &keyset, &ctx);
	if (result != KNOT_EOK) {
		log_zone_error(zone_name, "DNSSEC, failed to sign zone content (%s)",
		               knot_strerror(result));
		goto done;
	}

	// SOA finishing

	if (zone_update_no_change(update)) {
		log_zone_info(zone_name, "DNSSEC, zone is up-to-date");
		update->zone->zonefile.resigned = false;
		if (update->zone->contents != NULL) {
			/* In this case zone_update_commit() might roll-back the update,
			 * throwing off the correct update->new_cont->dnssec_expire.
			 * Therefore it's necessary to also set it in the live contents. */
			ATOMIC_SET(update->zone->contents->dnssec_expire, ctx.stats->expire);
		}
		goto done;
	} else {
		update->zone->zonefile.resigned = true;
	}

	if (!(flags & ZONE_SIGN_KEEP_SERIAL) && zone_update_to(update) == NULL) {
		result = zone_update_increment_soa(update, conf);
		if (result == KNOT_EOK) {
			result = knot_zone_sign_apex_rr(update, KNOT_RRTYPE_SOA, &keyset, &ctx);
		}
		if (result != KNOT_EOK) {
			log_zone_error(zone_name, "DNSSEC, failed to update SOA record (%s)",
				       knot_strerror(result));
			goto done;
		}
	}

	// fill in ZONEMD if desired
	// if (zonemd_alg == ZONE_DIGEST_REMOVE), ZONEMD was already removed above, so skip this
	if (zonemd_alg != ZONE_DIGEST_NONE && zonemd_alg != ZONE_DIGEST_REMOVE) {
		result = zone_update_add_digest(update, zonemd_alg, zonemd_scheme, false);
		if (result == KNOT_EOK) {
			result = knot_zone_sign_apex_rr(update, KNOT_RRTYPE_ZONEMD, &keyset, &ctx);
		}
		if (result != KNOT_EOK) {
			log_zone_error(zone_name, "DNSSEC, failed to update ZONEMD record (%s)",
			               knot_strerror(result));
			goto done;
		}
	}

	log_zone_info(zone_name, "DNSSEC, successfully signed, serial %u, new RRSIGs %zu",
	              zone_contents_serial(update->new_cont), ctx.stats->rrsig_count);

done:
	if (result == KNOT_EOK) {
		reschedule->next_sign = schedule_next(&ctx, &keyset, ctx.offline_next_time, ctx.stats->expire);
		reschedule->plan_dnskey_sync = ctx.policy->has_dnskey_sync;
		ATOMIC_SET(update->new_cont->dnssec_expire, ctx.stats->expire);
		update->flags |= UPDATE_SIGNED_FULL;
	} else {
		reschedule->next_sign = knot_dnssec_failover_delay(&ctx);
		knot_time_t sooner_than_failover = schedule_next(&ctx, &keyset, ctx.offline_next_time, ctx.stats->expire);
		if (sooner_than_failover > ctx.now /* also > 0 */ && sooner_than_failover < reschedule->next_sign) {
			reschedule->next_sign = sooner_than_failover;
		}
		reschedule->next_rollover = 0;
	}

	free_zone_keys(&keyset);
	kdnssec_ctx_deinit(&ctx);

	return result;
}

int knot_dnssec_sign_update(zone_update_t *update, conf_t *conf)
{
	if (update == NULL || conf == NULL) {
		return KNOT_EINVAL;
	}

	const knot_dname_t *zone_name = update->new_cont->apex->owner;
	kdnssec_ctx_t ctx = { 0 };
	zone_keyset_t keyset = { 0 };

	int result = kdnssec_ctx_init(conf, &ctx, zone_name, zone_kaspdb(update->zone), NULL);
	if (result != KNOT_EOK) {
		log_zone_error(zone_name, "DNSSEC, failed to initialize signing context (%s)",
		               knot_strerror(result));
		return result;
	}

	// just measure max TTL
	result = zone_adjust_update(update, adjust_cb_void, adjust_cb_void, true);
	if (result != KNOT_EOK) {
		goto done;
	}
	update_policy_from_zone(ctx.policy, update->new_cont);

	// create placeholder ZONEMD to be signed and later filled in
	// ...or remove it & its RRSIGs if zonemd_alg == ZONE_DIGEST_REMOVE
	// removing non-existent ZONEMD is ok
	conf_val_t val = conf_zone_get(conf, C_ZONEMD_GENERATE, zone_name);
	unsigned zonemd_alg = conf_opt(&val);
	val = conf_zone_get(conf, C_ZONEMD_SCHEME, zone_name);
	unsigned zonemd_scheme = conf_opt(&val);
	if (zonemd_alg != ZONE_DIGEST_NONE) {
		result = zone_update_add_digest(update, zonemd_alg, zonemd_scheme, true);
		if (result != KNOT_EOK) {
			log_zone_error(zone_name, "DNSSEC, failed to reserve dummy ZONEMD (%s)",
			               knot_strerror(result));
			goto done;
		}
	}

	result = load_zone_keys(&ctx, &keyset, false, false);
	if (result != KNOT_EOK) {
		log_zone_error(zone_name, "DNSSEC, failed to load keys (%s)",
		               knot_strerror(result));
		goto done;
	}

	if (zone_update_changes_dnskey(update)) {
		result = knot_zone_sign_update_dnskeys(update, &keyset, &ctx);
		if (result != KNOT_EOK) {
			log_zone_error(zone_name, "DNSSEC, failed to update DNSKEY records (%s)",
				       knot_strerror(result));
			goto done;
		}
	}

	result = zone_adjust_contents(update->new_cont, adjust_cb_flags, NULL,
	                              false, false, true, 1, update->a_ctx->node_ptrs);
	if (result != KNOT_EOK) {
		goto done;
	}

	result = check_offline_records(&ctx);
	if (result != KNOT_EOK) {
		goto done;
	}

	result = knot_zone_sign_update(update, &keyset, &ctx);
	if (result != KNOT_EOK) {
		log_zone_error(zone_name, "DNSSEC, failed to sign changeset (%s)",
		               knot_strerror(result));
		goto done;
	}

	result = knot_zone_fix_nsec_chain(update, &keyset, &ctx);
	if (result != KNOT_EOK) {
		log_zone_error(zone_name, "DNSSEC, failed to fix NSEC%s chain (%s)",
		               ctx.policy->nsec3_enabled ? "3" : "",
		               knot_strerror(result));
		goto done;
	}

	bool soa_changed = (knot_soa_serial(node_rdataset(update->zone->contents->apex, KNOT_RRTYPE_SOA)->rdata) !=
			    knot_soa_serial(node_rdataset(update->new_cont->apex, KNOT_RRTYPE_SOA)->rdata));

	if (zone_update_no_change(update) && !soa_changed) {
		log_zone_info(zone_name, "DNSSEC, zone is up-to-date");
		update->zone->zonefile.resigned = false;
		goto done;
	} else {
		update->zone->zonefile.resigned = true;
	}

	if (!soa_changed) {
		// incrementing SOA just of it has not been modified by the update
		result = zone_update_increment_soa(update, conf);
	}
	if (result == KNOT_EOK) {
		result = knot_zone_sign_apex_rr(update, KNOT_RRTYPE_SOA, &keyset, &ctx);
	}
	if (result != KNOT_EOK) {
		log_zone_error(zone_name, "DNSSEC, failed to update SOA record (%s)",
		               knot_strerror(result));
		goto done;
	}

	// fill in ZONEMD if desired
	// if (zonemd_alg == ZONE_DIGEST_REMOVE), ZONEMD was already removed above, so skip this
	if (zonemd_alg != ZONE_DIGEST_NONE && zonemd_alg != ZONE_DIGEST_REMOVE) {
		result = zone_update_add_digest(update, zonemd_alg, zonemd_scheme, false);
		if (result == KNOT_EOK) {
			result = knot_zone_sign_apex_rr(update, KNOT_RRTYPE_ZONEMD, &keyset, &ctx);
		}
		if (result != KNOT_EOK) {
			log_zone_error(zone_name, "DNSSEC, failed to update ZONEMD record (%s)",
			               knot_strerror(result));
			goto done;
		}
	}

	log_zone_info(zone_name, "DNSSEC, incrementally signed, serial %u, new RRSIGs %zu",
	              zone_contents_serial(update->new_cont), ctx.stats->rrsig_count);
	if (!zone_get_flag(update->zone, ZONE_LAST_SIGN_OK, false)) {
		log_zone_warning(zone_name, "DNSSEC, previous signing had failed");
	}

done:
	if (result == KNOT_EOK) {
		knot_time_t next = knot_time_min(ctx.offline_next_time, ctx.stats->expire);
		// NOTE: this is usually NOOP since signing planned earlier
		zone_events_schedule_at(update->zone, ZONE_EVENT_DNSSEC, (time_t)(next ? next : -1));
		if (ctx.policy->has_dnskey_sync) {
			unsigned jitter = dnskey_sync_jitter(conf, update->zone);
			zone_events_schedule_at(update->zone, ZONE_EVENT_DNSKEY_SYNC,
			                        time(NULL) + jitter);
		}
		ATOMIC_SET(update->new_cont->dnssec_expire,
		           (uint64_t)knot_time_min(ATOMIC_GET(update->zone->contents->dnssec_expire),
		                                   ctx.stats->expire));
	}

	free_zone_keys(&keyset);
	kdnssec_ctx_deinit(&ctx);

	return result;
}

knot_time_t knot_dnssec_failover_delay(const kdnssec_ctx_t *ctx)
{
	if (ctx->policy == NULL) {
		return ctx->now + 3600; // failed before allocating ctx->policy, use default
	} else {
		return ctx->now + ctx->policy->rrsig_prerefresh;
	}
}

static void log_validation_error(zone_update_t *update, const char *msg_valid,
                                 int ret, bool warning)
{
	unsigned level = warning ? LOG_WARNING : LOG_ERR;

	log_fmt_zone(level, LOG_SOURCE_ZONE, update->zone->name, NULL,
	             "DNSSEC, %svalidation failed (%s)", msg_valid, knot_strerror(ret));

	char type_str[16];
	knot_dname_txt_storage_t name_str;
	if (knot_dname_to_str(name_str, update->validation_hint.node, sizeof(name_str)) != NULL &&
	    knot_rrtype_to_string(update->validation_hint.rrtype, type_str, sizeof(type_str)) >= 0) {
		log_fmt_zone(level, LOG_SOURCE_ZONE, update->zone->name, NULL,
		             "DNSSEC, validation hint: %s %s", name_str, type_str);
	}
}

int knot_dnssec_validate_zone(zone_update_t *update, validation_conf_t *val_conf)
{
	if (val_conf == NULL || (val_conf->conf == NULL && val_conf->log_plan)) {
		return KNOT_EINVAL;
	}

	kdnssec_ctx_t ctx = { 0 };
	int ret = kdnssec_validation_ctx(val_conf->conf, &ctx, update->new_cont,
	                                 val_conf->threads);
	if (ret != KNOT_EOK) {
		goto end;
	}
	if (val_conf->now != 0) {
		ctx.now = val_conf->now;
	}
	if (val_conf->no_skip_crypto) {
		ctx.keytag_conflict = true; // enforce all RRSIGs check by pretending keytag conflict
	}

	/* Fast check is useful when rechecking unchanged state for expired RRSIGs.
	 * Also, RRSIGs' crypto is skipped thanks to NODE_FLAGS_RRSIGS_VALID,
	 * only expiration time is checked AND existence of RRSIGs per KSKs+ZSKs
	 * (as DNSKEYs might have changed incrementally). */
	if (!val_conf->fast) {
		ret = knot_zone_check_nsec_chain(update, &ctx, val_conf->incremental);
	}
	if (ret == KNOT_EOK) {
		assert(ctx.validation_mode);
		if (val_conf->incremental) {
			ret = knot_zone_sign_update(update, NULL, &ctx);
		} else {
			ret = knot_zone_sign(update, NULL, &ctx);
		}
	}
end:
	if (val_conf->log_plan) {
		const char *msg_valid = val_conf->incremental ? "incremental " : "";
		if (ret != KNOT_EOK) {
			log_validation_error(update, msg_valid, ret, false);
			if (val_conf->conf->cache.srv_dbus_event & DBUS_EVENT_ZONE_INVALID) {
				dbus_emit_zone_invalid(update->zone->name, 0);
			}
		} else if (update->validation_hint.warning != KNOT_EOK) {
			log_validation_error(update, msg_valid, update->validation_hint.warning, true);
			if (val_conf->conf->cache.srv_dbus_event & DBUS_EVENT_ZONE_INVALID) {
				dbus_emit_zone_invalid(update->zone->name, update->validation_hint.remaining_secs);
			}
		} else {
			log_zone_info(update->zone->name, "DNSSEC, %svalidation successful, checked RRSIGs %zu",
			              msg_valid, ctx.stats->rrsig_count);
		}

		conf_val_t val = conf_zone_get(val_conf->conf, C_DNSSEC_VALIDATION, update->zone->name);
		bool configured = conf_bool(&val);
		bool bogus = (ret != KNOT_EOK);
		bool running = (update->zone->contents == update->new_cont);
		bool may_expire = zone_is_slave(val_conf->conf, update->zone);
		knot_time_t expire = (ctx.stats != NULL ? ctx.stats->expire : 0);
		assert(bogus || knot_time_geq(expire, ctx.now));

		if (running && bogus && may_expire) {
			zone_events_schedule_now(update->zone, ZONE_EVENT_EXPIRE);
		}
		if (configured && !bogus) {
			if (!val_conf->incremental) {
				zone_events_schedule_at(update->zone, ZONE_EVENT_VALIDATE, 0); // cancel previously planned re-check when fully re-checked
			}
			zone_events_schedule_at(update->zone, ZONE_EVENT_VALIDATE, // this works for incremental verify as well, re-planning on later
			                        knot_time_add(expire, 1));         // is a NOOP, sooner is proper
		}
	}

	kdnssec_ctx_deinit(&ctx);

	return ret;
}

bool knot_dnssec_has_adt(const zone_contents_t *zone)
{
	const knot_rdataset_t *dk = node_rdataset(zone->apex, KNOT_RRTYPE_DNSKEY);
	if (dk == NULL) {
		return false;
	}
	knot_rdata_t *rd = dk->rdata;
	for (int i = 0; i < dk->count; i++) {
		if ((knot_dnskey_flags(rd) & KNOT_DNSKEY_FLAG_ADT)) {
			return true;
		}
		rd = knot_rdataset_next(rd);
	}

	return false;
}
