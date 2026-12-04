/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <assert.h>
#include <urcu.h>

#include "knot/catalog/generate.h"
#include "knot/common/log.h"
#include "knot/conf/conf.h"
#include "knot/dnssec/key-events.h"
#include "knot/dnssec/zone-events.h"
#include "knot/events/handlers.h"
#include "knot/events/replan.h"
#include "knot/zone/digest.h"
#include "knot/zone/redis.h"
#include "knot/zone/reverse.h"
#include "knot/zone/serial.h"
#include "knot/zone/zone-diff.h"
#include "knot/zone/zone-load.h"
#include "knot/zone/zone.h"
#include "knot/zone/zonefile.h"
#include "knot/updates/acl.h"

static bool dontcare_load_error(conf_t *conf, const zone_t *zone)
{
	return (zone->contents == NULL && zone_load_can_bootstrap(conf, zone->name));
}

static bool allowed_xfr(conf_t *conf, const zone_t *zone)
{
	conf_val_t acl = conf_zone_get(conf, C_ACL, zone->name);
	while (acl.code == KNOT_EOK) {
		conf_val_t action = conf_id_get(conf, C_ACL, C_ACTION, &acl);
		while (action.code == KNOT_EOK) {
			if (conf_opt(&action) == ACL_ACTION_TRANSFER) {
				return true;
			}
			conf_val_next(&action);
		}
		conf_val_next(&acl);
	}

	return false;
}

static int upd_add_rem(const knot_rrset_t *rr, bool add, void *ctx)
{
	return add ? zone_update_add(ctx, rr) : zone_update_remove(ctx, rr);
}

static void schedule_load_notify(zone_t *zone, kserial_t previous, bool keep_retry)
{
	pthread_mutex_lock(&zone->preferred_lock);
	kserial_t soa = zone_current_soa(zone);
	if (!soa.valid) {
		pthread_mutex_unlock(&zone->preferred_lock);
		return;
	}
	bool live_change = previous.valid && previous.serial != soa.serial;
	// A slow load's config may predate both the reply and the retry it would prune.
	rcu_read_lock();
	conf_t *current = conf();
	if (zone->notify_state == NOTIFY_IDLE) {
		zone_notify_retain_targets(current, zone);
	}
	bool notified = zone_notify_serial_notified(zone, soa.serial);
	bool active = zone->notify_state != NOTIFY_IDLE;
	bool retrying = zone_notify_retrying(zone);
	// On rollback (live or after expiry), a late reply can displace the saved acknowledgement.
	bool conflicting = active && zone->notify_serial.valid && zone->notify_serial.serial != soa.serial;
	bool pending = conflicting || zone->notify_state == NOTIFY_PENDING || zone->notify_state == NOTIFY_RELOADED;
	// An outstanding retry covers only the recipients it was prepared for.
	bool covered = notified && !active && !retrying && !notify_ledger_credited(zone);
	if (!covered) {
		const zone_notify_retry_t *retry = zone_retry(zone);
		bool resume = (keep_retry || retry->reload_waiting) && retrying &&
		              kserial_equal(zone->notify_retry_serial, soa);
		bool delivery = !live_change && kserial_equal(zone->notify_serial, soa) &&
		                (retry->acknowledged || pending || resume);
		covered = (notified || delivery) && zone_notify_targets_covered(current, zone);
	}
	if (!covered) {
		if (zone_notify_defer_ack(zone, soa.serial)) {
			zone_events_schedule_now(zone, ZONE_EVENT_NOTIFY_ACK);
		}
		// Register the debt before a concurrent retry can finish and commit its ACK.
		zone_schedule_notify_locked(current, zone, soa, 0, live_change ? NOTIFY_ON_CHANGE : NOTIFY_ON_RELOAD);
	} else if (pending && (!notified || conflicting)) {
		zone->delivery->retry.reload_serial = soa.serial;
		zone->notify_state = NOTIFY_RELOADED;
	}
	rcu_read_unlock();
	pthread_mutex_unlock(&zone->preferred_lock);
}

int event_load(conf_t *conf, zone_t *zone, zone_evflag_t flags)
{
	assert(zone);

	zone_update_t up = { 0 };
	zone_contents_t *journal_conts = NULL, *zf_conts = NULL;
	bool old_contents_exist = (zone->contents != NULL), zone_in_journal_exists = false;
	const char *zone_src = "zone file";
	struct redisContext *db_ctx = NULL;
	bool rdb_reload = false;

	conf_val_t val = conf_zone_get(conf, C_JOURNAL_CONTENT, zone->name);
	unsigned load_from = conf_opt(&val);

	val = conf_zone_get(conf, C_ZONEFILE_LOAD, zone->name);
	unsigned zf_from = conf_opt(&val);

	bool includes_configured = zone_includes_configured(conf, zone);

	if (includes_configured || zone->cat_members != NULL) { // The latter should be equivalent to setting catalog-role:generate.
		zf_from = ZONEFILE_LOAD_DIFSE;
		load_from = JOURNAL_CONTENT_ALL;
	}

	int ret = KNOT_EOK;

	val = conf_zone_get(conf, C_ZONEFILE_SKIP, zone->name);
	zone_skip_t skip = { 0 };
	ret = zone_skip_from_conf(&skip, &val);
	if (ret != KNOT_EOK) {
		goto cleanup;
	}

	// If configured, load journal contents.
	if (!old_contents_exist && (load_from == JOURNAL_CONTENT_ALL && zf_from != ZONEFILE_LOAD_WHOLE)) {
		ret = zone_load_from_journal(conf, zone, &journal_conts);
		switch (ret) {
		case KNOT_EOK:
			zone_in_journal_exists = true;
			break;
		case KNOT_ENOENT:
			zone_in_journal_exists = false;
			break;
		default:
			goto cleanup;
		}
	} else {
		zone_in_journal_exists = zone_journal_has_zij(zone);
	}

	val = conf_zone_get(conf, C_DNSSEC_SIGNING, zone->name);
	bool dnssec_enable = (conf_bool(&val) && zone->cat_members == NULL), zu_from_zf_conts = false;
	zone_contents_t *relevant = (zone->contents != NULL ? zone->contents : journal_conts);
	bool do_diff = (zf_from == ZONEFILE_LOAD_DIFF || zf_from == ZONEFILE_LOAD_DIFSE);
	zone_update_flags_t diffflag = 0;

	val = conf_zone_get(conf, C_ZONEMD_GENERATE, zone->name);
	unsigned digest_alg = conf_opt(&val);
	bool update_zonemd = (digest_alg != ZONE_DIGEST_NONE);

	uint8_t db_instance = 0;
	bool db_enabled = conf_zone_rdb_enabled(conf, zone->name, true, &db_instance);
	if (db_enabled) {
		zone_src = "database";
		rdb_reload = zone_get_flag(zone, ZONE_RDB_RELOAD, false);
		db_ctx = zone_redis_connect(conf, false);
	}

	// Attempt to load changes from database. If fails, load full zone from there later.
	if (db_enabled && !rdb_reload && (old_contents_exist || journal_conts != NULL) &&
	    zone->cat_members == NULL && EMPTY_LIST(zone->include_from) &&
	    zf_from != ZONEFILE_LOAD_DIFSE && !includes_configured) {
		rdb_err_t err;
		uint32_t db_serial = 0;
		ret = zone_redis_serial(db_ctx, db_instance, zone->name, &db_serial, err);
		if (ret == KNOT_EOK && old_contents_exist && db_serial == zone_contents_serial(zone->contents)) {
			log_zone_info(zone->name, "database is up-to-date, serial %u", db_serial);
			goto cleanup;
		} else if (ret == KNOT_EOK && journal_conts != NULL && db_serial == zone_contents_serial(journal_conts)) {
			log_zone_info(zone->name, "database is up-to-date with zone-in-journal, serial %u", db_serial);
			assert(!old_contents_exist);
			db_enabled = false; // skip both zone_redis_load_upd() and zone_redis_load(), just load from journal. Also skip zone_update_semcheck() later as we do not in fact load from DB.
		} else if (ret != KNOT_EOK) {
			log_zone_error(zone->name, "failed to get database status (%s)",
			               ret == KNOT_ERDB ? err : knot_strerror(ret));
			goto cleanup; // NOTE this includes the case of KNOT_ENOENT, where DB load is configured but not available
		}

		if (old_contents_exist) {
			ret = zone_update_init(&up, zone, UPDATE_INCREMENTAL | UPDATE_NO_CHSET);
		} else {
			ret = zone_update_from_contents(&up, zone, journal_conts, UPDATE_HYBRID);
		}
		if (ret != KNOT_EOK) {
			log_zone_error(zone->name, "failed to initialize update (%s)", knot_strerror(ret));
			goto cleanup;
		}
		if (db_enabled) {
			uint32_t serial_current = zone_contents_serial(up.new_cont);
			ret = zone_redis_load_upd(db_ctx, db_instance, zone->name, serial_current,
			                          upd_add_rem, &up, err);
			if (ret == KNOT_EOK) {
				log_zone_info(zone->name, "database updates loaded, instance %u, serial %u -> %u",
				              db_instance, serial_current, zone_contents_serial(up.new_cont));
			}
		}
		if (ret == KNOT_EOK) {
			goto load_end; // all OK, skip zone_redis_load() and proceed with incremental zone_update
		} else if (ret == KNOT_ERDB) {
			log_zone_error(zone->name, "failed to load updates from database (%s)", err);
			goto cleanup; // Redis error, surrender
		} else {
			zone_update_clear(&up);
			ret = KNOT_EOK; // just unable to apply DB changesets atop running zone version, go ahead with full zone load from DB
		}
	}

	// If configured, attempt to load zonefile.
	if ((zf_from != ZONEFILE_LOAD_NONE || db_enabled) && zone->cat_members == NULL) {
		if (db_enabled) {
			rdb_err_t err;
			ret = zone_redis_load(db_ctx, db_instance, zone->name, &zf_conts, err);
			if (ret != KNOT_EOK) {
				log_zone_error(zone->name, "failed to load from database (%s)",
				               ret == KNOT_ERDB ? err : knot_strerror(ret));

				time_t next = time(NULL);
				const knot_rdataset_t *soa = zone_soa(zone);
				if (soa != NULL) {
					next += knot_soa_retry(soa->rdata);
				} else {
					next += zone_bootstrap_next(&zone->zonefile.bootstrap_cnt);
				}
				zone_events_schedule_at(zone, ZONE_EVENT_LOAD, next);
				goto cleanup;
			}
			zone->zonefile.serial = zone_contents_serial(zf_conts); // for logging
			goto zonefile_loaded;
		}

		struct timespec mtime;
		char *filename = conf_zonefile(conf, zone->name);
		ret = zonefile_exists(filename, &mtime);
		if (ret == KNOT_EOK) {
			conf_val_t semchecks = conf_zone_get(conf, C_SEM_CHECKS, zone->name);
			semcheck_optional_t mode = conf_opt(&semchecks);
			if (mode == SEMCHECK_DNSSEC_AUTO) {
				conf_val_t validation = conf_zone_get(conf, C_DNSSEC_VALIDATION, zone->name);
				if (conf_bool(&validation)) {
					/* Disable duplicate DNSSEC checks, which are the
					   same as DNSSEC validation in zone update commit. */
					mode = SEMCHECK_DNSSEC_OFF;
				}
			}

			ret = zone_load_contents(conf, zone->name, &zf_conts, mode, false);
		}
		if (ret != KNOT_EOK) {
			assert(!zf_conts);
			if (dontcare_load_error(conf, zone)) {
				log_zone_info(zone->name, "failed to parse zone file '%s' (%s)",
				              filename, knot_strerror(ret));
			} else {
				log_zone_error(zone->name, "failed to parse zone file '%s' (%s)",
				               filename, knot_strerror(ret));
			}
			free(filename);
			goto load_end;
		}
		free(filename);

		// Save zonefile information.
		zone->zonefile.serial = zone_contents_serial(zf_conts);
		zone->zonefile.exists = (zf_conts != NULL);
		zone->zonefile.mtime = mtime;
		zone->zonefile.bootstrap_cnt = 0;

zonefile_loaded:
		// If configured, add reverse records to zone contents
		if (includes_configured) {
			ret = zones_reverse_log(zone, zf_conts);
			if (ret != KNOT_EOK) {
				goto cleanup;
			}
		}

		// If configured and possible, fix the SOA serial of zonefile.
		uint32_t serial = zone->zonefile.serial;
		if (zf_conts != NULL && zf_from == ZONEFILE_LOAD_DIFSE) {
			uint32_t set = (relevant != NULL ?
			               zone_contents_serial(relevant) :
			               serial_next(zone_contents_serial(zf_conts), conf, zone->name, SERIAL_POLICY_AUTO, 0));
			if (set != zone->zonefile.serial) {
				zone_contents_set_soa_serial(zf_conts, set);
				zone->zonefile.serial = set;
			}
			diffflag |= UPDATE_DIFF_NOSEMCHK;
		}

		log_zone_info(zone->name, "%s loaded%s%.0u, serial %s%.0u%s%u",
		              zone_src, (db_enabled ? ", instance " : ""), db_instance,
		              (serial != zone->zonefile.serial ? "updated " : ""),
		              (serial != zone->zonefile.serial ? serial : 0),
		              (serial != zone->zonefile.serial ? " -> " : ""),
		              zone->zonefile.serial);

		// If configured and appliable to zonefile, load journal changes.
		if (load_from != JOURNAL_CONTENT_NONE) {
			ret = zone_load_journal(conf, zone, zf_conts);
			if (ret != KNOT_EOK) {
				zone_contents_deep_free(zf_conts);
				zf_conts = NULL;
				log_zone_warning(zone->name, "failed to load journal (%s)",
				                 knot_strerror(ret));
			}
		}
	}
	if (zone->cat_members != NULL && !old_contents_exist) {
		uint32_t serial = journal_conts != NULL ?
		                  zone_contents_serial(journal_conts) :
		                  serial_next(1, conf, zone->name, SERIAL_POLICY_UNIXTIME, 0); // unixtime hardcoded
		ret = catalog_update_to_zone(&zf_conts, zone->cat_members, zone->name, serial);
		if (ret != KNOT_EOK) {
			goto cleanup;
		}
		diffflag |= UPDATE_DIFF_NOSEMCHK;
	}

	// If configured contents=all, but not present, store zonefile.
	if (load_from == JOURNAL_CONTENT_ALL && !zone_in_journal_exists && (zf_conts != NULL || old_contents_exist)) {
		zone_contents_t *store_c = old_contents_exist ? zone->contents : zf_conts;
		ret = zone_in_journal_store(conf, zone, store_c);
		if (ret != KNOT_EOK) {
			log_zone_warning(zone->name, "failed to write zone-in-journal (%s)",
			                 knot_strerror(ret));
		} else {
			zone_in_journal_exists = true;
		}
	}

	if (do_diff && dnssec_enable) {
		ret = zone_skip_add_dnssec_diff(&skip);
	}
	if (update_zonemd && ret == KNOT_EOK) {
		ret = zone_skip_add(&skip, "zonemd");
	}
	if (ret != KNOT_EOK) {
		goto cleanup;
	}

	// Create zone_update structure according to current state.
	if (old_contents_exist) {
		if (zone->cat_members != NULL) {
			ret = zone_update_init(&up, zone, UPDATE_INCREMENTAL | UPDATE_NO_CHSET);
			if (ret == KNOT_EOK) {
				ret = catalog_update_to_update(zone->cat_members, &up);
			}
			if (ret == KNOT_EOK && !zone_update_no_change(&up)) {
				ret = zone_update_increment_soa(&up, conf);
			}
		} else if (zf_conts == NULL) {
			// nothing to be re-loaded. We could nicely end here...
			// BUT in case of conf change, it's proper to re-ZONEMD and re-DNSSEC
			// ALSO replan_load_updated() relies on that DNSSEC event planning cascades from here
			ret = zone_update_init(&up, zone, UPDATE_INCREMENTAL | UPDATE_NO_CHSET);
		} else if (zf_from == ZONEFILE_LOAD_WHOLE) {
			// throw old zone contents and load new from ZF
			ret = zone_update_from_contents(&up, zone, zf_conts,
			                                (load_from == JOURNAL_CONTENT_NONE ?
			                                 UPDATE_FULL : UPDATE_HYBRID));
			zu_from_zf_conts = true;
		} else {
			// compute ZF diff and if success, apply it
			ret = zone_update_from_differences(&up, zone, NULL, zf_conts,
			                                   UPDATE_INCREMENTAL | UPDATE_NO_CHSET | diffflag, &skip);
		}
	} else {
		if (journal_conts != NULL && zf_from != ZONEFILE_LOAD_WHOLE) {
			if (zf_conts == NULL) {
				// load zone-in-journal
				ret = zone_update_from_contents(&up, zone, journal_conts, UPDATE_HYBRID);
			} else {
				// load zone-in-journal, compute ZF diff and if success, apply it
				ret = zone_update_from_differences(&up, zone, journal_conts, zf_conts,
				                                   UPDATE_HYBRID | diffflag, &skip);
				if (ret == KNOT_ESEMCHECK || ret == KNOT_ERANGE) {
					log_zone_warning(zone->name,
					                 "zone file changed with SOA serial %s, "
					                 "ignoring zone file and loading from journal",
					                 (ret == KNOT_ESEMCHECK ? "unupdated" : "decreased"));
					zone_contents_deep_free(zf_conts);
					zf_conts = NULL;
					ret = zone_update_from_contents(&up, zone, journal_conts, UPDATE_HYBRID);
				}
			}
		} else {
			if (zf_conts == NULL) {
				// nothing to be loaded
				ret = KNOT_ENOENT;
			} else {
				// load from ZF
				ret = zone_update_from_contents(&up, zone, zf_conts,
				                                (load_from == JOURNAL_CONTENT_NONE ?
				                                 UPDATE_FULL : UPDATE_HYBRID));
				if (zf_from == ZONEFILE_LOAD_WHOLE) {
					zu_from_zf_conts = true;
				}
			}
		}
	}

load_end:
	if (ret != KNOT_EOK) {
		switch (ret) {
		case KNOT_ENOENT:
			if (zone_load_can_bootstrap(conf, zone->name)) {
				log_zone_info(zone->name, "zone will be bootstrapped");
			} else {
				log_zone_info(zone->name, "zone not found");
			}
			break;
		case KNOT_ESEMCHECK:
			log_zone_warning(zone->name, "%s changed without SOA serial update", zone_src);
			break;
		case KNOT_ERANGE:
			if (serial_compare(zone->zonefile.serial, zone_contents_serial(zone->contents)) == SERIAL_INCOMPARABLE) {
				log_zone_warning(zone->name, "%s changed with incomparable SOA serial", zone_src);
			} else {
				log_zone_warning(zone->name, "%s changed with decreased SOA serial", zone_src);
			}
			break;
		}
		goto cleanup;
	}

	bool zf_serial_updated = (zf_conts != NULL && zone_contents_serial(zf_conts) != zone_contents_serial(zone->contents));

	// The contents are already part of zone_update.
	zf_conts = NULL;
	journal_conts = NULL;

	if (db_enabled) {
		ret = zone_update_semcheck(conf, &up);
		if (ret != KNOT_EOK) {
			goto cleanup;
		}
	}

	ret = zone_update_verify_digest(conf, &up);
	if (ret != KNOT_EOK) {
		goto cleanup;
	}

	uint32_t middle_serial = zone_contents_serial(up.new_cont);

	if (do_diff && old_contents_exist && dnssec_enable && zf_serial_updated &&
	    !zone_in_journal_exists) {
		ret = zone_update_start_extra(&up, conf);
		if (ret != KNOT_EOK) {
			goto cleanup;
		}
	}

	// Sign zone using DNSSEC if configured.
	zone_sign_reschedule_t dnssec_refresh = { 0 };
	if (dnssec_enable) {
		ret = knot_dnssec_zone_sign(&up, conf, 0, KEY_ROLL_ALLOW_ALL, 0, &dnssec_refresh);
		if (ret != KNOT_EOK) {
			goto cleanup;
		}
		if (zu_from_zf_conts && (up.flags & UPDATE_HYBRID) && allowed_xfr(conf, zone)) {
			log_zone_warning(zone->name,
			                 "with automatic DNSSEC signing and outgoing transfers enabled, "
			                 "'zonefile-load: difference' should be set to avoid malformed "
			                 "IXFR after manual %s update", zone_src);
		}
	} else if (update_zonemd) {
		// Update ZONEMD only if needed:
		if ((up.flags & UPDATE_FULL) || relevant == NULL) {
			// when changing stuff in zone file, the user is expected to bump SOA which invalidates ZONEMD
			// when "incoming" no-DNSSEC ZONEMD doesn't match the signed content, it is the dnssec_enable case
			// therefore we can believe that a ZONEMD matching metadata is valid
			update_zonemd = !zone_contents_digest_exists(up.new_cont, digest_alg);
		} else {
			// no-change check ensures validity of previous ZONEMD
			// except for config change (algorithm etc)
			update_zonemd = !zone_update_no_change(&up) || !zone_contents_digest_exists(up.new_cont, digest_alg);
		}

		if (update_zonemd) {
			if (zone_update_to(&up) == NULL || middle_serial == zone->zonefile.serial) {
				ret = zone_update_increment_soa(&up, conf);
			}
			if (ret == KNOT_EOK) {
				ret = zone_update_add_digest(&up, digest_alg, false);
			}
			if (ret != KNOT_EOK) {
				goto cleanup;
			}
		}
	}

	char old_serial_str[11] = "none", new_serial_str[15] = "";
	bool keep_retry = false;
	uint32_t old_serial = 0;
	if (old_contents_exist) {
		old_serial = zone_contents_serial(zone->contents);
		(void)snprintf(old_serial_str, sizeof(old_serial_str), "%u", old_serial);
	} else {
		// The restored timers can clear this acknowledgement at commit. A matching
		// partial delivery should still keep its remaining recipients and deadline.
		pthread_mutex_lock(&zone->preferred_lock);
		keep_retry = zone->notify_ledger.restore == NOTIFY_RESTORE_WAIT && zone_retry(zone)->acknowledged;
		pthread_mutex_unlock(&zone->preferred_lock);
	}

	// Heuristics: on slave, only zone transfers are externally validated.
	if (!zone_is_slave(conf, up.zone) && !zone_update_no_change(&up)) {
		up.flags |= UPDATE_EVREQ;
	}

	// Commit zone_update back to zone (including journal update, rcu,...).
	ret = zone_update_commit(conf, &up);
	if (ret != KNOT_EOK) {
		goto cleanup;
	}

	// A control transaction can publish and reclaim contents after our commit.
	rcu_read_lock();
	const zone_contents_t *contents = rcu_dereference(zone->contents);
	uint32_t new_serial = zone_contents_serial(contents);
	if (new_serial != middle_serial) {
		(void)snprintf(new_serial_str, sizeof(new_serial_str), " -> %u", new_serial);
	}
	size_t size = contents->size;
	bool deleg_aware = contents->nodes->flags & ZONE_TREE_DELEG_AWARE;
	rcu_read_unlock();

	char expires_in[32] = "";
	if (zone->timers->next_expire > 0) {
		(void)snprintf(expires_in, sizeof(expires_in),
		               ", expires in %u seconds",
		               (uint32_t)MAX(zone->timers->next_expire - time(NULL), 0));
	}

	log_zone_info(zone->name, "loaded, serial %s -> %u%s, %zu bytes%s%s",
	              old_serial_str, middle_serial, new_serial_str, size, deleg_aware ? ", DELEG-aware" : "",
	              expires_in);

	if (zone->cat_members != NULL) {
		catalog_update_clear(zone->cat_members);
	}

	// Schedule dependent events.
	if (dnssec_enable) {
		event_dnssec_reschedule(conf, zone, &dnssec_refresh, false); // false since we handle NOTIFY below
	}

	replan_from_timers(conf, zone);

	schedule_load_notify(zone, (kserial_t){ old_serial, old_contents_exist }, keep_retry);
	zone_redis_disconnect(db_ctx, true);
	zone_unset_flag(zone, ZONE_RDB_RELOAD);
	zone_skip_free(&skip);
	zone->started = true;

	if (zone_xfr_is_frozen(zone)) {
		log_zone_notice(zone->name, "outgoing XFR is still frozen");
	}

	return KNOT_EOK;

cleanup:
	// Try to bootstrap the zone if local error.
	replan_from_timers(conf, zone);

	zone_update_clear(&up);
	zone_contents_deep_free(zf_conts);
	zone_contents_deep_free(journal_conts);
	zone_redis_disconnect(db_ctx, true);
	zone_skip_free(&skip);
	zone->started = true;

	if (dontcare_load_error(conf, zone)) {
		ret = KNOT_EOK;
	}
	if (ret != KNOT_EOK) {
		zone_update_error(conf, zone);
	}

	return ret;
}
