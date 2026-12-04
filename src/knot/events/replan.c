/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <assert.h>
#include <time.h>

#include "knot/dnssec/kasp/kasp_db.h"
#include "knot/events/replan.h"

#define TIME_CANCEL 0
#define TIME_IGNORE (-1)

/*!
 * \brief Move DDNS queue from old zone to new zone and replan if necessary.
 *
 * New zone will contain references from the old zone. New zone will free
 * the data.
 */
static void replan_ddns(zone_t *zone, zone_t *old_zone)
{
	assert(zone != old_zone);

	pthread_mutex_lock(&old_zone->ddns_lock);
	assert(list_size(&old_zone->ddns_queue) == old_zone->ddns_queue_size);

	if (old_zone->ddns_queue_size == 0) {
		pthread_mutex_unlock(&old_zone->ddns_lock);
		return;
	}

	pthread_mutex_lock(&zone->ddns_lock);

	ptrnode_t *node;
	WALK_LIST(node, old_zone->ddns_queue) {
		ptrlist_add(&zone->ddns_queue, node->d, NULL);
	}
	zone->ddns_queue_size += old_zone->ddns_queue_size;

	ptrlist_free(&old_zone->ddns_queue, NULL);
	old_zone->ddns_queue_size = 0;

	pthread_mutex_unlock(&old_zone->ddns_lock);

	assert(list_size(&zone->ddns_queue) == zone->ddns_queue_size);

	pthread_mutex_unlock(&zone->ddns_lock);

	zone_events_schedule_now(zone, ZONE_EVENT_UPDATE);
}

/*!
 * \brief Replan events that are already planned for the old zone.
 *
 * \notice Preserves notifailed.
 */
static void replan_from_zone(zone_t *zone, zone_t *old_zone)
{
	assert(zone);
	assert(old_zone);

	replan_ddns(zone, old_zone);

	const zone_event_type_t types[] = {
		ZONE_EVENT_REFRESH,
		ZONE_EVENT_PURGE,
		ZONE_EVENT_FLUSH,
		ZONE_EVENT_BACKUP,
		ZONE_EVENT_VALIDATE,
		ZONE_EVENT_UFREEZE,
		ZONE_EVENT_UTHAW,
		ZONE_EVENT_INVALID
	};

	for (const zone_event_type_t *type = types; *type != ZONE_EVENT_INVALID; type++) {
		// Both zones are frozen. A caller may have timed out, leaving its
		// event (including the transaction reservation) still pending.
		pthread_mutex_lock(&old_zone->events.mx);
		time_t when = zone_events_get_time_locked(&old_zone->events, *type);
		zone_evflag_t flags = old_zone->events.flags[*type];
		pthread_mutex_unlock(&old_zone->events.mx);
		// Carry a requested full validation, not an automatic check of
		// RRSIG expiry scheduled for the old contents and configuration.
		if (*type == ZONE_EVENT_VALIDATE && !(flags & ZONE_EVFLAG_USER)) {
			continue;
		}
		if (when > 0) {
			if (*type == ZONE_EVENT_BACKUP) {
				ATOMIC_SET(zone->backup_ctx, ATOMIC_XCHG(old_zone->backup_ctx, NULL));
			}
			zone_events_schedule_flags(zone, *type, when, flags, true);
		}
	}
}

/*!
 * \brief Replan DNSSEC if automatic signing enabled.
 *
 * This is required as the configuration could have changed.
 */
static void replan_dnssec(conf_t *conf, zone_t *zone)
{
	assert(conf);
	assert(zone);

	conf_val_t val = conf_zone_get(conf, C_DNSSEC_SIGNING, zone->name);
	if (conf_bool(&val)) {
		zone_events_schedule_now(zone, ZONE_EVENT_DNSSEC);
	}
}

/*!
 * \brief Replan events that depend on zone timers (REFRESH, EXPIRE, FLUSH, RESALT, PARENT DS QUERY).
 */
void replan_from_timers(conf_t *conf, zone_t *zone)
{
	assert(conf);
	assert(zone);

	time_t now = time(NULL);

	time_t refresh = TIME_CANCEL;
	if (zone_is_slave(conf, zone)) {
		refresh = zone->timers->next_refresh;
		if (zone->contents == NULL && (zone->timers->flags & LAST_REFRESH_OK)) { // zone disappeared w/o expiry
			refresh = now;
		}
		if (refresh == 0) { // sanitize in case of concurrent purge event
			refresh = now;
		}
		assert(refresh > 0);
	}

	time_t expire_pre = TIME_IGNORE;
	time_t expire = TIME_IGNORE;
	if (zone_is_slave(conf, zone) && zone->contents != NULL) {
		expire_pre = TIME_CANCEL;
		expire = zone->timers->next_expire;
	}

	time_t flush = TIME_IGNORE;
	if (!zone_is_slave(conf, zone) || zone->contents != NULL) {
		conf_val_t val = conf_zone_get(conf, C_ZONEFILE_SYNC, zone->name);
		int64_t sync_timeout = conf_int(&val);
		if (sync_timeout > 0) {
			flush = zone->timers->last_flush + sync_timeout;
		}
	}

	time_t resalt = TIME_IGNORE;
	time_t ds_check = TIME_CANCEL;
	time_t ds_push = TIME_CANCEL;
	conf_val_t val = conf_zone_get(conf, C_DNSSEC_SIGNING, zone->name);
	if (conf_bool(&val)) {
		conf_val_t policy = conf_zone_get(conf, C_DNSSEC_POLICY, zone->name);
		conf_id_fix_default(&policy);
		val = conf_id_get(conf, C_POLICY, C_NSEC3, &policy);
		if (conf_bool(&val)) {
			knot_time_t last_resalt = 0;
			if (knot_lmdb_open(zone_kaspdb(zone)) == KNOT_EOK) {
				(void)kasp_db_load_nsec3salt(zone_kaspdb(zone), zone->name, NULL, &last_resalt);
			}
			if (last_resalt == 0) {
				resalt = now;
			} else {
				val = conf_id_get(conf, C_POLICY, C_NSEC3_SALT_LIFETIME, &policy);
				if (conf_int(&val) > 0) {
					resalt = last_resalt + conf_int(&val);
				}
			}
		}

		ds_check = zone->timers->next_ds_check;
		if (ds_check == 0) {
			ds_check = TIME_IGNORE;
		}
		val = conf_zone_get(conf, C_DS_PUSH, zone->name);
		if (val.code != KNOT_EOK) {
			val = conf_id_get(conf, C_POLICY, C_DS_PUSH, &policy);
		}
		if (conf_val_count(&val) > 0) {
                        ds_push = zone->timers->next_ds_push;
		}
		if (ds_push == 0) {
			ds_push = TIME_IGNORE;
		}
	}

	zone_events_schedule_at(zone,
	                        ZONE_EVENT_REFRESH, refresh,
	                        ZONE_EVENT_EXPIRE, expire_pre,
	                        ZONE_EVENT_EXPIRE, expire,
	                        ZONE_EVENT_FLUSH, flush,
	                        ZONE_EVENT_DNSSEC, resalt,
	                        ZONE_EVENT_DS_CHECK, ds_check,
	                        ZONE_EVENT_DS_PUSH, ds_push);
}

void replan_load_new(zone_t *zone, bool gen_catalog)
{
	if (gen_catalog) {
		/* Catalog generation must wait until the zonedb
		 * is fully created. */
		zone_events_schedule_now(zone, ZONE_EVENT_LOAD);
	} else {
		/* Enqueue directly, make first load waitable,
		 * other events will cascade from load. */
		zone_events_enqueue(zone, ZONE_EVENT_LOAD);
	}
}

void replan_load_bootstrap(conf_t *conf, zone_t *zone)
{
	replan_from_timers(conf, zone);
}

void replan_load_current(conf_t *conf, zone_t *zone, zone_t *old_zone)
{
	replan_from_zone(zone, old_zone);

	if (zone->contents != NULL || zone_expired(zone)) {
		replan_from_timers(conf, zone);
		replan_dnssec(conf, zone);
	} else {
		zone_events_schedule_now(zone, ZONE_EVENT_LOAD);
	}
}

void replan_load_updated(zone_t *zone, zone_t *old_zone)
{
	replan_from_zone(zone, old_zone);

	// other events will cascade from load
	zone_events_schedule_now(zone, ZONE_EVENT_LOAD);
}
