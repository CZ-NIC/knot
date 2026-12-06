/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <assert.h>
#include <unistd.h>
#include <urcu.h>

#include "knot/catalog/generate.h"
#include "knot/common/log.h"
#include "knot/conf/module.h"
#include "knot/events/replan.h"
#include "knot/journal/journal_metadata.h"
#include "knot/zone/digest.h"
#include "knot/zone/timers.h"
#include "knot/zone/zone-load.h"
#include "knot/zone/zone.h"
#include "knot/zone/zonedb-load.h"
#include "knot/zone/zonedb.h"
#include "knot/zone/zonefile.h"
#include "libknot/libknot.h"

static bool zone_file_updated(conf_t *conf, const zone_t *old_zone,
                              const knot_dname_t *zone_name)
{
	assert(conf);
	assert(zone_name);

	if (old_zone == NULL) {
		return false;
	}

	char *zonefile = conf_zonefile(conf, zone_name);
	struct timespec mtime;
	int ret = zonefile_exists(zonefile, &mtime);
	free(zonefile);

	if (ret == KNOT_EOK) {
		return !(old_zone->zonefile.exists &&
		         old_zone->zonefile.mtime.tv_sec == mtime.tv_sec &&
		         old_zone->zonefile.mtime.tv_nsec == mtime.tv_nsec);
	} else {
		return old_zone->zonefile.exists;
	}
}

static zone_t *create_zone_from(const knot_dname_t *name, server_t *server)
{
	zone_t *zone = zone_new(name);
	if (!zone) {
		return NULL;
	}

	zone->server = server;

	int result = zone_events_setup(zone, server->workers, &server->sched);
	if (result != KNOT_EOK) {
		zone_free(&zone);
		return NULL;
	}
	zone->events.answering = (server->state & ServerAnswering);

	return zone;
}

static void replan_events(conf_t *conf, zone_t *zone, zone_t *old_zone, bool conf_updated)
{
	if (!conf_updated) {
		conf_val_t digest = conf_zone_get(conf, C_ZONEMD_GENERATE, zone->name);
		if (zone->contents != NULL && !zone_contents_digest_exists(zone->contents, conf_opt(&digest))) {
			conf_updated = true;
		}
	}

	zone_notify_retain_targets(conf, old_zone);
	zone->notify_ledger = old_zone->notify_ledger;
	old_zone->notify_ledger = (notify_ledger_t){ 0 };
	zone->notify_state = old_zone->notify_state;
	zone->notify_serial = old_zone->notify_serial;
	zone->notify_retry_serial = old_zone->notify_retry_serial;
	zone->delivery = old_zone->delivery;
	old_zone->delivery = NULL;
	zone_events_replan_notify(zone, old_zone);
	if ((zone_file_updated(conf, old_zone, zone->name) || conf_updated) && !zone_expired(zone)) {
		replan_load_updated(zone, old_zone);
	} else {
		zone->zonefile = old_zone->zonefile;
		replan_load_current(conf, zone, old_zone);
	}
}

static int configure_catalog(conf_t *conf, zone_t *zone, server_t *server)
{
	int ret = KNOT_EOK;

	conf_val_t role_val = conf_zone_get(conf, C_CATALOG_ROLE, zone->name);
	switch (conf_opt(&role_val)) {
	case CATALOG_ROLE_MEMBER:
		assert(zone->catalog_gen == NULL);
		conf_val_t catz = conf_zone_get(conf, C_CATALOG_ZONE, zone->name);
		assert(catz.code == KNOT_EOK); // conf consistency checked in conf/tools.c
		zone->catalog_gen = knot_dname_copy(conf_dname(&catz), NULL);
		if (zone->catalog_gen == NULL) {
			return KNOT_ENOMEM;
		}

		if (zone->timers->catalog_member == 0) {
			zone->timers->catalog_member = time(NULL);
			zone->timers->flags |= TIMERS_MODIFIED;
			ret = zone_timers_write(&zone->server->timerdb, zone->name,
			                        zone->timers, TIMERS_WRITE_DIRTY);
			if (ret != KNOT_EOK) {
				log_zone_error(zone->name, "failed to initialize catalog member zone (%s)",
				               knot_strerror(ret));
				return ret;
			}
		}

		assert(zone->catalog_group == NULL);
		conf_val_t val = conf_zone_get(conf, C_CATALOG_GROUP, zone->name);
		if (val.code == KNOT_EOK) {
			zone->catalog_group = conf_str(&val);
		}
		// zone_set_flag(zone, ZONE_IS_CAT_MEMBER); is set later.
		break;
	case CATALOG_ROLE_GENERATE:
		if (zone->cat_members == NULL) {
			zone->cat_members = catalog_update_new();
			if (zone->cat_members == NULL) {
				ret = KNOT_ENOMEM;
				log_zone_error(zone->name, "failed to initialize catalog zone (%s)",
				               knot_strerror(ret));
				return ret;
			}
			zone_set_flag(zone, ZONE_IS_CATALOG);
		}
		break;
	case CATALOG_ROLE_INTERPRET:
		ret = catalog_open(&server->catalog);
		if (ret != KNOT_EOK) {
			log_error("failed to open catalog database (%s)", knot_strerror(ret));
			return ret;
		}
		zone_set_flag(zone, ZONE_IS_CATALOG);
		break;
	default:
		break;
	}

	return ret;
}

static zone_t *create_zone_reload(conf_t *conf, const knot_dname_t *name,
                                  server_t *server, zone_t *old_zone)
{
	zone_t *zone = create_zone_from(name, server);
	if (!zone) {
		return NULL;
	}

	zone->started = old_zone->started;
	zone->events.ufrozen = old_zone->events.ufrozen;
	zone_set_flag(zone, zone_get_flag(old_zone, ~0, false));

	zone_notify_sync(old_zone);
	zone_timers_snapshot(old_zone, zone->timers);
	zone_timers_sanitize(conf, zone);

	if (old_zone->control_update != NULL) {
		log_zone_warning(old_zone->name, "control transaction aborted");
		zone_control_clear(old_zone);
	}

	zone->cat_members = old_zone->cat_members;
	if (configure_catalog(conf, zone, server) != KNOT_EOK) {
		zone->cat_members = NULL; // The old zone still owns its catalog updates.
		zone_free(&zone);
		return NULL;
	}

	old_zone->cat_members = NULL;
	zone->contents = old_zone->contents;
	return zone;
}

static zone_t *create_zone_new(conf_t *conf, const knot_dname_t *name,
                               server_t *server)
{
	zone_t *zone = create_zone_from(name, server);
	if (!zone) {
		return NULL;
	}

	int ret = zone_timers_read(&server->timerdb, zone->name, zone->timers);
	if (ret != KNOT_EOK && ret != KNOT_ENODB && ret != KNOT_ENOENT) {
		log_zone_error(zone->name, "failed to load persistent timers (%s)",
		               knot_strerror(ret));
		zone_free(&zone);
		return NULL;
	}

	// A live addition has no prior zone to verify who received the saved serial.
	// In immediate mode a restart during the first load must see the cleared receipt.
	if (server->zone_db != NULL && (zone->timers->flags & LAST_NOTIFIED_SERIAL_VALID)) {
		zone->timers->flags &= ~LAST_NOTIFIED_SERIAL_VALID;
		zone->timers->flags |= TIMERS_MODIFIED;
		if (conf->cache.db_timer_db_sync == TIMER_DB_SYNC_IMMEDIATE) {
			ret = zone_timers_write(&server->timerdb, name, zone->timers, TIMERS_WRITE_DIRTY);
			if (ret != KNOT_EOK) {
				ATOMIC_SET(server->timerdb_resync, true);
				log_zone_error(name, "failed to update persistent timer DB (%s)", knot_strerror(ret));
			}
		}
	}

	zone_timers_sanitize(conf, zone);

	if (configure_catalog(conf, zone, server) != KNOT_EOK) {
		zone_free(&zone);
		return NULL;
	}

	if (zone_expired(zone)) {
		// expired => force bootstrap, no load attempt
		log_zone_info(zone->name, "zone had expired, will be bootstrapped");
		assert(zone_is_slave(conf, zone));
		replan_load_bootstrap(conf, zone);
		zone->started = true;
	} else {
		log_zone_info(zone->name, "zone will be loaded");
		// if load fails, fallback to bootstrap
		replan_load_new(zone, zone->cat_members != NULL);
	}

	return zone;
}

/*!
 * \brief Load or reload the zone.
 *
 * \param conf       Configuration.
 * \param server     Server.
 * \param old_zone   Already loaded zone (can be NULL).
 *
 * \return Error code, KNOT_EOK if successful.
 */
static zone_t *create_zone(conf_t *conf, const knot_dname_t *name, server_t *server,
                           zone_t *old_zone)
{
	assert(conf);
	assert(name);
	assert(server);

	zone_t *z;

	if (old_zone) {
		z = create_zone_reload(conf, name, server, old_zone);
	} else {
		z = create_zone_new(conf, name, server);
	}

	return z;
}

static zone_contents_t *zone_expire(zone_t *zone, bool zonedb_cow)
{
	if (!zonedb_cow) {
		zone_timers_begin(zone);
		zone->timers->next_expire = time(NULL);
		zone->timers->next_refresh = zone->timers->next_expire;
		zone->timers->flags |= TIMERS_MODIFIED;
		zone_timers_commit(zone, false);
	}
	return zone_switch_contents(zone, NULL);
}

static void zone_purge(conf_t *conf, zone_t *zone, list_t *expired_contents)
{
	if (zone != NULL) {
		zone_events_purge_notify(zone);
		zone_timers_begin(zone);
		(void)selective_zone_purge(conf, zone, PURGE_ZONE_ALL);
		zone_timers_commit(zone, false);

		knot_sem_wait(&zone->cow_lock);
		ptrlist_add(expired_contents, zone_expire(zone, false), NULL);
		knot_sem_post(&zone->cow_lock);
	}
}

static bool check_open_catalog(catalog_t *cat)
{
	int ret = knot_lmdb_exists(&cat->db);
	switch (ret) {
	case KNOT_ENODB:
		return false;
	case KNOT_EOK:
		ret = catalog_open(cat);
		if (ret == KNOT_EOK) {
			return true;
		}
		// FALLTHROUGH
	default:
		log_error("failed to open persistent zone catalog");
	}
	return false;
}

static zone_t *get_zone(conf_t *conf, const knot_dname_t *name, server_t *server,
                        zone_t *old_zone)
{
	zone_t *zone = create_zone(conf, name, server, old_zone);
	if (zone == NULL) {
		log_zone_error(name, "zone cannot be created");
		return NULL;
	} else {
		int ret = conf_activate_modules(conf, server, zone->name,
		                                &zone->query_modules,
		                                &zone->query_plan);
		if (ret != KNOT_EOK) {
			log_zone_error(zone->name, "zone cannot be activated (%s)",
			               knot_strerror(ret));
			zone->contents = NULL;
			zone_free(&zone);
			return NULL;
		}
	}

	return zone;
}

static zone_t *reuse_member_zone(zone_t *zone, server_t *server, conf_t *conf,
                                 list_t *expired_contents)
{
	if (!zone_get_flag(zone, ZONE_IS_CAT_MEMBER, false)) {
		return NULL;
	}

	catalog_upd_val_t *upd = catalog_update_get(&server->catalog_upd, zone->name);
	if (upd != NULL) {
		switch (upd->type) {
		case CAT_UPD_UNIQ:
			zone_purge(conf, zone, expired_contents);
			// FALLTHROUGH
		case CAT_UPD_PROP:
		case CAT_UPD_MINOR:
		case CAT_UPD_INVALID:
			break; // reload the member zone
		case CAT_UPD_ADD:
			assert(0); // cannot add existing member
			// FALLTHROUGH
		case CAT_UPD_REM:
		default:
			return NULL; // remove the member zone
		}
	}

	zone_t *newzone = get_zone(conf, zone->name, server, zone);
	assert(newzone == NULL || zone_get_flag(newzone, ZONE_IS_CAT_MEMBER, false));
	return newzone;
}

// cold start of knot: add unchanged member zone to zonedb
static zone_t *reuse_cold_zone(const knot_dname_t *zname, server_t *server, conf_t *conf)
{
	catalog_upd_val_t *upd = catalog_update_get(&server->catalog_upd, zname);
	if (upd != NULL && upd->type == CAT_UPD_REM) {
		return NULL; // zone will be removed immediately
	}

	zone_t *zone = get_zone(conf, zname, server, NULL);
	if (zone != NULL) {
		zone_set_flag(zone, ZONE_IS_CAT_MEMBER);
	}
	return zone;
}

typedef struct {
	knot_zonedb_t *zonedb;
	server_t *server;
	conf_t *conf;
} reuse_cold_zone_ctx_t;

static int reuse_cold_zone_cb(const knot_dname_t *member, _unused_ const knot_dname_t *owner,
                              const knot_dname_t *catz, _unused_ const char *group,
                              void *ctx)
{
	reuse_cold_zone_ctx_t *rcz = ctx;

	zone_t *catz_z = knot_zonedb_find(rcz->zonedb, catz);
	if (catz_z == NULL || !(catz_z->flags & ZONE_IS_CATALOG)) {
		log_zone_warning(member, "orphaned catalog member zone, ignoring");
		return KNOT_EOK;
	}

	zone_t *zone = reuse_cold_zone(member, rcz->server, rcz->conf);
	if (zone == NULL) {
		return KNOT_ENOMEM;
	}
	return knot_zonedb_insert(rcz->zonedb, zone);
}

static zone_t *add_member_zone(catalog_upd_val_t *val, knot_zonedb_t *db_new,
                               server_t *server, conf_t *conf)
{
	if (val->type != CAT_UPD_ADD) {
		return NULL;
	}

	if (knot_zonedb_find(db_new, val->member) != NULL) {
		log_zone_warning(val->member, "zone already configured, ignoring");
		return NULL;
	}

	zone_t *zone = get_zone(conf, val->member, server, NULL);
	if (zone != NULL) {
		zone_set_flag(zone, ZONE_IS_CAT_MEMBER);
		log_zone_info(val->member, "zone added from catalog");
	}
	return zone;
}

static void reg_reverse(conf_t *conf, knot_zonedb_t *db_new, zone_t *zone)
{
	if (zone == NULL) {
		return;
	}
	assert(EMPTY_LIST(zone->include_from));

	zone_include_method_t method = ZONE_INCLUDE_REVERSE;
	conf_val_t val = conf_zone_get(conf, C_REVERSE_GEN, zone->name);
	if (val.code != KNOT_EOK) {
		method = ZONE_INCLUDE_FLATTEN;
		val = conf_zone_get(conf, C_INCLUDE_FROM, zone->name);
	}
	while (val.code == KNOT_EOK) {
		const knot_dname_t *forw_name = conf_dname(&val);
		zone_t *forw = knot_zonedb_find(db_new, forw_name);
		if (forw == NULL) {
			knot_dname_txt_storage_t forw_str;
			(void)knot_dname_to_str(forw_str, forw_name, sizeof(forw_str));
			log_zone_warning(zone->name, "zone to %s %s does not exist",
			                 (method == ZONE_INCLUDE_REVERSE ? "reverse" : "include"),
			                 forw_str);
		} else {
			(void)zone_includes_add(zone, forw, method);
			zone_local_notify_subscribe(forw, zone);
		}
		conf_val_next(&val);
	}
}

static void upd_reverse(conf_t *conf, knot_zonedb_t *db_new, zone_t *zone, zone_t *old)
{
	if (zone == NULL) {
		return;
	}
	assert(EMPTY_LIST(zone->internal_notify));

	ptrnode_t *n;
	WALK_LIST(n, old->internal_notify) {
		zone_t *reverse = n->d;
		(void)zone_includes_upd(reverse, zone, old);
	}

	zone_include_t *i;
	WALK_LIST(i, old->include_from) {
		zone_local_notify_update(i->include, zone, old);
	}

	reg_reverse(conf, db_new, zone);
}

static void unreg_reverse(zone_t *zone)
{
	if (zone == NULL) {
		return;
	}

	zone_include_t *in;
	WALK_LIST(in, zone->include_from) {
		zone_local_notify_unsubscribe(in->include, zone);
	}
	zone_includes_clear(zone);

	ptrnode_t *n;
	WALK_LIST(n, zone->internal_notify) {
		zone_t *reverse = n->d;
		zone_includes_rem(reverse, zone);
	}
	ptrlist_free(&zone->internal_notify, NULL);
}

static bool same_group(zone_t *old_z, zone_t *new_z)
{
	if (old_z == NULL || new_z == NULL) {
		return false;
	}

	if (old_z->catalog_group == NULL || new_z->catalog_group == NULL) {
		return (old_z->catalog_group == new_z->catalog_group);
	} else {
		return (strcmp(old_z->catalog_group, new_z->catalog_group) == 0);
	}
}

static void catalog_generate_add(conf_t *conf, zone_t *zone, knot_zonedb_t *db_new,
                                 catalog_upd_type_t type)
{
	if (zone == NULL) {
		return;
	}
	knot_dname_t *cg = zone->catalog_gen;
	if (cg == NULL) {
		return;
	}
	zone_t *catz = knot_zonedb_find(db_new, cg);
	if (catz == NULL) {
		if (type != CAT_UPD_REM) {
			log_zone_error(zone->name, "cannot add member zone to non-existent catalog zone");
		}
		goto cleanup;
	} else if (catz->contents == NULL && type == CAT_UPD_REM) {
		return;
	} else if (catz->cat_members == NULL) {
		assert(type != CAT_UPD_REM); // if this failed to allocate, catz wasn't added to zonedb
		log_zone_error(zone->name, "cannot add member to non-generated catalog zone");
		goto cleanup;
	}
	knot_dname_t *owner = catalog_member_owner(zone->name, cg, zone->timers_static->catalog_member);
	if (owner == NULL) {
		log_zone_error(zone->name, "failed to catalog member");
		goto cleanup;
	}
	size_t cgroup_size = (type == CAT_UPD_REM || zone->catalog_group == NULL) ? 0 : strlen(zone->catalog_group);
	int ret = catalog_update_add(catz->cat_members, zone->name, owner, cg,
	                             type, zone->catalog_group, cgroup_size, NULL);
	free(owner);
	if (ret != KNOT_EOK) {
		log_zone_error(zone->name, "failed to catalog member (%s)", knot_strerror(ret));
		goto cleanup;
	}

	zone_schedule_update(conf, catz, ZONE_EVENT_LOAD, 0);
	return;
cleanup:
	// Purge the reference to generated catalog to reflect the reality for the following checks.
	free(zone->catalog_gen);
	zone->catalog_gen = NULL;
}

static void catalog_generate_update(conf_t *conf, knot_zonedb_t *db_new, zone_t *zone, zone_t *old)
{
	if (old == NULL || (old->catalog_gen == NULL && zone->catalog_gen != NULL)) {
		catalog_generate_add(conf, zone, db_new, CAT_UPD_ADD);
	} else if (old->catalog_gen != NULL && zone->catalog_gen == NULL) {
		catalog_generate_add(conf, old, db_new, CAT_UPD_REM);
	} else if (old->catalog_gen != NULL && zone->catalog_gen != NULL &&
		   !knot_dname_is_equal(old->catalog_gen, zone->catalog_gen)) {
		catalog_generate_add(conf, old, db_new, CAT_UPD_REM);
		catalog_generate_add(conf, zone, db_new, CAT_UPD_ADD);
	} else if (!same_group(old, zone)) {
		catalog_generate_add(conf, zone, db_new, CAT_UPD_PROP);
	}
}

static knot_zonedb_t *create_zonedb_commit(conf_t *conf, server_t *server)
{
	knot_zonedb_t *db_old = server->zone_db; // If NULL, zonedb is beeing initialized.
	knot_zonedb_t *db_new = (db_old != NULL) ? knot_zonedb_cow(db_old) : knot_zonedb_new();
	if (db_new == NULL) {
		return NULL;
	}

	assert(conf->io.flags & CONF_IO_FACTIVE);
	bool include = conf->io.flags & CONF_IO_FDIFF_ZONES;
	bool template = conf->io.flags & CONF_IO_FTPL;
	bool cat = conf->io.flags & CONF_IO_FCAT;
	bool reverse = conf->io.flags & CONF_IO_FREV;
	bool touched_zones = conf->io.zones != NULL && trie_weight(conf->io.zones) > 0;

	if (include || (template && (cat || reverse))) {
		/* Insert possibly added zones by conf-set include or reload all catalog
		 * configurations. Zones cannot be removed with include. New templates
		 * can affect only new zones. Non-empty conf->io.zones indicates some zones
		 * have been explicitly modified. */
		for (conf_iter_t it = conf_iter(conf, C_ZONE); it.code == KNOT_EOK;
		     conf_iter_next(conf, &it)) {
			conf_val_t id = conf_iter_id(conf, &it);
			const knot_dname_t *name = conf_dname(&id);
			zone_t *zone = knot_zonedb_find(db_new, name);
			if (zone == NULL) { // Create an included zone.
				zone = get_zone(conf, name, server, NULL);
				(void)knot_zonedb_insert(db_new, zone);
			} else if ((template && (cat || reverse)) || touched_zones) {
				assert(zone == knot_zonedb_find(db_old, name));
				zone_t *new = get_zone(conf, name, server, zone);
				(void)knot_zonedb_insert(db_new, new);
			}
		}

		/* Reload existing catalog member zones. The members set is unchanged
		 * as catalog is processed in the other reload modes. And remove removed zones. */
		if (db_old != NULL && ((template && (cat || reverse)) || touched_zones)) {
			knot_zonedb_iter_t *db_it = knot_zonedb_iter_begin(db_old);
			for (; !knot_zonedb_iter_finished(db_it); knot_zonedb_iter_next(db_it)) {
				zone_t *zone = knot_zonedb_iter_val(db_it);
				if (zone_get_flag(zone, ZONE_IS_CAT_MEMBER, false)) {
					zone_t *new = get_zone(conf, zone->name, server, zone);
					(void)knot_zonedb_insert(db_new, new);
				} else if (knot_zonedb_find(db_new, zone->name) == zone) {
					catalog_generate_add(conf, zone, db_new, CAT_UPD_REM);
					(void)knot_zonedb_del(db_new, zone->name);
				}
			}
			knot_zonedb_iter_free(db_it);
		}

		/* Remove zones, update generated catalogs, update reversed zones
		 * (expected complete zonedb). */
		knot_zonedb_iter_t *db_it = knot_zonedb_iter_begin(db_new);
		for (; !knot_zonedb_iter_finished(db_it); knot_zonedb_iter_next(db_it)) {
			zone_t *zone = knot_zonedb_iter_val(db_it);
			zone_t *old = knot_zonedb_find(db_old, zone->name);
			if (old == NULL) {
				catalog_generate_add(conf, zone, db_new, CAT_UPD_ADD);
			} else if ((template && (cat || reverse)) || touched_zones) {
				catalog_generate_update(conf, db_new, zone, old);
			}
			reg_reverse(conf, db_new, zone);
		}
		knot_zonedb_iter_free(db_it);
	} else if (touched_zones) {
		/* Add dynamically reconfigured new zones and init catalog contexts. */
		trie_it_t *trie_it = trie_it_begin(conf->io.zones);
		for (; !trie_it_finished(trie_it); trie_it_next(trie_it)) {
			const knot_dname_t *name = (const knot_dname_t *)trie_it_key(trie_it, NULL);
			conf_io_type_t type = conf_io_trie_val(trie_it);
			if (type & CONF_IO_TSET) {
				zone_t *zone = get_zone(conf, name, server, NULL);
				(void)knot_zonedb_insert(db_new, zone);
			} else if (type & CONF_IO_TUNSET) {
				continue;
			} else if ((type & CONF_IO_TCHANGE) && (cat || reverse)) {
				zone_t *old = knot_zonedb_find(db_old, name);
				zone_t *zone = get_zone(conf, name, server, old);
				(void)knot_zonedb_insert(db_new, zone);
			}
		}
		trie_it_free(trie_it);

		/* Remove zones, update generated catalogs, update reversed zones
		 * (expected complete zonedb). */
		trie_it = trie_it_begin(conf->io.zones);
		for (; !trie_it_finished(trie_it); trie_it_next(trie_it)) {
			const knot_dname_t *name = (const knot_dname_t *)trie_it_key(trie_it, NULL);
			zone_t *zone = knot_zonedb_find(db_new, name);
			conf_io_type_t type = conf_io_trie_val(trie_it);
			if (type & CONF_IO_TSET) {
				catalog_generate_add(conf, zone, db_new, CAT_UPD_ADD);
				reg_reverse(conf, db_new, zone);
			} else if (type & CONF_IO_TUNSET) {
				catalog_generate_add(conf, zone, db_new, CAT_UPD_REM);
				unreg_reverse(zone);
				(void)knot_zonedb_del(db_new, name);
			} else if ((type & CONF_IO_TCHANGE) && (cat || reverse)) {
				zone_t *old = knot_zonedb_find(db_old, name);
				assert(old != NULL);
				catalog_generate_update(conf, db_new, zone, old);
				upd_reverse(conf, db_new, zone, old);
			}
		}
		trie_it_free(trie_it);
	}

	return db_new;
}

struct catalog_notify_change {
	knot_zonedb_t *zones;
	conf_t *previous, *current;
};

static int reconcile_member(trie_val_t *val, void *ctx)
{
	const catalog_upd_val_t *upd = *val;
	const struct catalog_notify_change *change = ctx;
	if (upd->type == CAT_UPD_PROP || upd->type == CAT_UPD_MINOR) {
		zone_t *zone = knot_zonedb_find(change->zones, upd->member);
		if (zone != NULL) {
			zone_notify_configured(zone, change->current, change->previous);
		}
	}
	return KNOT_EOK;
}

static int commit_catalog(conf_t *conf, server_t *server, list_t *expired_contents)
{
	knot_zonedb_t *db_old = server->zone_db;

	/* Purge decataloged zones before commit - when configuration is available. */
	catalog_it_t *cat_it = catalog_it_begin(&server->catalog_upd);
	for (; !catalog_it_finished(cat_it); catalog_it_next(cat_it)) {
		catalog_upd_val_t *upd = catalog_it_val(cat_it);
		if (upd->type == CAT_UPD_REM) {
			zone_t *zone = knot_zonedb_find(db_old, upd->member);
			zone_purge(conf, zone, expired_contents);
		}
	}
	catalog_it_free(cat_it);

	// Preserve the old template selection, not just the configuration (which
	// points to the live catalog). The old read transaction stays open until
	// catalog_commit_cleanup(), after the replacement zones are installed.
	catalog_t prior_catalog = { .ro_txn = server->catalog.ro_txn };
	conf_t prior_policy = { .api = conf->api, .db = conf->db, .schema = conf->schema,
	                        .read_txn = conf->read_txn, .cache = conf->cache,
	                        .notify_creds = conf->notify_creds, .catalog = &prior_catalog };

	/* Commit catalog changes. The operation must succeed for reload to finish. */
	int ret = catalog_update_commit(&server->catalog_upd, &server->catalog);
	if (ret != KNOT_EOK) {
		log_error("catalog, failed to apply changes (%s)", knot_strerror(ret));
		return ret;
	}

	// The new catalog read transaction can select a different template for a
	// surviving member without a conf-commit. Reconcile its old ledger before
	// taking the timer snapshot for the replacement. A new identity is purged.
	struct catalog_notify_change change = { db_old, &prior_policy, conf };
	return trie_apply(server->catalog_upd.upd, reconcile_member, &change);
}

static knot_zonedb_t *create_zonedb_catalog(conf_t *conf, server_t *server,
                                            list_t *expired_contents)
{
	knot_zonedb_t *db_old = server->zone_db;
	assert(db_old); // At least a catalog zone must be present.
	knot_zonedb_t *db_new = knot_zonedb_cow(db_old);
	if (db_new == NULL) {
		return NULL;
	}
	if (commit_catalog(conf, server, expired_contents) != KNOT_EOK) {
		trie_cow_rollback(db_new->cow, NULL, NULL);
		return NULL;
	}

	/* Add new members (cannot be catalogs) in the catalog update. */
	catalog_it_t *cat_it = catalog_it_begin(&server->catalog_upd);
	for (; !catalog_it_finished(cat_it); catalog_it_next(cat_it)) {
		catalog_upd_val_t *upd = catalog_it_val(cat_it);
		switch (upd->type) {
		case CAT_UPD_ADD: ;
			zone_t *zone = add_member_zone(upd, db_new, server, conf);
			(void)knot_zonedb_insert(db_new, zone);
			break;
		default:
			break;
		}
	}
	catalog_it_free(cat_it);

	/* Remove members, update generated catalogs, update reversed zones (expected complete zonedb). */
	cat_it = catalog_it_begin(&server->catalog_upd);
	for (; !catalog_it_finished(cat_it); catalog_it_next(cat_it)) {
		catalog_upd_val_t *upd = catalog_it_val(cat_it);
		zone_t *zone = knot_zonedb_find(db_new, upd->member);
		switch (upd->type) {
		case CAT_UPD_ADD:
			catalog_generate_add(conf, zone, db_new, CAT_UPD_ADD);
			reg_reverse(conf, db_new, zone);
			break;
		case CAT_UPD_REM:
			catalog_generate_add(conf, zone, db_new, CAT_UPD_REM);
			unreg_reverse(zone);
			(void)knot_zonedb_del(db_new, upd->member);
			break;
		case CAT_UPD_PROP:
			catalog_generate_add(conf, zone, db_new, CAT_UPD_PROP);
			break;
		case CAT_UPD_UNIQ: // Only purge the zone.
			if (zone != NULL) {
				zone_purge(conf, zone, expired_contents);
			}
			break;
		case CAT_UPD_MINOR: // No change to generated catalogs.
		default:
			break;
		}
	}
	catalog_it_free(cat_it);

	return db_new;
}

static knot_zonedb_t *create_zonedb_full(conf_t *conf, server_t *server,
                                         list_t *expired_contents)
{
	knot_zonedb_t *db_old = server->zone_db;
	knot_zonedb_t *db_new = knot_zonedb_new();
	if (db_new == NULL) {
		return NULL;
	}

	int ret = commit_catalog(conf, server, expired_contents);
	if (ret != KNOT_EOK) {
		knot_zonedb_deep_free(&db_new, false);
		return NULL;
	}

	/* Load configured zones. */
	for (conf_iter_t it = conf_iter(conf, C_ZONE); it.code == KNOT_EOK;
	     conf_iter_next(conf, &it)) {
		conf_val_t id = conf_iter_id(conf, &it);
		const knot_dname_t *name = conf_dname(&id);
		zone_t *old = knot_zonedb_find(db_old, name);
		zone_t *zone = get_zone(conf, name, server, old);
		(void)knot_zonedb_insert(db_new, zone);
	}

	/* Process existing catalog member zones. */
	if (db_old != NULL) {
		knot_zonedb_iter_t *db_it = knot_zonedb_iter_begin(db_old);
		for (; !knot_zonedb_iter_finished(db_it); knot_zonedb_iter_next(db_it)) {
			zone_t *newzone = reuse_member_zone(knot_zonedb_iter_val(db_it),
			                                    server, conf, expired_contents);
			(void)knot_zonedb_insert(db_new, newzone);
		}
		knot_zonedb_iter_free(db_it);
	} else if (check_open_catalog(&server->catalog)) {
		reuse_cold_zone_ctx_t rcz = { db_new, server, conf };
		ret = catalog_apply(&server->catalog, NULL, reuse_cold_zone_cb, &rcz, false);
		if (ret != KNOT_EOK) {
			log_error("catalog, failed to load member zones (%s)", knot_strerror(ret));
		}
	}

	/* Add new catalog member zones. */
	catalog_it_t *cat_it = catalog_it_begin(&server->catalog_upd);
	for (; !catalog_it_finished(cat_it); catalog_it_next(cat_it)) {
		catalog_upd_val_t *val = catalog_it_val(cat_it);
		zone_t *zone = add_member_zone(val, db_new, server, conf);
		(void)knot_zonedb_insert(db_new, zone);
	}
	catalog_it_free(cat_it);

	/* Update generated catalogs - remove members. */
	if (db_old != NULL) {
		knot_zonedb_iter_t *db_it = knot_zonedb_iter_begin(db_old);
		for (; !knot_zonedb_iter_finished(db_it); knot_zonedb_iter_next(db_it)) {
			zone_t *zone = knot_zonedb_iter_val(db_it);
			if (knot_zonedb_find(db_new, zone->name) == NULL) {
				catalog_generate_add(conf, zone, db_new, CAT_UPD_REM);
			}
		}
		knot_zonedb_iter_free(db_it);
	}

	/* Update generated catalogs - add members, updated reversed zones. */
	knot_zonedb_iter_t *db_it = knot_zonedb_iter_begin(db_new);
	for (; !knot_zonedb_iter_finished(db_it); knot_zonedb_iter_next(db_it)) {
		zone_t *zone = knot_zonedb_iter_val(db_it);
		zone_t *old = knot_zonedb_find(db_old, zone->name);
		catalog_generate_update(conf, db_new, zone, old);
		reg_reverse(conf, db_new, zone);
	}
	knot_zonedb_iter_free(db_it);

	return db_new;
}

/*!
 * \brief Create new zone database.
 *
 * Zones that should be retained are just added from the old database to the new
 * one or directly reused if incremental update. New zones are loaded.
 *
 * \param conf              New server configuration.
 * \param server            Server instance.
 * \param mode              Reload mode.
 * \param expired_contents  Out: ptrlist of zone_contents_t to be deep freed after sync RCU.
 *
 * \return New zone database.
 */
static knot_zonedb_t *create_zonedb(conf_t *conf, server_t *server, reload_t mode,
                                    list_t *expired_contents)
{
	switch (mode) {
	case RELOAD_COMMIT:
		return create_zonedb_commit(conf, server);
	case RELOAD_CATALOG:
		return create_zonedb_catalog(conf, server, expired_contents);
	default:
		return create_zonedb_full(conf, server, expired_contents);
	}
}

static void remove_old_zonedb_commit(conf_t *conf, knot_zonedb_t *db_old, server_t *server)
{
	knot_zonedb_t *db_new = server->zone_db;

	assert(conf->io.flags & CONF_IO_FACTIVE);
	bool include = conf->io.flags & CONF_IO_FDIFF_ZONES;
	bool reload_zones = conf->io.flags & CONF_IO_FRLD_ZONES;
	bool template = conf->io.flags & CONF_IO_FTPL;
	bool cat = conf->io.flags & CONF_IO_FCAT;
	bool reverse = conf->io.flags & CONF_IO_FREV;
	bool touched_zones = conf->io.zones != NULL && trie_weight(conf->io.zones) > 0;

	if (include || (template && (cat || reverse))) {
		if ((template && (cat || reverse)) || touched_zones) {
			knot_zonedb_iter_t *db_it = knot_zonedb_iter_begin(db_old);
			for (; !knot_zonedb_iter_finished(db_it); knot_zonedb_iter_next(db_it)) {
				zone_t *zone = knot_zonedb_iter_val(db_it);
				zone_t *new_zone = knot_zonedb_find(db_new, zone->name);
				if (new_zone != NULL) {
					/* Reload reused zone. */
					replan_events(conf, new_zone, zone, true);
					zone->contents = NULL;
				} else {
					zone_notify_sync(zone);
				}
				zone_free(&zone); // Frees also a removed zone.
			}
			knot_zonedb_iter_free(db_it);
		}
	} else if (touched_zones) {
		trie_it_t *trie_it = trie_it_begin(conf->io.zones);
		for (; !trie_it_finished(trie_it); trie_it_next(trie_it)) {
			const knot_dname_t *name = (const knot_dname_t *)trie_it_key(trie_it, NULL);
			conf_io_type_t type = conf_io_trie_val(trie_it);
			if (type & CONF_IO_TSET) {
				continue;
			} else if (type & CONF_IO_TUNSET) {
				zone_t *zone = knot_zonedb_find(db_old, name);
				if (zone != NULL) {
					zone_notify_sync(zone);
					zone_free(&zone);
				}
			} else if ((type & CONF_IO_TCHANGE) && (cat || reverse)) {
				zone_t *zone = knot_zonedb_find(db_old, name);
				zone_t *new_zone = knot_zonedb_find(db_new, name);
				assert(zone != NULL && zone != new_zone);
				/* Reload reused zone. */
				replan_events(conf, new_zone, zone, true);
				zone->contents = NULL;
				zone_free(&zone);
			} else if (!reload_zones && (type & CONF_IO_TRELOAD)) {
				int ret = zone_reload_modules(conf, server, name, false);
				if (ret != KNOT_EOK) {
					log_zone_error(name, "failed to reload (%s)",
					               knot_strerror(ret));
				}
			}
		}
		trie_it_free(trie_it);
	}

	if (reload_zones) {
		knot_zonedb_iter_t *db_it = knot_zonedb_iter_begin(db_new);
		for (; !knot_zonedb_iter_finished(db_it); knot_zonedb_iter_next(db_it)) {
			knot_dname_storage_t name;
			if (knot_dname_store(name, ((zone_t *)knot_zonedb_iter_val(db_it))->name) == 0) {
				continue;
			}
			int ret = zone_reload_modules(conf, server, name, false);
			if (ret != KNOT_EOK) {
				log_zone_error(name, "failed to reload (%s)",
				               knot_strerror(ret));
			}
		}
		knot_zonedb_iter_free(db_it);
	}

	trie_cow_commit(db_new->cow, NULL, NULL);
	db_new->cow = NULL;

	if (db_old != NULL && db_old->cow != NULL) {
		free(db_old);
	}
}

static void remove_old_zonedb_catalog(conf_t *conf, knot_zonedb_t *db_old, server_t *server)
{
	assert(db_old);
	knot_zonedb_t *db_new = server->zone_db;

	catalog_commit_cleanup(&server->catalog);

	catalog_it_t *cat_it = catalog_it_begin(&server->catalog_upd);
	for (; !catalog_it_finished(cat_it); catalog_it_next(cat_it)) {
		catalog_upd_val_t *upd = catalog_it_val(cat_it);
		zone_t *zone = NULL;
		switch (upd->type) {
		case CAT_UPD_REM:
			zone = knot_zonedb_find(db_old, upd->member);
			zone_free(&zone);
			break;
		case CAT_UPD_UNIQ:
		case CAT_UPD_PROP:
			; int ret = zone_reload_modules(conf, server, upd->member, false);
			if (ret != KNOT_EOK) {
				log_zone_error(upd->member, "failed to reload (%s)",
				               knot_strerror(ret));
			}
			break;
		default:
			break;
		}
	}
	catalog_it_free(cat_it);

	/* Clear catalog changes. No need to use mutex as this is done from main
	 * thread while all zone events are paused. */
	catalog_update_clear(&server->catalog_upd);

	trie_cow_commit(db_new->cow, NULL, NULL);
	db_new->cow = NULL;

	free(db_old);
}

static void remove_old_zonedb_full(conf_t *conf, knot_zonedb_t *db_old, server_t *server)
{
	knot_zonedb_t *db_new = server->zone_db;

	catalog_commit_cleanup(&server->catalog);

	if (db_old != NULL) {
		knot_zonedb_iter_t *db_it = knot_zonedb_iter_begin(db_old);
		for (; !knot_zonedb_iter_finished(db_it); knot_zonedb_iter_next(db_it)) {
			zone_t *zone = knot_zonedb_iter_val(db_it);
			zone_t *new_zone = knot_zonedb_find(db_new, zone->name);
			if (new_zone != NULL) {
				/* Reload reused zone. */
				replan_events(conf, new_zone, zone, false);
				zone->contents = NULL;
			} else {
				zone_notify_sync(zone);
			}
		}
		knot_zonedb_iter_free(db_it);
	}

	/* Clear catalog changes. No need to use mutex as this is done from main
	 * thread while all zone events are paused. */
	catalog_update_clear(&server->catalog_upd);

	knot_zonedb_deep_free(&db_old, false);
}

/*!
 * \brief Schedule deletion of old zones, and free the zone db structure.
 *
 * \note Zone content may be preserved in the new zone database, in this case
 *       new and old zone share the contents. Shared content is not freed.
 *
 * \param conf    New server configuration.
 * \param db_old  Old zone database to remove.
 * \param server  Server context.
 * \param mode    Reload mode.
  */
static void remove_old_zonedb(conf_t *conf, knot_zonedb_t *db_old,
                              server_t *server, reload_t mode)
{
	switch (mode) {
	case RELOAD_COMMIT:
		remove_old_zonedb_commit(conf, db_old, server);
		break;
	case RELOAD_CATALOG:
		remove_old_zonedb_catalog(conf, db_old, server);
		break;
	default:
		remove_old_zonedb_full(conf, db_old, server);
		break;
	}
}

// UBSAN type punning workaround
static void zone_contents_deep_free_wrap(void *contents)
{
	zone_contents_deep_free((zone_contents_t *)contents);
}

void zonedb_reload(conf_t *conf, server_t *server, reload_t mode)
{
	if (conf == NULL || server == NULL) {
		return;
	}

	list_t contents_tofree;
	init_list(&contents_tofree);

	if (mode != RELOAD_COMMIT) {
		catalog_update_finalize(&server->catalog_upd, &server->catalog, conf);
		size_t cat_upd_size = trie_weight(server->catalog_upd.upd);
		if (cat_upd_size > 0) {
			log_info("catalog, updating, %zu changes", cat_upd_size);
		}
	}

	/* Insert all required zones to the new zone DB. */
	knot_zonedb_t *db_new = create_zonedb(conf, server, mode, &contents_tofree);
	if (db_new == NULL) {
		log_error("failed to create new zone database");
		return;
	}

	/* Switch the databases. */
	knot_zonedb_t **db_current = &server->zone_db;
	knot_zonedb_t *db_old = rcu_xchg_pointer(db_current, db_new);

	/* Wait for readers to finish reading old zone database. */
	synchronize_rcu();

	ptrlist_free_custom(&contents_tofree, NULL, zone_contents_deep_free_wrap);

	/* Remove old zone DB. */
	remove_old_zonedb(conf, db_old, server, mode);
}

int zone_reload_modules(conf_t *conf, server_t *server, const knot_dname_t *zone_name, bool from_ctl)
{
	zone_t **zone = knot_zonedb_find_ptr(server->zone_db, zone_name);
	if (zone == NULL) {
		return KNOT_ENOENT;
	}
	assert(knot_dname_is_equal((*zone)->name, zone_name));

	zone_events_freeze(*zone, from_ctl ? ZONE_EVENTS_FORCE_RELOAD : ZONE_EVENTS_FROZEN);
	pthread_mutex_lock(&(*zone)->cu_lock);
	// Ordinary transactions hold COW until cleared. A pending validator,
	// however, belongs to the running event that we are about to drain.
	if (ATOMIC_GET((*zone)->control_state) == ZONE_CONTROL_OPEN && zone_control_abort(*zone)) {
		log_zone_warning(zone_name, "control transaction aborted");
	}
	pthread_mutex_unlock(&(*zone)->cu_lock);
	if (from_ctl) {
		// The reload lock keeps this slot in the zone DB. Allow unrelated
		// commands to run while this zone's events and control callers drain.
		pthread_mutex_lock(&server->ctl_notify_lock);
		(*zone)->ctl_reloading = true;
		pthread_mutex_unlock(&server->ctl_notify_lock);
		pthread_rwlock_unlock(&server->ctl_lock);
	}
	zone_events_wait(*zone);
	knot_sem_wait(&(*zone)->cow_lock);
	if (from_ctl) {
		pthread_rwlock_wrlock(&server->ctl_lock);
	}

	catalog_update_t *old_members = (*zone)->cat_members;
	zone_t *newzone = create_zone(conf, zone_name, server, *zone);
	int ret = KNOT_ENOMEM;
	if (newzone == NULL) {
		knot_sem_post(&(*zone)->cow_lock);
		goto done;
	}
	knot_sem_wait(&newzone->cow_lock);
	ret = conf_activate_modules(conf, server, newzone->name,
	                            &newzone->query_modules,
	                            &newzone->query_plan);
	if (ret != KNOT_EOK) {
		log_zone_error(newzone->name, "zone cannot be activated (%s)",
		               knot_strerror(ret));
		newzone->contents = NULL;
		if (old_members != NULL) {
			(*zone)->cat_members = old_members;
			newzone->cat_members = NULL;
		}
		knot_sem_post(&newzone->cow_lock);
		knot_sem_post(&(*zone)->cow_lock);
		zone_free(&newzone);
		goto done;
	}

	if (from_ctl) {
		// The scheduler stays active during a forced reload. Queue incoming
		// events until the replacement has inherited the old zone's state.
		zone_events_freeze(newzone, ZONE_EVENTS_FROZEN);
		newzone->ctl_reloading = true;
	}
	upd_reverse(conf, server->zone_db, newzone, *zone);

	zone_t *oldzone = rcu_xchg_pointer(zone, newzone);
	synchronize_rcu();

	replan_events(conf, newzone, oldzone, true);

	assert(newzone->contents == oldzone->contents);
	oldzone->contents = NULL; // contents have been re-used by newzone

	knot_sem_post(&newzone->cow_lock);
	knot_sem_post(&oldzone->cow_lock);
	zone_free(&oldzone);

done:
	if (from_ctl) {
		// Resume the replacement after replanning, or the original zone on failure.
		zone_events_start(*zone);
		pthread_mutex_lock(&server->ctl_notify_lock);
		(*zone)->ctl_reloading = false;
		pthread_cond_broadcast(&server->ctl_notify_cond);
		pthread_mutex_unlock(&server->ctl_notify_lock);
	}
	return ret;
}
