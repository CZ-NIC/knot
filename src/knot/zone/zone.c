/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <urcu.h>

#include "knot/common/dbus.h"
#include "knot/common/log.h"
#include "knot/common/stats.h"
#include "knot/conf/module.h"
#include "knot/dnssec/kasp/kasp_db.h"
#include "knot/events/replan.h"
#include "knot/journal/journal_read.h"
#include "knot/journal/journal_write.h"
#include "knot/nameserver/process_query.h"
#include "knot/query/requestor.h"
#include "knot/updates/zone-update.h"
#include "knot/server/server.h"
#include "knot/zone/contents.h"
#include "knot/zone/serial.h"
#include "knot/zone/zone.h"
#include "knot/zone/zonefile.h"
#include "libknot/libknot.h"
#include "contrib/sockaddr.h"
#include "contrib/mempattern.h"
#include "contrib/ucw/lists.h"
#include "contrib/ucw/mempool.h"

#define JOURNAL_LOCK_MUTEX (&zone->journal_lock)
#define JOURNAL_LOCK_RW pthread_mutex_lock(JOURNAL_LOCK_MUTEX);
#define JOURNAL_UNLOCK_RW pthread_mutex_unlock(JOURNAL_LOCK_MUTEX);

knot_dynarray_define(notifailed_rmt, notifailed_rmt_hash, DYNARRAY_VISIBILITY_NORMAL);

static void free_ddns_queue(zone_t *zone)
{
	ptrnode_t *node, *nxt;
	WALK_LIST_DELSAFE(node, nxt, zone->ddns_queue) {
		knot_request_free(node->d, NULL);
	}
	ptrlist_free(&zone->ddns_queue, NULL);
}

/*!
 * \param allow_empty_zone useful when need to flush journal but zone is not yet loaded
 * ...in this case we actually don't have to do anything because the zonefile is current,
 * but we must mark the journal as flushed
 */
static int flush_journal(conf_t *conf, zone_t *zone, bool allow_empty_zone, bool verbose,
                         zone_evflag_t flags)
{
	/*! @note Function expects nobody will change zone contents meanwhile. */

	assert(zone);

	int ret = KNOT_EOK;
	zone_journal_t j = zone_journal(zone);

	bool force = (flags & ZONE_EVFLAG_FORCE);
	bool user_flush = (flags & ZONE_EVFLAG_USER);

	conf_val_t val = conf_zone_get(conf, C_ZONEFILE_SYNC, zone->name);
	int64_t sync_timeout = conf_int(&val);

	if (zone_contents_is_empty(zone->contents)) {
		if (allow_empty_zone && journal_is_existing(j)) {
			ret = journal_set_flushed(j);
		} else {
			ret = KNOT_EEMPTYZONE;
		}
		goto flush_journal_replan;
	}

	/* Check for disabled zonefile synchronization. */
	if (sync_timeout < 0 && !force) {
		if (verbose) {
			log_zone_warning(zone->name, "zonefile synchronization disabled, "
			                             "use force command to override it");
		}
		return KNOT_EOK;
	}

	/* Check for updated zone. */
	rcu_read_lock();
	zone_contents_t *contents = zone->contents;
	uint32_t serial_to = zone_contents_serial(contents);
	if (!force && !user_flush &&
	    zone->zonefile.exists && zone->zonefile.serial == serial_to &&
	    !zone->zonefile.retransfer && !zone->zonefile.resigned) {
		ret = KNOT_EOK; /* No differences. */
		rcu_read_unlock();
		goto flush_journal_replan;
	}

	char *zonefile = conf_zonefile(conf, zone->name);

	/* Synchronize journal. */
	ret = zonefile_write_skip(zonefile, contents, conf);
	rcu_read_unlock();
	if (ret != KNOT_EOK) {
		log_zone_warning(zone->name, "failed to update zone file (%s)",
		                 knot_strerror(ret));
		free(zonefile);
		goto flush_journal_replan;
	}

	if (zone->zonefile.exists) {
		log_zone_info(zone->name, "zone file updated, serial %u -> %u",
		              zone->zonefile.serial, serial_to);
	} else {
		log_zone_info(zone->name, "zone file updated, serial %u",
		              serial_to);
	}

	/* Update zone version. */
	struct stat st;
	if (stat(zonefile, &st) < 0) {
		log_zone_warning(zone->name, "failed to update zone file (%s)",
		                 knot_strerror(knot_map_errno()));
		free(zonefile);
		ret = KNOT_EACCES;
		goto flush_journal_replan;
	}

	free(zonefile);

	/* Update zone file attributes. */
	zone->zonefile.exists = true;
	zone->zonefile.mtime = st.st_mtim;
	zone->zonefile.serial = serial_to;
	zone->zonefile.resigned = false;
	zone->zonefile.retransfer = false;

	/* Flush journal. */
	if (journal_is_existing(j)) {
		ret = journal_set_flushed(j);
	}

flush_journal_replan:
	/* Plan next journal flush after proper period. */
	zone->timers->last_flush = time(NULL);
	zone->timers->flags |= TIMERS_MODIFIED;
	if (sync_timeout > 0) {
		time_t next_flush = zone->timers->last_flush + sync_timeout;
		zone_events_schedule_at(zone, ZONE_EVENT_FLUSH, (time_t)0,
		                              ZONE_EVENT_FLUSH, next_flush);
	}

	return ret;
}

zone_t* zone_new(const knot_dname_t *name)
{
	zone_t *zone = calloc(1, sizeof(*zone));
	if (zone == NULL) {
		return NULL;
	}

	zone->name = knot_dname_copy(name, NULL);
	if (zone->name == NULL) {
		free(zone);
		return NULL;
	}

	zone->timers = calloc(1, sizeof(*zone->timers));
	if (zone->timers == NULL) {
		knot_dname_free(zone->name, NULL);
		free(zone);
		return NULL;
	}
	zone->timers_static = zone->timers;

	// DDNS
	pthread_mutex_init(&zone->ddns_lock, NULL);
	zone->ddns_queue_size = 0;
	init_list(&zone->ddns_queue);

	pthread_mutex_init(&zone->cu_lock, NULL);
	ATOMIC_INIT(zone->control_state, ZONE_CONTROL_NONE);
	knot_sem_init(&zone->cow_lock, 1);

	// Preferred master lock
	pthread_mutex_init(&zone->preferred_lock, NULL);

	// Initialize events
	zone_events_init(zone);

	// Initialize query modules list.
	init_list(&zone->query_modules);

	init_list(&zone->include_from);
	init_list(&zone->internal_notify);

	ATOMIC_INIT(zone->backup_ctx, NULL);

	return zone;
}

void zone_control_set(zone_t *zone, zone_update_t *update, zone_control_state_t state)
{
	assert((update == NULL) == (state == ZONE_CONTROL_NONE));
	zone->control_update = update;
	ATOMIC_SET(zone->control_state, state);
}

void zone_control_clear(zone_t *zone)
{
	if (zone == NULL) {
		return;
	}

	zone_update_clear(zone->control_update);
	free(zone->control_update);
	zone_control_set(zone, NULL, ZONE_CONTROL_NONE);
}

bool zone_control_abort(zone_t *zone)
{
	if (zone->control_update == NULL) {
		return false;
	}
	if (zone->control_update->flags & UPDATE_WFEV) {
		knot_sem_post(&zone->control_update->external);
	} else {
		zone_control_clear(zone);
	}
	return true;
}

void zone_free(zone_t **zone_ptr)
{
	if (zone_ptr == NULL || *zone_ptr == NULL) {
		return;
	}

	zone_t *zone = *zone_ptr;

	zone_events_deinit(zone);

	if (zone->update_clear_thr) {
		pthread_join(zone->update_clear_thr, NULL);
	}

	/* Even when events are done, delayed RCU cleanup might still be ongoing. */
	knot_sem_wait(&zone->cow_lock);

	/* Free zone contents. Possible wait for XFRout lock. */
	zone_contents_deep_free(zone->contents);

	knot_dname_free(zone->name, NULL);

	free_ddns_queue(zone);
	pthread_mutex_destroy(&zone->ddns_lock);

	pthread_mutex_destroy(&zone->cu_lock);
	knot_sem_post(&zone->cow_lock);
	knot_sem_destroy(&zone->cow_lock);

	/* Control update. */
	assert(zone->control_update == NULL || !(zone->control_update->flags & UPDATE_WFEV));
	zone_control_clear(zone);

	free(zone->catalog_gen);
	catalog_update_free(zone->cat_members);

	/* Free preferred master. */
	pthread_mutex_destroy(&zone->preferred_lock);
	free(zone->preferred_master);
	zone_notify_clear(zone);
	knot_rrset_free(zone->notify_soa, NULL);

	conf_deactivate_modules(&zone->query_modules, &zone->query_plan);

	zone_includes_clear(zone);
	ptrlist_free(&zone->internal_notify, NULL);

	ATOMIC_DEINIT(zone->backup_ctx);
	ATOMIC_DEINIT(zone->control_state);

	free(zone->timers);
	free(zone);
	*zone_ptr = NULL;
}

void zone_reset(conf_t *conf, zone_t *zone)
{
	if (zone == NULL) {
		return;
	}

	zone_contents_t *old_contents = zone_switch_contents(zone, NULL);
	conf_reset_modules(conf, &zone->query_modules, &zone->query_plan); // includes synchronize_rcu()
	zone_contents_deep_free(old_contents);
	if (zone_expired(zone)) {
		replan_from_timers(conf, zone);
	} else {
		zone_events_schedule_now(zone, ZONE_EVENT_LOAD);
	}
}

#define RETURN_IF_FAILED(str, exception) \
{ \
	if (ret != KNOT_EOK && ret != (exception)) { \
		errors = true; \
		log_zone_error(zone->name, \
		               "failed to purge %s (%s)", (str), knot_strerror(ret)); \
		if (exit_immediately) { \
			return ret; \
		} \
	} \
}

// UBSAN type punning workaround
static bool dname_cmp_sweep_wrap(const uint8_t *zone, void *data)
{
	return knot_dname_cmp((const knot_dname_t *)zone, (const knot_dname_t *)data) != 0;
}

int selective_zone_purge(conf_t *conf, zone_t *zone, purge_flag_t params)
{
	if (conf == NULL || zone == NULL) {
		return KNOT_EINVAL;
	}

	int ret;
	bool errors = false;
	bool exit_immediately = !(params & PURGE_ZONE_BEST);

	// Purge the zone timers.
	if (params & PURGE_ZONE_TIMERS) {
		time_t member = (zone->catalog_gen != NULL ? zone->timers->catalog_member : 0);
		memset(zone->timers, 0, sizeof(*zone->timers));
		zone->timers->catalog_member = member;
		zone->timers->flags |= TIMERS_MODIFIED;

		if (member) {
			ret = zone_timers_write(&zone->server->timerdb, zone->name,
			                        zone->timers, TIMERS_WRITE_DIRTY);
		} else {
			ret = zone_timers_sweep(&zone->server->timerdb,
			                        dname_cmp_sweep_wrap, zone->name);
		}
		zone_timers_sanitize(conf, zone);
		zone->zonefile.bootstrap_cnt = 0;
		RETURN_IF_FAILED("timers", KNOT_ENOENT);
	}

	// Purge the zone file.
	if (params & PURGE_ZONE_ZONEFILE) {
		conf_val_t sync;
		if ((params & PURGE_ZONE_NOSYNC) ||
		    (sync = conf_zone_get(conf, C_ZONEFILE_SYNC, zone->name),
		     conf_int(&sync) > -1)) {
			char *zonefile = conf_zonefile(conf, zone->name);
			ret = (unlink(zonefile) == -1 ? knot_map_errno() : KNOT_EOK);
			free(zonefile);
			RETURN_IF_FAILED("zone file", KNOT_ENOENT);
		}
	}

	// Purge the zone journal.
	if (params & PURGE_ZONE_JOURNAL) {
		ret = journal_scrape_with_md(zone_journal(zone), true);
		RETURN_IF_FAILED("journal", KNOT_ENOENT);
	}

	// Purge keys and related metadata.
	if (params & PURGE_ZONE_KEYS) {
		ret = knot_lmdb_open(zone_kaspdb(zone));
		if (ret == KNOT_EOK) {
			ret = kasp_db_delete_keys(zone_kaspdb(zone), zone->name,
			                          false, !exit_immediately,
			                          !(params & PURGE_ZONE_TRASH));
		}
		RETURN_IF_FAILED("keys", KNOT_ENOENT);
	}

	// Purge KASP DB.
	if (params & PURGE_ZONE_KASPDB) {
		ret = knot_lmdb_open(zone_kaspdb(zone));
		if (ret == KNOT_EOK) {
			ret = kasp_db_delete_all(zone_kaspdb(zone), zone->name);
		}
		RETURN_IF_FAILED("KASP DB", KNOT_ENOENT);
	}

	// Purge Catalog.
	if (params & PURGE_ZONE_CATALOG) {
		ret = catalog_zone_purge(zone->server, conf, zone->name);
		RETURN_IF_FAILED("catalog", KNOT_EOK);
	}

	if (errors) {
		return KNOT_ERROR;
	}

	const char *msg = ((params & PURGE_ZONE_LOG) ||
	                   (params & PURGE_ZONE_DATA) == PURGE_ZONE_DATA) ?
	                  "zone purged" :
	                  "requested zone data purged";
	log_zone_notice(zone->name, "%s", msg);

	return KNOT_EOK;
}

void zone_perform_expire(conf_t *conf, zone_t *zone, bool purge_timers)
{
	// Expiry keeps the captured SOA and its replies for a matching reload.
	zone_contents_t *expired = zone_reset_contents(zone, purge_timers);
	log_zone_info(zone->name, "zone expired");

	synchronize_rcu();

	pthread_mutex_lock(&zone->cu_lock);
	assert(zone->control_update == NULL || !(zone->control_update->flags & UPDATE_WFEV));
	zone_control_clear(zone);
	pthread_mutex_unlock(&zone->cu_lock);

	knot_sem_wait(&zone->cow_lock);
	zone_contents_deep_free(expired);
	knot_sem_post(&zone->cow_lock);

	zone->zonefile.exists = false;

	zone_set_last_master(zone, NULL);

	zone->timers->next_expire = time(NULL);
	zone->timers->next_refresh = zone->timers->next_expire;
	zone->timers->flags |= TIMERS_MODIFIED;
	replan_from_timers(conf, zone);
}

knot_lmdb_db_t *zone_journaldb(const zone_t *zone)
{
	return &zone->server->journaldb;
}

knot_lmdb_db_t *zone_kaspdb(const zone_t *zone)
{
	return &zone->server->kaspdb;
}

catalog_t *zone_catalog(const zone_t *zone)
{
	return &zone->server->catalog;
}

catalog_update_t *zone_catalog_upd(const zone_t *zone)
{
	return &zone->server->catalog_upd;
}

static int journal_insert_flush(conf_t *conf, zone_t *zone,
                                changeset_t *change, changeset_t *extra,
                                const zone_diff_t *diff)
{
	zone_journal_t j = { zone_journaldb(zone), zone->name, conf };

	int ret = journal_insert(j, change, extra, diff);
	if (ret == KNOT_EBUSY) {
		log_zone_notice(zone->name, "journal, flushing the zone to allow old changesets cleanup to free space");

		/* Transaction rolled back, journal released, we may flush. */
		ret = flush_journal(conf, zone, true, false, 0);
		if (ret == KNOT_EOK) {
			ret = journal_insert(j, change, extra, diff);
		}
	}

	return ret;
}

int zone_change_store(conf_t *conf, zone_t *zone, changeset_t *change, changeset_t *extra)
{
	if (conf == NULL || zone == NULL || change == NULL) {
		return KNOT_EINVAL;
	}

	return journal_insert_flush(conf, zone, change, extra, NULL);
}

int zone_diff_store(conf_t *conf, zone_t *zone, const zone_diff_t *diff, changeset_t *extra)
{
	if (conf == NULL || zone == NULL || diff == NULL) {
		return KNOT_EINVAL;
	}

	return journal_insert_flush(conf, zone, NULL, extra, diff);
}

int zone_changes_clear(conf_t *conf, zone_t *zone)
{
	if (conf == NULL || zone == NULL) {
		return KNOT_EINVAL;
	}

	return journal_scrape_with_md(zone_journal(zone), true);
}

int zone_in_journal_store(conf_t *conf, zone_t *zone, zone_contents_t *new_contents)
{
	if (conf == NULL || zone == NULL) {
		return KNOT_EINVAL;
	}

	if (new_contents == NULL) {
		return KNOT_EEMPTYZONE;
	}

	zone_journal_t j = { zone_journaldb(zone), zone->name, conf };

	int ret = journal_insert_zone(j, new_contents);
	if (ret == KNOT_EOK) {
		log_zone_info(zone->name, "zone stored to journal, serial %u",
		              zone_contents_serial(new_contents));
	}

	return ret;
}

int zone_flush_journal(conf_t *conf, zone_t *zone, bool verbose, zone_evflag_t flags)
{
	if (conf == NULL || zone == NULL) {
		return KNOT_EINVAL;
	}

	return flush_journal(conf, zone, false, verbose, flags);
}

bool zone_journal_has_zij(zone_t *zone)
{
	bool exists = false, zij = false;
	(void)journal_info(zone_journal(zone), &exists, NULL, &zij, NULL, NULL, NULL, NULL, NULL);
	return exists && zij;
}

bool zone_journal_same_serial(zone_t *zone, uint32_t serial_to)
{
	bool exists = false;
	uint32_t journal_serial;
	int ret = journal_info(zone_journal(zone), &exists, NULL, NULL, &journal_serial, NULL, NULL, NULL, NULL);
	return ret == KNOT_EOK && exists && journal_serial == serial_to;
}

kserial_t zone_current_soa(const zone_t *zone)
{
	rcu_read_lock();
	const zone_contents_t *contents = rcu_dereference(zone->contents);
	kserial_t soa = { 0 };
	if (!zone_contents_is_empty(contents)) {
		soa = (kserial_t){ zone_contents_serial(contents), true };
	}
	rcu_read_unlock();
	return soa;
}

void zone_schedule_notify_locked(conf_t *conf, zone_t *zone, kserial_t soa, time_t delay, zone_notify_reason_t reason)
{
	conf_val_t val = conf_zone_get(conf, C_NOTIFY_DELAY, zone->name);
	int64_t conf_delay = conf_int(&val);
	bool current_retry = kserial_equal(zone->notify_retry_serial, soa);
	zone_notify_deadline_t full = { time(NULL) + conf_delay + delay, soa.serial, FULL_ALWAYS };
	if (reason == NOTIFY_ON_RELOAD && (zone->notify_state != NOTIFY_IDLE ||
	    zone_retry(zone)->failed.size != 0 || zone_events_full_notify(zone).at != 0)) {
		full.policy = FULL_FOR_SOA;
	} else if (reason == NOTIFY_ON_CHANGE && zone_notify_has_full_scope(zone) && zone->notify_serial.valid) {
		// A suppressed transfer cannot cancel this change. But if the captured
		// full pass ends up covering the live SOA again, don't repeat it.
		full.policy = FULL_UNLESS_ROLLBACK;
		full.serial = zone->notify_serial.serial;
	}
	if (zone->notify_state == NOTIFY_IDLE && !zone->notify_serial.valid &&
	    !(reason == NOTIFY_ON_TRANSFER && current_retry)) {
		// A full delivery after a timer purge supersedes the unqueued retry.
		if (zone->delivery != NULL) {
			notifailed_rmt_dynarray_free(&zone->delivery->retry.failed);
		}
		zone_events_schedule_notify_retry(zone, 0);
	}
	if (!current_retry) {
		zone->notify_retry_serial.valid = false;
		if (zone->notify_state == NOTIFY_IDLE) {
			zone->notify_serial.valid = false;
		}
	}
	if (zone->notify_state != NOTIFY_IDLE) {
		// The delivery can still acknowledge its captured SOA after a live update.
		zone->notify_state = NOTIFY_CHANGED;
	}
	zone_events_schedule_notify(zone, full);
}

void zone_schedule_notify(conf_t *conf, zone_t *zone, time_t delay, zone_notify_reason_t reason)
{
	pthread_mutex_lock(&zone->preferred_lock);
	zone_schedule_notify_locked(conf, zone, zone_current_soa(zone), delay, reason);
	pthread_mutex_unlock(&zone->preferred_lock);
}

void zone_schedule_update(conf_t *conf, zone_t *zone, zone_event_type_t type, time_t delay)
{
	int64_t conf_delay = 0;
	if (zone->contents != NULL) {
		conf_val_t val = conf_zone_get(conf, C_UPDATE_DELAY, zone->name);
		conf_delay = conf_int(&val);
	}
	zone_events_schedule_at(zone, type, time(NULL) + conf_delay + delay);
}

zone_contents_t *zone_switch_contents(zone_t *zone, zone_contents_t *new_contents)
{
	if (zone == NULL) {
		return NULL;
	}

	zone_contents_t *old_contents;
	zone_contents_t **current_contents = &zone->contents;
	old_contents = rcu_xchg_pointer(current_contents, new_contents);

	return old_contents;
}

zone_contents_t *zone_reset_contents(zone_t *zone, bool reset_timers)
{
	if (!reset_timers) {
		// Restoring only zone data is like expiry: the next SOA reconciles the live delivery.
		return zone_switch_contents(zone, NULL);
	}
	pthread_mutex_lock(&zone->preferred_lock);
	zone_contents_t *old_contents = zone_switch_contents(zone, NULL);
	// A restore can bring back the SOA of a captured delivery or of an idle retry.
	if (zone->notify_state == NOTIFY_IDLE && zone_retry(zone)->failed.size == 0) {
		zone->notify_serial.valid = false;
		// An older wire attempt can finish before the restore. No selective
		// retry remains, but its eligible SOA can still own a full follow-up.
		uint32_t eligible = zone->notify_retry_serial.serial;
		if (!zone_notify_full_applies(zone_events_full_notify(zone), eligible) &&
		    !(zone_retry(zone)->full_after_load && zone_retry(zone)->full_serial == eligible)) {
			zone->notify_retry_serial.valid = false;
		}
	} else if (zone->notify_state != NOTIFY_IDLE && zone->delivery->retry.delivery_is_retry) {
		zone->notify_state = NOTIFY_CHANGED;
	}
	notify_ledger_reset(zone);
	pthread_mutex_unlock(&zone->preferred_lock);
	return old_contents;
}

bool zone_is_slave(conf_t *conf, const zone_t *zone)
{
	if (conf == NULL || zone == NULL) {
		return false;
	}

	conf_val_t val = conf_zone_get(conf, C_MASTER, zone->name);
	return (val.code == KNOT_EOK) ? true : false; // Reference item cannot be empty.
}

void zone_set_preferred_master(zone_t *zone, const struct sockaddr_storage *addr)
{
	if (zone == NULL || addr == NULL) {
		return;
	}

	pthread_mutex_lock(&zone->preferred_lock);
	if (zone->preferred_master == NULL) {
		zone->preferred_master = calloc(1, sizeof(*zone->preferred_master));
		assert(zone->preferred_master != NULL);
	}

	if (!sockaddr_net_match(zone->preferred_master, addr, -1)) {
		if (zone->preferred_master->ss_family != AF_UNSPEC) {
			zone->flags |= ZONE_PREF_MASTER_2X; // not zone_set_flag() as the mutex is already locked
		}
		memcpy(zone->preferred_master, addr, sockaddr_len(addr));
	}
	pthread_mutex_unlock(&zone->preferred_lock);
}

void zone_clear_preferred_master(zone_t *zone)
{
	if (zone == NULL) {
		return;
	}

	pthread_mutex_lock(&zone->preferred_lock);
	free(zone->preferred_master);
	zone->preferred_master = NULL;
	zone->flags &= ~ZONE_PREF_MASTER_2X;
	pthread_mutex_unlock(&zone->preferred_lock);
}

void zone_set_last_master(zone_t *zone, const struct sockaddr_storage *addr)
{
	if (zone == NULL) {
		return;
	}

	if (addr == NULL) {
		memset(&zone->timers->last_master, 0, sizeof(zone->timers->last_master));
	} else {
		memcpy(&zone->timers->last_master, addr, sizeof(zone->timers->last_master));
	}
	zone->timers->master_pin_hit = 0;
	zone->timers->flags |= TIMERS_MODIFIED;
}

static void set_flag(zone_t *zone, zone_flag_t flag, bool remove)
{
	if (zone == NULL) {
		return;
	}

	pthread_mutex_lock(&zone->preferred_lock); // this mutex seems OK to be reused for this
	zone->flags = remove ? (zone->flags & ~flag) : (zone->flags | flag);
	pthread_mutex_unlock(&zone->preferred_lock);

	if (flag & ZONE_IS_CATALOG) {
		zone->is_catalog_flag = !remove;
	}
}

void zone_set_flag(zone_t *zone, zone_flag_t flag)
{
	return set_flag(zone, flag, false);
}

void zone_unset_flag(zone_t *zone, zone_flag_t flag)
{
	return set_flag(zone, flag, true);
}

zone_flag_t zone_get_flag(zone_t *zone, zone_flag_t flag, bool clear)
{
	if (zone == NULL) {
		return 0;
	}

	pthread_mutex_lock(&zone->preferred_lock);
	zone_flag_t res = (zone->flags & flag);
	if (clear && res) {
		zone->flags &= ~flag;
	}
	assert(((bool)(zone->flags & ZONE_IS_CATALOG)) == zone->is_catalog_flag);
	pthread_mutex_unlock(&zone->preferred_lock);

	return res;
}

const knot_rdataset_t *zone_soa(const zone_t *zone)
{
	if (!zone || zone_contents_is_empty(zone->contents)) {
		return NULL;
	}

	return node_rdataset(zone->contents->apex, KNOT_RRTYPE_SOA);
}

uint32_t zone_soa_expire(const zone_t *zone)
{
	const knot_rdataset_t *soa = zone_soa(zone);
	return soa == NULL ? 0 : knot_soa_expire(soa->rdata);
}

bool zone_expired(const zone_t *zone)
{
	if (!zone) {
		return false;
	}

	return zone->timers_static->next_expire > 0 && zone->timers_static->next_expire <= time(NULL);
}

static void time_set_default(time_t *time, time_t value)
{
	assert(time);

	if (*time == 0) {
		*time = value;
	}
}

void zone_timers_sanitize(conf_t *conf, zone_t *zone)
{
	assert(conf);
	assert(zone);

	time_t now = time(NULL);
	zone_timers_t prev = *zone->timers;

	// assume now if we don't know when we flushed
	time_set_default(&zone->timers->last_flush, now);

	if (zone_is_slave(conf, zone)) {
		// assume now if we don't know
		time_set_default(&zone->timers->next_refresh, now);
		if (zone->is_catalog_flag) {
			zone->timers->next_expire = 0;
		}
	} else {
		// invalidate if we don't have a master
		zone->timers->next_refresh = 0;
		zone->timers->flags &= ~LAST_REFRESH_OK;
		zone->timers->next_expire = 0;
	}

	if (memcmp(&prev, zone->timers, sizeof(prev)) != 0) {
		zone->timers->flags |= TIMERS_MODIFIED;
	}
}

int zone_timers_begin(zone_t *zone)
{
	zone_timers_t *copy = malloc(sizeof(*copy));
	if (copy == NULL) {
		return KNOT_ENOMEM;
	}
	pthread_mutex_lock(&zone->preferred_lock);
	assert(zone->timers == zone->timers_static && !zone->xfr_changed);
	*copy = *zone->timers_static;
	zone->timers = copy;
	pthread_mutex_unlock(&zone->preferred_lock);
	return KNOT_EOK;
}

typedef struct {
	struct rcu_head rcuhead;
	zone_timers_t *timers;
} zone_timers_cleanup_t;

static void timers_cleanup(struct rcu_head *head)
{
	zone_timers_cleanup_t *cleanup = (zone_timers_cleanup_t *)head;
	free(cleanup->timers);
	free(cleanup);
}

// Delivery and zone events can both outlive the timer-db-sync setting they started with.
static bool sync_timers_immediately(void)
{
	rcu_read_lock();
	bool immediate = conf()->cache.db_timer_db_sync == TIMER_DB_SYNC_IMMEDIATE;
	rcu_read_unlock();
	return immediate;
}

void zone_timers_snapshot_locked(const zone_t *zone, zone_timers_t *timers)
{
	*timers = *zone->timers_static;
	notify_ledger_apply(zone, timers);
}

void zone_timers_snapshot(zone_t *zone, zone_timers_t *timers)
{
	pthread_mutex_lock(&zone->preferred_lock);
	zone_timers_snapshot_locked(zone, timers);
	pthread_mutex_unlock(&zone->preferred_lock);
}

// Caller holds preferred_lock. Neither a control request nor a reply can publish
// signing metadata (or any other timer) from an unfinished zone transaction.
static int write_published_timers(zone_t *zone, zone_timers_write_mode_t mode)
{
	zone_timers_t timers;
	zone_timers_snapshot_locked(zone, &timers);
	return zone_timers_write(&zone->server->timerdb, zone->name, &timers, mode);
}

bool zone_xfr_is_frozen(const zone_t *zone)
{
	rcu_read_lock();
	const zone_timers_t *published = rcu_dereference(zone->timers_static);
	bool frozen = CMM_LOAD_SHARED(published->xfr_frozen);
	rcu_read_unlock();
	return frozen;
}

int zone_set_xfr_frozen(zone_t *zone, bool frozen)
{
	pthread_mutex_lock(&zone->preferred_lock);
	zone_timers_t *published = zone->timers_static;
	CMM_STORE_SHARED(published->xfr_frozen, frozen);
	published->control_dirty = true;
	zone->xfr_changed = (zone->timers != published);
	int ret = KNOT_EOK;
	if (sync_timers_immediately()) {
		ret = write_published_timers(zone, TIMERS_WRITE_IF_CHANGED);
		if (ret == KNOT_EOK) {
			published->control_dirty = false;
		}
	}
	pthread_mutex_unlock(&zone->preferred_lock);
	log_zone_info(zone->name, "outgoing XFR %s", frozen ? "frozen" : "unfrozen");
	return ret;
}

int zone_timers_flush_notify(zone_t *zone, bool complete, bool publish)
{
	if ((!zone->notify_ack_pending && (complete || !zone_timers_dirty(zone->timers_static))) ||
	    !sync_timers_immediately()) {
		return KNOT_EOK;
	}
	// After a mode switch, even an older published record may still need to replace stale disk state.
	return write_published_timers(zone, publish ? TIMERS_WRITE_DIRTY : TIMERS_WRITE_IF_CHANGED);
}

int zone_timers_commit(zone_t *zone, bool consume_notify_ack)
{
	if (zone->timers_static == zone->timers) {
		return KNOT_EOK;
	}

	// Serialize immediate writes with the NOTIFY worker's write of the published timers.
	pthread_mutex_lock(&zone->preferred_lock);
	bool published_change = zone->xfr_changed || zone->notify_ack_pending;
	if (zone->xfr_changed) {
		// Freeze/thaw completed after begin. The private copy (even an
		// imported one) must not roll that control operation back.
		zone->timers->xfr_frozen = zone->timers_static->xfr_frozen;
		zone->timers->control_dirty = true;
		zone->xfr_changed = false;
	}
	bool immediate = sync_timers_immediately();
	if (consume_notify_ack || immediate) {
		notify_ledger_apply(zone, zone->timers);
	}
	int ret = KNOT_EOK;
	if (immediate) {
		// A reply or freeze may already be on disk. Compare the whole
		// record: this event can have other changes.
		zone_timers_write_mode_t mode = published_change ? TIMERS_WRITE_IF_CHANGED : TIMERS_WRITE_DIRTY;
		ret = zone_timers_write(&zone->server->timerdb, zone->name, zone->timers, mode);
		if (ret != KNOT_EOK) {
			log_zone_error(zone->name, "failed to update persistent timer DB (%s)",
			               knot_strerror(ret));
		}
	}
	zone_timers_t *old_static = rcu_xchg_pointer(&zone->timers_static, zone->timers);
	if (consume_notify_ack && ret == KNOT_EOK) {
		zone->notify_ack_pending = false;
	}
	zone_notify_release_targets(zone);
	pthread_mutex_unlock(&zone->preferred_lock);

	zone_timers_cleanup_t *cleanup = calloc(1, sizeof(*cleanup));
	if (cleanup != NULL) {
		cleanup->timers = old_static;
		call_rcu((struct rcu_head *)cleanup, timers_cleanup);
	}

	return ret;
}

static int try_remote(conf_t *conf, zone_t *zone, zone_master_cb callback,
                      void *callback_data, const char *err_str, const char *remote_id,
                      conf_val_t *remote, zone_master_fallback_t *fallback,
                      const char *remote_prefix)
{
	int ret = KNOT_ERROR;

	conf_val_t addr = conf_id_get(conf, C_RMT, C_ADDR, remote);
	size_t addr_count = conf_val_count(&addr);
	assert(addr_count > 0);
	assert(fallback->address);

	for (size_t i = 0; i < addr_count && fallback->address; i++) {
		conf_remote_t master = conf_remote(conf, remote, i);
		ret = callback(conf, zone, &master, callback_data, fallback);
		if (ret == KNOT_EOK) {
			return ret;
		}

		char addr_str[SOCKADDR_STRLEN] = { 0 };
		sockaddr_tostr(addr_str, sizeof(addr_str), &master.addr);
		log_zone_info(zone->name, "%s, %sremote %s, address %s, failed (%s)",
		              err_str, remote_prefix, remote_id, addr_str, knot_strerror(ret));
	}

	log_zone_warning(zone->name, "%s, %sremote %s not usable",
	                 err_str, remote_prefix, remote_id);

	return ret;
}

int zone_master_try(conf_t *conf, zone_t *zone, zone_master_cb callback,
                    void *callback_data, const char *err_str)
{
	if (conf == NULL || zone == NULL || callback == NULL || err_str == NULL) {
		return KNOT_EINVAL;
	}

	conf_val_t val = conf_zone_get(conf, C_MASTER_PIN_TOL, zone->name);
	uint32_t pin_tolerance = conf_int(&val);

	/* Find last and preferred master in conf. */

	const char *last_id = NULL, *preferred_id = NULL;
	conf_val_t last = { 0 }, preferred = { 0 };
	int idx = 0, last_idx = -1, preferred_idx = -1;
	bool preferred_2x = false;

	conf_val_t masters = conf_zone_get(conf, C_MASTER, zone->name);
	conf_mix_iter_t iter;
	conf_mix_iter_init(conf, &masters, &iter);
	pthread_mutex_lock(&zone->preferred_lock);
	while (iter.id->code == KNOT_EOK) {
		conf_val_t addr = conf_id_get(conf, C_RMT, C_ADDR, iter.id);
		size_t addr_count = conf_val_count(&addr);

		for (size_t i = 0; i < addr_count; i++) {
			conf_remote_t remote = conf_remote(conf, iter.id, i);
			if (zone->preferred_master != NULL &&
			    sockaddr_net_match(&remote.addr, zone->preferred_master, -1)) {
				preferred_id = conf_str(iter.id);
				preferred = *iter.id;
				preferred_idx = idx;
				preferred_2x = (zone->flags & ZONE_PREF_MASTER_2X);
			}
			if (pin_tolerance > 0 &&
			    sockaddr_net_match(&remote.addr, (struct sockaddr_storage *)&zone->timers->last_master, -1)) {
				last_id = conf_str(iter.id);
				last = *iter.id;
				last_idx = idx;
			}
		}

		idx++;
		conf_mix_iter_next(&iter);
	}
	pthread_mutex_unlock(&zone->preferred_lock);

	int ret = KNOT_EOK;

	/* Try the preferred server. */

	if (preferred_idx >= 0) {
		zone_master_fallback_t fallback = {
			true, true, preferred_idx == last_idx, pin_tolerance
		};
		ret = try_remote(conf, zone, callback, callback_data, err_str,
		                 preferred_id, &preferred, &fallback, "notifier ");
		if (ret == KNOT_EOK && !fallback.was_refresh) {
			log_zone_warning(zone->name, "NOTIFYing master is %s", fallback.was_outdated ? "outdated" : "up-to-date");
		}
		if ((ret == KNOT_EOK && !preferred_2x) || !fallback.remote) {
			return ret; // Success or local error.
		}
	}

	/* Try the last server. */

	zone_master_fallback_t fallback = {
	        true, true, true, pin_tolerance
	};
	if (last_idx >= 0 && last_idx != preferred_idx) {
		ret = try_remote(conf, zone, callback, callback_data, err_str,
		                 last_id, &last, &fallback, "pinned ");
		if (!fallback.remote) {
			return ret; // Local error.
		}
	}

	/* Try all the other servers. */

	conf_val_reset(&masters);
	conf_mix_iter_init(conf, &masters, &iter);
	fallback.trying_last = false;
	for (idx = 0; iter.id->code == KNOT_EOK && fallback.remote; idx++) {
		if (idx != last_idx && idx != preferred_idx) {
			fallback.address = true;
			conf_val_t remote = *iter.id;
			ret = try_remote(conf, zone, callback, callback_data, err_str,
			                 conf_str(&remote), &remote, &fallback, "");
			if (!fallback.remote) {
				break; // Local error.
			}
		}
		conf_mix_iter_next(&iter);
	}

	if (fallback.was_outdated && (!fallback.was_refresh && !fallback.was_uptodate)) {
		log_zone_warning(zone->name, "all masters are outdated");
	}

	return ret == KNOT_EOK ? KNOT_EOK : KNOT_ENOMASTER;
}

int zone_dump_to_dir(conf_t *conf, zone_t *zone, const char *dir)
{
	if (zone == NULL || dir == NULL) {
		return KNOT_EINVAL;
	}

	if (zone->contents == NULL) {
		return KNOT_EEMPTYZONE;
	}

	size_t dir_len = strlen(dir);
	if (dir_len == 0) {
		return KNOT_EINVAL;
	}

	char *zonefile = conf_zonefile(conf, zone->name);
	char *zonefile_basename = strrchr(zonefile, '/');
	if (zonefile_basename == NULL) {
		zonefile_basename = zonefile;
	}

	size_t target_length = strlen(zonefile_basename) + dir_len + 2;
	char target[target_length];
	(void)snprintf(target, target_length, "%s/%s", dir, zonefile_basename);
	if (strcmp(target, zonefile) == 0) {
		free(zonefile);
		return KNOT_EDENIED;
	}
	free(zonefile);

	return zonefile_write_skip(target, zone->contents, conf);
}

bool zone_includes_configured(conf_t *conf, zone_t *zone)
{
	return conf_zone_get(conf, C_REVERSE_GEN, zone->name).code == KNOT_EOK ||
	       conf_zone_get(conf, C_INCLUDE_FROM, zone->name).code == KNOT_EOK;
}

int zone_includes_add(zone_t *zone, zone_t *include, zone_include_method_t method)
{
	zone_include_t *n = calloc(1, sizeof(*n));
	if (n == NULL) {
		return KNOT_ENOMEM;
	}
	n->include = include;
	n->method = method;
	add_tail(&zone->include_from, &n->n);
	return KNOT_EOK;
}

void zone_includes_rem(zone_t *zone, zone_t *include)
{
	zone_include_t *n, *nxt;
	WALK_LIST_DELSAFE(n, nxt, zone->include_from) {
		if (n->include == include) {
			rem_node(&n->n);
			free(n);
		}
	}
}

void zone_includes_upd(zone_t *zone, zone_t *include, zone_t *old)
{
	zone_include_t *n;
	WALK_LIST(n, zone->include_from) {
		if (n->include == old) {
			n->include = include;
		}
	}
}

void zone_includes_clear(zone_t *zone)
{
	zone_include_t *n, *next;
	WALK_LIST_DELSAFE(n, next, zone->include_from) {
		free(n);
	}
	init_list(&zone->include_from);
}

void zone_local_notify_subscribe(zone_t *zone, zone_t *subscribe)
{
	ptrlist_add(&zone->internal_notify, subscribe, NULL);
}

void zone_local_notify_update(zone_t *zone, zone_t *subscribe, zone_t *old)
{
	ptrnode_t *n;
	WALK_LIST(n, zone->internal_notify) {
		if (n->d == old) {
			n->d = subscribe;
		}
	}
}

void zone_local_notify_unsubscribe(zone_t *zone, zone_t *subscribe)
{
	ptrlist_find_rem(&zone->internal_notify, subscribe, NULL);
}

void zone_local_notify(conf_t *conf, zone_t *zone)
{
	ptrnode_t *n;
	WALK_LIST(n, zone->internal_notify) {
		zone_t *to_notify = n->d;
		zone_schedule_update(conf, to_notify, zone_is_slave(conf, to_notify) ? ZONE_EVENT_REFRESH : ZONE_EVENT_LOAD, 0);
	}
}

int zone_set_master_serial(zone_t *zone, uint32_t serial)
{
	return kasp_db_store_serial(zone_kaspdb(zone), zone->name, KASPDB_SERIAL_MASTER, serial);
}

int zone_get_master_serial(zone_t *zone, uint32_t *serial)
{
	return kasp_db_load_serial(zone_kaspdb(zone), zone->name, KASPDB_SERIAL_MASTER, serial);
}

int zone_set_lastsigned_serial(conf_t *conf, zone_t *zone, uint32_t serial)
{
	conf_val_t val = conf_zone_get(conf, C_DNSSEC_META_DB, zone->name);
	if (conf_opt(&val) == DNSSEC_META_DB_KASP) {
		zone->timers->flags &= ~LAST_SIGNED_SERIAL_VALID;
		return kasp_db_store_serial(zone_kaspdb(zone), zone->name, KASPDB_SERIAL_LASTSIGNED, serial);
	}

	bool extra_txn = (zone->control_update != NULL && zone->timers == zone->timers_static && zone_timers_begin(zone) == KNOT_EOK); // zone_update_commit() is not within a zone event in case of control_update
	zone->timers->last_signed_serial = serial;
	zone->timers->flags |= LAST_SIGNED_SERIAL_FOUND | LAST_SIGNED_SERIAL_VALID | TIMERS_MODIFIED;
	if (extra_txn) {
		zone_timers_commit(zone, false);
	}
	return KNOT_EOK;
}

int zone_get_lastsigned_serial(conf_t *conf, zone_t *zone, uint32_t *serial)
{
	int ret = KNOT_ENOENT;
	conf_val_t val = conf_zone_get(conf, C_DNSSEC_META_DB, zone->name);
	if (conf_opt(&val) == DNSSEC_META_DB_KASP) {
		ret = kasp_db_load_serial(zone_kaspdb(zone), zone->name, KASPDB_SERIAL_LASTSIGNED, serial);
	}
	if (ret == KNOT_ENOENT && (zone->timers->flags & LAST_SIGNED_SERIAL_VALID)) {
		*serial = zone->timers->last_signed_serial;
		ret = KNOT_EOK;
	}
	return ret;
}

int slave_zone_serial(zone_t *zone, conf_t *conf, uint32_t *serial)
{
	int ret = KNOT_EOK;
	assert(zone->contents != NULL);
	*serial = zone_contents_serial(zone->contents);

	conf_val_t val = conf_zone_get(conf, C_DNSSEC_SIGNING, zone->name);
	if (conf_bool(&val) || zone_includes_configured(conf, zone)) {
		ret = zone_get_master_serial(zone, serial);
	}

	return ret;
}

time_t zone_bootstrap_next(uint8_t *count)
{
	// Let the increment gradually grow in a sensible way.
	time_t increment = 5 * (*count) * (*count);

	if (increment < 7200) { // two hours
		(*count)++;
	} else {
		increment = 7200;
	}

	// Add a random delay to prevent burst refresh.
	return increment + dnssec_random_uint16_t() % MIN(30, (1 + *count) * 5);
}

void zone_update_error(conf_t *conf, zone_t *zone)
{
	if (conf != NULL && zone != NULL) {
		stats_server_increment(stats_server_zone_upd_err);
		if (conf->cache.srv_dbus_event & DBUS_EVENT_ZONE_UPDATED) {
			dbus_emit_zone_updated(zone->name, false, 0);
		}
	}
}
