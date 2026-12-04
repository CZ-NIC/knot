/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#pragma once

#include "contrib/atomic.h"
#include "contrib/semaphore.h"
#include "knot/catalog/catalog_update.h"
#include "knot/conf/conf.h"
#include "knot/conf/confio.h"
#include "knot/journal/journal_basic.h"
#include "knot/journal/serialization.h"
#include "knot/events/events.h"
#include "knot/updates/changesets.h"
#include "knot/zone/contents.h"
#include "knot/zone/notify-target.h"
#include "knot/zone/serial.h"
#include "knot/zone/timers.h"
#include "libknot/dname.h"
#include "libknot/dynarray.h"
#include "libknot/packet/pkt.h"

struct zone_update;
struct zone_backup_ctx;

/*!
 * \brief Zone flags.
 *
 * When updating check create_zone_reload() if the flag mask is ok.
 */
typedef enum {
	ZONE_IS_CATALOG     = 1 << 5, /*!< This is a catalog. */
	ZONE_IS_CAT_MEMBER  = 1 << 6, /*!< This zone exists according to a catalog. */
	ZONE_LAST_SIGN_OK   = 1 << 9, /*!< Last full-sign event finished OK. */
	ZONE_PREF_MASTER_2X = 1 << 10, /*!< Preferred master has been overwritten at least once. */
	ZONE_RDB_RELOAD     = 1 << 11, /*!< Full zone reload from database. */

	ZONE_FLAG_MAX       = 1 << 19, /*!< Maximal usable flag below purge_flag_t. */
	ZONE_FLAG_TYPESIZE  = 1 << 30, /*!< Enforces the compiler to use 32-bit variable for this enum. */
} zone_flag_t;

/*!
 * \brief Track unsuccessful NOTIFY targets.
 */
typedef uint64_t notifailed_rmt_hash;
knot_dynarray_declare(notifailed_rmt, notifailed_rmt_hash, DYNARRAY_VISIBILITY_NORMAL, 4);

typedef struct {
	notifailed_rmt_dynarray_t failed; //!< A negative size retries all captured peers after allocation failure.
	uint64_t targets_hash;  //!< Request settings for the destinations still covered by this delivery.
	time_t parked_until;    //!< Retry deadline held while all remaining failed names are absent.
	time_t full_after_load; //!< Full delivery awaiting the same SOA and a recipient check.
	uint32_t full_serial;   //!< SOA for which the full recipient list was captured.
	uint32_t reload_serial; //!< SOA of the load waiting for a reply.
	bool reload_waiting;    //!< Its answering attempt was stale; await the corrected route.
	bool acknowledged;      //!< A destination acknowledged this serial with these settings.
	bool delivery_is_retry; //!< Kind of the captured pass, independent of failures observed since dispatch.
	bool manual;            //!< A queued user request is not superseded by a delayed automatic pass.
} zone_notify_retry_t;

/*! Allocated under preferred_lock on first capture, not on zone creation/load. */
typedef struct {
	zone_notify_retry_t retry;
	notify_target_dynarray_t targets; //!< Addresses eligible for the current delivery.
	notify_program_dynarray_t work;   //!< Per-name reports retained across retries.
	notify_receipt_t receipt;         //!< Compact proof independent of the next capture.
} zone_notify_delivery_t;

/*!
 * \brief Zone purging parameter flags.
 *
 * \warning Note they are and must be mutually exclusive with zone_flag_t so that they can be stored in zone->flags.
 */
typedef enum {
	PURGE_ZONE_BEST     = 1 << 20, /*!< Best effort -- continue on failures. */
	PURGE_ZONE_LOG      = 1 << 21, /*!< Log a purged zone even if requested less. */
	PURGE_ZONE_NOSYNC   = 1 << 22, /*!< Remove even zone files with disabled syncing. */
	PURGE_ZONE_TIMERS   = 1 << 23, /*!< Purge the zone timers. */
	PURGE_ZONE_ZONEFILE = 1 << 24, /*!< Purge the zone file. */
	PURGE_ZONE_JOURNAL  = 1 << 25, /*!< Purge the zone journal. */
	PURGE_ZONE_KEYS     = 1 << 26, /*!< Purge keys and related metadata. */
	PURGE_ZONE_KASPDB   = 1 << 27, /*!< Purge KASP DB. */
	PURGE_ZONE_CATALOG  = 1 << 28, /*!< Purge the catalog. */
	PURGE_ZONE_EXPIRE   = 1 << 29, /*!< Expire the zone, free contents. */
	PURGE_ZONE_TRASH    = 1 << 30, /*!< When purging keys, purge also the keys in trash. */
} purge_flag_t;

/*!< All data. */
#define PURGE_ZONE_DATA  (PURGE_ZONE_TIMERS | PURGE_ZONE_ZONEFILE | PURGE_ZONE_JOURNAL | \
                          PURGE_ZONE_KASPDB | PURGE_ZONE_CATALOG)

/*!< Standard purge (including keys; respect C_ZONEFILE_SYNC param). */
#define PURGE_ZONE_ALL   (PURGE_ZONE_DATA | PURGE_ZONE_KEYS | PURGE_ZONE_BEST | PURGE_ZONE_LOG)

/*!< All purge-related flags. */
#define PURGE_ZONE_FLAGS (PURGE_ZONE_ALL | PURGE_ZONE_NOSYNC | PURGE_ZONE_EXPIRE | PURGE_ZONE_TRASH)

/*!
 * \brief Structure for holding DNS zone.
 */
typedef struct zone
{
	knot_dname_t *name;
	zone_contents_t *contents;
	zone_flag_t flags;
	bool is_catalog_flag; //!< Lock-less indication of ZONE_IS_CATALOG flag.
	bool started;         //!< Lock-less indication of a started zone.

	/*! \brief Zonefile parameters. */
	struct {
		struct timespec mtime;
		uint32_t serial;
		bool exists;
		bool resigned;
		bool retransfer;
		uint8_t bootstrap_cnt; //!< Rebootstrap count (not related to zonefile).
	} zonefile;

	/*! \brief Zone events. */
	zone_timers_t *timers;        //!< Persistent zone timers.
	zone_timers_t *timers_static; //!< An instance of zone_timers structure which is safe to read from anywhere under rcu_read_lock.
	bool xfr_changed;             //!< Control set the published XFR state during a private timer transaction.
	zone_events_t events;         //!< Zone events timers.

	zone_notify_delivery_t *delivery;
	knot_rrset_t *notify_soa;     //!< SOA owned by the queued delivery until its worker takes it.
	// Non-idle from successful capture to logical completion, under preferred_lock.
	enum { NOTIFY_IDLE, NOTIFY_PENDING, NOTIFY_RELOADED, NOTIFY_CHANGED } notify_state;
	kserial_t notify_serial;       //!< SOA for the current delivery and its acknowledgements.
	kserial_t notify_retry_serial; //!< Latest serial eligible for a retry of that delivery.
	kserial_t notify_ack;          //!< Replacement last-notified timer; invalid to retract an obsolete ACK.
	bool notify_ack_pending;       //!< The replacement has not been committed by the zone worker.
	notify_ledger_t notify_ledger; //!< Credit and timer transitions, even without a capture.

	/*! \brief DDNS queue and lock. */
	pthread_mutex_t ddns_lock;
	size_t ddns_queue_size;
	list_t ddns_queue;

	/*! \brief Control update context. */
	struct zone_update *control_update;
	knot_atomic_uint16_t control_state; //!< Status only; readers need not wait for signing under cu_lock.
	pthread_mutex_t cu_lock;
	bool ctl_reloading; //!< Forced replacement, read under ctl_lock or ctl_notify_lock.

	/*! \brief Ensue one COW transaction on zone's trees at a time. */
	knot_sem_t cow_lock;

	/*! \brief Special thread that performs update_clear if delayed by outstanding XFR. */
	pthread_t update_clear_thr;

	/*! \brief Pointer on running server with e.g. KASP db, journal DB, catalog... */
	struct server *server;

	/*! \brief Zone backup context (NULL unless backup pending). */
	knot_atomic_ptr_t backup_ctx;

	/*! \brief Catalog-generate feature. */
	knot_dname_t *catalog_gen;
	catalog_update_t *cat_members;
	const char *catalog_group;

	/*! \brief Auto-generated reverse zones... */
	list_t include_from;
	list_t internal_notify;

	/*! \brief Preferred master lock. Also used for flags access. */
	pthread_mutex_t preferred_lock;
	/*! \brief Preferred master for remote operation. */
	struct sockaddr_storage *preferred_master;

	/*! \brief Query modules. */
	list_t query_modules;
	struct query_plan *query_plan;
} zone_t;

/*! Read-only retry state before a zone's first capture. No reader allocates it. */
static inline const zone_notify_retry_t *zone_retry(const zone_t *zone)
{
	static const zone_notify_retry_t empty = { 0 };
	return zone->delivery != NULL ? &zone->delivery->retry : &empty;
}

/*! Caller holds preferred_lock. A partial failure does not turn an active full pass into a retry. */
static inline bool zone_notify_retrying(const zone_t *zone)
{
	return zone->notify_state == NOTIFY_IDLE ? zone_retry(zone)->failed.size != 0 :
	                                          zone->delivery->retry.delivery_is_retry;
}

/*! Full delivery or a retry completing that same SOA, not a retry advanced by a transfer. */
static inline bool zone_notify_has_full_scope(const zone_t *zone)
{
	return zone->notify_state != NOTIFY_IDLE && (!zone->delivery->retry.delivery_is_retry ||
	       zone->notify_serial.serial == zone->delivery->retry.full_serial);
}

static inline bool zone_notify_full_applies(zone_notify_deadline_t full, uint32_t serial)
{
	return full.at && (full.policy != FULL_FOR_SOA || full.serial == serial);
}

/*! The scheduled full pass applies to this SOA but the full recipient capture did not. */
static inline bool zone_notify_needs_full(const zone_t *zone, zone_notify_deadline_t full, uint32_t serial)
{
	return zone_notify_full_applies(full, serial) &&
	       (zone->delivery == NULL || zone->delivery->retry.full_serial != serial);
}

typedef enum {
	ZONE_CONTROL_NONE,
	ZONE_CONTROL_OPEN,
	ZONE_CONTROL_EXTERNAL,
} zone_control_state_t;

/*! Publish the transaction slot and its status under cu_lock. */
void zone_control_set(zone_t *zone, struct zone_update *update, zone_control_state_t state);

typedef enum {
	ZONE_INCLUDE_REVERSE,
	ZONE_INCLUDE_FLATTEN,
} zone_include_method_t;

typedef struct {
	node_t n;
	zone_t *include;
	zone_include_method_t method;
} zone_include_t;

/*!
 * \brief Creates new zone with empty zone content.
 *
 * \param name  Zone name.
 *
 * \return The initialized zone structure or NULL if an error occurred.
 */
zone_t* zone_new(const knot_dname_t *name);

/*!
 * \brief Deallocates the zone structure.
 *
 * \note The function also deallocates all bound structures (contents, etc.).
 *
 * \param zone_ptr Zone to be freed.
 */
void zone_free(zone_t **zone_ptr);

/*!
 * \brief Clear zone contents (->SERVFAIL), reset modules, plan LOAD.
 *
 * \param conf   Current configuration.
 * \param zone   Zone to be re-set.
 */
void zone_reset(conf_t *conf, zone_t *zone);

/*!
 * \brief Purges selected zone components.
 *
 * \param conf    Current configuration.
 * \param zone    Zone to be purged.
 * \param params  Zone components to be purged and the purging mode
 *                (with PURGE_ZONE_BEST try to purge everything requested,
 *                otherwise exit on the first failure).
 *
 * \return        KNOT_E*
 */
int selective_zone_purge(conf_t *conf, zone_t *zone, purge_flag_t params);

/*!
 * \brief Expire zone, NULL and free zone->contents, clear CTL txn, expire timers, replan events.
 */
void zone_perform_expire(conf_t *conf, zone_t *zone, bool purge_timers);

/*!
 * \brief Clears possible control update transaction.
 *
 * \param zone Zone to be cleared.
 */
void zone_control_clear(zone_t *zone);

/*! Abort an open transaction, including one awaiting external validation. Caller holds cu_lock. */
bool zone_control_abort(zone_t *zone);

/*!
 * \brief Common database getters.
 */
knot_lmdb_db_t *zone_journaldb(const zone_t *zone);
knot_lmdb_db_t *zone_kaspdb(const zone_t *zone);
catalog_t *zone_catalog(const zone_t *zone);
catalog_update_t *zone_catalog_upd(const zone_t *zone);

/*!
 * \brief Only for RO journal operations.
 */
inline static zone_journal_t zone_journal(zone_t *zone)
{
	zone_journal_t j = { zone_journaldb(zone), zone->name, NULL };
	return j;
}

int zone_change_store(conf_t *conf, zone_t *zone, changeset_t *change, changeset_t *extra);
int zone_diff_store(conf_t *conf, zone_t *zone, const zone_diff_t *diff, changeset_t *extra);
int zone_changes_clear(conf_t *conf, zone_t *zone);
int zone_in_journal_store(conf_t *conf, zone_t *zone, zone_contents_t *new_contents);

/*! \brief Synchronize zone file with journal. */
int zone_flush_journal(conf_t *conf, zone_t *zone, bool verbose, zone_evflag_t flags);

bool zone_journal_has_zij(zone_t *zone);

bool zone_journal_same_serial(zone_t *zone, uint32_t serial_to);

typedef enum {
	NOTIFY_FULL,             //!< All current recipients.
	NOTIFY_RETRY,            //!< Failed peers; may include new recipients if no delay is configured.
	NOTIFY_RETRY_ONLY,       //!< A later full deadline owns any new recipients.
} zone_notify_pass_t;

/*! Capture the SOA and eligible recipients under the caller's preferred_lock. */
int zone_notify_prepare_locked(zone_t *zone, zone_notify_pass_t pass);
bool zone_notify_targets_covered(conf_t *conf, zone_t *zone);
/*! Does the report's per-request evidence cover the name's current address list? */
bool zone_notify_report_covers(zone_t *zone, conf_t *conf, conf_val_t *id, notify_outcome_t outcome);
/*! Does this selective pass (or a full pass restricted by transfer suppression) own the name? */
bool zone_notify_owes_name(zone_t *zone, uint64_t id, bool unchanged);
/*! Forget disabled recipients on reload. Caller owns a drained zone or holds preferred_lock on an idle one. */
void zone_notify_retain_targets(conf_t *conf, zone_t *zone);
/*! Release idle recipient storage under preferred_lock. */
void zone_notify_release_targets(zone_t *zone);
/*! Observe outstanding work and re-arm a parked retry if its recipient returns. No network I/O. */
void zone_notify_configured(zone_t *zone, conf_t *conf, conf_t *previous);
void zone_notify_sync(zone_t *zone);
/*! Flush only published timers according to the live sync policy. Caller holds preferred_lock. */
int zone_timers_flush_notify(zone_t *zone, bool complete, bool publish);

/*! Reconcile an imported timer record before publishing it, possibly while still unloaded. */
void zone_timers_imported(zone_t *zone);
/*! Read the published SOA serial under RCU; invalid if the zone has no contents. */
kserial_t zone_current_soa(const zone_t *zone);

typedef enum { NOTIFY_ON_CHANGE, NOTIFY_ON_TRANSFER, NOTIFY_ON_RELOAD } zone_notify_reason_t;
void zone_schedule_notify(conf_t *conf, zone_t *zone, time_t delay, zone_notify_reason_t reason);
/*! Schedule the delivery for the SOA just checked by the caller under preferred_lock. */
void zone_schedule_notify_locked(conf_t *conf, zone_t *zone, kserial_t soa, time_t delay, zone_notify_reason_t reason);

void zone_schedule_update(conf_t *conf, zone_t *zone, zone_event_type_t type, time_t delay);

/*!
 * \brief Atomically switch the content of the zone.
 */
zone_contents_t *zone_switch_contents(zone_t *zone, zone_contents_t *new_contents);

/*! Unload for restore or purge. Only a timer reset discards a reply from an unfinished pass. */
zone_contents_t *zone_reset_contents(zone_t *zone, bool reset_timers);

/*! Publish contents and reconcile deferred NOTIFY work atomically with network replies. */
zone_contents_t *zone_publish_contents(zone_t *zone, zone_contents_t *contents, bool suppress_notify);

/*! \brief Checks if the zone is slave. */
bool zone_is_slave(conf_t *conf, const zone_t *zone);

/*! \brief Sets the address as a preferred master address. */
void zone_set_preferred_master(zone_t *zone, const struct sockaddr_storage *addr);

/*! \brief Clears the current preferred master address. */
void zone_clear_preferred_master(zone_t *zone);

/*! \brief Updates the last master address used. */
void zone_set_last_master(zone_t *zone, const struct sockaddr_storage *addr);

/*! \brief Sets a zone flag. */
void zone_set_flag(zone_t *zone, zone_flag_t flag);

/*! \brief Unsets a zone flag. */
void zone_unset_flag(zone_t *zone, zone_flag_t flag);

/*! \brief Returns if a flag is set (and optionally clears it). */
zone_flag_t zone_get_flag(zone_t *zone, zone_flag_t flag, bool clear);

/*! \brief Get zone SOA RR. */
const knot_rdataset_t *zone_soa(const zone_t *zone);

/*! \brief Get zone SOA EXPIRE field, or 0 if empty zone. */
uint32_t zone_soa_expire(const zone_t *zone);

/*! \brief Check if zone is expired according to timers. */
bool zone_expired(const zone_t *zone);

/*!
 * \brief Set default timers for new zones or invalidate if not valid.
 */
void zone_timers_sanitize(conf_t *conf, zone_t *zone);

/*! Change outgoing transfer admission without touching another thread's private timers. */
int zone_set_xfr_frozen(zone_t *zone, bool frozen);
bool zone_xfr_is_frozen(const zone_t *zone);

/*! Snapshot published timers and pending replies without consuming them. */
void zone_timers_snapshot(zone_t *zone, zone_timers_t *timers);
/*! As above with preferred_lock held by the caller. */
void zone_timers_snapshot_locked(const zone_t *zone, zone_timers_t *timers);
int zone_timers_begin(zone_t *zone);
/*! Publish the timer transaction. An ACK event consumes its pending reply on success. */
int zone_timers_commit(zone_t *zone, bool consume_notify_ack);

typedef struct {
	bool address;     //!< Fallback to next remote address is required.
	bool remote;      //!< Fallback to next remote server is required.
	bool trying_last; //!< This master try is for the same server as last time.
	uint32_t pin_tol; //!< Configured master pin tolerance (0 for no pin).

	bool was_refresh;  //!< During the refresh event, some successful refresh took place.
	bool was_uptodate; //!< Some of the attempted primaries was up-to-date.
	bool was_outdated; //!< Some of the attempted primaries was outdated.
} zone_master_fallback_t;

typedef int (*zone_master_cb)(conf_t *conf, zone_t *zone, const conf_remote_t *remote,
                              void *data, zone_master_fallback_t *fallback);

/*!
 * \brief Perform an action with all configured master servers.
 *
 * The function iterates over available masters. For each master, the callback
 * function is called once for its every adresses until the callback function
 * succeeds (\ref KNOT_EOK is returned) and then the iteration continues with
 * the next master.
 *
 * \return Error code from the last callback or KNOT_ENOMASTER.
 */
int zone_master_try(conf_t *conf, zone_t *zone, zone_master_cb callback,
                    void *callback_data, const char *err_str);

/*! \brief Write zone contents to zonefile, but into different directory. */
int zone_dump_to_dir(conf_t *conf, zone_t *zone, const char *dir);

/*!
 * \brief Zone inclusion (reverse generation) related ops.
 */
bool zone_includes_configured(conf_t *conf, zone_t *zone);
int zone_includes_add(zone_t *zone, zone_t *include, zone_include_method_t method);
void zone_includes_rem(zone_t *zone, zone_t *include);
void zone_includes_upd(zone_t *zone, zone_t *include, zone_t *old);
void zone_includes_clear(zone_t *zone);

void zone_local_notify_subscribe(zone_t *zone, zone_t *subscribe);
void zone_local_notify_update(zone_t *zone, zone_t *subscribe, zone_t *old);
void zone_local_notify_unsubscribe(zone_t *zone, zone_t *subscribe);
void zone_local_notify(conf_t *conf, zone_t *zone);

int zone_set_master_serial(zone_t *zone, uint32_t serial);

int zone_get_master_serial(zone_t *zone, uint32_t *serial);

int zone_set_lastsigned_serial(conf_t *conf, zone_t *zone, uint32_t serial);

int zone_get_lastsigned_serial(conf_t *conf, zone_t *zone, uint32_t *serial);

int slave_zone_serial(zone_t *zone, conf_t *conf, uint32_t *serial);

time_t zone_bootstrap_next(uint8_t *count);

void zone_update_error(conf_t *conf, zone_t *zone);
