/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#pragma once

#include <pthread.h>
#include <stdbool.h>
#include <sys/time.h>

#include "knot/conf/conf.h"
#include "knot/common/evsched.h"
#include "knot/worker/pool.h"
#include "libknot/db/db.h"

struct zone;
struct server;
struct blocking_event;

/*! A blocking NOTIFY follows its zone across replacement under ctl_notify_lock. */
typedef struct {
	struct zone_events *owner;
	const struct timespec *deadline;
	bool dispatched;
	int result;
} zone_notify_waiter_t;

typedef enum zone_event_type {
	ZONE_EVENT_INVALID = -1,
	// supported event types
	ZONE_EVENT_LOAD = 0,
	ZONE_EVENT_REFRESH,
	ZONE_EVENT_UPDATE,
	ZONE_EVENT_EXPIRE,
	ZONE_EVENT_PURGE,
	ZONE_EVENT_FLUSH,
	ZONE_EVENT_BACKUP,
	ZONE_EVENT_NOTIFY,
	ZONE_EVENT_DNSSEC,
	ZONE_EVENT_VALIDATE,
	ZONE_EVENT_UFREEZE,
	ZONE_EVENT_UTHAW,
	ZONE_EVENT_DS_CHECK,
	ZONE_EVENT_DS_PUSH,
	ZONE_EVENT_DNSKEY_SYNC,
	ZONE_EVENT_NOTIFY_ACK,
	// terminator
	ZONE_EVENT_COUNT,
} zone_event_type_t;

// NOTE some flags may overlap if used exclusively by different events
typedef enum __attribute__((packed)) {
	// common
	ZONE_EVFLAG_USER             = (1 << 0),
	ZONE_EVFLAG_FORCE            = (1 << 1),
	ZONE_EVFLAG_RESERVE_TXN      = (1 << 5), //!< Exclude zone-begin until this event completes.
	// refresh
	ZONE_EVFLAG_AXFR             = (1 << 2),
	ZONE_EVFLAG_FIXFR            = (1 << 3),
	// backup
	ZONE_EVFLAG_REQUIRE_SIGN     = (1 << 2), //!< A blocking restore requires the live key reload to succeed.
	// dnssec
	ZONE_EVFLAG_RESIGN           = (1 << 2),
	ZONE_EVFLAG_ZSKROLL          = (1 << 3),
	ZONE_EVFLAG_KSKROLL          = (1 << 4),
} zone_evflag_t;

typedef struct {
	time_t at;
	uint32_t serial;
	enum { // Increasing precedence when requests coalesce.
		FULL_FOR_SOA,         //!< Reload fallback: superseded when the SOA changes.
		FULL_UNLESS_ROLLBACK, //!< Change during delivery: owed unless that delivery covers the restored SOA.
		FULL_ALWAYS,          //!< Independent full pass, using the SOA current at dispatch.
	} policy;
} zone_notify_deadline_t;

typedef enum {
	ZONE_EVENTS_ACTIVE,
	ZONE_EVENTS_FROZEN,
	ZONE_EVENTS_CATALOG_DRAIN, //!< Paused; a catalog-only reload reuses unaffected zones.
	ZONE_EVENTS_FORCE_RELOAD,  //!< Per-zone drain; running events can still request validation.
} zone_event_freeze_t;

typedef struct zone_events {
	pthread_mutex_t mx;		//!< Mutex protecting the struct.
	pthread_mutex_t reschedule_lock;//!< Prevent concurrent reschedule() making mess.

	zone_event_type_t type;		//!< Type of running event.
	time_t running;			//!< Some zone event is being run (since this time).
	pthread_cond_t *run_end;	//!< Signaled as workers and control callers leave a draining zone.

	zone_event_freeze_t frozen;	//!< Nonzero prevents scheduling new events.
	bool ufrozen;			//!< Updates to the zone temporarily frozen by user.
	bool answering;			//!< Server is answering.
	bool txn_reserved;		//!< Running event took its queued RESERVE_TXN flag.

	event_t *event;			//!< Scheduler event.
	worker_pool_t *pool;		//!< Server worker pool.

	worker_task_t task;				//!< Event execution context.
	worker_task_t notify_task;			//!< Outgoing NOTIFY, independent of zone writes.
	time_t notify_queued;				//!< Time handed to the NOTIFY worker queue.
	time_t notify_resume;				//!< When to resubmit an already prepared delivery.
	zone_notify_deadline_t notify_full;		//!< Deadline of an automatic full delivery.
	time_t notify_retry_at;				//!< Deadline for the failed recipients only.
	bool notify_deferred;				//!< Automatic deadlines await publication of zone contents.
	zone_notify_waiter_t *notify_waiter;		//!< Protected by the server's ctl_notify_lock.
	time_t notify_running;				//!< Start time on a NOTIFY worker.
	unsigned ctl_waiters;				//!< Blocking control callers still using this zone.
	time_t time[ZONE_EVENT_COUNT];			//!< Event execution times.
	zone_evflag_t flags[ZONE_EVENT_COUNT];		//!< Flags.
	struct blocking_event *blocking[ZONE_EVENT_COUNT]; //!< Callers waiting for event results.
} zone_events_t;

/*!
 * \brief Initialize zone events.
 *
 * The function will not set up the scheduling, use \ref zone_events_setup
 * to do that.
 *
 * \param zone  Pointer to zone (context of execution).
 *
 * \return KNOT_E*
 */
int zone_events_init(struct zone *zone);

/*!
 * \brief Set up zone events execution.
 *
 * \param zone       Zone to setup.
 * \param workers    Worker thread pool.
 * \param scheduler  Event scheduler.
 *
 * \return KNOT_E*
 */
int zone_events_setup(struct zone *zone, worker_pool_t *workers,
                      evsched_t *scheduler);

/*!
 * \brief Deinitialize zone events.
 *
 * \param zone  Zone whose events we want to deinitialize.
 */
void zone_events_deinit(struct zone *zone);

/*! Replacement blocks a transaction. Opening also checks for blocking events and reservations. */
bool zone_events_block_txn(struct zone *zone, bool opening);

/*!
 * \brief Enqueue event type for asynchronous execution.
 *
 * \note This is similar to the scheduling an event for NOW, but it can
 *       bypass the event scheduler if no event is running at the moment.
 *
 * \param zone  Zone to schedule new event for.
 * \param type  Type of event.
 */
void zone_events_enqueue(struct zone *zone, zone_event_type_t type);

/*!
 * \brief Schedule new zone event.
 *
 * The function allows to set multiple events at once.
 *
 * The function interprets time values (t) as follows:
 *
 *   t > 0: schedule timer for a given time
 *   t = 0: cancel the timer
 *   t < 0: ignore change in the timer
 *
 * If the event is already scheduled, the new time will be set only if the
 * new time is earlier than the currently scheduled one. To override the
 * check, cancel and schedule the event in a single function call.
 *
 * \param zone  Zone to schedule new event for.
 * \param ...   Sequence of zone_event_type_t and time_t terminated with
 *              ZONE_EVENT_INVALID.
 */
void _zone_events_schedule_at(struct zone *zone, ...);

#define zone_events_schedule_at(zone, events...) \
	_zone_events_schedule_at(zone, events, ZONE_EVENT_INVALID)

#define zone_events_schedule_now(zone, type) \
	zone_events_schedule_at(zone, type, time(NULL))

/*!
 * \brief Schedule one zone event with flags, or return KNOT_EBUSY if the
 *        zone is draining for replacement and allow_replacement is false.
 */
int zone_events_schedule_flags(struct zone *zone, zone_event_type_t type, time_t at,
                               zone_evflag_t flags, bool allow_replacement);

/*! Plan a full NOTIFY without postponing an earlier deadline. */
void zone_events_schedule_notify(struct zone *zone, zone_notify_deadline_t full);
/*! Replace the retry deadline (zero cancels) and return its previous value. */
time_t zone_events_schedule_notify_retry(struct zone *zone, time_t at);
/*! Make deferred automatic deadlines runnable after publishing zone contents. */
void zone_events_notify_loaded(struct zone *zone);
/*! Reconcile the full deadline against a published SOA or a covered delivery. */
void zone_events_cancel_notify(struct zone *zone, uint32_t serial, bool delivered);

/*! Separate automatic full delivery (at == 0 if none). */
zone_notify_deadline_t zone_events_full_notify(struct zone *zone);

/*! Get the scheduled time with events->mx held. */
time_t zone_events_get_time_locked(const zone_events_t *events, zone_event_type_t type);

/*!
 * \brief Schedule new zone event as soon as possible and wait for it's
 * completion (end of task run), with optional forced flag.
 *
 * \param zone        Zone to schedule new event for.
 * \param type        Zone event type.
 * \param flags       Event flags.
 * \param timeout     Absolute deadline, or a zero timespec to wait indefinitely.
 * \param write_locked  With exclusive worker/reload pins, clear this flag and release
 *                      the control write lock once the event reserves the zone.
 *
 * \return KNOT_E*
 */
int zone_events_schedule_blocking(struct zone *zone, zone_event_type_t type, zone_evflag_t flags,
                                  const struct timespec *timeout, bool *write_locked);

/*! Queue a blocking NOTIFY on a DB slot pinned by the control reload lock. */
int zone_events_notify_blocking(struct server *server, struct zone **slot, const struct timespec *timeout);

/*!
 * \brief Freeze all zone events and prevent new events from running.
 *
 * \param zone    Zone to freeze events for.
 * \param reason  Why dispatch is paused.
 */
void zone_events_freeze(struct zone *zone, zone_event_freeze_t reason);

/*! \brief Internal dispatch freeze (as distinct from user zone-freeze). */
zone_event_freeze_t zone_events_frozen(struct zone *zone);

/*!
 * \brief Cancel a queued NOTIFY and wait for running events after freezing the zone.
 *
 * \param zone  Frozen zone.
 */
void zone_events_wait(struct zone *zone);

/*! \brief Transfer the frozen zone's NOTIFY delivery, blocking caller and deadlines. */
void zone_events_replan_notify(struct zone *zone, struct zone *old_zone);

/*! \brief Discard a purged catalog member's NOTIFY state after its workers have drained. */
void zone_events_purge_notify(struct zone *zone);

/*!
 * \brief Set "answering" bit to true.
 */
void zone_events_start_answering(struct zone *zone);

/*!
 * \brief ufreeze_applies
 * \param type Type of event to be checked
 * \return true / false if user freeze applies
 */
bool ufreeze_applies(zone_event_type_t type);

/*!
 * \brief Events that require answering server.
 */
inline static bool only_started(zone_event_type_t type)
{
	return type == ZONE_EVENT_NOTIFY;
}

/*!
 * \brief Start the events processing.
 *
 * \param zone  Zone to start processing for.
 */
void zone_events_start(struct zone *zone);

/*!
 * \brief Return time of the occurrence of the given event.
 *
 * \param zone  Zone to get event time from.
 * \param type  Event type.
 *
 * \retval time of the event when event found
 * \retval 0 when the event is not planned
 * \retval negative value if event is invalid
 */
time_t zone_events_get_time(const struct zone *zone, zone_event_type_t type);

/*!
 * \brief Return text name of the event.
 *
 * \param type  Type of event.
 *
 * \retval String with event name if it exists.
 * \retval NULL if the event does not exist.
 */
const char *zone_events_get_name(zone_event_type_t type);

/*!
 * \brief Return time and type of the next event.
 *
 * \param zone  Zone to get next event from.
 * \param type  [out] Type of the next event will be stored in the parameter.
 *
 * \return time of the next event or an error (negative number)
 */
time_t zone_events_get_next(const struct zone *zone, zone_event_type_t *type);
