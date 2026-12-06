/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <assert.h>
#include <stdarg.h>
#include <time.h>
#include <unistd.h>
#include <urcu.h>

#include "libknot/libknot.h"
#include "knot/common/log.h"
#include "knot/events/events.h"
#include "knot/events/handlers.h"
#include "knot/events/replan.h"
#include "knot/server/server.h"
#include "knot/zone/zone.h"

#define ZONE_EVENT_IMMEDIATE 1 /* Fast-track to worker queue. */

typedef int (*zone_event_cb)(conf_t *conf, zone_t *zone, zone_evflag_t flags);

typedef struct event_info {
	zone_event_type_t type;
	const zone_event_cb callback;
	const char *name;
} event_info_t;

static const event_info_t EVENT_INFO[] = {
	{ ZONE_EVENT_LOAD,         event_load,        "load" },
	{ ZONE_EVENT_REFRESH,      event_refresh,     "refresh" },
	{ ZONE_EVENT_UPDATE,       event_update,      "update" },
	{ ZONE_EVENT_EXPIRE,       event_expire,      "expiration" },
	{ ZONE_EVENT_PURGE,        event_purge,       "purge" },
	{ ZONE_EVENT_FLUSH,        event_flush,       "flush" },
	{ ZONE_EVENT_BACKUP,       event_backup,      "backup/restore" },
	{ ZONE_EVENT_NOTIFY,       event_notify,      "notify" },
	{ ZONE_EVENT_NOTIFY_ACK,   event_notify_ack,  "notify-ack" },
	{ ZONE_EVENT_DNSSEC,       event_dnssec,      "re-sign" },
	{ ZONE_EVENT_VALIDATE,     event_validate,    "DNSSEC-validate" },
	{ ZONE_EVENT_UFREEZE,      event_ufreeze,     "update-freeze" },
	{ ZONE_EVENT_UTHAW,        event_uthaw,       "update-thaw" },
	{ ZONE_EVENT_DS_CHECK,     event_ds_check,    "DS-check" },
	{ ZONE_EVENT_DS_PUSH,      event_ds_push,     "DS-push" },
	{ ZONE_EVENT_DNSKEY_SYNC,  event_dnskey_sync, "DNSKEY-sync" },
	{ 0 }
};

static const event_info_t *get_event_info(zone_event_type_t type)
{
	const event_info_t *info;
	for (info = EVENT_INFO; info->callback != NULL; info++) {
		if (info->type == type) {
			return info;
		}
	}

	assert(0);
	return NULL;
}

static bool valid_event(zone_event_type_t type)
{
	return (type > ZONE_EVENT_INVALID && type < ZONE_EVENT_COUNT);
}

bool ufreeze_applies(zone_event_type_t type)
{
	switch (type) {
	case ZONE_EVENT_LOAD:
	case ZONE_EVENT_REFRESH:
	case ZONE_EVENT_UPDATE:
	case ZONE_EVENT_PURGE:
	case ZONE_EVENT_FLUSH:
	case ZONE_EVENT_DNSSEC:
	case ZONE_EVENT_DS_CHECK:
		return true;
	default:
		return false;
	}
}

/*! \brief Return remaining time to planned event (seconds). */
static time_t time_until(time_t planned)
{
	time_t now = time(NULL);
	return now < planned ? (planned - now) : 0;
}

/*!
 * \brief Set time of a given event type.
 */
static void event_set_time(zone_events_t *events, zone_event_type_t type, time_t time)
{
	assert(events);
	assert(valid_event(type));

	events->time[type] = time;
}

/*!
 * \brief Get time of a given event type.
 */
time_t zone_events_get_time_locked(const zone_events_t *events, zone_event_type_t type)
{
	assert(events);
	assert(valid_event(type));

	if (type == ZONE_EVENT_NOTIFY) {
		if (events->notify_resume) {
			return events->notify_resume;
		}
		if (!events->notify_deferred) {
			return knot_time_min(events->time[type], knot_time_min(events->notify_full.at, events->notify_retry_at));
		}
	}
	return events->time[type];
}

/*!
 * \brief Find next scheduled zone event.
 *
 * \note Afer the UTHAW event, get_next_event() is also invoked. In that situation,
 *       all the events are suddenly allowed, and those which were planned into
 *       the ufrozen interval, start to be performed one-by-one sorted by their times.
 *
 * \param events  Zone events.
 *
 * \return Zone event type, or ZONE_EVENT_INVALID if no event is scheduled.
 */
static zone_event_type_t get_next_event(zone_events_t *events)
{
	if (!events) {
		return ZONE_EVENT_INVALID;
	}

	zone_event_type_t next_type = ZONE_EVENT_INVALID;
	time_t next = 0;
	time_t drain_time = events->run_end != NULL ? time(NULL) : 0;

	for (int i = 0; i < ZONE_EVENT_COUNT; i++) {
		if (i == ZONE_EVENT_NOTIFY && (events->notify_queued || events->notify_running)) {
			continue;
		}
		time_t current = zone_events_get_time_locked(events, i);
		// Replacement takes over NOTIFY, commits the ACK and replans future
		// deadlines. None of these needs a worker just to drain the old zone.
		if (drain_time && (i == ZONE_EVENT_NOTIFY || i == ZONE_EVENT_NOTIFY_ACK || current > drain_time)) {
			continue;
		}

		if ((next == 0 || current < next) && (current != 0) &&
		    (!events->ufrozen || (events->flags[i] & ZONE_EVFLAG_USER) || !ufreeze_applies(i)) &&
		    (events->answering || !only_started(i))) {
			next = current;
			next_type = i;
		}
	}

	return next_type;
}

/*!
 * \brief Fined time of next scheduled event.
 */
static time_t get_next_time(zone_events_t *events)
{
	zone_event_type_t type = get_next_event(events);
	return valid_event(type) ? zone_events_get_time_locked(events, type) : 0;
}

// Resuming a capture needs neither zone contents nor an ordinary zone worker.
// Keep startup, drain, and the one-delivery-per-zone gates.
static time_t notify_resume_at(const zone_events_t *events)
{
	return events->answering && !events->run_end && !events->notify_queued && !events->notify_running ?
	       events->notify_resume : 0;
}

/*!
 * \brief Cancel scheduled item, schedule first enqueued item.
 *
 * \param mx_handover   events->mx already locked. Take it over and unlock when done.
 */
static void reschedule(zone_events_t *events, bool mx_handover)
{
	assert(events);

	if (!mx_handover) {
		pthread_mutex_lock(&events->reschedule_lock);
		pthread_mutex_lock(&events->mx);
	}

	if (!events->event || events->frozen) {
		pthread_mutex_unlock(&events->mx);
		pthread_mutex_unlock(&events->reschedule_lock);
		return;
	}

	zone_event_type_t type;
	if (events->running) {
		type = notify_resume_at(events) ? ZONE_EVENT_NOTIFY : ZONE_EVENT_INVALID;
	} else {
		type = get_next_event(events);
	}
	if (!valid_event(type)) {
		pthread_mutex_unlock(&events->mx);
		pthread_mutex_unlock(&events->reschedule_lock);
		return;
	}

	time_t diff = time_until(zone_events_get_time_locked(events, type));
	zone_t *zone = events->task.ctx;

	pthread_mutex_unlock(&events->mx);

	int ret = evsched_schedule(events->event, (uint64_t)diff * 1000);

	pthread_mutex_unlock(&events->reschedule_lock);

	if (ret != KNOT_EOK) {
		assert(zone);
		knot_dname_t *name = zone->name;
		assert(name);
		log_zone_error(name, "reschedule of event '%s' failed (%s)",
		               zone_events_get_name(type), knot_strerror(ret));
	}
}

// Coalesce automatic full requests at the earliest deadline. A reload cannot
// weaken independent work, nor can one rollback satisfy two different SOAs.
static zone_notify_deadline_t merge_full(zone_notify_deadline_t old, zone_notify_deadline_t next)
{
	if (!old.at) {
		return next;
	} else if (!next.at) {
		return old;
	}
	time_t at = MIN(old.at, next.at);
	if (old.policy > next.policy) {
		next = old;
	} else if (old.policy == FULL_UNLESS_ROLLBACK && next.policy == old.policy && old.serial != next.serial) {
		next.policy = FULL_ALWAYS;
	}
	next.at = at;
	return next;
}

// Capture failed under preferred_lock. Restore the claimed automatic deadlines
// and back off the due work without advancing a future request.
static void requeue_notify(zone_events_t *events, bool request, zone_evflag_t flags,
                           time_t retry_at, zone_notify_deadline_t full)
{
	time_t again = time(NULL) + 1;
	if (full.at) {
		full.at = MAX(full.at, again);
		events->notify_full = full;
	}
	if (request) {
		if (events->time[ZONE_EVENT_NOTIFY] == 0) {
			event_set_time(events, ZONE_EVENT_NOTIFY, again);
		}
		events->flags[ZONE_EVENT_NOTIFY] |= flags;
	}
	if (retry_at) {
		events->notify_retry_at = MAX(retry_at, again);
	}
}

// The SOA and recipients have been captured. Leave any later request in its own slot.
static void queue_prepared_notify(zone_t *zone, time_t now)
{
	zone_events_t *events = &zone->events;
	if (events->frozen) {
		events->notify_resume = now;
	} else if (worker_pool_assign(zone->server->notify_workers, &events->notify_task)) {
		events->notify_queued = now;
		events->notify_resume = 0;
	} else {
		events->notify_resume = now + 1;
		log_zone_warning(zone->name, "failed to queue outgoing NOTIFY, retrying in 1 second");
	}
}

typedef struct blocking_event {
	pthread_cond_t cond;
	int result;
} blocking_event_t;

static bool deadline_passed(const struct timespec *deadline)
{
	return !time_is_zero(deadline) && time_passed(CLOCK_REALTIME, deadline);
}

static int wait_until(pthread_cond_t *cond, pthread_mutex_t *mx, const struct timespec *deadline)
{
	return time_is_zero(deadline) ? pthread_cond_wait(cond, mx) : pthread_cond_timedwait(cond, mx, deadline);
}

// The server mutex protects both ends of the link, including during replacement.
static void finish_notify_wait(server_t *server, zone_notify_waiter_t *request, int ret)
{
	request->owner->notify_waiter = NULL;
	request->owner = NULL;
	request->result = deadline_passed(request->deadline) ? KNOT_CTL_ETIMEOUT : ret;
	pthread_cond_broadcast(&server->ctl_notify_cond);
}

static void finish_notify(zone_t *zone, int ret, bool dispatched_only)
{
	server_t *server = zone->server;
	pthread_mutex_lock(&server->ctl_notify_lock);
	zone_notify_waiter_t *request = zone->events.notify_waiter;
	if (request != NULL && (!dispatched_only || request->dispatched)) {
		finish_notify_wait(server, request, server->ctl_notify_closed ? KNOT_EINTR : ret);
	}
	pthread_mutex_unlock(&server->ctl_notify_lock);
}

static void finish_blocking(zone_events_t *events, zone_event_type_t type, blocking_event_t *blocking, int ret)
{
	if (blocking != NULL && events->blocking[type] == blocking) {
		events->blocking[type] = NULL;
		blocking->result = ret;
		pthread_cond_broadcast(&blocking->cond);
	}
}

// Caller holds preferred_lock from deadline selection through SOA capture. A
// publication could have superseded the full pass since the worker woke up.
static int prepare_scheduled_notify(zone_t *zone, bool request, zone_evflag_t flags)
{
	zone_events_t *events = &zone->events;
	kserial_t soa = zone_current_soa(zone);
	pthread_mutex_lock(&events->mx);
	if (!soa.valid) {
		events->notify_deferred = true;
		pthread_mutex_unlock(&events->mx);
		return KNOT_EUPTODATE; // Finish the user request but park both automatic deadlines.
	}

	time_t now = time(NULL), retry_at = events->notify_retry_at;
	zone_notify_deadline_t full = events->notify_full;
	if (!zone_notify_full_applies(full, soa.serial)) {
		events->notify_full.at = full.at = 0;
	}
	zone_notify_pass_t pass;
	if (request || (full.at && full.at <= now)) {
		pass = NOTIFY_FULL;
		events->notify_full.at = 0;
	} else if (retry_at && retry_at <= now) {
		pass = full.at ? NOTIFY_RETRY_ONLY : NOTIFY_RETRY;
		full.at = 0;
	} else {
		pthread_mutex_unlock(&events->mx);
		return KNOT_EUPTODATE; // Don't claim a future retry or the new SOA's deadline.
	}
	events->notify_retry_at = 0;
	pthread_mutex_unlock(&events->mx);

	int ret = zone_notify_prepare_locked(zone, pass);
	if (ret == KNOT_EOK) {
		zone->delivery->retry.manual = request;
	} else if (ret == KNOT_EUPTODATE) {
		// We can see an empty policy before its config walk parks the retry.
		// If capture kept the failed names, keep their claimed deadline too.
		if (retry_at && zone_retry(zone)->failed.size != 0) {
			zone->delivery->retry.parked_until = retry_at;
		}
	} else {
		pthread_mutex_lock(&events->mx);
		requeue_notify(events, request, flags, retry_at, full);
		pthread_mutex_unlock(&events->mx);
	}
	return ret;
}

// Zone worker only. Drop the event locks before taking preferred_lock, as in
// publication. After capture, the network worker owns any blocking caller.
static int dispatch_notify(zone_t *zone, bool request, zone_evflag_t flags)
{
	zone_events_t *events = &zone->events;
	pthread_mutex_lock(&zone->server->ctl_notify_lock);
	if (events->notify_waiter != NULL) {
		events->notify_waiter->dispatched = request;
	}
	pthread_mutex_unlock(&zone->server->ctl_notify_lock);
	pthread_mutex_unlock(&events->mx);
	pthread_mutex_unlock(&events->reschedule_lock);
	pthread_mutex_lock(&zone->preferred_lock);
	int ret = prepare_scheduled_notify(zone, request, flags);
	pthread_mutex_unlock(&zone->preferred_lock);
	pthread_mutex_lock(&events->reschedule_lock);
	pthread_mutex_lock(&events->mx);
	if (ret == KNOT_EOK) {
		queue_prepared_notify(zone, time(NULL));
	} else if (ret == KNOT_EUPTODATE) {
		// No recipients, or the SOA was superseded. The caller may have timed out during capture.
		finish_notify(zone, KNOT_EOK, true);
		ret = KNOT_EOK;
	} else {
		log_zone_warning(zone->name, "failed to queue outgoing NOTIFY, retrying in 1 second");
	}
	return ret;
}

// A config commit may drain local zone work, but must leave the socket
// available if a callback depends on a remote peer. Use the callback's
// own configuration. External validation is marked at the actual wait.
static bool remote_event(conf_t *conf, zone_t *zone, zone_event_type_t type)
{
	switch (type) {
	case ZONE_EVENT_REFRESH:
	case ZONE_EVENT_DS_CHECK:
	case ZONE_EVENT_DS_PUSH:
	case ZONE_EVENT_DNSKEY_SYNC:
		return true;
#ifdef ENABLE_REDIS
	case ZONE_EVENT_LOAD: {
		uint8_t instance;
		return conf_zone_rdb_enabled(conf, zone->name, true, &instance);
	}
#endif
	default:
		return false;
	}
}

/*!
 * \brief Zone event wrapper, expected to be called from a worker thread.
 *
 * 1. Takes the next planned event.
 * 2. Resets the event's scheduled time (and flags).
 * 3. Perform the event's callback.
 * 4. Schedule next event planned event.
 */
static void event_wrap(worker_task_t *task)
{
	assert(task);
	assert(task->ctx);

	zone_t *zone = task->ctx;
	zone_events_t *events = &zone->events;
	bool notify = task == &events->notify_task;

	pthread_mutex_lock(&events->reschedule_lock);
	pthread_mutex_lock(&events->mx);
	zone_event_type_t type = notify ? ZONE_EVENT_NOTIFY : get_next_event(events);
	int ret = KNOT_EOK;
	blocking_event_t *blocking = NULL;
	zone_evflag_t flags = 0;
	if (notify) {
		time_t queued = events->notify_queued;
		events->notify_queued = 0;
		events->notify_running = time(NULL);
		if (events->frozen) {
			events->notify_resume = queued;
			goto finish;
		}
	} else if (valid_event(type)) {
		time_t now = time(NULL);
		if (zone_events_get_time_locked(events, type) > now) {
			goto finish; // A reschedule moved the event after the worker was queued.
		}
		if (type == ZONE_EVENT_NOTIFY && events->notify_resume) {
			queue_prepared_notify(zone, now);
			goto finish;
		}
		if (type == ZONE_EVENT_NOTIFY && events->frozen) {
			goto finish;
		}
		// A signed control commit can own the private timers. Exclude it for
		// the whole ACK transaction, without parking an ordinary worker.
		if (type == ZONE_EVENT_NOTIFY_ACK && pthread_mutex_trylock(&zone->cu_lock) != 0) {
			event_set_time(events, type, now + 1);
			goto finish;
		}
		events->type = type;
		bool request = events->time[type] != 0 && events->time[type] <= now;
		if (request) {
			blocking = events->blocking[type];
			flags = events->flags[type];
			events->txn_reserved = flags & ZONE_EVFLAG_RESERVE_TXN;
			events->flags[type] = 0;
			event_set_time(events, type, 0);
		}
		if (type == ZONE_EVENT_NOTIFY) {
			ret = dispatch_notify(zone, request, flags);
			goto finish;
		}
	} else {
		goto finish;
	}
	pthread_mutex_unlock(&events->mx);
	pthread_mutex_unlock(&events->reschedule_lock);

	const event_info_t *info = get_event_info(type);

	/* Create a configuration and timers copy just for this event. */
	conf_t *conf = NULL;
	rcu_read_lock();
	ret = notify ? conf_clone_notify(&conf) : conf_clone(&conf);
	rcu_read_unlock();
	bool retry_notify = notify && ret != KNOT_EOK;
	if (ret == KNOT_EOK && !notify) {
		ret = zone_timers_begin(zone);
	}

	if (ret == KNOT_EOK) {
		bool remote = !notify && remote_event(conf, zone, type);
		if (remote) {
			worker_pool_external(events->pool, true);
		}
		ret = info->callback(conf, zone, flags);
		if (remote) {
			worker_pool_external(events->pool, false);
		}
		if (!notify && type != ZONE_EVENT_NOTIFY_ACK) {
			(void)zone_timers_commit(zone, false);
		}
	}
	if (type == ZONE_EVENT_NOTIFY_ACK) {
		pthread_mutex_unlock(&zone->cu_lock);
		if (ret != KNOT_EOK) {
			zone_events_schedule_at(zone, type, time(NULL) + 1);
		}
	}
	conf_free(conf);

	if (ret != KNOT_EOK) {
		log_zone_error(zone->name, "zone event '%s' failed (%s)",
		               info->name, knot_strerror(ret));
	}

	pthread_mutex_lock(&events->reschedule_lock);
	pthread_mutex_lock(&events->mx);
	if (retry_notify || (notify && ret == KNOT_ETRYAGAIN)) {
		// Config clone or manual recapture failed. Resume with the same blocking caller.
		events->notify_resume = time(NULL) + 1;
	}
finish:
	if (notify) {
		if (!events->notify_resume) {
			finish_notify(zone, ret, true);
		}
		events->notify_running = 0;
	} else {
		events->txn_reserved = false;
		events->running = 0;
		events->type = ZONE_EVENT_INVALID;
	}

	finish_blocking(events, type, blocking, ret);

	if (events->run_end != NULL) {
		pthread_cond_broadcast(events->run_end);
	}

	reschedule(events, true); // unlocks events->mx
}

// Caller holds events->mx. A worker can only finish a task that was queued.
static bool dispatch_task(zone_events_t *events)
{
	if (!worker_pool_assign(events->pool, &events->task)) {
		return false;
	}
	events->running = time(NULL);
	return true;
}

/* Called by the scheduler with heap_lock held. */
static time_t event_dispatch(event_t *event)
{
	assert(event);
	assert(event->data);

	zone_events_t *events = event->data;

	pthread_mutex_lock(&events->mx);
	time_t next = 0;
	if (!events->frozen) {
		time_t now = time(NULL), resume = notify_resume_at(events);
		if (resume && resume <= now) {
			queue_prepared_notify(events->task.ctx, now);
		}
		// The handoff can expose an ordinary event that isn't due yet. Rearm
		// this heap slot for its deadline rather than spending a worker on it.
		next = events->running ? 0 : get_next_time(events);
		if (next && next <= now) {
			next = dispatch_task(events) ? 0 : now + 1;
		}
		next = knot_time_min(next, notify_resume_at(events));
	}
	pthread_mutex_unlock(&events->mx);
	return next;
}

int zone_events_init(zone_t *zone)
{
	if (!zone) {
		return KNOT_EINVAL;
	}

	zone_events_t *events = &zone->events;

	memset(&zone->events, 0, sizeof(zone->events));
	pthread_mutex_init(&events->mx, NULL);
	pthread_mutex_init(&events->reschedule_lock, NULL);
	events->task.ctx = zone;
	events->task.run = event_wrap;
	events->notify_task = events->task;

	return KNOT_EOK;
}

int zone_events_setup(struct zone *zone, worker_pool_t *workers,
                      evsched_t *scheduler)
{
	if (!zone || !workers || !scheduler) {
		return KNOT_EINVAL;
	}

	event_t *event;
	event = evsched_event_create(scheduler, event_dispatch, &zone->events);
	if (!event) {
		return KNOT_ENOMEM;
	}

	zone->events.event = event;
	zone->events.pool = workers;

	return KNOT_EOK;
}

void zone_events_deinit(zone_t *zone)
{
	if (!zone) {
		return;
	}

	zone_events_t *events = &zone->events;

	pthread_mutex_lock(&events->reschedule_lock);
	evsched_cancel(events->event);
	pthread_mutex_lock(&events->mx);
	evsched_event_free(events->event);
	worker_pool_unassign(events->pool, &events->task);
	if (events->notify_queued) {
		worker_pool_unassign(zone->server->notify_workers, &events->notify_task);
	}

	pthread_mutex_unlock(&events->mx);
	pthread_mutex_destroy(&events->mx);
	pthread_mutex_unlock(&events->reschedule_lock);
	pthread_mutex_destroy(&events->reschedule_lock);

	memset(events, 0, sizeof(*events));
}

// Called with events->mx held. Keep the earliest request for each event.
static void plan_event(zone_events_t *events, zone_event_type_t type, time_t planned, zone_evflag_t flags)
{
	events->flags[type] |= flags;
	if (planned < 0) {
		return;
	}
	bool cancel = planned == 0 && !(events->flags[type] & ZONE_EVFLAG_USER);
	if (type == ZONE_EVENT_NOTIFY && cancel) {
		events->flags[type] = 0;
		events->notify_full.at = 0;
		events->notify_retry_at = 0;
	}
	time_t current = events->time[type];
	if (current == 0 || cancel || (planned > 0 && planned < current)) {
		event_set_time(events, type, planned);
	}
}

void zone_events_purge_notify(zone_t *zone)
{
	zone_events_t *events = &zone->events;
	assert(events->frozen && !events->notify_running && !events->notify_queued);
	pthread_mutex_lock(&events->mx);
	finish_notify(zone, KNOT_EINTR, false);
	events->notify_resume = 0;
	events->flags[ZONE_EVENT_NOTIFY] = 0;
	plan_event(events, ZONE_EVENT_NOTIFY, 0, 0);
	plan_event(events, ZONE_EVENT_NOTIFY_ACK, 0, 0);
	pthread_mutex_unlock(&events->mx);

	zone->notify_state = NOTIFY_IDLE;
	zone->notify_serial.valid = false;
	zone->notify_retry_serial.valid = false;
	// Draining the workers does not stop the periodic timer writer.
	pthread_mutex_lock(&zone->preferred_lock);
	zone->notify_ack_pending = false;
	pthread_mutex_unlock(&zone->preferred_lock);
	zone_notify_clear(zone);
	knot_rrset_free(zone->notify_soa, NULL);
	zone->notify_soa = NULL;
}

void zone_events_replan_notify(zone_t *zone, zone_t *old_zone)
{
	zone_events_t *events = &zone->events;
	zone_events_t *old = &old_zone->events;
	pthread_mutex_lock(&zone->server->ctl_notify_lock);
	events->notify_waiter = old->notify_waiter;
	if (events->notify_waiter != NULL) {
		events->notify_waiter->owner = events;
		old->notify_waiter = NULL;
	}
	pthread_mutex_unlock(&zone->server->ctl_notify_lock);
	time_t when = old->time[ZONE_EVENT_NOTIFY];
	time_t ack = old->time[ZONE_EVENT_NOTIFY_ACK];
	if (!old->notify_resume && !old->notify_full.at && !old->notify_retry_at && !when && !ack) {
		return;
	}

	if (ack > 0) {
		// The timer copy failed while draining the old zone. The replacement
		// may already be visible to the periodic timer writer.
		pthread_mutex_lock(&zone->preferred_lock);
		zone->notify_ack = old_zone->notify_ack;
		zone->notify_ack_pending = old_zone->notify_ack_pending;
		pthread_mutex_unlock(&zone->preferred_lock);
	}
	pthread_mutex_lock(&events->reschedule_lock);
	pthread_mutex_lock(&events->mx);
	if (ack > 0) {
		plan_event(events, ZONE_EVENT_NOTIFY_ACK, ack, 0);
	}
	if (old->notify_resume) {
		zone->notify_soa = old_zone->notify_soa;
		old_zone->notify_soa = NULL;
		events->notify_resume = old->notify_resume;
	}
	events->notify_deferred = old->notify_deferred;
	events->notify_retry_at = old->notify_retry_at;
	events->notify_full = old->notify_full;
	if (when > 0) {
		plan_event(events, ZONE_EVENT_NOTIFY, when, old->flags[ZONE_EVENT_NOTIFY]);
	}
	reschedule(events, true);
}

void _zone_events_schedule_at(zone_t *zone, ...)
{
	zone_events_t *events = &zone->events;
	va_list args;
	va_start(args, zone);

	pthread_mutex_lock(&events->reschedule_lock);
	pthread_mutex_lock(&events->mx);

	time_t old_next = get_next_time(events);

	// update timers
	for (int type = va_arg(args, int); valid_event(type); type = va_arg(args, int)) {
		plan_event(events, type, va_arg(args, time_t), 0);
	}

	// reschedule if changed
	time_t next = get_next_time(events);
	if (old_next != next) {
		reschedule(events, true); // unlocks events->mx
	} else {
		pthread_mutex_unlock(&events->mx);
		pthread_mutex_unlock(&events->reschedule_lock);
	}

	va_end(args);
}

/* Caller holds events.mx. A catalog-only reload shares unaffected zones. */
static bool reload_replaces_zone(const zone_t *zone)
{
	if (zone->events.frozen != ZONE_EVENTS_CATALOG_DRAIN) {
		return zone->events.frozen != ZONE_EVENTS_ACTIVE;
	}

	catalog_update_t *updates = zone_catalog_upd(zone);
	pthread_mutex_lock(&updates->mutex);
	const catalog_upd_val_t *change = catalog_update_get(updates, zone->name);
	bool replaced = change != NULL && (change->type == CAT_UPD_REM ||
	                                   change->type == CAT_UPD_UNIQ || change->type == CAT_UPD_PROP);
	pthread_mutex_unlock(&updates->mutex);
	return replaced;
}

int zone_events_schedule_flags(zone_t *zone, zone_event_type_t type, time_t at,
                               zone_evflag_t flags, bool allow_replacement)
{
	if (!zone || !valid_event(type)) {
		return KNOT_EINVAL;
	}

	zone_events_t *events = &zone->events;
	pthread_mutex_lock(&events->mx);
	if (!allow_replacement && reload_replaces_zone(zone)) {
		pthread_mutex_unlock(&events->mx);
		return KNOT_EBUSY;
	}
	plan_event(events, type, at, flags);
	pthread_mutex_unlock(&events->mx);

	reschedule(events, false);
	return KNOT_EOK;
}

zone_notify_deadline_t zone_events_full_notify(zone_t *zone)
{
	zone_events_t *events = &zone->events;
	pthread_mutex_lock(&events->mx);
	zone_notify_deadline_t full = events->notify_full;
	pthread_mutex_unlock(&events->mx);
	return full;
}

// Release the event lock before acquiring the scheduler locks.
static void finish_replan(zone_events_t *events, bool changed)
{
	pthread_mutex_unlock(&events->mx);
	if (changed) {
		reschedule(events, false);
	}
}

void zone_events_schedule_notify(zone_t *zone, zone_notify_deadline_t full)
{
	assert(full.at > 0);
	zone_events_t *events = &zone->events;
	pthread_mutex_lock(&events->mx);
	time_t previous = events->notify_full.at;
	events->notify_full = merge_full(events->notify_full, full);
	finish_replan(events, previous != events->notify_full.at);
}

time_t zone_events_schedule_notify_retry(zone_t *zone, time_t at)
{
	zone_events_t *events = &zone->events;
	pthread_mutex_lock(&events->mx);
	time_t previous = events->notify_retry_at;
	events->notify_retry_at = at;
	finish_replan(events, previous != at);
	return previous;
}

void zone_events_notify_loaded(zone_t *zone)
{
	zone_events_t *events = &zone->events;
	pthread_mutex_lock(&events->mx);
	bool deferred = events->notify_deferred;
	events->notify_deferred = false;
	finish_replan(events, deferred);
}

void zone_events_cancel_notify(zone_t *zone, uint32_t serial, bool delivered)
{
	zone_events_t *events = &zone->events;
	pthread_mutex_lock(&events->mx);
	time_t previous = zone_events_get_time_locked(events, ZONE_EVENT_NOTIFY);
	zone_notify_deadline_t full = events->notify_full;
	bool same = full.serial == serial;
	bool cancel = full.policy == FULL_FOR_SOA && (delivered ? same : !same);
	if (full.at && full.policy == FULL_UNLESS_ROLLBACK && delivered && same) {
		// The pass can finish while a different SOA (or no SOA) is live.
		cancel = kserial_equal(zone_current_soa(zone), (kserial_t){ serial, true });
	}
	if (cancel) {
		events->notify_full.at = 0;
	}
	finish_replan(events, previous != zone_events_get_time_locked(events, ZONE_EVENT_NOTIFY));
}

// The batch pins DB membership. RCU keeps the selected zone alive until its
// event is queued, even if a forced reload starts replacing that zone.
static int queue_blocking_notify(server_t *server, zone_t **slot, zone_notify_waiter_t *request)
{
	bool waited = false;
	for (;;) {
		rcu_read_lock();
		zone_t *zone = rcu_dereference(*slot);
		zone_events_t *events = &zone->events;
		pthread_mutex_lock(&events->mx);
		pthread_mutex_lock(&server->ctl_notify_lock);
		int ret = KNOT_EOK;
		if (server->ctl_notify_closed) {
			ret = KNOT_EINTR;
		} else if (zone->ctl_reloading && !waited) {
			ret = KNOT_EBUSY;
		} else if (events->notify_waiter != NULL || zone->ctl_reloading) {
			ret = deadline_passed(request->deadline) ? KNOT_EBUSY : KNOT_ETRYAGAIN;
		} else if (waited && deadline_passed(request->deadline)) {
			ret = KNOT_CTL_ETIMEOUT;
		} else {
			// A later zone in a timed-out batch can still queue in a free slot.
			events->notify_waiter = request;
			request->owner = events;
			plan_event(events, ZONE_EVENT_NOTIFY, time(NULL), ZONE_EVFLAG_USER);
		}
		pthread_mutex_unlock(&events->mx);
		if (ret != KNOT_ETRYAGAIN) {
			pthread_mutex_unlock(&server->ctl_notify_lock);
			if (ret == KNOT_EOK) {
				reschedule(events, false);
			}
			rcu_read_unlock();
			return ret;
		}
		rcu_read_unlock();
		int err = wait_until(&server->ctl_notify_cond, &server->ctl_notify_lock, request->deadline);
		pthread_mutex_unlock(&server->ctl_notify_lock);
		if (err != 0) {
			return err == ETIMEDOUT ? KNOT_EBUSY : knot_map_errno_code(err);
		}
		waited = true;
	}
}

int zone_events_notify_blocking(server_t *server, zone_t **slot, const struct timespec *timeout)
{
	zone_notify_waiter_t request = { .deadline = timeout };
	int ret = queue_blocking_notify(server, slot, &request);
	if (ret != KNOT_EOK) {
		return ret;
	}
	pthread_mutex_lock(&server->ctl_notify_lock);
	while (request.owner != NULL && !server->ctl_notify_closed && !deadline_passed(timeout)) {
		if (wait_until(&server->ctl_notify_cond, &server->ctl_notify_lock, timeout) == ETIMEDOUT) {
			break;
		}
	}
	if (request.owner != NULL) {
		finish_notify_wait(server, &request, server->ctl_notify_closed ? KNOT_EINTR : KNOT_CTL_ETIMEOUT);
	}
	pthread_mutex_unlock(&server->ctl_notify_lock);
	return request.result;
}

bool zone_events_block_txn(zone_t *zone, bool opening)
{
	zone_events_t *events = &zone->events;
	pthread_mutex_lock(&events->mx);
	bool busy = reload_replaces_zone(zone);
	if (opening && !busy) {
		busy = events->txn_reserved ||
		       (events->running && valid_event(events->type) && events->blocking[events->type] != NULL);
		if (!busy && events->running && events->type == ZONE_EVENT_NOTIFY) {
			pthread_mutex_lock(&zone->server->ctl_notify_lock);
			busy = events->notify_waiter != NULL;
			pthread_mutex_unlock(&zone->server->ctl_notify_lock);
		}
		for (zone_event_type_t i = 0; !busy && i < ZONE_EVENT_COUNT; i++) {
			busy = events->flags[i] & ZONE_EVFLAG_RESERVE_TXN;
		}
	}
	pthread_mutex_unlock(&events->mx);
	return busy;
}

int zone_events_schedule_blocking(zone_t *zone, zone_event_type_t type, zone_evflag_t flags,
                                  const struct timespec *timeout, bool *write_locked)
{
	if (!zone || !valid_event(type)) {
		return KNOT_EINVAL;
	}
	assert(type != ZONE_EVENT_NOTIFY);

	blocking_event_t request = { .result = KNOT_EOK };
	pthread_cond_init(&request.cond, NULL);
	zone_events_t *events = &zone->events;

	pthread_mutex_lock(&events->mx);
	while (events->blocking[type] != NULL && events->run_end == NULL && !deadline_passed(timeout)) {
		wait_until(&events->blocking[type]->cond, &events->mx, timeout);
	}
	if (events->run_end != NULL) {
		request.result = KNOT_EINTR;
		goto done;
	}
	if (events->blocking[type] != NULL) {
		request.result = KNOT_EBUSY;
		goto done;
	}
	events->blocking[type] = &request;
	plan_event(events, type, time(NULL), flags | (write_locked != NULL ? ZONE_EVFLAG_RESERVE_TXN : 0));
	if (write_locked != NULL) {
		// Publication precedes zone-begin admission. The reservation belongs
		// to the event, not to this caller (which may time out first).
		pthread_rwlock_unlock(&zone->server->ctl_lock);
		*write_locked = false;
	}
	pthread_mutex_unlock(&events->mx);

	reschedule(events, false);

	pthread_mutex_lock(&events->mx);
	while (events->blocking[type] == &request && !deadline_passed(timeout)) {
		wait_until(&request.cond, &events->mx, timeout);
	}
	if (events->blocking[type] == &request) {
		finish_blocking(events, type, &request, KNOT_CTL_ETIMEOUT);
	}
done:
	pthread_mutex_unlock(&events->mx);
	pthread_cond_destroy(&request.cond);
	return request.result;
}

void zone_events_enqueue(zone_t *zone, zone_event_type_t type)
{
	if (!zone || !valid_event(type)) {
		return;
	}

	zone_events_t *events = &zone->events;

	pthread_mutex_lock(&events->event->sched->heap_lock);
	pthread_mutex_lock(&events->mx);

	/* Bypass scheduler if no event is running. */
	bool queued = !events->running && !events->frozen && !events->event->sched->paused &&
	              (!events->ufrozen || !ufreeze_applies(type)) && dispatch_task(events);
	if (queued) {
		events->type = type;
		event_set_time(events, type, ZONE_EVENT_IMMEDIATE);
	}
	pthread_mutex_unlock(&events->mx);
	pthread_mutex_unlock(&events->event->sched->heap_lock);
	if (queued) {
		return;
	}

	/* Execute as soon as possible. */
	zone_events_schedule_now(zone, type);
}

zone_event_freeze_t zone_events_frozen(zone_t *zone)
{
	pthread_mutex_lock(&zone->events.mx);
	zone_event_freeze_t frozen = zone->events.frozen;
	pthread_mutex_unlock(&zone->events.mx);
	return frozen;
}

void zone_events_freeze(zone_t *zone, zone_event_freeze_t reason)
{
	if (!zone) {
		return;
	}

	zone_events_t *events = &zone->events;

	/* Prevent new events being enqueued. */
	pthread_mutex_lock(&events->reschedule_lock);
	pthread_mutex_lock(&events->mx);
	events->frozen = reason;
	pthread_mutex_unlock(&events->mx);

	/* Cancel current event. */
	evsched_cancel(events->event);
	pthread_mutex_unlock(&events->reschedule_lock);
}

void zone_events_wait(zone_t *zone)
{
	if (!zone) {
		return;
	}

	zone_events_t *events = &zone->events;

	/* Wait for running event to finish. */
	pthread_cond_t cond;
	pthread_cond_init(&cond, NULL);
	pthread_mutex_lock(&events->mx);
	if (events->notify_queued && worker_pool_unassign(zone->server->notify_workers, &events->notify_task)) {
		events->notify_resume = events->notify_queued;
		events->notify_queued = 0;
	}
	events->run_end = &cond;
	if (events->running && get_next_event(events) == ZONE_EVENT_INVALID &&
	    worker_pool_unassign(events->pool, &events->task)) {
		events->running = 0;
		events->type = ZONE_EVENT_INVALID;
	}
	while (events->running || events->notify_queued || events->notify_running || events->ctl_waiters) {
		for (zone_event_type_t type = 0; type < ZONE_EVENT_COUNT; type++) {
			// Pending NOTIFY follows the replacement. Other pending callers
			// can be interrupted once the dispatched zone worker has finished.
			if (type != ZONE_EVENT_NOTIFY && !events->running) {
				finish_blocking(events, type, events->blocking[type], KNOT_EINTR);
			}
		}
		pthread_cond_wait(&cond, &events->mx);
	}
	events->run_end = NULL;
	pthread_mutex_unlock(&events->mx);
	pthread_cond_destroy(&cond);
}

void zone_events_start_answering(zone_t *zone)
{
	if (!zone) {
		return;
	}

	zone_events_t *events = &zone->events;

	pthread_mutex_lock(&events->reschedule_lock);
	pthread_mutex_lock(&events->mx);
	events->answering = true;

	reschedule(events, true); // unlocks events->mx
}

void zone_events_start(zone_t *zone)
{
	if (!zone) {
		return;
	}

	zone_events_t *events = &zone->events;

	/* Unlock the events queue. */
	pthread_mutex_lock(&events->reschedule_lock);
	pthread_mutex_lock(&events->mx);
	events->frozen = ZONE_EVENTS_ACTIVE;

	reschedule(events, true); // unlocks events->mx
}

time_t zone_events_get_time(const struct zone *zone, zone_event_type_t type)
{
	if (zone == NULL) {
		return KNOT_EINVAL;
	}

	time_t event_time = KNOT_ENOENT;
	zone_events_t *events = (zone_events_t *)&zone->events;

	pthread_mutex_lock(&events->mx);

	/* Get next valid event. */
	if (valid_event(type)) {
		event_time = zone_events_get_time_locked(events, type);
	}

	pthread_mutex_unlock(&events->mx);

	return event_time;
}

const char *zone_events_get_name(zone_event_type_t type)
{
	/* Get information about the event and time. */
	const event_info_t *info = get_event_info(type);
	if (info == NULL) {
		return NULL;
	}

	return info->name;
}

time_t zone_events_get_next(const struct zone *zone, zone_event_type_t *type)
{
	if (zone == NULL || type == NULL) {
		return KNOT_EINVAL;
	}

	time_t next_time = KNOT_ENOENT;
	zone_events_t *events = (zone_events_t *)&zone->events;

	pthread_mutex_lock(&events->mx);

	/* Get time of next valid event. */
	*type = get_next_event(events);
	if (valid_event(*type)) {
		next_time = zone_events_get_time_locked(events, *type);
	} else {
		*type = ZONE_EVENT_INVALID;
	}

	pthread_mutex_unlock(&events->mx);

	return next_time;
}
