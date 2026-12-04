/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <tap/basic.h>
#include <tap/files.h>

#include "knot/common/evsched.h"
#include "knot/events/handlers.h"
#include "knot/worker/pool.h"
#include "knot/events/events.h"
#include "knot/zone/zone.h"
#include "test_server.h"

static void require_ok(int ret, const char *call)
{
	if (ret != KNOT_EOK) {
		bail("%s: %s", call, knot_strerror(ret));
	}
}
#define REQUIRE_OK(call) require_ok((call), #call)

static void add_program(notify_program_dynarray_t *work, uint64_t id, uint64_t policy)
{
	if (notify_program_dynarray_add(work, &(notify_program_t){ .id = id, .policy = policy }) == NULL) {
		bail("failed to set up NOTIFY work");
	}
}

static void init_test_delivery(zone_t *zone)
{
	zone->delivery = calloc(1, sizeof(*zone->delivery));
	if (zone->delivery == NULL) {
		bail("allocate test delivery");
	}
}

// Each key identifies the ordered routes for one named remote.
static void test_attempt_receipt(zone_t *zone)
{
	init_test_delivery(zone);
	notify_ledger_t *ledger = &zone->notify_ledger;
	kserial_t soa = { 0, true };
	zone->notify_serial = soa;
	zone->delivery->retry.full_serial = soa.serial;
	ok(!zone_notify_needs_full(zone, (zone_notify_deadline_t){ 1, 0, FULL_ALWAYS }, 0),
	   "a real full capture at zero is recognized");
	notify_program_dynarray_t work = { 0 };
	for (uint64_t i = 0; i < 12; i++) {
		add_program(&work, i, 10 + i);
	}
	ok(!notify_ledger_open(zone, &work, soa), "new full capture has no attempt receipts");
	for (uint64_t i = 0; i < 11; i++) {
		notify_ledger_attempt(zone, soa, i, 10 + i, NOTIFY_ERROR_REPLY);
	}
	notify_path_t subset = { 0 }; // Every surviving request was attempted; none got a DNS reply.
	ok(!notify_ledger_prove(zone, soa, 11, 21, &subset, true), "a captured name with no wire report has no proof");
	REQUIRE_OK(notify_ledger_finish_pass(zone, false));
	ok(zone->delivery->receipt.count == 11 && !ledger->credit.valid && !zone->notify_ack_pending,
	   "refusals record exactly the visited names, even on an incomplete pass, but no ACK");
	for (uint64_t i = 0; i < 5; i++) {
		add_program(&work, i, 10 + i);
	}
	ok(notify_ledger_open(zone, &work, soa), "arbitrary removal of complete recipients preserves coverage");
	add_program(&work, 2, 3);
	ok(!notify_ledger_open(zone, &work, soa), "same recipient, different route program is owed");
	add_program(&work, 1, 11);
	add_program(&work, 11, 21);
	ok(!notify_ledger_open(zone, &work, soa), "captured but skipped recipient has no receipt");
	notify_ledger_attempt(zone, soa, 11, 21, NOTIFY_UNTRIED);
	notify_ledger_attempt(zone, soa, 1, 11, NOTIFY_ACCEPTED);
	ok(ledger->credit.valid && !notify_ledger_prove(zone, soa, 11, 21, &subset, false),
	   "another name's acceptance earns credit, not an attempt at the unbuilt request");
	ok(notify_ledger_attempt(zone, soa, 1, 999, NOTIFY_UNTRIED) &&
	   notify_ledger_prove(zone, soa, 1, 11, NULL, false) && !notify_ledger_prove(zone, soa, 1, 999, &subset, true),
	   "a failed construction neither erases the previous wire report nor changes its policy");
	notify_ledger_attempt(zone, soa, 11, 21, NOTIFY_EXHAUSTED);
	notify_ledger_attempt(zone, soa, 11, 21, NOTIFY_UNTRIED);
	ok(notify_ledger_prove(zone, soa, 11, 999, &subset, true) &&
	   !notify_ledger_prove(zone, (kserial_t){ 1, true }, 11, 999, &subset, true),
	   "a missed retry preserves the exhausted subset at its wire SOA only");
	ledger->credit.valid = false;
	// A stale refusal is not a reason to forget the advertised SOA. After
	// rollback, the selective report contributes only its own name at zero.
	zone->notify_ack = soa;
	zone->notify_ack_pending = true;
	zone->notify_serial = (kserial_t){ 1, true };
	add_program(&work, 0, 10);
	add_program(&work, 1, 201);
	notify_ledger_open(zone, &work, zone->notify_serial);
	notify_ledger_attempt(zone, zone->notify_serial, 0, 10, NOTIFY_ERROR_REPLY);
	REQUIRE_OK(notify_ledger_finish_pass(zone, false));
	ok(kserial_equal(zone->delivery->receipt.soa, soa), "stale refusal preserves the saved SOA's receipts");
	zone->notify_serial = soa;
	notify_ledger_attempt(zone, soa, 1, 201, NOTIFY_ERROR_REPLY);
	REQUIRE_OK(notify_ledger_finish_pass(zone, true));
	add_program(&work, 0, 10);
	add_program(&work, 1, 201);
	ok(notify_ledger_open(zone, &work, soa), "a corrected name and unchanged survivor cover the rollback");

	notify_path_t suffix = { .reply = NOTIFY_ERROR_REPLY, .gap = true };
	notify_ledger_attempt(zone, soa, 1, 201, NOTIFY_ERROR_REPLY);
	ok(notify_ledger_prove(zone, soa, 1, 202, &suffix, true), "a terminal refusal covers an untried suffix");
	suffix.gap_before_reply = true;
	ok(!notify_ledger_prove(zone, soa, 1, 203, &suffix, true), "a promoted hole cannot replace the proved key");
	REQUIRE_OK(notify_ledger_finish_pass(zone, true));
	add_program(&work, 0, 10);
	add_program(&work, 1, 202);
	ok(notify_ledger_open(zone, &work, soa), "the receipt describes the effective covered programs");
	add_program(&work, 1, 203);
	ok(!notify_ledger_open(zone, &work, soa), "the receipt does not cover the untried prefix");

	// When rollback seals from a previous receipt for one name and a new
	// report for another, don't relabel the first name's *other* wire SOA.
	kserial_t next = { 1, true };
	add_program(&work, 0, 12);
	add_program(&work, 1, 210);
	notify_ledger_open(zone, &work, next);
	notify_ledger_attempt(zone, next, 1, 210, NOTIFY_ERROR_REPLY);
	ok(notify_ledger_prove(zone, soa, 1, 202, NULL, true), "the rollback can reuse its own receipt");
	notify_ledger_attempt(zone, soa, 0, 12, NOTIFY_ACCEPTED);
	REQUIRE_OK(notify_ledger_finish_pass(zone, true));
	ok(notify_ledger_prove(zone, soa, 1, 202, NULL, false), "sealing retains the rollback's covered name");
	zone->notify_serial = next;
	notify_ledger_attempt(zone, next, 0, 12, NOTIFY_ACCEPTED);
	REQUIRE_OK(notify_ledger_finish_pass(zone, true));
	add_program(&work, 1, 202);
	ok(!notify_ledger_open(zone, &work, next), "no receipt for the rollback's address list at another SOA");
	add_program(&work, 1, 210);
	ok(notify_ledger_open(zone, &work, next), "the other SOA retains its actual wire report");
	notify_ledger_purge(zone);
	ok(!zone->delivery->receipt.soa.valid, "purge discards receipts");
	zone_notify_clear(zone);
}

// Drive the real scheduler callback, with its lock but without a scheduler thread.
static time_t dispatch(zone_events_t *events)
{
	event_t *event = events->event;
	pthread_mutex_lock(&event->sched->heap_lock);
	time_t next = event->cb(event);
	pthread_mutex_unlock(&event->sched->heap_lock);
	return next;
}

static void test_scheduling(zone_t *zone)
{
	const time_t now = time(NULL);
	const time_t offset = 60 * 24 * 60 * 60; // More than UINT32_MAX milliseconds.

	time_t timestamp = 0;
	zone_event_type_t event = 0;

	timestamp = zone_events_get_next(zone, &event);
	ok(timestamp < 0 && event == ZONE_EVENT_INVALID, "nothing planned");

	// scheduling

	zone_events_schedule_at(zone, ZONE_EVENT_EXPIRE, now + offset);
	zone_events_schedule_at(zone, ZONE_EVENT_FLUSH,  now + (offset / 2));

	for (int i = 0; i < ZONE_EVENT_COUNT; i++) {
		time_t t = zone_events_get_time(zone, i);
		bool scheduled = i == ZONE_EVENT_EXPIRE || i == ZONE_EVENT_FLUSH;
		const char *name = zone_events_get_name(i);

		ok((t > 0) == scheduled && name, "event %s (%s)", name,
		   scheduled ? "scheduled" : "not scheduled");
	}

	// queuing

	timestamp = zone_events_get_next(zone, &event);
	ok(timestamp >= now + (offset / 2) && event == ZONE_EVENT_FLUSH, "flush is next");

	zone_events_schedule_at(zone, ZONE_EVENT_FLUSH, (time_t)0);

	timestamp = zone_events_get_next(zone, &event);
	ok(timestamp >= now + offset && event == ZONE_EVENT_EXPIRE, "expire is next");
	zone_events_t *events = &zone->events;
	ok(events->event->tv.tv_sec >= timestamp, "scheduler preserves long expiration interval");

	// Simulate a rejected assignment on both the direct and scheduled paths.
	worker_pool_t *pool = events->pool;
	events->pool = NULL;
	zone_events_enqueue(zone, ZONE_EVENT_FLUSH);
	ok(!events->running && zone_events_get_time(zone, ZONE_EVENT_FLUSH) > 0,
	   "failed direct enqueue leaves the event scheduled");
	ok(dispatch(events) > 0 && !events->running, "failed dispatch requests a retry");
	events->pool = pool;
	ok(dispatch(events) == 0 && events->running, "dispatch succeeds on retry");

	// The flush is canceled after dispatch but before the worker starts.
	zone_events_schedule_at(zone, ZONE_EVENT_FLUSH, (time_t)0);
	worker_pool_unassign(pool, &events->task);
	events->task.run(&events->task);
	ok(zone_events_get_time(zone, ZONE_EVENT_EXPIRE) == timestamp, "queued worker does not expire the zone early");
	zone_events_schedule_at(zone, ZONE_EVENT_EXPIRE, (time_t)0);

	timestamp = zone_events_get_next(zone, &event);
	ok(timestamp < 0 && event == ZONE_EVENT_INVALID, "nothing planned");

}

static void test_notify_deadlines(zone_t *zone)
{
	time_t full = time(NULL) + 5;
	time_t retry = full + 10;
	zone_events_schedule_notify_retry(zone, retry);
	zone_events_schedule_notify(zone, (zone_notify_deadline_t){ full, 0, FULL_FOR_SOA });
	zone_events_cancel_notify(zone, 0, false);
	ok(zone_events_get_time(zone, ZONE_EVENT_NOTIFY) == full, "same-serial transfer preserves the full NOTIFY");
	zone_events_cancel_notify(zone, 1, false);
	ok(zone_events_get_time(zone, ZONE_EVENT_NOTIFY) == retry, "suppressed transfer preserves the later retry");

	zone_events_schedule_notify(zone, (zone_notify_deadline_t){ full, 0, FULL_ALWAYS });
	zone_events_schedule_notify(zone, (zone_notify_deadline_t){ retry, 1, FULL_FOR_SOA });
	zone_events_cancel_notify(zone, 2, false);
	zone_events_cancel_notify(zone, 1, true);
	ok(zone_events_get_time(zone, ZONE_EVENT_NOTIFY) == full, "transfer deadline survives a serial change and retry");
	zone_events_schedule_at(zone, ZONE_EVENT_NOTIFY, (time_t)0);
	zone_events_schedule_notify(zone, (zone_notify_deadline_t){ full, 2, FULL_FOR_SOA });
	zone_events_cancel_notify(zone, 3, false);
	ok(zone_events_get_time(zone, ZONE_EVENT_NOTIFY) == 0, "a serial-specific reload can be superseded after the independent deadline is gone");
}

static void test_notify_clone_failure(zone_t *zone)
{
	zone_events_t *events = &zone->events;
	worker_task_t *task = &events->notify_task;
	zone_event_type_t next;
	zone_events_start_answering(zone);

	zone->notify_ack = (kserial_t){ 101, true };
	zone->notify_ack_pending = true;
	zone_events_schedule_now(zone, ZONE_EVENT_NOTIFY_ACK);
	events->task.run(&events->task);
	ok(zone_events_get_next(zone, &next) > 0 && next == ZONE_EVENT_NOTIFY_ACK,
	   "retry the NOTIFY acknowledgement after a config clone failure");

	// The network worker has a user request and a later update has its own deadline.
	time_t later = time(NULL) + 60;
	zone_events_schedule_notify(zone, (zone_notify_deadline_t){ later, 102, FULL_FOR_SOA });
	events->notify_queued = time(NULL);
	struct timespec unlimited = { 0 };
	zone_notify_waiter_t waiter = { .owner = events, .deadline = &unlimited, .dispatched = true };
	events->notify_waiter = &waiter;
	task->run(task); // No active configuration to clone.
	ok(events->notify_resume > 0 && events->notify_resume < later, "resume the prepared NOTIFY");
	ok(waiter.owner == events && waiter.dispatched, "the blocking caller still waits for the prepared delivery");
	ok(events->notify_full.at == later && events->notify_full.serial == 102 && events->notify_full.policy == FULL_FOR_SOA,
	   "the updated serial keeps its full-delivery deadline");

	zone_t replacement = { .preferred_lock = PTHREAD_MUTEX_INITIALIZER, .server = zone->server };
	zone_events_init(&replacement);
	zone_events_replan_notify(&replacement, zone);
	ok(replacement.notify_ack_pending && kserial_equal(replacement.notify_ack, zone->notify_ack) &&
	   zone_events_get_time(&replacement, ZONE_EVENT_NOTIFY_ACK) == zone_events_get_time(zone, ZONE_EVENT_NOTIFY_ACK),
	   "keep the pending NOTIFY acknowledgement across zone replacement");
	ok(waiter.owner == &replacement.events && events->notify_waiter == NULL, "pending caller follows replacement");
	zone_events_freeze(&replacement, ZONE_EVENTS_FROZEN);
	zone_events_purge_notify(&replacement);
	ok(waiter.owner == NULL && waiter.result == KNOT_EINTR, "purge releases the replacement's waiter");
	zone_events_deinit(&replacement);
	pthread_mutex_destroy(&replacement.preferred_lock);

	zone_events_freeze(zone, ZONE_EVENTS_FROZEN);
	init_test_delivery(zone);
	zone->notify_serial = zone->notify_retry_serial = zone->notify_ack;
	zone->delivery->retry.acknowledged = true;
	zone_events_purge_notify(zone);
	ok(!zone->notify_serial.valid && !zone->notify_retry_serial.valid && !zone->notify_ack_pending &&
	   zone->delivery == NULL && zone_events_get_time(zone, ZONE_EVENT_NOTIFY) == 0 &&
	   zone_events_get_time(zone, ZONE_EVENT_NOTIFY_ACK) == 0,
	   "a purged catalog member leaves no NOTIFY or acknowledgement for its replacement");
}

static size_t timer_txnid(knot_lmdb_db_t *db)
{
	MDB_envinfo info;
	if (mdb_env_info(db->env, &info) != MDB_SUCCESS) {
		bail("Failed to read timer DB transaction ID");
	}
	return info.me_last_txnid;
}

static void test_import_before_capture(zone_t *zone)
{
	REQUIRE_OK(zone_timers_begin(zone));
	zone->timers->last_notified_serial = 0;
	zone->timers->flags |= LAST_NOTIFIED_SERIAL_VALID;
	time_t at = time(NULL) + 60;
	zone_events_schedule_notify(zone, (zone_notify_deadline_t){ at, 1, FULL_FOR_SOA });
	zone_timers_imported(zone);
	ok(zone_timers_serial_notified(zone->timers, 0), "a different SOA's deadline preserves a zero ACK");
	zone_events_schedule_notify(zone, (zone_notify_deadline_t){ at, 1, FULL_ALWAYS });
	ok(zone_notify_needs_full(zone, zone_events_full_notify(zone), 0), "no full capture at zero yet");
	zone_timers_imported(zone);
	ok(zone->delivery == NULL && !zone->notify_serial.valid && zone->notify_ledger.reserved.valid &&
	   zone->notify_ledger.reserved.serial == 0, "import reserves zero without claiming a wire delivery");
	REQUIRE_OK(zone_timers_commit(zone, true));
	zone_timers_t disk;
	ok(zone_timers_read(&zone->server->timerdb, zone->name, &disk) == KNOT_EOK &&
	   !zone_timers_serial_notified(&disk, 0), "first imported timer record excludes uncaptured full pass");
	zone_events_schedule_at(zone, ZONE_EVENT_NOTIFY, (time_t)0);
	zone_notify_clear(zone);
}

static void test_notify_timer_sync(void)
{
	char *path = test_mkdtemp();
	if (path == NULL) {
		bail("Failed to create timer DB directory");
	}
	REQUIRE_OK(test_conf("database:\n  timer-db-sync: immediate\nremote:\n  - id: a\n    address: 192.0.2.1\n"
	                     "zone:\n  - domain: .\n    notify: a\n    dnssec-metadata-db: timer\n", NULL));
	server_t server = { 0 };
	create_root_zone(&server, NULL);
	zone_t *zone = knot_zonedb_find(server.zone_db, ROOT_DNAME);
	knot_lmdb_init(&server.timerdb, path, 1024 * 1024, 0, NULL);
	REQUIRE_OK(knot_lmdb_open(&server.timerdb));
	test_import_before_capture(zone);
	test_attempt_receipt(zone);
	init_test_delivery(zone);
	// Finish two quiescent deliveries, then let the zone worker commit a
	// different timer after or before the network worker flushes its reply.
	const uint32_t serials[] = { 17, 17, 18, 19 };
	for (size_t i = 0; i < ARRAY_SIZE(serials); i++) {
		uint32_t serial = serials[i];
		REQUIRE_OK(zone_timers_begin(zone));
		zone->notify_ledger.credit = zone->notify_serial = (kserial_t){ serial, true };
		bool other_change = i >= 2, zone_first = i == 3;
		if (other_change) {
			zone->timers->last_flush = serial;
			zone->timers->flags |= TIMERS_MODIFIED;
		}
		size_t before = timer_txnid(&server.timerdb);
		zone_timers_t disk;
		if (zone_first) {
			REQUIRE_OK(zone_timers_commit(zone, false));
			ok(zone_timers_read(&server.timerdb, zone->name, &disk) == KNOT_EOK &&
			   !zone_timers_serial_notified(&disk, serial), "unrelated commit excludes the unfinished pass");
			REQUIRE_OK(zone_timers_begin(zone));
		}
		pthread_mutex_lock(&zone->preferred_lock);
		int ret = zone_notify_finish_ack(zone, true);
		pthread_mutex_unlock(&zone->preferred_lock);
		ok(ret == KNOT_EOK && zone_timers_read(&server.timerdb, zone->name, &disk) == KNOT_EOK &&
		   zone_timers_serial_notified(&disk, serial), "immediate sync persists reply before the ACK event");
		if (other_change && !zone_first) {
			REQUIRE_OK(zone_timers_commit(zone, false));
			REQUIRE_OK(zone_timers_begin(zone));
		}
		ret = zone_timers_commit(zone, true);
		ok(ret == KNOT_EOK && zone_timers_serial_notified(zone->timers_static, serial) && !zone->notify_ack_pending,
		   "ACK event publishes the serial");
		is_int(1 + other_change, timer_txnid(&server.timerdb) - before, "no duplicate timer commit");
		if (other_change) {
			ok(zone_timers_read(&server.timerdb, zone->name, &disk) == KNOT_EOK && disk.last_flush == serial &&
			   zone_timers_serial_notified(&disk, serial), "unrelated timer change survives ACK publication");
		}
	}

	// A failed lookup/write is not a match. Leave the reply pending so the
	// next ACK event can persist it after the database becomes writable.
	for (uint64_t id = 0; id < 8; id++) {
		notify_target_dynarray_add(&zone->delivery->targets, &(notify_target_t){ .id = id });
	}
	zone->notify_ack = (kserial_t){ 20, true };
	zone->notify_ack_pending = true;
	REQUIRE_OK(knot_lmdb_reconfigure(&server.timerdb, path, 1024 * 1024, MDB_RDONLY));
	REQUIRE_OK(zone_timers_begin(zone));
	ok(zone_timers_commit(zone, true) != KNOT_EOK && zone->notify_ack_pending,
	   "failed persistence does not consume the reply");
	ok(zone->delivery->targets.size == 8 && zone->delivery->targets._arr != NULL,
	   "recipient evidence is available to the pending ACK event");
	REQUIRE_OK(knot_lmdb_reconfigure(&server.timerdb, path, 1024 * 1024, 0));
	REQUIRE_OK(zone_timers_begin(zone));
	zone_timers_t disk;
	ok(zone_timers_commit(zone, true) == KNOT_EOK && !zone->notify_ack_pending &&
	   zone_timers_read(&server.timerdb, zone->name, &disk) == KNOT_EOK && zone_timers_serial_notified(&disk, 20),
	   "retry commits the previously unpersisted reply");
	ok(zone->delivery->targets.size == 0 && zone->delivery->targets._arr == NULL,
	   "quiescent zone releases recipient storage after ACK publication");

	knot_zonedb_deep_free(&server.zone_db, false);
	knot_lmdb_deinit(&server.timerdb);
	test_rm_rf(path);
	free(path);
	test_conf_free();
}

int main(void)
{
	plan_lazy();
	int r;

	evsched_t sched = { 0 };
	worker_pool_t *pool = NULL;
	server_t server = { .ctl_notify_lock = PTHREAD_MUTEX_INITIALIZER, .ctl_notify_cond = PTHREAD_COND_INITIALIZER };
	zone_t zone = { .preferred_lock = PTHREAD_MUTEX_INITIALIZER, .cu_lock = PTHREAD_MUTEX_INITIALIZER, .server = &server };

	r = evsched_init(&sched, NULL);
	ok(r == KNOT_EOK, "create scheduler");

	pool = worker_pool_create(1);
	ok(pool != NULL, "create worker pool");

	r = zone_events_init(&zone);
	ok(r == KNOT_EOK, "zone events init");

	r = zone_events_setup(&zone, pool, &sched);
	ok(r == KNOT_EOK, "zone events setup");

	test_scheduling(&zone);
	test_notify_deadlines(&zone);
	test_notify_clone_failure(&zone);
	test_notify_timer_sync();

	zone_events_deinit(&zone);
	pthread_cond_destroy(&server.ctl_notify_cond);
	pthread_mutex_destroy(&server.ctl_notify_lock);
	pthread_mutex_destroy(&zone.preferred_lock);
	pthread_mutex_destroy(&zone.cu_lock);
	worker_pool_destroy(pool);
	evsched_deinit(&sched);

	return 0;
}
