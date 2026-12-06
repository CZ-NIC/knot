/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <tap/basic.h>
#include <tap/files.h>

#include "knot/server/server.h"
#include "knot/zone/timers.h"
#include "libknot/db/db_lmdb.h"
#include "libknot/dname.h"
#include "libknot/error.h"

static const zone_timers_t MOCK_TIMERS = {
	.flags = LAST_SIGNED_SERIAL_FOUND | LAST_SIGNED_SERIAL_VALID | TIMERS_MODIFIED,
	.xfr_frozen     = true,
	.last_flush     = 1474559960,
	.next_refresh   = 1474559961,
	.last_notified_serial = 123456,
	.next_ds_check  = 1474559962,
	.next_ds_push   = 1474559963,
	.catalog_member = 1474559964,
	.next_expire    = 1474559965,
	.last_master    = { .sin6_family = AF_INET, .sin6_port = 53 },
	.master_pin_hit = 1474559966,
	.last_signed_serial = 12354678,
};

static bool timers_eq(const zone_timers_t *val, const zone_timers_t *ref)
{
	struct sockaddr_storage val_last_master = { 0 };
	struct sockaddr_storage ref_last_master = { 0 };
	memcpy(&val_last_master, &val->last_master, sizeof(val->last_master));
	memcpy(&ref_last_master, &ref->last_master, sizeof(ref->last_master));

	return	val->last_flush == ref->last_flush &&
		val->flags == ref->flags && val->xfr_frozen == ref->xfr_frozen &&
		val->next_refresh == ref->next_refresh &&
		(val->last_notified_serial == ref->last_notified_serial || !(val->flags & LAST_NOTIFIED_SERIAL_VALID)) &&
		val->next_ds_check == ref->next_ds_check &&
		val->next_ds_push == ref->next_ds_push &&
		val->catalog_member == ref->catalog_member &&
		val->next_expire == ref->next_expire &&
		sockaddr_cmp(&val_last_master, &ref_last_master, false) == 0 &&
		val->master_pin_hit == ref->master_pin_hit &&
		(val->last_signed_serial == ref->last_signed_serial || !(val->flags & LAST_SIGNED_SERIAL_VALID));
}

static bool keep_all(const knot_dname_t *zone, void *data)
{
	return true;
}

static bool remove_all(const knot_dname_t *zone, void *data)
{
	return false;
}

// Fill the map partway through an ordinary sync, after staging a withdrawal
// for the first zone. None of that transaction's writes will reach disk.
static void test_failed_batch(server_t *server, const char *dbid)
{
	const size_t count = 10000;
	struct { zone_t zone; zone_timers_t published; } *items = calloc(count, sizeof(*items));
	server->zone_db = knot_zonedb_new();
	if (items == NULL || server->zone_db == NULL) {
		bail("allocating test zones");
	}
	for (size_t i = 0; i < count; i++) {
		char name[32];
		snprintf(name, sizeof(name), "z%05zu.example.", i);
		zone_t *z = &items[i].zone;
		z->name = knot_dname_from_str_alloc(name);
		z->started = true;
		items[i].published = MOCK_TIMERS;
		z->timers_static = &items[i].published;
		if (z->name == NULL || pthread_mutex_init(&z->preferred_lock, NULL) != 0 ||
		    knot_zonedb_insert(server->zone_db, z) != KNOT_EOK) {
			bail("initializing test zone");
		}
	}
	knot_lmdb_db_t *db = &server->timerdb;
	const knot_dname_t *first = items[0].zone.name;
	items[0].published.last_notified_serial = 17; // Valid bit withdrawn.
	zone_timers_t disk = { .flags = LAST_NOTIFIED_SERIAL_VALID, .last_notified_serial = 17 };
	is_int(KNOT_EOK, zone_timers_write(db, first, &disk, TIMERS_WRITE_BACKUP), "seed old acknowledgement");
	ATOMIC_INIT(server->timerdb_resync, false);
	is_int(KNOT_ESPACE, server_sync_timers(server), "ordinary timer batch ran out of map space");
	ok(zone_timers_read(db, first, &disk) == KNOT_EOK && zone_timers_serial_notified(&disk, 17),
	   "aborted batch left the old acknowledgement in the DB");
	is_int(KNOT_EOK, knot_lmdb_reconfigure(db, dbid, 16 * 1024 * 1024, 0), "enlarge timer map");
	is_int(KNOT_EOK, server_sync_timers(server), "retry failed batch");
	ok(zone_timers_read(db, first, &disk) == KNOT_EOK && !zone_timers_serial_notified(&disk, 17),
	   "retry persisted the earlier withdrawal");
	// Shutdown merges the pending patch even if this zone never got its load worker.
	zone_t *unloaded = &items[0].zone;
	unloaded->started = false;
	items[0].published.last_flush++;
	items[0].published.flags |= TIMERS_MODIFIED;
	zone_timers_t private = items[0].published;
	private.last_flush++;
	unloaded->timers = &private;
	is_int(KNOT_EOK, server_sync_timers(server), "sync dirty published timers during initial validation");
	ok(zone_timers_read(db, first, &disk) == KNOT_EOK && disk.last_flush == items[0].published.last_flush,
	   "unstarted zone contributes its published last_flush, not the private value");
	disk.flags |= LAST_NOTIFIED_SERIAL_VALID;
	is_int(KNOT_EOK, zone_timers_write(db, first, &disk, TIMERS_WRITE_BACKUP), "seed cold-start ACK");
	items[0].published = disk;
	unloaded->notify_ack = (kserial_t){ 17, false };
	unloaded->notify_ack_pending = true;
	notify_ledger_apply(unloaded, unloaded->timers_static);
	unloaded->notify_ack_pending = false;
	is_int(KNOT_EOK, server_sync_timers(server), "sync merged pre-load ACK without forcing the batch");
	ok(zone_timers_read(db, first, &disk) == KNOT_EOK && !zone_timers_serial_notified(&disk, 17),
	   "merged withdrawal survived shutdown before first load");
	ATOMIC_DEINIT(server->timerdb_resync);
	knot_zonedb_free(&server->zone_db);
	for (size_t i = 0; i < count; i++) {
		pthread_mutex_destroy(&items[i].zone.preferred_lock);
		free(items[i].zone.name);
	}
	free(items);
}

int main(int argc, char *argv[])
{
	plan_lazy();
	assert(knot_db_lmdb_api());

	char *dbid = test_mkdtemp();
	if (!dbid) {
		return EXIT_FAILURE;
	}

	const knot_dname_t *zone = (uint8_t *)"\x7""example""\x3""com";
	struct zone_timers timers = MOCK_TIMERS, timers2 = { 0 };

	// Create database
	server_t server = { 0 };
	knot_lmdb_db_t *db = &server.timerdb;
	knot_lmdb_init(db, dbid, 1024 * 1024, 0, NULL);
	int ret = knot_lmdb_open(db);
	ok(ret == KNOT_EOK && db != NULL, "open timers");

	// Lookup nonexistent
	ret = zone_timers_read(db, zone, &timers);
	is_int(KNOT_ENOENT, ret, "zone_timer_read() nonexistent");

	// Write timers
	ret = zone_timers_write(db, zone, &timers, TIMERS_WRITE_DIRTY);
	is_int(KNOT_EOK, ret, "zone_timers_write()");

	// Read timers
	ret = zone_timers_read(db, zone, &timers2);
	ok(ret == KNOT_EOK, "zone_timers_read()");
	ok(timers_eq(&timers2, &timers), "inconsistent timers");

	// Sweep none
	ret = zone_timers_sweep(db, keep_all, NULL);
	is_int(KNOT_EOK, ret, "zone_timers_sweep() none");
	ret = zone_timers_read(db, zone, &timers2);
	is_int(KNOT_EOK, ret, "zone_timers_read()");

	// Sweep all
	ret = zone_timers_sweep(db, remove_all, NULL);
	is_int(KNOT_EOK, ret, "zone_timers_sweep() all");
	ret = zone_timers_read(db, zone, &timers2);
	is_int(KNOT_ENOENT, ret, "zone_timers_read() nonexistent");

	// An empty encoding is a real value, not a missing zone or allocation failure.
	zone_timers_t empty = { 0 };
	is_int(KNOT_EOK, zone_timers_write(db, zone, &empty, TIMERS_WRITE_BACKUP), "back up empty timers");
	empty.control_dirty = true;
	is_int(KNOT_EOK, zone_timers_write(db, zone, &empty, TIMERS_WRITE_IF_CHANGED), "compare empty timers");
	ok(zone_timers_read(db, zone, &timers2) == KNOT_EOK && timers_eq(&timers2, &empty), "read empty timers");

	test_failed_batch(&server, dbid);

	// Clean up.
	knot_lmdb_deinit(db);
	test_rm_rf(dbid);
	free(dbid);

	return EXIT_SUCCESS;
}
