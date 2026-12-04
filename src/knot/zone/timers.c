/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include "knot/zone/timers.h"

#include <urcu.h>

#include "contrib/wire_ctx.h"
#include "knot/zone/zonedb.h"

/*
 * # Timer database
 *
 * Timer database stores timestamps of events which need to be retained
 * across server restarts. The key in the database is the zone name in
 * wire format. The value contains serialized timers.
 *
 * # Serialization format
 *
 * The value is a sequence of timers. Each timer consists of the timer
 * identifier (1 byte, unsigned integer) and timer value (8 bytes, unsigned
 * integer, network order).
 *
 * For example, the following byte sequence:
 *
 *     81 00 00 00 00 57 e3 e8 0a 82 00 00 00 00 57 e3 e9 a1
 *
 * Encodes the following timers:
 *
 *     last_flush = 1474553866
 *     last_refresh = 1474554273
 */

/*!
 * \brief Timer database fields identifiers.
 *
 * Valid ID starts with '1' in MSB to avoid conflicts with "old timers".
 */
enum timer_id {
	TIMER_INVALID        = 0,
	TIMER_LAST_FLUSH     = 0x81,
	TIMER_NEXT_REFRESH   = 0x83,
	TIMER_NEXT_DS_CHECK  = 0x85,
	TIMER_NEXT_DS_PUSH   = 0x86,
	TIMER_CATALOG_MEMBER = 0x87,
	TIMER_LAST_NOTIFIED  = 0x88,
	TIMER_LAST_REFR_OK   = 0x89,
	TIMER_NEXT_EXPIRE    = 0x8a,
	TIMER_LAST_MASTER    = 0x8b,
	TIMER_MASTER_PIN_HIT = 0x8c,
	TIMER_LAST_SIGNED    = 0x8d,
	TIMER_XFROUT_FROZEN  = 0x8e,
};

#define TIMER_SIZE (sizeof(uint8_t) + sizeof(uint64_t))

inline static void set_flag(zone_timers_t *t, uint32_t flag, uint32_t on)
{
	if (on) {
		t->flags |= flag;
	} else {
		t->flags &= ~flag;
	}
}

/*!
 * \brief Deserialize timers from a binary buffer.
 *
 * \note Unknown timers are ignored.
 */
static int deserialize_timers(zone_timers_t *timers_ptr,
                              const uint8_t *data, size_t size)
{
	if (!timers_ptr || !data) {
		return KNOT_EINVAL;
	}

	zone_timers_t timers = { 0 };

	wire_ctx_t wire = wire_ctx_init_const(data, size);
	while (wire_ctx_available(&wire) >= TIMER_SIZE) {
		uint8_t id = wire_ctx_read_u8(&wire);
		if (id == TIMER_LAST_MASTER) {
			wire_ctx_read(&wire, &timers.last_master, sizeof(timers.last_master));
			continue;
		}
		uint64_t value = wire_ctx_read_u64(&wire);
		switch (id) {
		case TIMER_LAST_FLUSH:     timers.last_flush = value; break;
		case TIMER_NEXT_REFRESH:   timers.next_refresh = value; break;
		case TIMER_LAST_REFR_OK:   set_flag(&timers, LAST_REFRESH_OK, value); break;
		case TIMER_LAST_NOTIFIED:
			timers.last_notified_serial = (value & 0xffffffffLLU);
			set_flag(&timers, LAST_NOTIFIED_SERIAL_VALID, (value >> 32));
			break;
		case TIMER_NEXT_DS_CHECK:  timers.next_ds_check = value; break;
		case TIMER_NEXT_DS_PUSH:   timers.next_ds_push = value; break;
		case TIMER_CATALOG_MEMBER: timers.catalog_member = value; break;
		case TIMER_NEXT_EXPIRE:    timers.next_expire = value; break;
		case TIMER_MASTER_PIN_HIT: timers.master_pin_hit = value; break;
		case TIMER_LAST_SIGNED:
			timers.last_signed_serial = (value & 0xffffffffLLU);
			timers.flags |= LAST_SIGNED_SERIAL_FOUND;
			set_flag(&timers, LAST_SIGNED_SERIAL_VALID, (value >> 32));
			break;
		case TIMER_XFROUT_FROZEN:  timers.xfr_frozen = value; break;
		default:                   break; // ignore
		}
	}

	if (wire_ctx_available(&wire) != 0) {
		return KNOT_EMALF;
	}

	assert(wire.error == KNOT_EOK);

	*timers_ptr = timers;
	return KNOT_EOK;
}

static bool txn_write_timers(knot_lmdb_txn_t *txn, const knot_dname_t *zone,
                             const zone_timers_t *timers, bool check_current)
{
	if (txn->db->timer_snapshots == TIMER_SNAPSHOTS_CONFIGURED) {
		// Workers can still finish on zones removed by the published configuration.
		rcu_read_lock();
		int ret = conf_zone_lookup(conf(), zone);
		rcu_read_unlock();
		if (ret != KNOT_EOK) {
			txn->ret = (ret == KNOT_ENOENT) ? KNOT_EOK : ret;
			return false;
		}
	}

	const char *format = (timers->last_master.sin6_family == AF_INET ||
	                      timers->last_master.sin6_family == AF_INET6) ?
	                     "TTTTTTTTTTTBD" :
	                     "TTTTTTTTTT";

	MDB_val k = { knot_dname_size(zone), (void *)zone };
	MDB_val v = knot_lmdb_make_key(format,
		TIMER_LAST_FLUSH,    (uint64_t)timers->last_flush,
		TIMER_NEXT_REFRESH,  (uint64_t)timers->next_refresh,
		TIMER_LAST_REFR_OK,  (uint64_t)(bool)(timers->flags & LAST_REFRESH_OK),
		TIMER_LAST_NOTIFIED, (uint64_t)timers->last_notified_serial | (((uint64_t)(bool)(timers->flags & LAST_NOTIFIED_SERIAL_VALID)) << 32),
		TIMER_NEXT_DS_CHECK, (uint64_t)timers->next_ds_check,
		TIMER_NEXT_DS_PUSH,  (uint64_t)timers->next_ds_push,
		TIMER_CATALOG_MEMBER,(uint64_t)timers->catalog_member,
		TIMER_NEXT_EXPIRE,   (uint64_t)timers->next_expire,
		TIMER_LAST_SIGNED,   (uint64_t)timers->last_signed_serial | (((uint64_t)(bool)(timers->flags & LAST_SIGNED_SERIAL_VALID)) << 32),
		TIMER_XFROUT_FROZEN, (uint64_t)timers->xfr_frozen,
		TIMER_MASTER_PIN_HIT,(uint64_t)timers->master_pin_hit, // those items should be last two
		TIMER_LAST_MASTER,   &timers->last_master, sizeof(timers->last_master));
	if (v.mv_size > 0 && v.mv_data == NULL) {
		txn->ret = KNOT_ENOMEM;
		return false;
	}
	bool same = check_current && knot_lmdb_find(txn, &k, KNOT_LMDB_EXACT) &&
	            txn->cur_val.mv_size == v.mv_size &&
	            (v.mv_size == 0 || memcmp(txn->cur_val.mv_data, v.mv_data, v.mv_size) == 0);
	bool written = !same && knot_lmdb_insert(txn, &k, &v);
	free(v.mv_data);
	return written;
}


int zone_timers_open(const char *path, knot_db_t **db, size_t mapsize)
{
	if (path == NULL || db == NULL) {
		return KNOT_EINVAL;
	}

	struct knot_db_lmdb_opts opts = KNOT_DB_LMDB_OPTS_INITIALIZER;
	opts.mapsize = mapsize;
	opts.path = path;

	return knot_db_lmdb_api()->init(db, NULL, &opts);
}

void zone_timers_close(knot_db_t *db)
{
	if (db == NULL) {
		return;
	}

	knot_db_lmdb_api()->deinit(db);
}

void zone_timers_set_snapshot_mode(knot_lmdb_db_t *db, timer_snapshot_mode_t mode)
{
	pthread_mutex_lock(&db->opening_mutex);
	db->timer_snapshots = mode;
	pthread_mutex_unlock(&db->opening_mutex);
}

typedef enum { TIMERS_READ, TIMERS_SNAPSHOT, TIMERS_SWEEP } timers_op_t;

// A reload may close and replace the timer environment without draining zone
// workers. Pin it from lookup/open until the transaction has actually ended.
static void begin_timers(knot_lmdb_db_t *db, knot_lmdb_txn_t *txn, timers_op_t op)
{
	pthread_mutex_lock(&db->opening_mutex);
	txn->db = db;
	if (op == TIMERS_SNAPSHOT && db->timer_snapshots == TIMER_SNAPSHOTS_PAUSED) {
		// The move will compare all published timers at the new sync point.
		// Leave dirtiness intact; do not open a write transaction in either DB.
		return;
	}
	txn->ret = op != TIMERS_SNAPSHOT && knot_lmdb_exists(db) == KNOT_ENODB ? KNOT_ENODB : knot_lmdb_open_locked(db);
	if (txn->ret == KNOT_EOK) {
		knot_lmdb_begin(db, txn, op != TIMERS_READ);
	}
}

static int end_timers(knot_lmdb_txn_t *txn, bool commit)
{
	if (commit) {
		knot_lmdb_commit(txn);
	} else {
		knot_lmdb_abort(txn);
	}
	pthread_mutex_unlock(&txn->db->opening_mutex);
	return txn->ret;
}

int zone_timers_read(knot_lmdb_db_t *db, const knot_dname_t *zone,
                     zone_timers_t *timers)
{
	knot_lmdb_txn_t txn = { 0 };
	begin_timers(db, &txn, TIMERS_READ);
	MDB_val k = { knot_dname_size(zone), (void *)zone };
	if (knot_lmdb_find(&txn, &k, KNOT_LMDB_EXACT | KNOT_LMDB_FORCE)) {
		deserialize_timers(timers, txn.cur_val.mv_data, txn.cur_val.mv_size);
	}
	return end_timers(&txn, false);
}

int zone_timers_write(knot_lmdb_db_t *db, const knot_dname_t *zone,
                      zone_timers_t *timers, zone_timers_write_mode_t mode)
{
	if (mode != TIMERS_WRITE_BACKUP && !zone_timers_dirty(timers)) {
		return knot_lmdb_open(db);
	}
	knot_lmdb_txn_t txn = { 0 };
	begin_timers(db, &txn, TIMERS_SNAPSHOT);
	if (!txn.opened) {
		return end_timers(&txn, false);
	}
	bool written = txn_write_timers(&txn, zone, timers, mode == TIMERS_WRITE_IF_CHANGED);
	end_timers(&txn, written);
	if (txn.ret == KNOT_EOK && mode != TIMERS_WRITE_BACKUP) {
		timers->flags &= ~TIMERS_MODIFIED;
		timers->control_dirty = false;
	}
	return txn.ret;
}

static void txn_zone_write(zone_t *z, knot_lmdb_txn_t *txn, bool force)
{
	if (pthread_mutex_trylock(&z->preferred_lock) != 0) {
		// An immediate writer can hold the zone lock while waiting for LMDB.
		// Finish this batch before waiting for the zone, then start the next.
		knot_lmdb_commit(txn);
		if (txn->ret != KNOT_EOK) {
			return;
		}
		pthread_mutex_unlock(&txn->db->opening_mutex);
		pthread_mutex_lock(&z->preferred_lock);
		begin_timers(txn->db, txn, TIMERS_SNAPSHOT);
	}
	zone_timers_t *published = z->timers_static;
	// Startup can publish sanitized timers before the first load completes.
	bool dirty = zone_timers_dirty(published) || z->notify_ack_pending;
	if (txn->opened && (force || dirty)) {
		zone_timers_t snapshot;
		zone_timers_snapshot_locked(z, &snapshot);
		txn_write_timers(txn, z->name, &snapshot, true);
		if (txn->ret == KNOT_EOK) {
			published->flags &= ~TIMERS_MODIFIED;
			published->control_dirty = false;
		}
	}
	pthread_mutex_unlock(&z->preferred_lock);
}

int zone_timers_write_all(knot_lmdb_db_t *db, knot_zonedb_t *zonedb, bool force)
{
	knot_zonedb_iter_t *it = knot_zonedb_iter_begin(zonedb);
	if (it == NULL) {
		return KNOT_ENOMEM;
	}
	knot_lmdb_txn_t txn = { 0 };
	begin_timers(db, &txn, TIMERS_SNAPSHOT);
	for (; txn.opened && txn.ret == KNOT_EOK && !knot_zonedb_iter_finished(it); knot_zonedb_iter_next(it)) {
		txn_zone_write(knot_zonedb_iter_val(it), &txn, force);
	}
	knot_zonedb_iter_free(it);
	return end_timers(&txn, txn.opened);
}

int zone_timers_sweep(knot_lmdb_db_t *db, sweep_cb keep_zone, void *cb_data)
{
	knot_lmdb_txn_t txn = { 0 };
	begin_timers(db, &txn, TIMERS_SWEEP);
	knot_lmdb_forwhole(&txn) {
		if (!keep_zone((const knot_dname_t *)txn.cur_key.mv_data, cb_data)) {
			knot_lmdb_del_cur(&txn);
		}
	}
	int ret = end_timers(&txn, true);
	return ret == KNOT_ENODB ? KNOT_EOK : ret;
}

bool zone_timers_serial_notified(const zone_timers_t *timers, uint32_t serial)
{
	return (timers->flags & LAST_NOTIFIED_SERIAL_VALID) &&
	       (timers->last_notified_serial == serial);
}
