/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#pragma once

#include "contrib/atomic.h"
#include "contrib/spinlock.h"
#include "knot/catalog/catalog_update.h"
#include "knot/common/evsched.h"
#include "knot/common/fdset.h"
#include "knot/conf/conf.h"
#include "knot/journal/knot_lmdb.h"
#include "knot/server/dthreads.h"
#include "knot/worker/pool.h"
#include "knot/zone/backup.h"
#include "knot/zone/zonedb.h"

#define DFLT_QUIC_KEY_FILE	"quic_key.pem"

struct server;
struct knot_xdp_socket;
struct knot_creds;

/*!
 * \brief I/O handler structure.
 */
typedef struct {
	struct server *server;  /*!< Reference to server. */
	dt_unit_t *unit;        /*!< Threading unit. */
	unsigned *thread_state; /*!< Thread states. */
	unsigned *thread_id;    /*!< Thread identifiers per all handlers. */
} iohandler_t;

/*!
 * \brief Server state flags.
 */
typedef enum {
	ServerIdle      = 0 << 0, /*!< Server is idle. */
	ServerRunning   = 1 << 0, /*!< Server is running. */
	ServerAnswering = 1 << 1, /*!< Server is answering queries. */
	ServerShutting  = 1 << 2, /*!< Server is shutting down. */
} server_state_t;

/*!
 * \brief Server reload kinds.
 */
typedef enum {
	RELOAD_NONE    = 0,
	RELOAD_FULL    = 1 << 0, /*!< Reload all zones. */
	RELOAD_COMMIT  = 1 << 1, /*!< Process changes from dynamic configuration. */
	RELOAD_CATALOG = 1 << 2, /*!< Process catalog zone changes. */
} reload_t;

/*!
 * \brief Server interface structure.
 */
typedef struct {
	int *fd_udp;
	unsigned fd_udp_count;
	int *fd_tcp;
	unsigned fd_tcp_count;
	int *fd_xdp;
	unsigned fd_xdp_count;
	unsigned xdp_first_thread_id; // Index in XDP dthread pool, not globally unique one.
	bool anyaddr;
	bool tls;
	const char *dev;
	struct knot_xdp_socket **xdp_sockets;
	struct sockaddr_storage addr;
} iface_t;

/*!
 * \brief Handler indexes.
 */
enum {
	IO_UDP = 0,
	IO_TCP = 1,
	IO_XDP = 2,
};

/*!
 * \brief Key trash garbage collector control.
 */
typedef struct {
	bool running;
	knot_time_t next;
	knot_spin_t lock;
} trash_gc_t;

/*!
 * \brief Main server structure.
 *
 * Keeps references to all important structures needed for operation.
 */
typedef struct server {
	/*! \brief Server state tracking. */
	volatile unsigned state;

	knot_zonedb_t *zone_db;
	knot_lmdb_db_t timerdb;
	knot_lmdb_db_t journaldb;
	knot_lmdb_db_t kaspdb;
	catalog_t catalog;

	/*! \brief I/O handlers. */
	struct {
		unsigned size;
		iohandler_t handler;
	} handlers[3];

	/*! \brief Background jobs. */
	worker_pool_t *workers;
	worker_pool_t *notify_workers;

	/*! \brief TimerDB syncing thread. */
	dt_unit_t *timerdb_sync;
	knot_atomic_bool timerdb_resync; // Compare all snapshots after a DB move or a failed batch.

	/*! \brief Zone DB event loop context. */
	dt_unit_t *rdb_events;
	struct redisContext *rdb_ctx;

	/*! \brief Event scheduler. */
	evsched_t sched;

	/*! \brief List of interfaces. */
	iface_t *ifaces;
	size_t n_ifaces;
	bool quic_active;
	bool tls_active;

	/*! \brief Mutex protecting simultaneous access from concurrent CTL threads. */
	pthread_rwlock_t ctl_lock;   // general protection of many ctl-accessed resources, including zonedb (which is not RCU-protected from ctl!)
	// Acquire in order: exclude worker commands / full reloads, then pin DB membership, then ctl_lock.
	pthread_rwlock_t ctl_worker_lock; // Preserve exclusion between zone commands waiting for workers.
	pthread_rwlock_t ctl_reload_lock; // Exclude full reloads, including the worker drain.
	pthread_rwlock_t ctl_zonedb_lock; // Protect batch membership, not individual slot replacements.
	pthread_mutex_t ctl_notify_lock;  // A blocking NOTIFY can wait across replacement of its zone.
	pthread_cond_t ctl_notify_cond;   // Slot release, delivery completion or shutdown.
	bool ctl_notify_ready;            // Startup completed; protected by ctl_notify_lock.
	bool ctl_notify_closed;           // Protected by ctl_notify_lock.

	/* Active external validation semaphores, independent of zone DB/control locks. */
	pthread_mutex_t validation_lock;
	list_t validations;
	bool validations_closed;

	/*! \brief Pending changes to catalog member zones, update indication. */
	catalog_update_t catalog_upd;
	knot_atomic_bool catalog_upd_signal;

	/*! \brief Context of pending zones' backup. */
	zone_backup_ctxs_t backup_ctxs;

	/*! \brief Crendentials context for QUIC. */
	struct knot_creds *quic_creds;

	/*! \brief Key trash garbage collector control. */
	trash_gc_t trash_gc;
} server_t;

/*!
 * \brief Initializes the server structure.
 *
 * \retval KNOT_EOK on success.
 * \retval KNOT_EINVAL on invalid parameters.
 */
int server_init(server_t *server, int bg_workers);

/*!
 * \brief Properly destroys the server structure.
 *
 * \param server Server structure to be used for operation.
 */
void server_deinit(server_t *server);

/*! Sync published timers to the selected DB. Caller pins zone_db for the pass. */
int server_sync_timers(server_t *server);

/*!
 * \brief Starts answering to requests alone
 *        (if not already started by server_start()),
 *
 * \param server     Server structure to be used for operation.
 *
 * \retval Error code, KNOT_EOK on success.
 *
 */
int server_start_answering(server_t *server);

/*!
 * \brief Starts the server.
 *
 * \param server     Server structure to be used for operation.
 * \param answering  Start answering to requests if true.
 *
 * \retval KNOT_EOK on success.
 * \retval KNOT_EINVAL on invalid parameters.
 *
 */
int server_start(server_t *server, bool answering);

/*!
 * \brief Waits for the server to finish.
 *
 * \param server Server structure to be used for operation.
 *
 */
void server_wait(server_t *server);

/*! Whether reloading the current configuration requires a zone worker drain. */
bool server_reload_drains_zones(reload_t mode, yp_flag_t flags);

/*!
 * \brief Reload server configuration.
 *
 * \param server  Server instance.
 * \param mode    Reload mode.
 * \param unlock_drain  Keep control available while a signal or ordinary control worker drains.
 *
 * \return Error code, KNOT_EOK if success.
 */
int server_reload(server_t *server, reload_t mode, bool unlock_drain);

/*!
 * \brief Requests server to stop.
 *
 * \param server Server structure to be used for operation.
 */
void server_stop(server_t *server);

/*! Close and wake external validators and blocking NOTIFY waiters before joining control threads. */
void server_cancel_control_waits(server_t *server);

/*!
 * \brief Server reconfiguration routine.
 *
 * Routine for dynamic server reconfiguration.
 *
 * \param conf    Configuration.
 * \param server  Server instance.
 *
 * \return Error code, KNOT_EOK if success.
 */
int server_reconfigure(conf_t *conf, server_t *server);

typedef enum {
	ZONE_RELOAD_SERIALIZED,    //!< Startup or control reload; keep the caller's locking.
	ZONE_RELOAD_SIGNAL_ZONES,  //!< SIGUSR1/catalog: take membership and control locks for the swap.
	ZONE_RELOAD_UNLOCK_FULL,   //!< Release membership and control locks during the drain, then reacquire.
} zone_reload_lock_t;

/*!
 * \brief Reconfigure zone database.
 *
 * Routine for dynamic server zones reconfiguration.
 *
 * \param server  Server instance.
 * \param mode    Reload mode.
 * \param locking   Signal reloads hold ctl_reload_lock throughout.
 */
void server_update_zones(server_t *server, reload_t mode, zone_reload_lock_t locking);

/*!
 * \brief Returns current server certificate public key PIN as base64 string.
 *
 * \param server    Server instance.
 * \param out       Output buffer.
 * \param out_size  Size of the output buffer.
 *
 * \return Length of the output PIN string.
 */
size_t server_cert_pin(server_t *server, uint8_t *out, size_t out_size);
