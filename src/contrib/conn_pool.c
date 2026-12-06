/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "contrib/conn_pool.h"

#include "contrib/openbsd/strlcpy.h"
#include "contrib/sockaddr.h"
#include "contrib/threads.h"

conn_pool_t *global_conn_pool = NULL;
conn_pool_t *global_sessticket_pool = NULL;
conn_pool_t *global_redis_pool = NULL;

const conn_pool_fd_t CONN_POOL_FD_INVALID = -1;

static conn_pool_fd_t pool_pop(conn_pool_t *pool, size_t i);

static bool expired(knot_time_t expiry, knot_time_t now)
{
	return knot_time_cmp(expiry - 1, now) < 0;
}

/*!
 * \brief Try to get an open connection that is expired.
 *
 * \param pool           Pool to search in.
 * \param now            Current timestamp, or 0 for matching any expire time.
 * \param next_oldest    Out: expire timestampt of second oldest connection (other than the returned).
 *
 * \return -1 if error (no such connection), >= 0 connection file descriptor.
 *
 * \warning The returned connection is not necessarily the oldest one.
 */
static conn_pool_fd_t get_old(conn_pool_t *pool,
                              knot_time_t now,
                              knot_time_t *next_oldest)
{
	assert(pool);

	*next_oldest = 0;

	conn_pool_fd_t fd = CONN_POOL_FD_INVALID;
	pthread_mutex_lock(&pool->mutex);

	for (size_t i = 0; i < pool->capacity; i++) {
		knot_time_t la = pool->conns[i].expire;
		if (fd == CONN_POOL_FD_INVALID && la != 0 && expired(la, now)) {
			fd = pool_pop(pool, i);
		} else if (knot_time_cmp(la, *next_oldest) < 0) {
			*next_oldest = la;
		}
	}

	pthread_mutex_unlock(&pool->mutex);
	return fd;
}

static void *closing_thread(void *_arg)
{
	conn_pool_t *pool = _arg;

	while (true) {
		knot_time_t now = knot_time(), next = 0;
		knot_timediff_t timeout = conn_pool_timeout(pool, 0);
		assert(timeout != 0);

		int prev_state;
		pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &prev_state);

		while (true) {
			conn_pool_fd_t old_fd = get_old(pool, now, &next);
			if (old_fd != CONN_POOL_FD_INVALID) {
				pool->close_cb(old_fd);
			} else {
				break;
			}
		}

		pthread_setcancelstate(prev_state, NULL);

		if (next == 0) {
			sleep(timeout);
		} else {
			sleep(next - now);
		}
	}

	return NULL; // we never get here since the thread will be cancelled instead
}

conn_pool_t *conn_pool_init(size_t capacity, knot_timediff_t timeout,
                            conn_pool_close_cb_t close_cb,
                            conn_pool_invalid_cb_t invalid_cb)
{
	if (capacity == 0 || timeout <= 0) {
		return NULL;
	}

	conn_pool_t *pool = calloc(1, sizeof(*pool) + capacity * sizeof(pool->conns[0]));
	if (pool != NULL) {
		pool->capacity = capacity;
		pool->timeout = timeout;
		if (pthread_mutex_init(&pool->mutex, 0) != 0) {
			free(pool);
			return NULL;
		}
		if (thread_create_nosignal(&pool->closing_thread, closing_thread, pool) != 0) {
			pthread_mutex_destroy(&pool->mutex);
			free(pool);
			return NULL;
		}
		pool->close_cb = close_cb;
		pool->invalid_cb = invalid_cb;
	}
	return pool;
}

void conn_pool_purge(conn_pool_t *pool)
{
	if (pool != NULL) {
		conn_pool_fd_t fd;
		knot_time_t unused;
		while ((fd = get_old(pool, 0, &unused)) != CONN_POOL_FD_INVALID) {
			pool->close_cb(fd);
		}
	}
}

void conn_pool_deinit(conn_pool_t *pool)
{
	if (pool != NULL) {
		pthread_cancel(pool->closing_thread);
		pthread_join(pool->closing_thread, NULL);
		conn_pool_purge(pool);
		pthread_mutex_destroy(&pool->mutex);
		free(pool);
	}
}

knot_timediff_t conn_pool_timeout(conn_pool_t *pool,
                                  knot_timediff_t new_timeout)
{
	if (pool == NULL) {
		return 0;
	}

	pthread_mutex_lock(&pool->mutex);

	knot_timediff_t prev = pool->timeout;
	if (new_timeout > 0) {
		pool->timeout = new_timeout;
	}

	pthread_mutex_unlock(&pool->mutex);
	return prev;
}

static conn_pool_fd_t pool_pop(conn_pool_t *pool, size_t i)
{
	conn_pool_memb_t *conn = &pool->conns[i];
	assert(conn->expire != 0);
	assert(pool->usage > 0);
	conn_pool_fd_t fd = conn->fd;
	memset(conn, 0, sizeof(*conn));
	pool->usage--;
	return fd;
}

static conn_pool_fd_t pool_get(conn_pool_t *pool, const struct sockaddr_storage *src,
                               const struct sockaddr_storage *dst, const char *dev,
                               conn_pool_ticket_match_t match, uint64_t auth)
{
	if (pool == NULL) {
		return CONN_POOL_FD_INVALID;
	}

	knot_time_t now = knot_time();
	conn_pool_fd_t fd = CONN_POOL_FD_INVALID;
	pthread_mutex_lock(&pool->mutex);

	for (size_t i = 0; i < pool->capacity; i++) {
		knot_time_t i_expire = pool->conns[i].expire;
		if (i_expire != 0 &&
		    sockaddr_cmp(&pool->conns[i].dst, dst, false) == 0 &&
		    sockaddr_cmp(&pool->conns[i].src, src, match != NULL) == 0 &&
		    strcmp(pool->conns[i].dev, (dev != NULL) ? dev : "") == 0 &&
		    (match == NULL || match((const void *)pool->conns[i].fd, auth))) {
			fd = pool_pop(pool, i);

			// NOTE: here calling invalid_cb() and close_cb() callbacks within locked pool->mutex. Ensure that your routines in those callbacks are in practice instant!
			if (expired(i_expire, now) || (pool->invalid_cb != NULL && pool->invalid_cb(fd))) {
				pool->close_cb(fd);
				fd = CONN_POOL_FD_INVALID;
			} else {
				break;
			}
		}
	}

	pthread_mutex_unlock(&pool->mutex);

	return fd;
}

conn_pool_fd_t conn_pool_get(conn_pool_t *pool, const struct sockaddr_storage *src,
                             const struct sockaddr_storage *dst, const char *dev)
{
	return pool_get(pool, src, dst, dev, NULL, 0);
}

conn_pool_fd_t conn_pool_get_ticket(conn_pool_t *pool, const struct sockaddr_storage *src,
                                    const struct sockaddr_storage *dst, conn_pool_ticket_match_t match,
                                    uint64_t auth)
{
	assert(match != NULL);
	return pool_get(pool, src, dst, NULL, match, auth);
}

static void pool_push(conn_pool_t *pool, size_t i,
                      const struct sockaddr_storage *src,
                      const struct sockaddr_storage *dst,
                      const char *dev,
                      knot_time_t expire,
                      conn_pool_fd_t fd)
{
	conn_pool_memb_t *conn = &pool->conns[i];
	assert(conn->expire == 0);
	assert(pool->usage < pool->capacity);
	conn->expire = (expire != 0 ? expire : knot_time() + pool->timeout);
	conn->fd = fd;
	memcpy(&conn->src, src, sizeof(conn->src));
	memcpy(&conn->dst, dst, sizeof(conn->dst));
	strlcpy(conn->dev, (dev != NULL) ? dev : "", sizeof(conn->dev));
	pool->usage++;
}

conn_pool_fd_t conn_pool_put(conn_pool_t *pool,
                             const struct sockaddr_storage *src,
                             const struct sockaddr_storage *dst,
                             const char *dev,
                             knot_time_t expire,
                             conn_pool_fd_t fd)
{
	if (pool == NULL || pool->capacity == 0) {
		return fd;
	}

	knot_time_t oldest_time = 0;
	size_t oldest_i = pool->capacity;

	pthread_mutex_lock(&pool->mutex);

	for (size_t i = 0; i < pool->capacity; i++) {
		knot_time_t la = pool->conns[i].expire;
		if (la == 0) {
			pool_push(pool, i, src, dst, dev, expire, fd);
			pthread_mutex_unlock(&pool->mutex);
			return CONN_POOL_FD_INVALID;
		} else if (knot_time_cmp(la, oldest_time) < 0) {
			oldest_time = la;
			oldest_i = i;
		}
	}

	assert(oldest_i < pool->capacity);
	conn_pool_fd_t oldest_fd = pool_pop(pool, oldest_i);
	pool_push(pool, oldest_i, src, dst, dev, expire, fd);
	pthread_mutex_unlock(&pool->mutex);
	return oldest_fd;
}

void conn_pool_close_cb_dflt(conn_pool_fd_t fd)
{
	if (fd != CONN_POOL_FD_INVALID) {
		close((int)fd);
	}
}

bool conn_pool_invalid_cb_dflt(conn_pool_fd_t fd)
{
	uint8_t unused;
	errno = 0;
	int peek = recv((int)fd, &unused, 1, MSG_PEEK | MSG_DONTWAIT);
	return (peek == 0 || peek > 0 || errno == ECONNRESET); // closed || pending data || reset (alternative: errno != 0 && errno != EAGAIN)
}
