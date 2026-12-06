/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "libknot/libknot.h"
#include "knot/server/dthreads.h"
#include "knot/worker/pool.h"

/*!
 * \brief Worker pool state.
 */
struct worker_pool {
	dt_unit_t *threads;

	pthread_mutex_t lock;
	pthread_cond_t wake;

	bool terminating;	/*!< Is the pool terminating? .*/
	bool suspended;		/*!< Is execution temporarily suspended? .*/
	int running;		/*!< Number of running threads. */
	unsigned external;	/*!< Operations that a control dispatcher must not drain. */
	unsigned local_waiters;	/*!< Waiters to wake when an external operation starts. */
	worker_queue_t tasks;
};

/*!
 * \brief Worker thread.
 *
 * The thread takes a task from the tasks queue and runs it, while checking
 * if the dispatching of new tasks is allowed by the thread pool.
 *
 * An execution of a running thread cannot be enforced.
 *
 */
static int worker_main(dthread_t *thread)
{
	assert(thread);

	worker_pool_t *pool = thread->data;

	pthread_mutex_lock(&pool->lock);

	for (;;) {
		if (pool->terminating) {
			break;
		}

		worker_task_t *task = NULL;
		if (!pool->suspended) {
			task = worker_queue_dequeue(&pool->tasks);
		}

		if (task == NULL) {
			pthread_cond_wait(&pool->wake, &pool->lock);
			continue;
		}

		assert(task->run);
		pool->running += 1;

		pthread_mutex_unlock(&pool->lock);
		task->run(task);
		pthread_mutex_lock(&pool->lock);

		pool->running -= 1;
		pthread_cond_broadcast(&pool->wake);
	}

	pthread_mutex_unlock(&pool->lock);

	return KNOT_EOK;
}

/* -- public API ------------------------------------------------------------ */

worker_pool_t *worker_pool_create(unsigned threads)
{
	worker_pool_t *pool = calloc(1, sizeof(*pool));
	if (pool == NULL) {
		return NULL;
	}

	pool->threads = dt_create(threads, worker_main, NULL, pool);
	if (pool->threads == NULL) {
		goto fail;
	}

	if (pthread_mutex_init(&pool->lock, NULL) != 0) {
		goto fail;
	}

	if (pthread_cond_init(&pool->wake, NULL) != 0) {
		goto fail;
	}

	worker_queue_init(&pool->tasks);

	return pool;

fail:
	dt_delete(&pool->threads);
	free(pool);
	return NULL;
}

void worker_pool_destroy(worker_pool_t *pool)
{
	if (!pool) {
		return;
	}

	dt_delete(&pool->threads);

	pthread_mutex_destroy(&pool->lock);
	pthread_cond_destroy(&pool->wake);

	worker_queue_deinit(&pool->tasks);

	free(pool);
}

int worker_pool_start(worker_pool_t *pool)
{
	if (!pool) {
		return KNOT_EINVAL;
	}

	int ret = dt_start(pool->threads);
	return ret > 0 ? knot_map_errno_code(ret) : ret;
}

void worker_pool_stop(worker_pool_t *pool)
{
	if (!pool) {
		return;
	}

	pthread_mutex_lock(&pool->lock);
	pool->terminating = true;
	pthread_cond_broadcast(&pool->wake);
	pthread_mutex_unlock(&pool->lock);

	dt_stop(pool->threads);
}

void worker_pool_suspend(worker_pool_t *pool)
{
	if (!pool) {
		return;
	}

	pthread_mutex_lock(&pool->lock);
	pool->suspended = true;
	pthread_mutex_unlock(&pool->lock);
}

void worker_pool_resume(worker_pool_t *pool)
{
	if (!pool) {
		return;
	}

	pthread_mutex_lock(&pool->lock);
	pool->suspended = false;
	pthread_cond_broadcast(&pool->wake);
	pthread_mutex_unlock(&pool->lock);
}

void worker_pool_join(worker_pool_t *pool)
{
	if (!pool) {
		return;
	}

	dt_join(pool->threads);
}

void worker_pool_external(worker_pool_t *pool, bool enter)
{
	pthread_mutex_lock(&pool->lock);
	if (enter) {
		if (pool->external++ == 0 && pool->local_waiters > 0) {
			pthread_cond_broadcast(&pool->wake);
		}
	} else {
		assert(pool->external > 0);
		pool->external--;
	}
	pthread_mutex_unlock(&pool->lock);
}

static bool wait_idle(worker_pool_t *pool, const struct timespec *deadline, bool local_only)
{
	if (!pool) {
		return true;
	}

	bool idle = true;
	pthread_mutex_lock(&pool->lock);
	pool->local_waiters += local_only;
	while (!EMPTY_LIST(pool->tasks.list) || pool->running > 0) {
		if (local_only && (pool->external || pool->terminating || pool->suspended)) {
			idle = false;
			break;
		}
		if (deadline == NULL) {
			pthread_cond_wait(&pool->wake, &pool->lock);
		} else if (pthread_cond_timedwait(&pool->wake, &pool->lock, deadline) != 0) {
			idle = false;
			break;
		}
	}
	pool->local_waiters -= local_only;
	pthread_mutex_unlock(&pool->lock);
	return idle;
}

bool worker_pool_wait_local(worker_pool_t *pool, const struct timespec *deadline)
{
	return wait_idle(pool, deadline, true);
}

bool worker_pool_wait_until(worker_pool_t *pool, const struct timespec *deadline)
{
	return wait_idle(pool, deadline, false);
}

void worker_pool_wait(worker_pool_t *pool)
{
	(void)worker_pool_wait_until(pool, NULL);
}

bool worker_pool_assign(worker_pool_t *pool, struct task *task)
{
	if (!pool || !task) {
		return false;
	}

	pthread_mutex_lock(&pool->lock);
	bool queued = worker_queue_enqueue(&pool->tasks, task);
	pthread_cond_signal(&pool->wake);
	pthread_mutex_unlock(&pool->lock);
	return queued;
}

bool worker_pool_unassign(worker_pool_t *pool, struct task *task)
{
	if (!pool || !task) {
		return false;
	}

	pthread_mutex_lock(&pool->lock);
	bool removed = worker_queue_remove(&pool->tasks, task);
	if (removed && EMPTY_LIST(pool->tasks.list)) {
		pthread_cond_broadcast(&pool->wake);
	}
	pthread_mutex_unlock(&pool->lock);
	return removed;
}

void worker_pool_clear(worker_pool_t *pool)
{
	if (!pool) {
		return;
	}

	pthread_mutex_lock(&pool->lock);
	worker_queue_deinit(&pool->tasks);
	worker_queue_init(&pool->tasks);
	pthread_mutex_unlock(&pool->lock);
}

void worker_pool_status(worker_pool_t *pool, bool locked, int *running, int *queued)
{
	if (!pool) {
		*running = *queued = 0;
		return;
	}

	if (!locked) {
		pthread_mutex_lock(&pool->lock);
	}
	*running = pool->running;
	*queued = worker_queue_length(&pool->tasks);
	if (!locked) {
		pthread_mutex_unlock(&pool->lock);
	}
}
