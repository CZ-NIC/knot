/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include "semaphore.h"

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>

#define SEM_STATUS_POSIX INT_MIN

void knot_sem_init(knot_sem_t *sem, int value)
{
	assert((sem != NULL) && (value != SEM_STATUS_POSIX));
	if (value < 0) {
		goto nonposix;
	}
#if !defined(__APPLE__)
	int ret = sem_init(&sem->semaphore, 1, value);
	if (ret == 0) {
		sem->status = SEM_STATUS_POSIX;
		return;
	}
#endif
nonposix:
	knot_sem_init_nonposix(sem, value);
}

void knot_sem_init_nonposix(knot_sem_t *sem, int value)
{
	assert((sem != NULL) && (value != SEM_STATUS_POSIX));
	sem->status = value;
	sem->status_lock = malloc(sizeof(*sem->status_lock));
	pthread_mutex_init(&sem->status_lock->mutex, NULL);
	pthread_cond_init(&sem->status_lock->cond, NULL);
}

void knot_sem_reset(knot_sem_t *sem, int value)
{
	assert((sem != NULL) && (value != SEM_STATUS_POSIX) && (sem->status != SEM_STATUS_POSIX));
	pthread_mutex_lock(&sem->status_lock->mutex);
	sem->status = value;
	pthread_cond_signal(&sem->status_lock->cond);
	pthread_mutex_unlock(&sem->status_lock->mutex);
}

void knot_sem_wait(knot_sem_t *sem)
{
	assert(sem != NULL);
	if (sem->status == SEM_STATUS_POSIX) {
#if !defined(__APPLE__)
		int semret;
		do {
			semret = sem_wait(&sem->semaphore);
		} while (semret != 0); // repeat wait as it might be interrupted by a signal
#endif
	} else {
		pthread_mutex_lock(&sem->status_lock->mutex);
		while (sem->status <= 0) {
			pthread_cond_wait(&sem->status_lock->cond, &sem->status_lock->mutex);
		}
		sem->status--;
		pthread_mutex_unlock(&sem->status_lock->mutex);
	}
}

bool knot_sem_trywait(knot_sem_t *sem)
{
#if !defined(__APPLE__)
	if (sem->status == SEM_STATUS_POSIX) {
		return sem_trywait(&sem->semaphore) == 0;
	}
#endif
	pthread_mutex_lock(&sem->status_lock->mutex);
	bool acquired = sem->status > 0;
	if (acquired) {
		sem->status--;
	}
	pthread_mutex_unlock(&sem->status_lock->mutex);
	return acquired;
}

static void timespec_now_shift(struct timespec *ts, unsigned long shift_ms)
{
	clock_gettime(CLOCK_REALTIME, ts);
	uint64_t nsec = ts->tv_nsec + shift_ms * 1000000LU;
	ts->tv_sec += nsec / 1000000000LU;
	ts->tv_nsec = nsec % 1000000000LU;
}

static bool timespec_past(const struct timespec *ts)
{
	struct timespec now;
	clock_gettime(CLOCK_REALTIME, &now);
	return ts->tv_sec == now.tv_sec ? ts->tv_nsec <= now.tv_nsec : ts->tv_sec < now.tv_sec;
}

bool knot_sem_timedwait(knot_sem_t *sem, unsigned long ms)
{
	assert(sem != NULL);
	if (ms == 0) {
		knot_sem_wait(sem);
		return true;
	}

	struct timespec end;
	timespec_now_shift(&end, ms);
	if (sem->status == SEM_STATUS_POSIX) {
#if !defined(__APPLE__)
		int semret;
		do {
			semret = sem_timedwait(&sem->semaphore, &end);
		} while (semret != 0 && errno != ETIMEDOUT); // repeat wait as it might be interrupted by a signal
		return (semret == 0);
#else
		return false;
#endif
	} else {
		pthread_mutex_lock(&sem->status_lock->mutex);
		while (sem->status <= 0 && !timespec_past(&end)) {
			pthread_cond_timedwait(&sem->status_lock->cond, &sem->status_lock->mutex, &end);
		}
		if (sem->status <= 0) {
			pthread_mutex_unlock(&sem->status_lock->mutex);
			return false;
		}
		sem->status--;
		pthread_mutex_unlock(&sem->status_lock->mutex);
		return true;
	}
}

void knot_sem_wait_post(knot_sem_t *sem)
{
	assert((sem != NULL) && (sem->status != SEM_STATUS_POSIX));
	pthread_mutex_lock(&sem->status_lock->mutex);
	while (sem->status <= 0) {
		pthread_cond_wait(&sem->status_lock->cond, &sem->status_lock->mutex);
	}
	pthread_cond_signal(&sem->status_lock->cond);
	pthread_mutex_unlock(&sem->status_lock->mutex);
}

void knot_sem_get_ahead(knot_sem_t *sem)
{
	assert((sem != NULL) && (sem->status != SEM_STATUS_POSIX));
	pthread_mutex_lock(&sem->status_lock->mutex);
	sem->status--;
	pthread_mutex_unlock(&sem->status_lock->mutex);
}

void knot_sem_get_assert(knot_sem_t *sem)
{
	assert((sem != NULL) && (sem->status != SEM_STATUS_POSIX));
	pthread_mutex_lock(&sem->status_lock->mutex);
	assert(sem->status > 0);
	sem->status--;
	pthread_mutex_unlock(&sem->status_lock->mutex);
}

void knot_sem_post(knot_sem_t *sem)
{
	assert(sem != NULL);
	if (sem->status == SEM_STATUS_POSIX) {
#if !defined(__APPLE__)
		int semret = sem_post(&sem->semaphore);
		(void)semret;
		assert(semret == 0);
#endif
	} else {
		pthread_mutex_lock(&sem->status_lock->mutex);
		sem->status++;
		pthread_cond_signal(&sem->status_lock->cond);
		pthread_mutex_unlock(&sem->status_lock->mutex);
	}
}

void knot_sem_destroy(knot_sem_t *sem)
{
	assert(sem != NULL);
	knot_sem_wait(sem); // NOTE this is questionable if the initial value was > 1
	if (sem->status == SEM_STATUS_POSIX) {
#if !defined(__APPLE__)
		sem_destroy(&sem->semaphore);
#endif
	} else {
		pthread_cond_destroy(&sem->status_lock->cond);
		pthread_mutex_destroy(&sem->status_lock->mutex);
		free(sem->status_lock);
	}
}
