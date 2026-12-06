/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <assert.h>
#include <urcu.h>

#include "knot/common/log.h"
#include "knot/conf/conf.h"
#include "knot/events/handlers.h"
#include "knot/zone/backup.h"

int event_backup(conf_t *conf, zone_t *zone, zone_evflag_t flags)
{
	assert(zone);

	zone_backup_ctx_t *ctx = ATOMIC_GET(zone->backup_ctx);
	if (ctx == NULL) {
		return KNOT_EINVAL;
	}

	int ret, ret_deinit;
	bool restore = ctx->restore_mode;

	if (!restore && ctx->failed) {
		// No need to proceed with already faulty backup.
		ret = KNOT_EOK;
		goto done;
	}

	if (restore) {
		// Keep the optional key reload and the remaining restore in one event:
		// timing out its control waiter must not discard the file or DB work.
		if ((ctx->backup_params & BACKUP_PARAM_KEYSONLY) && !zone_contents_is_empty(zone->contents)) {
			conf_val_t val = conf_zone_get(conf, C_DNSSEC_SIGNING, zone->name);
			if (conf_bool(&val)) {
				ret = event_dnssec(conf, zone, ZONE_EVFLAG_USER);
				if (ret != KNOT_EOK) {
					if (flags & ZONE_EVFLAG_REQUIRE_SIGN) {
						goto done;
					}
					log_zone_warning(zone->name, "failed to sign outgoing zone (%s), continuing restore",
					                 knot_strerror(ret));
				}
			}
		}

		// expire zone
		zone_contents_t *expired = zone_reset_contents(zone, ctx->backup_params & BACKUP_PARAM_TIMERS);
		synchronize_rcu();
		knot_sem_wait(&zone->cow_lock);
		zone_contents_deep_free(expired);
		knot_sem_post(&zone->cow_lock);
		zone->zonefile.exists = false;
	}

	ret = zone_backup(conf, zone);
	if (ret == KNOT_EOK) {
		log_zone_info(zone->name, "zone %s '%s'",
		              restore ? "restored from" : "backed up to",
		              ctx->backup_dir);
	} else {
		log_zone_warning(zone->name, "zone %s failed (%s)",
		                 restore ? "restore" : "backup", knot_strerror(ret));
	}

	if (restore && ret == KNOT_EOK) {
		zone_reset(conf, zone);
	}

done:
	// zone-begin inspects restore_mode under cu_lock. Detach the context
	// before dropping the event's reference, even if its caller timed out.
	pthread_mutex_lock(&zone->cu_lock);
	ATOMIC_SET(zone->backup_ctx, NULL);
	pthread_mutex_unlock(&zone->cu_lock);
	ret_deinit = zone_backup_deinit(ctx);
	return (ret != KNOT_EOK) ? ret : ret_deinit;
}
