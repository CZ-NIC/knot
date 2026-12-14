/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include "knot/common/log.h"
#include "knot/conf/conf.h"
#include "knot/events/events.h"
#include "knot/zone/zone.h"

int event_ufreeze(conf_t *conf, zone_t *zone, zone_evflag_t flags)
{
	assert(zone);

	if (flags & ZONE_EVFLAG_UPD_FREEZE) {
		pthread_mutex_lock(&zone->events.mx);
		zone->events.ufrozen = true;
		pthread_mutex_unlock(&zone->events.mx);

		log_zone_info(zone->name, "zone updates frozen");
	}

	if (flags & ZONE_EVFLAG_XFR_FREEZE) {
		zone->timers->flags |= LAST_XFROUT_FROZEN | TIMERS_MODIFIED;

		log_zone_info(zone->name, "outgoing XFR frozen");
	}

	return KNOT_EOK;
}

int event_uthaw(conf_t *conf, zone_t *zone, zone_evflag_t flags)
{
	assert(zone);

	if (flags & ZONE_EVFLAG_UPD_FREEZE) {
		pthread_mutex_lock(&zone->events.mx);
		zone->events.ufrozen = false;
		pthread_mutex_unlock(&zone->events.mx);

		log_zone_info(zone->name, "zone updates unfrozen");
	}

	if (flags & ZONE_EVFLAG_XFR_FREEZE) {
		zone->timers->flags &= ~LAST_XFROUT_FROZEN;
		zone->timers->flags |= TIMERS_MODIFIED;

		log_zone_info(zone->name, "outgoing XFR unfrozen");
	}

	return KNOT_EOK;
}
