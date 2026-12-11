#!/usr/bin/env python3

'''Reproducers of events-related bugs'''

import time

from dnstest.test import Test
from dnstest.utils import *

TEST_CASES = [ "RESCHEDULE_MANY", "MILLIS_WRAP", "EXPIRE_ON_TIME" ]

SHORT_EXPIRE = 20 # SOA expire of expire.short.

t = Test()

master = t.server("knot")
slave = t.server("knot")

zone_wrap = t.zone("expire.wrap.", storage=".")
zone_short = t.zone("expire.short.", storage=".")
zones = t.zone_rnd(24, records=4, dnssec=False) + zone_wrap + zone_short
t.link(zones, master, slave)

def expired_count(zone=None):
    if zone is not None:
        return slave.log_search_count(r"\[%s\] zone expired" % zone.name.replace(".", "\\."))
    # expire.short. is expected to expire on its own, don't count it here
    return slave.log_search_count("zone expired") - expired_count(zone_short[0])

t.start()
slave.zones_wait(zones)

errorsA = 0

if "RESCHEDULE_MANY" in TEST_CASES:
    slave.ctl("zone-freeze")
    for i in range(160):
        slave.ctl("zone-notify")
    errorsA = expired_count()
    if errorsA > 0:
        set_err("Expired A %d" % errorsA)
    slave.zones_wait([z for z in zones if z not in zone_short]) # expire.short. may expire meanwhile
    slave.ctl("zone-thaw")

if "MILLIS_WRAP" in TEST_CASES:
    slave.ctl("zone-retransfer %s" % zone_wrap[0].name)
    slave.ctl("zone-freeze %s" % zone_wrap[0].name)
    t.sleep(11)
    errorsB = expired_count()
    if errorsB > errorsA:
        set_err("Expired B %d" % (errorsB - errorsA))
    slave.zones_wait(zone_wrap)
    slave.ctl("zone-thaw %s" % zone_wrap[0].name)

if "EXPIRE_ON_TIME" in TEST_CASES:
    # A premature scheduler wakeup (e.g. the reschedule race provoked by
    # the notify burst) must neither run the event early (zone expires too
    # soon) nor leave the zone without a planned timer (zone never expires
    # while frozen, as nothing else reschedules it).
    name = zone_short[0].name
    expired_before = expired_count(zone_short[0])

    slave.ctl("zone-retransfer %s" % name, wait=True)
    t0 = time.time()
    slave.ctl("zone-freeze %s" % name, wait=True)
    for i in range(40):
        slave.ctl("zone-notify %s" % name)

    elapsed = time.time() - t0
    early = expired_count(zone_short[0]) - expired_before
    if early > 0 and elapsed < SHORT_EXPIRE - 1:
        set_err("Expired early after %.1f s" % elapsed)

    t.sleep(max(0, t0 + SHORT_EXPIRE + 4 - time.time()))
    expired = expired_count(zone_short[0]) - expired_before
    if expired != 1:
        set_err("Expired C %d times, expected once" % expired)

    slave.ctl("zone-thaw %s" % name)
    slave.zones_wait(zone_short)

t.stop()
