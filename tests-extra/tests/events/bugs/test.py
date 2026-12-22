#!/usr/bin/env python3

'''Reproducers of events-related bugs'''

from dnstest.test import Test
from dnstest.utils import *

TEST_CASES = [ "RESCHEDULE_MANY", "MILLIS_WRAP" ]

t = Test()

master = t.server("knot")
slave = t.server("knot")

zone_wrap = t.zone("expire.wrap.", storage=".")
zones = t.zone_rnd(24, records=4, dnssec=False) + zone_wrap
t.link(zones, master, slave)

t.start()
slave.zones_wait(zones)

errorsA = 0

if "RESCHEDULE_MANY" in TEST_CASES:
    slave.ctl("zone-freeze", wait=True)
    for i in range(160):
        slave.ctl("zone-notify")
    errorsA = slave.log_search_count("zone expired")
    if errorsA > 0:
        set_err("Expired A %d" % errorsA)
    slave.zones_wait(zones)
    slave.ctl("zone-thaw", wait=True)

if "MILLIS_WRAP" in TEST_CASES:
    slave.ctl("zone-retransfer %s" % zone_wrap[0].name)
    slave.ctl("zone-freeze %s" % zone_wrap[0].name, wait=True)
    t.sleep(11)
    errorsB = slave.log_search_count("zone expired")
    if errorsB > errorsA:
        set_err("Expired B %d" % (errorsB - errorsA))
    slave.zones_wait(zone_wrap)
    slave.ctl("zone-thaw %s" % zone_wrap[0].name, wait=True)

t.stop()
