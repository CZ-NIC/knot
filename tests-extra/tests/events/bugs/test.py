#!/usr/bin/env python3

'''Reproducers of events-related bugs'''

from dnstest.test import Test
from dnstest.utils import *

TEST_CASES = [ "RESCHEDULE_MANY", "MILLIS_WRAP", "EXPIRE_ON_TIME" ]

SHORT_EXPIRE = 20

t = Test()

master = t.server("knot")
slave = t.server("knot")

zone_wrap = t.zone("expire.wrap.", storage=".")
zones = t.zone_rnd(24, records=4, dnssec=False) + zone_wrap
t.link(zones, master, slave)

t.start()
slave.zones_wait(zones)

errorsA = 0
errorsB = 0

if "RESCHEDULE_MANY" in TEST_CASES:
    slave.ctl("zone-freeze")
    for i in range(160):
        slave.ctl("zone-notify")
    errorsA = slave.log_search_count("zone expired")
    if errorsA > 0:
        set_err("Expired A %d" % errorsA)
    slave.zones_wait(zones)
    slave.ctl("zone-thaw")

if "MILLIS_WRAP" in TEST_CASES:
    slave.ctl("zone-retransfer %s" % zone_wrap[0].name)
    slave.ctl("zone-freeze %s" % zone_wrap[0].name)
    t.sleep(11)
    errorsB = slave.log_search_count("zone expired")
    if errorsB > errorsA:
        set_err("Expired B %d" % (errorsB - errorsA))
    slave.zones_wait(zone_wrap)
    slave.ctl("zone-thaw %s" % zone_wrap[0].name)

if "EXPIRE_ON_TIME" in TEST_CASES:
    master.ctl("-f zone-flush", wait=True)
    for z in zones:
        master.zones[z.name].zfile.update_soa(expire=SHORT_EXPIRE)
    master.ctl("zone-reload")
    t.sleep(2)

    slave.ctl("zone-freeze", wait=True)
    for i in range(160):
        slave.ctl("zone-notify")
    t.sleep(SHORT_EXPIRE)

    expiredC = slave.log_search_count("zone expired")
    if expiredC - errorsB < len(zones):
        set_err("Expired C %d < %d" % ((expiredC - errorsB), len(zones)))

    slave.ctl("zone-thaw")
    slave.zones_wait(zones)

t.stop()
