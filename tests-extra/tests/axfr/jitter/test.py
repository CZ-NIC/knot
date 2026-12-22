#!/usr/bin/env python3

"""
AXFR/IXFR jitter.
"""

from dnstest.test import Test
from dnstest.utils import *
from collections import Counter

t = Test()

zones = t.zone_rnd(20, records=1, dnssec=False)
for z in zones:
    z.update_soa(serial=1, refresh=25, retry=10, expire=3600)

master = t.server("knot")
slave = t.server("knot")

t.link(zones, master, slave)

master.disable_notify = True
slave.conf_zone(zones).refresh_jitter = 12

# The jitter is derived from the (random) zone name, so the distribution of the
# events within the jitter interval varies. Don't rely on exact timing.
THRESHOLD = len(zones) * 10 / 100

def get_serials(server, zns):
    return {z.name: server.dig(z.name, "SOA").soa_serial() for z in zns}

def wait_for_some(server, zns, new_serial):
    for i in range(100):
        t.sleep(0.3)
        serials = get_serials(server, zns)
        if list(serials.values()).count(new_serial) > THRESHOLD:
            return

def check_jitter(server, zns, old_serial, msg):
    new_serial = old_serial + 1
    wait_for_some(server, zns, new_serial)
    t.sleep(1) # Without jitter, all the zones would be updated by now.
    counts = Counter(server.zones_wait(zns).values())
    detail_log(str(dict(counts)))
    isset(counts[old_serial] > THRESHOLD, "%s: some old serials" % msg)
    isset(counts[new_serial] > THRESHOLD, "%s: some new serials" % msg)
    compare(counts[old_serial] + counts[new_serial], len(zns), "%s: no other serials" % msg)

t.start()

slave.zones_wait(zones)
for z in zones:
    master.random_ddns(z, allow_empty=False)
check_jitter(slave, zones, 1, "SOA timer")

t.stop()
