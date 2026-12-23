#!/usr/bin/env python3

"""
AXFR/IXFR jitter.
"""

from dnstest.test import Test
from dnstest.utils import *
import time

t = Test()

JITTER = 12

zones = t.zone_rnd(20, records=1, dnssec=False)
for z in zones:
    z.update_soa(serial=1, refresh=25, retry=10, expire=3600)

master = t.server("knot")
slave = t.server("knot")

t.link(zones, master, slave)

master.disable_notify = True
slave.conf_zone(zones).refresh_jitter = JITTER

def has_serial(response, serial):
    return response.soa_serial() == serial

def check_jitter(server, zns, rrtype, callback, arg, msg):
    waiting = list(zns)
    times = list()
    for i in range(300):
        for z in list(waiting):
            resp = server.dig(z.name, rrtype)
            if callback(resp, arg):
                waiting.remove(z)
                times.append(time.time())
        if not waiting:
            break
        t.sleep(0.1)

    compare(len(waiting), 0, "%s: all zones updated" % msg)
    if waiting:
        return

    half = times[len(zns) // 2 - 1]
    first_half = half - times[0]
    second_half = times[-1] - half
    detail_log("first half %.1f s, second half %.1f s" % (first_half, second_half))
    # The events are planned in whole seconds, so 0.5 means at least one second apart.
    isset(first_half > 0.5, "%s: first half spread" % msg)
    isset(second_half > 0.5, "%s: second half spread" % msg)
    isset(first_half + second_half > JITTER / 2, "%s: total spread" % msg)

t.start()

slave.zones_wait(zones)
for z in zones:
    master.random_ddns(z, allow_empty=False)
check_jitter(slave, zones, "SOA", has_serial, 2, "SOA timer")

t.stop()
