#!/usr/bin/env python3

''' Check 'dnstap' query module functionality. '''

import os
import re
import dns.flags
from dnstest.test import Test
from dnstest.module import ModNoudp
from dnstest.utils import *

t = Test(stress=False)
random = t.random

ModNoudp.check()

knot = t.server("knot")

zone_tc = t.zone("example.")
zone_notc = t.zone("flags.")
zone_50_50 = t.zone(".")
zones = zone_tc + zone_notc + zone_50_50

t.link(zones, knot)

knot.conf_srv().udp_workers = 1

knot.add_module(zone_tc,    ModNoudp())
knot.add_module(zone_notc,  ModNoudp(allow_rate=1))
knot.add_module(zone_50_50, ModNoudp(trunc_rate=2))

t.start()

for _ in range(0, 10):
    resp = knot.dig(zone_tc[0].name, "SOA", udp=True)
    resp.check(flags="TC")

for _ in range(0, 10):
    resp = knot.dig(zone_notc[0].name, "SOA", udp=True)
    resp.check(noflags="TC")

consistent_xdp = random.choice([False, True])

for _ in range(0, 5):
    resp = knot.dig(zone_50_50[0].name, "SOA", udp=True, xdp=consistent_xdp)
    resp.check(noflags="TC")

    resp = knot.dig(zone_50_50[0].name, "SOA", udp=True, xdp=consistent_xdp)
    resp.check(flags="TC")

t.end()
