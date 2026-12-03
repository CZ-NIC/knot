#!/usr/bin/env python3

'''Purge and replan on slave.'''

from dnstest.test import Test
from dnstest.utils import *

t = Test()
random = t.random

#DNSSEC = random.choice([False, True])

master = t.server("knot")
slave = t.server("knot")
zone = t.zone_rnd(1, dnssec=False, records=10)
t.link(zone, master, slave)
ZONE = zone[0].name

t.start()

serial = slave.zones_wait(zone)

slave.ctl("zone-freeze " + ZONE, wait=True)

slave.ctl("-f zone-purge " + ZONE, wait=True)

slave.ctl("zone-reload " + ZONE, wait=True)

slave.ctl("zone-thaw " + ZONE)
slave.zones_wait(zone, serial, equal=True)

t.end()
