#!/usr/bin/env python3

'''Test of DDNS forwarding over QUIC.'''

import random
from dnstest.test import Test
from dnstest.keys import Tsig
from dnstest.utils import *

t = Test(quic=True, tsig=False)

master = t.server("knot", xdp_enable=False)
slave = t.server("knot", xdp_enable=False)
zones = t.zone_rnd(2)

t.link(zones, master, slave, ddns=True)

t.start()

t.start_tcpdump(master.quic_port, slave.quic_port)

try:
    serials = slave.zones_wait(zones)

    for tries in [1, 2]:
        for z in zones:
            up = slave.update(z)
            up.add("jfdowijfiowjdw%d" % tries, 3600, "TXT", "djpeidjwe")
            up.send()
        serials = slave.zones_wait(zones, serials)

    t.xfr_diff(master, slave, zones)
finally:
    t.stop_tcpdump()

if slave.log_search("QUIC/0-RTT, successfully forwarded"):
    set_err("0-RTT used for DDNS")

t.end()
