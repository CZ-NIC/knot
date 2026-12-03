#!/usr/bin/env python3

'''Test for automatic ACL'''

from dnstest.utils import *
from dnstest.test import Test
from dnstest.keys import Tsig
from dnstest.random import init_random

random = init_random()

TSIG = Tsig(random_seed=random.generate_seed()) if random.choice([True, False]) else False
if TSIG:
    MASTER_AUTO = True
    SLAVE_AUTO = True
else:
    MASTER_AUTO = random.choice([True, False])
    SLAVE_AUTO = True if not MASTER_AUTO else random.choice([True, False])

t = Test(tsig=(TSIG != False), random_seed=random.generate_seed())

check_log("TSIG %s, master_auto_ACL %s, slave_auto_ACL %s" % \
          (str(TSIG != False), str(MASTER_AUTO), str(SLAVE_AUTO)))

master = t.server("knot", tsig=TSIG)
slave = t.server("knot", tsig=TSIG)
zones = t.zone("example.com.")

t.link(zones, master, slave, ixfr=True)

master.conf_srv().automatic_acl = MASTER_AUTO
slave.conf_srv().automatic_acl = SLAVE_AUTO

t.start()

# Wait for AXFR to slave server.
serials_init = master.zones_wait(zones)
slave.zones_wait(zones)

serials_prev = serials_init
for i in range(2):
    master.update_zonefile(zones[0], random=True)
    master.reload()

    serials = master.zones_wait(zones, serials_prev)
    slave.zones_wait(zones, serials_prev)
    serials_prev = serials

t.end()
