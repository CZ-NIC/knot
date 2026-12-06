#!/usr/bin/env python3

'''Test for NOTIFY retry selectively for failed servers'''

from pathlib import Path

from dnstest.test import Test
from dnstest.utils import compare, wait_for

t = Test(tsig=True)

master = t.server("knot")
slave1 = t.server("knot")
slave2 = t.server("knot")
slave3 = t.server("knot")
slave4 = t.server("knot")
master.remotes.add(slave4)

zone = t.zone_rnd(1, records=300)

t.link(zone, master, slave1)
t.link(zone, master, slave2)
t.link(zone, master, slave3)

master.conf_zone(zone).retry_max_interval = 10

t.start()

serial = master.zone_wait(zone)
slave1.zone_wait(zone)
slave2.zone_wait(zone)
slave3.zone_wait(zone)

# disable notify to slave1 and slave2

master.disable_notify = True
slave1.gen_confile()
slave3.gen_confile()
slave1.reload()
slave3.reload()
t.sleep(3)

master.random_ddns(zone)
master.zone_wait(zone, serial)
slave2.zone_wait(zone, serial)

t.sleep(1)

# check that slave1 and slave2 haven't been notified

slave1.zone_wait(zone, serial, equal=True, greater=False)
slave3.zone_wait(zone, serial, equal=True, greater=False)

# Reloading the same SOA must preserve the selective retry.
received = slave2.log_search_count("notify, incoming")
zonefile = Path(master.zones[zone[0].name].zfile.path)
master.flush(wait=True)
master.ctl("zone-reload", wait=True)
zonefile.touch()
master.reload()
master.ctl("-f zone-reload", wait=True)

# check that slave1 has been re-notified

master.disable_notify = False
slave1.gen_confile()
slave1.reload()

slave1.zone_wait(zone, serial)
compare(slave2.log_search_count("notify, incoming"), received, "NOTIFYs to the up-to-date secondary")

# Change one destination and add another while slave3 still needs a retry.

slave2.stop()

t.link(zone, master, slave4)
slave4.gen_confile()
slave4.reload()
master.ctl_configure("conf-set zone[%s].notify %s" % (zone[0].name, slave4.name))
master.ctl("zone-reload", wait=True)
wait_for(lambda: slave4.log_search("notify, incoming"), "NOTIFY to the secondary added by conf-commit", timeout=15)

slave3.port = slave2.port
master.gen_confile()
zonefile.touch()
master.reload()

t.sleep(5)

slave3.gen_confile()
slave3.stop()
slave3.start()

t.sleep(2)

slave3.zone_wait(zone, serial)

t.end()
