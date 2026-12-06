#!/usr/bin/env python3

'''Test for NOTIFY in zone timers'''

from shutil import copyfile

from dnstest.test import Test
from dnstest.utils import compare

t = Test()

master = t.server("knot")
slave = t.server("knot")
downstream = t.server("knot")

zone = t.zone("notify.", storage=".")

t.link(zone, master, slave)
t.link(zone, slave, downstream)

BACKUP_DIR = slave.dir + "/backup"

t.start()

serial = master.zone_wait(zone)
slave.zone_wait(zone)

slave.ctl("zone-backup +backupdir " + BACKUP_DIR, wait=True)

# temporarily disable notify
master.disable_notify = True
master.gen_confile()
master.reload()

master.update_zonefile(zone, version=1)
master.ctl("zone-reload", wait=True)
master.stop()

resp = slave.dig("notify.", "SOA")
resp.check_soa_serial(serial)

# enable notify again
master.disable_notify = False
master.gen_confile()
master.start()

slave.zone_wait(zone, serial) # started master notifies slave with new serial

slave.ctl("zone-restore +backupdir " + BACKUP_DIR, wait=True)
t.sleep(2)
resp = slave.dig("notify.", "SOA")
resp.check_soa_serial(serial)

master.stop()
master.start() # master remembers that it have sent notify and doesn't re-send
new_serial = master.zone_wait(zone, serial)
t.sleep(4)

resp = slave.dig("notify.", "SOA")
resp.check_soa_serial(serial) # slave keeps older SOA

# The downstream acknowledges the relay's serial before a suppressed transfer.
# Reloading that serial from disk while idle should preserve the acknowledgement.
slave.ctl_configure("conf-set remote[%s].block-notify-after-transfer on" % master.name,
                    "conf-set zone[notify.].zonefile-load whole", "conf-set zone[notify.].journal-content none",
                    "conf-set zone[notify.].zonefile-sync -1")
slave.ctl("zone-notify notify.", wait=True)
notification = "notify, incoming,.*serial %d$" % serial
received = downstream.log_search_count(notification)
slave.ctl("zone-refresh notify.", wait=True)
slave.dig("notify.", "SOA").check_soa_serial(new_serial)
copyfile(zone[0].path, slave.zones["notify."].zfile.path)
slave.ctl("zone-reload notify.", wait=True)
slave.dig("notify.", "SOA").check_soa_serial(serial)
events = slave.ctl("zone-status notify. +events", read_result=True)
compare("notify:" in events, False, "no NOTIFY pending for the acknowledged serial")
compare(downstream.log_search_count(notification), received, "no duplicate NOTIFY on rollback")

t.end()
