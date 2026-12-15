#!/usr/bin/env python3

'''Test of blocking ctl across catalog and its members.'''

from dnstest.test import Test
from dnstest.utils import *
import random

CMD = random.choice(["zone-reload", "zone-purge"])

t = Test(tsig=False) # TSIG prevents zone_wait(catz)

master = t.server("knot")

zones = t.zone("catalog.")

t.link(zones, master)
master.cat_interpret(zones[0])

t.start()
detail_log("----------- CMD: %s -------------" % CMD)

t.sleep(3)
resp = master.dig("example.", "SOA")
resp.check(rcode="SERVFAIL") # not REFUSED

zf = master.zones[zones[0].name].zfile
zf.update_soa()
zf.append_rr("added.zones", "PTR", "added.")

try:
    force = "-f " if CMD == "zone-purge" else ""
    master.ctl("-t 10 " + force + CMD + " --", wait=True)
except:
    pass

t.sleep(master.ctl_timeout)
if CMD == "zone-reload":
    resp = master.dig("added.", "SOA")
    resp.check(rcode="SERVFAIL") # not REFUSED
elif CMD == "zone-purge":
    resp = master.dig("example.", "SOA")
    resp.check(rcode="REFUSED")
else:
    set_err("ASSERT")

t.end()
