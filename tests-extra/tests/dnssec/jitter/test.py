#!/usr/bin/env python3

"""
DNSSEC jitter.
"""

from dnstest.utils import *
from dnstest.test import Test
from collections import Counter

t = Test()

master = t.server("knot")
zones = t.zone_rnd(20, records=1, ttl=8, dnssec=False)
for z in zones:
    z.update_soa(serial=1, refresh=600, retry=100, expire=3600)
t.link(zones, master)

master.conf_srv().background_workers = 8
master.dnssec(zones).enable = True
master.dnssec(zones).zsk_lifetime = 40
master.dnssec(zones).propagation_delay = 3
master.dnssec(zones).rrsig_lifetime = 30
master.dnssec(zones).rrsig_refresh = 5
master.dnssec(zones).rrsig_pre_refresh = 1
master.dnssec(zones).dnssec_jitter = 12
master.dnssec(zones).zone_max_ttl = 1
master.dnssec(zones).dnskey_ttl = 1

# The jitter is derived from the (random) zone name, so the distribution of the
# events within the jitter interval varies. Don't rely on exact timing.
THRESHOLD = len(zones) * 10 / 100

def get_serials(server, zns):
    return {z.name: server.dig(z.name, "SOA").soa_serial() for z in zns}

def get_dnskeys(server, zns):
    return {z.name: server.dig(z.name, "DNSKEY").count("DNSKEY") for z in zns}

def wait_for_some(server, zns, get_values, new_val):
    for i in range(100):
        t.sleep(0.3)
        values = get_values(server, zns)
        if list(values.values()).count(new_val) > THRESHOLD:
            return

def check_jitter(server, zns, get_values, old_val, new_val, msg):
    wait_for_some(server, zns, get_values, new_val)
    t.sleep(1) # Without jitter, all the zones would be updated by now.
    counts = Counter(get_values(server, zns).values())
    detail_log(str(dict(counts)))
    isset(counts[old_val] > THRESHOLD, "%s: some old" % msg)
    isset(counts[new_val] > THRESHOLD, "%s: some new" % msg)
    compare(counts[old_val] + counts[new_val], len(zns), "%s: no other values" % msg)

t.start()
master.zones_wait(zones)

check_jitter(master, zones, get_serials, 2, 3, "RRSIG refresh")
check_jitter(master, zones, get_dnskeys, 2, 3, "ZSK lifetime")

master.dnssec(zones).rrsig_pre_refresh = 13
master.gen_confile()
try:
   master.reload()
   set_err("conf accepts refresh+prerefresh+jitter>=lifetime")
except:
    pass

t.sleep(1)
master.dnssec(zones).rrsig_pre_refresh = 12
master.dnssec(zones).zone_max_ttl = None # effectively computes the maximum TTL from zonefile, which is 8
master.gen_confile()
master.reload()
t.sleep(1)
warnings = set()
with open(master.fout, "r") as f:
    for line in f:
        if "RRSIG refresh lower" in line:
            warnings.add(line.split("[")[1].split("]")[0])
detail_log(str(len(warnings)))
isset(len(warnings) > 0, "low refresh warnings some")
isset(len(warnings) < len(zones), "low refresh warnings not all")

t.end()
