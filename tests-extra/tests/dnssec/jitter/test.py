#!/usr/bin/env python3

"""
DNSSEC jitter.
"""

from dnstest.utils import *
from dnstest.test import Test
import time

t = Test()

JITTER = 12

master = t.server("knot")
zones = t.zone_rnd(40, records=1, ttl=8, dnssec=False)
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
master.dnssec(zones).dnssec_jitter = JITTER
master.dnssec(zones).zone_max_ttl = 1
master.dnssec(zones).dnskey_ttl = 1

def has_serial(response, serial):
    return response.soa_serial() == serial

def has_dnskeys(response, dnskeys):
    return response.count("DNSKEY") == dnskeys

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
master.zones_wait(zones)

check_jitter(master, zones, "SOA", has_serial, 3, "RRSIG refresh")
check_jitter(master, zones, "DNSKEY", has_dnskeys, 3, "ZSK lifetime")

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
threshold = len(zones) * 15 / 100
isset(len(warnings) > threshold, "low refresh warnings some")
isset(len(warnings) < len(zones) - threshold, "low refresh warnings not all")

t.end()
