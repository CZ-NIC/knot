#!/usr/bin/env python3

"""
Restoring DNSSEC functionality upon losing private key(s).
"""

from dnstest.keys import Keymgr
from dnstest.test import Test
from dnstest.utils import *

import os
import re
import time
import random

import dns.dnssec

PARENT_DS_KEYTAG="0"

def privkey_dir(server):
    return os.path.join(server.keydir, "keys")

def privkey_del(server, keyid):
    os.remove(os.path.join(privkey_dir(server), "%s.pem" % keyid))

def listline2keytag(line):
    return re.search(r"\btag=(\d+)", line).group(1)

def reconf_manual(server, z, man, unsafe):
    server.dnssec(z).manual = man
    server.dnssec(z).unsafe_operation = ("none" if unsafe is None else unsafe)
    server.gen_confile()
    server.reload()

def wait_for(server, name, rrt, count, deadline):
    for i in range(deadline):
        resp = server.dig(name, rrt)
        if len(resp.resp.answer[0].to_rdataset()) == count:
            return
        time.sleep(1)

def check_dnssec(server, z):
    server.ctl("zone-flush " + z.name, wait=True)
    server.zone_verify(z)

    resp = server.dig(z.name, "DNSKEY", dnssec=True)
    dnskeys = resp.resp.answer[0].to_rdataset()
    rrsigs = resp.resp.answer[1].to_rdataset()
    d_have_keytag = False
    r_have_keytag = False

    for d in dnskeys:
        if dns.dnssec.key_id(d) == int(PARENT_DS_KEYTAG):
            d_have_keytag = True
    for r in rrsigs:
        rsplit = str(r).split()
        if rsplit[0] == "DNSKEY" and int(rsplit[6]) == int(PARENT_DS_KEYTAG):
            r_have_keytag = True
    isset(d_have_keytag, "DNSKEY corresponds DS %s" % PARENT_DS_KEYTAG)
    isset(r_have_keytag, "RRSIG corresponds DS %s" % PARENT_DS_KEYTAG)

t = Test()

master = t.server("knot")
zones = t.zone("example.com.")
zone = zones[0]
t.link(zones, master)

master.dnssec(zones).enable = True
master.dnssec(zones).propagation_delay = 3
master.dnssec(zones).dnskey_ttl = 2
master.dnssec(zones).zone_max_ttl = 4
master.conf_ss("submission", zones).timeout = 5

t.start()
serial = master.zone_wait(zone)

_, keys, _ = Keymgr.run_check(master.confile, zone.name, "list")
keys = keys.splitlines()
compare(len(keys), 2, "Init: two keys")

# TEST CASE 1: LOST PRIVATE ZSK

for k in keys:
    if "zsk=yes" in k:
        zsk = k.split()[0]
    elif "ksk=yes" in k:
        ksk = k.split()[0]
        PARENT_DS_KEYTAG = listline2keytag(k)

privkey_del(master, zsk)

up = master.update(zone)
up.add("fail", 0, "TXT", "no private ZSK")
up.send("SERVFAIL")

Keymgr.run_check(master.confile, zone.name, "set", ksk, "zsk=true")
Keymgr.run_check(master.confile, zone.name, "set", zsk, "pub-only=true")
master.ctl("zone-sign " + zone.name)
master.zone_wait(zone, serial)

check_dnssec(master, zone)

_, keys, _ = Keymgr.run_check(master.confile, zone.name, "list")
for k in keys.splitlines():
    if "ksk=yes" in k and not "zsk=yes" in k:
        ksk = k.split()[0]
        PARENT_DS_KEYTAG = listline2keytag(k)

Keymgr.run_check(master.confile, zone.name, "delete", zsk)
wait_for(master, zone.name, "DNSKEY", 2, 20)
check_dnssec(master, zone)

# TEST CASE 2: LOST PRIVATE KSK

privkey_del(master, ksk)
serial = master.zone_wait(zone)

up = master.update(zone)
up.add("fail", 0, "TXT", "no private KSK")
up.send("SERVFAIL")

Keymgr.run_check(master.confile, zone.name, "set", ksk, "retire=+5s", "remove=+5s")
_, newksk, _ = Keymgr.run_check(master.confile, zone.name, "generate", "ksk=true", "zsk=false", "publish=+5s", "active=+5s")
newksk = newksk.split()[0]
reconf_manual(master, zone, True, "privkey-missing")

up = master.update(zone)
up.add("pass1", 0, "TXT", "zone update working unsafe without operable KSK")
up.send("NOERROR")
serial = master.zone_wait(zone, serial)
resp = master.dig("pass1." + zone.name, "TXT")
resp.check(rcode="NOERROR")
master.kdig("pass1." + zone.name, "TXT", validate=True)
master.kdig("pass1." + zone.name, "AAAA", validate=True)
master.kdig("pass1nonex." + zone.name, "TXT", validate=True)
master.kdig(zone.name, "DNSKEY", validate=True)

_, keys, _ = Keymgr.run_check(master.confile, zone.name, "list")
for k in keys.splitlines():
    if k.split()[0] == newksk:
        PARENT_DS_KEYTAG = listline2keytag(k)
    elif "zsk=yes" in k:
        zsk = k.split()[0]

master.zone_wait(zone, serial)
check_dnssec(master, zone)

reconf_manual(master, zone, False, None)
wait_for(master, zone.name, "DNSKEY", 2, 20)
check_dnssec(master, zone)
ksk = newksk

# TEST CASE 3: LOST BOTH KSK+ZSK

privkey_del(master, ksk)
privkey_del(master, zsk)
serial = master.zone_wait(zone)

up = master.update(zone)
up.add("fail", 0, "TXT", "no private KSK and ZSK")
up.send("SERVFAIL")

master.ctl("zone-freeze " + zone.name)
Keymgr.run_check(master.confile, zone.name, "set", ksk, "pub-only=true")
Keymgr.run_check(master.confile, zone.name, "set", zsk, "pub-only=true")
_, newksk, _ = Keymgr.run_check(master.confile, zone.name, "generate", "ksk=true", "zsk=false", "publish=+5s", "active=+5s")
newksk = newksk.split()[0]

_, keys, _ = Keymgr.run_check(master.confile, zone.name, "list")
for k in keys.splitlines():
    if k.split()[0] == newksk:
        PARENT_DS_KEYTAG = listline2keytag(k)

t.sleep(5)
master.ctl("zone-keys-load +keepsoa " + zone.name, wait=True)
master.zone_wait(zone, serial, equal=True, greater=False)
check_dnssec(master, zone)
resp = master.dig(zone.name, "DNSKEY", dnssec=True)
resp.check_count(3, "DNSKEY")

Keymgr.run_check(master.confile, zone.name, "set", newksk, "zsk=true")
Keymgr.run_check(master.confile, zone.name, "delete", ksk)
Keymgr.run_check(master.confile, zone.name, "delete", zsk)
master.ctl("zone-sign " + zone.name)
master.zone_wait(zone, serial)
check_dnssec(master, zone)

master.ctl("zone-thaw " + zone.name)
wait_for(master, zone.name, "DNSKEY", 2, 20)
master.ctl("zone-flush " + zone.name, wait=True)
master.zone_verify(zone)

# TEST CASE 4: LOST KSK DURING KSK ROLL-OVER

DELETE_NEW = random.choice([False, True])
SUBMIT_FIRST = random.choice([False, True])
detail_log("-----------\nKSK roll-over KSK loss, DELETE_NEW: %s, SUBMIT_FIRST: %s\n-----------" % (DELETE_NEW, SUBMIT_FIRST))
master.conf_ss("submission", zones).timeout = 500

_, keys, _ = Keymgr.run_check(master.confile, zone.name, "list")
for k in keys.splitlines():
    if "ksk=yes" in k:
        ksk = k.split()[0] # not equal to newksk as that one promoted to CSK and rolled-over scheme to new KSK+ZSK pair
        PARENT_DS_KEYTAG = listline2keytag(k)

master.ctl("zone-key-rollover %s ksk" % zone.name)
wait_for(master, zone.name, "DNSKEY", 3, 20)

_, keys, _ = Keymgr.run_check(master.confile, zone.name, "list")
for k in keys.splitlines():
    if "ksk=yes" in k and k.split()[0] != ksk:
        newksk = k.split()[0]
        KEYTAG_NEW = listline2keytag(k)

t.sleep(6)

if SUBMIT_FIRST:
    master.ctl("zone-ksk-submitted %s +ttl 5" % zone.name)

privkey_del(master, newksk if DELETE_NEW else ksk)
serial = master.zone_wait(zone)

up = master.update(zone)
up.add("fail", 0, "TXT", "no private KSK roll-over")
up.send("SERVFAIL")

reconf_manual(master, zone, False, "privkey-missing")
up = master.update(zone)
up.add("pass2", 0, "TXT", "zone update working unsafe without operable KSK during roll")
up.send("NOERROR")
serial = master.zone_wait(zone, serial)
check_dnssec(master, zone)

if SUBMIT_FIRST and DELETE_NEW:
    # revert the roll-over and set PARENT_DS_KEYTAG to oldKSK
    Keymgr.run_check(master.confile, zone.name, "set", ksk, "retire_active=0", "retire=0", "remove=0")
    Keymgr.run_check(master.confile, zone.name, "set", newksk, "retire=+5", "remove=+5")
elif SUBMIT_FIRST and not DELETE_NEW:
    # just wait for the roll-over to complete
    PARENT_DS_KEYTAG = KEYTAG_NEW
elif not SUBMIT_FIRST and DELETE_NEW:
    # revert the started but not-far-gone roll-over
    Keymgr.run_check(master.confile, zone.name, "delete", newksk)
elif not SUBMIT_FIRST and not DELETE_NEW:
    master.ctl("zone-ksk-submitted %s +ttl 5" % zone.name)
    PARENT_DS_KEYTAG = KEYTAG_NEW

reconf_manual(master, zone, False, None)
wait_for(master, zone.name, "DNSKEY", 2, 20)
master.zone_verify(zone)
check_dnssec(master, zone)

t.end()
