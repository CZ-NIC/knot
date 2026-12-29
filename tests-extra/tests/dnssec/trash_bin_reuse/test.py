#!/usr/bin/env python3

"""
Test of automatic reuse of trashed DNSSEC keys ('policy.reuse-trash-keys').
"""

from dnstest.keys import Keymgr
from dnstest.test import Test
from dnstest.utils import *

def zone_ksks_zsks(server, zone, trash=False):
    command = "list" if not trash else "trash-list"
    _, keys, _ = Keymgr.run_check(server.confile, zone.name, command)

    ksks, zsks = [], []
    for key in keys.strip().splitlines():
        cols = key.split()
        if cols[1] == "ksk=yes":
            ksks.append(cols[0])
        if cols[2] == "zsk=yes":
            zsks.append(cols[0])

    return ksks, zsks

def zone_keys(server, zone, trash=False):
    ksks, zsks = zone_ksks_zsks(server, zone, trash=trash)
    return ksks + zsks

def zone_trash_keys(server, zone):
    return zone_keys(server, zone, trash=True)

def zone_ds(server, zone):
    _, ds, _ = Keymgr.run_check(server.confile, zone.name, "ds")
    return ds

def delete_all_keys(server, zone):
    for key_id in set(zone_keys(server, zone)): # CSK is listed twice.
        Keymgr.run_check(server.confile, zone.name, "delete", key_id)

# Immediate test break is needed for debugging.
def issetbr(value, name):
    isset(value, name, fatal=True)

def comparebr(value, expected, name):
    compare(value, expected, name, fatal=True)

t = Test()

master = t.server("knot")
zones = t.zone_rnd(3, records=5)
t.link(zones, master)
zone_reuse, zone_off, zone_csk = zones

# Generous trash-delay -- this test never waits for the trash bin to expire,
# it only exercises the *automatic* reuse-on-recreate path.
master.dnssec(zones).enable = True
master.dnssec(zones).manual = False
master.dnssec(zones).trash_delay = 3600

master.dnssec([zone_reuse]).reuse_trash_keys = True
master.dnssec([zone_csk]).reuse_trash_keys = True
master.dnssec([zone_csk]).single_type_signing = True
# zone_off is left with reuse-trash-keys at its default (off).

t.start()
for zone in zones:
    master.zone_wait(zone)

# --- Positive: KSK+ZSK reuse ---------------------------------------------

orig_ksks, orig_zsks = zone_ksks_zsks(master, zone_reuse)
comparebr(len(orig_ksks), 1, "zone_reuse starts with one KSK")
comparebr(len(orig_zsks), 1, "zone_reuse starts with one ZSK")

delete_all_keys(master, zone_reuse)
comparebr(zone_keys(master, zone_reuse), [], "zone_reuse has no active keys after delete")
comparebr(set(zone_trash_keys(master, zone_reuse)), set(orig_ksks + orig_zsks),
          "deleted keys moved to the trash bin")

# This re-triggers the "zone has no active keys" path in the automatic key
# manager, exactly like a zone reappearing with the same name after deletion.
master.ctl("zone-sign %s" % zone_reuse.name, wait=True)

new_ksks, new_zsks = zone_ksks_zsks(master, zone_reuse)
comparebr(set(new_ksks), set(orig_ksks), "KSK automatically reused from trash bin (same keytag)")
comparebr(set(new_zsks), set(orig_zsks), "ZSK automatically reused from trash bin (same keytag)")
comparebr(zone_trash_keys(master, zone_reuse), [], "trash bin emptied after automatic reuse")

# --- Positive: reuse with the original flags despite changed deleg-adt ----

orig_ds = zone_ds(master, zone_reuse)

delete_all_keys(master, zone_reuse)
master.dnssec([zone_reuse]).deleg_adt = True
master.gen_confile()
master.reload()
master.ctl("zone-sign %s" % zone_reuse.name, wait=True)

new_ksks, new_zsks = zone_ksks_zsks(master, zone_reuse)
comparebr(set(new_ksks), set(orig_ksks), "KSK reused after deleg-adt change")
comparebr(set(new_zsks), set(orig_zsks), "ZSK reused after deleg-adt change")
comparebr(zone_ds(master, zone_reuse), orig_ds, "DS not changed after deleg-adt change")

# --- Negative: revoked KSK not reused even if it was deleted last ---------

revoked_ksk = master.key_gen(zone_reuse.name, ksk="yes", publish="+0", ready="+0", active="+0",
                             retire="+0", revoke="+0", remove="+1d")
for key_id in orig_ksks + orig_zsks:
    Keymgr.run_check(master.confile, zone_reuse.name, "delete", key_id)
t.sleep(1.1) # Deletion times are in seconds.
Keymgr.run_check(master.confile, zone_reuse.name, "delete", revoked_ksk)
master.ctl("zone-sign %s" % zone_reuse.name, wait=True)

new_ksks, new_zsks = zone_ksks_zsks(master, zone_reuse)
comparebr(set(new_ksks), set(orig_ksks), "KSK reused instead of the revoked one")
comparebr(set(new_zsks), set(orig_zsks), "ZSK reused despite the revoked KSK")
comparebr(zone_trash_keys(master, zone_reuse), [revoked_ksk], "revoked KSK left in the trash bin")

# --- Positive: active KSK preferred if all keys were deleted at once ------

# Two KSKs as during a KSK rollover. The inactive one gets the lower key ID,
# so that it precedes the active one in the KASP DB.
new_ksk = master.key_gen(zone_reuse.name, ksk="yes")
inactive_ksk, active_ksk = sorted(orig_ksks + [new_ksk])
master.key_set(zone_reuse.name, inactive_ksk, publish="+0", ready="+1h", active="+1h")
master.key_set(zone_reuse.name, active_ksk, publish="+0", ready="+0", active="+0")

master.ctl("zone-purge -f +keys %s" % zone_reuse.name, wait=True)
comparebr(zone_keys(master, zone_reuse), [], "zone_reuse has no active keys after purge")
master.ctl("zone-sign %s" % zone_reuse.name, wait=True)

new_ksks, new_zsks = zone_ksks_zsks(master, zone_reuse)
comparebr(new_ksks, [active_ksk], "active KSK reused after purge")
comparebr(set(new_zsks), set(orig_zsks), "ZSK reused after purge")

# --- Positive: CSK reuse (single-type-signing) ---------------------------

orig_csk_ksks, orig_csk_zsks = zone_ksks_zsks(master, zone_csk)
comparebr(orig_csk_ksks, orig_csk_zsks, "single CSK acts as both KSK and ZSK")
comparebr(len(orig_csk_ksks), 1, "zone_csk starts with one CSK")

delete_all_keys(master, zone_csk)
master.ctl("zone-sign %s" % zone_csk.name, wait=True)

new_csk_ksks, new_csk_zsks = zone_ksks_zsks(master, zone_csk)
comparebr(new_csk_ksks, orig_csk_ksks, "CSK automatically reused from trash bin (same keytag)")
comparebr(new_csk_zsks, orig_csk_zsks, "reused key still acts as both KSK and ZSK")
comparebr(zone_trash_keys(master, zone_csk), [], "trash bin emptied after automatic CSK reuse")

# --- Negative/fallback: reuse-trash-keys disabled (default) --------------

orig_off_ksks, orig_off_zsks = zone_ksks_zsks(master, zone_off)

delete_all_keys(master, zone_off)
master.ctl("zone-sign %s" % zone_off.name, wait=True)

new_off_ksks, new_off_zsks = zone_ksks_zsks(master, zone_off)
issetbr(set(new_off_ksks).isdisjoint(orig_off_ksks),
        "KSK freshly generated (not reused) when reuse-trash-keys is disabled")
issetbr(set(new_off_zsks).isdisjoint(orig_off_zsks),
        "ZSK freshly generated (not reused) when reuse-trash-keys is disabled")

t.end()
