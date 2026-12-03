#!/usr/bin/env python3

"""
Backup and restore of SoftHSM keystores.
"""

from dnstest.utils import *
from dnstest.keys import Keymgr
from dnstest.keystore import KeystoreSoftHSM
from dnstest.test import Test

t = Test()
random = t.random

knot1 = t.server("knot")
knot2 = t.server("knot")
zone = t.zone("example.com")
t.link(zone, knot1)
t.link(zone, knot2)

keys1 = KeystoreSoftHSM("keys1", random_seed=random.generate_seed())
keys1.link(knot1)
keys2 = KeystoreSoftHSM("keys2", random_seed=random.generate_seed())
keys2.link(knot2)

knot1.dnssec(zone).enable = True
knot1.dnssec(zone).keystore = [ keys1 ]

t.start()

# Wait for signed zone
knot1.zone_wait(zone)
resp = knot1.dig(zone[0].name, "DNSKEY")
resp.check_count(2, "DNSKEY")

# Wait for unsigned zone
serial = knot2.zone_wait(zone)
resp = knot2.dig(zone[0].name, "DNSKEY")
resp.check_count(0, "DNSKEY")

backup_dir = os.path.join(knot1.dir, "backup")
knot1.ctl("zone-backup +keysonly +backupdir %s %s" % (backup_dir, zone[0].name), wait=True)

keys2.init(keys1) # Synchronize tokens directory between SoftHSMs
knot2.ctl("zone-restore +keysonly +backupdir %s %s" % (backup_dir, zone[0].name), wait=True)

# Enable signing with initial keys from the backup
knot2.dnssec(zone).enable = True
knot2.dnssec(zone).keystore = [ keys2 ]
knot2.gen_confile()
knot2.reload()

# Check the keysets match
knot2.zone_wait(zone, serial)
resp = knot2.dig(zone[0].name, "DNSKEY")
resp.cmp(knot1)

_, keys, _ = Keymgr.run_check(knot1.confile, zone[0].name, "list", env=keys1.env())
key_ids = [key.split()[0] for key in keys.strip().splitlines()]
for key_id in key_ids:
    isset(keys2.has_key(key_id), f"key {key_id} in keys2")

# Run keystore test (only with Valgrind due to leaks in Ed25518 Ed448)
if knot1.valgrind:
    _, out, _ = Keymgr.run_check(knot1.confile, "keys1", "keystore-test", env=keys1.env())
    isset("PKCS11" in out, "keystore-test")

# Run keystore benchmark
_, out, _ = Keymgr.run_check(knot1.confile, "keys1", "keystore-bench", "1", "ECDSAP256SHA256", env=keys1.env())
isset("ECDSAP256SHA256" in out, "keystore-bench")

t.end()
