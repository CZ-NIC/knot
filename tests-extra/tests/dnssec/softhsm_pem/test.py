#!/usr/bin/env python3

"""
Export of private keys from a SoftHSM keystore to PEM files using the helper
script data/softhsm_extract_pem.py, and keystore switch PKCS#11 -> PEM.

A zone with a randomly chosen DNSSEC algorithm is signed by Knot with keys in
SoftHSM. The keys are exported, placed into a PEM keystore as "<keyid>.pem",
the zone is switched to it and the HSM token is wiped. Knot must continue
signing the zone with the very same keys (same DNSKEYs, same key ids, valid
signatures).
"""

import pathlib
import os
import random
import shutil
import sys
from subprocess import run

from dnstest.utils import *
from dnstest.keys import Keymgr
from dnstest.keystore import KeystorePEM, KeystoreSoftHSM
from dnstest.test import Test

SCRIPT = pathlib.Path(__file__).parent / "data" / "softhsm_extract_pem.py"
PIN = "1234"

ALGORITHMS = [
    "RSASHA256",
    "RSASHA512",
    "ECDSAP256SHA256",
    "ECDSAP384SHA384",
    "ED25519",
    "ED448",
]

def key_ids(server, zone, env=None):
    _, out, _ = Keymgr.run_check(server.confile, zone.name, "list", env=env)
    return sorted(line.split()[0] for line in out.strip().splitlines())

def dnskeys(server, zone):
    # TCP: RSA DNSKEY RRsets don't fit into a plain 512-byte UDP response.
    resp = server.dig(zone.name, "DNSKEY", udp=False)
    return sorted(rr.to_text() for rrset in resp.resp.answer for rr in rrset)

t = Test()

# Suppress a known SoftHSM leak in EdDSA signing for sanitizer builds of knotd.
lsan_supp = "suppressions=" + os.path.join(t.data_dir, "lsan.supp")
os.environ["LSAN_OPTIONS"] = ":".join(filter(None, [os.environ.get("LSAN_OPTIONS"), lsan_supp]))

knot = t.server("knot")
zone = t.zone_rnd(1, dnssec=False, records=10)
t.link(zone, knot)

keys1 = KeystoreSoftHSM("keys1")
keys1.link(knot)
keyspem = KeystorePEM("keyspem")

alg = random.choice(ALGORITHMS)
detail_log("Algorithm: %s" % alg)

knot.dnssec(zone).enable = True
knot.dnssec(zone).algorithm = alg
knot.dnssec(zone).keystore = [ keys1 ]

#
# Sign the zone with keys in SoftHSM.
#

t.start()
serial = knot.zone_wait(zone)

ids = key_ids(knot, zone[0], env=keys1.env())
keys = dnskeys(knot, zone[0])
compare(len(ids), 2, "key count with PKCS#11 keystore")
compare(len(keys), 2, "DNSKEY count with PKCS#11 keystore")

#
# Export the keys into the PEM keystore.
#

os.makedirs(keyspem.config(), exist_ok=True)
with open(os.path.join(knot.dir, "extract.log"), "a") as log:
    run([sys.executable, "-I", SCRIPT, "--pin", PIN,
         "--token-dir", os.path.join(keys1.dir, "tokens"),
         "-o", keyspem.config()],
        stdout=log, stderr=log, check=True)

compare(sorted(keyspem.keys()), ids, "keys in PEM keystore")

#
# Switch the zone to the PEM keystore and wipe the HSM token, so that the
# keys can only come from the exported PEM files.
#

knot.dnssec(zone).keystore = [ keyspem ]
knot.gen_confile()
keys1.clear()
knot.reload()

# Force re-signing; it fails (no new serial) if the private keys are unusable.
knot.ctl("zone-sign %s" % zone[0].name, wait=True)
knot.zone_wait(zone, serial)

compare(dnskeys(knot, zone[0]), keys, "DNSKEYs unchanged after keystore switch")
compare(key_ids(knot, zone[0]), ids, "key ids preserved after keystore switch")

knot.flush(wait=True)
knot.zone_verify(zone)

t.end()
