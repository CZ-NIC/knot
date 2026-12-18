#!/usr/bin/env python3

"""
Export of private keys from a SoftHSM keystore to PEM files using the helper
script data/softhsm_extract_pem.py, and keystore switch PKCS#11 -> PEM.

For each supported DNSSEC algorithm one zone is signed by Knot with keys in
SoftHSM. The keys are exported and:
 - the public key derived from each exported private key is compared with
   the public key held by the HSM (obtained independently via p11tool),
 - the keys are placed into a PEM keystore as "<keyid>.pem", all zones are
   switched to it and the HSM token is wiped. Knot must continue signing every
   zone with the very same keys (same DNSKEYs, same key ids, valid signatures).
"""

import pathlib
import os
import shutil
import sys
from subprocess import check_output, run, PIPE, DEVNULL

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

def extract(keystore, outdir, logfile):
    """Export all keys from a SoftHSM keystore with the script under test."""
    with open(logfile, "a") as log:
        run([sys.executable, "-I", SCRIPT, "--pin", PIN,
             "--conf", keystore.config_file(), "-o", outdir, "--pubkeys"],
            stdout=log, stderr=log, check=True)

def pubkey_der(pem_bytes):
    """Normalize a PEM public key to DER using openssl (for comparison)."""
    return run(["openssl", "pkey", "-pubin", "-pubout", "-outform", "DER"],
               input=pem_bytes, stdout=PIPE, stderr=DEVNULL, check=True).stdout

def hsm_pubkey_der(keystore, keyid):
    """Independently export the HSM public key for 'keyid' as DER via p11tool."""
    env = dict(os.environ, **keystore.env())
    urls = check_output(["p11tool", "--list-token-urls"], env=env).decode()
    token_url = ssearch(urls, r'(pkcs11:.*SoftHSM.*)')
    pct = "".join("%" + keyid[i:i+2] for i in range(0, len(keyid), 2))
    url = "%s;id=%s;type=public" % (token_url, pct)
    pem = check_output(["p11tool", "--login", "--set-pin", PIN,
                        "--export-pubkey", url], env=env, stderr=DEVNULL)
    return pubkey_der(pem)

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
zones = t.zone_rnd(len(ALGORITHMS), dnssec=False, records=10)
t.link(zones, knot)

keys1 = KeystoreSoftHSM("keys1")
keys1.link(knot)
keyspem = KeystorePEM("keyspem")

alg_of = {}
for zone, alg in zip(zones, ALGORITHMS):
    alg_of[zone.name] = alg
    knot.dnssec(zone).enable = True
    knot.dnssec(zone).algorithm = alg
    knot.dnssec(zone).keystore = [ keys1 ]

#
# Sign all zones with keys in SoftHSM.
#

# Generate the keys sequentially in advance, so that knotd doesn't generate
# keys for all zones concurrently in one SoftHSM token on startup.
knot.gen_confile()
for zone in zones:
    for role in [ "ksk=true", "ksk=false" ]:
        Keymgr.run_check(knot.confile, zone.name, "generate",
                         "algorithm=" + alg_of[zone.name], role,
                         env=keys1.env())

t.start()
serials = knot.zones_wait(zones)

before = {}
for zone in zones:
    alg = alg_of[zone.name]
    ids = key_ids(knot, zone, env=keys1.env())
    keys = dnskeys(knot, zone)
    compare(len(ids), 2, "%s: key count with PKCS#11 keystore" % alg)
    compare(len(keys), 2, "%s: DNSKEY count with PKCS#11 keystore" % alg)
    before[zone.name] = (ids, keys)

#
# Export the keys and check them against the HSM.
#

outdir = os.path.join(knot.dir, "extracted")
extract(keys1, outdir, os.path.join(knot.dir, "extract.log"))
os.makedirs(keyspem.config(), exist_ok=True)

for zone in zones:
    alg = alg_of[zone.name]
    for kid in before[zone.name][0]:
        pem = os.path.join(outdir, kid + ".pem")
        exists = os.path.isfile(pem)
        isset(exists, "%s: exported %s.pem" % (alg, kid))
        if not exists:
            continue

        # Public key derived from the exported PRIVATE key must match
        # the public key the HSM holds for this key id.
        res = run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"],
                  stdout=PIPE, stderr=DEVNULL)
        if res.returncode != 0:
            set_err("%s: exported %s.pem is not a valid private key" % (alg, kid))
            continue
        compare(res.stdout, hsm_pubkey_der(keys1, kid),
                "%s: exported key %s matches HSM public key" % (alg, kid))

        # Put the key into the PEM keystore under its original key id.
        shutil.copy(pem, os.path.join(keyspem.config(), kid + ".pem"))

#
# Switch all zones to the PEM keystore and wipe the HSM token, so that the
# keys can only come from the exported PEM files.
#

for zone in zones:
    knot.dnssec(zone).keystore = [ keyspem ]
knot.gen_confile()
keys1.clear()
knot.reload()

# Force re-signing; it fails (no new serial) if the private keys are unusable.
for zone in zones:
    knot.ctl("zone-sign %s" % zone.name, wait=True)
knot.zones_wait(zones, serials)

all_ids = []
for zone in zones:
    alg = alg_of[zone.name]
    ids, keys = before[zone.name]
    all_ids += ids
    compare(dnskeys(knot, zone), keys, "%s: DNSKEYs unchanged after keystore switch" % alg)
    compare(key_ids(knot, zone), ids, "%s: key ids preserved after keystore switch" % alg)

compare(sorted(keyspem.keys()), sorted(all_ids), "keys in PEM keystore")

knot.flush(wait=True)
for zone in zones:
    knot.zone_verify(zone)

t.end()
