#!/usr/bin/env python3

'''Check online DNSSEC signing module (just basic checks).'''

import dns.rdatatype
from dnstest.test import Test
from dnstest.utils import *
from dnstest.module import ModOnlineSign

t = Test(stress=False)
random = t.random

ModOnlineSign.check()

knot = t.server("knot")
zones = t.zone_rnd(1, dnssec=False, records=5, names=["fixed"]) + \
        t.zone_rnd(3, dnssec=False, records=5) + t.zone("soa-ttl", storage=".")
t.link(zones, knot)

knot.conf_zone(zones).journal_content = "none"
knot.add_module(zones[0], ModOnlineSign())
knot.add_module(zones[1], ModOnlineSign("ECDSAP384SHA384", key_size="384"))
knot.dnssec(zones[2]).enable = True
knot.dnssec(zones[3]).enable = True
knot.dnssec(zones[3]).nsec3 = True
knot.add_module(zones[4], ModOnlineSign())

knot.zones[zones[0].name].zfile.append_rndTXT("tc", rdlen=255)
knot.zones[zones[0].name].zfile.append_rndTXT("tc", rdlen=255)
knot.zones[zones[0].name].zfile.append_rndTXT("tc", rdlen=255)
knot.zones[zones[0].name].zfile.append_rndTXT("tc", rdlen=255)
knot.zones[zones[0].name].zfile.append_rndTXT("tc", rdlen=80)

def check_zone(zone, dnskey_rdata_start):
    # Check SOA record.
    soa1 = knot.dig(zone.name, "SOA", dnssec=True)
    soa1.check(rcode="NOERROR", flags="QR AA")
    soa1.check_count(1, "RRSIG")
    knot.kdig(zone.name, "SOA", validate=True)

    t.sleep(1) # Ensure different RRSIGs.

    soa2 = knot.dig(zone.name, "SOA", dnssec=True)
    soa2.check(rcode="NOERROR", flags="QR AA")
    soa2.check_count(1, "RRSIG")

    for rrset in soa1.resp.answer:
        if rrset.rdtype == dns.rdatatype.SOA:
            if rrset not in soa2.resp.answer:
                set_err("DIFFERENT SOA")
                check_log("ERROR: DIFFERENT SOA")
        elif rrset.rdtype == dns.rdatatype.RRSIG:
            if rrset in soa2.resp.answer:
                set_err("UNCHANGED RRSIG")
                check_log("ERROR: UNCHANGED RRSIG")
        else:
            set_err("UNEXPECTED RRSET")
            check_log("ERROR: UNEXPECTED RRSET")
            detail_log("%s" % rrset)

    # Check DNSKEY record.
    resp = knot.dig(zone.name, "DNSKEY", dnssec=True)
    resp.check(rcode="NOERROR", flags="QR AA")
    resp.check_count(1, "DNSKEY")
    resp.check_count(1, "RRSIG")
    knot.kdig(zone.name, "DNSKEY", validate=True)

    for rrset in resp.resp.answer:
        if rrset.rdtype != dns.rdatatype.DNSKEY:
            continue
        else:
            isset(dnskey_rdata_start in rrset.to_text(), "DNSKEY ALGORITHM")

    # Check NSEC record.
    resp = knot.dig("nx." + zone.name, "A", dnssec=True)
    resp.check(rcode="NOERROR", flags="QR AA")
    resp.check_count(0, section="answer")
    resp.check_count(1, "SOA", section="authority")
    resp.check_count(1, "NSEC", section="authority")
    resp.check_count(2, "RRSIG", section="authority")
    knot.kdig("nx." + zone.name, "A", validate=True)

t.start()
serial = knot.zones_wait(zones)

check_zone(zones[0], "257 3 13")
check_zone(zones[1], "257 3 14")

# Check only TC when adding an RRSIG; other cases are difficult to trigger even with minimum packet size of 512 bytes.
resp = knot.dig("tc." + zones[0].name, "TXT", udp=True, bufsize=1232, tsig=False, dnssec=False)
resp.check(rcode="NOERROR", flags="QR AA", noflags="TC")
resp = knot.dig("tc." + zones[0].name, "TXT", udp=True, bufsize=1232, tsig=False, dnssec=True)
resp.check(rcode="NOERROR", flags="QR AA TC")

# Check that each record in the negative response has TTL=min(SOA_TTL, SOA_min)
prefix = random.choice(["", "nxdomain."])
resp = knot.dig(prefix + "soa-ttl", "A", dnssec=True)
resp.check(rcode="NOERROR", flags="QR AA")
resp.check_count(2, "RRSIG", "authority")
for r in resp.resp.authority:
    compare(r.ttl, 100, "TTL value")
knot.kdig(prefix + "soa-ttl", "A", validate=True)

for z in zones:
    knot.update_zonefile(z, random=True)

knot.reload()
knot.zones_wait(zones, serial)

t.end()

