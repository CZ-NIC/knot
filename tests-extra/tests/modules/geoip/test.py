#!/usr/bin/env python3

'''geoip module functionality test'''

from dnstest.test import Test
from dnstest.module import ModGeoip
from dnstest.utils import *
import random
import os
import shutil

iso_codes = ['AD', 'AE', 'AF', 'AG', 'AI', 'AL', 'AM', 'AO', 'AQ', 'AR', 'AS', 'AT',
             'AU', 'AW', 'AX', 'AZ', 'BA', 'BB', 'BD', 'BE', 'BF', 'BG', 'BH', 'BI',
             'BJ', 'BL', 'BM', 'BN', 'BO', 'BQ', 'BQ', 'BR', 'BS', 'BT', 'BV', 'BW',
             'BY', 'BZ', 'CA', 'CC', 'CD', 'CF', 'CG', 'CH', 'CI', 'CK', 'CL', 'CM',
             'CN', 'CO', 'CR', 'CU', 'CV', 'CW', 'CX', 'CY', 'CZ', 'DE', 'DJ', 'DK',
             'DM', 'DO', 'DZ', 'EC', 'EE', 'EG', 'EH', 'ER', 'ES', 'ET', 'FI', 'FJ',
             'FK', 'FM', 'FO', 'FR', 'GA', 'GB', 'GD', 'GE', 'GF', 'GG', 'GH', 'GI',
             'GL', 'GM', 'GN', 'GP', 'GQ', 'GR', 'GS', 'GT', 'GU', 'GW', 'GY', 'HK',
             'HM', 'HN', 'HR', 'HT', 'HU', 'ID', 'IE', 'IL', 'IM', 'IN', 'IO', 'IQ',
             'IR', 'IS', 'IT', 'JE', 'JM', 'JO', 'JP', 'KE', 'KG', 'KH', 'KI', 'KM',
             'KN', 'KP', 'KR', 'KW', 'KY', 'KZ', 'LA', 'LB', 'LC', 'LI', 'LK', 'LR',
             'LS', 'LT', 'LU', 'LV', 'LY', 'MA', 'MC', 'MD', 'ME', 'MF', 'MG', 'MH',
             'MK', 'ML', 'MM', 'MN', 'MO', 'MP', 'MQ', 'MR', 'MS', 'MT', 'MU', 'MV',
             'MW', 'MX', 'MY', 'MZ', 'NA', 'NC', 'NE', 'NF', 'NG', 'NI', 'NL', 'NO',
             'NP', 'NR', 'NU', 'NZ', 'OM', 'PA', 'PE', 'PF', 'PG', 'PH', 'PK', 'PL',
             'PM', 'PN', 'PR', 'PS', 'PT', 'PW', 'PY', 'QA', 'RE', 'RO', 'RS', 'RU',
             'RW', 'SA', 'SB', 'SC', 'SD', 'SE', 'SG', 'SH', 'SI', 'SJ', 'SK', 'SL',
             'SM', 'SN', 'SO', 'SR', 'SS', 'ST', 'SV', 'SX', 'SY', 'SZ', 'TC', 'TD',
             'TF', 'TG', 'TH', 'TJ', 'TK', 'TL', 'TM', 'TN', 'TO', 'TR', 'TT', 'TV',
             'TW', 'TZ', 'UA', 'UG', 'UM', 'US', 'UY', 'UZ', 'VA', 'VC', 'VE', 'VG',
             'VI', 'VN', 'VU', 'WF', 'WS', 'YE', 'YT', 'ZA', 'ZM', 'ZW']

RELOAD_OVERWRITE = random.choice([False, True])

t = Test(address=4, stress=False)
knot = t.server("knot")

zone = t.zone("example.com.", storage=".")
t.link(zone, knot)

# Generate configuration files for geoip module.
geodb_filename = knot.dir + "geo.conf"
subnet_filename = knot.dir + "net.conf"
subnet2_filename = knot.dir + "net2.conf"
subnet3_filename = knot.dir + "net3.conf"
geo_conf = open(geodb_filename, "w")
net_conf = open(subnet_filename, "w")
net2_conf = open(subnet2_filename, "w")
net3_conf = open(subnet3_filename, "w")
dname_count = 10
iso_count = len(iso_codes)
for i in range(1, dname_count + 1):
    print("d" + str(i) + ".example.com:", file=geo_conf)
    print("d" + str(i) + ".example.com:", file=net_conf)
    print("d" + str(i) + ".example.com:", file=net2_conf)
    print("d" + str(i) + ".example.com:", file=net3_conf)
    geo_id = 1
    for iso_code in iso_codes:
        print("  - geo: \"" + iso_code + ";" + str(geo_id) + "\"", file=geo_conf)
        print("    A: 127.255." + str(geo_id) + ".0", file=geo_conf)
        print("  - net: 127.255." + str(geo_id) + ".0/24", file=net_conf)
        print("    A: 127.255." + str(geo_id) + ".0", file=net_conf)
        print("  - net: 127.255." + str(geo_id) + ".0/24", file=net2_conf)
        print("    A: 126.255." + str(geo_id) + ".0", file=net2_conf)
        print("  - net: 127.255." + str(geo_id) + ".0/24", file=net3_conf)
        print("    A: 126.257." + str(geo_id) + ".0", file=net3_conf)
        geo_id += 1

# Hierarchical views for testing relookup in less specific views.
se_id = iso_codes.index("SE") + 1
gb_id = iso_codes.index("GB") + 1
se_client = "127.255." + str(se_id) + ".0"
gb_client = "127.255." + str(gb_id) + ".0"
print("video.example.com:", file=geo_conf)
print("  - geo: \"SE;" + str(se_id) + "\"", file=geo_conf)
print("    A: 192.0.2.35", file=geo_conf)
print("  - geo: \"SE;*\"", file=geo_conf)
print("    TXT: regional", file=geo_conf)
print("  - geo: \"*\"", file=geo_conf)
print("    CNAME: global.example.net.", file=geo_conf)
print("video.example.com:", file=net_conf)
print("  - net: " + se_client + "/24", file=net_conf)
print("    A: 192.0.2.35", file=net_conf)
print("  - net: 127.255.0.0/16", file=net_conf)
print("    TXT: regional", file=net_conf)
print("  - net: 127.0.0.0/8", file=net_conf)
print("    CNAME: global.example.net.", file=net_conf)

geo_conf.close()
net_conf.close()
net2_conf.close()
net3_conf.close()

ModGeoip.check()

mod_geoip = ModGeoip(geodb_filename, "geodb", t.data_dir + "db.mmdb",
                     ["country/iso_code", "(id)city/geoname_id"])
mod_subnet = ModGeoip(subnet_filename)

knot.add_module(zone, mod_geoip)

t.start()

knot.zone_wait(zone)

# Test default answer.
resp = knot.dig("foo.example.com", "A")
resp.check(rcode="NOERROR", rdata="192.0.2.4")

# Test geo-dependent answers.
for i in range(1, 1000):
    middle = str(random.randint(1, iso_count))
    random_client = "127.255." + middle + ".0"
    resp = knot.dig("d" + str(random.randint(1, dname_count)) + ".example.com", "A", source=random_client)
    resp.check(rcode="NOERROR", rdata=random_client)

    # check ANY response
    name = "d" + str(random.randint(1, dname_count)) + ".example.com."
    resp = knot.dig(name, "ANY", source=random_client)
    resp.check(rcode="NOERROR")
    resp.check_record(name=name, rtype="A", rdata=random_client, section="answer")

    # check NODATA response when querying different type
    resp = knot.dig("d" + str(random.randint(2, dname_count)) + ".example.com", "AAAA", source=random_client)
    resp.check(rcode="NOERROR")
    resp.check_count(1, "SOA", section="authority")

    # check that NODATA behaviour does not shadow existing RR in the zone
    resp = knot.dig("d1.example.com", "AAAA", source=random_client)
    resp.check(rcode="NOERROR", rdata="1::4")

MOD_TTL = 1234 # Set by ModGeoip.

def check_relookup(geo_mode):
    name = "video.example.com."
    cname = "global.example.net."
    # The most specific view contains the type.
    resp = knot.dig(name, "A", source=se_client)
    resp.check(rcode="NOERROR", rdata="192.0.2.35", ttl=MOD_TTL)
    # The type is in the parent view.
    resp = knot.dig(name, "TXT", source=se_client)
    resp.check(rcode="NOERROR", rdata="\"regional\"", ttl=MOD_TTL)
    # CNAME is in the root view, mustn't fall through to the zone (TTL 3600).
    resp = knot.dig(name, "CNAME", source=se_client)
    resp.check(rcode="NOERROR", rdata=cname, ttl=MOD_TTL)
    resp = knot.dig(name, "AAAA", source=se_client)
    resp.check_record(section="answer", rtype="CNAME", rdata=cname, ttl=MOD_TTL)
    # A client outside the most specific view.
    resp = knot.dig(name, "A", source=gb_client)
    resp.check_record(section="answer", rtype="CNAME", rdata=cname, ttl=MOD_TTL)
    resp = knot.dig(name, "TXT", source=gb_client)
    if geo_mode:
        resp.check_record(section="answer", rtype="CNAME", rdata=cname, ttl=MOD_TTL)
    else:
        resp.check(rcode="NOERROR", rdata="\"regional\"", ttl=MOD_TTL)

check_relookup(True)

# Restart with subnet module.
knot.clear_modules(zone)
knot.add_module(zone, mod_subnet)
knot.gen_confile()
knot.reload()
knot.zone_wait(zone)

# Test default answer again.
resp = knot.dig("foo.example.com", "A")
resp.check(rcode="NOERROR", rdata="192.0.2.4")

# Test subnet-dependent answers.
for i in range(1, 1000):
    middle = str(random.randint(1, iso_count))
    random_client = "127.255." + middle + ".0"
    resp = knot.dig("d" + str(random.randint(1, dname_count)) + ".example.com", "A", source=random_client)
    resp.check(rcode="NOERROR", rdata=random_client)

    name = "d" + str(random.randint(1, dname_count)) + ".example.com."
    resp = knot.dig(name, "ANY", source=random_client)
    resp.check(rcode="NOERROR")
    resp.check_record(name=name, rtype="A", rdata=random_client, section="answer")

    resp = knot.dig("d" + str(random.randint(2, dname_count)) + ".example.com", "AAAA", source=random_client)
    resp.check(rcode="NOERROR")
    resp.check_count(1, "SOA", section="authority")

    resp = knot.dig("d1.example.com", "AAAA", source=random_client)
    resp.check(rcode="NOERROR", rdata="1::4")

check_relookup(False)

# Switch subnet file.
if RELOAD_OVERWRITE:
    shutil.copyfile(subnet2_filename, subnet_filename)
    knot.ctl("-f zone-reload example.com.", wait=True, custom_parm=[]) # explicitly DON'T specify socket so that configuration is parsed also by knotc itself
else:
    mod_subnet.config_file = subnet2_filename
    knot.gen_confile()
    knot.reload()
t.sleep(2)

# Test that dependent answers differ
for i in range(1, 1000):
    middle = str(random.randint(1, iso_count))
    random_client = "127.255." + middle + ".0"
    expected_rdata = "126.255." + middle + ".0"
    resp = knot.dig("d" + str(random.randint(1, dname_count)) + ".example.com", "A", source=random_client)
    resp.check(rcode="NOERROR", rdata=expected_rdata, nordata=random_client)

    resp = knot.dig("d" + str(random.randint(2, dname_count)) + ".example.com", "AAAA", source=random_client)
    resp.check(rcode="NOERROR")
    resp.check_count(1, "SOA", section="authority")

    resp = knot.dig("d1.example.com", "AAAA", source=random_client)
    resp.check(rcode="NOERROR", rdata="1::4")

# Attempt invalid subnet file.


if RELOAD_OVERWRITE:
    shutil.copyfile(subnet3_filename, subnet_filename)
else:
    mod_subnet.config_file = subnet3_filename
    knot.gen_confile()
reload_failed = False
try:
    if RELOAD_OVERWRITE:
        knot.ctl("-f zone-reload example.com.", wait=True, custom_parm=[]) # explicitly DON'T specify socket so that configuration is parsed also by knotc itself
    else:
        knot.reload()
except:
    reload_failed = True
if not reload_failed:
    set_err("Reload not failed")
t.sleep(2)

middle = str(random.randint(1, iso_count))
random_client = "127.255." + middle + ".0"
expected_rdata = "126.255." + middle + ".0"
resp = knot.dig("d" + str(random.randint(1, dname_count)) + ".example.com", "A", source=random_client)
resp.check(rcode="NOERROR", rdata=expected_rdata, nordata=random_client)

t.end()
