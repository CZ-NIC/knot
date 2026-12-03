#!/usr/bin/env python3

'''Test of zone transfers over TLS (XoT), almost identical to quic/xfr.'''

from dnstest.test import Test
from dnstest.utils import *
from dnstest.random import init_random
import subprocess


random = init_random()
t = Test(tls=True, tsig=True, # TSIG needed to skip weaker ACL rules
         quic=random.choice([False, True]),
         random_seed=random.generate_seed()) # QUIC should have no effect

use_hostname = random.choice([True, False])
master = t.server("knot")
slave = t.server("knot")
rnd_zones = t.zone_rnd(1, records=50) + \
            t.zone_rnd(1, records=500) + \
            t.zone_rnd(1, records=1000)
zones = t.zone(".") + rnd_zones

t.link(zones, master, slave)

for z in rnd_zones:
    master.dnssec(z).enable = True

if master.valgrind:
    slave.conf_srv().quic_idle_close_timeout = 10 # for DoQ xfrs
    master.conf_srv().tcp_io_timeout = 10000
    slave.conf_srv().tcp_io_timeout = 10000
    master.conf_srv().tcp_remote_io_timeout = 10000
    slave.conf_srv().tcp_remote_io_timeout = 10000
if slave.valgrind:
    master.conf_srv().quic_idle_close_timeout = 10 # for sending DoQ notify

MSG_DENIED_NOTIFY = "ACL, denied, action notify"
MSG_DENIED_TRANSFER = "ACL, denied, action transfer"
MSG_RMT_NOTAUTH = "server responded with error 'NOTAUTH'"
MSG_RMT_BADCERT = r"failed \(invalid certificate\)"
MSG_TSIG_ERROR = r"failed \(failed to verify TSIG\)"

def check_error(server, msg):
    for i in range(10):
        if server.log_search(msg):
            return
        t.sleep(1)
    detail_log("Failed log expected '%s' server %s" % (msg, server.name))
    set_err("MISSING ERROR LOG")

def upd_check_zones(master, slave, zones, prev_serials):
    for z in rnd_zones:
        master.random_ddns(z, allow_empty=False)
    serials = slave.zones_wait(zones, prev_serials)
    t.xfr_diff(master, slave, zones, prev_serials)
    return serials

t.gen_ca()

t.start()

tcpdump_pcap = t.out_dir + "/traffic.pcap"
tcpdump_fout = t.out_dir + "/tcpdump.out"
tcpdump_ferr = t.out_dir + "/tcpdump.err"

tcpdump_proc = subprocess.Popen(["tcpdump", "-i", "lo", "-w", tcpdump_pcap,
                                 "port", str(master.tls_port), "or", "port", str(slave.tls_port)],
                                stdout=open(tcpdump_fout, mode="a"), stderr=open(tcpdump_ferr, mode="a"))

try:
    # Check initial AXFR without cert-key-based authentication
    serials = master.zones_wait(zones)
    slave.zones_wait(zones, serials, equal=True, greater=False)
    if slave.log_search(MSG_TSIG_ERROR):
        set_err("INCOMPLETE TRANSFER")
    t.xfr_diff(master, slave, zones)

    # Check master not authenticated due to bad cert-key
    if use_hostname:
        master.cert_hostname = ["unknown"]
    else:
        master.cert_key = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY="
    slave.gen_confile()
    slave.reload()
    master.ctl("zone-notify")
    check_error(master, MSG_RMT_NOTAUTH)
    check_error(slave, MSG_DENIED_NOTIFY)
    slave.ctl("zone-retransfer")
    check_error(slave, MSG_RMT_BADCERT)

    # Check IXFR with cert-key-based authenticated master
    if use_hostname:
        master.gen_cert()
        master.cert_hostname = [master.name, "bad2"]
        slave.set_ca()
        master.gen_confile()
        master.reload()
    else:
        master.fill_cert_key()
    slave.gen_confile()
    if slave.valgrind: # For unknown reason reload is unstable with ASAN
        slave.reload()
    else:
        slave.stop()
        slave.start()
    serials = upd_check_zones(master, slave, rnd_zones, serials)

    # Check slave not authenticated due to bad cert-key
    if use_hostname:
        slave.cert_hostname = ["unknown"]
    else:
        slave.cert_key = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY="
    master.gen_confile()
    master.reload()
    master.ctl("zone-notify")
    check_error(master, MSG_RMT_BADCERT)
    slave.ctl("zone-retransfer")
    check_error(slave, MSG_RMT_NOTAUTH)
    check_error(master, MSG_DENIED_TRANSFER)

    # Check IXFR with cert-key-based authenticated slave
    if use_hostname:
        slave.gen_cert()
        slave.cert_hostname = ["bad1", "bad2", "bad3", slave.name]
        master.set_ca()
        slave.gen_confile()
        slave.reload()
    else:
        slave.fill_cert_key()
    master.gen_confile()
    if master.valgrind: # For unknown reason reload is unstable with ASAN
        master.reload()
    else:
        master.stop()
        master.start()
    serials = upd_check_zones(master, slave, rnd_zones, serials)

finally:
    tcpdump_proc.terminate()

if not master.log_search("TLS/0-RTT") or not slave.log_search("TLS/0-RTT"):
    set_err("0-RTT NOT WORKING")

t.end()
