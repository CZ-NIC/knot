#!/usr/bin/env python3

'''Test concurrent access to control socket.'''

from dnstest.utils import *
from dnstest.test import Test
import os
import random
import threading
import time

zone_backup_running = dict()

def check_shutdown(server):
    if not server.log_search("shutting down"):
        server.backtrace()
        set_err("server %s not shut down" % server.name)

def random_sleep(thr_random):
    time.sleep(thr_random.choice([0, 0, 0, 0, 0, 0.1, 0.2, 1, 2, 3 ]))

def random_ctl(server, zone_name, thr_random):
    cmd = thr_random.choice(["status", "reload", "stats", "zone-check", "zone-status", "zone-reload",
                             "zone-refresh", "zone-retransfer", "zone-notify", "zone-flush",
                             "zone-sign", "zone-keys-load", "zone-ksk-submitted", "zone-freeze",
                             "zone-thaw", "zone-xfr-freeze", "zone-xfr-thaw", "zone-read", "zone-get",
                             "zone-stats", "conf-init", "conf-list", "conf-read", "conf-diff",
                             "conf-get", "zone-serial-set"])
    if cmd[0:5] == "zone-" and thr_random.choice([False, True, True]):
        cmd += " " + zone_name
    if cmd == "zone-serial-set" and thr_random.choice([False, True, True]):
        cmd += " " + thr_random.choice(["+", "="]) + str(thr_random.randint(0, 4000000000))
    if thr_random.choice([False, True]):
        cmd = "-b " + cmd
    try:
        server.ctl(cmd, availability=False, do_backtrace=False)
    except:
        pass

def random_ctls(server, zone_name, thr_random):
    for i in range(thr_random.choice([1, 1, 2, 3])):
        random_ctl(server, zone_name, thr_random)
        random_sleep(thr_random)

def ctl_txn_generic(server, txn_start, txn_modify, txn_commit, txn_abort, abort_failed_start, thr_random):
    txnsock = server.ctl_sock_rnd()
    try:
        server.ctl("zone-status", availability=False, do_backtrace=False, custom_parm=txnsock)
    except:
        pass
    try:
        server.ctl(txn_start, availability=False, do_backtrace=False, custom_parm=txnsock)
    except:
        try:
            if abort_failed_start:
                server.ctl(txn_abort, availability=False, do_backtrace=False, custom_parm=txnsock)
        except:
            pass
        return
    random_sleep(thr_random)
    try:
        server.ctl(txn_modify, availability=False, do_backtrace=False, custom_parm=txnsock)
        random_sleep(thr_random)
        server.ctl(txn_commit, availability=False, do_backtrace=False, custom_parm=txnsock)
    except:
        attempts = 9
        while attempts > 0:
            time.sleep(2)
            attempts -= 1
            try:
                server.ctl(txn_abort, availability=False, do_backtrace=False, custom_parm=txnsock)
                attempts = 0
            except:
                pass

def bck_purge_rest(server, zone_name, thr_random):
    global zone_backup_running
    if thr_random.choice([False, True]) and not True in zone_backup_running.values():
        zone_name = " "
    if zone_name in zone_backup_running and zone_backup_running[zone_name]:
        return
    if " " in zone_backup_running and zone_backup_running[" "]:
        return
    zone_backup_running[zone_name] = True

    bckdir = "%s/backup" % server.dir
    bckdir += str(int(time.time()))
    bckdir = " +backupdir " + bckdir
    cmd_bck = "-t 14 -b zone-backup " + zone_name + bckdir
    cmd_pur = "-b -f zone-purge " + ("--" if zone_name == " " else zone_name)
    cmd_res = "-b zone-restore " + zone_name + bckdir
    ctl_txn_generic(server, cmd_bck, cmd_pur, cmd_res, cmd_res, False, thr_random)
    try:
        server.ctl("zone-refresh " + zone_name, availability=False, do_backtrace=False)
    except:
        pass
    try:
        server.ctl("zone-reload " + zone_name, availability=False, do_backtrace=False)
    except:
        pass
    for i in range(10):
        try:
            resp = server.dig(zone_name, "SOA")
            if resp.count("SOA") > 0:
                break
        except:
            pass
        time.sleep(1)
    zone_backup_running[zone_name] = False

def ctl_update(server, zone_name, thr_random):
    i = thr_random.randint(1, 254)
    ctl_txn_generic(server, "-b zone-begin " + zone_name,
                    thr_random.choice(["zone-set " + zone_name + (" abc%d.zones 3600 PTR example%d" % (i, i)),
                                       "zone-serial-set " + zone_name + " " + thr_random.choice(["+", "="]) + str(thr_random.randint(0, 4000000000))]),
                    "zone-commit " + zone_name, "zone-abort " + zone_name, True, thr_random)

def conf_update(server, zone_name, thr_random):
    ctl_txn_generic(server, "conf-begin",
                    "conf-set zone[" + zone_name + "].zonemd-generate " + thr_random.choice(["none", "zonemd-sha384", "zonemd-sha512", "remove"]),
                    "conf-commit", "conf-abort", True, thr_random)

def random_thing(server, zone_name, thr_random):
    scn = thr_random.choice([random_ctls, random_ctls, random_ctls, random_ctls, bck_purge_rest, ctl_update, conf_update])
    scn(server, zone_name, thr_random)

def run_thr(fun, server, zone_name, thr_random):
    threading.Thread(target=fun, args=[server, zone_name, thr_random]).start()

t = Test()

master = t.server("knot")
slave = t.server("knot")
catz = t.zone("catalog.")
normz = t.zone_rnd(2, dnssec=False, records=40)
zones = normz + catz
t.link(zones, master, slave)

for z in zones:
    master.dnssec(z).enable = True
    master.dnssec(z).nsec3 = True

for s in [ master, slave ]:
    s.conf_srv().background_workers = 3
    s.conf_srv().udp_workers = 1
    s.conf_srv().tcp_workers = 1
    s.cat_interpret(catz[0])

t.start()
slave.zones_wait(normz)

main_generator = random.Random(random.getrandbits(32))
for i in range(60):
    thr_rng = random.Random(main_generator.getrandbits(32))
    s = thr_rng.choice([master, slave])
    z = thr_rng.choice(zones)
    run_thr(random_thing, s, z.name, thr_rng)
    random_sleep(main_generator)

for s in [ master, slave ]:
    for z in zones:
        try:
            s.ctl("zone-xfr-thaw " + z.name, availability=False, do_backtrace=False)
            s.ctl("zone-thaw " + z.name, availability=False, do_backtrace=False)
            s.ctl("zone-notify " + z.name, availability=False, do_backtrace=False)
        except:
            pass

for s in [ master, slave ]:
    try:
        s.ctl("conf-abort", availability=False, do_backtrace=False)
    except:
        pass
    for z in zones:
        try:
            s.ctl("zone-abort " + z.name, availability=False, do_backtrace=False)
        except:
            pass


t.sleep(10)
master.zones_wait(normz) # check that server is still operable
slave.zones_wait(normz) # check that server is still operable

master.proc.terminate()
slave.proc.terminate()

attempts = 10
while attempts > 0 and not (master.log_search("shutting down") and slave.log_search("shutting down")):
    time.sleep(5)
    attempts -= 1

for s in [ master, slave ]:
    check_shutdown(s)

t.end()
