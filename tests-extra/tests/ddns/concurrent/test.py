#!/usr/bin/env python3

'''Test of concurrent updates to one zone.'''

from dnstest.test import Test
from dnstest.utils import *

import os
import pathlib
import random
import subprocess

SCRIPT = pathlib.Path(__file__).parent / "data" / "ddns_fuzz.py"

t = Test(tsig=False)

knot = t.server("knot")
zone = t.zone_rnd(1, records=1, dnssec=False)

t.link(zone, knot, ddns=True)

t.start()
knot.zone_wait(zone)

processes = []
for i in range(3):
    log_file = os.path.join(t.out_dir, f"fuzz{i}.log")
    cmdline = [ str(SCRIPT), zone[0].name, str(knot.addr),
                str(knot.port), str(100 + i), "60", log_file ]

    out = open(os.path.join(t.out_dir, f"fuzz{i}.out"), "a")
    err = open(os.path.join(t.out_dir, f"fuzz{i}.err"), "a")

    p = subprocess.Popen(cmdline, stdout=out, stderr=err, text=True)
    processes.append((p, out, err, log_file))

failed = False

for p, out, err, log_file in processes:
    ret = p.wait()
    out.close()
    err.close()

    with open(log_file) as f:
        if "SERVER DEAD" in f.read():
            failed = True
            detail_log("!SERVER DEAD detected")

    if ret != 0:
        failed = True
        detail_log(f"!Script exited with status {ret}")

isset(not failed, "script error")

t.end()
