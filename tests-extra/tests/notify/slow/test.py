#!/usr/bin/env python3

'''DDNS and multi-zone blocking NOTIFY with one zone worker.'''

import subprocess
import dns.query
import dns.rcode
import dns.update

from dnstest.notify import notify_peers
from dnstest.test import Test
from dnstest.utils import compare

t = Test(address=4, tsig=False)
primary = t.server("knot")
primary.conf_srv().background_workers = 1
zones = t.zone_rnd(2, dnssec=False, records=5, serial=17)
name = zones[0].name
with notify_peers(t, primary, zones, 2, ddns=True) as (first, second):
    t.start()
    try:
        for _ in zones:
            first.answer(17)
            second.answer(17)
        with subprocess.Popen([*primary.ctl_cmd(), "-b", "zone-notify", name]) as caller:
            with first.delivery(17):
                update = dns.update.Update(name)
                update.add("during-notify", 60, "A", "192.0.2.1")
                reply = dns.query.tcp(update, primary.addr, port=primary.port, timeout=5)
                compare(reply.rcode(), dns.rcode.NOERROR, "DDNS completes before the NOTIFY reply", fatal=True)
                current = primary.dig(name, "SOA").soa_serial()
                compare(current != 17, True, "DDNS advanced the serial", fatal=True)
            with second.delivery(17, dns.rcode.REFUSED):
                compare(caller.poll(), None, "blocking caller still awaits the second reply", fatal=True)
            compare(caller.wait(timeout=5), 0, "both peers answered", fatal=True)
        first.answer(current)
        second.answer(current)

        primary.ctl_configure("conf-set control.timeout 2")
        cmd = [*primary.ctl_cmd(), "-b", "zone-notify", name, zones[1].name]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as caller:
            with first.delivery(current):
                output, _ = caller.communicate(timeout=8)
                compare(caller.returncode != 0 and b"timeout while waiting for command result" in output,
                        True, "first zone reached the shared control timeout", fatal=True)
        second.answer(current)
        first.answer(17)
        second.answer(17)
    finally:
        t.end()
