#!/usr/bin/env python3

'''A committed but unpublishable configuration cannot stall or reroute NOTIFY.'''

import subprocess
from dnstest.module import ModWhoami
from dnstest.notify import expect_pass, notify_peers, wait_idle
from dnstest.test import Test
from dnstest.utils import compare

ModWhoami.check()
t = Test(address=4, tsig=False)
s = t.server("knot")
s.conf_srv().background_workers = 2
first, second = t.zone_rnd(2, records=5, dnssec=False, serial=17)
with notify_peers(t, s, [first], 1, spares=2) as peers:
    old, slow, replacement = peers
    t.link([second], s, slow.remote)
    t.start()
    try:
        old.answer(17)
        slow.answer(17)
        wait_idle(s)

        old.remote.port = replacement.remote.port
        s.add_module(None, ModWhoami())  # Valid import, invalid global activation.
        s.gen_confile()
        rejected = subprocess.run([*s.ctl_cmd(), "reload"], capture_output=True, timeout=5)
        compare(rejected.returncode != 0 and s.log_search("out of scope"), True, "module activation rejected", fatal=True)

        s.ctl("zone-notify " + second.name)
        with slow.delivery(17):
            # The unchanged zone can send. Its outstanding socket read must
            # not block a second worker or expose the rejected route to it.
            s.ctl("zone-notify " + first.name)
            expect_pass(peers, [old], 17, 5, "delivery uses last published route after rejection")
        wait_idle(s)

        s.clear_modules(zone=None)
        s.gen_confile()
        s.reload()
        s.ctl("zone-notify " + first.name)
        expect_pass(peers, [replacement], 17, 5, "successful publication switches the route")
        wait_idle(s)
    finally:
        t.end()
