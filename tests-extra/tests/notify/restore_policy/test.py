#!/usr/bin/env python3

'''A matching restored SOA does not extend an in-flight reply to new recipients.'''

from dnstest.notify import expect_pass, expect_ready, notify_primary, timer_backup, wait_idle

with notify_primary(1, spares=1) as (s, z, peers):
    a, b = peers
    with a.delivery(17):
        saved = timer_backup(s, z.name, "before-reply")
    wait_idle(s)
    extra = f"zone[{z.name}].notify {b.remote.name}"

    for serial, revert in ((17, True), (17, False), (18, False)):
        if serial == 18:
            # This time the restored backup itself contains a matching ACK.
            s.zones[z.name].zfile.update_soa(serial=serial)
            s.ctl("zone-reload " + z.name, wait=True)
            a.answer(serial)
            wait_idle(s)
            saved = timer_backup(s, z.name, "covered")
        s.ctl("zone-freeze " + z.name, wait=True)
        s.ctl("zone-notify " + z.name)
        with a.delivery(serial):
            s.ctl("zone-restore " + saved, wait=True)
        wait_idle(s)
        s.ctl_configure("conf-set " + extra)
        if revert:
            s.ctl_configure("conf-unset " + extra)
        s.ctl("zone-thaw " + z.name, wait=True)
        s.zone_wait(z, serial, equal=True, greater=False)
        if revert:
            expect_ready(peers, [], 2, "held reply still covers the restored policy")
        else:
            expect_pass(peers, peers, serial, 5, "held reply did not cover both recipients")
            wait_idle(s)
            s.ctl_configure("conf-unset " + extra)
