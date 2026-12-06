#!/usr/bin/env python3

'''A reply from an obsolete retry address does not settle the replacement routes.'''

import dns.rcode
from dnstest.notify import expect_pass, expect_ready, notify_primary, timer_backup, wait_idle

with notify_primary(2, spares=3, retry=2) as (s, z, peers):
    healthy, target, old_tail, replacement, new_tail = peers
    healthy.answer(17)
    target.answer(17)
    wait_idle(s)
    s.restart_with_confdb()
    addr = f"remote[{target.remote.name}].address"
    s.ctl_configure(f"conf-set {addr} {old_tail.address}")
    s.zones[z.name].zfile.update_soa(serial=18)
    s.ctl("zone-reload " + z.name, wait=True)
    healthy.answer(18)
    target.answer(18, None)
    old_tail.answer(18, None)

    with target.delivery(18):  # NOERROR to the retry, but neither old address survives.
        s.ctl_configure("conf-unset " + addr, f"conf-set {addr} {replacement.address} {new_tail.address}")
        s.ctl("zone-reload " + z.name, wait=True)
    expect_ready(peers, [replacement], 5, "only the still-owed name retries on its new route")
    with replacement.delivery(18, None):
        backup = timer_backup(s, z.name, "before-correction")
        s.crash()

    for restore in (False, True):
        if restore:
            s.ctl("zone-freeze " + z.name, wait=True)
            s.ctl("zone-restore " + backup, wait=True)
            s.crash()
        s.start()
        expect_pass(peers, [healthy, replacement], 18, 5, "live and restored timers still owe 18")
        wait_idle(s)
    s.crash()
    s.start()
    s.zone_wait(z, 18, equal=True, greater=False)
    expect_ready(peers, [], 2, "the replacement's own reply is durable")

    # Conversely, a surviving endpoint can retire the retry even when its
    # settings change. That doesn't prove a full pass with the new settings.
    s.zones[z.name].zfile.update_soa(serial=19)
    s.ctl("zone-reload " + z.name, wait=True)
    healthy.answer(19)
    replacement.answer(19, None)
    new_tail.answer(19, None)
    with replacement.delivery(19, dns.rcode.REFUSED, edns=0):
        s.ctl_configure(f"conf-set remote[{target.remote.name}].no-edns on")
    wait_idle(s)
    expect_ready(peers, [], 3, "the retry reached a current address")
    s.ctl("zone-notify " + z.name)
    with healthy.delivery(19, None):
        s.crash()
    s.start()
    healthy.answer(19)
    replacement.answer(19, edns=-1)
    wait_idle(s)
