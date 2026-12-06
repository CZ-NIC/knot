#!/usr/bin/env python3

"""A timer backed up during delivery covers unchanged recipients at the captured serial."""

from dnstest.notify import expect_pass, expect_ready, notify_primary, timer_backup, wait_idle

with notify_primary(3, spares=1) as (s, z, peers):
    gate, route, removed, fallback = peers
    name = z.name
    addr = f"remote[{route.remote.name}].address"
    remove = f"conf-unset zone[{name}].notify {removed.remote.name}"

    for serial, replace in ((17, False), (18, True)):
        if replace:
            s.zones[name].slaves.add(removed.remote)
            s.zones[name].zfile.update_soa(serial=serial)
            s.gen_confile()
            s.start()
        expect_pass(peers, [gate, route, removed], serial, 5, "initial full delivery")
        wait_idle(s)

        # Both restarts load this file. Apply the same edit to the live configuration.
        s.zones[name].slaves.remove(removed.remote)
        if replace:
            route.remote.port = fallback.remote.port
        else:
            s.ctl_configure(remove)
        s.gen_confile()
        s.ctl("zone-notify " + name)
        with gate.delivery(serial, None):
            if replace:
                s.ctl_configure("conf-unset " + addr, f"conf-set {addr} {fallback.address}", remove)
            backup = timer_backup(s, name, str(serial))
            s.crash()

        for source in ("live timers", "backup"):
            if source == "backup":
                s.ctl("zone-freeze " + name, wait=True)
                s.ctl("zone-restore " + backup, wait=True)
                s.crash()
            s.start()
            s.zone_wait(z, serial, equal=True, greater=False)
            if replace:
                expect_pass(peers, [gate, fallback], serial, 5, source + " owes the changed route")
                wait_idle(s)
            else:
                expect_ready(peers, [], 2, source + " covers the surviving recipients")
        s.stop()
