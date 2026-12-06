#!/usr/bin/env python3

'''A retry can discard a removed name's addresses without settling that name's failure.'''

import socket
from dnstest.notify import expect_pass, expect_ready, notify_primary, timer_backup, wait_idle

with notify_primary(3, retry=5) as (s, z, peers):
    missing, retry, stable = peers
    for peer in peers:
        peer.answer(17)
    wait_idle(s)
    s.restart_with_confdb()
    group = "remotes[group].remote"
    notify = f"zone[{z.name}].notify"
    s.ctl_configure("conf-set remotes[group]", f"conf-set {group} " + " ".join(p.remote.name for p in peers),
                    "conf-unset " + notify, f"conf-set {notify} group")

    # The first retry drops missing's endpoints. Exercise both a continuing
    # backoff and the last currently configured failed name being settled.
    for serial, settles in ((18, False), (19, True)):
        via = f"remote[{missing.remote.name}].via"
        with s.create_sock(socket.SOCK_STREAM) as busy:
            busy.bind((s.addr, 0))
            busy.listen()
            s.ctl_configure(f"conf-set {via} {s.addr}@{busy.getsockname()[1]}")
            s.zones[z.name].zfile.update_soa(serial=serial)
            s.ctl("zone-reload " + z.name, wait=True)
            retry.answer(serial, None)
            stable.answer(serial)
            wait_idle(s)
            s.ctl_configure(f"conf-unset {group} {missing.remote.name}")
            if settles:
                retry.answer(serial)
            else:
                retry.answer(serial, None)
            wait_idle(s)
            s.ctl_configure(f"conf-set {group} {missing.remote.name}")
            backup = timer_backup(s, z.name, "before-retry-" + str(serial))
        # Only outstanding names are eligible. The previously removed one
        # must use its current address, not an old positional array slot.
        expect_pass(peers, [missing] if settles else [retry, missing], serial, 8, "resumed name-scoped retry")
        wait_idle(s)
        s.crash()
        s.start()
        s.zone_wait(z, serial, equal=True, greater=False)
        expect_ready(peers, [], 2, "corrected live DB does not replay")
        s.ctl("zone-freeze " + z.name, wait=True)
        s.ctl("zone-restore " + backup, wait=True)
        s.crash()
        s.start()
        expect_pass(peers, [retry, stable, missing], serial, 6, "pre-correction backup owes the full pass")
        wait_idle(s)
        s.ctl_configure("conf-unset " + via)
