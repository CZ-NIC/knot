#!/usr/bin/env python3

'''A refusal covers the addresses tried before it, not every address in the captured list.'''

import dns.rcode
from dnstest.notify import expect_pass, expect_ready, notify_primary, timer_backup, wait_idle

with notify_primary(2, spares=2) as (s, z, peers):
    a, gate, b, c = peers
    a.answer(17)
    gate.answer(17)
    wait_idle(s)
    # Use the very same ordered configuration after a crash.
    s.restart_with_confdb()
    addr = f"remote[{a.remote.name}].address"

    def routes(*ordered):
        s.ctl_configure("conf-unset " + addr, "conf-set " + addr + " " + " ".join(p.address for p in ordered))

    def load(serial):
        s.zones[z.name].zfile.update_soa(serial=serial)
        s.ctl("zone-reload " + z.name, wait=True)

    routes(a, b)
    load(18)
    a.answer(18, dns.rcode.REFUSED)
    with gate.delivery(18):
        routes(b, a)  # No endpoint was added or removed.
    expect_ready(peers, [b], 5, "the promoted, untried fallback is owed a selective delivery")
    with b.delivery(18):
        backup = timer_backup(s, z.name, "promoted")
    wait_idle(s)
    s.crash()
    s.start()
    s.zone_wait(z, 18, equal=True, greater=False)
    expect_ready(peers, [], 2, "the completed correction is durable")
    s.ctl("zone-freeze " + z.name, wait=True)
    s.ctl("zone-restore " + backup, wait=True)
    s.crash()
    s.start()
    expect_pass(peers, [b, gate], 18, 5, "the backup from before B's reply still owes delivery")
    wait_idle(s)

    # Reordering two real transport attempts before the refusal is not a promotion.
    routes(b, c, a)
    load(19)
    b.answer(19, None)
    c.answer(19, None)
    a.answer(19, dns.rcode.REFUSED)
    with gate.delivery(19):
        routes(c, b, a)
    wait_idle(s)
    expect_ready(peers, [], 2, "the tried prefix is not sent again")
    s.crash()
    s.start()
    s.zone_wait(z, 19, equal=True, greater=False)
    expect_ready(peers, [], 2, "the accepting peer may publish a covered serial")

    # The full attempt exhausted both names. During the retry C refuses and the
    # gate is still on the wire: an edit *behind* C preserves the old timer,
    # whereas moving B *ahead* of C withdraws it before the gate can reply.
    s.ctl_configure(f"conf-set zone[{z.name}].retry-min-interval 2", f"conf-set zone[{z.name}].retry-max-interval 2")
    for promote in (False, True):
        routes(c, b, a)
        s.ctl("zone-notify " + z.name)
        for peer in (c, b, a, gate):
            peer.answer(19, None)
        c.answer(19, dns.rcode.REFUSED)
        with gate.delivery(19, None):
            if promote:
                routes(b, c, a)
            else:
                routes(c, a, b)
            s.crash()
        s.start()
        s.zone_wait(z, 19, equal=True, greater=False)
        if promote:
            expect_pass(peers, [b, gate], 19, 5, "restart owes the promoted retry route")
        else:
            expect_ready(peers, [], 2, "editing the unvisited suffix does not invalidate the timer")

    # A full pass owns specific requests: B's refusal with EDNS is not a
    # completed full attempt with EDNS disabled, even though B still leads.
    wait_idle(s)
    s.ctl("zone-notify " + z.name)
    b.answer(19, dns.rcode.REFUSED, edns=0)
    with gate.delivery(19, None):
        s.ctl_configure(f"conf-set remote[{a.remote.name}].no-edns on")
        s.crash()
    s.start()
    b.answer(19, edns=-1)
    gate.answer(19)
