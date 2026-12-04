#!/usr/bin/env python3

'''A suppressed transfer advances retry eligibility, not the SOA proved by a full pass.'''

import shutil
from pathlib import Path
from dnstest.notify import expect_pass, expect_ready, notify_peers, timer_backup, wait_idle
from dnstest.test import Test


t = Test(address=4, tsig=False)
primary = t.server("knot")
primary.disable_notify = True
relay = t.server("knot")
relay.timer_db_sync = "immediate"
zones = t.zone_rnd(1, records=5, dnssec=False, serial=17)
name = zones[0].name
t.link(zones, primary, relay)
primary.conf_zone(zones).journal_content = "none"  # Allow primary rollback for each cold start.
with notify_peers(t, relay, zones, 2, spares=2) as peers:
    first, gate, spare, third = peers
    cfg = relay.conf_zone(zones)
    cfg.zonefile_sync = cfg.notify_delay = 0
    cfg.zonefile_load = "whole"
    cfg.journal_content = "none"
    cfg.retry_min_interval = cfg.retry_max_interval = 120
    t.start()
    try:
        first.answer(17)
        gate.answer(17)
        wait_idle(relay)
        relay.ctl("zone-flush " + name, wait=True)
        relay.restart_with_confdb()
        relay.ctl_configure(f"conf-set remote[{primary.name}].block-notify-after-transfer on")
        file = Path(relay.zones[name].zfile.path)
        saved = file.read_bytes()
        root = Path(relay.dir)
        addr = f"remote[{first.remote.name}].address"

        for case in ("move", "revert", "add"):
            # Establish an in-memory receipt as well as a durable timer for 17.
            relay.ctl("zone-notify " + name)
            first.answer(17)
            gate.answer(17)
            wait_idle(relay)
            relay.ctl("zone-notify " + name)
            first.answer(17)
            with gate.delivery(17, 0 if case == "add" else None):
                if case == "add":
                    relay.ctl_configure(f"conf-set zone[{name}].notify {third.remote.name}")
                primary.ctl(f"zone-serial-set {name} 18")
                relay.ctl("zone-retransfer " + name, wait=True)
                relay.zone_wait(zones, 18, equal=True, greater=False)
                if case != "add":
                    relay.ctl_configure("conf-unset " + addr, f"conf-set {addr} {spare.address}")
                    if case == "revert":
                        relay.ctl_configure("conf-unset " + addr, f"conf-set {addr} {first.address}")
                    timer_backup(relay, name, case)
                    relay.crash()  # No pass completion can fix up this image.
            if case == "add":
                wait_idle(relay)
                expect_ready(peers, [], 2, "transfer still suppresses a live full pass of 18")
                timer_backup(relay, name, case)
                relay.crash()
            elif case == "move":
                first, spare = spare, first

            primary.ctl(f"-f zone-serial-set {name} 17")
            for restore in (False, True):
                if restore:
                    relay.crash()
                    shutil.copyfile(root / case / "timers/data.mdb", root / "timers/data.mdb")
                file.write_bytes(saved)
                relay.start()
                relay.zone_wait(zones, 17, equal=True, greater=False)
                if case == "revert":
                    expect_ready(peers, [], 2, "receipt covers the restored routes at the wire SOA")
                else:
                    recipients = [first, gate] + ([third] if case == "add" else [])
                    expect_pass(peers, recipients, 17, 5, "recovered SOA still owes changed policy")
                    wait_idle(relay)
    finally:
        t.end()
