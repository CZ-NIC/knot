#!/usr/bin/env python3

'''A timer database move preserves receipts only for retained zones and recipients.'''

import shutil
from pathlib import Path
from dnstest.notify import expect_pass, expect_ready, notify_primary, timer_backup, wait_idle
from dnstest.utils import compare, wait_for

with notify_primary(1, spares=3) as (s, z, peers):
    first, added, third, replacement = peers
    name = z.name

    def wait_validation():
        wait_for(lambda: "open-external" in s.ctl("zone-status " + name + " +transaction", read_result=True),
                 "zone load awaiting approval")

    def cold_start():
        s.start()
        wait_validation()
        s.ctl("zone-commit " + name)
        s.zone_wait(z, 17, equal=True, greater=False)

    first.answer(17)
    wait_idle(s)
    s.restart_with_confdb()
    s.ctl_configure("conf-set external[hold]", "conf-set external[hold].timeout 60",
                    f"conf-set zone[{name}].external-validation hold")
    wait_validation()
    s.ctl("zone-commit " + name)
    s.ctl("zone-notify " + name)
    first.answer(17)
    wait_idle(s)
    timer_backup(s, name, "covered")
    alternate = Path(s.dir) / "alternate"
    alternate.mkdir()
    shutil.copyfile(Path(s.dir) / "covered/timers/data.mdb", alternate / "data.mdb")

    s.ctl("zone-notify " + name)
    with first.delivery(17, None):
        # The zone worker can't consume the withdrawal or write a later timer
        # before the crash. Nor should the private load of 18 become visible.
        s.zones[name].zfile.update_soa(serial=18)
        s.ctl("zone-reload " + name)
        wait_validation()
        s.ctl_configure(f"conf-set zone[{name}].notify {added.remote.name}",
                        "conf-set database.timer-db alternate")
        s.crash()

    s.zones[name].zfile.update_soa(serial=17)
    cold_start()
    expect_pass(peers, [first, added], 17, 5, "selected DB did not suppress the added secondary")
    wait_idle(s)
    s.crash()
    cold_start()
    expect_ready(peers, [], 2, "corrected serial is durable in the selected DB")

    # An initially empty destination must not inherit credit for the old list either.
    s.ctl("zone-notify " + name)
    with first.delivery(17, None):
        s.ctl_configure(f"conf-set zone[{name}].notify {third.remote.name}",
                        "conf-set database.timer-db fresh")
        s.crash()
    cold_start()
    expect_pass(peers, [first, added, third], 17, 5, "fresh DB did not suppress the third secondary")
    wait_idle(s)

    def readd(peer, *edits, restart=False):
        s.ctl_configure(f"conf-set zone[{name}]", f"conf-set zone[{name}].file {s.zones[name].zfile.path}",
                        f"conf-set zone[{name}].notify {peer.remote.name}", f"conf-set zone[{name}].notify-delay 0",
                        f"conf-set zone[{name}].journal-content none", *edits)
        if restart:
            wait_validation()
            s.crash()
            cold_start()
        expect_pass(peers, [peer], 17, 5, "re-added zone notifies its new secondary at the same serial")
        wait_idle(s)

    def xfr_frozen():
        return "XFR-freeze: yes" in s.ctl(f"zone-status {name} +freeze", read_result=True)

    remove = f"conf-unset zone[{name}]"
    s.ctl("zone-xfr-freeze " + name)
    s.ctl_configure(remove, "conf-set database.timer-db final")
    readd(replacement)
    compare(xfr_frozen(), False, "removed zone was excluded from the move", fatal=True)

    s.ctl_configure("conf-set database.timer-db copy")
    s.ctl_configure(remove)
    readd(first)
    s.ctl_configure(remove, "conf-set database.timer-db fresh")
    readd(replacement)
    compare(xfr_frozen(), True, "re-add preserved other timers in the selected database", fatal=True)
    s.ctl_configure(remove)
    readd(added, "conf-set database.timer-db copy", f"conf-set zone[{name}].external-validation hold", restart=True)
