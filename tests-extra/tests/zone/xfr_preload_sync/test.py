#!/usr/bin/env python3

'''Periodic sync persists published XFR control changes during initial validation.'''

from dnstest.notify import expect_ready, notify_primary, wait_idle
from dnstest.utils import compare, wait_for

with notify_primary(1) as (s, z, peers):
    def validating():
        wait_for(lambda: "open-external" in s.ctl(f"zone-status {z.name} +transaction", read_result=True),
                 "initial zone load waiting for approval")

    def check_frozen(expected):
        status = s.ctl(f"zone-status {z.name} +freeze", read_result=True)
        compare("XFR-freeze: yes" in status, expected, "published transfer freeze", fatal=True)

    peers[0].answer(17)
    wait_idle(s)
    s.restart_with_confdb()
    s.ctl_configure("conf-set external[hold]", "conf-set external[hold].timeout 90",
                    f"conf-set zone[{z.name}].external-validation hold")
    validating()
    s.ctl("zone-commit " + z.name)
    s.zone_wait(z, 17, equal=True, greater=False)
    s.ctl("zone-xfr-freeze " + z.name, wait=True)
    s.crash()
    s.start()
    validating()
    check_frozen(True)
    s.ctl_configure("conf-set database.timer-db-sync 1")
    for frozen in (False, True):
        s.ctl(("zone-xfr-freeze " if frozen else "zone-xfr-thaw ") + z.name, wait=True)
        check_frozen(frozen)
        sync = "updated persistent timer DB"
        count = s.log_search_count(sync)
        wait_for(lambda: s.log_search_count(sync) >= count + 2, "periodic sync after control returned")
        s.crash()  # No approval or shutdown write to rescue the snapshot.
        s.start()
        validating()
        check_frozen(frozen)

    s.ctl("zone-commit " + z.name)
    s.zone_wait(z, 17, equal=True, greater=False)
    expect_ready(peers, [], 2, "periodic freeze/thaw preserved the NOTIFY acknowledgement")
