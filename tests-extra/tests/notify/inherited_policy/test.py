#!/usr/bin/env python3

'''A cold-start timer covers the recipients of the file serial across policy edits.'''

from pathlib import Path
from shutil import copyfile

import dns.rcode
from dnstest.notify import expect_pass, expect_ready, notify_primary, wait_idle

with notify_primary(2, spares=1, file_sync=-1) as (s, z, peers):
    a, b, spare = peers
    recipients = f"zone[{z.name}].notify"
    expect_pass(peers, [a, b], 17, 5, "initial delivery")
    wait_idle(s)
    s.restart_with_confdb()

    def check_recovery(directory):
        root = Path(s.dir)
        backup = root / (directory + "-backup")
        s.ctl(f"zone-backup {z.name} +nozonefile +timers +backupdir {backup}", wait=True)
        for source in ("live", "backup"):
            s.crash()
            if source == "backup":
                copyfile(backup / "timers/data.mdb", root / directory / "data.mdb")
            s.start()
            s.zone_wait(z, 17, equal=True, greater=False)
            expect_ready(peers, [], 2, f"{source} timer after {directory} covers both original peers")

    s.zone_wait(z, 17, equal=True, greater=False)
    expect_ready(peers, [], 2, "quiet cold start")
    s.ctl_configure(f"conf-unset {recipients} {b.remote.name}")
    s.ctl_configure(f"conf-set {recipients} {b.remote.name}", "conf-set database.timer-db pruned")
    expect_ready(peers, [], 1, "removing and returning a covered recipient is quiet")
    check_recovery("pruned")

    s.ctl_configure(f"conf-set {recipients} {spare.remote.name}")
    s.ctl(f"zone-serial-set {z.name} 18")
    expect_pass(peers, peers, 18, 5, "all recipients refuse the newer serial", dns.rcode.REFUSED)
    wait_idle(s)
    s.ctl_configure(f"conf-unset {recipients} {spare.remote.name}", "conf-set database.timer-db reverted")
    check_recovery("reverted")
