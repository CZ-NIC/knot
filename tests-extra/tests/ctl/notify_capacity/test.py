#!/usr/bin/env python3

'''Blocking NOTIFY still needs a zone worker after the server starts answering.'''

import subprocess
from dnstest.notify import expect_ready, notify_peers, wait_idle
from dnstest.test import Test
from dnstest.utils import compare, wait_for

t = Test(address=4, tsig=False)
s = t.server('knot')
s.conf_srv().async_start = True
s.conf_srv().background_workers = 1
s.ctl_timeout = 0
gate, target = t.zone_rnd(2, records=5, dnssec=False, serial=17)
t.link([gate], s)
s.conf_zone(gate).journal_content = "none"
s.conf_zone(gate).zonefile_load = "difference"
s.conf_ss("external", gate).timeout = 0
with notify_peers(t, s, [target], 1) as (peer,):
    s.conf_zone(target).notify_delay = 0
    t.start()
    clients = []
    ctl = s.ctl_cmd(['-s', s.dir + '/knot.sock'])
    try:
        msg = 'waiting for external validation'
        wait_for(lambda: s.log_search_count(msg), 'initial validation')
        s.ctl('zone-commit ' + gate.name)
        s.zones_wait([gate, target])
        peer.answer(17)
        wait_idle(s)

        seen = s.log_search_count(msg)
        s.zones[gate.name].zfile.update_soa(serial=18)
        s.ctl('zone-reload ' + gate.name)
        wait_for(lambda: s.log_search_count(msg) > seen, 'validator holds sole background worker')
        s.dig(target.name, 'SOA').check_soa_serial(17)

        cmd = [*ctl, '-b', 'zone-notify', target.name]
        received = "received command 'zone-notify'"
        seen = s.log_search_count(received)
        # Fill this socket's three ordinary workers. None can complete before approval.
        for i in range(3):
            clients.append(subprocess.Popen(cmd))
            wait_for(lambda: s.log_search_count(received) > seen + i, 'NOTIFY received')
        # The acceptor must neither wait for an exclusive lock nor enqueue
        # an event and wait for the worker that needs this socket's approval.
        for request in (cmd, [*ctl, 'conf-begin'], [*ctl, 'reload'],
                        [*ctl, 'zone-backup', target.name, '+backupdir', s.dir + '/backup'],
                        [*ctl, '-b', 'zone-flush', target.name]):
            last = subprocess.run(request, capture_output=True, timeout=4)
            compare(last.returncode != 0 and b'requested resource is busy' in last.stdout + last.stderr,
                    True, 'acceptor returned busy for ' + ' '.join(request[len(ctl):]), fatal=True)
        compare(all(p.poll() is None for p in clients), True, 'workers still waiting', fatal=True)
        expect_ready([peer], [], 0.3, 'no capture while worker is validating')
        subprocess.run([*ctl, 'zone-commit', gate.name], timeout=4, check=True)
        for _ in clients:
            peer.answer(17)
        for p in clients:
            compare(p.wait(timeout=4), 0, 'admitted NOTIFY completed', fatal=True)
        s.zone_wait(gate, 18, equal=True, greater=False)
        expect_ready([peer], [], 0.3, 'rejected command was not queued')
        subprocess.run([*ctl, 'conf-begin'], timeout=4, check=True)
        subprocess.run([*ctl, 'conf-abort'], timeout=4, check=True)
    finally:
        if any(p.poll() is None for p in clients):
            s.crash()
        for p in clients:
            p.kill()
            p.wait()
        t.end()
