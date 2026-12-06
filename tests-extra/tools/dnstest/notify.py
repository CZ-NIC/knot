'''TCP peers for tests that must run a zone operation between NOTIFY and its reply.'''

import select
import socket
import time
from contextlib import ExitStack, contextmanager
from subprocess import check_output

import dns.message
import dns.opcode
import dns.query
import dns.rcode

import dnstest.params as params
from dnstest.test import ServerPortIdx, Test
from dnstest.utils import compare, wait_for


class NotifyPeer:
    def __init__(self, listener, remote):
        self.listener = listener
        self.remote = remote
        self.address = f"{remote.addr}@{remote.port}"  # The listener does not move when a test edits the route.

    @contextmanager
    def delivery(self, serial, rcode=dns.rcode.NOERROR, edns=None, *, tls=None):
        with ExitStack() as stack:
            conn = stack.enter_context(self.listener.accept()[0])
            if tls is not None:
                context, certificate = tls
                conn.settimeout(5)
                conn = stack.enter_context(context.wrap_socket(conn, server_side=True))
                compare(conn.getpeercert(binary_form=True), certificate, 'client certificate', fatal=True)
            conn.setblocking(False)  # dnspython enforces its deadline after recv() would block.
            query, _ = dns.query.receive_tcp(conn, time.time() + 5)
            compare(query.opcode(), dns.opcode.NOTIFY, 'NOTIFY opcode', fatal=True)
            compare(query.answer[0][0].serial, serial, 'SOA sent to ' + self.remote.name, fatal=True)
            if edns is not None:
                compare(query.edns, edns, 'EDNS sent to ' + self.remote.name, fatal=True)
            yield query
            if rcode is not None:  # None models a transport failure, not a DNS refusal.
                response = dns.message.make_response(query)
                response.set_rcode(rcode)
                dns.query.send_tcp(conn, response, time.time() + 5)

    def answer(self, serial, rcode=dns.rcode.NOERROR, edns=None):
        with self.delivery(serial, rcode, edns):
            pass


@contextmanager
def notify_peers(test, server, zones, count, ddns=False, *, spares=0):
    '''Link ordered secondaries, followed by spares available for live route edits.'''
    server.conf_srv().remote_pool_limit = 0  # One request per connection.
    server.conf_srv().tcp_remote_io_timeout = 15000
    with ExitStack() as stack:
        peers = []
        for i in range(count + spares):
            remote = test.server('dummy')
            listener = stack.enter_context(remote.create_sock(socket.SOCK_STREAM))
            # Use the harness DNS port in a namespace; reserve an ephemeral one on shared loopback.
            port = test._gen_port(remote, ServerPortIdx.UDP) if params.namespaces else 0
            listener.bind((remote.addr, port))
            listener.listen()
            listener.settimeout(10)
            remote.port = listener.getsockname()[1]
            remote.fixed_port = True
            if i >= count:
                server.remotes.add(remote)
            else:
                test.link(zones, server, remote, ddns=ddns)
            peers.append(NotifyPeer(listener, remote))
        yield peers


@contextmanager
def notify_primary(count, *, spares=0, retry=None, file_sync=None):
    '''Single file-backed zone: reload and crash recovery start from the test's SOA.'''
    t = Test(address=4, tsig=False)
    server = t.server("knot")
    server.timer_db_sync = "immediate"
    zone, = t.zone_rnd(1, records=5, dnssec=False, serial=17)
    with notify_peers(t, server, [zone], count, spares=spares) as peers:
        cfg = server.conf_zone(zone)
        cfg.zonefile_load = "whole"
        cfg.journal_content = "none"
        cfg.notify_delay = 0
        if retry is not None:
            cfg.retry_min_interval = cfg.retry_max_interval = retry
        if file_sync is not None:
            cfg.zonefile_sync = file_sync
        t.start()
        try:
            yield server, zone, peers
        finally:
            t.end()


def wait_idle(server):
    cmd = [*server.ctl_cmd(), "status", "workers"]
    idle = "NOTIFY workers running: 0, NOTIFY workers pending: 0"
    wait_for(lambda: idle in check_output(cmd, text=True, timeout=5), "NOTIFY workers did not become idle")


def expect_ready(peers, expected, timeout, message):
    sockets, _, _ = select.select([p.listener for p in peers], [], [], timeout)
    ready = [p for p in peers if p.listener in sockets]
    compare([p.remote.name for p in ready], [p.remote.name for p in expected], message, fatal=True)


def expect_pass(peers, recipients, serial, timeout, message, rcode=dns.rcode.NOERROR):
    '''Check who goes first, then verify and answer every SOA in delivery order.'''
    expect_ready(peers, recipients[:1], timeout, message)
    for peer in recipients:
        peer.answer(serial, rcode)


def timer_backup(server, name, label):
    spec = f"{name} +zonefile +timers +backupdir {server.dir}/{label}"
    server.ctl("zone-backup " + spec, wait=True)
    return spec
