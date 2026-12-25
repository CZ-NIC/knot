#!/usr/bin/env python3

'''Test of asynchronous query processing. Queries are suspended by the delay module.'''

import dns.message
import dns.query
import dns.rcode
import psutil
import socket
import ssl
import struct
import time
from dnstest.module import ModDelay
from dnstest.test import Test
from dnstest.utils import *

STAGE_DELAY = 200                     # Delay of a slow query in each stage [ms].
QUERY_DELAY = 6 * STAGE_DELAY / 1000  # Total delay of a slow query [s].
MAX_REQS = 32                         # Maximum number of queries processed at once.

class Client(object):
    '''Client which doesn't wait for the response after sending a query.'''

    def __init__(self, server, proto):
        self.server = server
        self.udp = (proto == Proto.UDP)
        self.queries = list()

        self.sock = server.create_sock(socket.SOCK_DGRAM if self.udp else socket.SOCK_STREAM)
        self.sock.settimeout(30)
        self.sock.connect((server.addr, server.tls_port if proto == Proto.TLS else server.port))
        if proto == Proto.TLS:
            # The server waits for a query after the handshake, so send it immediately!
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.sock = ctx.wrap_socket(self.sock)

    def send(self, qname, rtype, tsig=False, garbage=b""):
        query = dns.message.make_query(qname, rtype)
        if tsig:
            key = self.server.tsig_test.key_params
            query.use_tsig(key["keyring"], key["keyname"], algorithm=key["keyalgorithm"])
        wire = query.to_wire() + garbage
        self.sock.sendall(wire if self.udp else struct.pack("!H", len(wire)) + wire)
        self.queries.append(query)

    def receive(self, rcode="NOERROR"):
        query = self.queries.pop(0)
        params = { "keyring": query.keyring, "request_mac": query.mac }
        try:
            if self.udp:
                resp = dns.message.from_wire(self.sock.recv(65535), **params)
            else:
                resp, _ = dns.query.receive_tcp(self.sock, **params)
        except (OSError, EOFError) as e:
            raise Failed("No response from server='%s' (%s)" % (self.server.name, e))
        isset(query.is_response(resp), "MATCHING RESPONSE")
        compare(resp.had_tsig, bool(query.keyring), "SIGNED RESPONSE")
        compare(dns.rcode.to_text(resp.rcode()), rcode, "RCODE")
        return resp

    def reset(self):
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.sock.close()

def cpu_time(server):
    times = psutil.Process(server.proc.pid).cpu_times()
    return times.user + times.system

def barrier():
    '''Query the fast zone. All previous queries are suspended when it's answered.'''

    for udp in [True, False]:
        resp = knot.dig(fast[0].name, "SOA", udp=udp)
        resp.check(rcode="NOERROR")

def suspend(zone, signed=True):
    '''Return clients whose queries are suspended. Only signed transfers are allowed.'''

    clients = list()

    # Canceled queries, the server can reuse their sockets for the next clients.
    for proto in [Proto.TCP, Proto.TLS]:
        client = Client(knot, proto)
        client.send(zone.name, "TXT")
        clients.append(client)
    barrier()
    while clients:
        clients.pop().reset()

    # NODATA answers need the zone contents also in later stages.
    for proto in [Proto.UDP, Proto.TCP, Proto.TLS]:
        queries = [("TXT", False)]
        if signed:
            queries.append(("TXT", True))
            if proto != Proto.UDP:
                queries.append(("AXFR", True))
        for rtype, tsig in queries:
            client = Client(knot, proto)
            client.send(zone.name, rtype, tsig=tsig)
            clients.append(client)
    barrier()

    return clients

def check_suspended(clients, serial):
    '''Check that the queries are answered from the original zone contents.'''

    for client in clients:
        resp = client.receive()
        soa = (resp.answer + resp.authority)[0]
        compare(soa[0].serial, serial, "SERIAL")

t = Test(stress=False, tsig=True, tls=True)

ModDelay.check()

master = t.server("knot")
slave = t.server("knot")
zones = t.zone("flags.") + t.zone_rnd(1, dnssec=False, records=3000)
t.link(zones, master, slave, ddns=True, ixfr=True)
master.dnssec(zones[0]).enable = True

# The slave suspends each query in all stages, but only for a short time.
slave.add_module(None, ModDelay(delay=2, all_stages=True))
slave.add_module(zones[0], ModDelay(delay=2, all_stages=True))

knot = t.server("knot")
fast = t.zone("example.")
slow = t.zone("example.com.") + t.zone("records.")
t.link(fast + slow, knot)

knot.conf_srv().udp_workers = 1
knot.conf_srv().tcp_workers = 1
knot.conf_srv().udp_async_req = MAX_REQS
knot.conf_srv().tcp_async_req = MAX_REQS
knot.conf_srv().tcp_idle_timeout = 60

knot.add_module(None, ModDelay(delay=1, threads=1))
for zone in slow:
    knot.add_module(zone, ModDelay(delay=STAGE_DELAY, threads=1, all_stages=True))

t.start()

serials = slave.zones_wait(zones)
knot.zones_wait(fast + slow, use_ctl=True)

# Suspended queries have the same answers as usual.
for qname, rtype in [("flags.", "SOA"),
                     ("flags.", "ANY"),
                     ("dns1.flags.", "TXT"),            # NODATA
                     ("nxdomain.flags.", "A"),          # NXDOMAIN
                     ("another.world.", "A"),           # REFUSED
                     ("ns.sub.flags.", "A"),            # Referral
                     ("ds-sub.flags.", "DS"),
                     ("mx-additional.flags.", "MX"),
                     ("a.wildcard.flags.", "A"),
                     ("a.wildcard-cname.flags.", "A"),
                     ("cname-dname.flags.", "A"),
                     ("d.dname.flags.", "A"),
                     ("ab.flags.", "A")]:               # CNAME loop
    for udp in [True, False]:
        resp = slave.dig(qname, rtype, udp=udp, dnssec=True)
        resp.cmp(master, additional=True)

# Malformed queries can be suspended too.
for proto in [Proto.UDP, Proto.TCP, Proto.TLS]:
    client = Client(slave, proto)
    client.send("flags.", "SOA", garbage=b"\x00")
    client.receive(rcode="FORMERR")

# The slave forwards an update, gets a notification, and transfers the zone.
up = slave.update(zones[0])
up.add("ddns", 3600, "A", "192.0.2.42")
up.send()
slave.zone_wait(zones[0], serials[zones[0].name])
resp = slave.dig("ddns.flags.", "A")
resp.check(rcode="NOERROR", rdata="192.0.2.42")

t.xfr_diff(master, slave, zones)
t.xfr_diff(master, slave, [zones[0]], serials)

# Suspended queries neither block nor overload the worker, even if there are
# more queries than the limit and some of them come before the previous answer.
begin = time.monotonic()
cpu_begin = cpu_time(knot)

clients = list()
count = 0
for proto, client_count, query_count in [(Proto.TLS, MAX_REQS, 2),
                                         (Proto.TCP, MAX_REQS, 2),
                                         (Proto.UDP, 2 * MAX_REQS, 1)]:
    for _ in range(client_count):
        client = Client(knot, proto)
        for i in range(query_count):
            client.send("dns%i.example.com." % (i + 1), "A")
        clients.append(client)
        count += query_count

for client in clients:
    while client.queries:
        client.receive()

duration = time.monotonic() - begin
cpu = cpu_time(knot) - cpu_begin
detail_log("%i queries, duration %.2f s, CPU time %.2f s" % (count, duration, cpu))
isset(duration > QUERY_DELAY, "DELAYED PROCESSING")
isset(duration < count * QUERY_DELAY / 10, "CONCURRENT PROCESSING")
if not knot.valgrind:
    isset(cpu < duration / 2, "NO BUSY WAITING")

# Suspended queries survive a zone file reload.
serial = knot.zone_wait(slow[0], use_ctl=True)
clients = suspend(slow[0])
knot.update_zonefile(slow[0], random=True)
knot.ctl("zone-reload %s" % slow[0].name, wait=True)
check_suspended(clients, serial)

# Suspended queries survive a zone update. A transfer would block freeing of the old contents.
serial = knot.zone_wait(slow[0], serial, use_ctl=True)
clients = suspend(slow[0], signed=False)
up = knot.update(slow[0])
up.add("ddns", 3600, "A", "192.0.2.42")
up.send()
check_suspended(clients, serial)

# Suspended queries survive a configuration reload.
serial = knot.zone_wait(slow[0], serial, use_ctl=True)
clients = suspend(slow[0])
knot.ctl("reload")
check_suspended(clients, serial)

# Suspended queries survive a zone removal. Signed queries aren't allowed without the ACL.
clients = suspend(slow[1], signed=False)
knot.zones.pop(slow[1].name)
knot.gen_confile()
knot.ctl("reload")
check_suspended(clients, slow[1].get_soa_serial())
resp = knot.dig(slow[1].name, "SOA")
resp.check(rcode="REFUSED")

# Suspended queries are answered before the server stops.
clients = suspend(slow[0])
knot.stop()
compare(knot.proc.returncode, 0, "EXIT CODE")
check_suspended(clients, serial)

t.end()
