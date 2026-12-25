#!/usr/bin/env python3

'''Test of queries pipelined over TLS, including DDNS in progress and 0-RTT.'''

import os
import socket
import ssl
import struct
import subprocess
import dns.message
import dns.rcode
import dns.update
from dnstest.test import Test
from dnstest.utils import *

ZONE = "example.com."
IDLE = 3 # TCP idle timeout

def query(msg_id):
    msg = dns.message.make_query(ZONE, "SOA")
    msg.id = msg_id
    return msg.to_wire(prepend_length=True)

def update(msg_id, owner):
    msg = dns.update.Update(ZONE)
    msg.add(owner, 60, "A", "192.0.2.1")
    msg.id = msg_id
    return msg.to_wire(prepend_length=True)

def connect(server):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(socket.create_connection((server.addr, server.tls_port), 10))

def split(data):
    '''Split received data to DNS messages'''
    msgs = []
    while len(data) >= 2:
        size = struct.unpack("!H", data[:2])[0]
        if len(data) < 2 + size:
            break
        msgs.append(dns.message.from_wire(data[2:2 + size]))
        data = data[2 + size:]
    return msgs

def check_msgs(msgs, count, name):
    compare([m.id for m in msgs], list(range(count)), "%s, answers" % name)
    compare([m.rcode() for m in msgs], [dns.rcode.NOERROR] * len(msgs), "%s, rcodes" % name)

def check(sock, count, name, *records):
    '''Send each item of records as a TLS record and check the answers'''
    data = b""
    try:
        for record in records:
            sock.sendall(record)
        while len(split(data)) < count:
            part = sock.recv(65535)
            if not part:
                break
            data += part
    except OSError as e: # Including timeout.
        detail_log("%s: %s" % (name, e))
    check_msgs(split(data), count, name)

def openssl(server, session, early_data=None):
    '''Send a query (gets the session ticket) or early data, return the received data'''
    cmd = ["openssl", "s_client", "-connect", "%s:%i" % (server.addr, server.tls_port),
           "-tls1_3", "-quiet", "-noservername"]
    if early_data is None:
        cmd += ["-sess_out", session]
    else:
        cmd += ["-sess_in", session, "-early_data", early_data]
    with open(os.path.join(t.out_dir, "openssl.err"), "a") as errf:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errf)
        if early_data is None:
            proc.stdin.write(query(0))
            proc.stdin.flush()
        t.sleep(2)
        proc.terminate()
        return proc.communicate()[0]

t = Test(address=4, tls=True, tsig=False)

master = t.server("knot")
zone = t.zone(ZONE)
t.link(zone, master)

master.conf_srv().tcp_idle_timeout = IDLE
master.conf_srv().tcp_workers = 1

t.start()
master.zone_wait(zone)

# More queries in one TLS record.
with connect(master) as sock:
    check(sock, 100, "one record", b"".join(query(i) for i in range(100)))

# The last query is split between two TLS records.
with connect(master) as sock:
    data = query(0) + query(1)
    sock.sendall(data[:-10])
    t.sleep(0.1)
    check(sock, 2, "split query", data[-10:])

# Queries following DDNS in the same TLS record, or sent while it's in progress.
for i in range(5):
    with connect(master) as sock:
        check(sock, 3, "DDNS, same record", update(0, "same%i" % i) + query(1) + query(2))
    with connect(master) as sock:
        check(sock, 2, "DDNS, next record", update(0, "next%i" % i), query(1))

# DDNS in progress for longer than the idle timeout.
master.ctl("zone-freeze %s" % ZONE, wait=True)
with connect(master) as sock:
    sock.sendall(update(0, "frozen"))
    t.sleep(IDLE + 3) # Including the sweep interval.

    # If the connection was closed, one of these gets its file descriptor.
    others = [socket.create_connection((master.addr, master.port), 10) for _ in range(5)]
    t.sleep(0.5)

    master.ctl("zone-thaw %s" % ZONE)
    check(sock, 1, "frozen DDNS")
    check(sock, 1, "query after frozen DDNS", query(0))

    for other in others:
        other.settimeout(0.2)
        try:
            compare(other.recv(65535), b"", "data for another client")
        except socket.timeout:
            pass
        other.close()

# More queries in 0-RTT data.
session = os.path.join(t.out_dir, "session")
early_data = os.path.join(t.out_dir, "early_data")
with open(early_data, "wb") as f:
    f.write(query(0) + query(1) + query(2))
check_msgs(split(openssl(master, session)), 1, "session ticket")
check_msgs(split(openssl(master, session, early_data)), 3, "0-RTT")

t.end()
