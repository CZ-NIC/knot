#!/usr/bin/env python3

import time
import socket
import multiprocessing
import dns.message
import dns.query
import dnstest.server
from dnstest.random import SeededRandom

class Inquirer:

    def __init__(self, random_seed=None):
        self.proc = None
        self.active = False
        if random_seed is None:
            raise ValueError("random_seed must be provided")
        self.random = SeededRandom(random_seed)

    def start(self, *args):
        self.proc = multiprocessing.Process(target=self._query, args=args)
        self.active = True
        self.proc.start()

    # queries=list(list(name, type),...)
    def _query(self, server, queries=None, sleep=0.05):
        _tcp = self.random.choice([True, False])
        _malformed = self.random.choices([True, False], cum_weights=[25, 100], k=1)[0]
        _queries = list()

        if queries:
            for q in queries:
                query = dns.message.make_query(q[0], q[1], "IN")
                query.want_dnssec()
                _queries.append(query)
        else:
            for z in self.random.sample(list(server.zones), min(len(server.zones), 2)):
                query = dns.message.make_query(z, "SOA", "IN")
                query.want_dnssec()
                _queries.append(query)

        while self.active:
            _port = server.query_port()
            try:
                for q in _queries:
                    if _tcp:
                        dns.query.tcp(q, server.addr, port=_port,
                                      timeout=0.05)
                    elif _malformed:
                        wiretrunc = q.to_wire()[0:10]
                        af = socket.AF_INET6 if ":" in str(server.addr) else socket.AF_INET
                        sock = socket.socket(af, socket.SOCK_DGRAM)
                        sock.sendto(wiretrunc, (server.addr, _port))
                    else:
                        dns.query.udp(q, server.addr, port=_port,
                                      timeout=0.02)
            except:
                pass

            time.sleep(sleep)

    def stop(self):
        self.active = False
        if self.proc:
            self.proc.terminate()
            self.proc = None
