#!/usr/bin/env python3

'''A refusal under the previous client certificate leaves the new credentials owed.'''

import ssl
import subprocess
from pathlib import Path

import dns.rcode
from dnstest.notify import expect_ready, notify_peers, wait_idle
from dnstest.test import Test

t = Test(address=4, tsig=False, tls=True)
s = t.server("knot")
s.timer_db_sync = "immediate"
z, = t.zone_rnd(1, records=5, dnssec=False, serial=17)
cfg = s.conf_zone(z)
cfg.zonefile_load = "whole"
cfg.journal_content = "none"
cfg.notify_delay = 0

t.gen_ca()
s.use_default_cert_key()
key, peer_cert, _, _ = s.cert_key_file
ca = Path(t.out_dir) / "ca-cert.pem"
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(peer_cert, key)
ctx.load_verify_locations(cafile=ca)
ctx.verify_mode = ssl.CERT_REQUIRED
ctx.num_tickets = 0  # Inspect the client certificate on a fresh handshake after each policy edit.
ctx.set_alpn_protocols(["dot"])


def issue(name):
    # Reissue on the SAME key: comparing public-key pins doesn't suffice.
    cert = Path(s.dir) / (name + ".pem")
    template = cert.with_suffix(".info")
    template.write_text(f'cn = "{name}"\ntls_www_client\nexpiration_days = 7\n')
    subprocess.run(["certtool", "--generate-certificate", "--no-text", "--load-privkey", key,
                    "--load-ca-certificate", ca, "--load-ca-privkey", ca.with_name("ca-key.pem"),
                    "--template", template, "--outfile", cert], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert


def rotate(cert):
    s.ctl_configure(f"conf-set server.cert-file {cert}")
    s.cert_key_file = (key, str(cert), None, None)
    s.gen_confile()  # Match the live policy on a cold start.


old, new = (issue(name) for name in ("old", "new"))
s.cert_key_file = (key, str(old), None, None)
with notify_peers(t, s, [z], 2) as peers:
    secure, gate = peers
    secure.remote.tls_port = secure.remote.port

    def delivery(cert, rcode=dns.rcode.NOERROR):
        return secure.delivery(17, rcode, tls=(ctx, ssl.PEM_cert_to_DER_cert(cert.read_text().strip())))

    t.start()
    try:
        with delivery(old, dns.rcode.REFUSED):
            pass
        gate.answer(17)
        wait_idle(s)
        s.ctl("zone-notify " + z.name)
        with delivery(old, dns.rcode.REFUSED):
            pass
        with gate.delivery(17):
            rotate(new)

        expect_ready(peers, [secure], 5, "delivery with the new client identity is owed")
        with delivery(new):
            pass
        gate.answer(17)
        wait_idle(s)
        s.crash()
        s.start()
        s.zone_wait(z, 17, equal=True, greater=False)
        expect_ready(peers, [], 2, "the corrected credentials are covered after restart")
    finally:
        t.end()
