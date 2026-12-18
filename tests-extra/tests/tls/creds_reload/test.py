#!/usr/bin/env python3

'''Test of a pending TLS session surviving repeated credential reloads.'''

from dnstest.test import Test
from dnstest.utils import *
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import shutil
import socket
import ssl
import subprocess
from subprocess import DEVNULL
import time

t = Test(tls=True, tsig=True, quic=False) # TSIG needed to skip the default test ACL

master = t.server("knot")
client = t.server("dummy")
client.tsig = None # The client ACL is authenticated by cert-hostname only.
zone = t.zone("example.com.")

t.link(zone, master, client)
master.disable_notify = True

master.conf_srv().tcp_idle_timeout = 120
master.conf_srv().tcp_io_timeout = 10000

t.gen_ca()
master.gen_cert()
client.gen_cert()
client.cert_hostname = [client.name]

# Use a private copy of the CA file, which is changed later.
ca_orig = os.path.join(t.out_dir, "ca-cert.pem")
ca_file = os.path.join(master.dir, "ca-file.pem")
shutil.copy(ca_orig, ca_file)
master.ca_file = ca_file

def rotate_ca(idx):
    '''Make the CA file differ by appending a new unrelated CA.'''
    key = os.path.join(t.out_dir, f"extra-ca{idx}-key.pem")
    cert = os.path.join(t.out_dir, f"extra-ca{idx}-cert.pem")
    tpl = os.path.join(t.out_dir, f"extra-ca{idx}-tpl.info")
    subprocess.check_call(["certtool", "--generate-privkey", "--key-type", "ed25519",
                           "--outfile", key], stdout=DEVNULL, stderr=DEVNULL)
    with open(tpl, "w") as f:
        print(f"cn = \"Extra CA {idx}\"\nca\ncert_signing_key\nexpiration_days = 3650", file=f)
    subprocess.check_call(["certtool", "--generate-self-signed", "--load-privkey", key,
                           "--template", tpl, "--outfile", cert],
                          stdout=DEVNULL, stderr=DEVNULL)
    with open(ca_file, "w") as out:
        for src in [ca_orig, cert]:
            with open(src) as f:
                out.write(f.read())

def tls_connect(server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(ca_orig)
    ctx.load_cert_chain(client.cert_key_file[1], client.cert_key_file[0])
    ctx.set_alpn_protocols(["dot"])
    sock = socket.create_connection((server.addr, server.tls_port), timeout=20)
    return ctx.wrap_socket(sock, server_hostname=server.name)

def axfr(sock, zone_name):
    '''Return rcode of AXFR over the given session, None if no answer.'''
    q = dns.message.make_query(zone_name, dns.rdatatype.AXFR)
    try:
        dns.query.send_tcp(sock, q, time.time() + 20)
        soa_count = 0
        while soa_count < 2:
            resp, _ = dns.query.receive_tcp(sock, time.time() + 20,
                                             one_rr_per_rrset=True)
            if resp.rcode() != dns.rcode.NOERROR:
                return resp.rcode()
            soa_count += sum(1 for rr in resp.answer if rr.rdtype == dns.rdatatype.SOA)
        return dns.rcode.NOERROR
    except Exception as e:
        detail_log("AXFR failed: %s" % e)
        return None

def check_axfr(sock, msg):
    rcode = axfr(sock, zone[0].name)
    compare(dns.rcode.to_text(rcode) if rcode is not None else "NONE", "NOERROR", msg)

t.start()
master.zones_wait(zone)

# Control: a new session with a CA-signed client certificate is authorized.
with tls_connect(master) as sock:
    check_axfr(sock, "new session before reloads")

# Keep this session open over the reloads.
sock = tls_connect(master)
check_axfr(sock, "pending session before reloads")

for i in range(1, 3):
    rotate_ca(i)
    master.reload()
    if not master.running():
        set_err("SERVER CRASHED")
        break

# Verification of the client certificate uses the session's original credentials.
check_axfr(sock, "pending session after reloads")
sock.close()

# A new session works with the current credentials.
with tls_connect(master) as sock:
    check_axfr(sock, "new session after reloads")

t.end()
