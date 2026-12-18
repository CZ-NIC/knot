#!/usr/bin/env python3
"""
Extract private (and public) keys from a SoftHSMv2 file-backed token store
and write them as PEM files.

This reimplements SoftHSMv2's on-disk object format and its SecureDataManager
decryption (RFC4880 PBE key derivation + AES-256-CBC), so it works even for
objects flagged CKA_SENSITIVE / CKA_EXTRACTABLE=false, which the PKCS#11 API
refuses to export. You must supply the user PIN of the token.

Supported key types: RSA, EC/ECDSA (prime256v1, secp384r1, secp521r1),
Edwards (ed25519, ed448). Only the file backend (objectstore.backend = file)
is supported.

Usage:
    python3 softhsm_extract_pem.py --pin 1234 --conf /path/to/softhsm.conf -o outdir
    python3 softhsm_extract_pem.py --pin 1234 --token-dir /path/to/tokens -o outdir
    SOFTHSM2_CONF=... python3 softhsm_extract_pem.py --pin 1234 -o outdir

Private keys are written as "<key-id>.pem" (unencrypted PKCS#8); with --pubkeys
public keys are written as "<key-id>.pub.pem". <key-id> is the hex CKA_ID the
key had in the HSM, which is also the key id Knot used for a PKCS#11 keystore.

Importing the keys into Knot DNS
--------------------------------
Knot derives key ids differently per keystore backend, so there are two paths:

1. Preserve the original key id (recommended when migrating an existing zone's
   keys PKCS#11 -> file, so the KASP timing/state records still match).
   Knot's "pem" keystore reads keys straight from "<dir>/<key-id>.pem" using the
   id already stored in its KASP DB; it does NOT recompute the id on read. So
   just drop the extracted files into the keystore directory -- do NOT use
   "keymgr import-pem" (that would assign a new, content-derived id):

       cp <key-id>.pem /path/to/knot/keys/        # keystore dir, pem backend

   Configure the keystore (knot.conf):

       keystore:
         - id: keys
           backend: pem
           config: "/path/to/knot/keys"

2. Let Knot assign its own file-keystore id (SHA-1 of the public key). Use this
   when the key is new to Knot and you don't need to keep a specific id:

       keymgr -c knot.conf <zone> import-pem <key-id>.pem

   The resulting key id will differ from the original PKCS#11 (CKA_ID) value;
   that is expected, not a corruption of the key.

Needs: cryptography (pip install cryptography).
"""
import argparse
import hashlib
import os
import struct
import sys

# ---- SoftHSM on-disk object format -----------------------------------------
# All integers are 8-byte big-endian. Every object file (token.object too)
# begins with a u64 "generation" counter, followed by a sequence of attributes:
#   <attrType:u64> <storageKind:u64> <value>
#   storageKind 1 = boolean  -> 1 byte (0x00/0xff)
#   storageKind 2 = ulong    -> u64
#   storageKind 3 = bytestr  -> <len:u64> <len bytes>
#   storageKind 4 = attrmap  -> <byteLen:u64> then byteLen bytes of nested
#                               <type:u64><kind:u64><value> records
#   storageKind 5 = mechset  -> <count:u64> then count * u64
# (matches SoftHSMv2 ObjectFile.cpp / softhsm2-dump-file.cpp)

BOOLEAN_ATTR, ULONG_ATTR, BYTESTR_ATTR, ATTRMAP_ATTR, MECHSET_ATTR = 1, 2, 3, 4, 5

# PKCS#11 attribute types we care about
CKA_CLASS        = 0x00000000
CKA_TOKEN        = 0x00000001
CKA_LABEL        = 0x00000003
CKA_KEY_TYPE     = 0x00000100
CKA_ID           = 0x00000102
CKA_VALUE        = 0x00000011
CKA_MODULUS      = 0x00000120
CKA_PUBLIC_EXP   = 0x00000122
CKA_PRIVATE_EXP  = 0x00000123
CKA_PRIME_1      = 0x00000124
CKA_PRIME_2      = 0x00000125
CKA_EXPONENT_1   = 0x00000126
CKA_EXPONENT_2   = 0x00000127
CKA_COEFFICIENT  = 0x00000128
CKA_EC_PARAMS    = 0x00000180
CKA_EC_POINT     = 0x00000181

# SoftHSM vendor attributes holding the wrapped master key (in token.object)
CKA_VENDOR_SOFTHSM = 0x80005348
CKA_OS_SOPIN   = CKA_VENDOR_SOFTHSM + 4   # 0x8000534C
CKA_OS_USERPIN = CKA_VENDOR_SOFTHSM + 5   # 0x8000534D

# CKO_* object classes
CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKO_SECRET_KEY = 2, 3, 4
# CKK_* key types
CKK_RSA, CKK_EC, CKK_EC_EDWARDS = 0x00, 0x03, 0x40

PBE_ITERATION_BASE_COUNT = 1500
MAGIC = b"RJR"


class Reader:
    def __init__(self, data):
        self.d = data
        self.p = 0

    def eof(self):
        return self.p >= len(self.d)

    def u64(self):
        if self.p + 8 > len(self.d):
            raise EOFError
        v = struct.unpack(">Q", self.d[self.p:self.p + 8])[0]
        self.p += 8
        return v

    def byte(self):
        v = self.d[self.p]
        self.p += 1
        return v

    def raw(self, n):
        v = self.d[self.p:self.p + n]
        self.p += n
        return v


def _read_record(r):
    atype = r.u64()
    kind = r.u64()
    if kind == BOOLEAN_ATTR:
        return atype, (r.byte() != 0)
    if kind == ULONG_ATTR:
        return atype, r.u64()
    if kind == BYTESTR_ATTR:
        return atype, r.raw(r.u64())
    if kind == ATTRMAP_ATTR:
        blen = r.u64()
        sub = Reader(r.raw(blen))
        m = {}
        while not sub.eof():
            st, sv = _read_record(sub)
            m[st] = sv
        return atype, m
    if kind == MECHSET_ATTR:
        n = r.u64()
        return atype, [r.u64() for _ in range(n)]
    raise ValueError("unknown storage kind %d" % kind)


def parse_object(data):
    """Return dict {attrType: value}. bool->bool, ulong->int, bytestr->bytes,
    attrmap->dict, mechset->list."""
    r = Reader(data)
    r.u64()  # generation counter (ignored)
    attrs = {}
    while not r.eof():
        atype, val = _read_record(r)
        attrs[atype] = val
    return attrs


# ---- SecureDataManager crypto ----------------------------------------------
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding


def pbe_derive_key(password: bytes, salt: bytes) -> bytes:
    iters = PBE_ITERATION_BASE_COUNT + salt[-1]
    h = hashlib.sha256(salt + password).digest()
    for _ in range(iters - 1):
        h = hashlib.sha256(h).digest()
    return h  # 32 bytes, AES-256 key


def aes_cbc_decrypt(key: bytes, iv: bytes, ct: bytes, unpad=True) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    pt = dec.update(ct) + dec.finalize()
    if unpad:
        unp = padding.PKCS7(128).unpadder()
        pt = unp.update(pt) + unp.finalize()
    return pt


def unlock_master_key(pin_blob: bytes, pin: bytes) -> bytes:
    salt = pin_blob[0:8]
    iv = pin_blob[8:24]
    ct = pin_blob[24:]
    pbe = pbe_derive_key(pin, salt)
    pt = aes_cbc_decrypt(pbe, iv, ct)
    if pt[0:3] != MAGIC:
        raise ValueError("wrong PIN (magic mismatch)")
    key = pt[3:]
    if len(key) != 32:
        raise ValueError("unexpected master key length %d" % len(key))
    return key


def decrypt_attr(master: bytes, blob: bytes) -> bytes:
    if len(blob) == 0:
        return b""
    iv = blob[0:16]
    ct = blob[16:]
    return aes_cbc_decrypt(master, iv, ct)


# ---- Key reconstruction -----------------------------------------------------
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
from cryptography.hazmat.primitives import serialization

# DER-encoded OIDs found in CKA_EC_PARAMS -> cryptography curve / handler
EC_CURVES = {
    bytes.fromhex("06082a8648ce3d030107"): ("ecdsa", ec.SECP256R1()),   # prime256v1
    bytes.fromhex("06052b81040022"):       ("ecdsa", ec.SECP384R1()),   # secp384r1
    bytes.fromhex("06052b81040023"):       ("ecdsa", ec.SECP521R1()),   # secp521r1
    bytes.fromhex("06032b6570"):           ("ed25519", None),           # Ed25519 OID
    bytes.fromhex("06032b6571"):           ("ed448", None),             # Ed448 OID
    b"\x13\x0cedwards25519":               ("ed25519", None),           # printable name
    b"\x13\x0aedwards448":                 ("ed448", None),
}


def int_from_bytes(b):
    return int.from_bytes(b, "big")


def plaintext_view(attrs, master):
    """Return attrs with every non-empty byte-string decrypted when the object
    is private. SoftHSM encrypts ONLY byte-string attributes, and only when
    CKA_PRIVATE is true; bools/ulongs/mechsets/maps are stored in the clear."""
    is_private = bool(attrs.get(0x00000002, False))  # CKA_PRIVATE
    if not is_private:
        return attrs
    out = {}
    for t, v in attrs.items():
        if isinstance(v, (bytes, bytearray)) and len(v) > 0:
            out[t] = decrypt_attr(master, bytes(v))
        else:
            out[t] = v
    return out


def build_private_key(attrs, master):
    a = plaintext_view(attrs, master)
    ktype = a.get(CKA_KEY_TYPE)
    if ktype == CKK_RSA:
        n = int_from_bytes(a[CKA_MODULUS])
        e = int_from_bytes(a[CKA_PUBLIC_EXP])
        d = int_from_bytes(a[CKA_PRIVATE_EXP])
        p = int_from_bytes(a[CKA_PRIME_1])
        q = int_from_bytes(a[CKA_PRIME_2])
        dmp1 = int_from_bytes(a[CKA_EXPONENT_1])
        dmq1 = int_from_bytes(a[CKA_EXPONENT_2])
        iqmp = int_from_bytes(a[CKA_COEFFICIENT])
        pub = rsa.RSAPublicNumbers(e, n)
        return rsa.RSAPrivateNumbers(p, q, d, dmp1, dmq1, iqmp, pub).private_key()

    if ktype in (CKK_EC, CKK_EC_EDWARDS):
        params = bytes(a.get(CKA_EC_PARAMS, b""))
        kind, curve = EC_CURVES.get(params, (None, None))
        secret = a[CKA_VALUE]
        if kind == "ecdsa":
            return ec.derive_private_key(int_from_bytes(secret), curve)
        if kind == "ed25519":
            return ed25519.Ed25519PrivateKey.from_private_bytes(secret)
        if kind == "ed448":
            return ed448.Ed448PrivateKey.from_private_bytes(secret)
        raise ValueError("unsupported EC params: %s" % params.hex())

    raise ValueError("unsupported key type: %r" % ktype)


def build_public_key(attrs, master=None):
    a = plaintext_view(attrs, master) if master is not None else attrs
    ktype = a.get(CKA_KEY_TYPE)
    if ktype == CKK_RSA:
        n = int_from_bytes(a[CKA_MODULUS])
        e = int_from_bytes(a[CKA_PUBLIC_EXP])
        return rsa.RSAPublicNumbers(e, n).public_key()
    if ktype in (CKK_EC, CKK_EC_EDWARDS):
        params = bytes(a.get(CKA_EC_PARAMS, b""))
        kind, curve = EC_CURVES.get(params, (None, None))
        point = _unwrap_der_octet_string(a[CKA_EC_POINT])
        if kind == "ecdsa":
            return ec.EllipticCurvePublicKey.from_encoded_point(curve, point)
        if kind == "ed25519":
            return ed25519.Ed25519PublicKey.from_public_bytes(point)
        if kind == "ed448":
            return ed448.Ed448PublicKey.from_public_bytes(point)
    raise ValueError("unsupported public key type: %r" % ktype)


def _unwrap_der_octet_string(b):
    if len(b) >= 2 and b[0] == 0x04:
        ln = b[1]
        if ln & 0x80:
            nbytes = ln & 0x7f
            ln = int_from_bytes(b[2:2 + nbytes])
            return b[2 + nbytes:2 + nbytes + ln]
        return b[2:2 + ln]
    return b


# ---- Store discovery --------------------------------------------------------
def token_dir_from_conf(conf_path):
    with open(conf_path) as f:
        for line in f:
            line = line.strip()
            if line.startswith("directories.tokendir"):
                return line.split("=", 1)[1].strip()
    return None


def find_token_dir(args):
    if args.token_dir:
        return args.token_dir
    conf = args.conf or os.environ.get("SOFTHSM2_CONF")
    if conf and os.path.isfile(conf):
        td = token_dir_from_conf(conf)
        if td:
            return td
    raise SystemExit("error: specify --token-dir, --conf, or set SOFTHSM2_CONF")


def load_token(token_path):
    """Return (master_key_blobs dict, [object attrs...]) for one token dir."""
    objs = []
    token_obj = os.path.join(token_path, "token.object")
    pin_blobs = {}
    if os.path.isfile(token_obj):
        with open(token_obj, "rb") as f:
            tattrs = parse_object(f.read())
        pin_blobs = {
            "user": tattrs.get(CKA_OS_USERPIN),
            "so": tattrs.get(CKA_OS_SOPIN),
        }
    for name in sorted(os.listdir(token_path)):
        if not name.endswith(".object") or name == "token.object":
            continue
        with open(os.path.join(token_path, name), "rb") as f:
            try:
                objs.append((name, parse_object(f.read())))
            except Exception as e:
                sys.stderr.write("warning: skipping %s: %s\n" % (name, e))
    return pin_blobs, objs


def safe_name(attrs):
    kid = attrs.get(CKA_ID, b"")
    label = attrs.get(CKA_LABEL, b"")
    base = ""
    if label:
        try:
            base = label.decode().strip()
        except Exception:
            base = ""
    if kid:
        h = kid.hex()
        base = (base + "_" + h) if base else h
    return base or "key"


def main():
    ap = argparse.ArgumentParser(description="Export SoftHSMv2 keys as PEM.")
    ap.add_argument("--pin", required=True, help="user PIN of the token")
    ap.add_argument("--conf", help="softhsm.conf (else $SOFTHSM2_CONF)")
    ap.add_argument("--token-dir", help="tokens/ directory (overrides conf)")
    ap.add_argument("-o", "--outdir", default=".", help="output directory")
    ap.add_argument("--pubkeys", action="store_true",
                    help="also write public keys")
    args = ap.parse_args()

    token_root = find_token_dir(args)
    if not os.path.isdir(token_root):
        raise SystemExit("error: token dir not found: %s" % token_root)
    os.makedirs(args.outdir, exist_ok=True)
    pin = args.pin.encode()

    # each subdirectory of tokens/ is one token
    token_dirs = [os.path.join(token_root, d) for d in os.listdir(token_root)
                  if os.path.isdir(os.path.join(token_root, d))]
    if not token_dirs:
        raise SystemExit("error: no token subdirectories in %s" % token_root)

    total = 0
    for tdir in sorted(token_dirs):
        pin_blobs, objs = load_token(tdir)
        if not pin_blobs.get("user"):
            sys.stderr.write("warning: no userPIN blob in %s; skipping\n" % tdir)
            continue
        try:
            master = unlock_master_key(pin_blobs["user"], pin)
        except Exception as e:
            sys.stderr.write("error: cannot unlock %s: %s\n" % (tdir, e))
            continue

        for name, attrs in objs:
            cls = attrs.get(CKA_CLASS)
            try:
                if cls == CKO_PRIVATE_KEY:
                    key = build_private_key(attrs, master)
                    pem = key.private_bytes(
                        serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    )
                    fn = os.path.join(args.outdir,
                                      safe_name(plaintext_view(attrs, master))
                                      + ".pem")
                    with open(fn, "wb") as f:
                        f.write(pem)
                    os.chmod(fn, 0o600)
                    print("wrote private key: %s" % fn)
                    total += 1
                elif cls == CKO_PUBLIC_KEY and args.pubkeys:
                    key = build_public_key(attrs)
                    pem = key.public_bytes(
                        serialization.Encoding.PEM,
                        serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    fn = os.path.join(args.outdir, safe_name(attrs) + ".pub.pem")
                    with open(fn, "wb") as f:
                        f.write(pem)
                    print("wrote public key:  %s" % fn)
                    total += 1
            except Exception as e:
                sys.stderr.write("error: object %s: %s\n" % (name, e))

    if total == 0:
        sys.stderr.write("no keys written\n")
        sys.exit(1)
    print("done: %d key(s)" % total)


if __name__ == "__main__":
    main()
