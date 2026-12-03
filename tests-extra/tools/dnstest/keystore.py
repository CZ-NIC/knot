#!/usr/bin/env python3

import os
import re
import shutil
from subprocess import Popen, check_output
from dnstest.context import Context
from dnstest.server import Server
from dnstest.utils import *
from dnstest.random import SeededRandom

class Keystore(object):
    def __init__(self, id: str, ksk_only: bool = None, key_label: bool = None,
                 passwd = None, random_seed: int = None):
        self.id = id
        self.ksk_only = ksk_only
        self.key_label = key_label
        self.passwd = passwd
        if random_seed is None:
            raise ValueError("random_seed must be provided")
        self.random = SeededRandom(random_seed)

    def has_key(self, id: str):
        return id in self.keys()

class KeystorePEM(Keystore):
    def __init__(self, id: str, ksk_only: bool = None, key_label: bool = None,
                 passwd = None, server_default: Server = None, random_seed: int = None):
        super().__init__(id, ksk_only, key_label, passwd, random_seed)
        self.server = server_default

    def config(self):
        if self.server:
            return os.path.join(self.server.keydir, "keys")
        else:
            return os.path.join(Context().test.out_dir, f"{self.backend()}-{self.id}")

    def backend(self):
        return "pem"

    def password(self):
        return self.passwd

    def env(self):
        return { }

    def clear(self):
        shutil.rmtree(self.config())

    def keys(self):
        return [name.removesuffix('.pem') for name in os.listdir(self.config())]

class KeystoreRdb(Keystore):
    def __init__(self, id: str, ksk_only: bool = None, key_label: bool = None,
                 passwd = None, rdb: Redis = None, random_seed: int = None):
        super().__init__(id, ksk_only, key_label, passwd, random_seed)
        self.rdb = rdb

    def config(self):
        return None

    def backend(self):
        return "zonedb"

    def password(self):
        return self.passwd

    def env(self):
        return { }

    def clear(self):
        self.rdb.cli("FLUSHDB")
        self.rdb.cli("WAITOF", "1", "0", "10")

    def keys(self, raw_db_names: bool = False):
        PREFIX = b"k\x01\n\x01"
        txt = self.rdb.cli("--no-raw", "KEYS", PREFIX + b"*")
        names = [
            bytes(k, "utf-8").decode("unicode_escape")
            for k in re.findall(r'\d+\)\s+"(.*?)"', txt)
        ]
        if raw_db_names:
            return names
        else:
            return [n.removeprefix(PREFIX.decode("utf-8")) for n in names]

class KeystoreSoftHSM(Keystore):
    so_pin = "12345"

    def __init__(self, id: str, ksk_only: bool = None, key_label: bool = None,
                 token: str = "knot", passwd: str = "1234", so_path: str = None, random_seed: int = None):
        super().__init__(id, ksk_only, key_label, passwd, random_seed)
        self.so_path = so_path if so_path else "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"
        self.token = token
        self.dir = os.path.join(Context().test.out_dir, f"{self.backend()}-{self.id}")
        self.init()

    def config(self):
        return f"pkcs11:token={self.token};pin-value={self.passwd} {self.so_path}"

    def backend(self):
        return "pkcs11"

    def password(self):
        return None

    def config_file(self):
        return os.path.join(self.dir, "softhsm.conf")

    def env(self):
        return { "SOFTHSM2_CONF": self.config_file() }

    def clear(self):
        shutil.rmtree(os.path.join(self.dir, "tokens"))

    def keys(self):
        urls = check_output(['p11tool', '--list-token-urls'],
                            env=dict(os.environ, **self.env())).decode('ascii')
        url = ssearch(urls, r'(pkcs11:.*SoftHSM.*)')

        # In case of concurrent access to SoftHSM, p11tool may fail or crash. Retry then.
        MAX_TRIES = 3
        for tries in range(MAX_TRIES):
            try:
                output = check_output(['p11tool', '-d', '9999', '--login', '--set-pin', self.passwd, '--list-keys', url],
                                      env=dict(os.environ, **self.env()),
                                      stderr=open(Context().test.out_dir + "/p11tool.err", mode="a")).decode('ascii')

                return [key.removeprefix('ID: ').replace(":", "") for key in re.findall(r'(ID: .*)', output)]
            except CalledProcessError as e:
                # p11tool sets exit status to 2 if there aren't any keys in SoftHSM.
                if e.returncode == 2:
                    return []
                else:
                    if tries < MAX_TRIES - 1:
                        time.sleep(self.random.uniform(0.4, 1.0))

        raise Failed("'p11tool --list-keys' failed")

    def init(self, keystore=None):
        if not os.path.isdir(self.dir):
            os.makedirs(os.path.join(self.dir, "tokens"))
            with open(self.config_file(), "w") as conf_file:
                config = (
                    f"directories.tokendir = {self.dir}/tokens/\n"
                     "objectstore.backend = file\n"
                     "slots.removable = false\n"
                     "slots.mechanisms = ALL\n"
                     "log.level = INFO\n"
                )
                conf_file.write(config)

        if keystore:
            self.clear()
            shutil.copytree(os.path.join(keystore.dir, "tokens"), os.path.join(self.dir, "tokens"))
        else:
            init_process = Popen(
                ['softhsm2-util', '--init-token', '--free', f'--label={self.token}',
                 f'--pin={self.passwd}', f'--so-pin={self.so_pin}', f'--module={self.so_path}'],
                    stdout=open(os.path.join(self.dir, "stdout"), mode='a'),
                    stderr=open(os.path.join(self.dir, "stderr"), mode='a'),
                    env=dict(os.environ, **self.env()))
            init_process.wait()

    def link(self, server):
        server.softhsm_conf = self.config_file()
