#!/usr/bin/env python3

import os
import random
import secrets
import sys

_SEED_ATTR = "_knot_test_seed"

def init_seed() -> int:
    existing = getattr(sys, _SEED_ATTR, None)
    if existing is not None:
        return existing

    env = os.environ.get("KNOT_TEST_SEED")
    seed = int(env) if env is not None else secrets.randbits(32)
    random.seed(seed)

    setattr(sys, _SEED_ATTR, seed)
    return seed

init_seed()
