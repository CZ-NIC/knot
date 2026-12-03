import functools
import logging
import secrets
import os
from random import Random

log = logging.getLogger(__name__)


class SeededRandom(Random):
    """Random number generator for tests with an extractable seed."""

    _call_depth = 0  # class-level default, so it exists during __init__

    def __init__(self, seed=None):
        if seed is None:
            seed = secrets.randbits(32)
        self.rand_string = []  # store the results of random calls for logging
        super().__init__(seed)
        self.test_seed = seed

    def get_seed(self):
        """Get the seed used to initialize this generator."""
        return self.test_seed

    def generate_seed(self):
        """Generate a new random seed and re-seed the generator."""
        return self.getrandbits(32)

    def __getattribute__(self, name):
        attr = super().__getattribute__(name)

        if name.startswith("_") or not callable(attr):
            return attr

        @functools.wraps(attr)
        def logged(*args, **kwargs):
            self._call_depth += 1
            try:
                result = attr(*args, **kwargs)
            finally:
                self._call_depth -= 1
            if self._call_depth == 0:  # only log what the caller invoked
                self.rand_string.append(result)
            return result

        return logged

def init_random(random_seed=None):
    if random_seed is None:
        random_seed = os.environ.get("KNOT_TEST_SEED")
    if random_seed is not None:
        random_seed = int(random_seed)
    return SeededRandom(random_seed)
