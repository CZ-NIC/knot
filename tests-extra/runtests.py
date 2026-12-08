#!/usr/bin/env python3

import argparse
import datetime
import importlib
import importlib.util
import logging
import multiprocessing
import os
import re
import sys
import tempfile
import time
import traceback
import enum
import subprocess
import ctypes
import json
import secrets

current_dir = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(current_dir, "tools"))
from dnstest.context import Context
import dnstest.params as params
import dnstest.syscalls
import dnstest.utils

class CaseRes(enum.IntEnum):
    OK = 0
    FAILED = 1
    SKIPPED = 2

TESTS_DIR = "tests"

ROOT_SERVERS = """
198.41.0.4           a.root-servers.net.
2001:503:ba3e::2:30  a.root-servers.net.
170.247.170.2        b.root-servers.net.
2801:1b8:10::b       b.root-servers.net.
192.33.4.12          c.root-servers.net.
2001:500:2::c        c.root-servers.net.
199.7.91.13          d.root-servers.net.
2001:500:2d::d       d.root-servers.net.
"""

LIBC = None

log = None
outs_dir = None

class ColorFormatter(logging.Formatter):
    COLORS = {
        "OK": "\033[32m",
        "SKIPPED": "\033[33m",
        "MISSING": "\033[33m",
        "FAILED": "\033[1;31m",
        "EXCEPTION": "\033[31m",
        "INTERRUPTED": "\033[31m",
        "SUCCESS": "\033[32m",
    }
    DIM = "\033[2m"
    RESET = "\033[0m"

    def format(self, record):
        msg = super().format(record)
        if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
            return msg
        # Has to match the duration at the end of the line to dim, e.g. " (0.1 s)" or " (12.3 s)".
        msg = re.sub(r" \(\d+(?:\.\d+)? s\)$", lambda m: f"{self.DIM}{m.group(0)}{self.RESET}", msg)

        for word, color in self.COLORS.items():
            msg = re.sub(rf"\b{word}\b", f"{color}{word}{self.RESET}", msg)
        return msg

def nothing():
    pass

def progress_print(cntr, lock, func = nothing, *args, **kwargs):
    if sys.stdout.isatty():
        lock.acquire()
        dnstest.utils.clear_line()
        func(*args, **kwargs)
        print(f"(Processed tests {cntr}/{TASK_COUNT})", end='', flush=True)
        lock.release()
    else:
        func(*args, **kwargs)

def save_traceback(outdir, exc):
    path = os.path.join(Context().out_dir, "traceback.log")
    with open(path, mode="a") as f:
        traceback.print_exc(file=f)
        print("\n==== Detailed backtrace with local variables ====\n", file=f)
        tb = traceback.TracebackException.from_exception(exc, capture_locals=True)
        print("".join(tb.format()), file=f)

def create_log(logger, filename="", level=logging.NOTSET):
    if filename:
        handler = logging.FileHandler(filename)
        formatter = logging.Formatter('%(asctime)s# %(message)s', "%H:%M:%S")
    else:
        handler = logging.StreamHandler()
        formatter = ColorFormatter('%(asctime)s# %(message)s', "%H:%M:%S")
    handler.setLevel(level)
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    return handler

def log_environment(filename):
    def want_log(key):
        return key in [ "CC", "CPP", "CFLAGS", "CPPFLAGS",
                        "LDFLAGS", "LIBS",
                        "PKG_CONFIG", "PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR",
                        "MALLOC_PERTURB_", "MALLOC_CHECK_" ] or \
              re.match(r'.+_(CFLAGS|LIBS)$', key) or \
              re.match(r'^KNOT_TEST_', key)

    with open(filename, "w") as log:
        lines = ["export %s=\"%s\"\n" % (k, v) for (k, v) in os.environ.items() if want_log(k)]
        log.writelines(lines)

def have_ambient_caps():
    try:
        with open("/proc/self/status", "r", encoding='utf-8') as f:
            for line in f:
                if line.startswith("CapAmb:"):
                    return int(line.split()[1], 16) != 0
    except OSError:
        pass
    return False

def reexec_with_caps(argv):
    """Re-execute this script under xdp_setpriv so XDP tests get ambient caps."""
    if have_ambient_caps():  # already re-executed
        return

    if not os.path.exists(params.xdp_setpriv_bin):
        sys.exit("error: %s not found (see README)" % params.xdp_setpriv_bin)
    if not os.access(params.xdp_setpriv_bin, os.X_OK):
        sys.exit("error: %s is not executable" % params.xdp_setpriv_bin)

    cap_args = ["--inh-caps=" + params.xdp_runtests_caps, "--ambient-caps=" + params.xdp_runtests_caps]

    # Run it for real: a missing setcap, a nosuid mount or a stripped xattr
    # only shows up here as an EPERM or an empty CapAmb.
    res = subprocess.run([params.xdp_setpriv_bin, *cap_args, "grep", "^CapAmb:", "/proc/self/status"],
                         capture_output=True, text=True, check=False)
    if res.returncode != 0:
        sys.exit("error: %s cannot grant capabilities:\n  %s\n"
                 "  Check: getcap %s (file caps present?)"
                 % (params.xdp_setpriv_bin, (res.stderr or res.stdout).strip(), params.xdp_setpriv_bin))
    fields = res.stdout.split()
    if len(fields) < 2 or int(fields[1], 16) == 0:
        sys.exit("error: %s ran but granted no ambient capabilities" % params.xdp_setpriv_bin)

    print("Running with extra capabilities.", flush=True)
    os.execv(params.xdp_setpriv_bin, [params.xdp_setpriv_bin, *cap_args, os.path.realpath(__file__), *argv])

def load_seeds_from_json(filepath):
    seeds = {}
    if not filepath or not os.path.isfile(filepath):
        return seeds

    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        print(f"Warning: Invalid JSON in {filepath}: {e}")
        return seeds
    except OSError as e:
        print(f"Warning: Cannot read {filepath}: {e}")
        return seeds

    if not isinstance(data, dict):
        print(f"Warning: {filepath} must contain a JSON object (dict)")
        return seeds

    for test_path, seed in data.items():
        if not isinstance(test_path, str):
            print(f"Warning: Non-string key in {filepath}: {test_path}")
            continue
        if not isinstance(seed, int):
            print(f"Warning: Non-integer seed for '{test_path}': {seed}")
            continue
        print(f"Loading seed for '{test_path}': {seed}")
        seeds[test_path.strip()] = seed

    return seeds

def parse_args(cmd_args):
    parser = argparse.ArgumentParser()
    parser.add_argument("-d", "--debug", dest="debug", action="store_true", \
                        help="enable exception traceback on stdout")
    parser.add_argument("-n", "--repeat", dest="repeat", action="store", \
                        default=1, type=int, help="run test set n times, endless when 0")
    parser.add_argument("-j", "--jobs", dest="jobs", action="store", type=int,\
                        help="number of concurrent jobs")
    parser.add_argument("-a", "--addresses", dest="addresses", action="store", type=int,\
                        help="number of available loopback addresses per each IP version")
    parser.add_argument("-e", "--exit-on-error", dest="error_exit", \
                        action="store_true", help="stop execution on error")
    parser.add_argument("-x", "--xdp", dest="xdp", \
                        action="store_true", help="allow XDP testing")
    parser.add_argument("-N", "--namespaces", dest="namespaces", \
                        action="store_true", help="use Linux network namespaces for isolation")
    parser.add_argument("-s", "--seed", dest="seed_file", action="store", \
                        help="JSON file containing seeds for random number generation")
    parser.add_argument("tests", metavar="[:]test[/case]", nargs="*", \
                        help="([exclude] | run) specific (test set | [test case])")
    args = parser.parse_args(cmd_args)

    params.debug = True if args.debug else False
    params.repeat = max(int(args.repeat), 0)
    params.jobs = max(int(args.jobs), 1) if args.jobs else 1
    params.addresses = max(int(args.addresses), 1) if args.addresses else 1
    params.namespaces = args.namespaces
    params.common_data_dir = os.path.join(current_dir, "data")
    params.exit_on_error = args.error_exit
    params.xdp = args.xdp

    # Process tests/cases arguments.
    excluded = dict()
    included = dict()
    for item in args.tests:
        if re.match(":", item):
            item = item[1:]
            storage = excluded
        else:
            storage = included

        parts = item.split("/")
        if len(parts) == 1:
            try:
                cases = sorted(os.listdir(os.path.join(current_dir, TESTS_DIR, parts[0])))
            except:
                print("Failed to access test '%s'" % item)
                sys.exit(1)
        elif len(parts) == 2:
            cases = [parts[1]]
        else:
            print("Invalid argument '%s'" % item)
            sys.exit(1)
        test = parts[0]

        if test in storage:
            storage[test].extend(cases)
        else:
            storage[test] = cases

    # List all tests if nothing was specified.
    if not included:
        tests_path = os.path.join(current_dir, TESTS_DIR)
        for test in sorted(os.listdir(tests_path)):
            try:
                included[test] = sorted(os.listdir(os.path.join(tests_path, test)))
            except:
                print("Failed to access tests in '%s'" % tests_path)
                sys.exit(1)

    # Filter out excluded tests.
    for test, cases in excluded.items():
        if cases:
            if test in included:
                for case in cases:
                    included[test].remove(case)
        else:
            del included[test]

    if args.seed_file:
        params.seeds = load_seeds_from_json(args.seed_file)

    return included

TASK_COUNT = 0

def log_failed(log_dir, msg, indent=True):
    fname = os.path.join(log_dir, "failed.log")
    first = False if os.path.isfile(fname) else True

    file = open(fname, mode="a")
    if first:
        print("Failed tests:", file=file)
    print("%s%s" % ("  " if indent else "", msg), file=file)
    file.close()

class CaseReport:
    def __init__(self, test, case_n, stop, done, print_lock):
        self.err_label = (" * %s/%s" % (test, case_n)).ljust(35)
        self.fail_label = ("%s/%s" % (test, case_n)).ljust(32)
        self.stop = stop
        self.done = done
        self.print_lock = print_lock
        self.start_time = time.time()

    def _duration(self):
        duration = time.time() - self.start_time
        return f"  ({duration:.1f} s)"

    def _print(self, func, msg):
        progress_print(self.done.value, self.print_lock, func, self.err_label + msg)

    def ok(self):
        self._print(log.info, "OK" + self._duration())
        return CaseRes.OK

    def skipped(self, reason):
        self._print(log.error, "SKIPPED (%s)" % reason)
        return CaseRes.SKIPPED

    def failed(self, msg):
        suffix = self._duration()
        self._print(log.error, msg + suffix)
        log_failed(outs_dir, self.fail_label + msg + suffix)
        self.stop.value = True
        return CaseRes.FAILED

    def missing(self):
        self._print(log.error, "MISSING")
        return CaseRes.SKIPPED

def run_test(ctx, module_entry):
    spec = importlib.util.spec_from_file_location(ctx.module_name, module_entry)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

def run_case(ctx, module_entry, rep):
    try:
        run_test(ctx, module_entry)
    except dnstest.utils.Skip as exc:
        return rep.skipped(format(exc))
    except (dnstest.utils.Failed, Exception) as exc:
        save_traceback(ctx.out_dir, exc)
        desc = format(exc)
        kind = "FAILED" if isinstance(exc, dnstest.utils.Failed) else "EXCEPTION"
        msg = "%s (%s)" % (kind, desc if desc else exc.__class__.__name__)
        if kind == "FAILED" and ctx.err and ctx.err_msg:
            msg += " AND (" + ctx.err_msg + ")"
        if params.debug:
            print()
            traceback.print_exc()
        return rep.failed(msg)
    except BaseException as exc:
        save_traceback(ctx.out_dir, exc)
        if params.debug:
            print()
            traceback.print_exc()
        else:
            print()
            log.info("INTERRUPTED")
        # Stop servers if still running.
        if ctx.test:
            ctx.test.end()
        sys.exit(1)

    if ctx.err:
        return rep.failed("FAILED" + ((" (" + ctx.err_msg + ")") if ctx.err_msg else ""))
    return rep.ok()

def release_privileges(uid, gid):
    if params.xdp:
        LIBC.drop_all_capabilities()
    else:
        os.unshare(os.CLONE_NEWUSER)
        LIBC.become_unprivileged(uid, gid)

def setup_outer_namespace():
    uid, gid = os.getuid(), os.getgid()

    try:
        sys.stdin = open('/dev/tty', 'r', encoding='utf-8')
    except OSError:
        pass

    if params.xdp:
        os.unshare(os.CLONE_NEWNET | os.CLONE_NEWNS)
        LIBC.mount(None, b"/", None, LIBC.MS_REC | LIBC.MS_PRIVATE)
        LIBC.set_sysctl("net.ipv4.conf.lo.accept_local", 1)
        LIBC.set_sysctl("net.ipv4.conf.lo.route_localnet", 1)
    else:
        os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET | os.CLONE_NEWNS)
        LIBC.set_dumpable(1)
        LIBC.become_root(uid, gid)

    res = subprocess.run(["ip", "link", "set", "lo", "up"],
                         capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise dnstest.utils.Failed(res.stderr.strip() or res.stdout.strip())

    for i in range(2, 5):
        host = f"127.0.0.{i}/32"
        res = subprocess.run(["ip", "addr", "add", host, "dev", "lo"],
                             capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise dnstest.utils.Failed(res.stderr.strip() or res.stdout.strip())

        subprocess.run(["ip", "route", "change", "local", f"127.0.0.{i}", "dev", "lo",
                                "table", "local", "proto", "kernel", "scope", "host",
                                "src", "127.0.0.1"], check=True)
        if res.returncode != 0:
                    raise dnstest.utils.Failed(res.stderr.strip() or res.stdout.strip())

    # This is required exclusively for test cases that depend on external
    # ALIAS targets to resolve them locally.
    try:
        LIBC.mount(b"tmpfs", b"/etc", b"tmpfs", 0)
    except Exception as e:
        print(f"FAILED to setup resolv.conf - {e}")

    try:
        # Inject IP mappings for root servers needed by specific test cases
        with open("/etc/hosts", "a", encoding="utf-8") as f:
            f.write(ROOT_SERVERS)
    except Exception:
        pass

    os.environ["RESOLV_MULTI"] = "on"

    release_privileges(uid, gid)

def namespace_process(ctx, module_entry, rep):
    outcome = CaseRes.FAILED

    # namespace setup
    try:
        setup_outer_namespace()
    except Exception as e:
        save_traceback(ctx.out_dir, e)
        msg = format(e)
        if not msg:
            msg = e.__class__.__name__
        outcome = rep.failed("EXCEPTION (namespace setup: %s)" % msg)
        os._exit(outcome)

    # running the test
    outcome = run_case(ctx, module_entry, rep)

    # cleanup
    try:
        if ctx.test:
            ctx.test.end()
        ctx.case_log.flush()
        sys.stdout.flush()
        sys.stderr.flush()
    finally:
        os._exit(outcome)

def run_case_in_namespace(ctx, module_entry, rep):
    t = multiprocessing.Process(
        target=namespace_process,
        args=(ctx, module_entry, rep)
    )
    t.start()
    t.join()

    rc = t.exitcode
    if rc is not None:
        if rc >= 0:
            if rc in (CaseRes.OK, CaseRes.FAILED, CaseRes.SKIPPED):
                return rc
            return rep.failed("FAILED (test process exited with %d)" % rc)
        else:
            sig = -rc
            return rep.failed("FAILED (test process killed by signal %d)" % sig)

    return rep.failed("FAILED (test process did not exit cleanly)")

def write_case_seed(out_dir, test, seed):
    seed_file = os.path.join(out_dir, "seed.json")
    with open(seed_file, "w", encoding="utf-8") as f:
        f.write("{\n")
        f.write(f"    \"{test}\": {seed}\n")
        f.write("}\n")

def job(job_id, tasks, results, stop, done, print_lock, seeds_dict):
    case_cnt = 0
    fail_cnt = 0
    skip_cnt = 0

    ctx = Context()

    while True:
        progress_print(done.value, print_lock)
        if tasks.empty() or (params.exit_on_error and stop.value):
            break
        test, case, repeat = tasks.get()
        if params.repeat == 0:
            tasks.put((test, case, repeat + 1))

        test_dir = os.path.join(current_dir, TESTS_DIR, test)
        case_n = case if params.repeat == 1 else case + " #" + str(repeat)
        rep = CaseReport(test, case_n, stop, done, print_lock)
        case_cnt += 1

        case_dir = os.path.join(test_dir, case)
        test_file = os.path.join(case_dir, "test.py")
        if not os.path.isfile(test_file):
            skip_cnt += 1
            done.value += 1
            rep.missing()
            continue

        try:
            out_dir = os.path.join(outs_dir, test, case_n.replace(" #", "__"))
            log_file = os.path.join(out_dir, "case.log")

            os.makedirs(out_dir, exist_ok=True)
            ctx.job_id = job_id
            ctx.module_name = "%s_%s_%i" % (test, case, repeat)
            ctx.module_path = os.path.join(os.path.dirname(sys.argv[0]), TESTS_DIR, test, case)
            ctx.test_dir = case_dir
            ctx.out_dir = out_dir
            ctx.case_log = open(log_file, mode="a")
            ctx.test = None
            ctx.err = False
            ctx.err_msg = ""
        except OSError:
            done.value += 1
            rep.failed("EXCEPTION (no dir '%s')" % out_dir)
            fail_cnt += 1
            continue

        module_entry = os.path.join(ctx.module_path, "test.py")
        outcome = CaseRes.FAILED

        seed_key = f"{test}/{case}"
        if seed_key in params.seeds:
            seed = params.seeds[seed_key]
        elif test in params.seeds:
            seed = params.seeds[test]
        else:
            seed = secrets.randbits(32)

        os.environ["KNOT_TEST_SEED"] = str(seed)
        seeds_dict[seed_key] = seed
        write_case_seed(out_dir, seed_key, seed)

        if params.namespaces:
            outcome = run_case_in_namespace(ctx, module_entry, rep)
        else:
            outcome = run_case(ctx, module_entry, rep)

        if outcome == CaseRes.FAILED:
            fail_cnt += 1
        elif outcome == CaseRes.SKIPPED:
            skip_cnt += 1

        done.value += 1
        # Stop servers if still running.
        if ctx.test:
            ctx.test.end()

        ctx.case_log.close()
    results.put((case_cnt, fail_cnt, skip_cnt))

def write_all_seeds(log_dir, seeds_dict):
    seeds_file = os.path.join(log_dir, "seeds.json")
    ordered = {k: seeds_dict[k] for k in sorted(seeds_dict)}
    with open(seeds_file, "w", encoding="utf-8") as f:
        json.dump(ordered, f, indent=2)
        f.write("\n")

def main(args):
    global log
    global outs_dir
    global TASK_COUNT

    multiprocessing.set_start_method('fork')

    manager = multiprocessing.Manager()
    seeds_dict = manager.dict()
    tasks = multiprocessing.Queue()
    results = multiprocessing.SimpleQueue()
    stop = multiprocessing.Value('i', False)
    done = multiprocessing.Value('i', 0)
    print_lock = multiprocessing.Lock()

    case_cnt = 0
    fail_cnt = 0
    skip_cnt = 0

    included = parse_args(args)
    if params.xdp:
        reexec_with_caps(args)

    range_end = 2 if params.repeat == 0 else params.repeat + 1
    for n in range(1, range_end):
        for test, cases in included.items():
            for case in cases:
                tasks.put((test, case, n), block=False)
                TASK_COUNT += 1
    if params.repeat == 0:
        TASK_COUNT = '\u221e'

    timestamp = int(time.time())
    today = time.strftime("%Y-%m-%d", time.localtime(timestamp))
    outs_dir = tempfile.mkdtemp(prefix="knottest-%s-" % timestamp,
                                dir=params.outs_dir)
    os.chmod(outs_dir, 0o755)

    # Try to create symlink to the latest result.
    last_link = os.path.join(params.home_dir, "knottest-last")
    try:
        if os.path.lexists(last_link):
            os.remove(last_link)
        os.symlink(outs_dir, last_link)
    except:
        pass

    # Make the symlink in the test directory too.
    # (For backward compatibility?)
    if os.path.realpath(params.outs_dir) != "/tmp":
        outs_dir_relative = os.path.basename(outs_dir)
        last_link_relative = os.path.join(params.outs_dir,"knottest-last")
        try:
            os.symlink(outs_dir_relative, last_link_relative)
        except:
            pass

    # Write down environment.
    log_environment(os.path.join(outs_dir, "environment.log"))

    # Set up logging.
    log = logging.getLogger()
    log.setLevel(logging.NOTSET)
    create_log(log)
    create_log(log, os.path.join(outs_dir, "summary.log"), logging.NOTSET)

    log.info("KNOT TESTING SUITE %s" % today)
    log.info("Working directory %s" % outs_dir)

    try:
        import dnstest.libknot
    except Exception as e:
        log.error(str(e))
        sys.exit(1)

    if params.namespaces:
        global LIBC
        LIBC = dnstest.syscalls.LinuxSyscalls()

    ref_time = datetime.datetime.now().replace(microsecond=0)

    progress_print(0, print_lock) # Expects we are at a newline

    if params.jobs > 1: # Multi-thread run
        threads = []
        for j in range(params.jobs):
            t = multiprocessing.Process(target=job, args=(j + 1, tasks, results, stop, done, print_lock, seeds_dict))
            threads.append(t)
            t.start()

        for thread in threads:
            thread.join()
    else: # Single-thread run
        job(1, tasks, results, stop, done, print_lock, seeds_dict)

    while not results.empty():
        a, b, c = results.get()
        case_cnt += a
        fail_cnt += b
        skip_cnt += c

    write_all_seeds(outs_dir, seeds_dict)

    time_diff = datetime.datetime.now().replace(microsecond=0) - ref_time
    msg_time = "TOTAL TIME: %s, " % time_diff
    msg_cases = "TEST CASES: %i" % case_cnt
    msg_skips = ", SKIPPED: %i" % skip_cnt if skip_cnt > 0 else ""
    msg_res = ", FAILED: %i" % fail_cnt if fail_cnt > 0 else ", SUCCESS"

    dnstest.utils.clear_line()
    log.info(msg_time + msg_cases + msg_skips + msg_res)

    if fail_cnt:
        log_failed(outs_dir, "Total %i/%i" % (fail_cnt, case_cnt), indent=False)
        sys.exit(1)
    else:
        sys.exit(0)

if __name__ == "__main__":
    main(sys.argv[1:])
