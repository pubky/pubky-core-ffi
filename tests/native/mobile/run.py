"""Run each case in a fresh process. Keep going after a failed contract."""
import argparse
import os
import pathlib
import signal
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("binary")
parser.add_argument("filters", nargs="*", help="substrings of test names (OR)")
parser.add_argument("--trace-discovery", action="store_true", help="Linux strace socket check")
args = parser.parse_args()
listing = subprocess.check_output([args.binary, "--list"], text=True)
prefixes = ("mobile_testnet::", "binding_error::tests::", "storage::tests::")
cases = [
    line.split(": test")[0] for line in listing.splitlines()
    if line.endswith(": test") and "::disk_client:" not in line and line.startswith(prefixes)
]
for pattern in args.filters:
    if not any(pattern in name for name in cases):
        parser.error(f"unknown test filter {pattern}")
if not args.filters and not any(name.startswith("mobile_testnet::") for name in cases):
    parser.error("mobile tests missing from binary")


def run(name):
    command = [args.binary, name, "--exact", "--nocapture", "--test-threads=1"]
    # Only the two standalone discovery cases use strace. Record socket
    # types, never payloads, and keep the relay fixture in the same process.
    trace = args.trace_discovery and name.endswith(("::relay_only", "::dht_only"))
    with tempfile.TemporaryDirectory() as work:
        path = pathlib.Path(work) / "sockets"
        if trace:
            command = ["strace", "-f", "-e", "trace=socket", "-o", str(path), *command]
        with subprocess.Popen(command, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, start_new_session=True) as proc:
            try:
                output, _ = proc.communicate(timeout=120)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
                # The disk test runs a child process to isolate its RSS.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.communicate()
                if isinstance(exc, KeyboardInterrupt):
                    raise
                print(f"TIMEOUT {name}", flush=True)
                return False
        ok = proc.returncode == 0 and "1 passed;" in output
        if ok and trace:
            inet = [line for line in path.read_text().splitlines() if "socket(AF_INET" in line]
            udp = sum("SOCK_DGRAM" in line for line in inet)
            tcp = sum("SOCK_STREAM" in line for line in inet)
            print(f"  IP sockets UDP={udp} TCP={tcp}")
            ok = (udp == 0 and tcp > 0) if name.endswith("relay_only") else (tcp == 0 and udp > 0)
        print("PASS" if ok else "FAIL", name, flush=True)
        for line in output.splitlines():
            if not ok or "measure " in line:
                print(" ", line, flush=True)
        return ok


selected = [name for name in cases if not args.filters or any(f in name for f in args.filters)]
failed = [name for name in selected if not run(name)]
print(f"{len(selected) - len(failed)} passed, {len(failed)} failed")
for name in failed:
    print("  FAIL", name)
sys.exit(bool(failed))
