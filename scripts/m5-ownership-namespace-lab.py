#!/usr/bin/env python3
"""Run the compiled ownership Go test inside an explicitly isolated namespace.

Build: go test -c -o /dev/shm/MY_PRIVATE_DIR/ownership.test ./internal/networkservices/ownership
Run: sudo unshare --net --mount python3 scripts/m5-ownership-namespace-lab.py BINARY OUTPUT_DIR
The test owns only disposable dummy links in this namespace; it touches no host services.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

if len(sys.argv) != 3 or os.geteuid() != 0:
    raise SystemExit("usage: sudo unshare --net --mount python3 SCRIPT BINARY OUTPUT_DIR")
for kind in ("net", "mnt"):
    if os.readlink("/proc/self/ns/" + kind) == os.readlink("/proc/1/ns/" + kind):
        raise SystemExit("refusing to run in the host namespace: " + kind)
binary, output = (Path(value).resolve() for value in sys.argv[1:])
if not binary.is_file() or not binary.is_relative_to("/dev/shm") or not output.is_relative_to("/dev/shm"):
    raise SystemExit("native test binary and output must stay in /dev/shm")
output.mkdir(mode=0o700)
env = dict(os.environ, NGFW_M5_OWNERSHIP_NATIVE="1", NGFW_M5_OWNERSHIP_OUTPUT=str(output / "result.json"), TMPDIR=str(output))
try:
    result = subprocess.run([str(binary), "-test.run=^TestNativeOwnershipWithinIsolatedNamespace$", "-test.v"],
                            env=env, capture_output=True, text=True, timeout=45)
    (output / "go-test.log").write_text(result.stdout + result.stderr)
    report = {"exit": result.returncode, "output": str(output)}
except subprocess.TimeoutExpired as error:
    (output / "go-test.log").write_text(str(error))
    report = {"exit": 124, "output": str(output)}
print(json.dumps(report), flush=True)
raise SystemExit(report["exit"])
