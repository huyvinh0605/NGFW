#!/usr/bin/env python3
"""Real M5 nft guard lab. No host service/configuration is modified.

go test -c -o /dev/shm/PRIVATE/guard.test ./internal/networkservices/nftguard
sudo unshare --net --mount python3 scripts/m5-admission-namespace-lab.py BINARY OUTPUT
"""
import json
import os
from pathlib import Path
import subprocess
import sys

if len(sys.argv) not in (3, 5) or os.geteuid() != 0:
    raise SystemExit('usage: sudo unshare --net --mount python3 SCRIPT BINARY OUTPUT [READINESS_TEST HEALTH_BINARY]')
for kind in ('net', 'mnt'):
    if os.readlink('/proc/self/ns/'+kind) == os.readlink('/proc/1/ns/'+kind):
        raise SystemExit('refusing host namespace: '+kind)
binary, output = (Path(value).resolve() for value in sys.argv[1:3])
if not binary.is_file() or not binary.is_relative_to('/dev/shm') or not output.is_relative_to('/dev/shm'):
    raise SystemExit('binary and output must remain within /dev/shm')
output.mkdir(mode=0o700)
subprocess.run(['mount', '--make-rprivate', '/'], check=True, timeout=5)
env = dict(os.environ, NGFW_M5_GUARD_NATIVE='1', NGFW_M5_GUARD_OUTPUT=str(output/'result.json'), TMPDIR=str(output))
try:
    result = subprocess.run([str(binary), '-test.run=^TestNativeGuardWithinIsolatedNamespace$', '-test.v'],
                            env=env, capture_output=True, text=True, timeout=65)
    (output/'go-test.log').write_text(result.stdout+result.stderr)
    report = {'exit': result.returncode, 'output': str(output)}
    if result.returncode == 0 and len(sys.argv) == 5:
        readiness, health = (Path(value).resolve() for value in sys.argv[3:])
        if any(not path.is_file() or not path.is_relative_to('/dev/shm') for path in (readiness, health)):
            raise SystemExit('helper binaries must remain within /dev/shm')
        ready_env = dict(env, NGFW_M5_READINESS_NATIVE='1', NGFW_M5_HEALTH_BINARY=str(health),
                         NGFW_M5_READINESS_OUTPUT=str(output/'readiness.json'))
        ready = subprocess.run([str(readiness), '-test.run=^TestNativeReadinessHelperWithinIsolatedNamespace$', '-test.v'],
                               env=ready_env, capture_output=True, text=True, timeout=20)
        (output/'readiness.log').write_text(ready.stdout+ready.stderr)
        report['exit'] = ready.returncode
except subprocess.TimeoutExpired as error:
    (output/'go-test.log').write_text(str(error))
    report = {'exit': 124, 'output': str(output)}
print(json.dumps(report), flush=True)
raise SystemExit(report['exit'])
