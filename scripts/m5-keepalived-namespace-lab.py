#!/usr/bin/env python3
"""Run the native VRRP tests without installing services or changing host links.

sudo unshare --net --mount python3 SCRIPT TEST_BINARY PACKAGE_ROOT HELPER OUTPUT
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

if len(sys.argv) not in (5, 6) or os.geteuid() != 0:
    raise SystemExit('usage: unshare --net --mount python3 SCRIPT TEST_BINARY PACKAGE_ROOT HELPER OUTPUT')
for kind in ('net', 'mnt'):
    if os.readlink('/proc/self/ns/'+kind) == os.readlink('/proc/1/ns/'+kind):
        raise SystemExit('refusing host namespace: '+kind)
mode = sys.argv[5] if len(sys.argv) == 6 else ''
if mode not in ('', '--lifecycle', '--monitor'):
    raise SystemExit('unknown lab selector')
binary, packages, helper, output = (Path(value).resolve() for value in sys.argv[1:5])
if any(not p.is_relative_to('/dev/shm') for p in (binary, packages, helper, output)):
    raise SystemExit('lab paths must remain within /dev/shm')
if not binary.is_file() or not helper.is_file() or not (packages/'usr/sbin/keepalived').is_file():
    raise SystemExit('missing test/helper/package binary')
if any(p.parent != binary.parent for p in (packages, helper, output)):
    raise SystemExit('all lab inputs/output must belong to one private task directory')
# Root-only artifact checks include their ancestors. This is the disposable
# task directory, never /dev/shm itself or an appliance directory.
os.chown(binary.parent, 0, 0)
output.mkdir(mode=0o700)

def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=10).stdout

run('mount', '--make-rprivate', '/')
run('mount', '-o', 'remount,exec', '/dev/shm')
# Preserve all original executables via a private bind before covering /usr/sbin.
original = output/'original-sbin'
original.mkdir()
run('mount', '--bind', '/usr/sbin', str(original))
run('mount', '-t', 'tmpfs', '-o', 'mode=0755', 'tmpfs', '/usr/sbin')
for item in original.iterdir():
    (Path('/usr/sbin')/item.name).symlink_to(item)
(Path('/usr/sbin')/'keepalived').unlink(missing_ok=True)
shutil.copyfile(packages/'usr/sbin/keepalived', '/usr/sbin/keepalived')
os.chmod('/usr/sbin/keepalived', 0o755)
for path in ('/run', '/tmp', '/usr/libexec', '/etc/ngfw', '/etc/systemd/system'):
    if not Path(path).is_dir():
        raise SystemExit('required existing mount target absent: '+path)
    run('mount', '-t', 'tmpfs', '-o', 'mode=0755', 'tmpfs', path)
Path('/usr/libexec/ngfw').mkdir()
shutil.copyfile(helper, '/usr/libexec/ngfw/ngfw-ha-health')
os.chmod('/usr/libexec/ngfw/ngfw-ha-health', 0o755)
for path, line in (
    ('/etc/passwd', 'ngfw-ha:x:60001:60001:M5 namespace health helper:/nonexistent:/usr/sbin/nologin\n'),
    ('/etc/group', 'ngfw-ha:x:60001:\n'),
):
    previous = Path(path).read_text()
    if any(s.startswith('ngfw-ha:') for s in previous.splitlines()):
        raise SystemExit('test account already exists; numeric lab mapping would be ambiguous')
    temporary = output/Path(path).name
    temporary.write_text(previous+line)
    os.chmod(temporary, 0o644)
    run('mount', '--bind', str(temporary), path)

run('ip', 'link', 'set', 'lo', 'up')
for name, address in (('eth1', '10.10.0.1/24'), ('eth2', '10.11.0.1/24')):
    run('ip', 'link', 'add', name, 'type', 'dummy')
    run('ip', 'address', 'add', address, 'dev', name)
    run('ip', 'link', 'set', name, 'up')

env = dict(os.environ, NGFW_M5_KEEPALIVED_NATIVE=str(output),
           LD_LIBRARY_PATH=str(packages/'usr/lib/x86_64-linux-gnu'), TMPDIR=str(output))
try:
    selector = {'': '^TestNativeKeepalivedConfigAndReadiness$', '--lifecycle': '^TestNativeKeepalivedLifecycle$', '--monitor': '^TestNativeKeepalivedMonitor$'}[mode]
    result = subprocess.run([str(binary), '-test.run='+selector, '-test.v', '-test.timeout=125s'],
                            env=env, capture_output=True, text=True, timeout=130)
    (output/'go-test.log').write_text(result.stdout+result.stderr)
    report = {'exit': result.returncode, 'output': str(output)}
except subprocess.TimeoutExpired as error:
    (output/'go-test.log').write_text(str(error))
    report = {'exit': 124, 'output': str(output)}
print(json.dumps(report), flush=True)
raise SystemExit(report['exit'])
