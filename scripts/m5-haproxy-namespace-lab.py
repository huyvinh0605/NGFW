#!/usr/bin/env python3
"""Native HAProxy adapter proof; no daemon installation or host-network writes.

sudo unshare --net --mount python3 SCRIPT TEST_BINARY EXTRACTED_PACKAGE_ROOT OUTPUT
"""
import json
import os
from pathlib import Path
import subprocess
import sys

if len(sys.argv) != 4 or os.geteuid() != 0:
    raise SystemExit('usage: sudo unshare --net --mount python3 SCRIPT TEST_BINARY PACKAGE_ROOT OUTPUT')
for kind in ('net', 'mnt'):
    if os.readlink('/proc/self/ns/'+kind) == os.readlink('/proc/1/ns/'+kind):
        raise SystemExit('refusing host namespace: '+kind)
binary, packages, output = (Path(value).resolve() for value in sys.argv[1:])
if not binary.is_file() or not (packages/'usr/sbin/haproxy').is_file() or any(not path.is_relative_to('/dev/shm') for path in (binary,packages,output)):
    raise SystemExit('lab paths must remain within /dev/shm')
output.mkdir(mode=0o700)
subprocess.run(['mount','--make-rprivate','/'],check=True,timeout=5)
subprocess.run(['mount','-o','remount,exec','/dev/shm'],check=True,timeout=5)
def ip(*args):
    subprocess.run(['ip',*args],check=True,timeout=5)
ip('link','set','lo','up')
for name,addresses in [('wan0',['192.0.2.2/24']),('dmz0',['10.20.0.1/24','10.20.0.10/32','10.20.0.11/32'])]:
    ip('link','add',name,'type','dummy')
    for address in addresses:ip('address','add',address,'dev',name)
    ip('link','set',name,'up')
env=dict(os.environ,NGFW_M5_NATIVE_DIRECTORY=str(output),NGFW_M5_PACKAGE_ROOT=str(packages),TMPDIR=str(output))
try:
    result=subprocess.run([str(binary),'-test.run=^TestNativeHAProxy','-test.v','-test.timeout=110s'],
                          env=env,capture_output=True,text=True,timeout=115)
    (output/'go-test.log').write_text(result.stdout+result.stderr)
    report={'exit':result.returncode,'output':str(output)}
except subprocess.TimeoutExpired as error:
    (output/'go-test.log').write_text(str(error));report={'exit':124,'output':str(output)}
print(json.dumps(report),flush=True)
raise SystemExit(report['exit'])
