#!/usr/bin/env python3
"""Real kernel/sysctl/TCP proof; no installed services or host network writes.

sudo unshare --net --mount python3 SCRIPT BINARY OUTPUT
FRR observations are typed fixtures in the Go test, not a live FRR process.
"""
import json,os,subprocess,sys,time
from pathlib import Path

if len(sys.argv)!=3 or os.geteuid()!=0:raise SystemExit('expected native test binary and output')
for kind in ('net','mnt'):
    if os.readlink('/proc/self/ns/'+kind)==os.readlink('/proc/1/ns/'+kind):raise SystemExit('refusing host namespace')
binary,output=(Path(s).resolve() for s in sys.argv[1:])
if not binary.is_file() or not binary.is_relative_to('/dev/shm') or output.parent!=binary.parent:raise SystemExit('unsafe task paths')
output.mkdir(mode=0o755)
def run(*args):return subprocess.run(args,check=True,capture_output=True,text=True,timeout=10).stdout
run('mount','--make-rprivate','/')
run('mount','-o','remount,exec','/dev/shm')
run('mount','-t','tmpfs','-o','mode=0755','tmpfs','/tmp')
run('ip','link','set','lo','up')
run('ip','link','add','mgmt0','type','dummy')
run('ip','address','add','192.168.100.1/24','dev','mgmt0')
run('ip','link','set','mgmt0','up')
peer_code='''
import json,os,socketserver,time
from pathlib import Path
output=Path(OUTPUT)
while not (output/'peer-configured').exists():time.sleep(.02)
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        with (output/'peer-connections.jsonl').open('a') as f:f.write(json.dumps({'source':self.client_address,'destination':self.request.getsockname(),'time_ns':time.time_ns()})+'\\n')
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
with Server(('203.0.113.10',18188),Handler) as server:
    (output/'peer-ready').write_text('ready')
    server.serve_forever()
'''.replace('OUTPUT',repr(str(output)))
peer=subprocess.Popen(['unshare','--net','python3','-c',peer_code],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
try:
    for _ in range(100):
        if peer.poll() is not None:raise RuntimeError('peer exited: '+peer.stderr.read())
        if os.readlink('/proc/'+str(peer.pid)+'/ns/net')!=os.readlink('/proc/self/ns/net'):break
        time.sleep(.02)
    else:raise RuntimeError('peer namespace unavailable')
    def remote(*args):return run('nsenter','-t',str(peer.pid),'-n',*args)
    remote('ip','link','set','lo','up')
    remote('ip','link','add','service0','type','dummy')
    remote('ip','address','add','203.0.113.10/32','dev','service0')
    remote('ip','link','set','service0','up')
    for dev,other,source,dest in [('uplinkA','peerA','192.0.2.2/30','192.0.2.1/30'),('uplinkB','peerB','198.51.100.2/30','198.51.100.1/30')]:
        run('ip','link','add',dev,'type','veth','peer','name',other)
        run('ip','link','set',other,'netns',str(peer.pid))
        run('ip','address','add',source,'dev',dev);run('ip','link','set',dev,'up')
        remote('ip','address','add',dest,'dev',other);remote('ip','link','set',other,'up')
    # Setup belongs to the disposable harness. Product code never writes all.
    for key,value in [('fib_multipath_hash_policy','0'),('conf/all/rp_filter','1'),('conf/uplinkA/rp_filter','1'),('conf/uplinkB/rp_filter','0'),('conf/mgmt0/rp_filter','1')]:Path('/proc/sys/net/ipv4/'+key).write_text(value+'\n')
    run('ip','-4','route','add','203.0.113.0/24','proto','186','nexthop','via','192.0.2.1','dev','uplinkA','weight','1','nexthop','via','198.51.100.1','dev','uplinkB','weight','1')
    (output/'peer-configured').write_text('ready')
    for _ in range(100):
        if (output/'peer-ready').exists():break
        if peer.poll() is not None:raise RuntimeError('peer exited: '+peer.stderr.read())
        time.sleep(.02)
    else:raise RuntimeError('peer not serving')
    env=dict(os.environ,NGFW_M5_WAN_NATIVE=str(output))
    result=subprocess.run([str(binary),'-test.run=^TestNativeWANLeaseAndObservation$','-test.v','-test.timeout=60s'],env=env,capture_output=True,text=True,timeout=65)
    (output/'go-test.log').write_text(result.stdout+result.stderr)
    time.sleep(.1)
    rows=[json.loads(s) for s in (output/'peer-connections.jsonl').read_text().splitlines()]
    sources=sorted({r['source'][0] for r in rows})
    report={'exit':result.returncode,'peer_sources':sources,'source_addresses_verified':sources==['192.0.2.2','198.51.100.2'],'connections':len(rows),'kernel':run('uname','-r').strip()}
    (output/'packet-endpoint-proof.json').write_text(json.dumps(report,indent=2))
    print(json.dumps(report),flush=True)
    raise SystemExit(result.returncode if result.returncode else (0 if report['source_addresses_verified'] else 1))
finally:
    peer.terminate()
    try:peer.wait(timeout=3)
    except subprocess.TimeoutExpired:peer.kill();peer.wait(timeout=3)
