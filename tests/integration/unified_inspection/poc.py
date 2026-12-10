"""Isolated Linux NFQUEUE proof. No production config or namespace is modified.

Run as root with PyYAML and Suricata/NFQ installed. No network uplink is created.
This demonstrates capture and negative request-gate behavior, NOT completion.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor


PEER = r'''
import json,socket,sys,time
from pathlib import Path
mode,host,port,output=sys.argv[1:5];port=int(port)
if mode=='server':
 s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
 s.bind((host,port));s.listen();s.settimeout(5)
 Path(output+'.ready').write_text('ready')
 raw=b'';complete=False;error=None
 try:
  c,_=s.accept();c.settimeout(2)
  with c:
   while len(raw)<131072:
    part=c.recv(8192)
    if not part:break
    raw+=part
    if b'\r\n\r\n' in raw:
     head,body=raw.split(b'\r\n\r\n',1)
     n=int(next(x.split(b':',1)[1] for x in head.split(b'\r\n') if x.lower().startswith(b'content-length:')))
     if len(body)==n:
      complete=True;c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK');break
 except (OSError,ValueError,StopIteration) as e:error=type(e).__name__
 Path(output).write_text(json.dumps({'bytes_received':len(raw),'complete':complete,'error':error,'tail':raw[-50:].decode(errors='replace')}))
else:
 name=sys.argv[5];body=b'A'*4096+(b'POC_LAST_ATTACK' if name in ('drop','pass') else b'POC_ALERT_ONLY' if name=='alert' else b'CLEAN_END')
 header=('POST /poc/'+name+' HTTP/1.1\r\nHost: fixture.test\r\nContent-Type: application/octet-stream\r\nContent-Length: '+str(len(body))+'\r\nConnection: close\r\n\r\n').encode()
 result={'response':False,'error':None}
 try:
  with socket.create_connection((host,port),2) as c:
   c.settimeout(2);c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
   result['source_port']=c.getsockname()[1]
   c.sendall(header+body[:4096]);time.sleep(.15);c.sendall(body[4096:])
   result['response']=c.recv(4096).startswith(b'HTTP/1.1 200')
 except OSError as e:result['error']=type(e).__name__
 print(json.dumps(result))
'''


def observe_request(*, complete_body, alerts, deadline_expired):
    """Conservative shadow adapter: EVE/receipt is never a completion proof.

    No origin transport is held by this adapter. It cannot forward a request.
    BLOCK is evidence for this fixture's explicit drop rule only.
    """
    if any(e.get('alert', {}).get('signature_id') == 9904992 for e in alerts):
        return {'verdict': 'BLOCK', 'reason': 'FIXTURE_DROP', 'forward_allowed': False}
    return {'verdict': 'UNAVAILABLE', 'reason': 'NO_REQUEST_COMPLETION_BARRIER',
            'body_received': complete_body, 'deadline_expired': deadline_expired,
            'forward_allowed': False}


def main():
    import yaml
    parser = argparse.ArgumentParser()
    parser.add_argument('--output-root', default='/var/lib/ngfw-system-lab/unified-poc')
    parser.add_argument('--probe-binary', help='optional real Go channel adapter probe')
    args = parser.parse_args()
    assert os.geteuid() == 0, 'root required for private namespaces'
    run_id = 'ui' + uuid.uuid4().hex[:8]
    root = Path(args.output_root).resolve() / run_id
    root.mkdir(parents=True, exist_ok=False)
    namespaces = [run_id + suffix for suffix in ('r', 'c', 'o')]
    router, client, origin = namespaces
    owned = []
    processes = []
    identities = []
    results = []
    report = {'run_id': run_id, 'scope': 'P0 real NFQUEUE / P1 negative barrier diagnostic',
              'cases': results, 'production_changes': False, 'completion_proved': False}

    def command(argv, namespace=None, **kwargs):
        if namespace:
            argv = ['ip', 'netns', 'exec', namespace] + argv
        return subprocess.run(argv, check=True, text=True, capture_output=True,
                              timeout=10, **kwargs).stdout

    def save():
        (root / 'checkpoint.json').write_text(json.dumps({**report, 'namespaces_created': owned,
            'processes_created': identities}, indent=2))

    def start(argv, namespace, output):
        log = open(output, 'w')
        try:
            p = subprocess.Popen(['ip', 'netns', 'exec', namespace] + argv,
                                 stdout=log, stderr=subprocess.STDOUT)
        finally:
            log.close()
        processes.append(p)
        stat = Path(f'/proc/{p.pid}/stat').read_text()
        identities.append({'pid': p.pid, 'starttime': stat.rsplit(')', 1)[1].split()[19],
                           'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip()})
        save()
        return p

    def wait_for(predicate, seconds=8):
        limit = time.monotonic() + seconds
        while time.monotonic() < limit:
            if predicate():
                return
            time.sleep(.05)
        raise TimeoutError('readiness deadline')

    def alarms(*_):
        raise TimeoutError('PoC whole-run deadline')

    signal.signal(signal.SIGALRM, alarms)
    signal.alarm(120)
    def host_rules():
        data=json.loads(command(['nft','-j','list','ruleset']))
        def strip(value):
            if isinstance(value,dict):
                return {k:strip(v) for k,v in value.items() if k not in ('packets','bytes')}
            if isinstance(value,list):return [strip(x) for x in value]
            return value
        return strip(data)
    before = host_rules()
    before_ns = command(['ip', 'netns', 'list'])
    try:
        for ns in namespaces:
            command(['ip', 'netns', 'add', ns]); owned.append(ns); save()
            command(['ip', 'link', 'set', 'lo', 'up'], ns)
        # Both ends are created directly in owned namespaces, never host links.
        for side, peer, subnet in [('left', client, '10.231.1'), ('right', origin, '10.231.2')]:
            command(['ip', 'link', 'add', side, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', peer], router)
            command(['ip', 'addr', 'add', subnet+'.1/24', 'dev', side], router)
            command(['ip', 'link', 'set', side, 'up'], router)
            command(['ip', 'addr', 'add', subnet+'.2/24', 'dev', 'eth0'], peer)
            command(['ip', 'link', 'set', 'eth0', 'up'], peer)
            command(['ip', 'route', 'add', 'default', 'via', subnet+'.1'], peer)
        command(['sysctl', '-q', '-w', 'net.ipv4.ip_forward=1'], router)
        rule = root/'probe.rules'
        rule.write_text('alert http any any -> any any (msg:"POC HTTP"; flow:established,to_server; http.uri; content:"/poc/"; sid:9904991; rev:1;)\n'
                        'drop http any any -> any any (msg:"POC LAST BODY DROP"; flow:established,to_server; http.request_body; content:"POC_LAST_ATTACK"; sid:9904992; rev:1;)\n'
                        'alert http any any -> any any (msg:"POC ALERT ONLY"; flow:established,to_server; http.request_body; content:"POC_ALERT_ONLY"; sid:9904993; rev:1;)\n'
                        'pass http any any -> any any (msg:"POC INTENTIONAL SKIP"; flow:established,to_server; http.uri; content:"/poc/pass"; sid:9904994; rev:1;)\n')
        cfg = yaml.safe_load(Path('/etc/suricata/suricata.yaml').read_text())
        cfg['rule-files'] = [str(rule)]
        cfg['vars']['address-groups']['HOME_NET'] = 'any'
        cfg['vars']['address-groups']['EXTERNAL_NET'] = 'any'
        cfg['flow'] = {'memcap':'16mb','hash-size':4096,'prealloc':128}
        cfg['stream'].update({'memcap':'16mb','prealloc-sessions':128,'inline':True})
        cfg['stream']['reassembly'].update({'memcap':'32mb','depth':'1mb'})
        cfg['threading']['set-cpu-affinity'] = False
        cfg['threading']['detect-thread-ratio'] = 1
        cfg['unix-command'] = {'enabled':False}
        cfg['outputs'] = [{'eve-log':{'enabled':True,'filetype':'regular','filename':'eve.json',
                                      'types':['alert','http','flow','stats']}}]
        cfg['nfq'] = {'mode':'accept','fail-open':False}
        cfg['logging'] = {'default-log-level':'info','outputs':[{'console':{'enabled':True}}]}
        (root/'suricata.yaml').write_text('%YAML 1.1\n---\n'+yaml.safe_dump(cfg))
        command(['suricata','-T','-c',str(root/'suricata.yaml'),'-l',str(root)], router)
        # OUTPUT only: local packets must not be queued again at INPUT.
        rules = '''table inet poc {
 chain forward { type filter hook forward priority 0; policy drop;
 iifname "left" oifname "right" meta l4proto tcp counter queue num 401
 iifname "right" oifname "left" meta l4proto tcp counter queue num 401
 }
 chain output { type filter hook output priority 0; policy accept;
 oifname "lo" ip daddr 127.0.0.1 tcp dport 48080 counter queue num 402
 oifname "lo" ip saddr 127.0.0.1 tcp sport 48080 counter queue num 402
 }
}'''
        command(['nft','-f','-'], router, input=rules)
        sensor = start(['suricata','-c',str(root/'suricata.yaml'),'-q','401','-q','402',
                        '--runmode','workers','-l',str(root)],router,root/'sensor.log')
        def ready():
            if sensor.poll() is not None:
                raise RuntimeError('sensor exited; see sensor.log')
            info = command(['cat','/proc/net/netfilter/nfnetlink_queue'], router)
            return {'401','402'}.issubset({line.split()[0] for line in info.splitlines()})
        wait_for(ready)
        def events():
            found = []
            for line in (root/'eve.json').read_text().splitlines():
                try: found.append(json.loads(line))
                except json.JSONDecodeError: pass  # live partial tail; never completion
            return found
        for channel, ns, address, port, peer in [('forward',origin,'10.231.2.2',48081,client),
                                                ('internal',router,'127.0.0.1',48080,router)]:
            for case in ('clean','drop','alert','pass'):
                output = root/(channel+'-'+case+'.json')
                srv = start(['python3','-c',PEER,'server',address,str(port),str(output)],ns,root/(output.stem+'.log'))
                wait_for(lambda:Path(str(output)+'.ready').exists())
                client_result = json.loads(command(['python3','-c',PEER,'client',address,str(port),str(output),case],peer))
                srv.wait(timeout=6)
                received = json.loads(output.read_text())
                source_port = client_result.get('source_port')
                def matching():
                    return [e for e in events() if e.get('event_type')=='alert' and
                            e.get('src_port')==source_port and e.get('dest_port')==port]
                expected = 9904992 if case=='drop' else 9904993 if case=='alert' else 9904991
                if case=='pass':
                    wait_for(lambda:any(e.get('event_type')=='http' and e.get('src_port')==source_port and
                                        e.get('dest_port')==port for e in events()),3)
                else:
                    wait_for(lambda:any(e['alert']['signature_id']==expected for e in matching()),3)
                observed = matching()
                entry = {'channel':channel,'case':case,'client':client_result,'receiver':received,
                         'alerts':[e['alert'] for e in observed]}
                entry['assertion'] = (not received['complete'] and not client_result['response']) if case=='drop' else (received['complete'] and client_result['response'])
                if case=='pass':
                    entry['http_events']=[e for e in events() if e.get('event_type')=='http' and
                                          e.get('src_port')==source_port and e.get('dest_port')==port]
                    entry['counterexample']='HTTP completed despite pass rule skipping tail detection'
                    entry['assertion'] = entry['assertion'] and bool(entry['http_events']) and not observed
                if channel=='internal':
                    entry['shadow_gate']=observe_request(complete_body=received['complete'],alerts=observed,deadline_expired=True)
                    entry['origin_transport_implemented']=False
                    entry['origin_leakage_test']='NOT_RUN; this receiver is an inspection sink'
                results.append(entry);save()
        # Simultaneous TCP flows in the two queues; shared process, distinct tuples.
        jobs=[]
        for channel, ns, address, port, peer in [('forward',origin,'10.231.2.2',48081,client),
                                                ('internal',router,'127.0.0.1',48080,router)]:
            output=root/(channel+'-concurrent.json')
            srv=start(['python3','-c',PEER,'server',address,str(port),str(output)],ns,root/(output.stem+'.log'))
            wait_for(lambda:Path(str(output)+'.ready').exists())
            jobs.append((channel,output,srv,peer,address,port))
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending=[pool.submit(command,['python3','-c',PEER,'client',address,str(port),str(output),'clean'],peer)
                     for channel,output,srv,peer,address,port in jobs]
            concurrent=[]
            for job,future in zip(jobs,pending):
                channel,output,srv,peer,address,port=job
                reply=json.loads(future.result());srv.wait(timeout=6)
                received=json.loads(output.read_text())
                wait_for(lambda:any(e.get('src_port')==reply.get('source_port') and e.get('dest_port')==port and
                                    e.get('alert',{}).get('signature_id')==9904991 for e in events()),3)
                concurrent.append({'channel':channel,'client':reply,'receiver':received,
                                   'pass':reply['response'] and received['complete']})
        report['concurrent']=concurrent
        report['nft_counters']=command(['nft','list','table','inet','poc'],router)
        report['sensor_status']=Path(f'/proc/{sensor.pid}/status').read_text()
        if args.probe_binary:
            probes=[]
            for case in ('clean','alert','drop','pass'):
                output=root/('go-'+case+'.json')
                srv=start(['python3','-c',PEER,'server','127.0.0.1','48080',str(output)],router,root/(output.stem+'.log'))
                wait_for(lambda:Path(str(output)+'.ready').exists())
                response=json.loads(command([args.probe_binary,'--case',case],router))
                srv.wait(timeout=6);received=json.loads(output.read_text())
                inspection=response['inspection']
                probes.append({'case':case,'adapter':response,'receiver':received,
                    'pass':not inspection.get('completed',False) and inspection.get('coverage')=='UNAVAILABLE' and
                           response['active']==0 and response['held_bytes']==0 and
                           (received['complete'] if case!='drop' else not received['complete'])})
            report['go_adapter']=probes
        # Only the PoC sensor is stopped. Its queues have no bypass flag.
        sensor.terminate();sensor.wait(timeout=6)
        faults=[]
        for channel, ns, address, port, peer in [('forward',origin,'10.231.2.2',48081,client),
                                                ('internal',router,'127.0.0.1',48080,router)]:
            output=root/(channel+'-sensor-down.json')
            srv=start(['python3','-c',PEER,'server',address,str(port),str(output)],ns,root/(output.stem+'.log'))
            wait_for(lambda:Path(str(output)+'.ready').exists())
            reply=json.loads(command(['python3','-c',PEER,'client',address,str(port),str(output),'clean'],peer))
            srv.wait(timeout=7);received=json.loads(output.read_text())
            faults.append({'channel':channel,'client':reply,'receiver':received,
                           'pass':not reply['response'] and received['bytes_received']==0})
        report['sensor_down']=faults
        report['p0_pass']=len(results)==8 and all(r['assertion'] for r in results) and all(r['pass'] for r in concurrent+faults+report.get('go_adapter',[]))
        report['http_completion_counterexample_proved']=all(r['assertion'] for r in results if r['case']=='pass') and len([r for r in results if r['case']=='pass'])==2
        report['p1_status']='NO_COMPLETION_BARRIER_STOCK_EVE_NOT_AUTHORIZATION'
    except Exception as exc:
        report['error']=str(exc)
    finally:
        signal.alarm(0)
        # Popen handles are only for children created here; wait/reap before netns deletion.
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired: process.kill();process.wait(timeout=5)
        cleanup=[]
        for ns in reversed(owned):
            try:
                assert not command(['ip','netns','pids',ns]).strip(), 'foreign/unreaped process'
                command(['ip','netns','delete',ns]);cleanup.append(ns)
            except Exception as exc: report.setdefault('cleanup_errors',[]).append(str(exc))
        report['namespaces_deleted']=cleanup
        report['host_nft_unchanged']=host_rules()==before
        report['existing_namespaces_unchanged']=command(['ip','netns','list'])==before_ns
        report['evidence_root']=str(root)
        report['source_sha256']=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        save()
        (root/'result.json').write_text(json.dumps(report,indent=2))
        print(json.dumps(report,indent=2))
    return 0 if report.get('p0_pass') and not report.get('cleanup_errors') else 1


if __name__=='__main__':
    raise SystemExit(main())
