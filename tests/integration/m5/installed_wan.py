import collections
import copy
import json
import pathlib
import subprocess
import time

from installed_delivery import baseline, commit, out, wait_status

fixture=json.loads(pathlib.Path('/source/internal/config/testdata/m5-editor.json').read_text())
config=copy.deepcopy(baseline)
config['interfaces'].append(fixture['interfaces'][1])
config['policies']=[dict(id='m5-test-forward',name='M5 test forward',priority=10,source_zones=['lan'],destination_zones=['wan'],
                         services=['tcp:18081'],action='ALLOW',scope='SESSION',enabled=True)]
net=fixture['network_services']
net['enabled']=True
net.pop('ha')
net.pop('load_balancer')
net['wan'].pop('health_checks')
route=net['routing']
route.pop('ospf')
route['policy']['route_maps'][0]['entries'][0]['local_preference']=100
route['bgp']['neighbors'][0]['address']='192.0.2.3'
route['bgp']['neighbors'][0].pop('auth_secret_ref')
route['bgp']['neighbors'][1]['address_family'].pop('maximum_prefixes')
route['bfd']['profiles'][0].update(receive_ms=300,transmit_ms=300,multiplier=3)
route['bfd']['peers'][0]['address']='192.0.2.3'
config['network_services']=net

def fib():
    return json.loads(subprocess.check_output(['ip','-j','route','show','203.0.113.0/24'],text=True))

def run_checked(*argv):
    return subprocess.check_output(argv,text=True,stderr=subprocess.STDOUT).strip()

def flows(count):
    src='import concurrent.futures,urllib.request as u,sys,json; n=int(sys.argv[1]); f=lambda i:u.urlopen("http://203.0.113.20:18081/?case="+str(i),timeout=3).read().decode().strip(); e=concurrent.futures.ThreadPoolExecutor(max_workers=4); print(json.dumps(list(e.map(f,range(n)))))'
    res=run_checked('ip','netns','exec','origin','python3','-c',src,str(count))
    return dict(collections.Counter(json.loads(res)))

def wait_fib(count,dev=None):
    stop=time.monotonic()+20
    while time.monotonic()<stop:
        routes=fib()
        if routes:
            paths=routes[0].get('nexthops',[routes[0]])
            if len(paths)==count and (dev is None or paths[0].get('dev')==dev):
                return routes
        time.sleep(.3)
    raise RuntimeError((count,dev,fib()))

keys=['net.ipv4.fib_multipath_hash_policy','net.ipv4.conf.eth0.rp_filter','net.ipv4.conf.eth3.rp_filter']
def settings():
    return dict(zip(keys,run_checked('sysctl','-n',*keys).splitlines()))
info={'before':settings()}
(out/'systemd-wan-fixture.json').write_text(json.dumps(config,indent=2))
commit('systemd-wan-ecmp',config)
info['ecmp_fib']=wait_fib(2)
info['ecmp_sysctls']=settings()
assert info['ecmp_sysctls'] == dict(zip(keys, ['1','2','2'])), info
info['ecmp_flows']=flows(24)
assert set(info['ecmp_flows'])=={'client','peer2'},info
info['ecmp_status']=wait_status('systemd-wan-ecmp-status','wan','paths',lambda d:len(d['items'])==2 and all(i['wan_path']['selected'] for i in d['items']))
(out/'systemd-wan-ecmp-evidence.json').write_text(json.dumps(info,indent=2))

route['policy']['route_maps'].append(dict(id='prefer',entries=[dict(sequence=10,action='PERMIT',prefix_list_id='remote',local_preference=200),dict(sequence=20,action='DENY')]))
route['bgp']['neighbors'][0]['address_family']['import_route_map']='prefer'
route['bgp']['max_paths']=1
net['wan']['mode']='FRR_FAILOVER'
commit('systemd-wan-failover',config)
info['preferred_fib']=wait_fib(1,'eth0')
assert flows(3)=={'client':3}
info['restored_after_ecmp']=settings()
assert info['restored_after_ecmp']==info['before'],info
peer_cmd=('ip','netns','exec','client','vtysh','--vty_socket','/run/frr-client','-c','conf t','-c','router bgp 65001')
run_checked(*peer_cmd,'-c','neighbor 192.0.2.2 shutdown')
try:
    info['failover_fib']=wait_fib(1,'eth3')
    info['failover_flows']=flows(5)
    assert info['failover_flows']=={'peer2':5}
finally:
    run_checked(*peer_cmd,'-c','no neighbor 192.0.2.2 shutdown')
info['recovered_fib']=wait_fib(1,'eth0')
assert flows(3)=={'client':3}
commit('systemd-wan-disabled',baseline)
assert fib()==[] and settings()==info['before']
info['disabled_fib']=fib()
(out/'systemd-wan-failover-evidence.json').write_text(json.dumps(info,indent=2))
print('ECMP',info['ecmp_flows'],'Failover',info['failover_flows'],'and sysctl restore verified')
