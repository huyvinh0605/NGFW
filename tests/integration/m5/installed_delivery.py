import argparse
import json, os, pathlib, subprocess, time, urllib.request, urllib.error

out = pathlib.Path('/evidence')
if not pathlib.Path('/.dockerenv').exists():
    raise SystemExit('Run only inside the disposable M5 systemd lab container.')
token = os.environ['NGFW_M5_LAB_TOKEN']
cfg = json.loads(pathlib.Path('/etc/ngfw/m5-lab-target.json').read_text())
cfg['network_services']['load_balancer']['timeouts']['check_ms'] = 200
lb = json.loads(json.dumps(cfg))
lb['network_services'].pop('ha')
baseline = json.loads(pathlib.Path('/etc/ngfw/m5-lab-baseline.json').read_text())
baseline['max_sessions'] += 1

def api(path, method='GET', data=None):
    req = urllib.request.Request('http://127.0.0.1:18000/api/v1/' + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'}, method=method)
    try:
        with urllib.request.urlopen(req,timeout=100) as res:
            return res.status,json.loads(res.read())
    except urllib.error.HTTPError as err:
        return err.code,json.loads(err.read())

def check(name, path, method='GET', data=None):
    status, res = api(path, method, data)
    (out/(name+'.json')).write_text(json.dumps({'http':status,'body':res},indent=2))
    if status >= 400 or not res.get('success'):
        raise RuntimeError((name, status, res.get('error')))
    return res.get('data')

def commit(prefix, candidate):
    check(prefix+'-candidate','config/candidate','PUT',candidate)
    check(prefix+'-validate','policies/validate','POST')
    _, cfg_snapshot = api('config')
    return check(prefix+'-commit','policies/commit','POST',
        {'expected_version':cfg_snapshot['data']['version']['version'],'author':'lab','comment':prefix})

def wait_status(prefix, subsystem, view, predicate):
    latest = None
    until = time.monotonic()+16
    while time.monotonic() < until:
        status, res = api('network-services/status?subsystem='+subsystem+'&view='+view)
        latest = {'http':status,'body':res}
        if status == 200 and predicate(res['data']):
            (out/(prefix+'.json')).write_text(json.dumps(latest,indent=2))
            return res['data']
        time.sleep(.5)
    (out/(prefix+'.json')).write_text(json.dumps(latest,indent=2))
    raise RuntimeError(prefix+' not ready')

def from_client():
    result = subprocess.run(['ip','netns','exec','client','python3','-c',
        'import urllib.request as w; print(w.urlopen("http://192.0.2.2:18080/",timeout=3).read().decode().strip())'],
        text=True,capture_output=True,timeout=6)
    if result.returncode or result.stdout.strip() != 'sentinel-m5-origin':
        raise RuntimeError((result.returncode,result.stdout,result.stderr))
    return result.stdout.strip()

def disable():
    result = commit('systemd-delivery-disable', baseline)
    addresses = subprocess.check_output(['ip', '-j', 'address', 'show', 'dev', 'eth0'], text=True)
    units = ['ngfw-keepalived', 'ngfw-haproxy']
    if '192.0.2.254' in addresses or any(
            subprocess.run(['systemctl', 'is-active', '--quiet', u]).returncode == 0 for u in units):
        raise RuntimeError('delivery services or VIP remained after disable')
    (out/'systemd-delivery-disabled.json').write_text(json.dumps({
        'running_generation': result['version'],
        'vip_withdrawn': True,
        'keepalived_stopped': True,
        'haproxy_stopped': True,
    }, indent=2))


def main():
    parser = argparse.ArgumentParser(description='Exercise installed HAProxy/VRRP in the disposable lab.')
    parser.add_argument('--disable', action='store_true')
    if parser.parse_args().disable:
        disable()
        return
    check('systemd-capabilities','network-services/capabilities')
    _, current = api('config')
    g = current['data']['version']['version']
    if g == 0:
        commit('systemd-baseline',baseline)
    _, current = api('config')
    network = current['data']['running'].get('network_services')
    if not network:
        commit('systemd-haproxy',lb)
    wait_status('systemd-haproxy-status','load-balancer','servers',lambda d:d['status']['operational'] and bool(d['items']))
    (out/'systemd-origin-result.txt').write_text(from_client()+'\n')
    _, current = api('config')
    if not current['data']['running']['network_services'].get('ha'):
        commit('systemd-ha',cfg)
    wait_status('systemd-ha-status','ha','groups',lambda d:any(i['vrrp_group']['state']=='MASTER' and i['vrrp_group']['vip_present'] for i in d['items']))
    print('RUNNING HAProxy delivered one HTTP request through the WAN guard; VRRP MASTER VIP verified')

if __name__ == '__main__':
    main()
