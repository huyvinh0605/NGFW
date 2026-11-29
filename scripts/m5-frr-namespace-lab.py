#!/usr/bin/env python3
"""FRR package evidence in two disposable namespaces, never the appliance netns.

Run through: sudo unshare --net --mount python3 this-file ROOT FIXTURE OUTPUT
ROOT contains extracted, signed Ubuntu FRR packages; no dpkg installation.
Only synthetic RFC5737 prefixes and locally created interfaces are used.
"""
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import time

if (os.geteuid() != 0 or os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net')
        or os.readlink('/proc/self/ns/mnt') == os.readlink('/proc/1/ns/mnt')):
    raise SystemExit('Refusing to run outside an isolated root network namespace')
root, fixture, output = (Path(x).resolve() for x in sys.argv[1:])
output.mkdir(mode=0o700, parents=True, exist_ok=False)
local_fixture = output/'intent.conf'
local_fixture.write_bytes(fixture.read_bytes())
fixture = local_fixture
env = dict(os.environ, LD_LIBRARY_PATH=f'{root}/usr/lib/x86_64-linux-gnu/frr:{root}/usr/lib/x86_64-linux-gnu', PYTHONDONTWRITEBYTECODE='1', PYTHONWARNINGS='ignore::SyntaxWarning', VTYSH_PAGER='cat')
processes, logs = [], []
report = {'profile': 'extracted Ubuntu FRR 8.4.4', 'isolated': True, 'checks': {}}

def run(args, prefix=(), timeout=8, check=True):
    r = subprocess.run([*prefix, *map(str, args)], env=env, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f'command {args[:2]} exited {r.returncode}: {r.stderr[:1000]} {r.stdout[:1000]}')
    return r

def ip(*args, prefix=()):
    return run(['/usr/sbin/ip', *args], prefix)

def vty(directory, command=None, config=None, prefix=()):
    args = [root/'usr/bin/vtysh', '--vty_socket', directory, '--config_dir', directory]
    args += ['-f', config] if config else ['-c', command]
    return run(args, prefix)

def start_daemons(name, prefix=()):
    directory = output/name
    directory.mkdir(mode=0o700)
    (directory/'empty.conf').write_text('hostname ngfw-m5\n')
    (directory/'vtysh.conf').write_text('service integrated-vtysh-config\n')
    for daemon in ('zebra', 'bfdd', 'ospfd', 'bgpd'):
        log = open(directory/(daemon+'.log'), 'w')
        logs.append(log)
        args = [*prefix, str(root/'usr/lib/frr'/daemon), '-u', 'root', '-g', 'root', '--vty_socket', str(directory), '-z', str(directory/'zserv.api'), '-i', str(directory/(daemon+'.pid')), '-f', str(directory/'empty.conf'), '--log', 'stdout', '-A', '127.0.0.1', '--limit-fds', '1024']
        process = subprocess.Popen(args, env=env, stdout=log, stderr=subprocess.STDOUT)
        processes.append(process)
        for _ in range(40):
            if (directory/(daemon+'.vty')).exists():
                break
            if process.poll() is not None:
                log.flush()
                raise RuntimeError(f'{name}/{daemon} failed: {(directory/(daemon+".log")).read_text()[-1500:]}')
            time.sleep(.1)
        else:
            raise RuntimeError(f'{daemon} socket timeout')
    return directory

try:
    # FRR requires its compiled VTY group even with -u root. Supply it only
    # inside the private mount namespace; /etc/group on NGFW is unchanged.
    run(['mount', '--make-rprivate', '/'])
    group_file = output/'group'
    original_groups = Path('/etc/group').read_text()
    if not any(line.startswith('frrvty:') for line in original_groups.splitlines()):
        used = {line.split(':')[2] for line in original_groups.splitlines() if len(line.split(':')) >= 3}
        gid = next(str(n) for n in range(60000, 61000) if str(n) not in used)
        group_file.write_text(original_groups + f'\nfrrvty:x:{gid}:root\n')
        run(['mount', '--bind', str(group_file), '/etc/group'])
    else:
        # An installed FRR package already supplies this group but does not
        # grant root membership. The disposable root-run daemon needs it too.
        # Amend only the namespace's bind-mounted copy, never the host group.
        groups = []
        for line in original_groups.splitlines():
            if line.startswith('frrvty:'):
                fields = line.split(':')
                if len(fields) != 4 or not fields[2].isdigit():
                    raise RuntimeError('ambiguous installed VTY group')
                members = [x for x in fields[3].split(',') if x]
                if 'root' not in members:
                    members.append('root')
                fields[3] = ','.join(members)
                line = ':'.join(fields)
            groups.append(line)
        group_file.write_text('\n'.join(groups) + '\n')
        run(['mount', '--bind', str(group_file), '/etc/group'])
    pam = output/'pam.d'
    shutil.copytree('/etc/pam.d', pam)
    packaged_pam = root/'etc/pam.d/frr'
    if not packaged_pam.is_file():
        raise RuntimeError('FRR package PAM profile is missing')
    shutil.copyfile(packaged_pam, pam/'frr')
    run(['mount', '--bind', str(pam), '/etc/pam.d'])
    peer = subprocess.Popen(['unshare', '--net', 'sleep', '90'])
    processes.append(peer)
    for _ in range(50):
        if os.readlink(f'/proc/{peer.pid}/ns/net') != os.readlink('/proc/self/ns/net'):
            break
        time.sleep(.02)
    else:
        raise RuntimeError('peer namespace creation failed')
    peer_prefix = ('nsenter', '-t', str(peer.pid), '-n')
    ip('link', 'set', 'lo', 'up')
    ip('link', 'add', 'r1', 'type', 'veth', 'peer', 'name', 'r2')
    ip('link', 'set', 'r2', 'netns', str(peer.pid))
    ip('address', 'add', '192.0.2.2/24', 'dev', 'r1')
    ip('link', 'set', 'r1', 'up')
    for name, address in [('lan0', '10.10.0.1/24'), ('mgmt0', '192.168.100.1/24')]:
        ip('link', 'add', name, 'type', 'dummy')
        ip('address', 'add', address, 'dev', name)
        ip('link', 'set', name, 'up')
    ip('route', 'add', 'default', 'via', '192.0.2.1', 'proto', '200')
    ip('route', 'add', '198.18.0.0/24', 'via', '192.0.2.1', 'proto', '200')
    ip('route', 'add', '198.19.0.0/24', 'via', '192.0.2.1', 'proto', '99')
    ip('link', 'set', 'lo', 'up', prefix=peer_prefix)
    ip('address', 'add', '192.0.2.1/24', 'dev', 'r2', prefix=peer_prefix)
    ip('link', 'set', 'r2', 'up', prefix=peer_prefix)
    for address in ('203.0.113.1/24', '198.51.100.1/24'):
        ip('address', 'add', address, 'dev', 'lo', prefix=peer_prefix)
    local_dir = start_daemons('local')
    remote_dir = start_daemons('peer', peer_prefix)
    peer_config = remote_dir/'frr.conf'
    peer_config.write_text('''frr defaults traditional
hostname ngfw-m5
service integrated-vtysh-config
interface r2
 ip ospf area 0.0.0.0
 ip ospf network point-to-point
 ip ospf bfd
exit
interface lo
 ip ospf area 0.0.0.0
exit
router ospf
 ospf router-id 192.0.2.1
 passive-interface default
 no passive-interface r2
exit
router bgp 65001
 bgp router-id 192.0.2.1
 no bgp ebgp-requires-policy
 neighbor 192.0.2.2 remote-as 65000
 neighbor 192.0.2.2 timers connect 1
 neighbor 192.0.2.2 bfd
 address-family ipv4 unicast
  network 203.0.113.0/24
  network 198.51.100.0/24
 exit-address-family
exit
end
''')
    report['apply_local'] = vty(local_dir, config=fixture).stdout
    report['apply_peer'] = vty(remote_dir, config=peer_config, prefix=peer_prefix).stdout
    for _ in range(40):
        summary = json.loads(vty(local_dir, 'show bgp ipv4 unicast summary json').stdout)
        state = summary.get('peers', {}).get('192.0.2.1', {}).get('state')
        ospf = json.loads(vty(local_dir, 'show ip ospf neighbor json').stdout)
        if state == 'Established' and 'Full' in json.dumps(ospf):
            break
        time.sleep(1)
    for key, command in [('bgp', 'show bgp ipv4 unicast summary json'), ('ospf', 'show ip ospf neighbor json'), ('interfaces', 'show ip ospf interface json'), ('bfd', 'show bfd peers json'), ('routes', 'show ip route json'), ('accepted', 'show bgp ipv4 unicast neighbors 192.0.2.1 routes json'), ('advertised', 'show bgp ipv4 unicast neighbors 192.0.2.1 advertised-routes json'), ('received', 'show bgp ipv4 unicast neighbors 192.0.2.1 received-routes json')]:
        report[key] = json.loads(vty(local_dir, command).stdout)
    report['kernel'] = json.loads(ip('-4', '-json', 'route', 'show').stdout)
    report['running_config'] = vty(local_dir, 'show running-config').stdout
    report['checks']['bgp_established'] = report['bgp'].get('peers', {}).get('192.0.2.1', {}).get('state') == 'Established'
    report['checks']['ospf_full'] = 'Full' in json.dumps(report['ospf'])
    report['checks']['authorized_dynamic_route'] = any(r.get('dst') == '203.0.113.0/24' and r.get('protocol') in ('bgp', 'ospf') for r in report['kernel'])
    report['checks']['unauthorized_route_absent'] = not any(r.get('dst') == '198.51.100.0/24' for r in report['kernel'])
    report['checks']['static_default_preserved'] = any(r.get('dst') == 'default' and r.get('protocol') in (200, '200') for r in report['kernel'])
    report['checks']['m1_static_visible_as_kernel'] = any(r.get('protocol') == 'kernel' for r in report['routes'].get('198.18.0.0/24', []))
    advertised = report['advertised'].get('advertisedRoutes', {})
    report['checks']['m1_static_exported'] = '198.18.0.0/24' in advertised
    report['checks']['foreign_kernel_route_not_exported'] = '198.19.0.0/24' not in advertised
    report['checks']['bfd_up'] = any(p.get('status') == 'up' for p in report['bfd'])
    report['checks']['ospf_bfd_profile_applied'] = report['interfaces'].get('interfaces', {}).get('r1', {}).get('peerBfdInfo', {}).get('rxMinInterval') == 300
    # Exercise the exact native reload/test path used by the Go adapter. Output
    # is kept private: real configurations may contain authentication material.
    def reload_config(path, mode):
        running = vty(local_dir, 'show running-config no-header').stdout
        globals_now = [line for line in running.splitlines()
                       if line in ('ip forwarding', 'no ip forwarding', 'ipv6 forwarding', 'no ipv6 forwarding')
                       or line.startswith('hostname ')]
        effective = output/'effective.conf'
        effective.write_text('\n'.join(globals_now)+'\n'+path.read_text())
        result = run(['python3', root/'usr/lib/frr/frr-reload.py', mode,
                      '--stdout', '--log-level', 'error', '--bindir', root/'usr/bin',
                      '--confdir', local_dir, '--rundir', local_dir,
                      '--vty_socket', local_dir, effective], check=False)
        return {'exit': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}

    def forwarding_state():
        return {name: Path('/proc/sys/net/'+path).read_text().strip()
                for name, path in [('ipv4', 'ipv4/ip_forward'), ('ipv6', 'ipv6/conf/all/forwarding')]}
    report['forwarding_before_reload'] = forwarding_state()
    report['initial_delta'] = reload_config(fixture, '--test')
    report['idempotent_reload'] = reload_config(fixture, '--reload')
    report['final_delta'] = reload_config(fixture, '--test')
    report['checks']['reload_empty_live_delta'] = all(
        report[k]['exit'] == 0 and not report[k]['stdout'].strip() and not report[k]['stderr'].strip()
        for k in ('initial_delta', 'final_delta'))
    report['checks']['reload_native_success'] = report['idempotent_reload']['exit'] == 0
    reserved = output/'reserved.conf'
    reserved.write_text(fixture.read_text().replace('ip prefix-list ngfw_reserved seq 20 permit 198.18.0.0/24',
        'ip prefix-list ngfw_reserved seq 20 permit 198.18.0.0/24\nip prefix-list ngfw_reserved seq 30 permit 203.0.113.0/24'))
    report['reserve_reload'] = reload_config(reserved, '--reload')
    for _ in range(30):
        report['reserved_kernel'] = json.loads(ip('-4', '-json', 'route', 'show').stdout)
        if not any(r.get('dst') == '203.0.113.0/24' for r in report['reserved_kernel']):
            break
        time.sleep(.1)
    report['checks']['reservation_withdraws_exact_dynamic_prefix'] = (
        report['reserve_reload']['exit'] == 0 and not any(r.get('dst') == '203.0.113.0/24' for r in report['reserved_kernel']))
    report['restore_reload'] = reload_config(fixture, '--reload')
    report['restored_delta'] = reload_config(fixture, '--test')
    for _ in range(30):
        report['restored_kernel'] = json.loads(ip('-4', '-json', 'route', 'show').stdout)
        if any(r.get('dst') == '203.0.113.0/24' for r in report['restored_kernel']):
            break
        time.sleep(.1)
    report['checks']['restore_releases_reservation'] = (
        report['restore_reload']['exit'] == 0 and any(r.get('dst') == '203.0.113.0/24' for r in report['restored_kernel']))
    report['checks']['restore_empty_live_delta'] = (
        report['restored_delta']['exit'] == 0 and not report['restored_delta']['stdout'].strip() and not report['restored_delta']['stderr'].strip())
    report['forwarding_after_reload'] = forwarding_state()
    report['checks']['forwarding_globals_preserved'] = report['forwarding_before_reload'] == report['forwarding_after_reload']
    if os.environ.get('NGFW_M5_NATIVE_GO_BINARY'):
        test_env = dict(env, NGFW_M5_NATIVE_DIRECTORY=str(local_dir), NGFW_M5_PACKAGE_ROOT=str(root))
        native = subprocess.run([os.environ['NGFW_M5_NATIVE_GO_BINARY'], '-test.run=^TestNativeBackendWithinIsolatedNamespace$', '-test.v'],
                                env=test_env, capture_output=True, text=True, timeout=35)
        report['go_backend'] = {'exit': native.returncode, 'stdout': native.stdout, 'stderr': native.stderr}
        report['checks']['go_backend_native_transport'] = native.returncode == 0
except Exception as exc:
    report['error'] = str(exc)
finally:
    for process in reversed(processes):
        if process.poll() is None:
            process.terminate()
    for process in reversed(processes):
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
    for log in logs:
        log.close()
    (output/'result.json').write_text(json.dumps(report, indent=2))
    print(json.dumps({'output': str(output), 'checks': report['checks'], 'error': report.get('error')}), flush=True)
raise SystemExit(0 if report['checks'] and all(report['checks'].values()) and 'error' not in report else 1)
