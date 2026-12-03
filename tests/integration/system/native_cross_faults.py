"""SYS-55 subset: IPS sensor lost while one M4 worker is unavailable.

The independent M2 dump/cancel pairing and held-job barriers are separate.
Only disposable-clone services and explicitly created wrapper/flag are touched.
"""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import signal
import threading
import time

from native_lab import ROOT, api, require_clone, run, save, wait_for
from native_cases import H2, expect, main_pid
from native_controls import routed
from resource_sampler import collect, proc_stat


def workers():
    group = Path('/sys/fs/cgroup/system.slice/ngfw-proxy.service/cgroup.procs')
    result = {}
    for value in group.read_text().split():
        path = Path('/proc', value)
        try:
            if (path / 'comm').read_text().strip() == 'Suricata-Main':
                result[int(value)] = proc_stat((path / 'stat').read_text())['start_ticks']
        except (FileNotFoundError, ProcessLookupError):
            continue
    return result


def fresh_gate(gate, not_before_ns):
    if not isinstance(gate.get('updated_at'), str):
        return False
    try:
        observed = int(datetime.fromisoformat(gate['updated_at'].replace('Z', '+00:00')).timestamp() * 1e9)
    except (KeyError, TypeError, ValueError):
        return False
    return (observed > not_before_ns and gate.get('status') == 'healthy'
            and gate.get('workers_ready') == 2 and gate.get('proxy_reachable')
            and gate.get('http_listener_ready') and gate.get('https_listener_ready'))


def healthy(not_before_ns=0):
    gate, sensors = api('request-gate/health'), api('inspection/health')
    return (fresh_gate(gate, not_before_ns) and len(workers()) == 2
            and all(sensors['sources'].get(s, {}).get('capture_live') for s in ('ids', 'ips'))
            and sensors['ips_queue']['lease_active'])


def main(args):
    require_clone()
    deployed = json.loads((ROOT / 'native-current.json').read_text())
    assert deployed['source'] == str(args.source)
    wait_for(healthy)
    stamp = str(time.time_ns())
    output = ROOT / ('faults-cross-' + stamp)
    output.mkdir(mode=0o700)
    flag = Path('/var/lib/ngfw/request-workers/factory-disabled-cross-' + stamp)
    wrapper = Path('/usr/local/libexec/ngfw-system-cross-suricata-' + stamp)
    assert not flag.exists() and not wrapper.exists(), 'Fault fixture ownership collision'
    wrapper.write_text('''#!/bin/sh
if test -e ''' + str(flag) + '''; then
 case " $* " in
  *' --unix-socket='*|*' --unix-socket '*) exit 72;;
 esac
fi
exec /usr/bin/suricata "$@"
''')
    wrapper.chmod(0o755)
    env_path = Path('/etc/ngfw/proxy.env')
    env_before = env_path.read_bytes()
    cfg_before = api('config')
    main_before = {u: main_pid(u) for u in ('ngfw-engine', 'ngfw-api')}
    source_hash = deployed['source_tree_sha256']
    summary = {'status': 'RUNNING', 'source_tree_sha256': source_hash,
               'scope': 'SYS-55 IPS+one M4 worker, three replicas; M2 dump/cancel pairing remains separate',
               'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    save(output / 'expected-plan.json', {'cycles': 3, 'faults': ['stop IPS asynchronously', 'SIGKILL one owned M4 worker; block replacement factory'],
         'expected': {'routed_ids_marker': 'ALERT/origin1', 'routed_ips_marker': 'fail-open/origin1, unhealthy sensor',
                      'm4_clean': '200/origin1', 'm4_marker': '403/origin0'}, 'preserve': ['healthy worker', 'H2 connection', 'engine/API/proxy main PIDs during faults']})
    client = None
    stop = threading.Event()
    sampler = threading.Thread(target=collect, args=(output / 'resources.jsonl', 180, stop))
    results = []
    try:
        run('sh', '-n', wrapper)
        environment = [line for line in env_before.decode().splitlines() if not line.startswith('NGFW_SURICATA_BINARY=')]
        env_path.write_text('\n'.join(environment) + '\nNGFW_SURICATA_BINARY=' + str(wrapper) + '\n')
        run('systemctl', 'restart', 'ngfw-proxy')
        restarted = time.time_ns()
        wait_for(lambda: healthy(restarted))
        proxy_pid = main_pid('ngfw-proxy')
        client = H2(args.remote_root / 'harness/h2client', output,
                    ca='/var/lib/ngfw/inbound-tls/frontend.ca.crt', server_name='published.example.test')
        initial = client.request('initial-clean')
        expect(initial, 200, 1)
        sampler.start()
        for cycle in range(3):
            before = workers()
            assert len(before) == 2
            victim, survivor = sorted(before)
            flag.touch(mode=0o644)
            timeline = {'fault_monotonic_ns': time.monotonic_ns(), 'fault_utc_ns': time.time_ns(),
                        'victim': {'pid': victim, 'start_ticks': before[victim]},
                        'survivor': {'pid': survivor, 'start_ticks': before[survivor]}}
            run('systemctl', '--no-block', 'stop', 'ngfw-suricata-ips')
            assert workers().get(victim) == before[victim]
            os.kill(victim, signal.SIGKILL)
            try:
                def degraded():
                    gate, sensors = api('request-gate/health'), api('inspection/health')
                    if (gate.get('workers_ready') == 1 and not sensors['sources'].get('ips', {}).get('capture_live')
                            and not sensors['ips_queue']['lease_active'] and sensors['sources'].get('ids', {}).get('capture_live')):
                        return {'gate': gate, 'inspection': sensors}
                observation = wait_for(degraded, 10)
                timeline['degraded_monotonic_ns'] = time.monotonic_ns()
                save(output / ('degraded-' + str(cycle) + '.json'), observation)
                assert observation['gate']['status'] == 'degraded'
                assert workers() == {survivor: before[survivor]}, 'Fault escaped the selected worker'
                for label, status, count in (('clean', 200, 1), ('UNION-and-SELECT', 403, 0)):
                    response = client.request(str(cycle) + '-during-' + label)
                    expect(response, status, count)
                    assert response['local'] == initial['local'], 'Cross fault replaced the H2 connection'
                timeline['routed'] = routed(args.source, output, 'cross-down-' + str(cycle), ips_live=False)
            finally:
                flag.unlink(missing_ok=True)
                run('systemctl', 'start', 'ngfw-suricata-ips')
            restored = wait_for(healthy, 30)
            timeline['ready_monotonic_ns'] = time.monotonic_ns()
            assert workers().get(survivor) == before[survivor], 'Healthy worker replaced during recovery'
            assert main_pid('ngfw-proxy') == proxy_pid
            assert {u: main_pid(u) for u in main_before} == main_before
            timeline['recovery_controls'] = routed(args.source, output, 'cross-restored-' + str(cycle))
            response = client.request(str(cycle) + '-restored-clean')
            expect(response, 200, 1)
            assert response['local'] == initial['local']
            results.append({'cycle': cycle + 1, 'status': 'PASS', 'timeline': timeline})
            save(output / 'subcase-results.json', results)
            print(json.dumps({'cross_fault_cycle': cycle + 1, 'status': 'PASS'}), flush=True)
        summary.update(status='PASS', completed_cycles=len(results))
    except BaseException as exc:
        summary.update(status='FAIL', reason=str(exc), error_type=type(exc).__name__)
        raise
    finally:
        if client:
            client.close()
        stop.set()
        if sampler.ident is not None:
            sampler.join(10)
        try:
            flag.unlink(missing_ok=True)
            env_path.write_bytes(env_before)
            run('systemctl', 'start', 'ngfw-suricata-ips')
            run('systemctl', 'restart', 'ngfw-proxy')
            restarted = time.time_ns()
            wait_for(lambda: healthy(restarted), 30)
            after = api('config')
            assert after['running'] == cfg_before['running'] and after['version'] == cfg_before['version']
            wrapper.unlink()
            summary['restoration'] = 'PASS'
        except Exception as exc:
            summary.update(status='FAIL', restore_error=str(exc))
        save(output / 'summary.json', summary)
        print(json.dumps({'output': str(output), 'status': summary['status']}), flush=True)
    if summary['status'] != 'PASS':
        raise RuntimeError('Cross-fault acceptance/restoration failed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--remote-root', required=True, type=Path)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main(parser.parse_args())
