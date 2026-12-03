"""100 native profile commit/rollback transitions with independent controls.

This is the configuration-transition portion of SYS-60. Held-job/journal
barriers and rule/certificate changes have separate registered scenarios.
"""
import argparse
import collections
import copy
from datetime import datetime
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import threading
import time

from native_cases import H2, expect
from native_lab import ROOT, api, configuration, require_clone, run, save, wait_for
from native_peer import allocate_ports
from resource_sampler import collect


def candidate(source, profile):
    if profile not in ('P0', 'P1', 'P2', 'P4'):
        raise ValueError('Unknown registered profile')
    cfg = configuration(source, 'P4')
    if profile != 'P4':
        cfg['request_gate']['enabled'] = False
        cfg['security_profiles'] = [p for p in cfg['security_profiles'] if p['id'] != 'inbound']
        cfg['policies'] = [p for p in cfg['policies'] if p.get('security_profile_id') != 'inbound']
        # Keep both routed cohorts present while changing inspection. The
        # module P0 builder has only the first HTTP port and cannot be used as
        # a semantically equivalent P4 -> OFF transition fixture.
        if profile in ('P0', 'P1'):
            for policy in cfg['policies']:
                policy.pop('applications', None)
                policy.pop('application_match_mode', None)
        if profile == 'P0':
            cfg['inspection'] = None
            cfg['security_profiles'] = []
            for policy in cfg['policies']:
                policy.pop('security_profile_id', None)
            return cfg
        for entry in cfg['security_profiles']:
            if entry.get('inspection'):
                entry['inspection']['mode'] = 'IDS' if profile == 'P1' else 'IPS'
    return cfg


def ready(generation, profile):
    gate, sensor = api('request-gate/health'), api('inspection/health')
    if gate.get('generation') != generation:
        return None
    if profile == 'P4' and (gate.get('status') != 'healthy' or gate.get('workers_ready') != 2):
        return None
    if profile != 'P4' and gate.get('enabled'):
        return None
    for mode in ('ids', 'ips'):
        expected = profile == 'P4' or profile == ('P1' if mode == 'ids' else 'P2')
        if expected and not sensor['sources'].get(mode, {}).get('capture_live'):
            return None
    if bool(sensor['ips_queue'].get('lease_active')) != (profile in ('P2', 'P4')):
        return None
    return {'gate': gate, 'inspection': sensor}


def controls(output, label, profile, marker=True):
    phase = output / label
    phase.mkdir()
    cases = []
    for port in (18080, 18081):
        for threat in ((False, True) if marker else (False,)):
            mode = 'OFF' if profile == 'P0' else 'IDS' if profile == 'P1' else 'IPS' if profile == 'P2' else 'IDS' if port == 18080 else 'IPS'
            cases.append({'dest': '10.20.0.10', 'source': '192.0.2.10', 'port': port,
                          'path': '/activation/' + output.name + '/' + label + '/' + str(port) + '/' + str(threat),
                          'marker': 'NGFW_M3_TEST_' + label if threat else '',
                          'timeout': .5 if mode == 'IPS' and threat else 2, 'mode': mode})
    for row, port in zip(cases, allocate_ports(len(cases))):
        row['source_port'] = port
    began = time.time_ns()
    save(phase / 'expected.json', {'profile': profile, 'started_utc_ns': began, 'cases': cases})
    observations = json.loads(run('ip', 'netns', 'exec', 'sys1-wan', 'python3',
                                  Path(__file__).with_name('native_peer.py'), 'cases', json.dumps({'cases': cases})))
    save(phase / 'client.json', observations)
    for case, row in zip(cases, observations):
        blocked = case['mode'] == 'IPS' and bool(case['marker'])
        if row['status'] != (None if blocked else 200):
            save(phase / 'failure-readback.json', {
                'nft': json.loads(run('nft', '-j', 'list', 'ruleset')),
                'conntrack': run('conntrack', '-L', '-o', 'extended,id'),
                'gate': api('request-gate/health'), 'inspection': api('inspection/health')})
            raise AssertionError('Unexpected transition data outcome: ' + json.dumps(row))
        if not blocked:
            assert row['body_ok'] and row['bytes'] == 1024
        if not case['marker'] or case['mode'] == 'OFF':
            continue
        def event():
            cursor = ''
            for _ in range(64):
                page = api('security/events?signature_id=9900100&sensor_id=' + case['mode'].lower() + '&limit=200' + ('&cursor=' + cursor if cursor else ''))
                for entry in page['items']:
                    observed = int(datetime.fromisoformat((entry.get('observed_at') or entry['ingested_at']).replace('Z', '+00:00')).timestamp() * 1e9)
                    identity = entry.get('observed_tuple') or {}
                    if (identity.get('src_ip') == case['source'] and identity.get('src_port') == case['source_port']
                            and identity.get('dst_ip') == case['dest'] and identity.get('dst_port') == case['port']
                            and observed >= began and entry.get('correlation_state') == 'CORRELATED'):
                        return entry
                if not page.get('has_more'):
                    return None
                cursor = page['next_cursor']
            raise RuntimeError('Event pagination bound exceeded')
        row['event'] = wait_for(event, 10)
        assert row['event']['capture_mode'] == case['mode']
        assert row['event']['verdict'] == ('DROP' if blocked else 'ALERT')
    ledger = [json.loads(line) for line in (ROOT / 'origin-dmz.jsonl').read_text().splitlines()]
    count = collections.Counter(row['path'] for row in ledger)
    for row in observations:
        assert count[row['path']] == int(row['status'] == 200), 'Origin count mismatch across activation'
    save(phase / 'verified.json', observations)
    return {'status': 'PASS', 'profile': profile, 'requests': len(cases)}


def main(args):
    require_clone()
    output = ROOT / ('transitions-' + str(time.time_ns()))
    output.mkdir(mode=0o700)
    current = json.loads((ROOT / 'native-current.json').read_text())
    assert current['source'] == str(args.source)
    original = api('config')
    save(output / 'config-before.json', original)
    sequence = []
    for cycle in range(20):
        sequence.extend([{'cycle': cycle + 1, 'action': 'commit', 'profile': profile} for profile in ('P0', 'P1', 'P2', 'P4')])
        sequence.append({'cycle': cycle + 1, 'action': 'rollback', 'profile': 'P2'})
    save(output / 'expected-plan.json', {'transitions': sequence, 'source_tree_sha256': current['source_tree_sha256'],
                                        'continuous_traffic': 'clean routed HTTP both policy cohorts',
                                        'application_guard_scope': 'IPS profiles only; separate native guard cases',
                                        'scope': '100 profile transitions; held-job/journal/ruleset changes separate'})
    before_pids = {name: run('systemctl', 'show', name, '-p', 'MainPID', '--value').strip()
                   for name in ('ngfw-engine', 'ngfw-api', 'ngfw-proxy')}
    summary = {'status': 'RUNNING', 'required_transitions': 100, 'completed_transitions': 0,
               'source_tree_sha256': current['source_tree_sha256'], 'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    stop, resource_stop = threading.Event(), threading.Event()
    errors, results = [], []
    client = None
    captures = []
    trace_table = 'ngfw_system_transition_trace'
    tables = json.loads(run('nft', '-j', 'list', 'tables'))['nftables']
    assert not any(row.get('table', {}).get('name') == trace_table for row in tables), 'Trace ownership collision'
    trace_schema, trace_error, trace_owned = None, None, False
    def background():
        index = 0
        while not stop.is_set():
            try:
                controls(output, 'background-' + str(index), 'P0', marker=False)
                index += 1
                stop.wait(.2)
            except BaseException as exc:
                errors.append(str(exc))
                stop.set()
    traffic = threading.Thread(target=background)
    sampler = threading.Thread(target=collect, args=(output / 'resources.jsonl', 1700, resource_stop))
    try:
        # Diagnostic capture for the prior cutover timeout. No verdict changes;
        # the foreign table must survive every product activation unchanged.
        run('nft', '-f', '-', input='table inet ' + trace_table + ''' {
          chain observe { type filter hook prerouting priority -301; policy accept;
            tcp dport { 18080, 18081 } meta nftrace set 1;
            tcp sport { 18080, 18081 } meta nftrace set 1;
          }
        }''')
        trace_owned = True
        trace_schema = run('nft', '-s', 'list', 'table', 'inet', trace_table)
        for interface in ('fw-wan', 'fw-dmz'):
            log = (output / (interface + '-capture.log')).open('wb')
            process = subprocess.Popen(['tcpdump', '-U', '-n', '-i', interface, '-w', str(output / (interface + '.pcap')),
                                        'tcp and (port 18080 or port 18081)'], stdout=log, stderr=log)
            captures.append((process, log))
        trace_log = (output / 'nft-trace.jsonl').open('wb')
        trace_error = (output / 'nft-trace.stderr').open('wb')
        trace = subprocess.Popen(['nft', '-j', 'monitor', 'trace'], stdout=trace_log, stderr=trace_error)
        captures.append((trace, trace_log))
        traffic.start()
        sampler.start()
        previous_generation = api('config')['version']['version']
        for index, planned in enumerate(sequence, 1):
            label = str(index).zfill(3) + '-' + planned['action'] + '-' + planned['profile']
            began = time.monotonic_ns()
            if planned['action'] == 'commit':
                cfg = candidate(args.source, planned['profile'])
                api('config/candidate', 'PUT', cfg)
                result = api('policies/commit', 'POST', {'expected_version': previous_generation, 'comment': 'Registered native transition ' + label})
            else:
                result = api('policies/rollback', 'POST', {'expected_version': previous_generation})
                cfg = candidate(args.source, 'P2')
            generation = result['version']
            assert generation > previous_generation, 'Generation did not advance on commit/rollback'
            health = wait_for(lambda: ready(generation, planned['profile']), 30)
            after = api('config')
            # Validation inserts defaults, so compare with the API-normalized
            # candidate on commit and the prior accepted P2 on rollback.
            if planned['action'] == 'commit':
                assert after['running'] == after['candidate'], 'Published Running differs from committed normalized candidate'
            else:
                assert after['running'] == p2_running, 'Rollback did not restore accepted P2 configuration'
            if planned['profile'] == 'P2':
                p2_running = copy.deepcopy(after['running'])
            receipt = {'planned': planned, 'generation': generation, 'ready_seconds': (time.monotonic_ns() - began) / 1e9,
                       'health': health, 'running': after['running']}
            receipt['routed'] = controls(output, label, planned['profile'])
            if planned['profile'] == 'P4':
                phase = output / label / (output.name + '-' + label + '-h2')
                phase.mkdir()
                client = H2(args.remote_root / 'harness/h2client', phase,
                            ca='/var/lib/ngfw/inbound-tls/frontend.ca.crt', server_name='published.example.test')
                expect(client.request('clean'), 200, 1)
                expect(client.request('UNION-and-SELECT'), 403, 0)
                client.close()
                client = None
                receipt['verified_H2_controls'] = 'PASS'
            assert not errors, 'Continuous traffic failed: ' + json.dumps(errors)
            save(output / label / 'transition.json', receipt)
            save(output / label / 'kernel-readback.json', {
                'links': json.loads(run('ip', '-j', 'address')), 'routes': json.loads(run('ip', '-j', 'route', 'show', 'table', 'all')),
                'nft': json.loads(run('nft', '-j', '-s', 'list', 'ruleset'))})
            results.append({'index': index, 'action': planned['action'], 'profile': planned['profile'], 'generation': generation, 'status': 'PASS'})
            summary['completed_transitions'] = len(results)
            save(output / 'subcase-results.json', results)
            save(output / 'summary.json', summary)
            previous_generation = generation
            if index % 10 == 0:
                print(json.dumps({'transitions': index, 'status': 'RUNNING'}), flush=True)
        assert before_pids == {name: run('systemctl', 'show', name, '-p', 'MainPID', '--value').strip() for name in before_pids}
        summary.update(status='PASS', native_main_processes_preserved=True)
    except BaseException as exc:
        summary.update(status='FAIL', reason=str(exc), error_type=type(exc).__name__, traffic_errors=errors)
        raise
    finally:
        if client:
            client.close()
        stop.set()
        if traffic.ident is not None:
            traffic.join(15)
        resource_stop.set()
        if sampler.ident is not None:
            sampler.join(10)
        for process, log in captures:
            try:
                if process.poll() is None:
                    process.send_signal(signal.SIGINT)
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(10)
                summary.update(status='FAIL', capture_cleanup='Forced termination')
            finally:
                log.close()
        if trace_error:
            trace_error.close()
        if trace_owned:
            try:
                assert run('nft', '-s', 'list', 'table', 'inet', trace_table) == trace_schema, 'Trace ownership changed'
                run('nft', 'delete', 'table', 'inet', trace_table)
            except Exception as exc:
                summary.update(status='FAIL', trace_cleanup_error=str(exc))
        try:
            api('config/candidate', 'PUT', original['running'])
            api('policies/commit', 'POST', {'expected_version': api('config')['version']['version'], 'comment': 'Restore original P4 after transition acceptance'})
            wait_for(lambda: api('request-gate/health').get('workers_ready') == 2)
            api('config/candidate', 'PUT', original['candidate'])
            if original['candidate_validation']['state'] == 'VALID':
                api('policies/validate', 'POST', {})
            assert api('config')['running'] == original['running']
            assert not Path('/var/lib/ngfw/dataplane-applied.json.activation').exists()
            summary['restoration'] = 'PASS'
        except BaseException as exc:
            summary.update(status='FAIL', restoration='FAIL', restore_error=str(exc))
        summary['finished_utc_ns'] = time.time_ns()
        save(output / 'summary.json', summary)
        print(json.dumps({'transitions': summary['status'], 'output': str(output), 'completed': len(results)}), flush=True)
    if summary['status'] != 'PASS':
        raise RuntimeError('Transition/restoration obligation failed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--remote-root', required=True, type=Path)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main(parser.parse_args())
