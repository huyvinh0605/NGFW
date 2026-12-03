#!/usr/bin/env python3
"""Finish deterministic real-proxy acceptance outside performance windows."""
import argparse
from collections import Counter
import copy
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import signal
import subprocess
import threading
import time

from functional_acceptance import health_until, worker_pids
from performance_ab import Cell, write_json
from suricata_barrier import Barrier


class InteractiveClient:
    def __init__(self, cell):
        self.cell, self.events = cell, []
        self.condition = threading.Condition()
        self.stderr = (cell.output / 'interactive-client.stderr').open('wb')
        self.process = subprocess.Popen(['ip', 'netns', 'exec', cell.wan,
                                        str(cell.args.bin_dir / 'm4-extended-client'),
                                        '-cert-root', str(cell.root)],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=self.stderr, text=True, bufsize=1, start_new_session=True)
        cell.processes.append(self.process)
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        for line in self.process.stdout:
            event = json.loads(line)
            with self.condition:
                self.events.append(event)
                with (self.cell.output / 'interactive-client.jsonl').open('a') as log:
                    log.write(json.dumps(event) + '\n')
                self.condition.notify_all()

    def send(self, **value):
        self.process.stdin.write(json.dumps(value) + '\n')
        self.process.stdin.flush()

    def wait(self, identifier, event='response', timeout=20):
        deadline = time.monotonic() + timeout
        with self.condition:
            while True:
                found = [v for v in self.events if v.get('id') == identifier and v.get('event') == event]
                if found:
                    assert len(found) == 1, 'duplicate client response'
                    return found[0]
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AssertionError('client event timeout: ' + identifier)
                self.condition.wait(min(remaining, .1))

    def close(self):
        if self.process.poll() is None:
            self.send(op='close')
            self.process.wait(timeout=20)
        self.reader.join(timeout=2)
        self.stderr.close()


class BarrierCell(Cell):
    def start(self, namespace, label, argv, env):
        if label == 'proxy':
            shutil.copyfile(Path(__file__).with_name('suricata_barrier.py'), self.launcher)
            self.launcher.chmod(0o700)
            self.barrier = Barrier(self.root / 'jobs', self.output / 'control-barriers.json')
            self.barrier.start()
        return super().start(namespace, label, argv, env)


def wait_ack(cell, nonce, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with cell.barrier.lock:
            found = [e for e in cell.barrier.events if e.get('event') == 'actual_ack' and e.get('nonce') == nonce]
        if found:
            assert len(found) == 1 and found[0]['return'] == 'OK', found
            return found[0]
        time.sleep(.005)
    raise AssertionError('actual Suricata ACK not observed: ' + nonce)


def wait_absent(pid, job, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        alive = Path(f'/proc/{pid}').exists()
        present = job.exists()
        assert present or not alive, 'job cleaned before actual sensor PID was reaped'
        if not alive and not present:
            return
        time.sleep(.002)
    raise AssertionError('retired sensor/job did not disappear')


def check_response(row, status, connection=None):
    assert not row.get('error') and row['status'] == status, row
    assert row['protocol'] == 'HTTP/2.0' and row['verified'] and row['alpn'] == 'h2', row
    assert row['attempts'] == 1, row
    if connection is not None:
        assert row['connection'] == connection and row['reused'], row
    if status == 200:
        receipt = row['origin_receipt']
        assert receipt['path'] == row['path'] and receipt['body_sha256'] == row['raw_body_sha256'], row


def inspect_origin(cell, expected):
    rows = [json.loads(s) for s in (cell.root / 'origin.jsonl').read_text().splitlines()]
    starts = Counter(r['path'] for r in rows if r['event'] == 'start')
    completed = Counter(r['path'] for r in rows if r['event'] == 'complete')
    for path, wanted in expected.items():
        assert starts[path] == completed[path] == wanted, (path, starts[path], completed[path], wanted)


def run_isolation(args):
    args.checks, args.fail_mode = True, 'CLOSE'
    args.gate_overrides = {'request_timeout_ms': 30000}
    cell = BarrierCell(args, 'busy-worker-h2-100', 'B', 'W1', 1)
    client = None
    report, expected = [], {}
    try:
        cell.setup()
        manifest = json.loads((cell.output / 'manifest.json').read_text())
        client = InteractiveClient(cell)
        client.send(op='request', id='warm', path='/m4x/warm')
        warm = client.wait('warm'); check_response(warm, 200)
        connection = warm['connection']; expected['/m4x/warm'] = 1
        proxy_pid = cell.processes[1].pid
        for cycle in range(args.cycles):
            names = {role: f'/m4x/{cycle:03}/{role}' for role in 'ABC'}
            release_a, release_b = cell.barrier.hold(names['A']), cell.barrier.hold(names['B'])
            client.send(op='request', id=f'{cycle}-A', path=names['A'], method='POST', body='held-cancelled-checkout')
            ack_a = wait_ack(cell, names['A'])
            client.send(op='request', id=f'{cycle}-B', path=names['B'], method='POST', body='healthy-checkout')
            ack_b = wait_ack(cell, names['B'])
            assert ack_a['slot'] != ack_b['slot'] and ack_a['pid'] != ack_b['pid']
            slot_root = cell.root / 'jobs' / ack_a['slot']
            pause = slot_root / 'pause-start'
            pause.touch()
            detected = time.monotonic()
            client.send(op='cancel', id=f'{cycle}-A')
            assert client.wait(f'{cycle}-A', event='cancelled')['found']
            cancelled = client.wait(f'{cycle}-A')
            assert cancelled.get('error') and 'context canceled' in cancelled['error'], cancelled
            wait_absent(ack_a['pid'], Path(ack_a['pcap']).parent)
            release_a.set()
            degraded = health_until(cell, 1, timeout=3)
            time.sleep(1.1)
            again = cell.api('request-gate/health')
            assert again['workers_ready'] == 1 and again['proxy_reachable']
            assert Path(f"/proc/{ack_b['pid']}").exists()
            assert not any(e.get('id') == f'{cycle}-B' and e.get('event') == 'response' for e in client.events)
            pause.unlink()
            restored = health_until(cell, 2, timeout=12)
            ready_at = time.monotonic()
            marker = cycle % 2 == 1
            path_c = names['C'] + ('?words=UNION-and-SELECT' if marker else '')
            client.send(op='request', id=f'{cycle}-C', path=path_c)
            row_c = client.wait(f'{cycle}-C'); check_response(row_c, 403 if marker else 200, connection)
            ack_c = wait_ack(cell, names['C'])
            assert ack_c['slot'] == ack_a['slot'] and ack_c['pid'] != ack_a['pid']
            assert ack_c['sensor_started_ns'] > ack_a['sensor_started_ns']
            release_b.set()
            row_b = client.wait(f'{cycle}-B'); check_response(row_b, 200, connection)
            assert Path(f"/proc/{ack_b['pid']}").exists() and cell.processes[1].pid == proxy_pid
            expected.update({names['A']: 0, names['B']: 1, names['C']: 0 if marker else 1})
            inspect_origin(cell, expected)
            cell.scrape()
            by_path = {e['context']['path']: e for e in cell.evidence.values()}
            b, c = by_path[names['B']], by_path[names['C']]
            for event, verdict in ((b, 'ALLOW'), (c, 'BLOCK' if marker else 'ALLOW')):
                assert event['decision']['verdict'] == verdict
                assert event['inspection']['completed'] and event['decision']['coverage'] == 'COMPLETE'
                assert event['context']['request_id'] == event['decision']['request_id'] == event['inspection']['request_id']
                assert event['decision']['config_generation'] == manifest['generation']
                assert event['inspection']['ruleset_hash'] == manifest['ruleset_sha256']
            assert b['context']['connection_id'] == c['context']['connection_id']
            assert b['context']['request_id'] != c['context']['request_id']
            assert 0 < b['context']['request_ordinal'] < c['context']['request_ordinal']
            if marker:
                assert '9904001' in [a['signature_id'] for a in c['inspection']['alerts']]
            report.append({'cycle': cycle, 'passed': True, 'A': ack_a, 'B': ack_b, 'C': ack_c,
                           'recovery_ms_including_held_start': (ready_at-detected)*1000,
                           'degraded': degraded, 'restored': restored,
                           'connection': connection, 'b_request_id': b['context']['request_id'],
                           'c_request_id': c['context']['request_id']})
            write_json(cell.output / 'cycles.json', report)
        client.close(); client = None
        health_until(cell, 2)
        assert not list((cell.root / 'jobs').glob('job-*'))
        assert not [e for e in cell.barrier.events if e['event']=='barrier_error']
        write_json(cell.output / 'summary.json', {'passed': True, 'cycles': len(report),
                  'all_same_verified_h2_connection': True, 'origin_assertions': len(expected),
                  'barrier_scope': 'Actual EVE visibility delayed by inode rename after real ACK; control RPCs remain responsive; no modified EVE, fabricated alerts or completion.'})
    except Exception as exc:
        write_json(cell.output / 'failure.json', {'error': type(exc).__name__+': '+str(exc).replace(cell.token, '<redacted>'), 'completed_cycles': len(report)})
        raise
    finally:
        try:
            if client:
                client.close()
        finally:
            try:
                if hasattr(cell, 'barrier'):
                    cell.barrier.close()
                cell.scrape()
                write_json(cell.output / 'evidence.json', list(cell.evidence.values()))
                write_json(cell.output / 'health.json', cell.health)
                if (cell.root / 'origin.jsonl').exists():
                    shutil.copyfile(cell.root / 'origin.jsonl', cell.output / 'origin.jsonl')
            finally:
                cell.cleanup()


def run_generation_fence(args):
    args.checks, args.fail_mode, args.gate_overrides = True, 'CLOSE', {'request_timeout_ms':10000}
    cell = BarrierCell(args, 'generation-fence-final-B25', 'B', 'W1', 1)
    client, results, expected = None, [], {}
    try:
        cell.setup()
        initial = json.loads((cell.output/'manifest.json').read_text())
        candidate = copy.deepcopy(initial['config'])
        candidate['security_profiles'][0]['name'] += ' generation-fence'
        client = InteractiveClient(cell)
        client.send(op='request',id='fence-warm',path='/m4x/fence/warm')
        check_response(client.wait('fence-warm'),200)
        expected['/m4x/fence/warm']=1
        for operation in ('commit','rollback'):
            path='/m4x/fence/'+operation
            release=cell.barrier.hold(path)
            client.send(op='request',id=operation,path=path,method='POST',body='counted-checkout-must-not-forward')
            ack=wait_ack(cell,path)
            previous=cell.api('config')['version']['version']
            if operation=='commit':
                cell.api('config/candidate','PUT',candidate)
                changed=cell.api('policies/commit','POST',{'expected_version':previous})
            else:
                changed=cell.api('policies/rollback','POST',{'expected_version':previous})
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                health=cell.api('request-gate/health')
                if health.get('workers_ready')==2 and health.get('generation',0)>previous:
                    break
                time.sleep(.1)
            else:
                raise AssertionError('generation did not become healthy')
            release.set()
            held=client.wait(operation)
            assert held.get('error') or held.get('status')==503, held
            assert held.get('attempts',0)<=1, 'client replayed an already accepted checkout'
            wait_absent(ack['pid'],Path(ack['pcap']).parent)
            expected[path]=0
            control=path+'-control'
            client.send(op='request',id=operation+'-control',path=control)
            row=client.wait(operation+'-control');check_response(row,200)
            expected[control]=1
            inspect_origin(cell,expected)
            cell.scrape()
            events=[e for e in cell.evidence.values() if e['context']['path']==control]
            assert len(events)==1 and events[0]['decision']['config_generation']==health['generation']
            assert events[0]['inspection']['ruleset_hash']==initial['ruleset_sha256']
            results.append({'operation':operation,'passed':True,'previous_generation':previous,
                            'new_generation':health['generation'],'held_client':held,'control':row,'ack':ack})
            write_json(cell.output/'cases.json',results)
        client.close();client=None
        write_json(cell.output/'summary.json',{'passed':True,'cases':len(results),
                   'scope':'commit and rollback while accepted POST is held after real ACK; no old-generation forward; new-generation clean controls'})
    except Exception as exc:
        write_json(cell.output/'failure.json',{'error':str(exc).replace(cell.token,'<redacted>')})
        raise
    finally:
        try:
            if client:
                client.close()
        finally:
            try:
                if hasattr(cell,'barrier'):
                    cell.barrier.close()
                cell.scrape()
                write_json(cell.output/'evidence.json',list(cell.evidence.values()))
                if (cell.root/'origin.jsonl').exists():
                    shutil.copyfile(cell.root/'origin.jsonl',cell.output/'origin.jsonl')
            finally:
                cell.cleanup()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--worker-config', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cycles', type=int, default=100)
    args = parser.parse_args()
    args.bin_dir, args.output = args.bin_dir.resolve(), args.output.resolve()
    args.seconds, args.minimum, args.warmup, args.protocol = 0, 1, 0, 'h2'
    run_isolation(args)
    run_generation_fence(args)
