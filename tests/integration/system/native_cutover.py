"""Diagnostic: hold an origin response until a real native profile cutover."""
import argparse
import copy
import http.client
import json
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
from native_lab import ROOT, api, require_clone, run, save, wait_for
from native_activation_cycles import candidate, ready
from native_peer import allocate_ports


def server(path):
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('10.20.0.10', 18086))
        listener.listen(1)
        (path / 'listening').touch()
        listener.settimeout(30)
        with listener.accept()[0] as conn:
            conn.settimeout(20)
            data = b''
            while b'\r\n\r\n' not in data:
                piece = conn.recv(4096)
                if not piece:
                    raise RuntimeError('Client closed before request')
                data += piece
            save(path / 'origin-start.json', {'utc_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns(),
                                              'request': data.decode()})
            wait_for(lambda: (path / 'release').exists(), 20)
            began = time.monotonic_ns()
            conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n' + b'S' * 1024)
            save(path / 'origin-response.json', {'sent_ns': began, 'complete_ns': time.monotonic_ns()})
            conn.settimeout(3)
            data = b''
            try:
                while b'\r\n\r\n' not in data:
                    block = conn.recv(4096)
                    if not block:
                        break
                    data += block
            except TimeoutError:
                pass
            save(path / 'origin-next.json', {'complete': b'\r\n\r\n' in data, 'bytes': len(data)})
            if b'\r\n\r\n' in data:
                conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n' + b'S' * 1024)


def client(path, port):
    conn = http.client.HTTPConnection('10.20.0.10', 18086, timeout=15,
                                      source_address=('192.0.2.11', port))
    began = time.monotonic_ns()
    row = {'source_port': port, 'began_ns': began, 'status': None}
    try:
        conn.request('GET', '/hold/' + path.name)
        response = conn.getresponse()
        row.update(status=response.status, first_byte_ns=time.monotonic_ns(), body_ok=response.read() == b'S' * 1024)
        row['next_status'] = None
        conn.sock.settimeout(.75)
        try:
            conn.request('GET', '/hold/' + path.name + '/NGFW_M3_TEST_after-cutover')
            second = conn.getresponse()
            row['next_status'] = second.status
            second.read()
        except TimeoutError:
            row['next_error'] = 'TimeoutError'
    except Exception as exc:
        row.update(error=type(exc).__name__)
    finally:
        conn.close()
        row['done_ns'] = time.monotonic_ns()
        save(path / 'client.json', row)


def main(args):
    require_clone()
    source = args.source
    output = ROOT / ('transitions-response-probe-' + str(time.time_ns()))
    output.mkdir(mode=0o700)
    original = api('config')
    current = json.loads((ROOT / 'native-current.json').read_text())
    assert current['source'] == str(source), 'Candidate/source mismatch'
    summary = {'status': 'RUNNING', 'source_tree_sha256': current['source_tree_sha256'],
               'scope': 'diagnostic held-response profile cutover; explicit 15-second held-client deadline, not normal-load SLO'}
    profiles = [('P0', 'P2'), ('P1', 'P2'), ('P2', 'P4'), ('P4', 'P2'), ('P2', 'P0'), ('P4', 'P0')]
    sequence = profiles * 3
    save(output / 'expected-plan.json', {'profiles': sequence,
                                        'expected': 'held clean response forwards once; following marker on same TCP drops in IPS and reaches origin in OFF',
                                        'replicas': 3, 'required_cases': len(sequence), 'client_deadline_seconds': 15})
    processes, captures = [], []
    results = []
    def activate(profile):
        cfg = candidate(source, profile)
        base = copy.deepcopy(next(p for p in cfg['policies'] if p['id'] == 'dmz-ips'))
        base.update(id='cutover-response', name='cutover-response', services=['tcp:18086'], priority=999)
        cfg['policies'].append(base)
        api('config/candidate', 'PUT', cfg)
        receipt = api('policies/commit', 'POST', {'expected_version': api('config')['version']['version'],
                                                'comment': 'Response-cutover diagnostic ' + profile})
        wait_for(lambda: ready(receipt['version'], profile))
        return receipt
    try:
        for interface in ('fw-wan', 'fw-dmz'):
            log = (output / (interface + '.capture.log')).open('wb')
            process = subprocess.Popen(['tcpdump', '-U', '-n', '-i', interface, '-w', str(output / (interface + '.pcap')),
                                        'tcp port 18086'], stdout=log, stderr=log)
            captures.append((process, log))
        for index, (before, after) in enumerate(sequence, 1):
            phase = output / (str(index).zfill(2) + '-' + before + '-' + after)
            phase.mkdir()
            activate(before)
            with (phase / 'helper.log').open('w') as log:
                origin = subprocess.Popen(['ip', 'netns', 'exec', 'sys1-dmz', sys.executable, __file__,
                                           'server', str(phase)], stdout=log, stderr=log)
                processes.append(origin)
                wait_for(lambda: (phase / 'listening').exists(), 5)
                source_port = allocate_ports(1)[0]
                peer = subprocess.Popen(['ip', 'netns', 'exec', 'sys1-wan', sys.executable, __file__,
                                         'client', str(phase), str(source_port)], stdout=log, stderr=log)
                processes.append(peer)
                wait_for(lambda: (phase / 'origin-start.json').exists(), 5)
                receipt = activate(after)
                save(phase / 'cutover.json', receipt)
                save(phase / 'release.json', {'monotonic_ns': time.monotonic_ns(), 'utc_ns': time.time_ns()})
                (phase / 'release').touch()
                peer.wait(20)
                origin.wait(10)
            row = json.loads((phase / 'client.json').read_text())
            release = json.loads((phase / 'release.json').read_text())['monotonic_ns']
            row['response_after_release_ms'] = (row['first_byte_ns'] - release) / 1e6 if row.get('first_byte_ns') else None
            blocked = after in ('P2', 'P4')
            at_origin = json.loads((phase / 'origin-next.json').read_text())
            correct = (row['status'] == 200 and row.get('body_ok') and
                       row.get('next_status') == (None if blocked else 200) and at_origin['complete'] == (not blocked))
            if blocked and row['status'] == 200:
                def event():
                    for item in api('security/events?signature_id=9900100&sensor_id=ips&limit=200')['items']:
                        identity = item.get('observed_tuple') or {}
                        if identity.get('src_port') == source_port and identity.get('dst_port') == 18086:
                            return item
                    return None
                observation = wait_for(event, 10)
                save(phase / 'marker-event.json', observation)
                correct = correct and observation['verdict'] == 'DROP' and observation['correlation_state'] == 'CORRELATED'
            row.update(transition=phase.name, status_outcome='PASS' if correct else 'FAIL', origin_next=at_origin)
            results.append(row)
            save(output / 'subcase-results.json', results)
            print(json.dumps(row), flush=True)
        summary['status'] = 'PASS' if len(results) == len(sequence) and all(r['status_outcome'] == 'PASS' for r in results) else 'FAIL'
        summary.update(required_cases=len(sequence), completed_cases=len(results))
    except BaseException as exc:
        summary.update(status='FAIL', reason=str(exc))
        raise
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
                process.wait(10)
        for process, log in captures:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                process.wait(10)
            log.close()
        try:
            api('config/candidate', 'PUT', original['running'])
            api('policies/commit', 'POST', {'expected_version': api('config')['version']['version'], 'comment': 'Restore response probe'})
            wait_for(lambda: api('request-gate/health').get('workers_ready') == 2)
            api('config/candidate', 'PUT', original['candidate'])
            if original['candidate_validation']['state'] == 'VALID':
                api('policies/validate', 'POST', {})
            assert api('config')['running'] == original['running']
            summary['restoration'] = 'PASS'
        except Exception as exc:
            summary.update(status='FAIL', restore_error=str(exc))
        save(output / 'summary.json', summary)
        print(json.dumps({'output': str(output), 'status': summary['status']}), flush=True)
    if summary['status'] != 'PASS':
        raise RuntimeError('Cutover response probe failed')


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'server':
        server(Path(sys.argv[2]))
    elif len(sys.argv) > 1 and sys.argv[1] == 'client':
        client(Path(sys.argv[2]), int(sys.argv[3]))
    else:
        parser = argparse.ArgumentParser()
        parser.add_argument('--source', required=True, type=Path)
        parser.add_argument('--remote-root', required=True, type=Path)
        signal.signal(signal.SIGTERM, signal.default_int_handler)
        main(parser.parse_args())
