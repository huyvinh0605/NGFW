"""Native routed/NAT/first-match integration with origin and session oracles.

Named subcases of SYS-08/09/10/11/16/17/19; no claim to cover the missing
VLAN, zone-mismatch, delayed-EVE, overflow or source-revoke variants.
"""
import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import signal
import time

from native_lab import ROOT, api, configuration, require_clone, run, save, wait_for
from native_peer import allocate_ports
from native_cases import H2, expect, origin
from system_trial import commit


def get_session(source, port):
    data = api('sessions?connection_type=FORWARD&page_size=100&source_ip=' + source + '&source_port=' + str(port))
    items = [s for s in data['items'] if s.get('original_tuple', {}).get('src_ip') == source
             and s.get('original_tuple', {}).get('src_port') == port]
    if len(items) > 1:
        raise AssertionError('A fresh tuple was associated with multiple sessions')
    return items[0] if items else None


def main(args):
    require_clone()
    current = json.loads((ROOT / 'native-current.json').read_text())
    assert current['source'] == str(args.source)
    output = ROOT / ('matrix-network-' + str(time.time_ns()))
    output.mkdir(mode=0o700)
    before = api('config')
    save(output / 'config-before.json', before)
    summary = {'status': 'RUNNING', 'source_tree_sha256': current['source_tree_sha256'],
               'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               'scope': 'Named routed/NAT/first-match subcases; not complete SYS groups'}
    results, clients = [], []
    def probe(profile, label, namespace, source, dest, port, wanted, nat=None, marker=False):
        chosen = allocate_ports(1)[0]
        nonce = '/network/' + output.name + '/' + profile + '/' + label
        case = {'source': source, 'source_port': chosen, 'dest': dest, 'port': port,
                'path': nonce, 'marker': 'NGFW_M3_TEST_network' if marker else '', 'timeout': .7 if wanted is None else 2}
        save(output / (profile + '-' + label + '-expected.json'), {'case': case, 'status': wanted, 'origin': int(wanted == 200), 'nat': nat})
        rows = json.loads(run('ip', 'netns', 'exec', namespace, 'python3', Path(__file__).with_name('native_peer.py'), 'cases', json.dumps({'cases': [case]})))
        row = rows[0]
        save(output / (profile + '-' + label + '-client.json'), row)
        assert row['status'] == wanted, 'Network outcome mismatch: ' + label
        if wanted is None:
            assert row.get('error') == 'TimeoutError', 'DENY must drop, not merely reach a closed service'
        origin_file = ROOT / ('origin-wan.jsonl' if namespace == 'sys1-lan' else 'origin-dmz.jsonl')
        ledger = [json.loads(line) for line in origin_file.read_text().splitlines()]
        received = [item for item in ledger if item['path'] == nonce]
        assert len(received) == int(wanted == 200), 'Network origin count mismatch'
        record = {'profile': profile, 'case': label, 'status': 'PASS', 'origin': received, 'client': row}
        if wanted == 200:
            session = wait_for(lambda: get_session(source, chosen), 10)
            assert session['connection_type'] == 'FORWARD'
            assert session['original_tuple']['src_ip'] == source
            assert session['original_tuple']['dst_ip'] == dest
            assert session['original_tuple']['dst_port'] == port
            if nat == 'DNAT':
                assert session['nat']['dnat']
                assert session['translated_tuple']['dst_ip'] == '10.20.0.10'
                assert session['translated_tuple']['dst_port'] == 18080
            if nat == 'SNAT':
                assert session['nat']['snat']
                assert session['translated_tuple']['src_ip'] == '192.0.2.2'
                assert received[0]['peer'][0] == '192.0.2.2'
            record['session'] = session
            record['detail'] = api('sessions/' + session['session_id'])
        results.append(record)
        save(output / 'subcase-results.json', results)
    try:
        for profile in ('P0', 'P4'):
            cfg = configuration(args.source, profile)
            cfg['policies'] = [p for p in cfg['policies'] if p['id'] != 'app-guard-test']
            assert ':18083' in run('ip', 'netns', 'exec', 'sys1-dmz', 'ss', '-ltn', 'sport', '=', ':18083'), 'Default-deny target must have a live listener'
            # A P0 profile has no request gate, so use a generation-only barrier.
            if profile == 'P0':
                api('config/candidate', 'PUT', cfg)
                changed = api('policies/commit', 'POST', {'expected_version': api('config')['version']['version'], 'comment': 'Network P0 oracle'})
                wait_for(lambda: api('config')['version']['version'] == changed['version'])
            else:
                commit(cfg, 'Network P4 oracle')
            probe(profile, 'routed-clean', 'sys1-wan', '192.0.2.10', '10.20.0.10', 18080, 200)
            probe(profile, 'explicit-deny', 'sys1-wan', '192.0.2.10', '10.20.0.10', 18082, None)
            probe(profile, 'default-deny', 'sys1-wan', '192.0.2.10', '10.20.0.10', 18083, None)
            probe(profile, 'dnat-clean', 'sys1-wan', '192.0.2.10', '192.0.2.2', 18443, 200, nat='DNAT')
            probe(profile, 'masquerade-clean', 'sys1-lan', '192.168.10.10', '192.0.2.10', 18080, 200, nat='SNAT')
            save(output / (profile + '-nft.json'), json.loads(run('nft', '-j', 'list', 'ruleset')))
        # Keep one downstream H2 connection across an authoritative L3 deny.
        h2 = H2(args.remote_root / 'harness/h2client', output,
                ca='/var/lib/ngfw/inbound-tls/frontend.ca.crt', server_name='published.example.test')
        clients.append(h2)
        first = h2.request('before-policy-deny'); expect(first, 200, 1)
        cfg = copy.deepcopy(api('config')['running'])
        rule = copy.deepcopy(next(p for p in cfg['policies'] if p['id'] == 'inspect-inbound'))
        rule.update(id='network-deny-before-gate', name='Network deny before gate', action='DROP', priority=1)
        rule['source_addresses'] = [first['local'].rsplit(':', 1)[0] + '/32']
        rule.pop('security_profile_id', None)
        cfg['policies'].insert(0, rule)
        cutover = commit(cfg, 'First-match deny before M4 gate')
        held = h2.request('after-policy-deny')
        origin(held, 0)
        assert held.get('error') or held.get('status') in (403, 503), 'Policy deny permitted an H2 transaction'
        h2.close(); clients.remove(h2)
        results.append({'case': 'established-h2-first-match-deny', 'status': 'PASS', 'generation': cutover['version'], 'client': held})
        save(output / 'subcase-results.json', results)
        summary.update(status='PASS', completed_cases=len(results))
    except BaseException as exc:
        summary.update(status='FAIL', error_type=type(exc).__name__, reason=str(exc), completed_cases=len(results))
        raise
    finally:
        for client in clients:
            client.close()
        try:
            commit(before['running'], 'Restore native network subcases')
            api('config/candidate', 'PUT', before['candidate'])
            if before['candidate_validation']['state'] == 'VALID':
                api('policies/validate', 'POST', {})
            assert api('config')['running'] == before['running']
            summary['restoration'] = 'PASS'
        except BaseException as exc:
            summary.update(status='FAIL', restoration='FAIL', restoration_error=str(exc))
        save(output / 'summary.json', summary)
        print(json.dumps({'output': str(output), 'status': summary['status'], 'completed_cases': len(results)}), flush=True)
    if summary['status'] != 'PASS':
        raise RuntimeError('Network subcases/restoration failed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--remote-root', type=Path, required=True)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main(parser.parse_args())
