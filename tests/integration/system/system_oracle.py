"""Independent joins for the whole-system diagnostic/qualification workload.

No missing response/evidence/counter is converted into a successful zero.
Primary sign-off remains the separately registered paired evaluator's job.
"""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re

from performance_contract import nearest_rank
from resource_sampler import cpu_delta


def lines(path):
    with Path(path).open(encoding='utf-8') as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def quantiles(values):
    return {'samples': len(values),
            'p50_ms': nearest_rank(values, .50) if values else None,
            'p95_ms': nearest_rank(values, .95) if values else None,
            'p99_ms': nearest_rank(values, .99) if values else None,
            'max_ms': max(values) if values else None}


def classify_management_errors(calls, collector):
    """Keep product HTTP 5xx outcomes distinct from broken observation."""
    observed = [row['error'] for rows in calls.values() for row in rows if row.get('error')]
    server = [error for error in observed if re.search(r'\bHTTP 5\d\d\b', error)]
    other = [error for error in observed if not re.search(r'\bHTTP 5\d\d\b', error)]
    receipt_matches = (collector.get('status') in ('PASS', 'INVALID')
                       and sorted(collector.get('errors', [])) == sorted(observed)
                       and (collector['status'] == 'PASS') == (not observed))
    return {'status': 'FAIL' if server else 'INVALID' if other or not receipt_matches else 'PASS',
            'server_errors': len(server), 'other_errors': len(other),
            'collector_receipt_matches': receipt_matches}


def audit(expected, actual, gate_events, sensor_events, origins, generation, rules_hash, udp_proof=None):
    failures, missing, latency = [], [], defaultdict(list)
    exp = {row['nonce']: row for row in expected}
    if len(exp) != len(expected):
        raise ValueError('Expected nonce reused')
    by_nonce = defaultdict(list)
    for row in actual:
        by_nonce[row['nonce']].append(row)
    gates = defaultdict(dict)
    for receipt in gate_events:
        item = receipt['item']
        context = item.get('context', {})
        if context.get('path') in exp:
            gates[context['path']][context.get('request_id')] = item
    alerts = defaultdict(dict)
    for receipt in sensor_events:
        item = receipt['item']
        tup = item.get('observed_tuple') or {}
        key = (tup.get('src_ip'), tup.get('src_port'), tup.get('dst_ip'), tup.get('dst_port'), tup.get('protocol'))
        identity = item.get('event_id') or item.get('id') or json.dumps(item, sort_keys=True)
        previous = alerts[key].get(identity)
        if previous is None or receipt['visible_monotonic_ns'] < previous['visible_monotonic_ns']:
            alerts[key][identity] = receipt
    ledger = defaultdict(list)
    for origin in origins:
        path = origin.get('path') or origin.get('nonce')
        if path in exp:
            ledger[path].append(origin)
    correct, allowed_bytes, unexpected_timeouts, duplicates = 0, 0, 0, 0
    for nonce, fixture in exp.items():
        errors = []
        missing_before = len(missing)
        rows = by_nonce.get(nonce, [])
        if len(rows) != 1:
            errors.append('client count ' + str(len(rows)))
            duplicates += max(0, len(rows) - 1)
            failures.append({'nonce': nonce, 'errors': errors})
            continue
        row = rows[0]
        for key in ('index', 'class', 'class_index', 'marker', 'source', 'source_port',
                    'expected_origin', 'expected_status', 'body_bytes', 'body_sha256', 'planned_cancel'):
            if row.get(key) != fixture.get(key):
                errors.append('fixture identity ' + key)
        if row.get('not_started') or row.get('transport_attempts') != 1:
            errors.append('unstarted/retried transaction')
        routed = fixture['class'].startswith('routed_')
        dropped = routed and not fixture['expected_origin']
        if row.get('status') != fixture['expected_status']:
            errors.append('response status')
        if dropped:
            if not row.get('timeout') or row.get('first_byte_ns'):
                errors.append('expected deliberate IPS response absence')
        elif row.get('error') or not row.get('body_ok'):
            errors.append('response error/digest')
            unexpected_timeouts += int(row.get('timeout', False))
        if not routed and (not row.get('verified_tls') or row.get('protocol') != 'HTTP/2.0'):
            errors.append('TLS verification/protocol')
        if routed:
            seen = ledger[nonce]
            if len(seen) != fixture['expected_origin']:
                errors.append('routed forbidden/missing/duplicate origin')
            if fixture['class'] == 'routed_udp_ips' and seen:
                header = nonce + '|' + ('NGFW_M3_UDP_TEST_|' if fixture['marker'] else '')
                digest = hashlib.sha256((header + 'u' * (256 - len(header))).encode()).hexdigest()
                if seen[0].get('sha256') != digest or seen[0].get('bytes') != 256:
                    errors.append('UDP origin digest')
            if fixture['marker']:
                destination, port = fixture['destination'].rsplit(':', 1)
                key = (fixture['source'], fixture['source_port'], destination, int(port),
                       17 if fixture['class'] == 'routed_udp_ips' else 6)
                expected_sensor = 'ids' if fixture['class'] == 'routed_tcp_ids' else 'ips'
                matches = [receipt for receipt in alerts[key].values()
                           if str(receipt['item'].get('signature_id')) == str(fixture['expected_sid'])
                           and receipt['item'].get('sensor_id') == expected_sensor]
                if not matches:
                    missing.append({'nonce': nonce, 'evidence': 'M3 expected SID'})
                else:
                    receipt = min(matches, key=lambda item: item['visible_monotonic_ns'])
                    event = receipt['item']
                    if event.get('correlation_state') != 'CORRELATED' or not event.get('session_id'):
                        proof = (udp_proof or {}).get(nonce, {})
                        first_udp_drop = (fixture['class'] == 'routed_udp_ips' and dropped
                            and event.get('correlation_state') == 'UNCORRELATED' and not event.get('session_id')
                            and proof.get('status') == 'PASS' and proof.get('first_packet_drop_without_session')
                            and proof.get('tuple') == [fixture['source'], fixture['source_port'], destination, int(port)])
                        if not first_udp_drop:
                            errors.append('M3 identity ambiguous/missing')
                    if event.get('verdict') != ('ALERT' if expected_sensor == 'ids' else 'DROP'):
                        errors.append('M3 verdict')
                    delay = (receipt['visible_monotonic_ns'] - row['write_done_ns']) / 1e6
                    if delay < 0:
                        errors.append('M3 stale evidence')
                    else:
                        latency[fixture['class'] + '/alert'].append(delay)
        else:
            events = list(gates[nonce].values())
            if len(events) != 1:
                missing.append({'nonce': nonce, 'evidence': 'M4 unique request evidence', 'count': len(events)})
            else:
                event = events[0]
                context, inspected, decision = (event.get(k, {}) for k in ('context', 'inspection', 'decision'))
                identity = context.get('request_id')
                if not identity or identity != inspected.get('request_id') or identity != decision.get('request_id'):
                    errors.append('M4 request identity')
                if (decision.get('config_generation') != generation or decision.get('coverage') != 'COMPLETE'
                        or inspected.get('coverage') != 'COMPLETE' or not inspected.get('completed')
                        or inspected.get('ruleset_hash') != rules_hash):
                    errors.append('M4 generation/coverage/ruleset')
                if decision.get('verdict') != ('BLOCK' if fixture['marker'] else 'ALLOW'):
                    errors.append('M4 verdict')
                if fixture['marker'] and str(fixture['expected_sid']) not in [str(a.get('signature_id')) for a in inspected.get('alerts', [])]:
                    errors.append('M4 expected SID')
            counts = Counter(item.get('event') for item in ledger[nonce])
            if counts['start'] != fixture['expected_origin'] or counts['complete'] != fixture['expected_origin']:
                errors.append('M4 forbidden/missing/duplicate origin')
            for entry in ledger[nonce]:
                if entry.get('event') == 'complete' and (entry.get('body_bytes') != fixture['body_bytes'] or entry.get('body_sha256') != fixture['body_sha256']):
                    errors.append('M4 raw origin digest')
        if row.get('first_byte_ns'):
            cohort = fixture['class'] + ('/marker/' if fixture['marker'] else '/clean/')
            active = (row['first_byte_ns'] - row['sent_monotonic_ns']) / 1e6
            scheduled = active + row['scheduler_lateness_ns'] / 1e6
            total = (row['finished_monotonic_ns'] - row['sent_monotonic_ns']) / 1e6
            if min(active, scheduled, total) < 0:
                errors.append('non-monotonic client times')
            elif routed:
                latency[cohort + 'active_rtt'].append(total)
                latency[cohort + 'scheduled_rtt'].append(total + row['scheduler_lateness_ns'] / 1e6)
            else:
                latency[cohort + 'active_ttfb'].append(active)
                latency[cohort + 'scheduled_ttfb'].append(scheduled)
                latency[cohort + 'total'].append(total)
        if errors:
            failures.append({'nonce': nonce, 'errors': errors})
        elif len(missing) == missing_before:
            correct += 1
            if fixture['expected_origin']:
                allowed_bytes += row.get('response_bytes', 0)
    extras = sorted(set(by_nonce) - set(exp))
    if extras:
        failures.append({'unexpected_client_nonces': extras})
    lateness = [row['scheduler_lateness_ns'] / 1e6 for row in actual if not row.get('not_started')]
    generator = {'scheduled': len(expected), 'started': len(lateness), 'lateness': quantiles(lateness),
                 'late_over_10ms_fraction': sum(value > 10 for value in lateness) / len(expected) if expected else None}
    generator['valid'] = bool(expected and len(lateness) / len(expected) >= .995
                              and nearest_rank(lateness, .99) <= 5
                              and generator['late_over_10ms_fraction'] <= .001)
    return {'status': 'NOT_RUN' if not exp else 'FAIL' if failures else 'PARTIAL' if missing else 'PASS',
            'scope': 'workload correctness only; primary gates/statistics are separate',
            'scheduled': len(expected), 'correct_client_and_origin': correct,
            'allowed_response_bytes': allowed_bytes, 'unexpected_timeouts': unexpected_timeouts,
            'duplicates': duplicates, 'failures': failures, 'missing_evidence': missing,
            'generator': generator, 'latency': {key: quantiles(values) for key, values in latency.items()}}


def evaluate(output):
    output = Path(output)
    metadata = json.loads((output / 'effective.json').read_text())
    expected, actual = list(lines(output / 'traffic/expected.jsonl')), list(lines(output / 'traffic/client.jsonl'))
    gates, events, origins = (list(lines(output / name)) for name in ('gate.jsonl', 'events.jsonl', 'origins.jsonl'))
    proof_path = output / 'udp-packet-oracle.json'
    udp_proof = json.loads(proof_path.read_text()) if proof_path.exists() else None
    result = audit(expected, actual, gates, events, origins, metadata['generation'], metadata['m4_rules_sha256'], udp_proof)
    before, after = (json.loads((output / ('resources-' + phase + '.json')).read_text()) for phase in ('before', 'after'))
    try:
        result['cpu'] = cpu_delta(before, after)
        result['cpu']['ms_per_verified_unit'] = result['cpu']['product_cpu_usec'] / 1000 / result['correct_client_and_origin'] if result['status'] == 'PASS' and result['correct_client_and_origin'] else None
    except ValueError as exc:
        result['cpu'] = {'unavailable': str(exc)}
    samples = list(lines(output / 'resources.jsonl'))
    complete = [row for row in samples if row.get('process_memory_complete')]
    result['memory'] = {'samples': len(samples), 'complete_samples': len(complete),
                        'peak_principal_pss_bytes': max((row['pss_principal_bytes'] for row in complete), default=None),
                        'minimum_available_fraction': min((row['vm_meminfo']['MemAvailable'] / row['vm_meminfo']['MemTotal'] for row in samples if 'vm_meminfo' in row), default=None)}
    result['sampler'] = json.loads((output / 'resources.receipt.json').read_text())
    result['collector'] = json.loads((output / 'collector-receipt.json').read_text()) if (output / 'collector-receipt.json').exists() else {'status': 'NOT_RECORDED'}
    result['api_latency'] = {}
    calls = defaultdict(list)
    for row in lines(output / 'api.jsonl'):
        calls[row['endpoint']].append(row)
    for endpoint, rows in calls.items():
        result['api_latency'][endpoint] = {**quantiles([r['elapsed_ms'] for r in rows]), 'errors': sum(bool(r.get('error')) for r in rows)}
    result['management'] = classify_management_errors(calls, result['collector'])
    reasons = []
    if not result['generator']['valid']:
        reasons.append('generator scheduling outside registered bounds')
    if result['sampler']['status'] != 'PASS':
        reasons.append('sampler invalid')
    if not result['management']['collector_receipt_matches'] or result['management']['other_errors']:
        reasons.append('collector errors or missing receipt')
    if result['cpu'].get('unavailable'):
        reasons.append('CPU endpoints unavailable')
    result['measurement_validity'] = {'status': 'INVALID' if reasons else 'DIAGNOSTIC_ONLY', 'reasons': reasons}
    result['overall_status'] = (result['status'] if result['status'] != 'PASS' else
                                'FAIL' if result['management']['server_errors'] else
                                'INVALID' if reasons else 'PASS')
    if result['overall_status'] != 'PASS':
        result['cpu']['ms_per_verified_unit'] = None
    (output / 'oracle.json').write_text(json.dumps(result, indent=2) + '\n')
    return result
