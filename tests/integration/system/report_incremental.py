"""Render actual diagnostic measurements from verified incremental copies.

Keeps original failures, distinguishes correctness from measurement validity,
and never promotes a pilot/partial SYS group to primary acceptance.
"""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(root, docs):
    root, docs = root.resolve(), docs.resolve()
    campaign = root.parents[1]
    source = json.loads((root / 'sources/identity.json').read_text())
    copies = sorted((root / 'system-evidence').glob('*/copy-verification.json'),
                    key=lambda p: json.loads(p.read_text())['time_utc_ns'])
    files, records = {}, {}
    for path in copies:
        receipt = json.loads(path.read_text())
        if receipt['status'] != 'PASS':
            continue
        for record in receipt['files']:
            key = record['local'].replace('\\', '/')
            files[key] = path.parent / key
            records[str(path.parent / key)] = record
    def read(path):
        record = records[str(path)]
        if not record['remote_sha256_verified'] or sha(path) != record['sha256']:
            raise ValueError('Evidence changed or unverified: ' + str(path))
        return json.loads(path.read_text(encoding='utf-8'))
    def read_lines(path):
        record = records[str(path)]
        if not record['remote_sha256_verified'] or sha(path) != record['sha256']:
            raise ValueError('Evidence changed or unverified: ' + str(path))
        return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line.strip()]
    summaries = []
    for name, path in sorted(files.items()):
        if name.count('/') == 1 and name.endswith('/summary.json'):
            data = read(path)
            summaries.append((path, data))
    pilots = [(p, d) for p, d in summaries if p.parent.name.startswith('performance-pilot-')]
    other = [(p, d) for p, d in summaries if not p.parent.name.startswith('performance-pilot-')]
    derived = root / 'derived'
    derived.mkdir(exist_ok=True)
    text = ['# Kết quả đo toàn hệ thống M1–M4', '',
            '**Chưa nghiệm thu hiệu năng toàn hệ thống. Các lượt dưới đây là pilot chẩn đoán; chưa có A/B primary, capacity, A/A hoặc soak 2 giờ + 30 phút.**', '',
            'Cập nhật UTC: ' + datetime.now(timezone.utc).isoformat() + '.', '',
            '- Code: `D:\\KLTN_M2`, nhánh `m2-refactor`; ứng viên production attempt 05 vẫn giữ SHA256 `' + source['B']['source_tree_sha256'] + '`.',
            '- Harness trên nhánh đã được sửa sau lúc đóng băng ứng viên; binary A/B và source B đã cài trên VM không thay đổi. Mỗi pilot ghi riêng hash driver và load generator.',
            '- Nhánh cũ A: `' + source['A']['ref'] + '`, commit `' + source['A']['commit'] + '`.',
            '- VM lab `.253`: 2 vCPU/2 GiB, topology T2. Product CPU cộng các cgroup riêng, đã bao worker; không cộng child lần hai. Peers dùng chung vCPU nên không gọi VM CPU là riêng firewall.',
            '- Không dùng các pilot để tính speedup, CI hoặc ký p99. Giữ mọi FAIL/INVALID và thiếu mẫu; không chọn lượt đẹp nhất.', '',
            '| Lượt | Variant | Giao dịch được kiểm đủ | Data oracle | Bộ phát tải | Phép đo | CPU sản phẩm (CPU-s) | CPU % / 1 vCPU | VM exec % (T2) | Peak PSS (MiB) | PSS mẫu đủ | MemAvailable nhỏ nhất |',
            '| --- | --- | ---: | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |']
    measurements, latencies, api_rows, product_api_failures, pilot_data = [], [], [], [], []
    for path, summary in pilots:
        oracle_path = path.parent / 'oracle.json'
        oracle = read(oracle_path) if str(oracle_path) in records else {}
        plan_path, effective_path = path.parent / 'plan.json', path.parent / 'effective.json'
        if str(plan_path) in records and str(effective_path) in records and oracle:
            pilot_data.append({'run': path.parent.name, 'path': path.parent, 'summary': summary, 'oracle': oracle,
                               'plan': read(plan_path), 'effective': read(effective_path)})
        cpu, mem = oracle.get('cpu', {}), oracle.get('memory', {})
        fmt = lambda value, divisor=1: f'{value/divisor:.3f}' if isinstance(value, (int, float)) else '—'
        total, verified = oracle.get('scheduled'), oracle.get('correct_client_and_origin')
        status = oracle.get('status', 'NOT_RUN')
        measurement = oracle.get('measurement_validity', {}).get('status', 'NOT_RUN')
        generator = oracle.get('generator', {}).get('valid')
        available = mem.get('minimum_available_fraction')
        vm_pct = None
        before_path, after_path = path.parent / 'resources-before.json', path.parent / 'resources-after.json'
        if str(before_path) in records and str(after_path) in records:
            before, after = read(before_path), read(after_path)
            if before.get('boot_id') == after.get('boot_id'):
                ticks = [end - start for start, end in zip(before['vm_cpu_ticks'], after['vm_cpu_ticks'])]
                if len(ticks) >= 8 and sum(ticks) > 0 and min(ticks) >= 0:
                    vm_pct = 100 * (sum(ticks) - ticks[3] - ticks[4] - ticks[7]) / sum(ticks)
        text.append('| `' + path.parent.name + '` | ' + summary.get('variant', 'unknown') + ' | ' + (f'{verified}/{total}' if total is not None else '—')
                    + ' | ' + status + ' | ' + ('PASS' if generator is True else 'INVALID' if generator is False else 'NOT_RUN') + ' | ' + measurement
                    + ' | ' + fmt(cpu.get('product_cpu_usec'), 1e6) + ' | ' + fmt(cpu.get('product_cpu_one_core_pct'))
                    + ' | ' + fmt(vm_pct) + ' | ' + fmt(mem.get('peak_principal_pss_bytes'), 2**20)
                    + ' | ' + (f"{mem['complete_samples']}/{mem['samples']}" if mem.get('samples') is not None else '—')
                    + ' | ' + (fmt(available, .01) + '%' if available is not None else '—') + ' |')
        measurements.append({'run': path.parent.name, 'scope': 'diagnostic', 'variant': summary.get('variant'), 'status': summary['status'],
                             'correctness': status, 'generator_valid': generator,
                             'scheduled': total, 'verified': verified, **cpu, **mem,
                             'evidence': path.relative_to(campaign).as_posix()})
        for endpoint in ('sessions_page100', 'session_detail'):
            stats = oracle.get('api_latency', {}).get(endpoint)
            if stats:
                api_rows.append({'run': path.parent.name, 'variant': summary.get('variant', 'unknown'),
                                 'endpoint': endpoint, 'samples': stats['samples'], 'errors': stats['errors'],
                                 'p99_ms': stats['p99_ms'], 'measurement': measurement,
                                 'reason': '; '.join(oracle.get('measurement_validity', {}).get('reasons', []))})
        api_path = path.parent / 'api.jsonl'
        if str(api_path) in records:
            server = {}
            for item in read_lines(api_path):
                if ' HTTP 5' in item.get('error', ''):
                    server[item['endpoint']] = server.get(item['endpoint'], 0) + 1
            if server:
                product_api_failures.append((path.parent.name, server, summary['status']))
        for cohort, stats in oracle.get('latency', {}).items():
            latencies.append({'run': path.parent.name, 'cohort': cohort, **stats, 'scope': 'diagnostic; insufficient primary budget'})
    text += ['', 'Các peak PSS là đỉnh lấy mẫu; không phải giới hạn liên tục. CPU và PSS giữ cửa sổ thật của từng lượt, có startup/polling/capture tùy harness. Pilot không có warm-up/lịch cặp/cỡ mẫu theo đặc tả; không tính speedup từ chúng.', '',
             '## Latency thực tế của pilot', '',
             '| Lượt | Cohort | n | p95 (ms) | p99 (ms) |', '| --- | --- | ---: | ---: | ---: |']
    for row in latencies:
        if row['cohort'].endswith(('scheduled_ttfb', 'scheduled_rtt', '/alert')):
            text.append(f"| `{row['run']}` | `{row['cohort']}` | {row['samples']} | {row['p95_ms']:.3f} | {row['p99_ms']:.3f} |")
    text += ['', 'Từng cohort cần ít nhất 2.000 mẫu để ký p99 theo đặc tả; những con số trên mô tả pilot. IPS marker bị drop không có RTT thành công và không đưa thời gian chờ timeout chủ đích vào latency ALLOW.', '',
             '## API quản trị trong pilot', '',
             '| Lượt | Variant | Endpoint | Lần gọi | Lỗi | p99 quan sát (ms) | Phép đo |',
             '| --- | --- | --- | ---: | ---: | ---: | --- |']
    for row in api_rows:
        text.append(f"| `{row['run']}` | {row['variant']} | `{row['endpoint']}` | {row['samples']} | {row['errors']} | {row['p99_ms']:.3f} | {row['measurement']} |")
    text += ['', 'Một giao dịch data đúng vẫn có thể đi cùng lỗi API quản trị. Khi endpoint lỗi, p99 là số quan sát chẩn đoán và lượt đo không đủ điều kiện so A/B.', '']
    if product_api_failures:
        text += ['### Đối chiếu lại HTTP 5xx từ dữ liệu gốc', '']
        for run, counts, raw_status in product_api_failures:
            detail = ', '.join(f'`{endpoint}` {count}' for endpoint, count in sorted(counts.items()))
            text.append(f'- `{run}`: {detail} lỗi 5xx; raw oracle={raw_status}. Đây là lỗi sản phẩm quan sát được, không phải lý do loại môi trường; ca chức năng FAIL và không đủ điều kiện claim hiệu năng.')
        text.append('')
    server_by_run = {run: sum(counts.values()) for run, counts, _ in product_api_failures}
    pairs = {}
    for row in pilot_data:
        plan = {key: value for key, value in row['plan'].items() if key != 'run_id'}
        effective = row['effective']
        comparable = {'plan': plan, 'config': effective['config'],
                      'm4_rules': effective['m4_rules_sha256'], 'ips_rules': effective['ips_rules_sha256'],
                      'background': row['summary'].get('background_sessions_target'),
                      'tabs': row['oracle'].get('collector', {}).get('tabs'),
                      'generator': row['summary'].get('generator_sha256')}
        key = hashlib.sha256(json.dumps(comparable, sort_keys=True).encode()).hexdigest()
        pairs.setdefault(key, []).append(row)
    matched = [({row['summary']['variant']: row for row in group})
               for group in pairs.values() if len(group) == 2 and {row['summary']['variant'] for row in group} == {'A-equivalent', 'B'}]
    if matched:
        text += ['### Cặp pilot cùng workload và cấu hình', '',
                 'Các hàng dưới đây chỉ là chẩn đoán: chưa có capacity, A/A, lịch cặp, warm-up và cỡ mẫu p99. CPU/RAM không có CI và không dùng để ký mức tăng tốc.', '',
                 '| Cặp | Workload | Variant | Run | Data đúng | API 5xx | CPU (CPU-s) | Peak PSS mẫu (MiB) | GET sạch p99 (ms; n) |',
                 '| ---: | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |']
        rejected_pairs = []
        for index, pair in enumerate(matched, 1):
            plan = pair['A-equivalent']['plan']
            workload = f"{plan['workload']}, {plan['rate']}/s, {plan['seconds']} s, {pair['A-equivalent']['summary']['background_sessions_target']} flow nền, {pair['A-equivalent']['oracle']['collector']['tabs']} tab"
            for variant in ('A-equivalent', 'B'):
                row = pair[variant]
                oracle = row['oracle']
                api_errors = server_by_run.get(row['run'], 0)
                get = oracle.get('latency', {}).get('m4_get/clean/scheduled_ttfb', {})
                text.append(f"| {index} | {workload} | {variant} | `{row['run']}` | {oracle['correct_client_and_origin']}/{oracle['scheduled']} | {api_errors} | {oracle['cpu']['product_cpu_usec']/1e6:.3f} | {oracle['memory']['peak_principal_pss_bytes']/2**20:.3f} | {get.get('p99_ms', float('nan')):.3f}; {get.get('samples', 0)} |")
            if pair['A-equivalent']['summary']['status'] != 'PASS' or pair['B']['summary']['status'] != 'PASS':
                rejected_pairs.append(index)
        text.append('')
        if rejected_pairs:
            text.append('Cặp ' + ', '.join(map(str, rejected_pairs)) + ' có lỗi sản phẩm/đo lường; không tính speedup hay non-regression từ các cặp này.')
            text.append('')
    failed_traffic = [row for row in pilot_data if row['oracle'].get('failures')]
    if failed_traffic:
        text += ['### Giao dịch sai trong pilot', '']
        for row in failed_traffic:
            failures = row['oracle']['failures']
            nonce = failures[0]['nonce']
            gate_path = row['path'] / 'gate.jsonl'
            codes = []
            if str(gate_path) in records:
                codes = sorted({item['item'].get('inspection', {}).get('error_code') for item in read_lines(gate_path)
                                if item['item'].get('context', {}).get('path') == nonce
                                and item['item'].get('inspection', {}).get('error_code')})
            before_path, after_path = row['path'] / 'health-before.json', row['path'] / 'health-after.json'
            restarts = None
            if str(before_path) in records and str(after_path) in records:
                before, after = read(before_path)['gate'], read(after_path)['gate']
                restarts = after['counters'].get('worker_restarts', 0) - before['counters'].get('worker_restarts', 0)
            text.append(f"- `{row['run']}`: {len(failures)}/{row['oracle']['scheduled']} giao dịch sai; ca đầu `{nonce}`; gate error={','.join(codes) or 'không có'}; worker restart={restarts if restarts is not None else 'chưa có mẫu'}. Giữ nguyên raw oracle và request evidence.")
        text.append('')
    benchmark_dir = root / 'commands' / 'm2-query-diagnostic-1'
    benchmark_receipt = benchmark_dir / 'receipt.json'
    if benchmark_receipt.exists():
        receipt = json.loads(benchmark_receipt.read_text(encoding='utf-8'))
        stdout = benchmark_dir / 'stdout.log'
        if receipt.get('status') != 'PASS' or sha(stdout) != receipt.get('stdout_sha256'):
            raise ValueError('M2 query diagnostic receipt invalid')
        rows = []
        for line in stdout.read_text(encoding='utf-8').splitlines():
            match = re.match(r'BenchmarkM2SessionQuery/(\d+)-\d+\s+(\d+)\s+(\d+) ns/op\s+(\d+) B/op\s+(\d+) allocs/op', line)
            if match:
                rows.append(tuple(map(int, match.groups())))
        if rows:
            text += ['### Chẩn đoán M2 Query trong tiến trình của B', '',
                     'Lệnh Linux trong receipt chạy trên source B đã đóng băng; chỉ đo `RuntimeStore.Query`, không gồm IPC, API hay tải M3/M4. Kết quả này không giải thích riêng nguyên nhân API mất 335 ms p95.', '',
                     '| Session | Iterations | ms/op | B/op | allocs/op |',
                     '| ---: | ---: | ---: | ---: | ---: |']
            for count, iterations, ns, bytes_per_op, allocs in rows:
                text.append(f'| {count} | {iterations} | {ns/1e6:.3f} | {bytes_per_op} | {allocs} |')
            text.append('')
    text += [
             '## Kết quả và điều tra', '']
    for path, summary in summaries:
        text.append('- `' + path.parent.name + '`: **' + summary['status'] + '**; restoration=' + str(summary.get('restoration', 'not recorded'))
                    + '; ' + (summary.get('reason') or summary.get('scope', 'xem oracle từng ca')).replace('\n', ' ') + '.')
    qualified = {}
    for path, summary in other:
        if not path.parent.name.startswith('upgrade-variant-') or summary.get('status') != 'PASS':
            continue
        runtime_path = path.parent / 'variant-runtime.json'
        assets_path = path.parent / 'common-deployment.json'
        if str(runtime_path) not in records or str(assets_path) not in records:
            continue
        runtime, assets = read(runtime_path), read(assets_path)
        variant = runtime['variant']
        expected_source = source['A']['git_tree_sha1'] if variant == 'A' else source['B']['source_tree_sha256']
        expected_hashes = runtime['binaries']
        source_matches = (runtime['source'].get('git_tree_sha1') == expected_source
                          if variant == 'A' else runtime['source'].get('source_tree_sha256') == expected_source)
        hashes_match = (all(runtime['process_hashes'][service]['sha256'] == value for service, value in expected_hashes.items())
                        and source_matches
                        and summary['source_tree_sha256'] == source['B']['source_tree_sha256']
                        and runtime['restoration'] == summary.get('restoration') == 'PASS'
                        and summary.get('m4_cases') == 10 and summary.get('routed', {}).get('status') == 'PASS')
        if not hashes_match:
            raise ValueError('Variant receipt mismatch: ' + path.parent.name)
        qualified[variant] = {'run': path.parent.name, 'source': expected_source,
                              'binary_hashes': expected_hashes, 'common_assets': {
                                  name: {key: value for key, value in details.items() if key.endswith('sha256')}
                                  for name, details in assets.items()},
                              'scope': '10 H2 TLS/coverage cases + four routed IDS/IPS controls; exact service hashes; restoration PASS'}
    if {'A', 'B'} <= qualified.keys():
        a_assets, b_assets = qualified['A']['common_assets'], qualified['B']['common_assets']
        if set(a_assets) != set(b_assets) or any(
                a_assets[name]['deployed_sha256'] != b_assets[name]['deployed_sha256'] for name in a_assets):
            raise ValueError('Common sensor deployment drift between A and B qualification')
    if qualified:
        text += ['', '## Qualification baseline và candidate', '',
                 '| Variant | Source identity | H2 cases | Routed controls | Restoration |',
                 '| --- | --- | ---: | ---: | --- |']
        for variant, data in sorted(qualified.items()):
            text.append('| ' + ('A-equivalent' if variant == 'A' else 'B') + ' | `' + data['source'] + '` | 10 | 4 | PASS |')
        text += ['', 'A dùng đúng engine/API/proxy từ nhánh cũ với YAML Suricata chung đã sửa coverage; YAML này khác nguồn A-original nên tên phép so là A-equivalent. API A không xuất metric M2 resync của B. Qualification chỉ xác nhận corpus nhỏ và khôi phục, chưa đóng mọi biến thể SYS.', '']
        (derived / 'variant-qualification.json').write_text(json.dumps(qualified, indent=2) + '\n', encoding='utf-8')
    text += ['', 'Pilot 2: 12 UDP marker bị DROP, origin=0, nhưng event UNCORRELATED vì gói đầu chưa có session. Oracle cũ coi đây là lỗi. Bản kiểm mới chỉ cho phép trường hợp này khi capture WAN/DMZ và conntrack có positive control chứng minh đúng tuple; không chấp nhận AMBIGUOUS hoặc thiếu bằng chứng. FAIL gốc được giữ.',
             'Pilot 3: 240/240 giao dịch UDP có packet oracle PASS, nhưng 100 giao dịch M4 sai outcome, 57 API poll lỗi và generator trễ. CPU sản phẩm 151,122 CPU-s/120,915 s; worker health dao động. Pilot có capture toàn gói trên VM 2 vCPU, nên chưa thể quy lỗi riêng cho code hay đo non-regression từ lượt này; dữ liệu lỗi vẫn giữ.', '',
             '## Điều kiện còn thiếu trước kết luận A/B', '',
             '- Hoàn tất G0–G3 và qualification nhánh cũ với coverage tương đương; binary/state/frontend đúng variant.',
             '- Calibration bộ phát tải/collector, capacity A, A/A và khóa lịch 66 cặp cùng thời lượng/mẫu.',
             '- Warm-up và barrier đo chính, validity môi trường/peer, đủ sample từng cohort, CI bootstrap theo cặp.',
             '- Soak 600 s warm idle + 7.200 s load fault + 1.800 s idle với cùng lifetime để đánh giá PSS/FD/goroutine.',
             '- Theo cadence đặc tả, riêng 132 lượt primary có sàn khoảng 148,9 giờ gồm warm-up, chưa tính marker hiếm/capacity/A/A/soak. Không tự giảm mẫu hoặc thời lượng.', '',
             'Bằng chứng đã kiểm hash: `' + str(root / 'system-evidence') + '`. Dữ liệu máy đọc: `derived/system-diagnostics.json` và `derived/latency-by-class.csv`.', '']
    (derived / 'system-diagnostics.json').write_text(json.dumps(measurements, indent=2) + '\n', encoding='utf-8')
    network = [p for p, d in other if p.parent.name.startswith('matrix-network-') and d.get('status') == 'PASS'
               and d.get('completed_cases') == 11 and d.get('restoration') == 'PASS']
    mapped = {}
    if network:
        for case, scope in {
            'SYS-08': 'TCP allow/explicit/default deny in P0 and P4; UDP/ICMP variants remain',
            'SYS-09': 'one established H2 first-match DROP after commit; remaining overlap variants remain',
            'SYS-10': 'one MASQUERADE case per P0/P4; other SNAT/mismatch variants remain',
            'SYS-11': 'one DNAT destination per P0/P4; second site/reused tuple remain',
            'SYS-16': 'routed original/translated session identity in named allow cases; full lifecycle remains',
            'SYS-19': 'one established H2 policy cutover; concurrent M3/held POST/rollback remain',
        }.items():
            mapped[case] = (network[-1], scope)
    if 'B' in qualified:
        qual = next(p for p, d in other if p.parent.name == qualified['B']['run'])
        for case, scope in {
            'SYS-25': 'routed IDS marker and origin control; remaining protocol/App-ID variants remain',
            'SYS-26': 'routed IPS marker drop and clean control; cache/alert-only variants remain',
            'SYS-35': 'TLS H2 GET/POST/upload in one site; H1/outbound/second site remain',
            'SYS-36': 'H2 clean and block on one connection; cancel/out-of-order/H1 remain',
            'SYS-42': '0/2KiB/48KiB marker body cases with common sensor YAML; 256KiB/4MiB remain',
        }.items():
            mapped[case] = (qual, scope)
    ledger_path = root / 'CASE_LEDGER.csv'
    with ledger_path.open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.DictReader(stream)
        columns = reader.fieldnames
        ledger = list(reader)
    subcases = []
    for row in ledger:
        if row['case_id'] not in mapped:
            continue
        evidence_path, scope = mapped[row['case_id']]
        if row['status'] not in ('NOT_RUN', 'PARTIAL'):
            raise ValueError('Refuse to replace decided case status: ' + row['case_id'])
        row.update(status='PARTIAL', vm_status='PARTIAL', candidate_source_hash=source['B']['source_tree_sha256'],
                   run_id=campaign.name, attempt=root.name,
                   evidence_path=evidence_path.relative_to(campaign).as_posix(), failure_or_gap=scope)
        subcases.append({'case_id': row['case_id'], 'status': 'PASS_NAMED_SUBSET', 'case_group_status': 'PARTIAL',
                         'scope': scope, 'evidence_path': row['evidence_path'],
                         'evidence_sha256': sha(evidence_path)})
    with ledger_path.open('w', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader(); writer.writerows(ledger)
    (derived / 'verified-subcases.json').write_text(json.dumps(subcases, indent=2) + '\n', encoding='utf-8')
    with (derived / 'latency-by-class.csv').open('w', encoding='utf-8', newline='') as out:
        columns = ['run', 'cohort', 'samples', 'p50_ms', 'p95_ms', 'p99_ms', 'max_ms', 'scope']
        writer = csv.DictWriter(out, fieldnames=columns)
        writer.writeheader(); writer.writerows(latencies)
    (docs / 'M1_M4_SYSTEM_PERFORMANCE_RESULTS.md').write_text('\n'.join(text), encoding='utf-8')
    update = ['<!-- INCREMENTAL-ACCEPTANCE-START -->', '## Cập nhật nghiệm thu ngày 02/12/2026', '',
              'Các ca dưới đây đã có archive/file hash được kiểm trên host; chỉ đóng phạm vi ca con. Số đo CPU/RAM/latency thật được ghi trong [báo cáo performance](M1_M4_SYSTEM_PERFORMANCE_RESULTS.md).', '']
    for path, summary in other:
        update.append('- `' + path.parent.name + '`: **' + summary['status'] + '**, '
                      + str(summary.get('completed_cases', summary.get('m4_cases', 0))) + ' ca; restoration=' + str(summary.get('restoration', 'not recorded'))
                      + '. ' + summary.get('scope', 'Named subcases').replace('\n', ' ') + '.')
    update += ['', 'Main CASE_LEDGER ghi PARTIAL cho 11 nhóm có ca con đã kiểm; các biến thể còn thiếu giữ nguyên trong cột gap. A/B primary, capacity, A/A và soak tổng thể: **NOT_RUN**. Chưa ký toàn hệ thống.', '<!-- INCREMENTAL-ACCEPTANCE-END -->', '']
    acceptance = docs / 'M1_M4_SYSTEM_ACCEPTANCE_RESULTS.md'
    content = acceptance.read_text(encoding='utf-8')
    start, end = '<!-- INCREMENTAL-ACCEPTANCE-START -->', '<!-- INCREMENTAL-ACCEPTANCE-END -->'
    if start in content:
        content = content[:content.index(start)] + content[content.index(end) + len(end):].lstrip('\n')
    first, rest = content.split('\n', 1)
    acceptance.write_text(first + '\n\n' + '\n'.join(update) + '\n' + rest.lstrip('\n'), encoding='utf-8')
    print(json.dumps({'verified_incremental_runs': len(summaries), 'measured_pilots': len(measurements),
                      'primary': 'NOT_RUN', 'report': str(docs / 'M1_M4_SYSTEM_PERFORMANCE_RESULTS.md')}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--docs', type=Path, required=True)
    args = parser.parse_args()
    main(args.root, args.docs)
