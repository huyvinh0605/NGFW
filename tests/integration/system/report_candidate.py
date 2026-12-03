"""Report the current candidate only, using verified copied evidence.

Historical attempts remain available and never count toward new-binary
acceptance automatically. A command exit alone does not close a SYS group.
"""
import argparse
import collections
import csv
import hashlib
import json
from pathlib import Path
import shutil
from datetime import datetime, timezone

from resource_sampler import cpu_delta


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(root):
    root = root.resolve()
    campaign = root.parents[1]
    identity = load(root / 'sources/identity.json')
    source_hash = identity['B']['source_tree_sha256']
    copies = sorted((p for p in (root / 'native-evidence').glob('attempt-*')
                     if (p / 'copy-verification.json').exists() and load(p / 'copy-verification.json').get('status') == 'PASS'),
                    key=lambda p: int(p.name.split('-')[-1]))
    evidence = copies[-1] if copies else None
    records = {r['local'].replace('\\', '/'): r for r in load(evidence / 'copy-verification.json')['files']} if evidence else {}
    def verified(path):
        key = path.relative_to(evidence).as_posix()
        record = records.get(key)
        if not record or not record.get('remote_sha256_verified') or digest(path) != record['sha256']:
            raise RuntimeError('Unverified evidence: ' + str(path))
        return path
    commands, artifacts = [], {}
    for path in sorted((root / 'commands').glob('*/receipt.json')):
        receipt = load(path)
        if receipt.get('status') == 'RUNNING':
            continue
        for stream in ('stdout', 'stderr'):
            if receipt.get(stream + '_sha256') and digest(path.with_name(stream + '.log')) != receipt[stream + '_sha256']:
                raise RuntimeError('Command log no longer matches receipt')
        counts = collections.Counter()
        for line in path.with_name('stdout.log').read_text(encoding='utf-8', errors='replace').splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict) and row.get('Test') and row.get('Action') in ('pass', 'fail', 'skip'):
                counts[row['Action']] += 1
            for field in ('output', 'public_evidence'):
                remote = row.get(field) if isinstance(row, dict) else None
                if remote and str(remote).startswith('/var/lib/ngfw-system-lab/') and evidence:
                    folder = evidence / Path(remote).name
                    summary = folder / 'summary.json'
                    if summary.exists():
                        verified(summary)
                        data = load(summary)
                        if data.get('source_tree_sha256', source_hash) != source_hash:
                            raise RuntimeError('Receipt crosses candidate identities')
                        artifacts[folder.name] = {'summary': data, 'path': summary, 'command': path.parent.name}
        commands.append({'name': path.parent.name, 'status': receipt['status'], 'tests': dict(counts),
                         'path': path.parent.relative_to(campaign).as_posix()})
    text = ['# Kết quả nghiệm thu tích hợp M1–M4 — đang thực hiện', '',
            '**Chưa ký nghiệm thu toàn hệ thống. Benchmark A/B, capacity, A/A và soak tổng thể chưa chạy.**', '',
            '## Bản code đang nghiệm thu', '',
            '- Checkout: `D:\\KLTN_M2`, nhánh `m2-refactor`; code production đã đóng băng trong attempt ' + root.name + '.',
            '- SHA256 cây nguồn: `' + source_hash + '`; ' + str(identity['B']['file_count']) + ' file.',
            '- A: `backup/pre-m2-20261129`, commit `' + identity['A']['commit'] + '`.',
            '- VM lab riêng: `192.168.100.253`, 2 vCPU/2 GiB, Ubuntu 24.04.4. VM gốc `.1` không bị triển khai hay fault injection.',
            '- Đã sửa thứ tự Close/Wait và cleanup worker; có exporter runtime engine/API riêng để đo goroutine/heap. Probe dùng cho chức năng/soak; chưa được dùng làm primary A/B.',
            '- PASS của các ứng viên cũ được giữ làm lịch sử, không tự cộng thành PASS của ứng viên hiện tại.',
            '- IPS template của ứng viên này bật nhận tiếp TCP đang tồn tại (`stream.midstream: true`). Giữ kiểm chữ ký trên các packet tiếp theo, không dùng pass-flow/bypass.' if '  midstream: true' in (root / 'sources/B/deploy/inspection/ips.yaml').read_text() else '- IPS template hiện tại chưa có sửa lỗi pickup TCP giữa luồng.', '',
            '## Kiểm tra trên ứng viên hiện tại', '', '| Lệnh | Kết quả | Phạm vi |', '| --- | --- | --- |']
    for row in commands:
        counts = row['tests']
        detail = (str(counts.get('pass', 0)) + ' test/subtest PASS, ' + str(counts.get('skip', 0)) + ' SKIP') if counts else 'Xem receipt và oracle riêng; exit 0 không đóng toàn SYS'
        text.append('| `' + row['name'] + '` | ' + row['status'] + ' | ' + detail + ' |')
    text += ['', '## Bằng chứng VM đã xác minh bản sao', '']
    verified_runs = []
    for name, value in sorted(artifacts.items()):
        data = value['summary']
        status = data.get('status', 'UNKNOWN')
        if name.startswith('transitions-response-probe-'):
            scope = str(data.get('completed_cases', 0)) + '/' + str(data.get('required_cases', 0)) + ' ca giữ response qua cutover; marker tiếp theo trên cùng TCP được kiểm riêng; deadline giữ có chủ đích không phải latency primary'
        elif name.startswith('transitions-'):
            scope = data.get('scope', str(data.get('completed_transitions', 0)) + '/' + str(data.get('required_transitions', 0)) + ' profile transitions; traffic sạch liên tục, marker sau cutover, Running/rollback và PID preservation')
        elif name.startswith('matrix-'):
            scope = str(data.get('completed_cases', 0)) + '/' + str(data.get('required_cases', 0)) + ' ca Cartesian body/encoding, H2 generic TLS; M3 IDS/IPS đồng thời, verdict/coverage/origin/raw digest'
        elif name.startswith('upgrade-sensor-'):
            scope = data['scope'] + '; Running/version giữ nguyên, hash binary đang chạy và sensor artifacts xác minh'
        elif name.startswith('upgrade-'):
            scope = 'Cập nhật binary có kiểm hash process, giữ Running, xác minh endpoint goroutine và routed controls'
        elif name.startswith('tls-fixture-'):
            scope = 'Certificate lab leaf 30 ngày/issuer 45 ngày, giữ khóa riêng, verify H2 clean/block và routed controls'
        elif name.startswith('smoke-'):
            scope = str(data.get('m4_requests', 0)) + ' M4 H1/H2 requests với routed IDS/IPS đồng thời'
        elif name.startswith('regression-'):
            scope = 'Regression module ' + data.get('suite', '') + '; native inventory preservation=' + str(data.get('native_inventory_preserved'))
        else:
            scope = data.get('scope', name)
        text.append('- `' + name + '`: **' + status + '** — ' + scope + ('. Lý do: ' + data['reason'] if data.get('reason') else '') + '.')
        verified_runs.append({'run': name, 'status': status, 'scope': scope, 'source_tree_sha256': source_hash,
                              'path': value['path'].relative_to(campaign).as_posix(), 'command': value['command']})
        resources = value['path'].parent / 'resources.jsonl'
        if status == 'PASS' and resources.exists():
            verified(resources)
            samples = [json.loads(line) for line in resources.read_text().splitlines()]
            usable = [r for r in samples if 'groups' in r]
            if len(usable) > 1:
                try:
                    cpu = cpu_delta(usable[0], usable[-1])
                    complete = [r for r in usable if r.get('process_memory_complete')]
                    memory = max(r['pss_principal_bytes'] for r in complete) / 2**20 if complete else None
                    minimum = min(r['vm_meminfo']['MemAvailable'] / r['vm_meminfo']['MemTotal'] for r in usable)
                    text += ['', 'Số đo **diagnostic** của lượt trên (có commit, polling và kiểm lỗi; không phải benchmark):', '',
                             f"- Cửa sổ {cpu['duration_seconds']:.2f} s; CPU sản phẩm {cpu['product_cpu_usec']/1e6:.3f} CPU-s = {cpu['product_cpu_one_core_pct']:.2f}% theo một vCPU.",
                             f'- Peak PSS principal trong mẫu đầy đủ: {memory:.2f} MiB; MemAvailable nhỏ nhất {minimum*100:.2f}%.' if memory is not None else '- PSS không đủ bằng chứng.',
                             '- Mẫu memory đầy đủ: ' + str(len(complete)) + '/' + str(len(usable)) + '. Mẫu thiếu không được gán 0; peak lấy mẫu không phải giới hạn trên liên tục. Không dùng số này kết luận speedup hay leak.', '']
                except (KeyError, ValueError) as exc:
                    text += ['- Không gộp CPU của lượt này: ' + str(exc) + '.']
    text += ['', '## Lỗi harness và điều tra đã giữ nguyên', '',
             '- Matrix attempt1: API trả signature_id dạng chuỗi; oracle dùng số nguyên. Sửa kiểu so sánh và giữ FAIL gốc.',
             '- Matrix attempt2: routed nonce trùng lượt trước làm origin count tăng. Prefix theo run mới; không xóa ledger cũ.',
             '- Smoke attempt1: tuple `192.0.2.10:53053 → 10.20.0.10:18081` được client dùng lại sau khoảng 30 s. Event trả AMBIGUOUS, packet DROP/REPORTED; không gán sai session. Smoke thường chuyển sang cấp cổng 12000–29999 không trùng bằng ledger có lock. Ca reuse phải có oracle riêng.',
             '- Bug production Close/Wait có test barrier thất bại trước sửa, vượt 100 lần race sau sửa. Rerun live/native trên source mới; không sửa kết quả FAIL lịch sử.', '',
             '- Bug IPS khi IDS→IPS giữa TCP: response sạch có tại DMZ nhưng không tới WAN; EVE ghi flow action=drop và sensor không thấy handshake. Thử nghiệm stream.midstream=true nhận lại response và vẫn DROP marker tiếp theo trên cùng socket. Xem [bằng chứng điều tra](M3_MIDSTREAM_REGRESSION.md). Attempt03 giữ FAIL; không dùng lượt transitions100 PASS sau đó để xóa lỗi tái hiện có barrier.',
             '## Chưa đủ để ký nghiệm thu', '',
             '- G0/G1: hoàn thiện manifest môi trường/binary/cấu hình và toàn bộ module regression trên source cuối.',
             '- G2/G3: còn các biến thể network/VLAN/NAT/cache/revoke/resync; hai site/outbound/TLS âm; ACK-held isolation100 native; fault chéo, activation100, journal/SIGKILL/power interruption; UI degraded/actions/TTL/5tabs.',
             '- G4: 2 giờ fault soak + 30 phút idle với endpoint PSS/FD/goroutine cùng process lifetime, cleanup/preservation và archive cuối.',
             '- G5: qualify A-original/A-equivalent, calibration/capacity/A/A và 66 cặp primary. Mọi cell performance vẫn NOT_RUN; không giảm sample budget hay thời lượng đặc tả.', '',
             'Evidence: `' + str(campaign) + '`. Chỉ bảng ca con có đủ oracle mới ghi PASS; các SYS group vẫn PARTIAL/NOT_RUN cho đến khi đủ mọi biến thể.', '']
    rendered = '\n'.join(text)
    history = campaign / 'report-history'
    history.mkdir(exist_ok=True)
    for target in (campaign / 'RESULTS.md', Path('D:/KLTN/docs/M1_M4_SYSTEM_ACCEPTANCE_RESULTS.md')):
        if target.exists():
            snapshot = history / (digest(target) + '.md')
            if not snapshot.exists():
                shutil.copyfile(target, snapshot)
        target.write_text(rendered, encoding='utf-8')
    (root / 'RESULTS.md').write_text(rendered, encoding='utf-8')
    (root / 'VERIFIED_RUNS.json').write_text(json.dumps(verified_runs, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    manifest_path = campaign / 'campaign-manifest.json'
    manifest = load(manifest_path)
    history = campaign / 'manifest-history'
    history.mkdir(exist_ok=True)
    snapshot = history / (digest(manifest_path) + '.json')
    if not snapshot.exists():
        shutil.copyfile(manifest_path, snapshot)
    manifest.update(active_source_attempt='attempts/' + root.name, manifest_revision_utc=datetime.now(timezone.utc).isoformat())
    if any(name.startswith('upgrade-') and a['summary'].get('status') == 'PASS' for name, a in artifacts.items()):
        manifest['deployed_source_attempt'] = 'attempts/' + root.name
        for source in manifest.get('source_history', []):
            source['state'] = 'DEPLOYED; current requalification' if source['attempt'] == root.name else 'SUPERSEDED; historical receipts only'
    manifest['results'].update(acceptance_status='PARTIAL', performance_status='NOT_RUN')
    manifest['source']['B'].update(identity['B'])
    manifest['source']['B']['identity_path'] = 'attempts/' + root.name + '/sources/identity.json'
    if not any(s['attempt'] == root.name for s in manifest.get('source_history', [])):
        manifest.setdefault('source_history', []).append({'attempt': root.name, **identity['B'],
            'state': 'DEPLOYED; current requalification' if manifest.get('deployed_source_attempt') == 'attempts/' + root.name else 'FROZEN; requalification in progress'})
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    ledger = campaign / 'CASE_LEDGER.csv'
    archive = campaign / 'ledger-history'
    archive.mkdir(exist_ok=True)
    copy = archive / (digest(ledger) + '.csv')
    if not copy.exists():
        shutil.copyfile(ledger, copy)
    with ledger.open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.DictReader(stream)
        fields, rows = reader.fieldnames, list(reader)
    partial = {1, 3, 5, 6, 79}
    if any(n.startswith('matrix-') and a['summary'].get('status') == 'PASS' for n, a in artifacts.items()):
        partial.update((34, 35, 39, 40))
    if any(n.startswith('smoke-') and a['summary'].get('status') == 'PASS' for n, a in artifacts.items()):
        partial.update((11, 25, 26, 34, 35, 36, 43))
    if any(n.startswith('transitions-') and a['summary'].get('status') == 'PASS' for n, a in artifacts.items()):
        partial.add(60)
    for row in rows:
        if row.get('candidate_source_hash') != source_hash:
            for key in ('status', 'unit_status', 'vm_status', 'browser_status'):
                row[key] = 'NOT_RUN'
            row['evidence_path'] = ''
        if int(row['case_id'][4:]) in partial:
            row.update(status='PARTIAL', candidate_source_hash=source_hash, run_id=campaign.name,
                       evidence_path='attempts/' + root.name, failure_or_gap='See current RESULTS: named subcases only; required variants remain open.')
        elif row.get('candidate_source_hash') != source_hash:
            row.update(candidate_source_hash=source_hash, failure_or_gap='No full proof on this candidate; historical evidence retained separately.')
    with ledger.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print(json.dumps({'current_source': source_hash, 'verified_runs': len(verified_runs), 'acceptance': 'PARTIAL', 'performance': 'NOT_RUN'}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    main(parser.parse_args().root)
