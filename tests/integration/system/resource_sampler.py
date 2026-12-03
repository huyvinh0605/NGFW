"""External, one-second native resources with explicit missing/reset evidence.

Product cgroups are disjoint; children are already charged to their unit.
Runtime exporter snapshots are opt-in diagnostics, not required external CPU.
No environment, command line, request contents or private keys are collected.
"""
import argparse
from datetime import datetime
import json
import math
import os
from pathlib import Path
import signal
import threading
import time

PRODUCTS = ('ngfw-engine', 'ngfw-api', 'ngfw-proxy', 'ngfw-suricata-ids', 'ngfw-suricata-ips')
RUNTIME = {
    'ngfw-engine': '/run/ngfw/runtime-engine.json',
    'ngfw-api': '/var/lib/ngfw/management/runtime-api.json',
    'ngfw-proxy': '/var/lib/ngfw/request-workers/stages.json',
}


def counters(text):
    return {line.split()[0].rstrip(':'): int(line.split()[1])
            for line in text.splitlines() if len(line.split()) == 2}


def proc_stat(text):
    pid = int(text.split('(', 1)[0].strip())
    fields = text.rsplit(')', 1)[1].split()
    return {'pid': pid, 'state': fields[0], 'ppid': int(fields[1]),
            'user_ticks': int(fields[11]), 'system_ticks': int(fields[12]),
            'threads': int(fields[17]), 'start_ticks': int(fields[19]),
            'rss_pages': int(fields[21])}


def maybe(path, parser=lambda value: value.strip()):
    try:
        return {'value': parser(path.read_text()), 'unavailable': None}
    except (OSError, ValueError, KeyError) as exc:
        return {'value': None, 'unavailable': type(exc).__name__ + ': ' + str(exc)}


def metric_snapshot(service, process, hz, boot_epoch_ns):
    if service not in RUNTIME:
        return {'value': None, 'unavailable': 'No Go runtime exporter for this service'}
    path = Path(RUNTIME[service])
    result = maybe(path, json.loads)
    if result['value'] is None:
        return result
    data = result['value']
    try:
        observed = int(datetime.fromisoformat(data['observed_at'].replace('Z', '+00:00')).timestamp() * 1e9)
        start_ns = boot_epoch_ns + int(process['start_ticks'] * 1e9 / hz)
        if data.get('pid', process['pid']) != process['pid'] or path.stat().st_mtime_ns < start_ns:
            raise ValueError('Exporter belongs to another process lifetime')
        # Linux btime is rounded to seconds. The proxy exporter has no PID,
        # so require a full second beyond that lower bound before associating.
        earliest = start_ns + (1_000_000_000 if service == 'ngfw-proxy' else 0)
        if abs(time.time_ns() - observed) > 3_000_000_000 or observed < earliest:
            raise ValueError('Exporter timestamp is stale or precedes process lifetime')
        if not isinstance(data.get('go_goroutines'), int) or data['go_goroutines'] < 1:
            raise ValueError('Missing runtime goroutine count')
        result['observed_utc_ns'] = observed
    except (ValueError, KeyError, OSError) as exc:
        return {'value': None, 'unavailable': str(exc)}
    return result


def process_sample(pid, service, hz, boot_epoch_ns):
    path = Path('/proc', str(pid))
    initial = proc_stat((path / 'stat').read_text())
    row = {**initial, 'service': service, 'comm': (path / 'comm').read_text().strip()}
    row['io'] = maybe(path / 'io', counters)
    row['memory'] = maybe(path / 'smaps_rollup', lambda text: {
        line.split(':')[0]: int(line.split()[1]) * 1024 for line in text.splitlines()
        if line.startswith(('Rss:', 'Pss:', 'Private_Clean:', 'Private_Dirty:', 'Swap:', 'SwapPss:'))})
    try:
        row['fd_count'] = len(list((path / 'fd').iterdir()))
    except OSError as exc:
        row['fd_count'], row['fd_unavailable'] = None, type(exc).__name__
    final = proc_stat((path / 'stat').read_text())
    if initial['start_ticks'] != final['start_ticks']:
        raise RuntimeError('PID reused during process sampling')
    row['identity'] = str(pid) + ':' + str(initial['start_ticks'])
    if row['comm'] == service:
        row['main_process'] = True
        row['runtime'] = metric_snapshot(service, initial, hz, boot_epoch_ns)
    else:
        row['main_process'] = False
    row['principal'] = row['main_process'] or row['comm'] in ('suricata', 'Suricata-Main')
    return row


def sample():
    started = time.monotonic_ns()
    hz = os.sysconf('SC_CLK_TCK')
    stat = Path('/proc/stat').read_text()
    boot_epoch_ns = int(next(line.split()[1] for line in stat.splitlines() if line.startswith('btime '))) * 1_000_000_000
    row = {'schema_version': 1, 'monotonic_ns': started, 'utc_ns': time.time_ns(),
           'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
           'clock_ticks_per_second': hz, 'page_size': os.sysconf('SC_PAGE_SIZE'),
           'logical_cpus': os.cpu_count(), 'groups': {}, 'processes': [], 'errors': []}
    seen, paths = set(), []
    for service in PRODUCTS:
        group = Path('/sys/fs/cgroup/system.slice', service + '.service')
        resolved = group.resolve()
        if any(resolved.is_relative_to(p) or p.is_relative_to(resolved) for p in paths):
            raise RuntimeError('Product cgroup scopes overlap')
        paths.append(resolved)
        data = {'path': str(group), 'inode': group.stat().st_ino if group.exists() else None}
        for name in ('cpu.stat', 'memory.events', 'memory.events.local', 'memory.stat'):
            data[name] = maybe(group / name, counters)
        for name in ('memory.current', 'memory.peak', 'memory.swap.current', 'pids.current'):
            data[name] = maybe(group / name, int)
        for name in ('cpu.max', 'memory.max', 'memory.swap.max', 'io.stat', 'cpu.pressure', 'memory.pressure', 'io.pressure'):
            data[name] = maybe(group / name)
        data['memory_peak_scope'] = 'cgroup lifetime; not reset; sampled window also recorded'
        row['groups'][service] = data
        members = set()
        try:
            files = [group / 'cgroup.procs', *group.glob('**/*/cgroup.procs')]
            for file in files:
                members.update(int(pid) for pid in file.read_text().split())
        except OSError as exc:
            row['errors'].append({'service': service, 'field': 'membership', 'reason': str(exc)})
        if members & seen:
            raise RuntimeError('Process counted in multiple product groups')
        seen.update(members)
        data['member_pids'] = sorted(members)
        for pid in sorted(members):
            try:
                row['processes'].append(process_sample(pid, service, hz, boot_epoch_ns))
            except (OSError, ValueError, RuntimeError) as exc:
                row['errors'].append({'service': service, 'pid': pid, 'field': 'process', 'reason': str(exc)})
    memory = {line.split(':')[0]: int(line.split()[1]) * 1024 for line in Path('/proc/meminfo').read_text().splitlines() if len(line.split()) == 3 and line.endswith('kB')}
    row['vm_meminfo'] = memory
    row['vm_cpu_ticks'] = [int(v) for v in stat.splitlines()[0].split()[1:]]
    row['vm_vmstat'] = {k: v for k, v in counters(Path('/proc/vmstat').read_text()).items()
                        if k in ('pswpin', 'pswpout', 'oom_kill', 'pgmajfault', 'pgpgin', 'pgpgout')}
    row['vm_diskstats'] = Path('/proc/diskstats').read_text()
    row['vm_network'] = Path('/proc/net/dev').read_text()
    row['vm_pressure'] = {kind: maybe(Path('/proc/pressure', kind)) for kind in ('cpu', 'memory', 'io')}
    row['storage'] = {}
    for name in ('/var/lib/ngfw', '/var/lib/ngfw/request-workers', '/var/lib/ngfw-system-lab'):
        try:
            fs = os.statvfs(name)
            row['storage'][name] = {'size_bytes': fs.f_blocks * fs.f_frsize, 'available_bytes': fs.f_bavail * fs.f_frsize,
                                    'inodes': fs.f_files, 'free_inodes': fs.f_favail}
        except OSError as exc:
            row['storage'][name] = {'unavailable': str(exc)}
    complete = not row['errors'] and all(p['memory']['value'] is not None for p in row['processes'])
    row['process_memory_complete'] = complete
    row['pss_descendants_bytes'] = sum(p['memory']['value']['Pss'] for p in row['processes']) if complete else None
    row['pss_principal_bytes'] = sum(p['memory']['value']['Pss'] for p in row['processes'] if p['principal']) if complete else None
    row['rss_descendants_bytes'] = sum(p['memory']['value']['Rss'] for p in row['processes']) if complete else None
    row['sample_duration_ns'] = time.monotonic_ns() - started
    return row


def cpu_delta(before, after):
    if before['boot_id'] != after['boot_id']:
        raise ValueError('Boot identity changed; CPU endpoints cannot be subtracted')
    elapsed = (after['monotonic_ns'] - before['monotonic_ns']) / 1e9
    if elapsed <= 0:
        raise ValueError('Invalid CPU endpoint order')
    groups = {}
    for name in PRODUCTS:
        first, last = before['groups'][name], after['groups'][name]
        if first['inode'] is None or first['inode'] != last['inode']:
            raise ValueError('Cgroup lifetime changed: ' + name)
        a, b = first['cpu.stat']['value'], last['cpu.stat']['value']
        if a is None or b is None or b['usage_usec'] < a['usage_usec']:
            raise ValueError('CPU counter unavailable/reset: ' + name)
        groups[name] = b['usage_usec'] - a['usage_usec']
    total = sum(groups.values())
    return {'duration_seconds': elapsed, 'product_cpu_usec': total, 'by_service_usec': groups,
            'product_cpu_one_core_pct': total / (elapsed * 10000)}


def quality(rows, expected_samples):
    intervals = [(b['monotonic_ns'] - a['monotonic_ns']) / 1e9 for a, b in zip(rows, rows[1:])]
    jumps = [abs((b['utc_ns'] - a['utc_ns']) - (b['monotonic_ns'] - a['monotonic_ns'])) / 1e9
             for a, b in zip(rows, rows[1:])]
    fraction = len(rows) / expected_samples if expected_samples > 0 else 0
    reasons = []
    if len(rows) < 2 or fraction < .99:
        reasons.append('Insufficient samples')
    if intervals and (min(intervals) <= 0 or max(intervals) > 3):
        reasons.append('Sampler gap or non-monotonic time')
    if jumps and max(jumps) > 1:
        reasons.append('UTC/monotonic discontinuity')
    return {'status': 'INVALID' if reasons else 'PASS', 'reasons': reasons,
            'samples': len(rows), 'expected_samples': expected_samples,
            'fraction': fraction, 'max_gap_seconds': max(intervals, default=None),
            'max_clock_jump_seconds': max(jumps, default=None)}


def collect(path, seconds, stop=None):
    stop = stop or threading.Event()
    path.parent.mkdir(parents=True, exist_ok=True)
    began = time.monotonic()
    stamps, failures = [], []
    index = 0
    with path.open('x', encoding='utf-8') as stream:
        while not stop.is_set() and time.monotonic() - began < seconds:
            target = began + index
            if target >= began + seconds:
                break
            if stop.wait(max(0, target - time.monotonic())):
                break
            try:
                row = sample()
                stamps.append({k: row[k] for k in ('utc_ns', 'monotonic_ns')})
            except Exception as exc:
                row = {'monotonic_ns': time.monotonic_ns(), 'utc_ns': time.time_ns(), 'error': str(exc)}
                failures.append(row)
            stream.write(json.dumps(row, separators=(',', ':')) + '\n')
            stream.flush()
            index += 1
            # A slow sampler skips slots and records the gap; never bursts to
            # fabricate regular samples for missed one-second boundaries.
            index = max(index, math.ceil(time.monotonic() - began))
    expected = math.ceil(min(seconds, time.monotonic() - began))
    receipt = quality(stamps, expected)
    receipt.update(failures=failures, scope='external product cgroups; runtime snapshots diagnostic')
    if failures:
        receipt['status'] = 'INVALID'
    path.with_suffix('.receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--seconds', type=float, required=True)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 43200:
        parser.error('duration must be 1..43200 seconds')
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    print(json.dumps(collect(args.output, args.seconds, stop)), flush=True)
