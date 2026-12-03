#!/usr/bin/env python3
"""Isolated real-engine/proxy/Suricata M4 A/B acceptance and resource sampler.

Run as root on Linux. Each cell owns disposable namespaces, cgroups and keys.
No appliance service or host nftables configuration is changed.
"""
import argparse
import copy
import csv
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading
import time

from lab_inbound_tls import command, config, create_pair, FRONT_NAME, ORIGIN_NAME


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf8")


def read_numbers(path):
    try:
        return {key: int(value) for key, value in (line.split() for line in path.read_text().splitlines())}
    except (OSError, ValueError):
        return {}


def cpu_vm():
    values = [int(v) for v in Path('/proc/stat').read_text().splitlines()[0].split()[1:9]]
    return {'total': sum(values), 'busy': sum(values) - values[3] - values[4], 'iowait': values[4], 'steal': values[7]}


def memory_vm():
    return {line.split(':')[0]: int(line.split()[1]) * 1024 for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith(('MemTotal:', 'MemAvailable:', 'Shmem:', 'SwapFree:'))}


def disk_io(group):
    if not (group / 'io.stat').exists():
        return None
    return {line.split()[0]: {k: int(v) for k, v in (word.split('=') for word in line.split()[1:])}
            for line in (group / 'io.stat').read_text().splitlines()}


def mount_free(path):
    stat = os.statvfs(path)
    return {'free_bytes': stat.f_bavail * stat.f_frsize, 'free_inodes': stat.f_favail}


def optional_command(*argv):
    try:
        return command(*argv).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return {'unavailable': type(exc).__name__}


def process_memory(pid):
    try:
        lines = Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines()
        result = {line.split(':')[0].lower(): int(line.split()[1]) * 1024 for line in lines if line.startswith(('Rss:', 'Pss:'))}
        result['fd_count'] = len(list(Path(f'/proc/{pid}/fd').iterdir()))
        status = Path(f'/proc/{pid}/status').read_text().splitlines()
        result['threads'] = next(int(line.split()[1]) for line in status if line.startswith('Threads:'))
        stat = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        result.update(pid=pid, start_ticks=int(stat[19]), user_ticks=int(stat[11]), system_ticks=int(stat[12]),
                      comm=Path(f'/proc/{pid}/comm').read_text().strip())
        result['io'] = {key.rstrip(':'): value for key, value in read_numbers(Path(f'/proc/{pid}/io')).items()}
        return result
    except (OSError, ValueError):
        return {}


def percentile(values, quantile):
    if not values:
        return None
    values = sorted(values)
    return values[min(len(values) - 1, max(0, int(len(values) * quantile + .999999) - 1))]


class Cell:
    def __init__(self, args, name, variant, workload, rate, probe=True, tmpfs=False):
        self.args, self.name, self.variant, self.workload, self.rate = args, name, variant, workload, rate
        self.probe, self.tmpfs = probe, tmpfs
        self.output = args.output / name
        self.output.mkdir(parents=True, exist_ok=False)
        self.root = Path(tempfile.mkdtemp(prefix='m4o-'))
        self.namespaces, self.processes, self.groups = [], [], {}
        self.evidence = {}
        self.samples = []
        self.health = []
        self.stop = threading.Event()
        self.original_cgroup = Path('/sys/fs/cgroup') / next(line.split(':', 2)[2].lstrip('/')
            for line in Path('/proc/self/cgroup').read_text().splitlines() if line.startswith('0::'))
        self.token = secrets.token_hex(24)
        self.suffix = secrets.token_hex(3)
        self.wan, self.fw, self.dmz = ('m4o-' + item + self.suffix for item in ('w', 'f', 'd'))

    def ns(self, namespace, *argv):
        return command('ip', 'netns', 'exec', namespace, *map(str, argv))

    def group(self, label):
        if label in self.groups:
            return self.groups[label]
        group = Path('/sys/fs/cgroup') / ('m4o-' + self.suffix + '-' + label)
        group.mkdir()
        self.groups[label] = group
        if label == 'proxy':
            (group / 'memory.max').write_text(str(2 << 30))
            (group / 'pids.max').write_text('128')
        return group

    def spawn(self, namespace, label, argv, env, out, err):
        group = self.group(label)
        # Move before exec, so descendants cannot escape the measured cgroup.
        process = subprocess.Popen(['sh', '-c', 'echo $$ > "$1/cgroup.procs"; shift; exec "$@"',
                                    'm4-cgroup', str(group), 'ip', 'netns', 'exec', namespace, *map(str, argv)],
                                   env=env, stdout=out, stderr=err, start_new_session=True)
        self.processes.append(process)
        return process

    def start(self, namespace, label, argv, env):
        with (self.output / (label + '.log')).open('wb') as log:
            process = self.spawn(namespace, label, argv, env, log, log)
        return process

    def api(self, path, method='GET', payload=None):
        args = ['curl', '-sS', '--max-time', '12', '-X', method,
                '-H', 'Authorization: Bearer ' + self.token]
        if payload is not None:
            args += ['-H', 'Content-Type: application/json', '--data-binary', json.dumps(payload)]
        try:
            raw = self.ns(self.fw, *args, 'http://127.0.0.1:8080/api/v1/' + path)
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(f'lab API transport failed, exit={exc.returncode}') from None
        value = json.loads(raw)
        if not value.get('success'):
            raise RuntimeError(path + ': ' + json.dumps(value))
        return value['data']

    def setup(self):
        (self.group('collector') / 'cgroup.procs').write_text(str(os.getpid()))
        self.group('client')
        for namespace in (self.wan, self.fw, self.dmz):
            command('ip', 'netns', 'add', namespace)
            self.namespaces.append(namespace)
            command('ip', '-n', namespace, 'link', 'set', 'lo', 'up')
        for peer, fw_name, tag, address in ((self.wan, 'fw-wan', 'w', '192.0.2.1/24'), (self.dmz, 'fw-dmz', 'd', '10.20.0.10/24')):
            endpoint, firewall = tag + self.suffix, 'f' + tag + self.suffix
            command('ip', 'link', 'add', endpoint, 'netns', peer, 'type', 'veth', 'peer', 'name', firewall, 'netns', self.fw)
            command('ip', '-n', self.fw, 'link', 'set', firewall, 'name', fw_name)
            command('ip', '-n', peer, 'addr', 'add', address, 'dev', endpoint)
            command('ip', '-n', peer, 'link', 'set', endpoint, 'up')
            if peer == self.wan:
                for client in range(2, 34):
                    if client != 2:  # .2 is the published firewall address.
                        command('ip', '-n', peer, 'addr', 'add', f'192.0.2.{client}/24', 'dev', endpoint)
        command('ip', '-n', self.dmz, 'route', 'add', 'default', 'via', '10.20.0.1')
        create_pair(self.root, 'frontend', FRONT_NAME)
        create_pair(self.root, 'backend', ORIGIN_NAME)
        candidate = config()
        candidate['request_gate']['worker_count'] = 2
        candidate['request_gate'].update(getattr(self.args, 'gate_overrides', {}))
        if getattr(self.args,'checks',False):
            candidate['nat_rules'].append({'id':'plain-publish','name':'Plain fixture','type':'DNAT','source_zone':'wan','destination_zone':'dmz','destination_network':'192.0.2.2/32','protocol':'tcp','original_port':8080,'translated_address':'10.20.0.10','translated_port':80,'priority':2,'enabled':True})
            candidate['policies'].append({'id':'plain-inspect','name':'Plain fixture','priority':2,'source_zones':['wan'],'destination_zones':['dmz'],'services':['tcp:80'],'destination_addresses':['10.20.0.10/32'],'security_profile_id':'plain','action':'ALLOW','scope':'SESSION','enabled':True})
            candidate['security_profiles'].append({'id':'plain','name':'Plain fixture','tls_mode':'BYPASS','request_gate':{'enabled':True,'fail_mode':self.args.fail_mode,'oversize_action':'ALLOW_PARTIAL','unsupported_encoding_action':'ALLOW_PARTIAL'}})

        candidate['request_gate']['max_per_client_requests'] = 32
        initial = copy.deepcopy(candidate)
        initial.pop('request_gate')
        initial['security_profiles'] = []
        for policy in initial['policies']:
            policy.pop('security_profile_id', None)
        (self.root / 'config.json').write_text(json.dumps(initial))
        jobs = self.root / 'jobs'
        jobs.mkdir(mode=0o700)
        self.sensor_config = self.root / 'sensor.yaml'
        shutil.copyfile(self.args.worker_config, self.sensor_config)
        if self.tmpfs:
            command('mount', '-t', 'tmpfs', '-o', 'size=32m,nr_inodes=1024,mode=0700', 'tmpfs', str(jobs))
        binaries = self.args.bin_dir
        engine = binaries / ('ngfw-engine' if self.variant.startswith('A') else 'ngfw-engine-B')
        proxy_name = ('ngfw-proxy-A-probe-final' if self.probe else 'ngfw-proxy') if self.variant.startswith('A') else 'ngfw-proxy-B'
        if self.variant == 'D':
            proxy_name = 'ngfw-proxy-D'
        proxy = binaries / proxy_name
        env = {**os.environ, 'NGFW_CONFIG': str(self.root / 'config.json'),
               'NGFW_STATE_DIR': str(self.root / 'state'), 'NGFW_REQUEST_GATE_SOCKET': str(self.root / 'gate.sock'),
               'NGFW_ENGINE_SOCKET': str(self.root / 'engine.sock'), 'NGFW_PROXY_INBOUND_TLS_ROOT': str(self.root),
               'NGFW_REQUEST_WORKER_ROOT': str(jobs), 'NGFW_REQUEST_WORKER_CONFIG': str(self.sensor_config),
               'NGFW_M5_ROUTING': '0', 'NGFW_PROXY_CA_CERT': str(self.root / 'unused.crt'),
               'NGFW_PROXY_CA_KEY': str(self.root / 'unused.key'), 'NGFW_PROXY_UPSTREAM_CA': '',
               'NGFW_API_ADDR': '127.0.0.1:8080', 'NGFW_API_TOKEN': self.token}
        if getattr(self.args,'checks',False):
            self.launcher = self.root / 'suricata-launcher'
            self.launcher.write_text('#!/bin/sh\nexec /usr/bin/suricata "$@"\n')
            self.launcher.chmod(0o700)
            env['NGFW_SURICATA_BINARY'] = str(self.launcher)
        if self.probe:
            env['NGFW_PROXY_METRICS_PATH'] = str(self.root / 'stages.json')
        self.start(self.fw, 'engine', [engine], env)
        self.start(self.fw, 'proxy', [proxy], env)
        self.start(self.fw, 'api', [binaries / 'ngfw-api-B'], env)
        self.start(self.dmz, 'origin', [binaries / 'm4-bench', '-mode', 'origin', '-output', self.root, '-cert-root', self.root], env)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                baseline = self.api('config')
                break
            except (subprocess.SubprocessError, ValueError, RuntimeError):
                time.sleep(.2)
        else:
            raise RuntimeError('API startup timeout')
        self.api('config/candidate', 'PUT', candidate)
        commit = self.api('policies/commit', 'POST', {'expected_version': baseline['version']['version'], 'comment': 'isolated M4 A/B'})
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            health = self.api('request-gate/health')
            if health.get('status') == 'healthy' and health.get('workers_ready') == 2:
                break
            if any(p.poll() is not None for p in self.processes):
                raise RuntimeError('a lab process exited')
            time.sleep(.2)
        else:
            raise RuntimeError('M4 startup timeout')
        manifest = {'variant': self.variant, 'cell': self.name, 'workload': self.workload, 'rate': self.rate,
                    'seconds': self.args.seconds, 'minimum': self.args.minimum, 'warmup': self.args.warmup,
                    'config': candidate, 'generation': commit['version'], 'kernel': command('uname', '-sr').strip(),
                    'cpu_count': os.cpu_count(), 'meminfo': memory_vm(), 'probe': self.probe, 'tmpfs': self.tmpfs,
                    'binaries': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (engine, proxy, binaries / 'ngfw-api-B', binaries / 'm4-bench')},
                    'worker_config_sha256': hashlib.sha256(self.args.worker_config.read_bytes()).hexdigest(),
                    'ruleset_sha256': hashlib.sha256(Path('/etc/ngfw/request-gate/rules/request-gate.rules').read_bytes()).hexdigest(),
                    'mount': command('findmnt', '-T', str(jobs)), 'collector_output_mount': command('findmnt','-T',str(self.output)), 'health': health,
                    'cgroups': {k: str(v) for k, v in self.groups.items()}}
        manifest['protocol'] = self.args.protocol
        manifest['connections'] = getattr(self.args, 'connections', None) or (1 if self.workload == 'W1' else 4)
        manifest['streams'] = getattr(self.args, 'streams', 32)
        manifest['encoding'] = getattr(self.args, 'encoding', '')
        manifest['fresh_tls'] = getattr(self.args, 'fresh_tls', False)
        manifest['system'] = {
            'nft': optional_command('nft', '--version'), 'suricata': optional_command('suricata', '-V'),
            'go_system': optional_command('go', 'version'), 'swap': optional_command('swapon', '--show', '--bytes'),
            'cpu': optional_command('lscpu'), 'filesystem_bytes': optional_command('df', '-B1', str(jobs), str(self.output)),
            'filesystem_inodes': optional_command('df', '-i', str(jobs), str(self.output)),
            'governors': {str(p): p.read_text().strip() for p in Path('/sys/devices/system/cpu').glob('cpu*/cpufreq/scaling_governor')},
            'cgroup_limits': {label: {name: (group / name).read_text().strip() for name in ('cpu.max', 'memory.max', 'memory.swap.max', 'pids.max')}
                              for label, group in self.groups.items()},
            'clock_ticks': os.sysconf('SC_CLK_TCK')}
        identity = binaries / 'source-identities.json'
        if identity.exists():
            manifest['source_identities'] = json.loads(identity.read_text())
        manifest['harness_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        for public in ('frontend.crt', 'frontend.ca.crt', 'backend.crt', 'backend.ca.crt'):
            shutil.copyfile(self.root / public, self.output / public)
        write_json(self.output / 'manifest.json', manifest)

    def collect(self):
        sample = {'utc_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns(), 'vm': memory_vm(), 'vm_cpu': cpu_vm(),
                  'vm_swap': {k: v for k, v in read_numbers(Path('/proc/vmstat')).items() if k in ('pswpin', 'pswpout')}, 'groups': {}}
        for label, group in self.groups.items():
            pids = [int(v) for v in (group / 'cgroup.procs').read_text().split()]
            memory = [process_memory(pid) for pid in pids]
            fields = {'pids': pids, 'processes': memory, 'pss': sum(v.get('pss', 0) for v in memory), 'rss': sum(v.get('rss', 0) for v in memory), 'fd_count':sum(v.get('fd_count',0) for v in memory),'threads':sum(v.get('threads',0) for v in memory),
                      'cpu': read_numbers(group / 'cpu.stat'), 'memory_stat': read_numbers(group / 'memory.stat'),
                      'memory_events': read_numbers(group / 'memory.events'), 'io': disk_io(group)}
            for name in ('memory.current', 'memory.peak', 'memory.swap.current'):
                fields[name] = int((group / name).read_text()) if (group / name).exists() else None
            sample['groups'][label] = fields
        sample['pipeline_pss'] = sum(sample['groups'][label]['pss'] for label in ('engine', 'proxy'))
        sample['disk'] = {'jobs': mount_free(self.root / 'jobs'), 'collector': mount_free(self.output)}
        files = list((self.root / 'jobs').glob('job-*/**/*'))
        sizes = []
        for path in files:
            try:
                if path.is_file():
                    sizes.append(path.stat().st_size)
            except OSError:
                pass
        sample['plaintext_files'], sample['plaintext_bytes'] = len(sizes), sum(sizes)
        try:
            stages = json.loads((self.root / 'stages.json').read_text())
            sample['go'] = {k: v for k, v in stages.items() if k.startswith('go_')}
        except (OSError, ValueError):
            sample['go'] = {}
        self.samples.append(sample)
        return sample

    def scrape(self):
        page = self.api('request-gate/evidence?after_sequence=' + str(getattr(self, 'cursor', 0)) + '&limit=128')
        for event in page['items']:
            self.evidence[event['context']['request_id']] = event
        self.cursor = page['next_sequence']
        self.health.append(self.api('request-gate/health'))

    def sampler(self):
        while not self.stop.is_set():
            try:
                self.collect()
                self.scrape()
            except Exception as exc:
                self.health.append({'sampler_error': str(exc).replace(self.token, '<redacted>')})
            self.stop.wait(1)

    def client(self, phase, seconds, minimum):
        destination = self.output / phase
        destination.mkdir()
        clients = getattr(self.args, 'connections', None) or (1 if self.workload == 'W1' else 4)
        argv = [self.args.bin_dir / 'm4-bench', '-output', destination, '-cert-root', self.root,
                '-workload', self.workload, '-protocol', self.args.protocol, '-rate', str(self.rate),
                '-seconds', str(seconds), '-minimum', str(minimum), '-connections', str(clients),
                '-streams', str(getattr(self.args, 'streams', 32)), '-encoding', getattr(self.args, 'encoding', ''),
                '-run-id', 'm4' + self.name.replace('-', '') + phase]
        if getattr(self.args, 'fresh_tls', False):
            argv += ['-fresh-tls']
        # The WAN peer has source aliases .1, .3, .4...; the client skips .2.
        with (destination / 'summary.json').open('wb') as out, (destination / 'stderr.log').open('wb') as err:
            process = self.spawn(self.wan, 'client', argv, os.environ, out, err)
            code = process.wait(timeout=max(seconds, minimum / self.rate) + 60)
        if code:
            raise RuntimeError('load client exited ' + str(code))
        return json.loads((destination / 'summary.json').read_text())

    def run(self):
        try:
            self.setup()
            warmup = self.client('warmup', self.args.warmup, 0)
            if warmup['errors']:
                self.scrape()
                write_json(self.output / 'warmup-evidence.json', list(self.evidence.values()))
                raise RuntimeError('warmup outcome mismatch: ' + str(warmup))
            self.scrape()
            time.sleep(1.1)
            if (self.root / 'stages.json').exists():
                shutil.copyfile(self.root / 'stages.json', self.output / 'stages-before.json')
            before = self.collect()
            vm_before = cpu_vm()
            peak_reset = {}
            for label,group in self.groups.items():
                try:
                    (group / 'memory.peak').write_text('0'); peak_reset[label]=True
                except OSError:
                    peak_reset[label]=False
            start = time.monotonic()
            sampler = threading.Thread(target=self.sampler)
            sampler.start()
            try:
                client = self.client('measured', self.args.seconds, self.args.minimum)
                self.scrape()
            finally:
                self.stop.set()
                sampler.join(timeout=30)
            elapsed = time.monotonic() - start
            after = self.collect()
            vm_after = cpu_vm()
            self.scrape()
            rows = [json.loads(line) for line in (self.output / 'measured/client.jsonl').read_text().splitlines()]
            origin = [json.loads(line) for line in (self.root / 'origin.jsonl').read_text().splitlines()]
            by_path = {event['context']['path']: event for event in self.evidence.values()}
            origin_starts = Counter(v['path'] for v in origin if v['event']=='start')
            origin_completed = Counter(v['path'] for v in origin if v['event']=='complete')
            manifest = json.loads((self.output / 'manifest.json').read_text())
            full, wrong_origin, wrong_verdict, wrong_sid, wrong_identity, missing = 0, [], [], [], [], []
            for row in rows:
                event = by_path.get(row['nonce'])
                received = origin_completed[row['nonce']]
                starts = origin_starts[row['nonce']]
                wanted = 1 if row['expected_status'] == 200 else 0
                if received != wanted or starts != wanted:
                    wrong_origin.append(row['nonce'])
                if event is None:
                    missing.append(row['nonce'])
                    continue
                expected = 'ALLOW' if row['expected_status'] == 200 else 'BLOCK'
                if event['decision']['verdict'] != expected:
                    wrong_verdict.append(row['nonce'])
                inspection = event['inspection']
                valid_identity = inspection.get('ruleset_hash')==manifest['ruleset_sha256'] and inspection.get('request_id')==event['context']['request_id']==event['decision']['request_id'] and event['decision']['config_generation']==manifest['generation']
                if not valid_identity:
                    wrong_identity.append(row['nonce'])
                if expected == 'BLOCK':
                    sid = '9904001' if self.workload == 'W1' else '9904003'
                    if sid not in [a.get('signature_id') for a in inspection.get('alerts', [])] or event['decision']['reason_code'] != 'GATE_SIGNATURE_BLOCK':
                        wrong_sid.append(row['nonce'])
                if valid_identity and inspection['completed'] and inspection['coverage'] == 'COMPLETE' and event['decision']['coverage'] == 'COMPLETE' and event['decision']['verdict'] == expected:
                    full += 1
            cpu_usec = sum(after['groups'][label]['cpu']['usage_usec'] - before['groups'][label]['cpu']['usage_usec'] for label in ('engine', 'proxy'))
            final_health = self.health[-1]
            jobs_after = len(list((self.root / 'jobs').glob('job-*')))
            sampler_errors = [h['sampler_error'] for h in self.health if 'sampler_error' in h]
            summary = {'passed': not (client['errors'] or missing or wrong_origin or wrong_verdict or wrong_sid or wrong_identity) and full == len(rows),
                       'requests': len(rows), 'full': full, 'coverage': full / len(rows), 'elapsed_seconds': elapsed,
                       'goodput': full / elapsed, 'cpu_usec': cpu_usec, 'cpu_ms_per_full': cpu_usec / (1000 * full) if full else None,
                       'cpu_one_vcpu_percent': cpu_usec / (elapsed * 10000),
                       'vm_busy_percent': 100 * (vm_after['busy'] - vm_before['busy']) / (vm_after['total'] - vm_before['total']),
                       'peak_pipeline_pss': max(v['pipeline_pss'] for v in self.samples),
                       'peak_proxy_cgroup_sampled': max(v['groups']['proxy']['memory.current'] for v in self.samples),
                       'peak_proxy_cgroup': after['groups']['proxy']['memory.peak'] if peak_reset['proxy'] else max(v['groups']['proxy']['memory.current'] for v in self.samples),
                       'min_vm_available': min(v['vm']['MemAvailable'] for v in self.samples),
                       'pss_before': before['pipeline_pss'], 'pss_after': after['pipeline_pss'], 'native_peak_reset':peak_reset, 'oom_kill_delta':sum(after['groups'][label]['memory_events'].get('oom_kill',0)-before['groups'][label]['memory_events'].get('oom_kill',0) for label in ('engine','proxy')),
                       'worker_restarts':max((h.get('counters',{}).get('worker_restarts',0) for h in self.health),default=0),'peak_held_http_bytes':max((h.get('peak_held_http_bytes',0) for h in self.health),default=0),
                       'ttfb_ms': {str(q): percentile([r['ttfb_ns'] / 1e6 for r in rows if r['ttfb_ns']], q) for q in (.5, .95, .99)},
                       'total_ms': {str(q): percentile([r['total_ns'] / 1e6 for r in rows], q) for q in (.5, .95, .99)},
                       'client_queue_max_ms': max(r['client_queue_ns'] / 1e6 for r in rows),
                       'missing_evidence': missing, 'wrong_origin': wrong_origin, 'wrong_verdict': wrong_verdict, 'wrong_sid': wrong_sid,'wrong_identity':wrong_identity,
                       'client_errors': client['errors'], 'jobs_after': jobs_after, 'sampler_errors': sampler_errors,
                       'cpu_groups_usec': {label: {k: after['groups'][label]['cpu'].get(k, 0) - before['groups'][label]['cpu'].get(k, 0) for k in ('usage_usec', 'user_usec', 'system_usec', 'nr_throttled', 'throttled_usec')} for label in self.groups},
                       'proxy_cgroup_peak_scope': 'measurement' if peak_reset['proxy'] else 'sampled_measurement',
                       'proxy_cgroup_peak_lifetime': after['groups']['proxy']['memory.peak'],
                       'min_vm_available_fraction': min(v['vm']['MemAvailable'] / v['vm']['MemTotal'] for v in self.samples),
                       'swap_in_pages': after['vm_swap']['pswpin'] - before['vm_swap']['pswpin'],
                       'swap_out_pages': after['vm_swap']['pswpout'] - before['vm_swap']['pswpout'],
                       'peak_plaintext_bytes_sampled': max(v['plaintext_bytes'] for v in self.samples),
                       'peak_plaintext_files_sampled': max(v['plaintext_files'] for v in self.samples),
                       'resource_samples': len(self.samples), 'final_health': final_health,
                       'final_resource_snapshot': after, 'initial_resource_snapshot': before,
                       'ttfb_by_outcome_ms': {str(status): {str(q): percentile([r['ttfb_ns'] / 1e6 for r in rows if r['status'] == status and r['ttfb_ns']], q) for q in (.5, .95, .99)} for status in sorted({r['status'] for r in rows})}}
            summary['passed'] = summary['passed'] and not sampler_errors and not jobs_after and final_health.get('workers_ready') == 2 and summary['oom_kill_delta'] == 0
            write_json(self.output / 'summary.json', summary)
            write_json(self.output / 'resources.json', self.samples)
            with (self.output / 'resources.csv').open('w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=['utc_ns','monotonic_ns','pipeline_pss','proxy_memory','proxy_cpu_usec','engine_cpu_usec','vm_available'])
                writer.writeheader()
                for row in self.samples:
                    writer.writerow({'utc_ns':row['utc_ns'],'monotonic_ns':row['monotonic_ns'],'pipeline_pss':row['pipeline_pss'],'proxy_memory':row['groups']['proxy']['memory.current'],'proxy_cpu_usec':row['groups']['proxy']['cpu']['usage_usec'],'engine_cpu_usec':row['groups']['engine']['cpu']['usage_usec'],'vm_available':row['vm']['MemAvailable']})
            write_json(self.output / 'health.json', self.health)
            write_json(self.output / 'evidence.json', list(self.evidence.values()))
            shutil.copyfile(self.root / 'origin.jsonl', self.output / 'origin.jsonl')
            time.sleep(1.1)
            if (self.root / 'stages.json').exists():
                shutil.copyfile(self.root / 'stages.json', self.output / 'stages.json')
            print(json.dumps({'cell': self.name, **summary}), flush=True)
            return summary
        except Exception as exc:
            write_json(self.output / 'failure.json', {'error': str(exc).replace(self.token, '<redacted>')})
            write_json(self.output / 'evidence-at-failure.json', list(self.evidence.values()))
            write_json(self.output / 'health-at-failure.json', self.health)
            if (self.root / 'origin.jsonl').exists():
                shutil.copyfile(self.root / 'origin.jsonl', self.output / 'origin-at-failure.jsonl')
            raise
        finally:
            self.cleanup()

    def cleanup(self):
        self.stop.set()
        for process in reversed(self.processes):
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
        for namespace in reversed(self.namespaces):
            command('ip', 'netns', 'del', namespace)
        if self.tmpfs:
            command('umount', str(self.root / 'jobs'))
        (self.original_cgroup / 'cgroup.procs').write_text(str(os.getpid()))
        for group in self.groups.values():
            try:
                group.rmdir()
            except OSError:
                pass
        if self.root.parent == Path(tempfile.gettempdir()) and self.root.name.startswith('m4o-'):
            shutil.rmtree(self.root)



def main():
    # Background shells can inherit SIGINT=ignored. Always unwind Cell.run's
    # cleanup when an operator interrupts a diagnostic/measurement process.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--worker-config', type=Path, default=Path('/etc/ngfw/request-gate/suricata.yaml'))
    parser.add_argument('--variant', choices=['A', 'B', 'C', 'D', 'A0', 'A1'], default='A')
    parser.add_argument('--workload', choices=['W1', 'W2', 'W3'], default='W1')
    parser.add_argument('--protocol', choices=['h1', 'h2'], default='h2')
    parser.add_argument('--connections', type=int)
    parser.add_argument('--streams', type=int, default=32)
    parser.add_argument('--encoding', default='')
    parser.add_argument('--fresh-tls', action='store_true')
    parser.add_argument('--rate', type=float, default=20)
    parser.add_argument('--seconds', type=float, default=120)
    parser.add_argument('--minimum', type=int, default=2000)
    parser.add_argument('--warmup', type=float, default=30)
    parser.add_argument('--pairs', type=int, default=0)
    parser.add_argument('--name', default='pilot')
    parser.add_argument('--compare', choices=['A','A1','B','C','D','A0'], default='B')
    parser.add_argument('--resume', action='store_true')
    parser.add_argument('--reference', choices=['A','A0','B'],default='A')
    args = parser.parse_args()
    args.bin_dir = args.bin_dir.resolve()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    if args.pairs:
        if args.reference == args.compare:
            parser.error('use A/A1 for identical-binary A/A noise measurements')
        order = [[args.reference, args.compare], [args.compare, args.reference]] * ((args.pairs + 1) // 2)
        order = order[:args.pairs]
        random.Random(20261130).shuffle(order)
        write_json(args.output / 'pairs.json', order)
        for i, pair in enumerate(order):
            for variant in pair:
                name = f'{args.workload}-{i+1:02}-{variant}'
                existing = args.output / name
                if existing.exists() and args.resume:
                    summary = existing / 'summary.json'
                    if summary.exists() and json.loads(summary.read_text()).get('passed'):
                        manifest = json.loads((existing / 'manifest.json').read_text())
                        assert manifest['rate'] == args.rate and manifest['seconds'] == args.seconds and manifest['minimum'] == args.minimum
                        assert manifest['warmup'] == args.warmup and manifest['protocol'] == args.protocol
                        assert manifest['worker_config_sha256'] == hashlib.sha256(args.worker_config.read_bytes()).hexdigest()
                        assert manifest['harness_sha256'] == hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
                        assert manifest['streams'] == args.streams and manifest['encoding'] == args.encoding and manifest['fresh_tls'] == args.fresh_tls
                        assert all(hashlib.sha256((args.bin_dir / filename).read_bytes()).hexdigest() == fingerprint for filename, fingerprint in manifest['binaries'].items())
                        continue
                    existing.rename(existing.with_name(name + '.attempt-' + str(time.time_ns())))
                result = Cell(args, name, variant, args.workload, args.rate, variant != 'A0', variant == 'C').run()
                if not result['passed']:
                    raise RuntimeError('functional outcome failed, stopping A/B')
    else:
        result = Cell(args, args.name, args.variant, args.workload, args.rate, args.variant != 'A0', args.variant == 'C').run()
        if not result['passed']:
            raise SystemExit(1)


if __name__ == '__main__':
    main()
