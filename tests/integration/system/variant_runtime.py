"""Run one exact source variant under native units with disjoint writable state.

Only the owned disposable clone is supported. Original installed binaries and
native state are preserved. All three services use the chosen variant; shared
sensor configuration is labelled explicitly as A-equivalent when applicable.
"""
from contextlib import AbstractContextManager
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import time

from native_lab import ROOT, api, configuration, require_clone, run, save, wait_for
from native_cross_faults import healthy

SERVICES = ('ngfw-engine', 'ngfw-api', 'ngfw-proxy')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def complete_line_offset(path):
    """Skip only complete old EVE rows; retain an unfinished trailing line."""
    with Path(path).open('rb') as stream:
        stat = os.fstat(stream.fileno())
        size = stat.st_size
        end = size
        while end:
            begin = max(0, end - 65536)
            stream.seek(begin)
            block = stream.read(end - begin)
            index = block.rfind(b'\n')
            if index >= 0:
                return stat, begin + index + 1
            end = begin
        return stat, 0


def seed_eve_checkpoints(state):
    manifest = json.loads(Path('/etc/ngfw/inspection/manifest.json').read_text())
    receipt = {}
    for sensor in manifest['sensors']:
        if sensor['id'] not in ('ids', 'ips'):
            continue
        eve = Path(sensor['eve_path'])
        epoch = Path(sensor['epoch_path']).read_text().strip()
        if not epoch or len(epoch) > 256:
            raise RuntimeError('No bounded live sensor epoch: ' + sensor['id'])
        stat, offset = complete_line_offset(eve)
        if eve.stat().st_ino != stat.st_ino or Path(sensor['epoch_path']).read_text().strip() != epoch:
            raise RuntimeError('Sensor changed during checkpoint seeding: ' + sensor['id'])
        checkpoint = {'file_generation': str(stat.st_dev) + ':' + str(stat.st_ino),
                      'offset': offset, 'sensor_epoch': epoch}
        target = state / ('inspection-' + sensor['id'] + '.checkpoint.json')
        save(target, checkpoint)
        account = pwd.getpwnam('ngfw')
        os.chown(target, 0, account.pw_gid)
        target.chmod(0o640)
        receipt[sensor['id']] = {'checkpoint': checkpoint, 'eve_size_at_seed': stat.st_size,
                                 'reason': 'fresh variant reads only new complete EVE lines'}
    if set(receipt) != {'ids', 'ips'}:
        raise RuntimeError('Both IDS and IPS checkpoints are required')
    return receipt


class VariantRuntime(AbstractContextManager):
    def __init__(self, remote_root, output, variant):
        self.remote = Path(remote_root)
        self.output = Path(output)
        if variant not in ('A', 'B'):
            raise ValueError('Unknown variant')
        self.variant = variant
        self.overrides = []
        self.changed = False
        self.original = None

    def __enter__(self):
        require_clone()
        self.original = api('config')
        identity = json.loads((self.remote / 'source-identity.json').read_text())
        binaries = self.remote / ('binaries/A' if self.variant == 'A' else 'binaries/B-native')
        hashes = {name: sha(binaries / name) for name in SERVICES}
        identity_hash = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
        installed = Path('/usr/local/lib/ngfw/system-benchmark-variants') / identity_hash
        if installed.exists():
            if {name: sha(installed / name) for name in SERVICES} != hashes:
                raise RuntimeError('Immutable version path has drifted')
        else:
            installed.mkdir(parents=True, mode=0o755)
            for name in SERVICES:
                shutil.copyfile(binaries / name, installed / name)
                (installed / name).chmod(0o755)
        label = self.output.name
        self.state = Path('/var/lib/ngfw/system-benchmark-state') / label
        api_state = Path('/var/lib/ngfw/management') / label
        worker_state = Path('/var/lib/ngfw/request-workers') / label
        if any(path.exists() for path in (self.state, api_state, worker_state)):
            raise RuntimeError('Variant writable state collision')
        self.state.mkdir(parents=True, mode=0o750)
        api_state.mkdir(mode=0o750)
        worker_state.mkdir(mode=0o700)
        account = pwd.getpwnam('ngfw')
        os.chown(self.state.parent, 0, account.pw_gid)
        self.state.parent.chmod(0o750)
        os.chown(self.state, 0, account.pw_gid)
        os.chown(api_state, account.pw_uid, account.pw_gid)
        proxy_account = pwd.getpwnam('ngfw-proxy')
        os.chown(worker_state, proxy_account.pw_uid, proxy_account.pw_gid)
        seed = self.state / 'seed.json'
        # Match the appliance install contract: initialize an empty state in
        # P0, establish IPC, then activate P4 transactionally. A fresh P4 seed
        # has no accepted activation snapshot for the startup handshake.
        save(seed, configuration(self.remote / 'B', 'P0'))
        os.chown(seed, 0, account.pw_gid)
        seed.chmod(0o640)
        checkpoints = seed_eve_checkpoints(self.state)
        environment = self.state / 'variant.env'
        environment.write_text('\n'.join([
            'NGFW_STATE_DIR=' + str(self.state), 'NGFW_CONFIG=' + str(seed),
            'NGFW_API_STATE_DIR=' + str(api_state), 'NGFW_ENGINE_SOCKET=/run/ngfw/engine.sock',
            'NGFW_REQUEST_WORKER_ROOT=' + str(worker_state), 'NGFW_M5_ROUTING=0', '']))
        environment.chmod(0o640)
        for service in SERVICES:
            target = Path('/etc/systemd/system', service + '.service.d', '98-system-benchmark-variant.conf')
            if target.exists():
                raise RuntimeError('An earlier variant was not restored')
            self.overrides.append(target)
        self.receipt = {'status': 'STARTING', 'variant': self.variant, 'binaries': hashes,
                        'source': identity['A'] if self.variant == 'A' else identity['B'],
                        'engine_state': str(self.state), 'api_state': str(api_state), 'worker_state': str(worker_state),
                        'probes': 'disabled for all services via UnsetEnvironment',
                        'sensor_scope': 'common deployed dependency; baseline label A-equivalent',
                        'sensor_checkpoints': checkpoints,
                        'native_running_version_before': self.original['version']}
        save(self.output / 'variant-runtime.json', self.receipt)
        try:
            self.changed = True
            run('systemctl', 'stop', 'ngfw-proxy', 'ngfw-api', 'ngfw-engine')
            for service, target in zip(SERVICES, self.overrides):
                target.write_text('[Service]\nExecStart=\nExecStart=' + str(installed / service)
                                  + '\nEnvironmentFile=' + str(environment)
                                  + '\nUnsetEnvironment=NGFW_RUNTIME_METRICS_PATH NGFW_PROXY_METRICS_PATH\n')
            run('systemctl', 'daemon-reload')
            run('systemctl', 'start', 'ngfw-engine', 'ngfw-api', 'ngfw-proxy')
            if self.variant == 'B':
                wait_for(lambda: api('stats/system').get('m2', {}).get('resync', {}).get('status') == 'complete', 60)
                self.receipt['m2_resync_gate'] = 'complete'
            else:
                # The old API predates B's resync receipt. Require an actual
                # engine-backed Running read, and record observability gaps.
                wait_for(lambda: api('config').get('running'), 60)
                try:
                    self.receipt['baseline_stats_probe'] = api('stats/system').get('m2', {}).get('resync', {})
                except (OSError, RuntimeError) as exc:
                    self.receipt['baseline_stats_probe'] = {'unavailable': type(exc).__name__ + ': ' + str(exc)}
                save(self.output / 'variant-runtime.json', self.receipt)
            api('config/candidate', 'PUT', self.original['running'])
            activated = api('policies/commit', 'POST', {'expected_version': api('config')['version']['version'],
                            'comment': 'Activate common qualification profile in isolated variant state'})
            self.receipt['activation'] = activated
            self.receipt['bootstrap_profile'] = 'P0 then transactional P4; same for A/B'
            boundary = time.time_ns()
            wait_for(lambda: healthy(boundary) and api('request-gate/health').get('generation') == activated['version'], 60)
            self.receipt['process_hashes'] = {}
            for service in SERVICES:
                pid = run('systemctl', 'show', service, '-p', 'MainPID', '--value').strip()
                observed = sha(Path('/proc', pid, 'exe'))
                assert observed == hashes[service], 'Mixed variant process: ' + service
                self.receipt['process_hashes'][service] = {'pid': int(pid), 'sha256': observed}
            self.receipt.update(status='READY', active_running_version=api('config')['version'])
            save(self.output / 'variant-runtime.json', self.receipt)
            return self
        except BaseException:
            self.restore()
            raise

    def restore(self):
        if not self.changed:
            return
        try:
            run('systemctl', 'stop', 'ngfw-proxy', 'ngfw-api', 'ngfw-engine')
            for path in self.overrides:
                path.unlink(missing_ok=True)
            run('systemctl', 'daemon-reload')
            run('systemctl', 'start', 'ngfw-engine', 'ngfw-api', 'ngfw-proxy')
            boundary = time.time_ns()
            wait_for(lambda: healthy(boundary), 60)
            current = api('config')
            assert current['running'] == self.original['running'] and current['version'] == self.original['version'], 'Native state changed across isolated variant'
            deployed = json.loads((ROOT / 'native-current.json').read_text())
            for service in SERVICES:
                pid = run('systemctl', 'show', service, '-p', 'MainPID', '--value').strip()
                assert sha(Path('/proc', pid, 'exe')) == deployed['binary_hashes'][service]
            self.receipt['restoration'] = 'PASS'
            self.changed = False
        except BaseException as exc:
            self.receipt.update(restoration='FAIL', restoration_error=str(exc))
            raise
        finally:
            save(self.output / 'variant-runtime.json', self.receipt)

    def __exit__(self, exc_type, exc_value, traceback):
        self.restore()
        return False
