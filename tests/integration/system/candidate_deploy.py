"""Transactional binary-only update of the registered disposable native lab.

This does not run an installer or alter the Running configuration. Private
backups stay outside the public evidence projection. Runtime probes are for
functional/soak diagnostics and must be disabled before primary comparisons.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import time

from native_lab import ROOT, api, require_clone, run, save, wait_for
from native_controls import routed

PRODUCTS = ('ngfw-engine', 'ngfw-api', 'ngfw-proxy')
BIN = Path('/usr/local/lib/ngfw')
METRICS = {
    'ngfw-engine': ('NGFW_RUNTIME_METRICS_PATH', '/run/ngfw/runtime-engine.json'),
    'ngfw-api': ('NGFW_RUNTIME_METRICS_PATH', '/var/lib/ngfw/management/runtime-api.json'),
    'ngfw-proxy': ('NGFW_PROXY_METRICS_PATH', '/var/lib/ngfw/request-workers/stages.json'),
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def current_binary_hashes():
    return {name: digest(BIN / name) for name in PRODUCTS}


def healthy():
    gate, sensor, stats = api('request-gate/health'), api('inspection/health'), api('stats/system')
    if (gate.get('status') == 'healthy' and gate.get('workers_ready') == 2
            and all(sensor['sources'].get(s, {}).get('capture_live') for s in ('ids', 'ips'))
            and sensor['ips_queue']['lease_active']
            and stats.get('m2', {}).get('resync', {}).get('status') == 'complete'):
        return {'gate': gate, 'sensor': sensor, 'stats': stats}


def main(args):
    require_clone()
    source = args.source.resolve()
    remote = args.remote_root.resolve()
    if source != remote / 'B':
        raise RuntimeError('Candidate must be the verified staged B tree')
    identity = json.loads((remote / 'source-identity.json').read_text())
    source_hash = identity['B']['source_tree_sha256']
    assert digest(remote / 'B-file-manifest.sha256') == source_hash
    run('sha256sum', '-c', remote / 'B-file-manifest.sha256', cwd=source)
    current_path = ROOT / 'native-current.json'
    previous = json.loads((current_path if current_path.exists() else ROOT / 'native-deployed.json').read_text())
    actual = current_binary_hashes()
    assert actual == previous['binary_hashes'], 'Installed binaries changed outside candidate ledger'
    target = remote / 'binaries/B-native'
    desired = {name: digest(target / name) for name in PRODUCTS}
    assert actual != desired, 'Candidate already installed; use its existing update receipt'
    stamp = str(time.time_ns())
    output = ROOT / ('upgrade-' + stamp)
    output.mkdir(mode=0o700)
    private = ROOT / ('candidate-private-' + stamp)
    private.mkdir(mode=0o700)
    summary = {'status': 'RUNNING', 'started_utc_ns': time.time_ns(),
               'source_tree_sha256': source_hash, 'previous_binary_hashes': actual,
               'binary_hashes': desired, 'driver_sha256': digest(Path(__file__)),
               'scope': 'binary-only native update; not system sign-off',
               'private_metrics_mode': 'functional-soak; excluded from primary A/B unless qualified'}
    save(output / 'summary.json', summary)
    baseline = api('config')
    save(output / 'running-before.json', {'running': baseline['running'], 'version': baseline['version']})
    dropins = {}
    installed = False
    try:
        save(output / 'health-before.json', wait_for(healthy, 30))
        version = BIN / 'system-candidates' / source_hash
        version.mkdir(mode=0o755, parents=True, exist_ok=False)
        for name in PRODUCTS:
            shutil.copy2(target / name, version / name)
            (version / name).chmod(0o755)
            assert digest(version / name) == desired[name]
            shutil.copy2(BIN / name, private / name)
            path = Path('/etc/systemd/system', name + '.service.d/95-system-runtime-metrics.conf')
            if path.exists() and not previous.get('runtime_metrics_managed'):
                raise RuntimeError('Refuse to overwrite unowned metrics drop-in')
            dropins[name] = path.read_bytes() if path.exists() else None
        run('systemctl', 'stop', 'ngfw-proxy', 'ngfw-api', 'ngfw-engine')
        for name in PRODUCTS:
            assert run('systemctl', 'show', name, '-p', 'MainPID', '--value').strip() == '0'
        installed = True
        for name in PRODUCTS:
            temporary = BIN / (name + '.candidate-' + stamp)
            temporary.symlink_to(version / name)
            temporary.replace(BIN / name)
            path = Path('/etc/systemd/system', name + '.service.d/95-system-runtime-metrics.conf')
            path.parent.mkdir(exist_ok=True)
            key, value = METRICS[name]
            path.write_text('[Service]\nEnvironment=' + key + '=' + value + '\n')
        run('systemctl', 'daemon-reload')
        began = time.monotonic_ns()
        run('systemctl', 'reset-failed', *PRODUCTS)
        run('systemctl', 'start', 'ngfw-engine', 'ngfw-api', 'ngfw-proxy')
        save(output / 'health-after.json', wait_for(healthy, 60))
        summary['ready_seconds'] = (time.monotonic_ns() - began) / 1e9
        assert summary['ready_seconds'] <= 60
        after = api('config')
        assert after['running'] == baseline['running'] and after['version'] == baseline['version'], 'Running changed during binary-only update'
        assert current_binary_hashes() == desired
        observations = {}
        for name in PRODUCTS:
            pid = int(run('systemctl', 'show', name, '-p', 'MainPID', '--value').strip())
            assert digest(Path('/proc', str(pid), 'exe')) == desired[name]
            path = Path(METRICS[name][1])
            def snapshot():
                if not path.exists():
                    return None
                data = json.loads(path.read_text())
                if name != 'ngfw-proxy' and data.get('pid') != pid:
                    return None
                from datetime import datetime
                observed = datetime.fromisoformat(data['observed_at'].replace('Z', '+00:00')).timestamp()
                if abs(time.time() - observed) > 3:
                    return None
                return data
            data = wait_for(snapshot, 10)
            assert data.get('go_goroutines', 0) > 0
            assert path.stat().st_mode & 0o777 == 0o600
            observations[name] = {'pid': pid, 'runtime_metrics': data, 'binary_sha256': desired[name]}
        save(output / 'runtime-observations.json', observations)
        save(output / 'routed-controls.json', routed(source, output, 'candidate-update'))
        current = {'source': str(source), 'remote_root': str(remote), 'source_tree_sha256': source_hash,
                   'binary_hashes': desired, 'runtime_metrics_managed': True,
                   'updated_utc_ns': time.time_ns(), 'receipt': str(output / 'summary.json')}
        save(current_path, current)
        summary.update(status='PASS', running_preserved=True, binary_process_hashes_verified=True,
                       runtime_goroutine_endpoints_verified=True)
    except BaseException as exc:
        summary.update(status='FAIL', error_type=type(exc).__name__, reason=str(exc))
        if installed:
            try:
                run('systemctl', 'stop', 'ngfw-proxy', 'ngfw-api', 'ngfw-engine')
                for name in PRODUCTS:
                    temporary = BIN / (name + '.restore-' + stamp)
                    shutil.copy2(private / name, temporary)
                    temporary.replace(BIN / name)
                    path = Path('/etc/systemd/system', name + '.service.d/95-system-runtime-metrics.conf')
                    if dropins[name] is None:
                        path.unlink(missing_ok=True)
                    else:
                        path.write_bytes(dropins[name])
                run('systemctl', 'daemon-reload')
                run('systemctl', 'reset-failed', *PRODUCTS)
                run('systemctl', 'start', 'ngfw-engine', 'ngfw-api', 'ngfw-proxy')
                wait_for(healthy, 60)
                assert current_binary_hashes() == actual
                summary['automatic_restore'] = 'PASS'
            except BaseException as restore:
                summary['automatic_restore'] = 'FAIL'
                summary['restore_error'] = str(restore)
        raise
    finally:
        summary['finished_utc_ns'] = time.time_ns()
        save(output / 'summary.json', summary)
        print(json.dumps({'update': summary['status'], 'output': str(output), 'source_tree_sha256': source_hash}), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--remote-root', required=True, type=Path)
    main(parser.parse_args())
