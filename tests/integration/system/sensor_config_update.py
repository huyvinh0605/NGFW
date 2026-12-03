"""Update the owned lab's managed IPS template with rollback and identity proof.

Existing production custom YAML is not overwritten by the normal installer.
This campaign action requires the old YAML to match the previous candidate's
rendered template exactly and the rebuilt Go binaries to be unchanged.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import time

from native_lab import ROOT, api, require_clone, run, save, wait_for
from native_controls import routed
from candidate_deploy import current_binary_hashes, healthy


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def composite(paths):
    return hashlib.sha256(''.join(digest(p) + '  ' + str(p) + '\n' for p in paths).encode()).hexdigest()


def main(args):
    require_clone()
    source, remote = args.source.resolve(), args.remote_root.resolve()
    assert source == remote / 'B'
    identity = json.loads((remote / 'source-identity.json').read_text())
    source_hash = identity['B']['source_tree_sha256']
    assert digest(remote / 'B-file-manifest.sha256') == source_hash
    run('sha256sum', '-c', remote / 'B-file-manifest.sha256', cwd=source)
    current_path = ROOT / 'native-current.json'
    previous = json.loads(current_path.read_text())
    assert previous['source_tree_sha256'] != source_hash, 'Candidate already installed'
    desired = {name: digest(remote / 'binaries/B-native' / name) for name in previous['binary_hashes']}
    assert current_binary_hashes() == previous['binary_hashes'] == desired, 'Config-only update requires identical binaries'
    yaml = Path('/etc/ngfw/inspection/ips.yaml')
    manifest = yaml.with_name('manifest.json')
    old_yaml, old_manifest = yaml.read_bytes(), manifest.read_bytes()
    line = re.search(rb'^    HOME_NET: .+$', old_yaml, flags=re.MULTILINE)
    assert line is not None, 'Managed HOME_NET rendering missing'
    def render(path):
        template = path.read_bytes().replace(b'\r\n', b'\n')
        assert template.count(b'    HOME_NET: "any"') == 1
        return template.replace(b'    HOME_NET: "any"', line.group(0))
    assert old_yaml == render(Path(previous['source']) / 'deploy/inspection/ips.yaml'), 'Refuse custom YAML changes'
    updated = render(source / 'deploy/inspection/ips.yaml')
    assert updated != old_yaml and b'  midstream: true\n' in updated
    data = json.loads(old_manifest)
    paths = [yaml, yaml.parent / 'rules/app-discovery.rules', yaml.parent / 'rules/ips-demo.rules']
    definition = next(s for s in data['sensors'] if s['id'] == 'ips')
    assert definition['config_hash'] == composite(paths), 'Old sensor artifacts do not match registered manifest'
    stamp = str(time.time_ns())
    output = ROOT / ('upgrade-sensor-' + stamp)
    output.mkdir(mode=0o700)
    private = ROOT / ('candidate-private-sensor-' + stamp)
    private.mkdir(mode=0o700)
    (private / 'ips.yaml').write_bytes(old_yaml)
    (private / 'manifest.json').write_bytes(old_manifest)
    before = api('config')
    summary = {'status': 'RUNNING', 'source_tree_sha256': source_hash, 'binary_hashes': desired,
               'scope': 'Managed IPS stream pickup update; identical engine/API/proxy binaries',
               'driver_sha256': digest(Path(__file__)), 'before_yaml_sha256': hashlib.sha256(old_yaml).hexdigest()}
    modified = False
    try:
        staged = private / 'candidate.yaml'
        staged.write_bytes(updated)
        run('suricata', '-T', '-c', staged, '-l', private)
        run('systemctl', 'stop', 'ngfw-engine', 'ngfw-suricata-ips')
        modified = True
        yaml.write_bytes(updated)
        definition['config_hash'] = composite(paths)
        manifest.write_text(json.dumps(data, indent=2) + '\n')
        run('systemctl', 'start', 'ngfw-suricata-ips', 'ngfw-engine')
        save(output / 'health-after.json', wait_for(healthy, 60))
        after = api('config')
        assert after['running'] == before['running'] and after['version'] == before['version']
        for name, value in desired.items():
            pid = run('systemctl', 'show', name, '-p', 'MainPID', '--value').strip()
            assert digest(Path('/proc', pid, 'exe')) == value
        save(output / 'routed-controls.json', routed(source, output, 'sensor-update'))
        artifacts = {str(p): digest(p) for p in [*paths, manifest]}
        save(output / 'sensor-artifacts.json', {'hashes': artifacts, 'manifest': data})
        current = {**previous, 'source': str(source), 'remote_root': str(remote), 'source_tree_sha256': source_hash,
                   'updated_utc_ns': time.time_ns(), 'receipt': str(output / 'summary.json'), 'sensor_artifact_hashes': artifacts}
        save(current_path, current)
        summary.update(status='PASS', running_preserved=True, binary_process_hashes_verified=True,
                       sensor_artifact_hashes=artifacts, after_yaml_sha256=digest(yaml))
    except BaseException as exc:
        summary.update(status='FAIL', reason=str(exc))
        if modified:
            try:
                run('systemctl', 'stop', 'ngfw-engine', 'ngfw-suricata-ips')
                yaml.write_bytes(old_yaml)
                manifest.write_bytes(old_manifest)
                run('systemctl', 'start', 'ngfw-suricata-ips', 'ngfw-engine')
                wait_for(healthy, 60)
                save(current_path, previous)
                summary['automatic_restore'] = 'PASS'
            except BaseException as restore:
                summary.update(automatic_restore='FAIL', restore_error=str(restore))
        raise
    finally:
        save(output / 'summary.json', summary)
        print(json.dumps({'output': str(output), 'status': summary['status'], 'source_tree_sha256': source_hash}), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--remote-root', required=True, type=Path)
    main(parser.parse_args())
