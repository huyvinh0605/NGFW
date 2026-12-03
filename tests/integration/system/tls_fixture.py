"""Renew only owned synthetic public certificates for a multi-day campaign.

Keep existing private keys, record hashes/validity, and verify native TLS
controls. Private backup directories are never in the evidence allowlist.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import time

from native_cases import H2, expect
from native_controls import routed
from native_lab import ROOT, api, require_clone, run, save, wait_for


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(args):
    require_clone()
    current = json.loads((ROOT / 'native-current.json').read_text())
    assert current['source'] == str(args.source)
    tls = Path('/var/lib/ngfw/inbound-tls')
    stamp = str(time.time_ns())
    output = ROOT / ('tls-fixture-' + stamp)
    private = ROOT / ('private-tls-' + stamp)
    output.mkdir(mode=0o700)
    private.mkdir(mode=0o700)
    baseline = api('config')
    keys_before = {p.name: fingerprint(p) for p in tls.glob('*.key')}
    summary = {'status': 'RUNNING', 'source_tree_sha256': current['source_tree_sha256'],
               'leaf_validity_days': 30, 'issuer_validity_days': 45, 'private_keys_rotated': False}
    save(output / 'summary.json', summary)
    replacements = {}
    applied = False
    client = None
    try:
        for name, hostname in (('frontend', 'published.example.test'), ('backend', 'origin.example.test')):
            ca, leaf = private / (name + '.ca.crt'), private / (name + '.crt')
            run('openssl', 'req', '-new', '-x509', '-sha256', '-key', tls / (name + '.ca.key'),
                '-out', ca, '-days', '45', '-subj', '/CN=' + name + ' system acceptance issuer',
                '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
            csr = private / (name + '.csr')
            run('openssl', 'req', '-new', '-key', tls / (name + '.key'), '-out', csr, '-subj', '/CN=' + hostname)
            extensions = private / (name + '.ext')
            extensions.write_text('subjectAltName=DNS:' + hostname + '\nextendedKeyUsage=serverAuth\n')
            run('openssl', 'x509', '-req', '-sha256', '-in', csr, '-CA', ca, '-CAkey', tls / (name + '.ca.key'),
                '-set_serial', str(time.time_ns()), '-out', leaf, '-days', '30', '-extfile', extensions)
            run('openssl', 'verify', '-CAfile', ca, '-verify_hostname', hostname, leaf)
            run('openssl', 'x509', '-in', leaf, '-checkend', str(21 * 86400), '-noout')
            for suffix in ('.ca.crt', '.crt'):
                target = tls / (name + suffix)
                shutil.copy2(target, private / ('before-' + target.name))
                replacements[target] = private / (name + suffix)
                shutil.copyfile(private / (name + suffix), output / (name + suffix))
            (output / (name + '-public-details.txt')).write_text(run('openssl', 'x509', '-in', leaf, '-noout', '-dates', '-subject', '-issuer', '-ext', 'subjectAltName', '-fingerprint', '-sha256'))
        ca_copy = Path('/var/lib/ngfw/ca/ca.crt')
        shutil.copy2(ca_copy, private / 'before-ca-copy.crt')
        replacements[ca_copy] = private / 'frontend.ca.crt'
        run('systemctl', 'stop', 'ngfw-proxy', 'ngfw-system-tls-origin')
        applied = True
        for target, source in replacements.items():
            attributes = target.stat()
            temporary = target.with_name(target.name + '.renew-' + stamp)
            shutil.copyfile(source, temporary)
            os.chown(temporary, attributes.st_uid, attributes.st_gid)
            temporary.chmod(attributes.st_mode & 0o777)
            temporary.replace(target)
        run('systemctl', 'start', 'ngfw-system-tls-origin', 'ngfw-proxy')
        wait_for(lambda: api('request-gate/health').get('workers_ready') == 2)
        api('config/candidate', 'PUT', baseline['running'])
        commit = api('policies/commit', 'POST', {'expected_version': api('config')['version']['version'], 'comment': 'Bind renewed synthetic certificate chain for multi-day campaign'})
        save(output / 'commit.json', commit)
        wait_for(lambda: (h := api('request-gate/health')).get('generation') == commit['version'] and h.get('workers_ready') == 2)
        client = H2(args.remote_root / 'harness/h2client', output,
                    ca=str(tls / 'frontend.ca.crt'), server_name='published.example.test')
        expect(client.request('renewed-clean'), 200, 1)
        expect(client.request('renewed-UNION-and-SELECT'), 403, 0)
        client.close()
        client = None
        save(output / 'routed-controls.json', routed(args.source, output, 'after-renewal'))
        assert keys_before == {p.name: fingerprint(p) for p in tls.glob('*.key')}
        assert api('config')['running'] == baseline['running']
        api('config/candidate', 'PUT', baseline['candidate'])
        if baseline['candidate_validation']['state'] == 'VALID':
            api('policies/validate', 'POST', {})
        common = {'issued_utc_ns': time.time_ns(), 'receipt': str(output / 'summary.json'),
                  'public_chain_sha256': {str(p): fingerprint(p) for p in replacements},
                  'private_key_hashes_unchanged': keys_before,
                  'shared_between_A_B': True, 'leaf_days': 30, 'issuer_days': 45,
                  'TLS_controls': 'PASS: verified native H2 clean/block; full TLS negative suite remains separate'}
        save(ROOT / 'tls-common.json', common)
        save(output / 'common-identity.json', common)
        summary.update(status='PASS', keys_unchanged=True, clean_and_block_verified=True)
    except BaseException as exc:
        summary.update(status='FAIL', reason=str(exc))
        if applied:
            try:
                run('systemctl', 'stop', 'ngfw-proxy', 'ngfw-system-tls-origin')
                for target in replacements:
                    backup = private / ('before-ca-copy.crt' if target == Path('/var/lib/ngfw/ca/ca.crt') else 'before-' + target.name)
                    # In-place copy preserves the original ownership and mode.
                    shutil.copyfile(backup, target)
                run('systemctl', 'start', 'ngfw-system-tls-origin', 'ngfw-proxy')
                wait_for(lambda: api('request-gate/health').get('workers_ready') == 2)
                api('config/candidate', 'PUT', baseline['running'])
                api('policies/commit', 'POST', {'expected_version': api('config')['version']['version'], 'comment': 'Restore prior synthetic TLS identity after failed renewal'})
                api('config/candidate', 'PUT', baseline['candidate'])
                summary['automatic_restore'] = 'PASS'
            except BaseException as restore:
                summary.update(automatic_restore='FAIL', restore_error=str(restore))
        raise
    finally:
        if client:
            client.close()
        summary['finished_utc_ns'] = time.time_ns()
        save(output / 'summary.json', summary)
        print(json.dumps({'tls_fixture': summary['status'], 'output': str(output)}), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--remote-root', required=True, type=Path)
    main(parser.parse_args())
