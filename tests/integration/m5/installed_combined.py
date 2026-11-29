"""Verify all installed M5 participants, including recovery after restart."""
import json
import subprocess
import time

from installed_delivery import api, baseline, cfg, commit, from_client, out, wait_status


def verify(prefix):
    generations = {}
    for subsystem, view, ready in (
        ('wan', 'paths', lambda d: len(d['items']) == 2 and all(
            item['wan_path']['selected'] for item in d['items'])),
        ('ha', 'groups', lambda d: any(
            item['vrrp_group']['state'] == 'MASTER' and item['vrrp_group']['vip_present']
            for item in d['items'])),
        ('load-balancer', 'servers', lambda d: d['status']['operational'] and bool(d['items'])),
    ):
        data = wait_status(f'{prefix}-{subsystem}', subsystem, view, ready)
        generations[subsystem] = data['generation']
    if len(set(generations.values())) != 1 or from_client() != 'sentinel-m5-origin':
        raise RuntimeError('combined status or delivery did not match the committed generation')
    return generations


def wait_for_api():
    for _ in range(30):
        try:
            status, response = api('config')
            if status == 200 and response.get('success'):
                return
        except OSError:
            pass
        time.sleep(.25)
    raise RuntimeError('engine API did not recover')


def main():
    combined = json.loads((out/'systemd-wan-fixture.json').read_text())
    for feature in ('ha', 'load_balancer'):
        combined['network_services'][feature] = cfg['network_services'][feature]
    commit('systemd-combined', combined)
    try:
        before = verify('systemd-combined-before')
        subprocess.check_call(['systemctl', 'restart', 'ngfw-engine'])
        wait_for_api()
        after = verify('systemd-combined-after')
        if before != after:
            raise RuntimeError('restart changed the activation generation')
    finally:
        commit('systemd-combined-disable', baseline)
    (out/'systemd-combined-restart.json').write_text(json.dumps({
        'before': before, 'after': after, 'origin_http': True,
    }, indent=2))


if __name__ == '__main__':
    main()
