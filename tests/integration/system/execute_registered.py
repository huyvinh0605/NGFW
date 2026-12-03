"""Execute a fixed functional batch sequentially, stop on first failed step.

This is not the primary A/B scheduler. Password is stdin-only and retained
only in memory. Every subprocess keeps the controller's independent receipt.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

from campaign import utc, write_json

SCHEDULES = {
    'candidate-regression': [
        ('native-permissions', 1), ('native-smoke', 1),
        ('component-m4-extended', 1), ('component-m4-functional', 1),
        ('component-m4-resource', 1), ('component-m4-tls', 1),
        ('component-m3', 1), ('native-faults', 1), ('native-activation', 1),
        ('native-collect', 1), ('fetch', 1),
    ],
}
SCHEDULES['candidate-regression-remaining'] = SCHEDULES['candidate-regression'][2:-2] + [('native-collect', 2), ('fetch', 2)]
SCHEDULES['candidate-regression-after-extended'] = SCHEDULES['candidate-regression'][3:-2] + [('native-collect', 2), ('fetch', 2)]
SCHEDULES['midstream-requalification'] = [
    ('unit', 1), ('vet', 1), ('build-release', 1),
    ('native-sensor-update', 1), ('native-permissions', 1),
    ('native-cutover', 1), ('native-transitions', 1),
    ('native-smoke', 1), ('component-m3', 1),
    ('native-collect', 1), ('fetch-archive', 1),
]
SCHEDULES['midstream-requalification-after-upload'] = [('native-sensor-update', 2)] + SCHEDULES['midstream-requalification'][4:]
SCHEDULES['midstream-after-source-port-fix'] = [('native-transitions', 2)] + SCHEDULES['midstream-requalification'][7:]


def main(args):
    root = args.root.resolve()
    password = sys.stdin.readline().rstrip('\r\n')
    if not password:
        raise RuntimeError('Read credential from stdin')
    identity = json.loads((root / 'sources/identity.json').read_text())
    steps = SCHEDULES[args.schedule]
    output = root / 'batches' / (args.schedule + '-' + str(args.attempt))
    output.mkdir(parents=True, exist_ok=False)
    plan = {'schedule': args.schedule, 'scope': 'functional requalification; not primary performance',
            'source_tree_sha256': identity['B']['source_tree_sha256'],
            'steps': [{'action': action, 'attempt': attempt} for action, attempt in steps],
            'created_utc': utc(), 'fail_policy': 'stop, preserve, investigate; no automatic retry'}
    write_json(output / 'plan.json', plan)
    controller = Path(__file__).with_name('linux_campaign.py')
    state = {'status': 'RUNNING', 'started_utc': utc(), 'completed': [],
             'controller_sha256': hashlib.sha256(controller.read_bytes()).hexdigest()}
    write_json(output / 'state.json', state)
    process = None
    try:
        for action, attempt in steps:
            if (root / 'STOP').exists():
                state['status'] = 'STOPPED_BY_OWNER_FLAG'
                break
            state['current_action'] = action
            write_json(output / 'state.json', state)
            print(json.dumps({'batch': args.schedule, 'action': action, 'status': 'STARTING'}), flush=True)
            argv = [sys.executable, '-B', '-X', 'utf8', str(controller), action,
                    '--root', str(root), '--attempt', str(attempt)]
            with (output / (action + '.stdout.log')).open('w', encoding='utf-8') as out, (output / (action + '.stderr.log')).open('w', encoding='utf-8') as err:
                process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, text=True, bufsize=1)
                process.stdin.write(password + '\n')
                process.stdin.close()
                for line in process.stdout:
                    out.write(line)
                    out.flush()
                    print(line.rstrip(), flush=True)
                code = process.wait()
                process = None
            state['completed'].append({'action': action, 'attempt': attempt, 'exit_code': code, 'finished_utc': utc()})
            if code != 0:
                state.update(status='FAILED', failed_action=action)
                break
            write_json(output / 'state.json', state)
        else:
            state['status'] = 'PASS'
    except BaseException as exc:
        state.update(status='INTERRUPTED', error_type=type(exc).__name__, error=str(exc))
        raise
    finally:
        if process and process.poll() is None:
            # Terminate only this owned local controller. Remote commands retain
            # their registered timeout; inspect its receipt before next mutation.
            process.terminate()
            process.wait(timeout=10)
            state['remote_cleanup_required'] = True
        state['finished_utc'] = utc()
        write_json(output / 'state.json', state)
    print(json.dumps({'batch': args.schedule, 'status': state['status'], 'completed_steps': len(state['completed'])}), flush=True)
    return 0 if state['status'] == 'PASS' else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--schedule', required=True, choices=tuple(SCHEDULES))
    parser.add_argument('--attempt', type=int, default=1)
    sys.exit(main(parser.parse_args()))
