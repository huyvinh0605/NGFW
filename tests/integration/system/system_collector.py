"""Fixed-cadence authenticated management observations; credentials stay local."""
from collections import defaultdict, OrderedDict
import hashlib
import json
from pathlib import Path
import threading
import time

from native_lab import api

ENDPOINTS = (('sessions_page100', 'sessions?connection_type=FORWARD&page_size=100', 2),
             ('session_detail', None, 1),
             ('gate_health', 'request-gate/health', 2),
             ('inspection_health', 'inspection/health', 2),
             ('security_events', None, 2),
             ('request_evidence', None, 2))


class Collector:
    def __init__(self, output, tabs=1, session_id=None):
        if tabs not in (1, 5):
            raise ValueError('Unregistered tab count')
        self.output, self.tabs, self.session_id = Path(output), tabs, session_id
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.threads, self.errors = [], []
        self.files = {name: (self.output / (name + '.jsonl')).open('x')
                      for name in ('api', 'gate', 'events', 'health')}
        self.sequence = defaultdict(int)
        self.security_cursor = defaultdict(str)
        self.gate_seen, self.event_seen = OrderedDict(), OrderedDict()

    def changed(self, seen, key, item):
        revision = hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()
        with self.lock:
            changed = seen.get(key) != revision
            seen[key] = revision
            seen.move_to_end(key)
            while len(seen) > 4096:
                seen.popitem(last=False)
            return changed

    def write(self, name, data):
        with self.lock:
            self.files[name].write(json.dumps(data, separators=(',', ':')) + '\n')
            self.files[name].flush()

    def poll(self, tab, kind, endpoint, period, start):
        index = 0
        while not self.stop.is_set():
            scheduled = start + tab / self.tabs * .5 + index * period
            if self.stop.wait(max(0, scheduled - time.monotonic())):
                break
            index += 1
            query = endpoint
            if kind == 'request_evidence':
                query = 'request-gate/evidence?limit=128&after_sequence=' + str(self.sequence[tab])
            if kind == 'security_events':
                query = 'security/events?limit=200'
                if self.security_cursor[tab]:
                    query += '&cursor=' + self.security_cursor[tab]
            if kind == 'session_detail':
                if self.session_id is None:
                    self.errors.append('No registered session detail identity')
                    return
                query = 'sessions/' + self.session_id
            began = time.monotonic_ns()
            row = {'endpoint': kind, 'tab': tab, 'scheduled_ns': int(scheduled * 1e9),
                   'sent_monotonic_ns': began}
            try:
                data = api(query)
                visible = time.monotonic_ns()
                if kind == 'sessions_page100':
                    row['total'] = data.get('total')
                    row['returned'] = len(data.get('items') or data.get('sessions') or [])
                if kind in ('gate_health', 'inspection_health'):
                    self.write('health', {'endpoint': kind, 'visible_monotonic_ns': visible, 'data': data})
                if kind == 'request_evidence':
                    self.sequence[tab] = data.get('next_sequence', self.sequence[tab])
                    for item in data.get('items', []):
                        key = (item.get('context') or {}).get('request_id')
                        if self.changed(self.gate_seen, key, item):
                            self.write('gate', {'visible_monotonic_ns': visible, 'item': item})
                if kind == 'security_events':
                    if data.get('next_cursor'):
                        self.security_cursor[tab] = data['next_cursor']
                    for item in data.get('items', []):
                        key = item.get('event_id') or item.get('id') or json.dumps(item, sort_keys=True)
                        if self.changed(self.event_seen, key, item):
                            self.write('events', {'visible_monotonic_ns': visible, 'item': item})
                row['status'] = 200
            except Exception as exc:
                row['error'] = type(exc).__name__ + ': ' + str(exc)
                self.errors.append(row['error'])
            row['finished_monotonic_ns'] = time.monotonic_ns()
            row['elapsed_ms'] = (row['finished_monotonic_ns'] - began) / 1e6
            self.write('api', row)

    def start(self):
        start = time.monotonic()
        for tab in range(self.tabs):
            for name, endpoint, period in ENDPOINTS:
                worker = threading.Thread(target=self.poll, args=(tab, name, endpoint, period, start))
                self.threads.append(worker)
                worker.start()

    def close(self):
        self.stop.set()
        for worker in self.threads:
            worker.join(22)
        if any(worker.is_alive() for worker in self.threads):
            raise RuntimeError('Collector did not drain')
        for stream in self.files.values():
            stream.close()
        (self.output / 'collector-receipt.json').write_text(json.dumps({
            'status': 'PASS' if not self.errors else 'INVALID', 'errors': self.errors,
            'tabs': self.tabs, 'endpoints': [row[0] for row in ENDPOINTS],
            'scope': 'fixed API cadence; no evidence retries outside the registered polls'}, indent=2) + '\n')
