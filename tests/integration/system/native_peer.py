"""Native HTTP fixtures with explicit, non-reused source tuples.

Tuple-reuse tests must request reuse explicitly in their own scenario. A
normal correlation smoke must not accidentally collide with recent history.
"""
import http.client
import json
from pathlib import Path
import sys
import time

ROOT = Path('/var/lib/ngfw-system-lab')


def choose_ports(begin, count):
    if not 12000 <= begin <= 30000 or not 1 <= count <= 1024:
        raise ValueError('Invalid bounded tuple allocation')
    selected = []
    while len(selected) < count and begin < 30000:
        # The WAN peer also hosts an origin bound to all local addresses.
        # Its registered service range cannot be used as client source ports.
        if 18000 <= begin < 19000:
            begin = 19000
            continue
        selected.append(begin)
        begin += 1
    if len(selected) != count:
        raise RuntimeError('Unique native tuple budget exhausted; register a new isolated address cohort')
    return selected, begin


def allocate_ports(count):
    import fcntl
    if not 1 <= count <= 1024:
        raise ValueError('Bounded tuple allocation required')
    # These ports are outside this lab's normal ephemeral range. Persist the
    # allocator across native attempts; never wrap within retained history.
    first, last = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
    if not (29999 < first or 12000 > last):
        raise RuntimeError('Registered explicit tuple range overlaps ephemeral range')
    with (ROOT / 'native-tuple-allocation.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = ROOT / 'native-tuple-allocation.json'
        state = json.loads(path.read_text()) if path.exists() else {'next_port': 12000, 'allocations': 0}
        begin = state['next_port']
        ports, next_port = choose_ports(begin, count)
        state.update(next_port=next_port, allocations=state['allocations'] + 1,
                     excluded_service_port_range=[18000, 18999])
        temporary = path.with_suffix('.tmp')
        temporary.write_text(json.dumps(state) + '\n')
        temporary.replace(path)
        return ports


def request(case):
    source_port = case['source_port']
    if not 12000 <= source_port < 30000:
        raise ValueError('Use a reserved native source port')
    connection = http.client.HTTPConnection(case['dest'], case['port'], timeout=case.get('timeout', 2),
                                             source_address=(case['source'], source_port))
    row = {'path': case['path'], 'dest': [case['dest'], case['port']], 'source': [case['source'], source_port],
           'status': None, 'bytes': 0, 'marker': case.get('marker', ''), 'sent_ns': time.monotonic_ns()}
    try:
        connection.connect()
        assert list(connection.sock.getsockname()) == row['source'], 'Requested tuple not used'
        connection.request('GET', case['path'], headers={'X-NGFW-Marker': case['marker']} if case.get('marker') else {})
        reply = connection.getresponse()
        payload = reply.read()
        row.update(status=reply.status, bytes=len(payload), body_ok=payload == b'S' * 1024)
    except (OSError, http.client.HTTPException) as exc:
        row['error'] = type(exc).__name__
        row['errno'] = getattr(exc, 'errno', None)
    finally:
        connection.close()
        row['rtt_ms'] = (time.monotonic_ns() - row['sent_ns']) / 1e6
    return row


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] != 'cases':
        raise SystemExit('usage: native_peer.py cases JSON')
    settings = json.loads(sys.argv[2])
    print(json.dumps([request(case) for case in settings['cases']]), flush=True)
