"""Bounded diagnostic packet/conntrack proof for first-datagram IPS drops.

An NFQUEUE drop before conntrack confirmation has no confirmed session. This
module never invents one: it verifies a complete WAN datagram, absence on DMZ,
the exact SID/tuple elsewhere, and a working conntrack observer with controls.
"""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import signal
import struct
import subprocess
import time


def udp_packets(path):
    data = Path(path).read_bytes()
    formats = {b'\xd4\xc3\xb2\xa1': ('<', 1000), b'\xa1\xb2\xc3\xd4': ('>', 1000),
               b'\x4d\x3c\xb2\xa1': ('<', 1), b'\xa1\xb2\x3c\x4d': ('>', 1)}
    if len(data) < 24 or data[:4] not in formats:
        raise ValueError('Incomplete/unsupported capture header')
    endian, multiplier = formats[data[:4]]
    if struct.unpack_from(endian + 'I', data, 20)[0] != 1:
        raise ValueError('Expected Ethernet capture')
    offset, result = 24, []
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError('Truncated packet header')
        sec, frac, size, original = struct.unpack_from(endian + 'IIII', data, offset)
        offset += 16
        if size != original or offset + size > len(data):
            raise ValueError('Truncated datagram capture')
        frame = data[offset:offset + size]
        offset += size
        if len(frame) < 14:
            raise ValueError('Short Ethernet frame')
        ether, ip = struct.unpack_from('!H', frame, 12)[0], 14
        if ether == 0x8100:
            if len(frame) < 18:
                raise ValueError('Short VLAN frame')
            ether, ip = struct.unpack_from('!H', frame, 16)[0], 18
        if ether != 0x0800:
            continue
        if len(frame) < ip + 20:
            raise ValueError('Short IPv4 frame')
        if frame[ip + 9] != 17:
            continue
        ihl = (frame[ip] & 15) * 4
        ip_size, fragment = struct.unpack_from('!HH', frame, ip + 2)[0], struct.unpack_from('!H', frame, ip + 6)[0]
        if ihl < 20 or fragment & 0x3fff or len(frame) < ip + ip_size or ip_size < ihl + 8:
            raise ValueError('Incomplete/fragmented fixture datagram')
        sport, dport, udp_size = struct.unpack_from('!HHH', frame, ip + ihl)
        if udp_size < 8 or udp_size != ip_size - ihl:
            raise ValueError('Invalid UDP fixture length')
        payload = frame[ip + ihl + 8:ip + ip_size]
        result.append({'utc_ns': sec * 10**9 + frac * multiplier,
                       'src': str(ipaddress.IPv4Address(frame[ip+12:ip+16])),
                       'dst': str(ipaddress.IPv4Address(frame[ip+16:ip+20])),
                       'sport': sport, 'dport': dport, 'bytes': len(payload),
                       'nonce': payload.split(b'|', 1)[0].decode('ascii'),
                       'sha256': hashlib.sha256(payload).hexdigest()})
    return result


def ct_tuples(text):
    result = []
    for line in text.splitlines():
        match = re.search(r'src=(\S+) dst=(\S+) sport=(\d+) dport=(\d+)', line)
        if match:
            result.append((match[1], int(match[3]), match[2], int(match[4])))
    return result


class PacketAudit:
    def __init__(self, output):
        self.output = Path(output)
        self.processes, self.streams, self.receipt = [], [], None

    def start(self):
        for interface in ('fw-wan', 'fw-dmz'):
            log = self.output / (interface + '-capture.stderr')
            stream = log.open('xb')
            self.streams.append(stream)
            argv = ['tcpdump', '-U', '-n', '-s', '0', '-i', interface, '-w',
                    str(self.output / (interface + '-udp.pcap')), '-Z', 'root',
                    'udp and dst host 10.20.0.10 and dst port 18054']
            process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=stream)
            self.processes.append((interface, process))
            deadline = time.monotonic() + 5
            while 'listening on' not in log.read_text():
                if process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError('Packet observer failed to start: ' + interface)
                time.sleep(.05)
        out = (self.output / 'udp-conntrack-events.txt').open('xb')
        err = (self.output / 'udp-conntrack-events.stderr').open('xb')
        self.streams.extend([out, err])
        process = subprocess.Popen(['stdbuf', '-oL', 'conntrack', '-E', '-p', 'udp', '--dport', '18054',
                                    '-o', 'timestamp,extended,id'], stdout=out, stderr=err)
        self.processes.append(('conntrack', process))
        time.sleep(.2)
        if process.poll() is not None:
            raise RuntimeError('Conntrack observer failed to start')

    def close(self):
        if self.receipt is not None:
            return self.receipt
        entries = []
        for name, process in reversed(self.processes):
            alive = process.poll() is None
            if alive:
                process.send_signal(signal.SIGINT if name != 'conntrack' else signal.SIGTERM)
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait()
                alive = False
            entries.append({'observer': name, 'alive_until_close': alive, 'exit_code': process.returncode})
        for stream in self.streams:
            stream.close()
        reasons = []
        if len(entries) != 3 or not all(e['alive_until_close'] for e in entries):
            reasons.append('observer missing or exited early')
        for interface in ('fw-wan', 'fw-dmz'):
            path = self.output / (interface + '-capture.stderr')
            text = path.read_text() if path.exists() else ''
            dropped = re.findall(r'(\d+) packets dropped by kernel', text)
            if dropped != ['0']:
                reasons.append(interface + ' capture drops unavailable/nonzero')
        ct_err = self.output / 'udp-conntrack-events.stderr'
        if ct_err.exists() and re.search(r'ENOBUFS|buffer|error', ct_err.read_text(), re.I):
            reasons.append('conntrack observation gap/error')
        self.receipt = {'status': 'PASS' if not reasons else 'INVALID', 'reasons': reasons,
                        'processes': entries, 'scope': 'diagnostic capture; excluded from primary'}
        (self.output / 'packet-observer.json').write_text(json.dumps(self.receipt, indent=2) + '\n')
        return self.receipt


def audit_udp(output, expected):
    output = Path(output)
    receipt = json.loads((output / 'packet-observer.json').read_text())
    if receipt['status'] != 'PASS':
        raise ValueError('Invalid packet observer')
    wan, dmz = (udp_packets(output / (name + '-udp.pcap')) for name in ('fw-wan', 'fw-dmz'))
    tuples = set(ct_tuples((output / 'udp-conntrack-events.txt').read_text()))
    results = {}
    clean_control = False
    for fixture in expected:
        if fixture['class'] != 'routed_udp_ips':
            continue
        nonce = fixture['nonce']
        destination, port = fixture['destination'].rsplit(':', 1)
        wanted = (fixture['source'], fixture['source_port'], destination, int(port))
        sent = [p for p in wan if p['nonce'] == nonce]
        received = [p for p in dmz if p['nonce'] == nonce]
        header = nonce + '|' + ('NGFW_M3_UDP_TEST_|' if fixture['marker'] else '')
        digest = hashlib.sha256((header + 'u' * (256 - len(header))).encode()).hexdigest()
        valid = len(sent) == 1 and len(received) == fixture['expected_origin']
        for packet in sent + received:
            valid &= ((packet['src'], packet['sport'], packet['dst'], packet['dport']) == wanted
                      and packet['sha256'] == digest and packet['bytes'] == 256)
        if fixture['marker']:
            valid &= wanted not in tuples
        else:
            clean_control |= valid and wanted in tuples
        results[nonce] = {'status': 'PASS' if valid else 'FAIL', 'wan_packets': len(sent),
                          'dmz_packets': len(received), 'confirmed_conntrack_observed': wanted in tuples,
                          'first_packet_drop_without_session': bool(valid and fixture['marker']),
                          'tuple': list(wanted), 'digest': digest}
    if not clean_control:
        raise ValueError('No positive packet/conntrack control; absence cannot prove drop')
    (output / 'udp-packet-oracle.json').write_text(json.dumps(results, indent=2) + '\n')
    return results
