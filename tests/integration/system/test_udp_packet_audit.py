import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest

from udp_packet_audit import audit_udp, udp_packets
from system_oracle import audit


def pcap(payload, sport=10000, truncated=False):
    ethernet = b'\x00' * 12 + b'\x08\x00'
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 28 + len(payload), 0, 0, 64, 17, 0,
                     bytes([192, 0, 2, 120]), bytes([10, 20, 0, 10]))
    frame = ethernet + ip + struct.pack('!HHHH', sport, 18054, 8 + len(payload), 0) + payload
    header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    record = struct.pack('<IIII', 1, 0, len(frame), len(frame)) + frame
    return header + (record[:-1] if truncated else record)


class PacketTests(unittest.TestCase):
    def test_complete_datagram_and_truncated_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'test.pcap'
            path.write_bytes(pcap(b'/nonce|data'))
            row = udp_packets(path)[0]
            self.assertEqual(row['nonce'], '/nonce')
            self.assertEqual(row['sha256'], hashlib.sha256(b'/nonce|data').hexdigest())
            self.assertEqual(row['dst'], '10.20.0.10')
            path.write_bytes(pcap(b'/nonce|data', truncated=True))
            with self.assertRaises(ValueError):
                udp_packets(path)

    def test_absence_requires_working_positive_conntrack_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'packet-observer.json').write_text(json.dumps({'status': 'PASS'}))
            (root / 'udp-conntrack-events.txt').write_text('')
            (root / 'fw-wan-udp.pcap').write_bytes(pcap(b'/nonce|data'))
            (root / 'fw-dmz-udp.pcap').write_bytes(pcap(b'/nonce|data')[:24])
            with self.assertRaisesRegex(ValueError, 'positive'):
                audit_udp(root, [])

    def test_udp_missing_session_needs_exact_packet_proof(self):
        f = {'nonce': '/udp/1', 'index': 1, 'class_index': 1, 'class': 'routed_udp_ips',
             'marker': True, 'source': '192.0.2.120', 'source_port': 10000,
             'destination': '10.20.0.10:18054', 'body_bytes': 256, 'body_sha256': '',
             'expected_status': 0, 'expected_origin': 0, 'expected_sid': 9900154, 'planned_cancel': False}
        row = {**f, 'transport_attempts': 1, 'status': 0, 'timeout': True,
               'write_done_ns': 10, 'scheduler_lateness_ns': 0}
        event = {'visible_monotonic_ns': 20, 'item': {'event_id': 'one', 'sensor_id': 'ips',
                 'signature_id': 9900154, 'verdict': 'DROP', 'correlation_state': 'UNCORRELATED',
                 'observed_tuple': {'src_ip': f['source'], 'src_port': 10000, 'dst_ip': '10.20.0.10', 'dst_port': 18054, 'protocol': 17}}}
        args = [[f], [row], [], [event], [], 1, 'rules']
        self.assertEqual(audit(*args)['status'], 'FAIL')
        proof = {f['nonce']: {'status': 'PASS', 'first_packet_drop_without_session': True,
                             'tuple': [f['source'], 10000, '10.20.0.10', 18054]}}
        self.assertEqual(audit(*args, proof)['status'], 'PASS')
        event['item']['correlation_state'] = 'AMBIGUOUS'
        self.assertEqual(audit(*args, proof)['status'], 'FAIL')
        event['item']['correlation_state'] = 'UNCORRELATED'
        proof[f['nonce']]['tuple'][1] = 10001
        self.assertEqual(audit(*args, proof)['status'], 'FAIL')


if __name__ == '__main__':
    unittest.main()
