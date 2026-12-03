#!/usr/bin/env python3
"""Synthetic H1 TLS origin with selectable TLS version and client auth."""
import argparse
import hashlib
import http.server
import json
from pathlib import Path
import ssl
import threading
import time
from urllib.parse import urlsplit

parser = argparse.ArgumentParser()
parser.add_argument('root', type=Path)
parser.add_argument('--auth', choices=['none', 'optional', 'required'], default='none')
parser.add_argument('--tls', choices=['1.2', '1.3'], default='1.3')
parser.add_argument('--certificate', default='backend.crt')
args = parser.parse_args()
lock = threading.Lock()


def log(value):
    value['at_ns'] = time.time_ns()
    with lock, (args.root / 'origin.jsonl').open('a') as out:
        out.write(json.dumps(value) + '\n')


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        path = urlsplit(self.path).path
        log({'event': 'start', 'path': path, 'tls_version': self.connection.version(),
             'client_certificate': bool(self.connection.getpeercert())})
        data = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        receipt = {'event': 'complete', 'path': path, 'body_bytes': len(data),
                   'body_sha256': hashlib.sha256(data).hexdigest(),
                   'tls_version': self.connection.version(), 'host': self.headers['Host'],
                   'client_certificate': bool(self.connection.getpeercert()),
                   'header_digests': {name.lower(): hashlib.sha256('\0'.join(self.headers.get_all(name)).encode()).hexdigest()
                                      for name in self.headers.keys()}}
        log(receipt)
        encoded = json.dumps(receipt).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    do_POST = do_GET

    def log_message(self, *_):
        pass


server = http.server.ThreadingHTTPServer(('10.20.0.10', 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = context.maximum_version = (ssl.TLSVersion.TLSv1_2 if args.tls == '1.2' else ssl.TLSVersion.TLSv1_3)
context.load_cert_chain(args.root / args.certificate, args.root / 'backend.key')
context.load_verify_locations(cafile=args.root / 'backend.ca.crt')
context.verify_mode = {'none': ssl.CERT_NONE, 'optional': ssl.CERT_OPTIONAL, 'required': ssl.CERT_REQUIRED}[args.auth]
context.set_alpn_protocols(['http/1.1'])
server.socket = context.wrap_socket(server.socket, server_side=True)
(args.root / 'negative-origin.ready').touch()
server.serve_forever()
