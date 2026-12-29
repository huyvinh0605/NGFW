"""Fixed, serial web transactions, executed on the WAN guest. No external URLs."""
import json
import socket
import subprocess
import sys
import time

SRC = '192.0.2.1'
DST = '192.168.10.10'
PAGES = (('GET', '/'), ('HEAD', '/'), ('GET', '/status'), ('GET', '/catalog.json'), ('GET', '/'))


def request(slot, mode):
    if socket.gethostname().split('.')[0] != 'wan' or mode not in ('fixture', 'existing') or not 0 <= slot < 5:
        raise ValueError('wrong guest or page')
    method, path = ('HEAD', '/') if mode == 'existing' else PAGES[slot]
    command = [
        '/usr/bin/curl', '-q', '--noproxy', '*', '--interface', SRC, '--http1.1',
        '--silent', '--connect-timeout', '2', '--max-time', '3', '--max-filesize', '16384',
        '--output', '/dev/null', '--write-out', '%{local_ip} %{local_port} %{remote_ip} %{http_code}',
    ]
    if method == 'HEAD':
        command.append('--head')
    start = time.time()
    res = subprocess.run(command+['http://'+DST+path], capture_output=True, timeout=5)
    end = time.time()
    fields = res.stdout.decode('ascii').split()
    if len(fields) != 4 or fields[0] != SRC or fields[2] != DST or not 1 <= int(fields[1]) <= 65535:
        raise RuntimeError('curl could not establish an attributable connection')
    return dict(src_ip=SRC, src_port=int(fields[1]), dst_ip=DST, dst_port=80, method=method,
                path=path, sent_at=start, finished_at=end, connected=True, status=int(fields[3]) or None,
                elapsed_ms=round((end-start)*1000, 3), error='curl_'+str(res.returncode) if res.returncode else None)


if __name__ == '__main__':
    print(json.dumps(request(int(sys.argv[1]), sys.argv[2])))
