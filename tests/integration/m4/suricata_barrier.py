#!/usr/bin/env python3
"""Delay visibility of real terminal EVE after actual ACKs in acceptance only.

Launcher execs Suricata in place: the production pool still owns and waits for
the actual sensor PID. A separate test thread proxies the control socket; it
never fabricates EVE, completion, alerts, or acknowledgement responses.
"""
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import threading
import time


def launch(argv):
    argument = next((a for a in argv if a.startswith('--unix-socket=')), None)
    if argument is None:  # --dump-config preflight uses the real executable too.
        os.execv('/usr/bin/suricata', ['suricata', *argv])
    front = Path(argument.split('=', 1)[1])
    root = front.parent
    while (root / 'pause-start').exists():
        time.sleep(.01)
    real = root / 'real.sock'
    if real.exists():
        assert stat.S_ISSOCK(real.lstat().st_mode)
        real.unlink()  # Pool has already waited for the previous sensor PID.
    (root / 'sensor-pid.json').write_text(json.dumps({'pid': os.getpid(), 'started_ns': time.time_ns()}))
    argv = ['--unix-socket=' + str(real) if a == argument else a for a in argv]
    os.execv('/usr/bin/suricata', ['suricata', *argv])


class JSONStream:
    def __init__(self, connection):
        self.connection, self.buffer = connection, ''

    def read(self):
        while True:
            try:
                result, end = json.JSONDecoder().raw_decode(self.buffer.lstrip())
                self.buffer = self.buffer.lstrip()[end:].lstrip()
                return result
            except json.JSONDecodeError:
                chunk = self.connection.recv(4096)
                if not chunk:
                    raise EOFError()
                self.buffer += chunk.decode('utf8')
                if len(self.buffer) > 65536:
                    raise ValueError('control JSON exceeded bounded protocol')

    def send(self, value):
        self.connection.sendall(json.dumps(value).encode() + b'\n')


class Barrier:
    def __init__(self, jobs, output):
        self.jobs, self.output = Path(jobs), Path(output)
        self.stop = threading.Event()
        self.events, self.threads, self.connections = [], [], []
        self.lock = threading.Lock()
        self.roles = {}  # nonce -> Event; missing nonce is passed through normally.
        self.seen = set()

    def record(self, event):
        event.update(utc_ns=time.time_ns(), monotonic_ns=time.monotonic_ns())
        with self.lock:
            self.events.append(event)
            self.output.write_text(json.dumps(self.events, indent=2) + '\n')

    def hold(self, nonce):
        event = threading.Event()
        with self.lock:
            self.roles[nonce] = event
        return event

    def start(self):
        thread = threading.Thread(target=self.watch, daemon=True)
        thread.start()
        self.threads.append(thread)

    def watch(self):
        while not self.stop.is_set():
            for real in self.jobs.glob('worker-*/real.sock'):
                try:
                    receipt = json.loads((real.parent / 'sensor-pid.json').read_text())
                    if Path(f"/proc/{receipt['pid']}/comm").read_text().strip() != 'Suricata-Main':
                        continue
                    identity = (str(real), receipt['pid'], receipt['started_ns'])
                    if identity in self.seen:
                        continue
                    self.seen.add(identity)
                    thread = threading.Thread(target=self.bridge, args=(real, receipt), daemon=True)
                    thread.start()
                    self.threads.append(thread)
                except (OSError, ValueError):
                    continue
            self.stop.wait(.005)

    def restore_eve(self, path, held, release, metadata):
        while not release.wait(.01) and not self.stop.is_set():
            pass
        try:
            if held.exists():
                if path.exists():
                    raise RuntimeError('sensor unexpectedly created a second EVE file')
                held.rename(path)
                self.record({'event':'terminal_eve_restored',**metadata})
        except FileNotFoundError:
            pass  # Cancellation can already have reaped the sensor and job.
        except Exception as exc:
            self.record({'event':'barrier_error','error':str(exc),**metadata})

    def bridge(self, real, receipt):
        front = real.with_name('suricata.sock')
        listener, upstream, downstream = None, None, None
        try:
            # Do not expose the frontend until the real socket is listening;
            # the filesystem entry can exist briefly before listen() runs.
            deadline = time.monotonic() + 5
            while True:
                upstream = socket.socket(socket.AF_UNIX)
                try:
                    upstream.connect(str(real))
                    break
                except OSError:
                    upstream.close()
                    if self.stop.is_set() or time.monotonic() >= deadline:
                        return
                    time.sleep(.005)
            listener = socket.socket(socket.AF_UNIX)
            listener.bind(str(front))
            front.chmod(0o600)
            inode = front.stat().st_ino
            listener.listen(1)
            listener.settimeout(.1)
            while not self.stop.is_set():
                try:
                    downstream, _ = listener.accept()
                    break
                except socket.timeout:
                    continue
            if downstream is None:
                return
            listener.close()  # No other runtime can attach to the same slot.
            with self.lock:
                self.connections += [upstream, downstream]
            client, sensor = JSONStream(downstream), JSONStream(upstream)
            active, eve_path = None, None
            while not self.stop.is_set():
                command = client.read()
                sensor.send(command)
                reply = sensor.read()
                if command.get('command') == 'pcap-file':
                    pcap = Path(command['arguments']['filename'])
                    matches = re.findall(rb'/m4x/[A-Za-z0-9/_-]+', pcap.read_bytes())
                    nonce = matches[0].decode() if matches else None
                    with self.lock:
                        active = self.roles.get(nonce)
                    eve_path = Path(command['arguments']['output-dir']) / 'eve.json'
                    client.send(reply)
                    self.record({'event': 'actual_ack', 'slot': real.parent.name, 'pid': receipt['pid'],
                                 'sensor_started_ns': receipt['started_ns'], 'nonce': nonce,
                                 'pcap': str(pcap), 'return': reply.get('return')})
                    continue
                if active is not None and command.get('command') == 'pcap-current':
                    if not active.is_set():
                        # Keep RPCs responsive: a real sensor has a 2s command
                        # timeout even when the whole job deadline is longer.
                        # Rename the actual EVE inode without changing bytes;
                        # the producer may keep appending through its open FD.
                        deadline = time.monotonic() + 1
                        while not eve_path.exists() and time.monotonic() < deadline:
                            time.sleep(.001)
                        if not eve_path.exists():
                            raise RuntimeError('actual EVE was not created within the control-RPC budget')
                        held = eve_path.with_name('eve.acceptance-held')
                        assert not held.exists()
                        eve_path.rename(held)
                        metadata={'slot':real.parent.name,'pid':receipt['pid'],'nonce':nonce}
                        self.record({'event':'terminal_eve_held',**metadata})
                        thread=threading.Thread(target=self.restore_eve,args=(eve_path,held,active,metadata),daemon=True)
                        thread.start();self.threads.append(thread)
                    active = None
                client.send(reply)
        except (EOFError, OSError):
            pass
        except Exception as exc:
            self.record({'event': 'barrier_error', 'error': str(exc), 'slot': real.parent.name})
        finally:
            for connection in (listener, upstream, downstream):
                if connection:
                    connection.close()
            try:
                if front.stat().st_ino == inode:
                    front.unlink()
            except (OSError, UnboundLocalError):
                pass

    def close(self):
        self.stop.set()
        with self.lock:
            for event in self.roles.values():
                event.set()
            for connection in self.connections:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        for thread in self.threads:
            thread.join(timeout=2)


if __name__ == '__main__':
    launch(sys.argv[1:])
