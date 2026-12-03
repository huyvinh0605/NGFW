"""HTTP and UDP peers for the M3 namespace benchmark."""

import concurrent.futures
import http.client
import json
import os
import random
import resource
import socket
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def serve(settings):
    log_path = Path(settings["log"])
    lock = threading.Lock()
    body = b"sentinel\n" * 64

    class Origin(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):
            row = {"path": self.path, "peer": self.client_address, "time_ns": time.monotonic_ns()}
            with lock, log_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(row) + "\n")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class Datagram(socketserver.BaseRequestHandler):
        def handle(self):
            data, listener = self.request
            listener.sendto(data, self.client_address)

    for port in settings.get("udp_ports", []):
        server = socketserver.UDPServer(("0.0.0.0", port), Datagram)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    for port in settings["ports"]:
        server = ThreadingHTTPServer(("0.0.0.0", port), Origin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print("ready", flush=True)
    threading.Event().wait()


def request(dest, source, port, path, marker="", timeout=1.5, conn=None):
    owned = conn is None
    if owned:
        conn = http.client.HTTPConnection(dest, port, timeout=timeout, source_address=(source, 0))
    result = {"path": path, "dest": [dest, port], "source": [source, 0],
              "status": None, "bytes": 0, "marker": marker}
    start = time.monotonic_ns()
    result["sent_ns"] = start
    try:
        conn.timeout = timeout
        if conn.sock is None:
            conn.connect()
        conn.sock.settimeout(timeout)
        result["source"] = list(conn.sock.getsockname())
        headers = {"X-NGFW-Marker": marker} if marker else {}
        conn.request("GET", path, headers=headers)
        reply = conn.getresponse()
        result["bytes"] = len(reply.read())
        result["status"] = reply.status
    except (OSError, http.client.HTTPException) as exc:
        result["error"] = type(exc).__name__
        conn.close()
    finally:
        if owned:
            conn.close()
        result["rtt_ms"] = (time.monotonic_ns() - start) / 1e6
    return result


def send_cases(settings):
    rows = []
    conn = None
    if settings.get("same_socket"):
        first = settings["cases"][0]
        conn = http.client.HTTPConnection(first["dest"], first["port"], timeout=first.get("timeout", 1.5),
                                          source_address=(first["source"], 0))
    try:
        for case in settings["cases"]:
            rows.append(request(**case, conn=conn))
    finally:
        if conn is not None:
            conn.close()
    print(json.dumps(rows), flush=True)


def conversation(settings):
    connection = http.client.HTTPConnection(settings["dest"], settings["port"], timeout=1.5,
                                            source_address=(settings["source"], 0))
    try:
        for line in sys.stdin:
            row = request(**settings, **json.loads(line), conn=connection)
            print(json.dumps(row), flush=True)
    finally:
        connection.close()


def load(settings):
    rng = random.Random(settings["seed"])
    jobs = [rng.choice(settings["targets"]) for _ in range(round(settings["seconds"] * settings["rate"]))]
    start = time.monotonic() + 0.1
    clients = settings["workers"]

    def lane(worker):
        rows = []
        prior = None
        conn = None
        try:
            for i in range(worker, len(jobs), clients):
                due = start + i / settings["rate"]
                time.sleep(max(0, due - time.monotonic()))
                # A slow client records a missed slot instead of catching up in a burst.
                if time.monotonic() > due + 0.25:
                    rows.append({"slot": i, "missed": True})
                    continue
                target = jobs[i]
                if settings["reuse"] and (conn is None or prior != target):
                    if conn is not None:
                        conn.close()
                    conn = http.client.HTTPConnection(target["dest"], target["port"], timeout=1.5,
                                                      source_address=(target["source"], 0))
                path = f"/bench/{settings['tag']}/{i}"
                row = request(**target, path=path, conn=conn)
                row["slot"] = i
                rows.append(row)
                prior = target
        finally:
            if conn is not None:
                conn.close()
        return rows

    with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as workers:
        rows = [row for lane_rows in workers.map(lane, range(clients)) for row in lane_rows]
    rows.sort(key=lambda row: row["slot"])
    usage = resource.getrusage(resource.RUSAGE_SELF)
    print(json.dumps({"requests": rows, "elapsed": time.monotonic() - start,
                      "client_cpu_seconds": usage.ru_utime + usage.ru_stime}), flush=True)


def hold_udp(settings):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    needed = settings["flows"] + 32
    if soft < needed:
        if hard < needed:
            raise RuntimeError("file descriptor limit is too small for the requested flow count")
        resource.setrlimit(resource.RLIMIT_NOFILE, (needed, hard))
    sockets = []
    try:
        for number in range(settings["flows"]):
            peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sockets.append(peer)
            peer.settimeout(1)
            peer.connect((settings["dest"], settings["port"]))
            value = number.to_bytes(4, "big")
            peer.send(value)
            if peer.recv(4) != value:
                raise RuntimeError("UDP echo mismatch")
        print(json.dumps({"flows_confirmed": len(sockets)}), flush=True)
        threading.Event().wait()
    finally:
        for peer in sockets:
            peer.close()


def management(settings):
    import urllib.error
    import urllib.request

    token = os.environ["NGFW_M3_LAB_TOKEN"]
    paths = settings["paths"]

    def get(path, method="GET", body=None):
        url = settings["url"] + path
        req = urllib.request.Request(url, method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": "Bearer " + token,
                                              "Content-Type": "application/json"})
        started = time.monotonic_ns()
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                row = json.load(response)
        except urllib.error.HTTPError as exc:
            detail = exc.read(4096).decode("utf-8", errors="replace")
            raise RuntimeError(f"{method} {path} returned HTTP {exc.code}: {detail}") from None
        return row.get("data", row), (time.monotonic_ns() - started) / 1e6

    if "tabs" not in settings:
        result = {path: get(path, settings.get("method", "GET"), settings.get("body"))[0] for path in paths}
        print(json.dumps(result), flush=True)
        return
    end = time.monotonic() + settings["seconds"]

    def poll(_):
        samples = []
        next_poll = time.monotonic()
        while next_poll < end:
            time.sleep(max(0, next_poll - time.monotonic()))
            try:
                _, latency = get(paths[0])
                samples.append(latency)
            except OSError:
                samples.append(None)
            next_poll += 0.5
        return samples

    with concurrent.futures.ThreadPoolExecutor(max_workers=settings["tabs"]) as threads:
        print(json.dumps([value for samples in threads.map(poll, range(settings["tabs"])) for value in samples]),
              flush=True)


if __name__ == "__main__":
    {
        "serve": serve,
        "cases": send_cases,
        "conversation": conversation,
        "load": load,
        "udp": hold_udp,
        "management": management,
    }[sys.argv[1]](json.loads(sys.argv[2]))
