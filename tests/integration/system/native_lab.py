"""Native-unit M1--M4 fixture, restricted to the owned disposable clone.

This is a functional integration fixture. Its smoke resource observations do
not satisfy the primary A/B performance matrix or the full SYS group matrix.
"""
from __future__ import annotations

import argparse
import collections
import copy
from datetime import datetime
from native_peer import allocate_ports
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request


ROOT = Path("/var/lib/ngfw-system-lab")
UNITS = ("ngfw-engine", "ngfw-api", "ngfw-proxy", "ngfw-suricata-ids", "ngfw-suricata-ips")


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


def run(*args, **kwargs):
    try:
        result = subprocess.run(list(map(str, args)), check=True, capture_output=True, text=True, timeout=kwargs.pop("timeout", 180), **kwargs)
    except subprocess.CalledProcessError as exc:
        raise RuntimeError("command " + str(args[0]) + " failed with exit " + str(exc.returncode) + ": " + (exc.stderr or "")[-4096:]) from None
    return result.stdout


def require_clone(check_network=True):
    if os.geteuid() != 0 or not (ROOT / "prepared").is_file() or run("hostname").strip() != "ngfw-system-lab":
        raise RuntimeError("Native fixture is allowed only on the registered disposable clone")
    if not check_network:
        return
    addresses = json.loads(run("ip", "-j", "address", "show", "ens39"))
    if not any(a.get("local") == "192.168.100.253" for link in addresses for a in link.get("addr_info", [])):
        raise RuntimeError("Clone management identity mismatch")


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def network():
    require_clone()
    ledger_path = ROOT / "network-ownership.json"
    previous = json.loads(ledger_path.read_text()) if ledger_path.exists() else None
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    current = []
    if previous and previous["boot_id"] == boot:
        if previous.get("phase") != "READY" or len(previous["namespaces"]) != 3:
            raise RuntimeError("Incomplete topology creation must be recovered explicitly")
        for row in previous["namespaces"]:
            path = Path("/run/netns") / row["name"]
            if not path.exists() or path.stat().st_ino != row["inode"]:
                raise RuntimeError("Existing fixture namespace ownership mismatch")
        return
    for zone, address, gateway in (("wan", "192.0.2.10", "192.0.2.2"),
                                   ("lan", "192.168.10.10", "192.168.10.1"),
                                   ("dmz", "10.20.0.10", "10.20.0.1")):
        name, interface = "sys1-" + zone, "fw-" + zone
        if (Path("/run/netns") / name).exists() or Path("/sys/class/net", interface).exists():
            raise RuntimeError("Refuse fixture resource collision: " + name)
        run("ip", "netns", "add", name)
        current.append({"name": name, "inode": (Path("/run/netns") / name).stat().st_ino,
                        "firewall_interface": interface})
        save(ledger_path, {"boot_id": boot, "namespaces": current, "phase": "CREATING"})
        run("ip", "link", "add", interface, "type", "veth", "peer", "name", "p0", "netns", name)
        for args in (("link", "set", "lo", "up"), ("addr", "add", address + "/24", "dev", "p0"),
                     ("link", "set", "p0", "up"), ("route", "add", "default", "via", gateway)):
            run("ip", "-n", name, *args)
        if zone in ("wan", "dmz"):
            for last in (range(1, 43) if zone == "wan" else range(11, 43)):
                if zone == "wan" and last in (2, 10):
                    continue
                prefix = "192.0.2." if zone == "wan" else "10.20.0."
                run("ip", "-n", name, "addr", "add", prefix + str(last) + "/24", "dev", "p0")
        if shutil.which("ethtool"):
            run("ethtool", "-K", interface, "gro", "off", "gso", "off", "tso", "off")
            run("ip", "netns", "exec", name, "ethtool", "-K", "p0", "gro", "off", "gso", "off", "tso", "off")
    save(ledger_path, {"boot_id": boot, "namespaces": current, "phase": "READY"})


def configuration(source, mode):
    m3 = module("native_m3_config", source / "tests/integration/m3/performance_ab.py")
    from types import SimpleNamespace
    cfg = m3.config(SimpleNamespace(mode="off" if mode == "P0" else "mixed", services="multiple", position="late", policies=32, checks=True, guard_check=mode != "P0"))
    for interface in cfg["interfaces"]:
        zone = interface["zone_id"]
        interface["system_name"] = "ens39" if zone == "mgmt" else "fw-" + zone
        if zone == "mgmt":
            interface["ipv4_addresses"] = ["192.168.100.253/24"]
    if mode == "P0":
        return cfg
    m4 = module("native_m4_config", source / "tests/integration/m4/lab_inbound_tls.py")
    gate = m4.config()
    cfg["request_gate"] = {"enabled": True, "worker_count": 2, "max_per_client_requests": 32}
    cfg["security_profiles"].extend(gate["security_profiles"])
    for nat in gate["nat_rules"]:
        nat["priority"] = 10
    cfg["nat_rules"].extend(gate["nat_rules"])
    for policy in gate["policies"]:
        policy["priority"] = 500
        cfg["policies"].append(policy)
    return cfg


def unit(name, text):
    Path("/etc/systemd/system", name + ".service").write_text(text)


def deploy(source, remote_root):
    require_clone()
    if (ROOT / "native-deployed.json").exists():
        raise RuntimeError("Native fixture already deployed; restore or register a new attempt")
    previous = ROOT / "previous"
    previous.mkdir(mode=0o700, exist_ok=True)
    checkpoint = ROOT / "native-previous-archived.json"
    if not checkpoint.exists():
        for original, name in ((Path("/etc/ngfw"), "etc-ngfw"), (Path("/var/lib/ngfw"), "var-lib-ngfw")):
            if original.exists():
                if (previous / name).exists():
                    raise RuntimeError("Partial previous-state archive needs explicit recovery")
                shutil.move(str(original), previous / name)
        for service in UNITS:
            dropins = Path("/etc/systemd/system", service + ".service.d")
            if dropins.exists():
                shutil.move(str(dropins), previous / dropins.name)
        save(checkpoint, {"original_directories": ["etc-ngfw", "var-lib-ngfw"], "scope": "owned disposable clone"})
    cfg0, cfg4 = configuration(source, "P0"), configuration(source, "P4")
    save(ROOT / "P0.json", cfg0)
    save(ROOT / "P4.json", cfg4)
    network()
    env = {**os.environ, "GOMAXPROCS": "2", "GOMEMLIMIT": "256MiB", "GOFLAGS": "-p=1",
           "GOCACHE": "/home/huy/.cache/go-build", "GOMODCACHE": "/home/huy/go/pkg/mod", "NGFW_SKIP_TESTS": "1"}
    # The complete archived source already passed Linux unit/vet/race checks.
    result = subprocess.run(["bash", "scripts/install-linux.sh", "--skip-apt", "--with-inspection", "--config", str(ROOT / "P0.json")], cwd=source, env=env)
    if result.returncode:
        raise RuntimeError("Native M1--M3 installer failed")
    binary_dir = remote_root / "binaries/B"
    run("bash", source / "scripts/install-m4-assets.sh", "--proxy-binary", binary_dir / "ngfw-proxy", timeout=120)
    tls = Path("/var/lib/ngfw/inbound-tls")
    tls.mkdir(mode=0o750, exist_ok=True)
    m4 = module("native_m4_tls", source / "tests/integration/m4/lab_inbound_tls.py")
    for name, hostname in (("frontend", m4.FRONT_NAME), ("backend", m4.ORIGIN_NAME)):
        if not (tls / (name + ".key")).exists():
            m4.create_pair(tls, name, hostname)
    run("chown", "-R", "ngfw-proxy:ngfw-proxy", tls)
    run("chmod", "750", tls)
    for key in tls.glob("*.key"):
        key.chmod(0o600)
    for suffix in ("crt", "key"):
        path = Path("/var/lib/ngfw/ca", "ca." + suffix)
        shutil.copyfile(tls / ("frontend.ca." + suffix), path)
        run("chown", "ngfw-proxy:ngfw-proxy", path)
        path.chmod(0o600 if suffix == "key" else 0o644)
    with Path("/etc/ngfw/ngfw.env").open("a") as envfile:
        envfile.write("\nNGFW_M5_ROUTING=0\n")
    Path("/etc/ngfw/proxy.env").write_text("\n".join([
        "NGFW_REQUEST_GATE_SOCKET=/run/ngfw/request-gate.sock", "NGFW_PROXY_CA_CERT=/var/lib/ngfw/ca/ca.crt",
        "NGFW_PROXY_CA_KEY=/var/lib/ngfw/ca/ca.key", "NGFW_PROXY_INBOUND_TLS_ROOT=" + str(tls),
        "NGFW_SURICATA_BINARY=/usr/bin/suricata", "NGFW_REQUEST_WORKER_CONFIG=/etc/ngfw/request-gate/suricata.yaml",
        "NGFW_REQUEST_WORKER_ROOT=/var/lib/ngfw/request-workers", ""]))
    run("chown", "root:ngfw-proxy", "/etc/ngfw/proxy.env")
    Path("/etc/ngfw/proxy.env").chmod(0o640)
    env = {**env, "CGO_ENABLED": "0"}
    run("go", "build", "-trimpath", "-o", binary_dir / "m4-bench", "./tests/integration/m4/bench", cwd=source, env=env)
    harness = Path(__file__).resolve()
    topology = f"""[Unit]
Description=Owned system acceptance topology
Before=ngfw-engine.service ngfw-suricata-ids.service ngfw-suricata-ips.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 {harness} network --source {source} --remote-root {remote_root}
[Install]
WantedBy=multi-user.target
"""
    unit("ngfw-system-topology", topology)
    for service in UNITS:
        path = Path("/etc/systemd/system", service + ".service.d")
        path.mkdir(exist_ok=True)
        (path / "90-system-lab.conf").write_text("[Unit]\nRequires=ngfw-system-topology.service\nAfter=ngfw-system-topology.service\n")
    for zone in ("wan", "dmz"):
        unit("ngfw-system-routed-" + zone, f"""[Unit]
Description=Owned synthetic routed origin {zone}
Requires=ngfw-system-topology.service
After=ngfw-system-topology.service
[Service]
ExecStart=/usr/bin/python3 {harness} routed-origin --source {source} --remote-root {remote_root} --zone {zone}
NetworkNamespacePath=/run/netns/sys1-{zone}
[Install]
WantedBy=multi-user.target
""")
    unit("ngfw-system-tls-origin", f"""[Unit]
Description=Owned synthetic TLS origin
Requires=ngfw-system-topology.service
After=ngfw-system-topology.service
[Service]
ExecStart={binary_dir}/m4-bench -mode origin -output {ROOT}/origin-tls -cert-root {tls}
NetworkNamespacePath=/run/netns/sys1-dmz
[Install]
WantedBy=multi-user.target
""")
    run("systemctl", "daemon-reload")
    all_units = (*UNITS, "ngfw-system-topology", "ngfw-system-routed-wan", "ngfw-system-routed-dmz", "ngfw-system-tls-origin")
    run("systemctl", "enable", *all_units)
    run("systemctl", "start", "ngfw-system-topology", "ngfw-system-routed-wan", "ngfw-system-routed-dmz", "ngfw-system-tls-origin")
    run("systemctl", "start", "ngfw-suricata-ids", "ngfw-suricata-ips", "ngfw-engine", "ngfw-api", "ngfw-proxy", timeout=120)
    save(ROOT / "native-deployed.json", {"source": str(source), "remote_root": str(remote_root), "profile": "P0", "units": list(all_units),
                                        "binary_hashes": {name: hashlib.sha256(Path("/usr/local/lib/ngfw", name).read_bytes()).hexdigest() for name in ("ngfw-engine", "ngfw-api", "ngfw-proxy")}})
    print("Native P0 units deployed; no functional SYS group promoted to PASS", flush=True)


def routed_origin(source, zone):
    import socket
    import socketserver
    import struct
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    m3 = module("native_m3_ports", source / "tests/integration/m3/performance_ab.py")
    log = ROOT / ("origin-" + zone + ".jsonl")
    lock = threading.Lock()
    class Origin(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *args):
            pass
        def handle_one_request(self):
            # A deliberately dropped first request leaves no HTTP at the origin.
            # Bound that abandoned read; keep an exercised socket available for
            # the long-lived cache/guard cases. Terminate incomplete reads with
            # RST so a future 5-tuple is not answered by an old TCP socket.
            self.connection.settimeout(60 if getattr(self, "had_request", False) else 5)
            self.complete_request = False
            super().handle_one_request()
        def do_GET(self):
            body = b"S" * 1024
            with lock, log.open("a") as out:
                out.write(json.dumps({"path": self.path, "peer": self.client_address, "time_ns": time.monotonic_ns()}) + "\n")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.complete_request = self.had_request = True
        def finish(self):
            if not getattr(self, "complete_request", False):
                try:
                    self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                except OSError:
                    pass
            super().finish()
    class Datagram(socketserver.BaseRequestHandler):
        def handle(self):
            data, listener = self.request
            listener.sendto(data, self.client_address)
    ports = [m3.HTTP, m3.OTHER_HTTP, 18082, m3.GUARD_HTTP] if zone == "dmz" else [m3.HTTP]
    for port in ports:
        server = ThreadingHTTPServer(("0.0.0.0", port), Origin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    if zone == "dmz":
        server = socketserver.UDPServer(("0.0.0.0", m3.UDP), Datagram)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print("ready", flush=True)
    threading.Event().wait()


def api(path, method="GET", data=None):
    values = dict(line.split("=", 1) for line in Path("/etc/ngfw/ngfw.env").read_text().splitlines() if line and not line.startswith("#") and "=" in line)
    request = urllib.request.Request("http://127.0.0.1:8080/api/v1/" + path,
                                     data=json.dumps(data).encode() if data is not None else None,
                                     headers={"Authorization": "Bearer " + values["NGFW_API_TOKEN"], "Content-Type": "application/json"}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            value = json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read(8192).decode("utf-8", errors="replace").replace(values["NGFW_API_TOKEN"], "[REDACTED]")
        raise RuntimeError(path + " HTTP " + str(exc.code) + ": " + detail) from None
    if not value.get("success"):
        raise RuntimeError("API did not return success: " + path)
    return value["data"]


def wait_for(callback, seconds=30):
    end = time.monotonic() + seconds
    error = None
    while time.monotonic() < end:
        try:
            value = callback()
            if value:
                return value
        except (OSError, ValueError, RuntimeError) as exc:
            error = type(exc).__name__
        time.sleep(0.1)
    raise RuntimeError("Fixture condition did not become true: " + str(error))


def resource_sample():
    row = {"monotonic_ns": time.monotonic_ns(), "utc_ns": time.time_ns(), "groups": {}, "processes": []}
    seen = set()
    for service in UNITS:
        directory = Path("/sys/fs/cgroup/system.slice", service + ".service")
        values = {}
        for name in ("cpu.stat", "memory.events"):
            values[name] = dict((key, int(value)) for key, value in (line.split() for line in (directory / name).read_text().splitlines()))
        for name in ("memory.current", "memory.peak"):
            values[name] = int((directory / name).read_text())
        row["groups"][service] = values
        for pid in (directory / "cgroup.procs").read_text().split():
            if pid in seen:
                raise RuntimeError("Product CPU/RAM scopes overlap")
            seen.add(pid)
            proc = Path("/proc") / pid
            try:
                stats = proc.joinpath("stat").read_text().rsplit(")", 1)[1].split()
                memory = {line.split(":")[0]: int(line.split()[1]) * 1024 for line in proc.joinpath("smaps_rollup").read_text().splitlines() if line.startswith(("Rss:", "Pss:"))}
                row["processes"].append({"pid": int(pid), "start_ticks": int(stats[19]), "service": service,
                                          "comm": proc.joinpath("comm").read_text().strip(),
                                          "fd_count": len(list(proc.joinpath("fd").iterdir())), **memory})
            except (OSError, ValueError):
                row.setdefault("unavailable_processes", []).append(pid)
    row["pss_all_product_processes_bytes"] = sum(p["Pss"] for p in row["processes"])
    row["vm_meminfo"] = {line.split(":")[0]: int(line.split()[1]) * 1024 for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith(("MemTotal:", "MemAvailable:", "Shmem:", "SwapTotal:", "SwapFree:"))}
    row["vm_cpu_ticks"] = [int(v) for v in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
    return row


def smoke(source, remote_root):
    require_clone()
    output = ROOT / ("smoke-" + str(time.time_ns()))
    output.mkdir(mode=0o700)
    save(ROOT / "latest-smoke.json", {"output": str(output), "status": "RUNNING"})
    ledger = json.loads((ROOT / "network-ownership.json").read_text())
    wan = next(n for n in ledger["namespaces"] if n["name"] == "sys1-wan")
    if (Path("/run/netns") / wan["name"]).stat().st_ino != wan["inode"]:
        raise RuntimeError("WAN namespace identity changed")
    ips = {a["local"] for item in json.loads(run("ip", "-n", "sys1-wan", "-j", "address")) for a in item.get("addr_info", [])}
    for last in (1, 3, 4, 5, 6, 7, 8, 9):
        if "192.0.2." + str(last) not in ips:
            run("ip", "-n", "sys1-wan", "addr", "add", "192.0.2." + str(last) + "/24", "dev", "p0")
    expected = {"source": str(source), "profile": "P4", "m4_protocols": ["h1", "h2"], "workloads": ["W1", "W2", "W3"],
                "run_nonce_prefix": output.name,
                "repetitions": 3, "requests_per_m4_subcase": 40, "marker_every": 20,
                "m4_sids": {"W1": "9904001", "W2": "9904003", "W3": "9904003"},
                "routed_background_cycle_seconds": 1,
                "normal_outcomes": {"clean": {"status": 200, "origin_start": 1, "origin_complete": 1},
                                    "marker": {"status": 403, "origin_start": 0, "origin_complete": 0}},
                "note": "Functional subset only; no primary performance release claim or full SYS group PASS."}
    save(output / "expected-plan.json", expected)
    samples, stop = [], threading.Event()
    def sample_loop():
        while not stop.is_set():
            try:
                samples.append(resource_sample())
            except (OSError, ValueError, RuntimeError) as exc:
                samples.append({"monotonic_ns": time.monotonic_ns(), "error": str(exc)})
            stop.wait(1)
    worker = threading.Thread(target=sample_loop)
    worker.start()
    results = []
    traffic_stop, traffic_errors, traffic_thread = threading.Event(), [], None
    captures = []
    try:
        for interface in ("fw-wan", "fw-dmz"):
            log = (output / (interface + "-capture.log")).open("wb")
            process = subprocess.Popen(["tcpdump", "-U", "--immediate-mode", "-Z", "root", "-n", "-s", "0", "-i", interface,
                                        "-w", str(output / (interface + ".pcap")), "tcp", "port", "18081"], stdout=log, stderr=log)
            captures.append((process, log))
            wait_for(lambda: "listening on" in (output / (interface + "-capture.log")).read_text(errors="replace"), seconds=5)
        wait_for(lambda: api("health"))
        p4 = configuration(source, "P4")
        save(output / "candidate-config.json", p4)
        current = api("config")
        save(output / "before-config.json", current)
        api("config/candidate", "PUT", p4)
        commit = api("policies/commit", "POST", {"expected_version": current["version"]["version"], "comment": "registered native P4 functional smoke"})
        save(output / "commit.json", commit)
        def healthy():
            gate, sensor = api("request-gate/health"), api("inspection/health")
            if gate.get("workers_ready") == 2 and gate.get("status") == "healthy" and all(sensor["sources"].get(mode, {}).get("capture_live") for mode in ("ids", "ips")) and sensor["ips_queue"]["lease_active"]:
                return {"gate": gate, "inspection": sensor}
        save(output / "health-ready.json", wait_for(healthy))
        save(output / "deployment-permissions.json", {name: run("systemctl", "show", name, "-p", "MainPID", "-p", "User", "-p", "Group", "-p", "CapabilityBoundingSet", "-p", "NoNewPrivileges", "-p", "MemoryMax", "-p", "LimitNOFILE") for name in UNITS})
        rules = hashlib.sha256(Path("/etc/ngfw/request-gate/rules/request-gate.rules").read_bytes()).hexdigest()
        peer = Path(__file__).with_name("native_peer.py")
        m3 = module("native_smoke_ports", source / "tests/integration/m3/performance_ab.py")
        def routed_cycle(label):
            cases = []
            for mode, port in (("ids", m3.HTTP), ("ips", m3.OTHER_HTTP)):
                for marker in (False, True):
                    cases.append({"dest": "10.20.0.10", "source": "192.0.2.10", "port": port,
                                  "path": "/native/" + output.name + "/" + label + "/" + mode + "/" + str(marker),
                                  "marker": "NGFW_M3_TEST_" + label if marker else "", "timeout": 0.4 if mode == "ips" and marker else 2})
            for case, port in zip(cases, allocate_ports(len(cases))):
                case["source_port"] = port
            started_ns = time.time_ns()
            save(output / (label + "-routed-expected.json"), {"started_utc_ns": started_ns, "cases": cases})
            rows = json.loads(run("ip", "netns", "exec", "sys1-wan", "python3", peer, "cases", json.dumps({"cases": cases})))
            save(output / (label + "-routed-client.json"), rows)
            for row, case in zip(rows, cases):
                mode = "ids" if case["port"] == m3.HTTP else "ips"
                wanted = None if mode == "ips" and case["marker"] else 200
                if row["status"] != wanted:
                    raise RuntimeError("Routed fixture outcome mismatch: " + json.dumps(row))
                if case["marker"]:
                    def event():
                        cursor = ""
                        for _ in range(32):
                            url = "security/events?signature_id=9900100&sensor_id=" + mode + "&limit=200"
                            if cursor:
                                url += "&cursor=" + cursor
                            page = api(url)
                            for e in page["items"]:
                                timestamp = e.get("observed_at") or e.get("ingested_at", "")
                                observed_ns = int(datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp() * 1e9) if timestamp else 0
                                if ((e.get("observed_tuple") or {}).get("src_port") == row["source"][1]
                                        and (e.get("observed_tuple") or {}).get("dst_port") == case["port"]
                                        and e.get("capture_mode") == mode.upper() and e.get("correlation_state") == "CORRELATED"
                                        and observed_ns >= started_ns):
                                    return e
                            if not page.get("has_more"):
                                return None
                            cursor = page["next_cursor"]
                        raise RuntimeError("Security-event pagination exceeded declared bound")
                    row["matched_event"] = wait_for(event, seconds=8)
                    if row["matched_event"]["verdict"] != ("DROP" if mode == "ips" else "ALERT"):
                        raise RuntimeError("Routed fixture alert/drop mismatch")
            origin = [json.loads(line) for line in (ROOT / "origin-dmz.jsonl").read_text().splitlines()]
            counts = collections.Counter(row["path"] for row in origin)
            for row in rows:
                if counts[row["path"]] != int(row["status"] == 200):
                    raise RuntimeError("Routed origin ledger mismatch")
            save(output / (label + "-routed.json"), rows)
        def background():
            index, scheduled = 0, time.monotonic()
            while not traffic_stop.is_set():
                if traffic_stop.wait(max(0, scheduled - time.monotonic())):
                    break
                try:
                    routed_cycle("concurrent-" + str(index))
                except BaseException as exc:
                    traffic_errors.append(str(exc))
                    break
                index += 1
                scheduled += 1
        traffic_thread = threading.Thread(target=background)
        traffic_thread.start()
        for repetition in range(3):
            routed_cycle("before-" + str(repetition))
            for protocol in ("h1", "h2"):
                for workload in ("W1", "W2", "W3"):
                    tag = output.name + "-" + str(repetition) + "-" + protocol + "-" + workload
                    destination = output / tag
                    destination.mkdir()
                    catalog = [{"nonce": "/m4b/" + tag + "/" + format(index, "07d"), "expected_status": 403 if index % 20 == 0 else 200} for index in range(40)]
                    save(destination / "expected.json", catalog)
                    routed_cycle(tag)
                    result = run("ip", "netns", "exec", "sys1-wan", remote_root / "binaries/B/m4-bench",
                                 "-output", destination, "-cert-root", "/var/lib/ngfw/inbound-tls", "-protocol", protocol,
                                 "-workload", workload, "-run-id", tag, "-rate", "10", "-seconds", "4", "-minimum", "40", "-timeout", "2s")
                    (destination / "client-summary.json").write_text(result)
                    rows = [json.loads(line) for line in (destination / "client.jsonl").read_text().splitlines()]
                    evidence = {"items": []}
                    cursor = 0
                    for _ in range(64):
                        page = api("request-gate/evidence?after_sequence=" + str(cursor) + "&limit=128")
                        evidence["items"].extend(page["items"])
                        next_cursor = page["next_sequence"]
                        if not page["items"] or next_cursor == cursor:
                            break
                        cursor = next_cursor
                    else:
                        raise RuntimeError("Evidence pagination exceeded declared bound")
                    save(destination / "evidence.json", evidence)
                    by_path = {e["context"]["path"]: e for e in evidence["items"]}
                    origin = [json.loads(line) for line in (ROOT / "origin-tls/origin.jsonl").read_text().splitlines()]
                    starts = collections.Counter(o["path"] for o in origin if o["event"] == "start")
                    completed = collections.Counter(o["path"] for o in origin if o["event"] == "complete")
                    assert len(rows) == len(catalog) == 40, "Client fixture count changed"
                    assert {r["nonce"] for r in rows} == {r["nonce"] for r in catalog}, "Nonce coverage differs"
                    expectations = {e["nonce"]: e for e in catalog}
                    for row in rows:
                        exp = expectations[row["nonce"]]
                        e = by_path.get(row["nonce"])
                        assert e is not None, "Missing request evidence: " + row["nonce"]
                        inspection, decision, context = e["inspection"], e["decision"], e["context"]
                        wanted = "ALLOW" if exp["expected_status"] == 200 else "BLOCK"
                        assert row["status"] == exp["expected_status"] and row["verified_tls"] and not row.get("error"), "Client verdict/TLS mismatch"
                        assert row["protocol"] == ("HTTP/2.0" if protocol == "h2" else "HTTP/1.1"), "Wrong client protocol"
                        assert starts[row["nonce"]] == completed[row["nonce"]] == int(wanted == "ALLOW"), "Forbidden/duplicate origin request"
                        assert inspection["completed"] and inspection["coverage"] == decision["coverage"] == "COMPLETE", "Inspection coverage missing"
                        assert inspection["request_id"] == decision["request_id"] == context["request_id"], "Request identity mismatch"
                        assert inspection["ruleset_hash"] == rules and decision["config_generation"] == commit["version"], "Rules/generation mismatch"
                        assert decision["verdict"] == wanted, "Wrong engine verdict"
                        if wanted == "BLOCK":
                            assert expected["m4_sids"][workload] in [a.get("signature_id") for a in inspection.get("alerts", [])], "Wrong signature"
                        else:
                            assert row["body_ok"], "Raw origin body mismatch"
                    results.append({"subcase": tag, "status": "PASS", "requests": len(rows)})
                    save(output / "subcase-results.json", results)
            routed_cycle("after-" + str(repetition))
        traffic_stop.set()
        traffic_thread.join(12)
        assert not traffic_thread.is_alive() and not traffic_errors, "Concurrent routed traffic failed: " + json.dumps(traffic_errors)
        save(output / "summary.json", {"status": "PASS", "m4_requests": sum(r["requests"] for r in results), "subcases": results,
                                       "scope": "Native P4 smoke subset; full SYS matrix and performance remain open"})
        print(json.dumps({"smoke": "PASS", "output": str(output), "m4_requests": 720}), flush=True)
    except BaseException as exc:
        save(output / "summary.json", {"status": "FAIL", "reason": str(exc), "completed_subcases": results})
        for name, argv in {"conntrack-ips.txt": ("conntrack", "-L", "-p", "tcp", "--dport", "18081", "-o", "extended,id"),
                           "kernel-journal.txt": ("journalctl", "-k", "--no-pager", "-n", "300")}.items():
            result = subprocess.run(argv, capture_output=True, text=True, timeout=15)
            (output / name).write_text(result.stdout + result.stderr)
        for name in ("request-gate/health", "inspection/health"):
            try:
                save(output / (name.replace("/", "-") + "-failure.json"), api(name))
            except Exception:
                pass
        raise
    finally:
        traffic_stop.set()
        if traffic_thread:
            traffic_thread.join(12)
        for process, log in captures:
            if process.poll() is None:
                process.send_signal(2)
                try:
                    process.wait(10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            log.close()
        stop.set()
        worker.join(5)
        save(output / "resources.json", samples)
        save(ROOT / "latest-smoke.json", {"output": str(output), "status": json.loads((output / "summary.json").read_text())["status"]})


def collect(remote_root):
    require_clone()
    output = ROOT / ("readback-" + str(time.time_ns()))
    output.mkdir(mode=0o700)
    commands = {"network-links.json": ("ip", "-j", "-d", "link"), "network-addresses.json": ("ip", "-j", "address"),
                "routes.json": ("ip", "-j", "route", "show", "table", "all"), "rules.json": ("ip", "-j", "rule"),
                "nft.json": ("nft", "-j", "list", "ruleset"), "netns.txt": ("ip", "netns", "list"),
                "origin-sockets.txt": ("ip", "netns", "exec", "sys1-dmz", "ss", "-tnpe"),
                "services.txt": ("systemctl", "show", *UNITS, "-p", "MainPID", "-p", "User", "-p", "Group", "-p", "ActiveState", "-p", "CapabilityBoundingSet", "-p", "MemoryMax", "-p", "LimitNOFILE"),
                "journal.txt": ("journalctl", "--no-pager", "-n", "2000", *[arg for name in UNITS for arg in ("-u", name)])}
    for name, argv in commands.items():
        result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
        (output / name).write_text(result.stdout)
        if result.stderr:
            (output / (name + ".stderr")).write_text(result.stderr)
    for name in ("health", "stats/system", "request-gate/health", "inspection/health", "sessions?page_size=100", "security/events?limit=200"):
        try:
            save(output / (name.replace("/", "-").split("?")[0] + ".json"), api(name))
        except Exception as exc:
            save(output / (name.replace("/", "-").split("?")[0] + "-error.json"), {"error": type(exc).__name__, "message": str(exc)})
    try:
        items, cursor = [], ""
        for _ in range(32):
            page = api("security/events?limit=200" + ("&cursor=" + cursor if cursor else ""))
            items.extend(page["items"])
            if not page.get("has_more"):
                break
            cursor = page["next_cursor"]
        save(output / "security-events-all-pages.json", {"items": items, "last_page": page})
    except Exception as exc:
        save(output / "security-events-all-pages-error.json", {"error": type(exc).__name__, "message": str(exc)})
    processes = []
    for service in UNITS:
        group = Path("/sys/fs/cgroup/system.slice", service + ".service/cgroup.procs")
        for pid in group.read_text().split() if group.exists() else []:
            try:
                processes.append({"service": service, "pid": int(pid), "status": Path("/proc", pid, "status").read_text(),
                                  "cgroup": Path("/proc", pid, "cgroup").read_text()})
            except OSError:
                pass
    save(output / "process-status.json", processes)
    # Grant the lab operator read-only access to the synthetic evidence only.
    # Previous appliance config, TLS keys, env files and product state are excluded.
    public_evidence = [p for p in ROOT.iterdir() if p.name.startswith(("smoke-", "readback-", "origin-", "permissions-", "faults-", "roles-", "recovery-", "boot-", "regression-", "activation-", "upgrade-", "matrix-", "sampling-", "tls-fixture-", "transitions-")) or p.suffix == ".json"]
    public_evidence.extend(p for name in ("probe-m3", "probe-m4", "probe-m4-tproxy", "privileged-network", "m4-live")
                           if (p := remote_root / name).exists() and not p.is_symlink())
    run("setfacl", "-R", "-m", "u:huy:rX", "--", *public_evidence)
    print(json.dumps({"readback": str(output)}), flush=True)


def permissions():
    import pwd
    require_clone()
    output = ROOT / ("permissions-" + str(time.time_ns()))
    output.mkdir(mode=0o700)
    expected = {"ngfw-engine": (0, 0x1000), "ngfw-api": (pwd.getpwnam("ngfw").pw_uid, 0),
                "ngfw-proxy": (pwd.getpwnam("ngfw-proxy").pw_uid, 0x2000),
                "ngfw-suricata-ids": (pwd.getpwnam("ngfw-inspect").pw_uid, 0x1000),
                "ngfw-suricata-ips": (pwd.getpwnam("ngfw-inspect").pw_uid, 0x1000)}
    results = []
    for service, (uid, caps) in expected.items():
        main = run("systemctl", "show", service, "-p", "MainPID", "--value").strip()
        status = dict(line.split(":", 1) for line in Path("/proc", main, "status").read_text().splitlines() if ":" in line)
        assert int(status["Uid"].split()[1]) == uid, service + " effective UID"
        assert int(status["CapEff"].strip(), 16) == caps, service + " effective capabilities"
        assert status["NoNewPrivs"].strip() == "1", service + " NoNewPrivileges"
        results.append({"service": service, "pid": int(main), "status": "PASS", "proc_status": status})
    proxy_group = Path("/sys/fs/cgroup/system.slice/ngfw-proxy.service/cgroup.procs")
    children = []
    for pid in proxy_group.read_text().split():
        if Path("/proc", pid, "comm").read_text().strip() != "Suricata-Main":
            continue
        status = dict(line.split(":", 1) for line in Path("/proc", pid, "status").read_text().splitlines() if ":" in line)
        assert int(status["CapEff"].strip(), 16) == 0 and status["NoNewPrivs"].strip() == "1", "M4 worker inherited effective capabilities"
        children.append({"pid": int(pid), "status": status})
    assert len(children) == 2, "Expected exactly two real native M4 workers"
    probes = [("ngfw", "-r", "/var/lib/ngfw/ca/ca.key"),
              ("ngfw", "-r", "/var/lib/ngfw/inbound-tls/frontend.key"),
              ("ngfw", "-r", "/var/lib/ngfw/request-workers"),
              ("ngfw-proxy", "-r", "/etc/ngfw/ngfw.env"),
              ("ngfw-proxy", "-w", "/run/ngfw/engine.sock")]
    for user, op, path in probes:
        assert Path(path).exists(), "Negative permission target missing: " + path
        result = subprocess.run(["runuser", "-u", user, "--", "test", op, path], capture_output=True)
        assert result.returncode == 1, "Unauthorized access succeeded: " + user + " " + path
    nft = subprocess.run(["runuser", "-u", "ngfw", "--", "nft", "list", "table", "inet", "ngfw"], capture_output=True, text=True)
    assert nft.returncode != 0 and "Operation not permitted" in nft.stderr, "API account has kernel net-admin access"
    save(output / "summary.json", {"status": "PASS", "main_processes": results, "m4_children": children,
                                   "negative_file_probes": probes, "negative_nft": {"exit_code": nft.returncode, "stderr": nft.stderr},
                                   "scope": "Live permission assertions; restart/quota/full SYS-03 coverage remains separate"})
    print(json.dumps({"permissions": "PASS", "output": str(output)}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("deploy", "network", "routed-origin", "smoke", "collect", "permissions", "reset-origins"))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--remote-root", type=Path, required=True)
    parser.add_argument("--zone", choices=("wan", "dmz"))
    args = parser.parse_args()
    if args.action == "deploy":
        deploy(args.source, args.remote_root)
    elif args.action == "smoke":
        smoke(args.source, args.remote_root)
    elif args.action == "collect":
        collect(args.remote_root)
    elif args.action == "permissions":
        permissions()
    elif args.action == "reset-origins":
        require_clone()
        run("systemctl", "stop", "ngfw-system-routed-wan", "ngfw-system-routed-dmz")
        ledger = json.loads((ROOT / "network-ownership.json").read_text())
        dmz = next(n for n in ledger["namespaces"] if n["name"] == "sys1-dmz")
        assert Path("/run/netns/sys1-dmz").stat().st_ino == dmz["inode"], "Foreign namespace identity"
        closed = run("ip", "netns", "exec", "sys1-dmz", "ss", "-K", "sport", "=", ":18081")
        (ROOT / ("origin-fixture-cleanup-" + str(time.time_ns()) + ".txt")).write_text(closed)
        run("systemctl", "start", "ngfw-system-routed-wan", "ngfw-system-routed-dmz")
        print("Owned synthetic origins restarted with bounded abandoned header reads", flush=True)
    elif args.action == "network":
        network()
    else:
        require_clone(check_network=False)
        routed_origin(args.source, args.zone)
