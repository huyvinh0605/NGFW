#!/usr/bin/env python3
"""Compare M3 engine builds with actual sensors in disposable Linux namespaces."""

import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime
import hashlib
import gzip
import json
import os
from pathlib import Path
import re
import secrets
import signal
import shutil
import statistics
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
PEER = HERE / "performance_peer.py"
ZONES = {
    "wan": ("eth0", "192.0.2.2", "192.0.2.1"),
    "lan": ("eth1", "192.168.10.1", "192.168.10.10"),
    "dmz": ("eth2", "10.20.0.1", "10.20.0.10"),
    "mgmt": ("eth3", "192.168.100.1", "192.168.100.10"),
}
HTTP = 18080
OTHER_HTTP = 18081
UDP = 18053
GUARD_HTTP = 18083
API = 18908
ENDPOINTS = ["/inspection/health", "/health"]
SESSIONS = "/sessions?connection_type=FORWARD&page_size=100"
SID_DROP = 9900100
SID_ALERT = 9900198
M3_RULE = re.compile(r"^m3:([^:]+):(original|reply)$")


def save(path, payload):
    encoded = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if len(encoded) > 1 << 20:
        with gzip.open(path.with_suffix(path.suffix + ".gz"), "wt", encoding="utf-8", compresslevel=3) as stream:
            stream.write(encoded)
    else:
        path.write_text(encoded, encoding="utf-8")


def run(*command, check=True, timeout=30):
    return subprocess.run([str(item) for item in command], text=True, capture_output=True,
                          timeout=timeout, check=check)


def wait_for(check, label, seconds=15):
    deadline = time.monotonic() + seconds
    last_error = None
    while time.monotonic() < deadline:
        try:
            result = check()
            if result:
                return result
        except (OSError, subprocess.SubprocessError) as exc:
            last_error = str(exc)
        time.sleep(0.12)
    raise RuntimeError(f"{label} did not become ready: {last_error or 'missing expected evidence'}")


def digest(file):
    with Path(file).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def json_lines(path):
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.endswith("\n")]


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    if process.stdout is not None:
        process.stdout.close()
    if process.stdin is not None:
        process.stdin.close()


def make_policy(id_, priority, source, destination, services, mode=None, addresses=None, deny=False):
    policy = {"id": id_, "name": id_, "priority": priority, "source_zones": [source],
              "destination_zones": [destination], "services": services, "action": "DROP" if deny else "ALLOW",
              "scope": "SESSION", "enabled": True, "log_start": True, "log_end": True}
    if mode:
        policy["security_profile_id"] = mode
    if addresses:
        policy["destination_addresses"] = addresses
    return policy


def config(settings):
    mode = None if settings.mode == "off" else settings.mode
    main_mode = "ids" if mode == "mixed" else mode
    profiles = [{
        "id": source, "name": source, "ids_ips_enabled": True, "tls_mode": "METADATA_ONLY",
        "inspection": {"mode": source.upper(), "fail_mode": "OPEN", "ruleset_id": "m3-builtin-v1"},
    } for source in ("ids", "ips") if source in (mode, main_mode) or mode == "mixed"]
    services = [f"tcp:{HTTP}"]
    if settings.services == "multiple":
        services.extend(["tcp:80", "tcp:443", "tcp:8000-8002", "tcp:8002-8004", "udp:53"])
    priority = 1000 if settings.position == "late" else 1
    policies = [make_policy("dmz-web", priority, "wan", "dmz", services, main_mode)]
    for i in range(settings.policies - 1):
        policies.append(make_policy(f"unmatched-{i:03}", i + 2, "wan", "dmz", services, main_mode,
                                    addresses=[f"10.99.{i // 250}.{i % 250 + 1}"]))
    if mode == "mixed":
        policies.append(make_policy("dmz-ips", 1001, "wan", "dmz", [f"tcp:{OTHER_HTTP}"], "ips"))
    policies.append(make_policy("udp-hold", 1002, "wan", "dmz", [f"udp:{UDP}"]))
    if settings.checks:
        # This service has a more specific, higher-priority OFF rule above the inspected web policy.
        policies.insert(0, make_policy("dmz-off", 0, "wan", "dmz", [f"tcp:{HTTP}"],
                                       addresses=["10.20.0.30"]))
        policies.extend([
            make_policy("dmz-deny", 1003, "wan", "dmz", ["tcp:18082"], deny=True),
            make_policy("management-test", 1004, "mgmt", "dmz", [f"tcp:{HTTP}"], main_mode),
            make_policy("snat-test", 1005, "lan", "wan", [f"tcp:{HTTP}"], main_mode),
        ])
    if settings.guard_check:
        guard = make_policy("app-guard-test", 1006, "wan", "dmz", [f"tcp:{GUARD_HTTP}"], "ips")
        guard.update(applications=["TLS"], application_match_mode="RESTRICT_L3_ALLOW")
        policies.append(guard)
    return {
        "interfaces": [{"id": zone + "0", "name": zone.upper(), "system_name": iface, "zone_id": zone,
                        "mode": "MANAGEMENT" if zone == "mgmt" else "L3",
                        "ipv4_addresses": [router + "/24"], "mtu": 1500, "admin_state": True}
                       for zone, (iface, router, _) in ZONES.items()],
        "zones": [{"id": zone, "name": zone.upper()} for zone in ZONES],
        "routes": [],
        "nat_rules": [
            {"id": "published-web", "name": "published-web", "type": "DNAT",
             "source_zone": "wan", "destination_zone": "dmz", "destination_network": "192.0.2.2/32", "protocol": "tcp",
             "original_port": 18443, "translated_address": "10.20.0.10", "translated_port": HTTP,
             "enabled": True, "priority": 1},
            {"id": "outbound-lan", "name": "outbound-lan", "type": "MASQUERADE",
             "source_zone": "lan", "destination_zone": "wan", "source_network": "192.168.10.0/24",
             "enabled": True, "priority": 2},
        ],
        "security_profiles": profiles,
        "policies": policies,
        "inspection": {"enabled": True} if mode else None,
        "max_sessions": 50000,
        "max_events_queue": 10000,
        "max_http_body_inspection": 65536,
        "max_http_header_size": 32768,
        "max_url_length": 8192,
        "max_ml_input_length": 65536,
        "ml_timeout_millis": 200,
        "request_inspection_timeout_millis": 2000,
        "default_deny": True,
    }


class Lab:
    def __init__(self, path, engine, settings):
        self.path = path
        self.engine = engine
        self.settings = settings
        self.name = "ngfw-m3-" + secrets.token_hex(4)
        self.names = {zone: self.name + "-" + zone for zone in ("fw", *ZONES)}
        self.token = secrets.token_hex(24)
        self.processes = {}
        self.mode = settings.mode
        self.sensors = [mode for mode in ("ids", "ips") if self.mode in (mode, "mixed")]
        self.asset_root = settings.assets / "deploy" / "inspection"

    def ns(self, zone, *command):
        return ("ip", "netns", "exec", self.names[zone], *map(str, command))

    def launch(self, key, zone, *command, pipe=False, input_pipe=False, env=None):
        path = self.path / (key + ".log")
        with path.open("a", encoding="utf-8") as log:
            process = subprocess.Popen(self.ns(zone, *command), env=env, text=True,
                                       stdout=subprocess.PIPE if pipe else log, stderr=log,
                                       stdin=subprocess.PIPE if input_pipe else subprocess.DEVNULL)
        self.processes[key] = process
        return process

    @contextmanager
    def topology(self):
        made = []
        try:
            for name in self.names.values():
                run("ip", "netns", "add", name)
                made.append(name)
                run("ip", "-n", name, "link", "set", "lo", "up")
            for zone, (iface, router, peer) in ZONES.items():
                fw, name = self.names["fw"], self.names[zone]
                run("ip", "-n", fw, "link", "add", iface, "type", "veth", "peer", "name", "p0", "netns", name)
                run("ip", "-n", name, "addr", "add", peer + "/24", "dev", "p0")
                run("ip", "-n", name, "link", "set", "p0", "up")
                run("ip", "-n", name, "route", "add", "default", "via", router)
                if shutil.which("ethtool"):
                    run(*self.ns("fw", "ethtool", "-K", iface, "gro", "off", "gso", "off", "tso", "off"))
                    run(*self.ns(zone, "ethtool", "-K", "p0", "gro", "off", "gso", "off", "tso", "off"))
            for i in range(1, max(self.settings.address_pairs, 2)):
                run("ip", "-n", self.names["wan"], "addr", "add", f"192.0.2.{10 + i}/24", "dev", "p0")
                run("ip", "-n", self.names["dmz"], "addr", "add", f"10.20.0.{10 + i}/24", "dev", "p0")
            if self.settings.checks:
                run("ip", "-n", self.names["dmz"], "addr", "add", "10.20.0.30/24", "dev", "p0")
            yield
        finally:
            for process in reversed(list(self.processes.values())):
                stop(process)
            for name in reversed(made):
                run("ip", "netns", "del", name)
            for file in [*self.path.glob("sensors/*/eve.json"), *self.path.glob("origin-*.jsonl")]:
                if not file.is_file():
                    continue
                with file.open("rb") as source, gzip.open(file.with_suffix(file.suffix + ".gz"), "wb", compresslevel=3) as out:
                    shutil.copyfileobj(source, out)
                file.unlink()

    def start_sensor(self, mode):
        env = {**os.environ, "NGFW_INSPECTION_ROOT": str(self.path / "sensors"),
               "NGFW_INSPECTION_CONFIG_ROOT": str(self.path / "inspection"),
               "NGFW_SURICATA_BINARY": self.settings.suricata}
        return self.launch(mode, "fw", "bash", self.settings.assets / "scripts/start-suricata-sensor.sh", mode, env=env)

    def sensor_files(self):
        root = self.path / "sensors"
        install = self.path / "inspection"
        (install / "rules").mkdir(parents=True)
        template = json.loads((self.asset_root / "manifest.json").read_text(encoding="utf-8"))
        template["managed_root"] = str(root)
        template["sensors"] = [sensor for sensor in template["sensors"] if sensor["id"] in self.sensors]
        shutil.copyfile(self.asset_root / "app-discovery.rules", install / "rules/app-discovery.rules")
        for sensor in template["sensors"]:
            mode = sensor["id"]
            runtime = root / mode
            rules = install / f"rules/{mode}-demo.rules"
            shutil.copyfile(self.asset_root / rules.name, rules)
            # This additional fixture exercises the distinction between an alert and a native drop.
            with rules.open("a", encoding="utf-8") as stream:
                stream.write('\nalert tcp any any -> any any (msg:"NGFW benign observe marker"; '
                             'flow:established,to_server; content:"NGFW_M3_OBSERVE_"; sid:9900198; rev:1;)\n')
            yaml = install / (mode + ".yaml")
            yaml.write_text((self.asset_root / yaml.name).read_text(encoding="utf-8")
                            .replace("/var/lib/ngfw/inspection", str(root))
                            .replace("/etc/ngfw/inspection", str(install)), encoding="utf-8")
            sources = [yaml, install / "rules/app-discovery.rules", rules]
            identity = "".join(f"{digest(file)}  {file}\n" for file in sources)
            sensor.update(epoch="lab-" + self.name + "-" + mode,
                          config_hash=hashlib.sha256(identity.encode()).hexdigest(),
                          eve_path=str(runtime / "eve.json"), epoch_path=str(runtime / "sensor.epoch"),
                          control_socket=str(runtime / "control.sock"))
        save(install / "manifest.json", template)

    def start(self):
        save(self.path / "config.json", config(self.settings))
        self.sensor_files()
        for mode in self.sensors:
            self.start_sensor(mode)
        sysctl = self.path / "sysctl"
        sysctl.mkdir()
        # A sensor's recovery callback must never address the host units from this stack.
        tools = self.path / "bin"
        tools.mkdir()
        systemctl = tools / "systemctl"
        systemctl.write_text("#!/bin/sh\necho 'host systemd unavailable in the namespace benchmark' >&2\nexit 1\n",
                             encoding="utf-8")
        systemctl.chmod(0o755)
        env = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ["PATH"],
               "NGFW_CONFIG": str(self.path / "config.json"), "NGFW_STATE_DIR": str(self.path / "state"),
               "NGFW_ENGINE_SOCKET": str(self.path / "engine.sock"), "NGFW_REQUEST_GATE_SOCKET": str(self.path / "m4.sock"),
               "NGFW_API_TOKEN": self.token, "NGFW_API_ADDR": f"0.0.0.0:{API}", "NGFW_M5_ROUTING": "0",
               "NGFW_INSPECTION_ROOT": str(self.path / "sensors"),
               "NGFW_INSPECTION_MANIFEST": str(self.path / "inspection/manifest.json")}
        self.environment = env
        self.start_engine()
        self.launch("api", "fw", self.settings.api, env=env)
        wait_for(lambda: self.management(["/health"]), "API health")
        if self.settings.flows:
            run(*self.ns("fw", "sysctl", "-qw", "net.netfilter.nf_conntrack_udp_timeout_stream=600"))
        for zone, ports in (("dmz", [HTTP, OTHER_HTTP, 18082, GUARD_HTTP]), ("wan", [HTTP])):
            values = {"ports": ports, "udp_ports": [UDP] if zone == "dmz" else [],
                      "log": str(self.path / f"origin-{zone}.jsonl")}
            process = self.launch(f"origin-{zone}", zone, sys.executable, PEER, "serve", json.dumps(values), pipe=True)
            if process.stdout.readline().strip() != "ready":
                raise RuntimeError(f"origin {zone} failed")
        self.wait_sensors()
        if self.settings.flows:
            values = {"flows": self.settings.flows, "dest": ZONES["dmz"][2], "port": UDP}
            process = self.launch("udp", "wan", sys.executable, PEER, "udp", json.dumps(values), pipe=True)
            save(self.path / "udp-flows.json", json.loads(process.stdout.readline()))

    def start_engine(self):
        sysctl = self.path / "sysctl"
        self.launch("engine", "fw", "unshare", "-m", "--propagation", "private", "sh", "-c",
                    'mount --bind "$1" /etc/sysctl.d && exec "$2"', "m3-engine", sysctl, self.engine, env=self.environment)
        wait_for((self.path / "engine.sock").exists, "engine socket")

    def wait_sensors(self):
        def ready():
            health = self.management(["/inspection/health"])["/inspection/health"]
            if not all(health["sources"].get(mode, {}).get("capture_live") for mode in self.sensors):
                return False
            return "ips" not in self.sensors or health["ips_queue"]["lease_active"]
        wait_for(ready, "sensor capture and IPS lease", seconds=25)

    def management_args(self, paths, **kwargs):
        return {"paths": paths, "url": "http://" + ZONES["mgmt"][1] + f":{API}/api/v1", **kwargs}

    def management(self, paths, **kwargs):
        environment = {**os.environ, "NGFW_M3_LAB_TOKEN": self.token}
        command = self.ns("mgmt", sys.executable, PEER, "management",
                          json.dumps(self.management_args(paths, **kwargs)))
        response = subprocess.run(command, env=environment, text=True, capture_output=True, timeout=14)
        if response.returncode:
            raise RuntimeError(f"management {paths}: {response.stderr[-2500:]}")
        return json.loads(response.stdout)


def capture_manifest(lab, fingerprint):
    settings = lab.settings
    config_files = sorted((lab.path / "inspection").rglob("*"))
    interfaces = {}
    for zone, (iface, _, _) in ZONES.items():
        interfaces[zone] = {
            "link": json.loads(run(*lab.ns("fw", "ip", "-j", "link", "show", iface)).stdout),
            "offload": run(*lab.ns("fw", "ethtool", "-k", iface), check=False).stdout if shutil.which("ethtool") else None,
        }
    return {
        "engine_sha256": digest(lab.engine), "api_sha256": digest(settings.api), "tree": fingerprint,
        "suricata_sha256": digest(settings.suricata), "runmode": "workers",
        "suricata_build": run(settings.suricata, "--build-info").stdout,
        "kernel": os.uname().release, "nft": run("nft", "--version").stdout.strip(),
        "vcpus": os.cpu_count(), "meminfo": Path("/proc/meminfo").read_text().splitlines()[0],
        "mtu_and_offloads": interfaces, "config_sha256": digest(lab.path / "config.json"),
        "artifacts": {str(file.relative_to(lab.path)): digest(file) for file in config_files if file.is_file()},
        "namespaces": lab.names, "mode": settings.mode, "seed": settings.seed, "policy_count": settings.policies,
        "service_mix": settings.services, "position": settings.position, "rate": settings.rate,
        "harness_sha256": digest(Path(__file__)), "peer_sha256": digest(PEER),
        "workers": settings.workers, "reuse": settings.reuse,
        "seconds": settings.seconds, "warmup": settings.warmup, "tabs": settings.tabs,
        "address_pairs": settings.address_pairs, "flows": settings.flows, "processes": {
            name: proc.pid for name, proc in lab.processes.items()},
        "mpm": {mode: loaded_mpm(lab.path / f"{mode}.log") for mode in lab.sensors},
    }


def loaded_mpm(log_path):
    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "mpm" in line.lower() or "hyperscan" in line.lower():
            return line
    return None


def read_process(process):
    pid = process.pid
    if process.poll() is not None:
        return None
    try:
        def stat_file(path):
            return path.read_text().rsplit(")", 1)[1].split()

        proc = Path("/proc") / str(pid)
        stat = stat_file(proc / "stat")
        threads = {}
        for task in (proc / "task").iterdir():
            try:
                row = stat_file(task / "stat")
                threads[task.name] = {"ticks": int(row[11]) + int(row[12]),
                                      "name": (task / "comm").read_text().strip()}
            except FileNotFoundError:
                continue
        pss = re.search(r"(?m)^Pss:\s+(\d+)", (proc / "smaps_rollup").read_text())
        return {"pid": pid, "start_ticks": int(stat[19]), "cpu_ticks": int(stat[11]) + int(stat[12]),
                "pss_kib": int(pss[1]) if pss else None, "threads": threads}
    except (FileNotFoundError, ProcessLookupError):
        return None


def selector_counts(dump, policies):
    modes = {row["id"]: row.get("security_profile_id", "off") for row in policies}
    output = defaultdict(Counter)
    for entry in dump["nftables"]:
        rule = entry.get("rule", {})
        match = M3_RULE.fullmatch(rule.get("comment", ""))
        if not match:
            continue
        expressions = rule["expr"]
        counter = next((expr["counter"] for expr in expressions if "counter" in expr), {})
        count = counter.get("packets", 0)
        row = output[match[1] + ":" + match[2]]
        row["rules"] += 1
        if any("log" in expr for expr in expressions):
            row["nflog_selected"] += count
        elif any("queue" in expr for expr in expressions):
            row["queue_attempt"] += count
        elif modes.get(match[1]) == "ips":
            row["lease_fallback"] += count
        elif modes.get(match[1]) == "off":
            row["off_selected"] += count
    return dict(output)


def sample_counters(lab):
    dump = json.loads(run(*lab.ns("fw", "nft", "-j", "list", "ruleset")).stdout)
    queues = run(*lab.ns("fw", "cat", "/proc/net/netfilter/nfnetlink_queue"), check=False)
    columns = ("id", "port_id", "depth", "copy_mode", "copy_range", "kernel_drop", "userspace_drop", "sequence", "reserved")
    queue_rows = [dict(zip(columns, map(int, row.split()))) for row in queues.stdout.splitlines() if row.strip()]
    cpu = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
    health = lab.management(ENDPOINTS)
    return {"monotonic_ns": time.monotonic_ns(), "cpu_vm_ticks": list(map(int, cpu)),
            "cpu_ticks_per_second": os.sysconf("SC_CLK_TCK"),
            "selected": selector_counts(dump, config(lab.settings)["policies"]), "nft": dump,
            "queues": queue_rows if not queues.returncode else None,
            "softirqs": Path("/proc/softirqs").read_text(), "health": health,
            "sensor_stats": {mode: latest_sensor_stats(lab.path / "sensors" / mode / "eve.json") for mode in lab.sensors},
            "processes": {
                name: read_process(proc) for name, proc in lab.processes.items()},
            "ips_fail_open_packets": None}


def latest_sensor_stats(path):
    try:
        with path.open("rb") as stream:
            end = stream.seek(0, os.SEEK_END)
            start = max(0, end - (256 << 10))
            stream.seek(start)
            lines = stream.read().split(b"\n")
    except FileNotFoundError:
        return None
    for line in reversed(lines[1:-1] if start else lines[:-1]):
        try:
            row = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if row.get("event_type") == "stats":
            return {"timestamp": row.get("timestamp"), "stats": row.get("stats", {})}
    return None


def stats_after_cutoff(stats, cutoff):
    try:
        stamp = datetime.fromisoformat(stats["timestamp"])
        return stamp.tzinfo is not None and stamp.timestamp() > cutoff
    except (KeyError, TypeError, ValueError, OverflowError):
        return False


def wait_sensor_stats_barrier(lab):
    cutoff = time.time()
    started = time.monotonic_ns()
    if not lab.sensors:
        return {"cutoff_unix": cutoff, "wait_ms": 0, "stats": {}}

    def fresh():
        snapshots = {mode: latest_sensor_stats(lab.path / "sensors" / mode / "eve.json") for mode in lab.sensors}
        # Leave a full stats interval after the last packet, then require a
        # genuinely newer sensor tick. This excludes warmup from the starting
        # delta and includes final worker counters at the ending boundary.
        return snapshots if all(stats_after_cutoff(value, cutoff + 2.0) for value in snapshots.values()) else None

    snapshots = wait_for(fresh, "fresh sensor stats boundary", seconds=10)
    return {"cutoff_unix": cutoff, "wait_ms": (time.monotonic_ns() - started) / 1e6, "stats": snapshots}


def peer_cases(lab, cases, zone="wan", same_socket=False):
    args = {"cases": cases, "same_socket": same_socket}
    return json.loads(run(*lab.ns(zone, sys.executable, PEER, "cases", json.dumps(args)), timeout=20).stdout)


def conversation(lab, name, port):
    settings = {"dest": ZONES["dmz"][2], "source": ZONES["wan"][2], "port": port}
    return lab.launch(name, "wan", sys.executable, PEER, "conversation", json.dumps(settings),
                      pipe=True, input_pipe=True)


def send_request(client, path, timeout=1.5):
    client.stdin.write(json.dumps({"path": path, "timeout": timeout}) + "\n")
    client.stdin.flush()
    reply = client.stdout.readline()
    if not reply:
        raise RuntimeError("client socket fixture exited")
    return json.loads(reply)

def marker_case(path, marker, port=HTTP, dest=ZONES["dmz"][2], source=ZONES["wan"][2], timeout=1.5):
    return {"path": path, "marker": marker, "port": port, "dest": dest, "source": source, "timeout": timeout}


def find_event(lab, request, sid, dst_port):
    query = f"/security/events?signature_id={sid}&limit=200"
    for event in lab.management([query])[query]["items"]:
        tup = event.get("observed_tuple") or {}
        if tup.get("src_port") == request["source"][1] and tup.get("dst_port") == dst_port:
            if event.get("correlation_state") == "CORRELATED":
                return {"event": event, "seen_ns": time.monotonic_ns()}
    return None


def verify_coverage(lab, tag, nat=False, capture=False):
    origin = lab.path / "origin-dmz.jsonl"
    results = {}
    modes = lab.sensors or ["off"]
    for mode in modes:
        marker = f"NGFW_M3_TEST_{tag}_{mode}"
        port = OTHER_HTTP if lab.mode == "mixed" and mode == "ips" else HTTP
        publish = nat and port == HTTP
        dest, ingress_port = ("192.0.2.2", 18443) if publish else (ZONES["dmz"][2], port)
        requests = [
            marker_case(f"/check/{tag}/{mode}/clean", "", ingress_port, dest),
            marker_case(f"/check/{tag}/{mode}/observe", "NGFW_M3_OBSERVE_" + tag, ingress_port, dest),
            marker_case(f"/check/{tag}/{mode}/action", marker, ingress_port, dest,
                        timeout=0.16 if mode == "ips" else 1.5),
        ]
        traces = []
        if capture:
            for iface in ("eth0", "eth2"):
                key = f"{tag}-{mode}-{iface}"
                proc = lab.launch(key, "fw", "tcpdump", "--immediate-mode", "-U", "-n", "-s", "0", "-i", iface,
                                  "-w", str(lab.path / (key + ".pcap")), "tcp")
                traces.append((key, proc))
            wait_for(lambda: all("listening on" in (lab.path / (key + ".log")).read_text()
                                 for key, _ in traces), "pcap")
        try:
            sent = peer_cases(lab, requests, same_socket=True)
            evidence = {}
            if mode != "off":
                for idx, sid in ((1, SID_ALERT), (2, SID_DROP)):
                    match = wait_for(lambda: find_event(lab, sent[idx], sid, port), f"{mode} SID {sid}", seconds=8)
                    evidence[str(sid)] = match
            reached = [row for row in json_lines(origin) if row["path"] in {sample["path"] for sample in sent}]
        finally:
            for _, proc in traces:
                if proc.poll() is None:
                    proc.send_signal(2)
                    proc.wait(5)
        paths = Counter(row["path"] for row in reached)
        expected = [200, 200, None if mode == "ips" else 200]
        source_ports = {row["source"][1] for row in sent}
        passes = (len(source_ports) == 1 and [row["status"] for row in sent] == expected
                  and [paths[row["path"]] for row in sent] == [int(code == 200) for code in expected])
        if evidence:
            documented = [item["event"] for item in evidence.values()]
            passes = passes and all(item["verdict"] == expected_verdict
                                    for item, expected_verdict in zip(documented, ["ALERT", "DROP" if mode == "ips" else "ALERT"]))
            passes = passes and len({event["session_id"] for event in documented}) == 1
            passes = passes and all(event["capture_mode"] == mode.upper() and event.get("policy_id") in ("dmz-web", "dmz-ips")
                                    for event in documented)
            for (sid, found), idx in zip(evidence.items(), (1, 2)):
                found["alert_api_ms"] = (found["seen_ns"] - sent[idx]["sent_ns"]) / 1e6
        session_view = None
        if lab.settings.checks and evidence:
            session_id = next(iter(evidence.values()))["event"]["session_id"]
            detail_path = "/sessions/" + session_id
            watch_path = detail_path + "/updates"
            session_view = lab.management([detail_path, watch_path])
            view = session_view[detail_path]["session"]
            watch = session_view[watch_path]
            passes = passes and view["session_id"] == session_id and watch["session_id"] == session_id
            passes = passes and view["inspection"]["threat_count"] >= 2 and view["matched_policy_id"] in ("dmz-web", "dmz-ips")
        captures = {}
        for key, _ in traces:
            capture_data = (lab.path / (key + ".pcap")).read_bytes()
            stats = (lab.path / (key + ".log")).read_text()
            captures[key] = {"marker_seen": marker.encode() in capture_data, "tcpdump": stats}
        if traces:
            wan, dmz = captures.values()
            passes = passes and wan["marker_seen"] and dmz["marker_seen"] == (mode != "ips")
            passes = passes and all("0 packets dropped by kernel" in row["tcpdump"] for row in captures.values())
        results[mode] = {"passed": passes, "requests": sent, "origin": reached, "security": evidence,
                         "session_view": session_view, "capture": captures}
    return results


def run_workload(lab, tag, seconds):
    settings = lab.settings
    targets = []
    for i in range(settings.address_pairs):
        for port in ([HTTP, OTHER_HTTP] if lab.mode == "mixed" else [HTTP]):
            source = ZONES["wan"][2] if i == 0 else f"192.0.2.{10 + i}"
            args = {"source": source, "dest": f"10.20.0.{10 + i}", "port": port}
            targets.append(args)
    args = {"tag": tag, "seconds": seconds, "rate": settings.rate, "seed": settings.seed, "workers": settings.workers,
            "reuse": settings.reuse, "targets": targets}
    client = lab.launch("client-" + tag, "wan", sys.executable, PEER, "load", json.dumps(args), pipe=True)
    poller = None
    if settings.tabs:
        tabs = lab.management_args([SESSIONS], tabs=settings.tabs, seconds=seconds)
        poller = lab.launch("tabs-" + tag, "mgmt", sys.executable, PEER, "management", json.dumps(tabs), pipe=True,
                            env={**os.environ, "NGFW_M3_LAB_TOKEN": lab.token})
    started = time.monotonic()
    middle = None
    if tag == "sample":
        time.sleep(max(0, seconds * 0.5 - (time.monotonic() - started)))
        middle = sample_counters(lab)
        save(lab.path / "sample-middle.json", middle)
    output, _ = client.communicate(timeout=seconds + 25)
    if client.returncode:
        raise RuntimeError("HTTP load client failed")
    result = json.loads(output)
    if poller:
        output, _ = poller.communicate(timeout=15)
        if poller.returncode:
            raise RuntimeError("tab polling failed")
        result["sessions_ms"] = json.loads(output)
    return result


def quantile(values, q):
    if not values:
        return None
    values = sorted(values)
    return values[min(int(len(values) * q), len(values) - 1)]


def delta_counter(before, after):
    return after - before if before is not None and after is not None and after >= before else None


def trial_summary(before, after, load):
    successful = [row for row in load["requests"] if row.get("status") == 200]
    ticks = after["cpu_ticks_per_second"]
    elapsed = (after["monotonic_ns"] - before["monotonic_ns"]) / 1e9
    after_proc, before_proc = after["processes"], before["processes"]
    cpu, pss = {}, {}
    for name, end in after_proc.items():
        start = before_proc.get(name)
        if start is not None and end is not None and start["start_ticks"] == end["start_ticks"]:
            cpu[name] = delta_counter(start["cpu_ticks"], end["cpu_ticks"]) / ticks
            pss[name] = end["pss_kib"]
    summary = {
        "request_target": len(load["requests"]), "delivered": len(successful), "elapsed": elapsed,
        "missed_slots": sum(row.get("missed", False) for row in load["requests"]),
        "client_cpu_seconds": load["client_cpu_seconds"],
        "goodput_bps": sum(row["bytes"] for row in successful) * 8 / load["elapsed"],
        "rtt_ms": {f"p{percent}": quantile([row["rtt_ms"] for row in successful], percent / 100)
                   for percent in (50, 95, 99)},
        "sessions_ms_p95": quantile([v for v in load.get("sessions_ms", []) if v is not None], 0.95),
        "cpu_seconds": cpu, "pss_kib": pss,
        "vm_cpu_seconds": sum(after["cpu_vm_ticks"][i] - before["cpu_vm_ticks"][i] for i in (0, 1, 2, 5, 6)) / ticks,
        "selector_delta": {name: {key: n - before["selected"].get(name, {}).get(key, 0)
                                  for key, n in row.items() if key != "rules"}
                           for name, row in after["selected"].items()},
    }
    selected = Counter()
    for row in summary["selector_delta"].values():
        selected.update(row)
    summary["selector_totals"] = dict(selected)
    summary["sensor_decoded"] = {}
    for mode, stats in after["sensor_stats"].items():
        start = before["sensor_stats"].get(mode) or {}
        active = before["health"]["/inspection/health"]["sources"][mode]["sensor_epoch"]
        final = after["health"]["/inspection/health"]["sources"][mode]["sensor_epoch"]
        decoded = lambda value: (value or {}).get("stats", {}).get("decoder", {}).get("pkts")
        summary["sensor_decoded"][mode] = delta_counter(decoded(start), decoded(stats)) if active == final else None
    engine_before = before["health"]["/inspection/health"]["stats"] or {}
    engine_after = after["health"]["/inspection/health"]["stats"] or {}
    summary["observation_drops_delta"] = delta_counter(engine_before.get("observation_drops"), engine_after.get("observation_drops"))
    return summary


def run_trial(path, engine, settings, fingerprint):
    path.mkdir()
    lab = Lab(path, engine, settings)
    with lab.topology():
        lab.start()
        save(path / "manifest.json", capture_manifest(lab, fingerprint))
        time.sleep(2.2)
        ready = verify_coverage(lab, "before", nat=True, capture=settings.checks)
        save(path / "coverage-before.json", ready)
        if not all(row["passed"] for row in ready.values()):
            raise RuntimeError(f"coverage check failed: {path / 'coverage-before.json'}")
        if settings.checks:
            save(path / "functional.json", run_functional_checks(lab))
            return {"coverage": True}
        run_workload(lab, "warmup", settings.warmup)
        save(path / "barrier-before.json", wait_sensor_stats_barrier(lab))
        before = sample_counters(lab)
        save(path / "sample-start.json", before)
        load = run_workload(lab, "sample", settings.seconds)
        save(path / "barrier-after.json", wait_sensor_stats_barrier(lab))
        after = sample_counters(lab)
        save(path / "sample-end.json", after)
        save(path / "load.json", load)
        summary = trial_summary(before, after, load)
        try:
            post = verify_coverage(lab, "after", nat=True)
        except RuntimeError as exc:
            post = {"failure": {"passed": False, "reason": str(exc)}}
        save(path / "coverage-after.json", post)
        summary["coverage"] = all(row["passed"] for row in post.values())
        summary["health_before"] = before["health"]["/inspection/health"]
        summary["health_after"] = after["health"]["/inspection/health"]
        save(path / "summary.json", summary)
        return summary


def run_or_resume(path, engine, settings, fingerprint):
    summary_file = path / "summary.json"
    if settings.resume and summary_file.is_file():
        manifest = json.loads((path / "manifest.json").read_text())
        expected = {"tree": fingerprint, "engine_sha256": digest(engine), "mode": settings.mode,
                    "policy_count": settings.policies, "seed": settings.seed, "service_mix": settings.services,
                    "position": settings.position, "rate": settings.rate, "seconds": settings.seconds,
                    "warmup": settings.warmup, "tabs": settings.tabs, "address_pairs": settings.address_pairs,
                    "flows": settings.flows, "workers": settings.workers, "reuse": settings.reuse}
        if any(manifest.get(key) != value for key, value in expected.items()):
            raise RuntimeError(f"cannot resume a different workload or binary: {path}")
        summary = json.loads(summary_file.read_text())
        if summary.get("coverage"):
            print(f"using completed trial {path.name}", flush=True)
            return summary
    if settings.resume and path.exists():
        path.rename(path.with_name(path.name + ".interrupted-" + str(time.time_ns())))
    return run_trial(path, engine, settings, fingerprint)


def run_functional_checks(lab):
    results = {}
    pre = sample_counters(lab)
    if lab.mode != "off":
        checks = [marker_case("/check/off-shadow", "NGFW_M3_TEST_shadow", dest="10.20.0.30"),
                  marker_case("/check/m2-deny", "NGFW_M3_TEST_denied", port=18082, timeout=0.28)]
        rows = peer_cases(lab, checks)
        if [row["status"] for row in rows] != [200, None]:
            raise RuntimeError(f"OFF shadow or M2 policy failed: {rows}")
        mgmt = peer_cases(lab, [marker_case("/check/mgmt", "NGFW_M3_TEST_mgmt", source=ZONES["mgmt"][2])],
                          zone="mgmt")
        if mgmt[0]["status"] != 200:
            raise RuntimeError(f"management traffic unexpectedly failed: {mgmt}")
        snat = peer_cases(lab, [marker_case("/check/snat", "NGFW_M3_OBSERVE_snat", dest=ZONES["wan"][2],
                                           source=ZONES["lan"][2])], zone="lan")[0]
        snat_alert = wait_for(lambda: find_event(lab, snat, SID_ALERT, HTTP), "SNAT event")
        origin = [row for row in json_lines(lab.path / "origin-wan.jsonl") if row["path"] == snat["path"]]
        if snat["status"] != 200 or not origin or origin[0]["peer"][0] != ZONES["wan"][1] or snat_alert["event"]["policy_id"] != "snat-test":
            raise RuntimeError(f"SNAT policy was not preserved: {snat}, {snat_alert}")
        post = sample_counters(lab)
        shadow = post["selected"]["dmz-off:original"]
        if shadow["off_selected"] <= pre["selected"]["dmz-off:original"]["off_selected"]:
            raise RuntimeError("first-match OFF rule did not count the shadowed connection")
        for policy in ("dmz-deny", "management-test"):
            if any(row.get("nflog_selected", 0) or row.get("queue_attempt", 0)
                   for name, row in post["selected"].items() if name.startswith(policy + ":")):
                raise RuntimeError(f"unexpected sensor traffic for {policy}")
        save(lab.path / "forward-policy-checks.json", {"rows": rows, "mgmt": mgmt, "snat": snat, "snat_alert": snat_alert,
                                                            "snat_origin": origin})
        results["F01_F02_F05"] = True
        results["F04_snat"] = True
        results["F04_live_policy"] = verify_policy_cutover(lab)
        results["F01_global_off"] = verify_global_off(lab)
        results["F12_manual_termination"] = verify_manual_termination(lab)
    if "ips" in lab.sensors:
        stop(lab.processes["ips"])
        wait_for(lambda: not lab.management(["/inspection/health"])["/inspection/health"]["ips_queue"]["lease_active"],
                 "lease withdrawal", seconds=10)
        port = OTHER_HTTP if lab.mode == "mixed" else HTTP
        rows = peer_cases(lab, [marker_case("/check/lease-absent", "NGFW_M3_TEST_leaseabsent", port=port)])
        if rows[0]["status"] != 200:
            raise RuntimeError(f"IPS fail-open fallback did not forward: {rows}")
        save(lab.path / "lease-withdrawn.json", sample_counters(lab))
        lab.start_sensor("ips")
        lab.wait_sensors()
        recovery = verify_coverage(lab, "recovered", capture=True)
        save(lab.path / "recovery.json", recovery)
        if not recovery["ips"]["passed"]:
            raise RuntimeError("IPS failed to recover")
        results["F08_lease_withdrawal_recovery"] = True
    if lab.settings.guard_check:
        results["F12_guard_renewal"] = verify_live_guard(lab)
    results["F11_restart"] = verify_restart(lab)
    save(lab.path / "functional-pre.json", pre)
    save(lab.path / "functional-post.json", sample_counters(lab))
    return results


def verify_policy_cutover(lab):
    port = HTTP
    client = conversation(lab, "policy-cutover", port)
    before = send_request(client, "/check/cutover/before")
    config_path = "/config"
    current = lab.management([config_path])[config_path]
    previous_version = current["version"]["version"]
    altered = current["running"]
    rule = next(rule for rule in altered["policies"] if rule["id"] == "dmz-web")
    rule.update(action="DROP")
    rule.pop("security_profile_id", None)
    lab.management(["/config/candidate"], method="PUT", body=altered)
    applied = lab.management(["/policies/commit"], method="POST",
                             body={"expected_version": previous_version, "comment": "namespace M3 cutover"})["/policies/commit"]
    blocked = send_request(client, "/check/cutover/blocked", timeout=0.65)
    during_deny = [row for row in json_lines(lab.path / "origin-dmz.jsonl") if row["path"] == blocked["path"]]
    rolled = lab.management(["/policies/rollback"], method="POST", body={})["/policies/rollback"]
    lab.wait_sensors()
    restored = peer_cases(lab, [marker_case("/check/cutover/restored", "")])[0]
    details = {"before": before, "blocked": blocked, "origin_during_deny": during_deny,
               "restored": restored, "commit": applied, "rollback": rolled}
    save(lab.path / "policy-cutover.json", details)
    if before["status"] != 200 or blocked["status"] is not None or blocked["source"] != before["source"] or restored["status"] != 200:
        raise RuntimeError("policy cutover or rollback did not apply to the tested session")
    if during_deny:
        raise RuntimeError("the request reached origin while the DROP policy was active")
    return True


def verify_live_guard(lab):
    client = conversation(lab, "app-guard", GUARD_HTTP)
    first = send_request(client, "/check/app-guard/http")
    if first["status"] != 200:
        raise RuntimeError("expected initial HTTP observation before App-ID")
    query = f"{SESSIONS}&destination_port={GUARD_HTTP}"

    def confirmed(after=None):
        for row in lab.management([query])[query]["items"]:
            if row["original_tuple"]["src_port"] != first["source"][1]:
                continue
            inspection = row.get("inspection") or {}
            enforcement = inspection.get("enforcement") or {}
            if enforcement.get("mechanism") == "NFT_SESSION_GUARD" and enforcement.get("status") == "APPLIED":
                stamp = enforcement.get("observed_at")
                return row if stamp and (after is None or stamp != after) else None
        return None

    installed = wait_for(confirmed, "application guard readback", seconds=8)
    before = sample_counters(lab)
    renewed = wait_for(lambda: confirmed(installed["inspection"]["enforcement"]["observed_at"]),
                       "application guard renewal", seconds=29)
    after = sample_counters(lab)
    cutover = None
    if lab.engine != lab.settings.engine_a:
        exported = lab.management(["/config"])["/config"]
        changed = exported["running"]
        guard_policy = next(row for row in changed["policies"] if row["id"] == "app-guard-test")
        guard_policy["name"] += " generation check"
        lab.management(["/config/candidate"], method="PUT", body=changed)
        committed = lab.management(["/policies/commit"], method="POST",
                                   body={"expected_version": exported["version"]["version"],
                                         "comment": "namespace guard generation cutover"})["/policies/commit"]

        def rebound():
            row = confirmed(renewed["inspection"]["enforcement"]["observed_at"])
            return row if row and row["inspection"]["generation"] > renewed["inspection"]["generation"] else None

        cutover = {"commit": committed, "rebound": wait_for(rebound, "guard generation readback", seconds=8)}
    blocked = send_request(client, "/check/app-guard/after-renewal", timeout=0.6)
    save(lab.path / "app-guard-renewal.json", {"first": first, "installed": installed, "before": before,
                                                   "renewed": renewed, "after": after, "blocked": blocked,
                                                   "cutover": cutover})
    if blocked["status"] is not None or blocked["source"] != first["source"] or renewed["effective_decision"] != "DROP":
        raise RuntimeError("the renewed guard no longer enforces the application restriction")
    return True


def verify_global_off(lab):
    exported = lab.management(["/config"])["/config"]
    changed = exported["running"]
    changed["inspection"]["enabled"] = False
    # The public validator requires policies to stop referencing M3 before
    # disabling the global subsystem. Exercise the accepted OFF transition.
    for policy in changed["policies"]:
        for field in ("security_profile_id", "applications", "application_match_mode"):
            policy.pop(field, None)
    lab.management(["/config/candidate"], method="PUT", body=changed)
    committed = lab.management(["/policies/commit"], method="POST",
                               body={"expected_version": exported["version"]["version"],
                                     "comment": "namespace global inspection OFF"})["/policies/commit"]
    port = OTHER_HTTP if lab.mode == "mixed" else HTTP
    row = peer_cases(lab, [marker_case("/check/global-off", "NGFW_M3_TEST_globaloff", port=port)])[0]
    chain = json.loads(run(*lab.ns("fw", "nft", "-j", "list", "chain", "inet", "ngfw_inspection", "inspect")).stdout)
    health = lab.management(["/inspection/health"])["/inspection/health"]
    good = row["status"] == 200 and not health["enabled"] and not any("rule" in item for item in chain["nftables"])
    rolled = lab.management(["/policies/rollback"], method="POST", body={})["/policies/rollback"]
    lab.wait_sensors()
    save(lab.path / "global-off.json", {"request": row, "chain": chain, "health": health,
                                              "commit": committed, "rollback": rolled})
    if not good:
        raise RuntimeError("global OFF retained inspection rules or failed forwarding")
    return True


def verify_manual_termination(lab):
    client = conversation(lab, "manual-termination", HTTP)
    first = send_request(client, "/check/termination/before")
    query = SESSIONS + f"&source_ip={ZONES['wan'][2]}&source_port={first['source'][1]}"

    def current():
        for row in lab.management([query])[query]["items"]:
            if row["original_tuple"]["src_port"] == first["source"][1]:
                return row
        return None

    original = wait_for(current, "manual termination session")
    endpoint = "/sessions/" + original["session_id"]
    result = lab.management([endpoint], method="DELETE")[endpoint]
    blocked = send_request(client, "/check/termination/after", timeout=0.5)
    replacement = current()
    vanished = replacement is None or replacement["session_id"] != original["session_id"]
    neighbor = peer_cases(lab, [marker_case("/check/termination/neighbor", "")])[0]
    save(lab.path / "manual-termination.json", {"before": original, "response": result, "blocked": blocked,
                                                       "old_session_absent": vanished, "replacement": replacement,
                                                       "tcp_continued_without_reset": blocked["status"] == 200,
                                                       "neighbor": neighbor})
    if not (result["conntrack_deleted"] and vanished and neighbor["status"] == 200):
        raise RuntimeError("manual deletion did not remove the exact incarnation and preserve its neighbor")
    # The existing DELETE contract explicitly reports tcp_reset_sent=false.
    # Linux loose TCP tracking can create a NEW incarnation from later packets.
    # Retain that result as a limitation rather than asserting a TCP reset.
    return True


def verify_restart(lab):
    client = conversation(lab, "restart", HTTP)
    before = send_request(client, "/check/restart/before")
    initial = json.loads((lab.path / "state/dataplane-applied.json").read_text())
    stop(lab.processes["engine"])
    if (lab.path / "engine.sock").exists():
        wait_for(lambda: not (lab.path / "engine.sock").exists(), "old engine socket removal")
    source_engine = lab.engine
    if lab.engine == lab.settings.engine_a:
        lab.engine = lab.settings.engine_b
    lab.start_engine()
    lab.wait_sensors()
    after = send_request(client, "/check/restart/after")
    recovered = json.loads((lab.path / "state/dataplane-applied.json").read_text())
    save(lab.path / "restart.json", {"before": before, "after": after, "source_engine": digest(source_engine),
                                            "target_engine": digest(lab.engine), "initial": initial, "recovered": recovered})
    if before["status"] != 200 or after["status"] != 200 or before["source"] != after["source"]:
        raise RuntimeError("restart lost the established client connection")
    if recovered["activation_snapshot"]["schema"] != 4:
        raise RuntimeError("the upgraded engine did not publish its schema-4 activation")
    return True


def compare_pairs(pairs):
    metrics = {
        "vm_cpu_seconds": lambda row: row["vm_cpu_seconds"],
        "engine_cpu_seconds": lambda row: row["cpu_seconds"].get("engine"),
        "cpu_vm_seconds_per_million_selected": lambda row: cpu_per_selected(row),
        "rtt_p99_ms": lambda row: row["rtt_ms"]["p99"],
        "goodput_bps": lambda row: row["goodput_bps"],
        "total_product_pss_kib": lambda row: sum(row["pss_kib"].get(name, 0) for name in ("engine", "api", "ips", "ids")),
    }
    usable = [pair for pair in pairs if set(pair) == {"A", "B"} and comparable(pair["A"], pair["B"])]
    output = {}
    for name, metric in metrics.items():
        samples = [[metric(pair["A"]), metric(pair["B"])] for pair in usable]
        differences = [b - a for a, b in samples if a is not None and b is not None]
        output[name] = {"values": samples, "paired_delta": differences,
                        "median_delta": statistics.median(differences) if differences else None}
    return {"usable_pairs": len(usable), "metrics": output}


def cpu_per_selected(row):
    selected = row["selector_totals"]
    packets = sum(selected.get(key, 0) for key in ("queue_attempt", "lease_fallback", "nflog_selected"))
    return row["vm_cpu_seconds"] * 1_000_000 / packets if packets else None


def comparable(a, b):
    if not all(row["coverage"] and
               (not row["sensor_decoded"] or row["observation_drops_delta"] == 0) and
               row.get("selector_totals", {}).get("lease_fallback", 0) == 0 and
               row["delivered"] >= 0.99 * row["request_target"] for row in (a, b)):
        return False
    if a["sensor_decoded"].keys() != b["sensor_decoded"].keys():
        return False
    for mode, count in a["sensor_decoded"].items():
        other = b["sensor_decoded"][mode]
        if not count or other is None or abs(other - count) > 0.05 * count:
            return False
    return True


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("engine-a", "engine-b", "api", "assets", "output"):
        parser.add_argument("--" + name, type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--tree-a", required=True)
    parser.add_argument("--tree-b", required=True)
    parser.add_argument("--suricata", default=shutil.which("suricata"))
    parser.add_argument("--mode", choices=("off", "ids", "ips", "mixed"), default="mixed")
    parser.add_argument("--position", choices=("early", "late"), default="late")
    parser.add_argument("--services", choices=("single", "multiple"), default="multiple")
    parser.add_argument("--policies", type=int, default=256)
    parser.add_argument("--rate", type=int, default=100)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--pairs", type=int, default=5)
    parser.add_argument("--seed", type=int, default=29)
    parser.add_argument("--tabs", type=int, default=0)
    parser.add_argument("--flows", type=int, default=0)
    parser.add_argument("--address-pairs", type=int, default=1)
    parser.add_argument("--reuse", action="store_true")
    parser.add_argument("--checks", action="store_true")
    parser.add_argument("--guard-check", action="store_true")
    parser.add_argument("--skip-aa", action="store_true")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    if not (1 <= args.policies <= 256 and 1 <= args.address_pairs <= 8 and 0 <= args.flows <= 10_000):
        parser.error("invalid namespace workload dimensions")
    if any(getattr(args, name) <= 0 for name in ("rate", "workers", "seconds", "warmup", "pairs")) or args.tabs < 0:
        parser.error("workload durations and sizes must be positive")
    if args.guard_check and (not args.checks or args.mode not in ("ips", "mixed")):
        parser.error("guard check requires --checks with IPS enabled")
    return args


def main():
    settings = parse_args()
    def interrupted(_signal, _frame):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, interrupted)
    if os.geteuid() != 0 or not all(shutil.which(tool) for tool in ("ip", "nft", "unshare", settings.suricata or "suricata")):
        raise SystemExit("a Linux test host with root, ip, nft, unshare and Suricata is required")
    settings.output.mkdir(parents=True, exist_ok=settings.resume)
    if not settings.checks and not settings.skip_aa:
        repeat = [run_or_resume(settings.output / ("AA-" + str(j)), settings.engine_a, settings, settings.tree_a)
                  for j in range(1, 3)]
        save(settings.output / "repeatability.json", compare_pairs([dict(zip(("A", "B"), repeat))]))
    all_pairs = []
    for i in range(1, (1 if settings.checks else settings.pairs) + 1):
        pair = {}
        if settings.resume:
            paths = [settings.output / f"{i:02}-{name}" for name in "AB"]
            complete = all((path / "summary.json").is_file() and
                           json.loads((path / "summary.json").read_text()).get("coverage") for path in paths)
            if not complete:
                # Repeat both sides together. Reusing the healthy side of a
                # failed pair would compare measurements taken far apart.
                for path in paths:
                    if path.exists():
                        path.rename(path.with_name(path.name + ".interrupted-" + str(time.time_ns())))
        for name in "AB" if i % 2 else "BA":
            engine = settings.engine_a if name == "A" else settings.engine_b
            fingerprint = settings.tree_a if name == "A" else settings.tree_b
            print(f"{settings.output.name} pair {i} variant {name} ({settings.mode})", flush=True)
            pair[name] = run_or_resume(settings.output / f"{i:02}-{name}", engine, settings, fingerprint)
        all_pairs.append(pair)
        save(settings.output / "pairs.json", all_pairs)
        if not settings.checks:
            save(settings.output / "comparison.json", compare_pairs(all_pairs))


if __name__ == "__main__":
    main()
