"""Native fault and role subcases; each assertion has independent origin data."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import time
import urllib.error
import urllib.request

from native_lab import ROOT, api, configuration, require_clone, run, save, wait_for


class H2:
    def __init__(self, binary, output, ca="/var/lib/ngfw/ca/system-generic.crt", server_name="origin.example.test"):
        self.log = (output / "h2client.stderr").open("ab")
        self.process = subprocess.Popen(["ip", "netns", "exec", "sys1-wan", str(binary), "-ca", ca, "-server-name", server_name], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=self.log, text=True, bufsize=1)
        self.output, self.index = output, 0
    def request(self, label, body="", method="GET"):
        self.index += 1
        path = "/fault/" + self.output.name + "/" + label + "/" + str(self.index)
        data = {"id": str(self.index), "path": path, "body": body, "method": method, "timeout_ms": 2000}
        with (self.output / "expected-requests.jsonl").open("a") as stream:
            stream.write(json.dumps(data) + "\n")
        self.process.stdin.write(json.dumps(data) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError("Real H2 client exited")
        row = json.loads(line)
        with (self.output / "client.jsonl").open("a") as stream:
            stream.write(json.dumps(row) + "\n")
        assert row["id"] == data["id"], "H2 response identity mismatch"
        return row
    def close(self):
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.log.close()


def origin(row, expected):
    records = [json.loads(line) for line in (ROOT / "origin-tls/origin.jsonl").read_text().splitlines()]
    counts = collections.Counter(r["event"] for r in records if r["path"] == row["path"])
    assert counts["start"] == counts["complete"] == expected, "Wrong origin count: " + row["path"]


def expect(row, status, expected_origin):
    assert row.get("status") == status and not row.get("error"), "HTTP outcome mismatch: " + json.dumps(row)
    assert row["protocol"] == "HTTP/2.0" and row["verified_tls"], "Not verified real H2"
    origin(row, expected_origin)


def commit(source, mode):
    cfg = configuration(source, "P4")
    profile = next(p for p in cfg["security_profiles"] if p["id"] == "inbound")["request_gate"]
    profile["fail_mode"] = mode
    # Certificate-bound inbound TLS intentionally requires CLOSE. Exercise
    # OPEN/CLOSE content failure through the supported generic CA decrypt mode.
    for key in ("inbound_certificate_ref", "inbound_server_name", "upstream_server_name", "upstream_ca_ref"):
        profile.pop(key, None)
    baseline = api("config")
    api("config/candidate", "PUT", cfg)
    receipt = api("policies/commit", "POST", {"expected_version": baseline["version"]["version"], "comment": "registered native fault " + mode})
    wait_for(lambda: api("request-gate/health").get("workers_ready") == 2)
    return receipt


def main_pid(unit):
    return int(run("systemctl", "show", unit, "-p", "MainPID", "--value").strip())


def gate_event(path):
    cursor = 0
    for _ in range(64):
        page = api("request-gate/evidence?limit=128&after_sequence=" + str(cursor))
        for event in page["items"]:
            if event["context"]["path"] == path:
                return event
        if not page["items"] or page["next_sequence"] == cursor:
            return None
        cursor = page["next_sequence"]
    raise RuntimeError("Evidence pagination bound exceeded")


def faults(source, remote_root):
    require_clone()
    output = ROOT / ("faults-" + str(time.time_ns()))
    output.mkdir(mode=0o700)
    env = {**os.environ, "GOMAXPROCS": "2", "GOMEMLIMIT": "256MiB", "GOCACHE": "/home/huy/.cache/go-build"}
    binary = remote_root / "harness/h2client"
    run("go", "build", "-trimpath", "-o", binary, remote_root / "harness/h2client.go", env=env)
    save(output / "expected-plan.json", {"modes": ["CLOSE", "OPEN"], "ipc_cycles_per_mode": 20,
                                         "IPC_barrier": "Begin each brief outage immediately after a newly accepted healthy proxy heartbeat; full runtime retirement is a separate scenario.",
                                         "tls_profile": "Generic CA decrypt, verified origin.example.test. Certificate-bound inbound OPEN is rejected by contract and is not used.",
                                         "API_restart_cycles": 10, "proxy_restart_cycles": 10,
                                         "worker_factory_failure_cycles_per_mode": 3,
                                         "same_H2_connection_required_for_IPC_and_worker_failure": True,
                                         "scope": "Registered subcases only; full fault matrix requires other barriers/failures."})
    wrapper = Path("/usr/local/libexec/ngfw-system-m4-suricata")
    wrapper.write_text("#!/bin/sh\nif test -e /var/lib/ngfw/request-workers/factory-disabled; then\n case \" $* \" in *' --unix-socket='*|*' --unix-socket '*) exit 72;; esac\nfi\nexec /usr/bin/suricata \"$@\"\n")
    wrapper.chmod(0o755)
    generic_cert, generic_key = "/var/lib/ngfw/ca/system-generic.crt", "/var/lib/ngfw/ca/system-generic.key"
    if not Path(generic_cert).exists():
        run("runuser", "-u", "ngfw-proxy", "--", "env", "NGFW_PROXY_CA_CERT=" + generic_cert,
            "NGFW_PROXY_CA_KEY=" + generic_key, "/usr/local/lib/ngfw/ngfw-proxy", "ca", "init")
    save(output / "generic-ca-public-identity.json", {"certificate_sha256": hashlib.sha256(Path(generic_cert).read_bytes()).hexdigest(),
                                                      "provisioning": "explicit production ngfw-proxy ca init under ngfw-proxy UID; key never exported"})
    environment_path = Path("/etc/ngfw/proxy.env")
    original_environment = environment_path.read_bytes()
    modified = "\n".join(line for line in original_environment.decode().splitlines() if not line.startswith(("NGFW_SURICATA_BINARY=", "NGFW_PROXY_UPSTREAM_CA=", "NGFW_PROXY_CA_CERT=", "NGFW_PROXY_CA_KEY=")))
    environment_path.write_text(modified + "\nNGFW_SURICATA_BINARY=" + str(wrapper) + "\nNGFW_PROXY_UPSTREAM_CA=/var/lib/ngfw/inbound-tls/backend.ca.crt\nNGFW_PROXY_CA_CERT=" + generic_cert + "\nNGFW_PROXY_CA_KEY=" + generic_key + "\n")
    run("systemctl", "restart", "ngfw-proxy")
    disabled = Path("/var/lib/ngfw/request-workers/factory-disabled")
    pathname = Path("/run/ngfw/request-gate.sock")
    parked = Path("/run/ngfw/request-gate.sock.system-test-held")
    results = []
    client = None
    try:
        for mode in ("CLOSE", "OPEN"):
            receipt = commit(source, mode)
            save(output / (mode + "-commit.json"), receipt)
            client = H2(binary, output)
            control = client.request(mode + "-before")
            expect(control, 200, 1)
            connection = control["local"]
            for cycle in range(20):
                previous_heartbeat = api("request-gate/health").get("updated_at")
                wait_for(lambda: (h := api("request-gate/health")).get("updated_at") != previous_heartbeat
                         and h.get("workers_ready") == 2 and h.get("status") == "healthy")
                assert pathname.is_socket() and not parked.exists(), "IPC fixture collision"
                pathname.rename(parked)
                try:
                    blocked = client.request(mode + "-ipc-" + str(cycle), body="checkout", method="POST")
                    expect(blocked, 503, 0)
                    assert blocked["local"] == connection, "IPC failure replaced H2 connection"
                finally:
                    parked.rename(pathname)
                restored = client.request(mode + "-ipc-restored-" + str(cycle))
                expect(restored, 200, 1)
                assert restored["local"] == connection, "IPC recovery replaced H2 connection"
            results.append({"case": "SYS-46-IPC-" + mode, "cycles": 20, "status": "PASS"})
            save(output / "subcase-results.json", results)
            for cycle in range(3):
                proxy_pid = main_pid("ngfw-proxy")
                disabled.touch(mode=0o644)
                group = Path("/sys/fs/cgroup/system.slice/ngfw-proxy.service/cgroup.procs")
                victims = []
                for pid in group.read_text().split():
                    if Path("/proc", pid, "comm").read_text().strip() == "Suricata-Main":
                        victims.append(int(pid))
                        os.kill(int(pid), signal.SIGKILL)
                assert len(victims) == 2, "Expected two owned worker victims"
                wait_for(lambda: api("request-gate/health").get("workers_ready") == 0)
                unavailable = client.request(mode + "-workers-unavailable-" + str(cycle), body="clean-checkout", method="POST")
                expect(unavailable, 200 if mode == "OPEN" else 503, 1 if mode == "OPEN" else 0)
                event = wait_for(lambda: gate_event(unavailable["path"]))
                assert event["decision"]["coverage"] == "UNAVAILABLE", "False complete inspection"
                assert unavailable["local"] == connection and main_pid("ngfw-proxy") == proxy_pid, "Worker fault replaced proxy/H2"
                disabled.unlink()
                wait_for(lambda: api("request-gate/health").get("workers_ready") == 2)
                restored = client.request(mode + "-workers-restored-" + str(cycle))
                expect(restored, 200, 1)
                assert restored["local"] == connection, "Worker recovery replaced H2 connection"
                save(output / (mode + "-worker-" + str(cycle) + ".json"), {"victims": victims, "event": event, "restored": restored})
            results.append({"case": "SYS-51-all-workers-" + mode, "cycles": 3, "status": "PASS"})
            client.close()
            client = None
        commit(source, "CLOSE")
        client = H2(binary, output)
        before = client.request("api-before")
        expect(before, 200, 1)
        for cycle in range(10):
            engine, proxy = main_pid("ngfw-engine"), main_pid("ngfw-proxy")
            run("systemctl", "stop", "ngfw-api")
            try:
                direct = client.request("api-down-" + str(cycle))
                expect(direct, 200, 1)
                assert direct["local"] == before["local"], "API failure replaced H2 connection"
            finally:
                run("systemctl", "start", "ngfw-api")
                wait_for(lambda: api("health"))
            assert main_pid("ngfw-engine") == engine and main_pid("ngfw-proxy") == proxy, "API restart changed dataplane"
            # Pacing is distinct from readiness. Respect the native systemd
            # 5-start/10-second budget between independent restart subcases.
            time.sleep(3)
        results.append({"case": "SYS-54-API-restart", "cycles": 10, "status": "PASS"})
        client.close()
        client = None
        for cycle in range(10):
            engine = main_pid("ngfw-engine")
            restart_utc = time.time_ns()
            run("systemctl", "restart", "ngfw-proxy")
            from datetime import datetime
            wait_for(lambda: (h := api("request-gate/health")).get("workers_ready") == 2 and h.get("status") == "healthy"
                     and int(datetime.fromisoformat(h["updated_at"].replace("Z", "+00:00")).timestamp() * 1e9) > restart_utc)
            client = H2(binary, output)
            expect(client.request("proxy-restart-" + str(cycle)), 200, 1)
            assert main_pid("ngfw-engine") == engine, "Proxy restart changed engine"
            client.close()
            client = None
        results.append({"case": "SYS-52-proxy-restart-clean", "cycles": 10, "status": "PASS"})
        save(output / "summary.json", {"status": "PASS", "subcases": results})
        print(json.dumps({"faults": "PASS", "output": str(output), "subcases": results}), flush=True)
    except BaseException as exc:
        save(output / "summary.json", {"status": "FAIL", "reason": str(exc), "subcases": results})
        raise
    finally:
        if client:
            client.close()
        if parked.exists() and not pathname.exists():
            parked.rename(pathname)
        disabled.unlink(missing_ok=True)
        run("systemctl", "reset-failed", "ngfw-api")
        run("systemctl", "start", "ngfw-api")
        try:
            wait_for(lambda: api("health"))
            cfg = configuration(source, "P4")
            current = api("config")["version"]["version"]
            api("config/candidate", "PUT", cfg)
            api("policies/commit", "POST", {"expected_version": current, "comment": "restore native inbound CLOSE fixture"})
        finally:
            environment_path.write_bytes(original_environment)
            run("systemctl", "restart", "ngfw-proxy")


def recover(source):
    require_clone()
    output = ROOT / ("recovery-" + str(time.time_ns()))
    output.mkdir(mode=0o700)
    (output / "api-before.txt").write_text(run("systemctl", "show", "ngfw-api", "-p", "ActiveState", "-p", "Result", "-p", "StartLimitBurst", "-p", "StartLimitIntervalUSec"))
    run("systemctl", "reset-failed", "ngfw-api")
    run("systemctl", "start", "ngfw-api")
    wait_for(lambda: api("health"))
    cfg = configuration(source, "P4")
    current = api("config")["version"]["version"]
    api("config/candidate", "PUT", cfg)
    api("policies/commit", "POST", {"expected_version": current, "comment": "restore fixture after recorded restart-limit fault"})
    Path("/etc/ngfw/proxy.env").write_text("NGFW_REQUEST_GATE_SOCKET=/run/ngfw/request-gate.sock\nNGFW_PROXY_CA_CERT=/var/lib/ngfw/ca/ca.crt\nNGFW_PROXY_CA_KEY=/var/lib/ngfw/ca/ca.key\nNGFW_PROXY_INBOUND_TLS_ROOT=/var/lib/ngfw/inbound-tls\nNGFW_SURICATA_BINARY=/usr/bin/suricata\nNGFW_REQUEST_WORKER_CONFIG=/etc/ngfw/request-gate/suricata.yaml\nNGFW_REQUEST_WORKER_ROOT=/var/lib/ngfw/request-workers\n")
    run("systemctl", "reset-failed", "ngfw-proxy")
    run("systemctl", "restart", "ngfw-proxy")
    wait_for(lambda: api("request-gate/health").get("workers_ready") == 2)
    save(output / "summary.json", {"status": "PASS", "scope": "Explicit recovery after recording systemd start limit; not a replacement for the failed run."})


def roles(source):
    require_clone()
    output = ROOT / ("roles-" + str(time.time_ns()))
    output.mkdir(mode=0o700)
    path = Path("/etc/ngfw/ngfw.env")
    if "NGFW_ADMIN_USER=" not in path.read_text():
        with path.open("a") as f:
            f.write("\nNGFW_ADMIN_USER=system-lab-admin\nNGFW_ADMIN_PASSWORD=" + secrets.token_hex(24) + "\n")
    run("systemctl", "restart", "ngfw-api")
    wait_for(lambda: api("health"))
    values = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line and not line.startswith("#"))
    credentials, tokens = {}, {}
    for role in ("ADMIN", "OPERATOR", "VIEWER"):
        username, password = "matrix-" + role.lower(), secrets.token_hex(24)
        api("users", "POST", {"id": "fixture-" + role.lower(), "username": username, "password": password, "role": role})
        request = urllib.request.Request("http://127.0.0.1:8080/api/v1/auth/login", data=json.dumps({"username": username, "password": password}).encode(), headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request) as response:
            tokens[role] = json.load(response)["data"]["token"]
    def check(label, token, method, endpoint, wanted, body=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request("http://127.0.0.1:8080/api/v1/" + endpoint, method=method,
                                         data=json.dumps(body).encode() if body is not None else None, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                status = response.status
                response.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            exc.read()
        assert status in wanted, label + " unexpected status " + str(status)
        return {"actor": label, "method": method, "endpoint": endpoint, "status": status, "expected": wanted}
    observations = []
    current = api("config")["version"]["version"]
    p4 = configuration(source, "P4")
    for _ in range(3):
        for endpoint in ("sessions?page_size=20", "security/events?limit=20", "request-gate/evidence?limit=20"):
            observations.append(check("ANONYMOUS", "", "GET", endpoint, [401]))
            for role, token in tokens.items():
                observations.append(check(role, token, "GET", endpoint, [200]))
        for role in ("VIEWER", "OPERATOR"):
            for endpoint in ("config/candidate", "policies/commit", "policies/rollback"):
                observations.append(check(role, tokens[role], "PUT" if endpoint == "config/candidate" else "POST", endpoint, [403], p4 if endpoint == "config/candidate" else {}))
        observations.append(check("VIEWER", tokens["VIEWER"], "DELETE", "sessions/nonexistent-fixture", [403]))
        observations.append(check("OPERATOR", tokens["OPERATOR"], "DELETE", "sessions/nonexistent-fixture", [400, 404]))
        observations.append(check("ADMIN", tokens["ADMIN"], "PUT", "config/candidate", [200], p4))
        assert api("config")["version"]["version"] == current, "Unauthorized commit changed Running"
    save(output / "summary.json", {"status": "PASS", "observations": observations, "running_version": current,
                                   "scope": "Role authorization subset; TTL, real revoke and UI mutations tested separately. Credentials omitted."})
    print(json.dumps({"roles": "PASS", "checks": len(observations), "output": str(output)}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("faults", "roles", "recover"))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--remote-root", type=Path, required=True)
    args = parser.parse_args()
    if args.action == "faults":
        faults(args.source, args.remote_root)
    elif args.action == "recover":
        recover(args.source)
    else:
        roles(args.source)
