"""Verify M4 inbound TLS in three disposable Linux network namespaces."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time


FRONT_NAME = "published.example.test"
ORIGIN_NAME = "origin.example.test"
PUBLIC_IP = "192.0.2.2"
ORIGIN_IP = "10.20.0.10"
PUBLIC_PORT = 8443
ORIGIN_PORT = 443
MARKER_PATH = "/glossary?words=UNION-and-SELECT"


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=15).stdout


def create_pair(root, ref, hostname):
    port = root / ref
    ca = root / (ref + ".ca.crt")
    ca_key = root / (ref + ".ca.key")
    key = port.with_suffix(".key")
    command("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca), "-days", "2",
            "-subj", "/CN=" + ref + " lab issuer",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    csr = port.with_suffix(".csr")
    command("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(csr), "-subj", "/CN=" + hostname)
    key.chmod(0o600)
    ext = port.with_suffix(".ext")
    ext.write_text("subjectAltName=DNS:" + hostname + "\nextendedKeyUsage=serverAuth\n", encoding="ascii")
    command("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca),
            "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(port.with_suffix(".crt")),
            "-days", "1", "-extfile", str(ext))


def config():
    return {
        "interfaces": [
            {"id": "wan0", "name": "WAN", "system_name": "fw-wan", "zone_id": "wan",
             "mode": "L3", "ipv4_addresses": ["192.0.2.2/24"], "admin_state": True, "mtu": 1500},
            {"id": "dmz0", "name": "DMZ", "system_name": "fw-dmz", "zone_id": "dmz",
             "mode": "L3", "ipv4_addresses": ["10.20.0.1/24"], "admin_state": True, "mtu": 1500},
        ],
        "zones": [{"id": "wan", "name": "WAN"}, {"id": "dmz", "name": "DMZ"}],
        "nat_rules": [
            {"id": "publish", "name": "Publish HTTPS", "type": "DNAT", "source_zone": "wan",
             "destination_zone": "dmz", "destination_network": PUBLIC_IP + "/32", "protocol": "tcp",
             "original_port": PUBLIC_PORT, "translated_address": ORIGIN_IP,
             "translated_port": ORIGIN_PORT, "priority": 1, "enabled": True},
        ],
        "policies": [
            {"id": "inspect-inbound", "name": "Inspect inbound HTTPS", "priority": 1,
             "source_zones": ["wan"], "destination_zones": ["dmz"], "services": ["tcp:443"],
             "destination_addresses": [ORIGIN_IP + "/32"], "security_profile_id": "inbound",
             "action": "ALLOW", "scope": "SESSION", "enabled": True},
        ],
        "security_profiles": [{
            "id": "inbound", "name": "Inbound TLS", "tls_mode": "DECRYPT",
            "request_gate": {
                "enabled": True, "fail_mode": "CLOSE", "oversize_action": "BLOCK",
                "unsupported_encoding_action": "BLOCK", "inbound_certificate_ref": "frontend",
                "inbound_server_name": FRONT_NAME, "upstream_server_name": ORIGIN_NAME,
                "upstream_ca_ref": "backend",
            },
        }],
        "request_gate": {"enabled": True, "worker_count": 1},
        "max_sessions": 5000,
        "max_events_queue": 1000,
        "max_http_body_inspection": 65536,
        "max_http_header_size": 32768,
        "max_url_length": 8192,
        "max_ml_input_length": 65536,
        "ml_timeout_millis": 200,
        "request_inspection_timeout_millis": 2000,
        "default_deny": True,
    }


ORIGIN = """
import http.server,json,pathlib,ssl,sys
root=pathlib.Path(sys.argv[1])
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with (root/'access.jsonl').open('a') as out:
            print(json.dumps({'path':self.path,'host':self.headers['Host'],'tls':self.connection.version()}),file=out)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'origin-ok')
server=http.server.ThreadingHTTPServer(('10.20.0.10',443),Handler)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(root/'backend.crt',root/'backend.key')
server.socket=ctx.wrap_socket(server.socket,server_side=True)
(root/'origin.ready').touch()
server.serve_forever()
"""

CLIENT = """
import hashlib,http.client,json,socket,ssl,sys
ca,name,host,path=sys.argv[1:]
ctx=ssl.create_default_context(cafile=ca)
try:
    with socket.create_connection(('192.0.2.2',8443),5) as raw:
        with ctx.wrap_socket(raw,server_hostname=name) as tls:
            fp=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            tls.sendall(('GET '+path+' HTTP/1.1\\r\\nHost: '+host+'\\r\\nConnection: close\\r\\n\\r\\n').encode())
            response=http.client.HTTPResponse(tls)
            response.begin()
            print(json.dumps({'status':response.status,'body':response.read().decode(),
                              'tls':tls.version(),'certificate_sha256':fp}))
except OSError as exc:
    print(json.dumps({'error':type(exc).__name__,'message':str(exc)}))
"""


def exercise(bin_dir, worker_config):
    namespaces, processes = [], []
    report = {}
    suffix = secrets.token_hex(3)
    wan, router, dmz = ("m4i-" + name + "-" + suffix for name in ("wan", "fw", "dmz"))

    def in_ns(namespace, *argv):
        return command("ip", "netns", "exec", namespace, *argv)

    def start(namespace, label, argv, env, root):
        with (root / (label + ".log")).open("wb") as log:
            process = subprocess.Popen(["ip", "netns", "exec", namespace, *argv], env=env,
                                       stdout=log, stderr=log, stdin=subprocess.DEVNULL)
        processes.append(process)

    with tempfile.TemporaryDirectory(prefix="m4i-") as work:
        root = Path(work)
        try:
            for namespace in (wan, router, dmz):
                command("ip", "netns", "add", namespace)
                namespaces.append(namespace)
                command("ip", "-n", namespace, "link", "set", "lo", "up")
            for peer, name, local, address in (
                (wan, "fw-wan", "w", "192.0.2.1/24"),
                (dmz, "fw-dmz", "d", "10.20.0.10/24"),
            ):
                endpoint, firewall = local + suffix, "f" + local + suffix
                command("ip", "link", "add", endpoint, "netns", peer, "type", "veth",
                        "peer", "name", firewall, "netns", router)
                command("ip", "-n", router, "link", "set", firewall, "name", name)
                command("ip", "-n", peer, "addr", "add", address, "dev", endpoint)
                command("ip", "-n", peer, "link", "set", endpoint, "up")
            command("ip", "-n", dmz, "route", "add", "default", "via", "10.20.0.1")
            create_pair(root, "frontend", FRONT_NAME)
            create_pair(root, "backend", ORIGIN_NAME)
            pem = (root / "frontend.crt").read_text(encoding="ascii")
            frontend_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
            candidate = config()
            initial = copy.deepcopy(candidate)
            initial.pop("request_gate")
            initial["security_profiles"] = []
            initial["policies"][0].pop("security_profile_id")
            (root / "config.json").write_text(json.dumps(initial), encoding="utf8")
            token = secrets.token_hex(24)
            env = {**os.environ, "NGFW_CONFIG": str(root / "config.json"),
                   "NGFW_STATE_DIR": str(root / "state"), "NGFW_REQUEST_GATE_SOCKET": str(root / "gate.sock"),
                   "NGFW_ENGINE_SOCKET": str(root / "engine.sock"),
                   "NGFW_PROXY_INBOUND_TLS_ROOT": str(root), "NGFW_REQUEST_WORKER_ROOT": str(root / "jobs"),
                   "NGFW_REQUEST_WORKER_CONFIG": str(worker_config), "NGFW_M5_ROUTING": "0",
                   "NGFW_PROXY_CA_CERT": str(root / "unused.crt"), "NGFW_PROXY_CA_KEY": str(root / "unused.key"),
                   "NGFW_PROXY_UPSTREAM_CA": "", "NGFW_API_ADDR": "127.0.0.1:8080", "NGFW_API_TOKEN": token}
            for label in ("ngfw-engine", "ngfw-proxy", "ngfw-api"):
                start(router, label, [str(bin_dir / label)], env, root)
            start(dmz, "origin", [sys.executable, "-c", ORIGIN, str(root)], env, root)

            def api(path, method="GET", payload=None):
                args = ["curl", "-sS", "--max-time", "12", "-X", method,
                        "-H", "Authorization: Bearer " + token]
                if payload is not None:
                    args += ["-H", "Content-Type: application/json", "--data-binary", json.dumps(payload)]
                response = json.loads(in_ns(router, *args, "http://127.0.0.1:8080/api/v1/" + path))
                if not response.get("success"):
                    raise RuntimeError(path + ": " + json.dumps(response))
                return response["data"]

            for _ in range(35):
                if any(process.poll() is not None for process in processes):
                    raise RuntimeError("isolated lab process exited during startup")
                try:
                    baseline = api("config")
                    if (root / "engine.sock").exists():
                        break
                except (subprocess.CalledProcessError, RuntimeError):
                    pass
                time.sleep(0.3)
            else:
                raise RuntimeError("isolated API did not become ready")
            api("config/candidate", "PUT", candidate)
            report["commit"] = api("policies/commit", "POST", {
                "expected_version": baseline["version"]["version"], "comment": "Inbound TLS lab",
            })

            def await_health():
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if any(process.poll() is not None for process in processes):
                        raise RuntimeError("isolated lab process exited")
                    try:
                        health = api("request-gate/health")
                        if (health["status"] == "healthy" and health["workers_total"] == 1
                                and not health["ca_loaded"] and (root / "origin.ready").exists()):
                            return health
                    except subprocess.CalledProcessError:
                        pass
                    time.sleep(0.3)
                raise RuntimeError("isolated engine/proxy did not become healthy")

            def fetch(path, ca="frontend", name=FRONT_NAME, host=FRONT_NAME):
                return json.loads(in_ns(wan, sys.executable, "-c", CLIENT,
                                        str(root / (ca + ".ca.crt")), name, host, path))

            report["health"] = await_health()
            report["frontend_sha256"] = frontend_fingerprint
            for label, ca, name, host, path in (
                ("allow", "frontend", FRONT_NAME, FRONT_NAME, "/clean"),
                ("block", "frontend", FRONT_NAME, FRONT_NAME, MARKER_PATH),
                ("wrong_host", "frontend", FRONT_NAME, ORIGIN_NAME, "/bad-host"),
                ("wrong_sni", "frontend", ORIGIN_NAME, ORIGIN_NAME, "/bad-sni"),
                ("wrong_issuer", "backend", FRONT_NAME, FRONT_NAME, "/bad-issuer"),
            ):
                report[label] = fetch(path, ca, name, host)
            access_log = root / "access.jsonl"
            report["origin"] = [json.loads(line) for line in access_log.read_text().splitlines()] if access_log.exists() else []
            report["events"] = api("request-gate/evidence")["items"]
            assert report["allow"]["status"] == 200 and report["allow"]["body"] == "origin-ok", report["allow"]
            assert report["block"]["status"] == 403, report["block"]
            assert report["wrong_host"]["status"] == 421, report["wrong_host"]
            assert "error" in report["wrong_sni"] and report["wrong_issuer"].get("error") == "SSLCertVerificationError"
            assert all(report[k]["certificate_sha256"] == frontend_fingerprint for k in ("allow", "block"))
            assert [item["path"] for item in report["origin"]] == ["/clean"], report["origin"]
            verdicts = {item["context"]["path"]: item["decision"]["verdict"] for item in report["events"]}
            assert verdicts == {"/clean": "ALLOW", "/glossary": "BLOCK"}, verdicts

            version = report["commit"]["version"]
            missing = copy.deepcopy(candidate)
            missing["security_profiles"][0]["request_gate"]["inbound_certificate_ref"] = "missing"
            api("config/candidate", "PUT", missing)
            try:
                api("policies/commit", "POST", {"expected_version": version})
            except RuntimeError as exc:
                report["missing_certificate"] = str(exc)
                assert "GATE_INBOUND_CERTIFICATE_UNAVAILABLE" in str(exc)
            else:
                raise AssertionError("commit succeeded with missing certificate")
            assert api("config")["version"]["version"] == version
            await_health()
            report["after_failed_commit"] = fetch("/after-failed-commit")
            assert report["after_failed_commit"]["status"] == 200

            untrusted = copy.deepcopy(candidate)
            untrusted["security_profiles"][0]["request_gate"]["upstream_ca_ref"] = "frontend"
            api("config/candidate", "PUT", untrusted)
            bad_version = api("policies/commit", "POST", {"expected_version": version})
            await_health()
            report["wrong_backend_ca"] = fetch("/wrong-backend-ca")
            assert report["wrong_backend_ca"]["status"] == 502, report["wrong_backend_ca"]
            wrong_backend = [event for event in api("request-gate/evidence")["items"]
                             if event["context"]["path"] == "/wrong-backend-ca"]
            assert len(wrong_backend) == 1
            report["wrong_backend_ca_event"] = wrong_backend[0]
            assert wrong_backend[0]["forward"]["reason_code"] == "TLS_UPSTREAM_VERIFY_FAILED"
            report["rollback"] = api("policies/rollback", "POST", {"expected_version": bad_version["version"]})
            await_health()
            report["after_rollback"] = fetch("/after-rollback")
            assert report["after_rollback"]["status"] == 200
            report["origin_after"] = [json.loads(line) for line in access_log.read_text().splitlines()]
            assert [item["path"] for item in report["origin_after"]] == ["/clean", "/after-failed-commit", "/after-rollback"]
            report["passed"] = True
        except Exception as exc:
            report["passed"] = False
            report["error"] = str(exc)
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=7)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            for namespace in reversed(namespaces):
                command("ip", "netns", "del", namespace)
            report["logs"] = {p.stem: p.read_text(errors="replace")[-4000:] for p in root.glob("*.log")}
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("bin_dir", type=Path)
    parser.add_argument("--worker-config", type=Path, default=Path("/etc/ngfw/request-gate/suricata.yaml"))
    args = parser.parse_args()
    result = exercise(args.bin_dir.resolve(), args.worker_config)
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["passed"] else 1)
