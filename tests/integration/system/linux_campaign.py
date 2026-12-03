"""Run registered Linux checks on the disposable campaign VM, with receipts."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import select
import shlex
import sys
import time

import paramiko

from campaign import digest, utc, write_json


def connect(root, host, password):
    receipt = Path(root) / "inventory/before/ssh-host-key.json"
    expected = json.loads(receipt.read_text(encoding="utf-8"))
    if expected["host"] != host:
        raise RuntimeError("Host does not match registered inventory")
    class Pinned(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):
            if hashlib.sha256(key.asbytes()).hexdigest() != expected["sha256_hex"]:
                raise paramiko.SSHException("Campaign VM host key mismatch")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(Pinned())
    client.connect(host, username="huy", password=password, allow_agent=False,
                   look_for_keys=False, timeout=15, auth_timeout=15)
    client.get_transport().set_keepalive(15)
    return client


def command(client, password, root, name, command, timeout=1800):
    path = Path(root) / "commands" / name
    path.mkdir(parents=True, exist_ok=False)
    receipt = {"command": command, "started_utc": utc(), "status": "RUNNING",
               "clock_start_monotonic_ns": time.monotonic_ns(), "timeout_seconds": timeout}
    write_json(path / "receipt.json", receipt)
    wrapped = "sudo -S -p '' -- timeout --signal=TERM --kill-after=15s " + str(timeout) + "s sh -c " + shlex.quote(command)
    channel = client.get_transport().open_session()
    channel.exec_command(wrapped)
    channel.sendall(password + "\n")
    channel.shutdown_write()
    started = last = time.monotonic()
    total = 0
    with (path / "stdout.log").open("wb") as out, (path / "stderr.log").open("wb") as err:
        while True:
            if channel.recv_ready():
                data = channel.recv(65536)
                total += len(data)
                out.write(data)
                out.flush()
            if channel.recv_stderr_ready():
                err.write(channel.recv_stderr(65536))
                err.flush()
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            if time.monotonic() - started > timeout + 45:
                receipt["transport_timeout"] = True
                channel.close()
                break
            if time.monotonic() - last >= 30:
                print(json.dumps({"command": name, "status": "RUNNING", "stdout_bytes": total,
                                  "elapsed_seconds": round(time.monotonic() - started)}), flush=True)
                last = time.monotonic()
            select.select([channel], [], [], 0.2)
    code = channel.recv_exit_status() if channel.exit_status_ready() else None
    receipt.update(finished_utc=utc(), exit_code=code, status="PASS" if code == 0 else "FAIL",
                   clock_end_monotonic_ns=time.monotonic_ns(), stdout_sha256=digest(path / "stdout.log"),
                   stderr_sha256=digest(path / "stderr.log"))
    write_json(path / "receipt.json", receipt)
    print(json.dumps({"command": name, "status": receipt["status"], "exit_code": code}), flush=True)
    return code


def stage(client, password, root, remote, host):
    root = Path(root)
    sftp = client.open_sftp()
    try:
        try:
            sftp.stat(remote)
        except FileNotFoundError:
            sftp.mkdir(remote, mode=0o700)
        else:
            raise RuntimeError("Remote staging path already exists; use a new attempt")
        for local, name in ((root / "sources/B.tar.gz", "B.tar.gz"),
                            (root / "sources/B-file-manifest.sha256", "B-file-manifest.sha256"),
                            (root / "sources/A-original.tar", "A-original.tar"),
                            (root / "sources/identity.json", "source-identity.json")):
            sftp.put(str(local), remote + "/" + name)
        expected = digest(root / "sources/B.tar.gz")
        cmd = ("set -eu; cd " + shlex.quote(remote) + "; printf '%s  %s\\n' " + expected + " B.tar.gz | sha256sum -c -; "
               "tar -xzf B.tar.gz; mkdir A-original; tar -xf A-original.tar -C A-original; "
               "cd B; sha256sum -c ../B-file-manifest.sha256; chown -R huy:huy " + shlex.quote(remote))
        code = command(client, password, root, "linux-stage-verify", cmd, timeout=180)
        if code:
            raise RuntimeError("Remote archive/source verification failed")
        write_json(root / "linux-stage.json", {"host": host, "remote_root": remote, "time_utc": utc(),
                                                "B_archive_sha256": expected, "B_manifest_sha256": digest(root / "sources/B-file-manifest.sha256")})
    finally:
        sftp.close()


def main(args):
    root = args.root.resolve()
    password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise RuntimeError("Read credential from stdin")
    client = connect(root, args.host, password)
    if root.parent.name != "attempts" or not root.name.isdigit():
        raise RuntimeError("Use a numbered campaign source attempt")
    remote = "/home/huy/" + root.parents[1].name + "-attempt" + root.name
    try:
        if args.action == "stage":
            stage(client, password, root, remote, args.host)
            return
        record = json.loads((root / "linux-stage.json").read_text())
        if record["host"] != args.host:
            raise RuntimeError("Staged target mismatch")
        remote = record["remote_root"]
        if args.action == "status":
            sftp = client.open_sftp()
            try:
                with sftp.open("/var/lib/ngfw-system-lab/latest-smoke.json") as f:
                    state = json.load(f)
                output = state["output"]
                if not output.startswith("/var/lib/ngfw-system-lab/smoke-"):
                    raise RuntimeError("Unexpected status path")
                try:
                    with sftp.open(output + "/subcase-results.json") as f:
                        cases = json.load(f)
                    state["completed_subcases"] = len(cases)
                    state["verified_m4_requests"] = sum(c["requests"] for c in cases)
                except FileNotFoundError:
                    state["completed_subcases"] = 0
                print(json.dumps(state), flush=True)
            finally:
                sftp.close()
            return
        if args.action == 'fetch-archive':
            import shutil
            from evidence_archive import unpack
            archive = root / 'harness' / ('fetch-archive-' + str(args.attempt))
            archive.mkdir(parents=True, exist_ok=False)
            helper = Path(__file__).with_name('evidence_archive.py')
            shutil.copyfile(helper, archive / helper.name)
            target = remote + '/harness/evidence_archive.py'
            with client.open_sftp() as sftp:
                sftp.put(str(helper), target)
            name = 'evidence-export-' + str(args.attempt)
            code = command(client, password, root, name,
                           'python3 ' + shlex.quote(target) + ' --remote-root ' + shlex.quote(remote), timeout=300)
            if code:
                raise RuntimeError('Public evidence export failed')
            receipt = json.loads((root / 'commands' / name / 'stdout.log').read_text().strip().splitlines()[-1])
            download = archive / 'public.tar.gz'
            with client.open_sftp() as sftp:
                sftp.get(receipt['archive'], str(download))
            output = root / 'native-evidence' / ('attempt-' + str(args.attempt))
            proof = unpack(download, output, receipt['archive_sha256'])
            if len(proof['files']) != receipt['files']:
                raise RuntimeError('Export/copy file count mismatch')
            write_json(archive / 'remote-receipt.json', receipt)
            print(json.dumps({'fetch': 'PASS', 'files': len(proof['files']), 'destination': str(output),
                              'archive_sha256': receipt['archive_sha256']}), flush=True)
            return
        if args.action == "fetch":
            import stat
            output = root / "native-evidence" / ("attempt-" + str(args.attempt))
            output.mkdir(parents=True, exist_ok=False)
            sftp = client.open_sftp()
            records = []
            def download(remote_path, local_path):
                entry = sftp.stat(remote_path)
                if stat.S_ISDIR(entry.st_mode):
                    local_path.mkdir(parents=True, exist_ok=True)
                    for item in sftp.listdir_attr(remote_path):
                        if stat.S_ISLNK(item.st_mode):
                            raise RuntimeError("Refuse evidence symlink")
                        download(remote_path + "/" + item.filename, local_path / item.filename)
                elif stat.S_ISREG(entry.st_mode):
                    local_path.parent.mkdir(parents=True, exist_ok=True)
                    sftp.get(remote_path, str(local_path))
                    records.append({"remote": remote_path, "local": str(local_path.relative_to(output)), "bytes": entry.st_size, "sha256": digest(local_path)})
            try:
                for item in sftp.listdir_attr("/var/lib/ngfw-system-lab"):
                    if item.filename.startswith(("smoke-", "readback-", "origin-", "permissions-", "faults-", "roles-", "recovery-", "boot-", "regression-", "activation-", "upgrade-", "matrix-", "sampling-", "tls-fixture-", "transitions-")) or item.filename.endswith(".json"):
                        download("/var/lib/ngfw-system-lab/" + item.filename, output / item.filename)
                for name in ("probe-m3", "probe-m4", "probe-m4-tproxy", "privileged-network", "m4-live"):
                    try:
                        sftp.stat(remote + "/" + name)
                    except FileNotFoundError:
                        continue
                    download(remote + "/" + name, output / name)
            finally:
                sftp.close()
            for offset in range(0, len(records), 64):
                batch = records[offset:offset + 64]
                _, stdout, stderr = client.exec_command("sha256sum -- " + " ".join(shlex.quote(row["remote"]) for row in batch))
                hashes = stdout.read().decode().splitlines()
                if stdout.channel.recv_exit_status() or len(hashes) != len(batch):
                    raise RuntimeError("Remote evidence checksum batch failed")
                for row, line in zip(batch, hashes):
                    if line.split()[0] != row["sha256"]:
                        raise RuntimeError("Copied evidence checksum mismatch: " + row["remote"])
                    row["remote_sha256_verified"] = True
            write_json(output / "copy-verification.json", {"status": "PASS", "time_utc": utc(), "files": records})
            print(json.dumps({"fetch": "PASS", "files": len(records), "destination": str(output)}), flush=True)
            return
        if args.action.startswith(("native-", "component-")):
            import os
            harness = remote + "/harness"
            sftp = client.open_sftp()
            try:
                try:
                    sftp.mkdir(harness, mode=0o700)
                except OSError:
                    sftp.stat(harness)
                identity_path = root / "sources/identity.json"
                identity = json.loads(identity_path.read_text(encoding="utf-8"))
                if digest(root / "sources/B-file-manifest.sha256") != identity["B"]["source_tree_sha256"]:
                    raise RuntimeError("Local source manifest no longer matches identity")
                remote_identity = remote + "/source-identity.json"
                try:
                    with sftp.open(remote_identity) as f:
                        if json.load(f) != identity:
                            raise RuntimeError("Remote source identity mismatch")
                except FileNotFoundError:
                    sftp.put(str(identity_path), remote_identity)
                script = Path(__file__).with_name("native_lab.py")
                archive = root / "harness" / (args.action + "-" + str(args.attempt))
                archive.mkdir(parents=True, exist_ok=False)
                import shutil
                shutil.copy2(script, archive / script.name)
                sftp.put(str(script), harness + "/native_lab.py")
                for extra in ("h2client.go", "native_cases.py", "component_checks.py", "native_controls.py", "native_activation.py", "m4_extended_driver.py", "candidate_deploy.py", "resource_sampler.py", "native_matrix.py", "tls_fixture.py", "native_peer.py", "native_activation_cycles.py", "native_cutover.py", "sensor_config_update.py", "native_cross_faults.py"):
                    local = Path(__file__).with_name(extra)
                    if local.exists():
                        shutil.copy2(local, archive / extra)
                        sftp.put(str(local), harness + "/" + extra)
            finally:
                sftp.close()
            name = "linux-" + args.action + ("-attempt-" + str(args.attempt) if args.attempt > 1 else "")
            write_json(root / (name + "-driver.json"), {"sha256": digest(script), "remote_path": harness + "/native_lab.py", "time_utc": utc()})
            driver = "native_cases.py" if args.action in ("native-faults", "native-roles", "native-recover") else "native_lab.py"
            if args.action == "native-activation":
                driver = "native_activation.py"
            if args.action == "native-update":
                driver = "candidate_deploy.py"
            if args.action == "native-matrix":
                driver = "native_matrix.py"
            if args.action == "native-renew-tls":
                driver = "tls_fixture.py"
            if args.action == "native-transitions":
                driver = "native_activation_cycles.py"
            if args.action == 'native-cutover':
                driver = 'native_cutover.py'
            if args.action == 'native-sensor-update':
                driver = 'sensor_config_update.py'
            if args.action == 'native-cross-faults':
                driver = 'native_cross_faults.py'
            argv = "python3 " + shlex.quote(harness + "/" + driver) + " " + args.action.removeprefix("native-") + " --source " + shlex.quote(remote + "/B") + " --remote-root " + shlex.quote(remote)
            if args.action in ("native-activation", "native-update", "native-matrix", "native-renew-tls", "native-transitions", "native-cutover", "native-sensor-update", "native-cross-faults"):
                argv = "python3 " + shlex.quote(harness + "/" + driver) + " --source " + shlex.quote(remote + "/B") + " --remote-root " + shlex.quote(remote)
            if args.action.startswith("component-"):
                argv = "python3 " + shlex.quote(harness + "/component_checks.py") + " --suite " + args.action.removeprefix("component-") + " --source " + shlex.quote(remote + "/B") + " --remote-root " + shlex.quote(remote)
            code = command(client, password, root, name, argv)
            sys.exit(0 if code == 0 else 1)
        env = "env GOMAXPROCS=2 GOMEMLIMIT=256MiB GOCACHE=/home/huy/.cache/go-build GOMODCACHE=/home/huy/go/pkg/mod TMPDIR=/tmp/ngfw-stest"
        base = "set -eu; mkdir -p /tmp/ngfw-stest; cd " + shlex.quote(remote + "/B") + "; "
        suites = {
            "unit": base + env + " go test -p 1 -json ./...",
            "build-release": base + "mkdir -p ../binaries/B-native ../binaries/B; " + "; ".join(
                env + " CGO_ENABLED=0 go build -p 1 -trimpath " + ("-ldflags='-s -w' " if name != "ngfw-proxy" else "")
                + "-o ../binaries/B-native/" + name + " ./cmd/" + name
                for name in ("ngfw-engine", "ngfw-api", "ngfw-proxy"))
                + "; " + "; ".join(env + " CGO_ENABLED=0 go build -p 1 -trimpath -o ../binaries/B/" + name + " ./tests/integration/m4/" + package
                                   for name, package in (("m4-bench", "bench"), ("m4-extended-client", "extended-client")))
                + "; mkdir -p ../harness; " + env + " CGO_ENABLED=0 go build -p 1 -trimpath -o ../harness/h2client ./tests/integration/system/h2client.go"
                + "; chown huy:huy ../harness"
                + "; sha256sum ../binaries/B-native/* ../binaries/B/*; for f in ../binaries/B-native/*; do go version -m \"$f\"; done",
            "runtime-race": base + env + " go test -p 1 -race -count=1 -json ./internal/runtimemetrics ./internal/inspection/requestworker",
            "shutdown-repeat": base + env + " go test -p 1 -race -count=100 -run TestShutdownKeepsBusyArtifactsUntilSessionCloseCompletes -json ./internal/inspection/requestworker",
            "vet": base + env + " go vet -p 1 ./...",
            "race": base + env + " go test -p 1 -race -json ./internal/session ./internal/engineipc ./internal/gateipc ./internal/proxy ./internal/inspection/requestworker ./internal/inspection/sensor",
            "engine-race": base + env + " go test -p 1 -race -json ./internal/engine",
            "build": base + "mkdir -p ../binaries/B; " + "; ".join(env + " CGO_ENABLED=0 go build -p 1 -trimpath -o ../binaries/B/" + name + " ./cmd/" + name for name in ("ngfw-engine", "ngfw-api", "ngfw-proxy")) + "; sha256sum ../binaries/B/*",
            "probe": base + "bash tests/integration/m3/probe-capabilities.sh --isolated --evidence-dir ../probe-m3; bash tests/integration/m4/probe-capabilities.sh --evidence-dir ../probe-m4",
            "tproxy-probe": base + "bash tests/integration/m4/probe-capabilities.sh --mechanism tproxy --evidence-dir ../probe-m4-tproxy",
            "privileged": base + "unshare --net sh -c " + shlex.quote(
                "set -eu; ip link set lo up; " + env +
                " NGFW_NFT_NETNS_TEST=1 NGFW_NETWORK_NETNS_TEST=1 NGFW_CONNTRACK_DELETE_TEST=1 NGFW_CONNTRACK_REPLY_TEST=1 NGFW_CONNTRACK_OVERFLOW_TEST=1"
                " NGFW_NETWORK_EVIDENCE_DIR=" + remote + "/privileged-network go test -p 1 -json ./internal/dataplane ./internal/conntrack"),
            "m4-live": base + env + " NGFW_M4_LIVE=1 NGFW_M4_WORKER_CONFIG=/etc/ngfw/request-gate/suricata.yaml NGFW_M4_REPORT_DIR=" + remote + "/m4-live go test -p 1 -count=1 -json ./internal/inspection/requestworker",
            "build-baseline": "set -eu; cd " + shlex.quote(remote + "/A-original") + "; mkdir -p ../binaries/A ../binaries/B-native; "
                              + "; ".join(env + " CGO_ENABLED=0 go build -p 1 -trimpath " + ("-ldflags='-s -w' " if name != "ngfw-proxy" else "")
                                           + "-o ../binaries/A/" + name + " ./cmd/" + name for name in ("ngfw-engine", "ngfw-api", "ngfw-proxy"))
                              + "; cp /usr/local/lib/ngfw/ngfw-engine /usr/local/lib/ngfw/ngfw-api /usr/local/lib/ngfw/ngfw-proxy ../binaries/B-native/; sha256sum ../binaries/A/* ../binaries/B-native/*; "
                              + "for f in ../binaries/A/* ../binaries/B-native/*; do go version -m \"$f\"; done",
        }
        selected = ("vet", "build", "race", "probe") if args.action == "remaining-g1" else (args.action,)
        if args.action == "remaining-g1":
            prerequisite = json.loads((root / "commands/linux-unit/receipt.json").read_text())
            if prerequisite["status"] != "PASS":
                raise RuntimeError("Linux unit gate has not passed")
        for suite in selected:
            code = command(client, password, root, "linux-" + suite + ("-attempt-" + str(args.attempt) if args.attempt > 1 else ""), suites[suite])
            if code != 0:
                sys.exit(1)
    finally:
        client.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("stage", "unit", "vet", "race", "runtime-race", "shutdown-repeat", "engine-race", "build", "build-release", "build-baseline", "probe", "remaining-g1", "privileged", "m4-live", "tproxy-probe", "native-deploy", "native-update", "native-matrix", "native-renew-tls", "native-transitions", "native-cutover", "native-sensor-update", "native-cross-faults", "native-smoke", "native-collect", "native-permissions", "native-reset-origins", "native-faults", "native-roles", "native-recover", "native-activation", "component-m3", "component-m4-functional", "component-m4-resource", "component-m4-extended", "component-m4-control", "component-m4-tls", "fetch", "fetch-archive", "status"))
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--host", default="192.168.100.253")
    parser.add_argument("--attempt", type=int, default=1)
    args = parser.parse_args()
    main(args)
