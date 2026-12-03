"""Evidence-first M1--M4 campaign controller (host-side, no implicit deployment).

The controller stores immutable source exports, command receipts and a case
ledger. Functional Linux scenarios are registered and executed separately;
passing a command never promotes an entire SYS group to PASS automatically.
"""
from __future__ import annotations

import argparse
import csv
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import time
from datetime import datetime, timezone

REPO = Path(__file__).resolve().parents[3]
DOCS = Path("D:/KLTN/docs")
OLD_REF = "backup/pre-m2-20261129"


def utc():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def git(*args):
    return subprocess.check_output(["git", "-C", str(REPO), *args])


def run_command(root, name, argv, cwd=None, env=None, timeout=1800):
    folder = Path(root) / "commands" / name
    folder.mkdir(parents=True, exist_ok=False)
    receipt = {"name": name, "argv": argv, "cwd": str(cwd or REPO),
               "started_utc": utc(), "started_monotonic_ns": time.monotonic_ns(),
               "status": "RUNNING"}
    write_json(folder / "receipt.json", receipt)
    code = None
    with (folder / "stdout.log").open("wb") as out, (folder / "stderr.log").open("wb") as err:
        try:
            process = subprocess.Popen(argv, cwd=cwd or REPO, env=env, stdout=out, stderr=err)
            try:
                code = process.wait(timeout=timeout)
                receipt["status"] = "PASS" if code == 0 else "FAIL"
            except subprocess.TimeoutExpired:
                # Terminate only the process tree created by this receipt.
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], stdout=err, stderr=err)
                else:
                    process.terminate()
                process.wait(timeout=30)
                receipt["status"] = "TIMEOUT"
        except OSError as exc:
            receipt["status"] = "INVALID"
            receipt["error"] = str(exc)
    receipt.update(exit_code=code, finished_utc=utc(), finished_monotonic_ns=time.monotonic_ns(),
                   stdout_sha256=digest(folder / "stdout.log"), stderr_sha256=digest(folder / "stderr.log"))
    write_json(folder / "receipt.json", receipt)
    print(json.dumps({"command": name, "status": receipt["status"], "exit_code": code}), flush=True)
    return receipt


def host_probe(root=None):
    info = {"time_utc": utc(), "python": sys.version, "platform": platform.platform(),
            "tools": {name: shutil.which(name) for name in ("go", "git", "npm", "node", "ssh", "vmrun", "VBoxManage")},
            "python_modules": {name: importlib.util.find_spec(name) is not None for name in ("paramiko", "playwright", "psutil", "numpy")}}
    if os.name == "nt":
        class MemoryStatus(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong),
                        *[(field, ctypes.c_ulonglong) for field in ("total_phys", "avail_phys", "total_page", "avail_page", "total_virtual", "avail_virtual", "avail_extended")]]
        state = MemoryStatus()
        state.length = ctypes.sizeof(state)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(state)):
            info["memory"] = {name: getattr(state, name) for name in ("load", "total_phys", "avail_phys", "total_page", "avail_page")}
    if info["python_modules"]["psutil"]:
        import psutil
        info["relevant_processes"] = []
        for process in psutil.process_iter(["pid", "name", "cmdline", "memory_info"]):
            try:
                if any(token in (process.info["name"] or "").lower() for token in ("vmware", "virtualbox", "go.exe", "python")):
                    row = {k: v for k, v in process.info.items() if k != "memory_info"}
                    row["rss_bytes"] = process.info["memory_info"].rss
                    info["relevant_processes"].append(row)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    info["disks"] = {str(drive): dict(zip(("total", "used", "free"), shutil.disk_usage(drive))) for drive in ("C:/", "D:/") if Path(drive).exists()}
    vmrun = Path("C:/Program Files (x86)/VMware/VMware Workstation/vmrun.exe")
    info["vmrun_installed"] = vmrun.exists()
    for row in info.get("relevant_processes", []):
        for value in row.get("cmdline") or []:
            if value.lower().endswith(".vmx") and Path(value).exists():
                info["vmx"] = value
                info["vmx_resource_settings"] = [line for line in Path(value).read_text(encoding="utf-8").splitlines()
                                                 if line.split("=", 1)[0].strip() in {"memsize", "numvcpus", "virtualHW.version", "scsi0:0.fileName", "nvme0:0.fileName"}]
                if vmrun.exists():
                    result = subprocess.run([str(vmrun), "listSnapshots", value], capture_output=True, text=True, timeout=20)
                    info["snapshots"] = {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
    if root:
        write_json(Path(root) / "inventory/host.json", info)
    print(json.dumps(info, indent=2), flush=True)


def progress(root):
    root = Path(root)
    for folder in sorted((root / "commands").glob("*")):
        receipt = json.loads((folder / "receipt.json").read_text(encoding="utf-8"))
        row = {"command": folder.name, "status": receipt["status"]}
        if folder.name.startswith("go-test-windows") or folder.name in {"linux-unit", "linux-race"}:
            events = []
            for line in (folder / "stdout.log").read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    event = json.loads(line)
                    if event.get("Action") in {"pass", "fail", "skip"}:
                        events.append(event)
                except ValueError:
                    pass
            row["package_results"] = [{"package": e.get("Package"), "action": e["Action"]} for e in events if "Test" not in e]
            row["test_counts"] = {action: sum(e["Action"] == action and "Test" in e for e in events) for action in ("pass", "fail", "skip")}
            row["failed_tests"] = [e.get("Test") for e in events if e["Action"] == "fail" and "Test" in e]
            failed = set(row["failed_tests"])
            if failed:
                row["failure_output"] = []
                for line in (folder / "stdout.log").read_text(encoding="utf-8", errors="replace").splitlines():
                    try:
                        e = json.loads(line)
                        if e.get("Action") == "output" and e.get("Test") in failed:
                            row["failure_output"].append(e.get("Output", "").rstrip())
                    except ValueError:
                        pass
        print(json.dumps(row), flush=True)
        error = (folder / "stderr.log").read_text(encoding="utf-8", errors="replace")
        if error:
            print(error[-2000:])


def freeze(root):
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=False)
    branch = git("symbolic-ref", "--short", "HEAD").decode().strip()
    if branch != "m2-refactor":
        raise RuntimeError("Candidate must be exported from m2-refactor")
    (root / "plan").mkdir()
    for name in ("M1_M4_SYSTEM_ACCEPTANCE_SPEC.md", "M1_M4_SYSTEM_PERFORMANCE_SPEC.md"):
        shutil.copy2(DOCS / name, root / "plan" / name)
    shutil.copytree(DOCS / "m1-m4-system", root / "plan" / "templates")
    shutil.copy2(DOCS / "m1-m4-system/acceptance-cases.csv", root / "CASE_LEDGER.csv")
    shutil.copy2(DOCS / "m1-m4-system/performance-cells.csv", root / "PERFORMANCE_LEDGER.csv")
    sources = root / "sources"
    sources.mkdir()
    a_archive = sources / "A-original.tar"
    subprocess.run(["git", "-C", str(REPO), "archive", "--format=tar", "--output=" + str(a_archive), OLD_REF], check=True)
    a_dir = sources / "A-original"
    a_dir.mkdir()
    # Git archive paths are trusted repository members, still enforce containment.
    with tarfile.open(a_archive) as archive:
        for member in archive.getmembers():
            if member.issym() or member.islnk() or not (a_dir / member.name).resolve().is_relative_to(a_dir):
                raise RuntimeError("Unsafe baseline archive entry: " + member.name)
        archive.extractall(a_dir)
    excluded = {".git", "artifacts", "node_modules", "dist", ".venv", "__pycache__", ".pytest_cache"}
    allowed_roots = {"cmd", "internal", "web", "scripts", "deploy", "tests", "docs", "examples", "configs"}
    allowed_files = {"go.mod", "go.sum", "Makefile", "README.md", ".gitignore"}
    names = git("ls-files", "-z", "--cached", "--others", "--exclude-standard").decode().split("\0")
    b_dir = sources / "B"
    b_dir.mkdir()
    files = []
    for name in sorted(set(names)):
        if not name:
            continue
        relative = Path(name)
        if relative.parts[0] not in allowed_roots and name not in allowed_files:
            continue
        if excluded.intersection(relative.parts):
            continue
        path = REPO / relative
        if path.is_symlink():
            raise RuntimeError("Review source symlink before export: " + name)
        if not path.is_file():
            continue
        if path.suffix.lower() in {".pem", ".key", ".p12", ".pfx", ".zip", ".tgz", ".exe"} or path.name in {".env", ".env.local"}:
            raise RuntimeError("Review possible credential/generated file before export: " + name)
        destination = b_dir / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        before = digest(path)
        shutil.copy2(path, destination)
        after = digest(path)
        if before != after or digest(destination) != before:
            raise RuntimeError("Source changed during copy: " + name)
        files.append({"path": relative.as_posix(), "bytes": path.stat().st_size, "sha256": before})
    canonical = "".join(row["sha256"] + "  " + row["path"] + "\n" for row in files).encode()
    (sources / "B-file-manifest.sha256").write_bytes(canonical)
    (sources / "B-diff.patch").write_bytes(git("diff", "--binary", OLD_REF))
    (sources / "B-git-status.txt").write_bytes(git("status", "--porcelain=v1", "-uall"))
    b_archive = sources / "B.tar.gz"
    with tarfile.open(b_archive, "w:gz") as archive:
        archive.add(b_dir, arcname="B")
    metadata = {"created_utc": utc(), "repository": str(REPO), "branch": branch,
                "A": {"ref": OLD_REF, "commit": git("rev-parse", OLD_REF).decode().strip(),
                      "git_tree_sha1": git("rev-parse", OLD_REF + "^{tree}").decode().strip(), "archive_sha256": digest(a_archive)},
                "B": {"base_commit": git("rev-parse", "HEAD").decode().strip(),
                      "tree_algorithm": "sha256 of sorted sha256-two-spaces-posix-path-newline manifest",
                      "source_tree_sha256": hashlib.sha256(canonical).hexdigest(), "archive_sha256": digest(b_archive),
                      "file_count": len(files)},
                "allowlist": {"roots": sorted(allowed_roots), "files": sorted(allowed_files), "excluded_directories": sorted(excluded)},
                "spec_sha256": {path.name: digest(path) for path in (root / "plan").glob("*.md")}}
    write_json(sources / "identity.json", metadata)
    manifest = json.loads((DOCS / "m1-m4-system/campaign-manifest.example.json").read_text(encoding="utf-8"))
    manifest.update(campaign_id=root.name, status="IN_PROGRESS", execution_phase="functional")
    manifest["source"]["A_original"]["archive_sha256"] = metadata["A"]["archive_sha256"]
    manifest["source"]["B"]["source_tree_sha256"] = metadata["B"]["source_tree_sha256"]
    manifest["source"]["B"]["archive_sha256"] = metadata["B"]["archive_sha256"]
    write_json(root / "campaign-manifest.json", manifest)
    print(json.dumps(metadata, indent=2), flush=True)


def verify_export(root):
    root = Path(root)
    errors = []
    for line in (root / "sources/B-file-manifest.sha256").read_text(encoding="utf-8").splitlines():
        expected, name = line.split("  ", 1)
        path = root / "sources/B" / name
        if not path.is_file() or digest(path) != expected:
            errors.append(name)
    write_json(root / "sources/verification.json", {"time_utc": utc(), "status": "FAIL" if errors else "PASS", "mismatches": errors})
    print(json.dumps({"verification": "FAIL" if errors else "PASS", "mismatches": errors}), flush=True)
    return not errors


def checks(root, suite, attempt=1):
    root = Path(root).resolve()
    if not verify_export(root):
        raise RuntimeError("Source export no longer matches manifest")
    source = root / "sources/B"
    env = os.environ.copy()
    # Avoid exhausting a laptop shared with the VM and keep the exact setting.
    env["GOMAXPROCS"] = "2"
    env["GOMEMLIMIT"] = "256MiB"
    # AF_UNIX on Windows has a short sockaddr path; use a short owned temp root.
    temporary = Path("D:/ngfw-test-tmp") / hashlib.sha256(str(root).encode()).hexdigest()[:8]
    temporary.mkdir(parents=True, exist_ok=True)
    env.update(TMP=str(temporary), TEMP=str(temporary), GOTMPDIR=str(temporary), npm_config_cache=str(root / "npm-cache"))
    common = ["-p", "1"]
    commands = {
        "unit": [("go-version", ["go", "version"], source),
                 ("go-test-windows", ["go", "test", *common, "-json", "./..."], source)],
        "static": [("go-vet-windows", ["go", "vet", *common, "./..."], source)],
        "build": [("go-build-windows", ["go", "build", *common, "./..."], source)],
        "linux-build": [],
        "web": [("web-install", [shutil.which("npm.cmd") or "npm", "ci", "--no-audit", "--no-fund"], source / "web"),
                ("web-test", [shutil.which("npm.cmd") or "npm", "test"], source / "web"),
                ("web-build", [shutil.which("npm.cmd") or "npm", "run", "build"], source / "web")],
        "web-verify": [("web-test-serial", [shutil.which("node") or "node", "--import", "tsx", "--test", "--test-concurrency=1",
                         *[str(p.relative_to(source / "web")) for p in sorted((source / "web/tests").glob("*.test.*"))]], source / "web"),
                       ("web-build", [shutil.which("npm.cmd") or "npm", "run", "build"], source / "web")],
    }
    if suite == "linux-build":
        env.update(GOOS="linux", GOARCH="amd64", CGO_ENABLED="0")
        binary_dir = root / "binaries/B"
        binary_dir.mkdir(parents=True, exist_ok=True)
        commands[suite] = [("build-linux-" + name, ["go", "build", *common, "-trimpath", "-o", str(binary_dir / name), "./cmd/" + name], source)
                           for name in ("ngfw-engine", "ngfw-api", "ngfw-proxy")]
    if suite not in commands:
        raise ValueError(suite)
    receipts = []
    for name, argv, cwd in commands[suite]:
        receipts.append(run_command(root, name + ("-attempt-" + str(attempt) if attempt > 1 else ""), argv, cwd, env))
        if receipts[-1]["status"] != "PASS":
            break
    write_json(root / ("checks-" + suite + ("-attempt-" + str(attempt) if attempt > 1 else "") + ".json"), receipts)


def ssh_inventory(root, host, user, audit=False):
    import paramiko
    password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise RuntimeError("SSH/sudo password must be passed through stdin, never argv or evidence")
    root = Path(root).resolve()
    output = root / "inventory" / ("audit" if audit else "before")
    output.mkdir(parents=True, exist_ok=False)
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    known = client.get_host_keys().lookup(host)
    if not known:
        # Trust on first use is recorded; future connects reject changed keys.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, username=user, password=password, timeout=15, auth_timeout=15, allow_agent=False, look_for_keys=False)
    key = client.get_transport().get_remote_server_key()
    write_json(output / "ssh-host-key.json", {"host": host, "type": key.get_name(), "sha256_hex": hashlib.sha256(key.asbytes()).hexdigest(), "known_before": bool(known), "time_utc": utc()})
    commands = {
        "system": "uname -a; cat /etc/os-release; cat /proc/sys/kernel/random/boot_id; uptime; free -b; df -B1; df -i; cat /proc/swaps; nproc; timedatectl status; systemctl list-timers --all --no-pager",
        "versions": "for x in ip nft conntrack suricata go curl jq tcpdump systemd-run; do command -v \"$x\" || true; done; nft --version; conntrack --version; suricata --build-info; go version; stat -fc %T /sys/fs/cgroup",
        "network": "ip -j -d link show; ip -j address show; ip -j route show table all; ip -j rule show; ip netns list; for x in /run/netns/*; do test -e \"$x\" || continue; stat -Lc '%n inode=%i' \"$x\"; nsenter --net=\"$x\" ip -j -d link; nsenter --net=\"$x\" ip -j address; nsenter --net=\"$x\" ip -j route show table all; done; nft -j list ruleset",
        "services": "systemctl list-units 'ngfw*' 'suricata*' --all --no-pager; systemctl show ngfw-engine ngfw-api ngfw-proxy ngfw-suricata-ids ngfw-suricata-ips -p MainPID -p User -p Group -p CapabilityBoundingSet -p AmbientCapabilities -p NoNewPrivileges -p PrivateTmp -p MemoryMax -p LimitNOFILE -p ControlGroup -p ExecStart -p ActiveState; systemctl cat ngfw-engine ngfw-api ngfw-proxy; ps -eo pid,ppid,user,comm,cgroup; ss -lntup",
        "permissions": "for unit in ngfw-engine ngfw-api ngfw-proxy; do pid=$(systemctl show \"$unit\" -p MainPID --value); echo \"UNIT=$unit PID=$pid\"; if test \"${pid:-0}\" -gt 0; then cat /proc/\"$pid\"/status; cat /proc/\"$pid\"/cgroup; readlink /proc/\"$pid\"/exe; fi; done; stat -c '%n %a %U %G' /run/ngfw /run/ngfw/* /var/lib/ngfw /etc/ngfw 2>/dev/null; getent passwd ngfw ngfw-api ngfw-proxy ngfw-inspect; ls -ld /tmp/ngfw-* 2>/dev/null",
    }
    if audit:
        commands = {
            "storage": "lsblk -b -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS; pvs --units b; vgs --units b; lvs --units b; du -x -B1 --max-depth=1 /var /home /tmp /opt 2>/dev/null; df -B1 / /tmp; findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS",
            "native-health": "curl -sS --max-time 10 http://127.0.0.1:8080/api/v1/health; echo; for u in ngfw-engine ngfw-api ngfw-proxy; do p=$(systemctl show $u -p MainPID --value); test ${p:-0} -gt 0 && sha256sum /proc/$p/exe; done; for p in $(pgrep -x Suricata-Main); do echo SENSOR_PID=$p; awk '/^(Name|PPid|Uid|Gid|CapEff|CapBnd|NoNewPrivs):/' /proc/$p/status; cat /proc/$p/cgroup; done; systemctl show ngfw-suricata-ids ngfw-suricata-ips -p MainPID -p User -p Group -p ActiveState -p CapabilityBoundingSet -p ControlGroup; systemctl is-active frr haproxy keepalived || true",
            "tools-state": "command -v python3; command -v unshare; command -v nsenter; command -v setpriv; command -v getcap; command -v systemd-run; command -v mount; ls -ld /opt/ngfw* /home/huy/go* /usr/local/go /var/lib/ngfw* 2>/dev/null; du -s -B1 /tmp/ngfw-* /var/log/suricata /var/lib/ngfw /var/cache/apt /var/lib/apt/lists /home/huy/.cache/go-build 2>/dev/null; ip netns list",
        }
    receipts = []
    try:
        for name, command in commands.items():
            started = utc()
            wrapped = "sudo -S -p '' -- sh -c " + __import__("shlex").quote(command)
            stdin, stdout, stderr = client.exec_command(wrapped, timeout=90)
            stdin.write(password + "\n")
            stdin.flush()
            stdin.channel.shutdown_write()
            data, error = stdout.read(), stderr.read()
            code = stdout.channel.recv_exit_status()
            # Commands never read configs, environ, private keys or API tokens.
            (output / (name + ".stdout")).write_bytes(data)
            (output / (name + ".stderr")).write_bytes(error)
            receipts.append({"name": name, "command": command, "started_utc": started,
                             "finished_utc": utc(), "exit_code": code,
                             "stdout_sha256": hashlib.sha256(data).hexdigest(), "stderr_sha256": hashlib.sha256(error).hexdigest()})
            print(json.dumps({"inventory": name, "exit_code": code, "bytes": len(data)}), flush=True)
    finally:
        client.close()
    write_json(output / "receipts.json", receipts)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("host-probe", "freeze", "verify", "checks", "inventory", "audit", "progress"))
    parser.add_argument("--root", type=Path)
    parser.add_argument("--suite", choices=("unit", "static", "build", "linux-build", "web", "web-verify"))
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--host", default="192.168.100.1")
    parser.add_argument("--user", default="huy")
    args = parser.parse_args()
    if args.action == "host-probe":
        host_probe(args.root)
    elif args.action == "freeze":
        freeze(args.root)
    elif args.action == "verify":
        sys.exit(0 if verify_export(args.root) else 1)
    elif args.action == "progress":
        progress(args.root)
    elif args.action == "checks":
        checks(args.root, args.suite, args.attempt)
    elif args.action in ("inventory", "audit"):
        ssh_inventory(args.root, args.host, args.user, audit=args.action == "audit")


if __name__ == "__main__":
    main()
