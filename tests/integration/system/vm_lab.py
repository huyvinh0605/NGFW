"""Create an owned, disconnected full clone; always restart the original VM.

No snapshot or disk operation targets the original VM. Its clean shutdown is
required by VIX full-clone, and its restart is attempted in finally.
"""
import argparse
from pathlib import Path
import json
import os
import re
import shlex
import subprocess
import sys
import time

from campaign import write_json, utc, digest


VMRUN = Path("C:/Program Files (x86)/VMware/VMware Workstation/vmrun.exe")
ORIGINAL = Path("C:/Users/HuyTran/Documents/Virtual Machines/NGFW/NGFW.vmx")


def call(root, name, *argv, timeout=180):
    log = Path(root) / "hypervisor" / name
    log.mkdir(parents=True, exist_ok=False)
    record = {"started_utc": utc(), "argv": [str(VMRUN), *map(str, argv)]}
    write_json(log / "receipt.json", record)
    process = subprocess.run([str(VMRUN), *map(str, argv)], capture_output=True, timeout=timeout)
    (log / "stdout.log").write_bytes(process.stdout)
    (log / "stderr.log").write_bytes(process.stderr)
    record.update(finished_utc=utc(), exit_code=process.returncode,
                  stdout_sha256=digest(log / "stdout.log"), stderr_sha256=digest(log / "stderr.log"))
    write_json(log / "receipt.json", record)
    print(json.dumps({"step": name, "exit_code": process.returncode,
                      "stdout": process.stdout.decode(errors="replace")[-1200:],
                      "stderr": process.stderr.decode(errors="replace")[-1200:]}), flush=True)
    if process.returncode:
        raise RuntimeError("Hypervisor step failed: " + name)
    return process.stdout.decode(errors="replace")


def create(root):
    root = Path(root).resolve()
    lab = root / "lab-vm" / "NGFW-system.vmx"
    lab.parent.mkdir(parents=True, exist_ok=False)
    if not VMRUN.is_file() or not ORIGINAL.is_file():
        raise RuntimeError("Expected hypervisor/source VM is unavailable")
    write_json(root / "hypervisor/ownership.json", {
        "owner": root.name, "original_vmx": str(ORIGINAL), "owned_vm_directory": str(lab.parent),
        "original_vmx_sha256": digest(ORIGINAL), "created_utc": utc(),
        "operations": ["soft shutdown original", "full clone to owned directory", "restart original", "clone with NICs disconnected"],
        "original_restart_status": "PENDING", "lab_status": "NOT_STARTED"})
    stopped = False
    try:
        call(root, "original-soft-stop", "stop", ORIGINAL, "soft", timeout=120)
        stopped = True
        call(root, "clone-full", "clone", ORIGINAL, lab, "full", "-cloneName=NGFW-system-acceptance", timeout=900)
    finally:
        if stopped:
            call(root, "original-restart", "start", ORIGINAL, "nogui", timeout=120)
            ownership = json.loads((root / "hypervisor/ownership.json").read_text())
            ownership["original_restart_status"] = "PASS"
            write_json(root / "hypervisor/ownership.json", ownership)
    original_clone = lab.read_text(encoding="utf-8")
    (root / "hypervisor/clone-vmx-before.txt").write_text(original_clone, encoding="utf-8")
    # All adapters are initially disconnected to avoid duplicate static addresses.
    entries = {}
    for line in original_clone.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            entries[key.strip()] = value.strip().strip('"')
    entries.update(memsize="2048", numvcpus="2", displayName="NGFW-system-acceptance-" + root.name,
                   **{"msg.autoAnswer": "TRUE", "uuid.action": "create"})
    for key in list(entries):
        if re.fullmatch(r"ethernet\d+\.present", key) and entries[key].upper() == "TRUE":
            adapter = key.split(".")[0]
            entries[adapter + ".startConnected"] = "FALSE"
    lab.write_text("\n".join(f'{key} = "{value}"' for key, value in entries.items()) + "\n", encoding="utf-8")
    call(root, "clone-start-disconnected", "start", lab, "nogui", timeout=120)
    write_json(root / "hypervisor/lab.json", {"created_utc": utc(), "vmx": str(lab), "vmx_sha256": digest(lab),
               "memory_mib": 2048, "vcpus": 2, "network": "ALL_DISCONNECTED", "tools_ready": False})


def info(root):
    root = Path(root)
    lab = root / "lab-vm/NGFW-system.vmx"
    print("\n".join(line for line in lab.read_text(encoding="utf-8").splitlines()
                    if line.startswith("ethernet") or line.startswith("memsize")))
    for line in (root / "inventory/before/network.stdout").read_text().splitlines():
        try:
            data = json.loads(line)
            if isinstance(data, list):
                for item in data:
                    for address in item.get("addr_info", []):
                        if address.get("local") == "192.168.100.1":
                            print(json.dumps({"mgmt": item}, indent=2))
        except ValueError:
            pass
    print(call(root, "clone-tools-status-" + str(time.time_ns()), "checkToolsState", lab))


def prepare(root):
    root = Path(root).resolve()
    lab = root / "lab-vm/NGFW-system.vmx"
    if not lab.is_file() or not lab.resolve().is_relative_to(root / "lab-vm"):
        raise RuntimeError("Refusing guest mutations outside owned clone")
    password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise RuntimeError("Credential required on stdin")
    def guest(name, *argv, timeout=180):
        folder = root / "hypervisor" / name
        folder.mkdir(exist_ok=False)
        record = {"started_utc": utc(), "action": argv[0], "vmx": str(lab), "credentials": "stdin; redacted"}
        result = subprocess.run([str(VMRUN), "-gu", "huy", "-gp", password, *map(str, argv)], capture_output=True, timeout=timeout)
        record.update(finished_utc=utc(), exit_code=result.returncode)
        # VIX error output can contain argv on some versions; redact defensively.
        for stream in ("stdout", "stderr"):
            data = getattr(result, stream).replace(password.encode(), b"[REDACTED]")
            (folder / (stream + ".log")).write_bytes(data)
        write_json(folder / "receipt.json", record)
        print(json.dumps({"guest_step": name, "exit_code": result.returncode,
                          "output": result.stdout.decode(errors="replace").replace(password, "[REDACTED]")[-800:]}), flush=True)
        if result.returncode:
            raise RuntimeError("Guest preparation failed: " + name)
    script = root / "hypervisor/clone-prepare.sh"
    script.write_text("""#!/bin/sh
set -eu
test "$(id -u)" = 0
test -b /dev/ubuntu-vg/ubuntu-lv
mkdir -p /var/lib/ngfw-system-lab/original-netplan
test ! -f /var/lib/ngfw-system-lab/prepared
systemctl stop ngfw-proxy ngfw-api ngfw-engine ngfw-suricata-ids ngfw-suricata-ips frr || true
systemctl disable ngfw-proxy ngfw-api ngfw-engine ngfw-suricata-ids ngfw-suricata-ips frr ngfw-suricata-retention.timer apt-daily.timer apt-daily-upgrade.timer || true
for p in /etc/netplan/*.yaml; do test -f "$p" || continue; mv "$p" /var/lib/ngfw-system-lab/original-netplan/; done
cat > /etc/netplan/90-system-lab.yaml <<'NETPLAN'
network:
  version: 2
  ethernets:
    ens39:
      dhcp4: false
      dhcp6: false
      addresses: [192.168.100.253/24]
      optional: true
NETPLAN
chmod 600 /etc/netplan/90-system-lab.yaml
netplan generate
hostnamectl set-hostname ngfw-system-lab
free_bytes=$(vgs --noheadings --units b --nosuffix -o vg_free ubuntu-vg | tr -d ' ')
test "${free_bytes%.*}" -ge 6442450944
lvextend -L +6G -r /dev/ubuntu-vg/ubuntu-lv
df -B1 /
ip -j address show ens39
date -u +%FT%TZ > /var/lib/ngfw-system-lab/prepared
sync
""", encoding="utf-8", newline="\n")
    guest("clone-copy-preparation", "copyFileFromHostToGuest", lab, script, "/home/huy/system-lab-init.sh")
    shell = "printf '%s\\n' " + shlex.quote(password) + " | sudo -S -p '' sh /home/huy/system-lab-init.sh > /home/huy/system-lab-init.log 2>&1"
    try:
        guest("clone-prepare", "runProgramInGuest", lab, "/bin/sh", "-c", shell, timeout=240)
    finally:
        guest("clone-prepare-log", "copyFileFromGuestToHost", lab, "/home/huy/system-lab-init.log", root / "hypervisor/clone-prepare.stdout")
    call(root, "clone-stop-before-connect", "stop", lab, "soft", timeout=120)
    text = lab.read_text(encoding="utf-8")
    text = re.sub(r'(?m)^ethernet3.startConnected\s*=.*$', 'ethernet3.startConnected = "TRUE"', text)
    lab.write_text(text, encoding="utf-8", newline="\n")
    call(root, "clone-start-mgmt-only", "start", lab, "nogui", timeout=120)
    metadata = json.loads((root / "hypervisor/lab.json").read_text())
    metadata.update(network="MGMT_ONLY; ethernet3/VMnet5", management_ip="192.168.100.253",
                    root_lv_expanded_bytes=6442450944, prepared_utc=utc(), tools_ready=True)
    write_json(root / "hypervisor/lab.json", metadata)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--action", choices=("create", "info", "prepare"), default="create")
    args = parser.parse_args()
    {"create": create, "info": info, "prepare": prepare}[args.action](args.root)
