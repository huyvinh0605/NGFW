"""Cold boot the owned clone three times; original appliance is never stopped."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import time

from campaign import write_json, utc, digest
from linux_campaign import connect, command
from vm_lab import call


def main(root, attempt):
    root = root.resolve()
    campaign = root.parents[1]
    lab = campaign / "lab-vm/NGFW-system.vmx"
    if not lab.resolve().is_relative_to(campaign / "lab-vm") or not lab.is_file():
        raise RuntimeError("Unowned VM target")
    password = sys.stdin.readline().rstrip("\r\n")
    client = connect(root, "192.168.100.253", password)
    stage = json.loads((root / "linux-stage.json").read_text())
    remote = stage["remote_root"]
    archive = root / "harness" / ("cold-boots-" + str(attempt))
    archive.mkdir(parents=True, exist_ok=False)
    sftp = client.open_sftp()
    try:
        for name in ("native_boot.py", "native_lab.py", "native_controls.py", "native_peer.py", "cold_boots.py"):
            source = Path(__file__).with_name(name)
            shutil.copy2(source, archive / name)
            if name != "cold_boots.py":
                sftp.put(str(source), remote + "/harness/" + name)
    finally:
        sftp.close()
    prefix = "cold-boot-candidate-" + root.name + "-" + str(attempt)
    expected = "/var/lib/ngfw-system-lab/" + prefix + "-reference.json"
    if command(client, password, root, prefix + "-reference",
               "python3 " + remote + "/harness/native_boot.py --remote-root " + remote + " --record-reference " + expected, timeout=30):
        raise RuntimeError("Could not freeze pre-boot Running and TLS identity")
    # This helper belongs only to the clone. Keep topology creation behind the
    # real network-online barrier; product unit hardening remains unchanged.
    setup = "python3 - <<'PY'\nfrom pathlib import Path\np=Path('/etc/systemd/system/ngfw-system-topology.service')\ns=p.read_text()\nassert 'Description=Owned system acceptance topology' in s\nif 'After=network-online.target' not in s:\n s=s.replace('[Unit]','[Unit]\\nWants=network-online.target\\nAfter=network-online.target',1)\np.write_text(s)\nPY\nsystemctl daemon-reload"
    if command(client, password, root, prefix + "-fixture-ordering", setup, timeout=30):
        raise RuntimeError("Could not prepare owned topology startup")
    client.close()
    call(campaign, prefix + "-snapshot-stop", "stop", lab, "soft", timeout=120)
    try:
        call(campaign, prefix + "-snapshot", "snapshot", lab, "system-native-pre-" + prefix, timeout=180)
    except BaseException:
        call(campaign, prefix + "-snapshot-recover-start", "start", lab, "nogui", timeout=120)
        raise
    results = []
    previous_boot = None
    for cycle in range(3):
        call(campaign, prefix + "-start-" + str(cycle), "start", lab, "nogui", timeout=120)
        deadline = time.monotonic() + 120
        while True:
            try:
                client = connect(root, "192.168.100.253", password)
                break
            except Exception:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Clone SSH did not recover within 120 seconds")
                time.sleep(1)
        try:
            name = prefix + "-control-" + str(cycle)
            code = command(client, password, root, name, "python3 " + remote + "/harness/native_boot.py --remote-root " + remote + " --expected " + expected, timeout=120)
            if code:
                raise RuntimeError("Native cold boot control failed")
            record = json.loads((root / "commands" / name / "stdout.log").read_text().strip().splitlines()[-1])
            if record["boot_id"] == previous_boot:
                raise RuntimeError("Hypervisor did not perform a cold boot")
            previous_boot = record["boot_id"]
            results.append(record)
            write_json(root / (prefix + ".json"), {"status": "IN_PROGRESS", "cycles": results})
        finally:
            client.close()
        if cycle != 2:
            call(campaign, prefix + "-stop-" + str(cycle), "stop", lab, "soft", timeout=120)
    write_json(root / (prefix + ".json"), {"status": "PASS", "cycles": results,
               "scope": "Three real cold boots: native readiness/H2, routed IDS/IPS, network ownership/readback, unchanged Running/version and certificate/key SHA256."})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--attempt", required=True, type=int)
    args = parser.parse_args()
    main(args.root, args.attempt)
