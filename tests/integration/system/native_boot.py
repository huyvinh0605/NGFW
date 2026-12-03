"""Verify the native stack after a real cold boot of the disposable clone."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import time

from native_lab import ROOT, UNITS, api, permissions, require_clone, run, save, wait_for
from native_controls import routed


def reference():
    require_clone()
    cfg = api("config")
    tls = {}
    for directory in (Path("/var/lib/ngfw/inbound-tls"), Path("/var/lib/ngfw/ca")):
        for path in sorted(directory.glob("*")):
            if path.is_file() and path.suffix in {".crt", ".key"}:
                tls[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    assert tls and any(name.endswith(".key") for name in tls)
    deployed = json.loads((ROOT / 'native-current.json').read_text())
    return {"running_config": cfg["running"], "version": cfg["version"], "certificate_and_key_sha256": tls,
            "source_tree_sha256": deployed['source_tree_sha256'], "binary_hashes": deployed['binary_hashes']}


def check(remote_root, expected=None):
    require_clone()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    output = ROOT / ("boot-" + boot)
    output.mkdir(mode=0o700, exist_ok=False)
    def ready():
        gate, inspection = api("request-gate/health"), api("inspection/health")
        stats = api("stats/system")
        complete = stats.get("m2", {}).get("resync", {}).get("status") == "complete"
        if complete and gate.get("status") == "healthy" and gate.get("workers_ready") == 2 and all(inspection["sources"].get(s, {}).get("capture_live") for s in ("ids", "ips")) and inspection["ips_queue"]["lease_active"]:
            return {"gate": gate, "inspection": inspection, "session_stats": stats}
    health = wait_for(ready, seconds=60)
    network_ready = int(run("systemctl", "show", "network-online.target", "-p", "ActiveEnterTimestampMonotonic", "--value").strip()) * 1000
    elapsed = (time.monotonic_ns() - network_ready) / 1e9 if network_ready else None
    assert elapsed is not None and elapsed <= 120, "Cold boot readiness not proven within 120 seconds"
    before = api("config")
    source_check = run("sha256sum", "-c", remote_root / "B-file-manifest.sha256", cwd=remote_root / "B")
    permissions()
    identity = reference()
    if expected:
        assert identity == expected, "Running config/version or existing TLS identity changed over cold boot"
    ledger = json.loads((ROOT / "network-ownership.json").read_text())
    assert ledger["boot_id"] == boot and ledger["phase"] == "READY" and len(ledger["namespaces"]) == 3
    for row in ledger["namespaces"]:
        assert Path("/run/netns", row["name"]).stat().st_ino == row["inode"]
    addresses = json.loads(run("ip", "-j", "address"))
    by_name = {row["ifname"]: row for row in addresses}
    for interface in before["running"]["interfaces"]:
        name = interface["system_name"]
        assert name in by_name and "UP" in by_name[name]["flags"]
        actual = {a["local"] + "/" + str(a["prefixlen"]) for a in by_name[name]["addr_info"] if a["family"] == "inet"}
        assert set(interface.get("ipv4_addresses", [])) <= actual, "Configured address absent after boot"
        assert by_name[name]["mtu"] == interface["mtu"]
    save(output / "network-readback.json", {"addresses": addresses, "routes": json.loads(run("ip", "-j", "route", "show", "table", "all")),
                                           "rules": json.loads(run("ip", "-j", "rule")), "ownership": ledger,
                                           "nft": json.loads(run("nft", "-j", "list", "ruleset"))})
    routed_controls = routed(remote_root / "B", output, "cold-boot")
    binary = remote_root / "binaries/B/m4-bench"
    phase = output / "verified-h2"
    phase.mkdir()
    client = run("ip", "netns", "exec", "sys1-wan", binary, "-output", phase, "-cert-root", "/var/lib/ngfw/inbound-tls",
                 "-protocol", "h2", "-workload", "W1", "-run-id", "boot-" + boot, "-rate", "5", "-seconds", "4", "-minimum", "20", "-marker-every", "4", "-timeout", "2s")
    (phase / "summary.json").write_text(client)
    rows = [json.loads(line) for line in (phase / "client.jsonl").read_text().splitlines()]
    origins = [json.loads(line) for line in (ROOT / "origin-tls/origin.jsonl").read_text().splitlines()]
    starts = collections.Counter(o["path"] for o in origins if o["event"] == "start")
    completes = collections.Counter(o["path"] for o in origins if o["event"] == "complete")
    assert len(rows) == 20
    for row in rows:
        wanted_status = 403 if row["index"] % 4 == 0 else 200
        assert row["status"] == wanted_status and row["protocol"] == "HTTP/2.0" and row["verified_tls"] and not row.get("error")
        assert starts[row["nonce"]] == completes[row["nonce"]] == int(wanted_status == 200)
    hashes = {name: hashlib.sha256(Path("/usr/local/lib/ngfw", name).read_bytes()).hexdigest() for name in ("ngfw-engine", "ngfw-api", "ngfw-proxy")}
    # native-deployed is the immutable first install. Updates have their own
    # native-current ledger; a new candidate must never compare to old B.
    deployed = json.loads((ROOT / 'native-current.json').read_text())
    assert deployed['source'] == str(remote_root / 'B'), 'Wrong candidate is installed'
    installed = deployed['binary_hashes']
    assert hashes == installed, "Product binary changed during reboot"
    for name, expected_hash in hashes.items():
        pid = run('systemctl', 'show', name, '-p', 'MainPID', '--value').strip()
        assert hashlib.sha256(Path('/proc', pid, 'exe').read_bytes()).hexdigest() == expected_hash
    save(output / "summary.json", {"status": "PASS", "boot_id": boot, "healthy_after_network_ready_seconds": elapsed,
                                   "source_tree_sha256": deployed['source_tree_sha256'],
                                   "health": health, "config": before, "binary_hashes": hashes,
                                   "identity": identity, "reference_matched": expected is not None,
                                   "frozen_source_files_verified": len(source_check.splitlines()),
                                   "routed_controls": routed_controls, "network_readback": "network-readback.json",
                                   "units": run("systemctl", "show", *UNITS, "-p", "MainPID", "-p", "User", "-p", "ActiveState"),
                                   "scope": "Native readiness, unchanged Running/version/TLS identity, network ownership/readback, routed IDS/IPS and 20 verified H2 outcomes after cold boot."})
    print(json.dumps({"boot": "PASS", "boot_id": boot, "output": str(output), "ready_s": elapsed}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--remote-root", type=Path, required=True)
    parser.add_argument("--expected", type=Path)
    parser.add_argument("--record-reference", type=Path)
    args = parser.parse_args()
    if args.record_reference:
        save(args.record_reference, reference())
        print(json.dumps({"reference": str(args.record_reference), "status": "PASS"}))
    else:
        check(args.remote_root, json.loads(args.expected.read_text()) if args.expected else None)
