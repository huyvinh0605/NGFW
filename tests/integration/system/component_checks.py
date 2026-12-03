"""Repeat frozen-B module regressions without touching the native dataplane.

These are G1 component checks. They are neither joint-system acceptance nor an
A/B performance experiment. The original module drivers remain in frozen B.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

from native_lab import ROOT, UNITS, api, module, require_clone, run, save


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_identity(args):
    metadata = json.loads((args.remote_root / "source-identity.json").read_text())
    expected = metadata["B"]["source_tree_sha256"]
    assert fingerprint(args.remote_root / "B-file-manifest.sha256") == expected, "Wrong source manifest"
    run("sha256sum", "-c", args.remote_root / "B-file-manifest.sha256", cwd=args.source)
    return metadata


def inventory():
    return {
        "namespaces": {p.name: p.stat().st_ino for p in Path("/run/netns").iterdir()},
        "sysctl_files": {str(p): fingerprint(p) for p in Path("/etc/sysctl.d").glob("*") if p.is_file()},
        "native_pids": {u: run("systemctl", "show", u, "-p", "MainPID", "--value").strip() for u in UNITS},
        "root_nft_declarations_sha256": hashlib.sha256(run("nft", "-s", "-t", "list", "ruleset").encode()).hexdigest(),
    }


def healthy():
    gate, sensors = api("request-gate/health"), api("inspection/health")
    assert gate.get("status") == "healthy" and gate.get("workers_ready") == 2
    assert all(sensors["sources"].get(s, {}).get("capture_live") for s in ("ids", "ips"))
    assert sensors["ips_queue"]["lease_active"]
    return {"gate": gate, "inspection": sensors}


def m3(args, output):
    driver = module("system_component_m3", args.source / "tests/integration/m3/performance_ab.py")
    binary = args.remote_root / "binaries/B-native"
    settings = SimpleNamespace(
        api=binary / "ngfw-api", assets=args.source, suricata="/usr/bin/suricata",
        # The old driver uses this only to enable B-specific generation checks.
        # Every executed replica below still selects B-native explicitly.
        engine_a=args.remote_root / "binaries/A/ngfw-engine",
        mode="mixed", position="late", services="multiple", policies=256,
        rate=100, workers=8, seconds=60, warmup=20, pairs=1, seed=29,
        tabs=0, flows=0, address_pairs=1, reuse=False, checks=True,
        guard_check=True, skip_aa=True, resume=False,
    )
    results = []
    for cycle in range(3):
        path = output / ("replica-" + str(cycle + 1))
        result = driver.run_trial(path, binary / "ngfw-engine", settings,
                                  "B-frozen-" + args.identity["B"]["source_tree_sha256"])
        functional = json.loads((path / "functional.json").read_text())
        assert result["coverage"] and functional and all(functional.values())
        results.append({"replica": cycle + 1, "coverage": result, "functional": functional})
        save(output / "replicas.json", results)
        print(json.dumps({"component": "M3", "replica": cycle + 1, "status": "PASS"}), flush=True)
    return results


def m4(args, output):
    aliases = output / "binary-aliases"
    aliases.mkdir()
    binary = args.remote_root / "binaries/B-native"
    for name in ("ngfw-engine", "ngfw-api", "ngfw-proxy"):
        (aliases / (name + "-B")).symlink_to(binary / name)
    (aliases / "m4-bench").symlink_to(args.remote_root / "binaries/B/m4-bench")
    extended = args.remote_root / "binaries/B/m4-extended-client"
    if not extended.exists():
        env = {**os.environ, "GOMAXPROCS": "2", "GOMEMLIMIT": "256MiB", "CGO_ENABLED": "0",
               "GOCACHE": "/home/huy/.cache/go-build", "GOMODCACHE": "/home/huy/go/pkg/mod"}
        run("go", "build", "-p", "1", "-trimpath", "-o", extended,
            "./tests/integration/m4/extended-client", cwd=args.source, env=env)
    (aliases / "m4-extended-client").symlink_to(extended)
    save(aliases / "source-identities.json", {
        "B": args.identity["B"], "source_archive": args.identity,
        "binary_sha256": {name: fingerprint(binary / name)
                          for name in ("ngfw-engine", "ngfw-api", "ngfw-proxy")},
        "scope": "B-only module regression; independently versioned driver",
    })
    private_sysctl = output / "private-sysctl"
    shutil.copytree("/etc/sysctl.d", private_sysctl, symlinks=False)
    tools = output / "private-tools"
    tools.mkdir()
    stub = tools / "systemctl"
    stub.write_text("#!/bin/sh\necho 'host systemd unavailable in component regression' >&2\nexit 1\n")
    stub.chmod(0o700)
    names = {"m4-functional": "functional_acceptance.py", "m4-resource": "resource_acceptance.py",
             "m4-extended": "extended_acceptance.py", "m4-control": "control_acceptance.py",
             "m4-tls": "extended_tls_acceptance.py"}
    argv = ["python3", str(args.source / "tests/integration/m4" / names[args.suite]),
            "--bin-dir", str(aliases), "--worker-config", "/etc/ngfw/request-gate/suricata.yaml",
            "--output", str(output / "cases")]
    if args.suite in ("m4-functional", "m4-resource"):
        argv += ["--variant", "B"]
    if args.suite == "m4-extended":
        argv += ["--cycles", "100"]
        # Versioned external observer correction, without mutating frozen B.
        argv[1] = str(Path(__file__).with_name("m4_extended_driver.py"))
        argv += ["--source", str(args.source)]
    env = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ["PATH"]}
    # Mount changes propagate only inside this private namespace. Module drivers
    # already create separate firewall/peer netns and owned process cgroups.
    command = ["unshare", "--mount", "--propagation", "private", "sh", "-c",
               'mount --bind "$1" /etc/sysctl.d && shift && exec "$@"', "component-m4",
               str(private_sysctl), *argv]
    save(output / "invocation.json", {"argv": command, "scope": "B-only component regression"})
    with (output / "driver.stdout.log").open("w") as out, (output / "driver.stderr.log").open("w") as err:
        result = subprocess.run(command, env=env, stdout=out, stderr=err, timeout=1600)
    if result.returncode:
        raise RuntimeError("Frozen M4 component driver failed; see retained driver logs")
    return {"driver_exit_code": result.returncode, "suite": args.suite}


def main(args):
    require_clone()
    args.identity = source_identity(args)
    output = ROOT / ("component-" + args.suite + "-" + str(time.time_ns()))
    output.mkdir(mode=0o700)
    summary = {"status": "RUNNING", "suite": args.suite,
               "scope": "Frozen B-only module regression; not whole-system performance",
               "started_utc_ns": time.time_ns(), "driver_sha256": fingerprint(Path(__file__)),
               "source_tree_sha256": args.identity["B"]["source_tree_sha256"]}
    save(output / "summary.json", summary)
    before = inventory()
    save(output / "inventory-before.json", before)
    try:
        save(output / "native-health-before.json", healthy())
        result = m3(args, output) if args.suite == "m3" else m4(args, output)
        summary.update(status="PASS", result=result)
    except BaseException as exc:
        summary.update(status="FAIL", error_type=type(exc).__name__, reason=str(exc))
        raise
    finally:
        after = inventory()
        save(output / "inventory-after.json", after)
        preserved = before == after
        summary["native_inventory_preserved"] = preserved
        if not preserved:
            summary["status"] = "FAIL"
            summary["preservation_failure"] = "Namespace/sysctl/native PID/root nft inventory changed"
        try:
            save(output / "native-health-after.json", healthy())
        except Exception as exc:
            summary.update(status="FAIL", native_health_failure=str(exc))
        summary["finished_utc_ns"] = time.time_ns()
        save(output / "summary.json", summary)
        # Export a public projection, never aliases, state, keys or environment.
        public = ROOT / output.name.replace("component-", "regression-", 1)
        public.mkdir(mode=0o700)
        files = []
        excluded = {"binary-aliases", "private-tools", "private-sysctl", "state", "__pycache__"}
        for path in sorted(output.rglob("*")):
            relative = path.relative_to(output)
            if any(part in excluded for part in relative.parts) or path.is_symlink() or not path.is_file():
                continue
            if path.suffix not in {".json", ".jsonl", ".gz", ".log", ".txt", ".pcap", ".yaml", ".rules", ".crt", ".conf", ".sha256"}:
                continue
            target = public / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
            files.append({"path": str(relative), "bytes": target.stat().st_size, "sha256": fingerprint(target)})
        save(public / "export-manifest.json", {"files": files, "excluded": sorted(excluded), "private_keys_exported": False})
        print(json.dumps({"component": args.suite, "status": summary["status"], "output": str(output), "public_evidence": str(public)}), flush=True)
    if summary["status"] != "PASS":
        raise RuntimeError("Component or native preservation obligation failed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", required=True, choices=("m3", "m4-functional", "m4-resource", "m4-extended", "m4-control", "m4-tls"))
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--remote-root", required=True, type=Path)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main(parser.parse_args())
