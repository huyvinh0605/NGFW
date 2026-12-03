"""Exercise a real late kernel route failure and native network compensation."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import time

from native_controls import routed
from native_lab import ROOT, api, require_clone, run, save, wait_for


def normalized_nft(value, epoch):
    """Normalize only current M2 epoch operands, not arbitrary integers."""
    if isinstance(value, list):
        return [normalized_nft(item, epoch) for item in value]
    if not isinstance(value, dict):
        return value
    result = {key: normalized_nft(item, epoch) for key, item in value.items()
              if key not in {"handle", "counter"}}
    mark = {"ct": {"key": "mark"}}
    match = result.get("match")
    if isinstance(match, dict) and match.get("left") in (mark, {"&": [mark, 0xffffff00]}):
        right = match.get("right")
        if isinstance(right, int):
            assert right >> 20 == epoch, "Unexpected cache match epoch"
            match["right"] = right & 0x000fffff
        elif isinstance(right, dict) and isinstance(right.get("prefix"), dict):
            address = right["prefix"].get("addr")
            if isinstance(address, int):
                assert address >> 20 == epoch, "Unexpected cache prefix epoch"
                right["prefix"]["addr"] = address & 0x000fffff
    mangle = result.get("mangle")
    if isinstance(mangle, dict) and mangle.get("key") == mark:
        operands = mangle["value"].get("|")
        assert isinstance(operands, list) and len(operands) == 2
        assert isinstance(operands[1], int) and operands[1] >> 20 == epoch
        assert isinstance(operands[0], dict) and operands[0].get("&", [None])[0] == mark
        mask = operands[0]["&"][1]
        # nft folds (mark & 0xff) | packed into an equivalent mask that also
        # includes the bits already set by packed. Accept only these two forms.
        assert mask in (0xff, operands[1] | 0xff), "Unexpected reserved-bit preservation"
        operands[0]["&"][1] &= 0x000fffff
        operands[1] &= 0x000fffff
    return result


def files():
    paths = [Path("/var/lib/ngfw/running.json")]
    paths += [Path("/usr/local/lib/ngfw", name) for name in ("ngfw-engine", "ngfw-api", "ngfw-proxy")]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


def check(source):
    require_clone()
    output = ROOT / ("activation-" + str(time.time_ns()))
    output.mkdir(mode=0o700)
    original = api("config")
    save(output / "config-before.json", original)
    summary = {"status": "RUNNING", "scope": "SYS-61 real invalid-gateway subcase, native B; not all activation fault stages"}
    save(output / "summary.json", summary)
    running = original["running"]
    interfaces = {row["system_name"]: row for row in running["interfaces"]}
    assert {"fw-wan", "fw-lan", "ens39"} <= interfaces.keys()
    assert interfaces["fw-lan"]["ipv4_addresses"] == ["192.168.10.1/24"]
    assert not json.loads(run("ip", "-j", "route", "show", "exact", "198.51.200.0/24"))
    assert not any(a.get("local") == "192.168.10.99" for link in json.loads(run("ip", "-j", "address")) for a in link["addr_info"])
    before_files = files()
    before_snapshot = json.loads(Path("/var/lib/ngfw/dataplane-applied.json").read_text())
    assert before_snapshot["config"] == running and before_snapshot["generation"] == original["version"]["version"]
    before_nft = json.loads(run("nft", "-j", "-s", "list", "table", "inet", "ngfw"))
    expected_nft = normalized_nft(before_nft, before_snapshot["options"]["epoch"])
    save(output / "applied-before.json", before_snapshot)
    save(output / "nft-before.json", before_nft)
    target = copy.deepcopy(running)
    old_mtu = interfaces["fw-wan"]["mtu"]
    for row in target["interfaces"]:
        if row["system_name"] == "fw-wan":
            row["mtu"] = old_mtu - 1
        if row["system_name"] == "fw-lan":
            row["ipv4_addresses"].append("192.168.10.99/24")
    target["routes"] = target.get("routes") or []
    target["routes"].append({"id": "system-invalid-gateway", "destination_cidr": "198.51.200.0/24",
                             "gateway": "203.0.113.1", "interface_id": interfaces["fw-lan"]["id"],
                             "metric": 200, "enabled": True, "description": "Owned late kernel route failure"})
    save(output / "candidate-under-test.json", target)
    monitor = None
    try:
        run("/usr/local/lib/ngfw/ngfw-engine", "--verify-network", "--state-dir", "/var/lib/ngfw")
        api("config/candidate", "PUT", target)
        validation = api("policies/validate", "POST", {})
        save(output / "candidate-validation.json", validation)
        assert validation.get("valid"), "Fixture must reach actual kernel failure after validation"
        with (output / "kernel-transition.log").open("w") as out, (output / "kernel-transition.stderr").open("w") as err:
            monitor = subprocess.Popen(["stdbuf", "-oL", "ip", "-ts", "monitor", "link", "address", "route"], stdout=out, stderr=err)
            time.sleep(0.1)
            try:
                api("policies/commit", "POST", {"expected_version": original["version"]["version"], "comment": "Owned invalid gateway acceptance"})
            except RuntimeError as exc:
                error = str(exc)
                save(output / "commit-rejection.json", {"error": error})
                assert "HTTP 409" in error and "COMMIT_FAILED" in error and "invalid gateway" in error.lower(), error
            else:
                raise AssertionError("Deliberately invalid kernel route unexpectedly became Running")
            monitor.terminate()
            assert monitor.wait(timeout=5) in (0, -signal.SIGTERM)
            monitor = None
        transition = (output / "kernel-transition.log").read_text()
        address_lines = [line for line in transition.splitlines() if "192.168.10.99/24" in line and "fw-lan" in line]
        assert any("Deleted" in line for line in address_lines) and any("Deleted" not in line for line in address_lines)
        assert "fw-wan" in transition and "mtu " + str(old_mtu - 1) in transition
        after = api("config")
        save(output / "config-after-failure.json", after)
        assert after["running"] == running and after["version"] == original["version"], "Failed activation changed accepted Running"
        assert files() == before_files, "Running file or product binaries changed"
        readback = json.loads(run("ip", "-j", "address"))
        lan = next(row for row in readback if row["ifname"] == "fw-lan")
        assert {a["local"] for a in lan["addr_info"] if a["family"] == "inet"} == {"192.168.10.1"}
        assert next(row for row in readback if row["ifname"] == "fw-wan")["mtu"] == old_mtu
        assert not json.loads(run("ip", "-j", "route", "show", "exact", "198.51.200.0/24"))
        after_snapshot = json.loads(Path("/var/lib/ngfw/dataplane-applied.json").read_text())
        assert after_snapshot["generation"] == before_snapshot["generation"] and after_snapshot["config"] == running
        assert after_snapshot["options"]["epoch"] > before_snapshot["options"]["epoch"]
        after_nft = json.loads(run("nft", "-j", "-s", "list", "table", "inet", "ngfw"))
        save(output / "applied-after.json", after_snapshot)
        save(output / "nft-after.json", after_nft)
        assert normalized_nft(after_nft, after_snapshot["options"]["epoch"]) == expected_nft, "Policy/NAT semantics changed on compensation"
        assert not Path("/var/lib/ngfw/dataplane-applied.json.activation").exists()
        run("/usr/local/lib/ngfw/ngfw-engine", "--verify-network", "--state-dir", "/var/lib/ngfw")
        wait_for(lambda: api("request-gate/health").get("workers_ready") == 2)
        summary.update(status="PASS", routed_controls=routed(source, output, "after-compensation"),
                       orphan_address_absent=True, temporary_address_add_delete_observed=True,
                       temporary_mtu_observed=True, accepted_generation_unchanged=True,
                       cache_epoch_before=before_snapshot["options"]["epoch"], cache_epoch_after=after_snapshot["options"]["epoch"])
    except BaseException as exc:
        summary.update(status="FAIL", error_type=type(exc).__name__, reason=str(exc))
        raise
    finally:
        if monitor and monitor.poll() is None:
            monitor.terminate()
            monitor.wait(timeout=5)
        current = api("config")
        if current["running"] != running:
            api("config/candidate", "PUT", running)
            api("policies/commit", "POST", {"expected_version": current["version"]["version"], "comment": "Restore owned native fixture after failed activation test"})
        api("config/candidate", "PUT", original["candidate"])
        if original["candidate_validation"]["state"] == "VALID":
            api("policies/validate", "POST", {})
        final = api("config")
        assert final["running"] == running and final["candidate"] == original["candidate"]
        assert final["candidate_validation"]["state"] == original["candidate_validation"]["state"]
        summary["candidate_restored"] = True
        save(output / "config-final.json", final)
        save(output / "summary.json", summary)
        print(json.dumps({"activation": summary["status"], "output": str(output)}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--remote-root", required=True, type=Path)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    check(parser.parse_args().source)
