"""Real routed controls on the owned native P4 fixture, with origin oracle."""
import collections
from datetime import datetime
import json
import time
from pathlib import Path
from native_peer import allocate_ports

from native_lab import ROOT, api, require_clone, run, save, wait_for


def routed(source, output, label, ips_live=True):
    require_clone()
    cases = []
    for mode, port in (("ids", 18080), ("ips", 18081)):
        for marker in (False, True):
            cases.append({"dest": "10.20.0.10", "source": "192.0.2.10", "port": port,
                          "path": "/native/" + output.name + "/" + label + "/" + mode + "/" + str(marker),
                          "marker": "NGFW_M3_TEST_" + label if marker else "",
                          "timeout": 0.5 if mode == "ips" and marker else 2})
    for case, port in zip(cases, allocate_ports(len(cases))):
        case["source_port"] = port
    started = time.time_ns()
    save(output / (label + "-routed-expected.json"), {"started_utc_ns": started, "cases": cases})
    rows = json.loads(run("ip", "netns", "exec", "sys1-wan", "python3",
                          Path(__file__).with_name("native_peer.py"), "cases", json.dumps({"cases": cases})))
    save(output / (label + "-routed-client.json"), rows)
    assert len(rows) == len(cases), "Routed control count mismatch"
    for row, case in zip(rows, cases):
        mode = "ids" if case["port"] == 18080 else "ips"
        expected = None if ips_live and mode == "ips" and case["marker"] else 200
        assert row["status"] == expected, "Routed outcome mismatch: " + json.dumps(row)
        if not case["marker"] or (mode == "ips" and not ips_live):
            continue

        def event():
            cursor = ""
            for _ in range(32):
                url = "security/events?signature_id=9900100&sensor_id=" + mode + "&limit=200"
                page = api(url + ("&cursor=" + cursor if cursor else ""))
                for item in page["items"]:
                    timestamp = item.get("observed_at") or item.get("ingested_at", "")
                    observed = int(datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp() * 1e9) if timestamp else 0
                    identity = item.get("observed_tuple") or {}
                    if (identity.get("src_ip") == case["source"] and identity.get("dst_ip") == case["dest"]
                            and identity.get("src_port") == row["source"][1] and identity.get("dst_port") == case["port"]
                            and item.get("capture_mode") == mode.upper() and item.get("correlation_state") == "CORRELATED"
                            and observed >= started):
                        return item
                if not page.get("has_more"):
                    return None
                cursor = page["next_cursor"]
            raise RuntimeError("Security-event pagination exceeded declared bound")

        try:
            row["matched_event"] = wait_for(event, seconds=10)
        except BaseException:
            save(output / (label + '-routed-failure-readback.json'), {
                'case': case, 'client': row,
                'events': api('security/events?signature_id=9900100&sensor_id=' + mode + '&limit=200'),
                'health': api('inspection/health'), 'stats': api('stats/system'),
                'sessions': api('sessions?connection_type=FORWARD&page_size=100&source_ip=' + case['source']
                                + '&source_port=' + str(case['source_port']))})
            raise
        assert row["matched_event"]["verdict"] == ("DROP" if mode == "ips" else "ALERT")
    origins = [json.loads(line) for line in (ROOT / "origin-dmz.jsonl").read_text().splitlines()]
    counts = collections.Counter(row["path"] for row in origins)
    for row in rows:
        assert counts[row["path"]] == int(row["status"] == 200), "Routed origin count mismatch"
    save(output / (label + "-routed-verified.json"), rows)
    return {"status": "PASS", "requests": len(rows), "ids_alert_origin": 1,
            "ips_marker_origin": 0 if ips_live else 1, "ips_live": ips_live}
