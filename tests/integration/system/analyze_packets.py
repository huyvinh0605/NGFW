"""Join a failed routed client with the two real packet captures and events."""
import argparse
import collections
import ipaddress
import json
from pathlib import Path
import statistics
import struct


def packets(path):
    data = path.read_bytes()
    magic = data[:4]
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
               b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
    endian, multiplier = formats[magic]
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    if linktype != 1:
        raise ValueError("Expected Ethernet capture")
    offset, result = 24, []
    while offset + 16 <= len(data):
        sec, fraction, length, original = struct.unpack_from(endian + "IIII", data, offset)
        frame = data[offset + 16:offset + 16 + length]
        offset += 16 + length
        if len(frame) < 34:
            continue
        ether, ip = struct.unpack_from("!H", frame, 12)[0], 14
        if ether == 0x8100:
            ether, ip = struct.unpack_from("!H", frame, 16)[0], 18
        if ether != 0x0800 or frame[ip + 9] != 6:
            continue
        tcp = ip + (frame[ip] & 15) * 4
        if len(frame) < tcp + 20:
            continue
        sport, dport, seq, ack = struct.unpack_from("!HHII", frame, tcp)
        payload = tcp + (frame[tcp + 12] >> 4) * 4
        result.append({"utc_ns": sec * 10**9 + fraction * multiplier,
                       "src": str(ipaddress.IPv4Address(frame[ip+12:ip+16])),
                       "dst": str(ipaddress.IPv4Address(frame[ip+16:ip+20])),
                       "sport": sport, "dport": dport, "seq": seq, "ack": ack, "flags": frame[tcp + 13],
                       "payload_bytes": len(frame) - payload,
                       "payload_fixture_preview": frame[payload:payload+180].decode("ascii", errors="replace")})
    return result


def main(evidence, smoke):
    evidence = evidence.resolve()
    target = evidence / smoke
    samples = [s for s in json.loads((target / "resources.json").read_text()) if "utc_ns" in s]
    offset = statistics.median(s["utc_ns"] - s["monotonic_ns"] for s in samples)
    wan, dmz = packets(target / "fw-wan.pcap"), packets(target / "fw-dmz.pcap")
    failed = []
    for path in target.glob("*-routed-client.json"):
        for row in json.loads(path.read_text()):
            if not row.get("marker") and row.get("status") is None:
                failed.append({"file": path.name, "client": row})
    latest = sorted(evidence.glob("readback-*/security-events-all-pages.json"))[-1]
    events = json.loads(latest.read_text())["items"]
    for case in failed:
        start = case["client"]["sent_ns"] + offset
        syn = [p for p in wan if p["src"] == "192.0.2.10" and p["dst"] == "10.20.0.10" and p["dport"] == 18081
               and p["flags"] & 0x12 == 0x02 and abs(p["utc_ns"] - start) < 25_000_000]
        case["sent_utc_ns_estimate"] = start
        case["syn_candidates"] = syn
        case["flows"] = []
        for source_port in sorted({p["sport"] for p in syn}):
            def belongs(p):
                return (p["src"], p["sport"], p["dst"], p["dport"]) in (("192.0.2.10", source_port, "10.20.0.10", 18081), ("10.20.0.10", 18081, "192.0.2.10", source_port))
            case["flows"].append({"source_port": source_port, "wan_packets": [p for p in wan if belongs(p)],
                                  "dmz_packets": [p for p in dmz if belongs(p)],
                                  "matching_security_events": [e for e in events if (e.get("observed_tuple") or {}).get("src_port") == source_port
                                                               and (e.get("observed_tuple") or {}).get("dst_port") == 18081]})
    output = target / "derived-failed-tcp.json"
    output.write_text(json.dumps({"method": "Pcap UTC joined to same-kernel client monotonic using sampled clock offset", "failed_clients": failed}, indent=2))
    for case in failed:
        print(json.dumps({"case": case["client"]["path"], "flows": [{"source_port": f["source_port"], "wan_packets": len(f["wan_packets"]),
                          "dmz_packets": len(f["dmz_packets"]), "wan_flags": [p["flags"] for p in f["wan_packets"]],
                          "security_events": [{k: e.get(k) for k in ("observed_at", "verdict", "signature_id", "session_id", "suricata_flow_id", "policy_generation")} for e in f["matching_security_events"]]} for f in case["flows"]]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--smoke", required=True)
    args = parser.parse_args()
    main(args.evidence, args.smoke)
