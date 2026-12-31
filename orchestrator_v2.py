#!/usr/bin/env python3
"""Sinh lưu lượng có nhãn cho phòng lab 3 VM, để đo và để train lại flow classifier.

Chạy trên VM WAN (nguồn 192.0.2.1), đích là VM LAN sau firewall. Cần quyền root cho hping3/nmap.
Mỗi cửa sổ dài 1 phút UTC; tham số của mỗi cửa sổ được random nên model không chỉ học đúng một hình dạng.

    sudo ./orchestrator_v2.py --cycles 6 --seed 1          # một lần chạy để train
    sudo ./orchestrator_v2.py --cycles 3 --seed 999        # lần khác, seed khác, để riêng làm TEST
    ./orchestrator_v2.py --cycles 2 --dry-run              # chỉ in kế hoạch + ghi nhãn, không phát traffic

QUAN TRỌNG trước khi chạy thật:
* VM LAN phải có web server đang chạy ở cổng 80 với /index.html và /data5m.bin, và nếu đo dò mật khẩu thì có /login.
  (Lượt 09:01-09:11 ngày 29/12 hỏng vì server không chạy: mọi kết nối "HTTP bình thường" đều bị RST ngay.)
* Chạy thử --dry-run trước để xem kế hoạch, rồi mới bỏ cờ đó.
* Giữ số gói mỗi cửa sổ dưới trần 50.000 của worker (CAP_FLOWS) để mọi flow đều được chấm.
"""
import argparse
import csv
import json
import random
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone

TARGET = "192.168.10.10"
CAP_FLOWS = 45_000          # dưới trần MAX_FLOWS_PER_WINDOW = 50_000 của worker.py
OPEN_PORTS = [80, 443, 8080]
CLOSED_PORTS = [81, 8443, 9099]

# Các loại cửa sổ. benign=0, attack=1. Tham số được random trong khoảng cho từng loại khi lập kế hoạch.
BENIGN = ["http_light", "http_download", "http_heavy", "http_burst"]
ATTACK = ["syn_flood", "udp_flood", "port_scan", "web_bruteforce"]


def have(tool):
    return shutil.which(tool) is not None


def rate_count(rng, pps_lo, pps_hi, dur):
    """pps và số gói cho một cửa sổ flood, bảo đảm số gói nằm dưới CAP_FLOWS."""
    pps = rng.randint(pps_lo, pps_hi)
    count = min(int(pps * dur), CAP_FLOWS)
    return pps, count


def plan_window(rng, scenario, tools):
    """Trả về dict tham số đã random cho một cửa sổ (chưa phát traffic)."""
    dur = rng.randint(8, 48)
    p = {"scenario": scenario, "duration": dur}
    if scenario in BENIGN:
        p["label"] = 0
        p["dest_port"] = 80
        if scenario == "http_light":
            p["gap"] = round(rng.uniform(0.5, 1.5), 2)
        elif scenario == "http_heavy":
            p["gap"] = round(rng.uniform(0.05, 0.3), 2)
        elif scenario == "http_burst":
            p["concurrency"] = rng.randint(4, 20)   # nhiều curl song song: tải cao nhưng hợp lệ
            p["gap"] = round(rng.uniform(0.1, 0.5), 2)
        elif scenario == "http_download":
            p["rate_limit"] = rng.choice(["512k", "1M", "2M"])
        return p
    p["label"] = 1
    if scenario == "syn_flood":
        # cổng mở -> đích trả SYN-ACK/RST; cổng đóng -> im lặng. Cho cả hai để model thấy đủ kiểu.
        p["dest_port"] = rng.choice(OPEN_PORTS + CLOSED_PORTS)
        p["pps"], p["count"] = rate_count(rng, 30, 3000, dur)
    elif scenario == "udp_flood":
        p["dest_port"] = rng.choice([53, 123, 5060, 8080] + CLOSED_PORTS)
        p["payload"] = rng.choice([0, 16, 64, 200])
        p["pps"], p["count"] = rate_count(rng, 30, 3000, dur)
    elif scenario == "port_scan":
        lo = rng.randint(1, 20000)
        p["port_range"] = f"{lo}-{lo + rng.randint(400, 5000)}"
    elif scenario == "web_bruteforce":
        p["dest_port"] = 80
        p["attempts"] = rng.randint(200, 3000)
        p["gap"] = round(rng.uniform(0.01, 0.1), 3)
    return p


def build_plan(rng, cycles, tools):
    """Danh sách cửa sổ: xen kẽ benign/attack, thỉnh thoảng một cửa sổ trộn, thứ tự xáo trộn mỗi cycle."""
    attacks = [a for a in ATTACK if a not in ("syn_flood", "udp_flood", "port_scan") or have("hping3") or have("nmap")]
    windows = []
    for _ in range(cycles):
        bs, ats = rng.sample(BENIGN, len(BENIGN)), rng.sample(attacks, len(attacks))
        for i in range(max(len(bs), len(ats))):
            if i < len(bs):
                windows.append(plan_window(rng, bs[i], tools))
            if i < len(ats):
                w = plan_window(rng, ats[i], tools)
                if rng.random() < 0.3:          # cửa sổ trộn: tấn công + người dùng bình thường chạy cùng lúc
                    w["mix_benign"] = plan_window(rng, rng.choice(BENIGN), tools)
                windows.append(w)
    return windows


# --- phát traffic -----------------------------------------------------------

def http_loop(target, port, path, dur, gap, rate_limit=None):
    end = time.time() + dur
    base = ["curl", "-s", "-o", "/dev/null", "--max-time", "15"]
    if rate_limit:
        base += ["--limit-rate", rate_limit]
    while time.time() < end:
        subprocess.run(base + [f"http://{target}:{port}{path}"], check=False)
        time.sleep(gap)


def http_burst(target, port, dur, conc, gap):
    end = time.time() + dur
    while time.time() < end:
        ps = [subprocess.Popen(["curl", "-s", "-o", "/dev/null", "--max-time", "15", f"http://{target}:{port}/index.html"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for _ in range(conc)]
        for x in ps:
            x.wait()
        time.sleep(gap)


def web_bruteforce(target, port, attempts, gap):
    for i in range(attempts):
        subprocess.run(["curl", "-s", "-o", "/dev/null", "--max-time", "5", "-d", f"user=admin&pass=p{i}",
                        f"http://{target}:{port}/login"], check=False)
        time.sleep(gap)


def flood(target, p, udp):
    if have("hping3"):
        cmd = ["hping3", "-p", str(p["dest_port"]), "-i", f"u{int(1_000_000 / p['pps'])}", "-c", str(p["count"]), target]
        cmd[1:1] = (["--udp", "-d", str(p["payload"])] if udp else ["-S"])
        subprocess.run(["timeout", str(p["duration"] + 5)] + cmd, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        print("  (bỏ qua: không có hping3)", flush=True)


def port_scan(target, p):
    if have("nmap"):
        subprocess.run(["nmap", "-sS", "-T4", "-p", p["port_range"], "-n", target],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elif have("hping3"):
        subprocess.run(["timeout", str(p["duration"] + 5), "hping3", "-S", "--scan", p["port_range"], target],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        print("  (bỏ qua: không có nmap/hping3)", flush=True)


def execute(target, p):
    s = p["scenario"]
    if s == "http_light" or s == "http_heavy":
        http_loop(target, 80, "/index.html", p["duration"], p["gap"])
    elif s == "http_download":
        http_loop(target, 80, "/data5m.bin", p["duration"], 2.0, p["rate_limit"])
    elif s == "http_burst":
        http_burst(target, 80, p["duration"], p["concurrency"], p["gap"])
    elif s == "web_bruteforce":
        web_bruteforce(target, 80, p["attempts"], p["gap"])
    elif s == "syn_flood":
        flood(target, p, udp=False)
    elif s == "udp_flood":
        flood(target, p, udp=True)
    elif s == "port_scan":
        port_scan(target, p)


def wait_minute():
    time.sleep(60.0 - (time.time() % 60.0))


FIELDS = ["window_id", "window_start_utc", "window_end_utc", "scenario", "ground_truth",
          "src_ip", "dest_port", "proto", "pps", "count", "duration", "mixed_with", "params"]


def row(idx, start_utc, end_utc, p):
    proto = {"udp_flood": "UDP"}.get(p["scenario"], "TCP")
    extra = {k: v for k, v in p.items() if k not in ("scenario", "label", "dest_port", "pps", "count", "duration", "mix_benign")}
    return {"window_id": idx, "window_start_utc": start_utc, "window_end_utc": end_utc, "scenario": p["scenario"],
            "ground_truth": p["label"], "src_ip": "192.0.2.1", "dest_port": p.get("dest_port", ""),
            "proto": proto, "pps": p.get("pps", ""), "count": p.get("count", ""), "duration": p["duration"],
            "mixed_with": p.get("mix_benign", {}).get("scenario", ""), "params": json.dumps(extra, ensure_ascii=False)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default=TARGET)
    ap.add_argument("--cycles", type=int, default=4, help="số chu kỳ; mỗi chu kỳ ~8 cửa sổ (4 benign + 4 attack)")
    ap.add_argument("--seed", type=int, default=1, help="đổi seed cho mỗi lần chạy; dùng seed riêng cho lần giữ làm test")
    ap.add_argument("--output", default="ground_truth_v2.csv")
    ap.add_argument("--dry-run", action="store_true", help="chỉ in kế hoạch và ghi nhãn, không phát traffic")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    tools = {t: have(t) for t in ("hping3", "nmap", "curl")}
    windows = build_plan(rng, a.cycles, tools)
    print(f"seed={a.seed} công cụ={tools} tổng {len(windows)} cửa sổ đo "
          f"+ 1 warm-up + 3 phút chờ ≈ {len(windows) + 4} phút", flush=True)

    with open(a.output, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        if not a.dry_run:
            wait_minute()
            print("warm-up (không ghi nhãn)", flush=True)
            execute(a.target, {"scenario": "http_light", "duration": 20, "gap": 1.0})
        for idx, p in enumerate(windows, 1):
            if not a.dry_run:
                wait_minute()
            start = datetime.now(timezone.utc) if not a.dry_run else datetime(2026, 1, 1, tzinfo=timezone.utc)
            start_utc = start.strftime("%Y-%m-%dT%H:%M:00Z")
            end_utc = start.replace(second=p["duration"] % 60).strftime("%Y-%m-%dT%H:%M:%SZ")
            mix = p.get("mix_benign")
            print(f"[{start_utc}] {idx}/{len(windows)} {p['scenario']:14s} GT={p['label']} "
                  f"port={p.get('dest_port','')} pps={p.get('pps','')} dur={p['duration']}"
                  + (f" + trộn {mix['scenario']}" if mix else ""), flush=True)
            w.writerow(row(idx, start_utc, end_utc, p))
            f.flush()
            if a.dry_run:
                continue
            if mix:   # cửa sổ trộn: người dùng bình thường chạy song song với đợt tấn công
                t = threading.Thread(target=execute, args=(a.target, mix), daemon=True)
                t.start()
                execute(a.target, p)
                t.join(timeout=10)
            else:
                execute(a.target, p)

    if not a.dry_run:
        print("Xong các cửa sổ. Chờ 180 s để NGFW chấm cửa sổ cuối...", flush=True)
        time.sleep(180)
    print(f"Hoàn tất. Nhãn ở {a.output}. Trên NGFW: chụp ml_snapshot.json và copy eve.json của IPS.")


if __name__ == "__main__":
    main()
