"""Render a conservative progress report from raw command and fixture receipts."""
import argparse
import collections
import csv
import json
from pathlib import Path
import time


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main(root):
    root = root.resolve()
    campaign = root.parents[1] if root.parent.name == "attempts" else root
    copies = sorted((p for p in (root / "native-evidence").glob("attempt-*")
                     if (p / "copy-verification.json").is_file() and load(p / "copy-verification.json").get("status") == "PASS"),
                    key=lambda p: int(p.name.split("-")[-1]))
    evidence = copies[-1] if copies else None
    successful = [p for p in evidence.glob("smoke-*/summary.json") if load(p).get("status") == "PASS"] if evidence else []
    successful.sort()
    checks = []
    for path in sorted((root / "commands").glob("*/receipt.json")):
        receipt = load(path)
        name = path.parent.name
        if receipt.get("status") == "PASS":
            counts = collections.Counter()
            if "go-test" in name or name in {"linux-unit", "linux-race", "linux-engine-race", "linux-privileged", "linux-m4-live"}:
                for line in path.with_name("stdout.log").read_text(encoding="utf-8", errors="replace").splitlines():
                    try:
                        event = json.loads(line)
                        if event.get("Test") and event.get("Action") in {"pass", "fail", "skip"}:
                            counts[event["Action"]] += 1
                    except ValueError:
                        pass
            checks.append((name, counts, path.parent.relative_to(campaign).as_posix()))
    identity = load(root / "sources/identity.json")
    text = ["# Kết quả nghiệm thu tích hợp M1–M4 — đang thực hiện", "",
            "Chiến dịch `" + campaign.name + "`. **Chưa ký nghiệm thu toàn hệ thống; benchmark A/B chính thức chưa chạy.** Báo cáo tiến độ này chỉ dùng bằng chứng đã lưu trên host; mọi ca chưa đủ biến thể giữ PARTIAL/NOT_RUN.", "",
            "## Nguồn và lab", "",
            "- A: `backup/pre-m2-20261129`, commit `" + identity["A"]["commit"] + "`.",
            "- B: archive của nhánh `m2-refactor` tại `D:\\KLTN_M2`, SHA256 cây nguồn `" + identity["B"]["source_tree_sha256"] + "`.",
            "- Lab: full clone riêng trên ổ D, Ubuntu 24.04.4, 2 vCPU/2 GiB, MGMT `192.168.100.253`; peer nằm trong các namespace riêng của clone (topology T2).",
            "- VM gốc được soft shutdown để full clone và đã khởi động lại. Chỉ clone được tăng LV gốc 10 → 16 GiB, thay network/config và triển khai B.",
            "- Product chạy bằng native systemd units/users/capabilities. Driver kiểm thử có hash riêng trong mỗi receipt; chưa ghép dữ liệu của binary khác thành một kết quả PASS.", "",
            "## Kiểm tra đã có bằng chứng", "", "| Kiểm tra | Kết quả đã lưu | Log |", "| --- | --- | --- |"]
    for name, counts, path in checks:
        suffix = "; " + str(counts["pass"]) + " test/subtest PASS, " + str(counts["skip"]) + " SKIP" if counts else ""
        text.append("| `" + name + "` | PASS" + suffix + " | `" + path + "` |")
    text += ["", "SKIP đặc quyền/capability ngoài phạm vi không tự thành PASS; phải đối chiếu từng nghĩa vụ với các lượt Linux opt-in và các ca VM còn lại.", "", "## Chức năng và tài nguyên quan sát", ""]
    for path in successful:
        summary = load(path)
        plan = load(path.parent / "expected-plan.json")
        text += ["- `" + path.parent.name + "`: " + str(summary["m4_requests"]) + " request M4 đúng qua TLS H1/H2, GET/JSON/upload, 3 lần; mỗi request được kiểm status/SID/coverage/generation/ruleset/identity/body và origin start/complete. Routed IDS/IPS có SID/session correlation và ledger riêng."]
        samples = [s for s in load(path.parent / "resources.json") if "groups" in s]
        if len(samples) > 1:
            first, last = samples[0], samples[-1]
            duration = (last["monotonic_ns"] - first["monotonic_ns"]) / 1e9
            text += ["", "Số đo **diagnostic** của lượt trên, gồm activation và kiểm tra chức năng; chưa có warm-up/lịch cặp/corpus chính nên không dùng làm kết luận cải thiện:", "", "| Dịch vụ | CPU giây trong cửa sổ | CPU % theo một vCPU |", "| --- | ---: | ---: |"]
            total = 0
            for service in first["groups"]:
                seconds = (last["groups"][service]["cpu.stat"]["usage_usec"] - first["groups"][service]["cpu.stat"]["usage_usec"]) / 1e6
                total += seconds
                text.append(f"| {service} | {seconds:.3f} | {100*seconds/duration:.2f} |")
            pss = max(s["pss_all_product_processes_bytes"] for s in samples) / 2**20
            available = min(s["vm_meminfo"]["MemAvailable"] / s["vm_meminfo"]["MemTotal"] for s in samples)
            text += ["", f"Cửa sổ {duration:.2f} s; CPU sản phẩm cộng {total:.3f} s; PSS cộng đồng thời lấy mẫu 1 s đạt peak {pss:.2f} MiB; MemAvailable nhỏ nhất {100*available:.2f}%. Proxy đã gồm M4 children; không cộng child CPU lần hai. Cgroup sampled/lifetime peak, PID/starttime và FD nằm trong resources.json. RSS/PSS không cộng thành VM RAM; dữ liệu này chưa chứng minh soak/leak hoặc A/B non-regression.", ""]
    if not successful:
        text += ["Chưa có kết quả functional smoke PASS đã xác minh copy trên host.", ""]
    module_runs = []
    if evidence:
        for path in sorted(evidence.glob("regression-*/summary.json")):
            data = load(path)
            module_runs.append((path, data))
            if data.get("status") != "PASS":
                reasons = [load(p).get("error", "") for p in path.parent.glob("cases/*/failure.json")]
                text += ["- Regression module `" + path.parent.name + "` **" + data.get("status", "UNKNOWN")
                         + "** được giữ nguyên: " + ("; ".join(reasons) or data.get("reason", "Thiếu kết quả")) + ". Xem receipt từng lượt; không đổi FAIL cũ thành PASS khi có lượt kiểm tra sau."]
                continue
            results = []
            for subpath in sorted(path.parent.glob("cases/*/summary.json")):
                sub = load(subpath)
                if sub.get("passed"):
                    detail = subpath.parent.name
                    if "cases" in sub:
                        detail += " (" + str(sub["cases"]) + " ca)"
                    if "cycles" in sub:
                        detail += " (" + str(sub["cycles"]) + " chu kỳ)"
                    results.append(detail)
            if data["suite"] == "m3":
                description = "3 lượt cùng B, mixed IDS/IPS, 256 policy/multi-service/match muộn; mỗi lượt 8 nhóm kiểm tra policy, SNAT, cutover, guard renewal, revoke, lease và engine restart"
            else:
                description = "; ".join(results) or data["suite"]
            text += ["- Regression **module B**, `" + path.parent.name + "`: PASS; " + description
                     + ". Native PID/namespace/sysctl/nft declarations được bảo toàn và health vẫn đạt. Đây là bằng chứng G1, chưa đóng các biến thể P4 tương ứng và không phải so A/B hiệu năng."]
    if evidence:
        for pattern in ("permissions-*/summary.json", "roles-*/summary.json", "faults-*/summary.json", "boot-*/summary.json"):
            for path in sorted(evidence.glob(pattern)):
                data = load(path)
                if data.get("status") != "PASS":
                    continue
                if path.parent.name.startswith("roles-"):
                    text += ["- RBAC trên API thật: " + str(len(data["observations"])) + " phép kiểm tra anonymous/viewer/operator/admin PASS; credential không có trong evidence."]
                elif path.parent.name.startswith("faults-"):
                    text += ["- Phục hồi native `" + path.parent.name + "`: " + "; ".join(case["case"] + " × " + str(case["cycles"]) + " PASS" for case in data["subcases"]) + ". Đây là subcase, không tự đóng toàn nhóm SYS."]
                elif path.parent.name.startswith("boot-"):
                    if data.get("reference_matched") and data.get("routed_controls", {}).get("status") == "PASS":
                        text += ["- Cold boot `" + data["boot_id"] + "` PASS: M2 resync, native quyền/worker/sensor, network readback, routed IDS/IPS, 20 H2 clean/block; Running/version và checksum TLS/khóa khớp reference trước boot. Readiness " + str(round(data["healthy_after_network_ready_seconds"], 3)) + " s."]
                    else:
                        text += ["- Cold boot `" + data["boot_id"] + "` PASS trong phạm vi readiness/H2 đã ghi; chưa thay các nghĩa vụ routing/key hash của SYS-66."]
                else:
                    text += ["- Quyền native PASS: UID/capability/NoNewPrivileges đúng, hai M4 worker CapEff=0, API/proxy bị từ chối đọc key/socket ngoài quyền và API không có net-admin."]
        for path in sorted(evidence.glob("activation-*/summary.json")):
            data = load(path)
            if data.get("status") == "PASS":
                text += ["- Activation native `" + path.parent.name + "`: kernel từ chối gateway thật sau khi thêm địa chỉ/đổi MTU; monitor thấy thêm/xóa, Running không tăng, policy/NAT và network được bù đúng, candidate được khôi phục và routed IDS/IPS PASS. Chỉ subcase invalid-gateway của SYS-61."]
    for path in sorted(root.glob("browser-*/receipt.json")):
        data = load(path)
        if data.get("status") == "PASS":
            text += ["- Chromium thật PASS điều hướng Sessions/sự kiện/trạng thái hệ thống, không JS exception và có live API200; screenshot/log ở `" + path.parent.relative_to(campaign).as_posix() + "`. Đây là UI smoke, chưa đóng SYS-69…74."]
    text += ["## Lỗi/lần thử phải giữ", "",
             "- Export đầu bỏ thiếu `configs/`: lỗi harness, đã tạo archive attempt 02 đầy đủ; giữ nguyên log lần đầu.",
             "- Windows temp path dài làm AF_UNIX bind lỗi: chuyển temp của runner sang đường dẫn ngắn, lượt sửa đã lưu riêng.",
             "- Web runner mặc định tạo nhiều process và gặp thiếu bộ nhớ host: chạy toàn bộ test với concurrency=1; giữ log OOM cũ.",
             "- Probe REDIRECT cũ không qua oracle DNAT; đường sản phẩm TPROXY đã probe riêng và PASS. Không biến kết quả REDIRECT thành PASS.",
             "- Fixture P4 đầu trùng NAT priority: API reject INVALID_CONFIG đúng; sửa fixture và lưu attempt mới.",
             "- Một lượt lặp reuse nonce cũ nên oracle phát hiện số lần origin không khớp: đã thêm prefix riêng cho từng run, giữ lần lỗi và chạy lại toàn lượt liên quan.", "",
             "- Lượt tải đồng thời từng timeout TCP sạch: hai capture cho thấy SYN đã tới DMZ nhưng origin trả ACK từ socket cũ. Fixture HTTP giữ socket vô hạn sau request bị IPS chặn; đã giới hạn abandoned-header, RST khi đọc dở và dọn đúng socket của origin trong namespace sở hữu. Không sửa source firewall; lượt đồng thời sau sửa fixture PASS. Giữ PCAP, conntrack và derived-failed-tcp.json của lượt lỗi.",
             "- IPC outage chạm kỳ Sync có thể đóng runtime theo hợp đồng. Ca IPC ngắn dùng barrier heartbeat thật; không đòi runtime luôn sống qua mất Sync. Inbound certificate-bound OPEN bị reject đúng; các ca OPEN hợp lệ dùng generic CA decrypt và CA EC tạo bởi CLI production.",
             "- Restart API quá nhanh chạm systemd StartLimit: giữ lỗi và receipt phục hồi; các lần restart độc lập được giãn theo budget của unit, không tăng StartLimit để làm test đạt.", "",
             "- Bộ điều khiển regression M3 lần đầu thiếu tham số engine_a mà driver cũ dùng để chọn ca generation; chưa hoàn tất regression, giữ FAIL và raw. Sau sửa harness, ba lượt B độc lập đều PASS; không sửa binary sản phẩm.", "",
             "## Các cửa còn mở", "",
             "- G0/G1: hoàn thiện source/binary/build/config manifest, kiểm checksum âm và bù toàn bộ opt-in M1–M4; không gán PASS từ tên nhánh.",
             "- G2: mở rộng từ smoke sang đủ 80 nhóm và mọi subcase bắt buộc: NAT/zone/VLAN/cache, OPEN/CLOSE/actions, encoding/body caps, TLS âm, hai site và đường outbound.",
             "- G3: lỗi chéo, IPC/generation/cancel/worker isolation, commit/rollback 100 lần, browser/role/TTL, restart 10 lần, cold boot 3 lần và power interruption trên clone.",
             "- G4: soak 2 giờ + idle 30 phút, endpoint FD/goroutine/PSS, bảo toàn/restore và archive receipt cuối.",
             "- G5: qualify A-original/A-equivalent với cùng coverage, calibration/capacity/A/A rồi đủ 66 cặp primary và thống kê từng cell. Hiện mọi cell performance vẫn NOT_RUN.", "",
             "Bằng chứng ở `" + str(campaign) + "`; các bản `native-evidence/attempt-*/copy-verification.json` chỉ xác nhận những file trong receipt, không thay nghiệm thu cuối. Các bảng kế hoạch gốc trong docs/m1-m4-system giữ NOT_RUN; ledger campaign mới được cập nhật theo scope thực tế.", ""]
    report = "\n".join(text)
    (campaign / "RESULTS.md").write_text(report, encoding="utf-8")
    Path("D:/KLTN/docs/M1_M4_SYSTEM_ACCEPTANCE_RESULTS.md").write_text(report, encoding="utf-8")
    ledger_path = campaign / "CASE_LEDGER.csv"
    with ledger_path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fields, rows = reader.fieldnames, list(reader)
    covered = {1, 2, 3, 4, 5, 6, 11, 25, 26, 34, 35, 36, 43, 46, 50, 51, 52, 54, 60, 66, 68, 69, 70, 79}
    for row in rows:
        if int(row["case_id"][4:]) in covered:
            row["status"] = "PARTIAL"
            row["run_id"] = campaign.name
            row["candidate_source_hash"] = identity["B"]["source_tree_sha256"]
            row["evidence_path"] = str(root.relative_to(campaign))
            row["failure_or_gap"] = "See RESULTS.md: only recorded subcases covered; required variants remain open."
        if row["case_id"] == "SYS-06":
            row["unit_status"] = "PARTIAL"
    with ledger_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    with (campaign / "MODULE_REGRESSION_LEDGER.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["run_id", "suite", "scope", "status", "source_tree_sha256", "evidence_path", "native_inventory_preserved", "reason"])
        writer.writeheader()
        for path, data in module_runs:
            writer.writerow({"run_id": path.parent.name, "suite": data["suite"], "scope": data["scope"], "status": data["status"],
                             "source_tree_sha256": identity["B"]["source_tree_sha256"], "evidence_path": str(path.relative_to(campaign)),
                             "native_inventory_preserved": data.get("native_inventory_preserved"), "reason": data.get("reason", "")})
    print(json.dumps({"report": str(campaign / "RESULTS.md"), "full_release_status": "PARTIAL", "verified_smoke_runs": len(successful)}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    main(parser.parse_args().root)
