"""Real Chromium UI fixtures. No VM, real API, preview server or real credentials.

All page HTTP requests and WebSockets are fulfilled or denied in Playwright.
The app is built from the selected source; only the build output is served.
"""
from __future__ import annotations

import argparse
import copy
import ctypes
from datetime import datetime, timezone
import hashlib
import json
import mimetypes
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time
from urllib.parse import unquote, urlsplit

ORIGIN = "http://127.0.0.1:43871"
CASE_IDS = ["D01-json", "D01-policy", "D01-profile"]


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def delta(before, after, path=""):
    """Independent semantic comparison: dict ordering ignored; array ordering kept."""
    changes = []
    if type(before) is not type(after):
        return [{"path": path or "/", "kind": "type_or_value", "before": before, "after": after}]
    if isinstance(before, dict):
        for key in sorted(before.keys() | after.keys()):
            child = path + "/" + str(key).replace("~", "~0").replace("/", "~1")
            if key not in before:
                changes.append({"path": child, "kind": "added", "after": after[key]})
            elif key not in after:
                changes.append({"path": child, "kind": "removed", "before": before[key]})
            else:
                changes.extend(delta(before[key], after[key], child))
    elif isinstance(before, list):
        if len(before) != len(after):
            changes.append({"path": path, "kind": "length", "before": len(before), "after": len(after)})
        for index in range(min(len(before), len(after))):
            changes.extend(delta(before[index], after[index], path + "/" + str(index)))
    elif before != after:
        changes.append({"path": path or "/", "kind": "changed", "before": before, "after": after})
    return changes


def source_manifest(source):
    web = source / "web"
    paths = sorted(p for p in (web / "src").rglob("*") if p.is_file())
    paths += [web / name for name in ("index.html", "package.json", "package-lock.json", "vite.config.ts") if (web / name).exists()]
    return {p.relative_to(source).as_posix(): digest(p) for p in paths}


def build_frontend(source, output):
    """Programmatic Vite build avoids source config cache and existing web/dist."""
    web = source / "web"
    build_dir = output / "frontend"
    assert not build_dir.exists(), "Use a fresh output directory; prior evidence is immutable"
    script = output / "build.mjs"
    script.write_text(
        "import {build} from " + json.dumps((web / "node_modules/vite/dist/node/index.js").as_uri()) + ";\n"
        "import react from " + json.dumps((web / "node_modules/@vitejs/plugin-react/dist/index.mjs").as_uri()) + ";\n"
        "await build({configFile:false,root:" + json.dumps(str(web)) + ",plugins:[react()],"
        "cacheDir:" + json.dumps(str(output / "vite-cache")) + ",build:{outDir:"
        + json.dumps(str(build_dir)) + ",emptyOutDir:false,sourcemap:false}});\n",
        encoding="utf-8",
    )
    start = now()
    result = subprocess.run(["node", str(script)], cwd=output, capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=180,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    (output / "build.stdout.txt").write_text(result.stdout, encoding="utf-8")
    (output / "build.stderr.txt").write_text(result.stderr, encoding="utf-8")
    write_json(output / "build-receipt.json", {"started_at": start, "finished_at": now(),
               "exit_code": result.returncode, "config_file_loaded": False,
               "proxy_enabled": False, "out_dir": str(build_dir), "script_sha256": digest(script)})
    if result.returncode:
        raise RuntimeError("Frontend build failed; see build stdout/stderr")
    return build_dir


class WindowsProcessHandles:
    """Hold handles to exact observed browser processes, even if PIDs get reused."""
    def __init__(self):
        self.processes = []
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True) if os.name == "nt" else None
        if self.kernel:
            self.kernel.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
            self.kernel.OpenProcess.restype = ctypes.c_void_p
            self.kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
            self.kernel.CloseHandle.argtypes = [ctypes.c_void_p]

    def capture(self, browser, phase="browser-start"):
        session = browser.new_browser_cdp_session()
        try:
            for process in session.send("SystemInfo.getProcessInfo")["processInfo"]:
                pid = int(process["id"])
                handle = self.kernel.OpenProcess(0x00100000 | 0x1000, False, pid) if self.kernel else None
                created = ctypes.c_ulonglong()
                exited, kernel_time, user_time = ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong()
                creation = None
                if handle:
                    self.kernel.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(ctypes.c_ulonglong)] * 4
                    if self.kernel.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited), ctypes.byref(kernel_time), ctypes.byref(user_time)):
                        creation = created.value
                self.processes.append({"pid": pid, "type": process["type"], "observed_at": now(),
                                       "phase": phase, "creation_filetime_100ns": creation, "handle": handle})
        finally:
            session.detach()

    def finish(self):
        receipt = []
        for entry in self.processes:
            item = {key: value for key, value in entry.items() if key != "handle"}
            if self.kernel and entry["handle"]:
                result = self.kernel.WaitForSingleObject(entry["handle"], 10000)
                item["exit_verified_on_same_process_handle"] = result == 0
                item["wait_result"] = result
                self.kernel.CloseHandle(entry["handle"])
            else:
                item["exit_verified_on_same_process_handle"] = None
            receipt.append(item)
        return receipt


class Fixture:
    def __init__(self, seed, build, case_dir):
        self.original = copy.deepcopy(seed)
        self.running = copy.deepcopy(seed)
        self.candidate = copy.deepcopy(seed)
        self.build = build.resolve()
        self.case_dir = case_dir
        self.token = secrets.token_urlsafe(24)  # Local fake credential, never persisted in evidence.
        self.network, self.ws, self.violations, self.writes, self.config_reads = [], [], [], [], []
        self.state_sequence = 0

    def export(self):
        return {"running": copy.deepcopy(self.running), "candidate": copy.deepcopy(self.candidate),
                "version": {"version": 220}, "candidate_valid": True,
                "candidate_validation": {"state": "VALID"}}

    def response(self, route, path, method, status, data=None, code=None):
        self.network.append({"at": now(), "method": method, "path": path, "status": status,
                             "source": "IN_MEMORY_FIXTURE", "sequence": self.state_sequence})
        payload = {"success": True, "data": data} if status < 400 else {
            "success": False, "error": {"code": code or "FIXTURE_UNMODELED", "message": code or "Fixture response"}}
        route.fulfill(status=status, content_type="application/json", body=json.dumps(payload))

    def route(self, route):
        request = route.request
        url = urlsplit(request.url)
        path, method = url.path, request.method
        if f"{url.scheme}://{url.netloc}" != ORIGIN:
            self.violations.append({"kind": "OUTSIDE_FIXTURE_ORIGIN", "method": method, "origin": f"{url.scheme}://{url.netloc}", "path": path})
            route.abort("blockedbyclient")
            return
        if method == "GET" and path in ("/api/v1/auth/me", "/api/v1/users"):
            if path.endswith("/users") and request.headers.get("authorization") == "Bearer " + self.token:
                return self.response(route, path, method, 200, [])
            return self.response(route, path, method, 401, code="UNAUTHORIZED")
        if path.startswith("/api/"):
            if method == "GET" and path == "/api/v1/config":
                exported = self.export()
                self.config_reads.append({"at": now(), "sequence": self.state_sequence, "data": exported})
                return self.response(route, path, method, 200, exported)
            if method == "PUT" and path in ("/api/v1/config/candidate", "/api/v1/policies"):
                if request.headers.get("authorization") != "Bearer " + self.token:
                    return self.response(route, path, method, 401, code="UNAUTHORIZED")
                body = request.post_data_json
                self.writes.append({"at": now(), "path": path, "method": method, "body": copy.deepcopy(body)})
                if path.endswith("/candidate"):
                    self.candidate = copy.deepcopy(body)
                else:
                    self.candidate["policies"] = copy.deepcopy(body)
                self.state_sequence += 1
                return self.response(route, path, method, 200, body)
            fixtures = {
                "/api/v1/health": {"status": "healthy", "components": {}},
                "/api/v1/sessions": {"items": []}, "/api/v1/blocks": [],
                "/api/v1/reputation": [], "/api/v1/audit": {"items": []},
                "/api/v1/events": {"items": [], "stream_id": "fixture-runtime", "last_sequence": "0", "has_more": False},
                "/api/v1/security/events": {"items": [], "stream_id": "fixture-security", "next_cursor": "", "has_more": False},
                "/api/v1/request-gate/evidence": {"items": [], "next_sequence": "0", "has_more": False},
                "/api/v1/inspection/capabilities": {"supported": True, "modes": ["IDS", "IPS"], "rulesets": ["m3-builtin-v1"], "applications": []},
                "/api/v1/stats/system": {}, "/api/v1/ml/status": {"configured": False},
            }
            if method == "GET" and path in fixtures:
                return self.response(route, path, method, 200, fixtures[path])
            if method == "GET" and path in ("/api/v1/inspection/health", "/api/v1/request-gate/health"):
                return self.response(route, path, method, 503, code="FIXTURE_NOT_MODELED")
            if method == "GET" and path == "/api/v1/network-services/capabilities":
                return self.response(route, path, method, 404, code="M5_CAPABILITY_UNSUPPORTED")
            self.violations.append({"kind": "UNMODELED_API", "method": method, "path": path})
            route.abort("blockedbyclient")
            return
        if method != "GET":
            self.violations.append({"kind": "UNMODELED_STATIC_METHOD", "method": method, "path": path})
            route.abort("blockedbyclient")
            return
        relative = unquote(path).lstrip("/") or "index.html"
        file = (self.build / relative).resolve()
        if file.is_relative_to(self.build) and file.is_file():
            self.network.append({"at": now(), "method": method, "path": path, "status": 200, "source": "LOCAL_BUILD"})
            route.fulfill(status=200, path=file, content_type=mimetypes.guess_type(file.name)[0] or "application/octet-stream")
        elif path == "/favicon.ico":
            route.fulfill(status=204, body="")
        else:
            self.violations.append({"kind": "UNMODELED_STATIC_PATH", "method": method, "path": path})
            route.abort("blockedbyclient")

    def websocket(self, route):
        parsed = urlsplit(route.url)
        valid = parsed.netloc == urlsplit(ORIGIN).netloc and parsed.path in ("/ws/events", "/ws/stats")
        self.ws.append({"at": now(), "path": parsed.path, "mode": "LOCAL_MOCK_NO_SERVER", "allowed": valid})
        if not valid:
            self.violations.append({"kind": "UNMODELED_WEBSOCKET", "path": parsed.path})
            route.close(code=1008, reason="Fixture blocked")
        else:
            # Intentionally never call connect_to_server; no live handshake occurs.
            route.on_message(lambda message: None)

    def save(self):
        write_json(self.case_dir / "network.json", self.network)
        write_json(self.case_dir / "websockets.json", self.ws)
        write_json(self.case_dir / "violations.json", self.violations)
        write_json(self.case_dir / "before.json", self.original)
        write_json(self.case_dir / "writes.json", self.writes)
        write_json(self.case_dir / "config-reads.json", self.config_reads)
        write_json(self.case_dir / "after.json", self.export())


def run_case(browser, build, seed, case_id, output, expect, handles):
    case_dir = output / case_id
    case_dir.mkdir()
    fixture = Fixture(seed, build, case_dir)
    context = browser.new_context(viewport={"width": 1440, "height": 1000}, locale="vi-VN", service_workers="block")
    context.route("**/*", fixture.route)
    context.route_web_socket("**/*", fixture.websocket)
    page = context.new_page()
    page.set_default_timeout(10000)
    errors, console, steps, assertions = [], [], [], []
    page.on("pageerror", lambda error: errors.append(str(error).replace(fixture.token, "[REDACTED]")))
    page.on("console", lambda message: console.append({"type": message.type, "text": message.text.replace(fixture.token, "[REDACTED]")}))
    result = {"case_id": case_id, "mode": "FIXTURE", "started_at": now(), "status": "NOT_RUN", "steps": steps, "assertions": assertions}
    def step(text):
        steps.append({"at": now(), "action": text})
    def assertion(name, condition, detail=None):
        assertions.append({"name": name, "passed": bool(condition), "detail": detail})
    try:
        step("Mở frontend build tại origin fixture; mọi request được chặn hoặc fulfill cục bộ")
        page.goto(ORIGIN + "/#configuration", wait_until="domcontentloaded")
        handles.capture(browser, case_id + "-after-navigation")
        editor = page.get_by_label("Candidate configuration JSON", exact=True)
        expect(editor).to_be_visible()
        expect(editor).not_to_have_value("")
        step("Mở quyền thay đổi; nhập token fixture qua ô Bearer token và bấm Lưu token")
        page.locator(".access-card").click()
        modal = page.locator(".access-modal")
        modal.get_by_label("Bearer token", exact=True).fill(fixture.token)
        modal.get_by_role("button", name="Lưu token", exact=True).click()
        expect(modal).to_have_count(0)
        page.screenshot(path=case_dir / "01-before.png", full_page=True)
        original_name = seed["security_profiles" if case_id.endswith("profile") else "policies"][0]["name"]
        renamed = original_name + " - UI D01"
        expected = copy.deepcopy(seed)
        field = "security_profiles" if case_id.endswith("profile") else "policies"
        expected[field][0]["name"] = renamed
        if case_id.endswith("json"):
            value = json.loads(editor.input_value())
            write_json(case_dir / "editor-before.json", value)
            value["policies"][0]["name"] = renamed
            step("Trong Candidate JSON, chỉ đổi policies[0].name rồi bấm Lưu vào Candidate")
            editor.fill(json.dumps(value, ensure_ascii=False, indent=2))
            save = page.get_by_role("button", name="Lưu vào Candidate", exact=True)
        else:
            page.locator("nav").get_by_role("button", name="Chính sách", exact=True).click()
            step("Mở Chính sách; chọn editor của đúng object ID, chỉ sửa tên")
            if case_id.endswith("policy"):
                row = page.get_by_role("row").filter(has=page.locator("small.mono", has_text=re.compile(r"^policy$")))
                expect(row).to_have_count(1)
                row.get_by_title("Sửa", exact=True).click()
                form = page.locator("form.policy-modal")
                form.get_by_label("Tên hiển thị", exact=True).fill(renamed)
            else:
                profile = page.locator(".setting-list > div").filter(has=page.locator("small", has_text=re.compile(r"^profile ·")))
                expect(profile).to_have_count(1)
                profile.get_by_title("Sửa profile", exact=True).click()
                form = page.locator("form.modal").filter(has_text="M3 INSPECTION PROFILE")
                form.get_by_label("Tên", exact=True).fill(renamed)
            page.screenshot(path=case_dir / "02-edit.png", full_page=True)
            save = form.get_by_role("button", name="Lưu vào Candidate", exact=True)
        with page.expect_response(lambda response: response.request.method == "PUT") as pending:
            save.click()
        response = pending.value
        assertion("Save API status 200", response.status == 200, response.status)
        step("Đã bấm Save; chờ UI đọc lại GET config rồi đối chiếu Candidate và Running")
        page.wait_for_function("() => !document.querySelector('button[disabled] .spinner')")
        # The GET is issued after the save. Observe it, rather than assume a sleep proves it.
        deadline = time.monotonic() + 10
        while not any(item["sequence"] == 1 for item in fixture.config_reads) and time.monotonic() < deadline:
            page.wait_for_timeout(50)
        if not case_id.endswith("json"):
            page.locator("nav").get_by_role("button", name="Cấu hình", exact=True).click()
        editor = page.get_by_label("Candidate configuration JSON", exact=True)
        expect(editor).to_be_visible()
        expect(editor).to_have_value(re.compile(re.escape(renamed)))
        displayed = json.loads(editor.input_value())
        write_json(case_dir / "editor-after.json", displayed)
        actual_diff = delta(seed, fixture.candidate)
        unexpected = delta(expected, fixture.candidate)
        write_json(case_dir / "actual-diff.json", actual_diff)
        write_json(case_dir / "unexpected-diff.json", unexpected)
        assertion("Exactly one Save request", len(fixture.writes) == 1, len(fixture.writes))
        assertion("Candidate roundtrip differs only by intended name", not unexpected, unexpected)
        assertion("Running unchanged", fixture.running == seed, delta(seed, fixture.running))
        assertion("UI GET roundtrip after Save", any(item["sequence"] == 1 for item in fixture.config_reads))
        assertion("Editor after roundtrip includes intended name", displayed[field][0]["name"] == renamed)
        assertion("Full editor GET roundtrip differs only by intended name", not delta(expected, displayed), delta(expected, displayed))
        assertion("Unknown nested fields preserved", displayed.get("future") == seed["future"] and displayed["security_profiles"][0].get("request_gate") == seed["security_profiles"][0]["request_gate"])
        assertion("No unmodeled/external request", not fixture.violations, fixture.violations)
        assertion("No browser runtime exception", not errors, errors)
        page.screenshot(path=case_dir / "03-after.png", full_page=True)
        (case_dir / "visible-body.txt").write_text(page.locator("body").inner_text().replace(fixture.token, "[REDACTED]"), encoding="utf-8")
        result["status"] = "PASS" if all(item["passed"] for item in assertions) else "FAIL"
    except Exception as error:
        result["status"] = "ERROR"
        result["error"] = str(error).replace(fixture.token, "[REDACTED]")
        try:
            page.screenshot(path=case_dir / "error.png", full_page=True)
            (case_dir / "error-body.txt").write_text(page.locator("body").inner_text().replace(fixture.token, "[REDACTED]"), encoding="utf-8")
        except Exception as capture_error:
            result["capture_error"] = type(capture_error).__name__
    finally:
        result["finished_at"] = now()
        result["page_errors"] = errors
        result["console"] = console
        fixture.save()
        try:
            handles.capture(browser, case_id + "-before-context-close")
        except Exception as capture_error:
            result["process_capture_error"] = type(capture_error).__name__
        context.close()
        result["context_closed"] = True
        write_json(case_dir / "result.json", result)
        print(json.dumps({"case": case_id, "status": result["status"], "path": str(case_dir),
                          "failed_assertions": [item["name"] for item in assertions if not item["passed"]]}, ensure_ascii=True), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--playwright-library", required=True, type=Path)
    parser.add_argument("--chrome", type=Path, default=Path("C:/Program Files/Google/Chrome/Application/chrome.exe"))
    parser.add_argument("--seed", type=Path, default=Path(__file__).with_name("d01_seed.json"))
    parser.add_argument("--cases", nargs="+", choices=CASE_IDS, default=CASE_IDS)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("Output must be new so failures and earlier runs cannot be overwritten")
    args.output.mkdir(parents=True)
    started = now()
    shutil.copyfile(__file__, args.output / "harness-executed.py")
    before = source_manifest(args.source)
    write_json(args.output / "source-before.json", before)
    write_json(args.output / "seed.json", json.loads(args.seed.read_text(encoding="utf-8-sig")))
    write_json(args.output / "preflight.json", {"task_id": args.task_id, "started_at": started,
               "source": str(args.source), "branch": subprocess.check_output(["git", "branch", "--show-current"], cwd=args.source, text=True).strip(),
               "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=args.source, text=True).strip(),
               "seed_sha256": digest(args.seed), "harness_sha256": digest(__file__),
               "free_disk_bytes": shutil.disk_usage(args.output).free,
               "expected_storage_bytes_upper_estimate": 100_000_000,
               "api_network_mode": "FULFILL_OR_ABORT_ALL_REQUESTS", "vm_access": False,
               "server_process": None, "build_configuration": "Vite react plugin; configFile=false; no proxy"})
    seed = json.loads(args.seed.read_text(encoding="utf-8-sig"))
    results, cleanup, error = [], {}, None
    handles = WindowsProcessHandles()
    browser = None
    try:
        build = build_frontend(args.source, args.output)
        write_json(args.output / "frontend-manifest.json", {p.relative_to(build).as_posix(): digest(p) for p in build.rglob("*") if p.is_file()})
        sys.path.insert(0, str(args.playwright_library))
        from playwright.sync_api import sync_playwright, expect
        with sync_playwright() as playwright:
            driver_pid = playwright._impl_obj._connection._transport._proc.pid
            driver_handle = handles.kernel.OpenProcess(0x00100000 | 0x1000, False, driver_pid) if handles.kernel else None
            handles.processes.append({"pid": driver_pid, "type": "playwright-driver", "observed_at": now(), "phase": "driver-start", "handle": driver_handle})
            browser = playwright.chromium.launch(executable_path=str(args.chrome), headless=True,
                args=["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-default-browser-check"])
            write_json(args.output / "browser-identity.json", {"browser_version": browser.version, "executable": str(args.chrome),
                       "executable_sha256": digest(args.chrome), "playwright_library": str(args.playwright_library), "headless": True})
            handles.capture(browser)
            try:
                for case_id in args.cases:
                    results.append(run_case(browser, build, seed, case_id, args.output, expect, handles))
            finally:
                browser.close()
                cleanup["browser_connected_after_close"] = browser.is_connected()
                browser = None
        cleanup["playwright_context_exited"] = True
    except Exception as exc:
        error = str(exc)
    finally:
        if browser:
            browser.close()
        cleanup["processes"] = handles.finish()
        cleanup["preview_server_started"] = False
        cleanup["live_connections_requested"] = False
        cleanup["finished_at"] = now()
        write_json(args.output / "cleanup.json", cleanup)
        after = source_manifest(args.source)
        write_json(args.output / "source-after.json", after)
        summary = {"task_id": args.task_id, "started_at": started, "finished_at": now(),
                   "mode": "REAL_CHROMIUM_WITH_LOCAL_FIXTURE", "live_clone_result": "NOT_RUN",
                   "cases": [{"id": item["case_id"], "result": item["status"]} for item in results],
                   "source_unchanged": before == after, "error": error,
                   "overall_fixture_result": "ERROR" if error or any(item["status"] == "ERROR" for item in results) else "FAIL" if any(item["status"] == "FAIL" for item in results) else "PASS"}
        write_json(args.output / "summary.json", summary)
        print(json.dumps(summary, ensure_ascii=True), flush=True)
    return 1 if error or any(item["status"] != "PASS" for item in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
