"""Real Chromium navigation receipts against the candidate API on the clone."""
import argparse
import json
import os
from pathlib import Path
import select
import shlex
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.request

from campaign import run_command, write_json, digest, utc
from linux_campaign import connect


def install(root):
    library = root / "tools/python"
    environment = os.environ.copy()
    temporary = root / "tools/tmp"
    temporary.mkdir(parents=True, exist_ok=True)
    environment.update(TMP=str(temporary), TEMP=str(temporary))
    receipt = run_command(root, "playwright-install", [sys.executable, "-m", "pip", "install", "--no-cache-dir", "--disable-pip-version-check", "--target", str(library), "playwright==1.57.0"], env=environment, timeout=300)
    if receipt["status"] != "PASS":
        raise RuntimeError("Browser dependency installation failed")


def browser(root, password):
    sys.path.insert(0, str(root / "tools/python"))
    from playwright.sync_api import sync_playwright
    client = connect(root, "192.168.100.253", password)
    transport = client.get_transport()
    code = "from pathlib import Path; print(dict(l.split('=',1) for l in Path('/etc/ngfw/ngfw.env').read_text().splitlines() if l and not l.startswith('#') and '=' in l)['NGFW_API_TOKEN'])"
    inp, out, err = client.exec_command("sudo -S -p '' python3 -c " + shlex.quote(code))
    inp.write(password + "\n")
    inp.flush()
    inp.channel.shutdown_write()
    token = out.read().decode().strip()
    if out.channel.recv_exit_status() or not token:
        raise RuntimeError("Could not obtain clone-only browser test credential")
    class Forward(socketserver.BaseRequestHandler):
        def handle(self):
            channel = transport.open_channel("direct-tcpip", ("127.0.0.1", 8080), self.request.getpeername())
            try:
                while True:
                    ready, _, _ = select.select([self.request, channel], [], [], 1)
                    if self.request in ready:
                        data = self.request.recv(65536)
                        if not data:
                            break
                        channel.sendall(data)
                    if channel in ready:
                        data = channel.recv(65536)
                        if not data:
                            break
                        self.request.sendall(data)
            finally:
                channel.close()
    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True
    bridge = Server(("127.0.0.1", 0), Forward)
    threading.Thread(target=bridge.serve_forever, daemon=True).start()
    source = root / "sources/B/web"
    output = root / ("browser-" + str(time.time_ns()))
    output.mkdir()
    target = "http://127.0.0.1:" + str(bridge.server_address[1])
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        ui_port = reserved.getsockname()[1]
    configuration = source / "acceptance-preview.config.mts"
    configuration.write_text("import {mergeConfig} from 'vite'; import base from './vite.config';\nexport default (env:any) => mergeConfig(base(env), {preview:{proxy:{'/api':{target:" + json.dumps(target) + "},'/ws':{target:" + json.dumps(target) + ",ws:true}}}});\n")
    env = os.environ.copy()
    temporary = root / "tools/tmp"
    temporary.mkdir(parents=True, exist_ok=True)
    env.update(TMP=str(temporary), TEMP=str(temporary))
    log = (output / "vite.log").open("wb")
    node = subprocess.Popen(["node", str(source / "node_modules/vite/bin/vite.js"), "preview", "--config", str(configuration), "--host", "127.0.0.1", "--port", str(ui_port), "--strictPort"], cwd=source, env=env, stdout=log, stderr=log, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    url = "http://127.0.0.1:" + str(ui_port)
    pages, errors, responses = [], [], []
    result = {"status": "RUNNING", "started_utc": utc(), "url": url,
              "source_web": str(source), "proxy_config_sha256": digest(configuration),
              "scope": "Real browser navigation subset; not full SYS-69..74 acceptance or performance."}
    write_json(output / "receipt.json", result)
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                urllib.request.urlopen(url, timeout=2).close()
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("UI preview failed to start")
        executable = Path("C:/Program Files/Google/Chrome/Application/chrome.exe")
        with sync_playwright() as playwright:
            instance = playwright.chromium.launch(headless=True, executable_path=str(executable), env=env)
            try:
                context = instance.new_context(viewport={"width": 1440, "height": 1000})
                context.add_init_script("localStorage.setItem('ngfw.console.token', " + json.dumps(token) + ")")
                page = context.new_page()
                page.on("pageerror", lambda error: errors.append(str(error).replace(token, "[REDACTED]")))
                page.on("response", lambda response: responses.append({"url": response.url.split("?")[0], "status": response.status}) if "/api/" in response.url else None)
                for route, title in (("sessions", "Sessions"), ("threats", "Sự kiện & kiểm soát"), ("system", "Trạng thái hệ thống")):
                    page.goto(url + "/#" + route, wait_until="domcontentloaded")
                    page.get_by_role("heading", name=title, exact=True).wait_for(timeout=20000)
                    page.wait_for_timeout(2500)
                    content = page.locator("body").inner_text()
                    if token in content:
                        raise RuntimeError("Credential was rendered into page text")
                    (output / (route + ".txt")).write_text(content, encoding="utf-8")
                    page.screenshot(path=str(output / (route + ".png")), full_page=True)
                    pages.append({"route": route, "heading": title, "screenshot": route + ".png"})
                assert not errors, "Browser runtime exceptions"
                assert any("/api/v1/sessions" in item["url"] and item["status"] == 200 for item in responses), "No successful live session API response"
                result.update(status="PASS", pages=pages, browser_errors=errors, responses=responses)
            finally:
                instance.close()
    except BaseException as exc:
        result.update(status="FAIL", error=str(exc).replace(token, "[REDACTED]"), pages=pages, browser_errors=errors, responses=responses)
        raise
    finally:
        result["finished_utc"] = utc()
        write_json(output / "receipt.json", result)
        node.terminate()
        try:
            node.wait(10)
        except subprocess.TimeoutExpired:
            node.kill()
            node.wait()
        log.close()
        bridge.shutdown()
        bridge.server_close()
        client.close()
    print(json.dumps({"browser": result["status"], "evidence": str(output)}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("install", "run"))
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve()
    if args.action == "install":
        install(root)
    else:
        browser(root, sys.stdin.readline().rstrip("\r\n"))
