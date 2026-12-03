"""Exercise one M2 cache fixture in a disposable Linux network namespace."""

import os
import subprocess
import sys
from pathlib import Path


SERVER = """
import socketserver
class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            self.wfile.write(line)
class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
with Server(("192.0.2.3", 18080), Echo) as server:
    print("ready", flush=True)
    server.serve_forever()
"""

CLIENT = """
import socket
import sys
with socket.create_connection(("192.0.2.3", 18080), timeout=1) as conn:
    print("ready", flush=True)
    for line in sys.stdin:
        try:
            conn.sendall(line.encode())
            print(conn.recv(1024).decode().strip() or "closed", flush=True)
        except TimeoutError:
            print("timeout", flush=True)
"""


def run(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=8, text=True, **kwargs)


def setup():
    for name, inside, outside, address, gateway in (
        ("m2-client", "lan-peer", "eth1", "192.168.10.2/24", "192.168.10.1/24"),
        ("m2-origin", "wan-peer", "eth0", "192.0.2.3/24", "192.0.2.2/24"),
    ):
        run("ip", "netns", "add", name)
        run("ip", "link", "add", outside, "type", "veth", "peer", "name", inside)
        run("ip", "link", "set", inside, "netns", name)
        run("ip", "addr", "add", gateway, "dev", outside)
        run("ip", "link", "set", outside, "up")
        run("ip", "-n", name, "addr", "add", address, "dev", inside)
        run("ip", "-n", name, "link", "set", inside, "up")
        run("ip", "-n", name, "route", "add", "default", "via", gateway.split("/")[0])


def start(name, code):
    return subprocess.Popen(
        ["ip", "netns", "exec", name, "python3", "-c", code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )


def reply(client, message):
    client.stdin.write(message + "\n")
    client.stdin.flush()
    return client.stdout.readline().strip()


def main():
    if os.environ.get("NGFW_M2_ISOLATED_AB") != "1":
        raise SystemExit("Run this fixture in a disposable container with --network none")
    if {entry.name for entry in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise SystemExit("Expected only the loopback interface at startup")
    if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
        raise SystemExit("Set net.ipv4.ip_forward=1 in this test namespace")
    fixture = Path(sys.argv[1])
    setup()
    run("nft", "-c", "-f", fixture)
    run("nft", "-f", fixture)
    origin = start("m2-origin", SERVER)
    client = None
    try:
        assert origin.stdout.readline().strip() == "ready"
        client = start("m2-client", CLIENT)
        assert client.stdout.readline().strip() == "ready"
        assert reply(client, "m2-clean") == "m2-clean", "ALLOW did not reach origin"
        run("nft", "add", "element", "inet", "ngfw_runtime", "source_blocks",
            "{ 192.168.10.2 timeout 30s }")
        assert reply(client, "m2-denied") == "timeout", "source guard did not win"
        run("nft", "delete", "element", "inet", "ngfw_runtime", "source_blocks",
            "{ 192.168.10.2 }")
        print(f"{fixture.name} PASS ALLOW, established source block")
    finally:
        for process in (client, origin):
            if process is not None:
                process.terminate()
                process.wait(timeout=3)


if __name__ == "__main__":
    main()
