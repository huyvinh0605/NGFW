import argparse
import json
import os
import pathlib
import subprocess as sp
import time
import urllib.request

parser = argparse.ArgumentParser(description="Verify native VRRP takeover in the disposable M5 systemd lab.")
parser.add_argument("--evidence-dir", type=pathlib.Path, required=True)
args = parser.parse_args()
EVIDENCE = args.evidence_dir
TOKEN = os.environ["NGFW_M5_LAB_TOKEN"]
PEER = "m5-vrrp-peer.service"
CONF = pathlib.Path("/run/m5-vrrp-peer.conf")
VIP = "192.0.2.254"
URL = "http://127.0.0.1:18000/api/v1/network-services/status?subsystem=ha&view=groups"

def command(*argv):
    return sp.check_output(argv, text=True, stderr=sp.PIPE).strip()

def vip_on(namespace, link):
    prefix = ["ip", "-n", namespace] if namespace else ["ip"]
    links = json.loads(command(*prefix, "-j", "address", "show", "dev", link))
    return any(item.get("local") == VIP for link in links for item in link["addr_info"])

def wait(name, predicate):
    start = time.monotonic()
    for _ in range(75):
        owners = [vip_on(None, "eth0"), vip_on("client", "peer0")]
        if owners == [True, True]:
            raise RuntimeError("both nodes held the VIP")
        if predicate(owners):
            return dict(step=name, engine_vip=owners[0], peer_vip=owners[1],
                        wait_seconds=round(time.monotonic()-start, 3))
        time.sleep(.2)
    raise RuntimeError(name+" timed out")

def state_from_api():
    req = urllib.request.Request(URL, headers={"Authorization":"Bearer "+TOKEN})
    with urllib.request.urlopen(req, timeout=2) as r:
        return json.load(r)["data"]

if not pathlib.Path("/.dockerenv").exists():
    raise SystemExit("Run only inside the disposable systemd lab container.")
CONF.write_text("""global_defs {
  router_id m5_peer
}
vrrp_instance m5_peer_vip {
  state BACKUP
  interface peer0
  version 3
  accept
  virtual_router_id 51
  priority 90
  advert_int 1
  nopreempt
  unicast_src_ip 192.0.2.3
  check_unicast_src
  unicast_fault_no_peer
  unicast_ttl 255
  unicast_peer {
    192.0.2.2 min_ttl 255 max_ttl 255
  }
  virtual_ipaddress {
    192.0.2.254/24 dev peer0
  }
}
""")
CONF.chmod(0o600)
command("ip", "netns", "exec", "client", "/usr/sbin/keepalived", "--config-test", "-P", "-f", str(CONF))
command("systemd-run", "--quiet", "--unit="+PEER,
        "--property=NetworkNamespacePath=/run/netns/client", "/usr/sbin/keepalived",
        "--dont-fork", "--dont-respawn", "--log-console", "-P", "-f", str(CONF),
        "-p", "/run/m5-vrrp-peer.pid", "-r", "/run/m5-vrrp-peer-child.pid")
paused = False
results = []
try:
    results.append(wait("primary_owns_vip", lambda o:o == [True,False]))
    time.sleep(4.2)
    results.append(wait("peer_stays_backup_on_real_adverts", lambda o:o == [True,False]))
    command("systemctl","restart","ngfw-api")
    time.sleep(5.3)
    results.append(wait("api_restart_does_not_move_vip", lambda o:o == [True,False]))
    command("systemctl","kill","--kill-whom=main","--signal=STOP","ngfw-engine")
    paused = True
    results.append(wait("readiness_expired_peer_takes_vip", lambda o:o == [False,True]))
    command("systemctl","kill","--kill-whom=main","--signal=CONT","ngfw-engine")
    paused = False
    time.sleep(4.2)
    results.append(wait("non_preemption_keeps_peer_master", lambda o:o == [False,True]))
finally:
    if paused:
        command("systemctl","kill","--kill-whom=main","--signal=CONT","ngfw-engine")
    command("systemctl","stop",PEER)

results.append(wait("peer_shutdown_returns_vip",lambda o:o == [True,False]))
deadline = time.monotonic()+8
while time.monotonic() < deadline:
    report = state_from_api()
    if report["items"][0]["vrrp_group"]["state"] == "MASTER":
        break
    time.sleep(.3)
else:
    raise RuntimeError("primary cached role did not recover")
(EVIDENCE / "systemd-vrrp-peer-failover.json").write_text(json.dumps({"steps":results,"final_status":report}, indent=2))
print(json.dumps(results))
