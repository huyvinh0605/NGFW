"""Build notebook.ipynb (Kaggle) for Suricata vs CIC-IDS-2017 (DoS Hulk + PortScan)."""
import json
from pathlib import Path

HERE = Path(__file__).parent
cells = []


def md(s):
    cells.append({"cell_type": "markdown", "metadata": {}, "source": s.strip("\n")})


def code(s):
    cells.append({"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
                  "source": s.strip("\n")})


md(r"""
# Suricata on CIC-IDS-2017 — DoS Hulk & PortScan

**Goal:** run Suricata (signature IDS) offline on the *raw packet captures* of CIC-IDS-2017 and measure how well it
detects the two attacks we focus on:

| Attack | Day / PCAP | Attacker → Victim (as seen in the capture) |
|---|---|---|
| DoS Hulk | Wednesday 2017-07-05, `Wednesday-WorkingHours.pcap` | 172.16.0.1 → 192.168.10.50:80 |
| PortScan | Friday 2017-07-07, `Friday-WorkingHours.pcap` | 172.16.0.1 → 192.168.10.50 |

**Feeding the data correctly — the checklist this notebook enforces**
1. Suricata inspects **packets**, so it gets the original PCAPs (`congyuanxu/cicids2017`), *not* the CICFlowMeter CSVs.
   PCAP integrity is checked against the shipped `.md5` files.
2. `HOME_NET = 192.168.10.0/24`. Suricata's default `HOME_NET` contains `172.16.0.0/12`, which would put the attacker
   (172.16.0.1, the NAT address of the external attack box) *inside* HOME_NET, and every `$EXTERNAL_NET -> $HOME_NET`
   rule would silently never fire. This is asserted below.
3. Checksum validation fully off. Offline captures often carry offloaded/bad checksums. `-k none` alone only sets
   `stream.checksum-validation` (the stream engine would otherwise drop such packets). `pcap-file.checksum-checks`
   (default `auto`) is separate: unless it is `no`, packets are never marked `PKT_IGNORE_CHECKSUM`, so the
   `tcpv4-csum` keyword of the engine-event rule `SURICATA TCPv4 invalid checksum` (sid 2200074) computes the
   checksum itself and the rule fires (millions of times in the previous run). `auto` mode did not switch itself off
   because its invalid-checksum counter is fed only by stream checksum validation, which `-k none` had disabled.
   Both keys are set to `no` in the YAML (asserted via `--dump-config`), `-k none` is kept, and zero invalid-checksum
   alerts are asserted after the run. The decoder's max/avg packet size is recorded: frames larger than the
   1514-byte Ethernet frame point to GRO/LRO on the capture host (coalesced frames), whose checksums are not the
   on-the-wire ones.
4. Flow/stream/HTTP memcaps raised: DoS Hulk opens ~160k connections in ~18 min; default memcaps can push Suricata
   into flow emergency mode and silently skip inspection. Post-run counters are checked.
5. Every packet is accounted for: packets read by Suricata == packets reported by `capinfos`.
6. Clock alignment: the PCAP timestamps and the ground-truth timestamps (UTC) are compared before matching.
7. Coverage: ≥ 99 % of ground-truth attack flows must appear in Suricata's own flow table, which shows that
   Suricata *saw* the attack traffic, independently of whether any rule fired.

**Ground truth:** Engelen et al., *Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study*
(improved labels, `ernie55ernie/improved-cicids2017-and-csecicids2018`). Labels used: `DoS Hulk`, `Portscan`, `BENIGN`.
`... - Attempted` flows (no attack payload delivered) and other attacks on the same day are excluded from TP/FP counting.

**Rule sets evaluated (single Suricata run per day, alerts split afterwards):**
- `etopen_all`: ET Open (default policy) + Suricata's built-in engine-event rules (`SURICATA ...`)
- `etopen_no_engine`: ET Open signatures only (default policy)
- `local_only`: 6 generic rate/flag rules (sid 9000001-9000006). They are written *a priori* and **not tuned on these labels**
- `etopen+local`: ET Open signatures (default policy) + local rules
- `etopen_scan_enabled` (ablation): ET Open signatures **plus** the `emerging-scan` rules that the default ET Open
  policy ships commented out (e.g. `ET SCAN NMAP -sS window 1024/2048/3072`, `NMAP -f -sX`), no engine events.

The Suricata run loads the scan-enabled ruleset. The newly enabled sids are saved to `results/scan_enabled_sids.csv`
and excluded from the three default-policy ET rule sets, so those still reproduce the default policy (interaction
risks of loading the extra rules in the same run are checked in section 3 and listed in the notes).

`any_alert` counts a flow as detected if any alert lands on it. `typed_alert` only counts alerts whose signature family
matches the attack (`DOS`/flood for Hulk, `SCAN` for PortScan).

**Alert → flow matching:** same direction-agnostic 5-tuple, smallest time gap (≤ `TOL_S`). If equally close candidates
include both an attack-labelled and a BENIGN flow, the headline metrics prefer the attack flow (`prefer="attack"`).
That choice favours TP/precision, so the number of such ties and all flow-level metrics under `prefer="benign"` are
reported as well (`results/tiebreak_ties.csv`, `results/metrics_tiebreak_sensitivity.csv`).
""")

code(r"""
import os, glob, json, subprocess, time, hashlib, shutil, ipaddress, re, sys
from pathlib import Path

WORK = Path("/kaggle/working")
OUT = WORK / "results"; OUT.mkdir(parents=True, exist_ok=True)
RUN = Path("/tmp/suricata_runs"); RUN.mkdir(parents=True, exist_ok=True)

HOME_NET = "[192.168.10.0/24]"
ATTACKER, VICTIM = "172.16.0.1", "192.168.10.50"
DAYS = {
    "wednesday": {"pcap": "Wednesday-WorkingHours.pcap", "md5": "Wednesday-WorkingHours.md5", "gt": "wednesday.csv", "target": "DoS Hulk"},
    "friday":    {"pcap": "Friday-WorkingHours.pcap",    "md5": "Friday-WorkingHours.md5",    "gt": "friday.csv",    "target": "Portscan"},
}
TOL_S = 1.0          # time tolerance when matching an alert / Suricata flow to a ground-truth flow
VERIFY_MD5 = True
FEED_CHECKS = {}     # everything we verify about the input pipeline ends up in results/feed_checks.json

def save_feed_checks():
    # written before every check that can abort the notebook, so the diagnostics survive a failed assert
    (OUT / "feed_checks.json").write_text(json.dumps(FEED_CHECKS, indent=2, default=str))

def sh(cmd, check=True, quiet=False):
    # Run a shell command, echo output, raise on failure.
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    out = (p.stdout or "") + (p.stderr or "")
    if not quiet:
        print(f"$ {cmd}\n{out[-6000:]}")
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {cmd}\n{out[-3000:]}")
    return out
""")

md("## 1. Dataset: locate the attached Kaggle inputs and verify PCAP integrity")
code(r"""
def find_one(name, must_contain=None):
    hits = [h for h in glob.glob(f"/kaggle/input/**/{name}*", recursive=True)
            if must_contain is None or must_contain in h]
    hits = sorted(hits, key=lambda h: (not h.endswith(name), h))  # prefer exact name over .zip
    assert hits, f"{name} not found under /kaggle/input. Attach the datasets listed in the notebook header."
    return hits[0]

for day, d in DAYS.items():
    d["pcap_path"] = find_one(d["pcap"])
    d["md5_path"] = find_one(d["md5"])
    d["gt_path"] = find_one(d["gt"], must_contain="CICIDS2017_improved")
    print(f"{day:10s} pcap={d['pcap_path']} ({os.path.getsize(d['pcap_path'])/1e9:.2f} GB)\n{'':10s} gt={d['gt_path']}")
""")
code(r"""
def md5sum(path, bs=1 << 24):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(bs), b""):
            h.update(b)
    return h.hexdigest()

ok = None
for day, d in DAYS.items():
    expected = open(d["md5_path"]).read().split()[0].strip().lower()
    if VERIFY_MD5:
        t = time.time(); got = md5sum(d["pcap_path"])
        ok = got == expected
        print(f"{day}: md5 expected={expected} got={got} -> {'OK' if ok else 'MISMATCH'} ({time.time()-t:.0f}s)")
        assert ok, f"{day} PCAP is corrupted / incomplete"
    FEED_CHECKS.setdefault(day, {})["md5_ok"] = bool(VERIFY_MD5 and ok)
""")

md("## 2. Install Suricata (OISF stable PPA, falling back to Ubuntu's package) + capinfos")
code(r"""
sh("cat /etc/os-release | head -3; nproc; free -g | head -2; df -h /tmp /kaggle/working | tail -2", check=False)
env = "DEBIAN_FRONTEND=noninteractive"
sh(f"{env} apt-get update -qq", check=False, quiet=True)
try:
    sh(f"{env} apt-get install -y -qq software-properties-common gnupg", quiet=True)
    sh("add-apt-repository -y ppa:oisf/suricata-stable && apt-get update -qq", quiet=True)
    print("OISF PPA added")
except Exception as e:
    print("PPA not available, using distro package:", str(e)[:300])
sh(f"{env} apt-get install -y -qq suricata wireshark-common", quiet=True)
sh("pip install -q orjson pyyaml pyarrow", check=False, quiet=True)
SURI_VERSION = sh("suricata -V").strip()
assert shutil.which("suricata") and shutil.which("suricata-update") and shutil.which("capinfos")
""")

md("## 3. Rules: ET Open (via `suricata-update`) + generic local rules")
code(r"""
LOCAL_RULES = OUT / "local.rules"
LOCAL_RULES.write_text('''\
# Generic rate/flag rules, written a priori -- NOT tuned on CIC-IDS-2017 labels. sid range 9000001-9000999.
alert http $EXTERNAL_NET any -> $HTTP_SERVERS any (msg:"LOCAL DOS possible HTTP GET flood from single source (rate)"; flow:established,to_server; http.method; content:"GET"; detection_filter:track by_src, count 100, seconds 10; classtype:attempted-dos; sid:9000001; rev:1;)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"LOCAL SCAN possible TCP SYN port scan from single source (rate)"; flow:stateless; flags:S,12; detection_filter:track by_src, count 50, seconds 5; classtype:attempted-recon; sid:9000002; rev:1;)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"LOCAL SCAN TCP NULL scan packet"; flow:stateless; flags:0; classtype:attempted-recon; sid:9000003; rev:1;)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"LOCAL SCAN TCP XMAS scan packet"; flow:stateless; flags:FPU,12; classtype:attempted-recon; sid:9000004; rev:1;)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"LOCAL SCAN TCP FIN scan packet"; flow:stateless; flags:F,12; classtype:attempted-recon; sid:9000005; rev:1;)
alert udp $EXTERNAL_NET any -> $HOME_NET any (msg:"LOCAL SCAN possible UDP port scan from single source (rate)"; flow:stateless; detection_filter:track by_src, count 50, seconds 5; classtype:attempted-recon; sid:9000006; rev:1;)
''')
import gzip
import pandas as pd
sh("suricata-update --no-test --no-reload -o /var/lib/suricata/rules 2>&1 | tail -15")
ET_RULES_DEFAULT = Path("/var/lib/suricata/rules/suricata.rules")

RULE_RE = re.compile(r"^\s*(#\s*)?(alert|drop|pass|reject)\s.*?[;(]\s*sid\s*:\s*(\d+)\s*;")
MSG_RE = re.compile(r'msg\s*:\s*"((?:[^"\\]|\\.)*)"')
def parse_rules(path):
    # sid -> (enabled, action, rule text without leading '#'). A commented-out rule = disabled by the policy.
    out = {}
    for l in path.open(errors="ignore"):
        m = RULE_RE.match(l)
        if m:
            out[int(m.group(3))] = (m.group(1) is None, m.group(2), l.strip().lstrip("#").strip())
    return out
rule_msg = lambda text: (MSG_RE.search(text) or [None, ""])[1]

R_DEF = parse_rules(ET_RULES_DEFAULT)
n_enabled = sum(v[0] for v in R_DEF.values())
print(f"ET Open enabled rules (default policy): {n_enabled}")
assert n_enabled > 10000, "ET Open download looks broken (is Internet enabled for this notebook?)"
with open(ET_RULES_DEFAULT, "rb") as src, gzip.open(OUT / "suricata_default_policy.rules.gz", "wb") as dst:
    shutil.copyfileobj(src, dst)
disabled = pd.DataFrame([(s, v[1], rule_msg(v[2])) for s, v in R_DEF.items() if not v[0]], columns=["sid", "action", "msg"])
disabled.to_csv(OUT / "default_disabled_sids.csv", index=False)

# Ablation ruleset: the SAME cached ET Open download (--offline) with every rule of the emerging-scan group enabled.
# suricata-update (rather than uncommenting 'ET SCAN' lines with sed) keeps rule->file group membership exact and
# resolves flowbit dependencies of the newly enabled rules (such dependants are part of the diff below).
ENABLE_CONF = OUT / "enable_scan.conf"
ENABLE_CONF.write_text("# Enable all rules of ET Open's emerging-scan.rules (leading * also matches the archive path prefix)\n"
                       "group:*emerging-scan.rules\n")
sh(f"suricata-update --offline --no-test --no-reload --enable-conf {ENABLE_CONF} -o /var/lib/suricata/rules_scan 2>&1 | tail -15")
ET_RULES = Path("/var/lib/suricata/rules_scan/suricata.rules")   # <- the ruleset Suricata loads
R_SCAN = parse_rules(ET_RULES)
assert set(R_SCAN) == set(R_DEF), "the two suricata-update runs did not use the same ET Open download"
changed = [s for s, v in R_DEF.items() if v[0] and R_SCAN[s] != v]
assert not changed, f"default-enabled rules differ between the two suricata-update runs: {changed[:10]}"
EXTRA_SIDS = sorted(s for s, v in R_SCAN.items() if v[0] and not R_DEF[s][0])
extra = pd.DataFrame([(s, R_SCAN[s][1], rule_msg(R_SCAN[s][2])) for s in EXTRA_SIDS], columns=["sid", "action", "msg"])
extra.to_csv(OUT / "scan_enabled_sids.csv", index=False)
(OUT / "scan_enabled_extra.rules").write_text("".join(R_SCAN[s][2] + "\n" for s in EXTRA_SIDS))
is_scan_msg = disabled.msg.str.startswith("ET SCAN")
still_off = disabled[is_scan_msg & ~disabled.sid.isin(EXTRA_SIDS)]
print(f"default policy: {len(disabled)} rules disabled, {int(is_scan_msg.sum())} of them 'ET SCAN ...'")
print(f"scan ablation: {len(EXTRA_SIDS)} sids newly enabled ({int(extra.msg.str.startswith('ET SCAN').sum())} 'ET SCAN ...'); "
      f"'ET SCAN' rules still disabled (not in emerging-scan.rules): {len(still_off)}")
display(extra)
assert len(EXTRA_SIDS) > 0 and extra.msg.str.contains("NMAP").any(), "group:*emerging-scan.rules enabled nothing"

# Interaction risks of loading the extra rules in the SAME run as the default policy:
#  - a non-'alert' action ('pass' would suppress other alerts on the packet/flow) -> only 'alert' is allowed;
#  - flowbits/xbits/hostbits set by an extra rule and tested by a default-enabled rule could change default alerts;
#  - more alerts per packet could overflow the per-packet alert queue -> detect.alert_queue_overflow is asserted 0
#    after the run (section 7);
#  - threshold/detection_filter state is per signature, but all of it lives in one hash table capped by
#    detect.thresholds.memcap; the cap is raised in section 4 so the extra rules cannot evict default-policy state.
BIT_RE = re.compile(r"\b(flowbits|xbits|hostbits)\s*:\s*(set|unset|toggle|isset|isnotset)\s*,\s*([^;,\s]+)")
def bit_names(texts, ops):
    return {f"{kind}:{n}" for t in texts for kind, op, names in BIT_RE.findall(t) if op in ops
            for n in re.split(r"[|&]", names)}
shared_bits = sorted(bit_names([R_SCAN[s][2] for s in EXTRA_SIDS], {"set", "unset", "toggle"})
                     & bit_names([v[2] for v in R_DEF.values() if v[0]], {"isset", "isnotset"}))
extra_actions = extra.action.value_counts().to_dict()
print("extra rule actions:", extra_actions, "| bits set by extra rules and tested by default rules:", shared_bits or "none")
assert set(extra_actions) <= {"alert"}, f"extra sids must all be plain 'alert' rules ('pass' would suppress default alerts): {extra_actions}"
if shared_bits:
    print("WARNING: default-policy alerts may depend on the extra rules through these bits:", shared_bits)
# EXTRA_SIDS is the full enabled-set diff, so it also holds any rule suricata-update enabled only as a flowbit
# dependency of the scan rules (such rules may carry 'noalert'); they are loaded like any other rule (count check in §4).
n_extra_noalert = sum(bool(re.search(r"\bnoalert\b", R_SCAN[s][2])) for s in EXTRA_SIDS)
print(f"extra sids with noalert (flowbit dependencies): {n_extra_noalert}")
FEED_CHECKS["rules"] = {"et_open_enabled_default": n_enabled, "et_open_enabled_scan_ablation": n_enabled + len(EXTRA_SIDS),
                        "scan_extra_noalert": n_extra_noalert,
                        "default_disabled": len(disabled), "default_disabled_et_scan": int(is_scan_msg.sum()),
                        "scan_enabled_extra_sids": len(EXTRA_SIDS), "et_scan_still_disabled": len(still_off),
                        "extra_actions": extra_actions, "extra_bits_tested_by_default_rules": shared_bits}
shutil.copy(ET_RULES, OUT / "suricata.rules")  # exact ruleset loaded (default policy = this minus scan_enabled_sids.csv)
""")

md("## 4. Suricata configuration: HOME_NET, memcaps, EVE outputs")
code(r"""
import yaml
# BaseLoader keeps every scalar as a string ("yes", "64mb", ...) so nothing in the stock config is reinterpreted.
cfg = yaml.load(Path("/etc/suricata/suricata.yaml").read_text(), Loader=yaml.BaseLoader)

def setp(path, value):
    node = cfg
    *parents, leaf = path.split(".")
    for p in parents:
        if not isinstance(node.get(p), dict):
            node[p] = {}
        node = node[p]
    node[leaf] = str(value)

ag = cfg["vars"]["address-groups"]
ag["HOME_NET"] = HOME_NET
ag["EXTERNAL_NET"] = "!$HOME_NET"
for k in ("HTTP_SERVERS", "SMTP_SERVERS", "SQL_SERVERS", "DNS_SERVERS", "TELNET_SERVERS"):
    ag[k] = "$HOME_NET"

cfg["default-rule-path"] = "/var/lib/suricata/rules"
cfg["rule-files"] = [str(ET_RULES), str(LOCAL_RULES)]

# Capacity: DoS Hulk = ~160k connections in ~18 minutes. Avoid flow emergency mode / memcap drops.
setp("flow.memcap", "4gb"); setp("flow.hash-size", 1048576); setp("flow.prealloc", 200000)
setp("stream.memcap", "4gb"); setp("stream.reassembly.memcap", "8gb")
setp("defrag.memcap", "1gb"); setp("host.memcap", "512mb"); setp("ippair.memcap", "512mb")
setp("app-layer.protocols.http.memcap", "4gb")
setp("stats.enabled", "yes"); setp("stats.interval", 5)
# Checksums: `-k none` only sets stream.checksum-validation. pcap-file.checksum-checks (default 'auto') is separate:
# unless it is 'no', packets never get PKT_IGNORE_CHECKSUM, so the tcpv4-csum keyword of sid 2200074 recomputes the
# checksum and fires. 'auto' never switched off, because its invalid-checksum counter is fed only by stream
# validation, which -k none disabled.
setp("pcap-file.checksum-checks", "no"); setp("stream.checksum-validation", "no")
# All threshold/detection_filter state shares one hash table (default memcap 16 MiB); give the extra rules headroom.
setp("detect.thresholds.memcap", "256mb")
cfg.setdefault("logging", {})
cfg["logging"]["outputs"] = [{"console": {"enabled": "yes"}},
                             {"file": {"enabled": "yes", "level": "info", "filename": "suricata.log"}}]

eve = {"enabled": "yes", "filetype": "regular", "filename": "eve.json",
       "types": [{"alert": {"payload": "no", "payload-printable": "no", "packet": "no", "metadata": "no",
                            "http-body": "no", "http-body-printable": "no", "tagged-packets": "no"}},
                 "flow",
                 {"stats": {"totals": "yes", "threads": "no", "deltas": "no"}}]}
new_outputs = []
for o in cfg["outputs"]:
    name = next(iter(o)); body = o[name]
    if name == "eve-log":
        new_outputs.append({"eve-log": eve}); continue
    if isinstance(body, dict) and "enabled" in body:
        body["enabled"] = "yes" if name == "stats" else "no"   # keep stats.log, drop everything else
    new_outputs.append(o)
assert any("eve-log" in o for o in new_outputs)
cfg["outputs"] = new_outputs

CFG = OUT / "suricata.yaml"
CFG.write_text("%YAML 1.1\n---\n" + yaml.safe_dump(cfg, sort_keys=False, default_flow_style=False, width=1000))

# -- verify what Suricata actually parsed --
test_out = sh(f"suricata -T -c {CFG} -v 2>&1 | tail -8")
m = re.search(r"(\d+) rules successfully loaded, (\d+) rules failed(?:, (\d+) rules skipped)?", test_out)
assert m, "rule-load summary line not found in `suricata -T` output"
rules_loaded, rules_failed, rules_skipped = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
n_local = sum(v[0] for v in parse_rules(LOCAL_RULES).values())
# every enabled line of the scan-enabled ET file (default policy + EXTRA_SIDS, incl. flowbit/noalert dependants) + local
rules_expected = n_enabled + len(EXTRA_SIDS) + n_local
print(f"rules loaded {rules_loaded} (expected {n_enabled} default + {len(EXTRA_SIDS)} scan-extra + {n_local} local "
      f"= {rules_expected}), failed {rules_failed}, skipped {rules_skipped}")
dump = sh(f"suricata -c {CFG} --dump-config", quiet=True)
parsed = dict(re.findall(r"^(vars\.address-groups\.(?:HOME_NET|EXTERNAL_NET)|flow\.memcap|stream\.memcap|stream\.reassembly\.memcap"
                         r"|pcap-file\.checksum-checks|stream\.checksum-validation|detect\.thresholds\.memcap) = (.*)$", dump, re.M))
print(json.dumps(parsed, indent=1))
FEED_CHECKS["config"] = {"suricata_version": SURI_VERSION, "et_open_enabled_rules_default": n_enabled,
                         "rules_loaded": rules_loaded, "rules_expected": rules_expected, "rules_failed": rules_failed,
                         "rules_skipped": rules_skipped, "local_rules": n_local,
                         **parsed, "cmdline_checksum_flag": "-k none (also passed; it only covers stream.checksum-validation)"}
save_feed_checks()
assert rules_failed == 0, f"{rules_failed} rules failed to load (an extra scan rule failing would understate the ablation)"
assert rules_loaded == rules_expected, f"Suricata loaded {rules_loaded} rules, expected {rules_expected}"
home = [ipaddress.ip_network(n) for n in parsed["vars.address-groups.HOME_NET"].strip("[]").split(",")]
assert any(ipaddress.ip_address(VICTIM) in n for n in home), "victim must be inside HOME_NET"
assert not any(ipaddress.ip_address(ATTACKER) in n for n in home), "attacker 172.16.0.1 must NOT be in HOME_NET"
assert parsed.get("pcap-file.checksum-checks") == "no", "pcap-file decoder checksum checks must be off"
assert parsed.get("stream.checksum-validation") == "no", "stream checksum validation must be off"
assert parsed.get("detect.thresholds.memcap", "256mb") == "256mb", "detect.thresholds.memcap not applied"
""")

md("## 5. PCAP sanity: link type, packet count, time range vs. ground truth (UTC)")
code(r"""
import pandas as pd
def capinfos(path):
    txt = sh(f"capinfos -M -c -a -e -S -E -l -s -u '{path}'", quiet=True)
    g = lambda k: (re.search(rf"^{k}:\s*(.+)$", txt, re.M) or [None, None])[1]
    return {"packets": int(g("Number of packets")), "first_epoch": float(g("First packet time")),
            "last_epoch": float(g("Last packet time")), "encapsulation": g("File encapsulation"),
            "snaplen": g("Packet size limit"), "raw": txt}

for day, d in DAYS.items():
    ci = capinfos(d["pcap_path"]); d["capinfos"] = ci
    (OUT / f"capinfos_{day}.txt").write_text(ci["raw"])
    gt_ts = pd.read_csv(d["gt_path"], usecols=["Timestamp"])["Timestamp"]
    gt_min = pd.to_datetime(gt_ts, format="ISO8601", utc=True).min()
    first = pd.Timestamp(ci["first_epoch"], unit="s", tz="UTC")
    offset = (gt_min - first).total_seconds()
    print(f"{day}: {ci['packets']:,} pkts, encap={ci['encapsulation']}, snaplen={ci['snaplen']}, "
          f"pcap {first} .. {pd.Timestamp(ci['last_epoch'], unit='s', tz='UTC')}, first GT flow {gt_min} (offset {offset:+.1f}s)")
    assert (ci["encapsulation"] or "").lower() in ("ether", "ethernet"), f"unexpected link type {ci['encapsulation']}"
    assert abs(offset) < 600, "PCAP and ground-truth clocks are not aligned -- timezone problem"
    FEED_CHECKS[day].update({k: v for k, v in ci.items() if k != "raw"}, gt_minus_pcap_start_s=offset)
""")

md("## 6. Run Suricata offline on each full-day PCAP")
code(r"""
for day, d in DAYS.items():
    outdir = RUN / day
    shutil.rmtree(outdir, ignore_errors=True); outdir.mkdir(parents=True)
    cmd = f"suricata -c {CFG} -r '{d['pcap_path']}' -k none --runmode autofp -l {outdir} -v"
    t = time.time()
    log = sh(cmd, quiet=True)
    d["runtime_s"] = time.time() - t
    (OUT / f"suricata_stdout_{day}.log").write_text(log)
    print(f"== {day}: {d['runtime_s']/60:.1f} min\n" + "\n".join(log.strip().splitlines()[-12:]))
    d["eve"] = outdir / "eve.json"
    print(f"eve.json: {d['eve'].stat().st_size/1e6:.0f} MB")
""")

md(r"""
## 7. Post-run feed checks: every packet read, no memcap/emergency drops

Also recorded: `decoder.max_pkt_size` / `decoder.avg_pkt_size`. A maximum far above the 1514-byte Ethernet frame
(the previous run saw 24874 bytes on both days) means the capture host recorded coalesced frames rather than wire
frames, most likely through GRO/LRO on the capture host's NIC/kernel. The TCP checksum of such a frame is not
recomputed for the merged payload, so it looks invalid even though the traffic on the wire was fine.
In the previous run, ~98 % of the `SURICATA TCPv4 invalid checksum` alerts were server→client packets with source
port 80/443, i.e. bulk downloads, which is the pattern coalescing produces. These are capture artifacts, which is
why decoder checksum checks are disabled. The log line of the `auto` checksum mode
(`checksum: ... assuming checksum offloading ...`) should no longer appear; its presence is recorded below.
`detect.alert_queue_overflow` (alerts dropped because a packet hit the per-packet alert limit) is asserted to be 0
for both days; the other capacity counters are reported in `capacity_limits_hit`.
""")
code(r"""
sys.path.insert(0, str(WORK))
def flatten(d, prefix=""):
    out = {}
    for k, v in (d or {}).items():
        if isinstance(v, dict): out.update(flatten(v, f"{prefix}{k}."))
        else: out[f"{prefix}{k}"] = v
    return out

for day, d in DAYS.items():
    log = (RUN / day / "suricata.log").read_text(errors="ignore") + (OUT / f"suricata_stdout_{day}.log").read_text(errors="ignore")
    m = re.findall(r"read (\d+) files?, (\d+) packets, (\d+) bytes", log)
    pkts_read = int(m[-1][1]) if m else None
    # last periodic stats record in eve.json (scan the tail of the file only)
    last = None
    with open(d["eve"], "rb") as fh:
        fh.seek(max(0, d["eve"].stat().st_size - 50_000_000))
        for line in fh:
            if b'"event_type":"stats"' in line:
                try: last = json.loads(line)["stats"]
                except Exception: pass
    st = flatten(last)
    # Real loss/drop counters (expected 0; non-zero -> capacity_limits_hit; alert_queue_overflow is asserted). NB: keys like 'host.memcap' or 'memcap.pressure' are configured sizes /
    # percentage gauges, not drops, so they are deliberately not in this list.
    DROP_COUNTERS = ["tcp.ssn_memcap_drop", "tcp.segment_memcap_drop", "flow.memcap", "flow.emerg_mode_entered",
                     "detect.alert_queue_overflow", "http.memcap", "ftp.memcap", "defrag.max_trackers_reached",
                     "capture.kernel_drops", "tcp.stream_depth_reached_drop"]
    watch = {k: st[k] for k in DROP_COUNTERS if k in st}
    info = {k: st.get(k) for k in ["tcp.reassembly_gap", "tcp.invalid_checksum", "detect.alerts_suppressed",
                                   "memcap.pressure_max", "decoder.invalid", "decoder.max_pkt_size",
                                   "decoder.avg_pkt_size"] if k in st}
    csum_auto = sorted(set(re.findall(r"^.*assuming checksum offloading.*$", log, re.M)))  # only in checksum 'auto' mode
    if csum_auto: print("   WARNING: pcap-file checksum auto-mode was active:", csum_auto[0])
    decoder_pkts = st.get("decoder.pkts")
    print(f"== {day}: capinfos={d['capinfos']['packets']:,}  suricata_read={pkts_read}  stats.decoder.pkts={decoder_pkts}")
    print("   drop counters:", json.dumps(watch), "\n   info:", json.dumps(info))
    FEED_CHECKS[day].update({"suricata_pkts_read": pkts_read, "stats_decoder_pkts": decoder_pkts,
                             "drop_counters": watch, "info_counters": info, "runtime_s": d["runtime_s"],
                             "decoder_max_pkt_size": st.get("decoder.max_pkt_size"),
                             "decoder_avg_pkt_size": st.get("decoder.avg_pkt_size"),
                             "checksum_auto_mode_log_lines": csum_auto})
    seen = pkts_read if pkts_read is not None else decoder_pkts
    FEED_CHECKS[day]["all_packets_read"] = seen == d["capinfos"]["packets"]
    if pkts_read is None:
        print("   (no 'read N packets' line in the log; using last periodic stats.decoder.pkts, which can lag slightly)")
        assert seen and seen >= 0.999 * d["capinfos"]["packets"], "Suricata did not read the whole PCAP"
    else:
        assert pkts_read == d["capinfos"]["packets"], "Suricata did not read every packet of the PCAP"
    bad = {k: v for k, v in watch.items() if v}
    if bad: print("   WARNING: capacity limits were hit -> some traffic may not have been inspected:", bad)
    FEED_CHECKS[day]["capacity_limits_hit"] = bad
save_feed_checks()
overflow = {day: FEED_CHECKS[day]["drop_counters"].get("detect.alert_queue_overflow") for day in DAYS}
assert not any(overflow.values()), f"per-packet alert queue overflowed, alerts were lost: {overflow}"
""")

md("## 8. Load ground truth + EVE output; coverage check (did Suricata *see* the attack flows?)")
code(r"""
%%writefile /kaggle/working/eval_lib.py
__EVAL_LIB__
""")
code(r"""
import importlib, eval_lib as E; importlib.reload(E)
GT, EVE, AL = {}, {}, {}
cov_rows = []
for day, d in DAYS.items():
    t = time.time()
    GT[day] = E.load_gt(d["gt_path"])
    EVE[day] = E.load_eve(d["eve"], extra_sids=EXTRA_SIDS)
    al = EVE[day]["alert"]
    print(f"{day}: GT {len(GT[day]):,} flows | alerts {len(al):,} | suricata flows {len(EVE[day]['flow']):,} ({time.time()-t:.0f}s)")
    print("   GT labels:", GT[day]["label"].value_counts().to_dict())
    # decoder checksum events: expected 0 now that pcap-file.checksum-checks = no (previous run: millions of sid 2200074)
    n_2200074 = int(al["sid"].eq(2200074).sum()) if len(al) else 0
    n_csum = int(al["signature"].str.contains("invalid checksum", case=False).sum()) if len(al) else 0
    n_extra = int(al["is_extra"].sum()) if len(al) else 0
    print(f"   sid 2200074 (TCPv4 invalid checksum) alerts: {n_2200074:,} | all 'invalid checksum' engine alerts: {n_csum:,}"
          f" | alerts from scan-ablation sids: {n_extra:,}")
    FEED_CHECKS[day].update({"alerts_sid_2200074": n_2200074, "alerts_invalid_checksum": n_csum, "alerts_scan_extra_sids": n_extra})
    cov = E.flow_coverage(EVE[day]["flow"], GT[day], [d["target"], "BENIGN"], TOL_S); cov["day"] = day
    cov_rows.append(cov); display(cov)
    tc = float(cov.loc[cov.label == d["target"], "coverage"].iloc[0])
    FEED_CHECKS[day]["target_flow_coverage"] = tc
    assert tc >= 0.99, f"Suricata saw only {tc:.1%} of {d['target']} flows -- input/matching problem"
coverage = pd.concat(cov_rows, ignore_index=True); coverage.to_csv(OUT / "coverage.csv", index=False)
save_feed_checks()
csum = {day: FEED_CHECKS[day]["alerts_invalid_checksum"] for day in DAYS}
# with pcap-file.checksum-checks = no every packet carries PKT_IGNORE_CHECKSUM, so checksum events cannot fire
assert not any(csum.values()), f"invalid-checksum engine alerts still fire: {csum}"
""")

md("## 9. Match alerts to ground-truth flows and compute detection metrics")
code(r"""
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 30)
metrics, episodes = [], []
for day, d in DAYS.items():
    AL[day] = E.label_alerts(EVE[day]["alert"], GT[day], TOL_S)
    print(f"== {day}: alert -> GT label:", AL[day]["gt_label"].value_counts().to_dict())
    metrics.append(E.evaluate(AL[day], GT[day], d["target"]).assign(day=day))
    episodes.append(E.episode_summary(AL[day], GT[day], d["target"], ATTACKER, VICTIM).assign(day=day))
metrics = pd.concat(metrics, ignore_index=True); episodes = pd.concat(episodes, ignore_index=True)
metrics.to_csv(OUT / "metrics_flow_level.csv", index=False); episodes.to_csv(OUT / "metrics_episode_level.csv", index=False)
cols = ["target", "ruleset", "mode", "TP", "FN", "FP", "TN", "recall", "precision", "f1", "fpr",
        "alerts", "alerts_on_target", "alerts_on_benign", "alerts_on_other_attack", "alerts_unmatched"]
display(metrics[cols].style.format({"recall": "{:.4f}", "precision": "{:.4f}", "f1": "{:.4f}", "fpr": "{:.2e}"}))
display(episodes)
""")

md(r"""
### Tie-break sensitivity (attack vs. BENIGN)
The metrics above use `prefer="attack"`: when an alert is equally close to an attack-labelled and a BENIGN ground-truth
flow (same 5-tuple, overlapping/equidistant in time), it is credited to the attack flow. Below: how many alerts and
distinct `(5-tuple, time)` lookups had such a tie, and all flow-level metrics recomputed with `prefer="benign"`.
The gap between the two is the bias the tie-break can introduce. Only the matched ground-truth flow (`gt_idx`,
`gt_label`) of tied alerts changes. Episode-level results do not use the match, so they are unaffected.
""")
code(r"""
ties, sens = [], []
for day, d in DAYS.items():
    ties.append(E.tie_summary(AL[day]).assign(day=day))
    alb = E.label_alerts(EVE[day]["alert"], GT[day], TOL_S, prefer="benign")
    assert (alb["tie_attack_benign"].to_numpy() == AL[day]["tie_attack_benign"].to_numpy()).all()
    sens.append(metrics[metrics.day == day].assign(tie_break="attack"))
    sens.append(E.evaluate(alb, GT[day], d["target"]).assign(day=day, tie_break="benign"))
    del alb
ties = pd.concat(ties, ignore_index=True); ties.to_csv(OUT / "tiebreak_ties.csv", index=False)
sens = pd.concat(sens, ignore_index=True); sens.to_csv(OUT / "metrics_tiebreak_sensitivity.csv", index=False)
display(ties)
w = sens.pivot(index=["day", "ruleset", "mode"], columns="tie_break", values=["TP", "FP", "recall", "precision", "f1"])
w.columns = [f"{v}_{tb}" for v, tb in w.columns]
display(w.round(4))
""")
code(r"""
for day, d in DAYS.items():
    a = AL[day]
    print(f"===== {day} / {d['target']}: top signatures on TARGET flows")
    display(E.top_signatures(a[a.gt_label == d["target"]], 15))
    print(f"===== {day}: top signatures on BENIGN flows (false positives)")
    display(E.top_signatures(a[a.gt_label == "BENIGN"], 15))
""")

md(r"""
### Cross-attack firing
The confusion matrix above leaves out flows of *other* attacks. This table shows, for every ground-truth label, the
share of flows that got at least one alert. Rate rules that track the source (`detection_filter by_src`) flag the attacking
*host*, so they also fire on other attacks launched from 172.16.0.1, e.g. the SCAN-named SYN-rate rule on Hulk/DDoS.
""")
code(r"""
xl = []
for day, d in DAYS.items():
    xl.append(E.per_label_detection(AL[day], GT[day]).assign(day=day))
xl = pd.concat(xl, ignore_index=True); xl.to_csv(OUT / "per_label_detection.csv", index=False)
display(xl.pivot_table(index=["day", "label", "gt_flows"], columns="ruleset", values="share_alerted").round(4))
for day in DAYS:
    a = AL[day]; eng = a[a.is_engine]
    print(f"{day}: engine-event ('SURICATA ...') alerts by signature and GT label")
    display(eng.groupby(["sid", "signature", "gt_label"]).size().rename("alerts").reset_index()
            .sort_values("alerts", ascending=False).head(10))
""")

md("## 10. Timeline: attack flows vs. alerts (attacker ↔ victim), per minute")
code(r"""
import matplotlib.pyplot as plt
fig, axes = plt.subplots(len(DAYS), 1, figsize=(13, 4.2 * len(DAYS)))
for ax, (day, d) in zip(axes, DAYS.items()):
    g = GT[day][GT[day].label == d["target"]]
    lo, hi = g.start.min() - 10 * 60e9, g.end.max() + 10 * 60e9
    bins = pd.date_range(pd.Timestamp(int(lo), tz="UTC").floor("min"), pd.Timestamp(int(hi), tz="UTC").ceil("min"), freq="1min")
    gs = pd.to_datetime(g.start, utc=True).dt.floor("min").value_counts().reindex(bins, fill_value=0)
    ax.bar(gs.index, gs.values, width=1 / 1440, color="#cbd5e1", label=f"GT {d['target']} flows started")
    a = AL[day]; pair = a.src_ip.isin([ATTACKER, VICTIM]) & a.dest_ip.isin([ATTACKER, VICTIM])
    for rs, color, ls in [("etopen_no_engine", "#2563eb", "-"), ("local_only", "#dc2626", "-"),
                          ("etopen_all", "#16a34a", "-"), ("etopen_scan_enabled", "#9333ea", "--")]:
        s = a[pair & E.RULESETS[rs](a)]
        c = pd.to_datetime(s.t, utc=True).dt.floor("min").value_counts().reindex(bins, fill_value=0)
        ax.plot(c.index, c.values, color=color, lw=1.6, ls=ls, label=f"alerts: {rs}")
    ax.set_yscale("symlog"); ax.set_title(f"{day} — {d['target']}"); ax.legend(loc="upper right", fontsize=8)
plt.tight_layout(); plt.savefig(OUT / "timeline.png", dpi=120); plt.show()
""")

md("## 11. Save artifacts (for independent verification)")
code(r"""
import gzip
for day, d in DAYS.items():
    keep = ["aid", "timestamp", "t", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "flow_id", "sid", "signature",
            "category", "family", "is_local", "is_engine", "is_extra", "key", "gt_idx", "gt_label", "tie_attack_benign"]
    AL[day][keep].to_parquet(OUT / f"alerts_labeled_{day}.parquet", index=False)
    EVE[day]["flow"].drop(columns=["fstart", "fend"]).to_parquet(OUT / f"suricata_flows_{day}.parquet", index=False)
    # raw alert events, untouched, so results can be recomputed from scratch
    with open(d["eve"], "rb") as src, gzip.open(OUT / f"eve_alerts_{day}.json.gz", "wb") as dst:
        for line in src:
            if b'"event_type":"alert"' in line or b'"event_type":"stats"' in line:
                dst.write(line)
    shutil.copy(RUN / day / "suricata.log", OUT / f"suricata_{day}.log")
    if (RUN / day / "stats.log").exists():
        shutil.copy(RUN / day / "stats.log", OUT / f"stats_{day}.log")
save_feed_checks()
summary = {"suricata_version": SURI_VERSION, "home_net": HOME_NET, "tolerance_s": TOL_S,
           "checksum_config": {k: FEED_CHECKS["config"].get(k) for k in ("pcap-file.checksum-checks", "stream.checksum-validation")},
           "rulesets": list(E.RULESETS), "match_tie_break": "attack (headline); benign in flow_level_tiebreak_benign",
           "scan_ablation": {"enable_conf": "group:*emerging-scan.rules", "extra_sids": EXTRA_SIDS,
                             "extra_bits_tested_by_default_rules": shared_bits},
           "flow_level": metrics.to_dict(orient="records"), "episode_level": json.loads(episodes.to_json(orient="records", date_format="iso")),
           "flow_level_tiebreak_benign": sens[sens.tie_break == "benign"].to_dict(orient="records"),
           "tiebreak_ties": ties.to_dict(orient="records"),
           "coverage": coverage.to_dict(orient="records")}
(OUT / "summary.json").write_text(json.dumps(summary, indent=2, default=str))
shutil.copy(WORK / "eval_lib.py", OUT / "eval_lib.py")
sh(f"ls -la {OUT}")
""")

md(r"""
## Notes & caveats
- **`etopen_all` mixes in engine/decoder events** (`SURICATA ...`), which flag protocol anomalies, not attacks. Use
  `etopen_no_engine` to judge ET Open signatures. In the previous run (`pcap-file.checksum-checks` left at `auto`),
  `etopen_all` was dominated by `SURICATA TCPv4 invalid checksum` (sid 2200074: ~2.3 M alerts on Wednesday, ~1.4 M on
  Friday, ~98 % of them server→client from port 80/443), an offload/capture artifact (see section 7). This run
  sets `pcap-file.checksum-checks: no`, and section 8 asserts that no invalid-checksum engine alert fired (counts in
  `feed_checks.json`: `alerts_sid_2200074`, `alerts_invalid_checksum`).
- **The ET Open default policy disables most nmap scan signatures.** `ET SCAN NMAP -sS window 1024/2048/3072`,
  `NMAP -f -sX` and other `emerging-scan` rules ship commented out (`results/default_disabled_sids.csv`). Conclusions
  from `etopen_no_engine` / `etopen+local` ("ET Open misses PortScan") hold **for the default policy only**;
  `etopen_scan_enabled` shows what enabling the `emerging-scan` group adds (`results/scan_enabled_sids.csv`). Any
  extra false alarms the extra rules raise are in its FP / `alerts_on_benign` columns.
- **Same-run interaction of the extra rules.** The default-policy rule sets are obtained by dropping the extra sids'
  alerts from a run that loaded them. That equals a default-policy run unless the extra rules change other rules'
  behaviour. The ways they could are checked: every extra rule is a plain `alert` rule (asserted; no `pass`);
  flowbits/xbits/hostbits that extra rules set and default rules test (listed in section 3 and in
  `feed_checks.json`; any listed name marks default rules whose alerts may differ from a pure default-policy run);
  per-packet alert-queue overflow (`detect.alert_queue_overflow`, asserted 0); and every enabled rule actually
  loaded (`suricata -T` count == default + extra + local, 0 failed; asserted). Threshold and `detection_filter`
  state is kept per signature, but all of it shares one hash table bounded by `detect.thresholds.memcap`, so in
  principle extra rules could evict default-policy state. The memcap is raised from 16 MiB to 256 MiB to make that
  unlikely.
- **Tie-break.** The headline metrics credit equidistant attack/BENIGN matches to the attack flow; see
  `metrics_tiebreak_sensitivity.csv` for the `prefer="benign"` numbers and `tiebreak_ties.csv` for how often it matters.
- **Local rate rules detect the attacking host, not the attack type.** See the cross-attack table: the
  SYN-rate rule (9000002) also covers most Hulk, DDoS and other DoS flows. Local "false positives" all have
  src 172.16.0.1 and are mostly ground-truth flows oriented victim→attacker that are labelled BENIGN.
- **Flow-level metrics** use the ground-truth flow as the unit, so a single alert credits only the flow it lands on.
  Signature IDSs alert on a handful of packets (and use thresholds), so per-flow recall for floods and scans is
  inherently low even when the *attack episode* is detected. Read the episode-level table for "did the IDS notice
  the attack, and how quickly".
- `typed_alert` guards against crediting e.g. a generic SYN-rate rule for detecting an HTTP flood.
- Local rules are deliberately generic (rate/flag based). Changing their thresholds after looking at these results
  would amount to tuning on the test set.
- Alerts that do not match any ground-truth flow (`alerts_unmatched`) come mostly from traffic CICFlowMeter does not
  emit as flows (e.g. some non-IP or malformed packets) or from timing differences beyond the tolerance.
""")

nb = {"cells": cells,
      "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                   "language_info": {"name": "python"}},
      "nbformat": 4, "nbformat_minor": 5}
src = (HERE / "eval_lib.py").read_text()
for c in nb["cells"]:
    c["source"] = c["source"].replace("__EVAL_LIB__", src)
(HERE / "notebook.ipynb").write_text(json.dumps(nb, indent=1))

meta = {
    "id": "huudatnguyen/suricata-cicids2017-dos-hulk-portscan",
    "title": "Suricata CICIDS2017 DoS Hulk PortScan",
    "code_file": "notebook.ipynb",
    "language": "python",
    "kernel_type": "notebook",
    "is_private": True,
    "enable_gpu": False,
    "enable_tpu": False,
    "enable_internet": True,
    "dataset_sources": ["congyuanxu/cicids2017", "ernie55ernie/improved-cicids2017-and-csecicids2018"],
    "competition_sources": [],
    "kernel_sources": [],
    "model_sources": [],
}
(HERE / "kernel-metadata.json").write_text(json.dumps(meta, indent=2))
print("wrote notebook.ipynb with", len(cells), "cells")
