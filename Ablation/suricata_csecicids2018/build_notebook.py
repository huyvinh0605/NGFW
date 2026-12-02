"""Build notebook.ipynb (Kaggle) for Suricata vs CSE-CIC-IDS2018, DoS Hulk (Friday-16-02-2018).

Derived from ../suricata_cicids2017/build_notebook.py (same rules, config, feed checks, evaluation); the input
pipeline is new: victim-host PCAPs streamed out of the public S3 zip, victim-restricted GT, clock-shift search.
"""
import json
from pathlib import Path

HERE = Path(__file__).parent
cells = []


def md(s):
    cells.append({"cell_type": "markdown", "id": f"c{len(cells):03d}", "metadata": {}, "source": s.strip("\n")})


def code(s):
    cells.append({"cell_type": "code", "id": f"c{len(cells):03d}", "metadata": {}, "execution_count": None, "outputs": [],
                  "source": s.strip("\n")})


md(r"""
# Suricata on CSE-CIC-IDS2018: DoS Hulk (Friday 2018-02-16)

**Goal:** run Suricata (signature IDS) offline on the *raw packet capture* of the DoS Hulk victim in CSE-CIC-IDS2018
and measure how well it detects the attack. The methodology, rule sets, Suricata configuration and feed checks are
those of the companion CIC-IDS-2017 notebook (`huudatnguyen/suricata-cicids2017-dos-hulk-portscan`); only the input
pipeline differs, because the 2018 data is organised differently. A final section compares the two datasets.

| Attack | Day | Capture replayed | Attacker → victim |
|---|---|---|---|
| DoS Hulk | Friday 2018-02-16 | victim's own capture `pcap/UCAP172.31.69.25-part{1,2}.pcap` from the public S3 `pcap.zip` | derived from the ground truth (dominant remote endpoint of the `DoS Hulk` flows) → 172.31.69.25 |

**Why only the victim's capture.** CSE-CIC-IDS2018 ran in AWS. There is no network-wide mirror port: every host
captured its own traffic, and `pcap.zip` for this day holds 445 per-host files (50.2 GB uncompressed) whose time
ranges overlap. All DoS Hulk traffic is sent to 172.31.69.25, so all of it is in that host's capture. Replaying all
444 capture files would need a ~50 GB chronological merge, and every internal flow would appear twice (once in each
endpoint's capture). The notebook therefore streams only the victim's two members out of the 38.5 GB zip over HTTP
Range requests, so the zip itself is never downloaded. It merges them chronologically and restricts the ground
truth to flows that involve the victim.

**Feeding the data correctly: the checklist this notebook enforces**
1. Suricata inspects **packets**, so it gets the original PCAPs, *not* the CICFlowMeter CSVs. Integrity: each zip
   member is read to its end, so zipfile verifies its CRC-32. The CRC is also recomputed independently, and the
   size, CRC and sha256 of each member are recorded. After `mergecap`, the merged packet count must equal the sum of the parts.
2. `HOME_NET = 172.31.0.0/16` (the AWS VPC), `EXTERNAL_NET = !$HOME_NET`, all server groups = `$HOME_NET`. The derived
   attacker must be **outside** HOME_NET (asserted). Otherwise every `$EXTERNAL_NET -> $HOME_NET` rule would never fire.
3. Checksum validation fully off. The captures were taken *on the hosts themselves*, so NIC checksum offload
   (outgoing packets captured before the NIC fills in the checksum) is expected. `pcap-file.checksum-checks: no` and
   `stream.checksum-validation: no` are set in the YAML (asserted via `--dump-config`), `-k none` is also passed, and
   zero invalid-checksum alerts are asserted after the run (see the 2017 notebook for why `-k none` alone is not enough).
4. Flow/stream/HTTP memcaps raised (same values as 2017) and `detect.thresholds.memcap` raised. Post-run drop
   counters are checked, and `detect.alert_queue_overflow` is asserted to be 0.
5. Every packet is accounted for: packets read by Suricata == packets reported by `capinfos` for the merged capture.
   The capture is pcapng. Link type and counts are parsed from `capinfos -M` output, and pcapng-specific output
   (per-interface encapsulation) is handled.
6. Clock alignment: the timezone of the 2018 GT timestamps is not documented. Whole-hour shifts in [-12, +12] h are
   tried, and the one under which the most DoS Hulk GT flows overlap a Suricata flow record is applied. It must
   reach ≥ 99 % coverage and beat the runner-up by a clear margin (asserted).
7. Coverage: ≥ 99 % of ground-truth DoS Hulk flows must appear in Suricata's own flow table (after the shift). This
   shows that Suricata *saw* the attack traffic, independently of whether any rule fired.

**Ground truth:** Engelen et al.'s improved CSE-CIC-IDS2018 labels (`ernie55ernie/improved-cicids2017-and-csecicids2018`,
`CSECICIDS2018_improved/Friday-16-02-2018.csv`). The header, label strings and timestamp format are read and printed
first, then checked; nothing about them is assumed beyond what is asserted. Target label: `DoS Hulk` (exact match,
asserted). Negatives: `BENIGN` flows **that involve the victim**. The FPR here is therefore the *FPR on the victim's
benign traffic*, which is not comparable 1:1 with the whole-network FPR of the 2017 notebook (the comparison section
recomputes 2017 the same way). `... - Attempted` flows and other attacks on the victim (e.g. DoS SlowHTTPTest on the
same day) are excluded from TP/FP counting.

**Rule sets evaluated (single Suricata run, alerts split afterwards), identical to 2017:**
- `etopen_all`: ET Open (default policy) + Suricata's built-in engine-event rules (`SURICATA ...`)
- `etopen_no_engine`: ET Open signatures only (default policy)
- `local_only`: 6 generic rate/flag rules (sid 9000001-9000006). They were written *a priori* for the 2017 notebook
  and are **not tuned on these labels**.
- `etopen+local`: ET Open signatures (default policy) + local rules
- `etopen_scan_enabled` (ablation): ET Open signatures **plus** the `emerging-scan` rules that the default ET Open
  policy ships commented out. Kept so the rule set definitions match the 2017 notebook; it is not expected to matter
  for an HTTP flood.

`any_alert` counts a flow as detected if any alert lands on it. `typed_alert` only counts alerts whose signature
family matches the attack (`DOS`/flood for Hulk).

**Alert → flow matching:** direction-agnostic 5-tuple, smallest time gap (≤ `TOL_S`). If equally close candidates
include both an attack-labelled and a BENIGN flow, the headline metrics prefer the attack flow (`prefer="attack"`).
The number of such ties and all flow-level metrics under `prefer="benign"` are reported as well.
""")

code(r"""
import os, glob, json, subprocess, time, hashlib, shutil, ipaddress, re, sys
from pathlib import Path

T0 = time.time()
TIMINGS = {}
def lap(name, t):
    TIMINGS[name] = round(time.time() - t, 1)
    print(f"[timing] {name}: {TIMINGS[name]:.0f}s (total {time.time() - T0:.0f}s)")

WORK = Path("/kaggle/working")
OUT = WORK / "results"; OUT.mkdir(parents=True, exist_ok=True)
RUN = Path("/tmp/suricata_runs"); RUN.mkdir(parents=True, exist_ok=True)
PCAP_DIR = Path("/tmp/pcap18"); PCAP_DIR.mkdir(parents=True, exist_ok=True)   # PCAPs never go to /kaggle/working

DAY = "friday-16-02-2018"
HOME_NET = "[172.31.0.0/16]"
HOME_NETS = ["172.31.0.0/16"]
VICTIM = "172.31.69.25"
TARGET = "DoS Hulk"                 # exact label string; asserted to exist in the GT
GT_NAME, GT_DIR = "Friday-16-02-2018.csv", "CSECICIDS2018_improved"
S3_URL = ("https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Original%20Network%20Traffic%20and%20Log%20data/"
          "Friday-16-02-2018/pcap.zip")
ZIP_SIZE = 38_535_667_707
EXPECTED_MEMBERS = ["pcap/UCAP172.31.69.25-part1.pcap", "pcap/UCAP172.31.69.25-part2.pcap"]
SHIFT_CANDIDATES_H = list(range(-12, 13))   # whole hours added to GT timestamps (includes 0)
MIN_SHIFT_MARGIN = 0.5                      # best shift must beat the runner-up by >= 0.5 coverage
TOL_S = 1.0          # time tolerance when matching an alert / Suricata flow to a ground-truth flow
FEED_CHECKS = {"run_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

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

def find_one(name, must_contain=None):
    hits = [h for h in glob.glob(f"/kaggle/input/**/{name}*", recursive=True)
            if must_contain is None or must_contain in h]
    hits = sorted(hits, key=lambda h: (not h.endswith(name), h))  # prefer exact name over .zip
    assert hits, f"{name} not found under /kaggle/input. Attach the datasets listed in the notebook header."
    return hits[0]

sys.path.insert(0, str(WORK))
os.chdir(WORK)
""")

md("Helper modules: `eval_lib.py` is the 2017 evaluation library, unchanged. `feed_lib.py` holds the 2018 input pipeline.")
code(r"""
%%writefile /kaggle/working/eval_lib.py
__EVAL_LIB__
""")
code(r"""
%%writefile /kaggle/working/feed_lib.py
__FEED_LIB__
""")
code(r"""
import importlib
import numpy as np, pandas as pd
import eval_lib as E, feed_lib as F
importlib.reload(E); importlib.reload(F)
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 30)
""")

md(r"""
## 1. Ground truth: read the header first, then stream the 4.2 GB CSV keeping only the victim's flows
Only the needed columns are read, in chunks. The column names are resolved from the printed header (`Flow Duration`
may carry a unit suffix), and the run stops if a required column is missing or ambiguous. Labels are stripped. Any case
variant of `benign` is mapped to `BENIGN` (the raw strings are recorded).
""")
code(r"""
t = time.time()
GT_PATH = find_one(GT_NAME, must_contain=GT_DIR)
print(f"GT: {GT_PATH} ({os.path.getsize(GT_PATH)/1e9:.2f} GB)")
header = pd.read_csv(GT_PATH, nrows=0).columns.tolist()
print(f"header ({len(header)} columns):", header)
COLMAP = F.resolve_gt_columns(header)
print("resolved columns:", COLMAP)
display(pd.read_csv(GT_PATH, nrows=5, usecols=list(COLMAP.values())))
gt_raw, gt_info = F.load_gt_victim(GT_PATH, VICTIM, chunksize=1_000_000, colmap=COLMAP)
lap("gt_load", t)
print(f"rows: {gt_info['rows_total']:,} total, {gt_info['rows_victim']:,} involving {VICTIM}; "
      f"timestamp format: {gt_info['timestamp_format']}; raw benign strings: {gt_info['benign_raw_labels']}")
lab_all = pd.Series(gt_info["label_counts_all"], name="all_flows")
lab_vic = pd.Series(gt_info["label_counts_victim"], name="victim_flows")
labels = pd.concat([lab_all, lab_vic], axis=1).fillna(0).astype("int64").sort_values("all_flows", ascending=False)
display(labels)
FEED_CHECKS["gt"] = {k: v for k, v in gt_info.items()}
FEED_CHECKS["gt"]["path"] = GT_PATH
save_feed_checks()
hours = pd.Series(gt_info["hour_counts_all"], name="flows").rename_axis("hour (as written in CSV)")
print(f"GT hour-of-day distribution, all {gt_info['rows_total']:,} rows (unparsed: {gt_info['timestamps_unparsed_all_rows']:,}); "
      f"max hour {max(gt_info['hour_counts_all']) if gt_info['hour_counts_all'] else None}:")
print(hours.to_string())
hulk_like = [l for l in gt_info["label_counts_all"] if re.search("hulk", l, re.I)]
assert TARGET in gt_info["label_counts_all"], (f"target label {TARGET!r} not in GT labels. Labels matching /hulk/i: {hulk_like} "
                                               f"-> set TARGET to the right one. All labels: {list(gt_info['label_counts_all'])}")
assert "BENIGN" in gt_info["label_counts_victim"], "no BENIGN flows involving the victim"
n_t_all, n_t_vic = gt_info["label_counts_all"][TARGET], gt_info["label_counts_victim"].get(TARGET, 0)
share_vic = n_t_vic / n_t_all
excluded = {l: n for l, n in gt_info["label_counts_victim"].items() if l not in (TARGET, "BENIGN")}
print(f"{TARGET}: {n_t_all:,} flows in the day, {n_t_vic:,} involve the victim ({share_vic:.4%})")
print("labels involving the victim that are excluded from TP/FP (other attacks, '- Attempted'):", excluded)
FEED_CHECKS["gt"].update(target_label=TARGET, target_flows_total=n_t_all, target_flows_victim=n_t_vic,
                         target_share_involving_victim=share_vic, excluded_labels_victim=excluded)
save_feed_checks()
assert share_vic >= 0.99, "DoS Hulk flows not involving the victim -> the victim-only capture would miss attack traffic"
""")
code(r"""
# Per-host captures: a flow between the victim and ANOTHER CAPTURING INTERNAL HOST can be in the GT twice (once from
# each host's capture). Only one copy can be alerted, so the extra copy would inflate TN. Only internal<->internal
# rows are candidates, and copies must look alike: same 5-tuple, start within 1 s, Flow Duration within
# max(1 s, 10 %), packet totals within max(2, 10 %) if the CSV has them. An attack label is kept over BENIGN.
# External<->internal rows (all attack traffic, FIN/RST appendix records, port reuse) are never merged.
gt_raw, DEDUP = F.dedup_gt(gt_raw, HOME_NETS, tol_s=1.0, dur_abs_s=1.0, dur_rel=0.10)
print(f"GT de-duplication (internal<->internal only): {DEDUP['rows_in']:,} -> {DEDUP['rows_out']:,} rows; "
      f"candidates {DEDUP['internal_internal_rows']:,}; exact duplicates {DEDUP['exact_duplicates']:,}, near duplicates "
      f"{DEDUP['near_duplicates']:,}, groups with label conflict {DEDUP['groups_with_label_conflict']:,}; dropped by label "
      f"{DEDUP['dropped_by_label']}; packet totals used: {DEDUP['pkt_tolerance'] is not None}; (rows a start-only rule "
      f"would have linked, any endpoints: {DEDUP['same_key_start_lt_tol_any_endpoints']:,})")
FEED_CHECKS["gt"]["dedup"] = DEDUP
save_feed_checks()
assert DEDUP["dropped_by_label"].get(TARGET, 0) == 0, f"de-duplication dropped {TARGET} rows: {DEDUP['dropped_by_label']}"
GT0 = F.build_gt(gt_raw, shift_s=0)     # timestamps as written in the CSV; the clock shift is applied in section 9
dur_s = gt_raw["Flow Duration"].dropna() / 1e6
print(f"Flow Duration (assumed µs): median {dur_s.median():.3f}s, p99 {dur_s.quantile(.99):.1f}s, max {dur_s.max():.1f}s")
if dur_s.max() < 1:
    print("WARNING: longest flow < 1 s if Flow Duration were µs -- check the unit")
ATTACKER, att_share, att_top = F.derive_attacker(GT0, TARGET, VICTIM)
print(f"derived attacker: {ATTACKER} ({att_share:.2%} of {TARGET} flows); top remote endpoints: {att_top}")
others = {}
for lab in excluded:
    try:
        others[lab] = F.derive_attacker(GT0, lab, VICTIM, top=3)[2]
    except ValueError:
        pass
print("remote endpoints of the excluded labels:", others)
att_in_home = F.in_networks(ATTACKER, HOME_NETS)
FEED_CHECKS["gt"].update(duration_s_max=float(dur_s.max()), duration_s_median=float(dur_s.median()),
                         attacker=ATTACKER, attacker_share=att_share,
                         attacker_top=att_top, attacker_in_home_net=att_in_home, excluded_label_endpoints=others)
save_feed_checks()
assert att_share >= 0.9, f"no dominant attacker for {TARGET}: {att_top}"
assert not att_in_home, f"derived attacker {ATTACKER} is inside HOME_NET {HOME_NET}"
assert F.in_networks(VICTIM, HOME_NETS)
del gt_raw
""")

md("## 2. Install Suricata (OISF stable PPA, falling back to Ubuntu's package) + wireshark-common (capinfos, mergecap)")
code(r"""
t = time.time()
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
assert shutil.which("suricata") and shutil.which("suricata-update") and shutil.which("capinfos") and shutil.which("mergecap")
sh("capinfos -v | head -1; mergecap -v | head -1", check=False)
lap("install", t)
""")

md(r"""
## 3. Fetch the victim's PCAPs: stream two members out of the 38.5 GB S3 zip
`zipfile` reads the central directory and the two members through a seekable HTTP-Range file object (32 MB buffer,
retries with backoff, timeouts). Only ~640 MB of compressed data are transferred. Each member is read to its end,
so zipfile verifies its CRC-32. The CRC is recomputed independently and a sha256 is taken while writing to `/tmp`.
The parts are merged chronologically with `mergecap`, and `capinfos` must report merged packets == sum of the parts.
The parts are deleted after the merge to limit peak disk use (~8.6 GB during the merge, ~4.3 GB afterwards).
""")
code(r"""
t = time.time()
free_gb = shutil.disk_usage("/tmp").free / 1e9
print(f"/tmp free: {free_gb:.1f} GB")
assert free_gb >= 12, "need ~8.6 GB for parts + merged PCAP and room for eve.json"
z, raw = F.open_remote_zip(S3_URL, buffer_size=32 << 20, timeout=120, retries=8)
names = z.namelist()
members = F.select_members(names, VICTIM)
print(f"zip: {raw.size:,} bytes, {len(names)} members, Last-Modified {raw.last_modified}, ETag {raw.etag}")
for n in members:
    zi = z.getinfo(n); print(f"   {n}: {zi.file_size/1e6:,.1f} MB ({zi.compress_size/1e6:,.1f} MB compressed), crc {zi.CRC:08x}")
FEED_CHECKS["pcap_fetch"] = {"url": S3_URL, "zip_size": raw.size, "zip_last_modified": raw.last_modified,
                             "zip_etag": raw.etag, "n_members": len(names), "victim_members": members}
save_feed_checks()
assert raw.size == ZIP_SIZE, f"S3 object size changed: {raw.size} != {ZIP_SIZE}"
assert members == EXPECTED_MEMBERS, f"unexpected victim members: {members}"
fetched = []
for n in members:
    info = F.extract_member(z, n, PCAP_DIR)
    print(f"   extracted {n}: {info['file_size']/1e6:,.1f} MB in {info['seconds']:.0f}s, crc ok, {info['format']}, sha256 {info['sha256'][:16]}...")
    fetched.append(info)
FEED_CHECKS["pcap_fetch"].update(members=fetched, http_requests=raw.n_requests, http_retries=raw.n_retries,
                                 bytes_fetched=raw.bytes_fetched)
(OUT / "pcap_sha256.txt").write_text("".join(f"{m['sha256']}  {Path(m['member']).name}\n" for m in fetched))
save_feed_checks()
z.close()
print(f"HTTP: {raw.n_requests} range requests, {raw.bytes_fetched/1e6:,.0f} MB transferred, {raw.n_retries} retries")
lap("pcap_fetch", t)
""")
code(r"""
t = time.time()
def capinfos(path):
    # -I (per-interface details, pcapng) is not in every capinfos build; fall back without it
    try:
        txt = sh(f"capinfos {F.CAPINFOS_FLAGS} -I '{path}'", quiet=True)
    except RuntimeError:
        txt = sh(f"capinfos {F.CAPINFOS_FLAGS} '{path}'", quiet=True)
    info = F.parse_capinfos(txt); info["raw"] = txt
    return info

parts = [Path(m["path"]) for m in fetched]
ci_parts = {}
for p in parts:
    ci_parts[p.name] = capinfos(p)
    c = ci_parts[p.name]
    print(f"{p.name}: {c['file_type']}, encap={c['encapsulation']} {c['interface_encaps']}, {c['packets']:,} pkts, "
          f"{pd.Timestamp(c['first_epoch'], unit='s', tz='UTC')} .. {pd.Timestamp(c['last_epoch'], unit='s', tz='UTC')}")
PCAP = PCAP_DIR / "UCAP172.31.69.25-merged.pcapng"
sh(f"mergecap -w '{PCAP}' " + " ".join(f"'{p}'" for p in parts))    # default mode = chronological merge
CI = capinfos(PCAP)
sum_parts = sum(c["packets"] for c in ci_parts.values())
(OUT / "capinfos_merged.txt").write_text(CI["raw"] + "\n\n" + "\n\n".join(c["raw"] for c in ci_parts.values()))
print(f"merged: {CI['file_type']}, encap={CI['encapsulation']} {CI['interface_encaps']}, {CI['packets']:,} pkts "
      f"(sum of parts {sum_parts:,}), snaplen {CI['snaplen']}, {os.path.getsize(PCAP)/1e9:.2f} GB")
FEED_CHECKS["pcap"] = {"parts": {k: {kk: vv for kk, vv in v.items() if kk != "raw"} for k, v in ci_parts.items()},
                       **{k: v for k, v in CI.items() if k != "raw"}, "sum_parts_packets": sum_parts,
                       "merge_count_ok": CI["packets"] == sum_parts, "encap_supported": F.encap_supported(CI)}
# Time ranges actually captured: union of the parts' ranges (a gap between part1 and part2 stays a gap)
CAPTURE_RANGES = F.capture_ranges(list(ci_parts.values()))
FEED_CHECKS["pcap"]["capture_ranges_utc"] = [[str(pd.Timestamp(a, unit="s", tz="UTC")), str(pd.Timestamp(b, unit="s", tz="UTC"))]
                                             for a, b in CAPTURE_RANGES]
print("captured time ranges (UTC):", FEED_CHECKS["pcap"]["capture_ranges_utc"])
save_feed_checks()
assert CI["packets"] == sum_parts, "mergecap lost or duplicated packets"
assert F.encap_supported(CI), f"unexpected link type {CI['encapsulation']} {CI['interface_encaps']}"
for p in parts:
    p.unlink()      # sha256 + capinfos of the parts are recorded; free the disk
sh("df -h /tmp | tail -1", check=False)
lap("merge_capinfos", t)
""")

md("## 4. Rules: ET Open (via `suricata-update`) + generic local rules (identical to the 2017 notebook)")
code(r"""
t = time.time()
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

# Ablation ruleset: the SAME cached ET Open download (--offline) with every rule of the emerging-scan group enabled
# (kept from the 2017 notebook so rule set definitions are identical across datasets).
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
display(extra.head(20))
assert len(EXTRA_SIDS) > 0 and extra.msg.str.contains("NMAP").any(), "group:*emerging-scan.rules enabled nothing"

# Interaction risks of loading the extra rules in the SAME run as the default policy (see 2017 notebook):
# non-'alert' actions, shared flowbits, alert-queue overflow (asserted 0 in section 8), thresholds memcap (raised in §5).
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
n_extra_noalert = sum(bool(re.search(r"\bnoalert\b", R_SCAN[s][2])) for s in EXTRA_SIDS)
print(f"extra sids with noalert (flowbit dependencies): {n_extra_noalert}")
FEED_CHECKS["rules"] = {"et_open_enabled_default": n_enabled, "et_open_enabled_scan_ablation": n_enabled + len(EXTRA_SIDS),
                        "scan_extra_noalert": n_extra_noalert,
                        "default_disabled": len(disabled), "default_disabled_et_scan": int(is_scan_msg.sum()),
                        "scan_enabled_extra_sids": len(EXTRA_SIDS), "et_scan_still_disabled": len(still_off),
                        "extra_actions": extra_actions, "extra_bits_tested_by_default_rules": shared_bits}
with open(ET_RULES, "rb") as src, gzip.open(OUT / "suricata.rules.gz", "wb") as dst:   # exact ruleset loaded (gzip:
    shutil.copyfileobj(src, dst)                                                       # default = this minus scan_enabled_sids.csv)
lap("rules", t)
""")

md("## 5. Suricata configuration: HOME_NET, memcaps, checksum checks, EVE outputs (same as 2017 except HOME_NET)")
code(r"""
import yaml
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

setp("flow.memcap", "4gb"); setp("flow.hash-size", 1048576); setp("flow.prealloc", 200000)
setp("stream.memcap", "4gb"); setp("stream.reassembly.memcap", "8gb")
setp("defrag.memcap", "1gb"); setp("host.memcap", "512mb"); setp("ippair.memcap", "512mb")
setp("app-layer.protocols.http.memcap", "4gb")
setp("stats.enabled", "yes"); setp("stats.interval", 5)
# Checksums off in both places (-k none only covers stream.checksum-validation); host captures => offload expected.
setp("pcap-file.checksum-checks", "no"); setp("stream.checksum-validation", "no")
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
        body["enabled"] = "yes" if name == "stats" else "no"
    new_outputs.append(o)
assert any("eve-log" in o for o in new_outputs)
cfg["outputs"] = new_outputs

CFG = OUT / "suricata.yaml"
CFG.write_text("%YAML 1.1\n---\n" + yaml.safe_dump(cfg, sort_keys=False, default_flow_style=False, width=1000))

test_out = sh(f"suricata -T -c {CFG} -v 2>&1 | tail -8")
m = re.search(r"(\d+) rules successfully loaded, (\d+) rules failed(?:, (\d+) rules skipped)?", test_out)
assert m, "rule-load summary line not found in `suricata -T` output"
rules_loaded, rules_failed, rules_skipped = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
n_local = sum(v[0] for v in parse_rules(LOCAL_RULES).values())
rules_expected = n_enabled + len(EXTRA_SIDS) + n_local
print(f"rules loaded {rules_loaded} (expected {n_enabled} default + {len(EXTRA_SIDS)} scan-extra + {n_local} local "
      f"= {rules_expected}), failed {rules_failed}, skipped {rules_skipped}")
dump = sh(f"suricata -c {CFG} --dump-config", quiet=True)
parsed = dict(re.findall(r"^(vars\.address-groups\.(?:HOME_NET|EXTERNAL_NET|HTTP_SERVERS)|flow\.memcap|stream\.memcap|stream\.reassembly\.memcap"
                         r"|pcap-file\.checksum-checks|stream\.checksum-validation|detect\.thresholds\.memcap) = (.*)$", dump, re.M))
print(json.dumps(parsed, indent=1))
FEED_CHECKS["config"] = {"suricata_version": SURI_VERSION, "et_open_enabled_rules_default": n_enabled,
                         "rules_loaded": rules_loaded, "rules_expected": rules_expected, "rules_failed": rules_failed,
                         "rules_skipped": rules_skipped, "local_rules": n_local,
                         **parsed, "cmdline_checksum_flag": "-k none (also passed; it only covers stream.checksum-validation)"}
save_feed_checks()
assert n_local == 6
assert rules_failed == 0, f"{rules_failed} rules failed to load"
assert rules_loaded == rules_expected, f"Suricata loaded {rules_loaded} rules, expected {rules_expected}"
home = [ipaddress.ip_network(n) for n in parsed["vars.address-groups.HOME_NET"].strip("[]").split(",")]
assert any(ipaddress.ip_address(VICTIM) in n for n in home), "victim must be inside HOME_NET"
assert not any(ipaddress.ip_address(ATTACKER) in n for n in home), f"attacker {ATTACKER} must NOT be in HOME_NET"
assert parsed.get("pcap-file.checksum-checks") == "no", "pcap-file decoder checksum checks must be off"
assert parsed.get("stream.checksum-validation") == "no", "stream checksum validation must be off"
assert parsed.get("detect.thresholds.memcap", "256mb") == "256mb", "detect.thresholds.memcap not applied"
""")

md(r"""
## 6. PCAP time range vs. ground-truth time range (before any clock shift)
The PCAP timestamps are epoch (UTC). The GT timestamps are shown *as written in the CSV*. Their timezone is
unknown, and the shift is determined in section 9 from Suricata's flow records.
""")
code(r"""
ts = lambda ns: pd.Timestamp(int(ns), tz="UTC")
p0, p1 = pd.Timestamp(CI["first_epoch"], unit="s", tz="UTC"), pd.Timestamp(CI["last_epoch"], unit="s", tz="UTC")
g0, g1 = ts(GT0.start.min()), ts(GT0.end.max())
gt_t = GT0[GT0.label == TARGET]
a0, a1 = ts(gt_t.start.min()), ts(gt_t.end.max())
print(f"PCAP (UTC):                {p0} .. {p1}  ({(p1 - p0).total_seconds()/3600:.2f} h)")
print(f"GT victim flows (raw):     {g0} .. {g1}  (start offset vs PCAP {(g0 - p0).total_seconds()/3600:+.2f} h)")
print(f"GT {TARGET} flows (raw): {a0} .. {a1}  ({(a1 - a0).total_seconds()/60:.1f} min)")
FEED_CHECKS["clock"] = {"pcap_first_utc": str(p0), "pcap_last_utc": str(p1), "gt_victim_first_raw": str(g0),
                        "gt_victim_last_raw": str(g1), "gt_target_first_raw": str(a0), "gt_target_last_raw": str(a1),
                        "gt_minus_pcap_start_h_raw": (g0 - p0).total_seconds() / 3600}
# 12-hour clock without AM/PM: no hour >= 13 anywhere in the day's GT although the capture runs into the afternoon.
TWELVE = F.twelve_hour_suspect(gt_info["hour_counts_all"], CI["first_epoch"], CI["last_epoch"])
FEED_CHECKS["clock"]["twelve_hour"] = TWELVE
print("12-hour-clock check:", TWELVE)
if TWELVE["suspect"]:
    print("!" * 100 + "\nWARNING: no GT timestamp has hour >= 13 although the PCAP spans afternoon hours: the GT may use a "
          "12-hour clock without AM/PM.\nAfternoon flows would then be 12 h off; the benign shift check in section 9 "
          "will fail if that is the case.\n" + "!" * 100)
save_feed_checks()
""")

md("## 7. Run Suricata offline on the merged victim PCAP")
code(r"""
t = time.time()
outdir = RUN / DAY
shutil.rmtree(outdir, ignore_errors=True); outdir.mkdir(parents=True)
cmd = f"suricata -c {CFG} -r '{PCAP}' -k none --runmode autofp -l {outdir} -v"
log = sh(cmd, quiet=True)
RUNTIME_S = time.time() - t
(OUT / "suricata_stdout.log").write_text(log)
print(f"== {DAY}: {RUNTIME_S/60:.1f} min\n" + "\n".join(log.strip().splitlines()[-12:]))
EVE_PATH = outdir / "eve.json"
print(f"eve.json: {EVE_PATH.stat().st_size/1e6:.0f} MB")
lap("suricata_run", t)
""")

md(r"""
## 8. Post-run feed checks: every packet read, no memcap/emergency drops, no alert-queue overflow
`decoder.max_pkt_size` above 1514 bytes indicates coalesced frames (GRO/LRO/TSO on the capturing host), which is
expected for captures taken on the host itself. Such frames carry checksums that were never valid on the wire, one
more reason why checksum checks are off.
""")
code(r"""
def flatten(d, prefix=""):
    out = {}
    for k, v in (d or {}).items():
        if isinstance(v, dict): out.update(flatten(v, f"{prefix}{k}."))
        else: out[f"{prefix}{k}"] = v
    return out

log = (outdir / "suricata.log").read_text(errors="ignore") + (OUT / "suricata_stdout.log").read_text(errors="ignore")
m = re.findall(r"read (\d+) files?, (\d+) packets, (\d+) bytes", log)
pkts_read = int(m[-1][1]) if m else None
last = None
with open(EVE_PATH, "rb") as fh:
    fh.seek(max(0, EVE_PATH.stat().st_size - 50_000_000))
    for line in fh:
        if b'"event_type":"stats"' in line:
            try: last = json.loads(line)["stats"]
            except Exception: pass
st = flatten(last)
DROP_COUNTERS = ["tcp.ssn_memcap_drop", "tcp.segment_memcap_drop", "flow.memcap", "flow.emerg_mode_entered",
                 "detect.alert_queue_overflow", "http.memcap", "ftp.memcap", "defrag.max_trackers_reached",
                 "capture.kernel_drops", "tcp.stream_depth_reached_drop"]
watch = {k: st[k] for k in DROP_COUNTERS if k in st}
info = {k: st.get(k) for k in ["tcp.reassembly_gap", "tcp.invalid_checksum", "detect.alerts_suppressed",
                               "memcap.pressure_max", "decoder.invalid", "decoder.max_pkt_size",
                               "decoder.avg_pkt_size"] if k in st}
csum_auto = sorted(set(re.findall(r"^.*assuming checksum offloading.*$", log, re.M)))
if csum_auto: print("   WARNING: pcap-file checksum auto-mode was active:", csum_auto[0])
decoder_pkts = st.get("decoder.pkts")
print(f"capinfos={CI['packets']:,}  suricata_read={pkts_read}  stats.decoder.pkts={decoder_pkts}")
print("drop counters:", json.dumps(watch), "\ninfo:", json.dumps(info))
seen = pkts_read if pkts_read is not None else decoder_pkts
bad = {k: v for k, v in watch.items() if v}
FEED_CHECKS["run"] = {"suricata_pkts_read": pkts_read, "stats_decoder_pkts": decoder_pkts, "drop_counters": watch,
                      "info_counters": info, "runtime_s": RUNTIME_S, "decoder_max_pkt_size": st.get("decoder.max_pkt_size"),
                      "decoder_avg_pkt_size": st.get("decoder.avg_pkt_size"), "checksum_auto_mode_log_lines": csum_auto,
                      "all_packets_read": seen == CI["packets"], "capacity_limits_hit": bad,
                      "eve_json_mb": EVE_PATH.stat().st_size / 1e6}
save_feed_checks()
if pkts_read is None:
    print("(no 'read N packets' line in the log; using last periodic stats.decoder.pkts, which can lag slightly)")
    assert seen and seen >= 0.999 * CI["packets"], "Suricata did not read the whole PCAP"
else:
    assert pkts_read == CI["packets"], "Suricata did not read every packet of the PCAP"
if bad: print("WARNING: capacity limits were hit -> some traffic may not have been inspected:", bad)
assert not watch.get("detect.alert_queue_overflow"), f"per-packet alert queue overflowed: {watch.get('detect.alert_queue_overflow')}"
""")

md(r"""
## 9. Load EVE output, find the GT clock shift, coverage check (did Suricata *see* the attack flows?)
The shift search uses the same overlap criterion as the coverage check (same 5-tuple, interval gap ≤ `TOL_S`), on a
random sample of up to 50k DoS Hulk flows, for every whole-hour shift in [-12, +12] h. The best shift must reach ≥ 99 %
coverage and beat the runner-up by ≥ 0.5 (absolute coverage). The table also shows coverage with a 300 s tolerance
and the median residual offset of the nearest match. A residual of more than ~1 s at the chosen shift would mean
a sub-hour clock skew on top of the timezone offset.

The shift is then validated on the negatives: the same search on the victim's BENIGN flows, which are spread over
the whole day, must give the same best shift, and ≥ 95 % of them must be in Suricata's flow table at that shift. A
12-hour clock without AM/PM, or an offset that is not uniform, would otherwise leave benign flows misaligned, and
alerts on them would count as unmatched instead of as false positives. The bar is 95 % rather than 99 % because GT flows
derived from *other* hosts' captures may be missing from the victim's own capture.

**Captured-range restriction.** The victim's capture need not span the whole GT day (and part1/part2 may leave a
gap). GT flows of any label lying entirely outside the union of the parts' time ranges (from `capinfos` of each
part, widened by `TOL_S`) are dropped from the evaluation, so recall and FPR cover only traffic Suricata could
have seen. The drop counts per label and the coverage over *all* flows are recorded (`coverage_all_flows.csv`). At most
0.1 % of DoS Hulk flows may be dropped this way (asserted). `gt_idx` is re-assigned once, before any matching.
""")
code(r"""
t = time.time()
EVE = E.load_eve(EVE_PATH, extra_sids=EXTRA_SIDS)
al = EVE["alert"]; FLOWS = EVE["flow"]
print(f"alerts {len(al):,} | suricata flows {len(FLOWS):,} ({time.time()-t:.0f}s)")
n_2200074 = int(al["sid"].eq(2200074).sum()) if len(al) else 0
n_csum = int(al["signature"].str.contains("invalid checksum", case=False).sum()) if len(al) else 0
n_extra = int(al["is_extra"].sum()) if len(al) else 0
n_not_victim = int((~(al["src_ip"].eq(VICTIM) | al["dest_ip"].eq(VICTIM))).sum()) if len(al) else 0
print(f"sid 2200074 alerts: {n_2200074:,} | 'invalid checksum' engine alerts: {n_csum:,} | scan-ablation sid alerts: {n_extra:,}"
      f" | alerts not involving the victim IP: {n_not_victim:,}")
FEED_CHECKS["eval"] = {"alerts_sid_2200074": n_2200074, "alerts_invalid_checksum": n_csum,
                       "alerts_scan_extra_sids": n_extra, "alerts_not_involving_victim": n_not_victim}

shift_tab = F.coverage_by_shift(FLOWS, GT0, TARGET, SHIFT_CANDIDATES_H, tol_s=TOL_S, wide_tol_s=300)
shift_tab.to_csv(OUT / "clock_shift_search.csv", index=False)
display(shift_tab.sort_values("coverage", ascending=False).head(6))
SH = F.choose_shift(shift_tab, min_margin=MIN_SHIFT_MARGIN)
SHIFT_H = SH["best_shift_h"]
resid = float(shift_tab.loc[shift_tab.shift_h == SHIFT_H, "median_residual_s"].iloc[0])
print(f"chosen shift: GT + {SHIFT_H:+.0f} h (coverage {SH['best_coverage']:.4f}); runner-up {SH['runner_up_shift_h']:+.0f} h "
      f"({SH['runner_up_coverage']:.4f}); margin {SH['margin']:.3f}; median residual {resid:+.3f}s")
# The same search on the victim's BENIGN flows (spread over the whole day): a 12-hour clock without AM/PM or a
# non-uniform offset would give them a different best shift than the ~35-minute attack window, and alerts on
# benign traffic would silently become UNMATCHED instead of FP.
shift_tab_b = F.coverage_by_shift(FLOWS, GT0, "BENIGN", SHIFT_CANDIDATES_H, tol_s=TOL_S, wide_tol_s=300)
shift_tab_b.to_csv(OUT / "clock_shift_search_benign.csv", index=False)
display(shift_tab_b.sort_values("coverage", ascending=False).head(4))
SHB = F.choose_shift(shift_tab_b, min_margin=MIN_SHIFT_MARGIN)
print(f"BENIGN best shift: {SHB['best_shift_h']:+.0f} h (coverage {SHB['best_coverage']:.4f}; runner-up "
      f"{SHB['runner_up_shift_h']:+.0f} h {SHB['runner_up_coverage']:.4f}) vs {TARGET} shift {SHIFT_H:+.0f} h")
GT_ALL = GT0.assign(start=GT0.start + int(SHIFT_H * 3600e9), end=GT0.end + int(SHIFT_H * 3600e9))
gt_t = GT_ALL[GT_ALL.label == TARGET]
print(f"GT {TARGET} after shift: {ts(gt_t.start.min())} .. {ts(gt_t.end.max())}; PCAP {p0} .. {p1}")
FEED_CHECKS["clock"].update({**SH, "shift_applied_h": SHIFT_H, "median_residual_s_at_shift": resid,
                             "gt_target_first_utc": str(ts(gt_t.start.min())), "gt_target_last_utc": str(ts(gt_t.end.max())),
                             "target_inside_pcap_range": bool(ts(gt_t.start.min()) >= p0 - pd.Timedelta(seconds=5)
                                                              and ts(gt_t.end.max()) <= p1 + pd.Timedelta(seconds=5)),
                             "benign_shift_search": SHB, "benign_shift_matches": SHB["best_shift_h"] == SHIFT_H})
save_feed_checks()
assert SH["unambiguous"], f"clock shift is ambiguous: {SH}"
assert SH["best_coverage"] >= 0.99, f"best shift covers only {SH['best_coverage']:.2%} of sampled {TARGET} flows"

# Restrict the evaluation to GT flows Suricata could have seen: drop flows (any label) lying entirely outside the
# captured time ranges (union of the parts, widened by TOL_S). gt_idx is re-assigned ONCE, here, before any matching.
cov_all = E.flow_coverage(FLOWS, GT_ALL, [TARGET, "BENIGN"], TOL_S)
inside = F.in_capture_mask(GT_ALL, CAPTURE_RANGES, TOL_S)
out_by_label = GT_ALL.loc[~inside, "label"].value_counts().to_dict()
share_out = {lab: float((~inside[GT_ALL.label == lab]).mean()) for lab in (TARGET, "BENIGN")}
print(f"GT flows outside the captured ranges (dropped from the evaluation): {int((~inside).sum()):,} -> by label {out_by_label}; "
      f"share outside: {share_out}")
print("coverage over ALL victim GT flows (incl. outside the capture):"); display(cov_all)
GT = GT_ALL[inside].reset_index(drop=True)
GT["gt_idx"] = np.arange(len(GT))
FEED_CHECKS["clock"].update(gt_outside_capture_by_label=out_by_label, gt_share_outside_capture=share_out,
                            coverage_all_flows={r.label: r.coverage for r in cov_all.itertuples()},
                            gt_rows_evaluated=len(GT), gt_rows_before_capture_filter=len(GT_ALL))
save_feed_checks()
n_t_out = int(out_by_label.get(TARGET, 0))
if n_t_out:
    print("!" * 100 + f"\nWARNING: {n_t_out:,} {TARGET} flows ({share_out[TARGET]:.4%}) lie outside the captured ranges\n" + "!" * 100)
assert share_out[TARGET] <= 0.001, f"{share_out[TARGET]:.2%} of {TARGET} flows lie outside the victim's capture"

cov = E.flow_coverage(FLOWS, GT, [TARGET, "BENIGN"], TOL_S)   # = coverage over flows inside the captured ranges
cov.to_csv(OUT / "coverage.csv", index=False); cov_all.to_csv(OUT / "coverage_all_flows.csv", index=False); display(cov)
tc = float(cov.loc[cov.label == TARGET, "coverage"].iloc[0])
FEED_CHECKS["clock"]["coverage_at_shift"] = tc
bc = float(cov.loc[cov.label == "BENIGN", "coverage"].iloc[0])
FEED_CHECKS["eval"].update(target_flow_coverage=tc, benign_flow_coverage=bc)
FEED_CHECKS["clock"]["benign_coverage_at_shift"] = bc
save_feed_checks()
assert tc >= 0.99, f"Suricata saw only {tc:.1%} of {TARGET} flows -- input/matching problem"
assert SHB["best_shift_h"] == SHIFT_H, (f"BENIGN flows align best at {SHB['best_shift_h']:+.0f} h but {TARGET} at {SHIFT_H:+.0f} h: "
                                        f"non-uniform GT clock (12-hour clock without AM/PM?) -- FPR would be wrong. 12h check: {TWELVE}")
# over BENIGN flows inside the captured ranges; 0.95, not 0.99: flows seen only in other hosts' captures can be unseen
assert bc >= 0.95, f"only {bc:.1%} of the victim's in-capture BENIGN GT flows are in Suricata's flow table at the chosen shift"
assert n_csum == 0, f"invalid-checksum engine alerts still fire: {n_csum}"
lap("eve_load_shift_coverage", t)
""")

md("## 10. Match alerts to ground-truth flows and compute detection metrics")
code(r"""
t = time.time()
AL = E.label_alerts(al, GT, TOL_S)
print("alert -> GT label:", AL["gt_label"].value_counts().to_dict())
metrics = E.evaluate(AL, GT, TARGET).assign(day=DAY)
episodes = E.episode_summary(AL, GT, TARGET, ATTACKER, VICTIM).assign(day=DAY, attacker=ATTACKER, victim=VICTIM)
metrics.to_csv(OUT / "metrics_flow_level.csv", index=False); episodes.to_csv(OUT / "metrics_episode_level.csv", index=False)
cols = ["target", "ruleset", "mode", "TP", "FN", "FP", "TN", "recall", "precision", "f1", "fpr",
        "alerts", "alerts_on_target", "alerts_on_benign", "alerts_on_other_attack", "alerts_unmatched"]
print("NB: negatives = BENIGN flows involving the victim, so 'fpr' is the FPR on the victim's benign traffic.")
display(metrics[cols].style.format({"recall": "{:.4f}", "precision": "{:.4f}", "f1": "{:.4f}", "fpr": "{:.2e}"}))
display(episodes)
lap("metrics", t)
""")

md(r"""
### Tie-break sensitivity (attack vs. BENIGN)
The metrics above use `prefer="attack"`: when an alert is equally close to an attack-labelled and a BENIGN ground-truth
flow, it is credited to the attack flow. Below are the number of such ties and all flow-level metrics recomputed
with `prefer="benign"`. Episode-level results do not depend on the match.
""")
code(r"""
ties = E.tie_summary(AL).assign(day=DAY)
alb = E.label_alerts(al, GT, TOL_S, prefer="benign")
assert (alb["tie_attack_benign"].to_numpy() == AL["tie_attack_benign"].to_numpy()).all()
sens = pd.concat([metrics.assign(tie_break="attack"), E.evaluate(alb, GT, TARGET).assign(day=DAY, tie_break="benign")],
                 ignore_index=True)
del alb
ties.to_csv(OUT / "tiebreak_ties.csv", index=False); sens.to_csv(OUT / "metrics_tiebreak_sensitivity.csv", index=False)
display(ties)
w = sens.pivot(index=["ruleset", "mode"], columns="tie_break", values=["TP", "FP", "recall", "precision", "f1"])
w.columns = [f"{v}_{tb}" for v, tb in w.columns]
display(w.round(4))
""")
code(r"""
print(f"===== {TARGET}: top signatures on TARGET flows")
display(E.top_signatures(AL[AL.gt_label == TARGET], 15))
print("===== top signatures on the victim's BENIGN flows (false positives)")
display(E.top_signatures(AL[AL.gt_label == "BENIGN"], 15))
""")

md(r"""
### Cross-attack firing
Share of the victim's ground-truth flows of every label that got at least one alert, including the excluded
labels (e.g. DoS SlowHTTPTest). Source-rate rules (`detection_filter by_src`) flag the attacking *host*, so they can
also fire on other attacks from the same source.
""")
code(r"""
xl = E.per_label_detection(AL, GT).assign(day=DAY)
xl.to_csv(OUT / "per_label_detection.csv", index=False)
display(xl.pivot_table(index=["label", "gt_flows"], columns="ruleset", values="share_alerted").round(4))
eng = AL[AL.is_engine]
print("engine-event ('SURICATA ...') alerts by signature and GT label")
display(eng.groupby(["sid", "signature", "gt_label"]).size().rename("alerts").reset_index()
        .sort_values("alerts", ascending=False).head(10))
""")

md("## 11. Timeline: attack flows vs. alerts (attacker ↔ victim), per minute")
code(r"""
import matplotlib.pyplot as plt
fig, ax = plt.subplots(1, 1, figsize=(13, 4.5))
g = GT[GT.label == TARGET]
lo, hi = g.start.min() - 10 * 60e9, g.end.max() + 10 * 60e9
bins = pd.date_range(pd.Timestamp(int(lo), tz="UTC").floor("min"), pd.Timestamp(int(hi), tz="UTC").ceil("min"), freq="1min")
gs = pd.to_datetime(g.start, utc=True).dt.floor("min").value_counts().reindex(bins, fill_value=0)
ax.bar(gs.index, gs.values, width=1 / 1440, color="#cbd5e1", label=f"GT {TARGET} flows started")
pair = AL.src_ip.isin([ATTACKER, VICTIM]) & AL.dest_ip.isin([ATTACKER, VICTIM])
for rs, color, ls in [("etopen_no_engine", "#2563eb", "-"), ("local_only", "#dc2626", "-"),
                      ("etopen_all", "#16a34a", "-"), ("etopen_scan_enabled", "#9333ea", "--")]:
    s = AL[pair & E.RULESETS[rs](AL)]
    c = pd.to_datetime(s.t, utc=True).dt.floor("min").value_counts().reindex(bins, fill_value=0)
    ax.plot(c.index, c.values, color=color, lw=1.6, ls=ls, label=f"alerts: {rs}")
ax.set_yscale("symlog"); ax.set_title(f"CSE-CIC-IDS2018 {DAY}: {TARGET} ({ATTACKER} → {VICTIM}), GT shifted {SHIFT_H:+.0f} h")
ax.legend(loc="upper right", fontsize=8)
plt.tight_layout(); plt.savefig(OUT / "timeline.png", dpi=120); plt.show()
""")

md("## 12. Save artifacts (for independent verification). The PCAP is not copied, and large files are compressed.")
code(r"""
t = time.time()
keep = ["aid", "timestamp", "t", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "flow_id", "sid", "signature",
        "category", "family", "is_local", "is_engine", "is_extra", "key", "gt_idx", "gt_label", "tie_attack_benign"]
AL[keep].to_parquet(OUT / f"alerts_labeled_{DAY}.parquet", index=False, compression="zstd")
FLOWS.drop(columns=["fstart", "fend"]).to_parquet(OUT / f"suricata_flows_{DAY}.parquet", index=False, compression="zstd")
GT.to_parquet(OUT / f"gt_victim_{DAY}.parquet", index=False, compression="zstd")   # victim GT, shifted, load order = gt_idx
with open(EVE_PATH, "rb") as src, gzip.open(OUT / f"eve_alerts_{DAY}.json.gz", "wb") as dst:
    for line in src:
        if b'"event_type":"alert"' in line or b'"event_type":"stats"' in line:
            dst.write(line)
shutil.copy(outdir / "suricata.log", OUT / "suricata.log")
if (outdir / "stats.log").exists():
    with open(outdir / "stats.log", "rb") as src, gzip.open(OUT / "stats.log.gz", "wb") as dst:
        shutil.copyfileobj(src, dst)
FEED_CHECKS["timings_s"] = TIMINGS
save_feed_checks()
summary = {"dataset": "CSE-CIC-IDS2018", "day": DAY, "target": TARGET, "attacker": ATTACKER, "victim": VICTIM,
           "suricata_version": SURI_VERSION, "home_net": HOME_NET, "tolerance_s": TOL_S,
           "gt_clock_shift_h": SHIFT_H, "fpr_scope": "BENIGN flows involving the victim",
           "checksum_config": {k: FEED_CHECKS["config"].get(k) for k in ("pcap-file.checksum-checks", "stream.checksum-validation")},
           "rulesets": list(E.RULESETS), "match_tie_break": "attack (headline); benign in flow_level_tiebreak_benign",
           "scan_ablation": {"enable_conf": "group:*emerging-scan.rules", "extra_sids": EXTRA_SIDS,
                             "extra_bits_tested_by_default_rules": shared_bits},
           "flow_level": metrics.to_dict(orient="records"), "episode_level": json.loads(episodes.to_json(orient="records", date_format="iso")),
           "flow_level_tiebreak_benign": sens[sens.tie_break == "benign"].to_dict(orient="records"),
           "tiebreak_ties": ties.to_dict(orient="records"),
           "coverage": cov.to_dict(orient="records"), "feed_check_summary": F.feed_check_summary_2018(FEED_CHECKS),
           "timings_s": TIMINGS}
(OUT / "summary.json").write_text(json.dumps(summary, indent=2, default=str))
shutil.copy(WORK / "eval_lib.py", OUT / "eval_lib.py"); shutil.copy(WORK / "feed_lib.py", OUT / "feed_lib.py")
print("feed check summary:", json.dumps(summary["feed_check_summary"], indent=1))
sh(f"ls -la {OUT}; du -sh {OUT}")
lap("save", t)
""")

md(r"""
## 13. Comparison with CIC-IDS-2017 (DoS Hulk)
The 2017 results come from the output of the 2017 kernel (attached as a kernel source and located by glob). The 2017
notebook also evaluates PortScan; only its Wednesday / DoS Hulk part is compared here.

- **Pipeline check:** the 2017 output must come from the reviewed pipeline: `pcap-file.checksum-checks = no` in its
  `feed_checks.json` and an `etopen_scan_enabled` rule set in its metrics. If not, a loud warning is printed and
  every 2017 row is tagged `2017 from old pipeline`.
- **Consistency:** the 2017 GT (`CICIDS2017_improved/wednesday.csv`, same attached dataset) is loaded with the
  identical `load_gt`. Every matched 2017 alert's stored `gt_label` must equal the label of GT row `gt_idx`, and the
  2017 whole-network confusion counts are recomputed from the alerts and must equal the 2017 output.
- **Like-for-like FPR:** 2018 negatives are only the victim's BENIGN flows, so 2017 is also evaluated with the GT
  restricted to flows involving its victim 192.168.10.50 (same `evaluate`). All three scopes are shown side by side.
""")
code(r"""
t = time.time()
TARGET17, DAY17, VICTIM17 = "DoS Hulk", "wednesday", "192.168.10.50"
cands = [Path(h).parent for h in glob.glob("/kaggle/input/**/metrics_flow_level.csv", recursive=True)
         if (Path(h).parent / f"alerts_labeled_{DAY17}.parquet").exists()]
R17 = sorted(cands)[0] if cands else None
COMPARISON = {"available": R17 is not None}
if R17 is None:
    print("!" * 100 + "\nWARNING: 2017 kernel output not found under /kaggle/input (kernel_sources not attached?). "
          "Comparison skipped.\n" + "!" * 100)
else:
    print("2017 output:", R17)
    m17 = pd.read_csv(R17 / "metrics_flow_level.csv")
    ep17 = pd.read_csv(R17 / "metrics_episode_level.csv")
    fc17 = json.loads((R17 / "feed_checks.json").read_text())
    sum17 = json.loads((R17 / "summary.json").read_text())
    al17 = pd.read_parquet(R17 / f"alerts_labeled_{DAY17}.parquet")
    NEW17, why_old = F.is_new_pipeline_2017(fc17, m17)
    TAG17 = "2017" if NEW17 else "2017 from old pipeline"
    if not NEW17:
        print("!" * 100 + f"\nWARNING: the mounted 2017 output is NOT from the reviewed pipeline: {why_old}\n"
              "All 2017 rows are tagged '2017 from old pipeline'. Re-run the 2017 kernel and re-run this notebook.\n" + "!" * 100)
    GT17 = E.load_gt(find_one("wednesday.csv", must_contain="CICIDS2017_improved"))
    align = F.check_gt_alignment(al17, GT17)
    print("2017 gt_idx alignment:", align)
    assert align["max_gt_idx_ok"] and align["share_consistent"] == 1.0, "2017 alerts' gt_idx do not index load_gt(wednesday.csv)"
    m17_re = E.evaluate(al17, GT17, TARGET17)
    stored = m17[(m17.day == DAY17) & (m17.target == TARGET17)]
    chk = m17_re.merge(stored, on=["ruleset", "mode"], suffixes=("", "_stored"))
    consistent = len(chk) == len(stored) and all((chk[c] == chk[c + "_stored"]).all() for c in ["TP", "FN", "FP", "TN"])
    print(f"2017 whole-network confusion recomputed from alerts == stored metrics: {consistent} ({len(chk)} rows compared)")
    if NEW17:
        assert consistent, "recomputed 2017 metrics differ from the 2017 output"
    elif not consistent:
        print("WARNING: recomputed 2017 metrics differ from the (old-pipeline) stored ones; the recomputed ones are used.")
    GT17v = F.restrict_to_host(GT17, VICTIM17)
    m17v = E.evaluate(al17, GT17v, TARGET17)
    n17_t, n17_tv = int(GT17.label.eq(TARGET17).sum()), int(GT17v.label.eq(TARGET17).sum())
    print(f"2017 {TARGET17} flows: {n17_t:,} whole network, {n17_tv:,} involving {VICTIM17}; "
          f"negatives: {int(GT17.label.eq('BENIGN').sum()):,} whole network, {int(GT17v.label.eq('BENIGN').sum()):,} victim-only")
    COMPARISON.update(pipeline_2017_new=NEW17, pipeline_2017_issues=why_old, gt_alignment_2017=align,
                      metrics_2017_recomputed_consistent=bool(consistent), path_2017=str(R17))
""")
code(r"""
if R17 is not None:
    def scope_rows(m, ep, alerts, scope, target):
        r = m[["ruleset", "mode", "TP", "FN", "FP", "TN", "recall", "precision", "f1", "fpr", "alerts", "alerts_on_target"]].copy()
        r.insert(0, "scope", scope)
        e = ep[["ruleset", "detected", "time_to_first_alert_s"]].rename(columns={"detected": "episode_detected"})
        r = r.merge(e, on="ruleset", how="left")
        fam = E.TARGET_FAMILY[target]
        r["top_sigs_on_target"] = [F.top_sigs_string(alerts, target, E.RULESETS[rs], mode, fam)
                                   for rs, mode in zip(r.ruleset, r["mode"])]
        return r
    ep17d = ep17[(ep17.day == DAY17) & (ep17.target == TARGET17)]
    CMP = pd.concat([scope_rows(m17_re, ep17d, al17, f"{TAG17} whole-network", TARGET17),
                     scope_rows(m17v, ep17d, al17, f"{TAG17} victim-only", TARGET17),
                     scope_rows(metrics, episodes, AL, "2018 victim-only", TARGET)], ignore_index=True)
    CMP.to_csv(OUT / "comparison_2017_vs_2018.csv", index=False)
    wide = CMP.pivot_table(index=["ruleset", "mode"], columns="scope", values=["recall", "precision", "f1", "fpr"], sort=False)
    print("Headline (flow level). FPR scopes differ: whole-network vs victim-only negatives.")
    display(wide.round(4))
    display(CMP[CMP["mode"] == "any_alert"][["scope", "ruleset", "alerts", "alerts_on_target", "episode_detected",
                                             "time_to_first_alert_s", "top_sigs_on_target"]])
""")
code(r"""
if R17 is not None:
    def window(ep):
        a, b = pd.Timestamp(ep["attack_start_utc"].iloc[0]), pd.Timestamp(ep["attack_end_utc"].iloc[0])
        return a, b, (b - a).total_seconds() / 60
    a17, b17, d17 = window(ep17d); a18, b18, d18 = window(episodes)
    att17, att17_share, _ = F.derive_attacker(GT17, TARGET17, VICTIM17)
    rules17 = next((R17 / n for n in ("suricata.rules", "suricata.rules.gz") if (R17 / n).exists()), R17 / "suricata.rules")
    rdiff = F.ruleset_diff(F.sid_revs(rules17), F.sid_revs(OUT / "suricata.rules.gz")) if rules17.exists() else None
    fcs17, fcs18 = F.feed_check_summary_2017(fc17, DAY17), F.feed_check_summary_2018(FEED_CHECKS)
    cfg17 = fc17.get("config", {})
    fmt_ck = lambda v: "n/a (not recorded)" if v is None else ("PASS" if v else "FAIL")
    ctx = [("attack window (UTC)", f"{a17} .. {b17}", f"{a18} .. {b18}"),
           ("attack duration (min)", f"{d17:.1f}", f"{d18:.1f}"),
           (f"{TARGET} GT flows", f"{n17_t:,} (victim-only {n17_tv:,})", f"{int(GT.label.eq(TARGET).sum()):,}"),
           ("target flows per minute", f"{n17_t / d17:,.0f}", f"{GT.label.eq(TARGET).sum() / d18:,.0f}"),
           ("packets in replayed capture", f"{fc17.get(DAY17, {}).get('packets', 'n/a'):,}" if isinstance(fc17.get(DAY17, {}).get('packets'), int) else "n/a",
            f"{CI['packets']:,}"),
           ("attacker -> victim (derived from GT)", f"{att17} -> {VICTIM17} ({att17_share:.1%})", f"{ATTACKER} -> {VICTIM} ({att_share:.1%})"),
           ("GT clock shift applied", f"0 h (GT in UTC; GT-vs-PCAP start offset {fc17.get(DAY17, {}).get('gt_minus_pcap_start_s', float('nan')):+.1f}s)",
            f"{SHIFT_H:+.0f} h (search over [-12, 12] h, margin {SH['margin']:.2f})"),
           ("decoder.max_pkt_size (bytes; > 1514 = coalesced frames)", str(fc17.get(DAY17, {}).get("decoder_max_pkt_size", "n/a (not recorded)")),
            str(FEED_CHECKS["run"].get("decoder_max_pkt_size"))),
           ("HOME_NET", str(sum17.get("home_net")), HOME_NET),
           ("capture", "one network-wide capture (mirror port)", "per-host capture on the victim (UCAP files)"),
           ("FPR negatives", f"whole network {int(GT17.label.eq('BENIGN').sum()):,} / victim-only {int(GT17v.label.eq('BENIGN').sum()):,}",
            f"victim-only {int(GT.label.eq('BENIGN').sum()):,}"),
           ("suricata version", str(cfg17.get("suricata_version")), SURI_VERSION),
           ("ET Open enabled rules (default policy)", str(cfg17.get("et_open_enabled_rules_default", cfg17.get("et_open_enabled_rules"))), str(n_enabled)),
           ("rules loaded", str(cfg17.get("rules_loaded", "n/a")), str(rules_loaded)),
           ("ET ruleset identical (sid+rev of loaded rules)", "-" if rdiff is None else str(rdiff["identical"]),
            "n/a (2017 suricata.rules not in output)" if rdiff is None else json.dumps(rdiff)),
           ("pipeline", TAG17, "2018 (this notebook)")]
    ctx += [(f"feed check: {k}", fmt_ck(fcs17.get(k)), fmt_ck(fcs18.get(k))) for k in fcs18]
    CTX = pd.DataFrame(ctx, columns=["item", TAG17, "2018"])
    CTX.to_csv(OUT / "comparison_context.csv", index=False)
    display(CTX)
""")
code(r"""
if R17 is not None:
    # Cross-attack firing of the local rules: the whole local set and the two source-rate rules separately.
    LOCAL_RS = {"local_only": E.RULESETS["local_only"],
                "sid_9000001_http_get_rate": lambda a: a["sid"].eq(9000001),
                "sid_9000002_syn_rate": lambda a: a["sid"].eq(9000002)}
    xl17 = E.per_label_detection(al17, GT17, LOCAL_RS).assign(scope=f"{TAG17} whole-network")
    xl17v = E.per_label_detection(al17, GT17v, LOCAL_RS).assign(scope=f"{TAG17} victim-only")
    xl18 = E.per_label_detection(AL, GT, LOCAL_RS).assign(scope="2018 victim-only")
    XL = pd.concat([xl17, xl17v, xl18], ignore_index=True)
    XL.to_csv(OUT / "comparison_local_cross_attack.csv", index=False)
    display(XL.pivot_table(index=["scope", "label", "gt_flows"], columns="ruleset", values="share_alerted", sort=False).round(4))
    for scope, x in XL.groupby("scope", sort=False):
        o = x[(x.ruleset != "local_only") & ~x.label.isin([TARGET, "BENIGN"]) & (x.flows_alerted > 0)]
        print(f"{scope}: source-rate rules also fired on other attacks: " +
              (", ".join(f"{r.ruleset} on {r.label} ({r.share_alerted:.1%})" for r in o.itertuples()) or "none"))
""")
code(r"""
if R17 is not None:
    import matplotlib.pyplot as plt
    anyv = CMP[CMP["mode"] == "any_alert"]
    rss, scopes = list(E.RULESETS), list(anyv.scope.unique())
    fig, axes = plt.subplots(1, 2, figsize=(14, 4.5), sharey=True)
    colors = ["#94a3b8", "#2563eb", "#dc2626"]
    for ax, metric in zip(axes, ["recall", "precision"]):
        for i, sc in enumerate(scopes):
            v = anyv[anyv.scope == sc].set_index("ruleset").reindex(rss)[metric].fillna(0)
            ax.bar(np.arange(len(rss)) + (i - (len(scopes) - 1) / 2) * 0.27, v.values, width=0.27, label=sc, color=colors[i % 3])
        ax.set_xticks(np.arange(len(rss))); ax.set_xticklabels(rss, rotation=20, fontsize=8)
        ax.set_title(f"DoS Hulk {metric} (any_alert)"); ax.set_ylim(0, 1.05)
    axes[0].legend(fontsize=8)
    plt.tight_layout(); plt.savefig(OUT / "comparison.png", dpi=120); plt.show()

    # Observations computed from the numbers (nothing hardcoded)
    obs = []
    piv = anyv.set_index(["ruleset", "scope"])
    s17w, s17v, s18 = f"{TAG17} whole-network", f"{TAG17} victim-only", "2018 victim-only"
    for rs in rss:
        r17, r18 = piv.loc[(rs, s17w), "recall"], piv.loc[(rs, s18), "recall"]
        p17v, p18 = piv.loc[(rs, s17v), "precision"], piv.loc[(rs, s18), "precision"]
        f17w, f17v, f18 = piv.loc[(rs, s17w), "fpr"], piv.loc[(rs, s17v), "fpr"], piv.loc[(rs, s18), "fpr"]
        e17, e18 = piv.loc[(rs, s17w), "episode_detected"], piv.loc[(rs, s18), "episode_detected"]
        obs.append(f"{rs}: recall 2017 {r17:.3f} vs 2018 {r18:.3f} (diff {r18 - r17:+.3f}); precision victim-only "
                   f"2017 {p17v:.3f} vs 2018 {p18:.3f}; FPR 2017 whole {f17w:.2e} / victim {f17v:.2e} vs 2018 {f18:.2e}; "
                   f"episode detected 2017={e17} 2018={e18}")
    same_ver = str(cfg17.get("suricata_version")) == SURI_VERSION
    obs.append(f"Suricata version identical: {same_ver} ({cfg17.get('suricata_version')} vs {SURI_VERSION})")
    obs.append("ET ruleset identical (sid+rev): " + ("unknown (2017 rules file missing)" if rdiff is None else
               f"{rdiff['identical']} (common {rdiff['common']}, only-2017 {rdiff['only_a']}, only-2018 {rdiff['only_b']}, rev differs {rdiff['rev_differs']})"))
    for name, mx in ((TAG17, fc17.get(DAY17, {}).get("decoder_max_pkt_size")), ("2018", FEED_CHECKS["run"].get("decoder_max_pkt_size"))):
        obs.append(f"{name}: decoder.max_pkt_size = {mx} -> " + ("not recorded" if mx is None else
                   ("frames larger than a 1514-byte Ethernet frame were captured (coalescing on the capture host)" if mx > 1514
                    else "no frame above 1514 bytes (no coalescing visible)")))
    obs.append(f"attack rate: {n17_t / d17:,.0f} vs {GT.label.eq(TARGET).sum() / d18:,.0f} {TARGET} flows/min (2017 vs 2018)")
    if not NEW17:
        obs.append("2017 numbers come from the OLD pipeline; do not draw conclusions before re-running the 2017 kernel.")
    print("\n".join("- " + o for o in obs))
    COMPARISON.update(observations=obs, table=CMP.to_dict(orient="records"),
                      context=CTX.to_dict(orient="records"), local_cross_attack=XL.to_dict(orient="records"),
                      ruleset_diff=rdiff, feed_checks_2017=fcs17, feed_checks_2018=fcs18)
summary = json.loads((OUT / "summary.json").read_text())
summary["comparison_2017_vs_2018"] = COMPARISON
(OUT / "summary.json").write_text(json.dumps(summary, indent=2, default=str))
lap("comparison", t)
print("timings:", TIMINGS)
""")

md(r"""
### Reading the comparison: what differs between the two runs
The printed observations above are computed from the numbers. The following differences are structural and hold
whatever the numbers are:
- **Capture method.** 2017 replays one network-wide capture taken from a mirror port, but the capture host
  coalesced frames through GRO/LRO, so it does not hold pure wire frames either. The previous 2017 run recorded
  `decoder.max_pkt_size` = 24,874 bytes. 2018 replays a capture taken on the victim host itself. On top of
  receive-side coalescing, that capture can also contain transmit-side TSO super-frames and packets recorded before
  checksum offload filled in the checksum. The `decoder.max_pkt_size` row of the context table shows, for each
  run, whether frames above 1514 bytes were present. Checksum checks are off in both runs, and zero invalid-checksum
  alerts are asserted in both. The remaining effect is on how stream reassembly sees segment boundaries, not on
  checksum alerts.
- **Attacker addressing.** In 2017 the attacker is seen behind NAT as 172.16.0.1, and HOME_NET had to be narrowed to
  192.168.10.0/24 so that it is external. In 2018 the attacker is a public AWS address and the victim a VPC address
  (HOME_NET 172.31.0.0/16). Rules keyed on `$EXTERNAL_NET -> $HOME_NET` behave the same in both, as asserted in each.
- **Attack tool and rate.** Both datasets document the attack as HULK, but neither pins the tool version or its
  configuration. The traffic shape can therefore differ: compare the measured rate (flows/min) and duration in the
  context table before attributing recall differences to Suricata.
- **FPR scope.** The 2018 FPR covers only the victim's benign flows. Compare it with the "2017 victim-only" column.
  The "2017 whole-network" column is shown for continuity with the 2017 notebook, not for comparison.
- **Ruleset snapshot and engine version.** ET Open is downloaded at run time, and the Suricata package comes from
  the PPA at run time. The context table shows whether the two runs loaded identical rules (sid + rev) and the same
  Suricata version. If they did not, part of any difference may come from the rules or the engine rather than the
  data.
- **Ground truth.** Both use Engelen et al.'s improved labels, but the 2018 timestamps had to be aligned by a
  whole-hour shift (recorded), and the 2018 GT is restricted to the victim.
""")

md(r"""
## Notes & caveats
- **Victim-only scope.** Only the victim host's capture is replayed, and the GT is restricted to flows with the
  victim as one endpoint. Recall for DoS Hulk is unaffected (≥ 99 % of Hulk flows involve the victim, asserted).
  Negatives are the victim's benign flows only, so the FPR is the *FPR on the victim's benign traffic*. Alerts on
  packets in the capture that do not involve the victim IP (`alerts_not_involving_victim`) cannot match a GT flow
  and count as unmatched.
- **Per-host captures and checksum offload.** The capture was taken on the victim itself, so transmitted packets
  were recorded before NIC checksum offload, and large coalesced frames are possible. That is why both checksum
  settings are off and invalid-checksum alerts are asserted to be zero. Stream reassembly sees the host's view of the
  traffic, which may differ slightly from the wire view.
- **GT timezone.** The timezone of the improved 2018 CSV timestamps is not documented. A whole-hour shift
  (`gt_clock_shift_h` in `summary.json`; full table in `clock_shift_search.csv`) is chosen from Suricata's own flow
  records, and it must be unambiguous and give ≥ 99 % coverage. A sub-hour skew would show up as a non-zero median
  residual in that table.
- **pcapng.** The victim's capture members are pcapng. They are merged with `mergecap` (chronological), and the
  merged packet count is checked against the parts. Suricata reads pcapng through libpcap. Link type and counts are
  parsed from `capinfos -M`, with pcapng per-interface output handled.
- **Same ruleset definitions as 2017.** The local rules were written for the 2017 notebook and are not tuned on any
  labels. The scan-enabled ablation is kept for comparability, but it is irrelevant for an HTTP flood. The
  same-run interaction checks (plain `alert` actions, shared bits, alert-queue overflow, rule counts, thresholds
  memcap) are the same as in 2017.
- **Duplicate GT flows.** The 2018 CSVs were generated from per-host captures, so a flow between the victim and
  another *capturing internal* host can appear twice in the GT, once from each host's capture. Only one copy can be
  alerted, so the extra copy would inflate TN and lower the FPR. Only internal↔internal rows (both endpoints in
  172.31.0.0/16) whose copies look alike are merged: same 5-tuple, starts < 1 s apart, Flow Duration within
  max(1 s, 10 %), and packet totals within max(2, 10 %) if the CSV has them. An attack label is kept over BENIGN.
  External↔internal rows are never merged. That covers all attack traffic, CICFlowMeter's FIN/RST "appendix"
  records and fast port reuse, which are genuine records. Dropping a DoS Hulk row is asserted not to happen. Counts
  are in `feed_checks.json` under `gt.dedup`. 2017 needs no de-duplication: it is a single mirror-port capture, so
  each flow was seen once.
- **Captured-range restriction.** GT flows lying entirely outside the victim capture's time ranges are dropped from
  the evaluation (counts per label in `feed_checks.json`, `clock.gt_outside_capture_by_label`). 2017's GT was
  generated from the same single capture that is replayed, so 2017 needs no such step.
- **Other attacks on the same victim** (e.g. DoS SlowHTTPTest, `- Attempted` variants) are excluded from TP/FP but
  shown in the cross-attack table.
- **Flow-level vs. episode-level.** A signature IDS alerts on a handful of packets per flood, so per-flow recall can
  be low even when the episode is detected within seconds. Read the episode table for "did the IDS notice".
- **Tie-break.** The headline metrics credit equidistant attack/BENIGN matches to the attack flow. See
  `metrics_tiebreak_sensitivity.csv`.
""")

nb = {"cells": cells,
      "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                   "language_info": {"name": "python"}},
      "nbformat": 4, "nbformat_minor": 5}
libs = {"__EVAL_LIB__": (HERE / "eval_lib.py").read_text(), "__FEED_LIB__": (HERE / "feed_lib.py").read_text()}
for c in nb["cells"]:
    for k, v in libs.items():
        c["source"] = c["source"].replace(k, v)
(HERE / "notebook.ipynb").write_text(json.dumps(nb, indent=1))

meta = {
    "id": "huudatnguyen/suricata-csecicids2018-dos-hulk",
    "title": "Suricata CSE-CIC-IDS2018 DoS Hulk",
    "code_file": "notebook.ipynb",
    "language": "python",
    "kernel_type": "notebook",
    "is_private": True,
    "enable_gpu": False,
    "enable_tpu": False,
    "enable_internet": True,
    "dataset_sources": ["ernie55ernie/improved-cicids2017-and-csecicids2018"],
    "competition_sources": [],
    "kernel_sources": ["huudatnguyen/suricata-cicids2017-dos-hulk-portscan"],
    "model_sources": [],
}
(HERE / "kernel-metadata.json").write_text(json.dumps(meta, indent=2))
print("wrote notebook.ipynb with", len(cells), "cells")
