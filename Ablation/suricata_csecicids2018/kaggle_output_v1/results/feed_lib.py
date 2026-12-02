"""Input-pipeline helpers for the CSE-CIC-IDS2018 Suricata notebook (DoS Hulk, Friday-16-02-2018).

- HTTPRangeFile / extract_member: stream single members out of the 38 GB S3 pcap.zip without downloading it.
- parse_capinfos / encap_supported: `capinfos -M ...` parsing that works for pcap and pcapng.
- resolve_gt_columns / load_gt_victim / build_gt: memory-safe ground-truth loading restricted to one host,
  producing exactly the columns eval_lib.load_gt produces (so every eval_lib function works unchanged).
- derive_attacker, coverage_by_shift / choose_shift: attacker derivation and GT clock alignment.
- comparison helpers for the 2017-vs-2018 section.
"""
import hashlib
import http.client
import io
import ipaddress
import re
import time
import urllib.request
import zlib
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

# --------------------------------------------------------------------------------------------- remote zip
class HTTPRangeFile(io.RawIOBase):
    """Read-only, seekable file object over HTTP Range requests (size from HEAD).
    Each readinto() is one bounded Range request; wrap it in io.BufferedReader with a large buffer so a
    sequential member read costs one request per buffer fill. Failed / short transfers resume from the last
    byte received, with exponential backoff."""

    def __init__(self, url, timeout=60, retries=8, backoff=2.0, user_agent="range-reader/1.0"):
        super().__init__()
        self.url, self.timeout, self.retries, self.backoff = url, timeout, retries, backoff
        self.headers = {"User-Agent": user_agent}
        self._pos = 0
        self.n_requests = 0
        self.bytes_fetched = 0
        self.n_retries = 0
        self.size = self._head()

    def _head(self):
        for attempt in range(self.retries + 1):
            try:
                req = urllib.request.Request(self.url, method="HEAD", headers=self.headers)
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    size = int(r.headers["Content-Length"])
                    self.accept_ranges = r.headers.get("Accept-Ranges")
                    self.last_modified = r.headers.get("Last-Modified")
                    self.etag = r.headers.get("ETag")
                    return size
            except (OSError, http.client.HTTPException):
                if attempt == self.retries:
                    raise
                self.n_retries += 1
                time.sleep(min(self.backoff ** (attempt + 1), 60))

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            pos = offset
        elif whence == io.SEEK_CUR:
            pos = self._pos + offset
        elif whence == io.SEEK_END:
            pos = self.size + offset
        else:
            raise ValueError(f"bad whence {whence}")
        if pos < 0:
            raise ValueError("negative seek position")
        self._pos = pos
        return pos

    def readinto(self, b):
        if self._pos >= self.size:
            return 0
        mv = memoryview(b).cast("B")
        n = min(len(mv), self.size - self._pos)
        got, attempt = 0, 0
        while got < n:
            start, end = self._pos + got, self._pos + n - 1
            before = got
            try:
                req = urllib.request.Request(self.url, headers={**self.headers, "Range": f"bytes={start}-{end}"})
                self.n_requests += 1
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    if r.status != 206:
                        raise OSError(f"expected HTTP 206 for a Range request, got {r.status}")
                    cr = r.headers.get("Content-Range", "")
                    if not cr.startswith(f"bytes {start}-"):
                        raise OSError(f"unexpected Content-Range {cr!r} for bytes={start}-{end}")
                    while got < n:
                        k = r.readinto(mv[got:n])
                        if not k:
                            break
                        got += k
                if got < n:
                    raise OSError(f"short read: {got - before} of {n - before} bytes")
            except (OSError, http.client.HTTPException):
                self.bytes_fetched += got - before
                if got > before:
                    attempt = 0          # progress was made: reset the retry budget
                attempt += 1
                if attempt > self.retries:
                    raise
                self.n_retries += 1
                time.sleep(min(self.backoff ** attempt, 60))
                continue
            self.bytes_fetched += got - before
        self._pos += n
        return n


def open_remote_zip(url, buffer_size=32 << 20, **kw):
    """(ZipFile, raw HTTPRangeFile) for a remote zip; only the central directory is read here."""
    import zipfile
    raw = HTTPRangeFile(url, **kw)
    return zipfile.ZipFile(io.BufferedReader(raw, buffer_size=buffer_size)), raw


def select_members(names, ip):
    """Zip members whose name contains `ip` as a whole address (172.31.69.25 must not match 172.31.69.250)."""
    pat = re.compile(r"(?<![\d.])" + re.escape(ip) + r"(?![\d])")
    return sorted(n for n in names if pat.search(n) and not n.endswith("/"))


PCAP_MAGIC = {"0a0d0d0a": "pcapng", "d4c3b2a1": "pcap (LE, us)", "a1b2c3d4": "pcap (BE, us)",
              "4d3cb2a1": "pcap (LE, ns)", "a1b23c4d": "pcap (BE, ns)"}


def extract_member(z, name, dest_dir=None, chunk=16 << 20, log_every=512 << 20, log=print):
    """Stream one member to dest_dir (or nowhere if dest_dir is None) while hashing it.
    Reading to EOF makes zipfile verify the CRC-32 (BadZipFile on mismatch); the CRC is also recomputed here."""
    zi = z.getinfo(name)
    dest = Path(dest_dir) / Path(name).name if dest_dir is not None else None
    sha, crc, n, magic = hashlib.sha256(), 0, 0, None
    t0, next_log = time.time(), log_every
    dst = open(dest, "wb") if dest is not None else None
    try:
        with z.open(zi) as src:
            while True:
                b = src.read(chunk)
                if not b:
                    break
                if magic is None:
                    magic = b[:4].hex()
                sha.update(b)
                crc = zlib.crc32(b, crc)
                n += len(b)
                if dst is not None:
                    dst.write(b)
                if log and n >= next_log:
                    dt = time.time() - t0
                    log(f"   {name}: {n / 1e6:,.0f} / {zi.file_size / 1e6:,.0f} MB ({n / 1e6 / max(dt, 1e-9):.0f} MB/s)")
                    next_log += log_every
    finally:
        if dst is not None:
            dst.close()
    if n != zi.file_size:
        raise IOError(f"{name}: wrote {n} bytes, central directory says {zi.file_size}")
    if crc != zi.CRC:
        raise IOError(f"{name}: CRC mismatch {crc:08x} != {zi.CRC:08x}")
    return {"member": name, "path": str(dest) if dest else None, "file_size": zi.file_size,
            "compress_size": zi.compress_size, "compress_type": zi.compress_type,
            "crc32_zip": f"{zi.CRC:08x}", "crc32_computed": f"{crc:08x}", "crc_ok": True,
            "sha256": sha.hexdigest(), "magic": magic, "format": PCAP_MAGIC.get(magic or "", "unknown"),
            "date_time": "%04d-%02d-%02d %02d:%02d:%02d" % zi.date_time, "seconds": round(time.time() - t0, 1)}


# --------------------------------------------------------------------------------------------- capinfos
CAPINFOS_FLAGS = "-M -t -c -a -e -S -E -l -s -u"   # -M: machine-readable numbers; -S: epoch timestamps
# Suricata-decodable link types, as capinfos prints them (short name with -M, description without).
ENCAP_OK = {"ether", "ethernet", "linux-sll", "linux cooked-mode capture v1", "linux cooked-mode capture",
            "linux-sll2", "linux cooked-mode capture v2", "rawip", "raw ip", "rawip4", "raw ipv4"}


def parse_capinfos(txt):
    """Parse `capinfos -M -t -c -a -e -S -E -l -s -u [-I]` output (pcap or pcapng, wireshark 3.x/4.x)."""
    def g(key):
        m = re.search(rf"^{re.escape(key)}:\s*(.+?)\s*$", txt, re.M)
        return m.group(1) if m else None

    def num(s, cast):
        if s is None:
            return None
        m = re.search(r"-?\d+(?:\.\d+)?", s.replace(",", ""))
        return cast(m.group(0)) if m else None

    iface_encaps = []
    for m in re.finditer(r"^\s*Encapsulation\s*=\s*(.+?)\s*$", txt, re.M):
        v = m.group(1)
        short = re.search(r"\(\s*-?\d+\s*-\s*([^)]+)\)", v)          # "Ethernet (1 - ether)" -> "ether"
        iface_encaps.append(short.group(1).strip() if short else v.strip())
    return {"file_type": g("File type"), "encapsulation": g("File encapsulation"),
            "packets": num(g("Number of packets"), int), "file_size": num(g("File size"), int),
            "duration_s": num(g("Capture duration"), float),
            "first_epoch": num(g("First packet time"), float), "last_epoch": num(g("Last packet time"), float),
            "snaplen": g("Packet size limit"), "n_interfaces": num(g("Number of interfaces in file"), int),
            "interface_encaps": iface_encaps}


def encap_supported(info):
    """True if the capture's link type(s) are ones Suricata decodes. 'per-packet' (pcapng with several
    interfaces of different link types) is accepted only if every interface link type is supported."""
    enc = (info.get("encapsulation") or "").strip().lower()
    if enc in ENCAP_OK:
        return True
    if enc in ("per-packet", "per packet"):
        ifs = [e.lower() for e in info.get("interface_encaps") or []]
        return bool(ifs) and all(e in ENCAP_OK for e in ifs)
    return False


# --------------------------------------------------------------------------------------------- ground truth
CANON_REQUIRED = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Label"]
_ALIASES = {"id": {"id"}, "Src IP": {"srcip", "sourceip"}, "Src Port": {"srcport", "sourceport"},
            "Dst IP": {"dstip", "destinationip"}, "Dst Port": {"dstport", "destinationport"},
            "Protocol": {"protocol"}, "Timestamp": {"timestamp"}, "Label": {"label"}}


def _norm(c):
    return re.sub(r"[^a-z0-9]", "", str(c).lower())


def resolve_gt_columns(header):
    """Map canonical names -> actual CSV header names. 'Flow Duration' matches any column starting with
    'Flow Duration' (e.g. 'Flow Duration (µs)'). Raises with the header if something is missing/ambiguous."""
    out = {}
    for canon in ["id"] + CANON_REQUIRED:
        if canon == "Flow Duration":
            hits = [h for h in header if _norm(h).startswith("flowduration")]
        else:
            hits = [h for h in header if _norm(h) in _ALIASES[canon]]
        if len(hits) > 1:
            raise ValueError(f"ambiguous GT column for {canon!r}: {hits}")
        if hits:
            out[canon] = hits[0]
        elif canon != "id":
            raise ValueError(f"GT column for {canon!r} not found in header: {list(header)}")
    # optional: packet totals (used only to tell per-host duplicate copies from distinct records)
    for canon, prefixes in (("Total Fwd Packets", ("totalfwdpacket",)), ("Total Bwd Packets", ("totalbwdpacket", "totalbackwardpacket"))):
        hits = [h for h in header if _norm(h).startswith(prefixes)]
        if len(hits) == 1:
            out[canon] = hits[0]
    return out


TS_FORMATS = ["ISO8601", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M:%S"]


def parse_gt_timestamps(s, fmt=None):
    """-> (int64 ns, format used). Naive timestamps are taken at face value (as if UTC); the real offset is
    found later by the hour-shift search. tz-aware timestamps are converted to UTC. Every value must parse."""
    s = s.astype(str).str.strip()
    for f in ([fmt] if fmt else TS_FORMATS):
        try:
            t = pd.to_datetime(s, format=f, utc=True, errors="coerce")
        except (ValueError, TypeError):
            continue
        if len(s) and t.notna().all():
            return t.dt.as_unit("ns").astype("int64").to_numpy(), f
        if not len(s):
            return np.array([], dtype="int64"), f
    bad = s.head(5).tolist()
    raise ValueError(f"could not parse GT timestamps with {fmt or TS_FORMATS}; examples: {bad}")


def load_gt_victim(path, victim, chunksize=1_000_000, colmap=None, log=print):
    """Stream the (multi-GB) GT CSV in chunks, reading only the needed columns, and keep flows where
    Src IP or Dst IP == victim. Labels are stripped; any case variant of 'benign' becomes 'BENIGN' (the
    string eval_lib uses for negatives). Returns (DataFrame with canonical column names + 'ts_ns', info)."""
    header = pd.read_csv(path, nrows=0).columns.tolist()
    colmap = colmap or resolve_gt_columns(header)
    inv = {v: k for k, v in colmap.items()}
    dtype = {colmap[c]: str for c in ("Src IP", "Dst IP", "Timestamp", "Label")}
    lab_all, lab_vic, raw_benign, hours_all = Counter(), Counter(), Counter(), Counter()
    parts, n_rows, ts_fmt, n_ts_bad, t0 = [], 0, None, 0, time.time()
    for i, ch in enumerate(pd.read_csv(path, usecols=list(colmap.values()), dtype=dtype,
                                       chunksize=chunksize, low_memory=False)):
        ch = ch.rename(columns=inv)
        for c in ("Src IP", "Dst IP"):
            ch[c] = ch[c].str.strip()
        lab = ch["Label"].fillna("").str.strip()
        is_ben = lab.str.lower().eq("benign")
        raw_benign.update(lab[is_ben].value_counts().to_dict())
        ch["Label"] = lab.where(~is_ben, "BENIGN")
        n_rows += len(ch)
        lab_all.update(ch["Label"].value_counts().to_dict())
        # hour-of-day histogram of ALL rows (12-hour-clock check); format detected strictly on the first rows
        tsv = ch["Timestamp"].dropna()
        if ts_fmt is None and len(tsv):
            ts_fmt = parse_gt_timestamps(tsv.head(1000))[1]
        if len(tsv):
            hh = pd.to_datetime(tsv.str.strip(), format=ts_fmt, utc=True, errors="coerce")
            n_ts_bad += int(hh.isna().sum())
            hours_all.update(hh.dt.hour.dropna().astype(int).value_counts().to_dict())
        m = ch["Src IP"].eq(victim) | ch["Dst IP"].eq(victim)
        v = ch[m].copy()
        lab_vic.update(v["Label"].value_counts().to_dict())
        if len(v):
            v["ts_ns"], ts_fmt = parse_gt_timestamps(v["Timestamp"], ts_fmt)
        parts.append(v)
        if log and i % 5 == 0:
            log(f"   GT chunk {i}: {n_rows:,} rows read, {sum(map(len, parts)):,} kept ({time.time() - t0:.0f}s)")
    df = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=list(colmap) + ["ts_ns"])
    if "id" not in df:
        df["id"] = np.arange(len(df))
    for c in ("Src Port", "Dst Port", "Protocol"):
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0).astype("int64")
    df["Flow Duration"] = pd.to_numeric(df["Flow Duration"], errors="coerce")
    if "Total Fwd Packets" in df and "Total Bwd Packets" in df:
        df["Total Packets"] = (pd.to_numeric(df["Total Fwd Packets"], errors="coerce")
                               + pd.to_numeric(df["Total Bwd Packets"], errors="coerce"))
    info = {"header": header, "colmap": colmap, "rows_total": n_rows, "rows_victim": len(df),
            "label_counts_all": dict(lab_all.most_common()), "label_counts_victim": dict(lab_vic.most_common()),
            "benign_raw_labels": dict(raw_benign), "timestamp_format": ts_fmt,
            "hour_counts_all": {int(h): int(n) for h, n in sorted(hours_all.items())},
            "timestamps_unparsed_all_rows": n_ts_bad, "load_s": round(time.time() - t0, 1)}
    return df, info


def twelve_hour_suspect(hour_counts, pcap_first_epoch, pcap_last_epoch, tz_offsets_h=range(-12, 13)):
    """12-hour-clock-without-AM/PM check. Suspect if no GT timestamp has hour >= 13 although the PCAP spans
    afternoon hours (>= 13:00) in UTC. Also reports whether that holds for every whole-hour local offset,
    since the GT timezone is unknown at this point."""
    hours = {int(h) for h, n in hour_counts.items() if n}
    gt_max = max(hours) if hours else None
    span_h = (pcap_last_epoch - pcap_first_epoch) / 3600
    def pcap_hours(off_h):
        if span_h >= 24:
            return set(range(24))
        t0 = pd.Timestamp(pcap_first_epoch + off_h * 3600, unit="s")
        return {(t0 + pd.Timedelta(hours=k)).hour for k in range(int(np.ceil(span_h)) + 1)}
    pm_utc = any(h >= 13 for h in pcap_hours(0))
    pm_any_tz = all(any(h >= 13 for h in pcap_hours(o)) for o in tz_offsets_h)
    return {"gt_max_hour": gt_max, "gt_has_hour_ge_13": gt_max is not None and gt_max >= 13,
            "pcap_spans_afternoon_utc": pm_utc, "pcap_spans_afternoon_any_tz": pm_any_tz,
            "suspect": (gt_max is not None and gt_max < 13) and pm_utc}


def in_networks_mask(ips, nets):
    """Vectorised in_networks over a Series of IP strings (unparsable -> False)."""
    nets = [ipaddress.ip_network(n) for n in nets]
    def f(ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in nets)
    u = pd.Series(ips.unique())
    return ips.map(dict(zip(u, u.map(f)))).astype(bool)


def dedup_gt(df, home_nets, tol_s=1.0, dur_abs_s=1.0, dur_rel=0.10, pkt_abs=2, pkt_rel=0.10):
    """Drop per-host duplicate GT flows (canonical columns + ts_ns, before build_gt).
    The mechanism: with per-host captures, a flow between two internal capturing hosts was seen in BOTH hosts'
    captures, so CICFlowMeter emitted it twice. Only such copies are merged:
      - both Src IP and Dst IP in home_nets (external<->internal rows are never touched),
      - same direction-agnostic 5-tuple (so same protocol and ports),
      - start times within tol_s,
      - Flow Duration (µs) within max(dur_abs_s, dur_rel * longer duration),
      - if a 'Total Packets' column exists: packet totals within max(pkt_abs, pkt_rel * larger total).
    Consecutive rows (by start) that pass all tests are chained into one group and one row is kept per group:
    an attack label over BENIGN, then the earliest. FIN/RST 'appendix' records and port reuse on the same 5-tuple
    differ in duration/packets and are kept. Returns (deduplicated df in original order, info)."""
    import NGFW.Ablation.suricata_csecicids2018.kaggle_output_v1.results.eval_lib as E
    info0 = {"rows_in": len(df), "rows_out": len(df), "dropped": 0, "internal_internal_rows": 0, "exact_duplicates": 0,
             "near_duplicates": 0, "groups_with_label_conflict": 0, "dropped_by_label": {},
             "same_key_start_lt_tol_any_endpoints": 0, "tolerance_s": tol_s, "dur_tolerance": [dur_abs_s, dur_rel],
             "pkt_tolerance": [pkt_abs, pkt_rel] if "Total Packets" in df else None}
    if df.empty:
        return df.copy(), info0
    d = df.reset_index(drop=True).copy()
    d["_key"] = E.norm_key(d["Src IP"], d["Src Port"], d["Dst IP"], d["Dst Port"], d["Protocol"]).to_numpy()
    d["_row"] = np.arange(len(d))
    tol = int(tol_s * 1e9)
    # diagnostic only: how many rows the naive rule (any endpoints, start only) would have linked
    a = d.sort_values(["_key", "ts_ns", "_row"], kind="mergesort")
    info0["same_key_start_lt_tol_any_endpoints"] = int((a["_key"].eq(a["_key"].shift()) & a["ts_ns"].diff().lt(tol)).sum())
    cand = in_networks_mask(d["Src IP"], home_nets) & in_networks_mask(d["Dst IP"], home_nets)
    info0["internal_internal_rows"] = int(cand.sum())
    c = d[cand].sort_values(["_key", "ts_ns", "_row"], kind="mergesort")
    if c.empty:
        return df.reset_index(drop=True).copy(), info0
    same_key = c["_key"].eq(c["_key"].shift())
    dt = c["ts_ns"].diff()
    dur = c["Flow Duration"].fillna(0).astype(float)
    pdur = dur.shift()
    dur_ok = (dur - pdur).abs() <= np.maximum(dur_abs_s * 1e6, dur_rel * np.maximum(dur, pdur))
    link = same_key & dt.lt(tol) & dur_ok
    if "Total Packets" in c:
        pk = c["Total Packets"].fillna(-1).astype(float); ppk = pk.shift()
        link &= (pk - ppk).abs() <= np.maximum(pkt_abs, pkt_rel * np.maximum(pk, ppk))
    c = c.assign(_grp=(~link).cumsum(), _benign=c["Label"].eq("BENIGN"))
    nlab = c.groupby("_grp")["Label"].nunique()
    keep = c.sort_values(["_grp", "_benign", "ts_ns", "_row"], kind="mergesort").drop_duplicates("_grp")
    dropped = c[~c["_row"].isin(keep["_row"])]
    exact = int((link & dt.eq(0)).sum())
    out = d[~d["_row"].isin(dropped["_row"])].drop(columns=["_key", "_row"]).reset_index(drop=True)
    info0.update(rows_out=len(out), dropped=len(dropped), exact_duplicates=exact,
                 near_duplicates=int(link.sum()) - exact, groups_with_label_conflict=int((nlab > 1).sum()),
                 dropped_by_label={k: int(v) for k, v in dropped["Label"].value_counts().items()})
    return out, info0


def capture_ranges(parts):
    """Union of [first_epoch, last_epoch] of the capture parts (list of dicts) -> sorted, merged list of
    (first, last) in epoch seconds. A gap between parts stays a gap."""
    iv = sorted((float(p["first_epoch"]), float(p["last_epoch"])) for p in parts)
    out = []
    for a, b in iv:
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def in_capture_mask(gt, ranges, tol_s=1.0):
    """True for GT flows whose [start, end] (ns) intersects at least one capture range widened by tol_s."""
    m = np.zeros(len(gt), dtype=bool)
    st, en = gt["start"].to_numpy(), gt["end"].to_numpy()
    for a, b in ranges:
        lo, hi = int(round((a - tol_s) * 1e9)), int(round((b + tol_s) * 1e9))
        m |= (en >= lo) & (st <= hi)
    return pd.Series(m, index=gt.index)


def build_gt(df, shift_s=0, duration_unit_ns=1000):
    """Victim-restricted GT -> the exact column layout of eval_lib.load_gt. shift_s is added to every GT
    timestamp (GT_utc = GT_raw + shift). Flow Duration is in microseconds (CICFlowMeter)."""
    import NGFW.Ablation.suricata_csecicids2018.kaggle_output_v1.results.eval_lib as E
    gt = pd.DataFrame({"id": df["id"].to_numpy(), "Src IP": df["Src IP"].to_numpy(), "Dst IP": df["Dst IP"].to_numpy(),
                       "Dst Port": df["Dst Port"].to_numpy(), "Protocol": df["Protocol"].to_numpy()})
    gt["start"] = df["ts_ns"].to_numpy().astype("int64") + int(round(shift_s * 1e9))
    dur = df["Flow Duration"].clip(lower=0).fillna(0).astype("int64").to_numpy()
    gt["end"] = gt["start"] + dur * duration_unit_ns
    gt["key"] = E.norm_key(df["Src IP"], df["Src Port"], df["Dst IP"], df["Dst Port"], df["Protocol"]).to_numpy()
    gt["label"] = df["Label"].to_numpy()
    gt["gt_idx"] = np.arange(len(gt))
    return gt[["gt_idx", "id", "Src IP", "Dst IP", "Dst Port", "Protocol", "start", "end", "key", "label"]]


def in_networks(ip, nets):
    a = ipaddress.ip_address(ip)
    return any(a in ipaddress.ip_network(n) for n in nets)


def derive_attacker(gt, target, victim, top=5):
    """Dominant remote endpoint of the target-labelled flows (direction-agnostic: CIC flows can be oriented
    victim->attacker). Returns (attacker, share of target flows, top-N counts as dict)."""
    g = gt[gt["label"].eq(target)]
    if g.empty:
        raise ValueError(f"no {target!r} flows")
    other = pd.Series(np.where(g["Src IP"].eq(victim), g["Dst IP"], g["Src IP"]))
    vc = other.value_counts()
    return vc.index[0], float(vc.iloc[0] / len(g)), {k: int(v) for k, v in vc.head(top).items()}


# --------------------------------------------------------------------------------------------- clock shift
def coverage_by_shift(flows, gt, label, shifts_h, tol_s=1.0, wide_tol_s=300.0, max_flows=50_000, seed=0,
                      chunk=10_000):
    """For each candidate shift (hours added to GT), the share of `label` GT flows that overlap a Suricata
    flow record (same direction-agnostic 5-tuple, interval gap <= tol_s) -- the same criterion as
    eval_lib.flow_coverage. Also, with a wide tolerance, the coverage and the median residual
    (suricata_start - shifted_gt_start) of the nearest match: a sub-hour clock skew shows up there.
    A random sample of max_flows target flows is used (the 5-tuple join is done once per chunk)."""
    g = gt.loc[gt["label"].eq(label), ["gt_idx", "key", "start", "end"]]
    if len(g) > max_flows:
        g = g.sample(max_flows, random_state=seed)
    f = flows[["key", "t0", "t1"]]
    shifts = [(h, int(round(h * 3600e9))) for h in shifts_h]
    tol, wide = int(tol_s * 1e9), int(wide_tol_s * 1e9)
    cov = {h: set() for h, _ in shifts}
    near = {h: [] for h, _ in shifts}
    for i in range(0, len(g), chunk):
        m = g.iloc[i:i + chunk].merge(f, on="key", how="inner")
        if m.empty:
            continue
        gi, st0, en0 = m["gt_idx"].to_numpy(), m["start"].to_numpy(), m["end"].to_numpy()
        t0, t1 = m["t0"].to_numpy(), m["t1"].to_numpy()
        for h, s in shifts:
            st, en = st0 + s, en0 + s
            gap = np.maximum(np.maximum(st - t1, t0 - en), 0)
            cov[h].update(gi[gap <= tol].tolist())
            w = gap <= wide
            if w.any():
                near[h].append(pd.DataFrame({"gt_idx": gi[w], "gap": gap[w], "delta": t0[w] - st[w]}))
    rows = []
    for h, _ in shifts:
        if near[h]:
            nd = pd.concat(near[h]).assign(ad=lambda d: d["delta"].abs())
            nd = nd.sort_values(["gt_idx", "gap", "ad"]).drop_duplicates("gt_idx")
            wide_cov, med = nd["gt_idx"].nunique() / len(g), float(np.median(nd["delta"])) / 1e9
        else:
            wide_cov, med = 0.0, float("nan")
        rows.append({"shift_h": h, "coverage": len(cov[h]) / max(len(g), 1), "covered": len(cov[h]),
                     "n_sampled": len(g), f"coverage_within_{int(wide_tol_s)}s": wide_cov,
                     "median_residual_s": med})
    return pd.DataFrame(rows)


def choose_shift(cov, min_margin=0.5):
    """Best shift = highest coverage (ties -> smallest |shift|). 'unambiguous' requires the best to beat the
    runner-up by at least min_margin (absolute coverage)."""
    c = cov.assign(abs_h=cov["shift_h"].abs()).sort_values(["coverage", "abs_h"], ascending=[False, True])
    best = c.iloc[0]
    runner = c.iloc[1] if len(c) > 1 else None
    margin = float(best["coverage"] - (runner["coverage"] if runner is not None else 0.0))
    return {"best_shift_h": float(best["shift_h"]), "best_coverage": float(best["coverage"]),
            "runner_up_shift_h": float(runner["shift_h"]) if runner is not None else None,
            "runner_up_coverage": float(runner["coverage"]) if runner is not None else None,
            "margin": margin, "min_margin": min_margin, "unambiguous": margin >= min_margin}


# --------------------------------------------------------------------------------------------- comparison
def restrict_to_host(gt, host):
    return gt[gt["Src IP"].eq(host) | gt["Dst IP"].eq(host)]


def check_gt_alignment(alerts_l, gt):
    """Share of matched alerts whose stored gt_label equals the label of GT row gt_idx (must be 1.0 if the
    GT was loaded exactly as in the run that produced the alerts)."""
    a = alerts_l[alerts_l["gt_idx"].notna()]
    if a.empty:
        return {"matched_alerts": 0, "share_consistent": float("nan"), "max_gt_idx_ok": True}
    idx = a["gt_idx"].astype("int64")
    ok_range = bool(idx.max() < len(gt))
    lab = gt.set_index("gt_idx")["label"].reindex(idx).to_numpy()
    return {"matched_alerts": int(len(a)), "share_consistent": float((lab == a["gt_label"].to_numpy()).mean()),
            "max_gt_idx_ok": ok_range}


def top_sigs_string(alerts_l, target, rs_fn, mode, family, n=3):
    """'sig (count); ...' for the n most frequent signatures on target-labelled flows."""
    if alerts_l is None or not len(alerts_l):
        return ""
    a = alerts_l[rs_fn(alerts_l) & alerts_l["gt_label"].eq(target)]
    if mode == "typed_alert":
        a = a[a["family"].eq(family)]
    vc = a["signature"].value_counts().head(n)
    return "; ".join(f"{s} ({c:,})" for s, c in vc.items())


def sid_revs(path):
    """{sid: rev} of the enabled rules in a rules file (gz ok)."""
    import gzip
    op = gzip.open if str(path).endswith(".gz") else open
    out = {}
    with op(path, "rt", errors="ignore") as fh:
        for l in fh:
            if l.lstrip().startswith("#"):
                continue
            s = re.search(r"\bsid\s*:\s*(\d+)\s*;", l)
            if s:
                r = re.search(r"\brev\s*:\s*(\d+)\s*;", l)
                out[int(s.group(1))] = int(r.group(1)) if r else None
    return out


def ruleset_diff(a, b):
    common = set(a) & set(b)
    rev_diff = sum(a[s] != b[s] for s in common)
    return {"rules_a": len(a), "rules_b": len(b), "common": len(common), "only_a": len(set(a) - set(b)),
            "only_b": len(set(b) - set(a)), "rev_differs": int(rev_diff),
            "identical": len(common) == len(a) == len(b) and rev_diff == 0}


def _get(d, *ks):
    for k in ks:
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def feed_check_summary_2017(fc, day="wednesday"):
    """Pass/fail (None = not recorded) of the 2017 notebook's feed checks, from its feed_checks.json."""
    d, cfg = fc.get(day, {}), fc.get("config", {})
    ovf = _get(d, "drop_counters", "detect.alert_queue_overflow")
    cov = d.get("target_flow_coverage")
    off = d.get("gt_minus_pcap_start_s")
    return {
        "pcap_integrity": d.get("md5_ok"),
        "all_packets_read": d.get("all_packets_read"),
        "no_capacity_limits_hit": (d["capacity_limits_hit"] == {}) if "capacity_limits_hit" in d else None,
        "alert_queue_overflow_0": (not ovf) if "drop_counters" in d else None,
        "invalid_checksum_alerts_0": (d["alerts_invalid_checksum"] == 0) if "alerts_invalid_checksum" in d else None,
        "pcap_checksum_checks_off": (cfg["pcap-file.checksum-checks"] == "no") if "pcap-file.checksum-checks" in cfg else None,
        "rules_loaded_eq_expected": (cfg["rules_loaded"] == cfg["rules_expected"]) if "rules_expected" in cfg else None,
        "clock_aligned": (abs(off) < 600) if off is not None else None,
        "target_coverage_ge_0.99": (cov >= 0.99) if cov is not None else None,
    }


def feed_check_summary_2018(fc):
    """Same check names as feed_check_summary_2017, from this notebook's FEED_CHECKS."""
    fetch, pc, run, cfg, clk, ev = (fc.get(k, {}) for k in ("pcap_fetch", "pcap", "run", "config", "clock", "eval"))
    mem = fetch.get("members") or []
    ovf = _get(run, "drop_counters", "detect.alert_queue_overflow")
    return {
        "pcap_integrity": (bool(mem) and all(m.get("crc_ok") for m in mem) and pc.get("merge_count_ok") is True) if mem else None,
        "all_packets_read": run.get("all_packets_read"),
        "no_capacity_limits_hit": (run["capacity_limits_hit"] == {}) if "capacity_limits_hit" in run else None,
        "alert_queue_overflow_0": (not ovf) if "drop_counters" in run else None,
        "invalid_checksum_alerts_0": (ev["alerts_invalid_checksum"] == 0) if "alerts_invalid_checksum" in ev else None,
        "pcap_checksum_checks_off": (cfg["pcap-file.checksum-checks"] == "no") if "pcap-file.checksum-checks" in cfg else None,
        "rules_loaded_eq_expected": (cfg["rules_loaded"] == cfg["rules_expected"]) if "rules_expected" in cfg else None,
        "clock_aligned": (clk.get("unambiguous") and clk.get("coverage_at_shift", 0) >= 0.99) if clk else None,
        "target_coverage_ge_0.99": (ev["target_flow_coverage"] >= 0.99) if "target_flow_coverage" in ev else None,
        "benign_best_shift_eq_target_shift": clk.get("benign_shift_matches") if "benign_shift_matches" in clk else None,
        "benign_coverage_ge_0.95": (ev["benign_flow_coverage"] >= 0.95) if "benign_flow_coverage" in ev else None,
        "gt_hours_not_12h_suspect": (not clk["twelve_hour"]["suspect"]) if "twelve_hour" in clk else None,
    }


def is_new_pipeline_2017(feed_checks, metrics):
    """The reviewed 2017 pipeline records pcap-file.checksum-checks = no and evaluates etopen_scan_enabled."""
    reasons = []
    if _get(feed_checks, "config", "pcap-file.checksum-checks") != "no":
        reasons.append("feed_checks.config['pcap-file.checksum-checks'] != 'no'")
    if "etopen_scan_enabled" not in set(metrics.get("ruleset", pd.Series(dtype=str))):
        reasons.append("ruleset 'etopen_scan_enabled' missing from metrics_flow_level.csv")
    return not reasons, reasons
