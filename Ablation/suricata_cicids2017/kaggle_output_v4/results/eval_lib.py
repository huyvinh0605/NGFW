"""Evaluation helpers: match Suricata EVE output to CIC-IDS-2017 ground-truth flows.

Ground truth: Engelen et al. "improved CICIDS2017" CSVs (corrected labels, UTC timestamps,
Flow Duration in microseconds). Matching key: direction-agnostic 5-tuple + time overlap.
"""
import gzip
import json
import re

import numpy as np
import pandas as pd

try:
    import orjson
    _loads = orjson.loads
except ImportError:  # pragma: no cover
    _loads = json.loads

PROTO = {"TCP": 6, "UDP": 17, "ICMP": 1, "IPV6-ICMP": 58, "SCTP": 132, "GRE": 47}
LOCAL_SID_MIN, LOCAL_SID_MAX = 9_000_000, 9_000_999
GT_COLS = ["id", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp",
           "Flow Duration", "Label"]


def to_ns(series):
    """Parse ISO timestamps to int64 *nanoseconds* UTC (pandas>=2 may infer us/ms resolution)."""
    return pd.to_datetime(series, format="ISO8601", utc=True).dt.as_unit("ns").astype("int64")


def norm_key(a_ip, a_port, b_ip, b_port, proto):
    """Direction-agnostic flow key 'lo|hi|proto' where lo/hi are sorted 'ip:port'."""
    a = a_ip.astype(str).str.cat(a_port.astype("int64").astype(str), sep=":")
    b = b_ip.astype(str).str.cat(b_port.astype("int64").astype(str), sep=":")
    swap = (a > b).to_numpy()
    lo = np.where(swap, b, a)
    hi = np.where(swap, a, b)
    p = proto.astype("int64").astype(str).to_numpy()
    return pd.Series(lo, index=a_ip.index).str.cat([pd.Series(hi, index=a_ip.index),
                                                    pd.Series(p, index=a_ip.index)], sep="|")


def load_gt(path):
    gt = pd.read_csv(path, usecols=GT_COLS, low_memory=False)
    gt["start"] = to_ns(gt["Timestamp"])  # naive timestamps are UTC in the improved CSVs
    dur_us = gt["Flow Duration"].clip(lower=0).fillna(0).astype("int64")
    gt["end"] = gt["start"] + dur_us * 1000
    gt["key"] = norm_key(gt["Src IP"], gt["Src Port"], gt["Dst IP"], gt["Dst Port"], gt["Protocol"])
    gt = gt.rename(columns={"Label": "label"})
    gt["gt_idx"] = np.arange(len(gt))
    return gt[["gt_idx", "id", "Src IP", "Dst IP", "Dst Port", "Protocol", "start", "end", "key", "label"]]


def _open(path):
    return gzip.open(path, "rb") if str(path).endswith(".gz") else open(path, "rb")


def load_eve(path, event_types=("alert", "flow", "stats"), extra_sids=()):
    """Single pass over eve.json. Returns dict of DataFrames ('alert', 'flow') + last stats dict.
    extra_sids: sids that are disabled in the default ET Open policy but were enabled for the
    `etopen_scan_enabled` ablation (flagged as is_extra, so the default rule sets can exclude them)."""
    alerts, flows, last_stats = [], [], None
    want = set(event_types)
    with _open(path) as fh:
        for line in fh:
            try:
                e = _loads(line)
            except Exception:
                continue
            et = e.get("event_type")
            if et not in want:
                continue
            if et == "alert":
                a = e["alert"]
                alerts.append((e["timestamp"], e.get("src_ip"), e.get("src_port", 0), e.get("dest_ip"),
                               e.get("dest_port", 0), e.get("proto"), e.get("flow_id"),
                               a.get("signature_id"), a.get("signature"), a.get("category"),
                               a.get("action")))
            elif et == "flow":
                f = e.get("flow", {})
                flows.append((f.get("start"), f.get("end"), e.get("src_ip"), e.get("src_port", 0),
                              e.get("dest_ip"), e.get("dest_port", 0), e.get("proto"), e.get("flow_id"),
                              f.get("pkts_toserver", 0), f.get("pkts_toclient", 0),
                              bool(f.get("alerted", False)), f.get("state")))
            elif et == "stats":
                last_stats = e.get("stats")
    out = {"stats": last_stats}
    a = pd.DataFrame(alerts, columns=["timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto",
                                      "flow_id", "sid", "signature", "category", "action"])
    if len(a):
        a["t"] = to_ns(a["timestamp"])
        a["proto_n"] = a["proto"].str.upper().map(PROTO).fillna(-1).astype("int64")
        a["key"] = norm_key(a["src_ip"], a["src_port"].fillna(0), a["dest_ip"], a["dest_port"].fillna(0), a["proto_n"])
        a["is_local"] = a["sid"].between(LOCAL_SID_MIN, LOCAL_SID_MAX)
        a["is_engine"] = a["signature"].str.startswith("SURICATA ")
        a["is_extra"] = a["sid"].isin(set(extra_sids))
        a["family"] = a["signature"].map(signature_family)
    a["aid"] = np.arange(len(a))
    out["alert"] = a
    f = pd.DataFrame(flows, columns=["fstart", "fend", "src_ip", "src_port", "dest_ip", "dest_port", "proto",
                                     "flow_id", "pkts_toserver", "pkts_toclient", "alerted", "state"])
    if len(f):
        f["t0"] = to_ns(f["fstart"])
        f["t1"] = to_ns(f["fend"])
        f["proto_n"] = f["proto"].str.upper().map(PROTO).fillna(-1).astype("int64")
        f["key"] = norm_key(f["src_ip"], f["src_port"].fillna(0), f["dest_ip"], f["dest_port"].fillna(0), f["proto_n"])
    out["flow"] = f
    return out


def signature_family(sig):
    s = sig or ""
    if s.startswith("SURICATA "):
        return "engine"
    if re.search(r"\bSCAN\b", s, re.I):
        return "scan"
    if re.search(r"\bDOS\b|\bDDOS\b|flood", s, re.I):
        return "dos"
    return "other"


def interval_pairs(q, gt, tol_s=1.0, chunk=200_000):
    """All (qid, gt_idx, dist_ns) where query interval [t0,t1] and GT [start,end] (same key)
    are within tol_s of each other. dist = gap between intervals (0 if they overlap)."""
    tol = int(tol_s * 1e9)
    g = gt[["gt_idx", "key", "start", "end", "label"]]
    out = []
    for i in range(0, len(q), chunk):
        m = q.iloc[i:i + chunk][["qid", "key", "t0", "t1"]].merge(g, on="key", how="inner")
        gap = np.maximum(m["start"].to_numpy() - m["t1"].to_numpy(), m["t0"].to_numpy() - m["end"].to_numpy())
        m["dist"] = np.maximum(gap, 0)
        out.append(m.loc[m["dist"] <= tol, ["qid", "gt_idx", "dist", "label", "start"]])
    return pd.concat(out, ignore_index=True) if out else pd.DataFrame(columns=["qid", "gt_idx", "dist", "label", "start"])


TIE_PREFS = ("attack", "benign")


def label_alerts(alerts, gt, tol_s=1.0, prefer="attack"):
    """Attach the best-matching GT flow to every alert.
    Order: smallest time gap, then the label tie-break, then the most recently started flow
    (CIC flow records with a reused 5-tuple can overlap in time).
    prefer="attack" (default, used for all headline metrics): among equally close candidates an
    attack-labelled flow (any non-BENIGN label) wins over a BENIGN one. This favours TP/precision, so
    prefer="benign" is provided to measure that bias (see tie_summary / metrics_tiebreak_sensitivity).
    Adds column tie_attack_benign: True when the equally-closest candidates of the alert's (key, t)
    include both a BENIGN and a non-BENIGN flow, i.e. the alert's label depends on `prefer`."""
    if prefer not in TIE_PREFS:
        raise ValueError(f"prefer must be one of {TIE_PREFS}, got {prefer!r}")
    if alerts.empty:
        return alerts.assign(gt_idx=pd.Series(dtype="float"), gt_label="UNMATCHED", tie_attack_benign=False)
    u = alerts[["key", "t"]].drop_duplicates().reset_index(drop=True)
    u["qid"] = np.arange(len(u))
    q = u.assign(t0=u["t"], t1=u["t"])
    p = interval_pairs(q, gt, tol_s)
    p["benign"] = p["label"].eq("BENIGN").astype(bool)
    p["neg_start"] = -p["start"].astype("int64")
    # attack-vs-BENIGN tie among the equally closest candidates of each query
    closest = p[p["dist"].eq(p.groupby("qid")["dist"].transform("min"))]
    n_benign = closest.groupby("qid")["benign"].sum()
    n_cand = closest.groupby("qid").size()
    tied_q = set(n_benign.index[(n_benign > 0) & (n_benign < n_cand.reindex(n_benign.index))])
    p["lab_rank"] = p["benign"] if prefer == "attack" else ~p["benign"]
    best = p.sort_values(["qid", "dist", "lab_rank", "neg_start"]).drop_duplicates("qid")
    u = u.merge(best[["qid", "gt_idx", "label"]], on="qid", how="left")
    u["tie_attack_benign"] = u["qid"].isin(tied_q)
    a = alerts.merge(u[["key", "t", "gt_idx", "label", "tie_attack_benign"]], on=["key", "t"], how="left")
    a = a.rename(columns={"label": "gt_label"})
    a["gt_label"] = a["gt_label"].fillna("UNMATCHED")
    return a.sort_values("aid").reset_index(drop=True)


def tie_summary(alerts_l, rulesets=None):
    """How many alerts / distinct (key, t) queries had an attack-vs-BENIGN tie (see label_alerts),
    overall ('all_alerts') and per rule set. Independent of the `prefer` used for alerts_l."""
    rs_items = [("all_alerts", lambda a: pd.Series(True, index=a.index))] + list((rulesets or RULESETS).items())
    rows = []
    for rs_name, rs in rs_items:
        a = alerts_l[rs(alerts_l)] if len(alerts_l) else alerts_l
        tie = a["tie_attack_benign"].astype(bool) if len(a) else pd.Series(dtype=bool)
        q = a[["key", "t"]].drop_duplicates() if len(a) else a
        qt = a.loc[tie, ["key", "t"]].drop_duplicates() if len(a) else a
        rows.append({"ruleset": rs_name, "alerts": len(a), "alerts_tied": int(tie.sum()),
                     "queries": len(q), "queries_tied": len(qt),
                     "share_alerts_tied": tie.sum() / len(a) if len(a) else float("nan")})
    return pd.DataFrame(rows)


def flow_coverage(flows, gt, labels, tol_s=1.0):
    """Fraction of GT flows (per label) that overlap at least one Suricata flow record.
    This checks that Suricata actually *saw* the traffic, independent of rules."""
    q = flows[["key", "t0", "t1"]].copy()
    q["qid"] = np.arange(len(q))
    sub = gt[gt["label"].isin(labels)]
    p = interval_pairs(q, sub, tol_s)
    seen = set(p["gt_idx"].unique())
    rows = []
    for lab in labels:
        ids = sub.loc[sub["label"] == lab, "gt_idx"]
        n_seen = int(ids.isin(seen).sum())
        rows.append({"label": lab, "gt_flows": len(ids), "seen_by_suricata": n_seen,
                     "coverage": n_seen / max(len(ids), 1)})
    return pd.DataFrame(rows)


def _extra(a):
    """is_extra column (sids enabled only for the scan ablation); all-False if absent (older outputs)."""
    return a["is_extra"].astype(bool) if "is_extra" in a else pd.Series(False, index=a.index)


# All rule sets are slices of ONE Suricata run. The first four reproduce the default ET Open policy by
# excluding the extra (default-disabled) sids; etopen_scan_enabled = ET signatures incl. those sids.
RULESETS = {
    "etopen_all": lambda a: ~a["is_local"] & ~_extra(a),
    "etopen_no_engine": lambda a: ~a["is_local"] & ~a["is_engine"] & ~_extra(a),
    "local_only": lambda a: a["is_local"],
    "etopen+local": lambda a: ~a["is_engine"] & ~_extra(a),
    "etopen_scan_enabled": lambda a: ~a["is_local"] & ~a["is_engine"],
}
TARGET_FAMILY = {"DoS Hulk": "dos", "Portscan": "scan"}


def evaluate(alerts_l, gt, target, rulesets=RULESETS):
    """Flow-level confusion on GT flows: positive = target label, negative = BENIGN.
    Flows of other attacks / '- Attempted' labels are excluded from TP/FP/FN/TN."""
    pos = gt["label"].eq(target)
    neg = gt["label"].eq("BENIGN")
    rows = []
    for rs_name, rs in rulesets.items():
        for mode in ("any_alert", "typed_alert"):
            a = alerts_l[rs(alerts_l)] if len(alerts_l) else alerts_l
            if mode == "typed_alert" and len(a):
                a = a[a["family"].eq(TARGET_FAMILY[target])]
            det = gt["gt_idx"].isin(set(a["gt_idx"].dropna().astype("int64"))) if len(a) else pd.Series(False, index=gt.index)
            tp = int((pos & det).sum()); fn = int((pos & ~det).sum())
            fp = int((neg & det).sum()); tn = int((neg & ~det).sum())
            prec = tp / (tp + fp) if tp + fp else float("nan")
            rec = tp / (tp + fn) if tp + fn else float("nan")
            f1 = 2 * prec * rec / (prec + rec) if tp else 0.0
            n = len(a)
            rows.append({
                "target": target, "ruleset": rs_name, "mode": mode,
                "TP": tp, "FN": fn, "FP": fp, "TN": tn,
                "recall": rec, "precision": prec, "f1": f1, "fpr": fp / (fp + tn) if fp + tn else float("nan"),
                "alerts": n,
                "alerts_on_target": int(a["gt_label"].eq(target).sum()) if n else 0,
                "alerts_on_benign": int(a["gt_label"].eq("BENIGN").sum()) if n else 0,
                "alerts_on_other_attack": int((~a["gt_label"].isin([target, "BENIGN", "UNMATCHED"])).sum()) if n else 0,
                "alerts_unmatched": int(a["gt_label"].eq("UNMATCHED").sum()) if n else 0,
            })
    return pd.DataFrame(rows)


def episode_summary(alerts_l, gt, target, attacker, victim, rulesets=RULESETS):
    """Attack-episode view: did the IDS raise *any* alert for attacker->victim during the attack, and how fast?"""
    g = gt[gt["label"].eq(target)]
    t_start, t_end = int(g["start"].min()), int(g["end"].max())
    rows = []
    for rs_name, rs in rulesets.items():
        a = alerts_l[rs(alerts_l)] if len(alerts_l) else alerts_l
        pair = ((a["src_ip"].eq(attacker) & a["dest_ip"].eq(victim)) |
                (a["src_ip"].eq(victim) & a["dest_ip"].eq(attacker))) if len(a) else pd.Series(dtype=bool)
        w = a[pair & a["t"].between(t_start, t_end)] if len(a) else a
        first = int(w["t"].min()) if len(w) else None
        rows.append({
            "target": target, "ruleset": rs_name,
            "attack_start_utc": pd.Timestamp(t_start, tz="UTC"), "attack_end_utc": pd.Timestamp(t_end, tz="UTC"),
            "alerts_in_window": len(w), "distinct_sigs": int(w["sid"].nunique()) if len(w) else 0,
            "detected": len(w) > 0,
            "time_to_first_alert_s": (first - t_start) / 1e9 if first is not None else None,
        })
    return pd.DataFrame(rows)


def top_signatures(alerts_l, n=15):
    if alerts_l.empty:
        return alerts_l
    keys = ["sid", "signature", "family"] + (["is_extra"] if "is_extra" in alerts_l else []) + ["gt_label"]
    t = (alerts_l.groupby(keys).size()
         .rename("alerts").reset_index().sort_values("alerts", ascending=False))
    return t.head(n)


def per_label_detection(alerts_l, gt, rulesets=RULESETS):
    """Share of GT flows of EVERY label (incl. other attacks) that received >=1 alert, per rule set.
    Exposes cross-attack firing that the target-vs-BENIGN confusion matrix excludes."""
    rows = []
    counts = gt["label"].value_counts()
    for rs_name, rs in rulesets.items():
        a = alerts_l[rs(alerts_l)] if len(alerts_l) else alerts_l
        det = set(a["gt_idx"].dropna().astype("int64")) if len(a) else set()
        hit = gt.loc[gt["gt_idx"].isin(det), "label"].value_counts()
        for lab, n in counts.items():
            rows.append({"ruleset": rs_name, "label": lab, "gt_flows": int(n),
                         "flows_alerted": int(hit.get(lab, 0)), "share_alerted": hit.get(lab, 0) / n})
    return pd.DataFrame(rows)
