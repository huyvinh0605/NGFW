"""Flow features shared by training (train.py) and scoring (score_eve.py).

Input: one row per Suricata flow record with the columns in FLOW_COLS. `alert` says whether a Suricata
*threat* rule fired on that flow (the metadata sids 99000xx do not count).

Two feature groups:
* behaviour: tumbling 10 s / 60 s aggregates per source, destination and pair;
* suricata: the flow's own alert plus alert counts / shares in the same windows.

Deliberately not used: IPs, ports, home/external direction, packet sizes, TTL, timestamps. In CIC-IDS2017 every
attack enters from one external address, so direction alone would separate the classes without learning anything.
A window contains all flows that start in it, so a decision is final only once the 60 s window has closed.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

FLOW_COLS = ["src_ip", "dest_ip", "dest_port", "proto", "state", "pkts_toclient", "t0", "alert"]
WINDOWS_S = (10, 60)
DISCOVERY_SIDS = frozenset({9900001, 9900002, 9900003, 9900004})
_DROP = {"src": ["sips"], "dst": ["dips"], "pair": ["sips", "dips", "dport_entropy"]}


def _window(df: pd.DataFrame, by: str, prefix: str, seconds: int) -> pd.DataFrame:
    df = df.assign(win=df["t0"] // (seconds * 1_000_000_000))
    keys = [by, "win"]
    agg = df.groupby(keys, sort=False).agg(
        n=("dest_port", "size"), dports=("dest_port", "nunique"), dips=("dest_ip", "nunique"),
        sips=("src_ip", "nunique"), unans=("unanswered", "mean"), newst=("st_new", "mean"),
        suri_n=("alert_f", "sum"), suri_share=("alert_f", "mean"))
    svc = df.groupby(list(dict.fromkeys(keys + ["dest_ip", "dest_port"])), sort=False).size().rename("c").reset_index()
    agg = agg.join(svc.groupby(keys)["c"].max().rename("maxsvc"))
    port = df.groupby(keys + ["dest_port"], sort=False).size().rename("c").reset_index()
    share = port["c"] / port.groupby(keys)["c"].transform("sum")
    agg = agg.join((-(share * np.log2(share))).groupby([port[by], port["win"]]).sum().rename("dport_entropy"))
    for name in ("n", "dports", "dips", "sips", "maxsvc", "suri_n"):
        agg[name] = np.log1p(agg[name])
    agg = agg.drop(columns=_DROP[prefix])
    agg.columns = [f"{prefix}{seconds}_{c}" for c in agg.columns]
    out = df[keys].merge(agg, left_on=keys, right_index=True, how="left")
    return out.drop(columns=keys).reset_index(drop=True)


def build(flows: pd.DataFrame) -> pd.DataFrame:
    """Return one float32 feature row per flow, in input order. Pass all traffic of a capture together."""
    df = flows[FLOW_COLS].reset_index(drop=True)
    df["unanswered"] = (df["pkts_toclient"] == 0).astype(float)
    df["st_new"] = (df["state"] == "new").astype(float)
    df["alert_f"] = df["alert"].astype(float)
    df["pair"] = df["src_ip"] + ">" + df["dest_ip"]
    parts = [pd.DataFrame({
        "unanswered": df["unanswered"], "st_new": df["st_new"],
        "proto_tcp": (df["proto"] == "TCP").astype(float), "proto_udp": (df["proto"] == "UDP").astype(float),
        "suri_flow": df["alert_f"]})]
    for seconds in WINDOWS_S:
        for by, prefix in (("src_ip", "src"), ("dest_ip", "dst"), ("pair", "pair")):
            parts.append(_window(df, by, prefix, seconds))
    return pd.concat(parts, axis=1).astype("float32")


def is_suricata(column: str) -> bool:
    return "suri_" in column
