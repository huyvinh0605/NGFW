"""Synthetic floods and repetitive benign clients, mixed into real benign background, as extra TRAINING flows.

CIC-IDS2017 has almost no UDP attack flow and few SYN floods without a completed handshake, and few benign clients that open
the same service again and again. Both occurred in the lab run of 2026-12-29, where flow-behaviour-v1 failed. The ranges
below are deliberately much wider than that run, but they were chosen after seeing it.

One episode is one 60 s window. Half of the episodes run on top of a random real window of benign traffic.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

import features as FT

NS = 1_000_000_000
WIN = 60 * NS
KEEP = 40       # rows kept per episode: the flows of one flood have nearly identical features
COLS = ["src_ip", "dest_ip", "dest_port", "proto", "state", "pkts_toclient", "t0", "alert"]


def _flows(src, dst, port, proto, state, reply, t) -> pd.DataFrame:
    return pd.DataFrame({"src_ip": src, "dest_ip": dst, "dest_port": port, "proto": proto, "state": state,
                         "pkts_toclient": reply, "t0": t.astype("int64"), "alert": False})


def _times(r, n, start):
    length = r.uniform(5, 58)
    begin = r.uniform(0, 59 - length)
    t = np.sort(r.uniform(0, length, n)) if r.random() < .5 else np.arange(n) * length / n
    return start + ((begin + t) * NS).astype("int64")


def _logint(r, lo, hi) -> int:
    return int(np.exp(r.uniform(np.log(lo), np.log(hi))))


def flood(r, kind, src, dst, start) -> pd.DataFrame:
    n = _logint(r, 800, 20_000)
    port = r.integers(1, 65536, n) if r.random() < .25 else int(r.choice([53, 80, 123, 443, 8080, int(r.integers(1, 65536))]))
    if kind == "udp":
        reply = (r.random(n) < r.choice([0, 0, .1, 1])).astype(int)
        state = np.where(reply > 0, "established", "new")
        return _flows(src, dst, port, "UDP", state, reply, _times(r, n, start))
    # SYN flood: silent target, SYN-ACK without a handshake, or RST from either side; possibly a mix.
    p = r.dirichlet([.4, .4, .4])
    shape = r.choice(3, n, p=p)
    return _flows(src, dst, port, "TCP", np.where(shape == 2, "closed", "new"), (shape > 0).astype(int), _times(r, n, start))


def client(r, src, dst, start) -> pd.DataFrame:
    n = _logint(r, 2, 300)
    return _flows(src, dst, int(r.choice([80, 443, 8080, 8000])), "TCP", "closed", r.integers(1, 20, n), _times(r, n, start))


def build(background: pd.DataFrame, episodes: int, seed: int, clients: bool) -> tuple[pd.DataFrame, pd.DataFrame]:
    """(meta, features) of the kept injected flows. `background` holds real benign flows with COLS."""
    r = np.random.default_rng(seed)
    bg = background.assign(win=background["t0"] // WIN)
    groups = {k: g for k, g in bg.groupby("win")}
    wins = [k for k, g in groups.items() if len(g) >= 50]
    kinds = ["syn", "udp"] + (["client"] if clients else [])
    parts, tags = [], []
    for i in range(episodes):
        start, kind = i * WIN, kinds[i % len(kinds)]
        src, dst = f"198.18.{i // 250}.{i % 250 + 1}", "198.19.0.1"
        if r.random() < .5:
            g = groups[wins[r.integers(len(wins))]]
            dst = str(r.choice(g["dest_ip"].to_numpy()))
            parts.append(g[COLS].assign(t0=g["t0"] % WIN + start, alert=False))
            tags.append(np.full(len(g), -1))
        f = client(r, src, dst, start) if kind == "client" else flood(r, kind, src, dst, start)
        tag = np.full(len(f), -1)
        tag[r.permutation(len(f))[:KEEP]] = i
        parts.append(f)
        tags.append(tag)
    flows, tag = pd.concat(parts, ignore_index=True), np.concatenate(tags)
    keep = tag >= 0
    X = FT.build(flows)[keep].reset_index(drop=True)
    ep = tag[keep]
    label = np.array(["SYN flood (synthetic)", "UDP flood (synthetic)", "BENIGN"])[ep % len(kinds)]
    benign = label == "BENIGN"
    return pd.DataFrame({"label": label, "benign": benign, "attack": ~benign, "episode": ep}), X


def training_set(background: pd.DataFrame, chunks: int = 75, episodes: int = 24) -> tuple[pd.DataFrame, pd.DataFrame]:
    """The extra rows of flow-behaviour-v2: 600 SYN floods, 600 UDP floods, 600 benign clients. `chunk` is the fold group."""
    parts = [build(background, episodes, 7000 + i, True) for i in range(chunks)]
    meta = pd.concat([m.assign(chunk=i) for i, (m, _) in enumerate(parts)], ignore_index=True)
    return meta, pd.concat([X for _, X in parts], ignore_index=True)
