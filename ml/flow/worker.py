"""Follow the Suricata sensors' eve.json, score closed 60 s windows, append alerts for ngfw-engine.

    python ml/flow/worker.py                         # service mode: follow the ids and ips sensors
    python ml/flow/worker.py --once --eve eve.json --output events.json    # score a finished file and exit

Alert only: the worker writes a file and has no access to the firewall. One event is written per source IP and window
(the unit the model was evaluated on), carrying the highest scoring flow, so a scan does not flood the event store.
Suricata logs a flow when it ends, so a window is first scored `--grace` seconds after it closes and scored again while
late flows still arrive. A `stats` line every 10 s is the heartbeat that ngfw-engine reports as sensor health.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import joblib
import pandas as pd
import sklearn

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score_eve as SE  # noqa: E402

WINDOW_S = 60
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_FLOWS_PER_WINDOW = 50_000       # bounds memory and scoring time during a flood
MAX_EVENTS_PER_WINDOW = 200
MAX_ALERTED_FLOWS = 200_000
RESCORE_S = 30
HEARTBEAT_S = 10
MAX_OUTPUT_BYTES = 8 << 20


def log(*args) -> None:
    print(*args, file=sys.stderr, flush=True)


def utc(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


class Tail:
    """Complete lines appended to a file, across rename rotation and truncation."""

    def __init__(self, path: Path):
        self.path, self.fh = path, None

    def _drain(self):
        while True:
            at = self.fh.tell()
            line = self.fh.readline()
            if not line.endswith(b"\n"):
                self.fh.seek(at)     # partial line: read it again once it is complete
                return
            yield line

    def lines(self):
        while True:
            if self.fh is None:
                try:
                    self.fh = self.path.open("rb")
                except FileNotFoundError:
                    return
            yield from self._drain()
            try:
                st = self.path.stat()
            except FileNotFoundError:
                return               # renamed, successor not created yet: the sensor may still write to the open file
            if st.st_ino == os.fstat(self.fh.fileno()).st_ino and st.st_size >= self.fh.tell():
                return
            yield from self._drain()
            self.fh.close()
            self.fh = None


class Windows:
    """Flow records grouped by the 60 s window in which the flow started."""

    def __init__(self, bundle: dict, model_version: str, grace: float, retention: float, emitted=()):
        self.bundle, self.model_version = bundle, model_version
        self.grace, self.retention = grace, retention
        self.rows: dict[int, list] = {}
        self.dirty: set[int] = set()
        self.scored_at: dict[int, float] = {}
        self.emitted: dict[int, set] = {}
        for win, src in emitted:
            self.emitted.setdefault(win, set()).add(src)
        self.alerted: dict[tuple, None] = {}
        self.skipped = {"malformed": 0, "late": 0, "over_limit": 0, "events_over_limit": 0}

    def add(self, sensor: str, line: bytes, now: float) -> None:
        try:
            e = json.loads(line)
            kind = e.get("event_type")
            if kind == "alert" and SE.is_threat(e):
                self.alerted[(sensor, e["flow_id"])] = None
                if len(self.alerted) > MAX_ALERTED_FLOWS:
                    del self.alerted[next(iter(self.alerted))]
            if kind != "flow":
                return
            row = SE.flow_row(e)
            t0 = (datetime.fromisoformat(row[-1]) - EPOCH) // timedelta(microseconds=1) * 1000
        except (ValueError, KeyError, TypeError, AttributeError):
            self.skipped["malformed"] += 1
            return
        win = t0 // (WINDOW_S * 10**9)
        alerted = self.alerted.pop((sensor, row[0]), 0) is None
        if (win + 1) * WINDOW_S + self.retention < now:
            self.skipped["late"] += 1
            return
        rows = self.rows.setdefault(win, [])
        if len(rows) >= MAX_FLOWS_PER_WINDOW:
            self.skipped["over_limit"] += 1
            return
        rows.append(row + (t0, alerted))
        self.dirty.add(win)

    def due(self, now: float) -> list[dict]:
        """Events for every closed window that has new flows; forgets windows past the retention time."""
        events = []
        for win in sorted(self.rows):
            end = (win + 1) * WINDOW_S
            if win in self.dirty and end + self.grace <= now and now - self.scored_at.get(win, -math.inf) >= RESCORE_S:
                events += self._score(win)
                self.dirty.discard(win)
                self.scored_at[win] = now
            if end + self.retention < now:
                self._forget(win)
        return events

    def flush(self) -> list[dict]:
        return [e for win in sorted(self.dirty) for e in self._score(win)]

    def _forget(self, win: int) -> None:
        for state in (self.rows, self.scored_at, self.emitted):
            state.pop(win, None)
        self.dirty.discard(win)

    def _score(self, win: int) -> list[dict]:
        flows = pd.DataFrame(self.rows[win], columns=SE.COLUMNS + ["t0", "alert"])
        out = SE.score(self.bundle, flows)
        out = out[out["confidence"] >= self.bundle["threshold"]]
        done = self.emitted.setdefault(win, set())
        events = []
        for src, g in sorted(out.groupby("src_ip"), key=lambda kv: -kv[1]["confidence"].max()):
            if src in done:
                continue
            if len(done) >= MAX_EVENTS_PER_WINDOW:
                self.skipped["events_over_limit"] += 1
                continue
            done.add(src)
            top = g.loc[g["confidence"].idxmax()]
            events.append({
                "timestamp": top["start"], "event_type": "ml", "src_ip": src, "src_port": int(top["src_port"]),
                "dest_ip": top["dest_ip"], "dest_port": int(top["dest_port"]), "proto": top["proto"],
                "ml": {"class": "MALICIOUS", "confidence": round(float(top["confidence"]), 4), "model_version": self.model_version,
                       "window_start": utc(win * WINDOW_S), "emitted_at": utc(time.time()), "flows": len(g),
                       "dest_ips": int(g["dest_ip"].nunique()), "dest_ports": int(g["dest_port"].nunique()),
                       "suricata_alerted": bool(g["alert"].any())}})
        return events


class Output:
    def __init__(self, path: Path):
        self.path = path

    def emitted(self):
        """(window, source) pairs already written, so a restart that re-reads eve.json does not repeat them."""
        try:
            with self.path.open("rb") as fh:
                for line in fh:
                    try:
                        e = json.loads(line)
                        if e["event_type"] == "ml":
                            yield int(datetime.fromisoformat(e["ml"]["window_start"]).timestamp()) // WINDOW_S, e["src_ip"]
                    except (ValueError, KeyError, TypeError):
                        continue
        except FileNotFoundError:
            return

    def write(self, events: list[dict]) -> None:
        if not events:
            return
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events))
        if self.path.stat().st_size > MAX_OUTPUT_BYTES:
            os.replace(self.path, self.path.with_name(self.path.name + ".1"))    # the engine drains its open descriptor


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inspection-root", type=Path, default=Path("/var/lib/ngfw/inspection"))
    ap.add_argument("--eve", type=Path, action="append", help="eve.json to read; default: the ids and ips sensors")
    ap.add_argument("--output", type=Path, help="default: <inspection-root>/ml/events.json")
    ap.add_argument("--model", type=Path, default=SE.DEFAULT_MODEL)
    ap.add_argument("--grace", type=float, default=90, help="seconds between the end of a window and its first scoring")
    ap.add_argument("--retention", type=float, default=900, help="seconds during which late flows still count")
    ap.add_argument("--once", action="store_true", help="read to the end, score every window, exit")
    a = ap.parse_args()

    bundle = joblib.load(a.model)
    if bundle["sklearn"] != sklearn.__version__:
        sys.exit(f"model needs scikit-learn {bundle['sklearn']}, found {sklearn.__version__}")
    tails = [(str(p), Tail(p)) for p in a.eve or [a.inspection_root / s / "eve.json" for s in ("ids", "ips")]]
    output = Output(a.output or a.inspection_root / "ml" / "events.json")
    # --once reads history, so it neither ages windows out nor suppresses events of an earlier run.
    windows = Windows(bundle, a.model.stem, a.grace, math.inf if a.once else a.retention, () if a.once else output.emitted())
    log(f"flow ML worker started: model={a.model.stem} output={output.path} inputs={[n for n, _ in tails]}")

    if a.once:
        for name, tail in tails:
            if not tail.path.is_file():
                sys.exit(f"no such file: {tail.path}")
            for line in tail.lines():
                windows.add(name, line, 0)
        events = windows.flush()
        output.write(events)
        log(f"{sum(map(len, windows.rows.values()))} flows, {len(events)} events, skipped {windows.skipped}")
        return

    started, heartbeat, reported = time.time(), 0.0, dict(windows.skipped)
    while True:
        now = time.time()
        for name, tail in tails:
            for line in tail.lines():
                windows.add(name, line, now)
        events = windows.due(now)
        if events:
            log(f"{len(events)} events")
        if now - heartbeat >= HEARTBEAT_S:
            heartbeat = now
            events.append({"timestamp": utc(now), "event_type": "stats", "stats": {"uptime": int(now - started)}})
            if windows.skipped != reported:
                reported = dict(windows.skipped)
                log("skipped so far", reported)
        output.write(events)
        time.sleep(1)


if __name__ == "__main__":
    main()
