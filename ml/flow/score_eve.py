"""Score a Suricata eve.json (flow + alert events) with the trained flow model.

    python ml/flow/score_eve.py eve.json > decisions.jsonl

A flow is MALICIOUS when Suricata alerted on it or the model scores it above its threshold; `source` says which.
Prints one JSON line per flagged flow. It never touches the firewall: `class` / `confidence` have the shape of
domain.MLContext, so the risk engine stays the place where a block is decided.
Only load model files you trained yourself: joblib files can execute code when loaded.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

sys.path.insert(0, str(Path(__file__).resolve().parent))
import features as FT  # noqa: E402

DEFAULT_MODEL = Path(__file__).resolve().parents[1] / "models" / "flow-behaviour-v1.joblib"


COLUMNS = ["flow_id", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "state", "pkts_toclient", "start"]


def is_threat(e: dict) -> bool:
    """Same definition as in training: threat rules only, no metadata sids and no engine events (22xxxxx)."""
    a = e.get("alert", {})
    return a.get("signature_id") not in FT.DISCOVERY_SIDS and not str(a.get("signature", "")).startswith("SURICATA ")


def flow_row(e: dict) -> tuple:
    f = e["flow"]
    return (e["flow_id"], e["src_ip"], e.get("src_port", 0), e["dest_ip"], e.get("dest_port", 0), e["proto"],
            f.get("state", ""), f["pkts_toclient"], f["start"])


def read_eve(lines) -> pd.DataFrame:
    flows, alerted = [], set()
    for line in lines:
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue    # a live eve.json can end in a partial line
        if e.get("event_type") == "alert":
            if is_threat(e):
                alerted.add(e.get("flow_id"))
        elif e.get("event_type") == "flow":
            flows.append(flow_row(e))
    d = pd.DataFrame(flows, columns=COLUMNS)
    d["t0"] = pd.to_datetime(d["start"], utc=True, format="ISO8601").dt.as_unit("ns").astype("int64")
    d["alert"] = d["flow_id"].isin(alerted)
    return d


def score(bundle: dict, flows: pd.DataFrame) -> pd.DataFrame:
    if bundle["sklearn"] != sklearn.__version__:
        raise RuntimeError(f"model needs scikit-learn {bundle['sklearn']}, found {sklearn.__version__}")
    p = bundle["model"].predict_proba(FT.build(flows)[bundle["columns"]])[:, 1]
    ml = p >= bundle["threshold"]
    source = np.select([flows["alert"] & ml, flows["alert"], ml], ["suricata+ml", "suricata", "ml"], "")
    return flows.assign(confidence=p, source=source, malicious=source != "")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("eve", type=Path)
    ap.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    ap.add_argument("--all", action="store_true", help="also print benign flows")
    a = ap.parse_args()
    with a.eve.open(encoding="utf-8") as fh:
        flows = read_eve(fh)
    if flows.empty:
        print("no flow events in", a.eve, file=sys.stderr)
        return
    out = score(joblib.load(a.model), flows)
    for r in out.itertuples():
        if r.malicious or a.all:
            print(json.dumps({"flow_id": r.flow_id, "src_ip": r.src_ip, "src_port": r.src_port, "dest_ip": r.dest_ip,
                              "dest_port": r.dest_port, "proto": r.proto, "class": "MALICIOUS" if r.malicious else "BENIGN",
                              "confidence": round(float(r.confidence), 4), "source": r.source, "model_version": a.model.stem}))
    print(f"{len(out)} flows, {int(out.malicious.sum())} malicious ({int((out.malicious & ~out.alert).sum())} without a Suricata alert)", file=sys.stderr)


if __name__ == "__main__":
    main()
