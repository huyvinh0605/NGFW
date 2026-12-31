"""Train and evaluate the flow classifier that runs beside Suricata, with and without its alerts as input features.

Protocol (fixed before the first run):
* Learner: HistGradientBoosting with one fixed setting for every arm. Nothing is tuned.
* Arms: behaviour (no Suricata), suri_only, fusion (behaviour + Suricata), fusion_drop (fusion, but the Suricata
  features are zeroed for a random half of the training flows so the model cannot rely on them alone).
* Selection: leave-one-day-out on CIC-IDS2017 (Tue-Fri), i.e. the attack types of the test day are unseen.
  The best candidate by mean unit recall over the four days is exported (see amendment).
* Confirmation: train on all of 2017, test once on CSE-CIC-IDS2018 (another network). The reverse is reported too.
* Amendment after the first run: on its own fusion lost to Suricata on unseen attacks. An appliance keeps the rule
  alerts anyway, so the `suricata_or_*` arms score that decision and the exported model is now selected on them.
  2017->2018 had been seen by then, so it is no longer an untouched test for this choice.
* Second amendment: `behaviour` joined the export candidates after it matched the fusion arms under `suricata_or_*`
  with fewer false alarms on 2018. It is the default model. This choice was also made with all results in view.
* Threshold: 99.9th percentile of out-of-fold scores of *training* benign flows (folds = capture hours), >= 0.5.
* "- Attempted" and UNMATCHED flows are never trained on or counted, but stay in the window aggregates.
* Unit = (source IP, 60 s), what an operator triages.
* `--synthetic` (export of `behaviour` only) adds the episodes of synth.py to the training rows: flow-behaviour-v2.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import GroupKFold

sys.path.insert(0, str(Path(__file__).resolve().parent))
import features as FT  # noqa: E402

SEED = 20261224
MAX_PER_LABEL = 20_000      # flows kept per (day, attack label); floods would otherwise be the whole training set
MAX_BENIGN = 400_000        # training only; evaluation always uses every flow
BENIGN_Q = 0.999
DAYS17 = ["2017-tuesday", "2017-wednesday", "2017-thursday", "2017-friday"]
DAYS18 = ["2018-wed-14-02", "2018-fri-16-02"]
ML_ARMS = ["behaviour", "suri_only", "fusion", "fusion_drop"]
CANDIDATES = ["behaviour", "fusion", "fusion_drop"]   # arms that can be exported, each used as "Suricata OR arm"
NS = 1_000_000_000


def load(path: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    cols = ["src_ip", "dest_ip", "dest_port", "proto", "state", "pkts_toclient", "t0", "day", "label", "suri", "eval"]
    raw = pd.read_parquet(path, columns=cols).rename(columns={"suri": "alert"})
    metas, feats = [], []
    for day, d in raw.groupby("day", sort=False):
        t = time.time()
        d = d.reset_index(drop=True)
        feats.append(FT.build(d))
        benign = d["label"].eq("BENIGN")
        attack = ~benign & d["label"].ne("UNMATCHED") & ~d["label"].str.contains("Attempted")
        metas.append(pd.DataFrame({
            "day": day, "label": d["label"], "alert": d["alert"], "eval": d["eval"], "benign": benign, "attack": attack,
            "hour": day + "|" + (d["t0"] // (3600 * NS)).astype(str),
            "unit": day + "|" + d["src_ip"] + "|" + (d["t0"] // (60 * NS)).astype(str)}))
        print(f"{day}: {len(d):,} flows, features {time.time() - t:.0f}s", flush=True)
    meta = pd.concat(metas, ignore_index=True)
    return meta.astype({c: "category" for c in ("day", "label", "hour", "unit")}), pd.concat(feats, ignore_index=True)


def columns(arm: str, X: pd.DataFrame) -> list[str]:
    if arm == "behaviour":
        return [c for c in X if not FT.is_suricata(c)]
    if arm == "suri_only":
        return [c for c in X if FT.is_suricata(c)]
    return list(X)


def training_rows(meta: pd.DataFrame, days: list[str], rng: np.random.Generator) -> np.ndarray:
    m = meta[meta["day"].isin(days)]
    benign = m.index[m["benign"]].to_numpy()
    rows = [benign if len(benign) <= MAX_BENIGN else rng.choice(benign, MAX_BENIGN, replace=False)]
    for _, g in m[m["attack"]].groupby(["day", "label"], observed=True):
        rows.append(g.index.to_numpy() if len(g) <= MAX_PER_LABEL else rng.choice(g.index, MAX_PER_LABEL, replace=False))
    return np.sort(np.concatenate(rows))


def fit(X: pd.DataFrame, y: np.ndarray, arm: str) -> HistGradientBoostingClassifier:
    if arm == "fusion_drop":
        X = X.copy()
        drop = np.random.default_rng(SEED).random(len(X)) < 0.5
        X.loc[drop, [c for c in X if FT.is_suricata(c)]] = 0.0
    w = np.where(y, (~y).sum() / y.sum(), 1.0)
    return HistGradientBoostingClassifier(
        max_iter=200, learning_rate=0.1, max_leaf_nodes=31, min_samples_leaf=100, l2_regularization=1.0,
        early_stopping=False, random_state=SEED).fit(X, y, sample_weight=w)


def fit_with_threshold(meta, X, days, arm, extra=None):
    rows = training_rows(meta, days, np.random.default_rng(SEED))
    Xt = X.loc[rows, columns(arm, X)].reset_index(drop=True)
    y = meta["attack"].to_numpy()[rows]
    groups = meta["hour"].cat.codes.to_numpy()[rows].astype(int)
    if extra is not None:
        m, Xs = extra
        Xt = pd.concat([Xt, Xs[list(Xt)]], ignore_index=True)
        y = np.concatenate([y, m["attack"].to_numpy()])
        groups = np.concatenate([groups, groups.max() + 1 + m["chunk"].to_numpy()])
    oof = np.zeros(len(y))
    for tr, va in GroupKFold(min(4, len(np.unique(groups)))).split(Xt, y, groups):
        if y[tr].any():
            oof[va] = fit(Xt.iloc[tr], y[tr], arm).predict_proba(Xt.iloc[va])[:, 1]
    thr = max(0.5, float(np.quantile(oof[~y], BENIGN_Q)))
    return fit(Xt, y, arm), thr


def measure(m: pd.DataFrame, flag: np.ndarray, score: np.ndarray | None) -> tuple[dict, pd.DataFrame]:
    known = (m["benign"] | m["attack"]).to_numpy()
    d = m[known].assign(flag=flag[known])
    y = d["attack"].to_numpy()
    u = d.groupby("unit", observed=True).agg(attack=("attack", "any"), flag=("flag", "any"), hour=("hour", "first"))
    # An attack unit is caught only when one of its attack flows is flagged, not a benign one beside it.
    u["hit"] = d[d["attack"]].groupby("unit", observed=True)["flag"].any().reindex(u.index)
    ua, ub = u[u["attack"]], u[~u["attack"]]
    hours = d["hour"].nunique()
    r = {"flow_recall": d["flag"][y].mean(), "flow_fpr": d["flag"][~y].mean(), "flow_precision": y[d["flag"]].mean() if d["flag"].any() else np.nan,
         "unit_recall": ua["hit"].astype(bool).mean(), "unit_fpr": ub["flag"].mean(), "false_units_per_h": ub["flag"].sum() / hours,
         "attack_units": len(ua), "benign_units": len(ub)}
    if score is not None:
        r["roc_auc"], r["pr_auc"] = roc_auc_score(y, score[known]), average_precision_score(y, score[known])
    per = d[d["attack"]].groupby("label", observed=True)["flag"].agg(flows="size", recall="mean")
    return r, per.reset_index()


def evaluate(name, meta, X, train_days, test_days, out):
    te = (meta["day"].isin(test_days) & meta["eval"]).to_numpy()
    m = meta[te]
    flags, results = {"suricata": m["alert"].to_numpy()}, []
    scores = {"suricata": None}
    for arm in ML_ARMS:
        t = time.time()
        model, thr = fit_with_threshold(meta, X, train_days, arm)
        s = model.predict_proba(X.loc[te, columns(arm, X)])[:, 1]
        flags[arm], scores[arm] = s >= thr, s
        print(f"  {name} {arm}: threshold {thr:.4f}, {time.time() - t:.0f}s", flush=True)
    for arm in CANDIDATES:
        flags[f"suricata_or_{arm}"], scores[f"suricata_or_{arm}"] = flags["suricata"] | flags[arm], None
    a = m[["unit", "hour"]].astype(str).assign(split=name, **flags)[m["attack"].to_numpy()]
    out["units"].append(a.groupby(["split", "hour", "unit"])[list(flags)].any().reset_index())
    for arm, f in flags.items():
        r, per = measure(m, f, scores[arm])
        results.append({"split": name, "arm": arm, **r})
        out["per_label"].append(per.assign(split=name, arm=arm))
    out["metrics"] += results
    print(pd.DataFrame(results).drop(columns="split").to_string(index=False, float_format=lambda v: f"{v:.4f}"), flush=True)


def bootstrap(units: pd.DataFrame, base: str = "suricata", draws: int = 2000) -> dict:
    """95% CI of the unit-recall gain over `base`; whole capture hours are resampled."""
    r = np.random.default_rng(SEED)
    res = {}
    for arm in [c for c in units if c not in ("split", "hour", "unit", base)]:
        g = units.assign(d=units[arm].astype(int) - units[base].astype(int)).groupby("hour")["d"].agg(["sum", "size"]).to_numpy()
        w = g[r.integers(0, len(g), (draws, len(g)))].sum(axis=1)
        res[arm] = {"gain": g[:, 0].sum() / g[:, 1].sum(), "ci95": np.quantile(w[:, 0] / w[:, 1], [.025, .975]).tolist()}
    return res


def synthetic_rows(path: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    import synth
    d = pd.read_parquet(path, columns=synth.COLS[:-1] + ["suri"], filters=[("day", "==", "2017-monday"), ("label", "==", "BENIGN")])
    return synth.training_set(d.rename(columns={"suri": "alert"}).reset_index(drop=True))


def export(meta, X, arm: str, path: Path, extra=None) -> dict:
    model, thr = fit_with_threshold(meta, X, ["2017-monday"] + DAYS17, arm, extra)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "threshold": thr, "columns": columns(arm, X), "arm": arm,
                 "sklearn": sklearn.__version__, "trained_on": "CIC-IDS2017 Mon-Fri" + (" + synth.py" if extra is not None else "")}, path, compress=3)
    print(f"model: {path} ({arm}) {path.stat().st_size / 1e6:.1f} MB, threshold {thr:.4f}")
    return {"selected": arm, "threshold": thr, "sklearn": sklearn.__version__, "features": columns(arm, X)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("flows", type=Path, help="labelled Suricata flow table (flows_scored.parquet)")
    ap.add_argument("--results", type=Path, help="where the evaluation is written; required unless --export-only")
    ap.add_argument("--model", type=Path, required=True)
    ap.add_argument("--export-only", choices=CANDIDATES, metavar="ARM", help=f"skip the evaluation and train ARM ({', '.join(CANDIDATES)}) for export")
    ap.add_argument("--synthetic", action="store_true", help="add the flows of synth.py to the training rows; needs --export-only behaviour")
    a = ap.parse_args()
    if a.synthetic and a.export_only != "behaviour":
        ap.error("--synthetic needs --export-only behaviour")
    if not a.export_only and a.results is None:
        ap.error("--results is required unless --export-only is given")
    extra = synthetic_rows(a.flows) if a.synthetic else None
    meta, X = load(a.flows)
    if a.export_only:
        export(meta, X, a.export_only, a.model, extra)
        return
    a.results.mkdir(parents=True, exist_ok=True)
    out = {"metrics": [], "per_label": [], "units": []}
    for day in DAYS17:
        evaluate(f"lodo:{day}", meta, X, ["2017-monday"] + [d for d in DAYS17 if d != day], [day], out)
    lodo = pd.DataFrame(out["metrics"]).groupby("arm")["unit_recall"].mean()
    chosen = max(CANDIDATES, key=lambda k: lodo[f"suricata_or_{k}"])
    gain = bootstrap(pd.concat(out["units"]))
    print("selected on 2017 leave-one-day-out:", chosen, lodo.round(4).to_dict(), flush=True)
    evaluate("2017->2018", meta, X, ["2017-monday"] + DAYS17, DAYS18, out)
    evaluate("2018->2017", meta, X, DAYS18, DAYS17, out)
    pd.DataFrame(out["metrics"]).to_csv(a.results / "metrics.csv", index=False)
    pd.concat(out["per_label"]).to_csv(a.results / "per_label.csv", index=False)

    info = export(meta, X, chosen, a.model)
    (a.results / "summary.json").write_text(json.dumps(
        {**info, "lodo_mean_unit_recall": lodo.to_dict(), "lodo_pooled_gain_over_suricata": gain}, indent=1))


if __name__ == "__main__":
    main()
