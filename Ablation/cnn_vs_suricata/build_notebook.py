"""Build notebook.ipynb (Kaggle): CNN (Moczkodan & Ragab 2026, arXiv 2606.11098) vs Suricata, same flows, same metrics.

Inputs on Kaggle:
  - dataset  ernie55ernie/improved-cicids2017-and-csecicids2018  (flow features + labels, Engelen et al. improved CSVs)
  - kernel   huudatnguyen/suricata-cicids2017-dos-hulk-portscan  (Suricata alerts matched to 2017 GT rows)
  - kernel   huudatnguyen/suricata-cse-cic-ids2018-dos-hulk        (Suricata alerts + victim GT for 2018)
"""
import json
from pathlib import Path

HERE = Path(__file__).parent
cells = []


def md(s):
    cells.append({"cell_type": "markdown", "id": f"c{len(cells):03d}", "metadata": {}, "source": s.strip("\n")})


def code(s):
    cells.append({"cell_type": "code", "id": f"c{len(cells):03d}", "metadata": {}, "execution_count": None,
                  "outputs": [], "source": s.strip("\n")})


md(r"""
# CNN vs. Suricata on CIC-IDS2017 and CSE-CIC-IDS2018: same flows, same metrics

**Question.** How does a supervised CNN flow classifier compare with the Suricata signature IDS evaluated in the
two companion notebooks, when both are scored on exactly the same ground-truth flows with exactly the same metric?

**CNN reference.** Z. Moczkodan, H. Ragab, *"Do Transformers Actually Help Intrusion Detection? A Temporal Sequence
Evaluation on CIC-IDS2017"*, arXiv:2606.11098 (2026). Its Table II specifies two CNN baselines, both reproduced here:

| Model | Architecture (paper, Table II) | Input |
|---|---|---|
| **Image-CNN** | Conv2D(32)–BN–MP–Conv2D(64)–BN–MP–Dense(128)–Drop(0.5) | one flow: 76 features, min-max scaled, zero-padded to 81, reshaped to a 9×9 image |
| **1D-CNN** | Conv1D(64)–BN–MP–Conv1D(128)–BN–GAP–Dense(64)–Drop(0.3) | the last T = 20 flows of the same five-tuple (T × F window), label = last flow |

Training (paper): Adam, LR 1e-3, batch 1024, cross-entropy, inverse-frequency class weights `N/(C·N_c)`, grad-clip
norm 1.0, early stopping on validation loss (patience 6), ReduceLROnPlateau (factor 0.5, patience 2, floor 1e-6),
≤ 30 epochs, validation split 0.15, seeds {2, 42, 123}, z-score fitted on the training data only (plus min-max for
the image encoder).

**Not stated in the paper, chosen here (and listed again in the caveats):** kernel size 3 (Conv1D) / 3×3 (Conv2D)
with "same" padding, ReLU activations, max-pool size 2. With these choices the parameter counts land within ~3 % of
the paper's 53.6k / 48.8k (printed below).

**Same metric as the Suricata notebooks.** Binary, flow level, exactly `eval_lib.evaluate`: positive = the target
label, negative = `BENIGN`, flows of every other label are excluded. TP/FN/FP/TN → recall, precision, F1, FPR.
Suricata's prediction for a flow = "at least one alert of the rule set was matched to this GT flow" (`any_alert`),
taken from the `alerts_labeled_*.parquet` files of the Suricata kernels, so nothing is re-run or re-matched.

| Task | Dataset / day | Target | Flow universe (identical for CNN and Suricata) |
|---|---|---|---|
| `2017_dos_hulk` | CIC-IDS2017 Wednesday | DoS Hulk | all GT flows of the day (whole network) |
| `2017_portscan` | CIC-IDS2017 Friday | Portscan | all GT flows of the day (whole network) |
| `2018_dos_hulk` | CSE-CIC-IDS2018 Fri 16-02 | DoS Hulk | victim-only GT exactly as evaluated by the 2018 Suricata kernel |

**Protocols** (the CNN needs labelled training data; Suricata does not):
1. `random` – stratified 80/20 split inside the task (the paper's headline protocol). Optimistic: neighbouring
   flows of the same attack land in train and test.
2. `group5t` – 80/20 split by five-tuple (the paper's leakage-free split): no conversation is on both sides.
3. `cross` – train on the whole DoS Hulk task of one dataset, test on the other (2017 → 2018 and 2018 → 2017).
   This is the deployment-like setting: Suricata's rules were never tuned on either dataset.

In every protocol Suricata is scored on the **same test flows** as the CNN.
""")

code(r"""
import os, glob, json, time, math, re, sys, gc, random
from pathlib import Path
import numpy as np, pandas as pd

T0 = time.time()
def lap(msg):
    print(f"[{time.time() - T0:7.0f}s] {msg}")

WORK = Path("/kaggle/working"); OUT = WORK / "results"; OUT.mkdir(parents=True, exist_ok=True)
SEEDS = [2, 42, 123]          # paper
RANDOM_SPLIT_SEED = 42        # the random 80/20 split is fixed; seeds vary init / shuffling (group split: also the partition)
T_WIN = 20                    # paper: T = 20
MAX_EPOCHS, PATIENCE, BATCH = 30, 6, 1024
VAL_FRAC, TEST_FRAC = 0.15, 0.20
QUICK = False                 # True: 1 seed, 3 epochs (smoke test)
if QUICK:
    SEEDS, MAX_EPOCHS = [42], 3
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 40)

def find_one(name, must_contain=None):
    hits = [h for h in glob.glob(f"/kaggle/input/**/{name}", recursive=True)
            if must_contain is None or must_contain in h]
    assert hits, f"{name} (containing {must_contain!r}) not found under /kaggle/input"
    return sorted(hits)[0]

def find_kernel_out(marker_file):
    hits = sorted(glob.glob(f"/kaggle/input/**/{marker_file}", recursive=True))
    assert hits, f"{marker_file} not found: attach the Suricata kernel as a kernel source"
    return Path(hits[0]).parent

R17 = find_kernel_out("alerts_labeled_wednesday.parquet")
R18 = find_kernel_out("alerts_labeled_friday-16-02-2018.parquet")
print("2017 Suricata output:", R17); print("2018 Suricata output:", R18)
import torch
DEV = "cpu"
if torch.cuda.is_available():
    try:
        (torch.ones(8, device="cuda") * 2).sum().item(); DEV = "cuda"
    except Exception as e:
        print("CUDA present but unusable, falling back to CPU:", str(e)[:200])
print("torch", torch.__version__, "device", DEV, torch.cuda.get_device_name(0) if DEV == "cuda" else "")
""")

md(r"""
## 1. Load the flow universes, their features, and Suricata's per-flow verdicts
`gt_idx` in the Suricata alert files indexes (2017) the rows of the day's CSV in file order (`eval_lib.load_gt`
reads the whole file) and (2018) the rows of the kernel's own `gt_victim_*.parquet`. The 2018 features are joined to
that parquet on the dataset's `id` column. Two checks guard the join: every matched alert's stored `gt_label` must
equal the label of row `gt_idx`, and the Suricata confusion counts recomputed here on the full universe must equal
the kernel's own `metrics_flow_level.csv`.
""")

code(r"""
def norm(c):
    return re.sub(r"[^a-z0-9]", "", str(c).lower())

NON_FEATURE = {"id", "flowid", "srcip", "sourceip", "srcport", "sourceport", "dstip", "destinationip", "dstport",
               "destinationport", "protocol", "timestamp", "label", "attemptedcategory"}

def col(header, *names):
    hits = [h for h in header if norm(h) in names]
    assert len(hits) == 1, f"column {names}: {hits}"
    return hits[0]

def load_2017(csv_name):
    path = find_one(csv_name, "CICIDS2017_improved")
    df = pd.read_csv(path, low_memory=False)          # whole file, file order == eval_lib.load_gt order == gt_idx
    print(f"{path}: {len(df):,} rows, {df.shape[1]} columns")
    return df

def load_2018(gt_parquet):
    gt = pd.read_parquet(gt_parquet)
    path = find_one("Friday-16-02-2018.csv", "CSECICIDS2018_improved")
    header = pd.read_csv(path, nrows=0).columns.tolist()
    idc = [h for h in header if norm(h) == "id"]
    sip, dip = col(header, "srcip", "sourceip"), col(header, "dstip", "destinationip")
    victim = pd.concat([gt["Src IP"], gt["Dst IP"]]).value_counts().index[0]
    parts, n, base = [], 0, 0
    for ch in pd.read_csv(path, chunksize=1_000_000, low_memory=False, dtype={sip: str, dip: str}):
        m = ch[sip].str.strip().eq(victim) | ch[dip].str.strip().eq(victim)
        v = ch[m].copy()
        if not idc:                                    # same fallback as feed_lib.load_gt_victim: arange over victim rows
            v["id"] = np.arange(base, base + len(v))
        base += len(v); n += len(ch); parts.append(v)
    raw = pd.concat(parts, ignore_index=True)
    idname = idc[0] if idc else "id"
    print(f"{path}: {n:,} rows, {len(raw):,} involve victim {victim}; id column: {idname!r}")
    raw = raw.drop_duplicates(subset=[idname]).set_index(idname)
    missing = ~gt["id"].isin(raw.index)
    assert not missing.any(), f"{int(missing.sum())} GT ids not found in the CSV"
    df = raw.loc[gt["id"].to_numpy()].reset_index()
    lab = df[col(df.columns, "label")].astype(str).str.strip()
    df[col(df.columns, "label")] = lab.where(lab.str.lower() != "benign", "BENIGN")
    assert (df[col(df.columns, "label")].to_numpy() == gt["label"].to_numpy()).all(), "2018 label mismatch after id join"
    return df

def is_extra(a):
    return a["is_extra"] if "is_extra" in a else pd.Series(False, index=a.index)

RULESETS = {
    "etopen_all": lambda a: ~a["is_local"] & ~is_extra(a),
    "etopen_no_engine": lambda a: ~a["is_local"] & ~a["is_engine"] & ~is_extra(a),
    "local_only": lambda a: a["is_local"],
    "etopen+local": lambda a: ~a["is_engine"] & ~is_extra(a),
    "etopen_scan_enabled": lambda a: ~a["is_local"] & ~a["is_engine"],
}

def suricata_verdicts(alerts, n_rows, labels):
    a = alerts.dropna(subset=["gt_idx"])
    gi = a["gt_idx"].astype("int64").to_numpy()
    assert gi.max() < n_rows, "gt_idx out of range"
    ok = (labels[gi] == a["gt_label"].to_numpy()).mean()
    assert ok == 1.0, f"only {ok:.4%} of matched alerts agree with the GT label at gt_idx"
    out = {}
    for rs, f in RULESETS.items():
        if rs == "etopen_scan_enabled" and "is_extra" not in alerts:
            continue
        det = np.zeros(n_rows, bool); det[a.loc[f(a), "gt_idx"].astype("int64").to_numpy()] = True
        out[rs] = det
    return out

TASKS = {}
for task, loader, alerts_path, target, metrics_path, day in [
        ("2017_dos_hulk", lambda: load_2017("wednesday.csv"), R17 / "alerts_labeled_wednesday.parquet", "DoS Hulk",
         R17 / "metrics_flow_level.csv", "wednesday"),
        ("2017_portscan", lambda: load_2017("friday.csv"), R17 / "alerts_labeled_friday.parquet", "Portscan",
         R17 / "metrics_flow_level.csv", "friday"),
        ("2018_dos_hulk", lambda: load_2018(R18 / "gt_victim_friday-16-02-2018.parquet"),
         R18 / "alerts_labeled_friday-16-02-2018.parquet", "DoS Hulk", R18 / "metrics_flow_level.csv", None)]:
    df = loader()
    labc = col(df.columns, "label")
    labels = df[labc].astype(str).to_numpy()
    assert target in set(labels), f"{target} not in {task} labels"
    al = pd.read_parquet(alerts_path)
    TASKS[task] = dict(df=df, labels=labels, target=target, suri=suricata_verdicts(al, len(df), labels),
                       metrics_path=metrics_path, day=day)
    vc = pd.Series(labels).value_counts()
    print(f"{task}: {len(df):,} flows; {target} {vc.get(target, 0):,}, BENIGN {vc.get('BENIGN', 0):,}, "
          f"other labels (excluded) {len(df) - vc.get(target, 0) - vc.get('BENIGN', 0):,}; alerts {len(al):,}")
    del al; gc.collect()
lap("loaded")
""")

md(r"""
### Metric (identical to `eval_lib.evaluate`) and the consistency check against the Suricata kernels
""")

code(r"""
def confusion(pred, labels, target):
    pos, neg = labels == target, labels == "BENIGN"
    tp = int((pos & pred).sum()); fn = int((pos & ~pred).sum()); fp = int((neg & pred).sum()); tn = int((neg & ~pred).sum())
    prec = tp / (tp + fp) if tp + fp else float("nan"); rec = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * prec * rec / (prec + rec) if tp else 0.0
    return dict(TP=tp, FN=fn, FP=fp, TN=tn, recall=rec, precision=prec, f1=f1, fpr=fp / (fp + tn) if fp + tn else float("nan"))

checks = []
for task, T in TASKS.items():
    ref = pd.read_csv(T["metrics_path"])
    ref = ref[(ref["mode"] == "any_alert") & (ref["target"] == T["target"])]
    if T["day"] is not None and "day" in ref:
        ref = ref[ref["day"] == T["day"]]
    for rs, det in T["suri"].items():
        mine = confusion(det, T["labels"], T["target"])
        r = ref[ref["ruleset"] == rs]
        if len(r) != 1:
            continue
        r = r.iloc[0]
        same = all(int(r[k]) == mine[k] for k in ("TP", "FN", "FP", "TN"))
        checks.append(dict(task=task, ruleset=rs, kernel=f"{int(r.TP)}/{int(r.FN)}/{int(r.FP)}/{int(r.TN)}",
                           here=f"{mine['TP']}/{mine['FN']}/{mine['FP']}/{mine['TN']}", identical=same))
CHECKS = pd.DataFrame(checks); display(CHECKS)
assert len(CHECKS) and CHECKS["identical"].all(), "Suricata confusion recomputed here differs from the kernel output"
""")

md(r"""
## 2. Features
76 numeric CICFlowMeter features in the paper: everything except identifiers, the five-tuple, the timestamp and the
label (Table I). The improved CSVs carry a few extra columns (e.g. `Attempted Category`), which are dropped too. The
feature set is the intersection over the three tasks (needed for the cross-dataset protocol). The paper removes rows
with ±∞; removing GT rows here would change the flow universe Suricata is scored on, so ±∞/NaN are set to 0 instead
(counts printed).
""")

code(r"""
feat_sets = []
for T in TASKS.values():
    f = [c for c in T["df"].columns if norm(c) not in NON_FEATURE]
    feat_sets.append({norm(c): c for c in f})
common = [k for k in feat_sets[0] if all(k in s for s in feat_sets[1:])]
print(f"feature columns per task: {[len(s) for s in feat_sets]}; common: {len(common)}")
for task, T in TASKS.items():
    names = {norm(c): c for c in T["df"].columns}
    X = np.array(T["df"][[names[k] for k in common]].apply(pd.to_numeric, errors="coerce").to_numpy(np.float64), copy=True)
    bad = ~np.isfinite(X)
    X[bad] = 0.0
    T["X"] = X.astype(np.float32)
    print(f"{task}: X {T['X'].shape}, non-finite values set to 0: {int(bad.sum()):,} in {int(bad.any(1).sum()):,} rows")
F_DIM = len(common)
print("features:", [feat_sets[0][k] for k in common])
""")

md(r"""
## 3. Five-tuple windows for the 1D-CNN
Flows are grouped by the directional five-tuple (src IP, dst IP, src port, dst port, protocol) and sorted by
timestamp. **Every** flow is scored (Suricata is scored on every flow), so each flow gets the window of its own
five-tuple that *ends* at it: the previous T−1 flows plus itself. Shorter histories are left-padded by repeating the
oldest flow. The paper instead pads by repeating the last flow, skips single-flow conversations and caps a
five-tuple at 50 windows; those choices would leave flows unscored. Windows are stored as index arrays (N × T) and
gathered per batch.
""")

code(r"""
def five_tuple_windows(df, T=T_WIN):
    c = df.columns
    key = (df[col(c, "srcip", "sourceip")].astype(str).str.strip() + "|" + df[col(c, "dstip", "destinationip")].astype(str).str.strip()
           + "|" + df[col(c, "srcport", "sourceport")].astype(str) + "|" + df[col(c, "dstport", "destinationport")].astype(str)
           + "|" + df[col(c, "protocol")].astype(str))
    ts = pd.to_datetime(df[col(c, "timestamp")], errors="coerce", format="mixed")
    order = np.lexsort((ts.to_numpy().astype("datetime64[ns]").astype("int64"), pd.factorize(key)[0]))
    g = pd.factorize(key)[0][order]
    first = np.r_[0, np.flatnonzero(np.diff(g)) + 1]
    start_of = np.repeat(first, np.diff(np.r_[first, len(g)]))      # sorted position of each flow's group start
    j = np.arange(len(g))
    pos = j[:, None] - (T - 1 - np.arange(T))[None, :]
    pos = np.maximum(pos, start_of[:, None])
    win_sorted = order[pos]                                          # N x T, rows in sorted order
    win = np.empty_like(win_sorted); win[order] = win_sorted         # row i = window ending at flow i
    hist = np.minimum(j - start_of + 1, T); hist_by_row = np.empty_like(hist); hist_by_row[order] = hist
    return win.astype(np.int64), key.to_numpy(), hist_by_row

for task, T in TASKS.items():
    T["win"], T["key"], hist = five_tuple_windows(T["df"])
    assert (T["win"][:, -1] == np.arange(len(T["win"]))).all()
    lab = T["labels"]
    for l in (T["target"], "BENIGN"):
        h = hist[lab == l]
        print(f"{task} {l}: flows with a real history of >=2 flows {np.mean(h >= 2):.1%}, full T={T_WIN} {np.mean(h >= T_WIN):.1%}")
lap("windows")
""")

md(r"""
## 4. Models (PyTorch reproduction of the paper's Table II) and training loop
""")

code(r"""
import torch.nn as nn
IMG = math.ceil(math.sqrt(F_DIM))

class ImageCNN(nn.Module):
    def __init__(self, f=F_DIM, side=IMG):
        super().__init__(); self.f, self.side = f, side
        self.body = nn.Sequential(
            nn.Conv2d(1, 32, 3, padding=1), nn.BatchNorm2d(32), nn.ReLU(), nn.MaxPool2d(2),
            nn.Conv2d(32, 64, 3, padding=1), nn.BatchNorm2d(64), nn.ReLU(), nn.MaxPool2d(2), nn.Flatten())
        n = self.body(torch.zeros(1, 1, side, side)).shape[1]
        self.head = nn.Sequential(nn.Linear(n, 128), nn.ReLU(), nn.Dropout(0.5), nn.Linear(128, 2))
    def forward(self, x):                      # x: (B, F) min-max scaled
        x = nn.functional.pad(x, (0, self.side * self.side - self.f)).view(-1, 1, self.side, self.side)
        return self.head(self.body(x))

class Conv1DTime(nn.Module):
    def __init__(self, f=F_DIM):
        super().__init__()
        self.body = nn.Sequential(
            nn.Conv1d(f, 64, 3, padding=1), nn.BatchNorm1d(64), nn.ReLU(), nn.MaxPool1d(2),
            nn.Conv1d(64, 128, 3, padding=1), nn.BatchNorm1d(128), nn.ReLU(), nn.AdaptiveAvgPool1d(1), nn.Flatten())
        self.head = nn.Sequential(nn.Linear(128, 64), nn.ReLU(), nn.Dropout(0.3), nn.Linear(64, 2))
    def forward(self, x):                      # x: (B, T, F) z-scored
        return self.head(self.body(x.transpose(1, 2)))

MODELS = {"Image-CNN": ImageCNN, "1D-CNN": Conv1DTime}
for name, cls in MODELS.items():
    print(f"{name}: {sum(p.numel() for p in cls().parameters()):,} parameters "
          f"(paper: {'53.6k' if name == 'Image-CNN' else '48.8k'}; paper's output layer has 13 classes, here 2)")

def set_seed(s):
    random.seed(s); np.random.seed(s); torch.manual_seed(s); torch.cuda.manual_seed_all(s)

class Scaler:
    # z-score fitted on training rows; the image encoder additionally min-max scales (also fitted on training rows)
    def __init__(self, X):
        self.mu, self.sd = X.mean(0), X.std(0)
        self.sd[self.sd == 0] = 1.0
        Z = (X - self.mu) / self.sd
        self.lo, self.hi = Z.min(0), Z.max(0)
        self.rng = np.where(self.hi > self.lo, self.hi - self.lo, 1.0)
    def z(self, X):
        return ((X - self.mu) / self.sd).astype(np.float32)
    def mm(self, X):
        return ((self.z(X) - self.lo) / self.rng).astype(np.float32)

def batches(rows, X_dev, win_dev, model_name, bs, shuffle, gen=None):
    idx = torch.as_tensor(rows, device=X_dev.device)
    if shuffle:
        idx = idx[torch.randperm(len(idx), device="cpu", generator=gen).to(X_dev.device)]
    for i in range(0, len(idx), bs):
        b = idx[i:i + bs]
        yield b, (X_dev[b] if model_name == "Image-CNN" else X_dev[win_dev[b]])

def train_predict(model_name, seed, Xtr_all, ytr_all, tr_rows, va_rows, win_tr, Xte_all, win_te, te_rows):
    # Xtr_all/Xte_all: full (scaled) feature matrices of the source/target task; *_rows index into them.
    set_seed(seed)
    model = MODELS[model_name]().to(DEV)
    Xtr = torch.as_tensor(Xtr_all, device=DEV); Wtr = torch.as_tensor(win_tr, device=DEV)
    ytr = torch.as_tensor(ytr_all, device=DEV)
    n_c = np.bincount(ytr_all[tr_rows], minlength=2).astype(np.float64)
    w = torch.as_tensor(n_c.sum() / (2 * np.maximum(n_c, 1)), dtype=torch.float32, device=DEV)
    loss_fn = nn.CrossEntropyLoss(weight=w)
    opt = torch.optim.Adam(model.parameters(), lr=1e-3)
    sched = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, factor=0.5, patience=2, min_lr=1e-6)
    gen = torch.Generator().manual_seed(seed)
    best, best_state, bad, hist = float("inf"), None, 0, []
    for ep in range(MAX_EPOCHS):
        model.train(); tl, tn = 0.0, 0
        for b, xb in batches(tr_rows, Xtr, Wtr, model_name, BATCH, True, gen):
            opt.zero_grad(set_to_none=True)
            loss = loss_fn(model(xb), ytr[b]); loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0); opt.step()
            tl += loss.item() * len(b); tn += len(b)
        model.eval(); vl, vn = 0.0, 0
        with torch.no_grad():
            for b, xb in batches(va_rows, Xtr, Wtr, model_name, 8192, False):
                vl += loss_fn(model(xb), ytr[b]).item() * len(b); vn += len(b)
        vl /= vn; sched.step(vl); hist.append((ep, tl / tn, vl))
        if vl < best - 1e-6:
            best, bad = vl, 0; best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
        else:
            bad += 1
            if bad >= PATIENCE:
                break
    model.load_state_dict(best_state); model.eval()
    Xte = torch.as_tensor(Xte_all, device=DEV); Wte = torch.as_tensor(win_te, device=DEV)
    pred = np.zeros(len(Xte_all), bool)
    with torch.no_grad():
        for b, xb in batches(te_rows, Xte, Wte, model_name, 8192, False):
            pred[b.cpu().numpy()] = model(xb).argmax(1).cpu().numpy() == 1
    del Xtr, Wtr, Xte, Wte, model
    if DEV == "cuda": torch.cuda.empty_cache()
    return pred, hist
""")

md(r"""
## 5. Run every protocol: CNN (3 seeds × 2 models) and Suricata on the same test flows
Only `target` and `BENIGN` flows are used to train the CNN (binary, like the metric). The test set also contains only
those two labels, which is exactly the set of flows `eval_lib.evaluate` counts.
""")

code(r"""
def split_random(labels_tb, seed):
    rng = np.random.default_rng(seed); te = np.zeros(len(labels_tb), bool)
    for l in np.unique(labels_tb):
        i = np.flatnonzero(labels_tb == l); rng.shuffle(i); te[i[:int(round(TEST_FRAC * len(i)))]] = True
    return te

def split_group(keys, seed):
    u, inv = np.unique(keys, return_inverse=True)
    rng = np.random.default_rng(seed); te_groups = rng.random(len(u)) < TEST_FRAC
    return te_groups[inv]

def val_split(rows, y, seed):
    rng = np.random.default_rng(seed + 1000); va = np.zeros(len(rows), bool)
    for c in (0, 1):
        i = np.flatnonzero(y[rows] == c); rng.shuffle(i); va[i[:int(round(VAL_FRAC * len(i)))]] = True
    return rows[~va], rows[va]

RUNS = []
def record(task, protocol, train_on, system, model, seed, pred, labels, target, n_test, epochs=None):
    RUNS.append(dict(task=task, protocol=protocol, train_on=train_on, system=system, model=model, seed=seed,
                     n_test=n_test, epochs=epochs, **confusion(pred, labels, target)))

def run_case(task, protocol, src, tgt, tr_mask_src, te_mask_tgt, seed):
    S, T = TASKS[src], TASKS[tgt]
    y_src = (S["labels"] == S["target"]).astype(np.int64)
    tb_src = np.isin(S["labels"], [S["target"], "BENIGN"]); tb_tgt = np.isin(T["labels"], [T["target"], "BENIGN"])
    tr_rows = np.flatnonzero(tr_mask_src & tb_src); te_rows = np.flatnonzero(te_mask_tgt & tb_tgt)
    tr_rows, va_rows = val_split(tr_rows, y_src, seed)
    sc = Scaler(S["X"][tr_rows])
    lab_te = np.where(te_mask_tgt, T["labels"], "__excluded__")       # flows outside the test set are not counted
    for model_name in MODELS:
        Xs = sc.mm(S["X"]) if model_name == "Image-CNN" else sc.z(S["X"])
        Xt = Xs if src == tgt else (sc.mm(T["X"]) if model_name == "Image-CNN" else sc.z(T["X"]))
        t = time.time()
        pred, hist = train_predict(model_name, seed, Xs, y_src, tr_rows, va_rows, S["win"], Xt, T["win"], te_rows)
        record(tgt, protocol, src, "CNN", model_name, seed, pred, lab_te, T["target"], len(te_rows), len(hist))
        r = RUNS[-1]
        lap(f"{tgt:14s} {protocol:8s} train={src:14s} {model_name:9s} seed={seed:3d}: F1 {r['f1']:.4f} recall {r['recall']:.4f} "
            f"FPR {r['fpr']:.2e} ({len(hist)} epochs, {time.time() - t:.0f}s)")
        del Xs, Xt; gc.collect()
    for rs, det in T["suri"].items():
        record(tgt, protocol, src, "Suricata", rs, seed, det, lab_te, T["target"], len(te_rows))

for task, T in TASKS.items():                                         # Suricata on the full universe (reference)
    for rs, det in T["suri"].items():
        record(task, "full", "-", "Suricata", rs, 0, det, T["labels"], T["target"], int(np.isin(T["labels"], [T["target"], "BENIGN"]).sum()))

for task, T in TASKS.items():
    te_rand = split_random(T["labels"], RANDOM_SPLIT_SEED)
    for seed in SEEDS:
        run_case(task, "random", task, task, ~te_rand, te_rand, seed)
        te_g = split_group(T["key"], seed)
        run_case(task, "group5t", task, task, ~te_g, te_g, seed)
    pd.DataFrame(RUNS).to_csv(OUT / "runs.csv", index=False)

for src, tgt in [("2017_dos_hulk", "2018_dos_hulk"), ("2018_dos_hulk", "2017_dos_hulk")]:
    for seed in SEEDS:
        run_case(tgt, "cross", src, tgt, np.ones(len(TASKS[src]["labels"]), bool), np.ones(len(TASKS[tgt]["labels"]), bool), seed)
    pd.DataFrame(RUNS).to_csv(OUT / "runs.csv", index=False)
RUNS_DF = pd.DataFrame(RUNS); RUNS_DF.to_csv(OUT / "runs.csv", index=False)
lap("all runs done")
""")

md(r"""
## 6. Comparison table (mean ± std over seeds; Suricata is deterministic, its spread comes only from the test set)
""")

code(r"""
R = RUNS_DF[RUNS_DF.protocol != "full"]
agg = (R.groupby(["task", "protocol", "train_on", "system", "model"], sort=False)
         .agg(n_test=("n_test", "mean"), recall=("recall", "mean"), recall_sd=("recall", "std"),
              precision=("precision", "mean"), precision_sd=("precision", "std"),
              f1=("f1", "mean"), f1_sd=("f1", "std"), fpr=("fpr", "mean"), fpr_sd=("fpr", "std"),
              TP=("TP", "mean"), FN=("FN", "mean"), FP=("FP", "mean"), TN=("TN", "mean")).reset_index())
agg.to_csv(OUT / "comparison_summary.csv", index=False)

def pm(m, s, fmt="{:.4f}"):
    return fmt.format(m) if not np.isfinite(s) or s == 0 else f"{fmt.format(m)} ± {fmt.format(s)}"

show = agg[(agg.system == "CNN") | agg.model.isin(["local_only", "etopen+local", "etopen_all", "etopen_no_engine"])].copy()
show["Recall"] = [pm(a, b) for a, b in zip(show.recall, show.recall_sd)]
show["Precision"] = [pm(a, b) for a, b in zip(show.precision, show.precision_sd)]
show["F1"] = [pm(a, b) for a, b in zip(show.f1, show.f1_sd)]
show["FPR"] = [pm(a, b, "{:.2e}") for a, b in zip(show.fpr, show.fpr_sd)]
TABLE = show[["task", "protocol", "train_on", "system", "model", "n_test", "Recall", "Precision", "F1", "FPR"]]
TABLE.to_csv(OUT / "comparison_table.csv", index=False)
with pd.option_context("display.max_rows", 200):
    display(TABLE)
try:
    (OUT / "comparison_table.md").write_text(TABLE.to_markdown(index=False))
except ImportError:
    pass
print("\nSuricata on the FULL universe (reference, = kernel outputs):")
display(RUNS_DF[RUNS_DF.protocol == "full"][["task", "model", "TP", "FN", "FP", "TN", "recall", "precision", "f1", "fpr"]].round(4))
""")

code(r"""
import matplotlib.pyplot as plt
cases = list(agg[["task", "protocol", "train_on"]].drop_duplicates().itertuples(index=False, name=None))
systems = [("CNN", "Image-CNN"), ("CNN", "1D-CNN"), ("Suricata", "local_only"), ("Suricata", "etopen+local"), ("Suricata", "etopen_all")]
colors = ["#2563eb", "#7c3aed", "#dc2626", "#f97316", "#16a34a"]
fig, axes = plt.subplots(2, 1, figsize=(15, 8), sharex=True)
x = np.arange(len(cases)); w = 0.16
for k, (sys_, mod) in enumerate(systems):
    sub = agg[(agg.system == sys_) & (agg.model == mod)].set_index(["task", "protocol", "train_on"]).reindex(cases)
    axes[0].bar(x + (k - 2) * w, sub.f1.fillna(0), w, yerr=sub.f1_sd.fillna(0), label=f"{sys_}: {mod}", color=colors[k])
    axes[1].bar(x + (k - 2) * w, sub.fpr.fillna(0), w, yerr=sub.fpr_sd.fillna(0), color=colors[k])
axes[0].set_ylabel("F1"); axes[0].set_ylim(0, 1.05); axes[0].legend(fontsize=8, ncol=5, loc="lower center")
axes[1].set_ylabel("FPR (log)"); axes[1].set_yscale("symlog", linthresh=1e-5)
axes[1].set_xticks(x); axes[1].set_xticklabels([f"{t}\n{p}" + (f"\n(train {s})" if p == "cross" else "") for t, p, s in cases], fontsize=8)
plt.suptitle("CNN (Moczkodan & Ragab 2026) vs Suricata, same test flows, flow-level any_alert metric")
plt.tight_layout(); plt.savefig(OUT / "comparison.png", dpi=120); plt.show()
""")

code(r"""
summary = {"paper": "Moczkodan & Ragab, arXiv:2606.11098 (2026)", "seeds": SEEDS, "T": T_WIN, "features": F_DIM,
           "device": DEV, "max_epochs": MAX_EPOCHS, "quick": QUICK,
           "suricata_consistency_checks": CHECKS.to_dict("records"), "runtime_s": round(time.time() - T0)}
(OUT / "summary.json").write_text(json.dumps(summary, indent=2, default=str))
lap("saved")
""")

md(r"""
## Caveats
- **Different information, same scoring.** The CNN sees CICFlowMeter features of the *finished* flow and is trained on
  labels from the same dataset (except in `cross`). Suricata inspects raw packets with rules written without these
  labels. The metric and the flow set are identical; the information available is not.
- **`random` is optimistic** (paper's own finding): flows of one attack burst sit on both sides of the split.
  `group5t` removes shared conversations, but for DoS Hulk almost every flow has its own source port, so its five-tuple
  history is usually a single flow and the 1D-CNN window degenerates to that flow repeated (shares printed in §3).
- **`cross` is the deployment-like test.** A model trained on 2017 HULK traffic meets 2018 HULK traffic generated
  from another network (AWS), another capture method and another tool configuration.
- **2018 scope.** As in the Suricata kernel, only the victim's flows are evaluated, so FPR there is the FPR on the
  victim's benign traffic, while 2017 FPR is over the whole network.
- **Reproduction choices not in the paper:** kernel size 3 / 3×3 with same padding, ReLU, pool size 2, binary output
  (the paper is 13-class), ±∞ set to 0 instead of dropping rows, left-padding of five-tuple windows by repeating the
  oldest flow, no five-tuple window cap, min-max range fitted on train and not clipped at test, threshold = argmax.
""")

nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                                   "language_info": {"name": "python"}}, "nbformat": 4, "nbformat_minor": 5}
(HERE / "notebook.ipynb").write_text(json.dumps(nb, indent=1))
print(f"wrote {HERE / 'notebook.ipynb'}: {len(cells)} cells")
