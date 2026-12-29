import csv
from pathlib import Path

folder = Path(__file__).resolve().parent
with (folder / "ngfw_alerts.txt").open(encoding="utf-8-sig") as f:
    alerts = {line.strip() for line in f if line.strip()}

tp = fp = tn = fn = 0
with (folder / "ground_truth_v2.csv").open(encoding="utf-8-sig", newline="") as f:
    for row in csv.DictReader(f):
        gt = int(row["ground_truth"])
        pred = 1 if row["window_start_utc"] in alerts else 0
        if gt == 1 and pred == 1:
            tp += 1
            status = "TP"
        elif gt == 0 and pred == 1:
            fp += 1
            status = "FP"
        elif gt == 0 and pred == 0:
            tn += 1
            status = "TN"
        elif gt == 1 and pred == 0:
            fn += 1
            status = "FN"
        else:
            raise ValueError(f"Invalid ground_truth in window {row['window_id']}")
        print(f"W{row['window_id']:>2} | {row['window_start_utc']} | {row['scenario']:20s} | GT={gt} Pred={pred} -> {status}")

total = tp + fp + tn + fn
acc = (tp + tn) / total if total else 0
prec = tp / (tp + fp) if (tp + fp) else 0
rec = tp / (tp + fn) if (tp + fn) else 0
f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0
fpr = fp / (fp + tn) if (fp + tn) else 0

print("-" * 65)
print("Confusion Matrix")
print("Ground truth     | Pred ATTACK | Pred BENIGN")
print(f"ATTACK           | TP {tp:>8} | FN {fn:>8}")
print(f"BENIGN           | FP {fp:>8} | TN {tn:>8}")
print("-" * 65)
print(f"TP={tp}  FP={fp}  TN={tn}  FN={fn}  (Total={total})")
print(f"Accuracy : {acc:.4f} ({acc*100:.2f}%)")
print(f"Precision: {prec:.4f} ({prec*100:.2f}%)")
print(f"Recall   : {rec:.4f} ({rec*100:.2f}%)")
print(f"F1-Score : {f1:.4f} ({f1*100:.2f}%)")
print(f"FPR      : {fpr:.4f} ({fpr*100:.2f}%)")
