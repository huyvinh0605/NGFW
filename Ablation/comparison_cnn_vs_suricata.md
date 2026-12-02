# CNN (Moczkodan & Ragab 2026) vs Suricata: same test flows, same flow-level metric

Kaggle kernel `huudatnguyen/cnn-vs-suricata-cicids2017-cse-cic-ids2018` (v1, GPU, 53 min). Full table:
`cnn_vs_suricata/kaggle_output_v1/results/comparison_table.md`; per-run rows: `runs.csv`.
CNN = mean over seeds {2, 42, 123}. Suricata = `any_alert`, scored on the same test flows. Recomputed Suricata
confusion counts on the full universe match the kernel outputs (15/15 identical).

Metric: positive = target label, negative = BENIGN, other labels excluded (identical to `eval_lib.evaluate`).

## F1

| Task | Protocol | Image-CNN | 1D-CNN | Suricata local_only | Suricata etopen+local | Suricata etopen_all |
|---|---|---|---|---|---|---|
| 2017 DoS Hulk | random 80/20 | 0.9999 | 1.0000 | 0.9952 | 0.9922 | 0.0257 |
| 2017 DoS Hulk | group by 5-tuple | 1.0000 | 1.0000 | 0.9951 | 0.9926 | 0.0264 |
| 2017 PortScan | random 80/20 | 0.9998 | 0.9998 | 0.9873 | 0.9856 | 0.0021 |
| 2017 PortScan | group by 5-tuple | 0.9997 | 0.9998 | 0.9865 | 0.9844 | 0.0023 |
| 2018 DoS Hulk | random 80/20 | 1.0000 | 1.0000 | 0.9998 | 0.9998 | 0.0000 |
| 2018 DoS Hulk | group by 5-tuple | 1.0000 | 1.0000 | 0.9999 | 0.9998 | 0.0000 |
| **2018 DoS Hulk** | **cross (train 2017)** | **0.0000** | **0.0000** | **0.9998** | 0.9998 | 0.0000 |
| **2017 DoS Hulk** | **cross (train 2018)** | **0.0454 ± 0.079** | **0.0002** | **0.9951** | 0.9923 | 0.0260 |

## FPR

| Task | Protocol | Image-CNN | 1D-CNN | Suricata local_only | Suricata etopen+local |
|---|---|---|---|---|---|
| 2017 DoS Hulk | random | 6.3e-05 | 3.7e-05 | 2.7e-04 | 3.2e-03 |
| 2017 DoS Hulk | group5t | 3.1e-05 | 5.2e-06 | 2.3e-04 | 2.7e-03 |
| 2017 PortScan | random | 1.1e-04 | 1.0e-04 | 3.4e-03 | 5.4e-03 |
| 2017 PortScan | group5t | 1.1e-04 | 5.2e-05 | 4.0e-03 | 6.5e-03 |
| 2018 DoS Hulk (victim-only) | random | 6.2e-03 | 0 | 5.9e-02 | 8.7e-02 |
| 2018 DoS Hulk (victim-only) | group5t | 3.2e-03 | 1.0e-03 | 5.9e-02 | 8.3e-02 |
| 2018 DoS Hulk | cross | 0 | 1.2e-03 | 5.7e-02 | 7.8e-02 |
| 2017 DoS Hulk | cross | 2.9e-02 | 3.5e-02 | 2.4e-04 | 3.0e-03 |

## Takeaways
1. **Within one dataset the CNN is near-perfect** (F1 ≥ 0.9997, FPR ≤ 1e-4 on 2017), and it beats the local
   Suricata rules on both F1 and FPR. The leakage-free five-tuple split changes almost nothing, because HULK and
   PortScan flows are trivially separable from benign traffic in CICFlowMeter feature space.
2. **Across datasets the CNN collapses** (F1 ≈ 0 in both directions, all 3 seeds). A model trained on 2017 HULK
   labels none of the 1.8 M 2018 HULK flows as attack, and vice versa. The 6 generic Suricata rate rules, written
   without any labels, keep F1 0.995 to 0.9998 on both datasets.
3. **ET Open alone detects neither attack** in any protocol (F1 ≤ 0.026).
4. Accuracy within a dataset is therefore not evidence of deployable detection: what the CNN learns is the
   dataset-specific traffic shape (tool configuration, network, capture), not "HULK".

## Caveats
- The improved CSVs have 81 numeric features (the paper uses 76 from the original CICFlowMeter). 81 = 9×9, so the image needs no padding.
- 2018 negatives: only 1,607 benign victim flows (≈320 per test split), so the 2018 FPR is coarse.
- 1D-CNN windows: in 2017 DoS Hulk only 0.3 % of flows have a five-tuple history of 2 or more flows, so the temporal
  window is mostly one flow repeated (the paper's own setting groups by five-tuple, too).
- The cross-dataset collapse is consistent across seeds and models but its cause was not diagnosed. Comparing feature distributions
  of 2017 vs 2018 HULK flows would be the next step.
- Kernel sizes, activations and pool sizes are not given in the paper (chosen: 3 / 3×3, ReLU, pool 2).
  Parameter counts are within about 3 % of the paper's.
