# Suricata on CIC-IDS2017 vs CSE-CIC-IDS2018 (DoS Hulk)

Sources: `suricata_cicids2017/kaggle_output_v4/results/` (Kaggle kernel v4) and
`suricata_csecicids2018/kaggle_output_v1/results/comparison_2017_vs_2018.csv` (Kaggle kernel v1).
Same Suricata version (8.0.8), the same ET Open ruleset (53,684 rules, identical sid+rev), and the same 6 local rules.
Every feed check passes in both runs.

## Context

| | CIC-IDS2017 (Wed 05-07) | CSE-CIC-IDS2018 (Fri 16-02) |
|---|---|---|
| Capture | one network-wide capture (mirror port) | per-host capture on the victim |
| Attacker → victim | 172.16.0.1 → 192.168.10.50 | 18.219.193.20 → 172.31.69.25 |
| Attack duration | 18.3 min | 12.9 min |
| DoS Hulk GT flows | 158,468 | 1,803,160 |
| Hulk flows per minute | 8,642 | 139,725 (16× higher) |
| BENIGN negatives | 319,120 whole network / 9,266 victim-only | 1,607 victim-only |
| Coverage (GT Hulk flows seen by Suricata) | 100% | 100% |

## Flow-level, `any_alert` (positive = DoS Hulk, negative = BENIGN)

| Rule set | 2017 Recall | 2017 Precision | 2017 F1 | 2017 FPR (whole net) | 2017 FPR (victim-only) | 2018 Recall | 2018 Precision | 2018 F1 | 2018 FPR (victim-only) |
|---|---|---|---|---|---|---|---|---|---|
| etopen_all | 0.0137 | 0.2481 | 0.0260 | 2.07% | 5.84% | 0.0000 | 0.0000 | 0.0000 | 2.18% |
| etopen_no_engine | 0.0000 | 0.0000 | 0.0000 | 0.27% | 0.00% | 0.0000 | 0.0000 | 0.0000 | 2.05% |
| etopen_scan_enabled | 0.0000 | 0.0000 | 0.0000 | 0.27% | 0.00% | 0.0000 | 0.0000 | 0.0000 | 8.59% |
| **local_only** | **0.9907** | **0.9995** | **0.9951** | **0.024%** | 0.81% | **0.9997** | **0.9999** | **0.9998** | 5.72% (92/1,607) |
| etopen+local | 0.9907 | 0.9940 | 0.9923 | 0.30% | 0.81% | 0.9997 | 0.9999 | 0.9998 | 7.78% |

## Typed (`typed_alert`: only DoS-family alerts count)

| Rule set | 2017 Recall | 2017 Precision | 2017 F1 | 2018 Recall | 2018 Precision | 2018 F1 | FPR (both) |
|---|---|---|---|---|---|---|---|
| local_only / etopen+local | 0.9472 | 1.0000 | 0.9729 | 0.9955 | 1.0000 | 0.9978 | 0 |
| ET Open (every variant) | 0 | – | 0 | 0 | – | 0 | 0 |

## Episode level

| Rule set | 2017 detected | 2017 time to first alert | 2018 detected | 2018 time to first alert |
|---|---|---|---|---|
| etopen_all | yes (engine events only) | 0.018 s | no | – |
| etopen_no_engine / scan_enabled | no | – | no | – |
| local_only / etopen+local | yes | ≈0 s | yes | ≈0 s |

## Takeaways
1. **ET Open does not detect HULK in either dataset.** With checksum validation correctly off, no ET signature fires
   on the attack. The earlier v3 run of 2017 showed recall 0.9998 for `etopen_all`, but those alerts were
   invalid-checksum engine events, not detections. In the corrected v4 run that recall falls to 0.014.
2. **The 6 generic local rules (rate-based, not tuned on labels) detect HULK almost perfectly in both datasets**,
   and do slightly better on 2018 (F1 0.9998 vs 0.9951), because 2018's attack is 16× denser, so the
   `detection_filter` rate threshold is crossed immediately.
3. **FPR is not comparable at face value.** 2018 has only 1,607 benign victim flows, so 92 FP gives 5.7%. On 2017's
   victim-only scope the same rule set gives 0.81%, and on the whole network 0.024%. Most local-rule alerts on
   benign flows come from the source-rate rules (they flag the attacking host's other flows).
4. **Typed alerts (HTTP GET flood rule only)** give precision 1.0 and zero FP in both datasets, at a recall cost
   of 5.3 points (2017) and 0.4 points (2018).
