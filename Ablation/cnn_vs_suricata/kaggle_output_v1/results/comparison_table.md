| task          | protocol   | train_on      | system   | model            |           n_test | Recall          | Precision       | F1              | FPR                 |
|:--------------|:-----------|:--------------|:---------|:-----------------|-----------------:|:----------------|:----------------|:----------------|:--------------------|
| 2017_dos_hulk | random     | 2017_dos_hulk | CNN      | Image-CNN        |  95518           | 1.0000 ± 0.0000 | 0.9999 ± 0.0001 | 0.9999 ± 0.0000 | 6.27e-05 ± 4.15e-05 |
| 2017_dos_hulk | random     | 2017_dos_hulk | CNN      | 1D-CNN           |  95518           | 1.0000 ± 0.0000 | 0.9999 ± 0.0000 | 1.0000 ± 0.0000 | 3.66e-05 ± 2.39e-05 |
| 2017_dos_hulk | random     | 2017_dos_hulk | Suricata | etopen_all       |  95518           | 0.0136          | 0.2443          | 0.0257          | 2.08e-02            |
| 2017_dos_hulk | random     | 2017_dos_hulk | Suricata | etopen_no_engine |  95518           | 0.0000          | 0.0000          | 0.0000          | 2.98e-03            |
| 2017_dos_hulk | random     | 2017_dos_hulk | Suricata | local_only       |  95518           | 0.9909          | 0.9995          | 0.9952          | 2.66e-04            |
| 2017_dos_hulk | random     | 2017_dos_hulk | Suricata | etopen+local     |  95518           | 0.9909          | 0.9935          | 0.9922          | 3.24e-03            |
| 2017_dos_hulk | group5t    | 2017_dos_hulk | CNN      | Image-CNN        |  95750.7         | 1.0000 ± 0.0000 | 0.9999 ± 0.0000 | 1.0000 ± 0.0000 | 3.14e-05 ± 1.88e-07 |
| 2017_dos_hulk | group5t    | 2017_dos_hulk | CNN      | 1D-CNN           |  95750.7         | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 5.24e-06 ± 9.08e-06 |
| 2017_dos_hulk | group5t    | 2017_dos_hulk | Suricata | etopen_all       |  95750.7         | 0.0139 ± 0.0009 | 0.2567 ± 0.0149 | 0.0264 ± 0.0016 | 2.03e-02 ± 3.81e-04 |
| 2017_dos_hulk | group5t    | 2017_dos_hulk | Suricata | etopen_no_engine |  95750.7         | 0.0000          | 0.0000          | 0.0000          | 2.46e-03 ± 1.44e-04 |
| 2017_dos_hulk | group5t    | 2017_dos_hulk | Suricata | local_only       |  95750.7         | 0.9907 ± 0.0002 | 0.9995 ± 0.0001 | 0.9951 ± 0.0001 | 2.25e-04 ± 6.24e-05 |
| 2017_dos_hulk | group5t    | 2017_dos_hulk | Suricata | etopen+local     |  95750.7         | 0.9907 ± 0.0002 | 0.9946 ± 0.0004 | 0.9926 ± 0.0001 | 2.69e-03 ± 1.83e-04 |
| 2017_portscan | random     | 2017_portscan | CNN      | Image-CNN        |  89522           | 0.9998 ± 0.0000 | 0.9998 ± 0.0001 | 0.9998 ± 0.0001 | 1.10e-04 ± 7.00e-05 |
| 2017_portscan | random     | 2017_portscan | CNN      | 1D-CNN           |  89522           | 0.9998          | 0.9998 ± 0.0001 | 0.9998 ± 0.0000 | 1.04e-04 ± 4.58e-05 |
| 2017_portscan | random     | 2017_portscan | Suricata | etopen_all       |  89522           | 0.0011          | 0.0260          | 0.0021          | 2.20e-02            |
| 2017_portscan | random     | 2017_portscan | Suricata | etopen_no_engine |  89522           | 0.0011          | 0.2297          | 0.0021          | 1.98e-03            |
| 2017_portscan | random     | 2017_portscan | Suricata | local_only       |  89522           | 0.9810          | 0.9937          | 0.9873          | 3.43e-03            |
| 2017_portscan | random     | 2017_portscan | Suricata | etopen+local     |  89522           | 0.9812          | 0.9901          | 0.9856          | 5.41e-03            |
| 2017_portscan | group5t    | 2017_portscan | CNN      | Image-CNN        |  89538.3         | 0.9997 ± 0.0005 | 0.9998 ± 0.0000 | 0.9997 ± 0.0002 | 1.10e-04 ± 2.04e-05 |
| 2017_portscan | group5t    | 2017_portscan | CNN      | 1D-CNN           |  89538.3         | 0.9997 ± 0.0005 | 0.9999 ± 0.0001 | 0.9998 ± 0.0003 | 5.20e-05 ± 3.45e-05 |
| 2017_portscan | group5t    | 2017_portscan | Suricata | etopen_all       |  89538.3         | 0.0012 ± 0.0002 | 0.0269 ± 0.0039 | 0.0023 ± 0.0003 | 2.40e-02 ± 2.73e-04 |
| 2017_portscan | group5t    | 2017_portscan | Suricata | etopen_no_engine |  89538.3         | 0.0012 ± 0.0002 | 0.2107 ± 0.0311 | 0.0024 ± 0.0004 | 2.49e-03 ± 1.04e-04 |
| 2017_portscan | group5t    | 2017_portscan | Suricata | local_only       |  89538.3         | 0.9805 ± 0.0009 | 0.9927 ± 0.0007 | 0.9865 ± 0.0007 | 3.98e-03 ± 3.38e-04 |
| 2017_portscan | group5t    | 2017_portscan | Suricata | etopen+local     |  89538.3         | 0.9806 ± 0.0009 | 0.9882 ± 0.0007 | 0.9844 ± 0.0008 | 6.46e-03 ± 3.38e-04 |
| 2018_dos_hulk | random     | 2018_dos_hulk | CNN      | Image-CNN        | 360953           | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 6.23e-03 ± 5.40e-03 |
| 2018_dos_hulk | random     | 2018_dos_hulk | CNN      | 1D-CNN           | 360953           | 1.0000          | 1.0000          | 1.0000          | 0.00e+00            |
| 2018_dos_hulk | random     | 2018_dos_hulk | Suricata | etopen_all       | 360953           | 0.0000          | 0.0000          | 0.0000          | 2.80e-02            |
| 2018_dos_hulk | random     | 2018_dos_hulk | Suricata | etopen_no_engine | 360953           | 0.0000          | 0.0000          | 0.0000          | 2.80e-02            |
| 2018_dos_hulk | random     | 2018_dos_hulk | Suricata | local_only       | 360953           | 0.9997          | 0.9999          | 0.9998          | 5.92e-02            |
| 2018_dos_hulk | random     | 2018_dos_hulk | Suricata | etopen+local     | 360953           | 0.9997          | 0.9999          | 0.9998          | 8.72e-02            |
| 2018_dos_hulk | group5t    | 2018_dos_hulk | CNN      | Image-CNN        | 358133           | 1.0000          | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 3.16e-03 ± 3.13e-03 |
| 2018_dos_hulk | group5t    | 2018_dos_hulk | CNN      | 1D-CNN           | 358133           | 1.0000          | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.04e-03 ± 1.80e-03 |
| 2018_dos_hulk | group5t    | 2018_dos_hulk | Suricata | etopen_all       | 358133           | 0.0000          | 0.0000          | 0.0000          | 2.60e-02 ± 9.06e-03 |
| 2018_dos_hulk | group5t    | 2018_dos_hulk | Suricata | etopen_no_engine | 358133           | 0.0000          | 0.0000          | 0.0000          | 2.39e-02 ± 7.25e-03 |
| 2018_dos_hulk | group5t    | 2018_dos_hulk | Suricata | local_only       | 358133           | 0.9998 ± 0.0000 | 0.9999 ± 0.0000 | 0.9999 ± 0.0000 | 5.85e-02 ± 1.70e-02 |
| 2018_dos_hulk | group5t    | 2018_dos_hulk | Suricata | etopen+local     | 358133           | 0.9998 ± 0.0000 | 0.9999 ± 0.0000 | 0.9998 ± 0.0000 | 8.25e-02 ± 1.40e-02 |
| 2018_dos_hulk | cross      | 2017_dos_hulk | CNN      | Image-CNN        |      1.80477e+06 | 0.0000          | nan             | 0.0000          | 0.00e+00            |
| 2018_dos_hulk | cross      | 2017_dos_hulk | CNN      | 1D-CNN           |      1.80477e+06 | 0.0000          | 0.0000          | 0.0000          | 1.24e-03 ± 2.16e-03 |
| 2018_dos_hulk | cross      | 2017_dos_hulk | Suricata | etopen_all       |      1.80477e+06 | 0.0000          | 0.0000          | 0.0000          | 2.18e-02            |
| 2018_dos_hulk | cross      | 2017_dos_hulk | Suricata | etopen_no_engine |      1.80477e+06 | 0.0000          | 0.0000          | 0.0000          | 2.05e-02            |
| 2018_dos_hulk | cross      | 2017_dos_hulk | Suricata | local_only       |      1.80477e+06 | 0.9997          | 0.9999          | 0.9998          | 5.72e-02            |
| 2018_dos_hulk | cross      | 2017_dos_hulk | Suricata | etopen+local     |      1.80477e+06 | 0.9997          | 0.9999          | 0.9998          | 7.78e-02            |
| 2017_dos_hulk | cross      | 2018_dos_hulk | CNN      | Image-CNN        | 477588           | 0.0262 ± 0.0454 | 0.1702 ± 0.2948 | 0.0454 ± 0.0786 | 2.85e-02 ± 8.70e-03 |
| 2017_dos_hulk | cross      | 2018_dos_hulk | CNN      | 1D-CNN           | 477588           | 0.0001 ± 0.0001 | 0.0016 ± 0.0001 | 0.0002 ± 0.0002 | 3.54e-02 ± 4.43e-02 |
| 2017_dos_hulk | cross      | 2018_dos_hulk | Suricata | etopen_all       | 477588           | 0.0137          | 0.2481          | 0.0260          | 2.07e-02            |
| 2017_dos_hulk | cross      | 2018_dos_hulk | Suricata | etopen_no_engine | 477588           | 0.0000          | 0.0000          | 0.0000          | 2.73e-03            |
| 2017_dos_hulk | cross      | 2018_dos_hulk | Suricata | local_only       | 477588           | 0.9907          | 0.9995          | 0.9951          | 2.35e-04            |
| 2017_dos_hulk | cross      | 2018_dos_hulk | Suricata | etopen+local     | 477588           | 0.9907          | 0.9940          | 0.9923          | 2.96e-03            |