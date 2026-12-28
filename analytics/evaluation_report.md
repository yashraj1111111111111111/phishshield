# PhishShield MLP Evaluation Report

- **Evaluated at (UTC):** 2026-12-28T13:58:57.707463+00:00
- **Dataset:** `data/processed/phishing_urls.csv` (355370 total across 164923 registrable domains: 246668 train / 54732 val / 53970 test; benign URLs with paths: 38.9%)
- **Split Strategy:** GroupShuffleSplit by registrable domain (70/15/15 train/val/test, random_state=42)
- **Model:** `StandardScaler` + `MLPClassifier(hidden_layer_sizes=(32, 16), max_iter=120, early_stopping=True)` over 26 offline lexical URL features
- **Calibration:** none (raw MLP lower Brier) (val Brier raw=`0.0112`, calibrated=`0.0114`)
- **Behavioral Sanity Probes Passed:** True

## Held-Out Registrable-Domain Metrics (Threshold = 0.5)

| Metric | Value |
| --- | --- |
| Accuracy | 0.9844 |
| Precision | 0.9968 |
| Recall | 0.9482 |
| F1 Score | 0.9719 |
| False-Positive Rate (FPR) | 0.0012 |
| False-Negative Rate (FNR) | 0.0518 |
| ROC-AUC | 0.9903 |
| PR-AUC | 0.9875 |
| Brier Score | 0.0139 |

## Confusion Matrix

- True Negatives (Benign -> Benign): 38586
- False Positives (Benign -> Phishing): 47
- False Negatives (Phishing -> Benign): 795
- True Positives (Phishing -> Phishing): 14542

## Original vs. Augmented Breakdown (Held-Out Registrable-Domain Split)

| Subset | Accuracy | Precision | Recall | F1 | FPR | FNR |
| --- | --- | --- | --- | --- | --- | --- |
| Original UCI rows (`35784`) | 0.9774 | 0.9990 | 0.9482 | 0.9729 | 0.0007 | 0.0518 |
| Augmented benign rows (`18186`) | 0.9982 | — | — | — | 0.0018 | — |

## Precision / Recall Across Decision Thresholds

| Threshold | Precision | Recall | F1 Score | FPR | FNR |
| --- | --- | --- | --- | --- | --- |
| 0.1 | 0.9722 | 0.9611 | 0.9667 | 0.0109 | 0.0389 |
| 0.2 | 0.9900 | 0.9553 | 0.9724 | 0.0038 | 0.0447 |
| 0.3 | 0.9941 | 0.9523 | 0.9728 | 0.0023 | 0.0477 |
| 0.4 | 0.9958 | 0.9501 | 0.9724 | 0.0016 | 0.0499 |
| 0.5 | 0.9968 | 0.9482 | 0.9719 | 0.0012 | 0.0518 |
| 0.6 | 0.9977 | 0.9458 | 0.9710 | 0.0009 | 0.0542 |
| 0.7 | 0.9980 | 0.9437 | 0.9701 | 0.0008 | 0.0563 |
| 0.8 | 0.9986 | 0.9407 | 0.9688 | 0.0005 | 0.0593 |
| 0.9 | 0.9994 | 0.9356 | 0.9665 | 0.0002 | 0.0644 |

## Previous Stratified Split Baseline (Archived)

Preserved in `analytics/evaluation_metrics_stratified.json`: accuracy=0.9475, precision=0.9327, recall=0.8779, f1=0.9045, fpr=0.0250, fnr=0.1221.

> Note: The classifier uses strictly offline lexical URL features without fetching pages. Its calibrated probability (`ml_probability`) is exposed strictly as a supporting confidence signal alongside explainable rule findings and never lowers or overrides a rule-derived risk score.
