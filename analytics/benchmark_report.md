# PhishShield Detection Intelligence Benchmark Report

- **Generated (UTC):** 2026-12-28T13:58:58.824324+00:00
- **ML Scoring Policy:** Signal-only (`ml_probability` never lowers or overrides rule scores).

## 1. Curated Diagnostic Suite (Rules Only)

> Small fictional/RFC-safe diagnostic suite for regression checks; NOT a real-world prevalence estimate.

| Threshold | Count | Accuracy | Precision | Recall | F1 | FPR | FNR |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `score >= 25` (Suspicious+) | 35 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |
| `score >= 60` (Dangerous) | 35 | 0.8286 | 1.0000 | 0.6471 | 0.7857 | 0.0000 | 0.3529 |

## 2. Dataset Benchmark (Registrable-Domain-Grouped Sample)

- **Dataset:** `data/processed/phishing_urls.csv` (355370 records; 219094 `www.`-stripped domains vs **164923** registrable domains)
- **Subdomain Leakage Audit (Old Split):** `15006` / `70913` test rows (`21.16%`) shared a registrable domain with training data.
- **Evaluation Sample:** `20000` held-out rows from strict registrable-domain-grouped split.
- **Existing MLP Calibration:** ROC-AUC=`0.9899`, PR-AUC=`0.9870`, Brier=`0.0146`

| Detector / Subset | Accuracy | Precision | Recall | F1 | FPR | FNR |
| --- | --- | --- | --- | --- | --- | --- |
| Rule Engine (`>= 25`) Overall | 0.8134 | 0.9970 | 0.3497 | 0.5178 | 0.0004 | 0.6503 |
| Rule Engine (`>= 60`) Overall | 0.7168 | 1.0000 | 0.0117 | 0.0231 | 0.0000 | 0.9883 |
| Rule Engine (`>= 25`) Original UCI | 0.7187 | 0.9980 | 0.3497 | 0.5180 | 0.0005 | 0.6503 |
| Rule Engine (`>= 25`) Augmented Benign | 0.9997 | — | — | — | 0.0003 | — |
| Existing MLP (`>= 0.5`) Overall | 0.9837 | 0.9961 | 0.9466 | 0.9707 | 0.0015 | 0.0534 |
| Existing MLP (`>= 0.5`) Original UCI | 0.9762 | 0.9983 | 0.9466 | 0.9718 | 0.0012 | 0.0534 |
| Existing MLP (`>= 0.5`) Augmented Benign | 0.9982 | — | — | — | 0.0018 | — |

> Note: Existing committed MLP evaluated on sampled registrable-domain test split (trained earlier with www-only grouping; retrain pending Phase 1 dataset debiasing).
