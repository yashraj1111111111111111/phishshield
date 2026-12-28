"""Reproducible benchmark comparing rule-based detection, MLP, and calibration on grouped splits."""
from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import joblib
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

from app.detectors.scanner import _registrable_domain, scan
from app.ml.features import url_features

DATASET_PATH = Path("data/processed/phishing_urls.csv")
MODEL_PATH = Path("app/ml/models/phishing_mlp.joblib")
OUT_JSON = Path("analytics/benchmark_metrics.json")
OUT_MD = Path("analytics/benchmark_report.md")

# Strictly fictional / RFC 2606 / RFC 5737 / documented Indian brand diagnostic suite.
DIAGNOSTIC_SUITE: list[tuple[str, str, int]] = [
    # Benign URLs (label = 0)
    ("benign_url", "https://www.example.com", 0),
    ("benign_url", "https://docs.example.org/guides/getting-started", 0),
    ("benign_url", "https://www.example.com/disclaimer", 0),
    ("benign_url", "https://www.example.com/hotspot", 0),
    ("benign_url", "https://www.taxis.com", 0),
    ("benign_url", "https://www.amazonas.org", 0),
    ("benign_official", "https://www.sbi.co.in", 0),
    ("benign_official", "https://retail.onlinesbi.sbi", 0),
    ("benign_official", "https://www.hdfcbank.com", 0),
    ("benign_official", "https://www.icicibank.com", 0),
    ("benign_official", "https://www.amazon.in", 0),
    ("benign_official", "https://www.irctc.co.in", 0),
    ("benign_official", "https://uidai.gov.in", 0),
    ("benign_official", "https://www.epfindia.gov.in", 0),
    ("benign_official", "https://pay.google.com", 0),
    ("benign_msg", "Our portrait photography training workshop starts at 10am.", 0),
    ("benign_msg", "From: alerts@mail.hdfcbank.com\nReply-To: support@hdfcbank.com\nYour statement is ready.", 0),
    ("benign_msg", "hello", 0),
    # Phishing / scam inputs (label = 1)
    ("phish_url", "http://198.51.100.42/verify", 1),
    ("phish_url", "http://198.51.100.42:8080/login", 1),
    ("phish_url", "https://paypal-verify.example/account/login", 1),
    ("phish_url", "https://sbikyc.xyz/login", 1),
    ("phish_url", "https://paypalsecure.com/auth", 1),
    ("phish_url", "http://bit.ly/verify-prize-now", 1),
    ("phish_url", "https://rto-challan-pay.xyz/downloads/challan.apk", 1),
    ("phish_url", "https://xn--pypal-4ve.com/login", 1),
    ("phish_url", "https://s\u044ci-verify.xyz/netbanking/login", 1),
    ("phish_msg", "Your KYC will expire today. Verify now at http://198.51.100.42/login and share your OTP.", 1),
    ("phish_msg", "CBI Cyber Crime notice: Your Aadhaar parcel has been seized for money laundering. Stay on video call for digital arrest or pay fine immediately.", 1),
    ("phish_msg", "TRAI Alert: Your mobile SIM will be disconnected within 2 hours due to illegal activity. Verify KYC at http://trai-kyc-update.xyz/verify", 1),
    ("phish_msg", "MSEDCL Alert: Your electricity power will be disconnected tonight. Install official update app http://198.51.100.42/bescom-bill.apk to pay.", 1),
    ("phish_msg", "Urgent bank refund pending. Install AnyDesk and share your 9-digit support code to receive money.", 1),
    ("phish_msg", "Enter U\u200bPI P\u200cIN now to receive money.", 1),
    ("phish_upi", "upi://pay?pa=cashback-desk@okaxis&pn=ElectricityRefund&am=2500&tn=Claim%20Cashback%20Refund", 1),
    ("phish_eml", "From: security@hdfcbank.com\nReply-To: helpdesk@hdfc-verify.xyz\nReturn-Path: bounce@mail-alert.top\nAuthentication-Results: spf=fail dmarc=fail\nUrgent: Update your KYC immediately.", 1),
]


def _metrics(y_true: list[int], y_pred: list[int]) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) else 0.0
    return {
        "count": len(y_true),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def _old_base_domain(url: str) -> str:
    candidate = url if "://" in url else f"https://{url}"
    try:
        host = (urlparse(candidate).hostname or "").lower()
    except ValueError:
        host = ""
    return host[4:] if host.startswith("www.") else (host or url.lower())


def _reg_group(url: str) -> str:
    candidate = url if "://" in url else f"https://{url}"
    try:
        host = (urlparse(candidate).hostname or "").lower()
    except ValueError:
        host = ""
    return _registrable_domain(host) if host else url.lower()


def run_diagnostic_benchmark() -> dict:
    y_true = [lbl for _, _, lbl in DIAGNOSTIC_SUITE]
    rule_preds = [1 if scan(text).score >= 25 else 0 for _, text, _ in DIAGNOSTIC_SUITE]
    rule_danger = [1 if scan(text).score >= 60 else 0 for _, text, _ in DIAGNOSTIC_SUITE]
    failures = [
        {"category": cat, "expected": lbl, "score": scan(text).score, "level": scan(text).level, "sample": text[:72]}
        for (cat, text, lbl), pred in zip(DIAGNOSTIC_SUITE, rule_preds)
        if pred != lbl
    ]
    return {
        "name": "curated_diagnostic_suite",
        "size": len(DIAGNOSTIC_SUITE),
        "note": "Small fictional/RFC-safe diagnostic suite for regression checks; NOT a real-world prevalence estimate.",
        "rule_at_25_suspicious": _metrics(y_true, rule_preds),
        "rule_at_60_dangerous": _metrics(y_true, rule_danger),
        "failures_at_25": failures,
    }


def run_dataset_benchmark(sample_cap: int = 20_000) -> dict | None:
    if not DATASET_PATH.exists() or not MODEL_PATH.exists():
        return None

    urls: list[str] = []
    labels: list[int] = []
    sources: list[str] = []
    with DATASET_PATH.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            url = (row.get("url") or "").strip()
            raw_lbl = (row.get("label") or "").strip()
            if not url or raw_lbl not in {"0", "1"}:
                continue
            urls.append(url)
            labels.append(int(raw_lbl))
            sources.append((row.get("source") or "original").strip() or "original")

    # Audit subdomain leakage between old www-strip grouping and registrable-domain grouping.
    old_groups = [_old_base_domain(u) for u in urls]
    reg_groups = [_reg_group(u) for u in urls]
    old_split = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    old_train_idx, old_test_idx = next(old_split.split(urls, labels, groups=old_groups))
    old_train_regs = {reg_groups[i] for i in old_train_idx}
    leaked_test_rows = sum(1 for i in old_test_idx if reg_groups[i] in old_train_regs)

    # New strict registrable-domain-grouped 70/15/15 train/val/test split (indices recorded for reproducibility).
    outer = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=42)
    _train_idx, holdout_idx = next(outer.split(urls, labels, groups=reg_groups))
    holdout_groups = [reg_groups[i] for i in holdout_idx]
    inner = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=42)
    val_rel, test_rel = next(inner.split(holdout_idx, [labels[i] for i in holdout_idx], groups=holdout_groups))
    test_idx = [holdout_idx[i] for i in test_rel]

    # Cap deterministically so rule-engine benchmarking completes quickly.
    step = max(1, len(test_idx) // sample_cap)
    eval_idx = test_idx[::step][:sample_cap]

    eval_urls = [urls[i] for i in eval_idx]
    eval_labels = [labels[i] for i in eval_idx]
    eval_sources = [sources[i] for i in eval_idx]

    model = joblib.load(MODEL_PATH)
    ml_probs = [float(p) for p in model.predict_proba([url_features(u) for u in eval_urls])[:, 1]]
    ml_preds = [1 if p >= 0.5 else 0 for p in ml_probs]

    rule_scores = [scan(u).score for u in eval_urls]
    rule_preds_25 = [1 if s >= 25 else 0 for s in rule_scores]
    rule_preds_60 = [1 if s >= 60 else 0 for s in rule_scores]

    orig_mask = [i for i, src in enumerate(eval_sources) if src == "original"]
    aug_mask = [i for i, src in enumerate(eval_sources) if src == "augmented"]

    def subset(mask: list[int], preds: list[int]) -> dict | None:
        if not mask:
            return None
        return _metrics([eval_labels[i] for i in mask], [preds[i] for i in mask])

    return {
        "dataset_path": str(DATASET_PATH),
        "total_records": len(urls),
        "unique_old_base_domains": len(set(old_groups)),
        "unique_registrable_domains": len(set(reg_groups)),
        "leakage_audit": {
            "old_test_rows": len(old_test_idx),
            "leaked_registrable_domain_rows": leaked_test_rows,
            "leakage_rate": round(leaked_test_rows / len(old_test_idx), 4) if len(old_test_idx) else 0.0,
        },
        "eval_split": "Strict registrable-domain-grouped test split (sampled deterministically)",
        "eval_count": len(eval_idx),
        "ml_existing_model": {
            "note": "Existing committed MLP evaluated on sampled registrable-domain test split (trained earlier with www-only grouping; retrain pending Phase 1 dataset debiasing).",
            "overall_at_0_5": _metrics(eval_labels, ml_preds),
            "original_subset": subset(orig_mask, ml_preds),
            "augmented_subset": subset(aug_mask, ml_preds),
            "roc_auc": round(float(roc_auc_score(eval_labels, ml_probs)), 4),
            "pr_auc": round(float(average_precision_score(eval_labels, ml_probs)), 4),
            "brier_score": round(float(brier_score_loss(eval_labels, ml_probs)), 4),
        },
        "rule_engine_only": {
            "overall_at_25": _metrics(eval_labels, rule_preds_25),
            "overall_at_60": _metrics(eval_labels, rule_preds_60),
            "original_subset_at_25": subset(orig_mask, rule_preds_25),
            "augmented_subset_at_25": subset(aug_mask, rule_preds_25),
        },
    }


def write_report(data: dict) -> None:
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    diag = data["diagnostic_suite"]
    r25 = diag["rule_at_25_suspicious"]
    r60 = diag["rule_at_60_dangerous"]
    lines = [
        "# PhishShield Detection Intelligence Benchmark Report",
        "",
        f"- **Generated (UTC):** {data['generated_at']}",
        f"- **ML Scoring Policy:** Signal-only (`ml_probability` never lowers or overrides rule scores).",
        "",
        "## 1. Curated Diagnostic Suite (Rules Only)",
        "",
        f"> {diag['note']}",
        "",
        "| Threshold | Count | Accuracy | Precision | Recall | F1 | FPR | FNR |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
        f"| `score >= 25` (Suspicious+) | {r25['count']} | {r25['accuracy']:.4f} | {r25['precision']:.4f} | {r25['recall']:.4f} | {r25['f1_score']:.4f} | {r25['false_positive_rate']:.4f} | {r25['false_negative_rate']:.4f} |",
        f"| `score >= 60` (Dangerous) | {r60['count']} | {r60['accuracy']:.4f} | {r60['precision']:.4f} | {r60['recall']:.4f} | {r60['f1_score']:.4f} | {r60['false_positive_rate']:.4f} | {r60['false_negative_rate']:.4f} |",
        "",
    ]

    if diag["failures_at_25"]:
        lines.append("### Diagnostic Failures (`>= 25`)")
        for f in diag["failures_at_25"]:
            lines.append(f"- `{f['category']}` expected={f['expected']} got score={f['score']} ({f['level']}): `{f['sample']}`")
        lines.append("")

    ds = data.get("dataset_benchmark")
    if ds:
        leak = ds["leakage_audit"]
        ml = ds["ml_existing_model"]
        ro = ds["rule_engine_only"]
        lines.extend(
            [
                "## 2. Dataset Benchmark (Registrable-Domain-Grouped Sample)",
                "",
                f"- **Dataset:** `{ds['dataset_path']}` ({ds['total_records']} records; {ds['unique_old_base_domains']} `www.`-stripped domains vs **{ds['unique_registrable_domains']}** registrable domains)",
                f"- **Subdomain Leakage Audit (Old Split):** `{leak['leaked_registrable_domain_rows']}` / `{leak['old_test_rows']}` test rows (`{leak['leakage_rate']:.2%}`) shared a registrable domain with training data.",
                f"- **Evaluation Sample:** `{ds['eval_count']}` held-out rows from strict registrable-domain-grouped split.",
                f"- **Existing MLP Calibration:** ROC-AUC=`{ml['roc_auc']:.4f}`, PR-AUC=`{ml['pr_auc']:.4f}`, Brier=`{ml['brier_score']:.4f}`",
                "",
                "| Detector / Subset | Accuracy | Precision | Recall | F1 | FPR | FNR |",
                "| --- | --- | --- | --- | --- | --- | --- |",
                f"| Rule Engine (`>= 25`) Overall | {ro['overall_at_25']['accuracy']:.4f} | {ro['overall_at_25']['precision']:.4f} | {ro['overall_at_25']['recall']:.4f} | {ro['overall_at_25']['f1_score']:.4f} | {ro['overall_at_25']['false_positive_rate']:.4f} | {ro['overall_at_25']['false_negative_rate']:.4f} |",
                f"| Rule Engine (`>= 60`) Overall | {ro['overall_at_60']['accuracy']:.4f} | {ro['overall_at_60']['precision']:.4f} | {ro['overall_at_60']['recall']:.4f} | {ro['overall_at_60']['f1_score']:.4f} | {ro['overall_at_60']['false_positive_rate']:.4f} | {ro['overall_at_60']['false_negative_rate']:.4f} |",
                f"| Rule Engine (`>= 25`) Original UCI | {ro['original_subset_at_25']['accuracy']:.4f} | {ro['original_subset_at_25']['precision']:.4f} | {ro['original_subset_at_25']['recall']:.4f} | {ro['original_subset_at_25']['f1_score']:.4f} | {ro['original_subset_at_25']['false_positive_rate']:.4f} | {ro['original_subset_at_25']['false_negative_rate']:.4f} |",
                f"| Rule Engine (`>= 25`) Augmented Benign | {ro['augmented_subset_at_25']['accuracy']:.4f} | — | — | — | {ro['augmented_subset_at_25']['false_positive_rate']:.4f} | — |",
                f"| Existing MLP (`>= 0.5`) Overall | {ml['overall_at_0_5']['accuracy']:.4f} | {ml['overall_at_0_5']['precision']:.4f} | {ml['overall_at_0_5']['recall']:.4f} | {ml['overall_at_0_5']['f1_score']:.4f} | {ml['overall_at_0_5']['false_positive_rate']:.4f} | {ml['overall_at_0_5']['false_negative_rate']:.4f} |",
                f"| Existing MLP (`>= 0.5`) Original UCI | {ml['original_subset']['accuracy']:.4f} | {ml['original_subset']['precision']:.4f} | {ml['original_subset']['recall']:.4f} | {ml['original_subset']['f1_score']:.4f} | {ml['original_subset']['false_positive_rate']:.4f} | {ml['original_subset']['false_negative_rate']:.4f} |",
                f"| Existing MLP (`>= 0.5`) Augmented Benign | {ml['augmented_subset']['accuracy']:.4f} | — | — | — | {ml['augmented_subset']['false_positive_rate']:.4f} | — |",
                "",
                f"> Note: {ml['note']}",
            ]
        )

    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    data = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "diagnostic_suite": run_diagnostic_benchmark(),
        "dataset_benchmark": run_dataset_benchmark(),
    }
    write_report(data)
    print(f"Wrote benchmark report to {OUT_MD} and {OUT_JSON}")


if __name__ == "__main__":
    main()
