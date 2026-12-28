# PhishShield — 2-Minute Competition Demo Script

## 0:00–0:20 — The Problem (Make It Personal)
“Students and families don’t fall for phishing because they’re careless—they fall because modern scams mimic real banks, police notices (`Digital Arrest`), Cyrillic lookalike letters (`sЬi` vs `sbi`), and `upi://pay` cashback traps. Most tools just throw a score at you. PhishShield answers **four** questions: *What is suspicious? What evidence backs it? How reliable is it? What should I do next?*”

## 0:20–0:55 — Live Zero-Click Investigation
1. Click the **`homograph_sbi`** demo (`https://sЬi-verify.xyz/netbanking/login`) and run **Check safely**.
   - Point out the **X-ray phrase highlighter**, **Score contribution breakdown**, **De-fanged link copy** (`hxxps://...[.]xyz`), and **1930 recovery playbook**.
2. Click **`upi_cashback`** (`upi://pay?pa=cashback-desk@okaxis...`) or **`email_spoof`** (`.eml` headers failing SPF/DMARC).
   - Expand **`Technical details`** to show exact parsed fields and triggered rule IDs—**zero network or DNS calls**.
3. Switch language to **हिन्दी (Hindi)** to show accessible plain-language guidance for families.

## 0:55–1:25 — Live Browser Protection (Chrome MV3)
- Show **PhishShield Guard** running offline in Chrome:
  - Official Indian banks (`sbi.co.in`, `hdfcbank.com`, `icicibank.com`, `amazon.in`) stay **Low Risk (Unverified)** with zero false alarms.
  - Dangerous `.apk`/`.xyz` links trigger a hard block; hover reveals deceptive anchor text mismatches; paste warnings alert without echoing clipboard secrets.
  - All enforced by an automated Python ↔ JS parity test (`tests/test_parity.py`).

## 1:25–1:45 — Learn & Measure (Academy + Insights)
- Scroll to **PhishShield Academy**: complete one fictional RFC-safe scam challenge showing technique-specific learning feedback.
- Scroll to **PhishShield Insights**: point to **real measured results** (never fabricated):
  - Fixed **`21.16%`** subdomain leakage from the earlier `www.`-only split.
  - **26-feature MLP** on strict registrable-domain-grouped split (`355,370` rows / `164,923` registrable domains): Precision `99.68%`, Recall `94.82%`, F1 `97.19%`, FPR `0.12%`, ROC-AUC `0.9903`, Brier `0.0139`.
  - Rule engine (`≥25`): Precision `99.70%`, FPR `0.04%`, Recall `34.97%`—and why ML stays **signal-only** while dataset diversity expands.

## 1:45–2:00 — Honest Privacy & Closing
- Emphasize zero-click analysis, `"Low Risk (Unverified)"` (never promising `"Safe"`), salted IP hashes, `STORE_SCAN_CONTENT=false`, and prompt-injection-hardened Qwen explanations.
- **Close:** “PhishShield — Detect. Understand. Protect.”
