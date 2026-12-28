# PhishShield — Judge Pitch & Q&A Guide

## Core Differentiator
Most hackathon phishing projects wrap a black-box classifier around a URL input box and print `"Safe"` or `"Phishing"`. PhishShield is a **zero-click, privacy-first digital safety ecosystem** combining:
1. **Protect:** Web app, Streamlit Cloud UI, and Chrome MV3 extension with exact Python ↔ JS parity.
2. **Intelligence:** Explainable rules (`99.70%` precision) + 26-feature offline MLP (`97.19%` F1, ROC-AUC `0.9903`, signal-only) + Evidence Explorer score breakdown + `.eml`/UPI/homograph inspection.
3. **Academy:** Bilingual (EN/HI) fictional scam simulations teaching deception patterns safely.
4. **Insights:** Live `/api/benchmarks` endpoint reporting real, reproducible held-out metrics—including limitations.

## Anticipated Judge Questions

**Q: Why don’t you just fetch the website to inspect its HTML or SSL cert?**  
A: Visiting a live phishing link leaks the user’s IP to an attacker, triggers tracking pixels, and risks drive-by payloads or cloaking. Our zero-click guarantee ensures checking a link never puts the user at higher risk. We state honestly that `0–24` is **“Low Risk (Unverified)”**, never `"Safe"`.

**Q: How did you prevent ML data leakage and shortcut bias?**  
A: During our Phase 0/1 audit we caught **`21.16%` subdomain leakage** (`15,006 / 70,913` rows) caused by grouping only on `www.`-stripped hosts. We rebuilt evaluation with a strict **70/15/15 registrable-domain-grouped split** across `164,923` domains, expanded from 14 to **26 strictly offline lexical features**, and checked calibration (Brier improved from `0.0416` → `0.0139`; augmented benign FPR dropped from `0.0392` → `0.0018`).

**Q: Can the LLM (Qwen) hallucinate a `"Safe"` verdict or be prompt-injected?**  
A: No. Qwen never calculates or modifies `risk_score` or `risk_level`. Scan evidence is wrapped in `<evidence_data>` delimiters, stripped of nested closing tags, length-capped, checked against English and Hindi injection/over-assurance filters, and safely falls back to deterministic bilingual explanations whenever Ollama is disabled or unavailable.

**Q: How do you protect user privacy?**  
A: `STORE_SCAN_CONTENT=false` by default (stores `"[redacted]"`). Rate limiting and campaign detection use salted SHA-256 hashes (no raw IPs), `X-Forwarded-For` is ignored unless `TRUST_PROXY_HEADERS=true`, expired rows auto-purge, and the Chrome extension never echoes raw clipboard content in paste warnings.

**Q: What are your honest limitations today?**  
A: (1) Lexical-only checks cannot verify live page ownership or domain age. (2) Rules alone are conservative (`34.97%` recall on generic URLs). (3) The PhiUSIIL dataset relies on augmented benign paths for non-homepage diversity, which is why ML stays **signal-only** until broader real-world benign URLs are benchmarked. (4) In-memory rate limiting is per-process and should sit behind Redis/WAF in large-scale production.
