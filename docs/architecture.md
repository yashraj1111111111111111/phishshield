# Architecture

```text
Browser → FastAPI API → rate limiter → explainable detectors → SQLite
                                        └→ optional ML classifier
                                        └→ local Ollama/Qwen explainer
```

The scanner treats URLs strictly as text. It does not fetch, render, execute, or follow submitted links.

## Continuous-abuse protection & deployment limits

The FastAPI API maintains an in-memory, per-process per-IP request window. Exceeding `RATE_LIMIT_PER_MINUTE` returns HTTP 429 and records a salted SHA-256 IP hash in `security_events`. By default, `X-Forwarded-For` is ignored to prevent header spoofing; set `TRUST_PROXY_HEADERS=true` only when running behind a trusted reverse proxy that overwrites or sets `X-Forwarded-For`.

On **Streamlit Community Cloud** (`streamlit_app.py`), browser requests arrive over Streamlit's shared proxy/WebSocket layer, so per-IP limiting is ineffective; `streamlit_app.py` therefore uses a per-session identifier (`st.session_state.client_id`) for rate limiting. Additionally, SQLite (`database/phishshield.db`) on Streamlit Community Cloud is ephemeral and resets across app restarts or sleep cycles. By default (`STORE_SCAN_CONTENT=false`), submitted text is redacted (`"[redacted]"`) in `scans`, campaign detection matches against salted non-reversible digests in `scan_fingerprints`, and rows older than `SCAN_RETENTION_DAYS` are automatically purged. A production deployment should put a managed rate limiter/WAF in front of the API, use Redis for shared counters, use a managed database, and add authentication.

## Neural network & benchmark policy

`app/ml/train.py` trains a small MLP classifier over 14 lexical URL features. In `app/services/scan_pipeline.py`, `ml_probability` is strictly **signal-only**—it is returned alongside rule findings as supporting evidence and never lowers or overrides rule-derived scores.

`app/ml/benchmark.py` audits both the rule engine and the existing MLP on a **registrable-domain-grouped** held-out split (`analytics/benchmark_report.md`). That audit uncovered `21.16%` subdomain leakage in the older `www.`-stripped split and showed that while rules are ultra-precise (`0.9970` precision, `0.0004` FPR at `>= 25`, `0.3497` recall), the MLP raises recall (`0.8539`) at the cost of a higher FPR on augmented benign paths (`0.0404` vs `0.0012` on original UCI rows). Keep ML signal-only until dataset de-biasing, registrable-domain-grouped retraining, and calibration are validated.

## Extension parity

`extension/scanner.js` mirrors `app/detectors/scanner.py` for offline browser interception and fallback. `tests/test_parity.py` enforces exact `(risk_score, risk_level, content_type)` parity between Python and Node.js across representative URL, Indian brand, homograph, UPI, and `.eml` cases.
