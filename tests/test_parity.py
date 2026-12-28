"""Automated parity test ensuring extension/scanner.js matches app/detectors/scanner.py."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from app.detectors.scanner import scan

REPO_ROOT = Path(__file__).resolve().parents[1]
EXTENSION_SCANNER = REPO_ROOT / "extension" / "scanner.js"

PARITY_CASES = [
    "https://www.example.com",
    "Your KYC will expire today. Verify now at http://198.51.100.42/login and share your OTP.",
    "https://paypal-verify.example/account/login",
    "http://bit.ly/verify-prize-now",
    "CBI Cyber Crime notice: Your Aadhaar parcel has been seized for money laundering. Stay on video call for digital arrest or pay fine immediately.",
    "TRAI Alert: Your mobile SIM will be disconnected within 2 hours due to illegal activity. Verify KYC at http://trai-kyc-update.xyz/verify",
    "MSEDCL Alert: Your electricity power will be disconnected tonight. Install official update app http://198.51.100.42/bescom-bill.apk to pay.",
    "Urgent bank refund pending. Install AnyDesk and share your 9-digit support code to receive money.",
    "https://s\u044ci-verify.xyz/netbanking/login",
    "Enter U\u200bPI P\u200cIN to claim reward at http://198.51.100.42:8080/login",
    "Congratulations! Claim your Rs.2,500 Electricity Cashback now: upi://pay?pa=cashback-desk@okaxis&pn=ElectricityRefund&am=2500&tn=Claim%20Cashback%20Refund",
    "From: security@hdfcbank.com\nReply-To: helpdesk@hdfc-verify.xyz\nReturn-Path: bounce@mail-alert.top\nAuthentication-Results: spf=fail dmarc=fail\nUrgent: Update your KYC immediately.",
    "From: alerts@mail.hdfcbank.com\nReply-To: support@hdfcbank.com\nYour statement is ready.",
    "https://www.sbi.co.in",
    "https://retail.onlinesbi.sbi",
    "https://www.hdfcbank.com",
    "https://www.icicibank.com",
    "https://www.amazon.in",
    "https://www.taxis.com",
    "https://www.amazonas.org",
    "https://www.example.com/disclaimer",
    "https://sbikyc.xyz/login",
    "https://paypalsecure.com/auth",
    "https://rto-challan-pay.xyz/downloads/challan.apk",
    "https://xn--pypal-4ve.com/login",
    "http://[invalid-ipv6/login",
    "http://198.51.100.42:8080/verify",
    "Check http://198.51.100.42/login and http://198.51.100.42/login",
    "hello",
    "urgent",
    "http://bit.ly/verify",
]


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js required for extension parity check")
def test_extension_scanner_matches_backend_scanner():
    js_script = (
        f'const s = require({json.dumps(str(EXTENSION_SCANNER))}); '
        "const cases = JSON.parse(process.argv[1]); "
        "console.log(JSON.stringify(cases.map(c => s.scanText(c))));"
    )
    output = subprocess.check_output(["node", "-e", js_script, json.dumps(PARITY_CASES)], text=True)
    js_results = json.loads(output)

    mismatches = []
    for text, js_res in zip(PARITY_CASES, js_results):
        py_res = scan(text)
        py_tuple = (py_res.score, py_res.level, py_res.content_type)
        js_tuple = (js_res["risk_score"], js_res["risk_level"], js_res["content_type"])
        if py_tuple != js_tuple:
            mismatches.append(f"{text[:60]!r}: PY={py_tuple} vs JS={js_tuple}")

    assert not mismatches, "Backend/extension scanner drift detected:\n" + "\n".join(mismatches)
