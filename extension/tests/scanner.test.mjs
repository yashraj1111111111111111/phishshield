import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const { scanText, checkLinkTextMismatch } = require("../scanner.js");

test("raw IP HTTP link is flagged Dangerous before opening", () => {
  const result = scanText("http://198.51.100.42/verify");
  assert.equal(result.risk_level, "Dangerous");
  assert.ok(result.risk_score >= 60);
  assert.equal(result.content_type, "url");
});

test("benign reserved domain stays Low Risk (unverified)", () => {
  const result = scanText("https://www.example.com");
  assert.equal(result.risk_level, "Low Risk");
  assert.equal(result.risk_score, 0);
});

test("brand spoof and shortened pressure link trigger warning threshold", () => {
  const brandSpoof = scanText("https://paypal-verify.example/login");
  assert.ok(brandSpoof.risk_score >= 25);
  assert.notEqual(brandSpoof.risk_level, "Low Risk");

  const shortener = scanText("http://bit.ly/verify");
  assert.equal(shortener.risk_level, "Suspicious");
  assert.ok(shortener.risk_score >= 25);
});

test("OTP KYC scam message is flagged Dangerous", () => {
  const result = scanText("Urgent: share your OTP today to verify your KYC");
  assert.equal(result.risk_level, "Dangerous");
  assert.equal(result.content_type, "message");
});

test("threshold split: Suspicious (25–59) stays below Dangerous boundary", () => {
  // bit.ly/verify should be Suspicious, not Dangerous — soft toast applies
  const shortener = scanText("http://bit.ly/verify");
  assert.ok(shortener.risk_score >= 25, "must meet toast threshold");
  assert.ok(shortener.risk_score < 60, "must NOT reach hard-block threshold");
  assert.equal(shortener.risk_level, "Suspicious");
});

test("threshold split: raw IP link (60+) reaches hard-block Dangerous boundary", () => {
  const dangerous = scanText("http://198.51.100.42/verify");
  assert.ok(dangerous.risk_score >= 60, "must reach hard-block threshold");
  assert.equal(dangerous.risk_level, "Dangerous");
});

test("Low Risk link (0–24) does not reach any interception threshold", () => {
  const safe = scanText("https://www.example.com");
  assert.ok(safe.risk_score < 25, "must not trigger toast or hard block");
  assert.equal(safe.risk_level, "Low Risk");
});

test("checkLinkTextMismatch flags deceptive visible domain vs href target", () => {
  const deceptive = checkLinkTextMismatch("Click hdfcbank.com to verify", "https://bit.ly/fake-hdfc");
  assert.equal(deceptive.mismatch, true);
  assert.equal(deceptive.visibleDomain, "hdfcbank.com");
  assert.equal(deceptive.targetHost, "bit.ly");

  const genuine = checkLinkTextMismatch("Visit hdfcbank.com", "https://netbanking.hdfcbank.com/login");
  assert.equal(genuine.mismatch, false);
});

test("official Indian and global domains are not false-flagged as brand lookalikes", () => {
  const officialDomains = [
    "https://www.sbi.co.in",
    "https://retail.onlinesbi.sbi",
    "https://www.hdfcbank.com",
    "https://www.icicibank.com",
    "https://www.amazon.in",
    "https://www.irctc.co.in",
    "https://uidai.gov.in",
    "https://www.epfindia.gov.in",
    "https://pay.google.com",
  ];
  for (const url of officialDomains) {
    const res = scanText(url);
    assert.equal(res.risk_level, "Low Risk", `Expected Low Risk for ${url}, got ${res.risk_level} (${res.risk_score}): ${res.reasons.join(" | ")}`);
  }
});

test("modern threats match backend severity: .apk/.xyz, punycode, homograph, zero-width, UPI, and .eml", () => {
  const apkXyz = scanText("https://rto-challan-pay.xyz/downloads/challan.apk");
  assert.equal(apkXyz.risk_level, "Dangerous");
  assert.ok(apkXyz.risk_score >= 60);

  const puny = scanText("https://xn--pypal-4ve.com/login");
  assert.ok(puny.risk_score >= 25);

  const homograph = scanText("https://\u0440aypal.com/login");
  assert.ok(homograph.risk_score >= 35);

  const zws = scanText("Enter U\u200bPI PIN to receive money at http://198.51.100.42:8080/login");
  assert.equal(zws.risk_level, "Dangerous");

  const upi = scanText("upi://pay?pa=cashback-desk@okaxis&pn=ElectricityRefund&am=2500&tn=Claim%20Cashback%20Refund");
  assert.equal(upi.risk_level, "Dangerous");
  assert.ok(upi.risk_score >= 60);

  const eml = [
    "From: security@hdfcbank.com",
    "Reply-To: helpdesk@hdfc-verify.xyz",
    "Return-Path: bounce@mail-alert.top",
    "Authentication-Results: spf=fail dmarc=fail",
    "Urgent: Update your KYC immediately.",
  ].join("\n");
  const emlRes = scanText(eml);
  assert.equal(emlRes.risk_level, "Dangerous");
});

test("content.js avoids innerHTML and does not echo raw pasted text", () => {
  const source = fs.readFileSync(path.join(__dirname, "..", "content.js"), "utf8");
  assert.equal(/\.innerHTML\s*=/.test(source), false, "content.js must never assign innerHTML");
  assert.equal(/pasted\.trim\(\)\.slice/.test(source), false, "paste toast must not echo raw clipboard text");
});
