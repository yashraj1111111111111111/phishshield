import ipaddress
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app import config
from app.database.connection import initialize_database
from app.database.repository import run_retention_cleanup
from app.ml.predictor import predict_url_probability
from app.services.scan_pipeline import run_scan_pipeline

BENCHMARK_METRICS_PATH = Path(__file__).resolve().parents[1] / "analytics" / "benchmark_metrics.json"


@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize_database()
    run_retention_cleanup()
    # Pre-warm scikit-learn/joblib model at startup so first /api/scan avoids cold-load latency.
    predict_url_probability("https://www.example.com", "url")
    yield


app = FastAPI(title="PhishShield API", version="0.2.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ALLOW_ORIGINS,
    allow_origin_regex=config.CORS_ALLOW_ORIGIN_REGEX,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


class ScanRequest(BaseModel):
    content: str = Field(min_length=3, max_length=5000)
    language: str = Field(default="en", pattern="^(en|hi)$")


class UrlScanRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    language: str = Field(default="en", pattern="^(en|hi)$")


class MessageScanRequest(BaseModel):
    message: str = Field(min_length=3, max_length=5000)
    language: str = Field(default="en", pattern="^(en|hi)$")


class EmailScanRequest(BaseModel):
    raw_email: str = Field(min_length=10, max_length=5000)
    language: str = Field(default="en", pattern="^(en|hi)$")


class UpiScanRequest(BaseModel):
    upi_uri: str = Field(min_length=10, max_length=2048, pattern=r"^upi://.*")
    language: str = Field(default="en", pattern="^(en|hi)$")


class ScanResponse(BaseModel):
    scan_reference: str
    risk_score: int
    risk_level: str
    content_type: str
    reasons: list[str]
    explanation: str
    ml_probability: float | None = None
    campaign_detected: bool = False
    technical_details: dict[str, Any] = Field(default_factory=dict)
    matched_terms: list[str] = Field(default_factory=list)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


def _valid_ip(raw_ip: str) -> str | None:
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        return None


@app.get("/api/benchmarks")
def get_benchmarks() -> dict[str, Any]:
    """Serve verified, measured benchmark results from analytics/benchmark_metrics.json."""
    if not BENCHMARK_METRICS_PATH.exists():
        raise HTTPException(status_code=404, detail="Benchmark report not yet generated.")
    return json.loads(BENCHMARK_METRICS_PATH.read_text(encoding="utf-8"))


def resolve_client_ip(request: Request) -> str:
    """Resolve client IP safely, validating X-Forwarded-For only when TRUST_PROXY_HEADERS=true."""
    if config.TRUST_PROXY_HEADERS:
        forwarded_for = request.headers.get("x-forwarded-for", "")
        if forwarded_for:
            # Parse comma-separated hops and keep only valid IP literals.
            hops = [ip for part in forwarded_for.split(",") if (ip := _valid_ip(part))]
            if hops:
                return hops[0]
    return request.client.host if request.client else "unknown"


def _execute_scan(content: str, language: str, request: Request) -> ScanResponse:
    client_ip = resolve_client_ip(request)
    outcome = run_scan_pipeline(content, language, client_ip)
    return ScanResponse(
        scan_reference=outcome.scan_reference,
        risk_score=outcome.risk_score,
        risk_level=outcome.risk_level,
        content_type=outcome.content_type,
        reasons=outcome.reasons,
        explanation=outcome.explanation,
        ml_probability=outcome.ml_probability,
        campaign_detected=outcome.campaign_detected,
        technical_details=outcome.technical_details,
        matched_terms=outcome.matched_terms,
    )


@app.post("/api/scan", response_model=ScanResponse)
def create_scan(payload: ScanRequest, request: Request) -> ScanResponse:
    return _execute_scan(payload.content, payload.language, request)


@app.post("/api/scan/url", response_model=ScanResponse)
def scan_url(payload: UrlScanRequest, request: Request) -> ScanResponse:
    return _execute_scan(payload.url, payload.language, request)


@app.post("/api/scan/message", response_model=ScanResponse)
def scan_message(payload: MessageScanRequest, request: Request) -> ScanResponse:
    return _execute_scan(payload.message, payload.language, request)


@app.post("/api/scan/email", response_model=ScanResponse)
def scan_email(payload: EmailScanRequest, request: Request) -> ScanResponse:
    return _execute_scan(payload.raw_email, payload.language, request)


@app.post("/api/scan/upi", response_model=ScanResponse)
def scan_upi(payload: UpiScanRequest, request: Request) -> ScanResponse:
    return _execute_scan(payload.upi_uri, payload.language, request)
