"""FastAPI entry point for the Social Engineering Attack Detection backend."""

from __future__ import annotations

import logging
import os
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Deque, Dict, List

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .detector import analyze, get_status, load_models
from .schemas import AnalyzeRequest, AnalyzeResponse, HealthResponse

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("soceng.api")


def _parse_allowed_origins() -> List[str]:
    raw = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    origins = [origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip()]
    return origins or ["http://localhost:3000"]


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-IP rate limiter (requests per 60s window)."""

    def __init__(self, max_requests: int, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, client_ip: str) -> None:
        if self.max_requests <= 0:
            return
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._requests[client_ip]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please wait a moment and try again.",
                    headers={"Retry-After": str(self.window_seconds)},
                )
            bucket.append(now)


_rate_limit_rpm = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))
_rate_limiter = SlidingWindowRateLimiter(max_requests=_rate_limit_rpm, window_seconds=60)


def enforce_rate_limit(request: Request) -> None:
    forwarded = request.headers.get("x-forwarded-for", "")
    client_ip = (
        forwarded.split(",")[0].strip()
        if forwarded
        else (request.client.host if request.client else "unknown")
    )
    _rate_limiter.check(client_ip)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting Social Engineering Detection API; loading models...")
    meta = load_models()
    logger.info(
        "Models loaded: model=%s, patterns=%s",
        meta.get("model_name"),
        meta.get("combined_count"),
    )
    yield
    logger.info("Shutting down Social Engineering Detection API.")


app = FastAPI(
    title="Social Engineering Attack Detection API",
    version="1.0.0",
    description=(
        "Hybrid social engineering detector combining all-MiniLM-L6-v2 semantic RAG "
        "over curated attack patterns with a multi-signal rule engine and signal fusion."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_parse_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error."},
    )


@app.get("/health", response_model=HealthResponse, tags=["System"])
def health_check() -> HealthResponse:
    info = get_status()
    loaded = bool(info.get("models_loaded"))
    return HealthResponse(
        status="ok" if loaded else "initializing",
        models_loaded=loaded,
        model_name=info.get("model_name"),
        pattern_count=int(info.get("combined_count", 0)),
    )


@app.post(
    "/analyze",
    response_model=AnalyzeResponse,
    dependencies=[Depends(enforce_rate_limit)],
    tags=["Detection"],
)
def analyze_message(payload: AnalyzeRequest) -> AnalyzeResponse:
    try:
        result = analyze(payload.text)
        return AnalyzeResponse(**result)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
