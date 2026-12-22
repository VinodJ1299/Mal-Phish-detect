"""
PhishGuard - Unified FastAPI Backend (Phishing URL + PE Malware Analyzer)

Provides offline phishing URL prediction and static Windows PE (.exe/.dll)
malware analysis powered by 1D CNN models, plus local SQLite scan history.

Security defaults:
- Bound to loopback (127.0.0.1) by default via start_phishguard.sh.
- Restricts Host headers (TrustedHostMiddleware) and CORS origins to exact
  local dashboard origins (no wildcard '*').
- Rejects cross-origin state-changing/destructive browser requests.
- Enforces request-body size limits BEFORE multipart spooling on PE uploads.
- Never visits submitted URLs and never executes uploaded files.
- Never exposes internal filesystem paths or raw tracebacks in API errors.
"""

import ipaddress
import json
import logging
import os
import re
import sqlite3
import sys
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Set
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, field_validator

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import get_predictor
from ml.train import METRICS_PATH

logger = logging.getLogger(__name__)

PROJECT_DIR = BACKEND_DIR.parent
FRONTEND_DIR = PROJECT_DIR / "frontend"
DATABASE_DIR = PROJECT_DIR / "database"
DEFAULT_DB_PATH = (DATABASE_DIR / "phishguard.db").resolve()
_env_db_path = os.environ.get("PHISHGUARD_DB_PATH", "").strip()
DB_PATH: Path = Path(_env_db_path).resolve() if _env_db_path else DEFAULT_DB_PATH

MALWARE_DIR = PROJECT_DIR / "malware_detection"
if MALWARE_DIR.exists() and str(MALWARE_DIR) not in sys.path:
    sys.path.insert(0, str(MALWARE_DIR))

from router import init_malware_db, router as malware_router
from predictor import ArtifactValidationError, get_malware_predictor
from scanners.clamav_scanner import get_clamav_status
from utils.file_validator import MAX_FILE_SIZE_BYTES, MAX_REQUEST_BODY_BYTES

# Exact local origins allowed (override via comma-separated env var if needed)
_DEFAULT_ORIGINS = [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
]
_env_origins = os.environ.get("PHISHGUARD_ALLOWED_ORIGINS", "").strip()
ALLOWED_ORIGINS: List[str] = (
    [o.strip().rstrip("/") for o in _env_origins.split(",") if o.strip()]
    if _env_origins
    else _DEFAULT_ORIGINS
)
ALLOWED_ORIGIN_SET: Set[str] = set(ALLOWED_ORIGINS)

# Loopback-only default trusted hosts (override explicitly via PHISHGUARD_ALLOWED_HOSTS)
_DEFAULT_HOSTS = ["127.0.0.1", "localhost", "::1", "testserver"]
_env_hosts = os.environ.get("PHISHGUARD_ALLOWED_HOSTS", "").strip()
ALLOWED_HOSTS: List[str] = (
    [h.strip() for h in _env_hosts.split(",") if h.strip()]
    if _env_hosts
    else _DEFAULT_HOSTS
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_DOMAIN_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

_PROTECTED_ORIGIN_PATHS = {
    "/predict",
    "/history",
    "/api/malware/analyze",
    "/api/malware/history",
}


class MaxRequestSizeMiddleware:
    """
    Pure-ASGI middleware that rejects oversized requests to /api/malware/analyze
    BEFORE FastAPI/Starlette parses or spools the multipart upload.
    """

    def __init__(self, app: Any, max_bytes: int = MAX_REQUEST_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("path") != "/api/malware/analyze":
            await self.app(scope, receive, send)
            return

        if scope.get("method") not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        content_length = headers.get(b"content-length")
        if content_length is not None:
            try:
                if int(content_length.decode("ascii")) > self.max_bytes:
                    resp = JSONResponse(
                        status_code=413,
                        content={
                            "detail": (
                                f"Uploaded request exceeds the "
                                f"{MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB file size limit."
                            )
                        },
                    )
                    await resp(scope, receive, send)
                    return
            except ValueError:
                resp = JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header."},
                )
                await resp(scope, receive, send)
                return

        received_bytes = 0

        async def limited_receive() -> Dict[str, Any]:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                received_bytes += len(body)
                if received_bytes > self.max_bytes:
                    raise _PayloadTooLargeError()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _PayloadTooLargeError:
            resp = JSONResponse(
                status_code=413,
                content={
                    "detail": (
                        f"Uploaded request exceeds the "
                        f"{MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB file size limit."
                    )
                },
            )
            await resp(scope, receive, send)


class _PayloadTooLargeError(Exception):
    pass


def get_db_connection() -> sqlite3.Connection:
    """Create a connection to the configured local SQLite database."""
    db_path = Path(DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Initialize the scan_history table if it does not exist."""
    with get_db_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                prediction TEXT NOT NULL,
                model_score REAL NOT NULL,
                timestamp TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _is_valid_host(hostname: str) -> bool:
    """Validate hostname as localhost, IPv4, IPv6, or RFC-compliant domain name."""
    if not hostname or len(hostname) > 253:
        return False
    lower = hostname.lower()
    if lower == "localhost":
        return True
    try:
        ipaddress.IPv4Address(lower)
        return True
    except ValueError:
        pass
    try:
        ipaddress.IPv6Address(lower)
        return True
    except ValueError:
        pass
    # Reject numeric-only dot-separated strings that failed IPv4 parsing (e.g., 999.999.1.1)
    labels = lower.rstrip(".").split(".")
    if len(labels) < 2:
        return False
    if all(lbl.isdigit() for lbl in labels):
        return False
    return all(_DOMAIN_LABEL_RE.match(lbl) for lbl in labels)


class PredictRequest(BaseModel):
    url: str

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL cannot be empty.")
        if len(cleaned) > 2048:
            raise ValueError("URL exceeds maximum length of 2048 characters.")
        if _CONTROL_CHAR_RE.search(cleaned):
            raise ValueError("URL must not contain control characters.")
        if any(ch.isspace() for ch in cleaned):
            raise ValueError("URL must not contain whitespace.")

        parsed = urlparse(cleaned)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("URL must start with http:// or https://")

        # Validate port if present (raises ValueError on malformed ports like :abc or :99999)
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("URL contains a malformed port number.") from exc
        if port is not None and not (1 <= port <= 65535):
            raise ValueError("URL port must be between 1 and 65535.")

        hostname = parsed.hostname
        if not hostname or not _is_valid_host(hostname):
            raise ValueError("URL must contain a valid domain name, IPv4, or IPv6 host.")
        return cleaned


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize SQLite tables and preload both 1D CNN models on startup."""
    init_db()
    init_malware_db()
    try:
        get_predictor()
    except FileNotFoundError as exc:
        logger.warning("URL model not loaded at startup: %s", exc)
    except Exception:
        logger.exception("Unexpected error loading URL model at startup")

    try:
        get_malware_predictor()
    except (FileNotFoundError, ArtifactValidationError) as exc:
        logger.warning("Malware model not loaded at startup: %s", exc)
    except Exception:
        logger.exception("Unexpected error loading malware model at startup")
    yield


app = FastAPI(
    title="PhishGuard API",
    description="Offline AI-powered phishing URL and Windows PE malware detection using 1D CNNs.",
    version="1.1.0",
    lifespan=lifespan,
)

# Middleware execution order (outermost added last):
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type"],
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
app.add_middleware(MaxRequestSizeMiddleware, max_bytes=MAX_REQUEST_BODY_BYTES)


@app.middleware("http")
async def verify_local_origin(request: Request, call_next: Any) -> Any:
    """
    Reject cross-site browser requests targeting state-changing or history endpoints.
    Requests without an Origin header (e.g., local curl/pytest) are allowed on loopback.
    """
    if (
        request.url.path in _PROTECTED_ORIGIN_PATHS
        and request.method in {"POST", "DELETE", "GET"}
    ):
        origin = request.headers.get("origin")
        if origin is not None and origin.rstrip("/") not in ALLOWED_ORIGIN_SET:
            return JSONResponse(
                status_code=403,
                content={"detail": "Cross-origin request denied."},
            )
    return await call_next(request)


# Mount isolated Malware File Analyzer router (never silently omitted)
app.include_router(malware_router)


@app.get("/")
def root_health_check() -> Dict[str, Any]:
    """Application health check."""
    return {
        "status": "ok",
        "application": "PhishGuard",
        "message": "PhishGuard offline phishing and malware detection API is running.",
        "dashboard_url": "/dashboard",
    }


@app.get("/health")
def health_status() -> Dict[str, Any]:
    """Report independent readiness of URL model, malware model, scaler, and SQLite."""
    url_model_loaded = False
    url_vectorizer_loaded = False
    url_error = None
    try:
        url_pred = get_predictor()
        url_model_loaded = url_pred.model is not None
        url_vectorizer_loaded = url_pred.vectorizer is not None
    except FileNotFoundError as exc:
        logger.warning("URL model artifact missing: %s", exc)
        url_error = "URL model or vectorizer artifact is missing."
    except Exception:
        logger.exception("Unexpected error checking URL model readiness")
        url_error = "URL model initialization error."

    malware_model_loaded = False
    malware_scaler_loaded = False
    malware_config_loaded = False
    malware_error = None
    try:
        mal_pred = get_malware_predictor()
        malware_model_loaded = mal_pred.model_loaded
        malware_scaler_loaded = mal_pred.scaler_loaded
        malware_config_loaded = mal_pred.config_loaded
    except (FileNotFoundError, ArtifactValidationError) as exc:
        logger.warning("Malware artifact issue: %s", exc)
        malware_error = "Malware model, scaler, or config artifact is missing or invalid."
    except Exception:
        logger.exception("Unexpected error checking malware model readiness")
        malware_error = "Malware model initialization error."

    db_ok = False
    try:
        with get_db_connection() as conn:
            conn.execute("SELECT 1")
            db_ok = True
    except sqlite3.Error:
        logger.exception("SQLite database connectivity check failed")
        db_ok = False

    metrics = None
    if METRICS_PATH.exists():
        with open(METRICS_PATH, "r", encoding="utf-8") as f:
            metrics = json.load(f)

    clamav = get_clamav_status()
    url_ready = url_model_loaded and url_vectorizer_loaded
    malware_ready = malware_model_loaded and malware_scaler_loaded and malware_config_loaded
    if not db_ok:
        overall_status = "unhealthy"
    elif url_ready and malware_ready and clamav["available"]:
        overall_status = "healthy"
    else:
        overall_status = "degraded"

    response: Dict[str, Any] = {
        "status": overall_status,
        "model_loaded": url_ready,
        "url_model_loaded": url_model_loaded,
        "url_vectorizer_loaded": url_vectorizer_loaded,
        "malware_model_loaded": malware_model_loaded,
        "malware_scaler_loaded": malware_scaler_loaded,
        "malware_config_loaded": malware_config_loaded,
        "clamav_available": clamav["available"],
        "clamav_status": clamav["status"],
        "clamav_db_ready": clamav["db_ready"],
        "clamav_self_check": clamav["self_check_ok"],
        "clamav_self_check_ok": clamav["self_check_ok"],
        "clamav_message": clamav["message"],
        "clamav_setup_command": clamav.get("setup_command"),
        "setup_command": clamav.get("setup_command"),
        "database_connected": db_ok,
        "offline_mode": True,
        "probability_calibrated": False,
        "model_info": metrics,
    }
    if url_error:
        response["model_error"] = url_error
    if malware_error:
        response["malware_error"] = malware_error
    return response


@app.post("/predict")
def predict_endpoint(payload: PredictRequest) -> Dict[str, Any]:
    """
    Validate a URL, run the offline 1D CNN model, and save the scan to SQLite.
    Never visits or fetches the submitted URL.
    """
    try:
        predictor = get_predictor()
        result = predictor.predict(payload.url)
    except FileNotFoundError as exc:
        logger.warning("URL prediction unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Trained URL model or vectorizer is not available.",
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected failure during URL prediction")
        raise HTTPException(status_code=500, detail="URL prediction failed.") from exc

    timestamp = datetime.now(timezone.utc).isoformat()

    try:
        with get_db_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO scan_history (url, prediction, model_score, timestamp)
                VALUES (?, ?, ?, ?)
                """,
                (result["url"], result["prediction"], result["score"], timestamp),
            )
            scan_id = cursor.lastrowid
            conn.commit()
    except sqlite3.Error as exc:
        logger.exception("Failed to save URL scan history")
        raise HTTPException(status_code=500, detail="Failed to save scan history.") from exc

    return {
        "id": scan_id,
        "url": result["url"],
        "prediction": result["prediction"],
        "model_score": result["score"],
        "confidence": result["confidence"],
        "probability_calibrated": False,
        "timestamp": timestamp,
        "characteristics": result["characteristics"],
        "analysis_mode": "Offline 1D CNN (no live URL fetch; uncalibrated advisory score)",
    }


@app.get("/history")
def get_history(limit: int = 100) -> Dict[str, Any]:
    """Retrieve previous URL scans and aggregate statistics from SQLite."""
    safe_limit = max(1, min(limit, 500))
    try:
        with get_db_connection() as conn:
            rows = conn.execute(
                """
                SELECT id, url, prediction, model_score, timestamp
                FROM scan_history
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

            stats_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_scans,
                    COALESCE(SUM(CASE WHEN prediction = 'Phishing' THEN 1 ELSE 0 END), 0) AS phishing_count,
                    COALESCE(SUM(CASE WHEN prediction = 'Legitimate' THEN 1 ELSE 0 END), 0) AS legitimate_count
                FROM scan_history
                """
            ).fetchone()
    except sqlite3.Error as exc:
        logger.exception("Failed to read URL scan history")
        raise HTTPException(status_code=500, detail="Database error reading scan history.") from exc

    items: List[Dict[str, Any]] = [
        {
            "id": row["id"],
            "url": row["url"],
            "prediction": row["prediction"],
            "model_score": row["model_score"],
            "timestamp": row["timestamp"],
        }
        for row in rows
    ]

    return {
        "stats": {
            "total_scans": stats_row["total_scans"],
            "phishing_count": stats_row["phishing_count"],
            "legitimate_count": stats_row["legitimate_count"],
        },
        "history": items,
    }


@app.delete("/history")
def clear_history() -> Dict[str, Any]:
    """Clear all scan history records from SQLite."""
    try:
        with get_db_connection() as conn:
            cursor = conn.execute("DELETE FROM scan_history")
            deleted = cursor.rowcount
            conn.commit()
    except sqlite3.Error as exc:
        logger.exception("Failed to clear URL scan history")
        raise HTTPException(status_code=500, detail="Database error clearing scan history.") from exc

    return {
        "status": "cleared",
        "deleted_count": deleted,
    }


# Serve frontend dashboard and static assets
if FRONTEND_DIR.exists():
    @app.get("/dashboard", include_in_schema=False)
    def serve_dashboard():
        return FileResponse(FRONTEND_DIR / "index.html")

    app.mount("/css", StaticFiles(directory=FRONTEND_DIR / "css"), name="css")
    app.mount("/js", StaticFiles(directory=FRONTEND_DIR / "js"), name="js")
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIR / "assets"), name="assets")
