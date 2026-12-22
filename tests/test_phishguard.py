"""
Comprehensive pytest suite for unified PhishGuard (URL Phishing + PE Malware Analyzer).

Uses harmless synthetic PE32 / PE32+ fixtures only.
Never executes uploaded files or uses live malware.
"""

import concurrent.futures
import json
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import lief
import numpy as np
import pytest
from fastapi.testclient import TestClient

PROJECT_DIR = Path(__file__).resolve().parent.parent
MALWARE_DIR = PROJECT_DIR / "malware_detection"
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))
if str(MALWARE_DIR) not in sys.path:
    sys.path.insert(0, str(MALWARE_DIR))

import backend.main as main_mod
import router as malware_router_mod
import scanners.clamav_scanner as clamav_mod
from feature_extraction.pe_analyzer import (
    EXPECTED_FEATURE_DIM,
    SUPPORTED_EMBER_LIEF_PREFIX,
    extract_pe_ember_features,
    get_extractor,
    get_feature_schema,
)
from predictor import ArtifactValidationError, MalwarePredictor
from preprocessing.data_preprocessing import _reservoir_sample_shard
from utils.file_type import detect_file_type
from utils.file_validator import sanitize_filename


def build_pe32(is_dll: bool = False) -> bytes:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    chars = 0x2102 if is_dll else 0x0102
    coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 224, chars)
    opt = bytearray(224)
    struct.pack_into("<H", opt, 0, 0x010B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<I", opt, 28, 0x00400000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x0200)
    struct.pack_into("<H", opt, 40, 4)
    struct.pack_into("<H", opt, 48, 4)
    struct.pack_into("<I", opt, 56, 0x2000)
    struct.pack_into("<I", opt, 60, 0x0200)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 92, 16)
    sec = bytearray(40)
    sec[0:5] = b".text"
    struct.pack_into("<IIIIIIHHI", sec, 8, 4, 0x1000, 512, 0x200, 0, 0, 0, 0, 0x60000020)
    hdr = dos + b"PE\x00\x00" + coff + opt + sec
    hdr.extend(b"\x00" * (0x200 - len(hdr)))
    return bytes(hdr + b"\xC3" + b"\x90" * 511)


def build_pe32_plus(is_dll: bool = False) -> bytes:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    chars = 0x2022 if is_dll else 0x0022
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, chars)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x020B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x0200)
    struct.pack_into("<H", opt, 40, 6)
    struct.pack_into("<H", opt, 48, 6)
    struct.pack_into("<I", opt, 56, 0x2000)
    struct.pack_into("<I", opt, 60, 0x0200)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 108, 16)
    sec = bytearray(40)
    sec[0:5] = b".text"
    struct.pack_into("<IIIIIIHHI", sec, 8, 4, 0x1000, 512, 0x200, 0, 0, 0, 0, 0x60000020)
    hdr = dos + b"PE\x00\x00" + coff + opt + sec
    hdr.extend(b"\x00" * (0x200 - len(hdr)))
    return bytes(hdr + b"\xC3" + b"\x90" * 511)


# ---------------------------------------------------------
# 0. Test Database Isolation Guard
# ---------------------------------------------------------
def test_test_database_isolated_from_production(client: TestClient, test_db_path: Path):
    prod_db = (PROJECT_DIR / "database" / "phishguard.db").resolve()
    configured_main = Path(main_mod.DB_PATH).resolve()
    configured_malware = Path(malware_router_mod.DB_PATH).resolve()

    assert configured_main == test_db_path.resolve()
    assert configured_malware == test_db_path.resolve()
    assert configured_main != prod_db
    assert configured_malware != prod_db
    assert (PROJECT_DIR / "database").resolve() not in configured_main.parents
    assert (PROJECT_DIR / "database").resolve() not in configured_malware.parents


# ---------------------------------------------------------
# 1. Health & Artifact Readiness
# ---------------------------------------------------------
def test_root_and_health_endpoints(client: TestClient):
    r_root = client.get("/")
    assert r_root.status_code == 200
    assert r_root.json()["application"] == "PhishGuard"

    r_h = client.get("/health")
    assert r_h.status_code == 200
    data = r_h.json()
    expected_status = "healthy" if data["clamav_available"] else "degraded"
    assert data["status"] == expected_status
    assert data["url_model_loaded"] is True
    assert data["url_vectorizer_loaded"] is True
    assert data["malware_model_loaded"] is True
    assert data["malware_scaler_loaded"] is True
    assert data["malware_config_loaded"] is True
    assert data["database_connected"] is True
    assert data["probability_calibrated"] is False
    assert "clamav_status" in data

    r_mh = client.get("/api/malware/health")
    assert r_mh.status_code == 200
    mdata = r_mh.json()
    assert mdata["status"] == ("healthy" if mdata["clamav_available"] else "degraded")
    assert mdata["model_loaded"] is True
    assert mdata["scaler_loaded"] is True
    assert mdata["config_loaded"] is True
    assert mdata["database_connected"] is True
    assert "clamav" in mdata


def test_missing_malware_artifacts_reported_degraded(client: TestClient):
    def missing_pred():
        p = MalwarePredictor(
            model_path=Path("/tmp/does_not_exist_model.keras"),
            scaler_path=Path("/tmp/does_not_exist_scaler.joblib"),
            config_path=Path("/tmp/does_not_exist_cfg.json"),
        )
        p.load()
        return p

    with patch.object(main_mod, "get_malware_predictor", side_effect=missing_pred), \
         patch.object(malware_router_mod, "get_malware_predictor", side_effect=missing_pred):
        h = client.get("/health").json()
        assert h["status"] == "degraded"
        assert h["malware_model_loaded"] is False
        assert h["malware_scaler_loaded"] is False
        assert "/tmp/" not in json.dumps(h)

        mh = client.get("/api/malware/health").json()
        assert mh["status"] == "degraded"
        assert mh["model_loaded"] is False

        # Broad file scanning still runs ClamAV even if PE model is unavailable
        r = client.post(
            "/api/malware/analyze",
            files={"file": ("ok.exe", build_pe32(), "application/octet-stream")},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["pe_analysis"] is None
        assert body["pe_analysis_error"] is not None
        assert "/tmp/" not in r.text


def test_artifact_dimension_mismatch_rejected():
    p = MalwarePredictor()
    p.load()
    bad_cfg = {"feature_dim": 999, "feature_groups": []}
    with pytest.raises(ArtifactValidationError):
        p._validate_artifacts(p.model, p.scaler, bad_cfg)


# ---------------------------------------------------------
# 2. URL Validation
# ---------------------------------------------------------
@pytest.mark.parametrize(
    "valid_url",
    [
        "https://www.google.com",
        "http://192.168.1.1/login",
        "http://[::1]:8080/test",
        "https://localhost:8443/path",
        "https://example.com/" + "a" * (2048 - len("https://example.com/")),
    ],
)
def test_url_validation_accepts_valid(valid_url: str):
    req = main_mod.PredictRequest(url=valid_url)
    assert req.url == valid_url


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "ftp://example.com",
        "example.com",
        "http://nodot",
        "http://999.999.1.1",
        "http://example.com:abc/path",
        "http://example.com:99999/path",
        "http://bad url.com",
        "http://example.com/\x00bad",
        "https://example.com/" + "a" * 2050,
    ],
)
def test_url_validation_rejects_invalid(client: TestClient, bad_url: str):
    r = client.post("/predict", json={"url": bad_url})
    assert r.status_code == 422, f"Expected 422 for {bad_url!r}, got {r.status_code}"


# ---------------------------------------------------------
# 3. PE Upload Validation, Sanitization & Cleanup
# ---------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("../../etc/passwd.exe", "passwd.exe"),
        (r"C:\Windows\System32\evil.dll", "evil.dll"),
        (r"..\..\mixed/path\test.exe", "test.exe"),
        ("bad\x00name.exe", "badname.exe"),
        ("..", ""),
        ("", ""),
    ],
)
def test_sanitize_filename(raw: str, expected: str):
    assert sanitize_filename(raw) == expected


@pytest.mark.parametrize(
    "filename,payload,is_dll",
    [
        ("sample_pe32.exe", build_pe32(False), False),
        ("sample_pe32_plus.exe", build_pe32_plus(False), False),
        ("sample_pe32_plus.dll", build_pe32_plus(True), True),
    ],
)
def test_valid_pe_uploads_and_cleanup(client: TestClient, filename: str, payload: bytes, is_dll: bool):
    before = set(Path(tempfile.gettempdir()).glob("tmp*.exe")) | set(Path(tempfile.gettempdir()).glob("tmp*.dll"))
    r = client.post(
        "/api/malware/analyze",
        files={"file": (filename, payload, "application/octet-stream")},
    )
    after = set(Path(tempfile.gettempdir()).glob("tmp*.exe")) | set(Path(tempfile.gettempdir()).glob("tmp*.dll"))
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["filename"] == filename
    assert data["prediction"] in {"Benign", "Malicious"}
    assert 0.0 <= data["malicious_probability"] <= 1.0
    assert data["probability_calibrated"] is False
    assert data["file_metadata"]["is_dll"] is is_dll
    assert "/Users/" not in r.text and "/tmp/" not in r.text
    assert len(after - before) == 0


def test_invalid_pe_upload_cases_and_cleanup(client: TestClient):
    before = set(Path(tempfile.gettempdir()).glob("tmp*"))

    # Empty file is still rejected with 400
    assert client.post("/api/malware/analyze", files={"file": ("empty.exe", b"", "application/octet-stream")}).status_code == 400

    # Non-PE (.txt) and unknown extensions are accepted for broad ClamAV scanning
    r_txt = client.post("/api/malware/analyze", files={"file": ("notes.txt", b"hello world", "text/plain")})
    assert r_txt.status_code == 200
    assert r_txt.json()["detected_file_type"]["mime_type"] == "text/plain"
    assert r_txt.json()["pe_analysis"] is None
    assert "/Users/" not in r_txt.text and "/tmp/" not in r_txt.text

    r_unk = client.post("/api/malware/analyze", files={"file": ("blob.xyz123", b"\x01\x02\x03\x04", "application/octet-stream")})
    assert r_unk.status_code == 200
    assert r_unk.json()["detected_file_type"]["mime_type"] == "application/octet-stream"

    # Malformed PE (bad MZ or corrupt) still completes ClamAV path and reports safely
    r_no_mz = client.post("/api/malware/analyze", files={"file": ("fake.exe", b"NOT_A_PE_FILE", "application/octet-stream")})
    assert r_no_mz.status_code == 200
    assert r_no_mz.json()["detected_file_type"]["extension_mismatch"] is True
    assert r_no_mz.json()["pe_analysis"] is None
    assert "/Users/" not in r_no_mz.text and "/tmp/" not in r_no_mz.text

    r_corrupt = client.post("/api/malware/analyze", files={"file": ("corrupt.exe", b"MZ" + b"\xFF" * 120, "application/octet-stream")})
    assert r_corrupt.status_code == 200
    assert r_corrupt.json()["pe_analysis"] is None
    assert "/Users/" not in r_corrupt.text and "/tmp/" not in r_corrupt.text

    # Disguised PE (.pdf extension with real PE32 bytes) detected by content!
    r_disguised = client.post(
        "/api/malware/analyze",
        files={"file": ("invoice.pdf", build_pe32(False), "application/pdf")},
    )
    assert r_disguised.status_code == 200
    disg = r_disguised.json()
    assert disg["detected_file_type"]["is_pe_candidate"] is True
    assert disg["detected_file_type"]["extension_mismatch"] is True
    assert disg["pe_analysis"] is not None

    r_win_trav = client.post(
        "/api/malware/analyze",
        files={"file": (r"C:\evil\..\..\win_trav.exe", build_pe32(), "application/octet-stream")},
    )
    assert r_win_trav.status_code == 200
    assert r_win_trav.json()["filename"] == "win_trav.exe"

    after = set(Path(tempfile.gettempdir()).glob("tmp*"))
    # Ensure no new temp files were left behind by any of the uploads above
    new_leaks = [p for p in (after - before) if p.is_file() and p.suffix in {".exe", ".dll", ".txt", ".pdf", ".bin", ".xyz123"}]
    assert len(new_leaks) == 0


def test_request_size_limit_rejected_before_parsing(client: TestClient):
    # Content-Length exceeding 51 MB limit is rejected immediately with 413
    r = client.post(
        "/api/malware/analyze",
        headers={"Content-Length": str(60 * 1024 * 1024)},
        content=b"",
    )
    assert r.status_code == 413


# ---------------------------------------------------------
# 4. CORS, TrustedHost & Local Origin Checks
# ---------------------------------------------------------
def test_cors_and_origin_restrictions(client: TestClient):
    # Allowed local origin succeeds
    r_ok = client.get("/health", headers={"Origin": "http://127.0.0.1:8000"})
    assert r_ok.status_code == 200
    assert r_ok.headers.get("access-control-allow-origin") == "http://127.0.0.1:8000"

    # Foreign origin does NOT get wildcard CORS and is blocked on protected paths
    r_bad = client.delete("/history", headers={"Origin": "https://evil.example.com"})
    assert r_bad.status_code == 403
    assert r_bad.headers.get("access-control-allow-origin") != "*"

    r_bad_mal = client.delete("/api/malware/history", headers={"Origin": "https://evil.example.com"})
    assert r_bad_mal.status_code == 403

    # Untrusted Host header rejected by TrustedHostMiddleware
    r_host = client.get("/health", headers={"Host": "evil.example.com"})
    assert r_host.status_code == 400


def test_allowed_hosts_defaults_to_loopback_only():
    assert "*" not in main_mod.ALLOWED_HOSTS
    assert set(main_mod._DEFAULT_HOSTS) == {"127.0.0.1", "localhost", "::1", "testserver"}


# ---------------------------------------------------------
# 5. Concurrency, Timeout Ownership & Responsiveness
# ---------------------------------------------------------
def test_malware_timeout_retains_slot_and_temp_file_until_worker_exits(client: TestClient):
    pe = build_pe32()
    started = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    observed_paths = []

    class SlowPredictor:
        model_loaded = True
        scaler_loaded = True
        config_loaded = True

        def predict_pe_file(self, file_path: Path, filename: str):
            observed_paths.append(file_path)
            started.set()
            release.wait(timeout=5.0)
            finished.set()
            return {
                "filename": filename,
                "sha256": "0" * 64,
                "prediction": "Benign",
                "malicious_probability": 0.1,
                "threshold": 0.5,
                "model_name": "mock",
                "probability_calibrated": False,
                "file_metadata": {},
            }

    try:
        with patch.object(malware_router_mod, "get_malware_predictor", return_value=SlowPredictor()), \
             patch.object(malware_router_mod, "ANALYSIS_TIMEOUT_SECONDS", 0.15):
            r = client.post(
                "/api/malware/analyze",
                files={"file": ("slow.exe", pe, "application/octet-stream")},
            )
            assert r.status_code == 504
            assert started.wait(timeout=1.0)
            assert len(observed_paths) == 1
            # Worker has NOT finished yet: slot and temp file must remain held.
            assert malware_router_mod.get_active_analyses_count() == 1
            assert observed_paths[0].exists()
    finally:
        release.set()

    assert finished.wait(timeout=2.0)
    # Give the worker thread's finally block a brief moment to complete cleanup
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and (
        malware_router_mod.get_active_analyses_count() != 0 or observed_paths[0].exists()
    ):
        time.sleep(0.02)

    assert malware_router_mod.get_active_analyses_count() == 0
    assert not observed_paths[0].exists()


def test_malware_concurrency_limit_returns_503(client: TestClient):
    pe = build_pe32()
    release = threading.Event()
    entered = threading.Event()
    lock = threading.Lock()
    count = 0

    class BlockingPredictor:
        model_loaded = True
        scaler_loaded = True
        config_loaded = True

        def predict_pe_file(self, file_path: Path, filename: str):
            nonlocal count
            with lock:
                count += 1
                if count >= malware_router_mod.MAX_CONCURRENT_ANALYSES:
                    entered.set()
            release.wait(timeout=5.0)
            return {
                "filename": filename,
                "sha256": "1" * 64,
                "prediction": "Benign",
                "malicious_probability": 0.1,
                "threshold": 0.5,
                "model_name": "mock",
                "probability_calibrated": False,
                "file_metadata": {},
            }

    try:
        with patch.object(malware_router_mod, "get_malware_predictor", return_value=BlockingPredictor()), \
             patch.object(malware_router_mod, "SLOT_ACQUIRE_TIMEOUT_SECONDS", 0.2), \
             patch.object(malware_router_mod, "ANALYSIS_TIMEOUT_SECONDS", 5.0):
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                futs = [
                    ex.submit(
                        client.post,
                        "/api/malware/analyze",
                        files={"file": (f"blk_{i}.exe", pe, "application/octet-stream")},
                    )
                    for i in range(malware_router_mod.MAX_CONCURRENT_ANALYSES)
                ]
                assert entered.wait(timeout=2.0)
                r_busy = client.post(
                    "/api/malware/analyze",
                    files={"file": ("overflow.exe", pe, "application/octet-stream")},
                )
                assert r_busy.status_code == 503
                release.set()
                for f in futs:
                    assert f.result().status_code == 200
    finally:
        release.set()

    assert malware_router_mod.get_active_analyses_count() == 0
def test_concurrent_malware_and_health_responsiveness(client: TestClient):
    pe = build_pe32()

    def submit_pe(i: int):
        return client.post(
            "/api/malware/analyze",
            files={"file": (f"conc_{i}.exe", pe, "application/octet-stream")},
        ).status_code

    def check_health(_: int):
        return client.get("/health").status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(submit_pe, i) for i in range(3)] + [ex.submit(check_health, i) for i in range(3)]
        statuses = [f.result() for f in futs]

    assert all(code in {200, 503} for code in statuses)
    assert statuses.count(200) >= 4


# ---------------------------------------------------------
# 6. EMBER v2 Feature Schema, Single-Parse & LIEF Version Check
#    (Note: Reference parity against an official EMBER v2 golden
#     PE/vector pair is NOT verified here because no external
#     reference fixture is bundled in this repository.)
# ---------------------------------------------------------
def test_ember_v2_schema_ordering_single_parse_and_lief_version():
    schema = get_feature_schema()
    expected_groups = (
        ("histogram", 256),
        ("byteentropy", 256),
        ("strings", 104),
        ("general", 10),
        ("header", 62),
        ("section", 255),
        ("imports", 1280),
        ("exports", 128),
        ("datadirectories", 30),
    )
    assert schema == expected_groups
    assert sum(dim for _, dim in schema) == EXPECTED_FEATURE_DIM

    # Documented EMBER v2 reference LIEF version prefix
    assert SUPPORTED_EMBER_LIEF_PREFIX == "0.9.0"
    assert isinstance(lief.__version__, str) and len(lief.__version__) > 0

    pe = build_pe32(False)
    with tempfile.NamedTemporaryFile(suffix=".exe") as tmp:
        tmp.write(pe)
        tmp.flush()
        with patch("feature_extraction.pe_analyzer.lief.PE.parse", wraps=lief.PE.parse) as spy:
            vec, meta = extract_pe_ember_features(Path(tmp.name))
            assert spy.call_count == 1, f"Expected single LIEF parse, got {spy.call_count}"
        assert vec.shape == (EXPECTED_FEATURE_DIM,)
        assert vec.dtype == np.float32
        assert np.isfinite(vec).all()
        assert meta["number_of_sections"] == 1
        assert meta["is_dll"] is False


# ---------------------------------------------------------
# 7. Reservoir Sampler Duplicate & Quota Tests
# ---------------------------------------------------------
def test_reservoir_sampler_deduplicates_and_enforces_quota(tmp_path: Path):
    shard = tmp_path / "shard.jsonl"
    ext = get_extractor()
    sample_raw = ext.raw_features(build_pe32(False))

    lines = []
    for i in range(5):
        r = dict(sample_raw)
        r["sha256"] = f"b{i:063d}"
        r["label"] = 0
        lines.append(json.dumps(r))
    # Duplicate benign hash
    dup = dict(sample_raw)
    dup["sha256"] = f"b{0:063d}"
    dup["label"] = 0
    lines.append(json.dumps(dup))
    # Unlabeled record
    unl = dict(sample_raw)
    unl["sha256"] = f"u{0:063d}"
    unl["label"] = -1
    lines.append(json.dumps(unl))
    # 3 unique malicious records
    for i in range(3):
        r = dict(sample_raw)
        r["sha256"] = f"m{i:063d}"
        r["label"] = 1
        lines.append(json.dumps(r))
    shard.write_text("\n".join(lines), encoding="utf-8")

    rng = np.random.default_rng(42)
    seen = set()
    vecs, lbls, hashes, stats = _reservoir_sample_shard(shard, 3, 2, rng, seen, ext)
    assert len(vecs) == 5
    assert lbls.count(0) == 3 and lbls.count(1) == 2
    assert len(set(hashes)) == 5
    assert stats["duplicates_skipped"] == 1
    assert stats["unlabeled_skipped"] == 1

    # Under-filled shard raises ValueError
    with pytest.raises(ValueError):
        _reservoir_sample_shard(shard, 10, 2, np.random.default_rng(42), set(), ext)


# ---------------------------------------------------------
# 8. ClamAV Broad Scanning, Verdicts & Never-Override Rules
# ---------------------------------------------------------
def test_clamav_unavailable_never_reports_clean(tmp_path: Path):
    clamav_mod.reset_self_check_cache()
    f = tmp_path / "sample.pdf"
    f.write_bytes(b"%PDF-1.4\nhello")
    with patch.object(clamav_mod, "_resolve_clamscan_binary", return_value=None), \
         patch.object(clamav_mod, "_resolve_database_dir", return_value=(None, [])):
        st = clamav_mod.get_clamav_status(force_self_check=True)
        assert st["available"] is False
        assert st["db_ready"] is False
        assert st["self_check_ok"] is False
        assert st["status"] == "binary_missing"
        res = clamav_mod.scan_file_with_clamav(f)
        assert res["status"] == "unavailable"
        assert res["verdict"] == "Scanner unavailable"
        assert res["scan_completed"] is False


def test_clamav_readiness_states_and_self_check(tmp_path: Path):
    db_dir = tmp_path / "clamdb"
    db_dir.mkdir()
    sig = ("main.cvd", 1024)

    # 1. Database missing
    clamav_mod.reset_self_check_cache()
    with patch.object(clamav_mod, "_resolve_clamscan_binary", return_value="/mock/clamscan"), \
         patch.object(clamav_mod, "_resolve_database_dir", return_value=(None, [])):
        st = clamav_mod.get_clamav_status(force_self_check=True)
        assert st["available"] is False
        assert st["binary_found"] is True
        assert st["db_ready"] is False
        assert st["self_check"] is False
        assert st["status"] == "database_missing"

    # 2. Self-check scanner error (exit code 2)
    clamav_mod.reset_self_check_cache()
    with patch.object(clamav_mod, "_resolve_clamscan_binary", return_value="/mock/clamscan"), \
         patch.object(clamav_mod, "_resolve_database_dir", return_value=(db_dir, [sig])), \
         patch.object(clamav_mod.subprocess, "run", return_value=MagicMock(returncode=2, stdout="", stderr="err")):
        st = clamav_mod.get_clamav_status(force_self_check=True)
        assert st["available"] is False
        assert st["binary_found"] is True
        assert st["db_ready"] is True
        assert st["self_check"] is False
        assert st["status"] == "scanner_error"

    # 3. Self-check failed (exit code 1)
    clamav_mod.reset_self_check_cache()
    with patch.object(clamav_mod, "_resolve_clamscan_binary", return_value="/mock/clamscan"), \
         patch.object(clamav_mod, "_resolve_database_dir", return_value=(db_dir, [sig])), \
         patch.object(clamav_mod.subprocess, "run", return_value=MagicMock(returncode=1, stdout="", stderr="")):
        st = clamav_mod.get_clamav_status(force_self_check=True)
        assert st["available"] is False
        assert st["self_check"] is False
        assert st["status"] == "self_check_failed"

    # 4. Self-check timeout
    clamav_mod.reset_self_check_cache()
    with patch.object(clamav_mod, "_resolve_clamscan_binary", return_value="/mock/clamscan"), \
         patch.object(clamav_mod, "_resolve_database_dir", return_value=(db_dir, [sig])), \
         patch.object(clamav_mod.subprocess, "run", side_effect=clamav_mod.subprocess.TimeoutExpired(cmd="clamscan", timeout=1)):
        st = clamav_mod.get_clamav_status(force_self_check=True)
        assert st["available"] is False
        assert st["self_check"] is False
        assert st["status"] == "timeout"

    # 5. Valid scanner + valid signatures + self-check passes (rc=0)
    clamav_mod.reset_self_check_cache()
    with patch.object(clamav_mod, "_resolve_clamscan_binary", return_value="/mock/clamscan"), \
         patch.object(clamav_mod, "_resolve_database_dir", return_value=(db_dir, [sig])), \
         patch.object(clamav_mod.subprocess, "run", return_value=MagicMock(returncode=0, stdout="", stderr="")):
        st = clamav_mod.get_clamav_status(force_self_check=True)
        assert st["available"] is True
        assert st["db_ready"] is True
        assert st["self_check"] is True
        assert st["status"] == "ready"
        assert "/mock/" not in json.dumps(st)


def test_clamav_return_codes_and_limits(tmp_path: Path):
    f = tmp_path / "archive.zip"
    f.write_bytes(b"PK\x03\x04dummy")
    db_dir = tmp_path / "clamdb"
    db_dir.mkdir()

    def _run_mock(rc: int, stdout: str = ""):
        proc = MagicMock(returncode=rc, stdout=stdout, stderr="")
        return patch.object(clamav_mod.subprocess, "run", return_value=proc)

    with patch.object(clamav_mod, "_resolve_clamscan_binary", return_value="/mock/clamscan"), \
         patch.object(clamav_mod, "_resolve_database_dir", return_value=(db_dir, ["main.cvd"])):
        # Clean (rc=0)
        with _run_mock(0, ""):
            res = clamav_mod.scan_file_with_clamav(f)
            assert res["status"] == "clean"
            assert res["verdict"] == "No known threat found"
            assert res["scan_completed"] is True

        # Threat detected (rc=1)
        with _run_mock(1, f"{f}: Eicar-Signature FOUND\n"):
            res = clamav_mod.scan_file_with_clamav(f)
            assert res["status"] == "threat_detected"
            assert res["verdict"] == "Threat detected"
            assert res["detection_name"] == "Eicar-Signature"
            assert res["scan_completed"] is True

        # Limit exceeded (rc=1) -> Inconclusive, NOT clean and NOT confirmed malware
        with _run_mock(1, f"{f}: Heuristics.Limits.Exceeded.MaxFiles FOUND\n"):
            res = clamav_mod.scan_file_with_clamav(f)
            assert res["status"] == "inconclusive"
            assert res["verdict"] == "Inconclusive"
            assert res["scan_completed"] is False

        # Error (rc=2) -> Inconclusive
        with _run_mock(2, ""):
            res = clamav_mod.scan_file_with_clamav(f)
            assert res["status"] == "error"
            assert res["verdict"] == "Inconclusive"
            assert res["scan_completed"] is False

        # Timeout -> Inconclusive
        with patch.object(
            clamav_mod.subprocess,
            "run",
            side_effect=clamav_mod.subprocess.TimeoutExpired(cmd="clamscan", timeout=1),
        ):
            res = clamav_mod.scan_file_with_clamav(f, timeout_seconds=1)
            assert res["status"] == "timeout"
            assert res["verdict"] == "Inconclusive"
            assert res["scan_completed"] is False


def test_clamav_detection_never_overridden_by_benign_pe_model(client: TestClient):
    class BenignPePredictor:
        model_loaded = True
        scaler_loaded = True
        config_loaded = True

        def predict_pe_file(self, file_path: Path, filename: str):
            return {
                "filename": filename,
                "sha256": "a" * 64,
                "prediction": "Benign",
                "malicious_probability": 0.02,
                "threshold": 0.5,
                "model_name": "mock_pe_cnn",
                "probability_calibrated": False,
                "file_metadata": {"file_size_bytes": 1024, "is_dll": False},
            }

    mock_clam = {
        "available": True,
        "status": "threat_detected",
        "verdict": "Threat detected",
        "scan_completed": True,
        "detection_name": "Win.Test.EICAR_HDB-1",
        "incomplete_reason": None,
        "return_code": 1,
        "limits": {},
        "message": "ClamAV signature match: Win.Test.EICAR_HDB-1",
    }

    with patch.object(malware_router_mod, "scan_file_with_clamav", return_value=mock_clam), \
         patch.object(malware_router_mod, "get_malware_predictor", return_value=BenignPePredictor()):
        r = client.post(
            "/api/malware/analyze",
            files={"file": ("test.exe", build_pe32(False), "application/octet-stream")},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["overall_verdict"] == "Threat detected"
        assert body["clamav_detection"] == "Win.Test.EICAR_HDB-1"
        assert body["pe_analysis"]["prediction"] == "Benign"

    # Verify history recorded the new columns safely
    hist = client.get("/api/malware/history").json()
    assert hist["stats"]["total_scans"] >= 1
    assert any(item["clamav_detection"] == "Win.Test.EICAR_HDB-1" for item in hist["history"])


def test_content_file_type_detection(tmp_path: Path):
    pdf = tmp_path / "doc.exe"
    pdf.write_bytes(b"%PDF-1.7\ncontent")
    ft = detect_file_type(pdf, "doc.exe")
    assert ft["mime_type"] == "application/pdf"
    assert ft["extension_mismatch"] is True
    assert ft["is_pe_candidate"] is False

    pe = tmp_path / "readme.txt"
    pe.write_bytes(build_pe32(False))
    ft_pe = detect_file_type(pe, "readme.txt")
    assert ft_pe["is_pe_candidate"] is True
    assert ft_pe["extension_mismatch"] is True


def test_png_zip_pe_uploads_when_clamav_unavailable(client: TestClient):
    unavail = {
        "available": False,
        "status": "unavailable",
        "verdict": "Scanner unavailable",
        "scan_completed": False,
        "detection_name": None,
        "incomplete_reason": "ClamAV binary missing",
        "return_code": None,
        "limits": {},
        "message": "ClamAV unavailable",
    }
    with patch.object(malware_router_mod, "scan_file_with_clamav", return_value=unavail):
        r_png = client.post(
            "/api/malware/analyze",
            files={"file": ("sample.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "image/png")},
        )
        assert r_png.status_code == 200
        assert r_png.json()["detected_file_type"]["mime_type"] == "image/png"
        assert r_png.json()["overall_verdict"] == "Scanner unavailable"

        r_zip = client.post(
            "/api/malware/analyze",
            files={"file": ("sample.zip", b"PK\x03\x04\x14\x00\x00\x00\x00\x00", "application/zip")},
        )
        assert r_zip.status_code == 200
        assert r_zip.json()["detected_file_type"]["mime_type"] == "application/zip"
        assert r_zip.json()["overall_verdict"] == "Scanner unavailable"

        # PE with ClamAV unavailable + PE model working -> Overall Inconclusive (NOT clean)
        r_pe = client.post(
            "/api/malware/analyze",
            files={"file": ("sample.exe", build_pe32(False), "application/octet-stream")},
        )
        assert r_pe.status_code == 200
        body = r_pe.json()
        assert body["clamav"]["verdict"] == "Scanner unavailable"
        assert body["pe_analysis"] is not None
        assert body["overall_verdict"] in {"Inconclusive", "Threat detected"}
        assert body["overall_verdict"] != "No known threat found"
