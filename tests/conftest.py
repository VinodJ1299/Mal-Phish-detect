"""
Pytest configuration for PhishGuard.

Guarantees all tests run against an isolated temporary SQLite database under
pytest's temp directory and NEVER open, modify, or clear database/phishguard.db.
"""

import os
import sys
import tempfile
from pathlib import Path

import pytest

PROJECT_DIR = Path(__file__).resolve().parent.parent
MALWARE_DIR = PROJECT_DIR / "malware_detection"
PROD_DB_PATH = (PROJECT_DIR / "database" / "phishguard.db").resolve()

# Set PHISHGUARD_DB_PATH BEFORE any backend or router module is imported so
# module initialization cannot touch the production database.
_SESSION_TMP_DIR = Path(tempfile.mkdtemp(prefix="phishguard_pytest_")).resolve()
_SESSION_DB_PATH = (_SESSION_TMP_DIR / "test_phishguard.db").resolve()
assert _SESSION_DB_PATH != PROD_DB_PATH, "Refusing to run tests against production DB!"
os.environ["PHISHGUARD_DB_PATH"] = str(_SESSION_DB_PATH)

if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))
if str(MALWARE_DIR) not in sys.path:
    sys.path.insert(0, str(MALWARE_DIR))


@pytest.fixture(scope="session")
def test_db_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    db_file = (tmp_path_factory.mktemp("phishguard_db") / "test_phishguard.db").resolve()
    assert db_file != PROD_DB_PATH
    assert PROJECT_DIR / "database" not in db_file.parents
    return db_file


@pytest.fixture(scope="module")
def client(test_db_path: Path):
    import backend.main as main_mod
    import router as malware_router_mod
    from fastapi.testclient import TestClient

    prev_main_db = main_mod.DB_PATH
    prev_mal_db = malware_router_mod.DB_PATH

    main_mod.DB_PATH = test_db_path
    malware_router_mod.DB_PATH = test_db_path

    # Hard safety guard before launching TestClient
    assert Path(main_mod.DB_PATH).resolve() != PROD_DB_PATH
    assert Path(malware_router_mod.DB_PATH).resolve() != PROD_DB_PATH
    assert (PROJECT_DIR / "database") not in Path(main_mod.DB_PATH).resolve().parents
    assert (PROJECT_DIR / "database") not in Path(malware_router_mod.DB_PATH).resolve().parents

    try:
        with TestClient(main_mod.app) as c:
            yield c
    finally:
        main_mod.DB_PATH = prev_main_db
        malware_router_mod.DB_PATH = prev_mal_db


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    import shutil

    if _SESSION_TMP_DIR.exists():
        shutil.rmtree(_SESSION_TMP_DIR, ignore_errors=True)
