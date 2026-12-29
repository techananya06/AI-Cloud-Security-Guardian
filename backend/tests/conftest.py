import os
import sys
import tempfile

# Ensure backend root is importable
BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

# Configure isolated test environment BEFORE importing app modules
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["ENVIRONMENT"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp_db.name}"
os.environ["SEED_DEMO_DATA"] = "true"
os.environ["CELERY_TASK_ALWAYS_EAGER"] = "true"
os.environ["GEMINI_API_KEY"] = ""
os.environ["REPORTS_DIR"] = tempfile.mkdtemp(prefix="guardian_test_reports_")

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.session import Base, engine, SessionLocal
from app.services.seeder import seed_initial_data


@pytest.fixture(scope="session")
def client():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()
    with TestClient(app) as c:
        yield c


def get_auth_headers(client: TestClient, email: str, password: str = "Guardian123!") -> dict:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
