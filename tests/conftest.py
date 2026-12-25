import os

os.environ["SECRET_KEY"] = "test-key-that-is-long-enough-for-hs256-signing"
os.environ["DATABASE_URL"] = os.environ.get("TEST_DATABASE_URL", "sqlite:///./test.db")

import pytest
from fastapi.testclient import TestClient

from app.database import Base, engine
from app.limiter import limiter
from app.main import app

EMAIL, PASSWORD = "user@example.com", "SecurePass1"


@pytest.fixture(autouse=True)
def clean_database():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    limiter.enabled = False
    yield
    limiter.enabled = True


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def tokens(client):
    client.post("/api/auth/register", json={"email": EMAIL, "password": PASSWORD})
    return client.post("/api/auth/login", json={"email": EMAIL, "password": PASSWORD}).json()
