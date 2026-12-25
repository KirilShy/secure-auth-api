from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from app.config import Settings
from app.limiter import limiter
from app.services import auth_service, security

from .conftest import EMAIL, PASSWORD


def login(client, email=EMAIL, password=PASSWORD):
    return client.post("/api/auth/login", json={"email": email, "password": password})


def refresh(client, token):
    return client.post("/api/auth/refresh", json={"refresh_token": token})


def bearer(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def test_register_login_and_read_profile(client, tokens):
    profile = client.get("/api/auth/me", headers=bearer(tokens))
    assert profile.status_code == 200
    assert profile.json()["email"] == EMAIL
    assert "password_hash" not in profile.json()


def test_unknown_email_costs_the_same_as_a_wrong_password(client, tokens, monkeypatch):
    """Counts bcrypt operations instead of measuring time, so it can't be flaky."""
    calls = []
    for name in ("hash", "verify"):
        original = getattr(security._pwd_context, name)
        monkeypatch.setattr(
            security._pwd_context, name, lambda *a, _o=original, _n=name, **k: (calls.append(_n), _o(*a, **k))[1]
        )

    known = login(client, password="WrongPass1")
    known_calls = calls.copy()
    calls.clear()
    unknown = login(client, email="nobody@example.com", password="WrongPass1")

    assert calls == known_calls == ["verify"]
    assert known.status_code == unknown.status_code == 401
    assert known.json() == unknown.json()


def test_account_locks_after_five_failures_even_for_the_right_password(client, tokens):
    for _ in range(5):
        assert login(client, password="WrongPass1").status_code == 401
    assert login(client).status_code == 429


def test_reusing_a_refresh_token_ends_every_session(client, tokens):
    second = refresh(client, tokens["refresh_token"])
    assert second.status_code == 200
    assert refresh(client, tokens["refresh_token"]).status_code == 401
    assert refresh(client, second.json()["refresh_token"]).status_code == 401


def test_two_simultaneous_refreshes_cannot_both_succeed(client, tokens, monkeypatch):
    """Both requests get past token verification before either one touches the database."""
    barrier = Barrier(2, timeout=5)
    original = auth_service.verify_refresh_token_payload

    def verify_then_wait(token):
        payload = original(token)
        barrier.wait()
        return payload

    monkeypatch.setattr(auth_service, "verify_refresh_token_payload", verify_then_wait)
    with ThreadPoolExecutor(2) as pool:
        codes = list(pool.map(lambda _: refresh(client, tokens["refresh_token"]).status_code, range(2)))
    assert sorted(codes) == [200, 401]


def test_access_and_refresh_tokens_are_not_interchangeable(client, tokens):
    assert refresh(client, tokens["access_token"]).status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {tokens['refresh_token']}"}).status_code == 401


def test_changing_the_password_revokes_sessions(client, tokens):
    response = client.patch(
        "/api/auth/me/password",
        headers=bearer(tokens),
        json={"current_password": PASSWORD, "new_password": "NewSecure2"},
    )
    assert response.status_code == 200
    assert refresh(client, tokens["refresh_token"]).status_code == 401
    assert login(client, password="NewSecure2").status_code == 200


def test_logout_revokes_the_session(client, tokens):
    client.post("/api/auth/logout", headers=bearer(tokens), json={"refresh_token": tokens["refresh_token"]})
    assert refresh(client, tokens["refresh_token"]).status_code == 401


@pytest.mark.parametrize("password", ["short1A", "alllowercase1", "NoDigitsHere"])
def test_weak_passwords_are_rejected(client, password):
    assert client.post("/api/auth/register", json={"email": EMAIL, "password": password}).status_code == 422


def test_login_is_rate_limited(client):
    limiter.enabled = True
    limiter.reset()
    codes = [login(client, email="nobody@example.com").status_code for _ in range(11)]
    assert codes == [401] * 10 + [429]


@pytest.mark.parametrize("key", ["", "too-short"])
def test_app_refuses_to_start_with_a_weak_secret(key):
    with pytest.raises(ValueError):
        Settings(secret_key=key, _env_file=None)
