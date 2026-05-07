import uuid
from datetime import datetime, timedelta, timezone

import jwt

from app.config import settings

_ALGORITHM = "HS256"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def create_access_token(user_id: str, role: str) -> tuple[str, int]:
    """Returns (encoded_jwt, expires_in_seconds)."""
    expire = _utcnow() + timedelta(minutes=settings.access_token_expire_minutes)
    payload = {
        "sub":  user_id,
        "role": role,
        "type": "access",
        "iat":  _utcnow(),
        "exp":  expire,
    }
    token = jwt.encode(payload, settings.secret_key, algorithm=_ALGORITHM)
    return token, settings.access_token_expire_minutes * 60


def create_refresh_token(user_id: str) -> tuple[str, datetime]:
    """Returns (encoded_jwt, expires_at_naive_utc) for DB storage."""
    expires_at = _utcnow() + timedelta(days=settings.refresh_token_expire_days)
    payload = {
        "sub":  user_id,
        "type": "refresh",
        "jti":  str(uuid.uuid4()),  # unique per-token ID enables fine-grained revocation
        "iat":  _utcnow(),
        "exp":  expires_at,
    }
    token = jwt.encode(payload, settings.secret_key, algorithm=_ALGORITHM)
    return token, expires_at.replace(tzinfo=None)  # naive UTC for SQLAlchemy


def verify_access_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise ValueError("Access token has expired")
    except jwt.InvalidTokenError:
        raise ValueError("Invalid access token")
    if payload.get("type") != "access":
        raise ValueError("Not an access token")
    return payload


def verify_refresh_token_payload(token: str) -> dict:
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise ValueError("Refresh token has expired")
    except jwt.InvalidTokenError:
        raise ValueError("Invalid refresh token")
    if payload.get("type") != "refresh":
        raise ValueError("Not a refresh token")
    return payload
