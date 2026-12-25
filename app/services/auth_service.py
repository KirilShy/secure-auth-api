from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.user import RefreshToken, User
from app.services.security import DUMMY_HASH, hash_password, hash_token, verify_password
from app.services.token_service import (
    create_access_token,
    create_refresh_token,
    verify_refresh_token_payload,
)

_MAX_ATTEMPTS      = 5
_LOCKOUT_MINUTES   = 15


def _utcnow() -> datetime:
    """Naive UTC datetime for consistent DB storage and comparison."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ── Register ─────────────────────────────────────────────────────────────────

def register_user(db: Session, email: str, password: str) -> User:
    if db.query(User).filter(User.email == email.lower()).first():
        raise HTTPException(status_code=409, detail="Email already registered")
    user = User(email=email.lower(), password_hash=hash_password(password))
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


# ── Login ─────────────────────────────────────────────────────────────────────

def login_user(db: Session, email: str, password: str) -> tuple[str, str, int]:
    user = db.query(User).filter(User.email == email.lower()).first()

    if not user:
        # Same work as a wrong password, so response time doesn't reveal which emails exist.
        verify_password(password, DUMMY_HASH)
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is disabled")

    # Check lockout
    if user.locked_until and _utcnow() < user.locked_until:
        remaining = int((user.locked_until - _utcnow()).total_seconds() // 60) + 1
        raise HTTPException(
            status_code=429,
            detail=f"Account locked after {_MAX_ATTEMPTS} failed attempts. Try again in {remaining} minute(s).",
        )

    if not verify_password(password, user.password_hash):
        # Incremented by the database, so parallel guesses can't overwrite each other's count.
        user.failed_attempts = User.failed_attempts + 1
        db.flush()
        db.refresh(user)
        if user.failed_attempts >= _MAX_ATTEMPTS:
            user.locked_until    = _utcnow() + timedelta(minutes=_LOCKOUT_MINUTES)
            user.failed_attempts = 0
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Successful login — clear lockout state
    user.failed_attempts = 0
    user.locked_until    = None
    db.commit()

    return _issue_token_pair(db, user)


# ── Token refresh (rotation) ─────────────────────────────────────────────────

def refresh_tokens(db: Session, raw_refresh_token: str) -> tuple[str, str, int]:
    try:
        payload = verify_refresh_token_payload(raw_refresh_token)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc))

    # Checking and revoking in one UPDATE means that of two simultaneous requests
    # with the same token, only one can find it unrevoked.
    claimed = (
        db.query(RefreshToken)
        .filter(
            RefreshToken.token_hash == hash_token(raw_refresh_token),
            RefreshToken.revoked.is_(False),
        )
        .update({"revoked": True}, synchronize_session=False)
    )
    db.commit()

    if not claimed:
        # Token reuse detected — attacker or duplicated request.
        # Revoke every session for this user as a precaution.
        user_id = payload.get("sub")
        if user_id:
            db.query(RefreshToken).filter(RefreshToken.user_id == user_id).update(
                {"revoked": True}
            )
            db.commit()
        raise HTTPException(status_code=401, detail="Refresh token already used or revoked")

    user = db.query(User).filter(User.id == payload["sub"]).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found or inactive")

    return _issue_token_pair(db, user)


# ── Logout ────────────────────────────────────────────────────────────────────

def logout_user(db: Session, raw_refresh_token: str) -> None:
    record = (
        db.query(RefreshToken)
        .filter(RefreshToken.token_hash == hash_token(raw_refresh_token))
        .first()
    )
    if record:
        record.revoked = True
        db.commit()


def logout_all_sessions(db: Session, user_id: str) -> int:
    count = (
        db.query(RefreshToken)
        .filter(RefreshToken.user_id == user_id, RefreshToken.revoked.is_(False))
        .update({"revoked": True})
    )
    db.commit()
    return count


# ── Change password ───────────────────────────────────────────────────────────

def change_password(db: Session, user: User, current_password: str, new_password: str) -> None:
    if not verify_password(current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    user.password_hash = hash_password(new_password)
    # Revoke all sessions — force re-login everywhere after password change
    db.query(RefreshToken).filter(RefreshToken.user_id == user.id).update({"revoked": True})
    db.commit()


# ── Internal ──────────────────────────────────────────────────────────────────

def _issue_token_pair(db: Session, user: User) -> tuple[str, str, int]:
    access_token, expires_in        = create_access_token(user.id, user.role)
    raw_refresh_token, expires_at   = create_refresh_token(user.id)

    db.add(
        RefreshToken(
            user_id    = user.id,
            token_hash = hash_token(raw_refresh_token),
            expires_at = expires_at,
        )
    )
    db.commit()
    return access_token, raw_refresh_token, expires_in
