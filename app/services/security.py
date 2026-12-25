import hashlib

from passlib.context import CryptContext

_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto", bcrypt__rounds=12)


# Checked when an email doesn't exist, so a login costs one bcrypt run either way.
DUMMY_HASH = _pwd_context.hash("no-account-uses-this")


def hash_password(plain: str) -> str:
    return _pwd_context.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    return _pwd_context.verify(plain, hashed)


def hash_token(token: str) -> str:
    """SHA-256 fingerprint stored in DB instead of the raw refresh token."""
    return hashlib.sha256(token.encode()).hexdigest()
