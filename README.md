# Secure Auth API

Email and password authentication in FastAPI: short-lived access tokens, rotating refresh tokens, account lockout and rate limits. I wrote it to work through the details that are easy to get almost right, and the tests cover those details.

## The interesting parts

**A stolen refresh token gives itself away.** Every refresh replaces the token. If an old one is used again, someone has a copy, so every session of that user is revoked.

**Two refreshes at once can't both win.** The token is checked and revoked in a single `UPDATE`. A separate read and write would let two simultaneous requests through with the same token. A test lines up two requests to prove it.

**Login takes the same work for unknown emails.** Both cases cost exactly one bcrypt run. An earlier version hashed *and* verified for unknown emails, which made them twice as slow and gave away the thing it was meant to hide. The test counts bcrypt calls instead of measuring time.

**No default secret.** Without a `SECRET_KEY` of at least 32 characters the app doesn't start.

The logic is in [`auth_service.py`](app/services/auth_service.py) and the tests are in [`tests/test_auth.py`](tests/test_auth.py). CI runs them on SQLite and PostgreSQL.

## Refresh token rotation

```mermaid
sequenceDiagram
    participant C as Client
    participant T as Someone with a copy
    participant A as API
    C->>A: refresh with token A
    A-->>C: token B (A is revoked)
    T->>A: refresh with token A
    A-->>T: 401, and every session is revoked
    C->>A: refresh with token B
    A-->>C: 401, log in again
```

## Run it

Python 3.12:

```bash
git clone https://github.com/KirilShy/secure-auth-api.git && cd secure-auth-api
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"   # paste into SECRET_KEY
uvicorn app.main:app --reload
```

Interactive docs are at <http://localhost:8000/docs>. Run the tests with `pytest`. With Docker, fill in `.env` and run `docker compose up --build`.

## Endpoints

| Method | Path | What it does | Limit per IP |
|---|---|---|---|
| POST | `/api/auth/register` | Create an account | 5/min |
| POST | `/api/auth/login` | Get an access and a refresh token | 10/min |
| POST | `/api/auth/refresh` | Swap a refresh token for a new pair | 30/min |
| GET | `/api/auth/me` | Read your profile | |
| PATCH | `/api/auth/me/password` | Change the password and revoke all sessions | |
| POST | `/api/auth/logout` | Revoke one session | |
| POST | `/api/auth/logout-all` | Revoke every session | |

Access tokens last 15 minutes and refresh tokens 7 days. The database stores only SHA-256 hashes of refresh tokens. Five wrong passwords lock an account for 15 minutes.

## Known limits

- Registration says when an email is taken, and only real accounts can be locked, so an attacker can still find out which emails exist. Closing that needs email verification.
- Rate limits are kept in memory. More than one server process needs a shared store such as Redis.
- There is no email verification, password reset or second factor.
- Expired refresh tokens are not cleaned up.
- An access token stays valid until it expires, even after logout.

## Licence

MIT
