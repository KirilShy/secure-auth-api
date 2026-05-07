# Auth API

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=flat&logo=fastapi&logoColor=white)
![JWT](https://img.shields.io/badge/JWT-HS256-000000?style=flat&logo=jsonwebtokens&logoColor=white)
![bcrypt](https://img.shields.io/badge/bcrypt-12_rounds-4A90D9?style=flat)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat&logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)

Production-grade authentication microservice built with FastAPI. Demonstrates the security practices used in real-world backends: short-lived JWT access tokens, rotating refresh tokens, bcrypt password hashing, brute-force lockout, and per-IP rate limiting.

Auto-generated interactive docs at `/docs` (Swagger UI) and `/redoc`.

---

## Security Features

| Feature | Implementation |
|---|---|
| Password hashing | bcrypt — 12 rounds (intentionally slow to resist offline cracking) |
| Access tokens | JWT HS256 — 15-minute expiry |
| Refresh tokens | JWT HS256 — 7-day expiry, stored as SHA-256 hash in DB |
| Token rotation | Every `/refresh` call invalidates the used token and issues a new pair |
| Token reuse detection | Reusing a revoked refresh token revokes **all** sessions for that user |
| Brute-force lockout | Account locked for 15 min after 5 consecutive failed logins |
| Rate limiting | `/login` 10/min, `/register` 5/min, `/refresh` 30/min — per IP |
| Timing attack prevention | bcrypt runs even when the email doesn't exist (constant-time response) |
| Security headers | `X-Content-Type-Options`, `X-Frame-Options`, `X-XSS-Protection`, `Referrer-Policy` |
| SQL injection | SQLAlchemy ORM with parameterized queries throughout |

---

## Tech Stack

| Layer | Technology |
|---|---|
| Framework | FastAPI + Pydantic v2 |
| JWT | PyJWT 2.x |
| Password hashing | passlib + bcrypt |
| ORM | SQLAlchemy 2 |
| Rate limiting | slowapi |
| Database | SQLite (default) / PostgreSQL |

---

## Quick Start

### Local

```bash
git clone https://github.com/KirilShy/auth-api.git
cd auth-api

python -m venv .venv
# Windows:  .venv\Scripts\activate
# Mac/Linux: source .venv/bin/activate

pip install -r requirements.txt

cp .env.example .env
# Edit .env — set SECRET_KEY to a proper random value

uvicorn app.main:app --reload
```

Open **[http://localhost:8000/docs](http://localhost:8000/docs)** for the interactive Swagger UI.

### Docker

```bash
cp .env.example .env   # set SECRET_KEY
docker compose up --build
```

---

## API Reference

### `POST /api/auth/register`

```json
// Request
{ "email": "user@example.com", "password": "SecurePass1" }

// Response 201
{ "id": "uuid", "email": "user@example.com", "role": "user", "created_at": "..." }
```

Password rules: min 8 chars, at least one uppercase, one lowercase, one digit.

---

### `POST /api/auth/login`

```json
// Request
{ "email": "user@example.com", "password": "SecurePass1" }

// Response 200
{
  "access_token":  "eyJ...",
  "refresh_token": "eyJ...",
  "token_type":    "bearer",
  "expires_in":    900
}
```

Returns `429` with lockout message after 5 failed attempts.

---

### `POST /api/auth/refresh`

Exchange a refresh token for a new access + refresh pair. The old refresh token is **immediately revoked**.

```json
// Request
{ "refresh_token": "eyJ..." }

// Response 200 — same shape as /login
```

---

### `GET /api/auth/me` *(requires Bearer token)*

```json
{ "id": "uuid", "email": "user@example.com", "role": "user", "created_at": "..." }
```

---

### `PATCH /api/auth/me/password` *(requires Bearer token)*

```json
// Request
{ "current_password": "OldPass1", "new_password": "NewSecure2" }

// Response 200
{ "message": "Password changed. All sessions have been revoked — please log in again." }
```

---

### `POST /api/auth/logout` *(requires Bearer token)*

Revoke the current session's refresh token.

```json
{ "refresh_token": "eyJ..." }
```

---

### `POST /api/auth/logout-all` *(requires Bearer token)*

Revoke every active session for the current user (all devices).

---

## Project Structure

```
auth-api/
├── app/
│   ├── main.py                      # FastAPI app, middleware, route registration
│   ├── config.py                    # Pydantic settings from .env
│   ├── database.py                  # SQLAlchemy engine + session dependency
│   ├── limiter.py                   # shared slowapi Limiter instance
│   ├── models/
│   │   └── user.py                  # User + RefreshToken ORM models
│   ├── schemas/
│   │   └── auth.py                  # Pydantic request/response schemas
│   ├── routes/
│   │   └── auth.py                  # All /auth/* endpoints + current_user dependency
│   └── services/
│       ├── security.py              # bcrypt hashing, SHA-256 token fingerprinting
│       ├── token_service.py         # JWT encode/decode for access + refresh tokens
│       └── auth_service.py          # Business logic: register, login, refresh, logout
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── .env.example
```

---

## How Token Rotation Works

```
Client                          Server
  |                               |
  |-- POST /login --------------->|  Issues access_token (15m) + refresh_token (7d)
  |<-- { access, refresh } -------|  Stores SHA-256(refresh_token) in DB
  |                               |
  |  ... access token expires ... |
  |                               |
  |-- POST /refresh (token A) --->|  Looks up SHA-256(A) in DB
  |                               |  Marks A as revoked
  |<-- { new_access, token B } ---|  Issues new pair, stores SHA-256(B)
  |                               |
  |-- POST /refresh (token A) --->|  A is revoked — reuse detected!
  |                               |  Revokes ALL sessions for this user
  |<-- 401 Unauthorized ----------|
```

This ensures a stolen refresh token can only be used once. If an attacker replays it after the legitimate client has already rotated, all sessions are terminated.

---

## Switching to PostgreSQL

1. Add `psycopg2-binary` to `requirements.txt`
2. Update `.env`:
   ```
   DATABASE_URL=postgresql+psycopg2://postgres:password@localhost:5432/authdb
   ```
3. The rest of the code is database-agnostic (SQLAlchemy ORM).

---

## Production Checklist

- [ ] Set `SECRET_KEY` to output of `python -c "import secrets; print(secrets.token_hex(32))"`
- [ ] Use PostgreSQL instead of SQLite
- [ ] Run behind HTTPS (nginx / Caddy / cloud load balancer)
- [ ] Set `allow_origins` in CORS middleware to your frontend domain
- [ ] Add a periodic job to purge expired refresh tokens from the DB

---

## License

MIT — free to use, fork, and build on.
