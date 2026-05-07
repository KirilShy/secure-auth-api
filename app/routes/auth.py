from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.database import get_db
from app.limiter import limiter
from app.models.user import User
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    MessageResponse,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
    UserProfile,
)
from app.services import auth_service
from app.services.token_service import verify_access_token

router = APIRouter(prefix="/auth", tags=["Authentication"])

_oauth2 = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


# ── Auth dependency ───────────────────────────────────────────────────────────

async def current_user(
    token: str = Depends(_oauth2),
    db:    Session = Depends(get_db),
) -> User:
    try:
        payload = verify_access_token(token)
    except ValueError as exc:
        raise HTTPException(
            status_code=401,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        )
    user = db.query(User).filter(User.id == payload["sub"]).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found or inactive")
    return user


async def admin_only(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


# ── Public endpoints ──────────────────────────────────────────────────────────

@router.post(
    "/register",
    response_model=UserProfile,
    status_code=201,
    summary="Create a new account",
)
@limiter.limit("5/minute")
async def register(
    request: Request,
    body: RegisterRequest,
    db: Session = Depends(get_db),
):
    return auth_service.register_user(db, body.email, body.password)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Login — returns access + refresh tokens",
)
@limiter.limit("10/minute")
async def login(
    request: Request,
    body: LoginRequest,
    db: Session = Depends(get_db),
):
    access_token, refresh_token, expires_in = auth_service.login_user(
        db, body.email, body.password
    )
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
    )


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Rotate tokens — invalidates the used refresh token",
)
@limiter.limit("30/minute")
async def refresh(
    request: Request,
    body: RefreshRequest,
    db: Session = Depends(get_db),
):
    access_token, refresh_token, expires_in = auth_service.refresh_tokens(
        db, body.refresh_token
    )
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
    )


# ── Protected endpoints ───────────────────────────────────────────────────────

@router.get(
    "/me",
    response_model=UserProfile,
    summary="Get current user profile",
)
async def me(user: User = Depends(current_user)):
    return user


@router.patch(
    "/me/password",
    response_model=MessageResponse,
    summary="Change password — revokes all active sessions",
)
async def change_password(
    body: ChangePasswordRequest,
    db:   Session = Depends(get_db),
    user: User    = Depends(current_user),
):
    auth_service.change_password(db, user, body.current_password, body.new_password)
    return MessageResponse(message="Password changed. All sessions have been revoked — please log in again.")


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Revoke one refresh token (current session)",
)
async def logout(
    body: RefreshRequest,
    db:   Session = Depends(get_db),
    _:    User    = Depends(current_user),
):
    auth_service.logout_user(db, body.refresh_token)
    return MessageResponse(message="Logged out successfully")


@router.post(
    "/logout-all",
    response_model=MessageResponse,
    summary="Revoke all refresh tokens (all devices)",
)
async def logout_all(
    db:   Session = Depends(get_db),
    user: User    = Depends(current_user),
):
    count = auth_service.logout_all_sessions(db, user.id)
    return MessageResponse(message=f"Revoked {count} active session(s)")
