import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import pyotp
from passlib.context import CryptContext
from jose import JWTError, jwt
from fastapi import HTTPException, Depends, status
from fastapi.security import OAuth2PasswordBearer
from sqlmodel import Session, select

from database.session import get_session
from models.user import User
from models.blacklist import TokenBlacklist

# ============================================================
# CONFIG
# ============================================================
# In real life this MUST come from an environment variable / .env file,
# never hardcoded and never committed to git.
SECRET_KEY = os.getenv("JWT_SECRET_KEY", "dev-only-secret-change-me")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
TEMP_TOKEN_EXPIRE_MINUTES = 5  # short-lived token used between login and 2FA step

# ============================================================
# PASSWORD HASHING
# ============================================================
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    """Hash a password using bcrypt."""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash."""
    return pwd_context.verify(plain_password, hashed_password)


# ============================================================
# JWT TOKEN
# ============================================================
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create a JWT access token."""
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire, "iat": datetime.now(timezone.utc)})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict:
    """Decode and validate a JWT access token. Raises JWTError if invalid/expired."""
    return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])


# ============================================================
# DEPENDENCIES
# ============================================================
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

credentials_exception = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


def is_token_blacklisted(token: str, session: Session) -> bool:
    result = session.exec(
        select(TokenBlacklist).where(TokenBlacklist.token == token)
    ).first()
    return result is not None


def get_current_user(
    token: str = Depends(oauth2_scheme),
    session: Session = Depends(get_session),
) -> User:
    """Get the current authenticated user from the token."""
    # Exercise 4: reject blacklisted (logged-out) tokens even if not yet expired
    if is_token_blacklisted(token, session):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_access_token(token)
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        # Reject temporary 2FA tokens from being used as full access tokens
        if payload.get("scope") == "2fa_pending":
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    user = session.exec(select(User).where(User.username == username)).first()
    if user is None:
        raise credentials_exception
    return user


def get_current_active_user(current_user: User = Depends(get_current_user)) -> User:
    """Get the current active user (must be active)."""
    if not current_user.is_active:
        raise HTTPException(status_code=400, detail="Inactive user")
    return current_user


def get_current_doctor(current_user: User = Depends(get_current_user)) -> User:
    """Get the current user if they are a doctor or admin."""
    if current_user.role not in ("doctor", "admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Doctor or admin privileges required",
        )
    return current_user


def get_current_admin(current_user: User = Depends(get_current_user)) -> User:
    """Get the current user if they are an admin."""
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    return current_user


# ============================================================
# PASSWORD RESET (Exercise 2)
# ============================================================
def generate_reset_token() -> str:
    """Generate a cryptographically secure, unguessable reset token."""
    return secrets.token_urlsafe(32)


# ============================================================
# 2FA (Exercise 5)
# ============================================================
def generate_2fa_secret() -> str:
    """Generate a base32 2FA secret (compatible with Google Authenticator etc.)."""
    return pyotp.random_base32()


def get_2fa_provisioning_uri(secret: str, username: str, issuer: str = "HealthTrack") -> str:
    """URI that can be turned into a QR code for the authenticator app."""
    return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def verify_2fa_code(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP 2FA code, allowing 1 window of clock drift."""
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=1)