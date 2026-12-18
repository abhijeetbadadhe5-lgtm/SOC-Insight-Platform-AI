from datetime import datetime, timedelta
from typing import Optional, Any
from jose import jwt, JWTError
from passlib.context import CryptContext
import secrets
import string
import re

from app.config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except (ValueError, TypeError):
        return False


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def needs_rehash(hashed_password: str) -> bool:
    try:
        return pwd_context.needs_update(hashed_password)
    except (ValueError, TypeError):
        return False


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    issued_at = datetime.utcnow()
    to_encode.update({
        "exp": expire,
        "iat": issued_at,
        "type": "access",
        "jti": secrets.token_hex(16),
    })
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_refresh_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(days=7))
    issued_at = datetime.utcnow()
    to_encode.update({
        "exp": expire,
        "iat": issued_at,
        "type": "refresh",
        "jti": secrets.token_hex(16),
    })
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_api_key_token(data: dict, expires_days: int = 365) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=expires_days)
    to_encode.update({
        "exp": expire,
        "iat": datetime.utcnow(),
        "type": "api_key",
        "jti": secrets.token_hex(16),
    })
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def verify_token(token: str, token_type: str = "access") -> Optional[dict]:
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        if payload.get("type") != token_type:
            return None
        return payload
    except JWTError:
        return None


def decode_token_unsafe(token: str) -> Optional[dict]:
    try:
        return jwt.get_unverified_claims(token)
    except JWTError:
        return None


def generate_secure_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in password)
            and any(c.isupper() for c in password)
            and any(c.isdigit() for c in password)
            and any(c in "!@#$%^&*" for c in password)
        ):
            return password


def generate_api_key() -> str:
    return f"soc_{secrets.token_urlsafe(32)}"


def validate_password_strength(password: str) -> tuple:
    errors = []
    if len(password) < 8:
        errors.append("Password must be at least 8 characters long")
    if len(password) > 128:
        errors.append("Password must not exceed 128 characters")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must contain at least one uppercase letter")
    if not re.search(r"[a-z]", password):
        errors.append("Password must contain at least one lowercase letter")
    if not re.search(r"\d", password):
        errors.append("Password must contain at least one digit")
    common_passwords = ["password", "12345678", "qwerty123", "admin123", "letmein"]
    if password.lower() in common_passwords:
        errors.append("Password is too common, please choose a stronger password")
    return (len(errors) == 0, errors)


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def constant_time_compare(val1: str, val2: str) -> bool:
    return secrets.compare_digest(val1.encode(), val2.encode())


def mask_sensitive_data(value: str, visible_chars: int = 4) -> str:
    if not value or len(value) <= visible_chars:
        return "*" * len(value) if value else ""
    return value[:visible_chars] + "*" * (len(value) - visible_chars)


def sanitize_filename(filename: str) -> str:
    filename = re.sub(r"[^\w\s.\-]", "", filename)
    filename = filename.strip().replace(" ", "_")
    return filename[:255]


def is_safe_redirect_url(url: str, allowed_hosts: list) -> bool:
    if not url:
        return False
    if url.startswith("//"):
        return False
    if url.startswith("/") and not url.startswith("//"):
        return True
    for host in allowed_hosts:
        if url.startswith(f"https://{host}") or url.startswith(f"http://{host}"):
            return True
    return False