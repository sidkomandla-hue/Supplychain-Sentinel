import hashlib
import hmac
import os
import secrets
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from uuid import UUID

import jwt
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.user import User, UserRole

TOKEN_LIFETIME = timedelta(minutes=30)
PASSWORD_SCRYPT_N = 2**14
PASSWORD_SCRYPT_R = 8
PASSWORD_SCRYPT_P = 1


class AuthenticationError(Exception):
    pass


class AuthConfigurationError(Exception):
    pass


class UserConflict(Exception):
    pass


class UserNotFound(Exception):
    pass


def _secret_key() -> str:
    secret = os.getenv("AUTH_SECRET_KEY", "")
    if len(secret.encode("utf-8")) < 32:
        raise AuthConfigurationError(
            "AUTH_SECRET_KEY must contain at least 32 bytes; generate a unique secret."
        )
    return secret


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=PASSWORD_SCRYPT_N,
        r=PASSWORD_SCRYPT_R,
        p=PASSWORD_SCRYPT_P,
    )
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, password_hash: str) -> bool:
    try:
        algorithm, salt_hex, digest_hex = password_hash.split("$")
        if algorithm != "scrypt":
            return False
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=PASSWORD_SCRYPT_N,
            r=PASSWORD_SCRYPT_R,
            p=PASSWORD_SCRYPT_P,
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


@lru_cache(maxsize=1)
def _dummy_password_hash() -> str:
    return hash_password(secrets.token_urlsafe(32))


def create_user(
    db: Session,
    username: str,
    password: str,
    *,
    role: UserRole = UserRole.ANALYST,
    is_admin: bool | None = None,
) -> User:
    if is_admin is not None:
        role = UserRole.ADMIN if is_admin else UserRole.ANALYST
    normalized_username = username.strip().casefold()
    user = User(
        username=normalized_username,
        password_hash=hash_password(password),
        role=role,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise UserConflict("A user with that username already exists") from exc
    db.refresh(user)
    return user


def list_users(db: Session) -> list[User]:
    return list(db.scalars(select(User).order_by(User.username)).all())


def deactivate_user(db: Session, user_id: UUID, actor_id: UUID) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise UserNotFound("User not found")
    if user.id == actor_id:
        raise UserConflict("Administrators cannot deactivate their own account")
    if not user.is_active:
        return user
    user.is_active = False
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(db: Session, username: str, password: str) -> User | None:
    user = db.scalar(
        select(User).where(User.username == username.strip().casefold())
    )
    stored_hash = user.password_hash if user is not None else _dummy_password_hash()
    password_is_valid = verify_password(password, stored_hash)
    if user is None or not user.is_active or not password_is_valid:
        return None
    return user


def create_access_token(user: User) -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": str(user.id),
            "iat": now,
            "exp": now + TOKEN_LIFETIME,
        },
        _secret_key(),
        algorithm="HS256",
    )


def get_token_user_id(token: str) -> UUID:
    try:
        payload = jwt.decode(
            token,
            _secret_key(),
            algorithms=["HS256"],
            options={"require": ["sub", "exp", "iat"]},
        )
        subject = payload.get("sub")
        if not isinstance(subject, str):
            raise AuthenticationError("Invalid bearer token")
        return UUID(subject)
    except (jwt.PyJWTError, ValueError) as exc:
        raise AuthenticationError("Invalid or expired bearer token") from exc
