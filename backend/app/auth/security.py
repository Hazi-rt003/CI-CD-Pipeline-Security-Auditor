"""Password hashing and signed tokens (JWT)."""

from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.core import config

ALGORITHM = "HS256"

# Token purposes. Each token says what it is for, so (for example) a
# report-link token can never be used to log in.
ACCESS = "access"
REPORT = "report"

# Argon2id with the library's recommended parameters.
password_hasher = PasswordHasher()

# Checked when the email is unknown, so a failed login takes as long
# whether or not the account exists (no timing-based email probing).
DUMMY_HASH = password_hasher.hash("not-a-real-password")


class InvalidToken(Exception):
    pass


def require_secret_key():
    if len(config.SECRET_KEY) < 32:
        raise RuntimeError(
            "SECRET_KEY is missing or too short. Set it in backend/.env, e.g. "
            "python -c \"import secrets; print(secrets.token_urlsafe(48))\""
        )


def hash_password(password):
    return password_hasher.hash(password)


def verify_password(password_hash, password):
    """Return True if the password matches. Always does the full work."""

    try:
        return password_hasher.verify(password_hash or DUMMY_HASH, password) \
            and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def create_token(user_id, purpose, lifetime, **claims):
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "type": purpose,
        "iat": now,
        "exp": now + lifetime,
        **claims,
    }
    return jwt.encode(payload, config.SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token, purpose):
    """Return the token's claims, or raise InvalidToken if it is forged,
    expired, or meant for a different purpose."""

    try:
        claims = jwt.decode(
            token,
            config.SECRET_KEY,
            algorithms=[ALGORITHM],
            options={"require": ["sub", "type", "exp"]},
        )
    except jwt.PyJWTError as error:
        raise InvalidToken(str(error)) from error

    if claims.get("type") != purpose:
        raise InvalidToken("Wrong token type.")

    try:
        claims["user_id"] = int(claims["sub"])
    except (TypeError, ValueError):
        raise InvalidToken("Invalid subject.")

    return claims


def access_token_lifetime(remember_me):
    if remember_me:
        return timedelta(days=config.REMEMBER_ME_DAYS)

    return timedelta(minutes=config.ACCESS_TOKEN_MINUTES)
