"""Registration and login."""

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import EmailStr, TypeAdapter, ValidationError
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.auth.dependencies import get_current_user
from app.auth.security import (
    ACCESS, access_token_lifetime, create_token, hash_password,
    password_hasher, verify_password,
)
from app.core import config
from app.database import models
from app.database.session import get_db
from app.schemas.auth import RegisterRequest, TokenOut, UserOut

router = APIRouter(prefix="/api/auth", tags=["auth"])

# Limits are per client IP address.
limiter = Limiter(key_func=get_remote_address)

INVALID_LOGIN = "Invalid email or password."


def find_user(db, email):
    return db.scalar(
        select(models.User).where(models.User.email == email.lower())
    )


@router.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create an account",
)
@limiter.limit("10/hour")
def register(request: Request, body: RegisterRequest, db=Depends(get_db)):
    """Create an account. Log in afterwards with POST /api/auth/login.

    Rate limited, because telling the user that an email is taken also
    tells anyone else that the address has an account.
    """

    taken = HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail="An account with this email already exists. Log in instead.",
    )
    email = body.email.lower()

    if find_user(db, email) is not None:
        raise taken

    user = models.User(email=email, password_hash=hash_password(body.password))
    db.add(user)

    try:
        db.commit()
    except IntegrityError:
        # Registered by a simultaneous request.
        db.rollback()
        raise taken

    return user


@router.post(
    "/login",
    response_model=TokenOut,
    summary="Log in (put the email in the username field)",
)
@limiter.limit(config.LOGIN_RATE_LIMIT)
def login(
    request: Request,
    form: OAuth2PasswordRequestForm = Depends(),
    remember_me: bool = Form(False),
    db=Depends(get_db),
):
    invalid = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=INVALID_LOGIN,
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        email = TypeAdapter(EmailStr).validate_python(form.username).lower()
    except ValidationError:
        verify_password(None, form.password)  # same timing as a real check
        raise invalid

    user = find_user(db, email)

    if not verify_password(user.password_hash if user else None, form.password):
        raise invalid

    if password_hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(form.password)
        db.commit()

    lifetime = access_token_lifetime(remember_me)

    return {
        "access_token": create_token(user.id, ACCESS, lifetime),
        "token_type": "bearer",
        "expires_in": int(lifetime.total_seconds()),
    }


@router.get("/me", response_model=UserOut, summary="The logged-in user")
def me(user=Depends(get_current_user)):
    return user
