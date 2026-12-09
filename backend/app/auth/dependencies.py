from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

from app.auth.security import ACCESS, InvalidToken, decode_token
from app.database import models
from app.database.session import get_db

# The login endpoint is a standard OAuth2 password form, which also makes
# Swagger's "Authorize" button work.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

# For routes that accept another credential too (report links).
oauth2_scheme_optional = OAuth2PasswordBearer(
    tokenUrl="/api/auth/login", auto_error=False
)


def unauthorised(detail="Not authenticated."):
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(token: str = Depends(oauth2_scheme), db=Depends(get_db)):
    """Return the logged-in user, or respond 401."""

    try:
        claims = decode_token(token, ACCESS)
    except InvalidToken:
        raise unauthorised("Your session has expired. Please log in again.")

    user = db.get(models.User, claims["user_id"])

    if user is None:
        raise unauthorised()

    return user
