from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.core.config import PASSWORD_MIN_LENGTH
from app.schemas.scan import UtcDatetime


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(
        min_length=PASSWORD_MIN_LENGTH,
        # Upper bound stops very large inputs being sent to the hasher.
        max_length=128,
    )


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    created_at: UtcDatetime
