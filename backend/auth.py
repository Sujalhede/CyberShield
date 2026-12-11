import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import bcrypt
from jose import JWTError, jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session
from dotenv import load_dotenv

from database import get_db, User

load_dotenv()

ENVIRONMENT = os.getenv("ENVIRONMENT", "development").lower()
SECRET_KEY = os.getenv("JWT_SECRET_KEY")
if not SECRET_KEY:
    if ENVIRONMENT == "production":
        raise RuntimeError("JWT_SECRET_KEY must be set when ENVIRONMENT=production")
    SECRET_KEY = os.urandom(32).hex()
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24 * 7  # 7 days
VALID_ROLES = {"admin", "analyst", "viewer"}

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


@dataclass
class CurrentUser:
    email: str
    role: str = "analyst"
    user_id: int | None = None


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))


def get_password_hash(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_token_payload(token: str) -> dict:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str | None = payload.get("sub")
        if not email:
            raise credentials_exception
        return payload
    except JWTError as exc:
        raise credentials_exception from exc


def verify_token(token: str = Depends(oauth2_scheme)) -> str:
    payload = decode_token_payload(token)
    return str(payload["sub"])


def verify_token_value(token: str) -> str:
    """Validate a bearer token supplied outside FastAPI's HTTP dependency flow."""
    payload = decode_token_payload(token)
    return str(payload["sub"])


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> CurrentUser:
    payload = decode_token_payload(token)
    email = str(payload["sub"]).strip().lower()
    db_user = db.query(User).filter(User.email == email).first()
    if not db_user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account not found or no longer active",
            headers={"WWW-Authenticate": "Bearer"},
        )
    role = (db_user.role or payload.get("role") or "analyst").lower()
    if role not in VALID_ROLES:
        role = "viewer"
    return CurrentUser(email=db_user.email, role=role, user_id=db_user.id)


def require_roles(*allowed_roles: str):
    allowed = {r.lower() for r in allowed_roles}

    def _dependency(current_user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if current_user.role.lower() not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: role '{current_user.role}' cannot perform this action. Required: {sorted(allowed)}",
            )
        return current_user

    return _dependency
