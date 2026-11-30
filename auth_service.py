"""
JWT Authentication & Role-Based Access Control (RBAC) Service.
Handles user registration with PBKDF2 hashing, JWT signing, and permission gating.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, Optional


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


class AuthService:
    """Manages user registration, password verification, and JWT authorization."""

    def __init__(self, secret_key: Optional[str] = None, token_expiry_minutes: int = 60):
        self.secret_key = secret_key or os.getenv("JWT_SECRET_KEY", "devtrace-ai-jwt-secret-key-32chars")
        self.token_expiry_minutes = token_expiry_minutes
        self._users: Dict[str, Dict[str, Any]] = {}

    def _hash_password(self, password: str, salt: Optional[bytes] = None) -> tuple[bytes, str]:
        """Hashes password with PBKDF2-HMAC-SHA256."""
        if salt is None:
            salt = secrets.token_bytes(16)
        pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000)
        return salt, pwd_hash.hex()

    def register(self, username: str, password: str, role: str = "user") -> Dict[str, Any]:
        """Registers a new user with salted password hash and assigned role."""
        username = username.strip()
        if not username:
            raise ValueError("Username cannot be empty")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters")
        if role not in ("user", "admin"):
            raise ValueError(f"Invalid role: {role}")
        if username in self._users:
            raise ValueError(f"User '{username}' already exists")

        salt, hash_hex = self._hash_password(password)
        user_record = {
            "username": username,
            "salt": salt,
            "password_hash": hash_hex,
            "role": role,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self._users[username] = user_record
        return {"username": username, "role": role}

    def login(self, username: str, password: str) -> str:
        """Verifies credentials and returns signed JWT token."""
        user = self._users.get(username.strip())
        if not user:
            raise ValueError("Invalid username or password")

        _, test_hash = self._hash_password(password, user["salt"])
        if test_hash != user["password_hash"]:
            raise ValueError("Invalid username or password")

        now = datetime.now(timezone.utc)
        payload = {
            "sub": user["username"],
            "role": user["role"],
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=self.token_expiry_minutes)).timestamp()),
        }
        header_b64 = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig = hmac.new(self.secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
        return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"

    def authorize(self, token: str, required_role: Optional[str] = None) -> Dict[str, Any]:
        """Decodes token and verifies role permissions."""
        try:
            parts = token.split(".")
            if len(parts) != 3:
                raise PermissionError("Invalid token")
            header_b64, payload_b64, sig_b64 = parts
            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            expected_sig = hmac.new(self.secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
            if not hmac.compare_digest(_b64url_decode(sig_b64), expected_sig):
                raise PermissionError("Invalid token")
            claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except PermissionError:
            raise
        except Exception:
            raise PermissionError("Invalid token")

        if int(datetime.now(timezone.utc).timestamp()) > int(claims.get("exp", 0)):
            raise PermissionError("Token has expired")

        if required_role:
            user_role = claims.get("role")
            if user_role != required_role and user_role != "admin":
                raise PermissionError(f"Insufficient permissions: requires {required_role}")

        return claims
