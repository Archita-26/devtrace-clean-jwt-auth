"""
JWT Authentication & Role-Based Access Control (RBAC) Service.
Handles user registration with PBKDF2 hashing, JWT signing, and permission gating.
"""

import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, Optional
import jwt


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
            "iat": now,
            "exp": now + timedelta(minutes=self.token_expiry_minutes),
        }
        return jwt.encode(payload, self.secret_key, algorithm="HS256")

    def authorize(self, token: str, required_role: Optional[str] = None) -> Dict[str, Any]:
        """Decodes token and verifies role permissions."""
        try:
            claims = jwt.decode(token, self.secret_key, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            raise PermissionError("Token has expired")
        except jwt.InvalidTokenError:
            raise PermissionError("Invalid token")

        if required_role:
            user_role = claims.get("role")
            if user_role != required_role and user_role != "admin":
                raise PermissionError(f"Insufficient permissions: requires {required_role}")

        return claims
