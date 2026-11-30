"""
Test suite for JWT Auth & Role-Based Access Control Service.
"""

import time
import pytest
from auth_service import AuthService


@pytest.fixture
def auth():
    return AuthService(secret_key="unit-test-secret-key-32-chars-long", token_expiry_minutes=60)


def test_register_and_login_success(auth):
    auth.register("archita", "securePass123", role="user")
    token = auth.login("archita", "securePass123")
    assert isinstance(token, str)
    assert len(token) > 20


def test_login_invalid_password_fails(auth):
    auth.register("jatin", "correctPassword", role="user")
    with pytest.raises(ValueError, match="Invalid username or password"):
        auth.login("jatin", "wrongPassword")


def test_authorize_valid_token(auth):
    auth.register("admin_user", "adminPassWord123", role="admin")
    token = auth.login("admin_user", "adminPassWord123")
    claims = auth.authorize(token, required_role="admin")
    assert claims["sub"] == "admin_user"
    assert claims["role"] == "admin"


def test_authorize_role_permission_gate(auth):
    auth.register("regular_user", "userPassWord123", role="user")
    token = auth.login("regular_user", "userPassWord123")
    # Regular user should fail when admin role is required
    with pytest.raises(PermissionError, match="Insufficient permissions"):
        auth.authorize(token, required_role="admin")


def test_expired_token_raises_error():
    short_auth = AuthService(secret_key="unit-test-secret-key-32-chars-long", token_expiry_minutes=-1)  # expired immediately
    short_auth.register("exp_user", "password123", role="user")
    token = short_auth.login("exp_user", "password123")
    
    with pytest.raises(PermissionError, match="Token has expired"):
        short_auth.authorize(token)
