"""
Unit tests for auth_router.py
Verifies:
1. Duplicate email detection (HTTP 409) with backend code message.
2. Unconfirmed email on login (HTTP 403).
3. Invalid credentials (HTTP 401).
4. Password and email validation (HTTP 422).
5. Successful registration message from backend code.
"""
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient
from firstapi import app

client = TestClient(app)


def test_register_validation_short_password():
    response = client.post(
        "/auth/register",
        json={
            "email": "student@test.com",
            "password": "123",
            "full_name": "طالب تجريبي",
            "role": "student",
        },
    )
    assert response.status_code == 422


def test_register_validation_missing_name():
    response = client.post(
        "/auth/register",
        json={
            "email": "student@test.com",
            "password": "Password123!",
            "full_name": "   ",
            "role": "student",
        },
    )
    assert response.status_code == 422


def test_register_duplicate_email_empty_identities():
    """Test duplicate email when Supabase returns user with empty identities (email enumeration protection)."""
    mock_sb = MagicMock()
    mock_user = MagicMock()
    mock_user.identities = []  # Empty identities indicates duplicate
    mock_response = MagicMock()
    mock_response.user = mock_user
    mock_sb.auth.sign_up.return_value = mock_response

    with patch("auth_router._get_sb", return_value=mock_sb):
        response = client.post(
            "/auth/register",
            json={
                "email": "existing_user@test.com",
                "password": "Password123!",
                "full_name": "طالب مسجل مسبقا",
                "role": "student",
            },
        )
        assert response.status_code == 409
        data = response.json()
        assert data["detail"]["code"] == "email_already_registered"
        assert "مسبقاً" in data["detail"]["message_ar"]


def test_register_success_message_from_backend():
    """Test new registration returns 201 and message defined directly in backend code."""
    mock_sb = MagicMock()
    mock_user = MagicMock()
    mock_user.id = "user-12345"
    mock_user.email = "new_student@test.com"
    mock_user.identities = [MagicMock()]  # Has identity -> new user
    mock_user.email_confirmed_at = None
    mock_response = MagicMock()
    mock_response.user = mock_user
    mock_sb.auth.sign_up.return_value = mock_response

    with patch("auth_router._get_sb", return_value=mock_sb):
        response = client.post(
            "/auth/register",
            json={
                "email": "new_student@test.com",
                "password": "Password123!",
                "full_name": "طالب جديد",
                "role": "student",
                "university": "جامعة الملك سعود",
                "major": "هندسة البرمجيات",
            },
        )
        assert response.status_code == 201
        data = response.json()
        assert data["status"] == "confirmation_required"
        assert "تم إنشاء الحساب بنجاح" in data["message_ar"]
        assert "بريدك الإلكتروني" in data["message_ar"]


def test_login_invalid_credentials():
    mock_sb = MagicMock()
    from supabase_auth.errors import AuthInvalidCredentialsError
    mock_sb.auth.sign_in_with_password.side_effect = AuthInvalidCredentialsError("Invalid login credentials")

    with patch("auth_router._get_sb", return_value=mock_sb):
        response = client.post(
            "/auth/login",
            json={"email": "wrong@test.com", "password": "WrongPassword!"},
        )
        assert response.status_code == 401
        data = response.json()
        assert data["detail"]["code"] == "invalid_credentials"
        assert "غير صحيحة" in data["detail"]["message_ar"]


def test_login_email_not_confirmed():
    mock_sb = MagicMock()
    from supabase_auth.errors import AuthApiError
    mock_sb.auth.sign_in_with_password.side_effect = AuthApiError("Email not confirmed", 400, "email_not_confirmed")

    with patch("auth_router._get_sb", return_value=mock_sb):
        response = client.post(
            "/auth/login",
            json={"email": "unconfirmed@test.com", "password": "Password123!"},
        )
        assert response.status_code == 403
        data = response.json()
        assert data["detail"]["code"] == "email_not_confirmed"
        assert "تأكيد بريدك الإلكتروني" in data["detail"]["message_ar"]
