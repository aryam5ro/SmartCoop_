"""
Comprehensive Security and Authentication Test Suite for SmartCoop
==================================================================
Covers:
1. JWT Token generation, expiration (30 mins), roles (student, company, admin)
2. Password Policy (8+ chars, letter, number, Argon2id hashing)
3. RBAC (Role-based access control and unauthorized access prevention)
4. Authentication Bypass prevention (protected routes require valid JWT)
5. CV Security (Magic bytes check, size limit, rejection of malicious/invalid files)
6. Login Security (Rate limiting, lockout after failures, failure reset)
7. Audit Logging (Security events and alerts)
8. Security Headers (nosniff, DENY, etc.)
"""
import io
import os
import time
from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch
import jwt
import pytest
from fastapi.testclient import TestClient

# Use a test sqlite file instead of in-memory so all threads/sessions share the same schema
TEST_DB_FILE = Path(__file__).resolve().parent / "test_temp_security.db"
if TEST_DB_FILE.exists():
    try:
        TEST_DB_FILE.unlink()
    except Exception:
        pass

os.environ["SMARTCOOP_SECRET_KEY"] = "test-secret-key-for-smartcoop-2026-auth-suite"
os.environ["JWT_SECRET"] = "test-secret-key-for-smartcoop-2026-auth-suite"
os.environ["SECURITY_DATABASE_URL"] = f"sqlite:///{TEST_DB_FILE}"

from security.passwords import hash_password, verify_password, validate_password_strength
from security.tokens import create_access_token, decode_token
from security.files import scan_cv_bytes
from security.lockout import is_locked, register_failure, reset_failures
from security.audit import log_event, LOGIN_SUCCESS, LOGIN_FAILED, SecurityLog
from security.db import Base, engine, SessionLocal, init_security_tables
from firstapi import app

# Create tables in the shared test db
init_security_tables()
client = TestClient(app)


# 1. Password Policy Tests

def test_password_policy_min_length():
    """الحد الأدنى 8 أحرف"""
    problems = validate_password_strength("Abc1234")
    assert any("at least 8 characters" in p for p in problems)

    problems = validate_password_strength("Abcd1234")
    assert len(problems) == 0


def test_password_policy_letter_and_digit_required():
    """يجب أن تحتوي على حرف واحد ورقم واحد على الأقل"""
    assert any("digit" in p for p in validate_password_strength("Abcdefgh"))
    assert any("letter" in p for p in validate_password_strength("12345678"))
    assert len(validate_password_strength("Student123")) == 0
    assert len(validate_password_strength("Company2026")) == 0


def test_password_hashing_and_verification():
    """تشفير كلمات المرور باستخدام Argon2 وعدم تخزينها كنص عادي"""
    raw_pass = "SecurePass2026"
    hashed = hash_password(raw_pass)

    assert hashed != raw_pass
    assert hashed.startswith("$argon2")
    assert verify_password(raw_pass, hashed) is True
    assert verify_password("WrongPassword1", hashed) is False


# 2. JWT & Roles (RBAC) Tests

def test_jwt_student_role():
    """عند تسجيل الطالب يصدر توكن بدور student"""
    token = create_access_token(user_id=101, role="student")
    payload = decode_token(token)
    assert payload["sub"] == "101"
    assert payload["role"] == "student"


def test_jwt_company_role():
    """عند تسجيل جهة التدريب يصدر توكن بدور company"""
    token = create_access_token(user_id=202, role="company")
    payload = decode_token(token)
    assert payload["sub"] == "202"
    assert payload["role"] == "company"


def test_jwt_expiration_30_minutes():
    """صلاحية التوكن 30 دقيقة"""
    token = create_access_token(user_id=1, role="student", minutes=30)
    payload = decode_token(token)
    exp = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)
    iat = datetime.fromtimestamp(payload["iat"], tz=timezone.utc)
    diff = (exp - iat).total_seconds()
    assert 1790 <= diff <= 1810  # ~1800 seconds = 30 minutes


def test_jwt_expired_token_rejected():
    """رفض التوكن المنتهي وإرجاع 401"""
    now = datetime.now(timezone.utc)
    expired_payload = {
        "sub": "1",
        "role": "student",
        "iat": now - timedelta(minutes=60),
        "exp": now - timedelta(minutes=30),
    }
    expired_token = jwt.encode(expired_payload, os.environ["JWT_SECRET"], algorithm="HS256")

    response = client.get("/students/me", headers={"Authorization": f"Bearer {expired_token}"})
    assert response.status_code == 401


def test_jwt_invalid_token_rejected():
    """رفض التوكن غير الصحيح أو المزيف"""
    response = client.get("/students/me", headers={"Authorization": "Bearer invalid.fake.token"})
    assert response.status_code == 401


# 3. Authentication Bypass & Protected Pages Tests

def test_protected_routes_reject_unauthenticated():
    """منع الدخول بدون تسجيل (Authentication Bypass)"""
    res = client.get("/students/me")
    assert res.status_code == 401

    res = client.get("/students/1/applications")
    assert res.status_code == 401

    res = client.get("/applications")
    assert res.status_code == 401

    res = client.post("/cv/upload")
    assert res.status_code == 401


def test_public_routes_accessible_without_auth():
    """الصفحات العامة متاحة دون تسجيل دخول"""
    res = client.get("/")
    assert res.status_code == 200


# 4. RBAC Cross-role Protection Tests

def test_company_cannot_access_student_endpoints():
    """منع الشركة من تنفيذ عمليات الطالب"""
    company_token = create_access_token(user_id=5, role="company")
    headers = {"Authorization": f"Bearer {company_token}"}

    res = client.get("/students/me", headers=headers)
    assert res.status_code == 403


def test_student_cannot_access_company_endpoints():
    """منع الطالب من تنفيذ عمليات الشركة"""
    student_token = create_access_token(user_id=1, role="student")
    headers = {"Authorization": f"Bearer {student_token}"}

    res = client.get("/applications", headers=headers)
    assert res.status_code == 403

    res = client.post(
        "/opportunities",
        headers=headers,
        json={"title": "Hacked", "major": "IT", "description": "Hacked", "location": "Remote"},
    )
    assert res.status_code == 403


def test_regular_user_cannot_access_admin_endpoints():
    """منع المستخدم العادي من الوصول لصلاحيات Admin"""
    student_token = create_access_token(user_id=1, role="student")
    res = client.get("/admin/security/logs", headers={"Authorization": f"Bearer {student_token}"})
    assert res.status_code == 403

    company_token = create_access_token(user_id=2, role="company")
    res = client.get("/admin/security/logs", headers={"Authorization": f"Bearer {company_token}"})
    assert res.status_code == 403


# 5. CV Security Tests

def test_cv_scan_rejects_disallowed_extension():
    """رفض الامتدادات غير المسموح بها مثل .exe أو .php"""
    result = scan_cv_bytes("malware.exe", b"MZ\x90\x00\x03\x00\x00\x00")
    assert result["is_safe"] is False
    assert result["status"] == "REJECTED"
    assert result["reason"] == "extension_not_allowed"


def test_cv_scan_rejects_empty_file():
    """رفض الملفات الفارغة"""
    result = scan_cv_bytes("empty.pdf", b"")
    assert result["is_safe"] is False
    assert result["reason"] == "empty_file"


def test_cv_scan_rejects_fake_pdf():
    """فحص المحتوى الحقيقي (Magic Bytes) وليس الاسم فقط"""
    result = scan_cv_bytes("fake_cv.pdf", b"Hello, this is not a real PDF file!")
    assert result["is_safe"] is False
    assert result["reason"] == "magic_bytes_mismatch"


def test_cv_scan_accepts_valid_pdf():
    """قبول ملف PDF حقيقي وسليم"""
    valid_pdf_content = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF"
    result = scan_cv_bytes("student_cv.pdf", valid_pdf_content)
    assert result["is_safe"] is True
    assert result["status"] == "APPROVED"


def test_cv_scan_rejects_oversized_file():
    """رفض الملفات التي تتجاوز الحد الأقصى للحجم (5MB)"""
    oversized_data = b"%PDF-" + b"0" * (6 * 1024 * 1024)
    result = scan_cv_bytes("huge.pdf", oversized_data)
    assert result["is_safe"] is False
    assert result["reason"] == "file_too_large"


# 6. Login Security & Lockout Tests

def test_account_lockout_after_failed_attempts():
    """قفل الحساب بعد محاولات دخول فاشلة متكررة وإعادة الضبط عند النجاح"""
    db = SessionLocal()
    test_email = "victim@smartcoop.edu"

    reset_failures(db, test_email)
    assert is_locked(db, test_email) is False

    for _ in range(5):
        register_failure(db, test_email)

    assert is_locked(db, test_email) is True

    reset_failures(db, test_email)
    assert is_locked(db, test_email) is False
    db.close()


# 7. Audit Logging Tests

def test_audit_log_recording():
    """تسجيل الأحداث الأمنية في سجل التدقيق"""
    db = SessionLocal()
    log_event(db, LOGIN_SUCCESS, "info", user_id=999, details={"ip": "127.0.0.1"})

    last_log = db.query(SecurityLog).filter(SecurityLog.user_id == 999).first()
    assert last_log is not None
    assert last_log.event_type == LOGIN_SUCCESS
    assert last_log.severity == "info"
    db.close()


# 8. Security Headers Tests

def test_security_headers_present():
    """التأكد من وجود Security Headers في جميع الردود"""
    res = client.get("/")
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert res.headers.get("Referrer-Policy") == "no-referrer"
