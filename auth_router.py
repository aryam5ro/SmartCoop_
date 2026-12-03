"""
auth_router.py — SmartCoop Authentication Router
=================================================
يعتمد على FastAPI فقط لتسجيل الدخول والتحقق من المستخدم.
Supabase تُستخدم للـ PostgreSQL فقط (التخزين)، وليس للمصادقة.

السلوكيات:
- تسجيل طالب  → JWT بدور student  (صلاحية 30 دقيقة)
- تسجيل جهة   → JWT بدور company  (صلاحية 30 دقيقة)
- كلمة مرور ضعيفة  → HTTP 422
- إيميل مكرر        → HTTP 409
- بيانات خاطئة      → HTTP 401
- حساب مقفل        → HTTP 423
"""
from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Literal, Optional

from fastapi import APIRouter, HTTPException, Request, status, Depends
from pydantic import BaseModel, field_validator

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except Exception:
    pass

# استيراد وحدات الأمان
from security.passwords import hash_password, verify_password, validate_password_strength
from security.tokens import create_access_token
from security.lockout import is_locked, register_failure, reset_failures
from security.audit import log_event, LOGIN_SUCCESS, LOGIN_FAILED, UNAUTHORIZED_ACCESS
from security.rate_limit import RateLimiter
from security.db import get_db
from database import get_connection
from local_db import LocalDBAdapter
from sqlalchemy.orm import Session


def _get_pg_connection():
    """يحاول الاتصال بـ PostgreSQL. يرجع None عند الفشل."""
    try:
        return get_connection()
    except Exception as exc:
        logger.warning("PostgreSQL unavailable (%s) — falling back to SQLite.", exc)
        return None

logger = logging.getLogger(__name__)

# Rate Limiter: 10 محاولات كل 60 ثانية لصفحات تسجيل الدخول
_login_limiter = RateLimiter(10, 60)

# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------

class StudentRegisterRequest(BaseModel):
    full_name: str
    email: str
    major: str
    password: str

    @field_validator("email")
    @classmethod
    def normalise_email(cls, v: str) -> str:
        return v.strip().lower()

    @field_validator("full_name")
    @classmethod
    def name_not_empty(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("Full name is required.")
        return stripped

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        problems = validate_password_strength(v)
        if problems:
            raise ValueError("; ".join(problems))
        return v


class CompanyRegisterRequest(BaseModel):
    name: str
    email: str
    password: str
    website: Optional[str] = None
    location: Optional[str] = None

    @field_validator("email")
    @classmethod
    def normalise_email(cls, v: str) -> str:
        return v.strip().lower()

    @field_validator("name")
    @classmethod
    def name_not_empty(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("Organization name is required.")
        return stripped

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        problems = validate_password_strength(v)
        if problems:
            raise ValueError("; ".join(problems))
        return v


class UnifiedRegisterRequest(BaseModel):
    """نموذج موحد للتسجيل (للواجهة الموحدة /auth/register)"""
    email: str
    password: str
    full_name: str
    role: Literal["student", "training_provider"] = "student"
    university: Optional[str] = None
    major: Optional[str] = None
    organization_name: Optional[str] = None
    phone: Optional[str] = None

    @field_validator("email")
    @classmethod
    def normalise_email(cls, v: str) -> str:
        return v.strip().lower()

    @field_validator("full_name")
    @classmethod
    def name_not_empty(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("Full name is required.")
        return stripped

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        problems = validate_password_strength(v)
        if problems:
            raise ValueError("; ".join(problems))
        return v


class LoginRequest(BaseModel):
    email: str
    password: str

    @field_validator("email")
    @classmethod
    def normalise_email(cls, v: str) -> str:
        return v.strip().lower()


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------

router = APIRouter(prefix="/auth", tags=["Authentication"])


# POST /auth/register
@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user (student or training provider)",
)
async def register(body: UnifiedRegisterRequest, request: Request, db: Session = Depends(get_db)):
    """تسجيل مستخدم جديد. يولّد JWT بدور student أو company.
    يستخدم PostgreSQL إن كان متاحاً، وإلا يتحوّل تلقائياً إلى SQLite المحلي.
    """
    client_ip = request.client.host if request.client else None

    # محاولة PostgreSQL
    pg_conn = _get_pg_connection()
    if pg_conn:
        try:
            with pg_conn.cursor() as cursor:
                if body.role == "student":
                    cursor.execute("SELECT id FROM students WHERE email = %s", (body.email,))
                    if cursor.fetchone():
                        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"code": "email_already_registered",
                                    "message_ar": "هذا البريد الإلكتروني مسجّل مسبقاً."})
                    hashed = hash_password(body.password)
                    cursor.execute(
                        "INSERT INTO students (full_name, email, major, password_hash) "
                        "VALUES (%s, %s, %s, %s) RETURNING id, full_name, email, major",
                        (body.full_name.strip(), body.email, body.major or "", hashed),
                    )
                    row = cursor.fetchone()
                    pg_conn.commit()
                    token = create_access_token(user_id=row[0], role="student")
                    log_event(db, "REGISTER_SUCCESS", "info", user_id=row[0], ip=client_ip,
                              details={"email": body.email, "role": "student", "db": "postgres"})
                    return {"status": "active", "message_ar": "تم إنشاء الحساب بنجاح.",
                            "access_token": token, "token_type": "bearer",
                            "user": {"id": row[0], "full_name": row[1], "email": row[2],
                                     "major": row[3], "role": "student"}}
                else:
                    org_name = (body.organization_name or body.full_name).strip()
                    cursor.execute("SELECT id FROM companies WHERE email = %s", (body.email,))
                    if cursor.fetchone():
                        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"code": "email_already_registered",
                                    "message_ar": "هذا البريد الإلكتروني مسجّل مسبقاً."})
                    hashed = hash_password(body.password)
                    cursor.execute(
                        "INSERT INTO companies (name, email, password_hash) "
                        "VALUES (%s, %s, %s) RETURNING id, name, email",
                        (org_name, body.email, hashed),
                    )
                    row = cursor.fetchone()
                    pg_conn.commit()
                    token = create_access_token(user_id=row[0], role="company")
                    log_event(db, "REGISTER_SUCCESS", "info", user_id=row[0], ip=client_ip,
                              details={"email": body.email, "role": "company", "db": "postgres"})
                    return {"status": "active", "message_ar": "تم إنشاء الحساب بنجاح.",
                            "access_token": token, "token_type": "bearer",
                            "user": {"id": row[0], "name": row[1], "email": row[2], "role": "company"}}
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("PG register error: %s", exc)
        finally:
            try:
                pg_conn.close()
            except Exception:
                pass

    # Fallback: SQLite المحلي
    logger.info("Using SQLite local fallback for registration.")
    local = LocalDBAdapter()
    try:
        if body.role == "student":
            if local.find_student_by_email(body.email):
                raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                    detail={"code": "email_already_registered",
                            "message": "An account with this email already exists.",
                            "message_ar": "هذا البريد الإلكتروني مسجّل مسبقاً. يرجى تسجيل الدخول."})
            hashed = hash_password(body.password)
            row = local.create_student(body.full_name.strip(), body.email, body.major or "", hashed)
            token = create_access_token(user_id=row["id"], role="student")
            log_event(db, "REGISTER_SUCCESS", "info", user_id=row["id"], ip=client_ip,
                      details={"email": body.email, "role": "student", "db": "sqlite"})
            return {
                "status": "active",
                "message": "Student account created successfully (local mode).",
                "message_ar": "تم إنشاء حساب الطالب بنجاح ✅ (وضع محلي)",
                "access_token": token,
                "token_type": "bearer",
                "user": {"id": row["id"], "full_name": row["full_name"],
                         "email": row["email"], "major": row["major"], "role": "student"},
            }
        else:
            org_name = (body.organization_name or body.full_name).strip()
            if local.find_company_by_email(body.email):
                raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                    detail={"code": "email_already_registered",
                            "message": "An account with this email already exists.",
                            "message_ar": "هذا البريد الإلكتروني مسجّل مسبقاً. يرجى تسجيل الدخول."})
            hashed = hash_password(body.password)
            row = local.create_company(org_name, body.email, hashed)
            token = create_access_token(user_id=row["id"], role="company")
            log_event(db, "REGISTER_SUCCESS", "info", user_id=row["id"], ip=client_ip,
                      details={"email": body.email, "role": "company", "db": "sqlite"})
            return {
                "status": "active",
                "message": "Company account created successfully (local mode).",
                "message_ar": "تم إنشاء حساب جهة التدريب بنجاح ✅ (وضع محلي)",
                "access_token": token,
                "token_type": "bearer",
                "user": {"id": row["id"], "name": row["name"], "email": row["email"], "role": "company"},
            }
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("SQLite register error: %s", exc)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"code": "server_error", "message": "Could not create account. Please try again."})
    finally:
        local.close()


# POST /auth/login
@router.post(
    "/login",
    status_code=status.HTTP_200_OK,
    summary="Sign in with email and password",
)
async def login(body: LoginRequest, request: Request, db: Session = Depends(get_db),
                _rate: None = Depends(_login_limiter)):
    """تسجيل دخول موحد. يستخدم PostgreSQL إن توفّر، وإلا SQLite المحلي."""

    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    if is_locked(db, body.email):
        raise HTTPException(status_code=423,
            detail={"code": "account_locked",
                    "message_ar": "الحساب مقفل مؤقتاً. حاول لاحقاً."})

    # محاولة PostgreSQL
    pg_conn = _get_pg_connection()
    if pg_conn:
        try:
            with pg_conn.cursor() as cursor:
                cursor.execute(
                    "SELECT id, full_name, email, major, password_hash FROM students WHERE email = %s",
                    (body.email,))
                student_row = cursor.fetchone()
                if student_row and student_row[4] and verify_password(body.password, student_row[4]):
                    reset_failures(db, body.email)
                    token = create_access_token(user_id=student_row[0], role="student")
                    log_event(db, LOGIN_SUCCESS, "info", user_id=student_row[0],
                              ip=client_ip, user_agent=user_agent)
                    return {"access_token": token, "token_type": "bearer",
                            "user": {"id": student_row[0], "full_name": student_row[1],
                                     "email": student_row[2], "major": student_row[3], "role": "student"}}
                cursor.execute(
                    "SELECT id, name, email, password_hash FROM companies WHERE email = %s",
                    (body.email,))
                company_row = cursor.fetchone()
                if company_row and company_row[3] and verify_password(body.password, company_row[3]):
                    reset_failures(db, body.email)
                    token = create_access_token(user_id=company_row[0], role="company")
                    log_event(db, LOGIN_SUCCESS, "info", user_id=company_row[0],
                              ip=client_ip, user_agent=user_agent)
                    return {"access_token": token, "token_type": "bearer",
                            "user": {"id": company_row[0], "name": company_row[1],
                                     "email": company_row[2], "role": "company"}}
                # بيانات خاطئة في PG
                register_failure(db, body.email, ip=client_ip, user_agent=user_agent)
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                    detail={"code": "invalid_credentials",
                            "message_ar": "البريد الإلكتروني أو كلمة المرور غير صحيحة."})
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("PG login error: %s", exc)
        finally:
            try:
                pg_conn.close()
            except Exception:
                pass

    # Fallback: SQLite المحلي
    logger.info("Using SQLite local fallback for login.")
    local = LocalDBAdapter()
    try:
        student_row = local.find_student_by_email(body.email)
        if student_row and student_row["password_hash"] and \
                verify_password(body.password, student_row["password_hash"]):
            reset_failures(db, body.email)
            token = create_access_token(user_id=student_row["id"], role="student")
            log_event(db, LOGIN_SUCCESS, "info", user_id=student_row["id"],
                      ip=client_ip, user_agent=user_agent)
            return {"access_token": token, "token_type": "bearer",
                    "user": {"id": student_row["id"], "full_name": student_row["full_name"],
                             "email": student_row["email"], "major": student_row["major"],
                             "role": "student"}}

        company_row = local.find_company_by_email(body.email)
        if company_row and company_row["password_hash"] and \
                verify_password(body.password, company_row["password_hash"]):
            reset_failures(db, body.email)
            token = create_access_token(user_id=company_row["id"], role="company")
            log_event(db, LOGIN_SUCCESS, "info", user_id=company_row["id"],
                      ip=client_ip, user_agent=user_agent)
            return {"access_token": token, "token_type": "bearer",
                    "user": {"id": company_row["id"], "name": company_row["name"],
                             "email": company_row["email"], "role": "company"}}

        register_failure(db, body.email, ip=client_ip, user_agent=user_agent)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_credentials",
                    "message": "Incorrect email or password.",
                    "message_ar": "البريد الإلكتروني أو كلمة المرور غير صحيحة."})
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("SQLite login error: %s", exc)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"code": "server_error", "message": "Login failed. Please try again."})
    finally:
        local.close()


# POST /auth/logout
@router.post(
    "/logout",
    status_code=status.HTTP_200_OK,
    summary="Sign out — instructs client to discard the token",
)
async def logout():
    """
    تسجيل الخروج: نظام JWT لا يخزن التوكنات من جانب السيرفر.
    الواجهة مسؤولة عن حذف التوكن من التخزين المحلي.
    """
    return {
        "message": "Logged out successfully. Please remove the token from local storage.",
        "message_ar": "تم تسجيل الخروج. يرجى حذف التوكن من التخزين المحلي.",
    }
