"""
firstapi.py — SmartCoop FastAPI Backend (Secured)
==================================================
• المصادقة: FastAPI + JWT فقط (بدون Supabase Auth)
• قاعدة البيانات: Supabase PostgreSQL عبر psycopg
• الأمان: RBAC + Rate Limiting + Account Lockout + Audit Logs + Security Headers
• كلمات المرور: Argon2id hashing (من security.passwords)
• التوكن: JWT مع دور (student / company / admin) وصلاحية 30 دقيقة
• فحص السيرة الذاتية (CV Security): فحص Magic Bytes وامتداد وحجم
"""
import os
from pathlib import Path
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import FastAPI, HTTPException, Depends, Request, UploadFile, File, Form, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials, OAuth2PasswordRequestForm
from pydantic import BaseModel

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except Exception:
    pass

# وحدات الأمان
from security.passwords import hash_password, verify_password, validate_password_strength
from security.tokens import create_access_token, decode_token
from security.rbac import get_current_user, get_current_user_from_bearer, require_role, ensure_owner, client_ip
from security.audit import log_event, LOGIN_SUCCESS, LOGIN_FAILED, FILE_UPLOAD, FILE_DOWNLOAD
from security.lockout import is_locked, register_failure, reset_failures
from security.rate_limit import RateLimiter
from security.headers import SecurityHeadersMiddleware
from security.files import scan_cv_bytes, store_cv, resolve_stored_file, _reject, MAX_UPLOAD_BYTES
from security.models import StoredFile
from security.db import get_db, init_security_tables
from security.admin_router import router as admin_router
from sqlalchemy.orm import Session

from database import get_connection
from auth_router import router as auth_router
from local_db import LocalDBAdapter

# إعداد التطبيق
app = FastAPI(
    title="SmartCoop API",
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

# Security Headers Middleware
app.add_middleware(SecurityHeadersMiddleware)

# CORS
_cors_origins = [o.strip() for o in os.getenv(
    "CORS_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000"
).split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["*"],
)

# Global Exception Handler (يضمن إرجاع CORS headers دائماً عند أي خطأ)
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    import logging
    logging.getLogger("uvicorn.error").error("Unhandled exception: %s", exc, exc_info=True)
    return JSONResponse(
        status_code=500,
        content={
            "detail": {
                "code": "server_error",
                "message": "An internal server error occurred.",
                "message_ar": "حدث خطأ داخلي في الخادم.",
            }
        },
    )

# تسجيل Routers
app.include_router(auth_router)   # /auth/register, /auth/login, /auth/logout
app.include_router(admin_router)  # /admin/security/logs, /alerts, /stats

# إنشاء جداول الأمان عند بدء التشغيل
@app.on_event("startup")
def startup():
    try:
        init_security_tables()
    except Exception as exc:
        print(f"Warning initializing security tables: {exc}")


# JWT settings
SECRET_KEY = os.getenv("SMARTCOOP_SECRET_KEY", "smartcoop-super-secret-key-for-jwt-tokens-2026")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

bearer_scheme = HTTPBearer(auto_error=False)

# Rate Limiters
_login_rate  = RateLimiter(10, 60)   # 10 طلبات/دقيقة لصفحات الدخول
_upload_rate = RateLimiter(5, 300)   # 5 رفع/5 دقائق لكل IP


def _decode_bearer(credentials: HTTPAuthorizationCredentials | None) -> dict:
    """فك تشفير التوكن وإرجاع payload، أو رفع 401."""
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return decode_token(credentials.credentials)
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )


def get_current_student(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)
) -> int:
    payload = _decode_bearer(credentials)
    role = payload.get("role")
    if role != "student":
        raise HTTPException(status_code=403, detail="Student access required")
    try:
        return int(payload["sub"])
    except (KeyError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid token payload")


def get_current_company(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)
) -> int:
    payload = _decode_bearer(credentials)
    role = payload.get("role")
    if role != "company":
        raise HTTPException(status_code=403, detail="Company access required")
    try:
        return int(payload["sub"])
    except (KeyError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid token payload")


def get_current_admin(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)
) -> int:
    payload = _decode_bearer(credentials)
    role = payload.get("role")
    if role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    try:
        return int(payload["sub"])
    except (KeyError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid token payload")


# Pydantic Models

class StudentCreate(BaseModel):
    full_name: str
    email: str
    major: str


class StudentUpdate(BaseModel):
    full_name: str
    email: str
    major: str


class InternshipCreate(BaseModel):
    title: str
    major: str = ""
    description: str = ""
    location: str = ""
    duration: str | None = None
    type: str | None = "onsite"
    requirements: str | None = ""
    is_published: bool = True


class StudentRegister(BaseModel):
    full_name: str
    email: str
    major: str
    password: str


class CompanyRegister(BaseModel):
    name: str
    email: str
    password: str
    website: str | None = None
    location: str | None = None


class StudentLogin(BaseModel):
    email: str
    password: str


class CompanyLogin(BaseModel):
    email: str
    password: str


class ApplicationCreate(BaseModel):
    internship_id: int


# Public Endpoints

@app.get("/")
def home():
    return {"message": "SmartCoop Backend is running!", "version": "2.0.0", "status": "healthy"}


@app.get("/opportunities")
def get_opportunities():
    """قائمة الفرص المتاحة — متاحة للعموم."""
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT i.id,
                           COALESCE(i.title, i.role) AS title,
                           COALESCE(c.name, i.company) AS company,
                           i.company_id,
                           COALESCE(NULLIF(i.major, ''), i.category, '') AS major,
                           COALESCE(i.description, '') AS description,
                           COALESCE(i.location, '') AS location,
                           COALESCE(i.duration, '12 weeks') AS duration,
                           COALESCE(i.type, 'onsite') AS type,
                           COALESCE(i.requirements, '') AS requirements,
                           COALESCE(i.is_active, i.is_published, TRUE) AS is_active,
                           COALESCE(i.is_published, i.is_active, TRUE) AS is_published
                    FROM internships i
                    LEFT JOIN companies c ON i.company_id = c.id
                    WHERE COALESCE(i.is_active, i.is_published, TRUE) = TRUE
                    ORDER BY i.id DESC
                    """
                )
                rows = cursor.fetchall()
            return [
                {
                    "id": r[0],
                    "title": r[1],
                    "role": r[1],
                    "company": r[2],
                    "company_id": r[3],
                    "major": r[4],
                    "category": r[4],
                    "description": r[5],
                    "location": r[6],
                    "duration": r[7],
                    "type": r[8],
                    "requirements": r[9],
                    "is_active": bool(r[10]),
                    "is_published": bool(r[11]),
                }
                for r in rows
            ]
        finally:
            connection.close()
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        return local.get_opportunities()
    finally:
        local.close()


@app.get("/opportunities/mine")
def get_my_opportunities(company_id: int = Depends(get_current_company)):
    """جميع فرص جهة التدريب (المنشورة والمسودات)."""
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT i.id,
                           COALESCE(i.title, i.role) AS title,
                           COALESCE(c.name, i.company) AS company,
                           i.company_id,
                           COALESCE(NULLIF(i.major, ''), i.category, '') AS major,
                           COALESCE(i.description, '') AS description,
                           COALESCE(i.location, '') AS location,
                           COALESCE(i.duration, '12 weeks') AS duration,
                           COALESCE(i.type, 'onsite') AS type,
                           COALESCE(i.requirements, '') AS requirements,
                           COALESCE(i.is_active, i.is_published, TRUE) AS is_active,
                           COALESCE(i.is_published, i.is_active, TRUE) AS is_published
                    FROM internships i
                    LEFT JOIN companies c ON i.company_id = c.id
                    WHERE i.company_id = %s
                    ORDER BY i.id DESC
                    """,
                    (company_id,),
                )
                rows = cursor.fetchall()
            return [
                {
                    "id": r[0],
                    "title": r[1],
                    "role": r[1],
                    "company": r[2],
                    "company_id": r[3],
                    "major": r[4],
                    "category": r[4],
                    "description": r[5],
                    "location": r[6],
                    "duration": r[7],
                    "type": r[8],
                    "requirements": r[9],
                    "is_active": bool(r[10]),
                    "is_published": bool(r[11]),
                }
                for r in rows
            ]
        finally:
            connection.close()
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        return local.get_company_opportunities(company_id)
    finally:
        local.close()


@app.get("/opportunities/{opportunity_id}")
def get_opportunity_by_id(opportunity_id: int):
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT i.id, i.title, c.name, i.major, i.description, i.location, i.is_active
                    FROM internships i
                    JOIN companies c ON i.company_id = c.id
                    WHERE i.id = %s
                    """,
                    (opportunity_id,),
                )
                row = cursor.fetchone()
            if row is not None:
                return {"id": row[0], "title": row[1], "role": row[1], "company": row[2],
                        "major": row[3], "description": row[4], "location": row[5], "is_active": row[6]}
        finally:
            connection.close()
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        opp = local.get_opportunity_by_id(opportunity_id)
        if not opp:
            raise HTTPException(status_code=404, detail="Opportunity not found")
        return opp
    finally:
        local.close()


# Student Endpoints (محمية بـ JWT + دور student)

@app.get("/students/me")
def get_my_profile(student_id: int = Depends(get_current_student)):
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT id, full_name, email, major FROM students WHERE id = %s",
                    (student_id,),
                )
                row = cursor.fetchone()
            if row:
                return {"id": row[0], "full_name": row[1], "email": row[2], "major": row[3]}
        finally:
            connection.close()
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        s = local.get_student_by_id(student_id)
        if not s:
            raise HTTPException(status_code=404, detail="Student not found")
        return dict(s)
    finally:
        local.close()


@app.get("/students/{student_id}")
def get_student_by_id(
    student_id: int,
    current_id: int = Depends(get_current_student)
):
    """طالب يقدر يشوف بيانات نفسه فقط."""
    if student_id != current_id:
        raise HTTPException(status_code=403, detail="Forbidden: You can only view your own profile")
    return get_my_profile(student_id)


@app.put("/students/{student_id}")
def update_student(
    student_id: int,
    student: StudentUpdate,
    current_id: int = Depends(get_current_student),
):
    if student_id != current_id:
        raise HTTPException(status_code=403, detail="Forbidden: You can only update your own profile")
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    UPDATE students SET full_name=%s, email=%s, major=%s
                    WHERE id=%s RETURNING id, full_name, email, major
                    """,
                    (student.full_name, student.email, student.major, student_id),
                )
                row = cursor.fetchone()
            if row:
                connection.commit()
                return {"message": "Student updated successfully",
                        "id": row[0], "full_name": row[1], "email": row[2], "major": row[3]}
        finally:
            connection.close()
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        r = local.update_student(student_id, student.full_name, student.email, student.major)
        if not r:
            raise HTTPException(status_code=404, detail="Student not found")
        return {"message": "Student updated successfully",
                "id": r["id"], "full_name": r["full_name"], "email": r["email"], "major": r["major"]}
    finally:
        local.close()


@app.get("/students/{student_id}/applications")
def get_student_applications(
    student_id: int,
    current_student_id: int = Depends(get_current_student),
):
    if student_id != current_student_id:
        raise HTTPException(status_code=403, detail="Forbidden: cannot view another student's applications")
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT a.id, i.title, c.name, a.status, a.applied_at, a.internship_id
                    FROM applications a
                    JOIN internships i ON a.internship_id = i.id
                    JOIN companies c ON i.company_id = c.id
                    WHERE a.student_id = %s
                    ORDER BY a.applied_at DESC
                    """,
                    (current_student_id,),
                )
                rows = cursor.fetchall()
            return [
                {"application_id": r[0], "internship_title": r[1],
                 "company": r[2], "status": r[3], "applied_at": r[4], "internship_id": r[5]}
                for r in rows
            ]
        finally:
            connection.close()
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        return local.get_student_applications(current_student_id)
    finally:
        local.close()


@app.post("/applications")
def create_application(
    application: ApplicationCreate,
    current_student_id: int = Depends(get_current_student),
):
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT id FROM students WHERE id = %s", (current_student_id,))
                if cursor.fetchone() is None:
                    raise HTTPException(status_code=404, detail="Student not found")

                cursor.execute(
                    "SELECT id FROM internships WHERE id = %s AND is_active = TRUE",
                    (application.internship_id,),
                )
                if cursor.fetchone() is None:
                    raise HTTPException(status_code=404, detail="Active internship not found")

                cursor.execute(
                    """
                    INSERT INTO applications (student_id, internship_id)
                    VALUES (%s, %s)
                    RETURNING id, student_id, internship_id, status, applied_at
                    """,
                    (current_student_id, application.internship_id),
                )
                new_app = cursor.fetchone()
            connection.commit()
            return {
                "message": "Application created successfully",
                "application": {"id": new_app[0], "student_id": new_app[1],
                                "internship_id": new_app[2], "status": new_app[3], "applied_at": new_app[4]},
            }
        finally:
            connection.close()
    except HTTPException:
        raise
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        app_data, err = local.create_application(current_student_id, application.internship_id)
        if err == "student_not_found":
            raise HTTPException(status_code=404, detail="Student not found")
        if err == "internship_not_found":
            raise HTTPException(status_code=404, detail="Active internship not found")
        if err == "already_applied":
            raise HTTPException(status_code=409, detail="You have already applied for this internship")
        return {"message": "Application created successfully", "application": app_data}
    finally:
        local.close()


@app.patch("/applications/{application_id}/cancel")
def cancel_application(
    application_id: int,
    current_student_id: int = Depends(get_current_student),
):
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT id, student_id, status FROM applications WHERE id = %s",
                    (application_id,),
                )
                application = cursor.fetchone()
                if application is None:
                    raise HTTPException(status_code=404, detail="Application not found")
                if application[1] != current_student_id:
                    raise HTTPException(status_code=403, detail="You are not allowed to cancel this application")
                if application[2] not in ("Pending", "Under Review", "Interview"):
                    raise HTTPException(status_code=400, detail="This application cannot be cancelled.")
                cursor.execute(
                    "UPDATE applications SET status='Cancelled' WHERE id=%s RETURNING id, status",
                    (application_id,),
                )
                row = cursor.fetchone()
            connection.commit()
            return {"message": "Application cancelled successfully", "application_id": row[0], "status": row[1]}
        finally:
            connection.close()
    except HTTPException:
        raise
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        res, err = local.cancel_application(application_id, current_student_id)
        if err == "not_found":
            raise HTTPException(status_code=404, detail="Application not found")
        if err == "forbidden":
            raise HTTPException(status_code=403, detail="You are not allowed to cancel this application")
        return {"message": "Application cancelled successfully", "application_id": res["id"], "status": res["status"]}
    finally:
        local.close()


# Company Endpoints (محمية بـ JWT + دور company)

@app.post("/opportunities")
def create_internship(
    internship: InternshipCreate,
    company_id: int = Depends(get_current_company),
):
    is_pub = bool(internship.is_published)
    category = internship.major or "Information Technology"
    duration = internship.duration or "12 weeks"
    itype = internship.type or "onsite"
    reqs = internship.requirements or ""
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT id, name FROM companies WHERE id = %s", (company_id,))
                company = cursor.fetchone()
                if company is None:
                    raise HTTPException(status_code=404, detail="Company not found")
                cursor.execute(
                    """
                    INSERT INTO internships
                        (title, role, company, company_id, major, category, description,
                         location, duration, type, requirements, is_active, is_published)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id, title, major, description, location, duration, type, requirements, is_active, is_published
                    """,
                    (
                        internship.title, internship.title, company[1], company_id,
                        internship.major, category, internship.description,
                        internship.location, duration, itype, reqs, is_pub, is_pub,
                    ),
                )
                row = cursor.fetchone()
            connection.commit()
            return {
                "id": row[0], "title": row[1], "role": row[1],
                "company": company[1], "company_id": company_id,
                "major": row[2], "category": row[2], "description": row[3],
                "location": row[4], "duration": row[5], "type": row[6],
                "requirements": row[7],
                "is_active": bool(row[8]), "is_published": bool(row[9]),
            }
        finally:
            connection.close()
    except HTTPException:
        raise
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        created = local.create_internship(company_id, internship.title, internship.major,
                                          internship.description, internship.location)
        if not is_pub:
            local.set_internship_published(created["id"], company_id, False)
            created["is_active"] = False
            created["is_published"] = False
        else:
            created["is_published"] = True
        return created
    finally:
        local.close()


@app.put("/opportunities/{opportunity_id}")
def update_internship(
    opportunity_id: int,
    internship: InternshipCreate,
    company_id: int = Depends(get_current_company),
):
    is_pub = bool(internship.is_published)
    category = internship.major or "Information Technology"
    duration = internship.duration or "12 weeks"
    itype = internship.type or "onsite"
    reqs = internship.requirements or ""
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT id, company_id FROM internships WHERE id = %s", (opportunity_id,))
                existing = cursor.fetchone()
                if existing is None:
                    raise HTTPException(status_code=404, detail="Opportunity not found")
                if existing[1] != company_id:
                    raise HTTPException(status_code=403, detail="Forbidden: not your internship")
                cursor.execute(
                    """
                    UPDATE internships
                    SET title = %s, role = %s, major = %s, category = %s,
                        description = %s, location = %s, duration = %s,
                        type = %s, requirements = %s, is_active = %s, is_published = %s
                    WHERE id = %s
                    RETURNING id, title, company, company_id, major, description,
                              location, duration, type, requirements, is_active, is_published
                    """,
                    (
                        internship.title, internship.title, internship.major, category,
                        internship.description, internship.location, duration,
                        itype, reqs, is_pub, is_pub, opportunity_id,
                    ),
                )
                row = cursor.fetchone()
            connection.commit()
            return {
                "id": row[0], "title": row[1], "role": row[1], "company": row[2],
                "company_id": row[3], "major": row[4], "category": row[4],
                "description": row[5], "location": row[6], "duration": row[7],
                "type": row[8], "requirements": row[9],
                "is_active": bool(row[10]), "is_published": bool(row[11]),
            }
        finally:
            connection.close()
    except HTTPException:
        raise
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        res = local.update_internship(
            opportunity_id, company_id, internship.title, internship.major,
            internship.description, internship.location, is_pub,
        )
        if res is None:
            raise HTTPException(status_code=404, detail="Opportunity not found")
        if res == "forbidden":
            raise HTTPException(status_code=403, detail="Forbidden: not your internship")
        return res
    finally:
        local.close()


@app.patch("/opportunities/{opportunity_id}/publish")
def set_internship_publish_status(
    opportunity_id: int,
    published: bool = True,
    company_id: int = Depends(get_current_company),
):
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT id, company_id FROM internships WHERE id = %s", (opportunity_id,))
                row = cursor.fetchone()
                if row is None:
                    raise HTTPException(status_code=404, detail="Opportunity not found")
                if row[1] != company_id:
                    raise HTTPException(status_code=403, detail="Forbidden: not your internship")
                cursor.execute(
                    """
                    UPDATE internships
                    SET is_active = %s, is_published = %s
                    WHERE id = %s
                    RETURNING id, COALESCE(title, role), company, company_id, is_active, is_published
                    """,
                    (published, published, opportunity_id),
                )
                updated = cursor.fetchone()
            connection.commit()
            return {
                "id": updated[0], "title": updated[1], "company": updated[2],
                "company_id": updated[3], "is_active": bool(updated[4]),
                "is_published": bool(updated[5]),
                "message": "Opportunity published" if published else "Opportunity moved to draft",
            }
        finally:
            connection.close()
    except HTTPException:
        raise
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        res = local.set_internship_published(opportunity_id, company_id, published)
        if res is None:
            raise HTTPException(status_code=404, detail="Opportunity not found")
        if res == "forbidden":
            raise HTTPException(status_code=403, detail="Forbidden: not your internship")
        return res
    finally:
        local.close()


@app.delete("/opportunities/{opportunity_id}")
def delete_internship(
    opportunity_id: int,
    company_id: int = Depends(get_current_company),
):
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT id, company_id FROM internships WHERE id = %s", (opportunity_id,))
                row = cursor.fetchone()
                if row is None:
                    raise HTTPException(status_code=404, detail="Opportunity not found")
                if row[1] != company_id:
                    raise HTTPException(status_code=403, detail="Forbidden: not your internship")
                cursor.execute("DELETE FROM saved_internships WHERE internship_id = %s", (opportunity_id,))
                cursor.execute("DELETE FROM applications WHERE internship_id = %s", (opportunity_id,))
                cursor.execute("DELETE FROM internships WHERE id = %s", (opportunity_id,))
            connection.commit()
            return {"id": opportunity_id, "message": "Opportunity deleted successfully"}
        finally:
            connection.close()
    except HTTPException:
        raise
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        res = local.delete_internship(opportunity_id, company_id)
        if res is None:
            raise HTTPException(status_code=404, detail="Opportunity not found")
        if res == "forbidden":
            raise HTTPException(status_code=403, detail="Forbidden: not your internship")
        return {"id": opportunity_id, "message": "Opportunity deleted successfully"}
    finally:
        local.close()


@app.patch("/opportunities/{opportunity_id}/close")
def close_internship(
    opportunity_id: int,
    company_id: int = Depends(get_current_company),
):
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT id, company_id FROM internships WHERE id = %s",
                    (opportunity_id,),
                )
                row = cursor.fetchone()
                if row is None:
                    raise HTTPException(status_code=404, detail="Opportunity not found")
                if row[1] != company_id:
                    raise HTTPException(status_code=403, detail="Forbidden: not your internship")
                cursor.execute(
                    "UPDATE internships SET is_active=FALSE, is_published=FALSE WHERE id=%s RETURNING id, COALESCE(title, role), company_id, is_active",
                    (opportunity_id,),
                )
                updated = cursor.fetchone()
                cursor.execute("SELECT name FROM companies WHERE id=%s", (updated[2],))
                co = cursor.fetchone()
            connection.commit()
            return {"id": updated[0], "title": updated[1], "company": co[0] if co else None,
                    "company_id": updated[2], "is_active": updated[3], "message": "Internship closed successfully"}
        finally:
            connection.close()
    except HTTPException:
        raise
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        res = local.close_internship(opportunity_id, company_id)
        if res is None:
            raise HTTPException(status_code=404, detail="Opportunity not found")
        if res == "forbidden":
            raise HTTPException(status_code=403, detail="Forbidden: not your internship")
        return res
    finally:
        local.close()


@app.patch("/applications/{application_id}/status")
def update_application_status(
    application_id: int,
    status: str,
    company_id: int = Depends(get_current_company),
):
    allowed_statuses = ["Pending", "Under Review", "Interview", "Accepted", "Rejected", "Cancelled"]
    if status not in allowed_statuses and status.capitalize() not in allowed_statuses:
        raise HTTPException(status_code=400, detail="Invalid application status.")

    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT a.id, a.student_id, a.internship_id, a.status, i.company_id
                    FROM applications a
                    JOIN internships i ON a.internship_id = i.id
                    WHERE a.id = %s
                    """,
                    (application_id,),
                )
                row = cursor.fetchone()
                if row is None:
                    raise HTTPException(status_code=404, detail="Application not found")
                if row[4] != company_id:
                    raise HTTPException(status_code=403, detail="You cannot update applications for another company's internship.")
                cursor.execute(
                    "UPDATE applications SET status=%s WHERE id=%s RETURNING id, student_id, internship_id, status",
                    (status, application_id),
                )
                updated_row = cursor.fetchone()
            connection.commit()
            return {"id": updated_row[0], "student_id": updated_row[1],
                    "internship_id": updated_row[2], "status": updated_row[3],
                    "message": "Application status updated successfully"}
        finally:
            connection.close()
    except HTTPException:
        raise
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        res, err = local.update_application_status(application_id, company_id, status)
        if err == "not_found":
            raise HTTPException(status_code=404, detail="Application not found")
        if err == "forbidden":
            raise HTTPException(status_code=403, detail="Forbidden: not your internship")
        return {"id": res["id"], "student_id": res["student_id"],
                "internship_id": res["internship_id"], "status": res["status"],
                "message": "Application status updated successfully"}
    finally:
        local.close()


# Company Applications View (محمية)
@app.get("/applications")
def get_applications(company_id: int = Depends(get_current_company)):
    """جهة التدريب ترى طلبات فرصها فقط."""
    try:
        connection = get_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT a.id, s.full_name, i.title, c.name, a.status, a.applied_at
                    FROM applications a
                    JOIN students s ON a.student_id = s.id
                    JOIN internships i ON a.internship_id = i.id
                    JOIN companies c ON i.company_id = c.id
                    WHERE i.company_id = %s
                    ORDER BY a.id
                    """,
                    (company_id,),
                )
                rows = cursor.fetchall()
            return [
                {"id": r[0], "student_name": r[1], "internship_title": r[2],
                 "company": r[3], "status": r[4], "applied_at": r[5]}
                for r in rows
            ]
        finally:
            connection.close()
    except Exception:
        pass

    local = LocalDBAdapter()
    try:
        return local.get_company_applications(company_id)
    finally:
        local.close()


# CV Security Endpoints (فحص ورفع وتحميل)

@app.post("/cv/scan")
async def scan_cv_endpoint(
    file: UploadFile = File(...),
    request: Request = None,
    user: dict = Depends(get_current_user_from_bearer),
    db: Session = Depends(get_db),
):
    """
    API خاص بفحص السيرة الذاتية أمنياً قبل الرفع.
    يفحص الامتداد، النوع الحقيقي (Magic Bytes)، الحجم، والتركيب الداخلي.
    """
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    result = scan_cv_bytes(file.filename or "", data)
    if not result["is_safe"]:
        _reject(db, request, user["user_id"], result["reason"], 400, {
            "code": result["reason"],
            "message": result["detail_en"],
            "message_ar": result["detail_ar"],
        })
    return result


@app.post("/cv/upload")
async def upload_cv(
    file: UploadFile = File(...),
    request: Request = None,
    user: dict = Depends(get_current_user_from_bearer),
    db: Session = Depends(get_db),
    _rate: None = Depends(_upload_rate),
):
    """رفع السيرة الذاتية مع فحص أمني إلزامي وحفظ آمن في السيرفر."""
    if user["role"] != "student":
        raise HTTPException(status_code=403, detail="Only students can upload CVs")
    record = await store_cv(file, user, db, request)

    # استخراج المهارات تلقائياً وحفظها في قاعدة البيانات
    extracted_skills = []
    try:
        from Student3_AI_Module.core.text_extraction import extract_text
        from Student3_AI_Module.core.llm_client import extract_skills_with_llm
        upload_folder = Path(os.getenv("UPLOAD_DIR", "./private_uploads"))
        file_path = upload_folder / record.stored_filename
        if file_path.exists():
            file_bytes = file_path.read_bytes()
            ext_res = extract_text(file_bytes, record.original_filename)
            if ext_res.success and ext_res.text:
                ai_data = extract_skills_with_llm(ext_res.text)
                extracted_skills = ai_data.get("technical_skills", []) + ai_data.get("soft_skills", [])
                if extracted_skills:
                    skills_joined = ", ".join(extracted_skills)
                    # 1. Update SQLite local database
                    import sqlite3
                    local_db_path = Path(__file__).resolve().parent / "smartcoop_local.db"
                    if local_db_path.exists():
                        conn = sqlite3.connect(str(local_db_path))
                        conn.execute(
                            "UPDATE students SET skills = ? WHERE id = ? OR email = ?",
                            (skills_joined, user["user_id"], user.get("email", ""))
                        )
                        conn.commit()
                        conn.close()

                    # 2. Update PostgreSQL / Supabase if connected
                    try:
                        pg = get_connection()
                        with pg.cursor() as cur:
                            cur.execute(
                                "UPDATE students SET skills = %s WHERE id = %s",
                                (skills_joined, user["user_id"])
                            )
                        pg.commit()
                        pg.close()
                    except Exception:
                        pass
    except Exception as exc:
        import logging
        logging.getLogger("uvicorn.error").warning("CV AI skill extraction notice: %s", exc)

    return {
        "message": "CV uploaded and verified successfully.",
        "message_ar": "تم رفع السيرة الذاتية والتحقق منها واستخراج المهارات بنجاح.",
        "file_id": record.file_id,
        "original_filename": record.original_filename,
        "size": record.size,
        "extracted_skills": extracted_skills,
    }


@app.get("/cv/download/{file_id}")
def download_cv(
    file_id: int,
    request: Request,
    user: dict = Depends(get_current_user_from_bearer),
    db: Session = Depends(get_db),
):
    """تحميل السيرة الذاتية مع فحص الصلاحية وقطع محاولات IDOR والوصول غير المصرح."""
    record = db.get(StoredFile, file_id)
    if not record:
        raise HTTPException(status_code=404, detail="File not found")

    # الطلاب يقدرون يشوفون ملفاتهم فقط؛ الأدمن والشركات مسموح لهم
    if user["role"] == "student" and user["user_id"] != record.owner_user_id:
        ensure_owner(request, db, user, record.owner_user_id)

    path = resolve_stored_file(record.stored_filename)
    log_event(db, FILE_DOWNLOAD, "info", user_id=user["user_id"],
              ip=client_ip(request), details={"file_id": file_id})
    return FileResponse(
        path=path,
        filename=record.original_filename,
        media_type="application/octet-stream",
    )


# Registration Endpoints (القديمة تدعم الربط المباشر) ──────────────────────

@app.post("/register")
def register_student(student: StudentRegister, request: Request, db: Session = Depends(get_db)):
    """تسجيل طالب — يتحقق من قوة كلمة المرور (>= 8 أحرف، حرف ورقم)."""
    problems = validate_password_strength(student.password)
    if problems:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "weak_password",
                "problems": problems,
                "message": "; ".join(problems),
                "message_ar": "كلمة المرور يجب ألا تقل عن 8 أحرف وتتضمن حرفًا ورقمًا على الأقل.",
            },
        )
    try:
        connection = get_connection()
    except Exception:
        raise HTTPException(status_code=503, detail="Database service temporarily unavailable")

    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT id FROM students WHERE email = %s", (student.email,))
            if cursor.fetchone():
                raise HTTPException(status_code=409, detail="Email is already registered")
            hashed = hash_password(student.password)
            cursor.execute(
                """
                INSERT INTO students (full_name, email, major, password_hash)
                VALUES (%s, %s, %s, %s) RETURNING id, full_name, email, major
                """,
                (student.full_name, student.email, student.major, hashed),
            )
            row = cursor.fetchone()
        connection.commit()
        token = create_access_token(user_id=row[0], role="student")
        log_event(db, "REGISTER_SUCCESS", "info", user_id=row[0],
                  ip=client_ip(request), details={"email": student.email, "role": "student"})
        return {"id": row[0], "full_name": row[1], "email": row[2], "major": row[3],
                "access_token": token, "token_type": "bearer",
                "message": "Student registered successfully"}
    except HTTPException:
        connection.rollback()
        raise
    except Exception:
        connection.rollback()
        raise HTTPException(status_code=500, detail="Could not register student")
    finally:
        connection.close()


@app.post("/login")
def login_student(student: StudentLogin, request: Request, db: Session = Depends(get_db),
                  _rate: None = Depends(_login_rate)):
    """تسجيل دخول الطالب."""
    client_host = client_ip(request)
    if is_locked(db, student.email):
        raise HTTPException(
            status_code=423,
            detail={"code": "account_locked", "message": "Account is temporarily locked. Try again later.",
                    "message_ar": "الحساب مقفل مؤقتاً بسبب محاولات دخول فاشلة. حاول لاحقاً."},
        )
    try:
        connection = get_connection()
    except Exception:
        raise HTTPException(status_code=503, detail="Database service temporarily unavailable")

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, full_name, email, major, password_hash FROM students WHERE email = %s",
                (student.email,),
            )
            row = cursor.fetchone()
        if row is None or not row[4] or not verify_password(student.password, row[4]):
            register_failure(db, student.email, ip=client_host,
                             user_agent=request.headers.get("user-agent"))
            raise HTTPException(status_code=401, detail="Invalid email or password")
        reset_failures(db, student.email)
        token = create_access_token(user_id=row[0], role="student")
        log_event(db, LOGIN_SUCCESS, "info", user_id=row[0], ip=client_host,
                  details={"email": student.email, "role": "student"})
        return {"message": "Login successful", "access_token": token, "token_type": "bearer",
                "student": {"id": row[0], "full_name": row[1], "email": row[2], "major": row[3]}}
    finally:
        connection.close()


@app.post("/companies/register")
def register_company(company: CompanyRegister, request: Request, db: Session = Depends(get_db)):
    """تسجيل جهة تدريب — يتحقق من قوة كلمة المرور."""
    problems = validate_password_strength(company.password)
    if problems:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "weak_password",
                "problems": problems,
                "message": "; ".join(problems),
                "message_ar": "كلمة المرور يجب ألا تقل عن 8 أحرف وتتضمن حرفًا ورقمًا على الأقل.",
            },
        )
    try:
        connection = get_connection()
    except Exception:
        raise HTTPException(status_code=503, detail="Database service temporarily unavailable")

    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT id FROM companies WHERE email = %s", (company.email,))
            if cursor.fetchone():
                raise HTTPException(status_code=409, detail="Company email is already registered")
            hashed = hash_password(company.password)
            cursor.execute(
                """
                INSERT INTO companies (name, email, password_hash, website, location)
                VALUES (%s, %s, %s, %s, %s) RETURNING id, name, email, website, location
                """,
                (company.name, company.email, hashed, company.website, company.location),
            )
            row = cursor.fetchone()
        connection.commit()
        token = create_access_token(user_id=row[0], role="company")
        log_event(db, "REGISTER_SUCCESS", "info", user_id=row[0],
                  ip=client_ip(request), details={"email": company.email, "role": "company"})
        return {"message": "Company registered successfully",
                "access_token": token, "token_type": "bearer",
                "company": {"id": row[0], "name": row[1], "email": row[2],
                            "website": row[3], "location": row[4]}}
    except HTTPException:
        connection.rollback()
        raise
    except Exception:
        connection.rollback()
        raise HTTPException(status_code=500, detail="Could not register company")
    finally:
        connection.close()


@app.post("/companies/login")
def login_company(company: CompanyLogin, request: Request, db: Session = Depends(get_db),
                  _rate: None = Depends(_login_rate)):
    """تسجيل دخول جهة التدريب."""
    client_host = client_ip(request)
    if is_locked(db, company.email):
        raise HTTPException(
            status_code=423,
            detail={"code": "account_locked", "message": "Account is temporarily locked. Try again later.",
                    "message_ar": "الحساب مقفل مؤقتاً بسبب محاولات دخول فاشلة. حاول لاحقاً."},
        )
    try:
        connection = get_connection()
    except Exception:
        raise HTTPException(status_code=503, detail="Database service temporarily unavailable")

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, name, email, password_hash FROM companies WHERE email = %s",
                (company.email,),
            )
            row = cursor.fetchone()
        if row is None or not row[3] or not verify_password(company.password, row[3]):
            register_failure(db, company.email, ip=client_host,
                             user_agent=request.headers.get("user-agent"))
            raise HTTPException(status_code=401, detail="Invalid email or password")
        reset_failures(db, company.email)
        token = create_access_token(user_id=row[0], role="company")
        log_event(db, LOGIN_SUCCESS, "info", user_id=row[0], ip=client_host,
                  details={"email": company.email, "role": "company"})
        return {"message": "Company login successful", "access_token": token, "token_type": "bearer",
                "company": {"id": row[0], "name": row[1], "email": row[2]}}
    finally:
        connection.close()


@app.post("/token")
def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    """OAuth2 token endpoint — يبحث في الطلاب والشركات."""
    if is_locked(db, form_data.username):
        raise HTTPException(status_code=423, detail="Account is temporarily locked.")
    try:
        connection = get_connection()
    except Exception:
        raise HTTPException(status_code=503, detail="Database service temporarily unavailable")

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, password_hash FROM students WHERE email = %s",
                (form_data.username,),
            )
            row = cursor.fetchone()
            if row and row[1] and verify_password(form_data.password, row[1]):
                reset_failures(db, form_data.username)
                token = create_access_token(user_id=row[0], role="student")
                return {"access_token": token, "token_type": "bearer"}

            cursor.execute(
                "SELECT id, password_hash FROM companies WHERE email = %s",
                (form_data.username,),
            )
            row = cursor.fetchone()
            if row and row[1] and verify_password(form_data.password, row[1]):
                reset_failures(db, form_data.username)
                token = create_access_token(user_id=row[0], role="company")
                return {"access_token": token, "token_type": "bearer"}

        register_failure(db, form_data.username)
        raise HTTPException(status_code=401, detail="Invalid credentials")
    finally:
        connection.close()


# Admin: Students management (admin فقط)
@app.get("/students")
def get_students(admin_id: int = Depends(get_current_admin)):
    """قائمة الطلاب — للأدمن فقط."""
    try:
        connection = get_connection()
    except Exception:
        raise HTTPException(status_code=503, detail="Database service temporarily unavailable")

    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT id, full_name, email, major FROM students")
            students = cursor.fetchall()
        return [{"id": r[0], "full_name": r[1], "email": r[2], "major": r[3]} for r in students]
    finally:
        connection.close()


@app.delete("/students/{student_id}")
def delete_student(student_id: int, admin_id: int = Depends(get_current_admin)):
    """حذف طالب — للأدمن فقط."""
    try:
        connection = get_connection()
    except Exception:
        raise HTTPException(status_code=503, detail="Database service temporarily unavailable")

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM students WHERE id=%s RETURNING id, full_name",
                (student_id,),
            )
            row = cursor.fetchone()
        if row is None:
            connection.rollback()
            raise HTTPException(status_code=404, detail="Student not found")
        connection.commit()
        return {"message": "Student deleted successfully", "id": row[0], "full_name": row[1]}
    except HTTPException:
        raise
    except Exception:
        connection.rollback()
        raise HTTPException(status_code=409, detail="Cannot delete student because related records exist.")
    finally:
        connection.close()
