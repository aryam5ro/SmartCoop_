"""
local_db.py — SQLite Local Database Fallback
=============================================
يُستخدم عندما لا تتوفر كلمة مرور Supabase/PostgreSQL.
يخزّن المستخدمين، الفرص، والتقديمات محليًا في ملف smartcoop_local.db.
"""
import sqlite3
import os
from pathlib import Path
from datetime import datetime

DB_PATH = Path(__file__).resolve().parent / "smartcoop_local.db"


def _get_local_conn():
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_local_db():
    """ينشئ جداول SQLite إذا لم تكن موجودة."""
    conn = _get_local_conn()
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE IF NOT EXISTS students (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name     TEXT    NOT NULL,
            email         TEXT    NOT NULL UNIQUE,
            major         TEXT    DEFAULT '',
            university    TEXT    DEFAULT '',
            skills        TEXT    DEFAULT '',
            interests     TEXT    DEFAULT '',
            gpa           REAL    DEFAULT 0.0,
            password_hash TEXT    NOT NULL,
            created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS companies (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            name          TEXT    NOT NULL,
            email         TEXT    NOT NULL UNIQUE,
            industry      TEXT    DEFAULT '',
            location      TEXT    DEFAULT '',
            website       TEXT    DEFAULT '',
            description   TEXT    DEFAULT '',
            password_hash TEXT    NOT NULL,
            created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS internships (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            company_id      INTEGER REFERENCES companies(id),
            title           TEXT    NOT NULL,
            description     TEXT    DEFAULT '',
            requirements    TEXT    DEFAULT '',
            location        TEXT    DEFAULT '',
            duration_weeks  INTEGER DEFAULT 12,
            is_paid         INTEGER DEFAULT 1,
            stipend_sar     INTEGER DEFAULT 0,
            is_active       INTEGER DEFAULT 1,
            created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS applications (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id    INTEGER REFERENCES students(id),
            internship_id INTEGER REFERENCES internships(id),
            status        TEXT    DEFAULT 'pending',
            applied_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(student_id, internship_id)
        );
    """)
    conn.commit()
    conn.close()


class LocalDBAdapter:
    """
    محول قاعدة البيانات المحلية SQLite
    """

    def __init__(self):
        init_local_db()
        self._conn = _get_local_conn()

    # Students

    def find_student_by_email(self, email: str):
        cur = self._conn.cursor()
        cur.execute(
            "SELECT id, full_name, email, major, password_hash FROM students WHERE email = ?",
            (email,),
        )
        return cur.fetchone()

    def get_student_by_id(self, student_id: int):
        cur = self._conn.cursor()
        cur.execute(
            "SELECT id, full_name, email, major, university, skills, interests, gpa FROM students WHERE id = ?",
            (student_id,),
        )
        return cur.fetchone()

    def create_student(self, full_name: str, email: str, major: str, password_hash: str):
        cur = self._conn.cursor()
        cur.execute(
            "INSERT INTO students (full_name, email, major, password_hash) VALUES (?, ?, ?, ?)",
            (full_name, email, major, password_hash),
        )
        self._conn.commit()
        new_id = cur.lastrowid
        cur.execute("SELECT id, full_name, email, major FROM students WHERE id = ?", (new_id,))
        return cur.fetchone()

    def update_student(self, student_id: int, full_name: str, email: str, major: str):
        cur = self._conn.cursor()
        cur.execute(
            "UPDATE students SET full_name = ?, email = ?, major = ? WHERE id = ?",
            (full_name, email, major, student_id),
        )
        self._conn.commit()
        cur.execute("SELECT id, full_name, email, major FROM students WHERE id = ?", (student_id,))
        return cur.fetchone()

    # Companies

    def find_company_by_email(self, email: str):
        cur = self._conn.cursor()
        cur.execute(
            "SELECT id, name, email, password_hash FROM companies WHERE email = ?",
            (email,),
        )
        return cur.fetchone()

    def create_company(self, name: str, email: str, password_hash: str,
                       website: str = "", location: str = ""):
        cur = self._conn.cursor()
        cur.execute(
            "INSERT INTO companies (name, email, password_hash, website, location) VALUES (?, ?, ?, ?, ?)",
            (name, email, password_hash, website, location),
        )
        self._conn.commit()
        new_id = cur.lastrowid
        cur.execute("SELECT id, name, email FROM companies WHERE id = ?", (new_id,))
        return cur.fetchone()

    # Opportunities / Internships

    def get_opportunities(self):
        cur = self._conn.cursor()
        cur.execute("""
            SELECT i.id, i.title, c.name AS company, i.company_id,
                   i.description, i.requirements, i.location,
                   i.duration_weeks, i.is_paid, i.stipend_sar, i.is_active
            FROM internships i
            JOIN companies c ON i.company_id = c.id
            WHERE i.is_active = 1
            ORDER BY i.id
        """)
        rows = cur.fetchall()
        return [
            {
                "id": r["id"],
                "title": r["title"],
                "role": r["title"],
                "company": r["company"],
                "company_id": r["company_id"],
                "major": "",
                "category": r["company"],
                "description": r["description"],
                "requirements": r["requirements"],
                "location": r["location"],
                "duration": f"{r['duration_weeks']} أسابيع" if r["duration_weeks"] else "12 أسبوع",
                "type": "مدفوع" if r["is_paid"] else "غير مدفوع",
                "is_paid": bool(r["is_paid"]),
                "stipend_sar": r["stipend_sar"],
                "is_active": bool(r["is_active"]),
            }
            for r in rows
        ]

    def get_opportunity_by_id(self, opp_id: int):
        cur = self._conn.cursor()
        cur.execute("""
            SELECT i.id, i.title, c.name AS company, i.company_id,
                   i.description, i.requirements, i.location,
                   i.duration_weeks, i.is_paid, i.stipend_sar, i.is_active
            FROM internships i
            JOIN companies c ON i.company_id = c.id
            WHERE i.id = ?
        """, (opp_id,))
        r = cur.fetchone()
        if not r:
            return None
        return {
            "id": r["id"],
            "title": r["title"],
            "role": r["title"],
            "company": r["company"],
            "company_id": r["company_id"],
            "description": r["description"],
            "requirements": r["requirements"],
            "location": r["location"],
            "duration": f"{r['duration_weeks']} أسابيع",
            "type": "مدفوع" if r["is_paid"] else "غير مدفوع",
            "is_paid": bool(r["is_paid"]),
            "stipend_sar": r["stipend_sar"],
            "is_active": bool(r["is_active"]),
        }

    def create_internship(self, company_id: int, title: str, major: str, description: str, location: str):
        cur = self._conn.cursor()
        cur.execute("SELECT name FROM companies WHERE id = ?", (company_id,))
        company = cur.fetchone()
        comp_name = company["name"] if company else "Company"

        cur.execute("""
            INSERT INTO internships (company_id, title, description, location, is_active)
            VALUES (?, ?, ?, ?, 1)
        """, (company_id, title, description, location))
        self._conn.commit()
        new_id = cur.lastrowid
        return {
            "id": new_id,
            "title": title,
            "company": comp_name,
            "company_id": company_id,
            "major": major,
            "description": description,
            "location": location,
            "is_active": True,
        }

    def close_internship(self, opp_id: int, company_id: int):
        cur = self._conn.cursor()
        cur.execute("SELECT id, company_id, title FROM internships WHERE id = ?", (opp_id,))
        r = cur.fetchone()
        if not r:
            return None
        if r["company_id"] != company_id:
            return "forbidden"
        cur.execute("UPDATE internships SET is_active = 0 WHERE id = ?", (opp_id,))
        self._conn.commit()
        return {"id": opp_id, "title": r["title"], "company_id": company_id, "is_active": False, "is_published": False}

    def get_company_opportunities(self, company_id: int):
        cur = self._conn.cursor()
        cur.execute("""
            SELECT i.id, i.title, c.name AS company, i.company_id,
                   i.description, i.requirements, i.location,
                   i.duration_weeks, i.is_paid, i.stipend_sar, i.is_active
            FROM internships i
            JOIN companies c ON i.company_id = c.id
            WHERE i.company_id = ?
            ORDER BY i.id DESC
        """, (company_id,))
        return [
            {
                "id": r["id"],
                "title": r["title"],
                "role": r["title"],
                "company": r["company"],
                "company_id": r["company_id"],
                "major": "",
                "category": "",
                "description": r["description"],
                "requirements": r["requirements"],
                "location": r["location"],
                "duration": f"{r['duration_weeks']} weeks",
                "type": "onsite",
                "is_active": bool(r["is_active"]),
                "is_published": bool(r["is_active"]),
            }
            for r in cur.fetchall()
        ]

    def update_internship(self, opp_id: int, company_id: int, title: str, major: str,
                          description: str, location: str, is_published: bool):
        cur = self._conn.cursor()
        cur.execute("SELECT id, company_id FROM internships WHERE id = ?", (opp_id,))
        r = cur.fetchone()
        if not r:
            return None
        if r["company_id"] != company_id:
            return "forbidden"
        cur.execute("""
            UPDATE internships
            SET title = ?, description = ?, location = ?, is_active = ?
            WHERE id = ?
        """, (title, description, location, 1 if is_published else 0, opp_id))
        self._conn.commit()
        return {
            "id": opp_id, "title": title, "role": title, "company_id": company_id,
            "major": major, "description": description, "location": location,
            "is_active": is_published, "is_published": is_published,
        }

    def set_internship_published(self, opp_id: int, company_id: int, published: bool):
        cur = self._conn.cursor()
        cur.execute("SELECT id, company_id, title FROM internships WHERE id = ?", (opp_id,))
        r = cur.fetchone()
        if not r:
            return None
        if r["company_id"] != company_id:
            return "forbidden"
        cur.execute("UPDATE internships SET is_active = ? WHERE id = ?", (1 if published else 0, opp_id))
        self._conn.commit()
        return {"id": opp_id, "title": r["title"], "company_id": company_id,
                "is_active": published, "is_published": published}

    def delete_internship(self, opp_id: int, company_id: int):
        cur = self._conn.cursor()
        cur.execute("SELECT id, company_id FROM internships WHERE id = ?", (opp_id,))
        r = cur.fetchone()
        if not r:
            return None
        if r["company_id"] != company_id:
            return "forbidden"
        cur.execute("DELETE FROM applications WHERE internship_id = ?", (opp_id,))
        cur.execute("DELETE FROM internships WHERE id = ?", (opp_id,))
        self._conn.commit()
        return True

    # Applications

    def get_student_applications(self, student_id: int):
        cur = self._conn.cursor()
        cur.execute("""
            SELECT a.id, i.title, c.name AS company, a.status, a.applied_at,
                   a.internship_id, i.location, i.duration_weeks
            FROM applications a
            JOIN internships i ON a.internship_id = i.id
            JOIN companies c ON i.company_id = c.id
            WHERE a.student_id = ?
            ORDER BY a.applied_at DESC
        """, (student_id,))
        rows = cur.fetchall()
        return [
            {
                "id": r["id"],
                "application_id": r["id"],
                "internship_id": r["internship_id"],
                "internship_title": r["title"],
                "role": r["title"],
                "company": r["company"],
                "location": r["location"],
                "duration": f"{r['duration_weeks']} أسابيع",
                "status": r["status"],
                "applied_at": r["applied_at"],
                "created_at": r["applied_at"],
            }
            for r in rows
        ]

    def create_application(self, student_id: int, internship_id: int):
        cur = self._conn.cursor()
        cur.execute("SELECT id FROM students WHERE id = ?", (student_id,))
        if not cur.fetchone():
            return None, "student_not_found"
        cur.execute("SELECT id FROM internships WHERE id = ? AND is_active = 1", (internship_id,))
        if not cur.fetchone():
            return None, "internship_not_found"
        try:
            cur.execute("""
                INSERT INTO applications (student_id, internship_id, status)
                VALUES (?, ?, 'pending')
            """, (student_id, internship_id))
            self._conn.commit()
            new_id = cur.lastrowid
            return {
                "id": new_id,
                "student_id": student_id,
                "internship_id": internship_id,
                "status": "pending",
                "applied_at": datetime.now().isoformat(),
            }, None
        except sqlite3.IntegrityError:
            return None, "already_applied"

    def cancel_application(self, application_id: int, student_id: int):
        cur = self._conn.cursor()
        cur.execute("SELECT id, student_id, status FROM applications WHERE id = ?", (application_id,))
        r = cur.fetchone()
        if not r:
            return None, "not_found"
        if r["student_id"] != student_id:
            return None, "forbidden"
        cur.execute("UPDATE applications SET status = 'cancelled' WHERE id = ?", (application_id,))
        self._conn.commit()
        return {"id": application_id, "status": "cancelled"}, None

    def get_company_applications(self, company_id: int):
        cur = self._conn.cursor()
        cur.execute("""
            SELECT a.id, s.full_name, i.title, c.name AS company, a.status, a.applied_at
            FROM applications a
            JOIN students s ON a.student_id = s.id
            JOIN internships i ON a.internship_id = i.id
            JOIN companies c ON i.company_id = c.id
            WHERE i.company_id = ?
            ORDER BY a.id DESC
        """, (company_id,))
        rows = cur.fetchall()
        return [
            {
                "id": r["id"],
                "student_name": r["full_name"],
                "internship_title": r["title"],
                "company": r["company"],
                "status": r["status"],
                "applied_at": r["applied_at"],
            }
            for r in rows
        ]

    def update_application_status(self, application_id: int, company_id: int, status: str):
        cur = self._conn.cursor()
        cur.execute("""
            SELECT a.id, a.student_id, a.internship_id, a.status, i.company_id
            FROM applications a
            JOIN internships i ON a.internship_id = i.id
            WHERE a.id = ?
        """, (application_id,))
        r = cur.fetchone()
        if not r:
            return None, "not_found"
        if r["company_id"] != company_id:
            return None, "forbidden"
        cur.execute("UPDATE applications SET status = ? WHERE id = ?", (status, application_id))
        self._conn.commit()
        return {
            "id": application_id,
            "student_id": r["student_id"],
            "internship_id": r["internship_id"],
            "status": status,
        }, None

    def close(self):
        try:
            self._conn.close()
        except Exception:
            pass
