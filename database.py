import os
from pathlib import Path
import psycopg

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except Exception:
    pass


def get_connection():
    database_url = os.getenv("DATABASE_URL")

    # إذا كان الرابط صالحاً ولا يحتوي على placeholder
    if database_url and "YOUR_DB_PASSWORD" not in database_url and not database_url.startswith("postgresql://["):
        return psycopg.connect(database_url)

    db_password = os.getenv("DB_PASSWORD")

    # إذا كانت كلمة المرور متوفرة في متغير منفصل والـ URL يحتوي على placeholder
    if db_password and database_url and "YOUR_DB_PASSWORD" in database_url:
        actual_url = database_url.replace("[YOUR_DB_PASSWORD]", db_password).replace("YOUR_DB_PASSWORD", db_password)
        return psycopg.connect(actual_url)

    # محاولة الاتصال المحلي إذا وُجدت كلمة المرور
    if db_password:
        return psycopg.connect(
            host=os.getenv("DB_HOST", "localhost"),
            port=os.getenv("DB_PORT", "5432"),
            dbname=os.getenv("DB_NAME", "smartcoop_db"),
            user=os.getenv("DB_USER", "postgres"),
            password=db_password,
        )

    raise RuntimeError(
        "Database configuration is missing or incomplete. "
        "Set a valid DATABASE_URL or configure DB_PASSWORD in .env file."
    )
