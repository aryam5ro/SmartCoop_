"""
seed_data.py — إضافة بيانات تجريبية لقاعدة بيانات SmartCoop المحلية (SQLite)
=============================================================================
يضيف: طلاب، شركات، تدريبات، تقديمات
"""
import sqlite3
import sys
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "smartcoop_local.db"

# إعادة بناء الجداول الكاملة
SCHEMA = """
CREATE TABLE IF NOT EXISTS students (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name     TEXT    NOT NULL,
    email         TEXT    NOT NULL UNIQUE,
    major         TEXT    DEFAULT '',
    university    TEXT    DEFAULT '',
    skills        TEXT    DEFAULT '',
    interests     TEXT    DEFAULT '',
    gpa           REAL    DEFAULT 0.0,
    password_hash TEXT    NOT NULL DEFAULT 'SEEDED',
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
    password_hash TEXT    NOT NULL DEFAULT 'SEEDED',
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
"""

# بيانات الطلاب
STUDENTS = [
    ("سارة الغامدي",        "sarah.ghamdi@ut.edu.sa",   "تقنية المعلومات",       "جامعة تبوك",          "React, JavaScript, HTML, CSS, Git, Python, SQL",           "تطوير واجهات الويب، تجربة المستخدم", 3.9),
    ("عمر الحربي",          "omar.harbi@ut.edu.sa",     "علوم الحاسب",           "جامعة تبوك",          "Python, Machine Learning, TensorFlow, SQL, Pandas",        "الذكاء الاصطناعي، تعلم الآلة",        3.7),
    ("نورة القحطاني",       "noura.qahtani@ksu.edu.sa", "هندسة البرمجيات",       "جامعة الملك سعود",    "Java, Spring Boot, MySQL, Docker, REST APIs",              "تطوير الخلفية، الأنظمة الموزعة",      3.8),
    ("فيصل العتيبي",        "faisal.otaibi@kau.edu.sa", "الأمن السيبراني",       "جامعة الملك عبدالعزيز","Network Security, Linux, Python, Penetration Testing",    "الأمن السيبراني، اختبار الاختراق",     3.6),
    ("ريم الشهراني",        "reem.shahrani@tu.edu.sa",  "نظم المعلومات",         "جامعة الطائف",        "SQL, Excel, Power BI, Python, Tableau",                   "تحليل البيانات، ذكاء الأعمال",         3.5),
    ("خالد الدوسري",        "khaled.dosari@qu.edu.sa",  "علوم الحاسب",           "جامعة القصيم",        "C++, Algorithms, Data Structures, Python",                "الخوارزميات، تطوير التطبيقات",         3.4),
    ("منى الزهراني",        "mona.zahrani@uqu.edu.sa",  "هندسة الحاسب",          "جامعة أم القرى",      "Embedded Systems, C, MATLAB, Arduino, IoT",               "الأنظمة المدمجة، إنترنت الأشياء",      3.7),
    ("عبدالله الشمري",      "abdullah.shamri@kfu.edu.sa","تقنية الشبكات",         "جامعة الملك فيصل",   "Cisco, CCNA, Routing, Switching, Network+",                "البنية التحتية، الشبكات",              3.3),
    ("هنوف الحازمي",        "hanoof.hazmi@uob.edu.sa",  "علم البيانات",          "جامعة الباحة",        "Python, R, Machine Learning, Statistics, NLP",            "علم البيانات، معالجة اللغة",           3.8),
    ("يوسف الرشيدي",        "yousef.rashidi@pnu.edu.sa","هندسة البرمجيات",       "جامعة الأميرة نورة",  "Flutter, Dart, Firebase, Mobile Development",             "تطوير تطبيقات الجوال",                 3.6),
    ("لمياء العسيري",       "lamia.asiri@kku.edu.sa",   "علوم الحاسب",           "جامعة الملك خالد",    "React Native, TypeScript, Node.js, MongoDB",              "تطوير تطبيقات الويب والجوال",          3.5),
    ("سلطان القرني",        "sultan.qarni@uni-tabuk.edu.sa","الذكاء الاصطناعي",  "جامعة تبوك",          "Deep Learning, PyTorch, Computer Vision, OpenCV",         "رؤية الحاسب، التعلم العميق",           3.9),
]

# بيانات الشركات
COMPANIES = [
    ("شركة STC للاتصالات",          "hr@stc.com.sa",          "اتصالات وتقنية",    "الرياض",   "www.stc.com",          "أكبر شركة اتصالات في المملكة العربية السعودية"),
    ("أرامكو السعودية",              "internship@aramco.com",  "نفط وطاقة",         "الظهران",  "www.aramco.com",       "شركة الطاقة الأكبر في العالم"),
    ("شركة علم للتقنية",             "talent@elm.sa",          "تقنية المعلومات",   "الرياض",   "www.elm.sa",           "رائدة في تقنية المعلومات والحلول الرقمية"),
    ("مجموعة زين السعودية",          "careers@sa.zain.com",    "اتصالات",           "الرياض",   "www.zain.com",         "مزود خدمات الاتصالات والتقنية"),
    ("شركة ثروة للحوسبة السحابية",   "jobs@tharwa.tech",       "حوسبة سحابية",      "جدة",      "www.tharwa.tech",      "متخصصة في الحلول السحابية وDevOps"),
    ("شركة مانجروف للأمن السيبراني", "hr@mangrove.sa",         "أمن سيبراني",       "الرياض",   "www.mangrove.sa",      "شركة رائدة في الأمن السيبراني"),
    ("بيت.كوم للتوظيف",             "tech@bayt.com",          "موارد بشرية وتقنية","دبي",      "www.bayt.com",         "أكبر منصة توظيف في الشرق الأوسط"),
    ("شركة تكامل للبيانات",          "hr@takamul.sa",          "تحليل البيانات",    "الرياض",   "www.takamul.sa",       "متخصصة في تحليل البيانات وذكاء الأعمال"),
]

# بيانات التدريبات (ستُربط بمعرّف الشركة تلقائياً)
# (company_index, title, description, requirements, location, duration_weeks, is_paid, stipend_sar)
INTERNSHIPS = [
    (0, "متدرب تطوير واجهات أمامية",
        "العمل على تطوير وتحسين واجهات مستخدم لمنصات STC الرقمية باستخدام React وTypeScript.",
        "React, JavaScript, HTML, CSS, Git", "الرياض", 12, 1, 3000),

    (0, "متدرب تطوير تطبيقات الجوال",
        "المشاركة في تطوير تطبيقات iOS وAndroid لعملاء STC.",
        "Flutter أو React Native, Dart, Firebase", "الرياض", 16, 1, 3500),

    (1, "متدرب علم البيانات وذكاء الاصطناعي",
        "العمل مع فريق Data Science في أرامكو لتحليل بيانات العمليات وتطوير نماذج تنبؤية.",
        "Python, Machine Learning, SQL, Pandas, Scikit-learn", "الظهران", 24, 1, 5000),

    (1, "متدرب هندسة البرمجيات",
        "المشاركة في تطوير أنظمة إدارة المصافي والبنية التحتية الرقمية.",
        "Java أو Python, REST APIs, SQL, Docker", "الظهران", 20, 1, 4500),

    (2, "متدرب تطوير حلول الهوية الرقمية",
        "العمل على أنظمة التحقق الرقمي وخدمات الهوية الوطنية الإلكترونية.",
        "Java, Spring Boot, MySQL, Web Services", "الرياض", 12, 1, 3200),

    (2, "متدرب أمن المعلومات",
        "دعم فريق الأمن في مراقبة وتحليل التهديدات السيبرانية.",
        "Network Security, Linux, Python, Security Tools", "الرياض", 16, 1, 3500),

    (3, "متدرب تقنية الشبكات",
        "صيانة وتطوير البنية التحتية لشبكات زين.",
        "Cisco, CCNA, Routing, Switching, Network Monitoring", "الرياض", 12, 1, 2800),

    (4, "متدرب DevOps وحوسبة سحابية",
        "العمل على أتمتة النشر والبنية التحتية السحابية باستخدام AWS وKubernetes.",
        "Linux, Docker, Kubernetes, AWS أو Azure, CI/CD", "جدة", 16, 1, 4000),

    (5, "متدرب اختبار الاختراق",
        "إجراء تقييمات أمنية واختبارات اختراق للعملاء تحت إشراف خبراء معتمدين.",
        "Linux, Python, Penetration Testing, Kali Linux", "الرياض", 12, 1, 3800),

    (6, "متدرب تطوير منصات الويب",
        "المساهمة في تطوير وتحسين منصة بيت.كوم للتوظيف.",
        "React أو Vue, Node.js, MongoDB, REST APIs", "دبي", 12, 1, 3000),

    (7, "متدرب تحليل البيانات وBI",
        "تحليل البيانات وإعداد لوحات المعلومات التفاعلية لدعم قرارات الأعمال.",
        "SQL, Python, Power BI أو Tableau, Excel", "الرياض", 12, 1, 2800),

    (1, "متدرب إنترنت الأشياء والأنظمة المدمجة",
        "تطوير حلول IoT لمراقبة معدات الحقل في أرامكو.",
        "Embedded Systems, C/C++, IoT Protocols, MQTT, Arduino", "الظهران", 20, 1, 4000),
]

# بيانات التقديمات
# (student_index, internship_index, status)
APPLICATIONS = [
    (0, 0, "pending"),    # سارة → STC Frontend
    (0, 10, "accepted"),  # سارة → تكامل BI
    (1, 2, "pending"),    # عمر → أرامكو DS
    (1, 11, "pending"),   # عمر → أرامكو IoT
    (2, 4, "accepted"),   # نورة → علم
    (3, 5, "pending"),    # فيصل → علم Security
    (3, 8, "pending"),    # فيصل → Mangrove Pentest
    (4, 10, "accepted"),  # ريم → تكامل BI
    (5, 1, "rejected"),   # خالد → STC Mobile
    (6, 11, "pending"),   # منى → أرامكو IoT
    (7, 6, "pending"),    # عبدالله → زين Networking
    (8, 2, "accepted"),   # هنوف → أرامكو DS
    (9, 1, "pending"),    # يوسف → STC Mobile
    (10, 9, "pending"),   # لمياء → بيت.كوم
    (11, 2, "pending"),   # سلطان → أرامكو DS
]


def seed():
    conn = sqlite3.connect(str(DB_PATH))
    cur = conn.cursor()

    print("📦 إنشاء/تحديث الجداول...")
    cur.executescript(SCHEMA)
    conn.commit()

    # إضافة أعمدة مفقودة إن لم تكن موجودة (ALTER TABLE آمن)
    extra_cols = [
        ("students",   "university",  "TEXT DEFAULT ''"),
        ("students",   "skills",      "TEXT DEFAULT ''"),
        ("students",   "interests",   "TEXT DEFAULT ''"),
        ("students",   "gpa",         "REAL DEFAULT 0.0"),
        ("companies",  "industry",    "TEXT DEFAULT ''"),
        ("companies",  "location",    "TEXT DEFAULT ''"),
        ("companies",  "website",     "TEXT DEFAULT ''"),
        ("companies",  "description", "TEXT DEFAULT ''"),
    ]
    for table, col, definition in extra_cols:
        try:
            cur.execute(f"ALTER TABLE {table} ADD COLUMN {col} {definition}")
            print(f"  ➕ أضفت عمود: {table}.{col}")
        except Exception:
            pass  # العمود موجود بالفعل
    conn.commit()

    # إضافة الطلاب
    print("\n👨‍🎓 إضافة الطلاب...")
    student_ids = []
    for s in STUDENTS:
        try:
            cur.execute("""
                INSERT INTO students (full_name, email, major, university, skills, interests, gpa, password_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'SEEDED_BCRYPT')
                ON CONFLICT(email) DO UPDATE SET
                    full_name=excluded.full_name,
                    major=excluded.major,
                    university=excluded.university,
                    skills=excluded.skills,
                    interests=excluded.interests,
                    gpa=excluded.gpa
            """, s)
            cur.execute("SELECT id FROM students WHERE email=?", (s[1],))
            sid = cur.fetchone()[0]
            student_ids.append(sid)
            print(f"  ✅ طالب: {s[0]} (ID={sid})")
        except Exception as e:
            print(f"  ⚠️  {s[0]}: {e}")
    conn.commit()

    # إضافة الشركات
    print("\n🏢 إضافة الشركات...")
    company_ids = []
    for c in COMPANIES:
        try:
            cur.execute("""
                INSERT INTO companies (name, email, industry, location, website, description, password_hash)
                VALUES (?, ?, ?, ?, ?, ?, 'SEEDED_BCRYPT')
                ON CONFLICT(email) DO UPDATE SET
                    name=excluded.name,
                    industry=excluded.industry,
                    location=excluded.location,
                    website=excluded.website,
                    description=excluded.description
            """, c)
            cur.execute("SELECT id FROM companies WHERE email=?", (c[1],))
            cid = cur.fetchone()[0]
            company_ids.append(cid)
            print(f"  ✅ شركة: {c[0]} (ID={cid})")
        except Exception as e:
            print(f"  ⚠️  {c[0]}: {e}")
    conn.commit()

    # إضافة التدريبات
    print("\n💼 إضافة فرص التدريب...")
    internship_ids = []
    for idx, t in enumerate(INTERNSHIPS):
        comp_idx, title, desc, reqs, loc, dur, paid, stipend = t
        try:
            cid = company_ids[comp_idx]
            cur.execute("""
                INSERT INTO internships
                    (company_id, title, description, requirements, location, duration_weeks, is_paid, stipend_sar, is_active)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
            """, (cid, title, desc, reqs, loc, dur, paid, stipend))
            iid = cur.lastrowid
            internship_ids.append(iid)
            print(f"  ✅ تدريب: {title} @ company_id={cid} (ID={iid})")
        except Exception as e:
            print(f"  ⚠️  {title}: {e}")
    conn.commit()

    # إضافة التقديمات
    print("\n📝 إضافة التقديمات...")
    for s_idx, i_idx, status in APPLICATIONS:
        try:
            if s_idx >= len(student_ids) or i_idx >= len(internship_ids):
                continue
            sid = student_ids[s_idx]
            iid = internship_ids[i_idx]
            cur.execute("""
                INSERT OR IGNORE INTO applications (student_id, internship_id, status)
                VALUES (?, ?, ?)
            """, (sid, iid, status))
            print(f"  ✅ تقديم: student_id={sid} → internship_id={iid} [{status}]")
        except Exception as e:
            print(f"  ⚠️  تقديم: {e}")
    conn.commit()
    conn.close()

    # ملخص
    print("\n" + "="*55)
    print(f"✅ تمت إضافة البيانات بنجاح!")
    print(f"   👨‍🎓 طلاب:    {len(student_ids)}")
    print(f"   🏢 شركات:   {len(company_ids)}")
    print(f"   💼 تدريبات: {len(internship_ids)}")
    print(f"   📝 تقديمات: {len(APPLICATIONS)}")
    print(f"\n   📂 قاعدة البيانات: {DB_PATH}")


if __name__ == "__main__":
    seed()
