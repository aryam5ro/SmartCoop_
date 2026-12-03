# SmartCoop

A cooperative training management platform that connects students, companies, and training provider, featuring an integrated authentication and security system, along with an AI module for extracting CV skills and matching students with suitable internship opportunities.
---

## Project Structure

```text
SmartCoop-main/
├── firstapi.py                 # Main API Server (FastAPI)
├── auth_router.py              # Unified Authentication and Session Management Flows
├── database.py                 #  Database Connection   (PostgreSQL / Supabase)
├── local_db.py                 #  Local Database Adapter (SQLite)
├── seed_data.py                # Populates sample data into smartcoop_local.db
├── requirements.txt            # Main Backend Dependencies
├── test_auth_router.py         # Authentication Tests
├── test_security_suite.py      # Security Tests
├── test_db.py                  # Database Connection Test
├── security/                   # Security Layer (JWT, RBAC, Argon2id, Rate Limiting, Lockout, Audit Logs, File Validation)
│   ├── admin_router.py         # Management Endpoints (/logs, /alerts, /stats)
│   └── ...
├── Student3_AI_Module/         # AI, Recommendation, and Skill Extraction Module
│   ├── main.py                 # Independent FastAPI Server for AI (Port 8001)
│   ├── combined_app.py         # Optional Integration of AI Routes with firstapi.py
│   ├── requirements-ai.txt     # AI Module Dependencies
│   └── ...
└── SmartCoop-Reenad-work/      # FrontEnd(React + Vite)
    ├── src/
    ├── package.json
    └── vite.config.js
```

---

## Main Components


1. **Main Backend (firstapi.py)**

- Manages student, company, and supervisor accounts (registration, login, and JWT authentication tokens).

- Manages internship opportunities (creation, editing, publishing, closing, deletion, and viewing).

- Manages internship applications (submission, cancellation, and status updates).

- Handles CV uploading, scanning, and downloading in PDF format, with file type and size validation.



2. ***Security Layer (`security/`)**
- Password hashing using `Argon2id`.
- Role-based access control (`student` / `company` / `admin`).
- Rate limiting and account lockout after failed login attempts.
- Security event audit logs and alerts (`Audit Logs` and `Alerts`).
- HTTP security headers using `SecurityHeadersMiddleware`.

3. **Artificial Intelligence Module (`Student3_AI_Module/`)**
- Extracts skills and majors from CVs in PDF, DOCX, and TXT formats in both Arabic and English.
- Calculates the compatibility score between students and internship opportunities based on major, skills, interests, and geographical location.
- Analyzes skill gaps and recommends the required skills.

4. ***Frontend (`SmartCoop-Reenad-work/`)**
- A web application built using `React 19` and `Vite`.
- Connects to the main backend through port `8000` and the AI service through port `8001`.
---

## Requirements

- Python 3.11 or later.
- Node.js and npm.

---

## Installation and Setup

### 1. Install Backend and AI Module Dependencies

```powershell
cd D:\download\SmartCoop-main4\SmartCoop-main
python -m pip install -r requirements.txt
python -m pip install -r Student3_AI_Module/requirements-ai.txt
```

### 2. Install Frontend Dependencies

```powershell
cd D:\download\SmartCoop-main4\SmartCoop-main\SmartCoop-Reenad-work
npm install
```

### 3. Environment Files (`.env`)

- `SmartCoop-main/.env`: Contains database settings, JWT keys, and security configurations.
- `SmartCoop-main/Student3_AI_Module/.env`: Contains AI service settings (can be copied from `Student3_AI_Module/.env.example` if needed).
- `SmartCoop-main/SmartCoop-Reenad-work/.env`: Defines the server connection URLs:

  ```env
  VITE_BACKEND_URL=http://localhost:8000
  VITE_API_URL=http://localhost:8000
  VITE_AI_API_URL=http://localhost:8001
  ```

---

## Running the Project

To run all project components, open three Terminal windows (PowerShell):

### 1. Main Backend (Port 8000)

```powershell
cd D:\download\SmartCoop-main4\SmartCoop-main
python -m uvicorn firstapi:app --host 0.0.0.0 --port 8000 --reload
```

### 2. AI Service (Port 8001)

```powershell
cd D:\download\SmartCoop-main4\SmartCoop-main
python -m uvicorn Student3_AI_Module.main:app --host 0.0.0.0 --port 8001 --reload
```

### 3. Frontend (Port 5173)

```powershell
cd D:\download\SmartCoop-main4\SmartCoop-main\SmartCoop-Reenad-work
npm run dev
```

### Access URLs After Startup

- Frontend: `http://localhost:5173`
- Main Backend Documentation (Swagger UI): `http://localhost:8000/docs`
- AI Service Documentation (Swagger UI): `http://localhost:8001/docs`

---

## Additional Commands

### Populate Sample Data (Local SQLite Database)

```powershell
cd D:\download\SmartCoop-main4\SmartCoop-main
python seed_data.py
```

### Run Tests

```powershell
cd D:\download\SmartCoop-main4\SmartCoop-main
python -m pytest test_auth_router.py test_security_suite.py -v
python -m pytest Student3_AI_Module -v
```

### Build the Frontend for Production

```powershell
cd D:\download\SmartCoop-main4\SmartCoop-main\SmartCoop-Reenad-work
npm run build
```