# AI Cloud Security Guardian

An enterprise-style, AI-powered **Cloud Security Posture Management (CSPM)** platform for AWS. Connects via least-privilege cross-account IAM Roles and `ExternalId`, scans infrastructure with Boto3, evaluates deterministic security rules, scores risk, maps compliance frameworks, explains vulnerabilities via Gemini API (with grounded deterministic fallback), supports approval-gated remediation, and exports PDF/CSV reports.

> **Important honesty notice:** Demo mode runs completely offline without AWS credentials and marks all simulated records clearly as **`DEMO DATA`**. Internal risk scores and compliance evaluations are informational heuristics — not official AWS certifications.

---

## Architecture & Modules

- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, Recharts, Lucide React, Axios (14 responsive pages)
- **Backend:** Python 3.12, FastAPI, SQLAlchemy 2.0, Pydantic v2, Alembic, PostgreSQL (SQLite local fallback), Redis, Celery
- **Cloud:** Boto3 read-only scanners (`s3`, `iam`, `ec2`, `security_groups`, `cloudtrail`) with STS `AssumeRole` + `ExternalId`
- **AI:** Google Gemini REST API + deterministic rule-grounded fallback (never fabricates findings or runs AI-generated shell commands)
- **Security:** Argon2id hashing, JWT creation/revocation, RBAC (`admin`, `analyst`, `viewer`), Fernet secret encryption, rate limiting, security headers, organization-level tenant isolation, immutable audit logs
- **Reports:** Downloadable PDF (`ReportLab`) and CSV reports

---

## Quick Start with Docker Compose (PostgreSQL + Redis + Celery)

```bash
cp .env.example .env
# Optionally set GEMINI_API_KEY and a strong SECRET_KEY in .env
docker compose up --build
```

- **Web App:** http://localhost:5173
- **API & Swagger Docs:** http://localhost:8000/docs
- **Health Check:** http://localhost:8000/health

---

## Quick Start Locally (Zero External Credentials Required)

### Backend
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

### Seeded Demo Credentials (`DEMO DATA`)
| Role | Email | Password |
| --- | --- | --- |
| Admin | `admin@guardian.demo` | `Guardian123!` |
| Analyst | `analyst@guardian.demo` | `Guardian123!` |
| Viewer | `viewer@guardian.demo` | `Guardian123!` |

---

## Connecting a Real AWS Account (Least-Privilege Read-Only)

1. Deploy `infrastructure/aws/cloudformation-role.yaml` into your target AWS account using a unique `ExternalId`.
2. Ensure the host running the backend has AWS credentials/IAM role allowed to call `sts:AssumeRole` on the target Role ARN.
3. In the app, navigate to **AWS Accounts → Connect AWS Account → Live Cross-Account IAM** and supply the Role ARN (never root credentials or static access keys).
4. Live remediation is **disabled by default** (`ENABLE_LIVE_REMEDIATION=false`). Only deploy `infrastructure/aws/remediation-opt-in-policy.json` if you explicitly intend to enable approved AWS mutations.

---

## Running Tests

### Backend (Pytest + Moto AWS Mocks + Coverage)
```bash
cd backend
.venv/bin/pytest --cov=app --cov-report=term-missing
```

### Frontend (Vitest + TypeScript Build)
```bash
cd frontend
npm test
npm run build
```

### End-to-End (Playwright)
```bash
cd frontend
npx playwright test
```

---

## Documentation
- [System Architecture](docs/architecture.md)
- [REST API Reference](docs/api.md)
- [Security Model & Controls](docs/security.md)
