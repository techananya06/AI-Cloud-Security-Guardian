# AI Cloud Security Guardian — System Architecture

## Overview

AI Cloud Security Guardian is an enterprise-grade, multi-tenant Cloud Security Posture Management (CSPM) platform built for AWS environments. It separates deterministic security detection from AI-assisted explanation and enforces strict read-only scanning by default, with opt-in, approval-gated remediation.

```
┌─────────────────────────────────────────────────────────────────────────┐
│                     React 19 + TypeScript + Vite SPA                    │
│   Tailwind CSS · Recharts · Lucide Icons · Axios · Role-Aware Routing   │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ HTTPS / REST (JWT + CORS + CSRF)
┌────────────────────────────────────▼────────────────────────────────────┐
│                       FastAPI Application Server                        │
│  Auth & RBAC · Accounts · Scans · Findings · AI Analyst · Risk · Reports│
│  Compliance · Remediation · Audit Logging · Rate Limiting · Healthcheck │
└──────────────┬─────────────────────┬──────────────────────┬─────────────┘
               │                     │                      │
┌──────────────▼─────────┐ ┌─────────▼──────────┐ ┌─────────▼────────────┐
│  PostgreSQL Database   │ │  Redis + Celery    │ │ External Integrations│
│  (15 normalized tables │ │  Async scan worker │ │  · AWS STS AssumeRole│
│   org-level isolation) │ │  + result backend  │ │  · Boto3 Read-Only   │
│  Alembic migrations    │ │  (sync fallback if │ │  · Gemini REST API   │
│                        │ │   broker offline)  │ │    (graceful fallback│
└────────────────────────┘ └────────────────────┘ └──────────────────────┘
```

## Core Design Principles

1. **Deterministic Detection First**: Security findings are produced strictly by versioned, testable rule functions in `backend/app/security_rules/` operating on normalized AWS resource snapshots. The LLM never decides whether a resource is vulnerable.
2. **Read-Only by Default**: Cross-account integration uses AWS IAM Roles with unique per-account `ExternalId` and a least-privilege read-only policy. Remediation is isolated behind opt-in IAM permissions, mandatory dry-run, explicit Admin approval, precondition checks, post-remediation verification, and audit logs.
3. **Tenant / Organization Isolation**: Every domain table carries `organization_id` (directly or via foreign key to an org-scoped `cloud_accounts` record). All API queries filter explicitly by the authenticated user's `organization_id`.
4. **Honest Demo Separation**: Simulated AWS datasets are marked `is_demo = true` on accounts, resources, scans, and findings, and displayed with explicit `DEMO DATA` badges in the UI and exported reports.
5. **Graceful Degradation**:
   - Without AWS credentials: Local Demo Mode runs realistic multi-region scans end-to-end.
   - Without `GEMINI_API_KEY`: AI endpoints fall back cleanly to deterministic rule-grounded explanations clearly flagged as `fallback_deterministic`.
   - Without Redis/Celery: Scans execute cleanly in-process via the same scanner pipeline.

## Database Schema (15 Core Tables)

| Table | Purpose |
| --- | --- |
| `organizations` | Multi-tenant boundary with slug and metadata |
| `users` | Accounts with Argon2/bcrypt hashes, RBAC role (`admin`, `analyst`, `viewer`), profile, password reset token |
| `cloud_accounts` | Connected AWS accounts (account ID, IAM role ARN, Fernet-encrypted ExternalId, regions, status, `is_demo`) |
| `cloud_regions` | Enabled regions tracked per cloud account with scan status |
| `cloud_resources` | Normalized inventory of S3 buckets, EC2 instances, IAM users/policies, Security Groups, CloudTrail trails |
| `scan_jobs` | Asynchronous/synchronous scan job lifecycle, progress, counts, timestamps |
| `scan_results` | Per-service/region scan execution summaries and non-fatal API errors |
| `security_rules` | Persistent registry of deterministic CSPM rules, severity, category, standards references |
| `security_findings` | Detected misconfigurations linked to resource, scan, rule, status, risk score, `is_demo` |
| `remediation_actions` | Dry-run previews, before/after configs, approvals, execution results, verification status |
| `compliance_controls` | Control definitions for CIS AWS, NIST CSF, AWS Well-Architected, ISO 27001 |
| `compliance_results` | Per-account control evaluation (`pass`, `fail`, `not_evaluated`) |
| `ai_analysis_history` | Stored finding analyses and chat transcripts grounded strictly in authorized findings |
| `notifications` | User/org alerts for critical findings, scan completions, remediation approvals |
| `audit_logs` | Immutable record of auth, account, scan, status, AI, remediation, and report events |

## Backend Directory Structure

- `backend/app/core/`: Settings, security (Argon2/bcrypt, JWT, Fernet), logging, rate limiting, RBAC dependencies.
- `backend/app/models/`: SQLAlchemy 2.0 ORM models covering all 15 normalized tables.
- `backend/app/schemas/`: Pydantic v2 request/response schemas with strict validation.
- `backend/app/scanners/`: Boto3 live AWS scanners (S3, IAM, EC2/Security Groups, CloudTrail, IAM Access Analyzer) + Demo dataset simulator + orchestrator.
- `backend/app/security_rules/`: Extensible `@register_rule` registry implementing deterministic detection rules.
- `backend/app/services/`: Risk scoring engine, dashboard analytics, auth, account validation, notification & audit helpers.
- `backend/app/ai/`: Gemini API client + deterministic grounded fallback + prompt builder enforcing org isolation.
- `backend/app/compliance/`: Framework mapper across CIS AWS, NIST CSF, AWS Well-Architected Security Pillar, and ISO 27001.
- `backend/app/remediation/`: Opt-in remediation planner (dry-run before/after config, precondition checks, approval workflow, guarded execution + verification).
- `backend/app/reports/`: ReportLab PDF and CSV export generators.
- `backend/app/tasks/`: Celery application and async scan task definitions.
- `backend/app/api/`: Modular FastAPI routers exposing all REST endpoints with OpenAPI docs.
