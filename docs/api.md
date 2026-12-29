# AI Cloud Security Guardian — REST API Reference

Base URL: `/api`
Interactive Swagger UI: `/docs` · ReDoc: `/redoc` · OpenAPI JSON: `/openapi.json`

All protected routes require `Authorization: Bearer <access_token>`.

## Health

- `GET /health` — Service health, database connectivity, Redis/Celery availability, Gemini configuration status.
- `GET /api/health` — Same endpoint under API prefix.

## Authentication (`/api/auth`)

- `POST /api/auth/register` — Register a new user and organization (or join as first Admin).
- `POST /api/auth/login` — Authenticate with email/password; returns JWT access & refresh tokens + sets secure HttpOnly cookie option.
- `POST /api/auth/logout` — Revoke session / clear auth cookie and write audit log.
- `GET /api/auth/me` — Retrieve authenticated user profile and organization context.
- `PATCH /api/auth/me` — Update profile (full name, password).
- `POST /api/auth/forgot-password` — Initiate password reset workflow (returns reset token in non-production demo/dev mode).
- `POST /api/auth/reset-password` — Complete password reset with valid token.
- `GET /api/auth/users` — List users in organization (Admin only).
- `PATCH /api/auth/users/{user_id}/role` — Update user role (Admin only).

## Cloud Accounts (`/api/accounts`)

- `POST /api/accounts/connect` — Register a live AWS cross-account role (`role_arn`, `external_id`, `regions`) or create/enable a Demo account.
- `GET /api/accounts` — List organization AWS accounts with connection status and region count.
- `GET /api/accounts/{account_id}` — Account detail, enabled regions, IAM template snippet (never exposes secrets).
- `POST /api/accounts/{account_id}/validate` — Run live STS `assume_role` check (or demo check).
- `DELETE /api/accounts/{account_id}` — Disconnect/remove cloud account (Admin only).

## Resources & Scanning (`/api/resources`, `/api/scans`)

- `GET /api/resources` — Paginated inventory with filters (`account_id`, `region`, `resource_type`, `search`).
- `POST /api/scans/start` — Trigger security scan (sync/async via Celery when broker available).
- `GET /api/scans` — List scan jobs with status and finding counts.
- `GET /api/scans/{scan_id}` — Scan job details and per-service `scan_results`.
- `GET /api/scans/{scan_id}/results` — Detailed results and findings produced by a scan.

## Security Findings & Rules (`/api/findings`, `/api/rules`)

- `GET /api/findings` — Paginated, filtered findings (`account_id`, `region`, `severity`, `resource_type`, `status`, `date_from`, `date_to`, `search`).
- `GET /api/findings/{finding_id}` — Full finding detail including resource metadata, rule references, remediation options, and past AI analyses.
- `PATCH /api/findings/{finding_id}/status` — Update finding status (`open`, `in_progress`, `resolved`, `suppressed`, `false_positive`) with audit trail.
- `GET /api/rules` — List registered deterministic security rules.

## AI Security Analyst (`/api/ai`)

- `POST /api/ai/analyze` — Generate 8-section structured explanation for an authorized finding using Gemini API (or deterministic grounded fallback).
- `POST /api/ai/chat` — Conversational security assistant grounded strictly in the user's authorized findings and resources.
- `GET /api/ai/history` — Retrieve recent AI analyses and chat messages for the user's organization.

## Dashboard & Risk Analytics (`/api/dashboard`, `/api/risk`)

- `GET /api/dashboard/summary` — Real DB-computed KPIs, charts, top 5 risky resources, recent scans, and recent audit activity with filter support.
- `GET /api/risk/score` — Overall 0–100 score, severity breakdown, posture percentage, methodology explanation.
- `GET /api/risk/trends` — Historical risk/posture trends derived from completed scan jobs.

## Compliance (`/api/compliance`)

- `GET /api/compliance` — Detailed control evaluation across CIS AWS, NIST CSF, AWS Well-Architected, and ISO 27001.
- `GET /api/compliance/summary` — Framework-level passing, failing, and not-evaluated percentages.

## Remediation (`/api/remediation`)

- `GET /api/remediation` — List remediation actions and eligible findings.
- `POST /api/remediation/dry-run` — Generate before/after diff, expected impact, preconditions, and dry-run plan.
- `POST /api/remediation/approve` — Explicitly approve a dry-run remediation (Admin only).
- `POST /api/remediation/execute` — Execute an approved remediation (simulated for demo accounts; guarded opt-in AWS API calls for live accounts when `ENABLE_LIVE_REMEDIATION=true`).

## Reports, Notifications & Audit (`/api/reports`, `/api/notifications`, `/api/audit-logs`)

- `POST /api/reports/generate` — Generate downloadable PDF or CSV security report filtered by account and date range.
- `GET /api/reports` — List generated reports.
- `GET /api/reports/{report_id}/download` — Stream PDF or CSV file with proper `Content-Disposition`.
- `GET /api/notifications` — List notifications and unread count.
- `PATCH /api/notifications/{notification_id}/read` — Mark notification as read.
- `GET /api/audit-logs` — Organization audit log history (Admin & Analyst).
