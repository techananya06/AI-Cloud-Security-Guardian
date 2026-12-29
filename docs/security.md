# Security Model & Controls

## Authentication & Authorization

- **Password Hashing**: Argon2id via `pwdlib` / `argon2-cffi` (with bcrypt verification compatibility fallback via `passlib` or direct `bcrypt`).
- **JWT Sessions**: Signed HS256 JWT access and refresh tokens with expiry, `jti` claims, and explicit revocation check on logout.
- **Role-Based Access Control (RBAC)**:
  - `admin`: Full access including connecting/disconnecting accounts, user role management, approving & executing remediation, viewing audit logs.
  - `analyst`: Run scans, update finding statuses, invoke AI analyst, create remediation dry-runs, generate reports, view audit logs.
  - `viewer`: Read-only access to dashboards, inventory, findings, compliance, AI insights, and reports.
- **Tenant Isolation**: Every database query joins or filters on `organization_id` from the verified JWT principal; unauthorized cross-tenant resource IDs return `404`.

## Cloud Credential Hygiene

- **Zero Static AWS Keys**: Users connect AWS accounts via IAM cross-account role ARNs and unique `ExternalId` values (`sts:AssumeRole`). Root credentials are never requested or accepted.
- **Encryption at Rest**: Sensitive fields (such as `external_id` and password reset token hashes) are encrypted with Fernet or hashed with SHA-256 before persistence. Secrets are never returned by API responses.
- **Read-Only Default**: Scanning requires only the least-privilege policy in `infrastructure/aws/readonly-role-policy.json`.

## Remediation Safety Guarantees

1. **No Autonomous Modification**: Scanning never mutates AWS state.
2. **No Shell Execution from AI**: AI-generated text is rendered as informational guidance only; it is never executed via shell or dynamic `eval`.
3. **Allow-Listed Remediation Handlers**: Only pre-coded, strongly-typed Python remediation actions in `backend/app/remediation/handlers.py` can run.
4. **Mandatory Dry-Run & Approval**: Every remediation requires a dry-run snapshot, explicit `admin` approval, precondition validation, execution audit record, and post-change verification.
5. **Opt-In Flag**: Live AWS mutations remain disabled unless `ENABLE_LIVE_REMEDIATION=true` is explicitly configured by the operator.

## Web & API Security

- Strict CORS origin allowlist from `CORS_ORIGINS`.
- Security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy` baseline).
- Per-client IP sliding-window rate limiting (stricter limits on auth endpoints).
- Parameterized SQLAlchemy ORM queries preventing SQL injection.
- React JSX auto-escaping preventing XSS (no `dangerouslySetInnerHTML` on untrusted data).
- Structured error handling that omits stack traces and secrets from client responses.
- CSRF mitigation via Bearer token authentication header; cookie-based fallback uses `HttpOnly`, `SameSite=Lax`, and `Secure` in production.

## AI Grounding & Privacy

- Only authorized findings and aggregate metadata belonging to the authenticated user's organization are included in Gemini prompts.
- Prompts explicitly forbid fabricating findings, compliance certifications, or AWS state.
- When `GEMINI_API_KEY` is absent or the provider fails, the platform returns a clearly labeled deterministic explanation derived strictly from the stored finding and rule metadata.
