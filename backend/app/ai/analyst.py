"""AI Security Analyst powered by Gemini API with strict grounding and deterministic fallback."""
import json
import logging
from typing import Any, Dict, List, Optional
import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import AIAnalysisHistory, CloudResource, SecurityFinding, SecurityRule
from app.services.risk_engine import get_org_risk_summary

logger = logging.getLogger(__name__)


def _secure_config_snippet(rule_id: str, resource_name: str) -> str:
    snippets = {
        "AWS-S3-001": f'''{{
  "Bucket": "{resource_name}",
  "PublicAccessBlockConfiguration": {{
    "BlockPublicAcls": true,
    "IgnorePublicAcls": true,
    "BlockPublicPolicy": true,
    "RestrictPublicBuckets": true
  }}
}}''',
        "AWS-S3-002": f'''{{
  "Bucket": "{resource_name}",
  "ServerSideEncryptionConfiguration": {{
    "Rules": [{{
      "ApplyServerSideEncryptionByDefault": {{
        "SSEAlgorithm": "aws:kms"
      }},
      "BucketKeyEnabled": true
    }}]
  }}
}}''',
        "AWS-S3-003": f'''aws s3api put-bucket-versioning --bucket {resource_name} --versioning-configuration Status=Enabled''',
        "AWS-EC2-001": f'''# Replace 0.0.0.0/0 with corporate VPN CIDR or use AWS SSM Session Manager
aws ec2 revoke-security-group-ingress --group-id {resource_name} --protocol tcp --port 22 --cidr 0.0.0.0/0''',
        "AWS-EC2-002": f'''aws ec2 revoke-security-group-ingress --group-id {resource_name} --protocol tcp --port 3389 --cidr 0.0.0.0/0''',
        "AWS-CT-001": f'''aws cloudtrail start-logging --name {resource_name}''',
        "AWS-CT-003": f'''aws cloudtrail update-trail --name {resource_name} --enable-log-file-validation''',
        "AWS-IAM-004": '''{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["s3:GetObject", "s3:ListBucket"],
    "Resource": ["arn:aws:s3:::approved-bucket", "arn:aws:s3:::approved-bucket/*"]
  }]
}''',
    }
    return snippets.get(
        rule_id,
        f"# Apply least-privilege configuration for {resource_name} per AWS documentation for rule {rule_id}.",
    )


def _fallback_finding_analysis(finding: SecurityFinding, rule: Optional[SecurityRule], resource: Optional[CloudResource]) -> Dict[str, Any]:
    res_name = resource.resource_name if resource else finding.resource_db_id
    refs = rule.references if rule else []
    remediation_text = rule.remediation_instructions if rule else finding.remediation_summary
    demo_note = " [DEMO DATA]" if finding.is_demo else ""
    return {
        "provider": "fallback_deterministic",
        "model_name": "guardian-rule-explainer-v1",
        "simple_explanation": f"Finding '{finding.title}'{demo_note} was detected deterministically by rule {finding.rule_id} on {finding.resource_type} '{res_name}' in region {finding.region}. {finding.description}",
        "why_it_matters": f"This misconfiguration falls under '{finding.risk_category}' with {finding.severity.upper()} severity (internal risk score: {finding.risk_score}/100). Left unresolved, it expands your cloud attack surface and weakens defense-in-depth.",
        "business_impact": f"Potential impacts include unauthorized data access, compliance audit failure ({', '.join(rule.compliance_mappings) if rule else 'internal controls'}), incident response costs, and reputational harm.",
        "attack_scenario": f"At a high level, an external actor or compromised identity could discover '{res_name}' in {finding.region}, observe the misconfiguration evidenced by {finding.rule_id}, and attempt unauthorized access or lateral movement consistent with '{finding.risk_category}'.",
        "risk_level_explanation": f"Rated {finding.severity.upper()} (score {finding.risk_score}/100) based on rule severity, resource exposure ('{resource.exposure if resource else 'unknown'}'), criticality ('{resource.criticality if resource else 'unknown'}'), exploitability, and potential business impact.",
        "remediation_steps": [
            step.strip() for step in remediation_text.replace(". ", ".\n").split("\n") if step.strip()
        ],
        "secure_configuration_example": _secure_config_snippet(finding.rule_id, res_name),
        "references": refs,
        "disclaimer": "Generated using deterministic rule-grounded fallback (GEMINI_API_KEY not configured or provider unavailable). Never executes shell commands automatically.",
    }


async def _call_gemini(prompt: str) -> Optional[str]:
    if not settings.GEMINI_API_KEY:
        return None
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{settings.GEMINI_MODEL}:generateContent"
    params = {"key": settings.GEMINI_API_KEY}
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1200},
    }
    try:
        async with httpx.AsyncClient(timeout=settings.GEMINI_TIMEOUT_SECONDS) as client:
            resp = await client.post(url, params=params, json=body)
            resp.raise_for_status()
            data = resp.json()
            candidates = data.get("candidates", [])
            if candidates:
                parts = candidates[0].get("content", {}).get("parts", [])
                return "".join(p.get("text", "") for p in parts).strip()
    except Exception as exc:
        logger.warning("Gemini API call failed; falling back to deterministic engine: %s", exc)
    return None


async def analyze_finding(
    db: Session,
    *,
    organization_id: str,
    user_id: str,
    finding: SecurityFinding,
) -> Dict[str, Any]:
    rule = db.get(SecurityRule, finding.rule_id)
    resource = db.get(CloudResource, finding.resource_db_id)

    fallback = _fallback_finding_analysis(finding, rule, resource)
    result = fallback

    if settings.GEMINI_API_KEY:
        context = {
            "rule_id": finding.rule_id,
            "title": finding.title,
            "description": finding.description,
            "severity": finding.severity,
            "risk_score": finding.risk_score,
            "risk_category": finding.risk_category,
            "region": finding.region,
            "service": finding.service,
            "resource_type": finding.resource_type,
            "resource_name": resource.resource_name if resource else None,
            "exposure": resource.exposure if resource else None,
            "evidence": finding.evidence,
            "is_demo_data": finding.is_demo,
            "rule_remediation": rule.remediation_instructions if rule else finding.remediation_summary,
            "references": rule.references if rule else [],
        }
        prompt = (
            "You are a senior AWS Cloud Security Analyst. Analyze ONLY the verified finding JSON below. "
            "Do NOT invent additional findings, resources, or official certifications. "
            "Respond with valid JSON containing keys: simple_explanation, why_it_matters, business_impact, "
            "attack_scenario, risk_level_explanation, remediation_steps (array of strings), "
            "secure_configuration_example (string).\n\n"
            f"FINDING:\n{json.dumps(context, indent=2)}"
        )
        raw_text = await _call_gemini(prompt)
        if raw_text:
            cleaned = raw_text.strip()
            if cleaned.startswith("```"):
                cleaned = cleaned.split("\n", 1)[-1].rsplit("```", 1)[0].strip()
            try:
                parsed = json.loads(cleaned)
                result = {
                    **fallback,
                    **{k: parsed[k] for k in (
                        "simple_explanation", "why_it_matters", "business_impact",
                        "attack_scenario", "risk_level_explanation", "remediation_steps",
                        "secure_configuration_example"
                    ) if k in parsed},
                    "provider": "gemini",
                    "model_name": settings.GEMINI_MODEL,
                    "disclaimer": "AI analysis generated by Gemini strictly grounded in your authorized finding record.",
                }
            except json.JSONDecodeError:
                result = {
                    **fallback,
                    "provider": "gemini",
                    "model_name": settings.GEMINI_MODEL,
                    "simple_explanation": raw_text[:1500],
                    "disclaimer": "AI analysis generated by Gemini (unstructured response mapped safely).",
                }

    history = AIAnalysisHistory(
        organization_id=organization_id,
        user_id=user_id,
        finding_id=finding.id,
        interaction_type="finding_analysis",
        provider=result["provider"],
        model_name=result["model_name"],
        prompt_summary=f"Analyze finding {finding.rule_id}: {finding.title}",
        response_payload=result,
    )
    db.add(history)
    db.commit()
    db.refresh(history)
    return {"analysis_id": history.id, "finding_id": finding.id, **result}


def _build_grounded_chat_fallback(
    question: str,
    risk_summary: Dict[str, Any],
    findings: List[SecurityFinding],
) -> str:
    q = question.lower()
    open_findings = [f for f in findings if f.status in ("open", "in_progress")]
    open_sorted = sorted(open_findings, key=lambda x: x.risk_score, reverse=True)
    demo_tag = " (includes DEMO DATA)" if any(f.is_demo for f in open_findings) else ""

    if not open_findings:
        return "There are currently no open security findings in your authorized cloud scope. Run a scan from the AWS Accounts or Scans page to evaluate your posture."

    if "most vulnerable" in q or "riskiest" in q or "top" in q:
        top = open_sorted[:5]
        lines = [f"Based on your authorized findings{demo_tag}, your highest-risk open items are:"]
        for i, f in enumerate(top, 1):
            lines.append(f"{i}. **[{f.severity.upper()} · {f.risk_score}/100]** {f.title} (`{f.rule_id}`, {f.region})")
        return "\n".join(lines)

    if "s3" in q or "bucket" in q:
        s3 = [f for f in open_sorted if f.service == "s3"]
        if not s3:
            return "No open S3 misconfigurations were found in your authorized scope."
        lines = [f"I found **{len(s3)} open S3 finding(s)**{demo_tag}:"]
        for f in s3[:6]:
            lines.append(f"- **[{f.severity.upper()}]** {f.title} — Fix: {f.remediation_summary}")
        return "\n".join(lines)

    if "iam" in q or "polic" in q or "mfa" in q:
        iam = [f for f in open_sorted if f.service == "iam"]
        if not iam:
            return "No open IAM misconfigurations were found in your authorized scope."
        lines = [f"I found **{len(iam)} open IAM finding(s)**{demo_tag}:"]
        for f in iam[:6]:
            lines.append(f"- **[{f.severity.upper()}]** {f.title} — Fix: {f.remediation_summary}")
        return "\n".join(lines)

    if "fix first" in q or "plan" in q or "priorit" in q or "improvement" in q:
        crits = [f for f in open_sorted if f.severity == "critical"]
        highs = [f for f in open_sorted if f.severity == "high"]
        lines = [
            f"### Prioritized Security Improvement Plan{demo_tag}",
            f"Current internal security score: **{risk_summary['overall_score']}/100** ({risk_summary['open_findings']} open findings).",
            "",
            f"**Phase 1 — Immediate (Critical: {len(crits)})**",
        ]
        for f in crits[:5]:
            lines.append(f"- {f.title} (`{f.rule_id}`) — {f.remediation_summary}")
        lines.append(f"\n**Phase 2 — Short-Term (High: {len(highs)})**")
        for f in highs[:5]:
            lines.append(f"- {f.title} (`{f.rule_id}`)")
        lines.append("\n**Phase 3 — Hardening (Medium/Low)**\n- Enable versioning, access logging, KMS encryption, and IMDSv2 enforcement across remaining assets.")
        return "\n".join(lines)

    if "critical" in q:
        crits = [f for f in open_sorted if f.severity == "critical"]
        if not crits:
            return "Good news: zero critical findings are currently open in your authorized scope."
        lines = [f"You have **{len(crits)} open critical finding(s)**{demo_tag}:"]
        for f in crits[:8]:
            lines.append(f"- **{f.title}** (Risk {f.risk_score}/100, {f.region}): {f.description}")
        return "\n".join(lines)

    return (
        f"Here is your verified posture summary{demo_tag}:\n"
        f"- **Internal Security Score:** {risk_summary['overall_score']}/100 ({risk_summary['risk_rating']})\n"
        f"- **Open Findings:** {risk_summary['open_findings']} (Critical: {risk_summary['critical_count']}, High: {risk_summary['high_count']}, Medium: {risk_summary['medium_count']}, Low: {risk_summary['low_count']})\n"
        f"- **Top Priority:** {open_sorted[0].title} (`{open_sorted[0].rule_id}`, risk {open_sorted[0].risk_score}/100)\n\n"
        "Ask about a specific service (S3, IAM, EC2, CloudTrail), critical findings, or ask me to generate a security improvement plan."
    )


async def chat_with_analyst(
    db: Session,
    *,
    organization_id: str,
    user_id: str,
    message: str,
    account_id: Optional[str] = None,
) -> Dict[str, Any]:
    fq = db.query(SecurityFinding).filter(SecurityFinding.organization_id == organization_id)
    if account_id:
        fq = fq.filter(SecurityFinding.account_id == account_id)
    findings = fq.order_by(SecurityFinding.risk_score.desc()).limit(50).all()
    risk_summary = get_org_risk_summary(db, organization_id, account_id)

    provider = "fallback_deterministic"
    model_name = "guardian-grounded-assistant-v1"
    answer = _build_grounded_chat_fallback(message, risk_summary, findings)

    if settings.GEMINI_API_KEY:
        compact_findings = [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "service": f.service,
                "region": f.region,
                "status": f.status,
                "is_demo": f.is_demo,
                "remediation": f.remediation_summary,
            }
            for f in findings[:25]
        ]
        prompt = (
            "You are AI Cloud Security Guardian's assistant. Answer the user's question strictly using "
            "the authorized posture summary and findings below. Do NOT invent resources or findings. "
            "If data is marked is_demo=true, mention it is DEMO DATA. Be concise, clear, and actionable.\n\n"
            f"POSTURE SUMMARY:\n{json.dumps(risk_summary)}\n\n"
            f"FINDINGS:\n{json.dumps(compact_findings)}\n\n"
            f"USER QUESTION: {message}"
        )
        gem_answer = await _call_gemini(prompt)
        if gem_answer:
            answer = gem_answer
            provider = "gemini"
            model_name = settings.GEMINI_MODEL

    cited_ids = [f.id for f in findings[:5] if f.status in ("open", "in_progress")]
    history = AIAnalysisHistory(
        organization_id=organization_id,
        user_id=user_id,
        interaction_type="chat",
        provider=provider,
        model_name=model_name,
        prompt_summary=message[:500],
        response_payload={"answer": answer, "cited_finding_ids": cited_ids},
    )
    db.add(history)
    db.commit()
    return {
        "id": history.id,
        "provider": provider,
        "model_name": model_name,
        "answer": answer,
        "cited_finding_ids": cited_ids,
        "grounded_on_findings_count": len(findings),
    }
