"""Security rules package initializer — ensures all built-in rules register on import."""
from app.security_rules.registry import RULE_REGISTRY, RuleDefinition, evaluate_resource, register_rule
from app.security_rules import rules as _rules  # noqa: F401
from sqlalchemy.orm import Session
from app.models import SecurityRule


def sync_rules_to_db(db: Session) -> int:
    """Persist registered in-code rules into the security_rules table."""
    count = 0
    for rule in RULE_REGISTRY.values():
        existing = db.get(SecurityRule, rule.id)
        if existing:
            existing.name = rule.name
            existing.description = rule.description
            existing.resource_type = rule.resource_type
            existing.service = rule.service
            existing.severity = rule.severity
            existing.risk_category = rule.risk_category
            existing.remediation_instructions = rule.remediation_instructions
            existing.references = rule.references
            existing.compliance_mappings = rule.compliance_mappings
            existing.remediation_supported = rule.remediation_supported
            existing.is_active = True
        else:
            db.add(
                SecurityRule(
                    id=rule.id,
                    name=rule.name,
                    description=rule.description,
                    resource_type=rule.resource_type,
                    service=rule.service,
                    severity=rule.severity,
                    risk_category=rule.risk_category,
                    remediation_instructions=rule.remediation_instructions,
                    references=rule.references,
                    compliance_mappings=rule.compliance_mappings,
                    remediation_supported=rule.remediation_supported,
                    is_active=True,
                )
            )
            count += 1
    db.commit()
    return count


__all__ = ["RULE_REGISTRY", "RuleDefinition", "evaluate_resource", "register_rule", "sync_rules_to_db"]
