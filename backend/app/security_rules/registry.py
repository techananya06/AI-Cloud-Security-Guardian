"""Extensible deterministic rule registry for AWS CSPM checks."""
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

RuleDetector = Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]


@dataclass
class RuleDefinition:
    id: str
    name: str
    description: str
    resource_type: str
    service: str
    severity: str  # critical | high | medium | low | informational
    risk_category: str
    remediation_instructions: str
    references: List[Dict[str, str]]
    compliance_mappings: List[str]
    detector: RuleDetector
    remediation_supported: bool = False
    exploitability: float = 0.6  # 0.1 - 1.0 factor for risk scoring
    business_impact: float = 0.6  # 0.1 - 1.0 factor for risk scoring
    tags: List[str] = field(default_factory=list)


RULE_REGISTRY: Dict[str, RuleDefinition] = {}


def register_rule(
    *,
    id: str,
    name: str,
    description: str,
    resource_type: str,
    service: str,
    severity: str,
    risk_category: str,
    remediation_instructions: str,
    references: List[Dict[str, str]],
    compliance_mappings: List[str],
    remediation_supported: bool = False,
    exploitability: float = 0.6,
    business_impact: float = 0.6,
) -> Callable[[RuleDetector], RuleDetector]:
    def decorator(fn: RuleDetector) -> RuleDetector:
        RULE_REGISTRY[id] = RuleDefinition(
            id=id,
            name=name,
            description=description,
            resource_type=resource_type,
            service=service,
            severity=severity,
            risk_category=risk_category,
            remediation_instructions=remediation_instructions,
            references=references,
            compliance_mappings=compliance_mappings,
            detector=fn,
            remediation_supported=remediation_supported,
            exploitability=exploitability,
            business_impact=business_impact,
        )
        return fn

    return decorator


def evaluate_resource(resource_type: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run all registered deterministic rules matching a given resource type."""
    findings: List[Dict[str, Any]] = []
    for rule in RULE_REGISTRY.values():
        if rule.resource_type != resource_type:
            continue
        evidence = rule.detector(config)
        if evidence is not None:
            findings.append({"rule": rule, "evidence": evidence})
    return findings
