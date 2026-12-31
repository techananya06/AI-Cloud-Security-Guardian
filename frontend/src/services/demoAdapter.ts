/**
 * Client-side interactive DEMO DATA sandbox adapter.
 *
 * Activated ONLY when the app is deployed statically (e.g. GitHub Pages)
 * without a live FastAPI backend (`VITE_DEMO_SANDBOX=true` and no `VITE_API_BASE_URL`).
 *
 * Runs the same deterministic AWS CSPM rule logic, risk scoring formula,
 * compliance control mapping, approval-gated remediation state machine,
 * grounded AI explanations, and PDF/CSV report downloads in-browser with
 * localStorage persistence. Clearly labeled DEMO DATA — never connects to live AWS.
 */
import type { AxiosAdapter, AxiosResponse, InternalAxiosRequestConfig } from 'axios'

const STORE_KEY = 'guardian_browser_sandbox_v1'
const DEMO_PW = 'Guardian123!'

interface RuleDef {
  id: string
  name: string
  description: string
  resource_type: string
  service: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational'
  risk_category: string
  remediation_instructions: string
  references: Array<{ title: string; url: string }>
  compliance_mappings: string[]
  remediation_supported: boolean
  exploitability: number
  business_impact: number
  detect: (cfg: Record<string, any>) => Record<string, any> | null
}

const RULES: RuleDef[] = [
  {
    id: 'AWS-S3-001',
    name: 'S3 Bucket Publicly Accessible',
    description: 'S3 bucket allows public access via missing Block Public Access settings, public ACL grants, or public bucket policy status.',
    resource_type: 's3_bucket',
    service: 's3',
    severity: 'critical',
    risk_category: 'Data Exposure',
    remediation_instructions: 'Enable all four S3 Block Public Access settings at bucket and account level, and remove public ACL grants.',
    references: [{ title: 'AWS S3 Block Public Access', url: 'https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html' }],
    compliance_mappings: ['CIS-AWS-2.1.5', 'NIST-PR.AC-3', 'WAR-SEC07', 'ISO-A.9.4.1'],
    remediation_supported: true,
    exploitability: 0.95,
    business_impact: 0.95,
    detect: (cfg) => {
      const pab = cfg.public_access_block || {}
      const ok = pab.BlockPublicAcls && pab.IgnorePublicAcls && pab.BlockPublicPolicy && pab.RestrictPublicBuckets
      if (!ok || (cfg.public_acl_grants || []).length > 0 || cfg.policy_is_public) {
        return { public_access_block: pab, public_acl_grants: cfg.public_acl_grants || [], policy_is_public: !!cfg.policy_is_public }
      }
      return null
    },
  },
  {
    id: 'AWS-S3-002',
    name: 'S3 Bucket Default Encryption Disabled',
    description: 'S3 bucket does not have server-side default encryption (SSE-S3 or SSE-KMS) enabled.',
    resource_type: 's3_bucket',
    service: 's3',
    severity: 'high',
    risk_category: 'Data Protection',
    remediation_instructions: 'Enable default server-side encryption using AES-256 (SSE-S3) or AWS KMS (SSE-KMS).',
    references: [{ title: 'AWS S3 Default Encryption', url: 'https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html' }],
    compliance_mappings: ['CIS-AWS-2.1.1', 'NIST-PR.DS-1', 'WAR-SEC08', 'ISO-A.10.1.1'],
    remediation_supported: true,
    exploitability: 0.55,
    business_impact: 0.8,
    detect: (cfg) => (!cfg.encryption_enabled ? { encryption_enabled: false, sse_algorithm: cfg.sse_algorithm ?? null } : null),
  },
  {
    id: 'AWS-S3-003',
    name: 'S3 Bucket Versioning Disabled',
    description: 'S3 bucket versioning is not enabled, increasing risk of accidental deletion or ransomware overwrite.',
    resource_type: 's3_bucket',
    service: 's3',
    severity: 'medium',
    risk_category: 'Resilience & Recovery',
    remediation_instructions: 'Enable S3 Versioning on the bucket to preserve object history.',
    references: [{ title: 'AWS S3 Versioning', url: 'https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html' }],
    compliance_mappings: ['CIS-AWS-2.1.3', 'NIST-PR.DS-4', 'ISO-A.12.3.1'],
    remediation_supported: true,
    exploitability: 0.35,
    business_impact: 0.6,
    detect: (cfg) => (cfg.versioning_status !== 'Enabled' ? { versioning_status: cfg.versioning_status || 'Disabled' } : null),
  },
  {
    id: 'AWS-S3-004',
    name: 'Insecure S3 Bucket Policy (Wildcard Principal or Missing TLS)',
    description: 'S3 bucket policy permits wildcard principal actions or does not enforce HTTPS (aws:SecureTransport).',
    resource_type: 's3_bucket',
    service: 's3',
    severity: 'high',
    risk_category: 'Access Control',
    remediation_instructions: 'Restrict Principal values and add a Deny statement when aws:SecureTransport is false.',
    references: [{ title: 'S3 Bucket Policy Examples', url: 'https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-bucket-policies.html' }],
    compliance_mappings: ['CIS-AWS-2.1.2', 'NIST-PR.DS-2', 'WAR-SEC09', 'ISO-A.13.1.1'],
    remediation_supported: false,
    exploitability: 0.8,
    business_impact: 0.85,
    detect: (cfg) => {
      const issues: string[] = []
      const pol = cfg.bucket_policy
      if (pol && Array.isArray(pol.Statement)) {
        let hasTlsDeny = false
        for (const st of pol.Statement) {
          if (st.Effect === 'Allow' && st.Principal === '*' && !st.Condition) issues.push("Unconditional Allow statement grants access to Principal '*'.")
          if (st.Effect === 'Deny' && String(st.Condition?.Bool?.['aws:SecureTransport']).toLowerCase() === 'false') hasTlsDeny = true
        }
        if (!hasTlsDeny) issues.push('Missing Deny statement for non-HTTPS requests.')
      } else if (!cfg.enforce_tls) {
        issues.push('No bucket policy enforcing TLS-only transport.')
      }
      return issues.length ? { issues } : null
    },
  },
  {
    id: 'AWS-S3-005',
    name: 'S3 Server Access Logging Disabled',
    description: 'S3 bucket does not record server access logs, limiting forensic investigation.',
    resource_type: 's3_bucket',
    service: 's3',
    severity: 'low',
    risk_category: 'Logging & Monitoring',
    remediation_instructions: 'Enable S3 server access logging to a dedicated encrypted logging bucket.',
    references: [{ title: 'AWS S3 Server Access Logging', url: 'https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html' }],
    compliance_mappings: ['CIS-AWS-3.6', 'NIST-DE.AE-3', 'WAR-SEC04', 'ISO-A.12.4.1'],
    remediation_supported: false,
    exploitability: 0.25,
    business_impact: 0.45,
    detect: (cfg) => (!cfg.logging_enabled ? { logging_enabled: false } : null),
  },
  {
    id: 'AWS-IAM-001',
    name: 'IAM User Missing MFA',
    description: 'Privileged or console-enabled IAM user does not have Multi-Factor Authentication (MFA) enabled.',
    resource_type: 'iam_user',
    service: 'iam',
    severity: 'critical',
    risk_category: 'Identity & Access',
    remediation_instructions: 'Immediately enforce virtual/hardware MFA or migrate to AWS IAM Identity Center with SSO and MFA.',
    references: [{ title: 'AWS IAM MFA Best Practices', url: 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html' }],
    compliance_mappings: ['CIS-AWS-1.10', 'NIST-PR.AC-7', 'WAR-SEC02', 'ISO-A.9.4.2'],
    remediation_supported: false,
    exploitability: 0.9,
    business_impact: 0.95,
    detect: (cfg) => (!cfg.mfa_enabled && (cfg.has_console_access || cfg.has_admin_access) ? { mfa_enabled: false, has_console_access: !!cfg.has_console_access } : null),
  },
  {
    id: 'AWS-IAM-002',
    name: 'Risky AdministratorAccess Policy Attached to IAM User',
    description: 'Full AdministratorAccess policy is directly attached to an IAM user, violating least privilege.',
    resource_type: 'iam_user',
    service: 'iam',
    severity: 'high',
    risk_category: 'Privilege Escalation',
    remediation_instructions: 'Replace direct AdministratorAccess with scoped job-function IAM policies on groups or temporary roles.',
    references: [{ title: 'Grant Least Privilege', url: 'https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege' }],
    compliance_mappings: ['CIS-AWS-1.15', 'NIST-PR.AC-4', 'WAR-SEC03', 'ISO-A.9.2.3'],
    remediation_supported: false,
    exploitability: 0.8,
    business_impact: 0.95,
    detect: (cfg) => (cfg.has_admin_access ? { attached_policies: cfg.attached_policies || [] } : null),
  },
  {
    id: 'AWS-IAM-003',
    name: 'Unused or Stale IAM Access Keys',
    description: 'Active IAM access keys have not been used in 90+ days or exceed rotation age.',
    resource_type: 'iam_user',
    service: 'iam',
    severity: 'medium',
    risk_category: 'Credential Hygiene',
    remediation_instructions: 'Deactivate and delete unused access keys. Prefer temporary STS role credentials.',
    references: [{ title: 'Rotating Access Keys', url: 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html' }],
    compliance_mappings: ['CIS-AWS-1.12', 'NIST-PR.AC-1', 'ISO-A.9.2.6'],
    remediation_supported: false,
    exploitability: 0.5,
    business_impact: 0.65,
    detect: (cfg) => {
      const stale = (cfg.access_keys || []).filter((k: any) => k.status === 'Active' && ((k.days_since_last_used ?? 0) >= 90 || (k.age_days ?? 0) >= 90))
      return stale.length ? { stale_keys: stale } : null
    },
  },
  {
    id: 'AWS-IAM-004',
    name: 'Overly Permissive IAM Policy (Full Admin Wildcard)',
    description: "Customer-managed IAM policy grants full '*:*' Action and '*' Resource permissions.",
    resource_type: 'iam_policy',
    service: 'iam',
    severity: 'critical',
    risk_category: 'Privilege Escalation',
    remediation_instructions: "Remove wildcard Action '*' and Resource '*' statements. Scope policies using IAM Access Analyzer.",
    references: [{ title: 'CIS AWS Benchmark 1.16', url: 'https://www.cisecurity.org/benchmark/amazon_web_services' }],
    compliance_mappings: ['CIS-AWS-1.16', 'NIST-PR.AC-4', 'WAR-SEC03', 'ISO-A.9.2.3'],
    remediation_supported: false,
    exploitability: 0.9,
    business_impact: 0.98,
    detect: (cfg) => {
      const stmts = cfg.document?.Statement || []
      const hits = stmts.filter((s: any) => s.Effect === 'Allow' && (s.Action === '*' || s.Action === '*:*') && s.Resource === '*')
      return hits.length ? { wildcard_statements: hits } : null
    },
  },
  {
    id: 'AWS-IAM-005',
    name: 'IAM Policy Uses Wildcard Service Actions',
    description: 'IAM policy contains broad service wildcard actions (e.g., s3:*, ec2:*) over all resources.',
    resource_type: 'iam_policy',
    service: 'iam',
    severity: 'high',
    risk_category: 'Access Control',
    remediation_instructions: 'Replace broad wildcards with explicit required actions and scoped Resource ARNs.',
    references: [{ title: 'IAM Policy Evaluation Logic', url: 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html' }],
    compliance_mappings: ['NIST-PR.AC-4', 'WAR-SEC03', 'ISO-A.9.4.1'],
    remediation_supported: false,
    exploitability: 0.7,
    business_impact: 0.8,
    detect: (cfg) => {
      const stmts = cfg.document?.Statement || []
      const broad = stmts.filter((s: any) => {
        const acts = Array.isArray(s.Action) ? s.Action : [s.Action]
        const res = Array.isArray(s.Resource) ? s.Resource : [s.Resource]
        return s.Effect === 'Allow' && acts.some((a: string) => a !== '*' && String(a).endsWith(':*')) && res.includes('*')
      })
      return broad.length ? { broad_statements: broad } : null
    },
  },
  {
    id: 'AWS-EC2-001',
    name: 'Unrestricted SSH Access (Port 22 Open to 0.0.0.0/0)',
    description: 'Security group allows inbound SSH (TCP port 22) traffic from the entire internet.',
    resource_type: 'security_group',
    service: 'ec2',
    severity: 'critical',
    risk_category: 'Network Exposure',
    remediation_instructions: 'Revoke 0.0.0.0/0 ingress on port 22 and adopt AWS SSM Session Manager or VPN CIDR rules.',
    references: [{ title: 'AWS SSM Session Manager', url: 'https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html' }],
    compliance_mappings: ['CIS-AWS-5.2', 'NIST-PR.AC-5', 'WAR-SEC05', 'ISO-A.13.1.3'],
    remediation_supported: true,
    exploitability: 0.95,
    business_impact: 0.9,
    detect: (cfg) => {
      const hits = (cfg.ingress_rules || []).filter((r: any) => (r.cidrs || []).some((c: string) => c === '0.0.0.0/0' || c === '::/0') && r.from_port <= 22 && 22 <= r.to_port)
      return hits.length ? { exposed_rules: hits } : null
    },
  },
  {
    id: 'AWS-EC2-002',
    name: 'Unrestricted RDP Access (Port 3389 Open to 0.0.0.0/0)',
    description: 'Security group permits inbound Remote Desktop (TCP port 3389) from the entire internet.',
    resource_type: 'security_group',
    service: 'ec2',
    severity: 'critical',
    risk_category: 'Network Exposure',
    remediation_instructions: 'Revoke unrestricted port 3389 ingress rules and require VPN/bastion access.',
    references: [{ title: 'CIS AWS Benchmark 5.3', url: 'https://www.cisecurity.org/benchmark/amazon_web_services' }],
    compliance_mappings: ['CIS-AWS-5.3', 'NIST-PR.AC-5', 'WAR-SEC05', 'ISO-A.13.1.3'],
    remediation_supported: true,
    exploitability: 0.95,
    business_impact: 0.9,
    detect: (cfg) => {
      const hits = (cfg.ingress_rules || []).filter((r: any) => (r.cidrs || []).some((c: string) => c === '0.0.0.0/0' || c === '::/0') && r.from_port <= 3389 && 3389 <= r.to_port)
      return hits.length ? { exposed_rules: hits } : null
    },
  },
  {
    id: 'AWS-EC2-003',
    name: 'Sensitive Database/Admin Ports Open to Internet',
    description: 'Security group exposes database/admin ports (5432, 3306, 6379, 27017) to 0.0.0.0/0.',
    resource_type: 'security_group',
    service: 'ec2',
    severity: 'high',
    risk_category: 'Network Exposure',
    remediation_instructions: 'Restrict database ports to private subnet CIDRs or application security group references.',
    references: [{ title: 'VPC Security Group Best Practices', url: 'https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html' }],
    compliance_mappings: ['NIST-PR.AC-5', 'WAR-SEC05', 'ISO-A.13.1.1'],
    remediation_supported: false,
    exploitability: 0.85,
    business_impact: 0.9,
    detect: (cfg) => {
      const ports = [1433, 3306, 5432, 6379, 9200, 27017]
      const hits = (cfg.ingress_rules || []).filter((r: any) => (r.cidrs || []).some((c: string) => c === '0.0.0.0/0' || c === '::/0') && ports.some((p) => r.from_port <= p && p <= r.to_port))
      return hits.length ? { exposed_services: hits } : null
    },
  },
  {
    id: 'AWS-EC2-004',
    name: 'EC2 Instance Publicly Exposed with Public IP',
    description: 'Running EC2 instance has a public IPv4 address attached directly.',
    resource_type: 'ec2_instance',
    service: 'ec2',
    severity: 'medium',
    risk_category: 'Network Exposure',
    remediation_instructions: 'Move non-edge EC2 instances into private subnets behind an ALB.',
    references: [{ title: 'EC2 Security Best Practices', url: 'https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security.html' }],
    compliance_mappings: ['NIST-PR.AC-5', 'WAR-SEC05', 'ISO-A.13.1.3'],
    remediation_supported: false,
    exploitability: 0.55,
    business_impact: 0.65,
    detect: (cfg) => (cfg.state === 'running' && cfg.public_ip ? { public_ip: cfg.public_ip } : null),
  },
  {
    id: 'AWS-EC2-005',
    name: 'EC2 Instance IMDSv2 Not Enforced',
    description: 'EC2 instance allows IMDSv1 (HttpTokens=optional), increasing SSRF credential theft exposure.',
    resource_type: 'ec2_instance',
    service: 'ec2',
    severity: 'medium',
    risk_category: 'Instance Hardening',
    remediation_instructions: "Set MetadataOptions.HttpTokens to 'required' to enforce IMDSv2.",
    references: [{ title: 'Configure IMDSv2', url: 'https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html' }],
    compliance_mappings: ['CIS-AWS-5.6', 'WAR-SEC06', 'ISO-A.12.6.1'],
    remediation_supported: false,
    exploitability: 0.6,
    business_impact: 0.75,
    detect: (cfg) => (cfg.state === 'running' && cfg.imds_http_tokens !== 'required' ? { imds_http_tokens: cfg.imds_http_tokens || 'optional' } : null),
  },
  {
    id: 'AWS-CT-001',
    name: 'CloudTrail Logging Disabled',
    description: 'CloudTrail trail exists but active logging is turned off.',
    resource_type: 'cloudtrail',
    service: 'cloudtrail',
    severity: 'critical',
    risk_category: 'Logging & Monitoring',
    remediation_instructions: 'Enable logging on the CloudTrail trail immediately across all AWS regions.',
    references: [{ title: 'CIS AWS Benchmark 3.1', url: 'https://www.cisecurity.org/benchmark/amazon_web_services' }],
    compliance_mappings: ['CIS-AWS-3.1', 'NIST-DE.CM-1', 'WAR-SEC04', 'ISO-A.12.4.1'],
    remediation_supported: true,
    exploitability: 0.7,
    business_impact: 0.95,
    detect: (cfg) => (!cfg.is_logging ? { is_logging: false } : null),
  },
  {
    id: 'AWS-CT-002',
    name: 'CloudTrail Multi-Region Tracking Disabled',
    description: 'CloudTrail trail is not configured as a multi-region trail.',
    resource_type: 'cloudtrail',
    service: 'cloudtrail',
    severity: 'high',
    risk_category: 'Logging & Monitoring',
    remediation_instructions: 'Enable IsMultiRegionTrail so events across all regions are recorded.',
    references: [{ title: 'CIS AWS Benchmark 3.1', url: 'https://www.cisecurity.org/benchmark/amazon_web_services' }],
    compliance_mappings: ['CIS-AWS-3.1', 'NIST-DE.AE-3', 'WAR-SEC04', 'ISO-A.12.4.1'],
    remediation_supported: false,
    exploitability: 0.55,
    business_impact: 0.75,
    detect: (cfg) => (!cfg.is_multi_region_trail ? { is_multi_region_trail: false } : null),
  },
  {
    id: 'AWS-CT-003',
    name: 'CloudTrail Log File Validation Disabled',
    description: 'CloudTrail log integrity validation is disabled.',
    resource_type: 'cloudtrail',
    service: 'cloudtrail',
    severity: 'medium',
    risk_category: 'Audit Integrity',
    remediation_instructions: 'Enable LogFileValidationEnabled on the trail.',
    references: [{ title: 'CIS AWS Benchmark 3.2', url: 'https://www.cisecurity.org/benchmark/amazon_web_services' }],
    compliance_mappings: ['CIS-AWS-3.2', 'NIST-PR.PT-1', 'WAR-SEC04', 'ISO-A.12.4.2'],
    remediation_supported: true,
    exploitability: 0.4,
    business_impact: 0.7,
    detect: (cfg) => (!cfg.log_file_validation_enabled ? { log_file_validation_enabled: false } : null),
  },
  {
    id: 'AWS-CT-004',
    name: 'CloudTrail Logs Missing KMS Encryption',
    description: 'CloudTrail log files are not encrypted with AWS KMS at rest.',
    resource_type: 'cloudtrail',
    service: 'cloudtrail',
    severity: 'medium',
    risk_category: 'Data Protection',
    remediation_instructions: 'Associate a customer-managed AWS KMS key with the CloudTrail trail.',
    references: [{ title: 'CIS AWS Benchmark 3.7', url: 'https://www.cisecurity.org/benchmark/amazon_web_services' }],
    compliance_mappings: ['CIS-AWS-3.7', 'NIST-PR.DS-1', 'WAR-SEC08', 'ISO-A.10.1.1'],
    remediation_supported: false,
    exploitability: 0.35,
    business_impact: 0.65,
    detect: (cfg) => (!cfg.kms_key_id ? { kms_key_id: null } : null),
  },
]

const COMPLIANCE_CONTROLS = [
  { id: 'CIS-AWS-1.10', framework: 'CIS AWS', control_code: '1.10', title: 'Ensure MFA is enabled for all IAM users with console password', mapped_rule_ids: ['AWS-IAM-001'], is_automated: true, recommendation: 'Enable virtual or hardware MFA for all console IAM users.' },
  { id: 'CIS-AWS-1.12', framework: 'CIS AWS', control_code: '1.12', title: 'Ensure credentials unused for 90+ days are disabled', mapped_rule_ids: ['AWS-IAM-003'], is_automated: true, recommendation: 'Deactivate and remove stale IAM access keys.' },
  { id: 'CIS-AWS-1.15', framework: 'CIS AWS', control_code: '1.15', title: 'Ensure IAM users receive permissions only via groups/roles', mapped_rule_ids: ['AWS-IAM-002'], is_automated: true, recommendation: 'Remove direct AdministratorAccess attachments.' },
  { id: 'CIS-AWS-1.16', framework: 'CIS AWS', control_code: '1.16', title: "Ensure no IAM policy grants full '*:*' privileges", mapped_rule_ids: ['AWS-IAM-004'], is_automated: true, recommendation: 'Replace wildcard policies with least privilege.' },
  { id: 'CIS-AWS-2.1.1', framework: 'CIS AWS', control_code: '2.1.1', title: 'Ensure S3 buckets use encryption at rest', mapped_rule_ids: ['AWS-S3-002'], is_automated: true, recommendation: 'Enable SSE-S3 or SSE-KMS encryption.' },
  { id: 'CIS-AWS-2.1.2', framework: 'CIS AWS', control_code: '2.1.2', title: 'Ensure S3 bucket policies deny HTTP requests', mapped_rule_ids: ['AWS-S3-004'], is_automated: true, recommendation: 'Enforce aws:SecureTransport.' },
  { id: 'CIS-AWS-2.1.3', framework: 'CIS AWS', control_code: '2.1.3', title: 'Ensure S3 bucket versioning is enabled', mapped_rule_ids: ['AWS-S3-003'], is_automated: true, recommendation: 'Enable S3 Versioning.' },
  { id: 'CIS-AWS-2.1.5', framework: 'CIS AWS', control_code: '2.1.5', title: 'Ensure S3 Block Public Access is enabled', mapped_rule_ids: ['AWS-S3-001'], is_automated: true, recommendation: 'Enable all four Block Public Access settings.' },
  { id: 'CIS-AWS-3.1', framework: 'CIS AWS', control_code: '3.1', title: 'Ensure CloudTrail is enabled in all regions', mapped_rule_ids: ['AWS-CT-001', 'AWS-CT-002'], is_automated: true, recommendation: 'Enable active multi-region CloudTrail.' },
  { id: 'CIS-AWS-3.2', framework: 'CIS AWS', control_code: '3.2', title: 'Ensure CloudTrail log file validation is enabled', mapped_rule_ids: ['AWS-CT-003'], is_automated: true, recommendation: 'Enable LogFileValidationEnabled.' },
  { id: 'CIS-AWS-5.2', framework: 'CIS AWS', control_code: '5.2', title: 'No security group allows SSH from 0.0.0.0/0', mapped_rule_ids: ['AWS-EC2-001'], is_automated: true, recommendation: 'Revoke public port 22 ingress.' },
  { id: 'CIS-AWS-5.3', framework: 'CIS AWS', control_code: '5.3', title: 'No security group allows RDP from 0.0.0.0/0', mapped_rule_ids: ['AWS-EC2-002'], is_automated: true, recommendation: 'Revoke public port 3389 ingress.' },
  { id: 'CIS-AWS-1.1', framework: 'CIS AWS', control_code: '1.1', title: 'Maintain current security contact details', mapped_rule_ids: [], is_automated: false, recommendation: 'Verify alternate security contact in AWS Console.' },
  { id: 'NIST-PR.AC-3', framework: 'NIST CSF', control_code: 'PR.AC-3', title: 'Remote and public access is managed', mapped_rule_ids: ['AWS-S3-001'], is_automated: true, recommendation: 'Enforce S3 Block Public Access.' },
  { id: 'NIST-PR.AC-4', framework: 'NIST CSF', control_code: 'PR.AC-4', title: 'Access permissions incorporate least privilege', mapped_rule_ids: ['AWS-IAM-002', 'AWS-IAM-004', 'AWS-IAM-005'], is_automated: true, recommendation: 'Remove wildcard and standing admin policies.' },
  { id: 'NIST-PR.AC-5', framework: 'NIST CSF', control_code: 'PR.AC-5', title: 'Network integrity is protected via segmentation', mapped_rule_ids: ['AWS-EC2-001', 'AWS-EC2-002', 'AWS-EC2-003', 'AWS-EC2-004'], is_automated: true, recommendation: 'Tighten security groups and subnet isolation.' },
  { id: 'NIST-PR.AC-7', framework: 'NIST CSF', control_code: 'PR.AC-7', title: 'Strong MFA authentication enforced', mapped_rule_ids: ['AWS-IAM-001'], is_automated: true, recommendation: 'Enable MFA for all privileged users.' },
  { id: 'NIST-PR.DS-1', framework: 'NIST CSF', control_code: 'PR.DS-1', title: 'Data-at-rest encrypted', mapped_rule_ids: ['AWS-S3-002', 'AWS-CT-004'], is_automated: true, recommendation: 'Enable S3 and CloudTrail KMS encryption.' },
  { id: 'NIST-DE.CM-1', framework: 'NIST CSF', control_code: 'DE.CM-1', title: 'Continuous API activity monitoring', mapped_rule_ids: ['AWS-CT-001', 'AWS-CT-002'], is_automated: true, recommendation: 'Keep multi-region CloudTrail active.' },
  { id: 'NIST-RS.RP-1', framework: 'NIST CSF', control_code: 'RS.RP-1', title: 'Incident response plan tested', mapped_rule_ids: [], is_automated: false, recommendation: 'Run quarterly incident response tabletop drills.' },
  { id: 'WAR-SEC02', framework: 'AWS Well-Architected', control_code: 'SEC02', title: 'Manage identities with strong authentication', mapped_rule_ids: ['AWS-IAM-001'], is_automated: true, recommendation: 'Enforce MFA / IAM Identity Center.' },
  { id: 'WAR-SEC03', framework: 'AWS Well-Architected', control_code: 'SEC03', title: 'Manage permissions using least privilege', mapped_rule_ids: ['AWS-IAM-002', 'AWS-IAM-004', 'AWS-IAM-005'], is_automated: true, recommendation: 'Scope policies with IAM Access Analyzer.' },
  { id: 'WAR-SEC04', framework: 'AWS Well-Architected', control_code: 'SEC04', title: 'Detect and investigate security events', mapped_rule_ids: ['AWS-CT-001', 'AWS-CT-002', 'AWS-CT-003', 'AWS-S3-005'], is_automated: true, recommendation: 'Enable CloudTrail validation and S3 logs.' },
  { id: 'WAR-SEC05', framework: 'AWS Well-Architected', control_code: 'SEC05', title: 'Protect network resources', mapped_rule_ids: ['AWS-EC2-001', 'AWS-EC2-002', 'AWS-EC2-003', 'AWS-EC2-004'], is_automated: true, recommendation: 'Restrict SG CIDRs and public IPs.' },
  { id: 'WAR-SEC07', framework: 'AWS Well-Architected', control_code: 'SEC07', title: 'Protect exposed data', mapped_rule_ids: ['AWS-S3-001'], is_automated: true, recommendation: 'Enable S3 Block Public Access.' },
  { id: 'WAR-SEC08', framework: 'AWS Well-Architected', control_code: 'SEC08', title: 'Protect data at rest', mapped_rule_ids: ['AWS-S3-002', 'AWS-CT-004'], is_automated: true, recommendation: 'Encrypt S3 and CloudTrail with KMS.' },
  { id: 'ISO-A.9.2.3', framework: 'ISO 27001', control_code: 'A.9.2.3', title: 'Management of privileged access rights', mapped_rule_ids: ['AWS-IAM-002', 'AWS-IAM-004'], is_automated: true, recommendation: 'Remove standing admin privileges.' },
  { id: 'ISO-A.9.4.1', framework: 'ISO 27001', control_code: 'A.9.4.1', title: 'Information access restriction', mapped_rule_ids: ['AWS-S3-001', 'AWS-IAM-005'], is_automated: true, recommendation: 'Restrict public buckets and wildcard IAM actions.' },
  { id: 'ISO-A.9.4.2', framework: 'ISO 27001', control_code: 'A.9.4.2', title: 'Secure log-on procedures', mapped_rule_ids: ['AWS-IAM-001'], is_automated: true, recommendation: 'Enforce MFA across console users.' },
  { id: 'ISO-A.10.1.1', framework: 'ISO 27001', control_code: 'A.10.1.1', title: 'Cryptographic controls policy', mapped_rule_ids: ['AWS-S3-002', 'AWS-CT-004'], is_automated: true, recommendation: 'Enable encryption at rest.' },
  { id: 'ISO-A.12.4.1', framework: 'ISO 27001', control_code: 'A.12.4.1', title: 'Event logging', mapped_rule_ids: ['AWS-CT-001', 'AWS-CT-002', 'AWS-S3-005'], is_automated: true, recommendation: 'Maintain continuous CloudTrail and access logs.' },
  { id: 'ISO-A.13.1.3', framework: 'ISO 27001', control_code: 'A.13.1.3', title: 'Segregation in networks', mapped_rule_ids: ['AWS-EC2-001', 'AWS-EC2-002', 'AWS-EC2-004'], is_automated: true, recommendation: 'Isolate instances and remove 0.0.0.0/0 admin ingress.' },
  { id: 'ISO-A.18.1.1', framework: 'ISO 27001', control_code: 'A.18.1.1', title: 'Identification of applicable legislation', mapped_rule_ids: [], is_automated: false, recommendation: 'Maintain legal requirements register manually.' },
]

const REMEDIATION_RULES: Record<string, string> = {
  'AWS-S3-001': 's3_block_public_access',
  'AWS-S3-002': 's3_enable_encryption',
  'AWS-S3-003': 's3_enable_versioning',
  'AWS-EC2-001': 'sg_revoke_public_ssh',
  'AWS-EC2-002': 'sg_revoke_public_rdp',
  'AWS-CT-001': 'cloudtrail_start_logging',
  'AWS-CT-003': 'cloudtrail_enable_validation',
}

const SEV_BASE: Record<string, number> = { critical: 90, high: 72, medium: 48, low: 24, informational: 10 }
const EXP_MULT: Record<string, number> = { public: 1.18, internet_facing: 1.1, internal: 0.92, private: 0.82 }
const CRIT_MULT: Record<string, number> = { critical: 1.15, high: 1.05, medium: 0.95, low: 0.82 }
const PENALTY: Record<string, number> = { critical: 11.5, high: 6.5, medium: 3, low: 1, informational: 0.25 }

function findingRiskScore(sev: string, exposure: string, criticality: string, exploit: number, impact: number): number {
  const raw = (SEV_BASE[sev] ?? 40) * (0.55 + 0.25 * exploit + 0.2 * impact) * (EXP_MULT[exposure] ?? 1) * (CRIT_MULT[criticality] ?? 1)
  return Math.round(Math.max(1, Math.min(100, raw)) * 10) / 10
}

function postureScore(openFindings: any[], totalResources: number): number {
  if (openFindings.length === 0) return 100
  const penalty = openFindings.reduce((acc, f) => acc + (PENALTY[f.severity] ?? 2), 0)
  const scale = Math.max(1, Math.log2(Math.max(totalResources, 1) + 2) / 3)
  return Math.round(Math.max(6, 100 - Math.min(94, penalty / scale)) * 10) / 10
}

function uid(prefix: string): string {
  return `${prefix}-${Math.random().toString(36).slice(2, 10)}-${Date.now().toString(36)}`
}

function nowIso(): string {
  return new Date().toISOString()
}

function baseDemoResources(accountId: string, awsAccountId: string) {
  const ts = nowIso()
  return [
    {
      id: `res-${accountId}-s3-1`, account_id: accountId, resource_id: 'acme-demo-customer-exports',
      resource_arn: 'arn:aws:s3:::acme-demo-customer-exports', resource_name: 'acme-demo-customer-exports',
      resource_type: 's3_bucket', service: 's3', region: 'us-east-1', exposure: 'public', criticality: 'critical',
      tags: { Environment: 'prod', DataClass: 'pii', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: {
        public_access_block: { BlockPublicAcls: false, IgnorePublicAcls: false, BlockPublicPolicy: false, RestrictPublicBuckets: false },
        public_acl_grants: [{ uri: 'http://acs.amazonaws.com/groups/global/AllUsers', permission: 'READ' }],
        policy_is_public: true, encryption_enabled: false, sse_algorithm: null, versioning_status: 'Disabled',
        logging_enabled: false, enforce_tls: false,
        bucket_policy: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::acme-demo-customer-exports/*' }] },
      },
    },
    {
      id: `res-${accountId}-s3-2`, account_id: accountId, resource_id: 'acme-demo-app-backups',
      resource_arn: 'arn:aws:s3:::acme-demo-app-backups', resource_name: 'acme-demo-app-backups',
      resource_type: 's3_bucket', service: 's3', region: 'us-west-2', exposure: 'private', criticality: 'high',
      tags: { Environment: 'prod', Team: 'platform', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: {
        public_access_block: { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true },
        public_acl_grants: [], policy_is_public: false, encryption_enabled: true, sse_algorithm: 'AES256',
        versioning_status: 'Disabled', logging_enabled: false, enforce_tls: false, bucket_policy: null,
      },
    },
    {
      id: `res-${accountId}-s3-3`, account_id: accountId, resource_id: 'acme-demo-security-logs',
      resource_arn: 'arn:aws:s3:::acme-demo-security-logs', resource_name: 'acme-demo-security-logs',
      resource_type: 's3_bucket', service: 's3', region: 'us-east-1', exposure: 'private', criticality: 'high',
      tags: { Environment: 'security', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: {
        public_access_block: { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true },
        public_acl_grants: [], policy_is_public: false, encryption_enabled: true, sse_algorithm: 'aws:kms',
        versioning_status: 'Enabled', logging_enabled: true, enforce_tls: true,
        bucket_policy: { Version: '2012-10-17', Statement: [{ Effect: 'Deny', Principal: '*', Action: 's3:*', Condition: { Bool: { 'aws:SecureTransport': 'false' } } }] },
      },
    },
    {
      id: `res-${accountId}-iam-1`, account_id: accountId, resource_id: 'ci-deploy-admin',
      resource_arn: `arn:aws:iam::${awsAccountId}:user/ci-deploy-admin`, resource_name: 'ci-deploy-admin',
      resource_type: 'iam_user', service: 'iam', region: 'global', exposure: 'internal', criticality: 'critical',
      tags: { Role: 'automation', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: {
        mfa_enabled: false, has_console_access: true, has_admin_access: true,
        attached_policies: ['AdministratorAccess', 'PowerUserAccess'],
        access_keys: [{ access_key_id: '****DEMO', status: 'Active', age_days: 214, days_since_last_used: 180 }],
      },
    },
    {
      id: `res-${accountId}-iam-2`, account_id: accountId, resource_id: 'dev-analytics-user',
      resource_arn: `arn:aws:iam::${awsAccountId}:user/dev-analytics-user`, resource_name: 'dev-analytics-user',
      resource_type: 'iam_user', service: 'iam', region: 'global', exposure: 'internal', criticality: 'medium',
      tags: { Team: 'data', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: {
        mfa_enabled: true, has_console_access: true, has_admin_access: false, attached_policies: ['ReadOnlyAccess'],
        access_keys: [{ access_key_id: '****9X2Q', status: 'Active', age_days: 118, days_since_last_used: 110 }],
      },
    },
    {
      id: `res-${accountId}-pol-1`, account_id: accountId, resource_id: 'ANPA-DEMO-FULLADMIN',
      resource_arn: `arn:aws:iam::${awsAccountId}:policy/LegacyFullAdminPolicy`, resource_name: 'LegacyFullAdminPolicy',
      resource_type: 'iam_policy', service: 'iam', region: 'global', exposure: 'internal', criticality: 'critical',
      tags: { Legacy: 'true', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: { attachment_count: 3, document: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] } },
    },
    {
      id: `res-${accountId}-pol-2`, account_id: accountId, resource_id: 'ANPA-DEMO-S3WILD',
      resource_arn: `arn:aws:iam::${awsAccountId}:policy/DataPipelineWildcardPolicy`, resource_name: 'DataPipelineWildcardPolicy',
      resource_type: 'iam_policy', service: 'iam', region: 'global', exposure: 'internal', criticality: 'high',
      tags: { Team: 'data-eng', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: { attachment_count: 2, document: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: ['s3:*', 'ec2:*'], Resource: '*' }] } },
    },
    {
      id: `res-${accountId}-ec2-1`, account_id: accountId, resource_id: 'i-0demo8a7b6c5d4e3f',
      resource_arn: `arn:aws:ec2:us-east-1:${awsAccountId}:instance/i-0demo8a7b6c5d4e3f`, resource_name: 'prod-bastion-legacy',
      resource_type: 'ec2_instance', service: 'ec2', region: 'us-east-1', exposure: 'internet_facing', criticality: 'high',
      tags: { Name: 'prod-bastion-legacy', Environment: 'prod', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: { state: 'running', instance_type: 't3.medium', public_ip: '198.51.100.42', private_ip: '10.0.1.24', imds_http_tokens: 'optional', security_groups: ['sg-0demobastion01'] },
    },
    {
      id: `res-${accountId}-ec2-2`, account_id: accountId, resource_id: 'i-0demo112233445566',
      resource_arn: `arn:aws:ec2:us-west-2:${awsAccountId}:instance/i-0demo112233445566`, resource_name: 'internal-worker-01',
      resource_type: 'ec2_instance', service: 'ec2', region: 'us-west-2', exposure: 'private', criticality: 'medium',
      tags: { Name: 'internal-worker-01', Environment: 'prod', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: { state: 'running', instance_type: 'm6i.large', public_ip: null, private_ip: '10.1.4.88', imds_http_tokens: 'required', security_groups: ['sg-0demoprivate02'] },
    },
    {
      id: `res-${accountId}-sg-1`, account_id: accountId, resource_id: 'sg-0demobastion01',
      resource_arn: `arn:aws:ec2:us-east-1:${awsAccountId}:security-group/sg-0demobastion01`, resource_name: 'prod-bastion-sg',
      resource_type: 'security_group', service: 'ec2', region: 'us-east-1', exposure: 'public', criticality: 'critical',
      tags: { Environment: 'prod', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: {
        description: 'Legacy bastion SG exposing admin ports', vpc_id: 'vpc-0demo9999',
        ingress_rules: [
          { protocol: 'tcp', from_port: 22, to_port: 22, cidrs: ['0.0.0.0/0'] },
          { protocol: 'tcp', from_port: 3389, to_port: 3389, cidrs: ['0.0.0.0/0'] },
          { protocol: 'tcp', from_port: 5432, to_port: 5432, cidrs: ['0.0.0.0/0'] },
        ],
      },
    },
    {
      id: `res-${accountId}-sg-2`, account_id: accountId, resource_id: 'sg-0demoprivate02',
      resource_arn: `arn:aws:ec2:us-west-2:${awsAccountId}:security-group/sg-0demoprivate02`, resource_name: 'internal-app-sg',
      resource_type: 'security_group', service: 'ec2', region: 'us-west-2', exposure: 'internal', criticality: 'medium',
      tags: { Environment: 'prod', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: { description: 'Restricted internal worker SG', vpc_id: 'vpc-0demo8888', ingress_rules: [{ protocol: 'tcp', from_port: 443, to_port: 443, cidrs: ['10.1.0.0/16'] }] },
    },
    {
      id: `res-${accountId}-ct-1`, account_id: accountId, resource_id: 'org-main-audit-trail',
      resource_arn: `arn:aws:cloudtrail:us-east-1:${awsAccountId}:trail/org-main-audit-trail`, resource_name: 'org-main-audit-trail',
      resource_type: 'cloudtrail', service: 'cloudtrail', region: 'us-east-1', exposure: 'internal', criticality: 'critical',
      tags: { Compliance: 'soc2', DemoData: 'true' }, is_demo: true, last_seen_at: ts,
      configuration: { trail_name: 'org-main-audit-trail', s3_bucket_name: 'acme-demo-security-logs', is_logging: false, is_multi_region_trail: false, log_file_validation_enabled: false, kms_key_id: null },
    },
  ]
}

interface SandboxState {
  org_id: string
  org_name: string
  users: any[]
  passwords: Record<string, string>
  accounts: any[]
  resources: any[]
  scans: any[]
  findings: any[]
  ai_history: any[]
  remediations: any[]
  reports: any[]
  report_contents: Record<string, { content: string; mime: string }>
  notifications: any[]
  audit_logs: any[]
}

function runDeterministicScan(state: SandboxState, account: any, actorEmail: string) {
  const ts = nowIso()
  const existingForAcc = state.resources.filter((r) => r.account_id === account.id)
  if (existingForAcc.length === 0) {
    state.resources.push(...baseDemoResources(account.id, account.aws_account_id))
  } else {
    existingForAcc.forEach((r) => { r.last_seen_at = ts })
  }
  const accResources = state.resources.filter((r) => r.account_id === account.id)
  const activeKeys = new Set<string>()
  const counts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 }
  const scanId = uid('scan')

  for (const res of accResources) {
    for (const rule of RULES) {
      if (rule.resource_type !== res.resource_type) continue
      const evidence = rule.detect(res.configuration)
      if (!evidence) continue
      const key = `${res.id}::${rule.id}`
      activeKeys.add(key)
      const score = findingRiskScore(rule.severity, res.exposure, res.criticality, rule.exploitability, rule.business_impact)
      const existing = state.findings.find((f) => f.resource_db_id === res.id && f.rule_id === rule.id)
      if (existing) {
        existing.evidence = evidence
        existing.risk_score = score
        existing.scan_job_id = scanId
        existing.last_detected_at = ts
        if (existing.status === 'resolved') {
          existing.status = 'open'
          existing.resolved_at = null
        }
        if (existing.status === 'open' || existing.status === 'in_progress') counts[rule.severity]++
      } else {
        state.findings.push({
          id: uid('fnd'),
          account_id: account.id,
          account_name: account.name,
          resource_db_id: res.id,
          resource_name: res.resource_name,
          resource_arn: res.resource_arn,
          resource_exposure: res.exposure,
          scan_job_id: scanId,
          rule_id: rule.id,
          rule_name: rule.name,
          title: `${rule.name}: ${res.resource_name}`,
          description: rule.description,
          severity: rule.severity,
          risk_category: rule.risk_category,
          risk_score: score,
          status: 'open',
          region: res.region,
          service: res.service,
          resource_type: res.resource_type,
          evidence,
          remediation_summary: rule.remediation_instructions,
          remediation_supported: rule.remediation_supported,
          references: rule.references,
          compliance_mappings: rule.compliance_mappings,
          is_demo: account.is_demo,
          first_detected_at: ts,
          last_detected_at: ts,
          resolved_at: null,
          created_at: ts,
        })
        counts[rule.severity]++
      }
    }
  }

  for (const f of state.findings) {
    if (f.account_id === account.id && (f.status === 'open' || f.status === 'in_progress')) {
      if (!activeKeys.has(`${f.resource_db_id}::${f.rule_id}`)) {
        f.status = 'resolved'
        f.resolved_at = ts
      }
    }
  }

  const openAcc = state.findings.filter((f) => f.account_id === account.id && (f.status === 'open' || f.status === 'in_progress'))
  const score = postureScore(openAcc, accResources.length)
  const scanJob = {
    id: scanId,
    account_id: account.id,
    account_name: account.name,
    status: 'completed',
    scan_mode: 'demo',
    execution_backend: 'browser-sandbox',
    regions_scanned: account.regions.map((r: any) => r.region_name),
    services_scanned: ['s3', 'iam', 'ec2', 'cloudtrail'],
    resources_scanned: accResources.length,
    findings_total: counts.critical + counts.high + counts.medium + counts.low + counts.informational,
    critical_count: counts.critical,
    high_count: counts.high,
    medium_count: counts.medium,
    low_count: counts.low,
    info_count: counts.informational,
    security_score: score,
    is_demo: account.is_demo,
    started_at: ts,
    completed_at: ts,
    created_at: ts,
    results: ['s3', 'iam', 'ec2', 'cloudtrail'].map((svc) => ({
      id: uid('sres'),
      service: svc,
      region: svc === 'ec2' || svc === 'cloudtrail' ? 'multi-region' : 'global',
      status: 'success',
      resources_found: accResources.filter((r) => r.service === svc).length,
      findings_found: openAcc.filter((f) => f.service === svc).length,
      duration_ms: 140 + Math.floor(Math.random() * 180),
    })),
  }
  state.scans.unshift(scanJob)
  account.last_scanned_at = ts
  state.notifications.unshift({
    id: uid('ntf'),
    severity: counts.critical > 0 ? 'critical' : 'success',
    title: `Scan completed for ${account.name}`,
    message: `Scanned ${accResources.length} resources (${counts.critical} critical, ${counts.high} high). Score: ${score}/100 [DEMO DATA].`,
    link: '/scans',
    is_read: false,
    created_at: ts,
  })
  state.audit_logs.unshift({
    id: uid('aud'),
    actor_email: actorEmail,
    action: 'scan.completed',
    resource_type: 'scan_job',
    resource_id: scanId,
    details: { account_id: account.id, resources_scanned: accResources.length, score, mode: 'browser-sandbox' },
    created_at: ts,
  })
  return scanJob
}

function createInitialState(): SandboxState {
  const orgId = 'org-demo-sandbox'
  const ts = nowIso()
  const day = 86400000
  const accId = 'acc-demo-prod'
  const account = {
    id: accId,
    name: 'Production AWS (DEMO DATA)',
    aws_account_id: '999900001111',
    role_arn: 'arn:aws:iam::999900001111:role/DemoReadOnlyGuardianRole',
    default_region: 'us-east-1',
    status: 'connected',
    status_message: 'DEMO DATA — Interactive browser sandbox (no live AWS credentials required).',
    is_demo: true,
    read_only: true,
    regions: [
      { id: 'reg-1', region_name: 'us-east-1', is_enabled: true, last_scan_status: 'completed', last_scanned_at: ts },
      { id: 'reg-2', region_name: 'us-west-2', is_enabled: true, last_scan_status: 'completed', last_scanned_at: ts },
    ],
    last_validated_at: ts,
    last_scanned_at: ts,
    created_at: ts,
  }
  const state: SandboxState = {
    org_id: orgId,
    org_name: 'Acme Cloud Security (Demo Sandbox)',
    users: [
      { id: 'u-admin', organization_id: orgId, organization_name: 'Acme Cloud Security (Demo Sandbox)', email: 'admin@guardian.demo', full_name: 'Aarav Sharma', role: 'admin', is_active: true, job_title: 'Principal Cloud Security Architect', last_login_at: ts, created_at: ts },
      { id: 'u-analyst', organization_id: orgId, organization_name: 'Acme Cloud Security (Demo Sandbox)', email: 'analyst@guardian.demo', full_name: 'Maya Patel', role: 'analyst', is_active: true, job_title: 'Senior Security Analyst', last_login_at: ts, created_at: ts },
      { id: 'u-viewer', organization_id: orgId, organization_name: 'Acme Cloud Security (Demo Sandbox)', email: 'viewer@guardian.demo', full_name: 'Daniel Kim', role: 'viewer', is_active: true, job_title: 'Engineering Lead (Read-Only)', last_login_at: ts, created_at: ts },
    ],
    passwords: {
      'admin@guardian.demo': DEMO_PW,
      'analyst@guardian.demo': DEMO_PW,
      'viewer@guardian.demo': DEMO_PW,
    },
    accounts: [account],
    resources: [],
    scans: [
      { id: 'scan-hist-1', account_id: accId, account_name: account.name, status: 'completed', scan_mode: 'demo', execution_backend: 'browser-sandbox', regions_scanned: ['us-east-1', 'us-west-2'], services_scanned: ['s3', 'iam', 'ec2', 'cloudtrail'], resources_scanned: 10, findings_total: 16, critical_count: 6, high_count: 4, medium_count: 4, low_count: 2, info_count: 0, security_score: 38.4, is_demo: true, created_at: new Date(Date.now() - 21 * day).toISOString(), completed_at: new Date(Date.now() - 21 * day).toISOString(), results: [] },
      { id: 'scan-hist-2', account_id: accId, account_name: account.name, status: 'completed', scan_mode: 'demo', execution_backend: 'browser-sandbox', regions_scanned: ['us-east-1', 'us-west-2'], services_scanned: ['s3', 'iam', 'ec2', 'cloudtrail'], resources_scanned: 11, findings_total: 15, critical_count: 5, high_count: 4, medium_count: 4, low_count: 2, info_count: 0, security_score: 44.2, is_demo: true, created_at: new Date(Date.now() - 14 * day).toISOString(), completed_at: new Date(Date.now() - 14 * day).toISOString(), results: [] },
      { id: 'scan-hist-3', account_id: accId, account_name: account.name, status: 'completed', scan_mode: 'demo', execution_backend: 'browser-sandbox', regions_scanned: ['us-east-1', 'us-west-2'], services_scanned: ['s3', 'iam', 'ec2', 'cloudtrail'], resources_scanned: 12, findings_total: 14, critical_count: 5, high_count: 3, medium_count: 4, low_count: 2, info_count: 0, security_score: 49.0, is_demo: true, created_at: new Date(Date.now() - 7 * day).toISOString(), completed_at: new Date(Date.now() - 7 * day).toISOString(), results: [] },
    ],
    findings: [],
    ai_history: [],
    remediations: [],
    reports: [],
    report_contents: {},
    notifications: [],
    audit_logs: [],
  }
  runDeterministicScan(state, account, 'admin@guardian.demo')
  // Keep historical scans after the latest scan (chronological desc order)
  state.scans.sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
  return state
}

function loadState(): SandboxState {
  try {
    const raw = localStorage.getItem(STORE_KEY)
    if (raw) return JSON.parse(raw)
  } catch {
    // reset on corrupt storage
  }
  const fresh = createInitialState()
  saveState(fresh)
  return fresh
}

function saveState(state: SandboxState) {
  try {
    localStorage.setItem(STORE_KEY, JSON.stringify(state))
  } catch {
    // ignore quota errors
  }
}

function buildMinimalPdf(title: string, lines: string[]): string {
  const esc = (s: string) => s.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)')
  const textOps = [
    'BT',
    '/F1 16 Tf',
    '42 750 Td',
    `(${esc(title.slice(0, 80))}) Tj`,
    '/F1 9 Tf',
    '0 -20 Td',
    '(AI Cloud Security Guardian - DEMO DATA Browser Sandbox Report) Tj',
    ...lines.slice(0, 42).map((l) => `0 -14 Td (${esc(l.slice(0, 105))}) Tj`),
    'ET',
  ].join('\n')
  const objs = [
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
    '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
    '3 0 obj << /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >> endobj',
    '4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj',
    `5 0 obj << /Length ${textOps.length} >> stream\n${textOps}\nendstream endobj`,
  ]
  let pdf = '%PDF-1.4\n'
  const offsets: number[] = []
  for (const o of objs) {
    offsets.push(pdf.length)
    pdf += o + '\n'
  }
  const xrefPos = pdf.length
  pdf += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`
  for (const off of offsets) {
    pdf += String(off).padStart(10, '0') + ' 00000 n \n'
  }
  pdf += `trailer << /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF`
  return pdf
}

function getCompliance(state: SandboxState, accountId?: string | null) {
  const openF = state.findings.filter((f) => (f.status === 'open' || f.status === 'in_progress') && (!accountId || f.account_id === accountId))
  const byRule: Record<string, any[]> = {}
  for (const f of openF) (byRule[f.rule_id] ||= []).push(f)

  const items = COMPLIANCE_CONTROLS.map((c) => {
    if (!c.is_automated || c.mapped_rule_ids.length === 0) {
      return { ...c, description: c.title, category: 'Governance', status: 'not_evaluated', failed_findings_count: 0, affected_resources_count: 0 }
    }
    const hits = c.mapped_rule_ids.flatMap((rid) => byRule[rid] || [])
    return {
      ...c,
      description: c.title,
      category: c.framework,
      status: hits.length > 0 ? 'fail' : 'pass',
      failed_findings_count: hits.length,
      affected_resources_count: new Set(hits.map((h) => h.resource_db_id)).size,
    }
  })

  const fwMap: Record<string, any> = {}
  for (const item of items) {
    const fw = (fwMap[item.framework] ||= { framework: item.framework, passing: 0, failing: 0, not_evaluated: 0, total: 0 })
    fw.total++
    if (item.status === 'pass') fw.passing++
    else if (item.status === 'fail') fw.failing++
    else fw.not_evaluated++
  }
  const frameworks = Object.values(fwMap).map((fw: any) => {
    const evald = fw.passing + fw.failing
    return { ...fw, evaluated: evald, compliance_percentage: evald ? Math.round((fw.passing / evald) * 1000) / 10 : 0 }
  })
  const totalPass = frameworks.reduce((a: number, f: any) => a + f.passing, 0)
  const totalFail = frameworks.reduce((a: number, f: any) => a + f.failing, 0)
  const totalEval = totalPass + totalFail

  return {
    items,
    summary: {
      disclaimer: 'DEMO DATA — Informational control mappings evaluated in browser sandbox. Not official certification.',
      overall_compliance_percentage: totalEval ? Math.round((totalPass / totalEval) * 1000) / 10 : 0,
      total_passing: totalPass,
      total_failing: totalFail,
      total_not_evaluated: frameworks.reduce((a: number, f: any) => a + f.not_evaluated, 0),
      frameworks,
    },
  }
}

function enrichAccount(state: SandboxState, a: any) {
  return {
    ...a,
    resource_count: state.resources.filter((r) => r.account_id === a.id).length,
    open_findings_count: state.findings.filter((f) => f.account_id === a.id && (f.status === 'open' || f.status === 'in_progress')).length,
  }
}

function getCurrentUserFromToken(state: SandboxState, authHeader?: string) {
  if (!authHeader) return null
  const token = authHeader.replace(/^Bearer\s+/i, '')
  if (!token.startsWith('demo-jwt:')) return null
  const userId = token.slice('demo-jwt:'.length)
  return state.users.find((u) => u.id === userId) || null
}

function respond(config: InternalAxiosRequestConfig, status: number, data: any): Promise<AxiosResponse> {
  const res: AxiosResponse = {
    data,
    status,
    statusText: status >= 200 && status < 300 ? 'OK' : 'Error',
    headers: {},
    config,
  }
  if (status >= 400) {
    const err: any = new Error(data?.detail || `HTTP ${status}`)
    err.response = res
    err.config = config
    err.isAxiosError = true
    return Promise.reject(err)
  }
  return Promise.resolve(res)
}

function secureSnippet(ruleId: string, name: string): string {
  const map: Record<string, string> = {
    'AWS-S3-001': `{\n  "Bucket": "${name}",\n  "PublicAccessBlockConfiguration": {\n    "BlockPublicAcls": true,\n    "IgnorePublicAcls": true,\n    "BlockPublicPolicy": true,\n    "RestrictPublicBuckets": true\n  }\n}`,
    'AWS-S3-002': `aws s3api put-bucket-encryption --bucket ${name} --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'`,
    'AWS-S3-003': `aws s3api put-bucket-versioning --bucket ${name} --versioning-configuration Status=Enabled`,
    'AWS-EC2-001': `aws ec2 revoke-security-group-ingress --group-id ${name} --protocol tcp --port 22 --cidr 0.0.0.0/0`,
    'AWS-EC2-002': `aws ec2 revoke-security-group-ingress --group-id ${name} --protocol tcp --port 3389 --cidr 0.0.0.0/0`,
    'AWS-CT-001': `aws cloudtrail start-logging --name ${name}`,
    'AWS-CT-003': `aws cloudtrail update-trail --name ${name} --enable-log-file-validation`,
  }
  return map[ruleId] || `# Apply least-privilege configuration for ${name} per rule ${ruleId}.`
}

export const demoSandboxAdapter: AxiosAdapter = async (config) => {
  const state = loadState()
  const method = (config.method || 'get').toLowerCase()
  const rawUrl = (config.url || '').replace(/^\/api/, '')
  const [path, qs] = rawUrl.split('?')
  const params = new URLSearchParams(qs || '')
  if (config.params && typeof config.params === 'object') {
    Object.entries(config.params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') params.set(k, String(v))
    })
  }
  const body = typeof config.data === 'string' ? (config.data ? JSON.parse(config.data) : {}) : (config.data || {})
  const user = getCurrentUserFromToken(state, String(config.headers?.Authorization || ''))

  // Slight realistic delay for UI feedback
  await new Promise((r) => setTimeout(r, 60))

  // ---- AUTH ----
  if (method === 'post' && path === '/auth/login') {
    const email = String(body.email || '').toLowerCase()
    const u = state.users.find((x) => x.email === email)
    if (!u || state.passwords[email] !== body.password) return respond(config, 401, { detail: 'Invalid email or password.' })
    u.last_login_at = nowIso()
    state.audit_logs.unshift({ id: uid('aud'), actor_email: email, action: 'auth.login', resource_type: 'user', resource_id: u.id, details: { mode: 'browser-sandbox' }, created_at: nowIso() })
    saveState(state)
    return respond(config, 200, { access_token: `demo-jwt:${u.id}`, refresh_token: `demo-ref:${u.id}`, token_type: 'bearer', expires_in: 3600, user: u })
  }
  if (method === 'post' && path === '/auth/register') {
    const email = String(body.email || '').toLowerCase()
    if (state.users.some((x) => x.email === email)) return respond(config, 409, { detail: 'An account with this email already exists.' })
    const newUser = { id: uid('u'), organization_id: state.org_id, organization_name: body.organization_name || state.org_name, email, full_name: body.full_name, role: 'admin', is_active: true, job_title: body.job_title || null, last_login_at: nowIso(), created_at: nowIso() }
    state.users.push(newUser)
    state.passwords[email] = body.password
    saveState(state)
    return respond(config, 201, { access_token: `demo-jwt:${newUser.id}`, refresh_token: `demo-ref:${newUser.id}`, token_type: 'bearer', expires_in: 3600, user: newUser })
  }
  if (method === 'post' && path === '/auth/logout') {
    return respond(config, 200, { message: 'Signed out.' })
  }
  if (method === 'post' && path === '/auth/forgot-password') {
    return respond(config, 200, { message: 'Demo sandbox reset token prepared.', dev_reset_token: 'demo-reset-token-123456' })
  }
  if (method === 'post' && path === '/auth/reset-password') {
    return respond(config, 200, { message: 'Password reset simulated. Demo password remains Guardian123!.' })
  }

  if (!user) return respond(config, 401, { detail: 'Authentication required.' })

  if (method === 'get' && path === '/auth/me') return respond(config, 200, user)
  if (method === 'patch' && path === '/auth/me') {
    if (body.full_name) user.full_name = body.full_name
    if (body.job_title !== undefined) user.job_title = body.job_title
    if (body.new_password) state.passwords[user.email] = body.new_password
    saveState(state)
    return respond(config, 200, user)
  }
  if (method === 'get' && path === '/auth/users') {
    if (user.role !== 'admin') return respond(config, 403, { detail: 'Admin role required.' })
    return respond(config, 200, state.users)
  }
  const roleMatch = path.match(/^\/auth\/users\/([^/]+)\/role$/)
  if (method === 'patch' && roleMatch) {
    if (user.role !== 'admin') return respond(config, 403, { detail: 'Admin role required.' })
    const target = state.users.find((u) => u.id === roleMatch[1])
    if (!target) return respond(config, 404, { detail: 'User not found.' })
    target.role = body.role
    saveState(state)
    return respond(config, 200, target)
  }

  // ---- ACCOUNTS ----
  if (method === 'get' && path === '/accounts') return respond(config, 200, state.accounts.map((a) => enrichAccount(state, a)))
  if (method === 'post' && path === '/accounts/connect') {
    if (user.role === 'viewer') return respond(config, 403, { detail: 'Insufficient permissions.' })
    if (!body.is_demo && body.role_arn?.includes(':root')) return respond(config, 422, { detail: 'Root credentials are strictly forbidden.' })
    if (!body.is_demo) {
      return respond(config, 400, {
        detail: 'GitHub Pages hosts only the static frontend (no live AWS STS backend). Connect using Local Demo Mode here, or run FastAPI backend locally/in cloud and set VITE_API_BASE_URL.',
      })
    }
    const ts = nowIso()
    const newAcc = {
      id: uid('acc'),
      name: body.name,
      aws_account_id: body.aws_account_id || String(Math.floor(100000000000 + Math.random() * 899999999999)),
      role_arn: `arn:aws:iam::${body.aws_account_id || '999900002222'}:role/DemoReadOnlyGuardianRole`,
      default_region: (body.regions || ['us-east-1'])[0],
      status: 'connected',
      status_message: 'DEMO DATA — Simulated browser sandbox account.',
      is_demo: true,
      read_only: true,
      regions: (body.regions || ['us-east-1', 'us-west-2']).map((rn: string) => ({ id: uid('reg'), region_name: rn, is_enabled: true })),
      last_validated_at: ts,
      last_scanned_at: null,
      created_at: ts,
    }
    state.accounts.unshift(newAcc)
    state.audit_logs.unshift({ id: uid('aud'), actor_email: user.email, action: 'account.connected', resource_type: 'cloud_account', resource_id: newAcc.id, details: { is_demo: true }, created_at: ts })
    saveState(state)
    return respond(config, 201, enrichAccount(state, newAcc))
  }
  const accValMatch = path.match(/^\/accounts\/([^/]+)\/validate$/)
  if (method === 'post' && accValMatch) {
    return respond(config, 200, { valid: true, status: 'connected', message: 'DEMO DATA — Simulated validation succeeded.', is_demo: true })
  }
  const accMatch = path.match(/^\/accounts\/([^/]+)$/)
  if (method === 'delete' && accMatch) {
    if (user.role !== 'admin') return respond(config, 403, { detail: 'Admin role required.' })
    state.accounts = state.accounts.filter((a) => a.id !== accMatch[1])
    state.resources = state.resources.filter((r) => r.account_id !== accMatch[1])
    state.findings = state.findings.filter((f) => f.account_id !== accMatch[1])
    state.scans = state.scans.filter((s) => s.account_id !== accMatch[1])
    saveState(state)
    return respond(config, 200, { message: 'Disconnected account.' })
  }

  // ---- SCANS ----
  if (method === 'post' && path === '/scans/start') {
    if (user.role === 'viewer') return respond(config, 403, { detail: 'Insufficient permissions.' })
    const acc = state.accounts.find((a) => a.id === body.account_id)
    if (!acc) return respond(config, 404, { detail: 'Cloud account not found.' })
    const job = runDeterministicScan(state, acc, user.email)
    saveState(state)
    return respond(config, 201, job)
  }
  if (method === 'get' && path === '/scans') {
    return respond(config, 200, state.scans)
  }

  // ---- RESOURCES ----
  if (method === 'get' && path === '/resources') {
    let items = state.resources
    const svc = params.get('service')
    const exp = params.get('exposure')
    const search = params.get('search')?.toLowerCase()
    if (svc) items = items.filter((r) => r.service === svc)
    if (exp) items = items.filter((r) => r.exposure === exp)
    if (search) items = items.filter((r) => r.resource_name.toLowerCase().includes(search) || r.resource_arn.toLowerCase().includes(search))
    const accMap = Object.fromEntries(state.accounts.map((a) => [a.id, a.name]))
    return respond(config, 200, {
      total: items.length,
      page: 1,
      page_size: 200,
      items: items.map((r) => ({
        ...r,
        account_name: accMap[r.account_id],
        open_findings_count: state.findings.filter((f) => f.resource_db_id === r.id && (f.status === 'open' || f.status === 'in_progress')).length,
      })),
    })
  }

  // ---- FINDINGS & RULES ----
  if (method === 'get' && path === '/rules') return respond(config, 200, RULES.map(({ detect: _d, ...r }) => ({ ...r, is_active: true })))
  if (method === 'get' && path === '/findings') {
    let items = [...state.findings]
    const accId = params.get('account_id')
    const sev = params.get('severity')
    const svc = params.get('service')
    const st = params.get('status')
    const search = params.get('search')?.toLowerCase()
    if (accId) items = items.filter((f) => f.account_id === accId)
    if (sev) items = items.filter((f) => f.severity === sev)
    if (svc) items = items.filter((f) => f.service === svc)
    if (st) items = items.filter((f) => f.status === st)
    if (search) items = items.filter((f) => f.title.toLowerCase().includes(search) || f.rule_id.toLowerCase().includes(search) || f.risk_category.toLowerCase().includes(search))
    items.sort((a, b) => b.risk_score - a.risk_score)
    return respond(config, 200, { items, total: items.length, page: 1, page_size: 100 })
  }
  const fStatusMatch = path.match(/^\/findings\/([^/]+)\/status$/)
  if (method === 'patch' && fStatusMatch) {
    if (user.role === 'viewer') return respond(config, 403, { detail: 'Insufficient permissions.' })
    const f = state.findings.find((x) => x.id === fStatusMatch[1])
    if (!f) return respond(config, 404, { detail: 'Finding not found.' })
    f.status = body.status
    f.resolved_at = body.status === 'resolved' ? nowIso() : null
    state.audit_logs.unshift({ id: uid('aud'), actor_email: user.email, action: 'finding.status_updated', resource_type: 'security_finding', resource_id: f.id, details: { status: body.status }, created_at: nowIso() })
    saveState(state)
    return respond(config, 200, f)
  }
  const fMatch = path.match(/^\/findings\/([^/]+)$/)
  if (method === 'get' && fMatch) {
    const f = state.findings.find((x) => x.id === fMatch[1])
    if (!f) return respond(config, 404, { detail: 'Finding not found.' })
    const res = state.resources.find((r) => r.id === f.resource_db_id)
    return respond(config, 200, {
      finding: f,
      resource_configuration: res?.configuration || {},
      ai_analyses: state.ai_history.filter((a) => a.finding_id === f.id),
      remediation_actions: state.remediations.filter((r) => r.finding_id === f.id),
    })
  }

  // ---- AI ANALYST ----
  if (method === 'get' && path === '/ai/status') {
    return respond(config, 200, { gemini_configured: false, active_provider: 'fallback_deterministic', model_name: 'browser-rule-explainer-v1' })
  }
  if (method === 'post' && path === '/ai/analyze') {
    const f = state.findings.find((x) => x.id === body.finding_id)
    if (!f) return respond(config, 404, { detail: 'Finding not found.' })
    const analysis = {
      id: uid('ai'),
      analysis_id: uid('ai'),
      finding_id: f.id,
      provider: 'fallback_deterministic',
      model_name: 'browser-rule-explainer-v1',
      simple_explanation: `Finding "${f.title}" [DEMO DATA] was detected by deterministic rule ${f.rule_id} on ${f.resource_type} "${f.resource_name}" in ${f.region}. ${f.description}`,
      why_it_matters: `This falls under "${f.risk_category}" at ${f.severity.toUpperCase()} severity (internal risk score ${f.risk_score}/100).`,
      business_impact: `Unauthorized access, potential data exposure, and failing controls across ${(f.compliance_mappings || []).join(', ')}.`,
      attack_scenario: `An external actor or compromised principal could target "${f.resource_name}" and exploit the condition flagged by ${f.rule_id}.`,
      risk_level_explanation: `Scored ${f.risk_score}/100 based on rule severity, resource exposure (${f.resource_exposure}), criticality, exploitability, and impact.`,
      remediation_steps: f.remediation_summary.split('. ').filter(Boolean),
      secure_configuration_example: secureSnippet(f.rule_id, f.resource_name),
      references: f.references || [],
      disclaimer: 'Generated by deterministic rule-grounded fallback in GitHub Pages Browser Sandbox (no live Gemini API key attached).',
      created_at: nowIso(),
    }
    state.ai_history.unshift(analysis)
    saveState(state)
    return respond(config, 200, analysis)
  }
  if (method === 'post' && path === '/ai/chat') {
    const q = String(body.message || '').toLowerCase()
    const open = state.findings.filter((f) => f.status === 'open' || f.status === 'in_progress').sort((a, b) => b.risk_score - a.risk_score)
    let answer = ''
    if (open.length === 0) {
      answer = 'No open security findings remain in your demo sandbox! Try running a scan or reviewing resolved remediations.'
    } else if (q.includes('s3') || q.includes('bucket')) {
      const s3 = open.filter((f) => f.service === 's3')
      answer = s3.length ? `Found ${s3.length} open S3 finding(s) [DEMO DATA]:\n${s3.map((f) => `- [${f.severity.toUpperCase()}] ${f.title} — ${f.remediation_summary}`).join('\n')}` : 'No open S3 findings remain!'
    } else if (q.includes('iam') || q.includes('polic')) {
      const iam = open.filter((f) => f.service === 'iam')
      answer = iam.length ? `Found ${iam.length} open IAM finding(s) [DEMO DATA]:\n${iam.map((f) => `- [${f.severity.toUpperCase()}] ${f.title} — ${f.remediation_summary}`).join('\n')}` : 'No open IAM findings remain!'
    } else if (q.includes('fix first') || q.includes('plan')) {
      const crits = open.filter((f) => f.severity === 'critical')
      const highs = open.filter((f) => f.severity === 'high')
      answer = `Prioritized Plan [DEMO DATA]\n\nPhase 1 — Critical (${crits.length}):\n${crits.slice(0, 5).map((f) => `- ${f.title} (${f.rule_id})`).join('\n')}\n\nPhase 2 — High (${highs.length}):\n${highs.slice(0, 4).map((f) => `- ${f.title} (${f.rule_id})`).join('\n')}`
    } else if (q.includes('critical')) {
      const crits = open.filter((f) => f.severity === 'critical')
      answer = crits.length ? `You have ${crits.length} open critical finding(s) [DEMO DATA]:\n${crits.map((f) => `- ${f.title} (risk ${f.risk_score}/100)`).join('\n')}` : 'Zero critical findings remain open!'
    } else {
      answer = `Your highest-risk open resources [DEMO DATA]:\n${open.slice(0, 5).map((f, i) => `${i + 1}. [${f.severity.toUpperCase()} · ${f.risk_score}/100] ${f.title} (${f.rule_id})`).join('\n')}`
    }
    return respond(config, 200, { id: uid('chat'), provider: 'fallback_deterministic', model_name: 'browser-grounded-assistant-v1', answer, cited_finding_ids: open.slice(0, 5).map((f) => f.id) })
  }

  // ---- DASHBOARD & RISK ----
  if (method === 'get' && path === '/dashboard/summary') {
    const accId = params.get('account_id')
    const region = params.get('region')
    const sev = params.get('severity')
    const rtype = params.get('resource_type')
    const st = params.get('status')
    const accs = accId ? state.accounts.filter((a) => a.id === accId) : state.accounts
    let res = state.resources
    let fnds = state.findings
    if (accId) { res = res.filter((r) => r.account_id === accId); fnds = fnds.filter((f) => f.account_id === accId) }
    if (region) { res = res.filter((r) => r.region === region); fnds = fnds.filter((f) => f.region === region) }
    if (rtype) { res = res.filter((r) => r.resource_type === rtype); fnds = fnds.filter((f) => f.resource_type === rtype) }
    if (sev) fnds = fnds.filter((f) => f.severity === sev)
    if (st) fnds = fnds.filter((f) => f.status === st)
    const open = fnds.filter((f) => f.status === 'open' || f.status === 'in_progress')
    const sevCnt = (s: string) => open.filter((f) => f.severity === s).length
    const catMap: Record<string, number> = {}
    const resMap: Record<string, any> = {}
    for (const f of open) {
      catMap[f.risk_category] = (catMap[f.risk_category] || 0) + 1
      const entry = (resMap[f.resource_db_id] ||= {
        resource_db_id: f.resource_db_id, resource_name: f.resource_name, resource_type: f.resource_type,
        service: f.service, region: f.region, exposure: f.resource_exposure, findings_count: 0,
        critical_count: 0, max_risk_score: 0, cumulative_risk: 0, is_demo: f.is_demo,
      })
      entry.findings_count++
      if (f.severity === 'critical') entry.critical_count++
      entry.max_risk_score = Math.max(entry.max_risk_score, f.risk_score)
      entry.cumulative_risk = Math.round((entry.cumulative_risk + f.risk_score) * 10) / 10
    }
    const trends = [...state.scans].filter((s) => !accId || s.account_id === accId).sort((a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime()).map((s) => ({ scan_id: s.id, date: s.created_at, security_score: s.security_score, findings_total: s.findings_total, is_demo: s.is_demo }))
    return respond(config, 200, {
      kpis: {
        total_accounts: accs.length, total_resources: res.length, total_findings: fnds.length,
        open_findings: open.length, critical_findings: sevCnt('critical'), high_findings: sevCnt('high'),
        medium_findings: sevCnt('medium'), low_findings: sevCnt('low'),
        resolved_findings: fnds.filter((f) => f.status === 'resolved').length,
        overall_security_score: postureScore(open, res.length),
      },
      risk_distribution: [
        { name: 'Critical', value: sevCnt('critical'), color: '#ef4444' },
        { name: 'High', value: sevCnt('high'), color: '#f97316' },
        { name: 'Medium', value: sevCnt('medium'), color: '#eab308' },
        { name: 'Low', value: sevCnt('low'), color: '#38bdf8' },
        { name: 'Info', value: sevCnt('informational'), color: '#64748b' },
      ],
      category_breakdown: Object.entries(catMap).map(([category, count]) => ({ category, count })).sort((a, b) => b.count - a.count),
      score_trend: trends,
      top_risky_resources: Object.values(resMap).sort((a: any, b: any) => b.critical_count - a.critical_count || b.cumulative_risk - a.cumulative_risk).slice(0, 5),
      recent_scans: state.scans.slice(0, 6),
      recent_activities: state.audit_logs.slice(0, 10),
      available_regions: Array.from(new Set(state.resources.map((r) => r.region))).sort(),
      has_demo_data: true,
      score_disclaimer: 'DEMO DATA (Browser Sandbox) — Connect a live FastAPI backend via VITE_API_BASE_URL for real AWS scanning.',
    })
  }
  if (method === 'get' && path === '/risk/score') {
    const open = state.findings.filter((f) => f.status === 'open' || f.status === 'in_progress')
    const score = postureScore(open, state.resources.length)
    return respond(config, 200, {
      overall_score: score, security_posture_percentage: score,
      risk_rating: score >= 85 ? 'Low Risk' : score >= 65 ? 'Moderate Risk' : score >= 45 ? 'Elevated Risk' : 'Critical Risk',
      total_resources: state.resources.length, total_findings: state.findings.length,
      open_findings: open.length, resolved_findings: state.findings.filter((f) => f.status === 'resolved').length,
      critical_count: open.filter((f) => f.severity === 'critical').length,
      high_count: open.filter((f) => f.severity === 'high').length,
      medium_count: open.filter((f) => f.severity === 'medium').length,
      low_count: open.filter((f) => f.severity === 'low').length,
      informational_count: open.filter((f) => f.severity === 'informational').length,
      methodology: {
        disclaimer: 'DEMO DATA — Internal heuristic score, NOT an official AWS or compliance certification score.',
        finding_score_formula: 'clamp(0, 100, SeverityBase × (0.55 + 0.25·Exploitability + 0.20·BusinessImpact) × ExposureMultiplier × CriticalityMultiplier)',
        overall_score_formula: 'clamp(0, 100, 100 - min(94, weighted_penalty / max(1.0, log2(total_resources + 2) / 3)))',
      },
    })
  }
  if (method === 'get' && path === '/risk/trends') {
    const trends = [...state.scans].sort((a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime()).map((s) => ({ date: s.created_at, security_score: s.security_score, findings_total: s.findings_total }))
    return respond(config, 200, { trends })
  }

  // ---- COMPLIANCE ----
  if (method === 'get' && path === '/compliance/summary') return respond(config, 200, getCompliance(state, params.get('account_id')).summary)
  if (method === 'get' && path === '/compliance') {
    const comp = getCompliance(state, params.get('account_id'))
    let items = comp.items
    const fw = params.get('framework')
    const st = params.get('status')
    if (fw) items = items.filter((i) => i.framework === fw)
    if (st) items = items.filter((i) => i.status === st)
    return respond(config, 200, { items, summary: comp.summary })
  }

  // ---- REMEDIATION ----
  if (method === 'get' && path === '/remediation') {
    const eligible = state.findings
      .filter((f) => (f.status === 'open' || f.status === 'in_progress') && REMEDIATION_RULES[f.rule_id])
      .map((f) => ({ id: f.id, rule_id: f.rule_id, title: f.title, severity: f.severity, risk_score: f.risk_score, region: f.region, action_type: REMEDIATION_RULES[f.rule_id], is_demo: f.is_demo }))
    return respond(config, 200, { actions: state.remediations, eligible_findings: eligible })
  }
  if (method === 'post' && path === '/remediation/dry-run') {
    if (user.role === 'viewer') return respond(config, 403, { detail: 'Insufficient permissions.' })
    const f = state.findings.find((x) => x.id === body.finding_id)
    const res = f ? state.resources.find((r) => r.id === f.resource_db_id) : null
    if (!f || !res) return respond(config, 404, { detail: 'Finding or resource not found.' })
    const actionType = REMEDIATION_RULES[f.rule_id]
    if (!actionType) return respond(config, 400, { detail: 'Automated remediation not supported for this rule.' })
    const cfg = res.configuration || {}
    let before: any = {}, after: any = {}, impact = '', preconditions: string[] = []
    if (actionType === 's3_block_public_access') {
      before = { public_access_block: cfg.public_access_block, policy_is_public: cfg.policy_is_public }
      after = { public_access_block: { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true }, public_acl_grants: [], policy_is_public: false }
      impact = 'Blocks all public ACLs and policies immediately.'
      preconditions = ['Confirm bucket does not host intentional public assets.']
    } else if (actionType === 's3_enable_encryption') {
      before = { encryption_enabled: cfg.encryption_enabled, sse_algorithm: cfg.sse_algorithm }
      after = { encryption_enabled: true, sse_algorithm: 'AES256' }
      impact = 'Enables SSE-S3 default encryption for newly written objects.'
      preconditions = ['Verify clients allow encrypted writes.']
    } else if (actionType === 's3_enable_versioning') {
      before = { versioning_status: cfg.versioning_status }
      after = { versioning_status: 'Enabled' }
      impact = 'Preserves object versions on overwrite or delete.'
      preconditions = ['Configure lifecycle rules for old versions.']
    } else if (actionType === 'sg_revoke_public_ssh') {
      before = { ingress_rules: cfg.ingress_rules }
      after = { ingress_rules: (cfg.ingress_rules || []).filter((r: any) => !(r.from_port <= 22 && 22 <= r.to_port && (r.cidrs || []).includes('0.0.0.0/0'))) }
      impact = 'Revokes internet-wide TCP/22 ingress immediately.'
      preconditions = ['Ensure AWS SSM Session Manager or VPN is ready.']
    } else if (actionType === 'sg_revoke_public_rdp') {
      before = { ingress_rules: cfg.ingress_rules }
      after = { ingress_rules: (cfg.ingress_rules || []).filter((r: any) => !(r.from_port <= 3389 && 3389 <= r.to_port && (r.cidrs || []).includes('0.0.0.0/0'))) }
      impact = 'Revokes internet-wide TCP/3389 ingress immediately.'
      preconditions = ['Ensure VPN/bastion access is ready.']
    } else if (actionType === 'cloudtrail_start_logging') {
      before = { is_logging: cfg.is_logging }
      after = { is_logging: true }
      impact = 'Resumes CloudTrail API event recording.'
      preconditions = ['Verify destination S3 bucket permissions.']
    } else {
      before = { log_file_validation_enabled: cfg.log_file_validation_enabled }
      after = { log_file_validation_enabled: true }
      impact = 'Enables cryptographic SHA-256 log digest validation.'
      preconditions = ['Verify bucket storage quota.']
    }
    const action = {
      id: uid('rem'), finding_id: f.id, finding_title: f.title, resource_name: res.resource_name,
      account_id: f.account_id, action_type: actionType, status: 'dry_run', expected_impact: impact,
      before_config: before, after_config: after, preconditions, is_demo: true, created_at: nowIso(),
    }
    state.remediations.unshift(action)
    saveState(state)
    return respond(config, 201, action)
  }
  if (method === 'post' && path === '/remediation/approve') {
    if (user.role !== 'admin') return respond(config, 403, { detail: 'Only Admin users can approve remediations.' })
    const a = state.remediations.find((x) => x.id === body.remediation_id)
    if (!a) return respond(config, 404, { detail: 'Remediation not found.' })
    a.status = 'approved'
    a.approval_note = body.approval_note
    a.approved_at = nowIso()
    saveState(state)
    return respond(config, 200, a)
  }
  if (method === 'post' && path === '/remediation/execute') {
    if (user.role !== 'admin') return respond(config, 403, { detail: 'Admin role required.' })
    const a = state.remediations.find((x) => x.id === body.remediation_id)
    if (!a || a.status !== 'approved') return respond(config, 400, { detail: 'Remediation must be approved first.' })
    const f = state.findings.find((x) => x.id === a.finding_id)
    const res = f ? state.resources.find((r) => r.id === f.resource_db_id) : null
    if (f && res) {
      res.configuration = { ...res.configuration, ...a.after_config }
      if (a.action_type === 's3_block_public_access') res.exposure = 'private'
      const rule = RULES.find((r) => r.id === f.rule_id)
      const stillFailing = rule ? rule.detect(res.configuration) !== null : false
      a.verified_resolved = !stillFailing
      a.status = a.verified_resolved ? 'executed' : 'failed'
      a.executed_at = nowIso()
      a.execution_log = `[DEMO DATA] Applied '${a.action_type}' to simulated '${res.resource_name}'. Verification ${a.verified_resolved ? 'PASSED' : 'FAILED'}.`
      if (a.verified_resolved) {
        f.status = 'resolved'
        f.resolved_at = nowIso()
      }
      state.audit_logs.unshift({ id: uid('aud'), actor_email: user.email, action: 'remediation.executed', resource_type: 'remediation_action', resource_id: a.id, details: { verified: a.verified_resolved }, created_at: nowIso() })
    }
    saveState(state)
    return respond(config, 200, a)
  }

  // ---- REPORTS ----
  if (method === 'get' && path === '/reports') return respond(config, 200, state.reports)
  if (method === 'post' && path === '/reports/generate') {
    const fmt = body.report_format === 'csv' ? 'csv' : 'pdf'
    const id = uid('rep')
    let rows = state.findings
    if (body.account_id) rows = rows.filter((f) => f.account_id === body.account_id)
    if (body.severity) rows = rows.filter((f) => f.severity === body.severity)
    const title = body.title || `AI Cloud Security Guardian Report (${new Date().toISOString().slice(0, 10)})`
    let content = ''
    let mime = 'application/pdf'
    if (fmt === 'csv') {
      mime = 'text/csv'
      const esc = (v: any) => `"${String(v ?? '').replace(/"/g, '""')}"`
      content = [
        'Finding ID,Data Source,Rule ID,Severity,Risk Score,Status,Service,Region,Resource,Title,Remediation',
        ...rows.map((f) => [f.id, 'DEMO DATA', f.rule_id, f.severity.toUpperCase(), f.risk_score, f.status, f.service, f.region, f.resource_name, f.title, f.remediation_summary].map(esc).join(',')),
      ].join('\n')
    } else {
      const lines = [
        `Generated: ${nowIso()} | Findings Included: ${rows.length}`,
        `Security Score: ${postureScore(state.findings.filter((f) => f.status === 'open' || f.status === 'in_progress'), state.resources.length)}/100`,
        '---',
        ...rows.slice(0, 35).map((f) => `[${f.severity.toUpperCase()}] ${f.rule_id} (${f.risk_score}) - ${f.title}`),
      ]
      content = buildMinimalPdf(title, lines)
    }
    const record = { id, account_id: body.account_id || null, title, report_format: fmt, filters: body, file_size_bytes: content.length, includes_demo_data: true, created_at: nowIso() }
    state.reports.unshift(record)
    state.report_contents[id] = { content, mime }
    saveState(state)
    return respond(config, 201, record)
  }
  const repDlMatch = path.match(/^\/reports\/([^/]+)\/download$/)
  if (method === 'get' && repDlMatch) {
    const file = state.report_contents[repDlMatch[1]]
    if (!file) return respond(config, 404, { detail: 'Report file not found.' })
    return respond(config, 200, new Blob([file.content], { type: file.mime }))
  }

  // ---- NOTIFICATIONS & AUDIT ----
  if (method === 'get' && path === '/notifications') {
    return respond(config, 200, { unread_count: state.notifications.filter((n) => !n.is_read).length, items: state.notifications.slice(0, 30) })
  }
  const ntfMatch = path.match(/^\/notifications\/([^/]+)\/read$/)
  if (method === 'patch' && ntfMatch) {
    const n = state.notifications.find((x) => x.id === ntfMatch[1])
    if (n) n.is_read = true
    saveState(state)
    return respond(config, 200, { id: ntfMatch[1], is_read: true })
  }
  if (method === 'get' && path === '/audit-logs') {
    if (user.role === 'viewer') return respond(config, 403, { detail: 'Insufficient permissions.' })
    return respond(config, 200, state.audit_logs.slice(0, 50))
  }

  return respond(config, 404, { detail: `Endpoint not mocked in browser sandbox: ${method.toUpperCase()} ${path}` })
}
