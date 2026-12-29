export type Role = 'admin' | 'analyst' | 'viewer'
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational'
export type FindingStatus = 'open' | 'in_progress' | 'resolved' | 'suppressed' | 'false_positive'

export interface User {
  id: string
  organization_id: string
  organization_name?: string | null
  email: string
  full_name: string
  role: Role
  is_active: boolean
  job_title?: string | null
  last_login_at?: string | null
  created_at: string
}

export interface AuthResponse {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
  user: User
}

export interface CloudRegion {
  id: string
  region_name: string
  is_enabled: boolean
  last_scan_status?: string | null
  last_scanned_at?: string | null
}

export interface CloudAccount {
  id: string
  name: string
  aws_account_id: string
  role_arn?: string | null
  default_region: string
  status: string
  status_message?: string | null
  is_demo: boolean
  read_only: boolean
  regions: CloudRegion[]
  resource_count: number
  open_findings_count: number
  last_validated_at?: string | null
  last_scanned_at?: string | null
  created_at: string
}

export interface CloudResource {
  id: string
  account_id: string
  account_name?: string | null
  resource_id: string
  resource_arn: string
  resource_name: string
  resource_type: string
  service: string
  region: string
  exposure: string
  criticality: string
  tags: Record<string, any>
  configuration: Record<string, any>
  is_demo: boolean
  open_findings_count: number
  last_seen_at: string
}

export interface ScanResult {
  id: string
  service: string
  region: string
  status: string
  resources_found: number
  findings_found: number
  duration_ms: number
  error_detail?: string | null
}

export interface ScanJob {
  id: string
  account_id: string
  account_name?: string | null
  status: string
  scan_mode: string
  execution_backend: string
  regions_scanned: string[]
  services_scanned: string[]
  resources_scanned: number
  findings_total: number
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  info_count: number
  security_score: number
  error_message?: string | null
  is_demo: boolean
  started_at?: string | null
  completed_at?: string | null
  created_at: string
  results: ScanResult[]
}

export interface SecurityFinding {
  id: string
  account_id: string
  account_name?: string | null
  resource_db_id: string
  resource_name?: string | null
  resource_arn?: string | null
  resource_exposure?: string | null
  scan_job_id?: string | null
  rule_id: string
  rule_name?: string | null
  title: string
  description: string
  severity: Severity
  risk_category: string
  risk_score: number
  status: FindingStatus
  region: string
  service: string
  resource_type: string
  evidence: Record<string, any>
  remediation_summary: string
  remediation_supported: boolean
  references: Array<{ title: string; url: string }>
  compliance_mappings: string[]
  is_demo: boolean
  first_detected_at: string
  last_detected_at: string
  resolved_at?: string | null
  created_at: string
}

export interface AIAnalysis {
  analysis_id?: string
  id?: string
  provider: string
  model_name: string
  simple_explanation: string
  why_it_matters: string
  business_impact: string
  attack_scenario: string
  risk_level_explanation: string
  remediation_steps: string[]
  secure_configuration_example: string
  references: Array<{ title: string; url: string }>
  disclaimer: string
  created_at?: string
}

export interface RemediationAction {
  id: string
  finding_id: string
  finding_title?: string | null
  resource_name?: string | null
  account_id: string
  action_type: string
  status: string
  expected_impact: string
  before_config: Record<string, any>
  after_config: Record<string, any>
  preconditions: string[]
  approval_note?: string | null
  execution_log?: string | null
  verified_resolved?: boolean | null
  is_demo: boolean
  approved_at?: string | null
  executed_at?: string | null
  created_at: string
}

export interface ReportRecord {
  id: string
  account_id?: string | null
  title: string
  report_format: 'pdf' | 'csv'
  filters: Record<string, any>
  file_size_bytes: number
  includes_demo_data: boolean
  created_at: string
}

export interface NotificationItem {
  id: string
  severity: string
  title: string
  message: string
  link?: string | null
  is_read: boolean
  created_at: string
}
