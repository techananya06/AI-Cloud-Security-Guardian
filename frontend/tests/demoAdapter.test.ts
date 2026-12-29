import { describe, it, expect, beforeEach } from 'vitest'
import { demoSandboxAdapter } from '../src/services/demoAdapter'

async function call(method: string, url: string, data?: any, token?: string) {
  const res = await demoSandboxAdapter({
    method,
    url,
    data,
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  } as any)
  return res.data
}

describe('demoSandboxAdapter end-to-end', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it('logs in, runs scan, analyzes finding, executes remediation, and exports CSV/PDF', async () => {
    const login = await call('post', '/auth/login', { email: 'admin@guardian.demo', password: 'Guardian123!' })
    const token = login.access_token
    expect(token).toContain('demo-jwt:')

    const accounts = await call('get', '/accounts', undefined, token)
    expect(accounts.length).toBeGreaterThanOrEqual(1)
    expect(accounts[0].is_demo).toBe(true)

    const scan = await call('post', '/scans/start', { account_id: accounts[0].id }, token)
    expect(scan.status).toBe('completed')
    expect(scan.resources_scanned).toBe(12)
    expect(scan.findings_total).toBeGreaterThan(5)

    const findings = await call('get', '/findings?severity=critical', undefined, token)
    expect(findings.items.length).toBeGreaterThanOrEqual(1)
    const fId = findings.items[0].id

    const ai = await call('post', '/ai/analyze', { finding_id: fId }, token)
    expect(ai.provider).toBe('fallback_deterministic')
    expect(ai.secure_configuration_example).toBeTruthy()

    const remList = await call('get', '/remediation', undefined, token)
    expect(remList.eligible_findings.length).toBeGreaterThan(0)
    const dry = await call('post', '/remediation/dry-run', { finding_id: remList.eligible_findings[0].id }, token)
    const approved = await call('post', '/remediation/approve', { remediation_id: dry.id }, token)
    expect(approved.status).toBe('approved')
    const executed = await call('post', '/remediation/execute', { remediation_id: dry.id, confirm_execution: true }, token)
    expect(executed.verified_resolved).toBe(true)

    const pdfRep = await call('post', '/reports/generate', { report_format: 'pdf' }, token)
    const pdfBlob: Blob = await call('get', `/reports/${pdfRep.id}/download`, undefined, token)
    expect(pdfBlob.size).toBeGreaterThan(100)
    const csvRep = await call('post', '/reports/generate', { report_format: 'csv' }, token)
    const csvBlob: Blob = await call('get', `/reports/${csvRep.id}/download`, undefined, token)
    expect(csvBlob.size).toBeGreaterThan(100)
  })
})
