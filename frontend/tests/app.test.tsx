import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { AuthProvider } from '../src/context/AuthContext'
import { AuthPage } from '../src/pages/AuthPage'
import { DashboardPage } from '../src/pages/DashboardPage'
import { FindingsPage } from '../src/pages/FindingsPage'
import { AccountsPage } from '../src/pages/AccountsPage'
import { ReportsPage } from '../src/pages/ReportsPage'
import { api } from '../src/services/api'

vi.mock('../src/services/api', async () => {
  const actual = await vi.importActual<any>('../src/services/api')
  return {
    ...actual,
    api: {
      get: vi.fn(),
      post: vi.fn(),
      patch: vi.fn(),
      delete: vi.fn(),
    },
  }
})

const mockedApi = api as unknown as {
  get: ReturnType<typeof vi.fn>
  post: ReturnType<typeof vi.fn>
}

describe('AI Cloud Security Guardian Frontend Tests', () => {
  beforeEach(() => {
    localStorage.clear()
    vi.clearAllMocks()
  })

  it('renders login form and demo quick-fill buttons', () => {
    render(
      <MemoryRouter>
        <AuthProvider>
          <AuthPage mode="login" />
        </AuthProvider>
      </MemoryRouter>
    )
    expect(screen.getByText(/Sign in to your CSPM command center/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /admin/i })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /admin/i }))
    expect(screen.getByDisplayValue('admin@guardian.demo')).toBeInTheDocument()
  })

  it('renders dashboard KPIs from API response', async () => {
    mockedApi.get.mockImplementation((url: string) => {
      if (url === '/dashboard/summary') {
        return Promise.resolve({
          data: {
            kpis: { overall_security_score: 46.5, total_accounts: 1, total_resources: 12, total_findings: 14, critical_findings: 4, high_findings: 3 },
            risk_distribution: [{ name: 'Critical', value: 4, color: '#ef4444' }],
            category_breakdown: [{ category: 'Data Exposure', count: 2 }],
            score_trend: [{ date: '2026-12-20T00:00:00Z', security_score: 46.5 }],
            top_risky_resources: [],
            recent_scans: [],
            recent_activities: [],
            available_regions: ['us-east-1'],
            has_demo_data: true,
            score_disclaimer: 'Internal score',
          },
        })
      }
      return Promise.resolve({ data: [] })
    })

    render(
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    )

    await waitFor(() => expect(screen.getByText('Security Posture Dashboard')).toBeInTheDocument())
    expect(screen.getByText('DEMO DATA')).toBeInTheDocument()
    expect(screen.getByText('46.5')).toBeInTheDocument()
    expect(screen.getByText('12')).toBeInTheDocument()
  })

  it('filters findings list when severity changes', async () => {
    mockedApi.get.mockImplementation((url: string) => {
      if (url === '/findings') {
        return Promise.resolve({
          data: {
            total: 1,
            items: [{
              id: 'f-1',
              rule_id: 'AWS-S3-001',
              title: 'S3 Bucket Publicly Accessible: demo-bucket',
              severity: 'critical',
              risk_category: 'Data Exposure',
              risk_score: 94.2,
              status: 'open',
              region: 'us-east-1',
              service: 's3',
              resource_type: 's3_bucket',
              resource_name: 'demo-bucket',
              is_demo: true,
              last_detected_at: '2026-12-29T00:00:00Z',
            }],
          },
        })
      }
      return Promise.resolve({ data: [] })
    })

    render(
      <MemoryRouter>
        <FindingsPage />
      </MemoryRouter>
    )

    await waitFor(() => expect(screen.getByText(/AWS-S3-001/)).toBeInTheDocument())
    const sevSelect = document.getElementById('findings-severity') as HTMLSelectElement
    fireEvent.change(sevSelect, { target: { value: 'critical' } })
    await waitFor(() => {
      expect(mockedApi.get).toHaveBeenCalledWith('/findings', expect.objectContaining({ params: expect.objectContaining({ severity: 'critical' }) }))
    })
  })

  it('opens account connection form and submits report generation', async () => {
    const adminUser = { id: 'u1', email: 'admin@guardian.demo', full_name: 'Admin', role: 'admin', organization_id: 'o1', is_active: true, created_at: '2026-01-01' }
    localStorage.setItem('guardian_token', 'fake-token')
    localStorage.setItem('guardian_user', JSON.stringify(adminUser))
    mockedApi.get.mockImplementation((url: string) => {
      if (url === '/auth/me') return Promise.resolve({ data: adminUser })
      return Promise.resolve({ data: [] })
    })
    mockedApi.post.mockResolvedValue({ data: { id: 'rep1', title: 'Exec PDF', report_format: 'pdf', file_size_bytes: 2048, includes_demo_data: true, created_at: '2026-12-29T00:00:00Z', filters: {} } })

    const { unmount } = render(
      <MemoryRouter>
        <AuthProvider>
          <AccountsPage />
        </AuthProvider>
      </MemoryRouter>
    )
    await waitFor(() => expect(screen.getByText('AWS Account Integration')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: /Connect AWS Account/i }))
    expect(screen.getByText('Register Cloud Account')).toBeInTheDocument()
    unmount()

    render(
      <MemoryRouter>
        <ReportsPage />
      </MemoryRouter>
    )
    await waitFor(() => expect(screen.getByText('Security Reports')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: /Generate PDF Report/i }))
    await waitFor(() => expect(mockedApi.post).toHaveBeenCalledWith('/reports/generate', expect.objectContaining({ report_format: 'pdf' })))
  })
})
