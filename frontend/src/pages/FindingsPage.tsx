import React, { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Search } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { CloudAccount, SecurityFinding } from '../types'
import { DemoBadge, EmptyState, ErrorBanner, formatDate, LoadingState, SeverityBadge, StatusBadge } from '../components/UI'

export const FindingsPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams()
  const [findings, setFindings] = useState<SecurityFinding[]>([])
  const [total, setTotal] = useState(0)
  const [accounts, setAccounts] = useState<CloudAccount[]>([])
  const [filters, setFilters] = useState({
    search: searchParams.get('search') || '',
    account_id: '',
    severity: '',
    service: '',
    status: '',
    region: '',
  })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    const q = searchParams.get('search')
    if (q !== null && q !== filters.search) {
      setFilters((f) => ({ ...f, search: q }))
    }
  }, [searchParams])

  const load = async () => {
    setLoading(true)
    setError('')
    try {
      const params: Record<string, string> = { page_size: '100' }
      Object.entries(filters).forEach(([k, v]) => {
        if (v.trim()) params[k] = v.trim()
      })
      const [fRes, aRes] = await Promise.all([
        api.get('/findings', { params }),
        api.get<CloudAccount[]>('/accounts'),
      ])
      setFindings(fRes.data.items || [])
      setTotal(fRes.data.total || 0)
      setAccounts(aRes.data)
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [filters.account_id, filters.severity, filters.service, filters.status, filters.region])

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white">Security Findings</h1>
        <p className="text-sm text-slate-400 mt-1">{total} deterministic misconfiguration findings matching your filters.</p>
      </div>

      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="guardian-card p-3.5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
        <div className="relative lg:col-span-2">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            id="findings-search"
            className="guardian-input pl-9 py-1.5 text-xs"
            placeholder="Search rule ID, title, category..."
            value={filters.search}
            onChange={(e) => setFilters({ ...filters, search: e.target.value })}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                setSearchParams(filters.search ? { search: filters.search } : {})
                load()
              }
            }}
          />
        </div>
        <select id="findings-account" className="guardian-input py-1.5 text-xs" value={filters.account_id} onChange={(e) => setFilters({ ...filters, account_id: e.target.value })}>
          <option value="">All Accounts</option>
          {accounts.map((a) => (
            <option key={a.id} value={a.id}>{a.name}</option>
          ))}
        </select>
        <select id="findings-severity" className="guardian-input py-1.5 text-xs" value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })}>
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="informational">Informational</option>
        </select>
        <select id="findings-service" className="guardian-input py-1.5 text-xs" value={filters.service} onChange={(e) => setFilters({ ...filters, service: e.target.value })}>
          <option value="">All Services</option>
          <option value="s3">S3</option>
          <option value="iam">IAM</option>
          <option value="ec2">EC2</option>
          <option value="cloudtrail">CloudTrail</option>
        </select>
        <select id="findings-status" className="guardian-input py-1.5 text-xs" value={filters.status} onChange={(e) => setFilters({ ...filters, status: e.target.value })}>
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="in_progress">In Progress</option>
          <option value="resolved">Resolved</option>
          <option value="suppressed">Suppressed</option>
          <option value="false_positive">False Positive</option>
        </select>
      </div>

      {loading ? (
        <LoadingState />
      ) : findings.length === 0 ? (
        <EmptyState title="No findings match these filters" description="Try clearing your filters or run a new security scan on your AWS account." />
      ) : (
        <div className="guardian-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="bg-navy-900/90 text-xs text-slate-400 uppercase tracking-wider border-b border-navy-700">
                <tr>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">Rule / Finding</th>
                  <th className="py-3 px-4">Resource</th>
                  <th className="py-3 px-4">Risk Score</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Detected</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {findings.map((f) => (
                  <tr key={f.id} className="hover:bg-navy-800/60 transition">
                    <td className="py-3 px-4 whitespace-nowrap"><SeverityBadge severity={f.severity} /></td>
                    <td className="py-3 px-4">
                      <Link to={`/findings/${f.id}`} className="font-medium text-white hover:text-cyan-300 transition">
                        {f.title}
                      </Link>
                      <div className="flex items-center flex-wrap gap-2 mt-1 text-[11px] text-slate-400">
                        <span className="font-mono text-cyan-400">{f.rule_id}</span>
                        <span>· {f.risk_category}</span>
                        <span>· {f.region}</span>
                        {f.is_demo && <DemoBadge />}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <p className="text-xs text-slate-200 font-medium">{f.resource_name}</p>
                      <p className="text-[11px] text-slate-500 uppercase">{f.service} · {f.resource_type}</p>
                    </td>
                    <td className="py-3 px-4 font-bold text-slate-100">{f.risk_score}</td>
                    <td className="py-3 px-4 whitespace-nowrap"><StatusBadge status={f.status} /></td>
                    <td className="py-3 px-4 text-xs text-slate-400 whitespace-nowrap">{formatDate(f.last_detected_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
