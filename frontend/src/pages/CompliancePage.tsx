import React, { useEffect, useState } from 'react'
import { api, extractErrorMessage } from '../services/api'
import { ErrorBanner, LoadingState, StatusBadge } from '../components/UI'

export const CompliancePage: React.FC = () => {
  const [data, setData] = useState<any>(null)
  const [framework, setFramework] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const load = async () => {
    setLoading(true)
    setError('')
    try {
      const params: Record<string, string> = {}
      if (framework) params.framework = framework
      if (statusFilter) params.status = statusFilter
      const res = await api.get('/compliance', { params })
      setData(res.data)
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [framework, statusFilter])

  if (loading && !data) return <LoadingState />
  if (error) return <ErrorBanner message={error} onRetry={load} />

  const summary = data?.summary || {}
  const items = data?.items || []

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Compliance Center</h1>
        <p className="text-sm text-slate-400 mt-1">{summary.disclaimer}</p>
      </div>

      {/* Framework cards */}
      <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
        {(summary.frameworks || []).map((fw: any) => (
          <button
            key={fw.framework}
            onClick={() => setFramework(framework === fw.framework ? '' : fw.framework)}
            className={`guardian-card p-4 text-left transition ${
              framework === fw.framework ? 'border-cyan-400 bg-navy-800' : 'hover:border-navy-500'
            }`}
          >
            <p className="text-xs font-semibold text-cyan-400 uppercase tracking-wider">{fw.framework}</p>
            <p className="text-3xl font-bold text-white mt-2">{fw.compliance_percentage}%</p>
            <div className="h-1.5 rounded-full bg-navy-950 mt-3 overflow-hidden">
              <div className="h-full bg-gradient-to-r from-blue-500 to-cyan-400" style={{ width: `${fw.compliance_percentage}%` }} />
            </div>
            <div className="flex justify-between text-[11px] text-slate-400 mt-2">
              <span className="text-emerald-400">Pass: {fw.passing}</span>
              <span className="text-red-400">Fail: {fw.failing}</span>
              <span>N/E: {fw.not_evaluated}</span>
            </div>
          </button>
        ))}
      </div>

      {/* Filters */}
      <div className="flex flex-wrap gap-3">
        <select className="guardian-input w-56 py-1.5 text-xs" value={framework} onChange={(e) => setFramework(e.target.value)}>
          <option value="">All Frameworks</option>
          <option value="CIS AWS">CIS AWS Foundations</option>
          <option value="NIST CSF">NIST Cybersecurity Framework</option>
          <option value="AWS Well-Architected">AWS Well-Architected</option>
          <option value="ISO 27001">ISO 27001</option>
        </select>
        <select className="guardian-input w-48 py-1.5 text-xs" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
          <option value="">All Control States</option>
          <option value="fail">Failing</option>
          <option value="pass">Passing</option>
          <option value="not_evaluated">Not Evaluated</option>
        </select>
      </div>

      {/* Table */}
      <div className="guardian-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="bg-navy-900/90 text-xs text-slate-400 uppercase tracking-wider border-b border-navy-700">
              <tr>
                <th className="py-3 px-4">Control</th>
                <th className="py-3 px-4">Framework</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Failed Findings</th>
                <th className="py-3 px-4">Recommendation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-800">
              {items.map((c: any) => (
                <tr key={c.id} className="hover:bg-navy-800/50">
                  <td className="py-3 px-4">
                    <p className="font-mono text-xs text-cyan-400">{c.control_code}</p>
                    <p className="text-sm font-medium text-white mt-0.5">{c.title}</p>
                  </td>
                  <td className="py-3 px-4 text-xs text-slate-300 whitespace-nowrap">{c.framework}</td>
                  <td className="py-3 px-4 whitespace-nowrap"><StatusBadge status={c.status} /></td>
                  <td className="py-3 px-4 text-sm font-semibold">
                    <span className={c.failed_findings_count > 0 ? 'text-red-400' : 'text-slate-400'}>{c.failed_findings_count}</span>
                  </td>
                  <td className="py-3 px-4 text-xs text-slate-300 max-w-sm">{c.recommendation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
