import React, { useEffect, useState } from 'react'
import { Download, FileText, Loader2 } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { CloudAccount, ReportRecord } from '../types'
import { DemoBadge, ErrorBanner, formatDate, LoadingState, ToastBanner } from '../components/UI'

export const ReportsPage: React.FC = () => {
  const [reports, setReports] = useState<ReportRecord[]>([])
  const [accounts, setAccounts] = useState<CloudAccount[]>([])
  const [format, setFormat] = useState<'pdf' | 'csv'>('pdf')
  const [accountId, setAccountId] = useState('')
  const [severity, setSeverity] = useState('')
  const [title, setTitle] = useState('')
  const [generating, setGenerating] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [toast, setToast] = useState<string | null>(null)

  const load = async () => {
    setLoading(true)
    try {
      const [rRes, aRes] = await Promise.all([
        api.get<ReportRecord[]>('/reports'),
        api.get<CloudAccount[]>('/accounts'),
      ])
      setReports(rRes.data)
      setAccounts(aRes.data)
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault()
    setGenerating(true)
    setError('')
    try {
      const { data } = await api.post<ReportRecord>('/reports/generate', {
        report_format: format,
        title: title.trim() || undefined,
        account_id: accountId || undefined,
        severity: severity || undefined,
      })
      setToast(`Generated ${data.report_format.toUpperCase()} report "${data.title}".`)
      setTitle('')
      load()
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setGenerating(false)
    }
  }

  const handleDownload = async (report: ReportRecord) => {
    try {
      const res = await api.get(`/reports/${report.id}/download`, { responseType: 'blob' })
      const url = window.URL.createObjectURL(new Blob([res.data]))
      const link = document.createElement('a')
      link.href = url
      link.setAttribute('download', `guardian-report-${report.id.slice(0, 8)}.${report.report_format}`)
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.URL.revokeObjectURL(url)
    } catch (err) {
      setError(extractErrorMessage(err))
    }
  }

  if (loading && reports.length === 0) return <LoadingState />

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Security Reports</h1>
        <p className="text-sm text-slate-400 mt-1">
          Export downloadable PDF executive reports and CSV finding datasets with AI notes, remediation guidance, and compliance summaries.
        </p>
      </div>

      {error && <ErrorBanner message={error} onRetry={load} />}
      {toast && <ToastBanner type="success" message={toast} onClose={() => setToast(null)} />}

      <form onSubmit={handleGenerate} className="guardian-card p-5 space-y-4">
        <h2 className="text-sm font-semibold text-white">Generate New Report</h2>
        <div className="grid md:grid-cols-4 gap-3">
          <input
            id="report-title"
            className="guardian-input text-xs"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Custom title (optional)"
          />
          <select id="report-account" className="guardian-input text-xs" value={accountId} onChange={(e) => setAccountId(e.target.value)}>
            <option value="">All AWS Accounts</option>
            {accounts.map((a) => (
              <option key={a.id} value={a.id}>{a.name}</option>
            ))}
          </select>
          <select id="report-severity" className="guardian-input text-xs" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select id="report-format" className="guardian-input text-xs" value={format} onChange={(e) => setFormat(e.target.value as 'pdf' | 'csv')}>
            <option value="pdf">PDF Executive Report</option>
            <option value="csv">CSV Findings Export</option>
          </select>
        </div>
        <button id="report-generate-btn" type="submit" disabled={generating} className="guardian-btn-primary">
          {generating ? <Loader2 className="w-4 h-4 animate-spin" /> : <FileText className="w-4 h-4" />}
          {generating ? 'Generating...' : `Generate ${format.toUpperCase()} Report`}
        </button>
      </form>

      <div className="guardian-card overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-navy-900/90 text-xs text-slate-400 uppercase tracking-wider border-b border-navy-700">
            <tr>
              <th className="py-3 px-4">Report Title</th>
              <th className="py-3 px-4">Format</th>
              <th className="py-3 px-4">Size</th>
              <th className="py-3 px-4">Generated</th>
              <th className="py-3 px-4 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-navy-800">
            {reports.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-8 text-center text-xs text-slate-400">No reports generated yet.</td>
              </tr>
            ) : (
              reports.map((r) => (
                <tr key={r.id} className="hover:bg-navy-800/50">
                  <td className="py-3 px-4">
                    <div className="flex items-center gap-2">
                      <span className="font-medium text-white">{r.title}</span>
                      {r.includes_demo_data && <DemoBadge />}
                    </div>
                  </td>
                  <td className="py-3 px-4 uppercase font-mono text-xs text-cyan-300">{r.report_format}</td>
                  <td className="py-3 px-4 text-xs text-slate-300">{(r.file_size_bytes / 1024).toFixed(1)} KB</td>
                  <td className="py-3 px-4 text-xs text-slate-400">{formatDate(r.created_at)}</td>
                  <td className="py-3 px-4 text-right">
                    <button onClick={() => handleDownload(r)} className="guardian-btn-secondary text-xs px-3 py-1.5">
                      <Download className="w-3.5 h-3.5" /> Download
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
