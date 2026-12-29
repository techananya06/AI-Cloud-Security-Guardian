import React, { useEffect, useState } from 'react'
import { Play, RefreshCw } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { CloudAccount, ScanJob } from '../types'
import { DemoBadge, ErrorBanner, formatDate, LoadingState, StatusBadge, ToastBanner } from '../components/UI'

export const ScansPage: React.FC = () => {
  const { canMutate } = useAuth()
  const [scans, setScans] = useState<ScanJob[]>([])
  const [accounts, setAccounts] = useState<CloudAccount[]>([])
  const [selectedAccount, setSelectedAccount] = useState('')
  const [scanning, setScanning] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [toast, setToast] = useState<string | null>(null)

  const load = async () => {
    setLoading(true)
    setError('')
    try {
      const [sRes, aRes] = await Promise.all([
        api.get<ScanJob[]>('/scans'),
        api.get<CloudAccount[]>('/accounts'),
      ])
      setScans(sRes.data)
      setAccounts(aRes.data)
      if (!selectedAccount && aRes.data[0]) setSelectedAccount(aRes.data[0].id)
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const handleRunScan = async () => {
    if (!selectedAccount) return
    setScanning(true)
    setError('')
    try {
      const { data } = await api.post<ScanJob>('/scans/start', { account_id: selectedAccount })
      setToast(`Scan finished: ${data.resources_scanned} resources scanned, ${data.findings_total} findings, score ${data.security_score}/100.`)
      load()
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setScanning(false)
    }
  }

  if (loading && scans.length === 0) return <LoadingState />

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Scan History</h1>
          <p className="text-sm text-slate-400 mt-1">Review previous security assessments and trigger new read-only scans.</p>
        </div>
        {canMutate && accounts.length > 0 && (
          <div className="flex items-center gap-2">
            <select className="guardian-input py-2 text-xs w-56" value={selectedAccount} onChange={(e) => setSelectedAccount(e.target.value)}>
              {accounts.map((a) => (
                <option key={a.id} value={a.id}>{a.name}</option>
              ))}
            </select>
            <button onClick={handleRunScan} disabled={scanning} className="guardian-btn-primary whitespace-nowrap">
              {scanning ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
              {scanning ? 'Scanning...' : 'Start Scan'}
            </button>
          </div>
        )}
      </div>

      {error && <ErrorBanner message={error} onRetry={load} />}
      {toast && <ToastBanner type="success" message={toast} onClose={() => setToast(null)} />}

      <div className="guardian-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="bg-navy-900/90 text-xs text-slate-400 uppercase tracking-wider border-b border-navy-700">
              <tr>
                <th className="py-3 px-4">Account / Mode</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Resources</th>
                <th className="py-3 px-4">Findings (C/H/M/L)</th>
                <th className="py-3 px-4">Score</th>
                <th className="py-3 px-4">Completed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-800">
              {scans.map((s) => (
                <tr key={s.id} className="hover:bg-navy-800/50">
                  <td className="py-3 px-4">
                    <div className="flex items-center gap-2">
                      <span className="font-medium text-white">{s.account_name}</span>
                      {s.is_demo && <DemoBadge />}
                    </div>
                    <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                      {s.regions_scanned.join(', ')} · {s.execution_backend}
                    </p>
                  </td>
                  <td className="py-3 px-4"><StatusBadge status={s.status} /></td>
                  <td className="py-3 px-4 text-slate-200">{s.resources_scanned}</td>
                  <td className="py-3 px-4 text-xs font-mono">
                    <span className="text-red-400">{s.critical_count}</span> /{' '}
                    <span className="text-orange-400">{s.high_count}</span> /{' '}
                    <span className="text-amber-300">{s.medium_count}</span> /{' '}
                    <span className="text-sky-300">{s.low_count}</span>
                  </td>
                  <td className="py-3 px-4 font-bold text-cyan-300">{s.security_score}</td>
                  <td className="py-3 px-4 text-xs text-slate-400">{formatDate(s.completed_at || s.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
