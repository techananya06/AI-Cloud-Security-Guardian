import React, { useEffect, useState } from 'react'
import { Search } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { CloudResource } from '../types'
import { DemoBadge, EmptyState, ErrorBanner, formatDate, LoadingState } from '../components/UI'

export const ResourcesPage: React.FC = () => {
  const [items, setItems] = useState<CloudResource[]>([])
  const [total, setTotal] = useState(0)
  const [search, setSearch] = useState('')
  const [service, setService] = useState('')
  const [exposure, setExposure] = useState('')
  const [selected, setSelected] = useState<CloudResource | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const load = async () => {
    setLoading(true)
    setError('')
    try {
      const params: Record<string, string> = {}
      if (search.trim()) params.search = search.trim()
      if (service) params.service = service
      if (exposure) params.exposure = exposure
      const { data } = await api.get('/resources', { params })
      setItems(data.items || [])
      setTotal(data.total || 0)
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [service, exposure])

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white">Cloud Resource Inventory</h1>
        <p className="text-sm text-slate-400 mt-1">{total} discovered resources across connected AWS accounts and regions.</p>
      </div>

      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="guardian-card p-3.5 flex flex-wrap gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            className="guardian-input pl-9 py-1.5"
            placeholder="Filter by resource name or ARN..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && load()}
          />
        </div>
        <select className="guardian-input w-40 py-1.5" value={service} onChange={(e) => setService(e.target.value)}>
          <option value="">All Services</option>
          <option value="s3">S3</option>
          <option value="iam">IAM</option>
          <option value="ec2">EC2</option>
          <option value="cloudtrail">CloudTrail</option>
        </select>
        <select className="guardian-input w-44 py-1.5" value={exposure} onChange={(e) => setExposure(e.target.value)}>
          <option value="">All Exposures</option>
          <option value="public">Public</option>
          <option value="internet_facing">Internet Facing</option>
          <option value="internal">Internal</option>
          <option value="private">Private</option>
        </select>
        <button onClick={load} className="guardian-btn-secondary py-1.5">Search</button>
      </div>

      {loading ? (
        <LoadingState />
      ) : items.length === 0 ? (
        <EmptyState title="No cloud resources found" description="Connect an AWS account (or Demo account) and run a scan to populate your inventory." />
      ) : (
        <div className="guardian-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="bg-navy-900/90 text-xs text-slate-400 uppercase tracking-wider border-b border-navy-700">
                <tr>
                  <th className="py-3 px-4">Resource</th>
                  <th className="py-3 px-4">Service / Type</th>
                  <th className="py-3 px-4">Region</th>
                  <th className="py-3 px-4">Exposure</th>
                  <th className="py-3 px-4">Open Issues</th>
                  <th className="py-3 px-4">Last Seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {items.map((r) => (
                  <tr
                    key={r.id}
                    onClick={() => setSelected(r)}
                    className="hover:bg-navy-800/60 cursor-pointer transition"
                  >
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-white">{r.resource_name}</span>
                        {r.is_demo && <DemoBadge />}
                      </div>
                      <p className="text-[11px] font-mono text-slate-500 truncate max-w-xs">{r.resource_arn}</p>
                    </td>
                    <td className="py-3 px-4">
                      <span className="text-xs font-semibold text-cyan-300 uppercase">{r.service}</span>
                      <p className="text-xs text-slate-400">{r.resource_type}</p>
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-300">{r.region}</td>
                    <td className="py-3 px-4">
                      <span className={`text-xs px-2 py-0.5 rounded border capitalize ${
                        r.exposure === 'public' ? 'bg-red-500/15 text-red-300 border-red-500/30'
                          : r.exposure === 'internet_facing' ? 'bg-orange-500/15 text-orange-300 border-orange-500/30'
                          : 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25'
                      }`}>
                        {r.exposure.replace(/_/g, ' ')}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-semibold text-sm">
                      <span className={r.open_findings_count > 0 ? 'text-red-400' : 'text-emerald-400'}>
                        {r.open_findings_count}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-400">{formatDate(r.last_seen_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {selected && (
        <div className="fixed inset-0 z-50 flex items-center justify-end bg-black/60" onClick={() => setSelected(null)}>
          <div className="h-full w-full max-w-lg bg-navy-900 border-l border-navy-700 p-6 overflow-y-auto space-y-4" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-start justify-between">
              <div>
                <h2 className="text-lg font-bold text-white">{selected.resource_name}</h2>
                <p className="text-xs font-mono text-slate-400 break-all mt-1">{selected.resource_arn}</p>
              </div>
              <button onClick={() => setSelected(null)} className="text-xs text-slate-400 hover:text-white">Close</button>
            </div>
            <div>
              <p className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">Configuration Snapshot</p>
              <pre className="text-xs font-mono bg-navy-950 border border-navy-700 rounded-lg p-3 overflow-x-auto text-cyan-200">
                {JSON.stringify(selected.configuration, null, 2)}
              </pre>
            </div>
            <div>
              <p className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">Tags</p>
              <pre className="text-xs font-mono bg-navy-950 border border-navy-700 rounded-lg p-3 overflow-x-auto text-slate-300">
                {JSON.stringify(selected.tags, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
